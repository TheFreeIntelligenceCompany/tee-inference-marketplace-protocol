"""Offline review of complete, authenticated project logs for one boot-only run.

The caller is responsible for authenticating the project and exhausting every
Cloud Logging page before calling this module. This reviewer scans all supplied
entries and ordered serial fragments for both overlapping fingerprint sets. It
returns bounded counts only; it does not create a private request interval or
make a quiet-window assertion.
"""

from __future__ import annotations

import json
import re

from private_log_scan import MarkerDetected, summarize
from private_log_window import (
    MAX_ENTRIES,
    MAX_EXPORT_BYTES,
    MAX_SCAN_BATCH_BYTES,
    SCAN_BATCH,
    _CATEGORY_KEYS,
    _INSTANCE_ID,
    _PROJECT_ID,
    _encoded_entry_size,
    _log_category,
    _serial_resource,
    _timestamp,
)


IMAGE_VERIFICATION_SIGNAL = "verified image"
KERNEL_BOOT_SIGNAL = "linux version "
_SHA256_HEX = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_IMAGE_VERIFICATION = re.compile(re.escape(IMAGE_VERIFICATION_SIGNAL), re.IGNORECASE)
_KERNEL_BOOT = re.compile(re.escape(KERNEL_BOOT_SIGNAL), re.IGNORECASE)
_MAX_GROUP_TAGS = 6


def _validate_groups(groups: object) -> tuple[list[str], list[str]]:
    if type(groups) is not tuple or len(groups) != 2:
        raise ValueError
    first, second = groups
    if (type(first) is not list or type(second) is not list
            or len(first) != 4 or len(second) != 4):
        raise ValueError
    tags = first + second
    if any(type(tag) is not str or _SHA256_HEX.fullmatch(tag) is None for tag in tags):
        raise ValueError
    if len(set(tags)) != _MAX_GROUP_TAGS:
        raise ValueError
    # [fresh05, fresh06, fresh07, fixed05] and
    # [fixed05, fixed06, fixed07, fresh05].
    if first[0] != second[3] or first[3] != second[0]:
        raise ValueError
    return first, second


def _count_occurrences(pattern: re.Pattern[str], fragments: list[str]) -> int:
    return len(pattern.findall("".join(fragments)))


def _require_zero_scan(result: object, expected_entries: int) -> None:
    if (type(result) is not dict or result.get("entries") != expected_entries
            or result.get("fingerprints") != 4 or result.get("matches") != 0):
        raise ValueError


def _scan_structured_entries(entries: list[dict], sizes: list[int], tags: list[str]) -> None:
    batch: list[dict] = []
    batch_bytes = 0
    for index, entry in enumerate(entries):
        entry_size = sizes[index]
        if batch and (len(batch) >= SCAN_BATCH
                      or batch_bytes + entry_size > MAX_SCAN_BATCH_BYTES):
            _require_zero_scan(summarize(batch, tags), len(batch))
            batch = []
            batch_bytes = 0
        batch.append(entry)
        batch_bytes += entry_size
    if batch:
        _require_zero_scan(summarize(batch, tags), len(batch))


def _scan_ordered_serial(rows: dict[tuple[str, str], list[tuple[int, object, str]]],
                         tags: list[str]) -> None:
    for stream_rows in rows.values():
        stream_rows.sort(
            key=lambda row: (row[0], row[1] if isinstance(row[1], str) else "")
        )
        same_time: dict[int, set[str | None]] = {}
        for event_ns, insert_id, _fragment in stream_rows:
            if event_ns in same_time:
                seen = same_time[event_ns]
                if (not isinstance(insert_id, str) or not insert_id or insert_id in seen
                        or any(not isinstance(item, str) or not item for item in seen)):
                    raise ValueError
                seen.add(insert_id)
            else:
                same_time[event_ns] = {insert_id if isinstance(insert_id, str) else None}
        fragments = [row[2] for row in stream_rows]
        _require_zero_scan(summarize([{"serial_fragments": fragments}], tags), 1)


def review_boot_logs(*, entries, project, instance, start, end, runtime, groups):
    """Scan all supplied project log entries and return count-only boot evidence.

    ``entries`` must be a complete, authenticated, project-scoped export. The
    caller must not interpret ``log_coverage_complete`` as proof that only one
    workload launch occurred; it means this export contained the expected image
    and kernel boot signals exactly once, a target-VM runtime digest prefix, and
    no unclassified categories.
    """
    try:
        if (type(project) is not str or _PROJECT_ID.fullmatch(project) is None
                or type(instance) is not str or _INSTANCE_ID.fullmatch(instance) is None
                or type(runtime) is not str
                or re.fullmatch(r"sha256:[a-f0-9]{64}", runtime, re.ASCII) is None):
            raise ValueError
        start_ns, end_ns = _timestamp(start), _timestamp(end)
        if start_ns >= end_ns:
            raise ValueError
        first_tags, second_tags = _validate_groups(groups)
        if type(entries) is not list or not entries or len(entries) > MAX_ENTRIES:
            raise ValueError

        total_bytes = 0
        entry_sizes: list[int] = []
        category_counts = {name: 0 for name in _CATEGORY_KEYS}
        serial_rows: dict[tuple[str, str], list[tuple[int, object, str]]] = {}
        target_serial_rows: dict[tuple[str, str], list[tuple[int, object, str]]] = {}
        target_launcher_entries: list[dict] = []

        for entry in entries:
            if type(entry) is not dict or not entry:
                raise ValueError
            entry_size = _encoded_entry_size(entry)
            total_bytes += entry_size
            if total_bytes > MAX_EXPORT_BYTES:
                raise ValueError
            entry_sizes.append(entry_size)

            category, port = _log_category(entry.get("logName"), project)
            category_counts[category] += 1
            event_ns = _timestamp(entry.get("timestamp"))
            _timestamp(entry.get("receiveTimestamp"))
            if not start_ns <= event_ns < end_ns:
                raise ValueError

            if port is not None:
                target_instance = _serial_resource(entry, project, instance)
                resource = entry["resource"]
                labels = resource["labels"]
                serial_instance = labels["instance_id"]
                payload = entry.get("textPayload")
                if type(payload) is not str:
                    raise ValueError
                insert_id = entry.get("insertId")
                row = (event_ns, insert_id, payload)
                serial_rows.setdefault((serial_instance, port), []).append(row)
                if target_instance:
                    target_serial_rows.setdefault((serial_instance, port), []).append(row)
            elif category == "confidential_space_launcher":
                target_launcher = _serial_resource(entry, project, instance)
                if target_launcher:
                    target_launcher_entries.append(entry)

        # Apply each marker set separately to every structured record, then to
        # the ordered fragments of every VM's serial streams. A match in either
        # pass suppresses all output, including counts and source locations.
        marker_scan_failed = marker_found = False
        marker_checks = []
        for tags in (first_tags, second_tags):
            try:
                _scan_structured_entries(entries, entry_sizes, tags)
                _scan_ordered_serial(serial_rows, tags)
            except MarkerDetected:
                marker_found = True
            except Exception:
                marker_scan_failed = True
            marker_checks.append({"entries": len(entries), "matches": 0})
        if marker_found:
            raise MarkerDetected
        if marker_scan_failed:
            raise ValueError

        target_fragments = {str(port): 0 for port in range(1, 5)}
        target_fragments["debug"] = 0
        runtime_prefix = runtime.removeprefix("sha256:")[:32].encode("ascii")
        runtime_liveness_matches = 0
        target_port_one: list[tuple[int, object, str]] = []
        for (serial_instance, port), rows in target_serial_rows.items():
            rows.sort(key=lambda row: (row[0], row[1] if isinstance(row[1], str) else ""))
            target_fragments[port] += len(rows)
            serial_text = "".join(fragment for _, _, fragment in rows).lower().encode("utf-8")
            runtime_liveness_matches += serial_text.count(runtime_prefix)
            if port == "1":
                target_port_one.extend(rows)
        for entry in target_launcher_entries:
            encoded = json.dumps(
                entry, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
            runtime_liveness_matches += encoded.lower().count(runtime_prefix)

        target_port_one.sort(
            key=lambda row: (row[0], row[1] if isinstance(row[1], str) else "")
        )
        port_one_fragments = [row[2] for row in target_port_one]
        image_verification_count = _count_occurrences(_IMAGE_VERIFICATION, port_one_fragments)
        kernel_boot_count = _count_occurrences(_KERNEL_BOOT, port_one_fragments)
        unknown_categories = category_counts["unknown"]
        log_coverage_complete = (
            unknown_categories == 0
            and runtime_liveness_matches > 0
            and image_verification_count == 1
            and kernel_boot_count == 1
        )
        return {
            "entries": len(entries),
            "total_bytes": total_bytes,
            "category_counts": category_counts,
            "serial_fragments": target_fragments,
            "runtime_liveness_matches": runtime_liveness_matches,
            "image_verification_count": image_verification_count,
            "kernel_boot_count": kernel_boot_count,
            "unknown_categories": unknown_categories,
            "marker_checks": marker_checks,
            "log_coverage_complete": log_coverage_complete,
        }
    except MarkerDetected:
        raise MarkerDetected("boot log review failed") from None
    except Exception:
        raise ValueError("boot log review failed") from None
