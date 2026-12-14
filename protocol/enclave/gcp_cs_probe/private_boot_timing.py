"""Count-only timing observations for validated boot logs and metrics.

The verified-image text is reported only as a console event. It is not treated
as workload start, successful application execution, or a causal boundary.
Likewise, a public runtime-prefix occurrence is a separate textual reference;
timing alone does not attribute metric samples to a process.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from private_boot_logs import _IMAGE_VERIFICATION
from private_log_window import (
    MAX_ENTRIES,
    MAX_EXPORT_BYTES,
    _INSTANCE_ID,
    _PROJECT_ID,
    _encoded_entry_size,
    _log_category,
    _serial_resource,
    _timestamp,
)
from private_observation_details import (
    _DIAGNOSTIC_LOG,
    _FLOW_KINDS,
    _INTERRUPTION_LOG,
    _labels,
    _metric_rows,
    metric_details,
    _NAME,
    _UTC,
    _ZONE,
)


_FAILURE = "boot timing review failed"
_MAX_WINDOW_NS = 60 * 60 * 1_000_000_000
_SHA256_RUNTIME = re.compile(r"sha256:[a-f0-9]{64}\Z", re.ASCII)
_RESULT_KINDS = ("connection", "egress_bytes", "egress_packets")
_PHASES = ("before", "overlap_or_touch", "after")
_ONE_SECOND_NS = 1_000_000_000
_LATE_NON_SERIAL_LOGS = frozenset({_DIAGNOSTIC_LOG, _INTERRUPTION_LOG})


def _fail() -> None:
    raise ValueError(_FAILURE) from None


def _rounded_seconds(delta_ns: int) -> int:
    """Round a nonnegative nanosecond offset to the nearest whole second."""
    if type(delta_ns) is not int or delta_ns < 0:
        _fail()
    return (delta_ns + _ONE_SECOND_NS // 2) // _ONE_SECOND_NS


def _match_bounds(match: re.Match[str], offsets: list[tuple[int, int, int]]) -> tuple[int, int]:
    contributors = [event_ns for left, right, event_ns in offsets
                    if left < match.end() and match.start() < right]
    if not contributors:
        _fail()
    return min(contributors), max(contributors)


def _serial_signal(rows: list[tuple[int, object, str]], pattern: re.Pattern[str], *,
                   required: bool) -> tuple[int, int] | None:
    fragments: list[str] = []
    offsets: list[tuple[int, int, int]] = []
    cursor = 0
    for event_ns, _insert_id, payload in rows:
        fragments.append(payload)
        right = cursor + len(payload)
        offsets.append((cursor, right, event_ns))
        cursor = right
    stream = "".join(fragments)
    matches = list(pattern.finditer(stream))
    if required and len(matches) != 1:
        _fail()
    if not required and not matches:
        return None
    return _match_bounds(matches[0], offsets)


def _target_port_one(entries: list[dict], *, project: str, zone: str, instance: str,
                     start_ns: int, end_ns: int) -> list[tuple[int, object, str]]:
    rows: list[tuple[int, object, str]] = []
    total_bytes = 0
    for entry in entries:
        if type(entry) is not dict or not entry:
            _fail()
        total_bytes += _encoded_entry_size(entry)
        if total_bytes > MAX_EXPORT_BYTES:
            _fail()
        category, port = _log_category(entry.get("logName"), project)
        prefix = f"projects/{project}/logs/"
        log_id = unquote(entry["logName"][len(prefix):], errors="strict")
        delayed_nonserial = port is None and log_id in _LATE_NON_SERIAL_LOGS
        if category == "unknown" and not delayed_nonserial:
            _fail()
        event_ns = _timestamp(entry.get("timestamp"))
        receive_ns = _timestamp(entry.get("receiveTimestamp"))
        if (not start_ns <= event_ns < end_ns or receive_ns < event_ns
                or (receive_ns > end_ns and not delayed_nonserial)):
            _fail()
        if port is None:
            continue
        target = _serial_resource(entry, project, instance)
        resource = entry["resource"]
        labels = resource["labels"]
        entry_zone = labels.get("zone")
        if type(entry_zone) is not str or _ZONE.fullmatch(entry_zone) is None:
            _fail()
        if target and entry_zone != zone:
            _fail()
        if not target or port != "1":
            continue
        payload = entry.get("textPayload")
        if type(payload) is not str:
            _fail()
        rows.append((event_ns, entry.get("insertId"), payload))

    rows.sort(key=lambda row: (row[0], row[1] if isinstance(row[1], str) else ""))
    same_time: dict[int, set[str | None]] = {}
    for event_ns, insert_id, _payload in rows:
        if event_ns in same_time:
            seen = same_time[event_ns]
            if (type(insert_id) is not str or not insert_id or insert_id in seen
                    or any(type(item) is not str or not item for item in seen)):
                _fail()
            seen.add(insert_id)
        else:
            same_time[event_ns] = {insert_id if type(insert_id) is str else None}
    if not rows:
        _fail()
    return rows


def _phase(point_start_ns: int, point_end_ns: int,
           reference_start_ns: int, reference_end_ns: int) -> str:
    if point_end_ns < reference_start_ns:
        return "before"
    if point_start_ns > reference_end_ns:
        return "after"
    return "overlap_or_touch"


def _metric_counts(pages: dict, *, project: str, instance: str, zone: str, name: str,
                   start: str, end: str, start_ns: int, end_ns: int,
                   image_start_ns: int, image_end_ns: int,
                   runtime_bounds: tuple[int, int] | None
                   ) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]] | None]:
    # Reuse the existing strict metric checks before classifying individual
    # intervals. The inputs are already authenticated and marker-scanned by
    # the caller; this helper still refuses malformed or out-of-scope shapes.
    metric_details(pages, project=project, instance=instance, zone=zone, name=name,
                   start=start, end=end)
    rows = _metric_rows(pages)
    if not rows:
        _fail()
    result = {kind: {phase: 0 for phase in _PHASES} for kind in _RESULT_KINDS}
    runtime_result = (
        {kind: {phase: 0 for phase in _PHASES} for kind in _RESULT_KINDS}
        if runtime_bounds is not None else None
    )
    for row in rows:
        metric_type = row["metric"]["type"]
        kind = _FLOW_KINDS.get(metric_type)
        if kind not in result:
            continue
        unknown, other_bad, location_bad, protocol_kind = _labels(
            row["metric"].get("labels", {}), name, True
        )
        offending = protocol_kind != 1 or unknown or other_bad or location_bad > 0
        if not offending:
            continue
        for point in row["points"]:
            # metric_details above has already checked every point's exact
            # counter type, interval bounds and value. Reuse that validated
            # representation here instead of parsing it a second time.
            value = int(point["value"]["int64Value"])
            if value <= 0:
                continue
            interval = point["interval"]
            point_start_ns = _timestamp(interval["startTime"])
            point_end_ns = _timestamp(interval["endTime"])
            if not start_ns <= point_start_ns < point_end_ns <= end_ns:
                _fail()
            result[kind][_phase(point_start_ns, point_end_ns,
                                image_start_ns, image_end_ns)] += 1
            if runtime_result is not None and runtime_bounds is not None:
                runtime_result[kind][_phase(
                    point_start_ns, point_end_ns, runtime_bounds[0], runtime_bounds[1]
                )] += 1
    for collection in (result, runtime_result):
        if collection is not None:
            for counts in collection.values():
                counts["total"] = sum(counts[phase] for phase in _PHASES)
    return result, runtime_result


def summarize_timing(*, entries, pages, project, zone, instance, name, start, end,
                     runtime=None):
    """Return fixed counts around the public port-1 image text event.

    ``entries`` and ``pages`` must already be authenticated, complete, and
    marker-scanned. ``runtime`` is optional; when supplied, its first public
    digest-prefix occurrence is reported as an independent timing reference.
    Neither observation attributes traffic to a process or establishes when
    workload execution began.
    """
    try:
        if (type(project) is not str or _PROJECT_ID.fullmatch(project) is None
                or type(zone) is not str or _ZONE.fullmatch(zone) is None
                or type(instance) is not str or _INSTANCE_ID.fullmatch(instance) is None
                or type(name) is not str or _NAME.fullmatch(name) is None
                or type(start) is not str or _UTC.fullmatch(start) is None
                or type(end) is not str or _UTC.fullmatch(end) is None):
            _fail()
        start_ns, end_ns = _timestamp(start), _timestamp(end)
        if not start_ns < end_ns or end_ns - start_ns > _MAX_WINDOW_NS:
            _fail()
        if runtime is not None and (type(runtime) is not str
                                    or _SHA256_RUNTIME.fullmatch(runtime) is None):
            _fail()
        if type(entries) is not list or not entries or len(entries) > MAX_ENTRIES:
            _fail()
        if type(pages) is not dict or not pages:
            _fail()

        serial_rows = _target_port_one(
            entries, project=project, zone=zone, instance=instance,
            start_ns=start_ns, end_ns=end_ns,
        )
        image_bounds = _serial_signal(serial_rows, _IMAGE_VERIFICATION, required=True)
        if image_bounds is None:
            _fail()
        image_start_ns, image_end_ns = image_bounds
        runtime_bounds = None
        if runtime is not None:
            prefix = re.compile(re.escape(runtime[7:39]), re.IGNORECASE)
            runtime_bounds = _serial_signal(serial_rows, prefix, required=False)

        counts, runtime_counts = _metric_counts(
            pages, project=project, instance=instance, zone=zone, name=name,
            start=start, end=end, start_ns=start_ns, end_ns=end_ns,
            image_start_ns=image_start_ns, image_end_ns=image_end_ns,
            runtime_bounds=runtime_bounds,
        )
        image_exact = image_start_ns == image_end_ns
        runtime_exact = (runtime_bounds is not None
                         and runtime_bounds[0] == runtime_bounds[1])
        return {
            "port1_entries": len(serial_rows),
            "image_event_offset_seconds": (
                _rounded_seconds(image_start_ns - start_ns) if image_exact else None
            ),
            "image_signal_span_seconds": _rounded_seconds(image_end_ns - image_start_ns),
            "runtime_prefix_first_offset_seconds": (
                _rounded_seconds(runtime_bounds[0] - start_ns)
                if runtime_exact and runtime_bounds is not None else None
            ),
            "runtime_prefix_first_span_seconds": (
                _rounded_seconds(runtime_bounds[1] - runtime_bounds[0])
                if runtime_bounds is not None else None
            ),
            "positive_offending_points": counts,
            "positive_offending_points_vs_runtime_prefix": runtime_counts,
        }
    except Exception:
        _fail()


__all__ = ["summarize_timing"]
