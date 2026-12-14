"""Offline, counts-only checks for paid-order markers in seller captures.

These checks observe supplied synthetic evidence only. They do not approve a
boot, establish collection coverage, or qualify a private workload.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from itertools import islice

from private_boot_observation import (
    _MAX_ACTIVE_TYPES,
    _active_descriptors,
    _metric_rows,
    _missing_type_count,
    _scope,
    _ZONE,
    confirm_probes,
    marker_groups,
)
from private_boot_logs import _scan_ordered_serial, _scan_structured_entries
from private_log_scan import MAX_DEPTH, MAX_NODES, MarkerDetected, summarize
from private_log_window import (
    MAX_ENTRIES as MAX_LOG_ENTRIES,
    MAX_EXPORT_BYTES,
    _encoded_entry_size,
    _log_category,
    _serial_resource,
    _timestamp,
)
from private_monitoring import review_metrics
from private_serial import _scan_text_and_lines, _unescape_contents, review_serial_ports


_FAILURE = "order observation incomplete"
_MARKER_FAILURE = "order observation failed"
_SHA256 = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_MAX_DESCRIPTORS = 10_000


def _invalid():
    raise ValueError(_FAILURE) from None


def _context(*, project, zone, name, instance, runtime, first, second, fingerprints):
    try:
        _scope(project=project, zone=zone, name=name, instance=instance, runtime=runtime)
        confirm_probes(first, second)
        groups = marker_groups(first)
        startup = set(groups[0] + groups[1])
        if (type(fingerprints) is not list or not 1 <= len(fingerprints) <= 8
                or any(type(item) is not str or _SHA256.fullmatch(item) is None
                       or item == "0" * 64 for item in fingerprints)
                or len(set(fingerprints)) != len(fingerprints)
                or startup.intersection(fingerprints)):
            _invalid()
        start_tags = groups[0][:3]
        return [start_tags + [item] for item in fingerprints]
    except Exception:
        _invalid()


def _scan_nested_strings(value, tags, state, depth=0):
    state["nodes"] += 1
    if state["nodes"] > MAX_NODES or depth > MAX_DEPTH:
        state["invalid"] = True
        return
    if type(value) is str:
        try:
            size = len(value.encode("utf-8"))
        except UnicodeError:
            state["invalid"] = True
            return
        state["text_bytes"] += size
        if state["text_bytes"] > 32 * 1024 * 1024:
            state["invalid"] = True
            return
        try:
            summarize([{"text": value}], tags)
        except MarkerDetected:
            state["matched"] = True
        except Exception:
            state["invalid"] = True
        return
    if type(value) is dict:
        for key, child in value.items():
            if type(key) is str:
                _scan_nested_strings(key, tags, state, depth + 1)
            else:
                state["invalid"] = True
            _scan_nested_strings(child, tags, state, depth + 1)
        return
    if type(value) is list:
        if value and all(type(item) is str for item in value):
            try:
                summarize([{"text_fragments": value}], tags)
            except MarkerDetected:
                state["matched"] = True
            except Exception:
                state["invalid"] = True
        for child in value:
            _scan_nested_strings(child, tags, state, depth + 1)
        return
    if value is None or type(value) in (bool, int):
        return
    if type(value) is float:
        return
    state["invalid"] = True


def _scan_record(record, tags, *, boot_log=False, size=None):
    """Scan one bounded record, then inspect strings if malformed shape hid a hit."""
    try:
        if boot_log:
            _scan_structured_entries([record], [size], tags)
        else:
            candidate = record if type(record) is dict and record else {"record": record}
            summarize([candidate], tags)
        return False, False
    except MarkerDetected:
        return True, False
    except Exception:
        state = {"nodes": 0, "text_bytes": 0, "matched": False, "invalid": True}
        _scan_nested_strings(record, tags, state)
        return state["matched"], True


def _scan_serial_content(responses, tags):
    matched = invalid = False
    if not isinstance(responses, Mapping):
        return False, True
    try:
        count = len(responses)
        values = list(islice(responses.values(), 16))
    except Exception:
        return False, True
    if count != 4:
        invalid = True
    for response in values:
        if not isinstance(response, Mapping):
            invalid = True
            continue
        content = response.get("contents")
        if type(content) is not str:
            invalid = True
            continue
        try:
            _scan_text_and_lines(content, tags)
        except MarkerDetected:
            matched = True
        except Exception:
            invalid = True
        try:
            literal = content.encode("utf-8")
            byte_count = int(response.get("next"))
            decoded = literal if len(literal) == byte_count else _unescape_contents(content)
            if decoded != literal:
                _scan_text_and_lines(decoded.decode("latin-1"), tags)
        except MarkerDetected:
            matched = True
        except Exception:
            # A literal UTF-8 contents field is valid when its byte count
            # matches; the strict four-port reviewer makes that distinction.
            pass
    return matched, invalid


def _serial_counts(result):
    ports = result.get("ports") if type(result) is dict else None
    if (type(result) is not dict or result.get("matches") != 0
            or type(ports) is not dict or set(ports) != {"1", "2", "3", "4"}
            or type(result.get("ports_with_output")) is not int
            or type(result.get("total_bytes")) is not int or result["total_bytes"] <= 0):
        _invalid()
    counts = {}
    for port, info in ports.items():
        if (type(info) is not dict or type(info.get("bytes")) is not int
                or info["bytes"] < 0):
            _invalid()
        counts[port] = info["bytes"]
    if sum(counts.values()) != result["total_bytes"]:
        _invalid()
    return counts, result["ports_with_output"], result["total_bytes"]


def review_order_serial(*, responses, project, zone, name, instance, runtime,
                        first, second, fingerprints):
    """Check four serial-port responses for the supplied paid fingerprints."""
    try:
        tag_sets = _context(project=project, zone=zone, name=name, instance=instance,
                            runtime=runtime, first=first, second=second,
                            fingerprints=fingerprints)
        matched = invalid = False
        results = []
        for tags in tag_sets:
            found, malformed = _scan_serial_content(responses, tags)
            matched = matched or found
            invalid = invalid or malformed
            try:
                result = review_serial_ports(
                    responses=responses, project=project, zone=zone, instance=name,
                    fingerprints=tags,
                )
                results.append(_serial_counts(result))
            except MarkerDetected:
                matched = True
            except Exception:
                invalid = True
        if matched:
            raise MarkerDetected(_MARKER_FAILURE) from None
        if invalid or len(results) != len(tag_sets) or not results:
            _invalid()
        if any(result != results[0] for result in results[1:]):
            _invalid()
        port_counts, with_output, total = results[0]
        return {
            "order_fingerprints_checked": len(tag_sets),
            "serial_ports": 4,
            "serial_ports_with_output": with_output,
            "serial_port_bytes": port_counts,
            "serial_bytes": total,
            "matches": 0,
        }
    except MarkerDetected:
        raise MarkerDetected(_MARKER_FAILURE) from None
    except Exception:
        _invalid()


def _review_logs(entries, *, project, zone, instance, start, end, tag_sets):
    matched = invalid = False
    if type(entries) is not list or not entries or len(entries) > MAX_LOG_ENTRIES:
        invalid = True
    total_bytes = 0
    rows = {}
    if type(entries) is list:
        for entry in entries[:MAX_LOG_ENTRIES]:
            try:
                size = _encoded_entry_size(entry)
                total_bytes += size
                if total_bytes > MAX_EXPORT_BYTES:
                    invalid = True
                category, port = _log_category(entry.get("logName"), project)
                event_ns = _timestamp(entry.get("timestamp"))
                _timestamp(entry.get("receiveTimestamp"))
                if not _timestamp(start) <= event_ns < _timestamp(end):
                    invalid = True
                if port is not None:
                    target = _serial_resource(entry, project, instance)
                    resource_labels = entry["resource"]["labels"]
                    entry_zone = resource_labels.get("zone")
                    if (type(entry_zone) is not str or _ZONE.fullmatch(entry_zone) is None
                            or (target and entry_zone != zone)):
                        invalid = True
                    payload = entry.get("textPayload")
                    if type(payload) is not str:
                        invalid = True
                    else:
                        key = (f"{entry_zone}/{resource_labels['instance_id']}", port)
                        rows.setdefault(key, []).append(
                            (event_ns, entry.get("insertId"), payload))
            except Exception:
                invalid = True
            for tags in tag_sets:
                try:
                    size = _encoded_entry_size(entry)
                    found, malformed = _scan_record(entry, tags, boot_log=True, size=size)
                except Exception:
                    found, malformed = _scan_record(entry, tags)
                matched = matched or found
                invalid = invalid or malformed

    for tags in tag_sets:
        for stream, fragments in rows.items():
            try:
                _scan_ordered_serial({stream: fragments}, tags)
            except MarkerDetected:
                matched = True
            except Exception:
                invalid = True
                try:
                    ordered = sorted(fragments,
                                     key=lambda row: (row[0], row[1] if type(row[1]) is str else ""))
                    summarize([{"serial_fragments": [row[2] for row in ordered]}], tags)
                except MarkerDetected:
                    matched = True
                except Exception:
                    pass
    if type(entries) is list and len(entries) > MAX_LOG_ENTRIES:
        invalid = True
    return matched, invalid, total_bytes


def _review_metrics(descriptors, pages, *, project, zone, name, instance, start, end, tag_sets):
    matched = invalid = False
    if type(descriptors) is not list or len(descriptors) > _MAX_DESCRIPTORS:
        invalid = True
    try:
        active = _active_descriptors(descriptors)
        rows = _metric_rows(pages)
        if not active or not rows or type(pages) is not dict:
            invalid = True
        active_types = [item["type"] for item in active]
        if len(set(active_types)) != len(active_types) or set(active_types) != set(pages):
            invalid = True
        for metric_type in active_types:
            page = pages.get(metric_type)
            if (type(page) is not dict or set(page) - {"timeSeries", "unit"}
                    or type(page.get("timeSeries")) is not list):
                invalid = True
        missing = _missing_type_count(active, pages)
    except Exception:
        active, rows, missing = [], [], 0
        invalid = True

    total_bytes = 0
    if type(descriptors) is list:
        for descriptor in descriptors[:_MAX_DESCRIPTORS]:
            try:
                total_bytes += _encoded_entry_size(descriptor)
            except Exception:
                invalid = True
            for tags in tag_sets:
                found, malformed = _scan_record(descriptor, tags)
                matched = matched or found
                invalid = invalid or malformed
    if type(pages) is dict:
        if len(pages) > _MAX_ACTIVE_TYPES:
            invalid = True
        for page in islice(pages.values(), _MAX_ACTIVE_TYPES):
            try:
                total_bytes += _encoded_entry_size(page)
            except Exception:
                invalid = True
            if total_bytes > MAX_EXPORT_BYTES:
                invalid = True
            for tags in tag_sets:
                found, malformed = _scan_record(page, tags)
                matched = matched or found
                invalid = invalid or malformed
    if total_bytes > MAX_EXPORT_BYTES:
        invalid = True

    reports = []
    for tags in tag_sets:
        try:
            result = review_metrics(
                descriptors=descriptors, pages=pages, project=project,
                instance=instance, zone=zone, name=name, start=start, end=end,
                fingerprints=tags,
            )
            if (type(result) is not dict or result.get("matches") != 0
                    or any(type(result.get(key)) is not int or result[key] < 0
                           for key in ("active_instance_types", "observed_types", "series", "points"))):
                invalid = True
            else:
                reports.append(tuple(result[key] for key in
                                     ("active_instance_types", "observed_types", "series", "points")))
        except MarkerDetected:
            matched = True
        except Exception:
            invalid = True
    if (not reports or len(reports) != len(tag_sets)
            or any(report != reports[0] for report in reports[1:])):
        invalid = True
    if reports and reports[0][2] <= 0:
        invalid = True
    if rows:
        for row in rows:
            if type(row) is not dict or type(row.get("points")) is not list:
                invalid = True
    return matched, invalid, missing, total_bytes, reports[0] if reports else None


def review_order_retained(*, entries, descriptors, pages, project, zone, name,
                          instance, start, end, runtime, first, second, fingerprints):
    """Check retained log and Monitoring exports for paid-order markers."""
    try:
        tag_sets = _context(project=project, zone=zone, name=name, instance=instance,
                            runtime=runtime, first=first, second=second,
                            fingerprints=fingerprints)
        _timestamp(start)
        _timestamp(end)
        if not _timestamp(start) < _timestamp(end):
            _invalid()

        log_match, log_invalid, log_bytes = _review_logs(
            entries, project=project, zone=zone, instance=instance, start=start,
            end=end, tag_sets=tag_sets,
        )
        metric_match, metric_invalid, missing, metric_bytes, metric_report = _review_metrics(
            descriptors, pages, project=project, zone=zone, name=name,
            instance=instance, start=start, end=end, tag_sets=tag_sets,
        )
        if log_match or metric_match:
            raise MarkerDetected(_MARKER_FAILURE) from None
        if log_invalid or metric_invalid or metric_report is None:
            _invalid()
        active, observed, series, points = metric_report
        return {
            "order_fingerprints_checked": len(tag_sets),
            "log_entries": len(entries),
            "log_bytes": log_bytes,
            "active_metric_types": active,
            "observed_metric_types": observed,
            "missing_type_count": missing,
            "metric_rows": series,
            "metric_points": points,
            "metric_export_bytes": metric_bytes,
            "matches": 0,
        }
    except MarkerDetected:
        raise MarkerDetected(_MARKER_FAILURE) from None
    except Exception:
        _invalid()


__all__ = ["review_order_serial", "review_order_retained"]
