"""Count-only diagnosis of selected synthetic boot log and metric schemas.

This offline helper explains which fixed schemas a retained sample matches.
It does not authenticate exports, establish coverage, or change strict review.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from private_boot_observation import _metric_rows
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
from private_monitoring import (
    _ALLOWED,
    _LABEL_VALUES,
    _approved_label_value,
    _check_point,
    _time,
)


_FAILURE = "observation detail review failed"
_MAX_WINDOW_NS = 60 * 60 * 1_000_000_000
_MAX_POINTS = 20_000
_MAX_LABELS = 64
_MAX_LABEL_VALUE = 512
_LOG_PREFIX = "projects/{project}/logs/"
_DIAGNOSTIC_LOG = "diagnostic-log"
_INTERRUPTION_LOG = "compute.googleapis.com/interruption_report"
_DIAGNOSTIC_FIELD = "logging.googleapis.com/diagnostic"
_INTERRUPTION_FIELD = "instanceInterruptionReport"
_DIAGNOSTIC_FIELDS = {"instrumentation_source", "runtime"}
_INTERRUPTION_FIELDS = {
    "type", "reason", "status", "interruptionTime", "diagnosisTime", "summary",
}
_INTERRUPTION_STATUSES = {
    "INITIAL_DIAGNOSIS": "interruption_initial_diagnosis",
    "PENDING_DIAGNOSIS": "interruption_pending_diagnosis",
    "COMPLETE": "interruption_complete",
}
_INTERRUPTION_TYPES = {
    "PLANNED_MAINTENANCE", "EMERGENT_MAINTENANCE", "CRITICAL_FAILURE",
    "URGENT_REPAIR", "USER_REPORTED_FAULT", "USER_INITIATED_TERMINATION",
}
_LOCATION_LABELS = {
    "remote_continent", "remote_country", "remote_location_type", "remote_network",
    "remote_project_id", "remote_region", "remote_subnetwork", "remote_vpn_tunnel",
    "remote_zone",
}
_FLOW_KINDS = {
    "networking.googleapis.com/vm_flow/connection_count": "connection",
    "networking.googleapis.com/vm_flow/egress_bytes_count": "egress_bytes",
    "networking.googleapis.com/vm_flow/egress_packets_count": "egress_packets",
}
_FLOW_UNITS = {"connection": "1", "egress_bytes": "By", "egress_packets": "1"}
_METRIC_TYPE = re.compile(r"[A-Za-z0-9_./-]{1,196}\Z", re.ASCII)
_INT64 = re.compile(r"-?[0-9]{1,19}\Z", re.ASCII)
_ZONE = re.compile(r"[a-z][a-z0-9-]{1,62}\Z", re.ASCII)
_NAME = re.compile(r"[a-z][a-z0-9-]{0,61}[a-z0-9]\Z", re.ASCII)
_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?Z\Z", re.ASCII,
)


class _SampleRefused(ValueError):
    """Internal sentinel for a valid row outside the requested scope."""


def _fail() -> None:
    raise ValueError(_FAILURE) from None


def _text(value: object, *, empty: bool = False) -> bool:
    return (type(value) is str and len(value) <= _MAX_LABEL_VALUE and value.isprintable()
            and (empty or bool(value)))


def _resource_target(entry: dict, project: str, instance: str) -> bool:
    resource = entry.get("resource")
    if (type(resource) is not dict or set(resource) != {"type", "labels"}
            or not _text(resource.get("type")) or type(resource.get("labels")) is not dict
            or len(resource["labels"]) > _MAX_LABELS):
        _fail()
    return _serial_resource(entry, project, instance) if resource["type"] == "gce_instance" else False


def _diagnostic_valid(payload: object) -> bool:
    if type(payload) is not dict or set(payload) != {_DIAGNOSTIC_FIELD}:
        return False
    detail = payload[_DIAGNOSTIC_FIELD]
    if (type(detail) is not dict or not {"instrumentation_source"} <= set(detail)
            or not set(detail) <= _DIAGNOSTIC_FIELDS):
        return False
    sources = detail["instrumentation_source"]
    return (
        type(sources) is list and len(sources) == 1
        and type(sources[0]) is dict and set(sources[0]) == {"name", "version"}
        and sources[0].get("name") == "go" and _text(sources[0].get("version"))
        and ("runtime" not in detail or _text(detail["runtime"]))
    )


def _interruption_fields(payload: object, entry_timestamp: str) -> tuple[bool, str | None, bool]:
    """Return valid-single-payload, approved status key, and valid-full-shape."""
    if type(payload) is not dict:
        return False, None, False
    value = payload.get(_INTERRUPTION_FIELD)
    single = set(payload) == {_INTERRUPTION_FIELD}
    status = value.get("status") if type(value) is dict else None
    status_key = _INTERRUPTION_STATUSES.get(status) if type(status) is str else None
    valid = False
    if (single and type(value) is dict and set(value) == _INTERRUPTION_FIELDS
            and status_key is not None):
        try:
            valid = (
                value.get("type") in _INTERRUPTION_TYPES
                and _text(value.get("reason"), empty=True)
                and _text(value.get("summary"), empty=True)
                and _timestamp(value.get("interruptionTime")) == _timestamp(entry_timestamp)
            )
            _timestamp(value.get("diagnosisTime"))
        except Exception:
            valid = False
    return single, status_key, bool(valid)


def log_details(entries, *, project, instance, start, end):
    """Count exact log IDs, approved payload shapes and malformed entries."""
    try:
        if (type(project) is not str or _PROJECT_ID.fullmatch(project) is None
                or type(instance) is not str or _INSTANCE_ID.fullmatch(instance) is None):
            _fail()
        start_ns, end_ns = _timestamp(start), _timestamp(end)
        if not start_ns < end_ns or end_ns - start_ns > _MAX_WINDOW_NS:
            _fail()
        if type(entries) is not list or len(entries) > MAX_ENTRIES:
            _fail()

        result = {
            "entries": len(entries),
            "target_instance_entries": 0,
            "diagnostic_log_entries": 0,
            "interruption_report_entries": 0,
            "interruption_payload_entries": 0,
            "interruption_initial_diagnosis": 0,
            "interruption_pending_diagnosis": 0,
            "interruption_complete": 0,
            "other_unrecognized_log_id_entries": 0,
            "delayed_entries_300_seconds_or_more": 0,
            "unclassified_or_malformed_entries": 0,
        }
        total_bytes = 0
        prefix = _LOG_PREFIX.format(project=project)
        for entry in entries:
            try:
                if type(entry) is not dict or not entry:
                    _fail()
                total_bytes += _encoded_entry_size(entry)
                if total_bytes > MAX_EXPORT_BYTES:
                    raise _SampleRefused
                category, _ = _log_category(entry.get("logName"), project)
                event = entry.get("timestamp")
                event_ns, receive_ns = _timestamp(event), _timestamp(entry.get("receiveTimestamp"))
                if not start_ns <= event_ns < end_ns:
                    raise _SampleRefused
                if receive_ns < event_ns:
                    _fail()
                result["delayed_entries_300_seconds_or_more"] += int(
                    receive_ns - event_ns >= 300 * 1_000_000_000
                )
                log_id = unquote(entry["logName"][len(prefix):], errors="strict")
                if log_id == _DIAGNOSTIC_LOG:
                    result["diagnostic_log_entries"] += 1
                elif log_id == _INTERRUPTION_LOG:
                    result["interruption_report_entries"] += 1
                elif category == "unknown":
                    result["other_unrecognized_log_id_entries"] += 1

                result["target_instance_entries"] += int(_resource_target(entry, project, instance))
                payload = entry.get("jsonPayload")
                if log_id == _DIAGNOSTIC_LOG:
                    result["unclassified_or_malformed_entries"] += int(
                        not _diagnostic_valid(payload)
                    )
                elif log_id == _INTERRUPTION_LOG:
                    single, status_key, valid = _interruption_fields(payload, event)
                    result["interruption_payload_entries"] += int(single)
                    if status_key is not None:
                        result[status_key] += 1
                    result["unclassified_or_malformed_entries"] += int(not valid)
            except _SampleRefused:
                _fail()
            except Exception:
                result["unclassified_or_malformed_entries"] += 1
        return result
    except Exception:
        _fail()


def _point_kind(point: dict, row: dict) -> str:
    value = point.get("value")
    row_kind = row.get("valueType")
    if row_kind is None and type(value) is dict and len(value) == 1:
        row_kind = {"int64Value": "INT64", "doubleValue": "DOUBLE",
                    "boolValue": "BOOL"}.get(next(iter(value)))
    if row_kind not in {"INT64", "DOUBLE", "BOOL"}:
        _fail()
    metric_kind = row.get("metricKind")
    if metric_kind is not None and metric_kind not in {"GAUGE", "CUMULATIVE", "DELTA"}:
        _fail()
    return row_kind


def _validate_point(point: object, row: dict, start, end, *, strict_counter: bool):
    if type(point) is not dict or set(point) != {"interval", "value"}:
        _fail()
    interval = point["interval"]
    if type(interval) is not dict:
        _fail()
    if strict_counter:
        if set(interval) != {"startTime", "endTime"}:
            _fail()
        point_start, point_end = _time(interval["startTime"]), _time(interval["endTime"])
        if not start <= point_start < point_end <= end:
            _fail()
        value = point["value"]
        if (type(value) is not dict or set(value) != {"int64Value"}
                or type(value["int64Value"]) is not str
                or _INT64.fullmatch(value["int64Value"]) is None):
            _fail()
        number = int(value["int64Value"])
        if not 0 <= number < 2**63:
            _fail()
        return number, int((point_start - start).total_seconds() // 60)
    try:
        _check_point(point, _point_kind(point, row), start, end)
    except Exception:
        _fail()
    return None


def _labels(labels: object, name: str, flow: bool):
    if type(labels) is not dict or len(labels) > _MAX_LABELS:
        _fail()
    unknown = False
    other_bad = False
    location_bad = 0
    protocol_present = "protocol" in labels
    protocol = labels.get("protocol")
    for key, value in labels.items():
        if (type(key) is not str or len(key) > 128 or not key.isascii()
                or not _text(value)):
            _fail()
        if key not in _LABEL_VALUES:
            unknown = True
            continue
        if key == "protocol":
            continue
        try:
            approved = _approved_label_value(key, value, name)
        except Exception:
            _fail()
        if not approved:
            if key in _LOCATION_LABELS:
                location_bad += 1
            else:
                other_bad = True
    protocol_kind = ({"TCP": 1, "ICMPV6": 2, "UDP": 3, "other": 4}.get(protocol, 5)
                     if protocol_present else 0)
    if flow and protocol_kind == 0:
        unknown = True
    elif flow and protocol_kind == 5:
        other_bad = True
    return unknown, other_bad, location_bad, protocol_kind


def _new_result(series: int):
    result = {
        "series": series, "unknown_type_series": 0, "unknown_label_series": 0,
        "other_unapproved_label_series": 0, "unapproved_location_label_values": 0,
        "unapproved_location_series": 0, "protocol_icmpv6_series": 0,
        "protocol_udp_series": 0, "protocol_other_series": 0,
        "protocol_unknown_series": 0,
    }
    for kind in _FLOW_KINDS.values():
        result["offending_" + kind + "_series"] = 0
        result["offending_" + kind + "_positive_points"] = 0
        result["offending_" + kind + "_positive_points_by_minute"] = [0] * 60
    return result


def _record_flow_point(result: dict, kind: str, minute: int, *, offending: bool) -> None:
    if offending:
        prefix = "offending_" + kind
        result[prefix + "_positive_points"] += 1
        result[prefix + "_positive_points_by_minute"][minute] += 1


def metric_details(pages, *, project, instance, zone, name, start, end):
    """Count fixed label classes and flow deltas for one bounded VM interval."""
    try:
        if (type(project) is not str or _PROJECT_ID.fullmatch(project) is None
                or type(instance) is not str or _INSTANCE_ID.fullmatch(instance) is None
                or type(zone) is not str or _ZONE.fullmatch(zone) is None
                or type(name) is not str or _NAME.fullmatch(name) is None
                or type(start) is not str or _UTC.fullmatch(start) is None
                or type(end) is not str or _UTC.fullmatch(end) is None):
            _fail()
        start_ns, end_ns = _timestamp(start), _timestamp(end)
        if not start_ns < end_ns or end_ns - start_ns > _MAX_WINDOW_NS:
            _fail()
        start_time, end_time = _time(start), _time(end)
        rows = _metric_rows(pages)
        result = _new_result(len(rows))
        expected_resource = {"type": "gce_instance", "labels": {
            "project_id": project, "instance_id": instance, "zone": zone,
        }}
        point_total = 0
        for page in pages.values():
            if (type(page) is not dict or not set(page) <= {"timeSeries", "unit"}
                    or ("unit" in page and not _text(page["unit"]))):
                _fail()
        for row in rows:
            if (type(row) is not dict or not {"metric", "resource", "points"} <= set(row)
                    or not set(row) <= {"metric", "resource", "points", "metricKind", "valueType", "unit"}
                    or row["resource"] != expected_resource):
                _fail()
            metric = row["metric"]
            if type(metric) is not dict or "type" not in metric or not set(metric) <= {"type", "labels"}:
                _fail()
            metric_type = metric["type"]
            if type(metric_type) is not str or _METRIC_TYPE.fullmatch(metric_type) is None:
                _fail()
            flow_kind = _FLOW_KINDS.get(metric_type)
            if metric_type not in _ALLOWED:
                result["unknown_type_series"] += 1
            unknown, other_bad, location_bad, protocol_kind = _labels(
                metric.get("labels", {}), name, flow_kind is not None
            )
            result["unknown_label_series"] += int(unknown)
            result["other_unapproved_label_series"] += int(other_bad)
            result["unapproved_location_label_values"] += location_bad
            result["unapproved_location_series"] += int(location_bad > 0)
            if flow_kind is not None:
                protocol_key = {2: "protocol_icmpv6_series", 3: "protocol_udp_series",
                                4: "protocol_other_series", 0: "protocol_unknown_series",
                                5: "protocol_unknown_series"}.get(protocol_kind)
                if protocol_key is not None:
                    result[protocol_key] += 1
            points = row["points"]
            if type(points) is not list or not points:
                _fail()
            point_total += len(points)
            if point_total > _MAX_POINTS:
                _fail()
            if flow_kind is not None:
                expected_unit = _FLOW_UNITS[flow_kind]
                if ((row.get("metricKind") not in (None, "DELTA"))
                        or (row.get("valueType") not in (None, "INT64"))
                        or (row.get("unit") not in (None, expected_unit))):
                    _fail()
                offending = protocol_kind != 1 or unknown or other_bad or location_bad > 0
                if offending:
                    result["offending_" + flow_kind + "_series"] += 1
                for point in points:
                    number, minute = _validate_point(point, row, start_time, end_time,
                                                     strict_counter=True)
                    if number > 0:
                        _record_flow_point(result, flow_kind, minute, offending=offending)
            else:
                for point in points:
                    _validate_point(point, row, start_time, end_time, strict_counter=False)
        return result
    except Exception:
        _fail()


__all__ = ["log_details", "metric_details"]
