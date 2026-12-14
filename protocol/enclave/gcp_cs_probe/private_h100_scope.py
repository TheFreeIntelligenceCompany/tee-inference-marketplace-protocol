"""Count-only review of the declared synthetic H100 observation scope.

This module composes the existing strict boot-log and Monitoring reviewers.
It does not authenticate exports, contact cloud services, or make a privacy or
execution assurance claim.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from private_boot_logs import review_boot_logs
from private_boot_observation import (
    _active_descriptors,
    confirm_probes,
    marker_groups,
    review_boot_metrics,
)
from private_log_scan import MarkerDetected
from private_log_window import _log_category, _timestamp
from private_monitoring import _ALLOWED
from private_observation_details import _DIAGNOSTIC_LOG


_FAILURE = "H100 scope review failed"
_LOG_PREFIX = "projects/{project}/logs/"
_DIAGNOSTIC_FIELDS = {
    "logName", "resource", "timestamp", "receiveTimestamp", "severity",
    "insertId", "labels", "jsonPayload",
}
_DIAGNOSTIC_PAYLOAD_FIELD = "logging.googleapis.com/diagnostic"
_DIAGNOSTIC_DETAIL_FIELDS = {"instrumentation_source", "runtime"}
_DIAGNOSTIC_SOURCE_FIELDS = {"name", "version"}
_VERSION = re.compile(r"v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z", re.ASCII)
# Google Cloud Go trims the "go" prefix from RuntimeVersion and normalizes
# missing patch components. Require the stable Go 1 release form documented
# by its instrumentation and VersionGo implementations:
# https://github.com/googleapis/google-cloud-go/blob/main/logging/instrumentation.go#L29-L38
# https://github.com/googleapis/google-cloud-go/blob/main/logging/internal/common.go#L48-L78
_GO_RUNTIME = re.compile(r"1\.(?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3})\Z", re.ASCII)
_EXTRA_TYPES = frozenset({
    "compute.googleapis.com/instance/cpu/scheduler_wait_time",
    "compute.googleapis.com/instance/memory/balloon/ram_size",
    "compute.googleapis.com/instance/memory/balloon/ram_used",
    "compute.googleapis.com/instance/memory/balloon/swap_in_bytes_count",
    "compute.googleapis.com/instance/memory/balloon/swap_out_bytes_count",
})
_SEVERITIES = frozenset({"INFO", "DEBUG", "DEFAULT"})


def _fail() -> None:
    raise ValueError(_FAILURE) from None


def _diagnostic_id(entry: dict, project: str) -> tuple[str, str | None]:
    category, port = _log_category(entry.get("logName"), project)
    prefix = _LOG_PREFIX.format(project=project)
    log_name = entry["logName"]
    log_id = unquote(log_name[len(prefix):], errors="strict")
    return log_id, port


def _validate_diagnostic(entry: dict, *, project: str, zone: str,
                         instance: str, start: str, end: str) -> None:
    if type(entry) is not dict or not set(entry) <= _DIAGNOSTIC_FIELDS:
        _fail()
    required = {"logName", "resource", "timestamp", "receiveTimestamp", "jsonPayload"}
    if not required <= set(entry):
        _fail()
    log_id, port = _diagnostic_id(entry, project)
    if log_id != _DIAGNOSTIC_LOG or port is not None:
        _fail()
    event_ns = _timestamp(entry["timestamp"])
    receive_ns = _timestamp(entry["receiveTimestamp"])
    if not _timestamp(start) <= event_ns < _timestamp(end) or receive_ns < event_ns:
        _fail()

    resource = entry["resource"]
    if (type(resource) is not dict or set(resource) != {"type", "labels"}
            or resource.get("type") != "gce_instance"):
        _fail()
    labels = resource.get("labels")
    if (type(labels) is not dict or set(labels) != {"project_id", "instance_id", "zone"}
            or labels.get("project_id") != project or labels.get("instance_id") != instance
            or labels.get("zone") != zone):
        _fail()

    if "severity" in entry and (type(entry["severity"]) is not str
                                or entry["severity"] not in _SEVERITIES):
        _fail()
    if "labels" in entry and (type(entry["labels"]) is not dict or entry["labels"]):
        _fail()
    if "insertId" in entry and (type(entry["insertId"]) is not str
                                 or not 0 < len(entry["insertId"]) <= 512
                                 or not entry["insertId"].isprintable()):
        _fail()

    payload = entry["jsonPayload"]
    if type(payload) is not dict or set(payload) != {_DIAGNOSTIC_PAYLOAD_FIELD}:
        _fail()
    detail = payload[_DIAGNOSTIC_PAYLOAD_FIELD]
    if (type(detail) is not dict or set(detail) != _DIAGNOSTIC_DETAIL_FIELDS
            or type(detail.get("instrumentation_source")) is not list
            or len(detail["instrumentation_source"]) != 1):
        _fail()
    source = detail["instrumentation_source"][0]
    if (type(source) is not dict or set(source) != _DIAGNOSTIC_SOURCE_FIELDS
            or source.get("name") != "go" or type(source.get("version")) is not str
            or _VERSION.fullmatch(source["version"]) is None
            or type(detail.get("runtime")) is not str
            or _GO_RUNTIME.fullmatch(detail["runtime"]) is None):
        _fail()


def _validate_metric_coverage(descriptors, pages, checked: dict) -> tuple[int, int]:
    active = _active_descriptors(descriptors)
    if len(_ALLOWED) != 38:
        _fail()
    active_types = [item.get("type") for item in active]
    if (any(type(item) is not str for item in active_types)
            or len(set(active_types)) != len(active_types)):
        _fail()
    active_set = set(active_types)
    base_types = set(_ALLOWED)
    extra_types = active_set - base_types
    if (not base_types <= active_set or not extra_types <= _EXTRA_TYPES
            or type(pages) is not dict or set(pages) != active_set):
        _fail()

    for metric_type in base_types:
        page = pages.get(metric_type)
        if (type(page) is not dict or type(page.get("timeSeries")) is not list
                or not page["timeSeries"]):
            _fail()
    for metric_type in extra_types:
        page = pages.get(metric_type)
        if (type(page) is not dict or type(page.get("timeSeries")) is not list
                or page["timeSeries"]):
            _fail()

    expected = {
        "active_instance_types": len(active_set),
        "observed_types": len(base_types),
        "missing_type_count": len(extra_types),
        "metric_coverage_complete": not extra_types,
        "instance_id_confirmed": True,
        "vm_name_confirmed": True,
        "matches": 0,
        "scanner_groups_checked": 2,
    }
    if any(checked.get(key) != value for key, value in expected.items()):
        _fail()
    series, points = checked.get("series"), checked.get("points")
    if (type(series) is not int or series <= 0 or type(points) is not int or points <= 0):
        _fail()
    return len(active_set), len(extra_types)


def review_h100_scope(*, entries, descriptors, pages, project, zone, instance,
                      name, start, end, runtime, first, second):
    """Review predeclared synthetic boot logs and Monitoring exports locally."""
    try:
        confirm_probes(first, second)
        log_result = review_boot_logs(
            entries=entries,
            project=project,
            instance=instance,
            start=start,
            end=end,
            runtime=runtime,
            groups=marker_groups(first),
        )
        diagnostic_entries = 0
        for entry in entries:
            log_id, port = _diagnostic_id(entry, project)
            if log_id == _DIAGNOSTIC_LOG:
                if port is not None:
                    _fail()
                diagnostic_entries += 1
                _validate_diagnostic(entry, project=project, zone=zone,
                                     instance=instance, start=start, end=end)
        if (diagnostic_entries > 1
                or log_result.get("unknown_categories") != diagnostic_entries
                or log_result.get("image_verification_count") != 1
                or log_result.get("kernel_boot_count") != 1
                or type(log_result.get("runtime_liveness_matches")) is not int
                or log_result["runtime_liveness_matches"] <= 0
                or log_result.get("entries") != len(entries)
                or log_result.get("marker_checks") != [
                    {"entries": len(entries), "matches": 0},
                    {"entries": len(entries), "matches": 0},
                ]):
            _fail()

        metric_result = review_boot_metrics(
            proof=first,
            descriptors=descriptors,
            pages=pages,
            project=project,
            instance=instance,
            zone=zone,
            name=name,
            start=start,
            end=end,
        )
        active_count, empty_extra_count = _validate_metric_coverage(
            descriptors, pages, metric_result
        )
        return {
            "scope_observed": True,
            "probe_sessions": 2,
            "log_entries": len(entries),
            "diagnostic_entries": diagnostic_entries,
            "image_events": 1,
            "kernel_events": 1,
            "runtime_matches": log_result["runtime_liveness_matches"],
            "log_scanner_groups": 2,
            "metric_active_types": active_count,
            "metric_observed_types": metric_result["observed_types"],
            "metric_series": metric_result["series"],
            "metric_points": metric_result["points"],
            "zero_series_extra_types": empty_extra_count,
            "metric_scanner_groups": metric_result["scanner_groups_checked"],
            "marker_matches": 0,
        }
    except MarkerDetected:
        raise MarkerDetected(_FAILURE) from None
    except Exception:
        raise ValueError(_FAILURE) from None


__all__ = ["review_h100_scope"]
