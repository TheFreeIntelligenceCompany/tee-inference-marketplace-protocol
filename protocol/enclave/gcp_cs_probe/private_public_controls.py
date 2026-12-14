"""Supplementary, counts-only checks for public boot-observation markers."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

import private_log_scan as _log_scan
from private_boot_exports import (
    _COMPUTE_HOST, _MAX_MONITORING_BYTES, _MAX_SERIAL_BYTES,
    _MAX_SERIES_POINTS, _MAX_SERIES_ROWS,
)
from private_boot_observation import _metric_rows, _port1_bytes, _scope
from private_log_window import (
    MAX_ENTRIES as _MAX_LOG_ENTRIES,
    MAX_ENTRY_BYTES as _MAX_LOG_ENTRY_BYTES,
    MAX_EXPORT_BYTES as _MAX_LOG_EXPORT_BYTES,
    MAX_SCAN_BATCH_BYTES as _MAX_SCAN_BATCH_BYTES,
    SCAN_BATCH as _SCAN_BATCH,
    _encoded_entry_size, _log_category, _timestamp,
)


_FAILURE = "public control observation incomplete"
_LOWER_HEX_32 = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_INSTANCE_ID = re.compile(r"[0-9]{12,22}\Z", re.ASCII)
_NEXT = re.compile(r"(?:0|[1-9][0-9]{0,18})\Z", re.ASCII)


def _invalid() -> None:
    raise ValueError(_FAILURE) from None


def _json_size(value: object) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                              allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _invalid()


def _log_rows(entries: object, *, project: str, zone: str, name: str,
              instance: str) -> list[dict[str, object]]:
    if type(entries) is not list or len(entries) > _MAX_LOG_ENTRIES:
        _invalid()
    selected = []
    seen_insert_keys = set()
    total_bytes = 0
    for entry in entries:
        if type(entry) is not dict or not entry:
            _invalid()
        size = _encoded_entry_size(entry)
        if size > _MAX_LOG_ENTRY_BYTES:
            _invalid()
        total_bytes += size
        if total_bytes > _MAX_LOG_EXPORT_BYTES:
            _invalid()
        _log_category(entry.get("logName"), project)
        timestamp_ns = _timestamp(entry.get("timestamp"))
        insert_id = entry.get("insertId")
        if insert_id is not None:
            if type(insert_id) is not str or not insert_id:
                _invalid()
            # Cloud Logging defines duplicates by project, timestamp and insertId;
            # logName is not part of the key. Normalize timestamps before comparing.
            # https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry
            insert_key = (timestamp_ns, insert_id)
            if insert_key in seen_insert_keys:
                _invalid()
            seen_insert_keys.add(insert_key)
        resource = entry.get("resource")
        if resource is None:
            continue
        if type(resource) is not dict:
            _invalid()
        if resource.get("type") != "gce_instance":
            continue
        labels = resource.get("labels")
        if type(labels) is not dict:
            _invalid()
        project_id = labels.get("project_id")
        resource_zone = labels.get("zone")
        resource_instance = labels.get("instance_id")
        if (type(project_id) is not str or type(resource_zone) is not str
                or type(resource_instance) is not str
                or _INSTANCE_ID.fullmatch(resource_instance) is None
                or project_id != project or resource_zone != zone
                or resource_instance != instance):
            _invalid()
        if "instance_name" in labels and labels["instance_name"] != name:
            _invalid()
        selected.append(entry)
    return selected


def _scan_marker_rows(rows: list[dict[str, object]], marker: str) -> int:
    tag = hashlib.sha256(marker.encode("ascii")).hexdigest()
    hits = 0
    batch: list[dict[str, object]] = []
    batch_bytes = 0
    budget = _log_scan._Budget()
    for row in rows:
        size = _encoded_entry_size(row)
        if batch and (len(batch) >= _SCAN_BATCH
                      or batch_bytes + size > _MAX_SCAN_BATCH_BYTES):
            hits += sum(_log_scan._matches(item, {tag}, budget) for item in batch)
            batch = []
            batch_bytes = 0
            budget = _log_scan._Budget()
        batch.append(row)
        batch_bytes += size
    if batch:
        hits += sum(_log_scan._matches(item, {tag}, budget) for item in batch)
    return hits


def _validate_responses(responses: object, *, project: str, zone: str,
                        name: str) -> None:
    if (not isinstance(responses, Mapping) or len(responses) != 4
            or any(type(port) is not int for port in responses)
            or set(responses) != {1, 2, 3, 4}):
        _invalid()
    total_bytes = 0
    base = f"/compute/v1/projects/{project}/zones/{zone}/instances/{name}/serialPort"
    for port in range(1, 5):
        row = responses[port]
        if (type(row) is not dict
                or set(row) != {"kind", "contents", "start", "next", "selfLink"}
                or row.get("kind") != "compute#serialPortOutput"
                or row.get("start") != "0"
                or type(row.get("contents")) is not str
                or type(row.get("next")) is not str
                or _NEXT.fullmatch(row["next"]) is None
                or int(row["next"]) > _MAX_SERIAL_BYTES
                or type(row.get("selfLink")) is not str):
            _invalid()
        content = row["contents"]
        if len(content) > _MAX_SERIAL_BYTES:
            _invalid()
        try:
            content_bytes = content.encode("utf-8")
            parsed = urlsplit(row["selfLink"])
            host = parsed.hostname
            port_number = parsed.port
        except Exception:
            _invalid()
        if len(content_bytes) > _MAX_SERIAL_BYTES:
            _invalid()
        total_bytes += len(content_bytes)
        allowed_queries = {"", f"port={port}", f"port={port}&start=0",
                           f"start=0&port={port}"}
        if (parsed.scheme != "https" or host not in (_COMPUTE_HOST, "www.googleapis.com")
                or parsed.username or parsed.password or port_number or parsed.fragment
                or parsed.path not in (base, base + "Output")
                or parsed.query not in allowed_queries):
            _invalid()
    if total_bytes > 4 * _MAX_SERIAL_BYTES:
        _invalid()


def _control_context(*, project: str, zone: str, name: str, instance: str,
                     runtime: str) -> tuple[str, str]:
    _scope(project=project, zone=zone, name=name, instance=instance, runtime=runtime)
    suffix = name.rsplit("-", 1)[-1]
    runtime_prefix = runtime[7:39]
    if (_LOWER_HEX_32.fullmatch(suffix) is None or suffix == "0" * 32
            or runtime_prefix == "0" * 32 or int(instance) == 0):
        _invalid()
    return suffix, runtime_prefix


def _check_log_channel(entries: object, *, project: str, zone: str, name: str,
                       instance: str, suffix: str) -> dict[str, object]:
    scoped_logs = _log_rows(entries, project=project, zone=zone,
                            name=name, instance=instance)
    return {
        "log_rows": len(scoped_logs),
        "log_suffix_hits": _scan_marker_rows(scoped_logs, suffix),
    }


def _check_metric_channel(pages: object, *, project: str, zone: str,
                          instance: str, suffix: str) -> dict[str, object]:
    if type(pages) is not dict or _json_size(pages) > _MAX_MONITORING_BYTES:
        _invalid()
    metric_rows = _metric_rows(pages)
    metric_points = 0
    metric_rows_with_points = 0
    seen_series = set()
    seen_points = set()
    metric_scan_rows = []
    for metric_type, page in pages.items():
        if type(metric_type) is not str or type(page) is not dict:
            _invalid()
        series = page.get("timeSeries", [])
        if type(series) is not list:
            _invalid()
        for row in series:
            if type(row) is not dict:
                _invalid()
            metric = row.get("metric")
            resource = row.get("resource")
            points = row.get("points")
            if (type(metric) is not dict or metric.get("type") != metric_type
                    or type(resource) is not dict
                    or resource.get("type") != "gce_instance"
                    or type(resource.get("labels")) is not dict
                    or type(points) is not list):
                _invalid()
            metric_labels = metric.get("labels", {})
            if type(metric_labels) is not dict:
                _invalid()
            labels = resource["labels"]
            if (labels.get("project_id") != project or labels.get("zone") != zone
                    or labels.get("instance_id") != instance):
                _invalid()
            if len(points) > _MAX_SERIES_POINTS - metric_points:
                _invalid()
            identity = dict(row)
            identity.pop("points")
            series_key = json.dumps(identity, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False)
            if series_key in seen_series:
                _invalid()
            seen_series.add(series_key)
            for point in points:
                if type(point) is not dict:
                    _invalid()
                point_key = (series_key, json.dumps(
                    point, sort_keys=True, separators=(",", ":"), allow_nan=False))
                if point_key in seen_points:
                    _invalid()
                seen_points.add(point_key)
            metric_points += len(points)
            if points:
                metric_rows_with_points += 1
                metric_scan_rows.append(row)
    if len(metric_rows) > _MAX_SERIES_ROWS:
        _invalid()
    return {
        "metric_rows": len(metric_rows),
        "metric_rows_with_points": metric_rows_with_points,
        "metric_suffix_hits": _scan_marker_rows(metric_scan_rows, suffix),
        "metric_points": metric_points,
    }


def _check_serial_channel(responses: object, *, project: str, zone: str,
                          name: str, runtime_prefix: str) -> dict[str, object]:
    _validate_responses(responses, project=project, zone=zone, name=name)
    port1_bytes, console = _port1_bytes(responses)
    if port1_bytes > _MAX_SERIAL_BYTES:
        _invalid()
    runtime_observed = bool(_log_scan._matches(
        {"port1": console.decode("latin-1")},
        {hashlib.sha256(runtime_prefix.encode("ascii")).hexdigest()},
        _log_scan._Budget(),
    ))
    return {"port1_bytes": port1_bytes, "runtime_prefix_observed": runtime_observed}


def check_controls(*, project: str, zone: str, name: str, instance: str,
                   runtime: str, entries: object, pages: object,
                   responses: object) -> dict[str, object]:
    """Check public instance-name and runtime markers in scoped collected data.

    This is supplementary to the strict log and metric reviewers. It reports
    only aggregate counts and booleans, and does not establish privacy.
    """
    try:
        suffix, runtime_prefix = _control_context(
            project=project, zone=zone, name=name, instance=instance, runtime=runtime,
        )
        logs = _check_log_channel(entries, project=project, zone=zone, name=name,
                                  instance=instance, suffix=suffix)
        metrics = _check_metric_channel(pages, project=project, zone=zone,
                                        instance=instance, suffix=suffix)
        serial = _check_serial_channel(responses, project=project, zone=zone,
                                       name=name, runtime_prefix=runtime_prefix)
        complete = bool(logs["log_suffix_hits"] and metrics["metric_suffix_hits"]
                        and serial["runtime_prefix_observed"])
        return {**logs, **metrics, **serial, "complete": complete}
    except Exception:
        _invalid()


def _channel_result(check, observed_key: str) -> dict[str, object]:
    try:
        fields = check()
        return {"observed": bool(fields[observed_key]), "refused": False, **fields}
    except Exception:
        return {"observed": False, "refused": True}


def check_control_channels(*, project: str, zone: str, name: str, instance: str,
                           runtime: str, entries: object, pages: object,
                           responses: object | None) -> dict[str, dict[str, object]]:
    """Independently report count-only marker checks for each public channel.

    Malformed channel data is marked as refused while valid data with no marker
    reports ``observed=False`` and ``refused=False``. Missing serial data is a
    refusal. This diagnostic supplements, and does not replace, check_controls.
    """
    try:
        suffix, runtime_prefix = _control_context(
            project=project, zone=zone, name=name, instance=instance, runtime=runtime,
        )
    except Exception:
        refused = {"observed": False, "refused": True}
        return {"logs": dict(refused), "metrics": dict(refused), "serial": dict(refused)}

    logs = _channel_result(
        lambda: _check_log_channel(entries, project=project, zone=zone, name=name,
                                   instance=instance, suffix=suffix),
        "log_suffix_hits",
    )
    metrics = _channel_result(
        lambda: _check_metric_channel(pages, project=project, zone=zone,
                                      instance=instance, suffix=suffix),
        "metric_suffix_hits",
    )
    if responses is None:
        serial = {"observed": False, "refused": True,
                  "port1_bytes": 0, "runtime_prefix_observed": False}
    else:
        serial = _channel_result(
            lambda: _check_serial_channel(responses, project=project, zone=zone,
                                          name=name, runtime_prefix=runtime_prefix),
            "runtime_prefix_observed",
        )
    return {"logs": logs, "metrics": metrics, "serial": serial}


__all__ = ["check_controls", "check_control_channels"]
