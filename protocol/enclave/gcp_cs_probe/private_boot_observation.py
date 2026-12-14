"""Offline, counts-only review of a verified boot probe and its observations.

The caller is responsible for authenticating the probe output and collected
exports. These functions validate local data only; they make no network calls.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping

from private_log_scan import MAX_ENTRIES, MarkerDetected, summarize
from private_monitoring import review_metrics as _review_metrics
from private_serial import _unescape_contents, review_serial_ports


_FAILURE = "boot observation incomplete"
_PROOF_FIELDS = {
    "proof", "controls", "ref", "probe_close_roundtrip_ms", "boot_fingerprints",
}
_CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
_BOOT_LABELS = ("P05", "P06", "P07")
_FIXED_MARKERS = {
    "P05": "54494d505f5030355f53594e54483031",
    "P06": "54494d505f5030365f53594e54483031",
    "P07": "54494d505f5030375f53594e54483031",
}
_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_PROJECT = re.compile(r"[a-z][a-z0-9-]{2,61}[a-z0-9]\Z", re.ASCII)
_ZONE = re.compile(r"[a-z][a-z0-9-]{1,62}\Z", re.ASCII)
_VM_NAME = re.compile(r"[a-z][a-z0-9-]{0,61}[a-z0-9]\Z", re.ASCII)
_INSTANCE_ID = re.compile(r"[0-9]{12,22}\Z", re.ASCII)
_MAX_ACTIVE_TYPES = 120
_MAX_DESCRIPTORS = 10_000

_NETWORK_COUNTER_TYPES = frozenset({
    "compute.googleapis.com/firewall/dropped_bytes_count",
    "compute.googleapis.com/firewall/dropped_packets_count",
    "compute.googleapis.com/intercept/intercepted_bytes_count",
    "compute.googleapis.com/intercept/intercepted_packets_count",
    "compute.googleapis.com/mirroring/dropped_packets_count",
    "compute.googleapis.com/mirroring/mirrored_bytes_count",
    "compute.googleapis.com/mirroring/mirrored_packets_count",
    "compute.googleapis.com/network/dropped_packets/no_vm_receive_buffers_count",
    "networking.googleapis.com/vm_flow/connection_count",
    "networking.googleapis.com/vm_flow/egress_bytes_count",
    "networking.googleapis.com/vm_flow/egress_packets_count",
    "networking.googleapis.com/vm_flow/ingress_bytes_count",
    "networking.googleapis.com/vm_flow/ingress_packets_count",
})


def _invalid() -> None:
    raise ValueError(_FAILURE) from None


def _proof_fingerprints(proof: object) -> dict[str, str]:
    if type(proof) is not dict or set(proof) != _PROOF_FIELDS:
        _invalid()
    if proof["proof"] != "accepted" or proof["controls"] != _CONTROLS:
        _invalid()
    ref = proof["ref"]
    if type(ref) is not str or _SHA256.fullmatch(ref) is None or ref == "0" * 64:
        _invalid()
    elapsed = proof["probe_close_roundtrip_ms"]
    if type(elapsed) is not int or not 0 < elapsed <= 128_000:
        _invalid()
    values = proof["boot_fingerprints"]
    if type(values) is not dict or set(values) != set(_BOOT_LABELS):
        _invalid()
    fingerprints = {label: values[label] for label in _BOOT_LABELS}
    if (any(type(value) is not str or _SHA256.fullmatch(value) is None or value == "0" * 64
            for value in fingerprints.values())
            or len(set(fingerprints.values())) != len(_BOOT_LABELS)):
        _invalid()
    return fingerprints


def marker_groups(proof: object) -> tuple[list[str], list[str]]:
    """Return the two four-tag groups used to scan all six startup markers."""
    try:
        fingerprints = _proof_fingerprints(proof)
        fixed = {
            label: hashlib.sha256(_FIXED_MARKERS[label].encode("ascii")).hexdigest()
            for label in _BOOT_LABELS
        }
        first = [fingerprints[label] for label in _BOOT_LABELS] + [fixed["P05"]]
        second = [fixed["P05"], fixed["P06"], fixed["P07"], fingerprints["P05"]]
        if len(set(first)) != 4 or len(set(second)) != 4:
            _invalid()
        return first, second
    except Exception:
        _invalid()


def confirm_probes(first: object, second: object) -> dict[str, object]:
    """Confirm two independent probe sessions carried the same boot markers."""
    try:
        first_fingerprints = _proof_fingerprints(first)
        second_fingerprints = _proof_fingerprints(second)
        if first_fingerprints != second_fingerprints or first["ref"] == second["ref"]:
            _invalid()
        return {"probes": 2, "fingerprints": 3, "distinct_refs": True}
    except Exception:
        _invalid()


def _scope(*, project: object, zone: object, name: object,
           instance: object | None = None, runtime: object | None = None) -> None:
    if (type(project) is not str or _PROJECT.fullmatch(project) is None
            or type(zone) is not str or _ZONE.fullmatch(zone) is None
            or type(name) is not str or _VM_NAME.fullmatch(name) is None):
        _invalid()
    if instance is not None and (type(instance) is not str or _INSTANCE_ID.fullmatch(instance) is None):
        _invalid()
    if runtime is not None:
        if (type(runtime) is not str or not runtime.startswith("sha256:")
                or _SHA256.fullmatch(runtime[7:]) is None or runtime[7:] == "0" * 64):
            _invalid()


def _zero_matches(result: object) -> None:
    if (type(result) is not dict or type(result.get("matches")) is not int
            or result["matches"] != 0):
        _invalid()


def _port1_bytes(responses: object) -> tuple[int, bytes]:
    if not isinstance(responses, Mapping) or 1 not in responses:
        _invalid()
    response = responses[1]
    if type(response) is not dict or type(response.get("contents")) is not str:
        _invalid()
    try:
        content = response["contents"]
        literal = content.encode("utf-8")
        byte_count = int(response["next"])
        decoded = literal if len(literal) == byte_count else _unescape_contents(content)
    except Exception:
        _invalid()
    if len(decoded) != byte_count:
        _invalid()
    return byte_count, decoded.lower()


def _runtime_in_console(runtime: str, console: bytes) -> bool:
    if runtime.encode("ascii") in console:
        return True
    digest = runtime[7:].encode("ascii")
    return any(digest[offset:offset + 32] in console for offset in range(len(digest) - 31))


def review_boot_serial(*, proof: object, responses: object, project: str,
                       zone: str, name: str, runtime: str) -> dict[str, object]:
    """Scan all serial ports with both marker groups and return counts only."""
    try:
        groups = marker_groups(proof)
        _scope(project=project, zone=zone, name=name, runtime=runtime)
        results = []
        for group in groups:
            result = review_serial_ports(
                responses=responses, project=project, zone=zone, instance=name,
                fingerprints=group,
            )
            _zero_matches(result)
            results.append(result)
        port1_bytes, console = _port1_bytes(responses)
        first = results[0]
        if (first.get("ports") != results[1].get("ports")
                or type(first.get("ports_with_output")) is not int
                or type(first.get("total_bytes")) is not int):
            _invalid()
        runtime_observed = _runtime_in_console(runtime, console)
        return {
            "ports": first["ports"],
            "ports_with_output": first["ports_with_output"],
            "total_bytes": first["total_bytes"],
            "matches": 0,
            "scanner_groups_checked": 2,
            "port1_bytes": port1_bytes,
            "runtime_observed": runtime_observed,
            "liveness_observed": port1_bytes > 0 and runtime_observed,
        }
    except MarkerDetected:
        raise MarkerDetected(_FAILURE) from None
    except Exception:
        _invalid()


def _metric_rows(pages: object) -> list[dict[str, object]]:
    if type(pages) is not dict or len(pages) > _MAX_ACTIVE_TYPES:
        _invalid()
    rows: list[dict[str, object]] = []
    for page in pages.values():
        if type(page) is not dict:
            _invalid()
        series = page.get("timeSeries", [])
        if type(series) is not list or len(rows) + len(series) >= MAX_ENTRIES:
            _invalid()
        rows.extend(series)
    return rows


def _active_descriptors(descriptors: object) -> list[dict[str, object]]:
    if type(descriptors) is not list or len(descriptors) > _MAX_DESCRIPTORS:
        _invalid()
    for item in descriptors:
        if (type(item) is not dict or type(item.get("type")) is not str
                or type(item.get("monitoredResourceTypes", [])) is not list
                or any(type(resource_type) is not str
                       for resource_type in item.get("monitoredResourceTypes", []))):
            _invalid()
    active = [item for item in descriptors
              if "gce_instance" in item.get("monitoredResourceTypes", [])]
    if len(active) > _MAX_ACTIVE_TYPES:
        _invalid()
    return active


def _missing_type_count(active: list[dict[str, object]], pages: dict) -> int:
    missing = 0
    for descriptor in active:
        metric_type = descriptor.get("type")
        page = pages.get(metric_type) if type(metric_type) is str else None
        if type(page) is not dict or not page.get("timeSeries"):
            missing += 1
    return missing


def _network_counter_summary(rows: list[dict[str, object]]) -> dict[str, dict[str, int]]:
    result = {metric_type: {"samples": 0, "nonzero": 0}
              for metric_type in sorted(_NETWORK_COUNTER_TYPES)}
    for row in rows:
        metric_type = row.get("metric", {}).get("type")
        if metric_type not in _NETWORK_COUNTER_TYPES:
            continue
        for point in row.get("points", []):
            value = point.get("value", {})
            if "int64Value" in value:
                numeric = int(value["int64Value"])
            elif "doubleValue" in value:
                numeric = float(value["doubleValue"])
            else:
                _invalid()
            if not math.isfinite(numeric):
                _invalid()
            result[metric_type]["samples"] += 1
            result[metric_type]["nonzero"] += int(numeric != 0)
    return result


class ScannedMetricsRefused(ValueError):
    """Both marker groups passed on nonempty rows, but strict appraisal failed."""


def review_boot_metrics(*, proof: object, descriptors: object, pages: object,
                        project: str, instance: str, zone: str, name: str,
                        start: str, end: str) -> dict[str, object]:
    """Scan metric rows twice, then validate their schema and return counts."""
    scanned = False
    try:
        groups = marker_groups(proof)
        _scope(project=project, zone=zone, name=name, instance=instance)
        rows = _metric_rows(pages)
        # Detect all six marker values before strict schema validation can
        # reject a planted marker because it changed a field's expected value.
        if rows:
            for group in groups:
                _zero_matches(summarize(rows, group))
            scanned = True

        active = _active_descriptors(descriptors)
        missing = _missing_type_count(active, pages)
        if not rows:
            return {
                "active_instance_types": len(active),
                "observed_types": 0,
                "missing_type_count": missing,
                "metric_coverage_complete": False,
                "instance_id_confirmed": False,
                "vm_name_confirmed": False,
                "series": 0,
                "points": 0,
                "matches": 0,
                "scanner_groups_checked": 0,
                "network_counters": _network_counter_summary(rows),
                "status": "incomplete",
            }

        # Supply explicit empty pages only to the strict schema checker for
        # missing active types. The result still records those types as absent.
        validation_pages = dict(pages)
        for descriptor in active:
            metric_type = descriptor.get("type")
            if type(metric_type) is str and metric_type not in validation_pages:
                empty_page = {"timeSeries": []}
                if "unit" in descriptor:
                    empty_page["unit"] = descriptor["unit"]
                validation_pages[metric_type] = empty_page

        checked = _review_metrics(
            descriptors=descriptors, pages=validation_pages,
            project=project, instance=instance, zone=zone, name=name,
            start=start, end=end, fingerprints=groups[0],
        )
        _zero_matches(checked)
        observed = checked["observed_types"]
        active_count = checked["active_instance_types"]
        if type(observed) is not int or type(active_count) is not int:
            _invalid()
        resources_match = all(
            row.get("resource", {}).get("type") == "gce_instance"
            and row["resource"].get("labels", {}).get("project_id") == project
            and row["resource"]["labels"].get("instance_id") == instance
            and row["resource"]["labels"].get("zone") == zone
            for row in rows
        )
        name_match = any(
            row.get("metric", {}).get("labels", {}).get("instance_name") == name
            for row in rows
        )
        coverage_complete = missing == 0 and observed == active_count
        return {
            "active_instance_types": active_count,
            "observed_types": observed,
            "missing_type_count": missing,
            "metric_coverage_complete": coverage_complete,
            "instance_id_confirmed": resources_match,
            "vm_name_confirmed": name_match,
            "series": checked["series"],
            "points": checked["points"],
            "matches": 0,
            "scanner_groups_checked": 2,
            "network_counters": _network_counter_summary(rows),
            "status": "complete" if coverage_complete and resources_match and name_match else "incomplete",
        }
    except MarkerDetected:
        raise MarkerDetected(_FAILURE) from None
    except Exception:
        if scanned:
            raise ScannedMetricsRefused(_FAILURE) from None
        _invalid()


__all__ = ["marker_groups", "confirm_probes", "review_boot_serial", "review_boot_metrics"]
