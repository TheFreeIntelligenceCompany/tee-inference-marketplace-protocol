"""Review a bounded Google Monitoring export without printing telemetry.

An operator supplies the active descriptors and one complete, unaggregated
FULL response for every active gce_instance metric. The caller is responsible
for authenticating the responses. A schema check cannot verify the origin of
a string label, coverage of other resource types or time-series side channels.
"""
from datetime import datetime
import math
import re

from private_log_scan import summarize

_COMPUTE = {
    "instance/clock_accuracy/ptp_kvm/nanosecond_accuracy",
    "instance/cpu/guest_visible_vcpus",
    "instance/cpu/reserved_cores",
    "instance/cpu/usage_time",
    "instance/cpu/utilization",
    "instance/disk/average_io_latency",
    "instance/disk/average_io_queue_depth",
    "instance/disk/max_read_bytes_count",
    "instance/disk/max_read_ops_count",
    "instance/disk/max_write_bytes_count",
    "instance/disk/max_write_ops_count",
    "instance/disk/performance_status",
    "instance/disk/provisioning/size",
    "instance/disk/read_bytes_count",
    "instance/disk/read_ops_count",
    "instance/disk/write_bytes_count",
    "instance/disk/write_ops_count",
    "instance/integrity/early_boot_validation_status",
    "instance/integrity/late_boot_validation_status",
    "instance/network/received_bytes_count",
    "instance/network/received_packets_count",
    "instance/network/sent_bytes_count",
    "instance/network/sent_packets_count",
    "instance/uptime",
    "instance/uptime_total",
    "firewall/dropped_bytes_count",
    "firewall/dropped_packets_count",
    "network/dropped_packets/no_vm_receive_buffers_count",
    "mirroring/dropped_packets_count",
    "mirroring/mirrored_bytes_count",
    "mirroring/mirrored_packets_count",
}
_FLOW = {"networking.googleapis.com/vm_flow/" + direction + "_" + unit + "_count"
         for direction in ("ingress", "egress") for unit in ("bytes", "packets")}
_PRESTART_EGRESS = {
    "networking.googleapis.com/vm_flow/egress_bytes_count": "By",
    "networking.googleapis.com/vm_flow/egress_packets_count": "1",
}
_COUNTERS = {
    "compute.googleapis.com/intercept/intercepted_bytes_count": "By",
    "compute.googleapis.com/intercept/intercepted_packets_count": "1",
    "networking.googleapis.com/vm_flow/connection_count": "1",
}
_ALLOWED = {"compute.googleapis.com/" + kind for kind in _COMPUTE} | _FLOW | set(_COUNTERS)
_LABEL_VALUES = {
    "device_name": frozenset({"local-ssd-0", "local-ssd-1"}),
    "device_type": frozenset({"ephemeral", "permanent"}),
    "instance_name": frozenset(),  # Checked against the expected VM name below.
    "storage_type": frozenset({"local-ssd", "pd-ssd"}),
    "status": frozenset({"passed", "failed", "unknown"}),
    "loadbalanced": frozenset({"false"}),
    "reason": frozenset({"invalid", "out_of_quota"}),
    "ip_protocol": frozenset({"IPv4", "IPv6", "other"}),
    "protocol": frozenset({"TCP"}),
    "local_network": frozenset({"default"}),
    "local_network_interface": frozenset({"nic0"}),
    "local_subnetwork": frozenset({"default"}),
    "network_topology_remote_label": frozenset({"UNSUPPORTED"}),
    "remote_continent": frozenset({"America", "NOT_APPLICABLE"}),
    "remote_country": frozenset({"United States", "NOT_APPLICABLE"}),
    "remote_location_type": frozenset({"EXTERNAL", "GOOGLE_INTERNAL", "UNKNOWN"}),
    "remote_network": frozenset({"REMOTE_IS_EXTERNAL"}),
    "remote_project_id": frozenset({"REMOTE_IS_EXTERNAL"}),
    "remote_region": frozenset({"REMOTE_IS_EXTERNAL"}),
    "remote_subnetwork": frozenset({"REMOTE_IS_EXTERNAL"}),
    "remote_vpn_tunnel": frozenset({"UNSUPPORTED"}),
    "remote_zone": frozenset({"REMOTE_IS_EXTERNAL"}),
    "performance_status": frozenset({"Healthy", "Degraded", "Severely Degraded"}),
}
_LABELS = set(_LABEL_VALUES) - {"performance_status"}
_CUSTOM = ("custom.googleapis.com/", "external.googleapis.com/", "workload.googleapis.com/",
           "prometheus.googleapis.com/", "agent.googleapis.com/", "logging.googleapis.com/user/")


def _require(ok, category):
    if not ok:
        raise ValueError("monitoring review failed: " + category)


def _time(value):
    _require(isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z", value), "time")
    return datetime.fromisoformat(value[:-1])


def _check_point(point, kind, start, end, *, private_start=None, nonnegative_count=False):
    _require(set(point) == {"interval", "value"}, "point fields")
    interval = point["interval"]
    _require(set(interval) in ({"endTime"}, {"startTime", "endTime"}), "interval")
    stamp = _time(interval["endTime"])
    if private_start is not None:
        _require(set(interval) == {"startTime", "endTime"}, "private interval")
        interval_start = _time(interval["startTime"])
        _require(start <= interval_start < stamp < private_start and stamp <= end, "point time")
    else:
        _require(start < stamp <= end
                 and _time(interval.get("startTime", interval["endTime"])) <= stamp,
                 "point time")
    value = point["value"]
    if kind == "BOOL":
        _require(set(value) == {"boolValue"} and type(value["boolValue"]) is bool, "bool")
    elif kind == "INT64":
        n = value.get("int64Value")
        _require(set(value) == {"int64Value"} and type(n) is str
                 and re.fullmatch("-?[0-9]{1,19}", n) and -(2**63) <= int(n) < 2**63, "int64")
        if nonnegative_count:
            _require(int(n) >= 0, "negative count")
    else:
        n = value.get("doubleValue")
        _require(set(value) == {"doubleValue"} and type(n) in (float, int)
                 and math.isfinite(n), "double")


def _approved_label_value(key, value, name, *, allow_prestart_icmpv6=False):
    if key == "instance_name":
        return value == name
    if key == "device_name":
        return value == name or value in _LABEL_VALUES[key]
    if key == "protocol" and allow_prestart_icmpv6 and value == "ICMPV6":
        return True
    return value in _LABEL_VALUES[key]


def _check_row(row, desc, expected, name, seen, start, end, private_start, *,
               allow_label_value_failure=False):
    _require(set(row) <= {"metric", "resource", "metricKind", "valueType", "points", "unit"}
             and row["resource"] == expected, "resource")
    kind = row["valueType"]
    disk_status = desc["type"] == "compute.googleapis.com/instance/disk/performance_status"
    _require(((kind == "BOOL" and row["metricKind"] == "GAUGE" and desc.get("unit") == "1")
              if disk_status else kind in ("INT64", "DOUBLE")) and kind == desc["valueType"]
             and row["metricKind"] == desc["metricKind"] in ("GAUGE", "CUMULATIVE", "DELTA")
             and row.get("unit", desc.get("unit")) == desc.get("unit"), "type or unit")
    if desc["type"] in _COUNTERS:
        _require(kind == "INT64" and row["metricKind"] == "DELTA"
                 and desc.get("unit") == _COUNTERS[desc["type"]], "network counters")
    metric = row["metric"]
    _require(set(metric) <= {"type", "labels"} and metric["type"] == desc["type"]
             and metric["type"] in _ALLOWED, "metric")
    labels = metric.get("labels", {})
    keys = {item["key"] for item in desc.get("labels", [])}
    _require(isinstance(labels, dict) and set(labels) == keys, "label keys")
    if disk_status:
        _require(keys == {"device_name", "storage_type", "performance_status"}, "disk status")
    else:
        _require(keys <= _LABELS, "label keys")
    prestart_icmpv6 = (
        metric["type"] in _PRESTART_EGRESS and labels.get("protocol") == "ICMPV6"
    )
    if prestart_icmpv6:
        unit = _PRESTART_EGRESS[metric["type"]]
        _require(private_start is not None and desc.get("metricKind") == "DELTA"
                 and desc.get("valueType") == "INT64" and desc.get("unit") == unit
                 and row["metricKind"] == "DELTA" and kind == "INT64"
                 and row.get("unit", desc.get("unit")) == unit, "prestart egress type")
    _require(all(isinstance(value, str) and len(value) <= 512 and value.isprintable()
                 for value in labels.values()), "label values")
    labels_approved = all(
        _approved_label_value(key, value, name, allow_prestart_icmpv6=prestart_icmpv6)
        for key, value in labels.items()
    )
    if disk_status:
        labels_approved = (labels_approved and
                           labels["performance_status"] in _LABEL_VALUES["performance_status"])
    _require(labels_approved or allow_label_value_failure, "label values")
    diagnostic_counter = (
        allow_label_value_failure and not labels_approved
        and (metric["type"] in _PRESTART_EGRESS
             or metric["type"] == "networking.googleapis.com/vm_flow/connection_count")
    )
    if diagnostic_counter:
        expected_unit = _PRESTART_EGRESS.get(
            metric["type"], _COUNTERS["networking.googleapis.com/vm_flow/connection_count"])
        _require(desc.get("metricKind") == "DELTA" and desc.get("valueType") == "INT64"
                 and desc.get("unit") == expected_unit and row["metricKind"] == "DELTA"
                 and kind == "INT64" and row.get("unit", desc.get("unit")) == expected_unit,
                 "diagnostic counter type")
    key = (metric["type"], tuple(sorted(labels.items())))
    _require(key not in seen, "duplicate series")
    seen.add(key)
    _require(isinstance(row["points"], list) and row["points"], "empty series")
    for point in row["points"]:
        _check_point(point, kind, start, end,
                     private_start=private_start if prestart_icmpv6 else None,
                     nonnegative_count=prestart_icmpv6 or diagnostic_counter)
        if diagnostic_counter:
            interval = point["interval"]
            _require(set(interval) == {"startTime", "endTime"}, "diagnostic counter interval")
            point_start, point_end = _time(interval["startTime"]), _time(interval["endTime"])
            _require(start <= point_start < point_end <= end, "diagnostic counter time")
    return labels_approved


def _review_metrics(*, descriptors, pages, project, instance, zone, name, start, end, fingerprints,
                    private_start=None, private_end=None, diagnostic=False):
    try:
        start, end = _time(start), _time(end)
        _require(start < end and all((project, instance, zone, name)), "scope")
        if private_start is not None:
            _require(isinstance(private_start, str) and re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", private_start),
                "whole-second private start")
            private_start = _time(private_start)
            _require(start < private_start < end, "private start")
        if diagnostic:
            _require(isinstance(private_end, str) and re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", private_end),
                "whole-second private end")
            private_end = _time(private_end)
            _require(private_start < private_end < end, "private window")
        expected = {"type": "gce_instance", "labels": {
            "project_id": project, "instance_id": instance, "zone": zone}}
        _require(not any(d["type"].startswith(_CUSTOM) for d in descriptors), "custom metrics")
        active = [d for d in descriptors if "gce_instance" in d.get("monitoredResourceTypes", ())]
        _require(0 < len(active) == len(pages) and {d["type"] for d in active} == set(pages),
                 "descriptor coverage")
        seen, entries, observed = set(), [], 0
        rejected = []
        for descriptor in active:
            page = pages[descriptor["type"]]
            _require(set(page) <= {"timeSeries", "unit"}, "partial page")
            if "unit" in page:
                _require(page["unit"] == descriptor.get("unit"), "page unit")
            rows = page.get("timeSeries", [])
            _require(isinstance(rows, list), "series list")
            observed += bool(rows)
            for row in rows:
                labels_approved = _check_row(
                    row, descriptor, expected, name, seen, start, end, private_start,
                    allow_label_value_failure=diagnostic)
                entries.append(row)
                if not labels_approved:
                    rejected.append(row)
        result = summarize(entries, fingerprints)
        if diagnostic:
            counts = {"points_before_private_start": 0,
                      "points_overlapping_private_window": 0,
                      "points_after_private_end": 0, "points_unclassifiable": 0}
            for row in rejected:
                for point in row["points"]:
                    interval = point["interval"]
                    point_end = _time(interval["endTime"])
                    if "startTime" in interval:
                        point_start = _time(interval["startTime"])
                        if point_end < private_start:
                            counts["points_before_private_start"] += 1
                        elif point_start > private_end:
                            counts["points_after_private_end"] += 1
                        else:
                            counts["points_overlapping_private_window"] += 1
                    elif point_end < private_start:
                        counts["points_before_private_start"] += 1
                    elif point_end <= private_end:
                        counts["points_overlapping_private_window"] += 1
                    else:
                        counts["points_unclassifiable"] += 1
            _require(bool(rejected), "no rejected labels")
            return {"rejected_series": len(rejected), **counts}
        return {"active_instance_types": len(active), "observed_types": observed,
                "series": result["entries"], "points": sum(len(r["points"]) for r in entries),
                "matches": result["matches"]}
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        raise ValueError("monitoring export is incomplete, unapproved or contains a marker") from None


def review_metrics(*, descriptors, pages, project, instance, zone, name, start, end, fingerprints,
                   private_start=None):
    """Return totals only; private_start bounds review of two legacy egress labels.

    This metadata exception does not permit, configure, or authorize network traffic.
    """
    return _review_metrics(descriptors=descriptors, pages=pages, project=project,
                           instance=instance, zone=zone, name=name, start=start, end=end,
                           fingerprints=fingerprints, private_start=private_start)


def diagnose_label_policy_failures(*, descriptors, pages, project, instance, zone, name,
                                   start, end, fingerprints, private_start, private_end):
    """Count otherwise-valid series refused only for label values; never admits them."""
    return _review_metrics(descriptors=descriptors, pages=pages, project=project,
                           instance=instance, zone=zone, name=name, start=start, end=end,
                           fingerprints=fingerprints, private_start=private_start,
                           private_end=private_end, diagnostic=True)
