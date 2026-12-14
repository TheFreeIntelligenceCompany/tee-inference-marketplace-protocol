"""Synthetic, count-only checks for one H100 observation scope."""

import copy
import hashlib

import pytest

from private_boot_logs import IMAGE_VERIFICATION_SIGNAL, KERNEL_BOOT_SIGNAL
from private_log_scan import MarkerDetected
from private_monitoring import _ALLOWED, _COUNTERS, _FLOW
from private_h100_scope import review_h100_scope


PROJECT = "synthetic-project"
INSTANCE = "1234567890123456"
ZONE = "us-central1-a"
NAME = "synthetic-worker"
RUNTIME = "sha256:" + "f" * 64
START = "2026-12-13T14:05:00Z"
END = "2026-12-13T14:30:00Z"
CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
BOOT_MARKERS = {
    "P05": "0123456789abcdef0123456789abcdef",
    "P06": "1123456789abcdef0123456789abcdef",
    "P07": "2123456789abcdef0123456789abcdef",
}
EXTRA_TYPES = {
    "compute.googleapis.com/instance/cpu/scheduler_wait_time",
    "compute.googleapis.com/instance/memory/balloon/ram_size",
    "compute.googleapis.com/instance/memory/balloon/ram_used",
    "compute.googleapis.com/instance/memory/balloon/swap_in_bytes_count",
    "compute.googleapis.com/instance/memory/balloon/swap_out_bytes_count",
}


def _sha(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _proof(ref):
    return {
        "proof": "accepted",
        "controls": list(CONTROLS),
        "ref": ref * 64,
        "probe_close_roundtrip_ms": 21,
        "boot_fingerprints": {key: _sha(value) for key, value in BOOT_MARKERS.items()},
    }


FIRST = _proof("a")
SECOND = _proof("b")


def _entry(log_id, *, payload=None, timestamp="2026-12-13T14:10:00Z",
           receive="2026-12-13T14:10:00Z", severity="INFO", labels=None,
           extra=None, resource=None):
    encoded_log = log_id.replace("/", "%2F")
    row = {
        "logName": f"projects/{PROJECT}/logs/{encoded_log}",
        "resource": resource or {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
        }},
        "timestamp": timestamp,
        "receiveTimestamp": receive,
    }
    if severity is not None:
        row["severity"] = severity
    if labels is not None:
        row["labels"] = labels
    if payload is not None:
        row["jsonPayload"] = payload
    if extra:
        row.update(extra)
    return row


def _serial():
    return {
        "logName": (f"projects/{PROJECT}/logs/"
                    "serialconsole.googleapis.com%2Fserial_port_1_output"),
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
        }},
        "timestamp": "2026-12-13T14:10:00Z",
        "receiveTimestamp": "2026-12-13T14:10:00Z",
        "severity": "INFO",
        "insertId": "serial-1",
        "textPayload": f"{IMAGE_VERIFICATION_SIGNAL}; {KERNEL_BOOT_SIGNAL}; {RUNTIME}",
    }


def _diagnostic(**changes):
    payload = {"logging.googleapis.com/diagnostic": {
        "instrumentation_source": [{"name": "go", "version": "v1.24.3"}],
        "runtime": "1.24.3",
    }}
    row = _entry("diagnostic-log", payload=payload,
                 timestamp="2026-12-13T14:12:00Z", receive="2026-12-13T14:45:00Z",
                 severity="DEBUG", labels={})
    for key, value in changes.items():
        if key == "payload":
            row["jsonPayload"] = value
        else:
            row[key] = value
    return row


def _metric_unit(metric):
    if metric in _COUNTERS:
        return _COUNTERS[metric]
    if metric in _FLOW:
        return "By" if "bytes" in metric else "1"
    if "bytes_count" in metric or metric.endswith("/size"):
        return "By"
    if "latency" in metric or "clock_accuracy" in metric:
        return "s"
    return "1"


def _metric_data(*, extra_series=None):
    descriptors = []
    pages = {}
    all_types = set(_ALLOWED) | EXTRA_TYPES
    resource = {"type": "gce_instance", "labels": {
        "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
    }}
    for metric in sorted(all_types):
        if metric == "compute.googleapis.com/instance/disk/performance_status":
            kind, value_type, unit = "GAUGE", "BOOL", "1"
            labels = {"device_name": "local-ssd-0", "storage_type": "local-ssd",
                      "performance_status": "Healthy"}
            value = {"boolValue": True}
        elif metric == "compute.googleapis.com/instance/cpu/utilization":
            kind, value_type, unit = "GAUGE", "DOUBLE", "10^2.%"
            labels = {"instance_name": NAME}
            value = {"doubleValue": 0.25}
        else:
            kind, value_type, unit = "DELTA", "INT64", _metric_unit(metric)
            labels = {"protocol": "TCP"} if metric in _FLOW else {}
            value = {"int64Value": "1" if metric in _FLOW else "0"}
        label_keys = sorted(labels)
        descriptors.append({
            "type": metric,
            "monitoredResourceTypes": ["gce_instance"],
            "labels": [{"key": key, "valueType": "STRING"} for key in label_keys],
            "metricKind": kind,
            "valueType": value_type,
            "unit": unit,
        })
        if metric in EXTRA_TYPES and extra_series != metric:
            pages[metric] = {"timeSeries": [], "unit": unit}
            continue
        row = {
            "metric": {"type": metric, "labels": labels},
            "resource": copy.deepcopy(resource),
            "metricKind": kind,
            "valueType": value_type,
            "unit": unit,
            "points": [{"interval": {
                "startTime": "2026-12-13T14:09:00Z",
                "endTime": "2026-12-13T14:10:00Z",
            }, "value": value}],
        }
        pages[metric] = {"timeSeries": [row], "unit": unit}
    return {
        "descriptors": descriptors,
        "pages": pages,
        "project": PROJECT,
        "zone": ZONE,
        "instance": INSTANCE,
        "name": NAME,
        "start": START,
        "end": END,
    }


def _review(entries=None, *, first=FIRST, second=SECOND, metrics=None, **overrides):
    args = {
        "entries": [_serial()] if entries is None else entries,
        "runtime": RUNTIME,
        "first": first,
        "second": second,
        **(_metric_data() if metrics is None else metrics),
    }
    args.update(overrides)
    return review_h100_scope(**args)


def test_scope_review_accepts_one_exact_diagnostic_and_only_zero_extra_types():
    result = _review([_serial(), _diagnostic()])
    assert result == {
        "scope_observed": True,
        "probe_sessions": 2,
        "log_entries": 2,
        "diagnostic_entries": 1,
        "image_events": 1,
        "kernel_events": 1,
        "runtime_matches": 2,
        "log_scanner_groups": 2,
        "metric_active_types": 38 + 5,
        "metric_observed_types": 38,
        "metric_series": 38,
        "metric_points": 38,
        "zero_series_extra_types": 5,
        "metric_scanner_groups": 2,
        "marker_matches": 0,
    }


def test_diagnostic_accepts_zero_as_a_canonical_version_component():
    diag = _diagnostic()
    diag["jsonPayload"]["logging.googleapis.com/diagnostic"]["runtime"] = "1.0.0"
    assert _review([_serial(), diag])["diagnostic_entries"] == 1


@pytest.mark.parametrize("mutation", [
    lambda row: row["jsonPayload"].update(extra="private"),
    lambda row: row["jsonPayload"]["logging.googleapis.com/diagnostic"].update(extra="private"),
    lambda row: row["jsonPayload"]["logging.googleapis.com/diagnostic"].update(
        runtime="go99999.1"),
    lambda row: row["jsonPayload"]["logging.googleapis.com/diagnostic"][
        "instrumentation_source"][0].update(version="v1.2"),
    lambda row: row.update(labels={"unexpected": "private"}),
    lambda row: row.update(severity="ERROR"),
    lambda row: row.update(textPayload="unapproved"),
    lambda row: row["resource"]["labels"].update(zone="us-east1-b"),
])
def test_diagnostic_shape_and_scope_are_exact(mutation):
    diag = _diagnostic()
    mutation(diag)
    with pytest.raises(ValueError, match="^H100 scope review failed$") as exc:
        _review([_serial(), diag])
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("runtime", [
    "go1.24.3", "1.24.3-go", "1.24", "1.2.3.4", "2.24.3",
    "01.24.3", "1.024.3", "1.24.03", "١.24.3", "runtime 1.24.3",
])
def test_diagnostic_rejects_non_release_go_runtime_forms(runtime):
    diag = _diagnostic()
    diag["jsonPayload"]["logging.googleapis.com/diagnostic"]["runtime"] = runtime
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review([_serial(), diag])


def test_at_most_one_exact_diagnostic_record_is_allowed():
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review([_serial(), _diagnostic(), _diagnostic(insertId="diag-2")])


def test_interruptions_and_other_unknown_logs_are_not_exempted():
    interruption = _entry(
        "compute.googleapis.com/interruption_report",
        payload={"instanceInterruptionReport": {"status": "COMPLETE"}},
    )
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review([_serial(), interruption])
    unknown = _entry("unknown-log", payload={"some": "shape"})
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review([_serial(), unknown])


def test_all_38_base_types_must_be_present_and_nonempty():
    metrics = _metric_data()
    metric = sorted(_ALLOWED)[0]
    metrics["pages"][metric]["timeSeries"] = []
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review(metrics=metrics)


def test_only_named_extra_metric_types_may_be_queried_and_they_must_be_empty():
    metrics = _metric_data()
    metrics["descriptors"].append({
        "type": "compute.googleapis.com/instance/memory/private_bytes",
        "monitoredResourceTypes": ["gce_instance"],
        "labels": [], "metricKind": "DELTA", "valueType": "INT64", "unit": "By",
    })
    metrics["pages"]["compute.googleapis.com/instance/memory/private_bytes"] = {
        "timeSeries": [], "unit": "By",
    }
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review(metrics=metrics)

    metrics = _metric_data(extra_series=next(iter(EXTRA_TYPES)))
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review(metrics=metrics)


def test_probe_records_must_have_matching_fingerprints_and_distinct_refs():
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review(second=_proof("a"))
    mismatched = _proof("b")
    mismatched["boot_fingerprints"]["P05"] = "c" * 64
    with pytest.raises(ValueError, match="^H100 scope review failed$"):
        _review(second=mismatched)


def test_marker_detection_propagates_only_a_generic_marker_error():
    rows = [_serial()]
    rows[0]["textPayload"] += " " + BOOT_MARKERS["P06"]
    with pytest.raises(MarkerDetected) as exc:
        _review(rows)
    assert BOOT_MARKERS["P06"] not in str(exc.value)

    metrics = _metric_data()
    cpu = "compute.googleapis.com/instance/cpu/utilization"
    metrics["pages"][cpu]["timeSeries"][0]["metric"]["labels"]["instance_name"] = (
        BOOT_MARKERS["P05"]
    )
    with pytest.raises(MarkerDetected) as exc:
        _review(metrics=metrics)
    assert BOOT_MARKERS["P05"] not in str(exc.value)


def test_outputs_contain_only_fixed_aggregate_fields():
    result = _review([_serial(), _diagnostic()])
    rendered = repr(result)
    for private in (PROJECT, INSTANCE, ZONE, NAME, RUNTIME, "go1.24.3", "v1.24.3",
                    "diagnostic-log", "serialconsole", *BOOT_MARKERS.values()):
        assert private not in rendered
