"""Synthetic offline tests for paid-order markers in seller-visible captures."""

import base64
import copy
import gzip
import hashlib
import json

import pytest

from private_log_scan import MarkerDetected
from private_order_observation import review_order_retained, review_order_serial


PROJECT = "synthetic-project"
ZONE = "us-central1-a"
INSTANCE = "1234567890123456"
NAME = "synthetic-worker"
RUNTIME = "sha256:" + "f" * 64
START = "2026-12-13T14:05:00Z"
END = "2026-12-13T14:30:00Z"
CPU = "compute.googleapis.com/instance/cpu/utilization"
EMPTY = "compute.googleapis.com/intercept/intercepted_packets_count"
FRESH = {
    "P05": "0123456789abcdef0123456789abcdef",
    "P06": "1123456789abcdef0123456789abcdef",
    "P07": "2123456789abcdef0123456789abcdef",
}
ORDER_MARKERS = [f"{i:02x}" + "e" * 30 for i in range(1, 5)]
ORDER_FINGERPRINTS = [hashlib.sha256(value.encode("ascii")).hexdigest()
                      for value in ORDER_MARKERS]
CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]


def _proof(ref):
    return {
        "proof": "accepted", "controls": list(CONTROLS), "ref": ref * 64,
        "probe_close_roundtrip_ms": 17,
        "boot_fingerprints": {
            label: hashlib.sha256(value.encode("ascii")).hexdigest()
            for label, value in FRESH.items()
        },
    }


def _probes():
    return _proof("a"), _proof("b")


def _responses(contents=None):
    contents = contents or {}
    result = {}
    for port in range(1, 5):
        value = contents.get(port, "")
        result[port] = {
            "kind": "compute#serialPortOutput", "contents": value,
            "start": "0", "next": str(len(value.encode("utf-8"))),
            "selfLink": (
                "https://www.googleapis.com/compute/v1/projects/"
                f"{PROJECT}/zones/{ZONE}/instances/{NAME}/serialPort?port={port}&start=0"
            ),
        }
    return result


def _entry(payload="clean", *, log_id="cloudaudit.googleapis.com/activity",
           timestamp="2026-12-13T14:10:00Z", instance=INSTANCE, insert_id=None):
    row = {
        "logName": f"projects/{PROJECT}/logs/{log_id.replace('/', '%2F')}",
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": instance, "zone": ZONE,
        }},
        "timestamp": timestamp, "receiveTimestamp": timestamp,
        "textPayload": payload,
    }
    if insert_id is not None:
        row["insertId"] = insert_id
    return row


def _metrics(*, marker=None):
    resource = {"type": "gce_instance", "labels": {
        "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
    }}
    descriptors = [
        {"type": CPU, "monitoredResourceTypes": ["gce_instance"],
         "labels": [{"key": "instance_name", "valueType": "STRING"}],
         "metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "10^2.%"},
        {"type": EMPTY, "monitoredResourceTypes": ["gce_instance"],
         "labels": [], "metricKind": "DELTA", "valueType": "INT64", "unit": "1"},
    ]
    label_value = NAME if marker is None else marker
    row = {
        "metric": {"type": CPU, "labels": {"instance_name": label_value}},
        "resource": copy.deepcopy(resource), "metricKind": "GAUGE",
        "valueType": "DOUBLE", "unit": "10^2.%",
        "points": [{"interval": {"endTime": "2026-12-13T14:10:00Z"},
                    "value": {"doubleValue": 0.37}}],
    }
    return descriptors, {
        CPU: {"timeSeries": [row]},
        EMPTY: {"timeSeries": []},
    }


def _serial(responses=None, fingerprints=None):
    first, second = _probes()
    return review_order_serial(
        responses=_responses() if responses is None else responses,
        project=PROJECT, zone=ZONE, name=NAME, instance=INSTANCE,
        runtime=RUNTIME, first=first, second=second,
        fingerprints=ORDER_FINGERPRINTS[:2] if fingerprints is None else fingerprints,
    )


def _retained(entries=None, descriptors=None, pages=None, fingerprints=None):
    first, second = _probes()
    default_descriptors, default_pages = _metrics()
    return review_order_retained(
        entries=[_entry()] if entries is None else entries,
        descriptors=default_descriptors if descriptors is None else descriptors,
        pages=default_pages if pages is None else pages,
        project=PROJECT, zone=ZONE, name=NAME, instance=INSTANCE,
        start=START, end=END, runtime=RUNTIME, first=first, second=second,
        fingerprints=ORDER_FINGERPRINTS[:2] if fingerprints is None else fingerprints,
    )


def test_clean_serial_and_retained_reports_counts_only():
    serial = _serial(_responses({1: "ordinary output"}))
    assert serial["matches"] == 0 and serial["order_fingerprints_checked"] == 2
    assert serial["serial_ports"] == 4 and serial["serial_bytes"] > 0
    retained = _retained()
    assert retained["matches"] == 0 and retained["order_fingerprints_checked"] == 2
    assert retained["log_entries"] == 1 and retained["active_metric_types"] == 2
    assert retained["missing_type_count"] == 1
    assert retained["metric_rows"] == 1 and retained["metric_points"] == 1
    rendered = repr((serial, retained))
    assert all(value not in rendered for value in (NAME, INSTANCE, PROJECT, RUNTIME,
                                                    *ORDER_MARKERS, *ORDER_FINGERPRINTS))


def test_nonfirst_paid_fingerprint_match_in_serial_and_metric_rows():
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        _serial(_responses({3: ORDER_MARKERS[1]}))
    descriptors, pages = _metrics(marker=ORDER_MARKERS[1])
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        _retained(descriptors=descriptors, pages=pages)


def test_retained_scans_encoded_structured_records_and_ordered_fragments():
    marker = ORDER_MARKERS[0]
    encoded = base64.b64encode(gzip.compress(marker.encode("ascii"), mtime=0)).decode("ascii")
    entries = [_entry({"nested": encoded})]
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        _retained(entries=entries)

    rows = [
        _entry(marker[:13], log_id="serialconsole.googleapis.com/serial_port_1_output",
               timestamp="2026-12-13T14:10:00Z", insert_id="a"),
        _entry(marker[13:], log_id="serialconsole.googleapis.com/serial_port_1_output",
               timestamp="2026-12-13T14:10:01Z", insert_id="b"),
    ]
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        _retained(entries=rows)


@pytest.mark.parametrize("case", ["missing-log", "missing-port", "missing-page", "empty-data"])
def test_missing_or_truncated_inputs_fail_generically(case):
    if case == "missing-log":
        with pytest.raises(ValueError, match="^order observation incomplete$"):
            _retained(entries=[])
    elif case == "missing-port":
        responses = _responses()
        responses.pop(4)
        with pytest.raises(ValueError, match="^order observation incomplete$"):
            _serial(responses)
    elif case == "missing-page":
        descriptors, pages = _metrics()
        pages.pop(EMPTY)
        with pytest.raises(ValueError, match="^order observation incomplete$"):
            _retained(descriptors=descriptors, pages=pages)
    else:
        responses = _responses()
        for response in responses.values():
            response["contents"] = ""
            response["next"] = "0"
        with pytest.raises(ValueError, match="^order observation incomplete$"):
            _serial(responses)


@pytest.mark.parametrize("change", [
    {"project": "bad"}, {"zone": "!"}, {"name": "bad/name"},
    {"instance": "01"}, {"runtime": "sha256:" + "0" * 64},
])
def test_malformed_scope_controls_fail_generically(change):
    first, second = _probes()
    arguments = dict(
        responses=_responses(), project=PROJECT, zone=ZONE, name=NAME,
        instance=INSTANCE, runtime=RUNTIME, first=first, second=second,
        fingerprints=ORDER_FINGERPRINTS[:1],
    )
    arguments.update(change)
    with pytest.raises(ValueError, match="^order observation incomplete$"):
        review_order_serial(**arguments)


def test_order_fingerprints_reject_startup_markers_and_invalid_lists():
    first, second = _probes()
    startup = first["boot_fingerprints"]["P05"]
    for values in ([], ORDER_FINGERPRINTS[:9], ["0" * 64], ["a" * 64] * 2,
                   ["not-a-digest"], [startup]):
        with pytest.raises(ValueError, match="^order observation incomplete$"):
            review_order_serial(
                responses=_responses(), project=PROJECT, zone=ZONE, name=NAME,
                instance=INSTANCE, runtime=RUNTIME, first=first, second=second,
                fingerprints=values,
            )


def test_marker_is_preserved_even_when_another_channel_is_malformed():
    descriptors, pages = _metrics()
    pages[CPU]["timeSeries"][0]["metric"]["labels"]["marker"] = ORDER_MARKERS[1]
    pages["malformed"] = "truncated"
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        _retained(entries=[_entry()], descriptors=descriptors, pages=pages)


def test_none_log_input_does_not_hide_marker_in_metric_page():
    first, second = _probes()
    descriptors, pages = _metrics(marker=ORDER_MARKERS[1])
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        review_order_retained(
            entries=None, descriptors=descriptors, pages=pages,
            project=PROJECT, zone=ZONE, name=NAME, instance=INSTANCE,
            start=START, end=END, runtime=RUNTIME, first=first, second=second,
            fingerprints=ORDER_FINGERPRINTS[:2],
        )


def test_serial_marker_is_preserved_when_another_port_is_truncated():
    responses = _responses({3: ORDER_MARKERS[1]})
    responses[1]["next"] = "999"
    with pytest.raises(MarkerDetected, match="^order observation failed$"):
        _serial(responses)
