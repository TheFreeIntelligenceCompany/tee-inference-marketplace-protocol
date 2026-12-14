"""Offline canary controls across independent privacy-observation channels."""
import base64
import copy
import hashlib
import json

import pytest

import private_log_window
import private_monitoring
import private_serial


PROJECT = "synthetic-project"
ZONE = "us-central1-a"
INSTANCE = "123456789"
INSTANCE_NAME = "worker-synthetic"
SERIAL_INSTANCE = "synthetic-vm"
START = "2026-12-13T12:00:00Z"
PRIVATE_START = "2026-12-13T12:05:00Z"
PRIVATE_END = "2026-12-13T12:10:00Z"
END = "2026-12-13T12:15:00Z"
METRIC = "compute.googleapis.com/instance/cpu/utilization"
MARKERS = ["a" + format(index, "x") + "c" * 30 for index in range(4)]
FINGERPRINTS = [hashlib.sha256(marker.encode("ascii")).hexdigest() for marker in MARKERS]


def _serial_responses(contents=None):
    contents = contents or {}
    responses = {}
    for port in range(1, 5):
        text = contents.get(port, "ordinary serial line")
        responses[port] = {
            "kind": "compute#serialPortOutput",
            "contents": text,
            "start": "0",
            "next": str(len(text.encode("utf-8"))),
            "selfLink": (
                "https://www.googleapis.com/compute/v1/projects/"
                f"{PROJECT}/zones/{ZONE}/instances/{SERIAL_INSTANCE}/serialPort"
                f"?port={port}&start=0"
            ),
        }
    return responses


def _log_entry(timestamp, *, log_id="application", payload="ordinary record",
               insert_id=None):
    encoded_id = log_id.replace("/", "%2F")
    row = {
        "logName": f"projects/{PROJECT}/logs/{encoded_id}",
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE}},
        "timestamp": timestamp,
        "receiveTimestamp": timestamp,
        "severity": "DEBUG" if log_id.startswith("serialconsole.") else "INFO",
        "textPayload": payload,
    }
    if insert_id is not None:
        row["insertId"] = insert_id
    return row


def _serial_log(port, timestamp, payload, insert_id):
    return _log_entry(
        timestamp,
        log_id=f"serialconsole.googleapis.com/serial_port_{port}_output",
        payload=payload,
        insert_id=insert_id,
    )


def _review_logs(entries):
    return private_log_window.review_log_window(
        entries=entries,
        project=PROJECT,
        instance=INSTANCE,
        start=START,
        end=END,
        private_start=PRIVATE_START,
        private_end=PRIVATE_END,
        fingerprints=FINGERPRINTS,
    )


def _monitoring_sample():
    descriptor = {
        "type": METRIC,
        "monitoredResourceTypes": ["gce_instance"],
        "labels": [{"key": "instance_name", "valueType": "STRING"}],
        "metricKind": "GAUGE",
        "valueType": "DOUBLE",
        "unit": "10^2.%",
    }
    row = {
        "metric": {"type": METRIC, "labels": {"instance_name": INSTANCE_NAME}},
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE}},
        "metricKind": "GAUGE",
        "valueType": "DOUBLE",
        "unit": "10^2.%",
        "points": [{"interval": {"endTime": "2026-12-13T12:12:00Z"},
                    "value": {"doubleValue": 0.37}}],
    }
    return {
        "descriptors": [descriptor],
        "pages": {METRIC: {"timeSeries": [row]}},
        "project": PROJECT,
        "instance": INSTANCE,
        "zone": ZONE,
        "name": INSTANCE_NAME,
        "start": START,
        "end": END,
        "fingerprints": FINGERPRINTS,
    }


def _wrap_summarize(monkeypatch, module):
    original = module.summarize
    calls = []

    def observed(entries, fingerprints):
        calls.append((entries, fingerprints))
        return original(entries, fingerprints)

    monkeypatch.setattr(module, "summarize", observed)
    return calls


def test_all_channel_observers_accept_ordinary_exports_and_return_only_counts():
    serial_result = private_serial.review_serial_ports(
        responses=_serial_responses({1: "boot ok", 2: "", 3: "", 4: "ready"}),
        project=PROJECT, zone=ZONE, instance=SERIAL_INSTANCE, fingerprints=FINGERPRINTS,
    )
    log_result = _review_logs([
        _serial_log(1, "2026-12-13T12:04:00Z", "startup", "a"),
        _log_entry("2026-12-13T12:04:30Z", payload="retained structured record"),
        _serial_log(1, "2026-12-13T12:11:00Z", "shutdown", "b"),
    ])
    monitoring_result = private_monitoring.review_metrics(**_monitoring_sample())

    assert serial_result["ports_with_output"] == 2
    assert serial_result["total_bytes"] == len("boot ok") + len("ready")
    assert log_result["quiet"] is True
    assert log_result["unresolved_overlaps"] == 0
    assert monitoring_result == {
        "active_instance_types": 1, "observed_types": 1,
        "series": 1, "points": 1, "matches": 0,
    }
    rendered = json.dumps([serial_result, log_result, monitoring_result], sort_keys=True)
    assert all(marker not in rendered for marker in MARKERS)
    assert INSTANCE not in rendered
    assert INSTANCE_NAME not in rendered


@pytest.mark.parametrize("encoding", ["plaintext", "hex", "split-base64"])
def test_four_port_serial_canary_refusal_reaches_real_scanner(encoding, monkeypatch):
    marker = MARKERS[0]
    if encoding == "plaintext":
        text = marker
    elif encoding == "hex":
        text = marker.encode("ascii").hex()
    else:
        encoded = base64.b64encode(marker.encode("ascii")).decode("ascii")
        text = "boot\n" + encoded[:20] + "\n" + encoded[20:] + "\nready"
    responses = _serial_responses({4: text})
    calls = _wrap_summarize(monkeypatch, private_serial)

    with pytest.raises(ValueError) as error:
        private_serial.review_serial_ports(
            responses=responses, project=PROJECT, zone=ZONE,
            instance=SERIAL_INSTANCE, fingerprints=FINGERPRINTS,
        )

    assert str(error.value) == "serial-port export is incomplete, unapproved or contains a marker"
    assert marker not in str(error.value)
    assert calls


def test_serial_generic_schema_refusal_is_distinct_from_scanner_marker_refusal(monkeypatch):
    responses = _serial_responses({1: "ordinary"})
    responses.pop(4)
    calls = _wrap_summarize(monkeypatch, private_serial)

    with pytest.raises(ValueError) as error:
        private_serial.review_serial_ports(
            responses=responses, project=PROJECT, zone=ZONE,
            instance=SERIAL_INSTANCE, fingerprints=FINGERPRINTS,
        )

    assert str(error.value) == "serial-port export is incomplete, unapproved or contains a marker"
    assert calls == []


def test_retained_structured_log_canary_is_scanned_after_valid_scope(monkeypatch):
    marker = MARKERS[1]
    row = _log_entry("2026-12-13T12:06:00Z")
    row["jsonPayload"] = {"result": {"status": "retained", "detail": marker}}
    calls = _wrap_summarize(monkeypatch, private_log_window)

    with pytest.raises(ValueError) as error:
        _review_logs([row])

    assert str(error.value) == "log window is incomplete, unbounded or contains a marker"
    assert marker not in str(error.value)
    assert calls


def test_log_schema_refusal_precedes_scanner_and_ordered_fragments_reach_it(monkeypatch):
    calls = _wrap_summarize(monkeypatch, private_log_window)
    malformed = _log_entry("2026-12-13T12:06:00Z")
    del malformed["receiveTimestamp"]
    with pytest.raises(ValueError) as invalid_error:
        _review_logs([malformed])
    assert str(invalid_error.value) == "log window is incomplete, unbounded or contains a marker"
    assert calls == []

    marker = MARKERS[2]
    timestamp = "2026-12-13T12:04:00Z"
    rows = [
        _serial_log(4, timestamp, marker[16:], "b"),
        _serial_log(4, timestamp, marker[:16], "a"),
    ]
    with pytest.raises(ValueError) as marker_error:
        _review_logs(rows)
    assert str(marker_error.value) == "log window is incomplete, unbounded or contains a marker"
    assert marker not in str(marker_error.value)
    assert calls


def test_allowed_monitoring_name_canary_reaches_scanner_not_schema_refusal(monkeypatch):
    data = _monitoring_sample()
    calls = _wrap_summarize(monkeypatch, private_monitoring)
    assert private_monitoring.review_metrics(**copy.deepcopy(data))["matches"] == 0

    marker = MARKERS[3]
    planted = copy.deepcopy(data)
    planted["name"] = marker
    planted["pages"][METRIC]["timeSeries"][0]["metric"]["labels"]["instance_name"] = marker
    with pytest.raises(ValueError) as marker_error:
        private_monitoring.review_metrics(**planted)
    assert str(marker_error.value) == "monitoring export is incomplete, unapproved or contains a marker"
    assert marker not in str(marker_error.value)
    assert calls

    calls.clear()
    malformed = copy.deepcopy(data)
    malformed["pages"].clear()
    with pytest.raises(ValueError) as schema_error:
        private_monitoring.review_metrics(**malformed)
    assert str(schema_error.value) == "monitoring export is incomplete, unapproved or contains a marker"
    assert calls == []
