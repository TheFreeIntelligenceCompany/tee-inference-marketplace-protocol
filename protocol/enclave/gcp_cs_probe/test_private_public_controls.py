"""Supplementary public-marker controls for boot observations."""

from __future__ import annotations

import pytest

import private_log_scan
import private_public_controls as controls


PROJECT = "synthetic-project"
ZONE = "us-central1-a"
INSTANCE = "1234567890123456"
NAME_SUFFIX = "a" * 32
NAME = "test-vm-" + NAME_SUFFIX
RUNTIME = "sha256:1234567890abcdef1234567890abcdeffedcba0987654321fedcba0987654321"
METRIC = "compute.googleapis.com/instance/cpu/utilization"
OTHER_INSTANCE = "2234567890123456"


def _entry(*, instance=INSTANCE, payload=NAME_SUFFIX, resource_type="gce_instance",
           timestamp="2026-12-13T14:10:00Z", log_name=None, insert_id=None):
    return {
        "logName": log_name or f"projects/{PROJECT}/logs/compute.googleapis.com%2Finstance",
        "timestamp": timestamp,
        "resource": {"type": resource_type, "labels": {
            "project_id": PROJECT, "zone": ZONE, "instance_id": instance,
        }},
        "textPayload": payload,
        **({} if insert_id is None else {"insertId": insert_id}),
    }


def _row(*, instance=INSTANCE, instance_name=NAME, points=True, resource_type="gce_instance"):
    values = [{"interval": {"endTime": "2026-12-13T14:10:00Z"},
               "value": {"doubleValue": 0.5}}] if points else []
    return {
        "metric": {"type": METRIC, "labels": {"instance_name": instance_name}},
        "resource": {"type": resource_type, "labels": {
            "project_id": PROJECT, "zone": ZONE, "instance_id": instance,
        }},
        "metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "1",
        "points": values,
    }


def _responses(contents=None):
    contents = contents or {}
    return {
        port: {
            "kind": "compute#serialPortOutput",
            "contents": contents.get(port, ""),
            "start": "0",
            "next": str(len(contents.get(port, "").encode("utf-8"))),
            "selfLink": (
                "https://www.googleapis.com/compute/v1/projects/"
                f"{PROJECT}/zones/{ZONE}/instances/{NAME}/serialPort?port={port}&start=0"
            ),
        }
        for port in range(1, 5)
    }


def _data():
    return {
        "project": PROJECT, "zone": ZONE, "name": NAME, "instance": INSTANCE,
        "runtime": RUNTIME,
        "entries": [_entry()],
        "pages": {METRIC: {"timeSeries": [_row()]}},
        "responses": _responses({1: "runtime " + RUNTIME}),
    }


def test_complete_hits_require_actual_scoped_log_metric_and_port1_data():
    result = controls.check_controls(**_data())

    assert result == {
        "log_rows": 1,
        "log_suffix_hits": 1,
        "metric_rows": 1,
        "metric_rows_with_points": 1,
        "metric_suffix_hits": 1,
        "metric_points": 1,
        "port1_bytes": len(("runtime " + RUNTIME).encode("utf-8")),
        "runtime_prefix_observed": True,
        "complete": True,
    }
    assert NAME not in repr(result) and NAME_SUFFIX not in repr(result)
    assert RUNTIME not in repr(result) and INSTANCE not in repr(result)


def test_realistic_6147_row_log_export_is_scanned_in_bounded_batches():
    data = _data()
    data["entries"] = [_entry(payload=f"ordinary record {index}") for index in range(6147)]
    data["entries"][-1] = _entry(payload=NAME_SUFFIX)

    result = controls.check_controls(**data)

    assert result["log_rows"] == 6147
    assert result["log_suffix_hits"] == 1
    assert result["complete"] is True


def test_missing_serial_runtime_prefix_returns_counts_and_incomplete():
    data = _data()
    data["responses"] = _responses({1: RUNTIME[39:]})

    result = controls.check_controls(**data)

    assert result["log_suffix_hits"] == 1
    assert result["metric_suffix_hits"] == 1
    assert result["runtime_prefix_observed"] is False
    assert result["complete"] is False


def test_well_formed_missing_name_markers_returns_per_channel_counts():
    data = _data()
    data["entries"] = [_entry(payload="ordinary boot output")]
    data["pages"] = {METRIC: {"timeSeries": [_row(instance_name="other-vm")]} }
    data["responses"] = _responses({1: "runtime " + RUNTIME})

    result = controls.check_controls(**data)

    assert result["log_rows"] == 1 and result["log_suffix_hits"] == 0
    assert result["metric_rows"] == 1 and result["metric_suffix_hits"] == 0
    assert result["metric_rows_with_points"] == 1 and result["metric_points"] == 1
    assert result["runtime_prefix_observed"] is True
    assert result["complete"] is False


@pytest.mark.parametrize("channel", ["log", "metric"])
def test_foreign_scope_rows_cannot_supply_a_public_marker(channel):
    data = _data()
    if channel == "log":
        data["entries"] = [_entry(instance=OTHER_INSTANCE, payload=NAME_SUFFIX)]
    else:
        data["pages"] = {METRIC: {"timeSeries": [_row(instance=OTHER_INSTANCE)]}}

    with pytest.raises(ValueError, match="^public control observation incomplete$"):
        controls.check_controls(**data)


def test_only_foreign_hits_are_rejected_even_when_other_channels_match():
    data = _data()
    data["entries"] = [_entry(instance=OTHER_INSTANCE, payload=NAME_SUFFIX)]
    data["pages"] = {METRIC: {"timeSeries": [_row(instance=OTHER_INSTANCE)]}}

    with pytest.raises(ValueError, match="^public control observation incomplete$"):
        controls.check_controls(**data)


def test_wrong_requested_instance_is_not_a_valid_scope():
    data = _data()
    data["instance"] = OTHER_INSTANCE

    with pytest.raises(ValueError, match="^public control observation incomplete$"):
        controls.check_controls(**data)


@pytest.mark.parametrize("change", [
    lambda data: data.update(entries=None),
    lambda data: data.update(pages=[]),
    lambda data: data.update(responses={2: _responses()[2]}),
    lambda data: data["responses"][2].update(next=str(9 * 1024 * 1024)),
    lambda data: data.update(name="test-vm-" + "0" * 32),
    lambda data: data.update(runtime="sha256:" + "0" * 32 + "1" * 32),
    lambda data: data["entries"][0]["resource"]["labels"].update(zone="other-zone"),
    lambda data: data["pages"][METRIC]["timeSeries"][0]["metric"].update(labels="invalid"),
    lambda data: data["responses"][1].update(next="not-a-number"),
])
def test_malformed_or_dummy_inputs_fail_with_generic_error(change):
    data = _data()
    change(data)
    with pytest.raises(ValueError) as exc:
        controls.check_controls(**data)
    assert str(exc.value) == "public control observation incomplete"
    assert NAME not in str(exc.value) and RUNTIME not in str(exc.value)


def test_oversize_log_scan_fails_closed(monkeypatch):
    monkeypatch.setattr(private_log_scan, "MAX_ENTRY_BYTES", 256)
    data = _data()
    data["entries"] = [_entry(payload="x" * 512)]

    with pytest.raises(ValueError, match="^public control observation incomplete$"):
        controls.check_controls(**data)


def test_metric_rows_without_points_do_not_satisfy_the_control():
    data = _data()
    data["pages"] = {METRIC: {"timeSeries": [_row(points=False)]}}

    result = controls.check_controls(**data)

    assert result["metric_rows"] == 1 and result["metric_rows_with_points"] == 0
    assert result["metric_points"] == 0 and result["metric_suffix_hits"] == 0
    assert result["complete"] is False


def test_metric_series_without_a_label_map_remains_well_formed_when_unlabeled():
    data = _data()
    data["pages"][METRIC]["timeSeries"][0]["metric"].pop("labels")

    result = controls.check_controls(**data)

    assert result["metric_rows_with_points"] == 1
    assert result["metric_points"] == 1
    assert result["metric_suffix_hits"] == 0
    assert result["complete"] is False


def test_same_project_timestamp_and_insert_id_are_duplicate_across_log_names_and_formats():
    data = _data()
    data["entries"] = [
        _entry(insert_id="reused", payload=NAME_SUFFIX),
        _entry(insert_id="reused", timestamp="2026-12-13T14:10:00.000000000Z",
               log_name=f"projects/{PROJECT}/logs/other", payload=NAME_SUFFIX),
    ]

    with pytest.raises(ValueError, match="^public control observation incomplete$"):
        controls.check_controls(**data)


def test_same_insert_id_at_distinct_timestamps_counts_both_valid_rows():
    data = _data()
    data["entries"] = [
        _entry(insert_id="reused", payload=NAME_SUFFIX),
        _entry(insert_id="reused", timestamp="2026-12-13T14:10:01Z",
               log_name=f"projects/{PROJECT}/logs/other", payload=NAME_SUFFIX),
    ]

    result = controls.check_controls(**data)

    assert result["log_rows"] == 2
    assert result["log_suffix_hits"] == 2
    assert result["complete"] is True


def test_foreign_project_log_name_stays_refused():
    data = _data()
    data["entries"] = [_entry(log_name="projects/other-project/logs/compute.googleapis.com%2Finstance")]

    with pytest.raises(ValueError, match="^public control observation incomplete$"):
        controls.check_controls(**data)


def test_channel_diagnostics_keep_positive_channels_when_logs_are_refused():
    data = _data()
    data["entries"] = None

    result = controls.check_control_channels(**data)

    assert result["logs"]["observed"] is False
    assert result["logs"]["refused"] is True
    assert result["metrics"]["observed"] is True
    assert result["metrics"]["refused"] is False
    assert result["metrics"]["metric_suffix_hits"] == 1
    assert result["serial"]["observed"] is True
    assert result["serial"]["refused"] is False
    assert result["serial"]["runtime_prefix_observed"] is True


def test_channel_diagnostics_distinguish_missing_marker_from_refusal_and_missing_serial():
    data = _data()
    data["entries"] = [_entry(payload="ordinary boot output")]
    data["responses"] = None

    result = controls.check_control_channels(**data)

    assert result["logs"]["observed"] is False
    assert result["logs"]["refused"] is False
    assert result["logs"]["log_suffix_hits"] == 0
    assert result["metrics"]["observed"] is True
    assert result["metrics"]["refused"] is False
    assert result["serial"] == {
        "observed": False,
        "refused": True,
        "port1_bytes": 0,
        "runtime_prefix_observed": False,
    }


def test_channel_diagnostics_positive_reports_are_count_only():
    data = _data()

    result = controls.check_control_channels(**data)

    assert set(result) == {"logs", "metrics", "serial"}
    assert all(item["observed"] is True and item["refused"] is False
               for item in result.values())
    assert result["logs"]["log_suffix_hits"] == 1
    assert result["metrics"]["metric_suffix_hits"] == 1
    assert result["serial"]["runtime_prefix_observed"] is True
    rendered = repr(result)
    assert NAME not in rendered and NAME_SUFFIX not in rendered
    assert RUNTIME not in rendered and INSTANCE not in rendered
