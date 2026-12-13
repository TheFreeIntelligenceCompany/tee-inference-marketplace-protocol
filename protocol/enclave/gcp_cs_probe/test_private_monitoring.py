"""Synthetic Cloud Monitoring exports. No cloud credentials or live reads."""
import hashlib
import json

import pytest

from private_monitoring import review_metrics


TAGS = [hashlib.sha256((ch * 32).encode()).hexdigest() for ch in "abcd"]
METRIC = "compute.googleapis.com/instance/cpu/utilization"
START = "2026-12-13T14:05:00Z"
END = "2026-12-13T14:30:00Z"


def sample():
    descriptor = {"type": METRIC, "monitoredResourceTypes": ["gce_instance"],
                  "labels": [{"key": "instance_name", "valueType": "STRING"}],
                  "metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "10^2.%"}
    row = {"metric": {"type": METRIC, "labels": {"instance_name": "test-worker"}},
           "resource": {"type": "gce_instance", "labels": {
               "project_id": "test-project", "instance_id": "123", "zone": "us-central1-a"}},
           "metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "10^2.%",
           "points": [{"interval": {"endTime": END}, "value": {"doubleValue": 0.37}}]}
    return {"descriptors": [descriptor], "pages": {METRIC: {"timeSeries": [row]}},
            "project": "test-project", "instance": "123", "zone": "us-central1-a",
            "name": "test-worker", "start": START, "end": END, "fingerprints": TAGS}


def _disk_status_sample(value=True):
    data = sample()
    key = "compute.googleapis.com/instance/disk/performance_status"
    desc = data["descriptors"][0]
    page = data["pages"].pop(METRIC)
    data["pages"][key] = page
    row = page["timeSeries"][0]
    desc["type"] = row["metric"]["type"] = key
    desc["valueType"] = row["valueType"] = "BOOL"
    desc["unit"] = row["unit"] = "1"
    labels = {"device_name": "local-ssd-0", "storage_type": "local-ssd",
              "performance_status": "Healthy"}
    desc["labels"] = [{"key": item, "valueType": "STRING"} for item in labels]
    row["metric"]["labels"] = labels
    row["points"][0]["value"] = {"boolValue": value}
    return data


def test_only_counts_are_reported():
    data = sample()
    result = review_metrics(**data)
    assert result == {"active_instance_types": 1, "observed_types": 1, "series": 1,
                      "points": 1, "matches": 0}
    assert "test-worker" not in json.dumps(result)


@pytest.mark.parametrize("case", [
    "missing", "empty", "capped", "partial", "custom", "instance", "label", "new_label",
    "wrong_name", "label_shape", "string_metric", "freeform", "nan", "extra", "outside", "duplicate",
    "wrong_unit", "extra_point", "wrong_metric", "unknown_type", "marker",
    "unexpected_performance_status",
])
def test_incomplete_or_unapproved_monitoring_never_passes(case, capsys):
    data = sample()
    desc = data["descriptors"][0]
    page = data["pages"][METRIC]
    row = page["timeSeries"][0]
    point = row["points"][0]
    if case == "missing":
        data["pages"].clear()
    elif case == "empty":
        page.clear()
    elif case == "capped":
        page["nextPageToken"] = "sensitive"
    elif case == "partial":
        page["executionErrors"] = [{"message": "sensitive"}]
    elif case == "custom":
        data["descriptors"].append({"type": "custom.googleapis.com/test"})
    elif case == "instance":
        row["resource"]["labels"]["instance_id"] = "456"
    elif case == "label":
        row["metric"]["labels"].clear()
    elif case == "new_label":
        row["metric"]["labels"]["prompt"] = "sensitive"
        desc["labels"].append({"key": "prompt", "valueType": "STRING"})
    elif case == "wrong_name":
        row["metric"]["labels"]["instance_name"] = "another-worker"
    elif case == "label_shape":
        row["metric"]["labels"]["instance_name"] = {"unexpected": "shape"}
    elif case == "unexpected_performance_status":
        desc["labels"].append({"key": "performance_status", "valueType": "STRING"})
        row["metric"]["labels"]["performance_status"] = "Healthy"
    elif case == "string_metric":
        desc["valueType"] = row["valueType"] = "STRING"
        point["value"] = {"stringValue": "sensitive"}
    elif case == "freeform":
        point["value"]["doubleValue"] = "0.37"
    elif case == "nan":
        point["value"]["doubleValue"] = float("nan")
    elif case == "extra":
        row["metadata"] = {"userLabels": {"test": "sensitive"}}
    elif case == "outside":
        point["interval"]["endTime"] = START
    elif case == "duplicate":
        page["timeSeries"].append(row)
    elif case == "wrong_unit":
        row["unit"] = "sensitive"
    elif case == "extra_point":
        point["prompt"] = "sensitive"
    elif case == "wrong_metric":
        row["metric"]["type"] = "logging.googleapis.com/log_entry_count"
    elif case == "unknown_type":
        name = "compute.googleapis.com/instance/memory/private"
        desc["type"] = row["metric"]["type"] = name
        data["pages"] = {name: page}
    elif case == "marker":
        row["metric"]["labels"]["instance_name"] = data["name"] = "a" * 32
    with pytest.raises(ValueError) as error:
        review_metrics(**data)
    assert "sensitive" not in str(error.value)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("field,value", [
    ("device_name", "TIMP_PRIVATE_MARKER_not_hex"),
    ("storage_type", "ephemeral"),  # approved under device_type only
])
def test_disk_label_values_are_fixed_per_field(field, value):
    data = _disk_status_sample()
    row = data["pages"]["compute.googleapis.com/instance/disk/performance_status"]["timeSeries"][0]
    row["metric"]["labels"][field] = value
    with pytest.raises(ValueError):
        review_metrics(**data)


def test_country_label_rejects_unobserved_country():
    data = sample()
    desc = data["descriptors"][0]
    row = data["pages"][METRIC]["timeSeries"][0]
    desc["labels"].append({"key": "remote_country", "valueType": "STRING"})
    row["metric"]["labels"]["remote_country"] = "Canada"
    with pytest.raises(ValueError):
        review_metrics(**data)


def test_approved_disk_labels_complete_the_full_review():
    data = _disk_status_sample()
    assert review_metrics(**data) == {"active_instance_types": 1, "observed_types": 1,
                                      "series": 1, "points": 1, "matches": 0}


@pytest.mark.parametrize("value", [True, False, 0, 1, "true", None])
def test_boolean_disk_performance_gauge_requires_real_boolean(value):
    data = _disk_status_sample(value)
    if type(value) is bool:
        assert review_metrics(**data)["points"] == 1
    else:
        with pytest.raises(ValueError):
            review_metrics(**data)


@pytest.mark.parametrize("name,unit", [
    ("compute.googleapis.com/intercept/intercepted_bytes_count", "By"),
    ("compute.googleapis.com/intercept/intercepted_packets_count", "1"),
    ("networking.googleapis.com/vm_flow/connection_count", "1"),
])
def test_managed_network_counters_only_accept_integer_deltas(name, unit):
    data = sample()
    desc = data["descriptors"][0]
    page = data["pages"].pop(METRIC)
    data["pages"][name] = page
    row = page["timeSeries"][0]
    desc["type"] = row["metric"]["type"] = name
    desc["valueType"] = row["valueType"] = "INT64"
    desc["metricKind"] = row["metricKind"] = "DELTA"
    desc["unit"] = row["unit"] = unit
    row["points"][0]["value"] = {"int64Value": "0"}
    assert review_metrics(**data)["points"] == 1
    desc["metricKind"] = row["metricKind"] = "GAUGE"
    with pytest.raises(ValueError):
        review_metrics(**data)
