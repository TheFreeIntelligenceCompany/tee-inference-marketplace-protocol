"""Synthetic Cloud Monitoring exports. No cloud credentials or live reads."""
import hashlib
import json

import pytest

from private_monitoring import diagnose_label_policy_failures, review_metrics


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


def _flow_sample(metric="networking.googleapis.com/vm_flow/egress_bytes_count", *,
                 end_time="2026-12-13T14:09:59Z", start_time="2026-12-13T14:09:00Z"):
    unit = "By" if metric.endswith("bytes_count") else "1"
    descriptor = {"type": metric, "monitoredResourceTypes": ["gce_instance"],
                  "labels": [{"key": "protocol", "valueType": "STRING"}],
                  "metricKind": "DELTA", "valueType": "INT64", "unit": unit}
    row = {"metric": {"type": metric, "labels": {"protocol": "ICMPV6"}},
           "resource": {"type": "gce_instance", "labels": {
               "project_id": "test-project", "instance_id": "123", "zone": "us-central1-a"}},
           "metricKind": "DELTA", "valueType": "INT64", "unit": unit,
           "points": [{"interval": {"startTime": start_time, "endTime": end_time},
                       "value": {"int64Value": "12"}}]}
    return {"descriptors": [descriptor], "pages": {metric: {"timeSeries": [row]}},
            "project": "test-project", "instance": "123", "zone": "us-central1-a",
            "name": "test-worker", "start": START, "end": END, "fingerprints": TAGS}


@pytest.mark.parametrize("metric", [
    "networking.googleapis.com/vm_flow/egress_bytes_count",
    "networking.googleapis.com/vm_flow/egress_packets_count",
])
def test_documented_preworkload_icmpv6_egress_metadata_is_reviewable(metric):
    data = _flow_sample(metric)
    result = review_metrics(**data, private_start="2026-12-13T14:10:00Z")
    assert result == {"active_instance_types": 1, "observed_types": 1,
                      "series": 1, "points": 1, "matches": 0}


def test_icmpv6_egress_metadata_requires_explicit_cutoff():
    with pytest.raises(ValueError):
        review_metrics(**_flow_sample())


@pytest.mark.parametrize(("start_time", "end_time"), [
    ("2026-12-13T14:09:00Z", "2026-12-13T14:10:00Z"),  # exact cutoff second
    ("2026-12-13T14:09:00Z", "2026-12-13T14:10:01Z"),  # after cutoff
    ("2026-12-13T14:09:00Z", "2026-12-13T14:09:00Z"),  # zero-length interval
    ("2026-12-13T14:04:59Z", "2026-12-13T14:09:59Z"),  # interval starts outside query
])
def test_prestart_exception_rejects_ambiguous_or_out_of_range_intervals(start_time, end_time):
    data = _flow_sample(start_time=start_time, end_time=end_time)
    with pytest.raises(ValueError):
        review_metrics(**data, private_start="2026-12-13T14:10:00Z")


def test_prestart_exception_requires_explicit_point_interval():
    data = _flow_sample()
    del data["pages"][next(iter(data["pages"]))]["timeSeries"][0]["points"][0]["interval"]["startTime"]
    with pytest.raises(ValueError):
        review_metrics(**data, private_start="2026-12-13T14:10:00Z")


@pytest.mark.parametrize("private_start", [
    "2026-12-13T14:05:00Z", "2026-12-13T14:30:00Z", "2026-02-30T14:10:00Z",
    "2026-12-13T14:10:00.1Z",
])
def test_prestart_cutoff_must_be_a_real_time_inside_review_window(private_start):
    with pytest.raises(ValueError):
        review_metrics(**_flow_sample(), private_start=private_start)


@pytest.mark.parametrize(("field", "value"), [
    ("valueType", "DOUBLE"),
    ("metricKind", "CUMULATIVE"),
    ("unit", "s"),
])
def test_prestart_exception_requires_documented_int64_delta_unit(field, value):
    data = _flow_sample()
    descriptor = data["descriptors"][0]
    row = data["pages"][descriptor["type"]]["timeSeries"][0]
    descriptor[field] = value
    row[field] = value
    if field == "valueType":
        row["points"][0]["value"] = {"doubleValue": 12.0}
    with pytest.raises(ValueError):
        review_metrics(**data, private_start="2026-12-13T14:10:00Z")


@pytest.mark.parametrize("int64_value", ["-1", "1.2", "9223372036854775808", 12])
def test_prestart_egress_count_rejects_negative_or_malformed_values(int64_value):
    data = _flow_sample()
    data["pages"][next(iter(data["pages"]))]["timeSeries"][0]["points"][0]["value"][
        "int64Value"] = int64_value
    with pytest.raises(ValueError):
        review_metrics(**data, private_start="2026-12-13T14:10:00Z")


def test_prestart_exception_rejects_row_unit_conflicting_with_descriptor():
    data = _flow_sample()
    data["pages"][next(iter(data["pages"]))]["timeSeries"][0]["unit"] = "s"
    with pytest.raises(ValueError):
        review_metrics(**data, private_start="2026-12-13T14:10:00Z")


def test_prestart_exception_uses_exact_descriptor_unit_when_row_unit_is_omitted():
    data = _flow_sample()
    del data["pages"][next(iter(data["pages"]))]["timeSeries"][0]["unit"]
    result = review_metrics(**data, private_start="2026-12-13T14:10:00Z")
    assert result["points"] == 1


@pytest.mark.parametrize("metric,protocol", [
    ("networking.googleapis.com/vm_flow/ingress_bytes_count", "ICMPV6"),
    ("networking.googleapis.com/vm_flow/egress_bytes_count", "ICMPV6-extra"),
])
def test_prestart_exception_is_limited_to_exact_egress_metric_and_protocol(metric, protocol):
    data = _flow_sample(metric)
    data["pages"][metric]["timeSeries"][0]["metric"]["labels"]["protocol"] = protocol
    with pytest.raises(ValueError):
        review_metrics(**data, private_start="2026-12-13T14:10:00Z")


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


def _combined_protocol_sample(*, udp_interval=None, include_icmp=True):
    data = _flow_sample()
    metric = next(iter(data["pages"]))
    base_row = data["pages"][metric]["timeSeries"][0]
    base_row["metric"]["labels"]["protocol"] = "UDP"
    if udp_interval:
        base_row["points"][0]["interval"] = udp_interval
    if include_icmp:
        icmp = _flow_sample("networking.googleapis.com/vm_flow/egress_packets_count")
        icmp_metric = next(iter(icmp["pages"]))
        data["descriptors"].append(icmp["descriptors"][0])
        data["pages"][icmp_metric] = icmp["pages"][icmp_metric]
    return data


def test_diagnostic_counts_only_policy_rejected_label_series_by_point_window():
    data = _combined_protocol_sample(
        udp_interval={"startTime": "2026-12-13T14:11:00Z", "endTime": "2026-12-13T14:12:00Z"})
    result = diagnose_label_policy_failures(
        **data, private_start="2026-12-13T14:10:00Z", private_end="2026-12-13T14:20:00Z")
    assert result == {"rejected_series": 1, "points_before_private_start": 0,
                      "points_overlapping_private_window": 1, "points_after_private_end": 0,
                      "points_unclassifiable": 0}
    assert "UDP" not in json.dumps(result)


def test_diagnostic_classifies_prestart_udp_refusal_but_not_allowed_icmpv6():
    data = _combined_protocol_sample()
    result = diagnose_label_policy_failures(
        **data, private_start="2026-12-13T14:10:00Z", private_end="2026-12-13T14:20:00Z")
    assert result["rejected_series"] == 1
    assert result["points_before_private_start"] == 1


def test_diagnostic_refuses_negative_rejected_flow_counter():
    data = _combined_protocol_sample(include_icmp=False)
    udp = data["pages"][next(iter(data["pages"]))]["timeSeries"][0]
    udp["points"][0]["value"]["int64Value"] = "-1"
    with pytest.raises(ValueError):
        diagnose_label_policy_failures(
            **data, private_start="2026-12-13T14:10:00Z", private_end="2026-12-13T14:20:00Z")


@pytest.mark.parametrize("interval", [
    {"endTime": "2026-12-13T14:09:59Z"},
    {"startTime": "2026-12-13T14:09:59Z", "endTime": "2026-12-13T14:09:59Z"},
    {"startTime": "2026-12-13T14:04:59Z", "endTime": "2026-12-13T14:09:59Z"},
])
def test_diagnostic_refuses_rejected_flow_counter_with_invalid_start_interval(interval):
    data = _combined_protocol_sample(include_icmp=False)
    udp = data["pages"][next(iter(data["pages"]))]["timeSeries"][0]
    udp["points"][0]["interval"] = interval
    with pytest.raises(ValueError):
        diagnose_label_policy_failures(
            **data, private_start="2026-12-13T14:10:00Z", private_end="2026-12-13T14:20:00Z")


def test_diagnostic_does_not_return_unknown_label_text():
    data = _combined_protocol_sample(include_icmp=False)
    udp = data["pages"][next(iter(data["pages"]))]["timeSeries"][0]
    secretish = "private buyer prompt"
    udp["metric"]["labels"]["protocol"] = secretish
    result = diagnose_label_policy_failures(
        **data, private_start="2026-12-13T14:10:00Z", private_end="2026-12-13T14:20:00Z")
    assert result["rejected_series"] == 1
    assert secretish not in json.dumps(result)


@pytest.mark.parametrize("mutation", ["resource", "interval", "descriptor", "marker", "label_shape"])
def test_diagnostic_refuses_to_classify_when_any_other_validation_fails(mutation):
    data = _combined_protocol_sample()
    udp = data["pages"][next(iter(data["pages"]))]["timeSeries"][0]
    if mutation == "resource":
        udp["resource"]["labels"]["instance_id"] = "sensitive"
    elif mutation == "interval":
        udp["points"][0]["interval"]["endTime"] = START
    elif mutation == "descriptor":
        data["pages"].pop(next(iter(data["pages"])))
    elif mutation == "marker":
        udp["metric"]["labels"]["protocol"] = "a" * 32
    else:
        udp["metric"]["labels"]["protocol"] = ["UDP"]
    with pytest.raises(ValueError) as error:
        diagnose_label_policy_failures(
            **data, private_start="2026-12-13T14:10:00Z", private_end="2026-12-13T14:20:00Z")
    assert "sensitive" not in str(error.value)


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
