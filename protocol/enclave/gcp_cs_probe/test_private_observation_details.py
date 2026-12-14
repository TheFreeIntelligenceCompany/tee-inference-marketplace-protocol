"""Synthetic checks for the count-only observation diagnostics."""

from __future__ import annotations

import copy

import pytest

from private_observation_details import log_details, metric_details


PROJECT = "synthetic-project"
INSTANCE = "1234567890123456"
ZONE = "us-central1-a"
NAME = "synthetic-worker"
START = "2026-12-13T14:00:00Z"
END = "2026-12-13T14:30:00Z"


def _entry(log_id, *, stamp="2026-12-13T14:01:00Z", receive="2026-12-13T14:01:01Z",
           resource=None, payload=None):
    return {
        "logName": f"projects/{PROJECT}/logs/{log_id}",
        "timestamp": stamp,
        "receiveTimestamp": receive,
        "resource": resource or {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE,
        }},
        "jsonPayload": payload or {"message": "synthetic"},
    }


def _diagnostic_entry():
    return _entry("diagnostic-log", payload={
        "logging.googleapis.com/diagnostic": {
            "instrumentation_source": [{"name": "go", "version": "synthetic"}],
            "runtime": "synthetic-runtime",
        },
    })


def _interruption(status="INITIAL_DIAGNOSIS"):
    return _entry("compute.googleapis.com%2Finterruption_report", payload={
        "instanceInterruptionReport": {
            "type": "USER_INITIATED_TERMINATION",
            "reason": "synthetic",
            "status": status,
            "interruptionTime": "2026-12-13T14:01:00Z",
            "diagnosisTime": "2026-12-13T14:01:00Z",
            "summary": "synthetic",
        },
    })


def test_log_details_counts_fixed_classes_and_never_returns_payload_values():
    entries = [
        _diagnostic_entry(),
        _interruption(),
        _interruption("PENDING_DIAGNOSIS"),
        _interruption("COMPLETE"),
        _entry("synthetic-other", receive="2026-12-13T14:06:00Z"),
        _entry("synthetic-other", resource={"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": "1234567890123457",
        }}),
        _entry("cloudaudit.googleapis.com%2Factivity"),
    ]
    result = log_details(entries, project=PROJECT, instance=INSTANCE, start=START, end=END)
    assert result == {
        "entries": 7,
        "target_instance_entries": 6,
        "diagnostic_log_entries": 1,
        "interruption_report_entries": 3,
        "interruption_payload_entries": 3,
        "interruption_initial_diagnosis": 1,
        "interruption_pending_diagnosis": 1,
        "interruption_complete": 1,
        "other_unrecognized_log_id_entries": 2,
        "delayed_entries_300_seconds_or_more": 1,
        "unclassified_or_malformed_entries": 0,
    }
    assert "synthetic" not in repr(result)


@pytest.mark.parametrize("row,mutation,expected_id_count", [
    (_diagnostic_entry(), lambda row: row["jsonPayload"]["logging.googleapis.com/diagnostic"].update(
        {"instrumentation_source": [{"name": "unexpected", "version": "x"}]}), 1),
    (_diagnostic_entry(), lambda row: row["jsonPayload"]["logging.googleapis.com/diagnostic"].update(
        {"unexpected": "value"}), 1),
    (_diagnostic_entry(), lambda row: row.update({"receiveTimestamp": "invalid"}), 0),
    (_diagnostic_entry(), lambda row: row["resource"]["labels"].update(
        {"project_id": "other-project"}), 1),
])
def test_log_details_counts_malformed_diagnostic_shapes_without_disclosing_them(
        row, mutation, expected_id_count):
    mutation(row)
    result = log_details([row], project=PROJECT, instance=INSTANCE, start=START, end=END)
    assert result["unclassified_or_malformed_entries"] == 1
    assert result["diagnostic_log_entries"] == expected_id_count
    assert result["interruption_initial_diagnosis"] == 0
    assert "unexpected" not in repr(result)


def test_log_details_counts_status_even_if_interruption_payload_has_extra_fields():
    row = _interruption("COMPLETE")
    row["jsonPayload"]["extra"] = "synthetic"
    result = log_details([row], project=PROJECT, instance=INSTANCE, start=START, end=END)
    assert result["interruption_report_entries"] == 1
    assert result["interruption_payload_entries"] == 0
    assert result["interruption_complete"] == 1
    assert result["unclassified_or_malformed_entries"] == 1


def test_log_details_refuses_wrong_window_and_invalid_interval():
    with pytest.raises(ValueError, match="^observation detail review failed$"):
        log_details([_entry("synthetic-other", stamp="2026-12-13T13:59:59Z")],
                    project=PROJECT, instance=INSTANCE, start=START, end=END)
    with pytest.raises(ValueError, match="^observation detail review failed$"):
        log_details([], project=PROJECT, instance=INSTANCE, start=END, end=START)


def _metric_row(metric_type, labels, points):
    return {
        "metric": {"type": metric_type, "labels": labels},
        "resource": {"type": "gce_instance", "labels": {
            "project_id": PROJECT, "instance_id": INSTANCE, "zone": ZONE,
        }},
        "points": points,
    }


def _point(start, end, value):
    return {"interval": {"startTime": start, "endTime": end},
            "value": {"int64Value": str(value)}}


def _metrics():
    connection = "networking.googleapis.com/vm_flow/connection_count"
    egress_bytes = "networking.googleapis.com/vm_flow/egress_bytes_count"
    egress_packets = "networking.googleapis.com/vm_flow/egress_packets_count"
    unknown = "synthetic.googleapis.com/unknown_counter"
    return {
        connection: {"timeSeries": [
            _metric_row(connection, {"protocol": "ICMPV6", "remote_country": "Mars"}, [
                _point("2026-12-13T14:04:00Z", "2026-12-13T14:05:00Z", 2),
                _point("2026-12-13T14:05:00Z", "2026-12-13T14:06:00Z", 0),
            ]),
            _metric_row(connection, {"protocol": "UDP"}, [
                _point("2026-12-13T14:09:00Z", "2026-12-13T14:10:00Z", 1),
            ]),
        ]},
        egress_bytes: {"timeSeries": [_metric_row(egress_bytes, {"protocol": "other"}, [
            _point("2026-12-13T14:14:00Z", "2026-12-13T14:15:00Z", 10),
        ])]},
        egress_packets: {"timeSeries": [_metric_row(egress_packets, {"protocol": "TCP"}, [
            _point("2026-12-13T14:19:00Z", "2026-12-13T14:20:00Z", 0),
        ])]},
        unknown: {"timeSeries": [_metric_row(unknown, {"protocol": "TCP", "secret_label": "do-not-return"}, [
            _point("2026-12-13T14:24:00Z", "2026-12-13T14:25:00Z", 9),
        ])]},
    }


def test_metric_details_returns_only_fixed_counts_and_bounded_minute_buckets():
    result = metric_details(_metrics(), project=PROJECT, instance=INSTANCE, zone=ZONE,
                            name=NAME, start=START, end=END)
    assert result["series"] == 5
    assert result["unknown_type_series"] == 1
    assert result["unknown_label_series"] == 1
    assert result["other_unapproved_label_series"] == 0
    assert result["unapproved_location_label_values"] == 1
    assert result["unapproved_location_series"] == 1
    assert result["protocol_icmpv6_series"] == 1
    assert result["protocol_udp_series"] == 1
    assert result["protocol_other_series"] == 1
    assert result["protocol_unknown_series"] == 0
    assert result["offending_connection_series"] == 2
    assert result["offending_connection_positive_points"] == 2
    assert result["offending_egress_bytes_series"] == 1
    assert result["offending_egress_bytes_positive_points"] == 1
    assert result["offending_egress_packets_series"] == 0
    assert len(result["offending_connection_positive_points_by_minute"]) == 60
    assert result["offending_connection_positive_points_by_minute"][4] == 1
    assert result["offending_connection_positive_points_by_minute"][9] == 1
    assert result["offending_connection_positive_points_by_minute"][59] == 0
    assert "Mars" not in repr(result)
    assert "do-not-return" not in repr(result)
    assert all(type(value) is int for value in result.values()
               if not isinstance(value, list))


@pytest.mark.parametrize("mutation", [
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["resource"]["labels"].update(
        {"instance_id": "1234567890123457"}),
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["points"][0]["interval"].update(
        {"endTime": "2026-12-13T14:31:00Z"}),
    lambda pages: pages[next(iter(pages))]["timeSeries"][0]["points"][0]["value"].update(
        {"int64Value": "-1"}),
])
def test_metric_details_refuses_wrong_resource_or_out_of_scope_points(mutation):
    pages = copy.deepcopy(_metrics())
    mutation(pages)
    with pytest.raises(ValueError, match="^observation detail review failed$"):
        metric_details(pages, project=PROJECT, instance=INSTANCE, zone=ZONE,
                       name=NAME, start=START, end=END)


def test_metric_details_refuses_wrong_scope_and_window():
    with pytest.raises(ValueError, match="^observation detail review failed$"):
        metric_details(_metrics(), project="other-project", instance=INSTANCE, zone=ZONE,
                       name=NAME, start=START, end=END)
    with pytest.raises(ValueError, match="^observation detail review failed$"):
        metric_details(_metrics(), project=PROJECT, instance=INSTANCE, zone=ZONE,
                       name=NAME, start=END, end=START)


def test_metric_details_marks_missing_protocol_as_unknown_without_echoing_labels():
    pages = {"networking.googleapis.com/vm_flow/connection_count": {"timeSeries": [
        _metric_row("networking.googleapis.com/vm_flow/connection_count", {}, [
            _point("2026-12-13T14:09:00Z", "2026-12-13T14:10:00Z", 1),
        ]),
    ]}}
    result = metric_details(pages, project=PROJECT, instance=INSTANCE, zone=ZONE,
                            name=NAME, start=START, end=END)
    assert result["protocol_unknown_series"] == 1
    assert result["unknown_label_series"] == 1


def test_metric_details_uses_monitoring_interval_rules_for_gauge_and_cumulative_points():
    gauge = "compute.googleapis.com/instance/cpu/utilization"
    cumulative = "compute.googleapis.com/instance/network/sent_bytes_count"
    gauge_row = _metric_row(gauge, {"instance_name": NAME}, [
        {"interval": {"endTime": END}, "value": {"doubleValue": 0.25}},
        {"interval": {"startTime": END, "endTime": END},
         "value": {"doubleValue": 0.5}},
    ])
    gauge_row.update({"metricKind": "GAUGE", "valueType": "DOUBLE", "unit": "10^2.%"})
    cumulative_row = _metric_row(cumulative, {}, [{
        "interval": {"startTime": "2026-12-13T13:59:00Z", "endTime": END},
        "value": {"int64Value": "17"},
    }])
    cumulative_row.update({"metricKind": "CUMULATIVE", "valueType": "INT64", "unit": "By"})
    pages = {
        gauge: {"timeSeries": [gauge_row]},
        cumulative: {"timeSeries": [cumulative_row]},
    }
    result = metric_details(pages, project=PROJECT, instance=INSTANCE, zone=ZONE,
                            name=NAME, start=START, end=END)
    assert result["series"] == 2
    assert result["unknown_type_series"] == 0


def test_metric_details_accepts_counter_point_ending_at_exact_60_minute_boundary():
    pages = {"networking.googleapis.com/vm_flow/egress_bytes_count": {"timeSeries": [
        _metric_row("networking.googleapis.com/vm_flow/egress_bytes_count", {"protocol": "UDP"}, [
            _point("2026-12-13T14:59:00Z", "2026-12-13T15:00:00Z", 1),
        ]),
    ]}}
    end = "2026-12-13T15:00:00Z"
    result = metric_details(pages, project=PROJECT, instance=INSTANCE, zone=ZONE,
                            name=NAME, start=START, end=end)
    assert result["offending_egress_bytes_positive_points"] == 1
    assert result["offending_egress_bytes_positive_points_by_minute"][59] == 1
