from copy import deepcopy

import pytest

import private_synthetic_gate as gate


def _serial_report():
    return {
        "serial": {
            "observed": True, "ports": {"1": {"bytes": 128}, "2": {"bytes": 4},
                                         "3": {"bytes": 0}, "4": {"bytes": 0}},
            "ports_with_output": 2, "total_bytes": 132, "matches": 0,
            "scanner_groups_checked": 2, "port1_bytes": 128,
            "runtime_observed": True, "liveness_observed": True,
        },
        "serial_control": {
            "observed": True, "refused": False, "port1_bytes": 128,
            "runtime_prefix_observed": True,
        },
    }


def _logs(diagnostics):
    total = 100
    return {
        "observed": diagnostics == 0,
        "entries": total, "total_bytes": 50_000,
        "category_counts": {
            "audit_activity": 10 - diagnostics, "audit_system_event": 0,
            "audit_policy": 0, "serial_port_1": 70, "serial_port_2": 0,
            "serial_port_3": 0, "serial_port_4": 0, "serial_debug": 10,
            "confidential_space_launcher": 1, "shielded_vm_integrity": 9,
            "unknown": diagnostics,
        },
        "serial_fragments": {"1": 70, "2": 0, "3": 0, "4": 0, "debug": 10},
        "runtime_liveness_matches": 8, "image_verification_count": 1,
        "kernel_boot_count": 1, "unknown_categories": diagnostics,
        "marker_checks": [{"entries": total, "matches": 0}] * 2,
        "log_coverage_complete": diagnostics == 0,
        "marker_scan": "no_match",
        "details": {
            "entries": total, "target_instance_entries": 90,
            "diagnostic_log_entries": diagnostics,
            "interruption_report_entries": 0, "interruption_payload_entries": 0,
            "interruption_initial_diagnosis": 0, "interruption_pending_diagnosis": 0,
            "interruption_complete": 0, "other_unrecognized_log_id_entries": 0,
            "delayed_entries_300_seconds_or_more": 0,
            "unclassified_or_malformed_entries": 0,
        },
    }


def _metrics():
    series, points = 67, 942
    details = {
        "series": series, "unknown_type_series": 0, "unknown_label_series": 0,
        "other_unapproved_label_series": 0, "unapproved_location_label_values": 0,
        "unapproved_location_series": 0, "protocol_icmpv6_series": 0,
        "protocol_udp_series": 0, "protocol_other_series": 0,
        "protocol_unknown_series": 0,
    }
    for kind in ("connection", "egress_bytes", "egress_packets"):
        details[f"offending_{kind}_series"] = 0
        details[f"offending_{kind}_positive_points"] = 0
        details[f"offending_{kind}_positive_points_by_minute"] = [0] * 60
    return {
        "observed": False, "active_instance_types": 43, "observed_types": 38,
        "missing_type_count": 5, "metric_coverage_complete": False,
        "instance_id_confirmed": True, "vm_name_confirmed": True,
        "series": series, "points": points, "matches": 0,
        "scanner_groups_checked": 2,
        "network_counters": {"networking.googleapis.com/vm_flow/egress_bytes_count":
                              {"samples": 10, "nonzero": 1}},
        "status": "incomplete", "marker_scan": "no_match", "details": details,
    }


def _phases():
    return {"before": 0, "overlap_or_touch": 0, "after": 0, "total": 0}


def _timing():
    return {
        "observed": True, "port1_entries": 70,
        "image_event_offset_seconds": 33, "image_signal_span_seconds": 0,
        "runtime_prefix_first_offset_seconds": 66, "runtime_prefix_first_span_seconds": 0,
        "positive_offending_points": {kind: _phases() for kind in (
            "connection", "egress_bytes", "egress_packets")},
        "positive_offending_points_vs_runtime_prefix": {kind: _phases() for kind in (
            "connection", "egress_bytes", "egress_packets")},
    }


def _retained(diagnostics=0):
    logs = _logs(diagnostics)
    metrics = _metrics()
    return {
        "logs": logs,
        "metrics": metrics,
        "logs_control": {"observed": True, "refused": False,
                         "log_rows": 90, "log_suffix_hits": 12},
        "metrics_control": {"observed": True, "refused": False,
                            "metric_rows": 67, "metric_rows_with_points": 67,
                            "metric_suffix_hits": 41, "metric_points": 942},
        "h100_scope": {
            "scope_observed": True, "observed": True, "probe_sessions": 2,
            "log_entries": logs["entries"], "diagnostic_entries": diagnostics,
            "image_events": 1, "kernel_events": 1, "runtime_matches": 8,
            "log_scanner_groups": 2, "metric_active_types": 43,
            "metric_observed_types": 38, "metric_series": 67,
            "metric_points": 942, "zero_series_extra_types": 5,
            "metric_scanner_groups": 2, "marker_matches": 0,
        },
        "timing": _timing(),
    }


def test_serial_gate_requires_both_strict_and_live_public_port_one_checks():
    report = _serial_report()
    assert gate.require_serial_control(report) is None

    report["serial_control"]["runtime_prefix_observed"] = False
    with pytest.raises(ValueError, match="^synthetic serial control failed$"):
        gate.require_serial_control(report)


@pytest.mark.parametrize("diagnostics", [0, 1])
def test_retained_gate_accepts_only_complete_reports_with_zero_or_one_diagnostic(diagnostics):
    assert gate.require_retained_controls(_retained(diagnostics)) is None


@pytest.mark.parametrize("mutation", [
    lambda report: report["logs_control"].update(log_suffix_hits=0),
    lambda report: report["h100_scope"].update(diagnostic_entries=2),
    lambda report: report["metrics"].update(observed_types=37),
    lambda report: report["metrics"]["details"].update(offending_egress_bytes_positive_points=1),
    lambda report: report["timing"]["positive_offending_points"]["connection"].update(
        before=1, total=1),
    lambda report: report["metrics"]["details"].update(protocol_udp_series=1),
    lambda report: report["metrics"].update(refused=True),
    lambda report: report["logs"].pop("details"),
    lambda report: report["h100_scope"].update(scope_observed=1),
    lambda report: report["metrics"].update(points=True),
])
def test_retained_gate_fails_closed_on_negative_or_malformed_report(mutation):
    report = _retained()
    mutation(report)

    with pytest.raises(ValueError, match="^synthetic retained controls failed$"):
        gate.require_retained_controls(report)


def test_strict_log_refusal_is_allowed_only_for_the_single_scoped_diagnostic():
    report = _retained(1)
    report["logs"]["unknown_categories"] = 0

    with pytest.raises(ValueError, match="^synthetic retained controls failed$"):
        gate.require_retained_controls(report)


def test_no_control_or_details_values_are_returned_to_the_caller():
    assert gate.require_retained_controls(_retained()) is None
    assert gate.require_serial_control(_serial_report()) is None
