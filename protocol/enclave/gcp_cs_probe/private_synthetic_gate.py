"""Fail-closed consistency gates for local, synthetic trial reports only."""

_SERIAL_ERROR = "synthetic serial control failed"
_RETAINED_ERROR = "synthetic retained controls failed"
_FLOWS = ("connection", "egress_bytes", "egress_packets")
_PHASES = ("before", "overlap_or_touch", "after", "total")
_LOG_CATEGORIES = {"audit_activity", "audit_system_event", "audit_policy", "serial_port_1",
                   "serial_port_2", "serial_port_3", "serial_port_4", "serial_debug",
                   "confidential_space_launcher", "shielded_vm_integrity", "unknown"}


def _need(ok):
    if ok is not True:
        raise ValueError


def _count(value, minimum=0):
    return type(value) is int and value >= minimum


def _keys(value, expected):
    _need(type(value) is dict and set(value) == expected)


def require_serial_control(report):
    """Require clean strict serial review and same-export public runtime marker."""
    try:
        _keys(report, {"serial", "serial_control"})
        strict, public = report["serial"], report["serial_control"]
        _keys(strict, {"observed", "ports", "ports_with_output", "total_bytes", "matches",
                       "scanner_groups_checked", "port1_bytes", "runtime_observed",
                       "liveness_observed"})
        _keys(public, {"observed", "refused", "port1_bytes", "runtime_prefix_observed"})
        ports = strict["ports"]
        _keys(ports, {"1", "2", "3", "4"})
        for row in ports.values():
            _keys(row, {"bytes"})
            _need(_count(row["bytes"]))
        first = strict["port1_bytes"]
        total = sum(row["bytes"] for row in ports.values())
        _need(strict["observed"] is True and strict["liveness_observed"] is True
              and strict["runtime_observed"] is True and public["observed"] is True
              and public["refused"] is False and public["runtime_prefix_observed"] is True
              and _count(first, 1) and first == ports["1"]["bytes"]
              and _count(public["port1_bytes"], 1) and public["port1_bytes"] == first
              and _count(strict["total_bytes"], 1) and strict["total_bytes"] == total
              and _count(total, 1) and type(strict["ports_with_output"]) is int
              and strict["ports_with_output"] == sum(
                  row["bytes"] > 0 for row in ports.values())
              and strict["matches"] == 0 and type(strict["matches"]) is int
              and strict["scanner_groups_checked"] == 2
              and type(strict["scanner_groups_checked"]) is int)
        return None
    except Exception:
        raise ValueError(_SERIAL_ERROR) from None


def require_retained_controls(report):
    """Require the exact additive synthetic diagnostic and clean counters."""
    try:
        _keys(report, {"logs", "metrics", "logs_control", "metrics_control", "h100_scope", "timing"})
        logs, metrics, lc, mc, scope, timing = (report[k] for k in (
            "logs", "metrics", "logs_control", "metrics_control", "h100_scope", "timing"))
        _keys(logs, {"observed", "entries", "total_bytes", "category_counts", "serial_fragments",
                     "runtime_liveness_matches", "image_verification_count", "kernel_boot_count",
                     "unknown_categories", "marker_checks", "log_coverage_complete", "marker_scan", "details"})
        _keys(metrics, {"observed", "active_instance_types", "observed_types", "missing_type_count",
                        "metric_coverage_complete", "instance_id_confirmed", "vm_name_confirmed",
                        "series", "points", "matches", "scanner_groups_checked", "network_counters",
                        "status", "marker_scan", "details"})
        _keys(scope, {"scope_observed", "observed", "probe_sessions", "log_entries", "diagnostic_entries",
                      "image_events", "kernel_events", "runtime_matches", "log_scanner_groups",
                      "metric_active_types", "metric_observed_types", "metric_series", "metric_points",
                      "zero_series_extra_types", "metric_scanner_groups", "marker_matches"})
        _keys(timing, {"observed", "port1_entries", "image_event_offset_seconds", "image_signal_span_seconds",
                       "runtime_prefix_first_offset_seconds", "runtime_prefix_first_span_seconds",
                       "positive_offending_points", "positive_offending_points_vs_runtime_prefix"})
        diag = scope["diagnostic_entries"]
        _need(type(diag) is int and diag in (0, 1) and scope["scope_observed"] is True
              and scope["observed"] is True and scope["probe_sessions"] == 2
              and scope["log_entries"] == logs["entries"] and scope["metric_active_types"] == 43
              and scope["metric_observed_types"] == 38 and scope["zero_series_extra_types"] == 5
              and scope["diagnostic_entries"] == diag and scope["marker_matches"] == 0
              and scope["log_scanner_groups"] == 2 and scope["metric_scanner_groups"] == 2)
        for key in ("probe_sessions", "log_entries", "metric_active_types", "metric_observed_types",
                    "zero_series_extra_types", "marker_matches", "log_scanner_groups", "metric_scanner_groups",
                    "diagnostic_entries", "image_events", "kernel_events", "runtime_matches",
                    "metric_series", "metric_points"):
            _need(_count(scope[key]))
        _need(logs["observed"] is (diag == 0) and logs["log_coverage_complete"] is (diag == 0)
              and logs["marker_scan"] == "no_match" and _count(logs["unknown_categories"])
              and logs["unknown_categories"] == diag
              and logs["category_counts"]["unknown"] == diag
              and _count(logs["image_verification_count"], 1)
              and logs["image_verification_count"] == 1
              and _count(logs["kernel_boot_count"], 1) and logs["kernel_boot_count"] == 1
              and _count(logs["runtime_liveness_matches"], 1))
        _need(_count(logs["entries"], 1) and _count(logs["total_bytes"], 1))
        _keys(logs["category_counts"], _LOG_CATEGORIES)
        _need(all(_count(v) for v in logs["category_counts"].values())
              and sum(logs["category_counts"].values()) == logs["entries"])
        _keys(logs["details"], {"entries", "target_instance_entries", "diagnostic_log_entries",
                                "interruption_report_entries", "interruption_payload_entries",
                                "interruption_initial_diagnosis", "interruption_pending_diagnosis",
                                "interruption_complete", "other_unrecognized_log_id_entries",
                                "delayed_entries_300_seconds_or_more", "unclassified_or_malformed_entries"})
        ld = logs["details"]
        _need(all(_count(v) for v in ld.values()) and ld["entries"] == logs["entries"]
              and ld["diagnostic_log_entries"] == diag and ld["other_unrecognized_log_id_entries"] == 0
              and ld["interruption_report_entries"] == ld["interruption_payload_entries"] == 0
              and ld["interruption_initial_diagnosis"] == ld["interruption_pending_diagnosis"]
              == ld["interruption_complete"] == ld["unclassified_or_malformed_entries"] == 0)
        _keys(lc, {"observed", "refused", "log_rows", "log_suffix_hits"})
        _need(lc["observed"] is True and lc["refused"] is False and _count(lc["log_rows"], 1)
              and _count(lc["log_suffix_hits"], 1) and lc["log_suffix_hits"] <= lc["log_rows"]
              and lc["log_rows"] == ld["target_instance_entries"])
        checks = logs["marker_checks"]
        _need(type(checks) is list and len(checks) == 2 and all(
            type(c) is dict and set(c) == {"entries", "matches"}
            and type(c["entries"]) is int and c["entries"] == logs["entries"]
            and type(c["matches"]) is int and c["matches"] == 0 for c in checks))
        _need(metrics["observed"] is False and metrics["status"] == "incomplete"
              and metrics["metric_coverage_complete"] is False and metrics["active_instance_types"] == 43
              and metrics["observed_types"] == 38 and metrics["missing_type_count"] == 5
              and metrics["instance_id_confirmed"] is True and metrics["vm_name_confirmed"] is True
              and metrics["marker_scan"] == "no_match" and metrics["matches"] == 0
              and type(metrics["matches"]) is int and metrics["scanner_groups_checked"] == 2
              and type(metrics["scanner_groups_checked"]) is int
              and _count(metrics["series"], 1) and _count(metrics["points"], 1)
              and scope["metric_series"] == metrics["series"] and scope["metric_points"] == metrics["points"])
        _keys(mc, {"observed", "refused", "metric_rows", "metric_rows_with_points",
                   "metric_suffix_hits", "metric_points"})
        _need(mc["observed"] is True and mc["refused"] is False and _count(mc["metric_rows"], 1)
              and _count(mc["metric_rows_with_points"], 1)
              and mc["metric_rows"] == mc["metric_rows_with_points"] == metrics["series"]
              and _count(mc["metric_suffix_hits"], 1) and mc["metric_suffix_hits"] <= mc["metric_rows"]
              and _count(mc["metric_points"], 1) and mc["metric_points"] == metrics["points"])
        _need(type(metrics["network_counters"]) is dict and bool(metrics["network_counters"]))
        for sample in metrics["network_counters"].values():
            _keys(sample, {"samples", "nonzero"})
            _need(_count(sample["samples"]) and _count(sample["nonzero"])
                  and sample["nonzero"] <= sample["samples"])
        md = metrics["details"]
        _keys(md, {"series", "unknown_type_series", "unknown_label_series", "other_unapproved_label_series",
                   "unapproved_location_label_values", "unapproved_location_series", "protocol_icmpv6_series",
                   "protocol_udp_series", "protocol_other_series", "protocol_unknown_series"}
              | {f"offending_{k}_{s}" for k in _FLOWS for s in (
                  "series", "positive_points", "positive_points_by_minute")})
        _need(_count(md["series"], 1) and md["series"] == metrics["series"])
        for key, value in md.items():
            if key != "series" and key.endswith("by_minute"):
                _need(type(value) is list and len(value) == 60 and all(type(n) is int and n == 0 for n in value))
            elif key != "series":
                _need(type(value) is int and value == 0)
        for kind in _FLOWS:
            _need(type(timing["positive_offending_points"]) is dict
                  and type(timing["positive_offending_points_vs_runtime_prefix"]) is dict)
            for collection in (timing["positive_offending_points"],
                               timing["positive_offending_points_vs_runtime_prefix"]):
                _keys(collection, set(_FLOWS))
                _keys(collection[kind], set(_PHASES))
                _need(all(type(n) is int and n == 0 for n in collection[kind].values()))
        _need(timing["observed"] is True and _count(timing["port1_entries"], 1)
              and _count(timing["image_signal_span_seconds"]) and _count(timing["runtime_prefix_first_span_seconds"]))
        _need(timing["image_event_offset_seconds"] is None or _count(timing["image_event_offset_seconds"]))
        _need(timing["runtime_prefix_first_offset_seconds"] is None
              or _count(timing["runtime_prefix_first_offset_seconds"]))
        if timing["image_signal_span_seconds"] > 0:
            _need(timing["image_event_offset_seconds"] is None)
        if timing["runtime_prefix_first_span_seconds"] > 0:
            _need(timing["runtime_prefix_first_offset_seconds"] is None)
        _need(_count(scope["image_events"], 1) and scope["image_events"] == 1
              and scope["image_events"] == logs["image_verification_count"]
              and _count(scope["kernel_events"], 1) and scope["kernel_events"] == 1
              and scope["kernel_events"] == logs["kernel_boot_count"]
              and _count(scope["runtime_matches"], 1)
              and scope["runtime_matches"] == logs["runtime_liveness_matches"])
        return None
    except Exception:
        raise ValueError(_RETAINED_ERROR) from None


__all__ = ["require_serial_control", "require_retained_controls"]
