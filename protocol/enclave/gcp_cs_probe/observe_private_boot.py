"""Count observations for a synthetic boot. Never interpret a clean scan as certification.

Supply the two success records from the trusted local buyer via stdin.
This program checks consistency only. It cannot authenticate a saved JSON file.
The supplementary ``controls`` mode does not replace the strict ``serial`` and
``retained`` reviews; callers must run those modes separately.
Use --channel-controls with serial or retained --details to check each public
marker on the same exports used for private-marker checks. A public hit never
overrides an incomplete private review. For a synthetic paid run, --orders N
requires a third line containing an array of N different marker digests.
--h100-scope adds the separate target-specific diagnostic to the retained report.
The original all-types and all-category verdicts still determine strict coverage.
"""
import argparse
import json
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from private_boot_exports import BootExports
from private_boot_logs import review_boot_logs
from private_boot_observation import (
    ScannedMetricsRefused, confirm_probes, marker_groups, review_boot_metrics, review_boot_serial,
)
from private_log_scan import MarkerDetected, _parse_export
from private_observation_details import log_details, metric_details
from private_public_controls import check_control_channels, check_controls


class _Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid observation arguments")


def _observe(check, *, details=False):
    try:
        return check()
    except Exception as exc:
        # Never echo exceptions, source locations or the matched record.
        refused = {"observed": False, "refused": True}
        if details:
            refused["marker_scan"] = "match" if isinstance(exc, MarkerDetected) else "incomplete"
        return refused


def _add_details(report, summarize):
    # This supplement cannot promote a refusal or confer coverage. Only
    # summarize rows for which both marker scans have already succeeded.
    report["marker_scan"] = "no_match"
    try:
        report["details"] = summarize()
    except Exception:
        report["details"] = {"refused": True}
    return report


def _valid_timing_summary(value):
    fields = {
        "port1_entries", "image_event_offset_seconds", "image_signal_span_seconds",
        "runtime_prefix_first_offset_seconds", "runtime_prefix_first_span_seconds",
        "positive_offending_points", "positive_offending_points_vs_runtime_prefix",
    }
    if type(value) is not dict or set(value) != fields:
        return False
    if type(value["port1_entries"]) is not int or value["port1_entries"] <= 0:
        return False
    for key in ("image_event_offset_seconds", "runtime_prefix_first_offset_seconds",
                "runtime_prefix_first_span_seconds"):
        number = value[key]
        if number is not None and (type(number) is not int or number < 0):
            return False
    image_span = value["image_signal_span_seconds"]
    if type(image_span) is not int or image_span < 0:
        return False
    if image_span > 0 and value["image_event_offset_seconds"] is not None:
        return False
    runtime_span = value["runtime_prefix_first_span_seconds"]
    runtime_offset = value["runtime_prefix_first_offset_seconds"]
    if ((runtime_span is None) != (runtime_offset is None and
                                  value["positive_offending_points_vs_runtime_prefix"] is None)
            or (runtime_offset is not None and runtime_span != 0)):
        return False
    phase_fields = {"before", "overlap_or_touch", "after", "total"}
    collections = (value["positive_offending_points"],
                   value["positive_offending_points_vs_runtime_prefix"])
    if type(collections[0]) is not dict:
        return False
    for index, collection in enumerate(collections):
        if collection is None:
            if index == 0 or runtime_span is not None:
                return False
            continue
        if type(collection) is not dict or set(collection) != {
                "connection", "egress_bytes", "egress_packets"}:
            return False
        for counts in collection.values():
            if (type(counts) is not dict or set(counts) != phase_fields
                    or any(type(count) is not int or count < 0 for count in counts.values())
                    or counts["total"] != sum(counts[field] for field in phase_fields - {"total"})):
                return False
    return True


def _summarize_timing(**kwargs):
    from private_boot_timing import summarize_timing
    return summarize_timing(**kwargs)


def _h100_scope(**kwargs):
    from private_h100_scope import review_h100_scope
    return review_h100_scope(**kwargs)


def _order_retained(**kwargs):
    from private_order_observation import review_order_retained
    return review_order_retained(**kwargs)


def _order_serial(**kwargs):
    from private_order_observation import review_order_serial
    return review_order_serial(**kwargs)


def _order_tags(data, expected, groups):
    tags = _parse_export(data)
    if (type(tags) is not list or len(tags) != expected
            or any(type(t) is not str or not re.fullmatch("[0-9a-f]{64}", t)
                   or t == "0" * 64 for t in tags)
            or len(set(tags)) != expected or not set(tags).isdisjoint(set().union(*groups))):
        raise ValueError
    return tags


def _paid_result(check):
    def report():
        counts = check()
        if type(counts.get("matches")) is not int or counts["matches"] != 0:
            raise ValueError
        return {**counts, "observed": True, "marker_scan": "no_match"}
    return _observe(report, details=True)


def _run(argv, stream):
    parser = _Arguments(allow_abbrev=False, add_help=False)
    parser.add_argument("mode", choices=("serial", "retained", "controls"))
    parser.add_argument("--details", action="store_true")
    parser.add_argument("--timing", action="store_true")
    parser.add_argument("--channel-controls", action="store_true")
    parser.add_argument("--h100-scope", action="store_true")
    parser.add_argument("--orders", choices=tuple("12345678"))
    for flag in ("project", "project-number", "zone", "name", "instance", "runtime", "start", "end"):
        parser.add_argument("--" + flag, required=True)
    scope = vars(parser.parse_args(argv))
    mode = scope.pop("mode")
    details = scope.pop("details")
    timing = scope.pop("timing")
    channels = scope.pop("channel_controls")
    target = scope.pop("h100_scope")
    orders = scope.pop("orders")
    if target and not (mode == "retained" and details and channels):
        raise ValueError
    if orders and not channels:
        raise ValueError
    if channels and not (mode == "serial" or (mode == "retained" and details)):
        raise ValueError
    if (details and mode != "retained") or (timing and (mode != "retained" or not details)):
        raise ValueError
    runtime = scope.pop("runtime")
    if not re.fullmatch("sha256:[a-f0-9]{64}", runtime):
        raise ValueError
    raw = stream.read(4097)
    if len(raw) > 4096 or raw.count(b"\n") != (3 if orders else 2) or not raw.endswith(b"\n"):
        raise ValueError
    lines = raw[:-1].split(b"\n")
    first, second = map(_parse_export, lines[:2])
    confirm_probes(first, second)
    groups = marker_groups(first)
    tags = _order_tags(lines[2], int(orders), groups) if orders else None
    cloud = BootExports(**scope)
    project, name, zone = scope["project"], scope["name"], scope["zone"]
    window = dict(project=project, instance=scope["instance"], start=scope["start"], end=scope["end"])

    # Report controls on the actual returned channels. Never reconstruct a
    # missing console from log copies or re-fetch a different snapshot.
    console = None
    order_console = None
    reviewed = dict(project=project, zone=zone, name=name, instance=scope["instance"],
                    runtime=runtime, first=first, second=second)

    def public_checks(*, responses=None, entries=None, pages=None):
        return check_control_channels(
            project=project, zone=zone, name=name, instance=scope["instance"],
            runtime=runtime, responses=responses, entries=entries, pages=pages,
        )

    def serial():
        nonlocal console, order_console
        responses = cloud.serial()
        if orders:
            order_console = responses
        r = review_boot_serial(proof=first, responses=responses, project=project,
                               zone=zone, name=name, runtime=runtime)
        if channels and r["matches"] == 0 and r["scanner_groups_checked"] == 2:
            console = responses
        ok = (r["liveness_observed"] is True and r["runtime_observed"] is True
              and r["matches"] == 0 and r["scanner_groups_checked"] == 2)
        return dict(observed=ok, **r)

    log_scan_clean = False
    metric_scan_clean = False
    retained_entries = None
    retained_pages = None
    retained_descriptors = None

    def logs():
        nonlocal log_scan_clean, retained_entries
        entries = cloud.logs()
        retained_entries = entries if timing or channels else None
        r = review_boot_logs(entries=entries, runtime=runtime, groups=groups, **window)
        log_scan_clean = (r.get("entries", 0) > 0
                          and r.get("marker_checks") == [
                              {"entries": r.get("entries"), "matches": 0}] * 2)
        ok = (r["log_coverage_complete"] is True and r["entries"] > 0
              and r["marker_checks"] == [{"entries": r["entries"], "matches": 0}] * 2)
        report = dict(observed=ok, **r)
        if details:
            _add_details(report, lambda: log_details(entries, **window))
        return report

    def metrics():
        nonlocal metric_scan_clean, retained_pages, retained_descriptors
        descriptors, pages = cloud.metrics()
        if target or orders:
            retained_descriptors = descriptors
        retained_pages = pages if timing or channels else None
        def supplement():
            return metric_details(pages, zone=zone, name=name, **window)

        try:
            r = review_boot_metrics(proof=first, descriptors=descriptors, pages=pages,
                                    zone=zone, name=name, **window)
        except ScannedMetricsRefused:
            metric_scan_clean = True
            if not details:
                raise
            return _add_details({"observed": False, "refused": True}, supplement)
        metric_scan_clean = (r.get("scanner_groups_checked") == 2 and r.get("matches") == 0)
        ok = (r["metric_coverage_complete"] is True and r["missing_type_count"] == 0
              and r["instance_id_confirmed"] is True and r["vm_name_confirmed"] is True
              and r["matches"] == 0 and r["scanner_groups_checked"] == 2
              and r["points"] > 0 and r["status"] == "complete")
        report = dict(observed=ok, **r)
        if details:
            if r["scanner_groups_checked"] == 2:
                _add_details(report, supplement)
            else:
                report["marker_scan"] = "incomplete"
        return report

    def controls():
        responses = cloud.serial()
        entries = cloud.logs()
        _descriptors, pages = cloud.metrics()
        result = check_controls(
            project=project, zone=zone, name=name, instance=scope["instance"],
            runtime=runtime, entries=entries, pages=pages, responses=responses,
        )
        return {"observed": result["complete"] is True, **result}

    if mode == "serial":
        reports = {"serial": _observe(serial, details=channels)}
        if orders:
            reports["orders"] = _paid_result(lambda: _order_serial(
                responses=order_console, fingerprints=tags, **reviewed))
        if channels:
            reports["serial_control"] = _observe(lambda: public_checks(responses=console)["serial"])
        return reports
    if mode == "controls":
        return {"controls": _observe(controls)}
    log_report = _observe(logs, details=details)
    metric_report = _observe(metrics, details=details)
    reports = {"logs": log_report, "metrics": metric_report}
    if channels:
        results = _observe(lambda: public_checks(
            entries=retained_entries if log_scan_clean else None,
            pages=retained_pages if metric_scan_clean else None,
        ))
        for channel in ("logs", "metrics"):
            reports[channel + "_control"] = results.get(channel, {"observed": False, "refused": True})
    if target or orders:
        sample = dict(entries=retained_entries, descriptors=retained_descriptors,
                      pages=retained_pages, start=scope["start"], end=scope["end"], **reviewed)
        if orders:
            reports["orders"] = _paid_result(
                lambda: _order_retained(fingerprints=tags, **sample))
        if target:
            def target_report():
                summary = _h100_scope(**sample)
                return {**summary, "observed": summary["scope_observed"] is True}
            reports["h100_scope"] = _observe(target_report, details=True)
    if timing:
        if log_scan_clean and metric_scan_clean:
            def summarize():
                return _summarize_timing(
                    entries=retained_entries, pages=retained_pages, project=project, zone=zone,
                    instance=scope["instance"], name=name, start=scope["start"],
                    end=scope["end"], runtime=runtime,
                )

            timing_report = _observe(summarize)
            if not _valid_timing_summary(timing_report):
                timing_report = {"observed": False, "refused": True}
            else:
                timing_report = {"observed": True, **timing_report}
            reports["timing"] = timing_report
        else:
            reports["timing"] = {"observed": False, "refused": True}
    return reports


def main(argv=None, *, stream=None):
    try:
        result = _run(argv, sys.stdin.buffer if stream is None else stream)
    except Exception:
        result = {"input": {"observed": False, "refused": True}}
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0 if all(item["observed"] is True for item in result.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
