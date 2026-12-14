"""Count observations for a synthetic boot. Never interpret a clean scan as certification.

Supply the two success records from the trusted local buyer via stdin.
This program checks consistency only. It cannot authenticate a saved JSON file.
The supplementary ``controls`` mode does not replace the strict ``serial`` and
``retained`` reviews; callers must run those modes separately.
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
from private_public_controls import check_controls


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


def _run(argv, stream):
    parser = _Arguments(allow_abbrev=False, add_help=False)
    parser.add_argument("mode", choices=("serial", "retained", "controls"))
    parser.add_argument("--details", action="store_true")
    for flag in ("project", "project-number", "zone", "name", "instance", "runtime", "start", "end"):
        parser.add_argument("--" + flag, required=True)
    scope = vars(parser.parse_args(argv))
    mode = scope.pop("mode")
    details = scope.pop("details")
    if details and mode != "retained":
        raise ValueError
    runtime = scope.pop("runtime")
    if not re.fullmatch("sha256:[a-f0-9]{64}", runtime):
        raise ValueError
    raw = stream.read(4097)
    if len(raw) > 4096 or raw.count(b"\n") != 2 or not raw.endswith(b"\n"):
        raise ValueError
    first, second = map(_parse_export, raw[:-1].split(b"\n"))
    confirm_probes(first, second)
    groups = marker_groups(first)
    cloud = BootExports(**scope)
    project, name, zone = scope["project"], scope["name"], scope["zone"]
    window = dict(project=project, instance=scope["instance"], start=scope["start"], end=scope["end"])

    def serial():
        r = review_boot_serial(proof=first, responses=cloud.serial(), project=project,
                               zone=zone, name=name, runtime=runtime)
        ok = (r["liveness_observed"] is True and r["runtime_observed"] is True
              and r["matches"] == 0 and r["scanner_groups_checked"] == 2)
        return dict(observed=ok, **r)

    def logs():
        entries = cloud.logs()
        r = review_boot_logs(entries=entries, runtime=runtime, groups=groups, **window)
        ok = (r["log_coverage_complete"] is True and r["entries"] > 0
              and r["marker_checks"] == [{"entries": r["entries"], "matches": 0}] * 2)
        report = dict(observed=ok, **r)
        if details:
            _add_details(report, lambda: log_details(entries, **window))
        return report

    def metrics():
        descriptors, pages = cloud.metrics()
        def supplement():
            return metric_details(pages, zone=zone, name=name, **window)

        try:
            r = review_boot_metrics(proof=first, descriptors=descriptors, pages=pages,
                                    zone=zone, name=name, **window)
        except ScannedMetricsRefused:
            if not details:
                raise
            return _add_details({"observed": False, "refused": True}, supplement)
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
        return {"serial": _observe(serial)}
    if mode == "controls":
        return {"controls": _observe(controls)}
    return {"logs": _observe(logs, details=details), "metrics": _observe(metrics, details=details)}


def main(argv=None, *, stream=None):
    try:
        result = _run(argv, sys.stdin.buffer if stream is None else stream)
    except Exception:
        result = {"input": {"observed": False, "refused": True}}
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0 if all(item["observed"] is True for item in result.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
