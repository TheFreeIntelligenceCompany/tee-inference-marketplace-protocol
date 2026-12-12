"""Check a TIMP acceptance run record against the decided case matrix.

Reads the acceptance matrix (`acceptance_cases.csv`, a mechanical
transcription of the review document's section 7) and a separate run
record JSON file, then reports completeness only. This tool does not
certify acceptance, enforce policy, or make security decisions, and it
never trusts a self-declared success field in the run record.

Usage:
    python3 check_acceptance.py RUN_RECORD.json [--cases CASES.csv]
                                              [--hardware-acceptance]

Run record format (JSON object with a "records" list, or a bare list):

    {
      "records": [
        {
          "id": "H01",                     // case id from the matrix
          "result": "pass",                // pass | fail | blocked | untested
          "revision": "abc123",            // tested software/hardware revision
          "profile": "strict-h100-tdx",    // acceptance profile name
          "evidence": "hardware",          // evidence type
          "observed": "...",               // observed outcome
          "artifact": "evidence/h01.json"  // sanitized artifact reference
        }
      ]
    }

Decided results ("pass" and "fail") must carry every evidence field
above. "blocked" and "untested" count as pending. Unknown keys are
ignored; an optional "expected" field is flagged when it disagrees with
the matrix.

Checks performed:

    * missing case ids (no well-formed record)
    * malformed records (not an object, bad id shape, bad result)
    * duplicate records for one case id
    * unknown ids not in the matrix
    * decided records with incomplete evidence fields
    * with --hardware-acceptance: "pass" records whose evidence type is
      not "hardware", and any case that did not record a hardware pass

Exit status: 0 complete, 1 incomplete or invalid records, 2 input error.
The JSON report on stdout carries per-result counts, the untested list
(every case still missing a decided result) and all problems.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path

ID_PATTERN = re.compile(r"^[HMPS][0-9]{2}$")
RESULTS = ("pass", "fail", "blocked", "untested")
DECIDED = ("pass", "fail")
PENDING = ("blocked", "untested")
EVIDENCE_FIELDS = ("revision", "profile", "evidence", "observed", "artifact")
HARDWARE_EVIDENCE = "hardware"
DEFAULT_CASES = Path(__file__).resolve().parent / "acceptance_cases.csv"


class CaseLoadError(Exception):
    """The acceptance matrix file is missing, unreadable, or malformed."""


def load_cases(path):
    """Load the case matrix CSV; raise CaseLoadError on any defect."""
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != ["id", "case", "expected"]:
                raise CaseLoadError(
                    f"{path}: header must be exactly 'id,case,expected'"
                )
            cases, seen = [], set()
            for lineno, row in enumerate(reader, start=2):
                if None in row:
                    raise CaseLoadError(f"{path}:{lineno}: unexpected extra fields")
                case_id = (row.get("id") or "").strip()
                name = (row.get("case") or "").strip()
                expected = (row.get("expected") or "").strip()
                if not ID_PATTERN.fullmatch(case_id):
                    raise CaseLoadError(f"{path}:{lineno}: bad case id {case_id!r}")
                if case_id in seen:
                    raise CaseLoadError(f"{path}:{lineno}: duplicate case id {case_id}")
                if not name or not expected:
                    raise CaseLoadError(f"{path}:{lineno}: empty case or expected")
                seen.add(case_id)
                cases.append({"id": case_id, "case": name, "expected": expected})
    except csv.Error as exc:
        raise CaseLoadError(f"{path}: invalid CSV: {exc}") from exc
    if not cases:
        raise CaseLoadError(f"{path}: no cases found")
    return cases


def load_run_records(path):
    """Load the run record JSON; raise ValueError on a bad top level."""
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        records = data.get("records")
        if not isinstance(records, list):
            raise ValueError("run record object must contain a 'records' list")
        return records
    raise ValueError("run record must be a JSON object with 'records' or a list")


def evaluate(cases, records, hardware_acceptance=False):
    """Return the completeness report for `records` against `cases`."""
    order = [case["id"] for case in cases]
    expected_by_id = {case["id"]: case["expected"] for case in cases}
    known = set(order)
    problems = []
    well_formed = {}

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            problems.append({
                "type": "malformed",
                "index": index,
                "detail": "record is not a JSON object",
            })
            continue
        raw_id = record.get("id")
        case_id = raw_id.strip() if isinstance(raw_id, str) else ""
        if not case_id:
            problems.append({
                "type": "malformed",
                "index": index,
                "detail": "record 'id' is missing or not a non-empty string",
            })
            continue
        if not ID_PATTERN.fullmatch(case_id):
            problems.append({
                "type": "malformed",
                "index": index,
                "id": case_id,
                "detail": "id does not match ^[HMPS][0-9]{2}$",
            })
            continue
        if case_id not in known:
            problems.append({
                "type": "unknown",
                "index": index,
                "id": case_id,
                "detail": "id is not in the acceptance matrix",
            })
            continue
        raw_result = record.get("result")
        result = raw_result.strip().lower() if isinstance(raw_result, str) else ""
        if result not in RESULTS:
            problems.append({
                "type": "malformed",
                "index": index,
                "id": case_id,
                "detail": f"result must be one of {list(RESULTS)}",
            })
            continue
        well_formed.setdefault(case_id, []).append(result)

        stated = record.get("expected")
        if stated is not None and (
            not isinstance(stated, str) or stated.strip() != expected_by_id[case_id]
        ):
            problems.append({
                "type": "expected_mismatch",
                "index": index,
                "id": case_id,
                "detail": "recorded expected outcome differs from the matrix",
            })
        if result in DECIDED:
            missing_fields = [
                field
                for field in EVIDENCE_FIELDS
                if not (isinstance(record.get(field), str) and record.get(field).strip())
            ]
            if missing_fields:
                problems.append({
                    "type": "incomplete_evidence",
                    "index": index,
                    "id": case_id,
                    "detail": "missing or empty: " + ", ".join(missing_fields),
                })
            if hardware_acceptance and result == "pass":
                evidence = record.get("evidence")
                evidence = evidence.strip().lower() if isinstance(evidence, str) else ""
                if evidence != HARDWARE_EVIDENCE:
                    problems.append({
                        "type": "non_hardware_pass",
                        "index": index,
                        "id": case_id,
                        "detail": "pass claims evidence type "
                        f"{evidence or 'missing'!r}, not 'hardware'",
                    })

    for case_id in order:
        entries = well_formed.get(case_id, [])
        if len(entries) > 1:
            problems.append({
                "type": "duplicate",
                "id": case_id,
                "detail": f"{len(entries)} records for one case",
            })

    result_counts = {name: 0 for name in (*RESULTS, "missing")}
    pending = []
    for case_id in order:
        entries = well_formed.get(case_id)
        if not entries:
            result_counts["missing"] += 1
            pending.append(case_id)
            problems.append({
                "type": "missing",
                "id": case_id,
                "detail": "no well-formed record for this case",
            })
            continue
        result = entries[0]
        result_counts[result] += 1
        if result in PENDING:
            pending.append(case_id)
            problems.append({
                "type": result,
                "id": case_id,
                "detail": "case has no decided result",
            })
        elif hardware_acceptance and result == "fail":
            problems.append({
                "type": "case_failed",
                "id": case_id,
                "detail": "case did not record a pass",
            })

    problem_counts = {}
    for problem in problems:
        problem_counts[problem["type"]] = problem_counts.get(problem["type"], 0) + 1

    return {
        "mode": "hardware-acceptance" if hardware_acceptance else "coverage",
        "complete": not problems,
        "cases_total": len(order),
        "records_total": len(records),
        "result_counts": result_counts,
        "problem_counts": problem_counts,
        "untested": pending,
        "missing": [case_id for case_id in order if case_id not in well_formed],
        "problems": problems,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="check_acceptance",
        description="Check a TIMP acceptance run record for completeness only.",
    )
    parser.add_argument("run_record", help="path to the JSON run record file")
    parser.add_argument(
        "--cases",
        default=str(DEFAULT_CASES),
        help="acceptance matrix CSV (default: acceptance_cases.csv next to this script)",
    )
    parser.add_argument(
        "--hardware-acceptance",
        action="store_true",
        help="require every case to record a pass backed by hardware evidence",
    )
    args = parser.parse_args(argv)

    try:
        cases = load_cases(Path(args.cases))
    except (OSError, CaseLoadError) as exc:
        print(f"check_acceptance: {exc}", file=sys.stderr)
        return 2
    try:
        records = load_run_records(Path(args.run_record))
    except (OSError, ValueError) as exc:
        print(f"check_acceptance: {exc}", file=sys.stderr)
        return 2

    report = evaluate(cases, records, hardware_acceptance=args.hardware_acceptance)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
