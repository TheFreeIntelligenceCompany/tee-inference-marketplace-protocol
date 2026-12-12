"""Tests for `check_acceptance` using synthetic cases and run records only.

No hardware, network, or real acceptance data is involved. A tiny synthetic
case matrix (4 cases) exercises the completeness checks; one test separately
verifies the shape of the shipped `acceptance_cases.csv` transcription.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import check_acceptance


CASES_CSV = """\
id,case,expected
H01,Approved synthetic hardware,Accept only the validated configuration.
M01,Approved synthetic model,Accept and verify identity.
P01,Synthetic privacy case,No marker in seller-accessible outputs.
S01,Synthetic settlement case,Credit the agreed seller.
"""

CASE_IDS = ("H01", "M01", "P01", "S01")


def _record(case_id, result="pass", **overrides):
    record = {
        "id": case_id,
        "result": result,
        "revision": "synthetic-rev",
        "profile": "synthetic-profile",
        "evidence": "hardware",
        "observed": "synthetic observation",
        "artifact": "synthetic-artifact",
    }
    record.update(overrides)
    return record


def _all_pass(**overrides):
    return {"records": [_record(cid, **overrides) for cid in CASE_IDS]}


class CheckAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.cases = self.dir / "cases.csv"
        self.cases.write_text(CASES_CSV)

    def _run(self, payload, *extra):
        path = self.dir / "run.json"
        if isinstance(payload, Path):
            path = payload
        elif isinstance(payload, str):
            path.write_text(payload)
        else:
            path.write_text(json.dumps(payload))
        out = io.StringIO()
        with redirect_stdout(out):
            code = check_acceptance.main(
                [str(path), "--cases", str(self.cases), *extra]
            )
        text = out.getvalue().strip()
        return code, json.loads(text) if text else None

    def _problem_types(self, report):
        return sorted(p["type"] for p in report["problems"])

    def test_complete_coverage(self):
        code, report = self._run(_all_pass())
        self.assertEqual(0, code)
        self.assertTrue(report["complete"])
        self.assertTrue(report["coverage_complete"])
        self.assertTrue(report["reported_all_passed"])
        self.assertEqual(4, report["result_counts"]["pass"])
        self.assertEqual([], report["untested"])
        self.assertEqual([], report["problems"])

    def test_missing_case(self):
        payload = {"records": [_record(cid) for cid in ("H01", "M01", "P01")]}
        code, report = self._run(payload)
        self.assertEqual(1, code)
        self.assertFalse(report["complete"])
        self.assertEqual(["S01"], report["missing"])
        self.assertEqual(["S01"], report["untested"])
        self.assertEqual(1, report["result_counts"]["missing"])

    def test_untested_result_is_incomplete(self):
        code, report = self._run(_all_pass(result="untested"))
        self.assertEqual(1, code)
        self.assertEqual(sorted(CASE_IDS), report["untested"])
        self.assertEqual(4, report["result_counts"]["untested"])

    def test_blocked_result_is_incomplete(self):
        code, report = self._run(_all_pass(result="blocked"))
        self.assertEqual(1, code)
        self.assertEqual(sorted(CASE_IDS), report["untested"])
        self.assertEqual(4, report["result_counts"]["blocked"])

    def test_fail_result_is_decided_not_untested(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[3]["result"] = "fail"
        code, report = self._run({"records": records})
        self.assertEqual(0, code)
        self.assertTrue(report["complete"])
        self.assertEqual(1, report["result_counts"]["fail"])
        self.assertEqual([], report["untested"])

    def test_duplicate_id(self):
        records = [_record(cid) for cid in CASE_IDS]
        records.append(_record("H01"))
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertIn("duplicate", self._problem_types(report))
        self.assertEqual(1, report["problem_counts"]["duplicate"])

    def test_unknown_id(self):
        records = [_record(cid) for cid in CASE_IDS]
        records.append(_record("H99"))
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertIn("unknown", self._problem_types(report))

    def test_malformed_records(self):
        records = [
            _record("H01"),
            "M01 is not an object",
            {"id": "p01", "result": "pass"},
            {"id": "S1", "result": "pass"},
            {"id": "M01"},
        ]
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertEqual(4, report["problem_counts"]["malformed"])
        for cid in ("M01", "P01", "S01"):
            self.assertIn(cid, report["missing"])

    def test_missing_result_field_is_malformed(self):
        records = [_record(cid) for cid in CASE_IDS]
        del records[0]["result"]
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertIn("malformed", self._problem_types(report))

    def test_pass_with_incomplete_evidence(self):
        records = [_record(cid) for cid in CASE_IDS]
        del records[0]["artifact"]
        records[1]["observed"] = ""
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertEqual(2, report["problem_counts"]["incomplete_evidence"])

    def test_software_evidence_pass_completes_coverage(self):
        code, report = self._run(_all_pass(evidence="software"))
        self.assertEqual(0, code)
        self.assertTrue(report["complete"])

    def test_software_evidence_pass_fails_hardware_acceptance(self):
        code, report = self._run(_all_pass(evidence="software"), "--hardware-acceptance")
        self.assertEqual(1, code)
        self.assertEqual(4, report["problem_counts"]["non_hardware_pass"])

    def test_hardware_acceptance_all_pass(self):
        code, report = self._run(_all_pass(), "--hardware-acceptance")
        self.assertEqual(0, code)
        self.assertTrue(report["complete"])
        self.assertEqual("hardware-acceptance", report["mode"])

    def test_hardware_acceptance_rejects_combined_revision_or_profile(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[0]["revision"] = "rev-a"
        records[1]["revision"] = "rev-b"
        records[2]["profile"] = "profile-b"
        code, report = self._run({"records": records}, "--hardware-acceptance")
        self.assertEqual(1, code)
        self.assertFalse(report["complete"])
        self.assertFalse(report["coverage_complete"])
        self.assertFalse(report["reported_all_passed"])
        self.assertEqual([], report["untested"])
        self.assertIn("revision_mismatch", self._problem_types(report))
        self.assertIn("profile_mismatch", self._problem_types(report))

    def test_coverage_completeness_is_distinct_from_all_passed(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[0]["result"] = "fail"
        code, report = self._run({"records": records})
        self.assertEqual(0, code)
        self.assertTrue(report["coverage_complete"])
        self.assertFalse(report["reported_all_passed"])

    def test_invalid_passes_are_untested_and_expected_is_always_reported(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[0].pop("expected", None)
        records[1]["artifact"] = ""
        records[2]["expected"] = "made up"
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertEqual(["M01", "P01"], report["untested"])
        matrix = {case["id"]: case for case in report["matrix"]}
        self.assertEqual("Accept only the validated configuration.", matrix["H01"]["expected"])
        self.assertEqual("synthetic observation", matrix["H01"]["observed"])
        self.assertEqual("synthetic-artifact", matrix["H01"]["artifact"])

    def test_conflicting_duplicates_are_untested_independent_of_order(self):
        records = [_record(cid) for cid in CASE_IDS]
        conflict = _record("H01", result="fail")
        for candidate in (records + [conflict], [conflict] + records):
            code, report = self._run({"records": candidate})
            self.assertEqual(1, code)
            self.assertIn("H01", report["untested"])

    def test_invalid_utf8_cases_csv_is_input_error(self):
        path = self.dir / "invalid-utf8.csv"
        path.write_bytes(b"id,case,expected\nH01,\xff,Accept\n")
        run = self.dir / "run.json"
        run.write_text(json.dumps(_all_pass()))
        out = io.StringIO()
        with redirect_stdout(out):
            code = check_acceptance.main(
                [str(run), "--cases", str(path)]
            )
        self.assertEqual(2, code)
        self.assertEqual("", out.getvalue())

    def test_hardware_acceptance_rejects_failed_case(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[0]["result"] = "fail"
        code, report = self._run({"records": records}, "--hardware-acceptance")
        self.assertEqual(1, code)
        self.assertIn("case_failed", self._problem_types(report))

    def test_hardware_acceptance_checks_failed_case_configuration(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[0].update(result="fail", revision="failed-rev", profile="failed-profile")
        code, report = self._run({"records": records}, "--hardware-acceptance")
        self.assertEqual(1, code)
        self.assertIn("revision_mismatch", self._problem_types(report))
        self.assertIn("profile_mismatch", self._problem_types(report))

    def test_self_declared_success_is_ignored(self):
        payload = {
            "status": "success",
            "complete": True,
            "records": [_record("H01")],
        }
        code, report = self._run(payload)
        self.assertEqual(1, code)
        self.assertFalse(report["complete"])
        self.assertEqual(3, report["result_counts"]["missing"])

    def test_top_level_list_of_records(self):
        code, report = self._run([_record(cid) for cid in CASE_IDS])
        self.assertEqual(0, code)
        self.assertTrue(report["complete"])

    def test_expected_mismatch_is_flagged(self):
        records = [_record(cid) for cid in CASE_IDS]
        records[0]["expected"] = "A different, made-up expectation."
        code, report = self._run({"records": records})
        self.assertEqual(1, code)
        self.assertIn("expected_mismatch", self._problem_types(report))

    def test_invalid_json_is_input_error(self):
        path = self.dir / "broken.json"
        path.write_text("{not json")
        code, report = self._run(path)
        self.assertEqual(2, code)
        self.assertIsNone(report)

    def test_missing_file_is_input_error(self):
        code, report = self._run(self.dir / "nonexistent.json")
        self.assertEqual(2, code)
        self.assertIsNone(report)

    def test_run_record_without_records_key_is_input_error(self):
        code, report = self._run({"runs": []})
        self.assertEqual(2, code)


class ShippedMatrixTest(unittest.TestCase):
    """The shipped CSV must be a clean transcription of the 49 planned cases."""

    def test_acceptance_cases_csv_shape(self):
        path = Path(__file__).resolve().parent / "acceptance_cases.csv"
        cases = check_acceptance.load_cases(path)
        self.assertEqual(49, len(cases))
        self.assertEqual(49, len({c["id"] for c in cases}))
        self.assertEqual(
            ["H"] * 11 + ["M"] * 12 + ["P"] * 12 + ["S"] * 14,
            [c["id"][0] for c in cases],
        )
        self.assertEqual(
            [f"{p}{i:02d}" for p, n in (("H", 11), ("M", 12), ("P", 12), ("S", 14))
             for i in range(1, n + 1)],
            [c["id"] for c in cases],
        )
        for case in cases:
            self.assertTrue(case["case"])
            self.assertTrue(case["expected"])


if __name__ == "__main__":
    unittest.main()
