"""Wallet-free buyer review of one fresh, pinned H100 proof.

Only local observations leave this command. No report can be supplied as
approval, and the verifier is never run a second time to fill missing fields.
"""

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

import private_gpu_policy
import private_restart
from qwen_link import encode


_SCHEMA = "timp.private.gpu-review.v1"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SESSION_FIELDS = (
    "runtime", "model", "profile_sha256", "policy_sha256", "settings_sha256",
    "challenge_sha256", "certificate_sha256", "instance_name_sha256", "instance_id_sha256",
)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _session(pin, review, summary, report):
    private_restart._validate_summary(summary)
    name, instance_id = pin.split(":")
    if (report["proof"] != "accepted" or report["controls"] != private_restart._CONTROLS
            or report["ref"] != summary["proof_sha256"]
            or review.proof_sha256 != summary["proof_sha256"]
            or summary["instance_name_sha256"] != _sha(name.encode("ascii"))
            or summary["instance_id_sha256"] != _sha(instance_id.encode("ascii"))
            or review.shared_claim_checks is not True or review.strict_claim_checks is not True
            or not review.signals or any(flag is not True for flag in review.signals.values())
            or review.evidence_sha256 is None or review.nonce_sha256 is None):
        raise ValueError("incomplete review binding")
    return {key: summary[key] for key in _SESSION_FIELDS}


def _observe(pin, criteria):
    review = private_gpu_policy.GPUReview()
    try:
        details = private_restart._observe_details(pin, _gpu_review=review)
        session = _session(pin, review, *details)
    except Exception:
        # A refusal, an unavailable verifier and a missing close are each
        # incomplete. Never serialize exception text or any raw vendor fields.
        session = details = None

    for value in (review.proof_sha256, review.evidence_sha256, review.nonce_sha256):
        if value is not None and (type(value) is not str or not _DIGEST.fullmatch(value)):
            raise ValueError("invalid review digest")
    checks = (review.shared_claim_checks, review.strict_claim_checks)
    flags = review.signals
    if flags is None:
        if checks != (None, None):
            raise ValueError("missing review signals")
    elif (type(flags) is not dict or flags.keys() != private_gpu_policy._signals({}).keys()
          or any(type(v) is not bool and not (type(v) is str and v in ("missing", "invalid"))
                 for v in flags.values())
          or any(type(v) is not bool for v in checks)):
        raise ValueError("invalid review signals")
    return {
        "schema": _SCHEMA, "criteria_sha256": criteria,
        "outcome": "observed" if session is not None else "incomplete",
        "proof_sha256": review.proof_sha256, "evidence_sha256": review.evidence_sha256,
        "nonce_sha256": review.nonce_sha256, "signals": flags,
        "shared_claim_checks": review.shared_claim_checks,
        "strict_claim_checks": review.strict_claim_checks,
        "session": session,
    }, details


def _write_review(path, pin, criteria):
    # Reserve a new private file before contacting a worker. An interrupted
    # write is preserved, never treated as a successful record or overwritten.
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError("private output directory required")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(path.name, flags, 0o600, dir_fd=directory)
        try:
            os.fchmod(fd, 0o600)
            record, details = _observe(pin, criteria)
            raw = encode(record)
            view = memoryview(raw)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise OSError("review write failed")
                view = view[count:]
            os.fsync(fd)
            saved = os.fstat(fd)
            named = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            if (not os.path.samestat(saved, named) or saved.st_nlink != 1
                    or saved.st_size != len(raw) or stat.S_IMODE(saved.st_mode) != 0o600):
                raise OSError("review output changed")
        finally:
            os.close(fd)
        os.fsync(directory)
    finally:
        os.close(directory)
    return record["outcome"], _sha(raw), details


def record_baseline_proof(pin: str, output: Path):
    """Persist the first closed probe and retain its full identity for replacement."""
    import private_release

    private_release.release_plan()
    outcome, _, details = _write_review(output, pin, private_release._PLAN_SHA256)
    if outcome != "observed" or details is None:
        raise ValueError("incomplete first proof")
    return details


class _Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise ValueError("invalid review command")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--expected-instance", required=True)
    parser.add_argument("--criteria-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    try:
        args = parser.parse_args(argv)
        pin = private_restart._required_pin(args.expected_instance)
        if not _DIGEST.fullmatch(args.criteria_sha256):
            raise ValueError("invalid criteria digest")
        outcome, checksum, _ = _write_review(args.output, pin, args.criteria_sha256)
    except Exception:
        print("No complete GPU review record. Preserve any partial file.", file=sys.stderr)
        return 1
    print(encode({"outcome": outcome, "sha256": checksum}).decode("ascii"))
    return 0 if outcome == "observed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
