"""Buyer-local gate for a same-boot no-order baseline and later replacement."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
import time

import private_restart
import private_unfunded_probe
from private_instance_pin import validate_expected_instance
from private_release import release_plan
from private_transport import validate_boot_fingerprints


_SCHEMA = "timp.private.baseline.v1"
_BASELINE_FIELDS = {"schema", "instance", "started", "finished", "first", "refusal", "second"}
_SESSION_FIELDS = frozenset((
    "challenge_sha256", "observation_id_sha256", "generation_sha256", "box_sha256",
    "meter_sha256", "signer_sha256", "proof_sha256", "settings_sha256",
))
_SAME_BOOT_FIELDS = (
    *private_restart._STATIC_FIELDS, "instance_name_sha256", "instance_id_sha256",
    "certificate_sha256", "spki_sha256", "boot_fingerprints",
)
_PROOF_FIELDS = {
    "proof", "controls", "ref", "probe_close_roundtrip_ms", "boot_fingerprints",
}
_REFUSAL_FIELDS = {"status", "proof_digest", "boot_fingerprints", "channel"}
_CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
_BOOT_FIELDS = ("P05", "P06", "P07")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _instance_hashes(instance: str) -> tuple[str, str]:
    name, instance_id = instance.split(":", 1)
    return _hash(name.encode("ascii")), _hash(instance_id.encode("ascii"))


def _release_name(kind: str) -> str:
    plan = release_plan()
    controls = plan.get("controls") if type(plan) is dict else None
    target = controls.get(kind) if type(controls) is dict else None
    name = target.get("name") if type(target) is dict else None
    if type(name) is not str or not name:
        raise ValueError("baseline target is unavailable")
    return name


def _proof_report(value: object, identity: dict) -> tuple[dict, dict[str, str]]:
    if type(value) is not dict or set(value) != _PROOF_FIELDS:
        raise ValueError
    if type(value["proof"]) is not str or value["proof"] != "accepted" \
            or type(value["controls"]) is not list \
            or value["controls"] != _CONTROLS:
        raise ValueError
    reference = value["ref"]
    elapsed = value["probe_close_roundtrip_ms"]
    if (type(reference) is not str or _HEX_64.fullmatch(reference) is None
            or reference == "0" * 64 or reference != identity["proof_sha256"]
            or type(elapsed) is not int or not 0 < elapsed <= 128_000):
        raise ValueError
    fingerprints = validate_boot_fingerprints(value["boot_fingerprints"])
    expected = {
        label: _hash(bytes.fromhex(fingerprints[label])) for label in _BOOT_FIELDS
    }
    if identity["boot_fingerprints"] != expected:
        raise ValueError
    return value, fingerprints


def _refusal_result(value: object, identity: dict) -> tuple[dict, dict[str, str]]:
    if type(value) is not dict or set(value) != _REFUSAL_FIELDS:
        raise ValueError
    if type(value["status"]) is not str or value["status"] != "unfunded_channel_confirmed":
        raise ValueError
    proof_digest = value["proof_digest"]
    channel = value["channel"]
    if (type(proof_digest) is not str or _HEX_64.fullmatch(proof_digest) is None
            or proof_digest == "0" * 64 or proof_digest != identity["proof_sha256"]
            or type(channel) is not str or _HEX_64.fullmatch(channel) is None
            or channel == "0" * 64):
        raise ValueError
    fingerprints = validate_boot_fingerprints(value["boot_fingerprints"])
    expected = {
        label: _hash(bytes.fromhex(fingerprints[label])) for label in _BOOT_FIELDS
    }
    if identity["boot_fingerprints"] != expected:
        raise ValueError
    return value, fingerprints


def _require_same_boot_and_sessions(identities: list[dict]) -> None:
    first = identities[0]
    if any(any(item[field] != first[field] for field in _SAME_BOOT_FIELDS)
           for item in identities[1:]):
        raise ValueError
    for field in _SESSION_FIELDS:
        values = [item[field] for item in identities]
        if len(set(values)) != len(identities):
            raise ValueError
    meter = {item["meter_sha256"] for item in identities}
    signer = {item["signer_sha256"] for item in identities}
    if len(meter) != len(identities) or len(signer) != len(identities) or meter & signer:
        raise ValueError


def validate_baseline(value: object) -> dict:
    """Validate the complete canonical three-session record without mutation."""
    try:
        if (type(value) is not dict or set(value) != _BASELINE_FIELDS
                or type(value["schema"]) is not str or value["schema"] != _SCHEMA):
            raise ValueError
        instance = validate_expected_instance(value["instance"])
        if instance is None or instance.split(":", 1)[0] != _release_name("h100"):
            raise ValueError
        started, finished = value["started"], value["finished"]
        if (type(started) is not int or type(finished) is not int
                or not 0 < started <= finished or finished - started > 2100):
            raise ValueError
        sections = (value["first"], value["refusal"], value["second"])
        if any(type(section) is not dict for section in sections):
            raise ValueError
        if (set(sections[0]) != {"identity", "proof"}
                or set(sections[1]) != {"identity", "result"}
                or set(sections[2]) != {"identity", "proof"}):
            raise ValueError

        identities = [section["identity"] for section in sections]
        for identity in identities:
            private_restart._validate_summary(identity)
        expected_name, expected_id = _instance_hashes(instance)
        if any(identity["instance_name_sha256"] != expected_name
               or identity["instance_id_sha256"] != expected_id
               for identity in identities):
            raise ValueError

        _first, first_boot = _proof_report(sections[0]["proof"], identities[0])
        _refusal, refusal_boot = _refusal_result(sections[1]["result"], identities[1])
        _second, second_boot = _proof_report(sections[2]["proof"], identities[2])
        if first_boot != refusal_boot or first_boot != second_boot:
            raise ValueError
        _require_same_boot_and_sessions(identities)

        return {
            "schema": _SCHEMA,
            "instance": instance,
            "started": started,
            "finished": finished,
            "first": {"identity": identities[0], "proof": sections[0]["proof"]},
            "refusal": {"identity": identities[1], "result": sections[1]["result"]},
            "second": {"identity": identities[2], "proof": sections[2]["proof"]},
        }
    except Exception:
        raise ValueError("baseline record is invalid") from None


def collect_baseline(expected_instance: str, *, review_path: Path | None = None) -> dict:
    """Collect two closed proof sessions around the confirmed no-funds probe."""
    try:
        expected_instance = validate_expected_instance(expected_instance)
        if (expected_instance is None
                or expected_instance.split(":", 1)[0] != _release_name("h100")):
            raise ValueError
        started = int(time.time())
        if review_path is None:
            first_identity, first_proof = private_restart.record_observation_details(expected_instance)
        else:
            from private_gpu_review import record_baseline_proof
            first_identity, first_proof = record_baseline_proof(expected_instance, review_path)
        refusal_result, refusal_identity = private_unfunded_probe.run_with_summary(expected_instance)
        second_identity, second_proof = private_restart.record_observation_details(expected_instance)
        value = {
            "schema": _SCHEMA,
            "instance": expected_instance,
            "started": started,
            "finished": int(time.time()),
            "first": {"identity": first_identity, "proof": first_proof},
            "refusal": {"identity": refusal_identity, "result": refusal_result},
            "second": {"identity": second_identity, "proof": second_proof},
        }
        return validate_baseline(value)
    except Exception:
        raise ValueError("baseline collection failed") from None


def verify_replacement(baseline: object, summary: object, expected_instance: str) -> None:
    """Require a fresh, buyer-verified replacement identity versus all baseline sessions."""
    try:
        baseline = validate_baseline(baseline)
        expected_instance = validate_expected_instance(expected_instance)
        if (expected_instance is None
                or expected_instance.split(":", 1)[0] != _release_name("purchase")):
            raise ValueError
        private_restart._validate_summary(summary)
        expected_name, expected_id = _instance_hashes(expected_instance)
        if (summary["instance_name_sha256"] != expected_name
                or summary["instance_id_sha256"] != expected_id):
            raise ValueError
        for key in ("first", "refusal", "second"):
            private_restart.compare_summaries(baseline[key]["identity"], summary)
    except Exception:
        raise ValueError("replacement identity is invalid") from None


def main(argv: list[str] | None = None) -> int:
    """Emit exactly one canonical public baseline record or one fixed error."""
    args = sys.argv[1:] if argv is None else argv
    try:
        if type(args) is not list or len(args) != 2 or args[0] != "--expected-instance":
            raise ValueError
        result = collect_baseline(args[1])
        print(json.dumps(validate_baseline(result), sort_keys=True, separators=(",", ":")),
              flush=True)
        return 0
    except Exception:
        print('{"error":"baseline_failed"}', flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
