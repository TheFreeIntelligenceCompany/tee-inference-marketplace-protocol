"""Walletless proof-only check for a replacement private inference worker."""

import argparse
import hashlib
import json
import os
import re
import stat
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import private_attestation
from private_attestation import _validate_identity, _verified_claims
from private_client import _check_live_approval, connect, prove
from private_engine import profile
from private_instance_pin import require_signed_instance, validate_expected_instance
from private_release import require_release, release_plan
from private_transport import read_boot_fingerprints, receive, send
from qwen_buyer import MODEL
from qwen_link import digest, encode


_SCHEMA = "timp-private-restart-v1"
_MAX_SUMMARY_BYTES = 8_192
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_DIGEST_FIELDS = (
    "profile_sha256", "policy_sha256", "instance_name_sha256", "instance_id_sha256",
    "challenge_sha256", "certificate_sha256", "spki_sha256", "observation_id_sha256",
    "generation_sha256", "box_sha256", "meter_sha256", "signer_sha256",
    "proof_sha256", "settings_sha256",
)
_FRESH_FIELDS = (
    "challenge_sha256", "certificate_sha256", "spki_sha256", "observation_id_sha256",
    "generation_sha256", "box_sha256", "meter_sha256", "signer_sha256",
    "proof_sha256", "settings_sha256",
)
_STATIC_FIELDS = ("runtime", "model", "profile_sha256", "policy_sha256")
_SUMMARY_FIELDS = frozenset(("schema", "runtime", "model", *_DIGEST_FIELDS,
                             "boot_fingerprints"))
_BOOT_FIELDS = ("P05", "P06", "P07")
_CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _required_pin(value):
    pin = validate_expected_instance(value)
    if pin is None:
        raise ValueError("expected GCE instance pin is required")
    return pin


def _release():
    plan = release_plan()
    runtime = plan["expected_runtime"]
    model = plan["model_manifest"]
    selected = profile(128, batch_size=1)
    require_release(runtime, model, selected)
    if model != MODEL:
        raise ValueError("buyer release model mismatch")
    profile_sha = _hash(encode(selected))
    policy = {"profile": selected, "isolation": private_attestation.ISOLATION,
              "privacy": private_attestation.PRIVACY}
    return runtime, model, selected, profile_sha, _hash(encode(policy))


def summarize_observation(peer, execution, auth, expected_instance):
    """Hash only public identity values from an already appraised live proof."""
    expected_instance = _required_pin(expected_instance)
    runtime, model, selected, profile_sha, policy_sha = _release()
    try:
        certificate = peer.getpeercert(binary_form=True)
        if (type(certificate) is not bytes or not certificate
                or len(certificate) > 1_048_576 or auth["tls"] != certificate.hex()):
            raise ValueError
        proof = auth["proof"]
        identity = proof["identity"]
        challenge_hex = auth["challenge"]
        if type(challenge_hex) is not str or _HEX_64.fullmatch(challenge_hex) is None:
            raise ValueError
        challenge = bytes.fromhex(challenge_hex)
        if challenge_hex != identity["challenge"]:
            raise ValueError
        settings, generation = _validate_identity(
            identity, challenge, runtime, selected, certificate)
        proof_hash = digest(b"proof", proof).hex()
        if (identity["model"] != model
                or execution.runtime_id != bytes.fromhex(runtime.removeprefix("sha256:"))
                or execution.model_id != bytes.fromhex(model.removeprefix("sha256:"))
                or execution.max_tokens != 128 or execution._paired is not False
                or encode(execution.settings) != encode(settings)
                or execution.attestation_ref != bytes.fromhex(proof_hash)):
            raise ValueError

        claims = _verified_claims(proof, auth["google_public_keys"])
        require_signed_instance(claims, expected_instance)
        gce = claims["submods"]["gce"]
        fingerprints = read_boot_fingerprints(certificate)
        cert = x509.load_der_x509_certificate(certificate)
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        settings_hash = _hash(encode(settings))
        certificate_hash = _hash(certificate)
        observation_id = _hash(encode({
            "challenge": challenge.hex(), "proof_sha256": proof_hash,
            "runtime": runtime, "settings_sha256": settings_hash,
        }))
        meter = identity["meter"]
        signer = identity["signer"]
        meter_bytes = bytes.fromhex(meter[2:])
        signer_bytes = bytes.fromhex(signer[2:])
        if meter_bytes == signer_bytes:
            raise ValueError
        summary = {
            "schema": _SCHEMA,
            "runtime": runtime,
            "model": model,
            "profile_sha256": profile_sha,
            "policy_sha256": policy_sha,
            "instance_name_sha256": _hash(gce["instance_name"].encode("ascii")),
            "instance_id_sha256": _hash(gce["instance_id"].encode("ascii")),
            "challenge_sha256": _hash(challenge),
            "certificate_sha256": certificate_hash,
            "spki_sha256": _hash(spki),
            # This is a proof-only observation ID, not an inference job or order.
            "observation_id_sha256": observation_id,
            "generation_sha256": _hash(bytes.fromhex(generation)),
            "box_sha256": _hash(bytes.fromhex(identity["box"])),
            "meter_sha256": _hash(meter_bytes),
            "signer_sha256": _hash(signer_bytes),
            "proof_sha256": proof_hash,
            "settings_sha256": settings_hash,
            "boot_fingerprints": {
                name: _hash(bytes.fromhex(fingerprints[name])) for name in _BOOT_FIELDS
            },
        }
    except Exception:
        raise ValueError("restart proof is invalid") from None
    _validate_summary(summary)
    return summary


def _validate_summary(value):
    if type(value) is not dict or set(value) != _SUMMARY_FIELDS or value.get("schema") != _SCHEMA:
        raise ValueError("invalid restart summary")
    runtime, model, _selected, profile_sha, policy_sha = _release()
    if value.get("runtime") != runtime or value.get("model") != model:
        raise ValueError("restart summary release mismatch")
    if value.get("profile_sha256") != profile_sha or value.get("policy_sha256") != policy_sha:
        raise ValueError("restart summary policy mismatch")
    if any(type(value.get(name)) is not str or _HEX_64.fullmatch(value[name]) is None
           for name in _DIGEST_FIELDS):
        raise ValueError("invalid restart summary digest")
    boots = value.get("boot_fingerprints")
    if (type(boots) is not dict or set(boots) != set(_BOOT_FIELDS)
            or any(type(boots[name]) is not str or _HEX_64.fullmatch(boots[name]) is None
                   for name in _BOOT_FIELDS)
            or len(set(boots.values())) != len(_BOOT_FIELDS)):
        raise ValueError("invalid restart boot summary")
    return value


def encode_summary(summary):
    _validate_summary(summary)
    raw = encode(summary)
    if len(raw) > _MAX_SUMMARY_BYTES:
        raise ValueError("restart summary exceeds size limit")
    return raw


def _no_duplicate_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("invalid restart summary")
        result[key] = value
    return result


def _read_previous(path, expected_sha256):
    if type(expected_sha256) is not str or _HEX_64.fullmatch(expected_sha256) is None:
        raise ValueError("invalid pinned summary digest")
    fd = -1
    try:
        nofollow = getattr(os, "O_NOFOLLOW", None)
        if nofollow is None:
            raise ValueError
        fd = os.open(os.fspath(path), os.O_RDONLY | os.O_NONBLOCK | nofollow)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_SUMMARY_BYTES:
            raise ValueError
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(_MAX_SUMMARY_BYTES + 1)
        if not raw or len(raw) > _MAX_SUMMARY_BYTES or _hash(raw) != expected_sha256:
            raise ValueError
        summary = json.loads(raw, object_pairs_hook=_no_duplicate_fields,
                             parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()))
        if encode_summary(summary) != raw:
            raise ValueError
        return summary, raw
    except Exception:
        raise ValueError("previous restart summary is invalid") from None
    finally:
        if fd >= 0:
            os.close(fd)


def _require_new_output_path(path):
    try:
        os.lstat(os.fspath(path))
    except FileNotFoundError:
        return
    except OSError:
        raise ValueError("restart summary output is unavailable") from None
    raise ValueError("restart summary output already exists")


def _write_new_summary(path, summary):
    raw = encode_summary(summary)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise ValueError("safe restart summary output is unavailable")
    fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("restart summary write failed")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    return _hash(raw)


def compare_summaries(previous, current):
    _validate_summary(previous)
    _validate_summary(current)
    if any(previous[name] != current[name] for name in _STATIC_FIELDS):
        raise ValueError("restart release changed")
    if previous["instance_id_sha256"] == current["instance_id_sha256"]:
        raise ValueError("numeric instance ID was reused")
    if any(previous[name] == current[name] for name in _FRESH_FIELDS):
        raise ValueError("restart identity was reused")
    if (previous["meter_sha256"] == current["signer_sha256"]
            or previous["signer_sha256"] == current["meter_sha256"]):
        raise ValueError("restart roles were exchanged")
    old_boot = set(previous["boot_fingerprints"].values())
    if old_boot.intersection(current["boot_fingerprints"].values()):
        raise ValueError("boot fingerprint was reused")
    return {"status": "fresh_identity", "changed": [
        "instance_id", *_FRESH_FIELDS, "boot_fingerprints",
    ]}


def _observe_details(expected_instance, *, _gpu_review=None):
    expected_instance = _required_pin(expected_instance)
    runtime, _model, _selected, _profile_sha, _policy_sha = _release()
    try:
        with connect() as peer:
            execution, auth = prove(
                peer, runtime, 128, controls=True, batch_size=1,
                expected_instance=expected_instance,
                **({"_gpu_review": _gpu_review} if _gpu_review is not None else {}),
            )
            controls = auth.get("rejected") if type(auth) is dict else None
            if type(controls) is not list or controls != _CONTROLS:
                raise ValueError
            _check_live_approval(
                peer, execution, auth, (), expected_instance=expected_instance,
            )
            summary = summarize_observation(peer, execution, auth, expected_instance)
            fingerprints = read_boot_fingerprints(peer.getpeercert(binary_form=True))
            started = time.monotonic()
            send(peer, {"probe": "finish"})
            if receive(peer) != {"probe": "closed"}:
                raise ValueError
            proof_report = {
                "proof": "accepted",
                "controls": list(controls),
                "ref": execution.attestation_ref.hex(),
                "probe_close_roundtrip_ms": max(1, round((time.monotonic() - started) * 1000)),
                "boot_fingerprints": fingerprints,
            }
            return summary, proof_report
    except Exception:
        raise ValueError("restart proof or cleanup was not confirmed") from None


def _observe(expected_instance):
    return _observe_details(expected_instance)[0]


def record_observation(expected_instance):
    """Run a fresh proof-only check and return only after worker cleanup is acknowledged."""
    return _observe(expected_instance)


def record_observation_details(expected_instance):
    """Internal baseline API returning the verified summary and closed probe report."""
    return _observe_details(expected_instance)


def compare_observation(previous_path, previous_sha256, expected_instance):
    """Validate buyer-pinned prior bytes before connecting to a fresh target."""
    expected_instance = _required_pin(expected_instance)
    previous, _raw = _read_previous(previous_path, previous_sha256)
    _validate_summary(previous)
    instance_id = expected_instance.split(":", 1)[1]
    if previous["instance_id_sha256"] == _hash(instance_id.encode("ascii")):
        raise ValueError("numeric instance ID was reused")
    current = _observe(expected_instance)
    result = compare_summaries(previous, current)
    result["previous_summary_sha256"] = previous_sha256
    result["current_summary_sha256"] = _hash(encode_summary(current))
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise ValueError("invalid restart command")


def _parser():
    parser = _Parser(add_help=False)
    commands = parser.add_subparsers(dest="mode", required=True, parser_class=_Parser)
    record = commands.add_parser("record", add_help=False)
    record.add_argument("--expected-instance", required=True)
    record.add_argument("--output", required=True)
    compare = commands.add_parser("compare", add_help=False)
    compare.add_argument("--previous", required=True)
    compare.add_argument("--previous-sha256", required=True)
    compare.add_argument("--expected-instance", required=True)
    return parser


def main(argv=None):
    try:
        args = _parser().parse_args(argv)
        if args.mode == "record":
            _require_new_output_path(args.output)
            summary = record_observation(args.expected_instance)
            output = {"status": "recorded",
                      "summary_sha256": _write_new_summary(args.output, summary)}
        else:
            output = compare_observation(args.previous, args.previous_sha256,
                                         args.expected_instance)
        print(json.dumps(output, sort_keys=True, separators=(",", ":")), flush=True)
        return 0
    except Exception:
        print('{"error":"restart_check_failed"}', flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
