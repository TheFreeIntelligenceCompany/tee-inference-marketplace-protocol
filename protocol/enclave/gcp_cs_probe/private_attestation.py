"""Buyer-local appraisal for a pinned, single-use private Qwen profile."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from collections.abc import Mapping
from typing import Any


ISOLATION = {
    "worker_lifetime": "single-request",
    "max_processes": 2,
    "jobs_per_process": 1,
    "shared_cache": False,
    "seccomp": "TSYNC-deny-accept-before-CUDA-full-before-keys",
    "local_listener": "at-most-one-unaccepted-cuda-uvmfd-pidns-pid-seqpacket",
}
PRIVACY = {
    "prompt_logging": False,
    "log_redirect": "never",
    "child_network": "deny-after-warmup",
    "child_writable_opens": "deny-after-warmup",
    "boot_rejections": ["M02", "M03", "M04", "M05", "M06", "M07", "M10"],
    "vllm_logging": False,
    "streaming": "encrypted-signed-visible-text-deltas",
    "reasoning": "suppressed",
    "tools": "validated-but-never-executed",
    # Declaration bound into the signed settings: after staging, the measured
    # controller makes no outgoing connects and uses only its two fixed broker
    # operations. The identifier records buyer policy; it does not prove the
    # controller enforces that policy by itself.
    "serving_egress": "isolated-controller-fixed-services-v2-before-order",
}
_HISTORICAL_PRIVACY = {
    "prompt_logging": False,
    "log_redirect": "never",
    "child_network": "deny-after-warmup",
    "child_writable_opens": "deny-after-warmup",
    "boot_rejections": ["M02", "M03", "M04", "M05", "M06", "M07", "M10"],
    "vllm_logging": False,
    "streaming": "encrypted-signed-visible-text-deltas",
    "reasoning": "suppressed",
    "tools": "validated-but-never-executed",
}
_HISTORICAL_PRIVACY_V1 = {
    **_HISTORICAL_PRIVACY,
    "serving_egress": "isolated-controller-fixed-services-v1",
}
_HEX_32 = re.compile(r"[0-9a-f]{64}\Z")
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}\Z")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}\Z")
_UEID = re.compile(r"0x[0-9a-fA-F]{40}\Z")
_HARDWARE_MODEL = "GH100 A01 GSP BROM"
_PRIVATE_WORKER_ARGS = ["python3", "-I", "-B", "-u", "/opt/timp/private_worker.py"]
_HARDWARE_CASES = ("H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11")
# Derived from the public vllm/vllm-openai:v0.8.5 image configuration
# manifest sha256:6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33
# (config blob sha256:d1a544bfefdcd51fb42a9cc64d29df092127a7f1706f7a284aac26e5c48c468d).
# Hash the image config's 41 Env entries as a key-sorted, compact, unescaped UTF-8 JSON object.
_LIVE_BASE_ENV_COUNT = 41
_LIVE_BASE_ENV_SHA256 = "41f084b4a23d7ec5abe6b369d9684855118ef25827d9e66bef2c6f9395611ce0"


def _canonical_clone(value: Any, label: str) -> Any:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be finite JSON data") from exc


def _canonical_bytes(value: Any, label: str) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be finite JSON data") from exc


def _validate_expected_ueid(value: Any) -> str | None:
    """Normalize an explicit buyer pin without echoing it in failures."""
    if value is None:
        return None
    if not isinstance(value, str) or _UEID.fullmatch(value) is None:
        raise ValueError("expected GPU UEID must be a nonzero 20-byte hexadecimal identifier")
    normalized = value.lower()
    if int(normalized[2:], 16) == 0:
        raise ValueError("expected GPU UEID must be a nonzero 20-byte hexadecimal identifier")
    return normalized


def _require_expected_ueid(appraisal: Mapping[str, Any], expected: str | None) -> None:
    if expected is None:
        return
    expected = _validate_expected_ueid(expected)
    actual = appraisal.get("ueid") if isinstance(appraisal, Mapping) else None
    matches = False
    if isinstance(actual, str):
        if re.fullmatch(r"[1-9][0-9]{0,48}", actual):
            matches = int(actual, 10) == int(expected[2:], 16)
        elif _UEID.fullmatch(actual) is not None:
            matches = int(actual[2:], 16) == int(expected[2:], 16)
    if not matches:
        raise ValueError("buyer GPU UEID does not match the expected device")


def _approved_profile(profile: Any, *, historical: bool = False) -> dict[str, Any]:
    if not isinstance(profile, dict):
        raise ValueError("profile must be an object")
    cloned = _canonical_clone(profile, "profile")
    import private_engine

    sampling = cloned.get("sampling")
    cap = sampling.get("max_tokens") if isinstance(sampling, dict) else None
    if type(cap) is not int or cap not in (32, 128):
        raise ValueError("profile must request an approved 32- or 128-token cap")
    runtime = cloned.get("runtime")
    if not isinstance(runtime, dict):
        raise ValueError("profile has no runtime")
    batch_size = runtime.get("max_num_seqs")
    expected = private_engine.profile(cap, batch_size=batch_size)
    accepted = [expected]
    if historical:
        legacy = dict(expected)
        legacy.pop("delivery")
        accepted.append(legacy)
    if not any(_canonical_bytes(cloned, "profile") == _canonical_bytes(item, "approved profile")
               for item in accepted):
        raise ValueError("profile differs from the approved Qwen execution profile")
    return cloned


def bound_settings(profile: dict, tls_der: bytes, generation: str, *, historical: bool = False) -> dict:
    """Return the exact public settings object committed by the worker identity."""
    cloned = _approved_profile(profile, historical=historical)
    if not isinstance(tls_der, bytes) or not tls_der or len(tls_der) > 1_048_576:
        raise ValueError("TLS certificate DER is missing or too large")
    if not isinstance(generation, str) or not _HEX_32.fullmatch(generation):
        raise ValueError("generation must be 32-byte lowercase hex")
    return {
        "profile": cloned,
        "generation": generation,
        "tls_sha256": hashlib.sha256(tls_der).hexdigest(),
        "isolation": dict(ISOLATION),
        # Keep the historical=True output stable for callers that construct
        # old archived approvals. Historical recovery separately recognizes
        # the current policy only when the entire profile is fixed-v2.
        "privacy": _canonical_clone(_HISTORICAL_PRIVACY if historical else PRIVACY, "privacy"),
    }


def _historical_settings_candidates(profile: dict, tls_der: bytes, generation: str) -> list[dict]:
    """Return exact old and current settings versions allowed for recovery."""
    legacy = bound_settings(profile, tls_der, generation, historical=True)
    candidates = [legacy]
    # Profiles without fixed-v2 delivery retain only the historical policy
    # that predates an egress declaration. Fixed-v2 history also includes the
    # original v1 declaration and the current v2 policy; neither is live v1
    # acceptance because fresh validation always compares with PRIVACY.
    if "delivery" in legacy["profile"]:
        old_v1 = _canonical_clone(legacy, "historical settings")
        old_v1["privacy"] = _canonical_clone(_HISTORICAL_PRIVACY_V1, "historical privacy")
        candidates.append(old_v1)
        candidates.append(bound_settings(profile, tls_der, generation))
    return candidates


def _select_historical_settings(identity: Mapping[str, Any], payload_settings: Any,
                                profile: dict, tls_der: bytes) -> dict:
    """Select a complete old or current settings object shared by both records."""
    if not isinstance(identity, Mapping):
        raise ValueError("historical identity settings are missing")
    supplied = identity.get("settings")
    if not isinstance(supplied, Mapping):
        raise ValueError("historical identity settings are missing")
    generation = supplied.get("generation")
    candidates = _historical_settings_candidates(profile, tls_der, generation)
    matches = [candidate for candidate in candidates
               if _canonical_bytes(supplied, "historical identity settings")
               == _canonical_bytes(candidate, "expected historical settings")
               and _canonical_bytes(payload_settings, "historical payload settings")
               == _canonical_bytes(candidate, "expected historical settings")]
    if len(matches) != 1:
        raise ValueError("historical identity and payload settings do not match an approved version")
    return matches[0]


def _bundle_parts(bundle: Any) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
    if not isinstance(bundle, Mapping) or set(bundle) != {"identity", "gpu", "google"}:
        raise ValueError("proof fields")
    identity, evidence, proof = (bundle[name] for name in ("identity", "gpu", "google"))
    if not all(isinstance(item, Mapping) for item in (identity, evidence, proof)):
        raise ValueError("proof fields")
    return identity, evidence, proof


def _require_private_evidence(identity: Mapping[str, Any], evidence: Mapping[str, Any],
                              proof: Mapping[str, Any]) -> None:
    """Reject absent buyer evidence before invoking any attestation verifier."""
    if set(proof) != {"token", "public_key", "signature"}:
        raise ValueError("Google proof fields")
    if any(not isinstance(proof.get(name), str) or not proof[name]
           for name in ("token", "public_key", "signature")):
        raise ValueError("Google proof evidence is missing")

    from qwen_gpu import _validated_evidences
    from qwen_link import gpu_nonce

    _validated_evidences(evidence, gpu_nonce(identity))


def _validate_identity(identity: Mapping[str, Any], challenge: bytes, runtime: str,
                       profile: dict, tls_der: bytes, *, historical: bool = False) -> tuple[dict[str, Any], str]:
    if set(identity) != {"challenge", "runtime", "model", "settings", "box", "meter", "signer"}:
        raise ValueError("identity fields")
    if not isinstance(challenge, bytes) or len(challenge) != 32:
        raise ValueError("challenge must be 32 bytes")
    if not isinstance(runtime, str) or not _SHA256.fullmatch(runtime):
        raise ValueError("runtime digest is invalid")
    if identity.get("challenge") != challenge.hex() or identity.get("runtime") != runtime:
        raise ValueError("identity challenge or runtime mismatch")
    if not isinstance(identity.get("model"), str) or not _SHA256.fullmatch(identity["model"]):
        raise ValueError("model digest is invalid")
    if not isinstance(identity.get("box"), str) or not _HEX_32.fullmatch(identity["box"]):
        raise ValueError("encryption public key is invalid")
    if not isinstance(identity.get("meter"), str) or not _ADDRESS.fullmatch(identity["meter"]):
        raise ValueError("meter address is invalid")
    if not isinstance(identity.get("signer"), str) or not _ADDRESS.fullmatch(identity["signer"]):
        raise ValueError("signer address is invalid")
    if int(identity["meter"], 16) == 0 or int(identity["signer"], 16) == 0:
        raise ValueError("meter and signer addresses must be nonzero")

    supplied = identity.get("settings")
    if not isinstance(supplied, Mapping) or set(supplied) != {
        "profile", "generation", "tls_sha256", "isolation", "privacy"
    }:
        raise ValueError("private settings fields")
    # Generation is deliberately sourced only from the challenge-bound identity.
    generation = supplied.get("generation")
    if historical:
        candidates = _historical_settings_candidates(profile, tls_der, generation)
        matches = [expected for expected in candidates
                   if _canonical_bytes(supplied, "identity settings")
                   == _canonical_bytes(expected, "expected settings")]
        if len(matches) != 1:
            raise ValueError("private settings or TLS certificate mismatch")
        expected = matches[0]
    else:
        expected = bound_settings(profile, tls_der, generation)
        if _canonical_bytes(supplied, "identity settings") != _canonical_bytes(expected, "expected settings"):
            raise ValueError("private settings or TLS certificate mismatch")
    return expected, generation


def _verified_claims(bundle: Mapping[str, Any], jwks: Mapping[str, Any], *, now: int | None = None) -> dict:
    _, _, proof = _bundle_parts(bundle)
    if set(proof) != {"token", "public_key", "signature"}:
        raise ValueError("Google proof fields")
    import verify

    claims = verify.verify_google_token(proof.get("token"), jwks=jwks, now=now)
    _check_tdx_claim(claims)
    _check_private_container_claim(claims)
    if now is None:
        _check_live_launch_claims(claims)
    return claims


def _check_tdx_claim(claims: Mapping[str, Any]) -> None:
    if claims.get("hwmodel") != "GCP_INTEL_TDX":
        raise ValueError("signed token does not identify GCP Intel TDX")
    tdx = claims.get("tdx")
    if not isinstance(tdx, Mapping):
        raise ValueError("signed token does not contain TDX evidence")
    status = tdx.get("gcp_attester_tcb_status")
    date = tdx.get("gcp_attester_tcb_date")
    evaluation = tdx.get("tcb_evaluation_data_number")
    if status not in ("UpToDate", "UP_TO_DATE"):
        raise ValueError("Google TDX TCB status is not current")
    if not isinstance(date, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", date):
        raise ValueError("Google TDX TCB date is invalid")
    try:
        datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("Google TDX TCB date is invalid") from exc
    if type(evaluation) is not int or evaluation < 0:
        raise ValueError("Google TDX evaluation number is invalid")


def _check_private_container_claim(claims: Mapping[str, Any]) -> None:
    submods = claims.get("submods")
    container = submods.get("container") if isinstance(submods, Mapping) else None
    if not isinstance(container, Mapping) or container.get("args") != _PRIVATE_WORKER_ARGS:
        raise ValueError("signed container arguments differ from the private worker entrypoint")
    # Google signs this separately from the image identity. An omitted flag
    # or a new monitoring feature is not an approval for private orders.
    cs = submods.get("confidential_space")
    monitoring = cs.get("monitoring_enabled") if isinstance(cs, Mapping) else None
    if (not isinstance(monitoring, Mapping) or set(monitoring) != {"memory"}
            or monitoring["memory"] is not False):
        raise ValueError("private workload monitoring must be explicitly disabled")


def _check_live_launch_claims(claims: Mapping[str, Any]) -> None:
    """Require the launch environment pinned for fresh live approvals."""
    if not isinstance(claims, Mapping):
        raise ValueError("signed launch claims are missing")
    submods = claims.get("submods")
    gce = submods.get("gce") if isinstance(submods, Mapping) else None
    container = submods.get("container") if isinstance(submods, Mapping) else None
    if not isinstance(gce, Mapping) or not isinstance(container, Mapping):
        raise ValueError("signed launch claims are missing")

    instance_name = gce.get("instance_name")
    if (not isinstance(instance_name, str)
            or not re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", instance_name)):
        raise ValueError("signed GCE instance name is invalid")

    environment = container.get("env")
    if (not isinstance(environment, Mapping)
            or any(not isinstance(key, str) or not isinstance(value, str)
                   for key, value in environment.items())):
        raise ValueError("signed container environment is invalid")
    if len(environment) != _LIVE_BASE_ENV_COUNT + 1 or environment.get("HOSTNAME") != instance_name:
        raise ValueError("signed container environment differs from the approved launch")

    base_environment = {key: value for key, value in environment.items() if key != "HOSTNAME"}
    if len(base_environment) != _LIVE_BASE_ENV_COUNT:
        raise ValueError("signed container environment has the wrong base variable count")
    try:
        encoded = json.dumps(
            base_environment, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("signed container environment is invalid") from exc
    if hashlib.sha256(encoded).hexdigest() != _LIVE_BASE_ENV_SHA256:
        raise ValueError("signed container environment differs from the approved base image")

    if "cmd_override" in container:
        override = container["cmd_override"]
        if type(override) is not list or override:
            raise ValueError("signed container command override is not a typed empty array")
    if "env_override" in container:
        override = container["env_override"]
        if type(override) is not dict or override:
            raise ValueError("signed container environment override is not a typed empty object")
    if container.get("restart_policy") != "Never":
        raise ValueError("signed container restart policy is not Never")


def _gpu_claim(claims: Mapping[str, Any]) -> Mapping[str, Any]:
    submods = claims.get("submods")
    gpu_claims = submods.get("nvidia_gpu") if isinstance(submods, Mapping) else None
    if not isinstance(gpu_claims, Mapping) or gpu_claims.get("cc_mode") != "ON" or gpu_claims.get("cc_feature") != "SPT":
        raise ValueError("Google H100 confidential-compute policy failed")
    gpus = gpu_claims.get("gpus")
    if not isinstance(gpus, list) or len(gpus) != 1 or not isinstance(gpus[0], Mapping):
        raise ValueError("Google token must name exactly one H100")
    gpu = gpus[0]
    if gpu.get("hwmodel") != "GCP_NVIDIA_H100":
        raise ValueError("Google token does not identify an H100")
    return gpu


def _revoked_values(revoked: Any) -> set[str]:
    if not isinstance(revoked, (tuple, list, set, frozenset)):
        raise ValueError("revocation policy must be a collection of exact identifiers")
    result = set()
    for value in revoked:
        if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*:[A-Za-z0-9._:-]{1,256}", value):
            raise ValueError("revocation policy contains an invalid identifier")
        result.add(value.lower())
    return result


def _check_revocations(identity: Mapping[str, Any], evidence: Mapping[str, Any], gpu: Mapping[str, Any],
                       generation: str, revoked: Any) -> None:
    denied = _revoked_values(revoked)
    from qwen_gpu import canonical_evidence_sha256

    candidates = {
        "tls_sha256": identity["settings"]["tls_sha256"],
        "generation": generation,
        "runtime": identity["runtime"],
        "model": identity["model"],
        "ueid": gpu.get("ueid"),
        "driver": gpu.get("driver_version"),
        "vbios": gpu.get("vbios_version"),
        "evidence_sha256": canonical_evidence_sha256(evidence),
        "box": identity["box"],
        "meter": identity["meter"],
        "signer": identity["signer"],
    }
    for namespace, value in candidates.items():
        if isinstance(value, str) and f"{namespace}:{value}".lower() in denied:
            raise ValueError("private attestation identity is revoked")


def _check_local_gpu(local: Mapping[str, Any], gpu: Mapping[str, Any], evidence: Mapping[str, Any], nonce: bytes) -> None:
    if local.get("verified") is not True or local.get("hwmodel") != _HARDWARE_MODEL:
        raise ValueError("buyer-local NVIDIA H100 appraisal failed")
    if local.get("nonce") not in (nonce.hex(), "0x" + nonce.hex()):
        raise ValueError("buyer-local NVIDIA appraisal nonce mismatch")
    if local.get("evidence_sha256") is None:
        raise ValueError("buyer-local NVIDIA appraisal omitted evidence digest")
    from qwen_gpu import canonical_evidence_sha256
    if local.get("evidence_sha256") != canonical_evidence_sha256(evidence):
        raise ValueError("buyer-local NVIDIA appraisal evidence digest mismatch")
    import qwen_buyer

    qwen_buyer.check_gpu_join(local, gpu)


def appraise_private(bundle: dict, challenge: bytes, runtime: str, profile: dict, tls_der: bytes,
                     jwks: dict, verify_nvidia, *, revoked=(), expected_ueid=None):
    """Validate a live private-profile proof and return its private receipt session."""
    expected_ueid = _validate_expected_ueid(expected_ueid)
    identity, evidence, proof = _bundle_parts(bundle)
    settings, generation = _validate_identity(identity, challenge, runtime, profile, tls_der)
    _require_private_evidence(identity, evidence, proof)
    claims = _verified_claims(bundle, jwks)
    gpu = _gpu_claim(claims)
    _check_revocations(identity, evidence, gpu, generation, revoked)

    import qwen_buyer

    def checked_local_verifier(raw_evidence: dict, nonce: bytes) -> dict:
        result = verify_nvidia(raw_evidence, nonce)
        if not isinstance(result, Mapping):
            raise ValueError("buyer-local NVIDIA verifier returned malformed claims")
        _check_local_gpu(result, gpu, evidence, nonce)
        _require_expected_ueid(result, expected_ueid)
        return dict(result)

    session_factory = _private_receipt_session()
    session = qwen_buyer.appraise(
        bundle, challenge, runtime, jwks, checked_local_verifier,
        settings=settings, session_factory=session_factory,
    )
    return session


def _private_policy_check(claims: Mapping[str, Any], identity: Mapping[str, Any], evidence: Mapping[str, Any],
                          tls_der: bytes, generation: str, local: Mapping[str, Any], revoked: Any) -> None:
    from qwen_buyer import IMAGE, MODEL
    import verify

    runtime = identity.get("runtime")
    verify._validate_claims(claims, expected_project="timp-h100-test-261212-4afe",
                            expected_image=IMAGE + "@" + runtime,
                            expected_digest=runtime)
    _check_tdx_claim(claims)
    _check_private_container_claim(claims)
    gpu = _gpu_claim(claims)
    profile = identity["settings"]["profile"]
    expected = bound_settings(profile, tls_der, generation)
    if _canonical_bytes(identity["settings"], "settings") != _canonical_bytes(expected, "expected settings"):
        raise ValueError("TLS or settings binding failed")
    from qwen_link import gpu_nonce
    _check_local_gpu(local, gpu, evidence, gpu_nonce(identity))
    _check_revocations(identity, evidence, gpu, generation, revoked)
    if identity.get("model") != MODEL:
        raise ValueError("model digest mismatch")


def run_private_negative_controls(bundle: dict, challenge: bytes, runtime: str, profile: dict,
                                  tls_der: bytes, jwks: dict, local_appraisal: dict, *, revoked=()) -> list[str]:
    """Exercise offline H02-H11 policy failures on an authenticated proof.

    This helper uses an authentic bundle, its verified claims, and a local
    appraisal. Missing-evidence cases run through the strict buyer entrypoint;
    no altered token or claim is represented as signed.
    It returns case IDs only and never returns token contents or claims.
    """
    identity, evidence, _ = _bundle_parts(bundle)
    _, generation = _validate_identity(identity, challenge, runtime, profile, tls_der)
    claims = _verified_claims(bundle, jwks)
    _private_policy_check(claims, identity, evidence, tls_der, generation, local_appraisal, revoked)
    rejected = []
    import verify

    def rejected_case(case: str, changed_claims=claims, changed_identity=identity,
                      changed_local=local_appraisal, changed_tls=tls_der, changed_revoked=revoked,
                      *, record=True):
        try:
            _private_policy_check(changed_claims, changed_identity, evidence, changed_tls,
                                  generation, changed_local, changed_revoked)
        except (KeyError, TypeError, ValueError, verify.VerificationError):
            if record:
                rejected.append(case)
        else:
            raise ValueError("qualification negative control was accepted")

    def missing_evidence_rejected(case: str, candidate: dict) -> None:
        verifier_calls = []
        try:
            appraise_private(
                candidate, challenge, runtime, profile, tls_der, jwks,
                lambda *_args: verifier_calls.append(True) or local_appraisal,
                revoked=revoked,
            )
        except ValueError:
            if verifier_calls:
                raise RuntimeError("missing-evidence control reached the local GPU verifier")
            if case not in rejected:
                rejected.append(case)
        else:
            raise ValueError("qualification negative control was accepted")

    missing_cpu = _canonical_clone(bundle, "bundle")
    missing_cpu["google"].pop("token", None)
    missing_evidence_rejected("H02", missing_cpu)

    missing_gpu = _canonical_clone(bundle, "bundle")
    missing_gpu["gpu"] = {"result_code": 0, "evidences": []}
    missing_evidence_rejected("H03", missing_gpu)
    seller_flag_only = _canonical_clone(bundle, "bundle")
    seller_flag_only["gpu"] = {"result_code": 0, "evidences": [], "verified": True}
    missing_evidence_rejected("H03", seller_flag_only)

    no_tdx = dict(claims)
    no_tdx.pop("tdx", None)
    rejected_case("H02", changed_claims=no_tdx, record=False)
    rejected_case("H03", changed_local={"verified": False}, record=False)
    exp = claims.get("exp")
    if type(exp) is not int:
        raise ValueError("verified token expiry is missing")
    try:
        verify.verify_google_token(bundle["google"]["token"], jwks=jwks, now=exp + 1)
    except verify.VerificationError:
        rejected.append("H04")
    else:
        raise ValueError("expired-token negative control was accepted")
    wrong_hw = dict(local_appraisal, hwmodel="GH100 DEVTOOLS")
    rejected_case("H05", changed_local=wrong_hw)
    wrong_image = _canonical_clone(claims, "claims")
    container = wrong_image.get("submods", {}).get("container", {})
    if isinstance(container, dict):
        container["image_digest"] = "sha256:" + ("0" if runtime[-1] != "0" else "1") + runtime[-64:-1]
    rejected_case("H06", changed_claims=wrong_image)
    extra_gpu = _canonical_clone(claims, "claims")
    extra_gpu["submods"]["nvidia_gpu"]["gpus"].append(dict(extra_gpu["submods"]["nvidia_gpu"]["gpus"][0]))
    rejected_case("H07", changed_claims=extra_gpu)
    bad_tls_identity = _canonical_clone(identity, "identity")
    bad_tls_identity["settings"]["tls_sha256"] = "0" * 64
    rejected_case("H08", changed_identity=bad_tls_identity)
    if not isinstance(local_appraisal.get("ueid"), str):
        raise ValueError("local NVIDIA appraisal omitted UEID")
    rejected_case("H10", changed_revoked=tuple(revoked) + ("ueid:" + str(_gpu_claim(claims).get("ueid")),))
    dev_claims = _canonical_clone(claims, "claims")
    dev_claims["dbgstat"] = "enabled"
    dev_claims["submods"]["nvidia_gpu"]["cc_mode"] = "DEVTOOLS"
    rejected_case("H11", changed_claims=dev_claims)
    if tuple(rejected) != _HARDWARE_CASES:
        raise ValueError("qualification negative control set is incomplete")
    return rejected


def _private_receipt_session():
    try:
        from private_receipt import Session
    except ImportError as exc:
        raise RuntimeError("private receipt session is unavailable") from exc
    return Session


__all__ = ["ISOLATION", "PRIVACY", "appraise_private", "bound_settings",
           "run_private_negative_controls", "_check_live_launch_claims"]
