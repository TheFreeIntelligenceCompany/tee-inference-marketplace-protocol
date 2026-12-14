"""Check two live warmups without a wallet, prompt, order or deposit."""
import argparse
import json
import secrets

import verify
from private_transport import PRIVATE_TRANSPORT_VERSION, send, receive
from qwen_buyer import IMAGE, PROJECT
from qwen_link import bound_challenge

from private_attestation import _validate_identity, _verified_claims, _gpu_claim
from private_client import _check_live_approval, connect, prove
from private_engine import profile


def _require_refusal(expected, check, *args):
    try:
        check(*args)
    except ValueError as exc:
        if str(exc) == expected:
            return
        raise
    raise ValueError("unexpected acceptance")


def unsupported_sampling(runtime):
    # Send only public negotiation fields. A generic failure is inconclusive.
    with connect() as peer:
        send(peer, {"challenge": secrets.token_hex(32), "runtime": runtime,
                    "max_tokens": 32, "temperature": 0.7, "transport": PRIVATE_TRANSPORT_VERSION})
        if receive(peer) != {"rejected": "unsupported_profile"}:
            raise ValueError("unsupported sampling not explicitly refused")


def _proof_refusal(fresh, evidence, runtime, expected):
    proof = fresh["proof"]
    try:
        verify.verify_proof(proof["google"], challenge=bound_challenge(proof["identity"], evidence),
                            expected_project=PROJECT, expected_image=IMAGE + "@" + runtime,
                            expected_digest=runtime, jwks=fresh["google_public_keys"])
    except verify.VerificationError as exc:
        if exc.reason != expected:
            raise
        return
    raise ValueError("unexpected acceptance")


def exercise(runtime):
    with connect() as first:
        previous, old = prove(first, runtime, 32)
        _check_live_approval(first, previous, old, ())
    with connect() as second:
        current, fresh = prove(second, runtime, 32)
        _check_live_approval(second, current, fresh, ())
        before = old["proof"]["identity"]
        after = fresh["proof"]["identity"]
        generation = after["settings"]["generation"]
        if before["model"] != after["model"] or before["runtime"] != after["runtime"]:
            raise ValueError("model or runtime changed")
        if (before["settings"]["generation"] == generation
                or any(before[k] == after[k] for k in ("challenge", "box", "meter", "signer"))):
            raise ValueError("worker reused identity")
        _require_refusal("purchase must use the same TLS connection as approval",
                         _check_live_approval, second, previous, old, ())
        _require_refusal("private attestation identity is revoked", _check_live_approval,
                         second, current, fresh, ("generation:" + generation,))
        # The signed 32-token configuration is valid for a 32-token buyer.
        # A buyer expecting 128 must reject this same, unmodified proof.
        challenge = bytes.fromhex(after["challenge"])
        certificate = bytes.fromhex(fresh["tls"])
        _validate_identity(after, challenge, runtime, profile(32), certificate)
        _require_refusal("private settings or TLS certificate mismatch", _validate_identity,
                         after, challenge, runtime, profile(128), certificate)
        _require_refusal("private settings or TLS certificate mismatch", _validate_identity,
                         after, challenge, runtime, profile(32, batch_size=2), certificate)
        gpu = _gpu_claim(_verified_claims(fresh["proof"], fresh["google_public_keys"]))
        for denied in ("runtime:" + runtime, "vbios:" + gpu["vbios_version"]):
            _require_refusal("private attestation identity is revoked", _check_live_approval,
                             second, current, fresh, (denied,))
        # Use the first child's genuine GPU report against the second child's
        # signed workload. Separately change only the buyer's image expectation.
        _proof_refusal(fresh, old["proof"]["gpu"], runtime, "nonce_mismatch")
        other = runtime[:-1] + ("0" if runtime[-1] != "0" else "1")
        _proof_refusal(fresh, fresh["proof"]["gpu"], other, "image_digest_mismatch")
    return ["new_generation", "new_keys", "old_connection_rejected",
            "revoked_generation_rejected", "lower_limit_rejected",
            "paired_profile_rejected", "revoked_runtime_rejected", "revoked_vbios_rejected",
            "cross_session_gpu_rejected", "different_image_rejected"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True)
    args = parser.parse_args()
    try:
        unsupported_sampling(args.runtime)
        print(json.dumps({"checks": ["unsupported_sampling_rejected", *exercise(args.runtime)]}))
    except Exception as exc:
        print(json.dumps({"failed": type(exc).__name__}))
        raise SystemExit(1) from None
