"""Check two live warmups without a wallet, prompt, order or deposit."""
import argparse
import json

from private_attestation import _validate_identity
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
    return ["new_generation", "new_keys", "old_connection_rejected",
            "revoked_generation_rejected", "lower_limit_rejected"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps({"checks": exercise(args.runtime)}))
    except Exception as exc:
        print(json.dumps({"failed": type(exc).__name__}))
        raise SystemExit(1) from None
