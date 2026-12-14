"""Wallet-free first-boot check for a fresh private serving release.

The probe proves the buyer-side release and boot markers, then asks the worker
to validate one deterministic public request for a channel that was never
opened. It never creates a buyer account, stores an approval, or sends an
inference order.
"""

from __future__ import annotations

import json
import re
import sys
import time

from eth_utils import keccak, to_checksum_address

import private_client as client
import private_release
from private_trial import _required_boot_fingerprints
from private_funding import funding_request, validate_funding
from private_instance_pin import validate_expected_instance
from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER
from private_transport import receive, send
from qwen_link import digest
from timp.wire import ChannelTerms, JobVoucher, channel_id, terms_to_dict, voucher_to_dict


_EXPECTED_CONTROLS = (
    "H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11",
)
_BOOT_FINGERPRINTS = ("P05", "P06", "P07")
_RUNTIME = re.compile(r"sha256:[0-9a-f]{64}\Z", re.ASCII)
_APPROVAL_SECONDS = 300
_RESPONSE_BYTES = 256
_UNFUNDED_REPLY = {"rejected": "unfunded_channel"}


def _public_request(execution, proof_ref: bytes) -> dict:
    """Build a deterministic public funding tuple without a buyer wallet."""
    if type(proof_ref) is not bytes or len(proof_ref) != 32:
        raise ValueError("probe failed")
    proof = proof_ref.hex()
    buyer_seed = digest(b"unfunded-probe-buyer", {"proof": proof})
    buyer_bytes = keccak(buyer_seed)[-20:]
    reader_public = digest(b"unfunded-probe-reader", {"proof": proof})
    if buyer_bytes == bytes(20) or reader_public == bytes(32):
        raise ValueError("probe failed")
    buyer = to_checksum_address("0x" + buyer_bytes.hex())
    now = int(time.time())
    deadline = now + _APPROVAL_SECONDS
    terms = ChannelTerms(SELLER, execution.meter, reader_public, deadline, RATES)
    channel_salt = digest(b"unfunded-probe-channel-salt", {"proof": proof})
    if channel_salt == bytes(32):
        raise ValueError("probe failed")
    channel = channel_id(CHAIN_ID, CONTRACT, buyer, channel_salt, terms, DEPOSIT)
    job = digest(b"unfunded-probe-job", {"proof": proof})
    if job == bytes(32):
        raise ValueError("probe failed")
    voucher = JobVoucher(channel, job, DEPOSIT, deadline - 60)
    # The worker checks only the canonical public channel tuple before the
    # sealed frame. This placeholder signature and empty chat never leave this
    # process; no buyer signing key or private order exists in this probe.
    payload = {
        "chat": {},
        "salt": digest(b"unfunded-probe-order-salt", {"proof": proof}).hex(),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "00" * 65,
        "settings": execution.settings,
        "buyer": buyer,
        "channel_salt": channel_salt.hex(),
        "deposit": DEPOSIT,
    }
    return validate_funding(funding_request(payload), execution.meter)


def _validate_fingerprints(value) -> dict[str, str]:
    if type(value) is not dict or set(value) != set(_BOOT_FINGERPRINTS):
        raise ValueError("probe failed")
    result = {}
    for name in _BOOT_FINGERPRINTS:
        fingerprint = value[name]
        if (type(fingerprint) is not str or re.fullmatch(r"[0-9a-f]{64}", fingerprint,
                                                        re.ASCII) is None
                or fingerprint == "0" * 64):
            raise ValueError("probe failed")
        result[name] = fingerprint
    if len(set(result.values())) != len(_BOOT_FINGERPRINTS):
        raise ValueError("probe failed")
    return result


def _run(expected_instance: str, *, include_identity: bool) -> dict:
    """Run exactly one no-funds public funding request on the pinned worker."""
    expected_instance = validate_expected_instance(expected_instance)
    if expected_instance is None:
        raise ValueError("probe failed")
    plan = private_release.release_plan()
    runtime = plan.get("expected_runtime") if type(plan) is dict else None
    if type(runtime) is not str or _RUNTIME.fullmatch(runtime) is None:
        raise ValueError("probe failed")

    with client.connect() as peer:
        execution, auth = client.prove(
            peer, runtime, 128, controls=True, batch_size=1,
            expected_instance=expected_instance,
        )
        if (type(auth) is not dict or auth.get("rejected") != list(_EXPECTED_CONTROLS)
                or type(execution.attestation_ref) is not bytes
                or len(execution.attestation_ref) != 32):
            raise ValueError("probe failed")
        fingerprints = _validate_fingerprints(_required_boot_fingerprints(peer, auth))
        client._check_live_approval(
            peer, execution, auth, (), expected_instance=expected_instance,
        )
        identity = None
        if include_identity:
            import private_restart
            identity = private_restart.summarize_observation(
                peer, execution, auth, expected_instance,
            )
        request = _public_request(execution, execution.attestation_ref)
        send(peer, request)
        response = receive(peer, _RESPONSE_BYTES)
        if type(response) is not dict or response != _UNFUNDED_REPLY:
            raise ValueError("probe failed")

    channel = request.get("funding")
    if type(channel) is not str or re.fullmatch(r"[0-9a-f]{64}", channel, re.ASCII) is None:
        raise ValueError("probe failed")
    result = {
        "status": "unfunded_channel_confirmed",
        "proof_digest": execution.attestation_ref.hex(),
        "boot_fingerprints": fingerprints,
        "channel": channel,
    }
    if include_identity:
        return result, identity
    return result


def run(expected_instance: str) -> dict:
    """Run the existing CLI-compatible no-funds check."""
    return _run(expected_instance, include_identity=False)


def run_with_summary(expected_instance: str) -> tuple[dict, dict]:
    """Internal baseline API returning the closed probe's validated identity."""
    return _run(expected_instance, include_identity=True)


def main(argv: list[str] | None = None) -> int:
    """Accept exactly one instance pin and emit only a fixed public summary."""
    args = sys.argv[1:] if argv is None else argv
    try:
        if (type(args) is not list or len(args) != 2 or args[0] != "--expected-instance"):
            raise ValueError("probe failed")
        result = run(args[1])
    except Exception:
        print(json.dumps({"status": "failed"}, sort_keys=True), flush=True)
        return 1
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
