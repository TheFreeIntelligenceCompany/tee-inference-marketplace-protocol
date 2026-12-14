"""Recheck a paid private job against independently trusted evidence.

The output contains no approval, decryption material or conversation. No
historical result can become an in-memory authorization for a new purchase.
"""
import argparse
import json
import os
from pathlib import Path
import re
import time

from nacl.public import PrivateKey as Reader
from web3.logs import DISCARD

import verify
from private_attestation import (
    _check_revocations, _gpu_claim, _revoked_values, _validate_identity, _verified_claims,
    _check_local_gpu, _require_expected_ueid, _validate_expected_ueid,
)
from private_client import _recover_approved, restore
from private_instance_pin import require_signed_instance, validate_expected_instance
from private_engine import historical_profile
from private_receipt import CONTRACT, DEPOSIT, SELLER
from private_trial import (read_key, synthetic, batch_size_for_case, limit_for_case,
                           trial_archive_path, validate_trial_id)
from qwen_buyer import IMAGE, PROJECT
from qwen_chain import DeliveryReader
from qwen_gpu import verify as verify_nvidia
from qwen_keeper import KEEPER
from qwen_link import bound_challenge, gpu_nonce


def _funding_time(chain, tx_hash, channel, claim_block):
    receipt = chain.w3.eth.get_transaction_receipt(tx_hash)
    number = receipt["blockNumber"]
    block = chain.w3.eth.get_block(number)
    if (receipt["status"] != 1 or receipt["to"] != CONTRACT or number > claim_block
            or bytes(receipt["transactionHash"]) != bytes.fromhex(tx_hash[2:])
            or bytes(receipt["blockHash"]) != bytes(block["hash"])):
        raise ValueError("funding was not canonical")
    events = chain.contract.events.Funded().process_receipt(receipt, errors=DISCARD)
    if len(events) != 1:
        raise ValueError("ambiguous channel funding")
    event = events[0]
    args = event["args"]
    if (event["address"] != CONTRACT or event["blockNumber"] != number
            or bytes(event["transactionHash"]) != bytes(receipt["transactionHash"])
            or bytes(event["blockHash"]) != bytes(block["hash"])
            or bytes(args["channel"]) != channel or args["buyer"] != chain.buyer
            or args["provider"] != SELLER or args["deposited"] != DEPOSIT):
        raise ValueError("funding did not match approved channel")
    return int(block["timestamp"])


def audit(chain, auth, reader, runtime, limit, funding, claim, *, original_revoked=(), revoked=(),
          batch_size=1, delivery_controls=False, expected_ueid=None,
          expected_instance=None):
    """Verify actual seller credit evidence and reappraise the historical hardware.

    The caller supplies trusted policy inputs, including any restrictions in
    effect at purchase. Current restrictions are reported separately. Never
    honor an archive's own timestamp, signing keys or cached NVIDIA appraisal.
    """
    expected_ueid = _validate_expected_ueid(expected_ueid)
    expected_instance = validate_expected_instance(expected_instance)
    for tx in (funding, claim):
        if not re.fullmatch("0x[0-9a-f]{64}", tx):
            raise ValueError("invalid transaction reference")
    original_revoked = _revoked_values(original_revoked)
    revoked = _revoked_values(revoked)
    # First authenticate the job (including its exact proof digest), buyer
    # voucher, keeper transaction and signed, encrypted delivery.
    _, envelope, public = _recover_approved(
        chain, runtime, limit, reader, auth, keeper=KEEPER, tx_hash=claim,
        batch_size=batch_size)
    at = _funding_time(chain, funding, envelope.channel, public["block"])
    if at > envelope.valid_until or at > int(time.time()) + verify.CLOCK_SKEW_SECONDS:
        raise ValueError("invalid funding time")
    bundle = auth["proof"]
    h, evidence = bundle["identity"], bundle["gpu"]
    historical = historical_profile(
        h["settings"]["profile"], auth["payload"]["settings"]["profile"], limit,
        batch_size=batch_size)
    _, generation = _validate_identity(
        h, bytes.fromhex(auth["challenge"]), runtime, historical, bytes.fromhex(auth["tls"]),
        historical=True)
    keys = verify.fetch_google_jwks()
    claims = _verified_claims(bundle, keys, now=at)
    instance_pin_match = require_signed_instance(claims, expected_instance)
    verify.verify_proof(bundle["google"], challenge=bound_challenge(h, evidence),
                        expected_project=PROJECT, expected_image=IMAGE+"@"+runtime,
                        expected_digest=runtime, jwks=keys, now=at)
    gpu = _gpu_claim(claims)
    _check_revocations(h, evidence, gpu, generation, original_revoked)
    nonce = gpu_nonce(h)
    local = verify_nvidia(evidence, nonce)
    _check_local_gpu(local, gpu, evidence, nonce)
    _require_expected_ueid(local, expected_ueid)

    denied = False
    try:
        _check_revocations(h, evidence, gpu, generation, revoked)
    except ValueError as exc:
        if str(exc) != "private attestation identity is revoked":
            raise
        denied = True
    stale = False
    now = int(time.time())
    try:
        verify.verify_google_token(bundle["google"]["token"], jwks=keys, now=now)
    except verify.VerificationError as exc:
        if exc.reason not in ("token_expired", "token_too_old"):
            raise
        stale = True
    report = {"claim": claim, "block": public["block"], "amount": public["amount"],
              "delivery_verified": True, "historical_evidence_verified": True,
              "revoked_now": denied, "stale_for_new_work": stale,
              "expired_now": claims["exp"] <= now}
    if expected_instance is not None:
        report["instance_pin_match"] = instance_pin_match
    if delivery_controls:
        from private_delivery_controls import run_paid_private_delivery_controls
        from private_receipt import Session
        from qwen_link import session

        try:
            report["delivery_controls"] = run_paid_private_delivery_controls(
                session(bundle, session_factory=Session), auth["payload"], envelope, reader,
                settled_amount=public["amount"])
        except Exception:
            # Qualification can fail without reversing the verified payment.
            report["delivery_controls"] = {"failed": True}
    return report


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--case", choices=("typo", "one", "two", "tool", "leave", "single", "paired"), required=True)
    parser.add_argument("--trial-id", help="select a separate synthetic trial archive (canonical positive decimal)")
    for field in ("buyer", "runtime", "funding", "claim"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--original-revoked", action="append", default=[])
    parser.add_argument("--revoked", action="append", default=[])
    parser.add_argument("--expected-ueid",
                        help="pin historical appraisal to an independently approved H100 UEID")
    parser.add_argument("--expected-instance", metavar="NAME:ID",
                        help="pin historical appraisal to a signed GCE instance name and ID")
    parser.add_argument("--delivery-controls", action="store_true",
                        help="Check altered results and wrong approval on local copies only")
    args = parser.parse_args()
    try:
        args.expected_ueid = _validate_expected_ueid(args.expected_ueid)
    except ValueError:
        parser.error("--expected-ueid must be a nonzero 0x-prefixed 20-byte hexadecimal identifier")
    try:
        args.expected_instance = validate_expected_instance(args.expected_instance)
    except ValueError:
        parser.error("--expected-instance must be a valid GCE NAME:ID pin")
    try:
        args.trial_id = validate_trial_id(args.trial_id)
        approval_root = trial_archive_path(args.keys, args.case, args.trial_id)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        reader = Reader(read_key(args.keys, "reader"))
        auth = restore(approval_root, reader)
        if args.case in ("single", "paired"):
            if auth.get("payload", {}).get("chat") != synthetic(args.case):
                raise ValueError("approval chat differs from the fixed batch trial")
        chain = DeliveryReader(args.buyer, SELLER)
        limit = limit_for_case(args.case)
        batch_size = batch_size_for_case(args.case)
        audit_options = dict(original_revoked=args.original_revoked, revoked=args.revoked,
                             batch_size=batch_size, delivery_controls=args.delivery_controls)
        if args.expected_ueid is not None:
            audit_options["expected_ueid"] = args.expected_ueid
        if args.expected_instance is not None:
            audit_options["expected_instance"] = args.expected_instance
        result = audit(chain, auth, reader, args.runtime, limit, args.funding, args.claim,
                       **audit_options)
        print(json.dumps(result, sort_keys=True))
        if result.get("delivery_controls", {}).get("failed"):
            raise SystemExit(1)
    except Exception as exc:
        # A failed reappraisal cannot undo an existing settlement.
        print(json.dumps({"historical_evidence_verified": False, "failed": type(exc).__name__}))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
