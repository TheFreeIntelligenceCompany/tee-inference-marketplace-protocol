"""One synthetic order only. The pinned seller is a dedicated Base Sepolia account."""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import time

from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader, PublicKey, SealedBox

import verify
from qwen_engine import SETTINGS
from qwen_link import (bound_challenge, check_policy, digest, encode, gpu_nonce, session)
from qwen_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER, Session
from timp.wire import (ChannelTerms, JobVoucher, address_from_privkey, channel_id,
                       domain_separator, envelope_from_dict, sign_voucher,
                       terms_to_dict, voucher_from_dict, voucher_to_dict)

PROJECT = "timp-h100-test-261212-4afe"
IMAGE = f"us-central1-docker.pkg.dev/{PROJECT}/timp-cs-probe-4afe/qwen"
MODEL = "sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7"
PROMPT = "What is seventeen plus twenty-five? Respond with only the decimal number."
ROOT = Path("private")


def post(endpoint, request):
    conn = http.client.HTTPConnection("127.0.0.1", 23491, timeout=110)
    try:
        conn.request("POST", endpoint, encode(request), {"Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read(262145)
        if response.status != 200 or len(raw) > 262144:
            raise RuntimeError(f"worker rejected {endpoint}, status {response.status}")
        obj = json.loads(raw)
        if encode(obj) != raw:
            raise ValueError("noncanonical worker reply")
        return obj
    finally:
        conn.close()


def appraise(bundle, challenge, runtime, jwks, verify_nvidia, *, settings=SETTINGS,
             session_factory=None):
    if set(bundle) != {"identity", "gpu", "google"}:
        raise ValueError("proof fields")
    h, evidence, proof = (bundle[k] for k in ("identity", "gpu", "google"))
    check_policy(h, challenge, runtime, MODEL, settings)
    expected = dict(expected_project=PROJECT, expected_image=IMAGE+"@"+runtime,
                    expected_digest=runtime, jwks=jwks)
    bound = bound_challenge(h, evidence)
    verify.verify_proof(proof, challenge=bound, **expected)
    verify.run_negative_controls(proof, challenge=bound, **expected)
    claims = verify.verify_google_token(proof["token"], jwks=jwks)
    gpu = claims["submods"]["nvidia_gpu"]["gpus"][0]
    local = verify_nvidia(evidence, gpu_nonce(h))
    if local.get("verified") is not True:
        raise ValueError("NVIDIA appraisal failed")
    check_gpu_join(local, gpu)
    return session(bundle, session_factory=session_factory)


def check_gpu_join(local, gpu):
    # NVAT 2.1.0 renders this H100 ID in decimal, Google uses 20-byte hex.
    nv, cs = local.get("ueid"), gpu.get("ueid")
    if (not isinstance(nv, str) or not re.fullmatch(r"[1-9][0-9]{0,48}", nv)
            or not isinstance(cs, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", cs)
            or int(nv, 10) != int(cs, 16)):
        raise ValueError("GPU evidence disagreement on ueid")
    for field in ("driver_version", "vbios_version"):
        if not local.get(field) or local[field] != gpu.get(field):
            raise ValueError("GPU evidence disagreement on " + field)


def order(execution, buyer, reader, *, prompt=PROMPT):
    salt, channel_salt = secrets.token_bytes(32), secrets.token_bytes(32)
    terms = ChannelTerms(SELLER, execution.meter, bytes(reader.public_key),
                         int(time.time()) + 900, RATES)
    address = address_from_privkey(buyer)
    channel = channel_id(CHAIN_ID, CONTRACT, address, channel_salt, terms, DEPOSIT)
    voucher = JobVoucher(channel, execution.job(prompt, salt), DEPOSIT, terms.deadline-60)
    sig = sign_voucher(buyer, domain_separator(CHAIN_ID, CONTRACT), voucher)
    payload = dict(prompt=prompt, salt=salt.hex(), terms=terms_to_dict(terms),
                   voucher=voucher_to_dict(voucher), voucher_sig=sig.hex(), settings=execution.settings,
                   buyer=address, channel_salt=channel_salt.hex(), deposit=DEPOSIT)
    return payload, terms, channel_salt


def seal(payload, box):
    raw = SealedBox(PublicKey(bytes.fromhex(box))).encrypt(encode(payload))
    return {"sealed": base64.b64encode(raw).decode("ascii")}


def save(name, obj):
    with (ROOT / name).open("xb") as f:
        f.write(encode(obj))
        f.flush()
        os.fsync(f.fileno())


def verified_charge(execution, payload, envelope, reader, *, settings=SETTINGS):
    if encode(execution.settings) != encode(settings) or encode(payload["settings"]) != encode(settings):
        raise ValueError("unapproved settings")
    charge = execution.check(payload, envelope)
    if not 0 < charge <= DEPOSIT:
        raise ValueError("charge outside authorized range")
    result = execution.recover(payload, envelope, reader)
    if result["status"] != "complete" or result["model"] != MODEL or not result["content"].strip():
        raise ValueError("unapproved execution result")
    return charge


def check_archive(auth):
    """Check integrity against the reference the execution signature must cover."""
    proof = auth.get("proof")
    if (not isinstance(proof, dict) or encode(proof.get("identity")) != encode(auth["identity"])
            or digest(b"proof", proof).hex() != auth["ref"]):
        raise ValueError("archived proof mismatch")


def run(runtime, pay, chain, buyer, reader, *, settings=SETTINGS, relay=None, prompt=PROMPT):
    from qwen_gpu import verify as verify_nvidia
    challenge = secrets.token_bytes(32)
    bundle = post("/prove", dict(challenge=challenge.hex(), runtime=runtime))
    jwks = verify.fetch_google_jwks()
    execution = appraise(bundle, challenge, runtime, jwks, verify_nvidia, settings=settings)
    print("Google workload, NVIDIA report, GPU identity and negative controls passed", flush=True)
    if not pay:
        return
    h = bundle["identity"]
    if prompt != PROMPT:
        raise ValueError("only the public arithmetic question is approved")
    payload, terms, channel_salt = order(execution, buyer, reader, prompt=prompt)
    voucher = voucher_from_dict(payload["voucher"])
    # Buyer-private evidence, never part of the settlement or exported report.
    # The key snapshot is an audit aid, never a replacement for trusted keys.
    save("authorization.json", dict(payload=payload, identity=h, ref=digest(b"proof", bundle).hex(),
                                    proof=bundle, google_public_keys=jwks, checked_at=int(time.time())))
    if chain.open(terms, channel_salt) != voucher.channel:
        raise RuntimeError("funded channel mismatch")
    print("channel opened", chain.open_tx, flush=True)
    envelope = envelope_from_dict(post("/infer", seal(payload, h["box"])))
    # Check the inner signature now. No completion or envelope is written locally.
    charge = verified_charge(execution, payload, envelope, reader, settings=settings)
    if relay is not None:
        settlement = relay(chain, envelope, h["meter"], charge)
        save("settlement.json", dict(settlement, funding=chain.open_tx))
        return recover(runtime, chain, reader, settings=settings)
    tx_hash = chain.settle(envelope)
    if chain.amount != charge:
        raise ValueError("settled amount differs from verified usage")
    save("settlement.json", dict(tx=tx_hash, block=chain.block, amount=chain.amount,
                                 funding=chain.open_tx))
    print("settled", tx_hash, chain.amount, "micro test USDC", flush=True)


def recover(runtime, chain, reader, *, settings=SETTINGS):
    auth = json.loads((ROOT / "authorization.json").read_bytes())
    check_archive(auth)
    settlement = json.loads((ROOT / "settlement.json").read_bytes())
    h, payload = auth["identity"], auth["payload"]
    check_policy(h, bytes.fromhex(h["challenge"]), runtime, MODEL, settings)
    execution = Session(bytes.fromhex(MODEL[7:]), bytes.fromhex(runtime[7:]), settings,
                        bytes.fromhex(auth["ref"]), h["meter"], h["signer"])
    voucher = voucher_from_dict(payload["voucher"])
    envelope = chain.recover(settlement["tx"], voucher.channel, voucher.job)
    if (chain.block != settlement["block"] or chain.amount != settlement["amount"]
            or execution.check(payload, envelope, allow_expired=True) != chain.amount):
        raise ValueError("recovered transaction or price mismatch")
    result = execution.recover(payload, envelope, reader)
    if result["status"] != "complete" or result["model"] != MODEL or not result["content"].strip():
        raise ValueError("unapproved recovered result")
    print(json.dumps(dict(settlement=settlement, job=voucher.job.hex(), channel=voucher.channel.hex(),
                          model=MODEL, runtime=runtime, attestation_ref=auth["ref"],
                          counters=envelope.receipt.counters.as_tuple(),
                          completion_sha256=hashlib.sha256(result["content"].encode()).hexdigest(),
                          answered_42=result["content"].strip()=="42"), sort_keys=True))
    return result


def credentials():
    if ROOT.is_symlink() or ROOT.stat().st_mode & 0o077 or ROOT.stat().st_uid != os.getuid():
        raise ValueError("unsafe state directory")
    buyer = PrivateKey((ROOT/"buyer").read_bytes())
    reader = Reader((ROOT/"reader").read_bytes())
    if (ROOT/"seller.address").read_text() != SELLER or address_from_privkey(buyer) == SELLER:
        raise ValueError("seller mismatch")
    return buyer, reader


def main():
    from qwen_chain import Chain
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["prove", "pay", "recover"])
    parser.add_argument("digest")
    args = parser.parse_args()
    buyer, reader = credentials()
    chain = Chain(buyer, SELLER)
    if args.mode == "recover":
        recover(args.digest, chain, reader)
    else:
        run(args.digest, args.mode == "pay", chain, buyer, reader)


if __name__ == "__main__":
    main()
