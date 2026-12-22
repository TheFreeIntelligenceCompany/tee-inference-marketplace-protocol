#!/usr/bin/env python3
"""Live end-to-end verification + Base Sepolia synthetic purchase against a Phala GPU TEE provider.

Runs in order:
  1. Pre-disclosure verification: live TLS SPKI + Intel TDX v4 DCAP quote
     (`dcap-qvl` + pinned MRTD/RTMR3) + strict 8-field local NVIDIA GPU CC
     evidence (`nvattest --verifier local`) bound to the same `report_data`.
  2. Negative check: unfunded-channel request is refused before generation.
  3. Live synthetic purchase (optional, when `--buyer-key-env` is provided):
     opens/reuses a Base Sepolia channel, sends a synthetic prompt committed to
     the verified model manifest, runtime digest, and normalized settings,
     decrypts the delivery, and verifies the enclave-signed `SignedExecutionStatement`
     and outer receipt counters.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from coincurve import PrivateKey
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import verify_dcap_tdx_attestation
from timp.execution_evidence import (
    create_job_commitment,
    decode_execution_package,
    verify_execution_statement,
)
from timp.gpu_verification import verify_gpu_evidence
from timp.settings import normalize_settings
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    JobVoucher,
    address_from_privkey,
    canonical_request_job_id,
    channel_id,
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    sign_voucher,
    verify_receipt,
    voucher_to_dict,
)


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    timeout: float = 120.0,
) -> tuple[int, dict[str, Any], bytes]:
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json", "User-Agent": "timp-e2e/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=_ssl_context(), timeout=timeout) as resp:
            der = resp.fp.raw._sock.getpeercert(binary_form=True)  # type: ignore[attr-defined]
            cert = x509.load_der_x509_certificate(der)
            spki_der = cert.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            return resp.status, json.loads(resp.read().decode("utf-8")), hashlib.sha256(spki_der).digest()
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return exc.code, parsed, b""


def _hex32(value: str, name: str) -> bytes:
    cleaned = value.strip().lower().removeprefix("0x")
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"{name} must be 32 bytes")
    return raw


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Phala GPU TEE verification + synthetic Base Sepolia E2E.")
    parser.add_argument("provider_url", help="Base URL, e.g. https://<app-id>-8788s.<gateway>")
    parser.add_argument("--expected-mrtd", action="append", default=[])
    for register in ("rtmr0", "rtmr1", "rtmr2"):
        parser.add_argument(f"--expected-{register}", action="append", default=[])
    parser.add_argument("--expected-rtmr3", action="append", default=[])
    parser.add_argument("--gpu-ueid", required=True)
    parser.add_argument("--gpu-hwmodel", required=True)
    parser.add_argument("--gpu-driver", required=True)
    parser.add_argument("--gpu-vbios", required=True)
    parser.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    parser.add_argument(
        "--model-manifest-id",
        default="0x4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7",
    )
    parser.add_argument("--runtime-id", required=True)
    parser.add_argument(
        "--policy-id",
        default="0x0000000000000000000000000000000000000000000000000000000000000001",
    )
    parser.add_argument(
        "--attestation-ref",
        default="0x0000000000000000000000000000000000000000000000000000000000000001",
    )
    parser.add_argument("--generation", type=int, default=1)
    parser.add_argument("--chain-id", type=int, default=84532)
    parser.add_argument("--contract", default="0xA54538446Add7a6cCbb62087eA9a433eA712806e")
    parser.add_argument("--channel-id", default=None, help="Existing funded channel ID (0x...) for synthetic purchase")
    parser.add_argument("--buyer-key-env", default=None, help="Env var name holding buyer secp256k1 private key hex")
    parser.add_argument("--nvattest-bin", default=os.environ.get("TIMP_NVATTEST_BIN", "nvattest"))
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    base = args.provider_url.rstrip("/")
    challenge = secrets.token_bytes(32)
    status, report, tls_spki = _request_json(f"{base}/v1/attestation?nonce={challenge.hex()}")
    if status != 200:
        raise SystemExit(f"FAIL: /v1/attestation returned HTTP {status}: {report}")

    meter_address = report["meter_address"]
    expected_measurements: dict[str, list[str]] = {}
    if args.expected_mrtd:
        expected_measurements["mrtd"] = args.expected_mrtd
    for register in ("rtmr0", "rtmr1", "rtmr2"):
        if getattr(args, f"expected_{register}"):
            expected_measurements[register] = getattr(args, f"expected_{register}")
    if args.expected_rtmr3:
        expected_measurements["rtmr3"] = args.expected_rtmr3

    verify_dcap_tdx_attestation(
        report,
        challenge,
        meter_address,
        peer_tls_pubkey_sha256="0x" + tls_spki.hex(),
        expected_measurements=expected_measurements or None,
    )
    gpu_policy = {
        "ueid": args.gpu_ueid,
        "hwmodel": args.gpu_hwmodel,
        "driver_version": args.gpu_driver,
        "vbios_version": args.gpu_vbios,
    }
    verify_gpu_evidence(
        report,
        challenge,
        meter_address,
        tls_spki,
        gpu_policy,
        nvattest_bin=args.nvattest_bin,
    )

    # Step 2: Negative check — unfunded channel must be refused before generation
    fake_buyer = PrivateKey(secrets.token_bytes(32))
    fake_reader = X25519PrivateKey.generate()
    fake_channel = secrets.token_bytes(32)
    model_id_b = _hex32(args.model_manifest_id, "model_manifest_id")
    runtime_id_b = _hex32(args.runtime_id, "runtime_id")
    policy_id_b = _hex32(args.policy_id, "policy_id")
    attestation_ref_b = _hex32(args.attestation_ref, "attestation_ref")

    messages = [{"role": "user", "content": "Reply with exactly: TIMP_SYNTHETIC_OK"}]
    norm = normalize_settings(
        {"model": args.model, "messages": messages, "max_tokens": 32, "temperature": 0.0}
    )
    salt = secrets.token_bytes(32)
    req_job = canonical_request_job_id(
        salt,
        model=args.model,
        messages=messages,
        max_tokens=norm.max_tokens,
        temperature=norm.temperature,
    )
    commitment = create_job_commitment(
        req_job,
        model_id=model_id_b,
        runtime_id=runtime_id_b,
        settings_id=bytes.fromhex(norm.digest),
        policy_id=policy_id_b,
    )
    sep = domain_separator(args.chain_id, args.contract)
    unfunded_voucher = JobVoucher(
        channel=fake_channel,
        job=commitment.job_id,
        ceiling=100_000,
        valid_until=int(time.time()) + 300,
    )
    unfunded_payload = {
        "channel": "0x" + fake_channel.hex(),
        "voucher": voucher_to_dict(unfunded_voucher),
        "voucher_sig": "0x" + sign_voucher(fake_buyer, sep, unfunded_voucher).hex(),
        "reader_pk": "0x" + bytes(fake_reader.public_key).hex(),
        "request_salt": "0x" + salt.hex(),
        "model": args.model,
        "messages": messages,
        "max_tokens": 32,
        "temperature": 0.0,
    }
    unfunded_status, unfunded_body, _ = _request_json(
        f"{base}/v1/chat/completions", method="POST", body=unfunded_payload
    )
    if unfunded_status == 200:
        raise SystemExit("FAIL: provider accepted an unfunded channel!")

    result_summary: dict[str, Any] = {
        "verified_attestation": True,
        "provider_url": base,
        "meter_address": meter_address,
        "tls_spki_sha256": "0x" + tls_spki.hex(),
        "gpu_policy": gpu_policy,
        "unfunded_refusal_http_status": unfunded_status,
        "unfunded_refusal_error": unfunded_body.get("error", unfunded_body),
        "synthetic_purchase": None,
    }

    # Step 3: Live synthetic purchase if funded channel + buyer key provided
    if args.channel_id and args.buyer_key_env:
        buyer_hex = os.environ.get(args.buyer_key_env, "").strip().removeprefix("0x")
        if not buyer_hex:
            raise SystemExit(f"FAIL: env var {args.buyer_key_env} is not set")
        buyer_key = PrivateKey(bytes.fromhex(buyer_hex))
        reader_sk = X25519PrivateKey.generate()
        cid = _hex32(args.channel_id, "channel_id")

        live_salt = secrets.token_bytes(32)
        live_req_job = canonical_request_job_id(
            live_salt,
            model=args.model,
            messages=messages,
            max_tokens=norm.max_tokens,
            temperature=norm.temperature,
        )
        live_commitment = create_job_commitment(
            live_req_job,
            model_id=model_id_b,
            runtime_id=runtime_id_b,
            settings_id=bytes.fromhex(norm.digest),
            policy_id=policy_id_b,
        )
        voucher = JobVoucher(
            channel=cid,
            job=live_commitment.job_id,
            ceiling=200_000,
            valid_until=int(time.time()) + 300,
        )
        live_payload = {
            "channel": "0x" + cid.hex(),
            "voucher": voucher_to_dict(voucher),
            "voucher_sig": "0x" + sign_voucher(buyer_key, sep, voucher).hex(),
            "reader_pk": "0x" + bytes(reader_sk.public_key).hex(),
            "request_salt": "0x" + live_salt.hex(),
            "model": args.model,
            "messages": messages,
            "max_tokens": 32,
            "temperature": 0.0,
        }
        live_status, live_resp, live_spki = _request_json(
            f"{base}/v1/chat/completions", method="POST", body=live_payload
        )
        if live_spki != tls_spki:
            raise SystemExit("FAIL: TLS peer SPKI changed between attestation and inference!")
        if live_status != 200:
            raise SystemExit(f"FAIL: synthetic purchase returned HTTP {live_status}: {live_resp}")

        envelope = envelope_from_dict(live_resp["envelope"])
        if not verify_receipt(sep, envelope.channel, envelope.receipt, envelope.witness_sig, meter_address):
            raise SystemExit("FAIL: outer receipt witness signature verification failed!")
        plaintext = decrypt_delivery(
            envelope.encrypted,
            envelope.release_key,
            envelope.channel,
            envelope.receipt.job,
            reader_sk,
        )
        statement = decode_execution_package(plaintext)
        verified_result = verify_execution_statement(
            statement,
            expected_context={
                "channel": cid,
                "job_id": live_commitment.job_id,
                "generation": args.generation,
                "model_id": model_id_b,
                "runtime_id": runtime_id_b,
                "settings_id": bytes.fromhex(norm.digest),
                "policy_id": policy_id_b,
                "attestation_ref": attestation_ref_b,
            },
            approved_signer=meter_address,
            receipt_usage=envelope.receipt.counters,
        )
        result_summary["synthetic_purchase"] = {
            "verified_execution_statement": True,
            "job_id": "0x" + live_commitment.job_id.hex(),
            "model": verified_result["model"],
            "finish_reason": verified_result["finish_reason"],
            "usage": verified_result["usage"],
            "content_preview": str(verified_result.get("content", ""))[:120],
        }

    text = json.dumps(result_summary, indent=2)
    if args.out is not None:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
