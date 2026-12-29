#!/usr/bin/env python3
"""Independent buyer-side verifier for a live Phala dstack GPU TEE TIMP provider.

Verifies in one shot before any private prompt is transmitted:
  1. Live enclave-terminated TLS peer SPKI SHA-256 (L4 SNI passthrough `-8788s`).
  2. Fresh Intel TDX v4 DCAP quote (`dcap-qvl` + Intel PCS) bound to
     `report_data = sha256("timp.attest.v2\\0" || meter || tls_spki || e2ee_key || nonce)`
     and pinned `MRTD` / `RTMR3` measurements.
  3. Raw NVIDIA Confidential Computing GPU evidence appraised locally with
     `nvattest` against all 8 strict OCSP + driver/VBIOS RIM version checks,
     bound to the exact same `report_data` nonce.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import ssl
import sys
import urllib.request
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from timp.buyer import verify_dcap_tdx_attestation
from timp.gpu_verification import verify_gpu_evidence


def _fetch_json_with_spki(url: str, timeout: float = 30.0) -> tuple[dict[str, Any], bytes]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "timp-verifier/1.0"})
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
        der = resp.fp.raw._sock.getpeercert(binary_form=True)  # type: ignore[attr-defined]
        cert = x509.load_der_x509_certificate(der)
        spki_der = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        spki_sha256 = hashlib.sha256(spki_der).digest()
        payload = json.loads(resp.read().decode("utf-8"))
        return payload, spki_sha256


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a live Phala GPU TEE TIMP provider.")
    parser.add_argument("provider_url", help="Base URL, e.g. https://<app-id>-8788s.<gateway>")
    parser.add_argument("--expected-mrtd", action="append", default=[], help="Approved Intel TDX MRTD hex (repeatable)")
    for register in ("rtmr0", "rtmr1", "rtmr2"):
        parser.add_argument(f"--expected-{register}", action="append", default=[])
    parser.add_argument("--expected-rtmr3", action="append", default=[], help="Approved Intel TDX RTMR3 hex (repeatable)")
    parser.add_argument("--gpu-ueid", required=True, help="Pinned NVIDIA GPU UEID")
    parser.add_argument("--gpu-hwmodel", required=True, help="Pinned NVIDIA GPU hardware model")
    parser.add_argument("--gpu-driver", required=True, help="Pinned NVIDIA GPU driver version")
    parser.add_argument("--gpu-vbios", required=True, help="Pinned NVIDIA GPU VBIOS version")
    parser.add_argument("--nvattest-bin", default=os.environ.get("TIMP_NVATTEST_BIN", "nvattest"))
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args()

    base = args.provider_url.rstrip("/")
    challenge = secrets.token_bytes(32)
    report, tls_spki = _fetch_json_with_spki(f"{base}/v1/attestation?nonce={challenge.hex()}")

    meter_address = report.get("meter_address")
    if not isinstance(meter_address, str):
        raise SystemExit("FAIL: /v1/attestation missing meter_address")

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

    summary = {
        "verified": True,
        "provider_url": base,
        "meter_address": meter_address,
        "tls_spki_sha256": "0x" + tls_spki.hex(),
        "challenge": "0x" + challenge.hex(),
        "gpu_policy": gpu_policy,
        "expected_measurements": expected_measurements,
    }
    text = json.dumps(summary, indent=2)
    if args.out is not None:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
