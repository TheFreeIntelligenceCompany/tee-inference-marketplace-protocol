#!/usr/bin/env python3
"""Fetch & cryptographically verify live Phala H200 enclave pins, then write base-mainnet-release.json.

Connects to `<enclave-url>` over TLS, extracts the live peer certificate SPKI SHA-256,
fetches `/v1/attestation?nonce=<32B>` and `/v1/quote` over the same SPKI-verified host,
parses `mrtd` and `rtmr0`-`rtmr3` directly from the raw Intel TDX v4/v5 DCAP quote bytes, runs full
Intel PCS DCAP verification via `timp.buyer.verify_dcap_tdx_attestation()`, cross-checks
`/v1/quote` against `base-mainnet.json` and `--provider-address`, and writes the verified
release manifest for `protocol/scripts/apply_mainnet_pins.py`. It also replays RTMR3 to prove that
the machine runs exactly the compose file that was rendered for this release.

The meter key and the TLS key change at each start, so the manifest holds neither. It prints the
`keeper.json` entry for the machine, with which the keeper takes both from the machine itself.

Usage:
  cd protocol && uv run python scripts/dump_enclave_pins.py \
    --enclave-url https://<app-id>-8788s.dstack-pha1-use1.phala.network \
    --provider-address 0xYourProviderPayoutAddress \
    --relay-url https://<your-relay-domain>/relay \
    --compose compose.rendered.yml \
    --attestation-json attestation.json \
    --out deployments/base-mainnet-release.json
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import ssl
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from eth_utils import keccak

from timp.buyer import (
    _decode_quote_bytes,
    _parse_tdx_quote_body,
    verify_dcap_tdx_attestation,
)
from timp.market import _require_empty_start, measured_compose_hash
from timp.wire import recover_signer

# Base Mainnet clients refuse a policy that does not pin all five.
REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
# `defaultRates` in demo/timp-web3-chat.js. The web chat refuses any other rates.
CLIENT_RATES = [300000, 60000, 1200000, 1200000]


def _https_get_json_with_spki(base_url: str, path: str, timeout: float = 30.0) -> tuple[dict[str, Any], bytes]:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Expected https:// enclave URL, got: {base_url!r}")
    port = parsed.port or 443

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout, context=ctx)
    try:
        conn.request("GET", path, headers={"Accept": "application/json", "User-Agent": "timp-pin-dumper/1.0"})
        resp = conn.getresponse()
        raw_body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"GET {path} returned HTTP {resp.status}: {raw_body[:240]!r}")
        if conn.sock is None:
            raise RuntimeError("TLS socket unavailable after response")
        der = conn.sock.getpeercert(binary_form=True)
        if not der:
            raise RuntimeError("Peer did not present a TLS certificate")
        cert = x509.load_der_x509_certificate(der)
        spki_der = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        spki_sha256 = hashlib.sha256(spki_der).digest()
        return json.loads(raw_body.decode("utf-8")), spki_sha256
    finally:
        conn.close()


def check_compose(raw_events: Any, rtmr3: str, app_compose: str, compose: str) -> None:
    """Prove that RTMR3 measures `app_compose`, and that it holds exactly our compose file."""
    try:
        compose_hash = measured_compose_hash(raw_events, rtmr3)
    except ValueError as exc:
        raise SystemExit(f"FAIL: {exc}") from None
    if compose_hash != hashlib.sha256(app_compose.encode()).hexdigest():
        raise SystemExit("FAIL: RTMR3 does not measure this app-compose document")
    document = json.loads(app_compose)
    if document.get("docker_compose_file", "").strip() != compose.strip():
        raise SystemExit("FAIL: the machine runs a different compose file from --compose")
    if (document.get("gpu_policy") or {}).get("attest_gpu") is False:
        raise SystemExit("FAIL: app-compose turns off the GPU check at boot (gpu_policy.attest_gpu is false)")


def _same_json_in_browser(value: Any) -> bool:
    """False for values that JavaScript writes differently, so that it would compute another digest."""
    if isinstance(value, dict):
        return all(_same_json_in_browser(v) for pair in value.items() for v in pair)
    if isinstance(value, list):
        return all(map(_same_json_in_browser, value))
    if isinstance(value, float):
        return not value.is_integer()
    return value.isascii() if isinstance(value, str) else value is None or abs(value) < 2**53


def _verify_quote_signature(quote: dict[str, Any], meter_address: str) -> None:
    """Same check the web chat runs: the quote body must be signed by the attested meter."""
    body = {k: v for k, v in quote.items() if k not in ("quote_digest", "quote_sig", "attestation")}
    if not _same_json_in_browser(body):
        raise SystemExit("FAIL: /v1/quote holds a value that the web chat cannot check")
    digest = keccak(b"TIMPQuoteV1/" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if "0x" + digest.hex() != str(quote.get("quote_digest", "")).lower():
        raise SystemExit("FAIL: /v1/quote quote_digest does not match the quote contents")
    signature = str(quote.get("quote_sig", ""))
    try:
        if not re.fullmatch(r"0x[0-9a-fA-F]{130}", signature):
            raise ValueError("not 65 bytes of 0x hex")
        signer = recover_signer(digest, bytes.fromhex(signature[2:]))
    except ValueError as exc:
        raise SystemExit(f"FAIL: /v1/quote quote_sig is not a valid signature ({exc})") from None
    if signer.lower() != meter_address.lower():
        raise SystemExit(f"FAIL: /v1/quote signed by {signer}, not attested meter {meter_address}")


def keeper_json(url: str, provider: str, measurements: dict[str, str], model: str, app_compose: str) -> str:
    """Say what to put into keeper.json. The entry stays right after a restart of the machine."""
    entry: dict[str, Any] = {"outbox_token": "<TIMP_OUTBOX_TOKEN of the machine>"}
    try:
        _require_empty_start(model, json.loads(app_compose))
    except ValueError:
        entry |= {"measurements": measurements, "payee": provider}
        note = (
            "No market policy can approve this app-compose, so the entry pins the measurements of this machine.\n"
            "The keeper checks the machine against them again after each restart. Run this script again only\n"
            "after you deploy another image, compose file or instance type."
        )
    else:
        entry |= {"market_policy": "policy.json", "payee": provider}
        note = (
            "The keeper checks the machine against policy.json again after each restart. Make that file with\n"
            "render_compose.py --market-policy and complete it as in spec/MARKET.md, \"Publishing a policy\"."
        )
    return f"--- keeper.json ---\n{note}\n{json.dumps({url: entry}, indent=2)}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract and verify live pins from a Phala TIMP enclave.")
    parser.add_argument("--enclave-url", required=True, help="Live L4 TLS passthrough URL (https://<app-id>-8788s...)")
    parser.add_argument("--provider-address", required=True, help="Expected Base Mainnet provider USDC payout address")
    parser.add_argument("--relay-url", required=True, help="Public Blind WebPKI Relay URL (https://.../relay)")
    parser.add_argument("--compose", type=Path, required=True, help="Rendered compose file that was deployed")
    parser.add_argument(
        "--attestation-json",
        type=Path,
        required=True,
        help="Output of `phala cvms attestation <name> --json`; supplies the measured app-compose document",
    )
    for register in REGISTERS:
        parser.add_argument(
            f"--expected-{register}",
            action="append",
            default=[],
            help=f"Optional pre-computed {register.upper()} to enforce",
        )
    parser.add_argument(
        "--deployment-json",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "deployments" / "base-mainnet.json",
        help="Path to base-mainnet.json (default: protocol/deployments/base-mainnet.json)",
    )
    parser.add_argument(
        "--model-id",
        default="Jaython/Qwen4-35B-A3B-FP8-Uncensored",
        help="Expected model ID served by the enclave",
    )
    parser.add_argument(
        "--rpc-url",
        default="https://mainnet.base.org",
        help="Public Base Mainnet RPC URL for clients",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "deployments" / "base-mainnet-release.json",
        help="Output release manifest JSON path",
    )
    args = parser.parse_args()

    if not args.deployment_json.is_file():
        raise SystemExit(f"Deployment file not found: {args.deployment_json}")
    dep = json.loads(args.deployment_json.read_text(encoding="utf-8"))
    expected_chain_id = int(dep["chain_id"])
    expected_contract = str(dep["delivery_channel"]).strip()
    expected_provider = args.provider_address.strip()

    enclave_url = args.enclave_url.strip().rstrip("/")
    nonce = secrets.token_bytes(32)
    print(f"[dump-pins] Fetching {enclave_url}/v1/attestation ...")
    report, spki_sha256 = _https_get_json_with_spki(enclave_url, f"/v1/attestation?nonce={nonce.hex()}")
    spki_hex = "0x" + spki_sha256.hex()

    meter_address = str(report.get("meter_address") or "").strip()
    if not meter_address:
        raise SystemExit("FAIL: /v1/attestation missing meter_address")

    raw_quote = _decode_quote_bytes(report.get("tdx_quote"))
    if not raw_quote:
        raise SystemExit("FAIL: /v1/attestation missing raw Intel TDX quote bytes")
    parsed_quote = _parse_tdx_quote_body(raw_quote)
    observed = {r: str(parsed_quote[r]).lower() for r in REGISTERS}
    policy: dict[str, list[str]] = {
        r: [v.lower().removeprefix("0x") for v in getattr(args, f"expected_{r}")] or [observed[r]]
        for r in REGISTERS
    }

    print("[dump-pins] Verifying Intel TDX v4/v5 DCAP quote against Intel PCS + live TLS SPKI ...")
    verify_dcap_tdx_attestation(
        report,
        nonce,
        meter_address,
        peer_tls_pubkey_sha256=spki_hex,
        expected_measurements=policy,
    )

    tcb_info = json.loads(args.attestation_json.read_text("utf-8")).get("tcb_info") or {}
    if not tcb_info.get("app_compose"):
        raise SystemExit(f"FAIL: {args.attestation_json} has no tcb_info.app_compose")
    check_compose(
        report.get("event_log"), observed["rtmr3"], tcb_info["app_compose"], args.compose.read_text("utf-8")
    )
    print("[dump-pins] RTMR3 matches the rendered compose file")

    print(f"[dump-pins] Fetching {enclave_url}/v1/quote to cross-check payout & contract ...")
    quote_resp, spki_sha256_q = _https_get_json_with_spki(enclave_url, "/v1/quote")
    if spki_sha256_q != spki_sha256:
        raise SystemExit("FAIL: TLS SPKI changed between /v1/attestation and /v1/quote")

    live_provider = str(quote_resp.get("provider") or "").strip()
    live_meter = str(quote_resp.get("meter") or "").strip()
    live_contract = str(quote_resp.get("contract") or "").strip()
    live_chain_id = quote_resp.get("chain_id")

    if live_provider.lower() != expected_provider.lower():
        raise SystemExit(
            f"FAIL: /v1/quote provider ({live_provider}) != --provider-address ({expected_provider})"
        )
    if live_meter.lower() != meter_address.lower():
        raise SystemExit(
            f"FAIL: /v1/quote meter ({live_meter}) != attested meter_address ({meter_address})"
        )
    if live_contract.lower() != expected_contract.lower():
        raise SystemExit(
            f"FAIL: /v1/quote contract ({live_contract}) != base-mainnet.json delivery_channel ({expected_contract})"
        )
    if type(live_chain_id) is not int or live_chain_id != expected_chain_id:
        raise SystemExit(
            f"FAIL: /v1/quote chain_id ({live_chain_id}) != base-mainnet.json chain_id ({expected_chain_id})"
        )

    if quote_resp.get("model_id") != args.model_id.strip():
        raise SystemExit(f"FAIL: /v1/quote model_id ({quote_resp.get('model_id')}) != {args.model_id}")
    if quote_resp.get("rates") != CLIENT_RATES:
        raise SystemExit(f"FAIL: /v1/quote rates ({quote_resp.get('rates')}) != client rates ({CLIENT_RATES})")

    # The web chat refuses a quote whose keys differ from the attested ones, or that the meter did not sign.
    for name, attested in (
        ("tls_pubkey_sha256", spki_hex),
        ("e2ee_x25519_pubkey", report.get("e2ee_x25519_pubkey")),
    ):
        if not attested or str(quote_resp.get(name)).lower() != str(attested).lower():
            raise SystemExit(f"FAIL: /v1/quote {name} does not match the attested enclave")
    _verify_quote_signature(quote_resp, meter_address)

    release = {
        "network": dep.get("network", "base-mainnet"),
        "chain_id": expected_chain_id,
        "rpc_url": args.rpc_url.strip(),
        "usdc_address": dep["token"],
        "delivery_channel": expected_contract,
        "provider_address": live_provider,
        "enclave_url": enclave_url,
        "relay_url": args.relay_url.strip().rstrip("/"),
        **{f"pinned_{r}": observed[r] for r in REGISTERS},
        "model_id": args.model_id.strip(),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(release, indent=2) + "\n", encoding="utf-8")
    print(f"[dump-pins] Verified & wrote release manifest to {args.out}\n")
    print(json.dumps(release, indent=2))
    print()
    print(keeper_json(enclave_url, live_provider, observed, args.model_id.strip(), tcb_info["app_compose"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
