#!/usr/bin/env python3
"""Propagate Base Mainnet contract + Phala H200 enclave pins across all client surfaces.

Usage:
  python3 protocol/scripts/apply_mainnet_pins.py \
    --config protocol/deployments/base-mainnet-release.json \
    [--freepi-dir /Users/dennison/develop/free-pi] \
    [--enable-freepi] \
    [--check]

Meter and TLS keys change at every enclave start, so no client pins them: they come from the
hardware quote. The pinned values are the five measurements, contract, provider, rates and model.

Reads the single JSON manifest and updates every target with strict required-match checks,
validates bash syntax on generated installers, and fails if any target file is missing.
It writes no file unless the whole run passes. It fails if any value it replaced (old contract, provider,
measurement or enclave URL) or any testnet wording is still present in a target file.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse


# Base Mainnet clients refuse a policy that does not pin all five.
REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
# What the web chat may connect to besides the RPC node, the relay and the enclave.
CSP_FIXED_ORIGINS = (
    "http://127.0.0.1:8787",  # the local proxy
    "https://pccs.phala.network",  # Intel certificates for quote checks
    "https://certificates.trustedservices.intel.com",
)
ENCLAVE_ORIGIN_RE = r"https://[a-z0-9-]+-8788s\.dstack-[a-z0-9.-]+"
# Pin-shaped tokens: 20-byte address, 48-byte TDX register, enclave origin.
TOKEN_RE = re.compile(
    r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])"
    r"|(?<![0-9a-fA-F])[0-9a-fA-F]{96}(?![0-9a-fA-F])"
    r"|" + ENCLAVE_ORIGIN_RE
)
# 84532 only as a standalone number: real hex pins can contain those digits.
TESTNET_WORDS_RE = re.compile(r"sepolia|testnet|faucet|\b84532\b", re.IGNORECASE)

# Every pin-shaped value a substitution replaced, and (original, updated) text of every target.
REPLACED_TOKENS: set[str] = set()
TEXTS: dict[Path, tuple[str, str]] = {}


def _norm_hex(value: str, *, prefix: bool) -> str:
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    return ("0x" + raw) if prefix else raw


def _sub_required(text: str, pattern: str, replacement: str, *, label: str, count: int = 0) -> str:
    for m in re.finditer(pattern, text, flags=re.MULTILINE):
        REPLACED_TOKENS.update(TOKEN_RE.findall(m.group(0)))
    new_text, n = re.subn(pattern, replacement, text, count=count, flags=re.MULTILINE)
    if n == 0:
        raise ValueError(f"Pattern did not match for {label}: {pattern}")
    return new_text


def _origin(url: str, name: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not re.fullmatch(r"[A-Za-z0-9.-]+(:\d+)?", parsed.netloc):
        raise SystemExit(f"{name} must be an https URL with a plain host name, got {url!r}")
    return f"https://{parsed.netloc.lower()}"


def _update_file(path: Path, updater, *, check: bool, required: bool = True) -> bool:
    if not path.is_file():
        if required:
            raise FileNotFoundError(f"Required release target missing: {path}")
        print(f"  [skip] {path} (not found)")
        return False
    original = path.read_text(encoding="utf-8")
    updated = updater(original)
    TEXTS[path] = (original, updated)
    if updated == original:
        print(f"  [ok]   {path} (already up to date)")
        return False
    if check:
        print(f"  [diff] {path} (would update)")
        return True
    print(f"  [edit] {path} (written after the stale-value scan passes)")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply Base Mainnet TIMP pins across all clients")
    parser.add_argument("--config", required=True, type=Path, help="Path to base-mainnet-release.json")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--freepi-dir", type=Path, default=None, help="Optional path to free-pi repo")
    parser.add_argument(
        "--enable-freepi",
        action="store_true",
        help="Flip TIMP_MAINNET_DEFAULTS.enabled to true in free-pi-cli (only once gateway+tools are verified)",
    )
    parser.add_argument("--check", action="store_true", help="Dry-run; exit 1 if any file would change")
    args = parser.parse_args()

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    if int(cfg.get("chain_id", 0)) != 8453:
        raise SystemExit(f"Refusing non-mainnet chain_id={cfg.get('chain_id')!r} (expected 8453)")

    required = [
        "delivery_channel",
        "provider_address",
        "enclave_url",
        "relay_url",
        *(f"pinned_{r}" for r in REGISTERS),
        "model_id",
    ]
    missing = [k for k in required if not str(cfg.get(k, "")).strip()]
    if missing:
        raise SystemExit(f"Missing required keys in {args.config}: {', '.join(missing)}")

    contract = cfg["delivery_channel"].strip()
    provider = cfg["provider_address"].strip()
    enclave_url = cfg["enclave_url"].strip().rstrip("/")
    parsed_enclave = urlparse(enclave_url)
    enclave_host = parsed_enclave.hostname or ""
    if parsed_enclave.scheme != "https" or not enclave_host:
        raise SystemExit(f"Invalid enclave_url: {enclave_url}")
    relay_url = cfg["relay_url"].strip().rstrip("/")
    relay_origin = _origin(relay_url, "relay_url")
    pins = {r: _norm_hex(cfg[f"pinned_{r}"], prefix=False) for r in REGISTERS}
    for register, value in pins.items():
        if not re.fullmatch(r"[0-9a-f]{96}", value):
            raise SystemExit(f"pinned_{register} must be 96 hex characters, got {value!r}")
    mrtd = pins["mrtd"]
    for name in ("delivery_channel", "provider_address"):
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", cfg[name].strip()):
            raise SystemExit(f"{name} must be 0x + 40 hex characters, got {cfg[name]!r}")
    model_id = cfg["model_id"].strip()
    usdc = cfg.get("usdc_address", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").strip()
    rpc_url = cfg.get("rpc_url", "https://mainnet.base.org").strip()

    csp_origins = [_origin(rpc_url, "rpc_url"), relay_origin, _origin(enclave_url, "enclave_url")]
    connect_src = " ".join(["connect-src", *csp_origins, *CSP_FIXED_ORIGINS])

    root: Path = args.repo_root
    changed = 0

    # 1. demo/timp-web3-chat.js
    def upd_web3_chat(s: str) -> str:
        s = _sub_required(s, r'(contractAddress:\s*)"[^"]+"', rf'\g<1>"{contract}"', label="web3 contractAddress")
        s = _sub_required(s, r'(usdcAddress:\s*)"[^"]+"', rf'\g<1>"{usdc}"', label="web3 usdcAddress")
        s = _sub_required(s, r'(rpcUrl:\s*)"[^"]+"', rf'\g<1>"{rpc_url}"', label="web3 rpcUrl")
        s = _sub_required(s, r'(defaultEnclaveUrl:\s*\n?\s*)"[^"]+"', rf'\g<1>"{relay_url}"', label="web3 defaultEnclaveUrl")
        s = _sub_required(s, r'(directEnclaveUrl:\s*\n?\s*)"[^"]+"', rf'\g<1>"{enclave_url}"', label="web3 directEnclaveUrl")
        s = _sub_required(s, r'(defaultModel:\s*)"[^"]+"', rf'\g<1>"{model_id}"', label="web3 defaultModel")
        s = _sub_required(s, r'(defaultProvider:\s*)"[^"]+"', rf'\g<1>"{provider}"', label="web3 defaultProvider")
        s = _sub_required(s, r'(pinnedMrtd:\s*\n?\s*)"[^"]+"', rf'\g<1>"{mrtd}"', label="web3 pinnedMrtd")
        for r in REGISTERS[1:]:
            s = _sub_required(
                s, rf'(pinned{r.capitalize()}:\s*)"[^"]*"', rf'\g<1>"{pins[r]}"', label=f"web3 {r}"
            )
        return s

    if _update_file(root / "demo/timp-web3-chat.js", upd_web3_chat, check=args.check):
        changed += 1

    # 2. macos/Sources/TIMPPrivateChat/Config.swift
    def upd_swift(s: str) -> str:
        s = _sub_required(s, r'(static let rpcURL = URL\(string:\s*)"[^"]+"', rf'\g<1>"{rpc_url}"', label="swift rpcURL")
        s = _sub_required(s, r'(static let usdcAddress = )"[^"]+"', rf'\g<1>"{usdc}"', label="swift usdcAddress")
        s = _sub_required(s, r'(static let deliveryChannelAddress = )"[^"]+"', rf'\g<1>"{contract}"', label="swift deliveryChannelAddress")
        s = _sub_required(s, r'(static let enclaveBaseURL = URL\(string:\s*)"[^"]+"', rf'\g<1>"{enclave_url}"', label="swift enclaveBaseURL")
        s = _sub_required(s, r'(static let defaultModel = )"[^"]+"', rf'\g<1>"{model_id}"', label="swift defaultModel")
        s = _sub_required(s, r'(static let pinnedMRTD = )"[^"]+"', rf'\g<1>"{mrtd}"', label="swift pinnedMRTD")
        for r in REGISTERS[1:]:
            s = _sub_required(
                s, rf'(static let pinned{r.upper()} = )"[^"]*"', rf'\g<1>"{pins[r]}"', label=f"swift {r}"
            )
        return s

    if _update_file(root / "macos/Sources/TIMPPrivateChat/Config.swift", upd_swift, check=args.check):
        changed += 1

    # 3. demo-faucet-vercel/api/relay.js
    def upd_relay(s: str) -> str:
        s = _sub_required(
            s,
            r'(process\.env\.TIMP_ENCLAVE_HOST\s*\|\|\s*\n?\s*)"[^"]+"',
            rf'\g<1>"{enclave_host}"',
            label="relay ENCLAVE_HOST",
        )
        return s

    if _update_file(root / "demo-faucet-vercel/api/relay.js", upd_relay, check=args.check, required=False):
        changed += 1

    # 4. demo/setup.sh and skills/timp/scripts/setup.sh (preserve closing `}`!)
    for rel in ("demo/setup.sh", "skills/timp/scripts/setup.sh"):
        def upd_setup(s: str) -> str:
            s = _sub_required(s, ENCLAVE_ORIGIN_RE, enclave_url, label=f"{rel} enclave_url")
            s = _sub_required(
                s,
                r'(TIMP_CONTRACT_ADDRESS="\$\{TIMP_CONTRACT_ADDRESS:-)[^}]+(\}")',
                rf'\g<1>{contract}\g<2>',
                label=f"{rel} contract",
            )
            s = _sub_required(s, r'(MODEL="\$\{TIMP_MODEL:-)[^}]+(\}")', rf'\g<1>{model_id}\g<2>', label=f"{rel} model")
            s = _sub_required(s, r'(confidential H200 \()[^)]+(\) on Base)', rf'\g<1>{model_id}\g<2>', label=f"{rel} help")
            s = _sub_required(s, r'("mrtd":\[")[^"]+("\])', rf'\g<1>{mrtd}\g<2>', label=f"{rel} mrtd")
            s = _sub_required(
                s,
                r'(?:"rtmr[0-2]":\["[^"]*"\],)*"rtmr3":\["[^"]*"\]',
                ",".join(f'"{r}":["{pins[r]}"]' for r in REGISTERS[1:]),
                label=f"{rel} rtmr0-3",
            )
            return s

        target = root / rel
        if _update_file(target, upd_setup, check=args.check):
            changed += 1
        subprocess.run(["bash", "-n"], input=TEXTS[target][1], text=True, check=True)

    # 5. demo/index.html (origin-only replacement + all "Verify it yourself" rows)
    def upd_index(s: str) -> str:
        s = _sub_required(s, ENCLAVE_ORIGIN_RE, enclave_url, label="index enclave_url")
        # The whole list is written each time, so no old origin stays behind.
        s = _sub_required(s, r'(Content-Security-Policy" content="[^"]*?)connect-src [^;"]*', rf"\g<1>{connect_src}", label="index CSP connect-src")
        s = _sub_required(
            s,
            r'https://(?:sepolia\.)?basescan\.org/address/0x[0-9a-fA-F]{40}',
            f'https://basescan.org/address/{contract}',
            label="index basescan link",
        )
        s = _sub_required(
            s,
            r'(basescan\.org/address/0x[0-9a-fA-F]{40}"[^>]*>)0x[0-9a-fA-F]{40}(</a>)',
            rf'\g<1>{contract}\g<2>',
            label="index contract link text",
        )
        s = _sub_required(s, r'(id="w3-attest-mrtd">Pinned:\s*)[0-9a-fA-F]+', rf'\g<1>{mrtd}', label="index w3 mrtd")
        for r in REGISTERS[1:]:
            s = _sub_required(s, rf'(id="w3-attest-{r}">Pinned:\s*)[^<]+', rf'\g<1>{pins[r]}', label=f"index w3 {r}")
        s = _sub_required(
            s,
            r'(<div class="spec-label">Intel TDX MRTD</div>\s*<div class="spec-val">)[^<]+(</div>)',
            rf'\g<1>{mrtd}\g<2>',
            label="index spec mrtd",
        )
        for r in REGISTERS[1:]:
            s = _sub_required(
                s,
                rf'(<div class="spec-label">Intel TDX {r.upper()}</div>\s*<div class="spec-val">)[^<]+(</div>)',
                rf'\g<1>{pins[r]}\g<2>',
                label=f"index spec {r}",
            )
        # The Python example of the SDK.
        s = _sub_required(s, r'(TIMP_RPC_URL", ")[^"]+(")', rf'\g<1>{rpc_url}\g<2>', label="index example rpc_url")
        s = _sub_required(s, r'(TIMP_CONTRACT_ADDRESS", ")[^"]+(")', rf'\g<1>{contract}\g<2>', label="index example contract")
        s = _sub_required(s, r'("mrtd":\[")[^"]+("\])', rf'\g<1>{mrtd}\g<2>', label="index example mrtd")
        s = _sub_required(
            s,
            r'(?:"rtmr[0-2]":\["[^"]*"\],)*"rtmr3":\["[^"]*"\]',
            ",".join(f'"{r}":["{pins[r]}"]' for r in REGISTERS[1:]),
            label="index example rtmr0-3",
        )
        return s

    if _update_file(root / "demo/index.html", upd_index, check=args.check):
        changed += 1

    # 6. skills/timp/SKILL.md
    def upd_skill(s: str) -> str:
        s = _sub_required(s, ENCLAVE_ORIGIN_RE, enclave_url, label="skill enclave_url")
        s = _sub_required(s, r'(\*\*Pinned Intel TDX MRTD:\*\*\s*`)[^`]+(`)', rf'\g<1>{mrtd}\g<2>', label="skill mrtd")
        for r in REGISTERS[1:]:
            s = _sub_required(
                s, rf'(\*\*Pinned Intel TDX {r.upper()}:\*\*\s*`)[^`]+(`)', rf'\g<1>{pins[r]}\g<2>', label=f"skill {r}"
            )
        s = _sub_required(s, r'(\*\*DeliveryChannel Contract:\*\*\s*`)[^`]+(`)', rf'\g<1>{contract}\g<2>', label="skill contract")
        return s

    if _update_file(root / "skills/timp/SKILL.md", upd_skill, check=args.check):
        changed += 1

    # 7. free-pi CLI defaults (if --freepi-dir provided)
    if args.freepi_dir:
        freepi_defaults = args.freepi_dir / "packages/cli/src/timp-mainnet-defaults.ts"
        def upd_freepi(s: str) -> str:
            if args.enable_freepi:
                s = _sub_required(s, r'(enabled:\s*)(?:false|true)', r'\g<1>true', label="freepi enabled")
            s = _sub_required(s, r'(enclaveUrl:\s*)"[^"]+"', rf'\g<1>"{enclave_url}"', label="freepi enclaveUrl")
            s = _sub_required(s, r'(modelId:\s*)"[^"]+"', rf'\g<1>"{model_id}"', label="freepi modelId")
            for r in REGISTERS:
                s = _sub_required(
                    s, rf'(expected{r.capitalize()}:\s*\[)[^\]]*(\])', rf'\g<1>"{pins[r]}"\g<2>', label=f"freepi {r}"
                )
            s = _sub_required(s, r'(deliveryChannelAddress:\s*)"[^"]+"', rf'\g<1>"{contract}"', label="freepi deliveryChannelAddress")
            s = _sub_required(s, r'(usdcAddress:\s*)"[^"]+"', rf'\g<1>"{usdc}"', label="freepi usdcAddress")
            return s

        if _update_file(freepi_defaults, upd_freepi, check=args.check):
            changed += 1

    # Fail if anything this run replaced, or any testnet wording, survived in a target.
    new_tokens = {t.lower() for t in [contract, provider, usdc, enclave_url, *pins.values()]}
    stale = sorted(t for t in REPLACED_TOKENS if t.lower() not in new_tokens)
    leftovers: list[str] = []
    for path, (_, text) in TEXTS.items():
        lowered = text.lower()
        leftovers += [f"{path}: stale value {t}" for t in stale if t.lower() in lowered]
        # The relay keeps its host name, which may hold one of the words.
        for line_no, line in enumerate(text.replace(relay_url, "").replace(relay_origin, "").splitlines(), 1):
            if TESTNET_WORDS_RE.search(line):
                leftovers.append(f"{path}:{line_no}: testnet wording: {line.strip()[:120]}")
    if leftovers:
        print("\nFAIL: stale release values remain (no file was written):\n  " + "\n  ".join(leftovers))
        return 1
    if not args.check:
        for path, (original, text) in TEXTS.items():
            if text != original:
                path.write_text(text, encoding="utf-8")

    if args.check and changed > 0:
        print(f"\n{changed} file(s) need updates.")
        return 1
    print(f"\nDone ({changed} file(s) updated).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
