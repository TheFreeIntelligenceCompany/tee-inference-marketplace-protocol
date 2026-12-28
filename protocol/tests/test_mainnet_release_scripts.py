"""Regression checks for the Base Mainnet release scripts (pin propagation + quote signature)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import secrets
import shutil
import sys

from eth_account import Account
from eth_utils import keccak
import pytest

from timp.wire import sign_digest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "protocol" / "scripts"
TARGETS = [
    "demo/timp-web3-chat.js",
    "demo/index.html",
    "demo/setup.sh",
    "skills/timp/scripts/setup.sh",
    "skills/timp/SKILL.md",
    "macos/Sources/TIMPPrivateChat/Config.swift",
    "macos/Sources/TIMPPrivateChat/TimpBackendManager.swift",
    "demo-faucet-vercel/api/relay.js",
    "protocol/timp/sdk.py",
]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _manifest(tmp_path: Path) -> Path:
    h = secrets.token_hex
    cfg = {
        "chain_id": 8453,
        "rpc_url": "https://mainnet.base.org",
        "usdc_address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "delivery_channel": "0x6da15ff27118f7504641dab20c2100c32e529963",
        "provider_address": "0x" + h(20),
        "enclave_url": f"https://{h(20)}-8788s.dstack-pha1-use1.phala.network",
        "relay_url": "https://relay.example.com/relay",
        "meter_address": "0x" + h(20),
        **{f"pinned_{r}": h(48) for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")},
        "pinned_tls_spki_sha256": "0x" + h(32),
        "model_id": "Jaython/Qwen4-35B-A3B-FP8-Uncensored",
        "rates": [300000, 60000, 1200000, 1200000],
    }
    path = tmp_path / "release.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def _copy_targets(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    for rel in TARGETS:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, root / rel)
    return root


def _run_apply(monkeypatch, root: Path, config: Path) -> int:
    mod = _load("apply_mainnet_pins")
    monkeypatch.setattr(sys, "argv", ["apply", "--config", str(config), "--repo-root", str(root)])
    return mod.main()


def test_apply_replaces_every_old_pin(tmp_path, monkeypatch):
    root = _copy_targets(tmp_path)
    old_contract = "0xA54538446Add7a6cCbb62087eA9a433eA712806e".lower()
    assert _run_apply(monkeypatch, root, _manifest(tmp_path)) == 0
    for rel in TARGETS:
        assert old_contract not in (root / rel).read_text(encoding="utf-8").lower(), rel


def test_apply_accepts_a_pin_containing_the_testnet_chain_id(tmp_path, monkeypatch):
    root = _copy_targets(tmp_path)
    config = _manifest(tmp_path)
    cfg = json.loads(config.read_text(encoding="utf-8"))
    cfg["pinned_mrtd"] = "a" * 10 + "84532" + "b" * 81
    config.write_text(json.dumps(cfg), encoding="utf-8")
    assert _run_apply(monkeypatch, root, config) == 0


def test_apply_fails_when_an_old_value_survives(tmp_path, monkeypatch):
    root = _copy_targets(tmp_path)
    web = root / "demo/timp-web3-chat.js"
    old_meter = re.search(
        r'defaultMeter:\s*"(0x[0-9a-fA-F]{40})"', web.read_text(encoding="utf-8")
    ).group(1)
    # A copy of the old meter outside any pattern the script rewrites must be caught.
    with web.open("a", encoding="utf-8") as fh:
        fh.write(f"\n// legacy meter {old_meter}\n")
    before = {rel: (root / rel).read_text(encoding="utf-8") for rel in TARGETS}
    config = _manifest(tmp_path)
    assert _run_apply(monkeypatch, root, config) == 1
    # A failed run writes nothing, so a second run still sees (and rejects) the stale value.
    assert {rel: (root / rel).read_text(encoding="utf-8") for rel in TARGETS} == before
    assert _run_apply(monkeypatch, root, config) == 1


def test_dump_quote_signature_binds_e2ee_key():
    mod = _load("dump_enclave_pins")
    key = secrets.token_bytes(32)
    meter = Account.from_key(key).address
    body = {"chain_id": 8453, "meter": meter, "e2ee_x25519_pubkey": "0x" + "ab" * 32, "quoted_at": 1}
    digest = keccak(b"TIMPQuoteV1/" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    quote = {**body, "quote_digest": "0x" + digest.hex(), "quote_sig": "0x" + sign_digest(key, digest).hex()}
    mod._verify_quote_signature(quote, meter)
    with pytest.raises(SystemExit):
        mod._verify_quote_signature({**quote, "e2ee_x25519_pubkey": "0x" + "cd" * 32}, meter)
    with pytest.raises(SystemExit):
        mod._verify_quote_signature(quote, "0x" + "11" * 20)
