"""The mainnet pin script must reach every client, and clients must refuse until it has run."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

from eth_account import Account
from eth_utils import keccak
import pytest

from timp.buyer import make_dcap_tdx_attestation_verifier
from timp.wire import sign_digest

ROOT = Path(__file__).resolve().parents[2]
REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
TARGETS = (
    "demo/timp-web3-chat.js",
    "demo/index.html",
    "demo/setup.sh",
    "skills/timp/scripts/setup.sh",
    "skills/timp/SKILL.md",
    "macos/Sources/TIMPPrivateChat/Config.swift",
    "demo-faucet-vercel/api/relay.js",
    "protocol/timp/sdk.py",
)


def _apply(root: Path, config: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    script = ROOT / "protocol/scripts/apply_mainnet_pins.py"
    return subprocess.run(
        [sys.executable, str(script), "--config", str(config), "--repo-root", str(root), *extra],
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(not (ROOT / "demo").is_dir(), reason="client package has no demo/")
def test_apply_writes_all_five_registers_to_every_client(tmp_path: Path) -> None:
    for rel in TARGETS:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    template = json.loads(
        (ROOT / "protocol/deployments/base-mainnet-release.template.json").read_text("utf-8")
    )
    config = tmp_path / "release.json"
    config.write_text(json.dumps(template), "utf-8")
    assert _apply(tmp_path, config).returncode != 0, "an unfilled template must be refused"

    # Two rounds, so the second one has to replace the values written by the first.
    for offset in (1, 6):
        pins = {f"pinned_{r}": f"{offset + i:x}" * 96 for i, r in enumerate(REGISTERS)}
        spki = "0x" + "ab" * 32
        host = f"{offset}" * 40 + "-8788s.dstack-pha1-use1.phala.network"
        filled = {
            **template,
            **pins,
            "pinned_tls_spki_sha256": spki,
            "enclave_url": f"https://{host}",
            "provider_address": "0x" + "12" * 20,
            "meter_address": "0x" + "34" * 20,
        }
        config.write_text(json.dumps(filled), "utf-8")
        done = _apply(tmp_path, config)
        assert done.returncode == 0, done.stderr
        for rel in TARGETS:
            text = (tmp_path / rel).read_text("utf-8")
            assert host in text, rel
            if rel.endswith("relay.js"):
                assert spki in text
                continue
            for name, value in pins.items():
                assert value in text, (rel, name)
        assert _apply(tmp_path, config, "--check").returncode == 0


def test_verifier_reports_the_policy_it_enforces() -> None:
    verifier = make_dcap_tdx_attestation_verifier(
        expected_measurements={"MRTD": "aa" * 48, "rtmr3": ["bb" * 48]}
    )
    assert verifier.expected_measurements == {"mrtd": ["aa" * 48], "rtmr3": ["bb" * 48]}


def test_dump_pins_reads_a_real_report_and_ties_it_to_the_compose_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = importlib.util.spec_from_file_location(
        "dump_enclave_pins", ROOT / "protocol/scripts/dump_enclave_pins.py"
    )
    assert spec and spec.loader
    dump = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dump)

    compose = "services:\n  timp:\n    image: example@sha256:00\n"
    app_compose = json.dumps({"docker_compose_file": compose})
    events, rtmr3 = [], bytes(48)
    for name, payload in (
        ("compose-hash", hashlib.sha256(app_compose.encode()).digest()),
        ("system-ready", b""),
    ):
        digest = hashlib.sha384(b"\x01\x00\x00\x08:" + name.encode() + b":" + payload).digest()
        rtmr3 = hashlib.sha384(rtmr3 + digest).digest()
        events.append({"imr": 3, "event": name, "event_payload": payload.hex()})

    # TDX v4: 48-byte header, then the TD report body with MRTD at 136 and RTMR0-3 from 328.
    body = bytearray(584)
    body[136:184] = b"\x01" * 48
    body[328:520] = b"\x02" * 48 + b"\x03" * 48 + b"\x04" * 48 + rtmr3
    header = (4).to_bytes(2, "little") + (2).to_bytes(2, "little") + (0x81).to_bytes(4, "little")
    quote = header + bytes(40) + bytes(body) + (64).to_bytes(4, "little") + bytes(64)

    dep = json.loads((ROOT / "protocol/deployments/base-mainnet.json").read_text("utf-8"))
    meter_key = b"\x34" * 32
    meter, provider = Account.from_key(meter_key).address, "0x" + "12" * 20
    report = {"meter_address": meter, "tdx_quote": quote.hex(), "event_log": json.dumps(events)}
    fixed_nonce = b"\x07" * 32
    monkeypatch.setattr(dump.secrets, "token_bytes", lambda n: fixed_nonce)
    report["gpu_evidence"] = {
        "collected": True,
        "nonce": hashlib.sha256(
            b"timp.attest.v1\x00" + bytes.fromhex(meter[2:]) + b"\x05" * 32 + fixed_nonce
        ).hexdigest(),
    }
    terms = {
        "provider": provider,
        "meter": meter,
        "contract": dep["delivery_channel"],
        "chain_id": 8453,
        "model_id": "Jaython/Qwen4-35B-A3B-FP8-Uncensored",
        "rates": dump.CLIENT_RATES,
        "tls_pubkey_sha256": "0x" + "05" * 32,
        "e2ee_x25519_pubkey": "0x" + "06" * 32,
    }
    # The enclave meter signs the quote body, as provider.get_quote() does.
    quote_digest = keccak(b"TIMPQuoteV1/" + json.dumps(terms, sort_keys=True, separators=(",", ":")).encode())
    terms = {**terms, "quote_digest": "0x" + quote_digest.hex(), "quote_sig": "0x" + sign_digest(meter_key, quote_digest).hex()}
    monkeypatch.setattr(
        dump,
        "_https_get_json_with_spki",
        lambda _url, path: (report if "attestation" in path else terms, b"\x05" * 32),
    )
    monkeypatch.setattr(dump, "verify_dcap_tdx_attestation", lambda *a, **k: True)

    out = tmp_path / "release.json"
    (tmp_path / "compose.yml").write_text(compose, "utf-8")
    (tmp_path / "att.json").write_text(json.dumps({"tcb_info": {"app_compose": app_compose}}), "utf-8")
    argv = ["dump", "--enclave-url", "https://e.example", "--provider-address", provider]
    argv += ["--relay-url", "https://r.example/relay", "--out", str(out)]
    argv += ["--compose", str(tmp_path / "compose.yml"), "--attestation-json", str(tmp_path / "att.json")]
    monkeypatch.setattr(sys, "argv", argv)
    assert dump.main() == 0
    assert json.loads(out.read_text("utf-8"))["pinned_rtmr3"] == rtmr3.hex()

    (tmp_path / "compose.yml").write_text(compose.replace("00", "11"), "utf-8")
    with pytest.raises(SystemExit, match="different compose file"):
        dump.main()
