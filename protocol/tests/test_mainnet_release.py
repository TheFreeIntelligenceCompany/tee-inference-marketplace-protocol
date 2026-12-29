"""The mainnet pin script must reach every client, and clients must refuse until it has run."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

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
        host = f"{offset}" * 40 + "-8788s.dstack-pha1-use1.phala.network"
        filled = {
            **template,
            **pins,
            "enclave_url": f"https://{host}",
            "relay_url": "https://relay.example/relay",
            "model_id": f"Maker/Model-{offset}",
            "provider_address": "0x" + "12" * 20,
        }
        config.write_text(json.dumps(filled), "utf-8")
        done = _apply(tmp_path, config)
        assert done.returncode == 0, done.stderr
        for rel in TARGETS:
            text = (tmp_path / rel).read_text("utf-8")
            assert host in text, rel
            if rel.endswith("relay.js"):
                continue
            for name, value in pins.items():
                assert value in text, (rel, name)
            if rel.endswith("setup.sh"):  # Typo's own default model is another one.
                assert f'MODEL="${{TIMP_MODEL:-Maker/Model-{offset}}}"' in text
                assert '--provider timp --model "$MODEL"' in text
        page = (tmp_path / "demo/index.html").read_text("utf-8")  # The SDK example has its own copy.
        assert all(f'"{name[7:]}":["{value}"]' in page for name, value in pins.items())
        assert _apply(tmp_path, config, "--check").returncode == 0


@pytest.mark.skipif(not (ROOT / "demo").is_dir(), reason="client package has no demo/")
def test_the_web_chat_may_connect_to_the_origins_it_is_given(tmp_path: Path) -> None:
    for rel in TARGETS:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    template = json.loads((ROOT / "protocol/deployments/base-mainnet-release.template.json").read_text("utf-8"))
    config = tmp_path / "release.json"
    base = {
        **template,
        **{f"pinned_{r}": "a" * 96 for r in REGISTERS},
        "enclave_url": f"https://{'1' * 40}-8788s.dstack-pha1-use1.phala.network",
        "provider_address": "0x" + "12" * 20,
    }
    for n in (1, 2):  # The relay and node change twice.
        config.write_text(
            json.dumps({**base, "relay_url": f"https://relay{n}.example/relay", "rpc_url": f"https://rpc{n}.example/v1"}),
            "utf-8",
        )
        done = _apply(tmp_path, config)
        assert done.returncode == 0, done.stderr
        page = (tmp_path / "demo/index.html").read_text("utf-8")
        allowed = re.search(r"connect-src ([^;]*);", page)[1].split()  # type: ignore[index]
        chat = (tmp_path / "demo/timp-web3-chat.js").read_text("utf-8")
        for name in ("defaultEnclaveUrl", "directEnclaveUrl", "rpcUrl"):
            url = urlsplit(re.search(rf'{name}:\s*"([^"]+)"', chat)[1])  # type: ignore[index]
            assert f"{url.scheme}://{url.netloc}" in allowed, name
        assert len(allowed) == 6, allowed  # nothing old stays behind
        assert _apply(tmp_path, config, "--check").returncode == 0
    (tmp_path / "demo/index.html").write_text(page.replace("connect-src", "x-src"), "utf-8")
    assert _apply(tmp_path, config).returncode != 0, "a page without connect-src must fail loudly"


def _client_pins() -> dict[str, dict[str, str]]:
    """The measurements and contract as each checked-in client has them ("" = not set, refuse)."""
    patterns = {
        "demo/timp-web3-chat.js": lambda r: rf'pinned{r.capitalize()}:\s*"([^"]*)"',
        "macos/Sources/TIMPPrivateChat/Config.swift": lambda r: rf'static let pinned{r.upper()} = "([^"]*)"',
        "demo/setup.sh": lambda r: rf'"{r}":\["([^"]*)"\]',
        "skills/timp/scripts/setup.sh": lambda r: rf'"{r}":\["([^"]*)"\]',
        "skills/timp/SKILL.md": lambda r: rf"Pinned Intel TDX {r.upper()}:\*\* `([^`]*)`",
        "demo/index.html": lambda r: rf'<div class="spec-label">Intel TDX {r.upper()}</div>\s*<div class="spec-val">([^<]*)<',
    }
    found: dict[str, dict[str, str]] = {}
    for rel, pattern in patterns.items():
        text = (ROOT / rel).read_text("utf-8")
        values = {r: re.search(pattern(r), text) for r in REGISTERS}
        assert all(values.values()), (rel, values)
        found[rel] = {r: "" if m[1] == "not set" else m[1].lower() for r, m in values.items()}  # type: ignore[index]
        found[rel]["contract"] = "0x6da15ff27118f7504641dab20c2100c32e529963" * (
            "0x6da15ff27118f7504641dab20c2100c32e529963" in text.lower()
        )
    return found


@pytest.mark.skipif(not (ROOT / "demo").is_dir(), reason="client package has no demo/")
def test_apply_writes_nothing_while_an_old_value_survives(tmp_path: Path) -> None:
    for rel in TARGETS:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    web = tmp_path / "demo/timp-web3-chat.js"
    source = web.read_text("utf-8")
    old = re.search(r'contractAddress:\s*"(0x[0-9a-fA-F]{40})"', source)[1]
    config = tmp_path / "release.json"
    release = json.loads(
        (ROOT / "protocol/deployments/base-mainnet-release.template.json").read_text("utf-8")
    ) | {
        **{f"pinned_{r}": "a" * 10 + "84532" + "b" * 81 for r in REGISTERS},  # not testnet wording
        "delivery_channel": "0x" + "56" * 20,
        "provider_address": "0x" + "12" * 20,
        "enclave_url": "https://" + "7" * 40 + "-8788s.dstack-pha1-use1.phala.network",
        "relay_url": "https://relay.example.com/relay",
    }
    config.write_text(json.dumps(release), "utf-8")

    # A copy of an old value outside every pattern, and testnet wording, each stop the whole run.
    for extra, message in ((f"// old contract {old}", "stale value"), ("// Base Sepolia", "testnet wording")):
        web.write_text(f"{source}\n{extra}\n", "utf-8")
        before = {rel: (tmp_path / rel).read_text("utf-8") for rel in TARGETS}
        done = _apply(tmp_path, config)
        assert done.returncode == 1 and message in done.stdout, done.stdout + done.stderr
        assert {rel: (tmp_path / rel).read_text("utf-8") for rel in TARGETS} == before

    # So does a target that fails after others already passed.
    web.write_text(source, "utf-8")
    skill = tmp_path / "skills/timp/SKILL.md"
    skill.write_text("no pins here\n", "utf-8")
    assert _apply(tmp_path, config).returncode != 0
    assert web.read_text("utf-8") == source

    shutil.copy(ROOT / "skills/timp/SKILL.md", skill)
    done = _apply(tmp_path, config)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.skipif(not (ROOT / "demo").is_dir(), reason="client package has no demo/")
def test_every_checked_in_client_has_the_same_pins() -> None:
    pins = _client_pins()
    first = pins["demo/timp-web3-chat.js"]
    assert first["contract"]
    assert {rel: values for rel, values in pins.items() if values != first} == {}


def test_verifier_reports_the_policy_it_enforces() -> None:
    verifier = make_dcap_tdx_attestation_verifier(
        expected_measurements={"MRTD": "aa" * 48, "rtmr3": ["bb" * 48]}
    )
    assert verifier.expected_measurements == {"mrtd": ["aa" * 48], "rtmr3": ["bb" * 48]}


def test_dump_pins_reads_a_real_report_and_ties_it_to_the_compose_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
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
    report["e2ee_x25519_pubkey"] = "0x" + "06" * 32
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

    def sign(body: dict) -> dict:  # as provider.get_quote() signs its quote
        digest = keccak(b"TIMPQuoteV1/" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
        return body | {"quote_digest": "0x" + digest.hex(), "quote_sig": "0x" + sign_digest(meter_key, digest).hex()}

    live = {"quote": sign(terms)}
    monkeypatch.setattr(
        dump,
        "_https_get_json_with_spki",
        lambda _url, path: (report if "attestation" in path else live["quote"], b"\x05" * 32),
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
    release = json.loads(out.read_text("utf-8"))
    assert release["pinned_rtmr3"] == rtmr3.hex()
    # Both keys are new at each start, so no client and no keeper setting may hold them for good.
    assert not {"meter_address", "pinned_tls_spki_sha256"} & set(release)
    printed = capsys.readouterr().out
    assert "TIMP_PROVIDER_TLS_SPKI" not in printed and "TIMP_ALLOWED_METER_ADDRESS" not in printed
    # No market policy can approve this app-compose, so the keeper entry pins the measurements.
    entry = json.loads(printed[printed.rindex('{\n  "https://e.example"') :])["https://e.example"]
    assert entry["payee"] == provider and "allowed_identities" not in entry
    assert entry["measurements"] == {r: release[f"pinned_{r}"] for r in dump.REGISTERS}

    good = live["quote"]
    for bad, message in (
        (good | {"quoted_at": 1}, "quote_digest does not match"),
        (good | {"quote_sig": "0x00"}, "not a valid signature"),
        (good | {"quote_sig": "0x" + sign_digest(b"\x35" * 32, bytes.fromhex(good["quote_digest"][2:])).hex()}, "signed by"),
        (sign(terms | {"e2ee_x25519_pubkey": "0x" + "07" * 32}), "e2ee_x25519_pubkey"),
        (sign(terms | {"tls_pubkey_sha256": "0x" + "07" * 32}), "tls_pubkey_sha256"),
        (sign({k: v for k, v in terms.items() if k != "chain_id"}), "chain_id"),
        (sign(terms | {"chain_id": "8453"}), "chain_id"),
        (good | {"quote_sig": good["quote_sig"][2:]}, "not a valid signature"),
        (sign(terms | {"execution_profile": {"generation": 2**53 + 1}}), "web chat cannot check"),
        (sign(terms | {"note": ["caf\u00e9"]}), "web chat cannot check"),
        (sign(terms | {"x": 1.0}), "web chat cannot check"),
    ):
        live["quote"] = bad
        with pytest.raises(SystemExit, match=message):
            dump.main()
    live["quote"] = good

    market = {"manifest_version": "3", "key_provider": "none", "allowed_envs": []}
    market["requirements"] = {"ephemeral_data_disk": True}
    entry = dump.keeper_json("https://e.example", provider, {}, "m", json.dumps(market))
    assert json.loads(entry[entry.index("{") :])["https://e.example"] == {
        "outbox_token": "<TIMP_OUTBOX_TOKEN of the machine>",
        "market_policy": "policy.json",
        "payee": provider,
    }

    (tmp_path / "compose.yml").write_text(compose.replace("00", "11"), "utf-8")
    with pytest.raises(SystemExit, match="different compose file"):
        dump.main()
