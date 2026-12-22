"""Unit tests for `timp.registry`: provider discovery, EIP-191 manifests, health TTL, and allowlists."""

from __future__ import annotations

import io
import json
import struct
from pathlib import Path
from unittest.mock import patch

from eth_account import Account
from eth_utils import to_checksum_address
import pytest

from timp.registry import (
    ProviderEntry,
    ProviderRegistry,
    RegistryManifest,
    canonical_manifest_payload,
    sign_manifest,
    verify_manifest_signature,
    verify_measurement_allowlist,
)

CONTRACT_A = to_checksum_address("0x1111111111111111111111111111111111111111")
CONTRACT_B = to_checksum_address("0x2222222222222222222222222222222222222222")
METER_A = to_checksum_address("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
METER_B = to_checksum_address("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
MRTD_A = "0x" + "11" * 48
MRTD_B = "0x" + "22" * 48
RTMR3_A = "0x" + "33" * 48
RTMR3_B = "0x" + "44" * 48
TLS_PIN_A = "0x" + "55" * 32
TLS_PIN_B = "0x" + "66" * 32


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_entry(
    provider_id: str = "prov-1",
    url: str = "https://prov-1.example.com",
    models: list[str] | None = None,
    chain_id: int = 8453,
    contract_address: str = CONTRACT_A,
    **kwargs,
) -> ProviderEntry:
    return ProviderEntry(
        provider_id=provider_id,
        url=url,
        models=models if models is not None else ["llama-3.1-70b"],
        chain_id=chain_id,
        contract_address=contract_address,
        **kwargs,
    )


def _build_minimal_tdx_v4_quote(*, mrtd_hex: str, rtmr3_hex: str) -> str:
    """Construct a structurally valid Intel TDX v4 quote with specified MRTD and RTMR3."""
    header = struct.pack("<HHI", 4, 2, 0x00000081) + (b"\x00" * 40)
    body = bytearray(584)
    mrtd_bytes = bytes.fromhex(mrtd_hex[2:] if mrtd_hex.startswith("0x") else mrtd_hex)
    rtmr3_bytes = bytes.fromhex(rtmr3_hex[2:] if rtmr3_hex.startswith("0x") else rtmr3_hex)
    body[136:184] = mrtd_bytes
    body[472:520] = rtmr3_bytes
    sig_block = struct.pack("<I", 4) + b"\xde\xad\xbe\xef"
    return "0x" + (header + bytes(body) + sig_block).hex()


# ---------------------------------------------------------------------------
# ProviderEntry & Manifest Loading
# ---------------------------------------------------------------------------


def test_provider_entry_normalization_and_roundtrip() -> None:
    entry = _make_entry(
        provider_id="  prov-alpha  ",
        url="https://alpha.example.com/",
        models=["  qwen-2.5-72b ", "llama-3.1-70b"],
        contract_address=CONTRACT_A.lower(),
        expected_mrtd=MRTD_A,
        expected_rtmr3=RTMR3_A,
        expected_tls_pubkey_sha256=TLS_PIN_A,
        expected_meter_address=METER_A.lower(),
        price_per_1m_input_micro_usdc=250_000,
        price_per_1m_output_micro_usdc=750_000,
        priority=10,
        gpu_model="NVIDIA H100",
        require_gpu_attestation=True,
        region="us-east-1",
    )
    assert entry.provider_id == "prov-alpha"
    assert entry.url == "https://alpha.example.com"
    assert entry.models == ["qwen-2.5-72b", "llama-3.1-70b"]
    assert entry.contract_address == CONTRACT_A
    assert entry.expected_meter_address == METER_A

    reconstructed = ProviderEntry.from_dict(entry.to_dict())
    assert reconstructed == entry


def test_from_json_and_from_file_unsigned(tmp_path: Path) -> None:
    manifest = RegistryManifest(
        version=1,
        updated_at="2026-12-11T00:00:00Z",
        providers=[
            _make_entry("p1", "https://p1.example.com", ["model-a", "model-b"]),
            _make_entry("p2", "https://p2.example.com", ["model-b", "model-c"], chain_id=11155111),
        ],
    )
    raw = json.dumps(manifest.to_dict())

    reg_from_str = ProviderRegistry.from_json(raw)
    assert len(reg_from_str) == 2
    assert reg_from_str.manifest is not None
    assert reg_from_str.manifest.version == 1
    assert reg_from_str.all_models() == ["model-a", "model-b", "model-c"]
    assert reg_from_str.all_models(chain_id=8453) == ["model-a", "model-b"]

    reg_from_bytes = ProviderRegistry.from_json(raw.encode("utf-8"))
    assert len(reg_from_bytes) == 2

    manifest_path = tmp_path / "registry.json"
    manifest_path.write_text(raw, encoding="utf-8")
    reg_from_file = ProviderRegistry.from_file(manifest_path)
    assert len(reg_from_file) == 2
    assert reg_from_file.all_models(chain_id=11155111) == ["model-b", "model-c"]


def test_from_json_bare_list_unsigned_and_rejected_when_signer_required() -> None:
    signer_addr = Account.create().address
    raw_list = json.dumps([_make_entry().to_dict()])

    reg = ProviderRegistry.from_json(raw_list)
    assert len(reg) == 1

    with pytest.raises(ValueError, match="signature"):
        ProviderRegistry.from_json(raw_list, expected_signer=signer_addr)


# ---------------------------------------------------------------------------
# EIP-191 Manifest Signing & Verification
# ---------------------------------------------------------------------------


def test_eip191_manifest_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    acct = Account.create()
    manifest_dict = RegistryManifest(
        version=1,
        updated_at="2026-12-11T00:00:00Z",
        providers=[
            _make_entry(
                "signed-p1",
                "https://signed.example.com",
                ["llama-3.1-70b"],
                expected_mrtd=MRTD_A,
                expected_rtmr3=RTMR3_A,
            )
        ],
    ).to_dict(include_signature=False)

    signed_dict = sign_manifest(manifest_dict, acct.key)
    assert signed_dict["signer"] == to_checksum_address(acct.address)
    assert signed_dict["signature"].startswith("0x")

    payload = canonical_manifest_payload(signed_dict)
    assert verify_manifest_signature(payload, signed_dict["signature"], acct.address) is True

    raw = json.dumps(signed_dict)
    reg = ProviderRegistry.from_json(raw, expected_signer=acct.address)
    assert len(reg) == 1
    assert reg.entries[0].provider_id == "signed-p1"

    manifest_file = tmp_path / "signed_manifest.json"
    manifest_file.write_text(raw, encoding="utf-8")
    reg_file = ProviderRegistry.from_file(manifest_file, expected_signer=acct.address)
    assert len(reg_file) == 1


def test_eip191_rejects_tampered_manifest() -> None:
    acct = Account.create()
    manifest_dict = RegistryManifest(
        providers=[
            _make_entry(
                "p1",
                "https://honest.example.com",
                ["llama-3.1-70b"],
                expected_mrtd=MRTD_A,
            )
        ]
    ).to_dict(include_signature=False)

    signed_dict = sign_manifest(manifest_dict, acct.key)

    # Tamper with provider URL after signing.
    tampered_url = json.loads(json.dumps(signed_dict))
    tampered_url["providers"][0]["url"] = "https://evil.example.com"
    assert (
        verify_manifest_signature(
            canonical_manifest_payload(tampered_url),
            tampered_url["signature"],
            acct.address,
        )
        is False
    )
    with pytest.raises(ValueError, match="signature verification failed"):
        ProviderRegistry.from_json(json.dumps(tampered_url), expected_signer=acct.address)

    # Tamper with expected_mrtd after signing.
    tampered_mrtd = json.loads(json.dumps(signed_dict))
    tampered_mrtd["providers"][0]["expected_mrtd"] = MRTD_B
    with pytest.raises(ValueError, match="signature verification failed"):
        ProviderRegistry.from_json(json.dumps(tampered_mrtd), expected_signer=acct.address)


def test_eip191_rejects_wrong_signer_and_missing_signature() -> None:
    signer_a = Account.create()
    signer_b = Account.create()

    manifest_dict = RegistryManifest(providers=[_make_entry()]).to_dict(include_signature=False)

    # Missing signature when expected_signer is provided.
    with pytest.raises(ValueError, match="missing required 'signature'"):
        ProviderRegistry.from_json(json.dumps(manifest_dict), expected_signer=signer_a.address)

    signed_by_a = sign_manifest(manifest_dict, signer_a.key)
    payload = canonical_manifest_payload(signed_by_a)
    assert verify_manifest_signature(payload, signed_by_a["signature"], signer_b.address) is False

    # Declared signer mismatches expected_signer.
    with pytest.raises(ValueError, match="signer mismatch"):
        ProviderRegistry.from_json(json.dumps(signed_by_a), expected_signer=signer_b.address)

    # Even if attacker overwrites declared 'signer' field to match expected_signer, recovery fails.
    spoofed = dict(signed_by_a)
    spoofed["signer"] = signer_b.address
    with pytest.raises(ValueError, match="signature verification failed"):
        ProviderRegistry.from_json(json.dumps(spoofed), expected_signer=signer_b.address)


# ---------------------------------------------------------------------------
# from_url HTTPS Enforcement
# ---------------------------------------------------------------------------


def test_from_url_enforces_https_except_localhost() -> None:
    with pytest.raises(ValueError, match="https://"):
        ProviderRegistry.from_url("http://registry.example.com/manifest.json")

    with pytest.raises(ValueError, match="https://"):
        ProviderRegistry.from_url("file:///etc/passwd")

    acct = Account.create()
    signed = sign_manifest(
        RegistryManifest(providers=[_make_entry()]).to_dict(include_signature=False),
        acct.key,
    )
    body_bytes = json.dumps(signed).encode("utf-8")

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_: object) -> None:
            self.close()

    with patch("timp.registry.urlopen", return_value=_FakeResp(body_bytes)) as mock_open:
        reg_https = ProviderRegistry.from_url(
            "https://registry.example.com/manifest.json",
            expected_signer=acct.address,
            timeout_s=5.0,
        )
        assert len(reg_https) == 1
        assert mock_open.call_count == 1

    with patch("timp.registry.urlopen", return_value=_FakeResp(body_bytes)) as mock_open:
        reg_local = ProviderRegistry.from_url(
            "http://127.0.0.1:8080/manifest.json",
            expected_signer=acct.address,
        )
        assert len(reg_local) == 1
        assert mock_open.call_count == 1


# ---------------------------------------------------------------------------
# Filtering, Sorting & Health TTL Failover
# ---------------------------------------------------------------------------


def test_select_providers_filtering_and_priority_price_sorting() -> None:
    entries = [
        _make_entry(
            "p-unpriced",
            "https://unpriced.example.com",
            ["llama-3.1-70b"],
            priority=50,
        ),
        _make_entry(
            "p-expensive",
            "https://expensive.example.com",
            ["llama-3.1-70b"],
            priority=50,
            price_per_1m_input_micro_usdc=500_000,
            price_per_1m_output_micro_usdc=1_500_000,
        ),
        _make_entry(
            "p-cheap-b",
            "https://cheap-b.example.com",
            ["llama-3.1-70b"],
            priority=50,
            price_per_1m_input_micro_usdc=100_000,
            price_per_1m_output_micro_usdc=200_000,
            gpu_model="NVIDIA H100",
        ),
        _make_entry(
            "p-cheap-a",
            "https://cheap-a.example.com",
            ["llama-3.1-70b"],
            priority=50,
            price_per_1m_input_micro_usdc=100_000,
            price_per_1m_output_micro_usdc=200_000,
            require_gpu_attestation=True,
        ),
        _make_entry(
            "p-top-priority",
            "https://top.example.com",
            ["llama-3.1-70b"],
            priority=10,
            price_per_1m_input_micro_usdc=900_000,
            price_per_1m_output_micro_usdc=900_000,
        ),
        _make_entry(
            "p-other-chain",
            "https://sepolia.example.com",
            ["llama-3.1-70b"],
            chain_id=11155111,
            contract_address=CONTRACT_B,
            priority=1,
        ),
        _make_entry(
            "p-other-model",
            "https://other.example.com",
            ["qwen-2.5-72b"],
            priority=1,
        ),
    ]
    reg = ProviderRegistry.from_entries(entries)

    selected = reg.select_providers(model="llama-3.1-70b", chain_id=8453)
    assert [e.provider_id for e in selected] == [
        "p-top-priority",
        "p-cheap-a",
        "p-cheap-b",
        "p-expensive",
        "p-unpriced",
    ]

    gpu_only = reg.select_providers(model="llama-3.1-70b", chain_id=8453, require_gpu=True)
    assert [e.provider_id for e in gpu_only] == ["p-cheap-a", "p-cheap-b"]

    assert reg.select_providers(model="nonexistent") == []


def test_health_ttl_failover_recovery_and_all_unhealthy_fallback() -> None:
    clock = _FakeClock(start=100.0)
    p1 = _make_entry("p1", "https://p1.example.com", ["llama-3.1-70b"], priority=10)
    p2 = _make_entry("p2", "https://p2.example.com", ["llama-3.1-70b"], priority=20)
    reg = ProviderRegistry.from_entries([p1, p2], clock=clock)

    assert reg.is_healthy("https://p1.example.com") is True
    assert [e.provider_id for e in reg.select_providers(model="llama-3.1-70b")] == ["p1", "p2"]

    # Mark p1 unhealthy (with trailing slash to verify URL normalization).
    reg.mark_unhealthy("https://p1.example.com/", ttl_s=30.0)
    assert reg.is_healthy("https://p1.example.com") is False
    assert [e.provider_id for e in reg.select_providers(model="llama-3.1-70b")] == ["p2"]

    # Mark p2 unhealthy as well -> falls back to returning all matching providers sorted.
    reg.mark_unhealthy("https://p2.example.com", ttl_s=60.0)
    assert reg.is_healthy("https://p2.example.com") is False
    assert [e.provider_id for e in reg.select_providers(model="llama-3.1-70b")] == ["p1", "p2"]

    # Advance clock past p1's 30s TTL (but before p2's 60s TTL).
    clock.advance(31.0)
    assert reg.is_healthy("https://p1.example.com") is True
    assert reg.is_healthy("https://p2.example.com") is False
    assert [e.provider_id for e in reg.select_providers(model="llama-3.1-70b")] == ["p1"]

    # Manual mark_healthy restores p2 immediately.
    reg.mark_healthy("https://p2.example.com/")
    assert reg.is_healthy("https://p2.example.com") is True
    assert [e.provider_id for e in reg.select_providers(model="llama-3.1-70b")] == ["p1", "p2"]


# ---------------------------------------------------------------------------
# Measurement Allowlist Enforcement
# ---------------------------------------------------------------------------


def test_verify_measurement_allowlist_passes_and_rejects_mismatches() -> None:
    entry = _make_entry(
        chain_id=84532,
        expected_mrtd=MRTD_A,
        expected_rtmr3=RTMR3_A,
        expected_tls_pubkey_sha256=TLS_PIN_A,
        expected_meter_address=METER_A,
    )
    valid_report = {
        "mrtd": MRTD_A.upper(),
        "rtmr3": RTMR3_A[2:],  # without 0x prefix
        "tls_pubkey_sha256": TLS_PIN_A,
        "meter_address": METER_A.lower(),
    }
    verify_measurement_allowlist(entry, valid_report)
    ProviderRegistry.verify_measurement_allowlist(entry, valid_report)

    # Mismatched MRTD
    with pytest.raises(ValueError, match="mrtd mismatch"):
        verify_measurement_allowlist(entry, {**valid_report, "mrtd": MRTD_B})

    # Missing MRTD
    missing_mrtd = {k: v for k, v in valid_report.items() if k != "mrtd"}
    with pytest.raises(ValueError, match="missing mrtd"):
        verify_measurement_allowlist(entry, missing_mrtd)

    # Mismatched RTMR3
    with pytest.raises(ValueError, match="rtmr3 mismatch"):
        verify_measurement_allowlist(entry, {**valid_report, "rtmr3": RTMR3_B})

    # Mismatched TLS pubkey SHA-256
    with pytest.raises(ValueError, match="tls_pubkey_sha256 mismatch"):
        verify_measurement_allowlist(entry, {**valid_report, "tls_pubkey_sha256": TLS_PIN_B})

    # Missing TLS pubkey SHA-256
    missing_tls = {k: v for k, v in valid_report.items() if k != "tls_pubkey_sha256"}
    with pytest.raises(ValueError, match="missing tls_pubkey_sha256"):
        verify_measurement_allowlist(entry, missing_tls)

    # Mismatched meter_address
    with pytest.raises(ValueError, match="meter_address mismatch"):
        verify_measurement_allowlist(entry, {**valid_report, "meter_address": METER_B})

    # Missing meter_address
    missing_meter = {k: v for k, v in valid_report.items() if k != "meter_address"}
    with pytest.raises(ValueError, match="missing meter_address"):
        verify_measurement_allowlist(entry, missing_meter)


def test_verify_measurement_allowlist_nested_and_tdx_quote() -> None:
    entry = _make_entry(chain_id=84532, expected_mrtd=MRTD_A, expected_rtmr3=RTMR3_A)

    # Nested measurements object
    verify_measurement_allowlist(
        entry,
        {"measurements": {"mrtd": MRTD_A, "rtmr3": RTMR3_A}},
    )

    # Embedded TDX v4 quote without top-level mrtd/rtmr3
    quote_hex = _build_minimal_tdx_v4_quote(mrtd_hex=MRTD_A, rtmr3_hex=RTMR3_A)
    verify_measurement_allowlist(entry, {"tdx_quote": quote_hex})

    # Embedded TDX v4 quote with mismatched MRTD must fail even if top-level claims MRTD_A
    bad_quote_hex = _build_minimal_tdx_v4_quote(mrtd_hex=MRTD_B, rtmr3_hex=RTMR3_A)
    with pytest.raises(ValueError, match="disagrees with embedded TDX quote"):
        verify_measurement_allowlist(entry, {"mrtd": MRTD_A, "tdx_quote": bad_quote_hex})

    # Entry with no allowlist expectations permits arbitrary mapping report
    unpinned = _make_entry(chain_id=84532)
    verify_measurement_allowlist(unpinned, {})


def test_standalone_allowlist_fails_closed_for_gpu_required_entry() -> None:
    entry = _make_entry(require_gpu_attestation=True)
    with pytest.raises(ValueError, match="buyer-side GPU verification"):
        verify_measurement_allowlist(entry, {})
    with pytest.raises(ValueError, match="buyer-side GPU verification"):
        verify_measurement_allowlist(entry, {"gpu_evidence": {"available": False, "collected": False}})
    with pytest.raises(ValueError, match="buyer-side GPU verification"):
        verify_measurement_allowlist(entry, {"gpu_evidence": {"available": True, "collected": True}})
    with pytest.raises(ValueError, match="buyer-side GPU verification"):
        verify_measurement_allowlist(
            entry,
            {"gpu_evidence": {"available": True, "collected": True, "verified": False}},
        )
    # The standalone TDX helper has no authenticated challenge or local GPU
    # appraisal result, so status booleans cannot clear a GPU-required policy.
    with pytest.raises(ValueError, match="buyer-side GPU verification"):
        verify_measurement_allowlist(
            entry,
            {"gpu_evidence": {"available": True, "collected": True, "verified": True}},
        )
    with pytest.raises(ValueError, match="buyer-side GPU verification"):
        ProviderRegistry.verify_measurement_allowlist(
            entry,
            {"gpu_evidence": {"available": True, "collected": True, "verified": True}},
        )


def test_gpu_policy_roundtrips_and_old_registry_entries_omit_it() -> None:
    profile = {
        "ueid": "GPU-0123",
        "hwmodel": "NVIDIA H100 80GB HBM3",
        "driver_version": "550.90.07",
        "vbios_version": "96.00.9F.00.01",
    }
    entry = _make_entry(require_gpu_attestation=True, gpu_model=profile["hwmodel"], gpu_policy=profile)
    assert ProviderEntry.from_dict(entry.to_dict()) == entry

    old_entry = _make_entry(require_gpu_attestation=True)
    assert "gpu_policy" not in old_entry.to_dict()
    assert ProviderEntry.from_dict(old_entry.to_dict()) == old_entry


def test_min_updated_at_rejects_rolled_back_or_missing_manifests(tmp_path: Path) -> None:
    older = RegistryManifest(
        version=1,
        updated_at="2026-12-10T23:59:59Z",
        providers=[_make_entry("p-old", "https://old.example.com")],
    )
    equal = RegistryManifest(
        version=1,
        updated_at="2026-12-11T00:00:00Z",
        providers=[_make_entry("p-eq", "https://eq.example.com")],
    )
    newer = RegistryManifest(
        version=1,
        updated_at="2026-12-12T00:00:00Z",
        providers=[_make_entry("p-new", "https://new.example.com")],
    )
    missing_ts = RegistryManifest(
        version=1,
        updated_at=None,
        providers=[_make_entry("p-no-ts", "https://nots.example.com")],
    )
    floor = "2026-12-11T00:00:00Z"

    # from_json: older, missing updated_at, and bare list are rejected
    with pytest.raises(ValueError, match="rollback rejected"):
        ProviderRegistry.from_json(json.dumps(older.to_dict()), min_updated_at=floor)
    with pytest.raises(ValueError, match="missing required 'updated_at'"):
        ProviderRegistry.from_json(json.dumps(missing_ts.to_dict()), min_updated_at=floor)
    with pytest.raises(ValueError, match="missing required 'updated_at'"):
        ProviderRegistry.from_json(json.dumps([_make_entry().to_dict()]), min_updated_at=floor)
    with pytest.raises(ValueError, match="min_updated_at"):
        ProviderRegistry.from_json(json.dumps(newer.to_dict()), min_updated_at="not-a-timestamp")

    # Equal and newer succeed
    reg_eq = ProviderRegistry.from_json(json.dumps(equal.to_dict()), min_updated_at=floor)
    assert len(reg_eq) == 1
    reg_new = ProviderRegistry.from_json(json.dumps(newer.to_dict()), min_updated_at=floor)
    assert len(reg_new) == 1

    # from_file enforces min_updated_at
    old_file = tmp_path / "old.json"
    old_file.write_text(json.dumps(older.to_dict()), encoding="utf-8")
    with pytest.raises(ValueError, match="rollback rejected"):
        ProviderRegistry.from_file(old_file, min_updated_at=floor)

    new_file = tmp_path / "new.json"
    new_file.write_text(json.dumps(newer.to_dict()), encoding="utf-8")
    assert len(ProviderRegistry.from_file(new_file, min_updated_at=floor)) == 1

    # from_url enforces min_updated_at
    class _FakeResp(io.BytesIO):
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_: object) -> None:
            self.close()

    with patch("timp.registry.urlopen", return_value=_FakeResp(json.dumps(older.to_dict()).encode("utf-8"))):
        with pytest.raises(ValueError, match="rollback rejected"):
            ProviderRegistry.from_url("https://registry.example.com/manifest.json", min_updated_at=floor)

    with patch("timp.registry.urlopen", return_value=_FakeResp(json.dumps(newer.to_dict()).encode("utf-8"))):
        assert len(
            ProviderRegistry.from_url("https://registry.example.com/manifest.json", min_updated_at=floor)
        ) == 1


def test_from_url_rejects_https_to_http_redirect_downgrade() -> None:
    from timp.registry import _SafeRegistryRedirectHandler

    handler = _SafeRegistryRedirectHandler(allow_localhost_http=False)
    with pytest.raises(ValueError, match="https://"):
        handler.redirect_request(
            None, None, 302, "Found", {}, "http://attacker.example.com/registry.json"
        )
    with pytest.raises(ValueError, match="https://"):
        handler.redirect_request(
            None, None, 302, "Found", {}, "http://127.0.0.1:8080/registry.json"
        )
