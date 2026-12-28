"""Buyer-side NVIDIA GPU evidence verification regressions."""

from __future__ import annotations

import hashlib
import json
import threading
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import requests

from timp.gpu_verification import verify_collected_gpu_evidence, verify_gpu_evidence
from timp.client import TimpClient
from timp.market import MarketPolicy
from timp.registry import ProviderEntry, ProviderRegistry
from timp.buyer import BuyerWallet, CollateralError, bind_request_fingerprint_to_gpu_policy


POLICY = {
    "ueid": "GPU-0123456789abcdef",
    "hwmodel": "NVIDIA H100 80GB HBM3",
    "driver_version": "550.90.07",
    "vbios_version": "96.00.9F.00.01",
}
NONCE = bytes.fromhex("11" * 32)
TLS_SPKI = bytes.fromhex("22" * 32)
METER = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
E2EE_KEY = bytes.fromhex("33" * 32)
REPORT_DATA = hashlib.sha256(
    b"timp.attest.v2\x00" + bytes.fromhex(METER[2:]) + TLS_SPKI + E2EE_KEY + NONCE
).digest()


def _claims(nonce: bytes = REPORT_DATA) -> dict:
    gpu = {
        "x-nvidia-device-type": "gpu",
        "secboot": True,
        "dbgstat": "disabled",
        "measres": "success",
        "eat_nonce": nonce.hex(),
        "ueid": POLICY["ueid"],
        "hwmodel": POLICY["hwmodel"],
        "x-nvidia-gpu-driver-version": POLICY["driver_version"],
        "x-nvidia-gpu-vbios-version": POLICY["vbios_version"],
        "x-nvidia-gpu-attestation-warning": False,
    }
    for name in (
        "attestation-report-nonce-match",
        "attestation-report-signature-verified",
        "attestation-report-cert-chain-fwid-match",
        "driver-rim-signature-verified",
        "vbios-rim-signature-verified",
        "attestation-report-parsed",
        "driver-rim-schema-validated",
        "vbios-rim-schema-validated",
        "driver-rim-measurements-available",
        "vbios-rim-measurements-available",
        "driver-rim-fetched",
        "vbios-rim-fetched",
        "driver-rim-version-match",
        "vbios-rim-version-match",
        "vbios-index-no-conflict",
    ):
        gpu[f"x-nvidia-gpu-{name}"] = True
    for component in ("attestation-report", "driver-rim", "vbios-rim"):
        gpu[f"x-nvidia-gpu-{component}-cert-chain"] = {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-nonce-matches": True,
            "x-nvidia-cert-ocsp-response-valid": True,
        }
    return {"result_code": 0, "claims": [gpu]}


def _report(*, nonce: bytes = REPORT_DATA, evidence: object | None = None) -> dict:
    return {
        "nonce": "0x" + NONCE.hex(),
        "tls_pubkey_sha256": "0x" + TLS_SPKI.hex(),
        "meter_address": METER,
        "e2ee_x25519_pubkey": "0x" + E2EE_KEY.hex(),
        "gpu_evidence": {
            "available": True,
            "collected": True,
            "verified": True,
            "nonce": "0x" + nonce.hex(),
            "evidence": evidence if evidence is not None else {
                "result_code": 0,
                "evidences": [{"evidence": "synthetic"}],
            },
        },
    }


def test_gpu_verifier_runs_nvidia_local_verifier_and_checks_profile() -> None:
    expected_output = json.dumps(_claims())

    class Result:
        returncode = 0
        stdout = expected_output
        stderr = ""

    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ) as run:
        verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)

    cmd = run.call_args.args[0]
    assert cmd[:4] == ["/usr/bin/nvattest", "attest", "--device", "gpu"]
    assert "local" in cmd
    assert REPORT_DATA.hex() in cmd
    assert run.call_args.kwargs["timeout"] <= 180


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"nonce": bytes.fromhex("33" * 32)}, "fresh challenge"),
        ({"evidence": {"result_code": 0, "evidences": []}}, "one GPU"),
    ],
)
def test_gpu_verifier_rejects_stale_or_non_single_gpu_evidence(changes, message) -> None:
    report = _report(**changes)
    with pytest.raises(ValueError, match=message):
        verify_gpu_evidence(report, NONCE, METER, TLS_SPKI, POLICY)


def test_gpu_verifier_rejects_boolean_claims_when_local_appraisal_is_unavailable() -> None:
    with patch("timp.gpu_verification.shutil.which", return_value=None):
        with pytest.raises(CollateralError, match="nvattest"):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)


def test_collected_verifier_requires_strict_success_code_and_single_device() -> None:
    with pytest.raises(ValueError, match="collection failed"):
        verify_collected_gpu_evidence(
            {"result_code": 1, "evidences": [{"evidence": "synthetic"}]},
            REPORT_DATA,
            POLICY,
        )
    with pytest.raises(ValueError, match="collection result"):
        verify_collected_gpu_evidence(
            {"result_code": True, "evidences": [{"evidence": "synthetic"}]},
            REPORT_DATA,
            POLICY,
        )
    with pytest.raises(ValueError, match="exactly one GPU"):
        verify_collected_gpu_evidence(
            {"result_code": 0, "evidences": [{}, {}]}, REPORT_DATA, POLICY
        )


def test_provider_verified_boolean_is_ignored_after_local_appraisal() -> None:
    output = json.dumps(_claims())

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    report = _report()
    report["gpu_evidence"]["verified"] = False
    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        verify_gpu_evidence(report, NONCE, METER, TLS_SPKI, POLICY)


def test_gpu_required_entry_bypasses_cached_attestation_and_requests_fresh_proof() -> None:
    entry = ProviderEntry(
        provider_id="strict-gpu",
        url="https://gpu.example.test",
        models=["model-a"],
        chain_id=8453,
        contract_address="0x1111111111111111111111111111111111111111",
        require_gpu_attestation=True,
        gpu_model=POLICY["hwmodel"],
        gpu_policy=POLICY,
    )
    client = object.__new__(TimpClient)
    client.config = SimpleNamespace(provider_timeout_sec=20, allow_insecure_http=False)
    client._verified_entries_lock = threading.Lock()
    client._verified_entries = {client._entry_cache_key(entry)}
    calls = []
    client._enroll_pin_for_entry = lambda provider_url, **kwargs: calls.append(provider_url)

    client._verify_entry_allowlist(entry)

    assert calls == [entry.url]


def test_gpu_required_entry_rejects_dev_only_attestation_configuration() -> None:
    entry = ProviderEntry(
        provider_id="strict-gpu",
        url="https://gpu.example.test",
        models=["model-a"],
        chain_id=8453,
        contract_address="0x1111111111111111111111111111111111111111",
        require_gpu_attestation=True,
        gpu_policy=POLICY,
    )
    client = object.__new__(TimpClient)
    client.config = SimpleNamespace(
        allow_unverified_dev_attestation=True,
        attestation_verifier=None,
    )

    with pytest.raises(ValueError, match="authenticated TDX verification"):
        client._enroll_pin_for_entry(
            entry.url,
            expected_meter_addr=None,
            timeout=10,
            entry=entry,
        )


def test_gpu_verifier_rejects_wrong_device_policy_even_after_local_appraisal() -> None:
    output = json.dumps(_claims())

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    wrong_policy = {**POLICY, "ueid": "GPU-other"}
    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        with pytest.raises(ValueError, match="ueid"):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, wrong_policy)


@pytest.mark.parametrize(
    "claim_update, message",
    [
        ({"x-nvidia-gpu-attestation-warning": True}, "warning"),
        ({"x-nvidia-attestation-warning": True}, "warning"),
        ({"x-nvidia-gpu-attestation-warning": 0}, "warning"),
        ({"x-nvidia-attestation-warning": 0}, "warning"),
        (
            {"x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-nonce-matches": False},
            "OCSP nonce",
        ),
        (
            {"x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-response-valid": False},
            "OCSP response",
        ),
        ({"eat_nonce": "00" * 32}, "signed nonce"),
        ({"x-nvidia-gpu-attestation-report-signature-verified": False}, "signature-verified"),
    ],
)
def test_gpu_verifier_rejects_negative_vendor_claims(claim_update, message) -> None:
    claims = _claims()
    gpu = claims["claims"][0]
    for path, value in claim_update.items():
        if "." in path:
            key, nested_key = path.split(".", 1)
            gpu[key][nested_key] = value
        else:
            gpu[path] = value
    output = json.dumps(claims)

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        with pytest.raises(ValueError, match=message):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)


def _entry(provider_id: str, models: list[str], **kwargs) -> ProviderEntry:
    return ProviderEntry(
        provider_id=provider_id,
        url="https://shared.example.test",
        models=models,
        chain_id=8453,
        contract_address="0x1111111111111111111111111111111111111111",
        **kwargs,
    )


def test_entry_lookup_selects_same_url_policy_for_requested_model() -> None:
    client = object.__new__(TimpClient)
    client._registry = SimpleNamespace(
        entries=[
            _entry("cpu-model", ["model-a"]),
            _entry("gpu-model", ["model-b"], require_gpu_attestation=True, gpu_policy=POLICY),
        ]
    )
    client.chain_id = 8453
    client.config = SimpleNamespace(contract_address="0x1111111111111111111111111111111111111111")

    assert client._entry_for_url("https://shared.example.test", model="model-b").provider_id == "gpu-model"
    assert client._entry_for_url("https://shared.example.test", model="model-a").provider_id == "cpu-model"


def test_entry_lookup_rejects_missing_model_at_gpu_url() -> None:
    client = object.__new__(TimpClient)
    client._registry = SimpleNamespace(
        entries=[_entry("gpu-model", ["model-b"], require_gpu_attestation=True, gpu_policy=POLICY)]
    )
    client.chain_id = 8453
    client.config = SimpleNamespace(contract_address="0x1111111111111111111111111111111111111111")

    with pytest.raises(ValueError, match="does not advertise model"):
        client._entry_for_url("https://shared.example.test", model="model-a")


def test_entry_lookup_rejects_multiple_gpu_policies_for_same_url_and_model() -> None:
    other_policy = {**POLICY, "ueid": "GPU-other"}
    client = object.__new__(TimpClient)
    client._registry = SimpleNamespace(
        entries=[
            _entry("gpu-a", ["model-b"], require_gpu_attestation=True, gpu_policy=POLICY),
            _entry("gpu-b", ["model-b"], require_gpu_attestation=True, gpu_policy=other_policy),
        ]
    )
    client.chain_id = 8453
    client.config = SimpleNamespace(contract_address="0x1111111111111111111111111111111111111111")

    with pytest.raises(ValueError, match="ambiguous GPU policy"):
        client._entry_for_url("https://shared.example.test", model="model-b")


def test_entry_lookup_uses_funded_channel_pins_to_select_gpu_policy() -> None:
    pin_a = "0x" + "11" * 32
    pin_b = "0x" + "22" * 32
    entry_a = _entry(
        "gpu-a",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy=POLICY,
        expected_meter_address="0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        expected_tls_pubkey_sha256=pin_a,
    )
    entry_b = _entry(
        "gpu-b",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy={**POLICY, "ueid": "GPU-other"},
        expected_meter_address="0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        expected_tls_pubkey_sha256=pin_b,
    )
    client = object.__new__(TimpClient)
    client._registry = SimpleNamespace(entries=[entry_a, entry_b])
    client.chain_id = 8453
    client.config = SimpleNamespace(contract_address="0x1111111111111111111111111111111111111111")
    channel = SimpleNamespace(
        model="model-b",
        meter_addr="0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        tls_spki_sha256=bytes.fromhex(pin_b[2:]),
    )

    assert client._entry_for_url(entry_b.url, model="model-b", channel=channel) == entry_b


def test_gpu_model_display_label_does_not_override_hardware_policy() -> None:
    client = object.__new__(TimpClient)
    first = _entry(
        "gpu-a",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy=POLICY,
        gpu_model="display label A",
    )
    second = _entry(
        "gpu-b",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy=POLICY,
        gpu_model="display label B",
    )
    client._registry = SimpleNamespace(entries=[first, second])
    client.chain_id = 8453
    client.config = SimpleNamespace(contract_address="0x1111111111111111111111111111111111111111")

    assert client._entry_for_url(first.url, model="model-b") == first


def test_attestation_verifier_freezes_policy_used_for_resume_fingerprint() -> None:
    entry = _entry("gpu-a", ["model-b"], require_gpu_attestation=True, gpu_policy=dict(POLICY))
    original_policy = dict(entry.gpu_policy)
    client = object.__new__(TimpClient)
    client.config = SimpleNamespace(attestation_verifier=lambda *_args: None)
    channel = SimpleNamespace(
        chain_id=8453,
        contract="0x1111111111111111111111111111111111111111",
        channel_id=b"\x01" * 32,
        meter_addr=METER,
        tls_spki_sha256=None,
    )
    expected_policy_hash = client._gpu_policy_hash_for_channel(entry, "model-b", channel)
    bound_fingerprint = client._fingerprint_for_entry(
        "0x" + "ab" * 32, entry, "model-b", channel
    )
    verifier = client._attestation_verifier_for_entry(entry, model="model-b", channel=channel)
    assert verifier is not None
    entry.gpu_policy["ueid"] = "GPU-mutated-after-selection"
    entry.require_gpu_attestation = False

    with patch("timp.client.verify_gpu_evidence") as verify_gpu, patch(
        "timp.client._verify_measurement_allowlist"
    ):
        verifier({}, NONCE, METER, "0x" + TLS_SPKI.hex())

    assert verify_gpu.call_args.args[-1] == original_policy
    assert verifier._timp_gpu_policy_hash == expected_policy_hash
    assert bound_fingerprint == bind_request_fingerprint_to_gpu_policy(
        "0x" + "ab" * 32, expected_policy_hash
    )


def test_gpu_policy_hash_normalizes_measurement_and_tls_pin_hex() -> None:
    prefixed = _entry(
        "gpu-a",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy=POLICY,
        expected_mrtd="0x" + "AB" * 48,
        expected_rtmr3="0x" + "Cd" * 48,
        expected_tls_pubkey_sha256="0x" + "Ef" * 32,
    )
    unprefixed = _entry(
        "gpu-a",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy=POLICY,
        expected_mrtd="ab" * 48,
        expected_rtmr3="cd" * 48,
        expected_tls_pubkey_sha256="ef" * 32,
    )
    client = object.__new__(TimpClient)
    channel = SimpleNamespace(
        chain_id=8453,
        contract="0x1111111111111111111111111111111111111111",
        channel_id=b"\x02" * 32,
        meter_addr=METER,
        tls_spki_sha256=None,
    )

    assert client._gpu_policy_hash_for_channel(prefixed, "model-b", channel) == client._gpu_policy_hash_for_channel(
        unprefixed, "model-b", channel
    )


def test_gpu_transport_uses_fresh_pin_for_actual_channel_meter() -> None:
    entry = _entry("gpu-model", ["model-b"], require_gpu_attestation=True, gpu_policy=POLICY)
    client = object.__new__(TimpClient)
    client._registry = SimpleNamespace(entries=[entry])
    client.chain_id = 8453
    client.config = SimpleNamespace(
        contract_address="0x1111111111111111111111111111111111111111",
        allow_unverified_dev_attestation=False,
        provider_timeout_sec=15,
    )
    fresh_pin = bytes.fromhex("44" * 32)
    calls = []
    client._verify_entry_allowlist = lambda unused_entry: pytest.fail(
        "strict GPU pin must not be discarded after model-only validation"
    )
    client._enroll_pin_for_entry = lambda url, **kwargs: (
        calls.append((url, kwargs["expected_meter_addr"], kwargs["entry"])) or (fresh_pin, {})
    )
    channel = SimpleNamespace(
        provider_url=entry.url,
        meter_addr="0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        model="model-b",
    )

    assert client._ensure_provider_transport_pinned(channel, entry=entry) == fresh_pin
    assert calls == [(entry.url, channel.meter_addr, entry)]


def test_transport_pin_uses_selected_policy_snapshot() -> None:
    selected = _entry("selected", ["model-b"], require_gpu_attestation=True, gpu_policy=POLICY)
    live_registry_entry = _entry(
        "mutated",
        ["model-b"],
        require_gpu_attestation=True,
        gpu_policy={**POLICY, "ueid": "GPU-mutated"},
    )
    channel = SimpleNamespace(
        provider_url=selected.url,
        meter_addr=METER,
        channel_id=b"\x03" * 32,
        tls_spki_sha256=None,
    )
    client = object.__new__(TimpClient)
    client._registry = SimpleNamespace(entries=[live_registry_entry])
    client.config = SimpleNamespace(provider_timeout_sec=1, allow_unverified_dev_attestation=False)
    client._entry_for_url = lambda *_args, **_kwargs: live_registry_entry
    enrolled = []

    def fake_enroll(_url, *, expected_meter_addr, timeout, entry):
        enrolled.append(entry)
        return TLS_SPKI, _report()

    client._enroll_pin_for_entry = fake_enroll
    client._ensure_provider_transport_pinned(channel, entry=selected, model="model-b")

    assert enrolled == [selected]


def test_wallet_stream_pin_helper_reenrolls_for_gpu_verifier_marker() -> None:
    wallet = object.__new__(BuyerWallet)
    wallet.allow_insecure_http = False
    wallet.attestation_verifier = None
    old_pin = bytes.fromhex("55" * 32)
    fresh_pin = bytes.fromhex("66" * 32)
    enrollments = []
    wallet.get_pinned_spki_record = lambda url, meter: (old_pin, "verified_dcap_v4")
    wallet.enroll_provider_tls_pin = lambda url, **kwargs: (
        enrollments.append((url, kwargs["expected_meter_addr"])) or (fresh_pin, {})
    )

    def gpu_verifier(*args):
        return None

    gpu_verifier._timp_require_fresh_gpu_attestation = True
    channel = SimpleNamespace(
        provider_url="https://shared.example.test",
        meter_addr="0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        tls_spki_sha256=old_pin,
    )

    pin = wallet._ensure_transport_pinned_for_channel(
        channel,
        attestation_verifier=gpu_verifier,
        allow_unverified_dev_attestation=False,
    )

    assert pin == fresh_pin
    assert enrollments == [(channel.provider_url, channel.meter_addr)]


@pytest.mark.parametrize(
    "url, allow_dev, verifier, message",
    [
        ("https://shared.example.test", False, None, "authenticated TDX"),
        ("http://shared.example.test", False, "marked", "authenticated HTTPS"),
        ("https://shared.example.test", True, "marked", "dev-only"),
    ],
)
def test_gpu_stream_requires_https_nondevelopment_local_verifier(
    url, allow_dev, verifier, message
) -> None:
    client = object.__new__(TimpClient)
    entry = _entry("gpu-model", ["model-b"], require_gpu_attestation=True, gpu_policy=POLICY)
    client._registry = ProviderRegistry.from_entries([entry])
    client.config = SimpleNamespace(
        allow_unverified_dev_attestation=allow_dev,
        require_gpu_attestation=False,
        attestation_verifier=(lambda *_args: None) if verifier is not None else None,
    )
    if verifier == "marked":
        def verifier(*args):
            return None

        verifier._timp_require_fresh_gpu_attestation = True

    with pytest.raises(ValueError, match=message):
        client._require_gpu_stream_verification(entry, url, verifier)


@pytest.mark.parametrize(
    "chain_name",
    ["attestation-report", "driver-rim", "vbios-rim"],
)
@pytest.mark.parametrize(
    "signal",
    ["x-nvidia-cert-ocsp-nonce-matches", "x-nvidia-cert-ocsp-response-valid"],
)
@pytest.mark.parametrize("bad_value", [None, False, 1, "true"])
def test_gpu_verifier_requires_all_ocsp_signals_strict_true(
    chain_name: str, signal: str, bad_value: object
) -> None:
    payload = _claims()
    chain = payload["claims"][0][f"x-nvidia-gpu-{chain_name}-cert-chain"]
    if bad_value is None:
        del chain[signal]
    else:
        chain[signal] = bad_value

    class Result:
        returncode = 0
        stdout = json.dumps(payload)
        stderr = ""

    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        with pytest.raises(ValueError, match="OCSP"):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)


@pytest.mark.parametrize(
    "rim_field",
    ["x-nvidia-gpu-driver-rim-version-match", "x-nvidia-gpu-vbios-rim-version-match"],
)
@pytest.mark.parametrize("bad_value", [None, False, 1, "true"])
def test_gpu_verifier_requires_rim_version_matches_strict_true(
    rim_field: str, bad_value: object
) -> None:
    payload = _claims()
    if bad_value is None:
        del payload["claims"][0][rim_field]
    else:
        payload["claims"][0][rim_field] = bad_value

    class Result:
        returncode = 0
        stdout = json.dumps(payload)
        stderr = ""

    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        with pytest.raises(ValueError, match="rim-version-match"):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)


@pytest.mark.parametrize(
    "status, down, unjudged",
    [
        (15, False, True), (103, False, True), (202, False, True), (205, False, True),  # NVIDIA's services failed.
        (2, True, True), (101, True, True), (102, True, True),  # Unclear, and NVIDIA does not answer us either.
        (2, False, False), (102, False, False),  # NVIDIA answers, so the evidence is the suspect.
        (12, True, False), (104, True, False), (252, True, False), (-9, True, False),  # Rejected.
    ],
)
def test_only_an_unreachable_verifier_leaves_a_machine_unjudged(status, down, unjudged) -> None:
    result = SimpleNamespace(returncode=status, stdout="", stderr="Final libcurl error: (7)")
    answer = OSError if down else None
    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=result
    ), patch(
        "timp.gpu_verification.requests.head",
        side_effect=requests.ConnectionError() if answer else None,
        return_value=SimpleNamespace(status_code=404),
    ):
        with pytest.raises(CollateralError if unjudged else RuntimeError):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)


def test_market_check_passes_on_that_nothing_is_known() -> None:
    market = SimpleNamespace(gpus=[POLICY])
    with patch("timp.market.verify_gpu_evidence", side_effect=CollateralError("NVIDIA is away")):
        with pytest.raises(CollateralError):
            MarketPolicy._check_gpu(market, {}, NONCE, METER, TLS_SPKI.hex())  # type: ignore[arg-type]


@pytest.mark.parametrize("status, unjudged", [(101, False), (102, False), (2, True)])
def test_the_rim_service_alone_decides_about_its_own_errors(status: int, unjudged: bool) -> None:
    def head(url: str, **_: object) -> SimpleNamespace:
        return SimpleNamespace(status_code=503 if "ocsp" in url else 404)

    result = SimpleNamespace(returncode=status, stdout="", stderr="")
    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=result
    ), patch("timp.gpu_verification.requests.head", side_effect=head):
        with pytest.raises(CollateralError if unjudged else RuntimeError):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)
