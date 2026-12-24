"""The simulated H200 must drive the real provider, and no strict client may accept it."""

from __future__ import annotations

from collections.abc import Iterator
import importlib.util
import json
from pathlib import Path
import secrets
import shutil
import sys
from types import SimpleNamespace
from typing import Any
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from nacl.public import PrivateKey as X25519PrivateKey
import pytest

from timp import client as timp_client, devnet
from timp.buyer import make_dcap_tdx_attestation_verifier
from timp.e2ee import open_e2ee_payload, seal_e2ee_request
from timp.execution_evidence import (
    create_job_commitment,
    encode_execution_package,
    sign_execution_statement,
)
from timp.wire import address_from_privkey

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sim = _load("gpu_simulator")
pytestmark = pytest.mark.skipif(shutil.which("anvil") is None, reason="needs Foundry")


@pytest.fixture(scope="module")
def running() -> Iterator[tuple[Any, devnet.DevnetStack]]:
    with sim.simulated_h200() as machine:
        model = sim.provider_settings(machine.compose)["TIMP_MODEL_ID"]
        with devnet.launch_devnet(
            anvil_port=0,
            provider_port=0,
            proxy_port=0,
            deposit=1_000_000,
            keeper_interval=3.0,
            upstream_url=machine.model_url,
            upstream_model=model,
            quiet=True,
        ) as stack:
            yield machine, stack


def _chat(stack: devnet.DevnetStack, **extra: Any) -> tuple[int, str]:
    body = {
        "model": stack.model_id,
        "messages": [{"role": "user", "content": "hello"}],
        "max_completion_tokens": 32,
        **extra,
    }
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {stack.proxy_api_key}",
        "Idempotency-Key": secrets.token_hex(8),
    }
    url = f"{stack.buyer_proxy.base_url}/v1/chat/completions"
    try:
        with urlopen(Request(url, json.dumps(body).encode(), headers), timeout=30) as resp:
            return resp.status, resp.read().decode()
    except HTTPError as exc:
        return exc.code, exc.read().decode()


def _report(stack: devnet.DevnetStack, nonce: bytes) -> dict[str, Any]:
    return stack.provider_server.service.signer.attestation_report(
        nonce, tls_pubkey_sha256=stack.spki_pin
    )


def test_pays_settles_and_recovers_with_mainnet_settings(running: Any) -> None:
    _machine, stack = running
    report = devnet.run_smoke_test(stack)
    assert report["settlement"]["settled_count"] == 2
    service = stack.provider_server.service
    assert service.config.model_id == "Jaython/Qwen4-35B-A3B-FP8-Uncensored"
    assert tuple(service.config.rates) == (300000, 60000, 1200000, 1200000)
    assert service.strict_settings and service.execution_profile is not None


def test_streams_and_calls_tools(running: Any) -> None:
    _machine, stack = running
    status, text = _chat(stack, stream=True)
    assert status == 200 and "Simulated" in text and "[DONE]" in text
    tool = {"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}
    status, text = _chat(stack, tools=[tool])
    assert status == 200
    assert json.loads(text)["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "lookup"


def test_tools_inside_a_sealed_request_work_with_mainnet_settings(running: Any) -> None:
    """The payer sends only the box, so its settings ID is the one of a request without tools."""
    _machine, stack = running
    service, user = stack.provider_server.service, X25519PrivateKey.generate()
    tool = {"type": "function", "function": {"name": "secret_lookup", "parameters": {"type": "object"}}}
    messages = seal_e2ee_request(
        enclave_pubkey=service.e2ee_pubkey_hex,
        client_privkey=user,
        messages=[{"role": "user", "content": "look it up"}],
        request_id="rid-1",
        tools=[tool],
    )
    # The client checks the execution evidence against the settings of the request that it sent.
    result = stack.buyer_proxy.client.chat(stack.model_id, messages, max_tokens=32)
    opened = open_e2ee_payload(
        client_privkey=user,
        expected_enclave_pubkey=service.e2ee_pubkey_hex,
        wire_text=result.content,
        expected_request_id="rid-1",
    )
    assert opened["tool_calls"][0]["function"]["name"] == "secret_lookup"
    assert opened["finish_reason"] == "tool_calls"
    assert result.finish_reason == "stop"  # "tool_calls" would tell the payer that the box has tools.


def test_a_model_failure_is_an_error_and_is_not_charged(running: Any) -> None:
    machine, stack = running
    before = len(stack.provider_journal.get_outbox(include_settled=True))
    machine.model_down = True
    try:
        assert _chat(stack)[0] >= 500
    finally:
        machine.model_down = False
    assert len(stack.provider_journal.get_outbox(include_settled=True)) == before
    assert _chat(stack)[0] == 200


@pytest.mark.parametrize("served", [False, True])
def test_retry_returns_the_answer_after_a_broken_connection(running: Any, served: bool) -> None:
    """Unserved requests are answered on retry. Served ones are recovered once settled on chain."""
    _machine, stack = running
    client = stack.buyer_proxy.client
    ask = {
        "model": stack.model_id,
        "messages": [{"role": "user", "content": "keep this"}],
        "max_tokens": 32,
        "idempotency_key": secrets.token_hex(8),
    }
    real_infer = timp_client.default_provider_infer

    def drop(*args: Any, **kwargs: Any) -> Any:
        if served:
            real_infer(*args, **kwargs)
        raise ConnectionError("connection dropped")

    with (
        mock.patch.object(timp_client, "default_provider_infer", drop),
        mock.patch.object(client, "_poll_onchain_recovery", return_value=None),
        pytest.raises(timp_client.ProviderInferenceError),
    ):
        client.chat(**ask)
    if served:
        assert stack.keeper.settle_once().settled_count >= 1
        stack.w3.provider.make_request("evm_mine", [])
    result = client.chat(**ask)
    assert result.content == "Simulated reply to: keep this"
    assert result.recovered_from_chain is served


def test_a_job_settled_while_the_client_waits_is_recovered(running: Any) -> None:
    _machine, stack = running
    real_infer = timp_client.default_provider_infer

    def settle_and_drop(*args: Any, **kwargs: Any) -> Any:
        real_infer(*args, **kwargs)
        stack.keeper.settle_once()
        stack.w3.provider.make_request("evm_mine", [])
        raise ConnectionError("connection dropped")

    ask = [{"role": "user", "content": "still here"}]
    with mock.patch.object(timp_client, "default_provider_infer", settle_and_drop):
        result = stack.buyer_proxy.client.chat(stack.model_id, ask, max_tokens=32)
    assert result.recovered_from_chain and result.content == "Simulated reply to: still here"


def test_every_streaming_client_gets_the_reply(running: Any) -> None:
    _machine, stack = running
    ask = [{"role": "user", "content": "stream this"}]
    chunks = list(stack.buyer_proxy.client.chat_stream(stack.model_id, ask, max_tokens=32))
    text = "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks if c["choices"])
    assert text == "Simulated reply to: stream this"
    assert int(chunks[-1]["timp"]["actual_charge"]) > 0


def test_recovered_evidence_must_match_the_approved_job() -> None:
    meter = SigningKey()
    ids = {n: bytes([i]) * 32 for i, n in enumerate(("model_id", "runtime_id", "policy_id"), 1)}
    private, settings, channel_id = b"\x04" * 32, b"\x05" * 32, b"\x06" * 32
    job = create_job_commitment(private, settings_id=settings, **ids).job_id
    usage = {"uncached": 1, "cached": 0, "visible": 1, "reasoning": 0}
    result = {
        "status": "complete",
        "model": "m",
        "content": "paid",
        "finish_reason": "stop",
        "usage": usage,
    }

    def evidence(signer: Any = meter, **changes: Any) -> bytes:
        fields = {"channel": channel_id, "job_id": job, "settings_id": settings, **ids, **changes}
        return encode_execution_package(
            sign_execution_statement(
                signer, result=result, generation=1, attestation_ref=b"\x07" * 32, **fields
            )
        )

    def opened(plaintext: bytes, job_id: bytes = job) -> bytes:
        channel = SimpleNamespace(channel_id=channel_id, meter_addr=address_from_privkey(meter))
        return timp_client._open_execution_package(
            plaintext, channel, job_id, private_job=private, settings_id=lambda: settings
        )

    assert json.loads(opened(evidence()))["content"] == "paid"
    assert opened(b"plain", private) == b"plain"
    other = b"\x09" * 32
    for bad in (
        b'{"content": "invented by the RPC"}',
        evidence(SigningKey()),
        evidence(channel=other),
        evidence(job_id=other),
        evidence(model_id=other),
        evidence(settings_id=other),
        evidence().replace(b"paid", b"fake"),
    ):
        with pytest.raises(ValueError):
            opened(bad)


def test_release_tools_can_replay_it_but_strict_clients_refuse_it(running: Any) -> None:
    pytest.importorskip("dcap_qvl")
    machine, stack = running
    nonce = secrets.token_bytes(32)
    report = _report(stack, nonce)
    assert report["gpu_evidence"]["collected"] is True
    pins = {name: value.hex() for name, value in machine.registers.items()}
    _load("dump_enclave_pins").check_compose(
        report["event_log"], pins["rtmr3"], machine.app_compose, machine.compose
    )
    # Even with this machine's own measurements pinned, the missing Intel signature is fatal.
    verifier = make_dcap_tdx_attestation_verifier(expected_measurements=pins)
    with pytest.raises(ValueError, match="Failed to parse quote"):
        verifier(report, nonce, stack.meter_address, stack.spki_pin)
