"""The simulated H200 must drive the real provider, and no strict client may accept it."""

from __future__ import annotations

from collections.abc import Iterator
import importlib.util
import json
from pathlib import Path
import secrets
import shutil
import sys
from typing import Any
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from timp import client as timp_client, devnet
from timp.buyer import make_dcap_tdx_attestation_verifier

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


def test_release_tools_can_replay_it_but_strict_clients_refuse_it(running: Any) -> None:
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
    with pytest.raises(ValueError, match="(?i)dcap|quote"):
        verifier(report, nonce, stack.meter_address, stack.spki_pin)
