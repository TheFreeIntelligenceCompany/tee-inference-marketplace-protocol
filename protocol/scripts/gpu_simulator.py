#!/usr/bin/env python3
"""Run the mainnet provider on a laptop, with a simulated Phala H200 underneath it.

Replaces only what the machine supplies: the dstack socket (keys and TDX quotes), `nvattest`
(GPU evidence) and vLLM (the model). The provider is the real one, started with the settings from
the rendered mainnet compose file. `timp.devnet` adds a local chain and a keeper, and the buyer is
the proxy that `timp up` runs.

    uv run python scripts/gpu_simulator.py            # stays up, prints curl commands
    uv run python scripts/gpu_simulator.py --smoke    # pay, settle, recover, then exit
    uv run python scripts/gpu_simulator.py --model-down

Other options are those of `python -m timp.devnet`. Quotes carry no Intel signature, so every
client that checks attestation refuses this machine. It lives outside `timp/` so that it is never
copied into the enclave image.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socketserver
import sys
import tempfile
import threading
import time
from typing import Any
from unittest import mock

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL), str(PROTOCOL / "enclave")]

from render_compose import render  # noqa: E402
from timp import devnet, provider  # noqa: E402
from timp.cli import AutoPilotProxyServer  # noqa: E402
from timp.client import TimpClient, TimpConfig  # noqa: E402
from timp.enclave import DstackTdxSigner  # noqa: E402


def mainnet_compose() -> str:
    lines = (PROTOCOL / "enclave/base-mainnet.env").read_text("utf-8").splitlines()
    env = dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))
    return render((PROTOCOL / "enclave/docker-compose.gpu-tdx.yml").read_text("utf-8"), env)


def provider_settings(compose: str) -> dict[str, str]:
    """Return the environment of the `timp-provider` service."""
    service = compose.split("\n  timp-provider:\n", 1)[1]
    block = service.split("\n    environment:\n", 1)[1].split("\n    volumes:\n", 1)[0]
    return dict(re.findall(r'^      ([A-Z0-9_]+): "?(.*?)"?$', block, re.MULTILINE))


def _sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


class _Handler(BaseHTTPRequestHandler):
    machine: SimulatedMachine

    def log_message(self, *_args: Any) -> None:
        pass

    def body(self) -> dict[str, Any]:
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")

    def reply(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class _Dstack(_Handler):
    def do_POST(self) -> None:
        body = self.body()
        if self.path == "/GetQuote":
            quote = self.machine.quote(bytes.fromhex(body["report_data"]))
            self.reply({"quote": quote.hex(), "event_log": json.dumps(self.machine.events)})
        elif self.path == "/Info":
            self.reply({"tcb_info": json.dumps({"app_compose": self.machine.app_compose})})
        else:
            self.reply({"error": "not found"}, 404)


class _Vllm(_Handler):
    """Answers at once, or word by word with `stream`. `machine.written` counts the streamed words."""

    def do_GET(self) -> None:
        self.reply({}, 200 if self.path == "/health" else 404)

    def do_POST(self) -> None:
        req = self.body()
        if self.path != "/v1/chat/completions" or self.machine.model_down:
            self.reply({"error": {"message": "simulated model failure"}}, 500)
            return
        prompt = json.dumps(req["messages"])
        last = req["messages"][-1]
        message: dict[str, Any] = {"role": "assistant", "content": ""}
        if req.get("tools") and req.get("tool_choice") != "none" and last["role"] == "user":
            call = {"name": req["tools"][0]["function"]["name"], "arguments": "{}"}
            message["tool_calls"] = [{"id": "call_sim", "type": "function", "function": call}]
            words, finish = ["{}"], "tool_calls"
        else:
            words = f"Simulated reply to: {last.get('content')}".split(" ")
            finish = "length" if len(words) > req["max_tokens"] else "stop"
            words = words[: req["max_tokens"]]
            message["content"] = " ".join(words)

        # One token per word or 4 prompt characters. Like the pinned vLLM, name 0 cached tokens too.
        used = {"prompt_tokens": len(prompt) // 4 + 1, "completion_tokens": len(words)}
        usage: dict[str, Any] = {**used, "total_tokens": sum(used.values())}
        seen = (req.get("cache_salt"), prompt)
        cached = used["prompt_tokens"] // 2 if seen in self.machine.prefix_cache else 0
        usage["prompt_tokens_details"] = {"cached_tokens": cached}
        self.machine.prefix_cache.add(seen)

        head = {"id": f"chatcmpl-{secrets.token_hex(16)}", "model": req["model"], "created": int(time.time())}
        choice = {"index": 0, "message": message, "finish_reason": finish}
        if not req.get("stream"):
            self.reply({**head, "object": "chat.completion", "choices": [choice], "usage": usage})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        calls = [{"index": 0, **call} for call in message.get("tool_calls", ())]
        pieces = [{"tool_calls": calls}] if calls else [
            {"content": word if at == 0 else " " + word} for at, word in enumerate(words)
        ]
        first: dict[str, Any] = {**head, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}}]}
        if (req.get("stream_options") or {}).get("continuous_usage_stats"):
            first["usage"] = {**usage, "completion_tokens": 0, "total_tokens": used["prompt_tokens"]}
        self.event(first)
        for at, delta in enumerate(pieces, 1):
            time.sleep(self.machine.seconds_per_word)
            if self.machine.model_down:
                return  # The model server died in the middle of an answer.
            choices = [{"index": 0, "delta": delta, "logprobs": None, "finish_reason": None}]
            event: dict[str, Any] = {**head, "object": "chat.completion.chunk", "choices": choices}
            if at == len(pieces):
                event["choices"][0]["finish_reason"] = finish
            if (req.get("stream_options") or {}).get("continuous_usage_stats"):
                total = used["prompt_tokens"] + at
                event["usage"] = {"prompt_tokens": used["prompt_tokens"], "completion_tokens": at, "total_tokens": total}
            try:
                self.event(event)
            except OSError:
                return  # The provider stopped reading. vLLM stops then, too.
            self.machine.written += 1
        self.event({**head, "choices": [], "usage": usage})
        self.wfile.write(b"data: [DONE]\n\n")

    def event(self, payload: Any) -> None:
        self.wfile.write(f"data: {json.dumps(payload)}\n\n".encode())


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class SimulatedMachine:
    """The parts of a Phala H200 that the provider talks to. Set `model_down` to break inference."""

    def __init__(self, model_down: bool = False, app_compose: Mapping[str, Any] | None = None) -> None:
        self.model_down = model_down
        self.seconds_per_word = 0.0
        self.written = 0
        self.prefix_cache: set[tuple[Any, str]] = set()
        document = app_compose or {"docker_compose_file": mainnet_compose()}
        self.compose = document["docker_compose_file"]
        self.app_compose = json.dumps(document)

        # RTMR3 is extended as dstack does it, so release tools can replay the event log.
        self.events: list[dict[str, Any]] = []
        rtmr3 = bytes(48)
        compose_hash = hashlib.sha256(self.app_compose.encode()).digest()
        for name, payload in (("compose-hash", compose_hash), ("system-ready", b"")):
            digest = _sha384(b"\x01\x00\x00\x08:" + name.encode() + b":" + payload)
            rtmr3 = _sha384(rtmr3 + digest)
            self.events.append({"imr": 3, "event": name, "event_payload": payload.hex()})
        self.registers = {
            r: _sha384(f"timp-gpu-simulator {r}".encode())
            for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2")
        }
        self.registers["rtmr3"] = rtmr3

        # /tmp keeps the socket path under the 104-byte macOS limit.
        self._dir = tempfile.TemporaryDirectory(prefix="timp-gpu-", dir="/tmp")
        self.socket_path = f"{self._dir.name}/dstack.sock"
        self.nvattest = Path(self._dir.name) / "nvattest"
        self.nvattest.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "nonce = sys.argv[sys.argv.index('--nonce') + 1]\n"
            "evidence = {'arch': 'HOPPER', 'nonce': nonce, 'evidence': '', 'certificate': ''}\n"
            "print(json.dumps({'result_code': 0, 'evidences': [evidence]}))\n",
            "utf-8",
        )
        self.nvattest.chmod(0o755)

        bound = {"machine": self}
        vllm = ThreadingHTTPServer(("127.0.0.1", 0), type("Vllm", (_Vllm,), bound))
        self.model_url = f"http://127.0.0.1:{vllm.server_address[1]}"
        self._servers = [_UnixServer(self.socket_path, type("Dstack", (_Dstack,), bound)), vllm]
        for server in self._servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def quote(self, report_data: bytes) -> bytes:
        """Build a TDX v4 quote with the right layout and an empty signature."""
        body = bytearray(584)
        body[136:184] = self.registers["mrtd"]
        body[328:520] = b"".join(self.registers[f"rtmr{i}"] for i in range(4))
        body[520:584] = report_data
        header = b"\x04\x00\x02\x00\x81\x00\x00\x00" + bytes(40)
        return header + bytes(body) + (64).to_bytes(4, "little") + bytes(64)

    def close(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()
        self._dir.cleanup()


@contextmanager
def simulated_h200(model_down: bool = False) -> Iterator[SimulatedMachine]:
    """Make `timp.devnet` start the provider the way the mainnet compose file does."""
    machine = SimulatedMachine(model_down)
    settings = provider_settings(machine.compose)
    # The developer's own TIMP_* settings must not reach the provider or the buyer.
    clean = {k: v for k, v in os.environ.items() if not k.startswith("TIMP_")}

    def build_service(config: Any, *, signer: Any, journal: Any, verifier: Any, **_unused: Any) -> Any:
        # Everything else stays at its mainnet value. The local chain only mines on demand.
        local = {
            "DSTACK_SOCKET": machine.socket_path,
            "TIMP_NVATTEST_BIN": str(machine.nvattest),
            "TIMP_UPSTREAM_URL": machine.model_url,
            "TIMP_CHAIN_ID": str(config.chain_id),
            "TIMP_CONTRACT_ADDRESS": config.contract_address,
            "TIMP_PROVIDER_ADDRESS": config.provider_address,
            "TIMP_RPC_URL": verifier.w3.provider.endpoint_uri,
            "TIMP_CONFIRMATIONS": "1",
            "TIMP_OUTBOX_TOKEN": config.outbox_bearer_token,
        }
        with (
            mock.patch.dict(os.environ, {**settings, **local}),
            mock.patch.object(provider, "AdmissionJournal", lambda _path: journal),
        ):
            service = provider._build_service_from_env()
        # Each signer makes its own keys, and the devnet already told the buyer about its one.
        service.signer._key, service.signer._address = signer._key, signer.address
        return service

    def build_server(address: Any, service: Any, **_unused: Any) -> Any:
        return provider.ProviderServer(address, service, tls_enabled=True)

    def build_proxy(address: Any, wallet: Any, api_key: str, **options: Any) -> Any:
        # The devnet's own proxy predates execution profiles, so mainnet settings reject it.
        channel = wallet.list_channels()[0]
        client = TimpClient(
            TimpConfig(
                rpc_url=options["reconcile_rpc"],
                contract_address=channel.contract,
                provider_urls=(channel.provider_url,),
                private_key="0x" + wallet._evm_privkey_bytes.hex(),
                db_path=wallet.db_path,
                reader_private_key=bytes(wallet.reader_sk),
                confirmations=1,
                allow_unverified_dev_attestation=True,
            )
        )
        return AutoPilotProxyServer(address, client, api_key=api_key)

    try:
        with mock.patch.dict(os.environ, clean, clear=True), mock.patch.multiple(
            devnet,
            LocalDevSigner=lambda model_id: DstackTdxSigner(
                socket_path=machine.socket_path,
                model_id=model_id,
            ),
            ProviderService=build_service,
            ProviderServer=build_server,
            BuyerProxyServer=build_proxy,
            DEFAULT_RATES=tuple(int(r) for r in settings["TIMP_RATES"].split(",")),
        ):
            yield machine
    finally:
        machine.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--model-down", action="store_true")
    args, rest = parser.parse_known_args(argv)
    if "-h" in rest or "--help" in rest:
        print(__doc__)
    with simulated_h200(args.model_down) as machine:
        model = provider_settings(machine.compose)["TIMP_MODEL_ID"]
        return devnet.main([*rest, "--upstream-url", machine.model_url, "--upstream-model", model])


if __name__ == "__main__":
    raise SystemExit(main())
