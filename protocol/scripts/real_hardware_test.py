#!/usr/bin/env python3
"""Test a real TIMP provider on rented hardware: private answers paid in USDC.

For a machine that no market policy can approve (MAINNET_RELEASE.md section 3). Buyer and keeper
follow it by its own five measurements. All payments go through the repository's client, keeper and
CLI. Each case is independent and `results.json` in --out is written after each one.

    python scripts/real_hardware_test.py URL --deployment market-8453.json \\
      --buyer-key buyer.key --keeper-key keeper.key --provider-key provider.key \\
      --outbox-token outbox.token --rpc-url-file rpc.url --attestation-json attestation.json \\
      --compose compose.phala.yml --nvattest scripts/nvattest_remote.sh --out DIR --preflight
    # --preflight needs no machine. Then the same without it. Add --restart-wait 1800 for case 15.

    python scripts/real_hardware_test.py --simulate --out DIR   # local chain, simulated H200

The keeper wallet must not be in use by another keeper.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit

SCRIPTS = Path(__file__).resolve().parent
PROTOCOL = SCRIPTS.parent
sys.path[:0] = [str(PROTOCOL), str(PROTOCOL / "enclave"), str(SCRIPTS)]

from eth_account import Account  # noqa: E402
from web3 import Web3  # noqa: E402

from dump_enclave_pins import REGISTERS, check_compose  # noqa: E402
from gpu_simulator import provider_settings  # noqa: E402
from timp import cli, keeper  # noqa: E402
from timp.buyer import (  # noqa: E402
    _build_pinned_ssl_context,
    _decode_quote_bytes,
    _parse_tdx_quote_body,
    default_provider_infer,
    extract_cert_spki_sha256,
    make_dcap_tdx_attestation_verifier,
    verify_dcap_tdx_attestation,
    verify_provider_tls_attestation,
)
from timp.client import TimpClient, TimpConfig  # noqa: E402
from timp.execution_evidence import create_job_commitment  # noqa: E402
from timp.gpu_verification import (  # noqa: E402
    _appraise_with_nvattest,
    gpu_report_data,
    verify_collected_gpu_evidence,
    verify_gpu_evidence,
)
from timp.recovery import DELIVERY_CHANNEL_ABI, get_logs_chunked  # noqa: E402
from timp.settings import normalize_settings  # noqa: E402
from timp.wire import (  # noqa: E402
    JobVoucher,
    canonical_request_job_id,
    compute_charge,
    domain_separator,
    sign_voucher,
    voucher_to_dict,
)

FEE_ABI = [{"type": "event", "name": "Fee", "anonymous": False, "inputs": [
    {"name": "channel", "type": "bytes32", "indexed": True},
    {"name": "job", "type": "bytes32", "indexed": True},
    {"name": "amount", "type": "uint128", "indexed": False},
]}]  # fmt: skip
TOKEN_ABI = [{"type": "function", "name": "balanceOf", "stateMutability": "view",
              "inputs": [{"name": "a", "type": "address"}], "outputs": [{"name": "", "type": "uint256"}]}]  # fmt: skip


class Skip(Exception):
    """This cannot be shown here. Never counted as passed."""


def check(condition: Any, what: str) -> None:
    if not condition:
        raise AssertionError(what)


def refused(call: Any, *reasons: str) -> str:
    """Run a call that must raise for one of `reasons`, and return why it did."""
    try:
        call()
    except (ValueError, RuntimeError, SystemExit) as exc:
        check(any(r in str(exc) for r in reasons), f"refused for another reason: {str(exc)[:300]}")
        return str(exc)[:200]
    raise AssertionError("accepted what it must refuse")


def read_secret(path: str) -> str:
    return Path(path).expanduser().read_text("utf-8").strip()


def write_private(path: Path, text: str) -> None:
    path.unlink(missing_ok=True)
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    path.write_text(text, "utf-8")


class Run:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.out: Path = args.out
        self.out.mkdir(parents=True, exist_ok=True)
        self.url: str = args.url.rstrip("/")
        self.deployment = json.loads(Path(args.deployment).read_text("utf-8"))
        self.contract = Web3.to_checksum_address(self.deployment["market_channel"])
        self.compose = Path(args.compose).read_text("utf-8")
        self.settings = provider_settings(self.compose)
        self.model = self.settings["TIMP_MODEL_ID"]
        self.rates = tuple(int(r) for r in self.settings["TIMP_RATES"].split(","))
        document = json.loads(Path(args.attestation_json).read_text("utf-8"))
        self.tcb = document.get("tcb_info") or {}
        check(self.tcb.get("app_compose"), "the attestation JSON has no tcb_info.app_compose")

        self.rpc_url = read_secret(args.rpc_url_file) if args.rpc_url_file else args.rpc_url
        self.token_outbox = read_secret(args.outbox_token)
        self.buyer_key = read_secret(args.buyer_key)
        self.keeper_key = read_secret(args.keeper_key)
        self.provider_key = read_secret(args.provider_key)
        self.payee = Account.from_key(self.provider_key).address
        check(self.payee.lower() == self.settings["TIMP_PROVIDER_ADDRESS"].lower(),
              "the provider key is not the payee in the compose file")  # fmt: skip
        self.secrets = [self.rpc_url, self.token_outbox, self.buyer_key, self.keeper_key, self.provider_key]
        self.secrets += [k.removeprefix("0x") for k in self.secrets[2:]]

        rpc = urlsplit(self.rpc_url)
        self.secrets += [part for part in (*rpc.path.split("/"), rpc.query) if len(part) >= 16]
        self.w3 = Web3(Web3.HTTPProvider(self.rpc_url, request_kwargs={"timeout": 30}))
        self.channels = self.w3.eth.contract(address=self.contract, abi=DELIVERY_CHANNEL_ABI)
        self.lock = threading.Lock()
        self.cost = 0  # micro-USDC charged in the running case
        self.results_file = self.out / "results.json"
        self.results = json.loads(self.results_file.read_text()) if self.results_file.exists() else {}
        self.state_file = self.out / "state.json"
        if self.state_file.exists():
            self.state = json.loads(self.state_file.read_text())
        else:
            self.state = {"jobs": {}, "refused": [], "collected": 0}
        self._client: TimpClient | None = None
        self._pins: dict[str, str] | None = None
        self.keeper: subprocess.Popen[bytes] | None = None
        self.restart_machine: Any = None  # The simulator restarts by itself; a person does on hardware.
        self.keeper_command = [sys.executable, "-m", "timp.keeper"]
        self.keeper_env: dict[str, str] = {}

    # -- plumbing ----------------------------------------------------------

    def scrub(self, text: str) -> str:
        for value in self.secrets:
            if value:
                text = text.replace(value, "[secret]")
        return text

    def save(self) -> None:
        with self.lock:
            for path, data in ((self.results_file, self.results), (self.state_file, self.state)):
                temporary = path.with_suffix(".tmp")
                temporary.write_text(self.scrub(json.dumps(data, indent=2)) + "\n", "utf-8")
                temporary.replace(path)

    def baseline(self) -> None:
        """Where the chain stood before the first payment of this output folder."""
        if "start_block" not in self.state:
            self.state.update(
                start_block=self.w3.eth.block_number,
                provider_credit=self.channels.functions.credit(self.payee).call(),
                fee_credit=self.channels.functions.credit(self.fee_recipient).call(),
            )
            self.save()

    @property
    def fee_recipient(self) -> str:
        return Web3.to_checksum_address(self.deployment["fee_recipient"])

    def fetch_report(self, nonce: bytes) -> tuple[bytes, dict[str, Any]]:
        """Verify Intel, measurements and TLS key, exactly as the client does."""
        verifier = make_dcap_tdx_attestation_verifier(expected_measurements=self.pins)
        return verify_provider_tls_attestation(
            self.url, nonce=nonce, attestation_verifier=verifier, timeout=60.0
        )

    def peek(self) -> tuple[bytes, dict[str, Any]]:
        """Read the report without judging it: to find the pins, and to see a restart."""
        _, report = verify_provider_tls_attestation(
            self.url, allow_unverified_dev_attestation=True, timeout=60.0
        )
        return bytes.fromhex(report["tls_pubkey_sha256"].removeprefix("0x")), report

    @property
    def pins(self) -> dict[str, str]:
        """The five measurements: from the attestation JSON; a missing one from the machine."""
        if self._pins is None:
            quoted: dict[str, Any] = {}
            if any(not self.tcb.get(r) for r in REGISTERS):
                quoted = _parse_tdx_quote_body(_decode_quote_bytes(self.peek()[1]["tdx_quote"]))
            self._pins = {r: str(self.tcb.get(r) or quoted[r]).lower().removeprefix("0x") for r in REGISTERS}
        return self._pins

    def new_client(self, db: str = "buyer.db", **options: Any) -> TimpClient:
        options = {"budget_micro_usdc": self.args.cap_micro, "daily_micro_usdc": self.args.cap_micro, **options}
        return TimpClient(
            TimpConfig(
                rpc_url=self.rpc_url,
                contract_address=self.contract,
                provider_urls=(self.url,),
                private_key=self.buyer_key,
                db_path=self.out / db,
                expected_chain_id=self.deployment["chain_id"],
                attestation_verifier=make_dcap_tdx_attestation_verifier(expected_measurements=self.pins),
                **({"confirmations": 1} if self.args.simulate else {}),
                **options,
            )
        )

    @property
    def client(self) -> TimpClient:
        with self.lock:
            if self._client is None:
                self._client = self.new_client()
            return self._client

    def record(self, job: str, channel: str, charge: int) -> None:
        with self.lock:
            if job not in self.state["jobs"]:
                self.state["jobs"][job] = {"channel": channel, "charge": charge}
                self.cost += charge

    def ask(self, content: str | list[dict[str, Any]], max_tokens: int = 64, **options: Any) -> Any:
        messages = [{"role": "user", "content": content}] if isinstance(content, str) else content
        result = self.client.chat(
            self.model, messages, max_tokens=max_tokens, provider_url=self.url, **options
        )
        self.record(result.job_id_hex, result.channel_id_hex, result.charge_micro_usdc)
        check(result.content or result.reasoning_content or result.tool_calls, "empty answer")
        self.bounded(self.billed(result.usage, result.charge_micro_usdc), messages, max_tokens, options.get("tools"))
        return result

    def bounded(self, billing: dict[str, int], messages: Any, max_tokens: int, tools: Any = None) -> None:
        """The signed counts agree with the charge by construction, so hold them against the request."""
        output = billing["visible"] + billing["reasoning"]
        check(0 < output <= max_tokens, f"billed {output} output tokens for max_tokens {max_tokens}")
        prompt = billing["uncached"] + billing["cached"]
        most = len(json.dumps([messages, tools]).encode()) + 1000  # A token is at least a byte; plus the template.
        check(0 < prompt <= most, f"billed {prompt} prompt tokens for a request of about {most} bytes")

    def billed(self, usage: dict[str, Any], charge: int) -> dict[str, int]:
        """The charge must be the signed token counts times the rates."""
        check(usage, "no token counts")
        prompt, output = usage["prompt_tokens"], usage["completion_tokens"]
        cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)
        reasoning = (usage.get("completion_tokens_details") or {}).get("reasoning_tokens", 0)
        counts = (prompt - cached, cached, output - reasoning, reasoning)
        expected = compute_charge(counts, self.rates)
        check(charge == expected, f"charged {charge}, usage times rates is {expected}")
        return {"uncached": counts[0], "cached": cached, "visible": counts[2], "reasoning": reasoning,
                "charge": charge}  # fmt: skip

    def live(self, content: str, max_tokens: int, stop_after_text: bool = False, **options: Any) -> dict[str, Any]:
        """Read a live answer through the client, and time it."""
        # `chat_stream` does this only for the open market; see case `streaming_public_api`.
        stream = self.client._live_answer(
            model=self.model, messages=[{"role": "user", "content": content}], max_tokens=max_tokens,
            temperature=0.0, provider_url=self.url, idempotency_key=options.pop("key", None),
            cache_salt=None, tools=None, tool_choice=None, parallel_tool_calls=None,
        )  # fmt: skip
        started = time.monotonic()
        seen: dict[str, Any] = {"text": "", "ttft_s": None}
        for chunk in stream:
            seen.update(chunk.get("timp") or {})
            choice = chunk["choices"][0]
            text = (choice.get("delta") or {}).get("reasoning_content") or (choice.get("delta") or {}).get("content")
            if text:
                seen["ttft_s"] = seen["ttft_s"] or round(time.monotonic() - started, 3)
                seen["text"] += text
                if stop_after_text:
                    stream.close()
                    return seen
            seen["finish_reason"] = choice.get("finish_reason")
            if chunk.get("usage"):
                seen["usage"] = chunk["usage"]
        seen["seconds"] = round(time.monotonic() - started, 3)
        self.record(seen["job_id"], seen["channel_id"], seen["actual_charge"])
        check(seen["finish_reason"] in ("stop", "length"), f"finish_reason {seen['finish_reason']}")
        messages = [{"role": "user", "content": content}]
        self.bounded(self.billed(seen.get("usage"), seen["actual_charge"]), messages, max_tokens)
        return seen

    # -- keeper ------------------------------------------------------------

    def start_keeper(self) -> None:
        config = self.out / "keeper.json"
        entry = {"outbox_token": self.token_outbox, "payee": self.payee, "measurements": self.pins}
        write_private(config, json.dumps({self.url: entry}))
        env = {k: v for k, v in os.environ.items() if not k.startswith("TIMP_")}
        env |= {
            "PYTHONPATH": str(PROTOCOL),
            "TIMP_RPC_URL": self.rpc_url,
            "TIMP_CONTRACT_ADDRESS": self.contract,
            "TIMP_EXPECTED_CHAIN_ID": str(self.deployment["chain_id"]),
            "TIMP_KEEPER_PRIVATE_KEY": self.keeper_key,
            **self.keeper_env,
        }
        with open(self.out / "keeper.log", "ab") as log:
            self.keeper = subprocess.Popen(
                [*self.keeper_command, "--providers-config", str(config),
                 "--tx-state-path", str(self.out / "keeper-tx.json"), "--poll-interval", "2",
                 "--confirmations", "1" if self.args.simulate else "15"],
                env=env, stdout=log, stderr=log,
            )  # fmt: skip

    def close(self) -> None:
        if self.keeper is not None and self.keeper.poll() is None:
            self.keeper.terminate()
            try:
                self.keeper.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.keeper.kill()
        (self.out / "keeper.json").unlink(missing_ok=True)  # Holds the outbox token.
        if (self.out / "keeper.log").exists():
            log = self.out / "keeper.log"
            log.write_text(self.scrub(log.read_text("utf-8", errors="replace")), "utf-8")
        if self._client is not None:
            self._client.close()

    def wait_paid(self, jobs: list[str], seconds: float) -> list[str]:
        """Return the jobs that are still unpaid after `seconds`."""
        deadline = time.monotonic() + seconds
        left = list(jobs)
        while left:
            check(self.keeper is not None and self.keeper.poll() is None, "the keeper is not running")
            block = self.w3.eth.block_number - (0 if self.args.simulate else 15)
            left = [j for j in left if not self.channels.functions.paidJob(
                self.state["jobs"][j]["channel"], j).call(block_identifier=block)]  # fmt: skip
            if not left or time.monotonic() > deadline:
                break
            time.sleep(2 if self.args.simulate else 15)
        return left


# -- cases -------------------------------------------------------------------


def attestation(run: Run) -> dict[str, Any]:
    nonce = secrets.token_bytes(32)
    spki, report = run.fetch_report(nonce)
    quoted = _parse_tdx_quote_body(_decode_quote_bytes(report["tdx_quote"]))
    for name in REGISTERS:
        check(quoted[name] == run.pins[name], f"{name} differs from the attestation JSON")
    check_compose(report["event_log"], quoted["rtmr3"], run.tcb["app_compose"], run.compose)
    meter, key = report["meter_address"], "0x" + spki.hex()

    def judge(challenge: bytes = nonce, tls: str = key, **pins: str) -> None:
        verify_dcap_tdx_attestation(
            dict(report), challenge, meter, tls, expected_measurements={**run.pins, **pins}
        )

    judge()  # Else every refusal below could be for something else.
    for name in REGISTERS:
        refused(lambda: judge(**{name: "00" * 48}), f"measurement {name}=")
    return {
        "measurements_match_attestation_json": [r for r in REGISTERS if run.tcb.get(r)],
        "measurements_taken_from_machine": [r for r in REGISTERS if not run.tcb.get(r)],
        "compose_measured_in_rtmr3": True,
        "tls_spki": key,
        "meter": meter,
        "wrong_nonce_refused": refused(lambda: judge(challenge=secrets.token_bytes(32)), "nonce", "report_data"),
        "wrong_tls_key_refused": refused(lambda: judge(tls="0x" + "11" * 32), "tls_pubkey_sha256"),
        "wrong_measurement_refused": "all five",
        "wrong_compose_refused": refused(
            lambda: check_compose(report["event_log"], quoted["rtmr3"], run.tcb["app_compose"], run.compose + "\n#x"),
            "different compose file",
        ),
    }


def intel_signature(run: Run) -> dict[str, Any]:
    if run.args.simulate:
        raise Skip("the simulator's quotes have no Intel signature")
    nonce = secrets.token_bytes(32)
    _, report = run.fetch_report(nonce)  # Raises unless Intel's signature and TCB status are good.
    quote = bytearray(_decode_quote_bytes(report["tdx_quote"]))
    quote[48 + 16] ^= 1  # A signed field that no pin covers.
    altered = {**report, "tdx_quote": bytes(quote).hex()}
    def judge(document: dict[str, Any]) -> None:
        verify_dcap_tdx_attestation(
            document, nonce, report["meter_address"], report["tls_pubkey_sha256"], expected_measurements=run.pins
        )

    judge(report)
    why = refused(lambda: judge(altered), "")  # dcap-qvl words its own errors; the calls around it say why.
    judge(report)  # Intel's service still answers, so the refusal was not an outage.
    return {"verified_with": "dcap-qvl and Intel PCS", "altered_quote_refused": why}


def gpu(run: Run) -> dict[str, Any]:
    if run.args.simulate:
        raise Skip("the simulator has no NVIDIA GPU")
    nonce = secrets.token_bytes(32)
    spki, report = run.fetch_report(nonce)  # Authenticate the TDX quote first.
    meter = report["meter_address"]
    e2ee = bytes.fromhex(report["e2ee_x25519_pubkey"].removeprefix("0x"))
    expected = gpu_report_data(meter, spki, e2ee, nonce)
    evidence = report["gpu_evidence"]["evidence"]
    claims = _appraise_with_nvattest(evidence["evidences"], expected, run.args.nvattest)[0]
    policy = {
        "ueid": "*",
        "hwmodel": run.args.gpu_hwmodel,
        "driver_version": claims.get("x-nvidia-gpu-driver-version"),
        "vbios_version": claims.get("x-nvidia-gpu-vbios-version"),
    }
    verify_gpu_evidence(report, nonce, meter, spki, policy, nvattest_bin=run.args.nvattest)
    return {
        **{k: v for k, v in policy.items() if k != "ueid"},
        "ueid": claims.get("ueid"),
        "wrong_challenge_refused": refused(lambda: verify_gpu_evidence(
            report, secrets.token_bytes(32), meter, spki, policy, nvattest_bin=run.args.nvattest), "not bound to the fresh"),
        "nvattest_refuses_wrong_nonce": refused(lambda: verify_collected_gpu_evidence(
            evidence, secrets.token_bytes(32), policy, nvattest_bin=run.args.nvattest),
            "rejected GPU evidence", "GPU evidence rejected"),
    }  # fmt: skip


def plain_answer(run: Run) -> dict[str, Any]:
    started = time.monotonic()
    token = secrets.token_hex(4)
    result = run.ask(f"Say hello and repeat: {token}", 512)
    check(token in result.content + (result.reasoning_content or ""), "the answer is not about this request")
    return {"seconds": round(time.monotonic() - started, 2), "finish_reason": result.finish_reason,
            "billing": run.billed(result.usage, result.charge_micro_usdc), "job": result.job_id_hex}  # fmt: skip


def streaming(run: Run) -> dict[str, Any]:
    seen = run.live("Write a story of about 300 words about a lighthouse keeper and the sea.", 1024)
    check(seen["ttft_s"] is not None, "no text arrived")
    check(seen["finish_reason"] in ("stop", "length"), f"finish_reason {seen.get('finish_reason')}")
    tokens = (seen.get("usage") or {}).get("completion_tokens")
    rest = seen["seconds"] - seen["ttft_s"]
    check(rest > 0.1, f"the text arrived at once, {rest:.3f}s before the end: not live")
    return {"ttft_s": seen["ttft_s"], "seconds": seen["seconds"], "output_tokens": tokens,
            "tokens_per_s": round(tokens / rest, 1) if tokens else None, "charge": seen["actual_charge"]}  # fmt: skip


def streaming_public_api(run: Run) -> dict[str, Any]:
    """What a caller of `chat_stream` sees with a provider named by its address."""
    started, first, text = time.monotonic(), None, ""
    meta, usage, finish = None, None, None
    for chunk in run.client.chat_stream(
        run.model, [{"role": "user", "content": "Count slowly from 1 to 60 in words."}],
        max_tokens=512, provider_url=run.url,
    ):  # fmt: skip
        usage = chunk.get("usage") or usage
        finish = chunk["choices"][0].get("finish_reason") or finish
        delta = chunk["choices"][0].get("delta") or {}
        piece = delta.get("content") or delta.get("reasoning_content")
        if piece:
            first = first or time.monotonic() - started
            text += piece
        if isinstance(chunk.get("timp"), dict) and "actual_charge" in chunk["timp"]:
            meta = chunk["timp"]
            run.record(meta["job_id"], meta["channel_id"], meta["actual_charge"])
    total = time.monotonic() - started
    check(meta, "the stream ended without the job and its charge")
    check(finish in ("stop", "length"), f"finish_reason {finish}")
    run.billed(usage, meta["actual_charge"])
    check(text, "empty answer")
    check(total - first > 0.1, f"chat_stream held the whole answer back: first text {first:.2f}s of {total:.2f}s")
    return {"ttft_s": round(first, 3), "seconds": round(total, 3)}


def reasoning(run: Run) -> dict[str, Any]:
    if run.args.simulate:
        raise Skip("the simulated model writes no reasoning")
    result = run.ask("A bat and a ball cost 1.10. The bat costs 1.00 more than the ball. What does the ball cost?", 4000)
    billing = run.billed(result.usage, result.charge_micro_usdc)
    check(result.reasoning_content, "no reasoning_content")
    if run.rates[2] != run.rates[3]:  # At one price the model server need not count them apart.
        check(billing["reasoning"] > 0, "no reasoning tokens were billed")
    check(result.content, "no answer after the reasoning")
    return {"billing": billing, "reasoning_chars": len(result.reasoning_content)}


def tool_calls(run: Run) -> dict[str, Any]:
    tools = [{"type": "function", "function": {
        "name": "get_weather", "description": "Get the weather of a city.",
        "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
    }}]  # fmt: skip
    result = run.ask("What is the weather in Paris right now? Use the tool.", 4000, tools=tools)
    check(result.tool_calls, f"no tool call, finish_reason {result.finish_reason}")
    call = result.tool_calls[0]["function"]
    check(call["name"] == "get_weather", f"called {call['name']}")
    arguments = json.loads(call["arguments"])
    check(isinstance(arguments, dict), f"arguments {call['arguments'][:100]}")
    if not run.args.simulate:  # The simulated model calls with no arguments.
        check("paris" in str(arguments.get("city", "")).lower(), f"arguments {call['arguments'][:100]}")
    check(result.finish_reason == "tool_calls", f"finish_reason {result.finish_reason}")
    return {"billing": run.billed(result.usage, result.charge_micro_usdc)}


def cached_prompt(run: Run) -> dict[str, Any]:
    prompt = f"Document {secrets.token_hex(8)}. " + "The ledger lists one entry for every delivery. " * 200
    prompt += "\nReply with the single word OK."
    answers = [run.ask(prompt, 16), run.ask(prompt, 16)]
    first, second = (run.billed(a.usage, a.charge_micro_usdc) for a in answers)
    check(first["cached"] < second["cached"], f"cached tokens {first['cached']} then {second['cached']}")
    check(second["charge"] < first["charge"], "the repeat did not cost less")
    return {"first": first, "second": second}


def long_answer(run: Run) -> dict[str, Any]:
    prompt = "Read this, then list the numbers from 1 to 2000, one per line.\n" + "alpha beta gamma delta " * 8000
    started = time.monotonic()
    result = run.ask(prompt, 4000)
    check(result.finish_reason in ("stop", "length"), f"finish_reason {result.finish_reason}")
    billing = run.billed(result.usage, result.charge_micro_usdc)
    check(billing["uncached"] + billing["cached"] > len(prompt) // 10, "the prompt did not arrive whole")
    output = billing["visible"] + billing["reasoning"]
    if result.finish_reason == "stop" and output < 1000:
        raise Skip(f"the model stopped after {output} tokens: no long answer was shown")
    return {"prompt_bytes": len(prompt), "seconds": round(time.monotonic() - started, 1),
            "answer_bytes": len((result.content + (result.reasoning_content or "")).encode()),
            "finish_reason": result.finish_reason, "billing": billing}  # fmt: skip


def cut_answer(run: Run) -> dict[str, Any]:
    result = run.ask("Explain in detail how a sailing boat moves against the wind, step by step.", 8)
    billing = run.billed(result.usage, result.charge_micro_usdc)
    check(result.finish_reason == "length", f"finish_reason {result.finish_reason}")
    check(billing["visible"] + billing["reasoning"] <= 8, "billed more tokens than max_tokens")
    return {"billing": billing}


def refusals(run: Run) -> dict[str, Any]:
    run.ask("Reply OK.", 8)  # So that the deposit is confirmed before the raw requests.
    model = run.model
    messages = [{"role": "user", "content": "This request must be refused."}]
    channel = run.client.ensure_channel(model, 5_000, provider_url=run.url)
    pin = run.client._ensure_provider_transport_pinned(channel, model=model)
    profile = run.client._resolve_execution_profile(run.url)
    separator = domain_separator(run.deployment["chain_id"], run.contract)
    buyer = Account.from_key(run.buyer_key)

    def build(
        *, ceiling: int = 5_000, valid: int = 3600, commitment: bytes | None = None,
        signer: bytes = buyer.key, cid: bytes = channel.channel_id,
    ) -> dict[str, Any]:  # fmt: skip
        salt = secrets.token_bytes(32)
        job = canonical_request_job_id(salt, model=model, messages=messages, max_tokens=8, temperature=0.0)
        if profile is not None:
            settings = normalize_settings(
                {"model": model, "messages": messages, "max_tokens": 8, "temperature": 0.0}
            )
            job = create_job_commitment(
                job, model_id=commitment or profile["model_id"], runtime_id=profile["runtime_id"],
                settings_id=bytes.fromhex(settings.digest), policy_id=profile["policy_id"],
            ).job_id  # fmt: skip
        voucher = JobVoucher(channel=cid, job=job, ceiling=ceiling,
                             valid_until=min(int(time.time()) + valid, channel.deadline))  # fmt: skip
        return {
            "channel": "0x" + cid.hex(), "voucher": voucher_to_dict(voucher),
            "voucher_sig": "0x" + sign_voucher(signer, separator, voucher).hex(),
            "reader_pk": "0x" + run.client.wallet.reader_public_key.hex(),
            "request_salt": "0x" + salt.hex(), "model": model, "messages": messages,
            "max_tokens": 8, "temperature": 0.0,
        }  # fmt: skip

    def post(payload: dict[str, Any]) -> tuple[int, str, dict[str, Any]]:
        try:
            answer = default_provider_infer(run.url, payload, expected_spki_sha256=pin, timeout=30.0)
        except Exception as exc:
            status = getattr(exc, "status", None)
            if status is None:
                raise
            return status, str(getattr(exc, "code", None)), {}
        return 200, "", answer

    def raw(body: bytes, length: int | None = None) -> tuple[int, str]:
        import http.client

        parsed = urlsplit(run.url)
        conn = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 443, timeout=30, context=_build_pinned_ssl_context()
        )
        try:
            conn.connect()
            check(extract_cert_spki_sha256(conn.sock.getpeercert(binary_form=True)) == pin, "TLS key changed")
            conn.putrequest("POST", "/v1/infer")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(length or len(body)))
            conn.endheaders(body)
            response = conn.getresponse()
            return response.status, json.loads(response.read(65536) or b"{}").get("error", "")
        finally:
            conn.close()

    good = build()
    paid_job = good["voucher"]["job"]
    cases: dict[str, tuple[dict[str, Any], set[str]]] = {
        "no_deposit": (build(cid=secrets.token_bytes(32)), {"channel_not_funded", "channel_inactive"}),
        "unsupported_parameter": ({**good, "top_k": 5}, {"strict_settings_invalid"}),
        "altered_model_commitment": (build(commitment=secrets.token_bytes(32)), {"request_binding_mismatch"}),
        "expired_authorization": (build(valid=-10), {"voucher_expired_or_short_window", "invalid_voucher"}),
        "authorization_too_small": (
            build(ceiling=1), {"ceiling_insufficient_for_prompt", "ceiling_insufficient_for_output"}
        ),
        "bad_signature": (build(signer=secrets.token_bytes(32)), {"invalid_voucher_signature"}),
    }  # fmt: skip
    evidence: dict[str, Any] = {}
    wrong: list[str] = []
    for name, (payload, codes) in cases.items():
        status, code, _ = post(payload)
        evidence[name] = f"HTTP {status} {code}"
        if not (400 <= status < 500 and code in codes):
            wrong.append(f"{name}: HTTP {status} {code}")
        if payload["voucher"]["job"] != paid_job:  # Else the control request below pays it.
            run.state["refused"].append([payload["channel"], payload["voucher"]["job"]])

    # Replay: pay one job, then send the same bytes again.
    first_status, code, first = post(good)
    check(first_status == 200, f"the valid control request failed: {first_status} {code}")
    receipt = (first.get("envelope") or first)["receipt"]
    counts = [receipt["counters"][k] for k in ("uncached", "cached", "visible", "reasoning")]
    run.record(paid_job, good["channel"], compute_charge(counts, run.rates))
    status, code, again = post(good)
    same = status == 200 and (again.get("envelope") or again)["receipt"] == receipt
    evidence["replayed_job"] = "the stored answer, same receipt" if same else f"HTTP {status} {code}"
    if not (same or (status == 409 and code in ("duplicate_job", "job_already_paid"))):
        wrong.append(f"replayed_job: HTTP {status} {code}")

    for name, (status, code), want in (
        ("malformed_body", raw(b"{not json"), "invalid_json"),
        ("oversized_body", raw(b"{}", length=2_000_000), "payload_too_large"),
    ):
        evidence[name] = f"HTTP {status} {code}"
        if code != want:
            wrong.append(f"{name}: HTTP {status} {code}")
    check(not wrong, "; ".join(wrong))
    evidence["paid_on_chain"] = "checked by the settlement case"
    return evidence


def dropped_stream(run: Run) -> dict[str, Any]:
    key = f"drop-{secrets.token_hex(8)}"
    prompt = f"Code {secrets.token_hex(4)}. " + "Write a long poem about rivers and the towns beside them. " * 3
    part = run.live(prompt, 600, stop_after_text=True, key=key)
    check(part["text"], "no text before the drop")
    time.sleep(1 if run.args.simulate else 5)  # The provider notices the closed connection and signs.
    again = run.live(prompt, 600, key=key)
    check(again["job_id"] == part["job_id"], "the retry made a second paid job")
    check(again["text"].startswith(part["text"]), "the recovered answer is another one")
    # A stored answer comes at once. A model that writes it again needs time.
    rest = again["seconds"] - (again["ttft_s"] or again["seconds"])
    check(rest < (0.3 if run.args.simulate else 1.0), f"the answer was written again: {rest:.2f}s from first to last text")
    jobs = run.client.wallet.voucher_counts_by_status(part["channel_id"])
    return {"shown_before_drop_chars": len(part["text"]), "recovered_chars": len(again["text"]),
            "finish_reason": again["finish_reason"], "charge": again["actual_charge"],
            "same_job": again["job_id"], "vouchers_on_channel": jobs}  # fmt: skip


def concurrency(run: Run) -> dict[str, Any]:
    run.ask("Reply OK.", 8)
    table: dict[str, Any] = {}
    for level in run.args.levels:
        ceiling = 400  # Room for `level` jobs at once in one deposit; the client opens more if needed.
        run.client.ensure_channel(run.model, ceiling * level, provider_url=run.url)
        markers = [f"MARK-{secrets.token_hex(5)}" for _ in range(level)]

        def one(marker: str) -> dict[str, Any]:
            try:
                seen = run.live(f"Repeat this code exactly and nothing else: {marker}", 256)
            except Exception as exc:
                return {"error": run.scrub(f"{type(exc).__name__}: {exc}")[:200]}
            found = [m for m in markers if m in seen["text"]]
            return {**seen, "own": marker in found, "foreign": [m for m in found if m != marker]}

        started = time.monotonic()
        with ThreadPoolExecutor(level) as pool:
            answers = list(pool.map(one, markers))
        wall = time.monotonic() - started
        good = [a for a in answers if "error" not in a]
        ttft = sorted(a["ttft_s"] for a in good if a["ttft_s"] is not None)
        tokens = sum((a.get("usage") or {}).get("completion_tokens", 0) for a in good)
        table[str(level)] = {
            "errors": level - len(good),
            "error_rate": round((level - len(good)) / level, 3),
            "first_errors": sorted({a["error"] for a in answers if "error" in a})[:3],
            "tokens_per_s": round(tokens / wall, 1),
            "ttft_s_median": ttft[len(ttft) // 2] if ttft else None,
            "ttft_s_max": ttft[-1] if ttft else None,
            "answers_without_own_marker": sum(not a["own"] for a in good),
            "answers_with_another_marker": sum(bool(a["foreign"]) for a in good),
        }
        run.results["concurrency_progress"] = {"status": "info", "levels": table}
        run.save()
    run.results.pop("concurrency_progress", None)
    bad = {
        n: t for n, t in table.items()
        if t["errors"] or t["answers_with_another_marker"] or t["answers_without_own_marker"] > int(n) // 10
    }  # fmt: skip
    check(not bad, f"levels with errors or wrong text: {json.dumps(bad)}")
    return {"levels": table}


def settlement(run: Run) -> dict[str, Any]:
    jobs = run.state["jobs"]
    check(jobs, "no paid job yet: run a paying case first")
    left = run.wait_paid(list(jobs), 90 if run.args.simulate else 1800)
    check(not left, f"{len(left)} of {len(jobs)} jobs are still unpaid, first {left[:2]}")
    mine = {c.channel_id for c in run.client.wallet.list_channels(active_only=False)}
    start, end = run.state["start_block"], run.w3.eth.block_number
    fees_contract = run.w3.eth.contract(address=run.contract, abi=FEE_ABI)
    delivered, fees = (
        {
            "0x" + bytes(log["args"]["job"]).hex(): log["args"]["amount"]
            for log in get_logs_chunked(event, start, end)
            if bytes(log["args"]["channel"]) in mine
        }
        for event in (run.channels.events.Delivered, fees_contract.events.Fee)
    )
    bps = run.deployment["answer_fee_bps"]
    extra = sorted(set(delivered) - set(jobs))
    check(not extra, f"{len(extra)} paid jobs whose answer never reached the buyer, first {extra[:2]}")
    check(all(delivered.get(j) == v["charge"] for j, v in jobs.items()),
          "an amount on the chain differs from the signed receipt")  # fmt: skip
    check(all(fees.get(j, 0) == amount * bps // 10_000 for j, amount in delivered.items()), "wrong fee")
    total, fee = sum(delivered.values()), sum(fees.values())
    provider = run.channels.functions.credit(run.payee).call() - run.state["provider_credit"] + run.state["collected"]
    creator = run.channels.functions.credit(run.fee_recipient).call() - run.state["fee_credit"]
    check(provider == total - fee, f"provider credit {provider}, expected {total - fee}")
    check(creator == fee, f"fee credit {creator}, expected {fee}")
    paid_refused = [j for c, j in run.state["refused"] if run.channels.functions.paidJob(c, j).call()]
    check(not paid_refused, f"refused jobs were paid: {paid_refused}")
    return {"jobs": len(jobs), "paid_jobs_on_chain": len(delivered),
            "paid_but_answer_never_reached_the_buyer": 0,
            "delivered_micro_usdc": total, "provider_credit_micro_usdc": provider,
            "fee_micro_usdc": fee, "fee_note": f"{bps / 100}% of each job, rounded down per job",
            "refused_jobs_unpaid": len(run.state["refused"])}  # fmt: skip


def refund(run: Run) -> dict[str, Any]:
    seconds = run.args.refund_seconds
    small = min(run.args.cap_micro, 10_000)  # A second wallet file, so it gets its own small cap.
    client = run.new_client("refund.db", channel_deadline_sec=seconds, budget_micro_usdc=small, daily_micro_usdc=small)
    try:
        now = int(time.time())
        unused = [c for c in client.wallet.list_channels(active_only=False) if not c.closed]
        channel = unused[0] if unused else client.ensure_channel(run.model, 1_000, provider_url=run.url)
        deposit = run.channels.functions.state(channel.channel_id).call()[2]
        early = client.reclaim()
        check(not early.closed_channels or channel.deadline <= now, "reclaimed before the deadline")
        while run.w3.eth.get_block("latest")["timestamp"] <= channel.deadline:
            time.sleep(5)
        token = run.w3.eth.contract(address=Web3.to_checksum_address(run.deployment["token"]), abi=TOKEN_ABI)
        before = token.functions.balanceOf(client.buyer_address).call()
        for _ in range(3):  # A public node can be a block behind.
            result = client.reclaim()
            returned = token.functions.balanceOf(client.buyer_address).call() - before
            if returned >= deposit:
                break
            time.sleep(10)
        check(returned >= deposit, f"got back {returned} of {deposit} micro-USDC: {result.errors}")
        check(run.channels.functions.state(channel.channel_id).call()[4], "the deposit is still open on the chain")
        return {"deposit_micro_usdc": deposit, "returned_micro_usdc": returned, "waited_s": seconds}
    finally:
        client.close()


def collect(run: Run) -> dict[str, Any]:
    credit = run.channels.functions.credit(run.payee).call()
    check(credit > 0, "no credit to collect: run a paying case and let the keeper settle it")
    token = run.w3.eth.contract(address=Web3.to_checksum_address(run.deployment["token"]), abi=TOKEN_ABI)
    before = token.functions.balanceOf(run.payee).call()
    code = cli.main(["market", "collect", "--rpc-url", run.rpc_url, "--contract", run.contract,
                     "--market", run.deployment["provider_market"],
                     "--private-key-file", run.args.provider_key])  # fmt: skip
    check(code == 0, f"`timp market collect` exit code {code}")
    for _ in range(12):
        received = token.functions.balanceOf(run.payee).call() - before
        if received >= credit:
            break
        time.sleep(5)
    check(received >= credit, f"received {received}, credit was {credit}")
    run.state["collected"] += received
    return {"credit_before_micro_usdc": credit, "received_micro_usdc": received}


def restart(run: Run) -> dict[str, Any]:
    if not run.restart_machine and not run.args.restart_wait:
        raise Skip("pass --restart-wait SECONDS when someone can restart the machine")
    run.ask("Reply OK.", 8)
    check(not run.wait_paid(list(run.state["jobs"]), 90 if run.args.simulate else 1200),
          "jobs are unpaid before the restart")  # fmt: skip
    old_spki, old = run.peek()
    if run.restart_machine:
        run.restart_machine()
    else:
        print(f"\n>>> RESTART THE MACHINE NOW (waiting {run.args.restart_wait}s)\n", flush=True)
    started = time.monotonic()
    while True:
        try:
            spki, _ = run.peek()
            if spki != old_spki:
                break
        except Exception:
            pass  # It is down.
        check(time.monotonic() - started < (run.args.restart_wait or 120), "no restart seen")
        time.sleep(1 if run.args.simulate else 15)
    down = round(time.monotonic() - started)
    deadline = time.monotonic() + (60 if run.args.simulate else 1800)  # The model loads again.
    while True:
        try:
            spki, report = run.fetch_report(secrets.token_bytes(32))
            check_compose(report["event_log"], run.pins["rtmr3"], run.tcb["app_compose"], run.compose)
            result = run.ask("Reply OK.", 8)
            break
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(2 if run.args.simulate else 30)
    check(report["meter_address"] != old["meter_address"], "the meter key did not change")
    check(not run.wait_paid([result.job_id_hex], 90 if run.args.simulate else 1200),
          "the keeper did not follow the restarted machine")  # fmt: skip
    settlement(run)
    return {"restart_seen_after_s": down, "new_meter": report["meter_address"], "new_tls_key": True,
            "new_answer_paid_on_chain": result.job_id_hex}  # fmt: skip


def soak(run: Run) -> dict[str, Any]:
    end = time.monotonic() + run.args.soak_seconds
    sent, errors, slowest = 0, [], 0.0
    while time.monotonic() < end:
        started = time.monotonic()
        sent += 1
        try:
            run.ask(f"Reply OK. {sent}", 8)
        except Exception as exc:
            errors.append({"at": int(time.time()), "error": run.scrub(f"{type(exc).__name__}: {exc}")[:200]})
        slowest = max(slowest, time.monotonic() - started)
        run.results["soak_progress"] = {"status": "info", "sent": sent, "errors": errors[-20:]}
        run.save()
        time.sleep(max(0.0, min(end, started + run.args.soak_interval) - time.monotonic()))
    run.results.pop("soak_progress", None)
    check(not errors, f"{len(errors)} of {sent} requests failed, first {errors[0]['error']}" if errors else "")
    check(sent, "no request was sent")
    settlement(run)  # Every one of them is paid on the chain, at its signed amount.
    return {"requests": sent, "errors": 0, "slowest_s": round(slowest, 1)}


# Order matters only for money: settlement and collect come after the cases that pay.
CASES = (attestation, intel_signature, gpu, plain_answer, streaming, streaming_public_api, reasoning,
         tool_calls, cached_prompt, long_answer, cut_answer, refusals, dropped_stream, concurrency,
         settlement, refund, collect, restart, soak)  # fmt: skip


def run_cases(run: Run) -> int:
    wanted = [c for c in CASES if not run.args.only or c.__name__ in run.args.only]
    run.baseline()
    try:
        run.start_keeper()
    except Exception as exc:  # The cases that need it say so.
        print(f"keeper did not start: {run.scrub(str(exc))[:200]}")
    for case in wanted:
        name = case.__name__
        run.cost = 0
        started = time.monotonic()
        run.results[name] = {"status": "running"}
        run.save()
        try:
            if run.keeper is not None and run.keeper.poll() is not None:
                run.start_keeper()
            outcome = {"status": "passed", "evidence": case(run)}
        except Skip as exc:
            outcome = {"status": "skipped", "reason": str(exc)}
        except KeyboardInterrupt:
            raise
        except BaseException as exc:  # SystemExit too: one case never stops the others.
            outcome = {"status": "failed", "reason": run.scrub(f"{type(exc).__name__}: {exc}")[:1500]}
        outcome.update(seconds=round(time.monotonic() - started, 1), cost_micro_usdc=run.cost,
                       at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       simulated=run.args.simulate)  # fmt: skip
        run.results[name] = outcome
        run.save()
        print(f"{outcome['status']:8} {name:22} {outcome['seconds']:>7}s {run.cost:>7} uUSDC "
              f"{outcome.get('reason', '')[:160]}", flush=True)  # fmt: skip
    spent = sum(j["charge"] for j in run.state["jobs"].values())
    print(f"\nTotal charged: {spent / 1e6:.6f} USDC. Results: {run.results_file}")
    print(f"Unused deposits return after 2 hours: timp reclaim --db {run.out / 'buyer.db'} --private-key-file ...")
    return int(any(r.get("status") == "failed" for r in run.results.values()))


def preflight(args: argparse.Namespace) -> int:
    """Everything that can be checked before the machine costs money."""
    deployment = json.loads(Path(args.deployment).read_text("utf-8"))
    settings = provider_settings(Path(args.compose).read_text("utf-8"))
    rpc = read_secret(args.rpc_url_file) if args.rpc_url_file else args.rpc_url
    w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 30}))
    token = w3.eth.contract(address=Web3.to_checksum_address(deployment["token"]), abi=TOKEN_ABI)
    keys = {n: Account.from_key(read_secret(getattr(args, f"{n}_key"))).address for n in ("buyer", "keeper", "provider")}
    version = subprocess.run([args.nvattest, "version"], capture_output=True, text=True, timeout=600)
    checks = {
        "dcap_qvl installed (uv run --extra dcap)": importlib.util.find_spec("dcap_qvl") is not None,
        f"nvattest runs: {(version.stdout or version.stderr).strip()[:80]}": version.returncode == 0,
        "outbox token readable": bool(read_secret(args.outbox_token)),
        "chain id matches": w3.eth.chain_id == deployment["chain_id"] == int(settings["TIMP_CHAIN_ID"]),
        "compose pays into the deployment's MarketChannel":
            settings["TIMP_CONTRACT_ADDRESS"].lower() == deployment["market_channel"].lower(),
        "MarketChannel has code": len(w3.eth.get_code(Web3.to_checksum_address(deployment["market_channel"]))) > 0,
        "provider key is the payee": keys["provider"].lower() == settings["TIMP_PROVIDER_ADDRESS"].lower(),
        f"buyer has USDC >= cap: {token.functions.balanceOf(keys['buyer']).call() / 1e6}":
            token.functions.balanceOf(keys["buyer"]).call() >= args.cap_micro,
    }  # fmt: skip
    for name, address in keys.items():
        eth = w3.eth.get_balance(address)
        checks[f"{name} {address} has ETH for gas: {eth / 1e18:.6f}"] = eth > 10**14
    for name, good in checks.items():
        print("ok  " if good else "FAIL", name)
    return int(not all(checks.values()))


def simulate(args: argparse.Namespace) -> int:
    """Stand in for the hardware and Base mainnet, then run the same cases."""
    from market_simulator import OUTBOX_TOKEN, local_market

    with local_market() as market:
        machine = market.provider()
        machine.machine.seconds_per_word = 0.02
        directory = market.dir
        recipient = market.channel.functions.feeRecipient().call()
        registers = {r: machine.machine.registers[r].hex() for r in REGISTERS}
        files = {
            "deployment.json": json.dumps({
                "chain_id": market.w3.eth.chain_id, "token": market.usdc.address,
                "market_channel": market.channel.address, "provider_market": market.contract.address,
                "answer_fee_bps": 100, "fee_recipient": recipient,
            }),
            "attestation.json": json.dumps(
                {"tcb_info": {**registers, "app_compose": machine.machine.app_compose}}
            ),
            "compose.yml": machine.machine.compose,
            "outbox.token": OUTBOX_TOKEN,
        }  # fmt: skip
        for name, text in files.items():
            (directory / name).write_text(text, "utf-8")
        args.url, args.rpc_url, args.rpc_url_file = machine.url, market.rpc_url, None
        args.deployment = str(directory / "deployment.json")
        args.attestation_json = str(directory / "attestation.json")
        args.compose, args.outbox_token = str(directory / "compose.yml"), str(directory / "outbox.token")
        args.buyer_key, args.keeper_key = str(market.wallet()[1]), str(market.wallet()[1])
        args.provider_key = str(machine.key_file)
        # A new chain each time: an old wallet and old results would describe another one.
        for old in args.out.glob("*"):
            if old.name.startswith(("buyer.", "refund.", "keeper", "state.", "results.")):
                old.unlink()

        run = Run(args)
        # The keeper is another process, so it needs the stand-in for Intel too.
        run.keeper_command = [sys.executable, str(Path(__file__).resolve()), "--keeper-with-simulated-intel"]
        run.keeper_env = {"SIMULATED_INTEL_KEY": market.intel.key.hex()}

        def restart_soon() -> None:
            def work() -> None:
                machine.stop()
                time.sleep(3)
                machine.start(keep_disk=True)

            threading.Thread(target=work, daemon=True).start()

        run.restart_machine = restart_soon
        try:
            return run_cases(run)
        finally:
            run.close()


def keeper_with_simulated_intel(argv: list[str]) -> int:
    from market_simulator import SimulatedIntel

    intel = SimulatedIntel()
    intel.key = bytes.fromhex(os.environ["SIMULATED_INTEL_KEY"])
    sys.modules["dcap_qvl"] = intel
    return keeper.main(argv)


def parse(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", nargs="?", help="https://<app-id>-8788s.<gateway>")
    for name in ("deployment", "buyer-key", "keeper-key", "provider-key", "outbox-token", "attestation-json",
                 "compose"):  # fmt: skip
        parser.add_argument(f"--{name}")
    parser.add_argument("--rpc-url")
    parser.add_argument("--rpc-url-file", help="Keeps a secret RPC URL out of the process list.")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cap", type=float, default=5.0, help="Most USDC spent in 24 hours, and locked at once.")
    parser.add_argument("--only", action="append", choices=[c.__name__ for c in CASES])
    parser.add_argument("--simulate", action="store_true")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--nvattest", default=os.environ.get("TIMP_NVATTEST_BIN", "nvattest"))
    parser.add_argument("--gpu-hwmodel", default="GH100 A01 GSP BROM")
    parser.add_argument("--levels", type=lambda s: [int(n) for n in s.split(",")], default=None)
    parser.add_argument("--soak-seconds", type=int, default=None)
    parser.add_argument("--soak-interval", type=float, default=None)
    parser.add_argument("--refund-seconds", type=int, default=None)
    parser.add_argument("--restart-wait", type=int, default=0)
    args = parser.parse_args(argv)
    # The simulator runs on this computer, so its defaults are light.
    for name, real, light in (("levels", [1, 8, 32, 64], [1, 8]), ("soak_seconds", 3600, 20),
                              ("soak_interval", 30.0, 5.0), ("refund_seconds", 600, 45)):  # fmt: skip
        if getattr(args, name) is None:
            setattr(args, name, light if args.simulate else real)
    args.cap_micro = int(args.cap * 1_000_000)
    args.out = args.out.expanduser().resolve()
    if not args.simulate:
        needed = ["deployment", "buyer_key", "keeper_key", "provider_key", "outbox_token", "compose"]
        needed += [] if args.preflight else ["url", "attestation_json"]
        missing = [n for n in needed if not getattr(args, n)]
        if not (args.rpc_url or args.rpc_url_file):
            missing.append("rpc_url")
        if missing:
            parser.error("missing: " + ", ".join(missing))
    return args


def hide_url(args: argparse.Namespace, text: str) -> str:
    rpc = read_secret(args.rpc_url_file) if args.rpc_url_file else args.rpc_url
    url = urlsplit(rpc or "")
    for part in (rpc, url.path, url.query, *url.path.split("/")):
        if part and len(part) >= 16:
            text = text.replace(part, "[secret]")
    return text


def main() -> int:
    if sys.argv[1:2] == ["--keeper-with-simulated-intel"]:
        return keeper_with_simulated_intel(sys.argv[2:])
    args = parse()
    sys.excepthook = lambda kind, exc, _tb: print(f"{kind.__name__}: {hide_url(args, str(exc))}", file=sys.stderr)
    if args.simulate:
        return simulate(args)
    if args.preflight:
        return preflight(args)
    if importlib.util.find_spec("dcap_qvl") is None:
        raise SystemExit("dcap-qvl is missing: uv run --extra dcap python scripts/real_hardware_test.py ...")
    run = Run(args)
    try:
        return run_cases(run)
    finally:
        run.close()


if __name__ == "__main__":
    raise SystemExit(main())
