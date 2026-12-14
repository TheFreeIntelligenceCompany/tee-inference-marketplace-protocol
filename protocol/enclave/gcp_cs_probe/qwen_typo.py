"""Single-turn, loopback-only Typo client for the measured Qwen experiment."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

from qwen_link import encode
from qwen_engine import MODEL_ID, MAX_TOKENS, TYPO_PREAMBLE, TYPO_SETTINGS
from qwen_buyer import PROMPT, credentials, run, recover
from qwen_chain import Chain
from qwen_keeper import KEEPER
from qwen_receipt import SELLER
from timp.wire import envelope_to_dict

BUYER = "0x23eF2E3C5887DB52a2549Ec9A30CeECc7b0859ef"


_SYNTHETIC_MARKER = re.compile(r"[0-9a-f]{32}\Z")
_MARKER_PROMPT_PREFIX = "Repeat only this code, without extra words. "


def marker_prompt(marker):
    if type(marker) is not str or not _SYNTHETIC_MARKER.fullmatch(marker):
        raise ValueError("invalid synthetic marker")
    return _MARKER_PROMPT_PREFIX + marker


def _token_cap(max_tokens=None):
    explicit = max_tokens is not None
    cap = MAX_TOKENS if max_tokens is None else max_tokens
    if type(cap) is not int or cap not in (32, 128):
        raise ValueError("unapproved Typo token cap")
    return cap, explicit


def approved_request(marker=None, *, max_tokens=None):
    cap, explicit = _token_cap(max_tokens)
    if marker is not None and not explicit and MAX_TOKENS != 32:
        raise ValueError("synthetic marker requires the approved 32-token profile by default")
    user_text = PROMPT if marker is None else marker_prompt(marker)
    return dict(model=MODEL_ID, stream=True, stream_options={"include_usage": True},
                max_tokens=cap, messages=[
                    dict(role="system", content=TYPO_SETTINGS["tokenizer"]["system_message"]),
                    dict(role="user", content=[dict(type="text", text=user_text)])])


def read_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        if len(pairs) != len(obj):
            raise ValueError("duplicate key")
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def validate(obj, marker=None, *, max_tokens=None):
    if encode(obj) != encode(approved_request(marker, max_tokens=max_tokens)):
        raise ValueError("unapproved Typo profile")


def check_relay(record, charge, sender):
    if (sender != KEEPER or type(record["amount"]) is not int
            or record["amount"] != charge or record["block"] <= 0):
        raise ValueError("unapproved claim sender or amount")


def relay(chain, envelope, meter, charge):
    here = Path(__file__).resolve().parent
    cmd = [sys.executable, "-B", str(here / "qwen_keeper.py"),
           "--channel", envelope.channel.hex(), "--job", envelope.receipt.job.hex(),
           "--meter", meter, "--buyer", BUYER]
    proc = subprocess.run(cmd, input=encode(envelope_to_dict(envelope)),
                          env={"PYTHONPATH": str(here.parents[1]), "PATH": "/usr/bin:/bin"},
                          capture_output=True, check=True, timeout=160)
    record = read_json(proc.stdout)
    if set(record) != {"tx", "amount", "block"}:
        raise ValueError("invalid keeper response")
    tx = chain.w3.eth.get_transaction(record["tx"])
    check_relay(record, charge, tx["from"])
    return record


def stream(result):
    # Buffer until a canonical claim and a signed, decrypted result agree.
    common = dict(id="chatcmpl-" + secrets.token_hex(8), model=MODEL_ID,
                  created=int(time.time()), object="chat.completion.chunk")
    usage = result["usage"]
    i, o = usage["uncached"], usage["visible"]
    frames = [
        dict(choices=[dict(index=0, delta=dict(role="assistant", content=result["content"]),
                           finish_reason=None)]),
        dict(choices=[dict(index=0, delta={}, finish_reason=result["finish_reason"])]),
        dict(choices=[], usage=dict(prompt_tokens=i, completion_tokens=o, total_tokens=i+o)),
    ]
    return b"".join(b"data: " + encode({**common, **f}) + b"\n\n" for f in frames) + b"data: [DONE]\n\n"


def order(runtime, prompt=None):
    key, reader = credentials()
    chain = Chain(key, SELLER)
    if chain.buyer != BUYER or KEEPER in (BUYER, SELLER):
        raise ValueError("unapproved role")
    if prompt is None:
        return recover(runtime, chain, reader, settings=TYPO_SETTINGS)
    if chain.w3.eth.get_balance(KEEPER) < 200_000_000_000_000:
        raise ValueError("keeper must have its own test gas")
    return run(runtime, True, chain, key, reader, settings=TYPO_SETTINGS, relay=relay, prompt=prompt)


def launch(executable, home, endpoint, token, *, prompt_on_stdin=False, max_tokens=None):
    cap, _explicit = _token_cap(max_tokens)
    # Typo reserves 4096 tokens before computing max_tokens. Zero means
    # unspecified locally. The worker enforces 4096 and we allow only one turn.
    model = dict(id=MODEL_ID, name=MODEL_ID, api="openai-completions",
                 reasoning=False, input=["text"], contextWindow=0, maxTokens=cap,
                 compat=dict(supportsStore=False, supportsDeveloperRole=False,
                             supportsUsageInStreaming=True, maxTokensField="max_tokens"))
    config = dict(providers=dict(timp=dict(baseUrl=endpoint, api="openai-completions",
                                            models=[model])))
    (home / "models.json").write_bytes(encode(config))
    env = dict(HOME=str(home), TYPO_AGENT_DIR=str(home), PATH="/usr/bin:/bin:/opt/homebrew/bin",
               TIMP_PROXY_URL=endpoint, TIMP_API_KEY=token, NO_PROXY="127.0.0.1")
    cmd = [str(executable), "-p", "--provider", "timp", "--model", "timp/"+MODEL_ID,
                             "--thinking", "off", "--no-session", "--no-tools", "--offline",
                             "--no-context-files", "--no-extensions", "--no-skills",
                             "--no-prompt-templates", "--system-prompt", TYPO_PREAMBLE]
    if not prompt_on_stdin:
        cmd.append(PROMPT)
    return subprocess.Popen(cmd, cwd="/", env=env,
                            stdin=subprocess.PIPE if prompt_on_stdin else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        state = self.server
        self.connection.settimeout(10)
        try:
            if self.path != "/v1/chat/completions" or not secrets.compare_digest(
                    self.headers.get("Authorization", ""), "Bearer " + state.token):
                raise ValueError("unapproved endpoint")
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 16384 or self.headers.get("Transfer-Encoding"):
                raise ValueError("length")
            obj = read_json(self.rfile.read(size))
            validate(obj)
            state.accepted = True
            if state.preflight:
                self.send_error(403, "preflight only")
                return
            result = order(state.runtime, obj["messages"][1]["content"][0]["text"])
            state.expected = result["content"].encode()
            data = stream(result)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            state.error = type(exc).__name__
            self.send_error(400, "rejected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("typo", type=Path, nargs="?")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--preflight", action="store_true")
    modes.add_argument("--pay", metavar="DIGEST")
    modes.add_argument("--recover", metavar="DIGEST")
    args = parser.parse_args()
    os.umask(0o077)
    if args.recover:
        order(args.recover)
        return
    if not args.typo:
        parser.error("Typo executable required")
    with tempfile.TemporaryDirectory() as d, HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 15
        server.preflight = args.preflight
        server.runtime = args.pay
        server.token = secrets.token_hex(32)
        server.error, server.accepted = None, False
        endpoint = "http://127.0.0.1:%d/v1" % server.server_port
        with launch(args.typo.resolve(strict=True), Path(d), endpoint, server.token) as child:
            try:
                server.handle_request()
                out, err = child.communicate(timeout=15)
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)
        if not server.accepted or server.error:
            print("order rejected", server.error, child.returncode, len(err))
            raise SystemExit(1)
        if args.preflight:
            print("Typo request approved, preflight stopped before funding")
        elif child.returncode or out not in (server.expected, server.expected + b"\n"):
            raise ValueError("Typo output did not match the recovered delivery")
        else:
            print("Typo displayed verified completion", hashlib.sha256(server.expected).hexdigest())


if __name__ == "__main__":
    main()
