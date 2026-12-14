"""Private-input Typo driver reusing the approved single-turn loopback profile.

The caller injects purchase(chat), which must return the verified result for
the one canonical request. No chain, wallet or cloud access happens here.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
import os
from pathlib import Path
import secrets
import tempfile
from http.server import HTTPServer

import qwen_typo

_USAGE = {"uncached", "cached", "visible", "reasoning"}
_FINISH = ("stop", "length")


def chat_of(obj):
    """Reduce a validated request to system/user message strings for purchase."""
    return {"messages": [
        {"role": obj["messages"][0]["role"],
         "content": obj["messages"][0]["content"]},
        {"role": obj["messages"][1]["role"],
         "content": obj["messages"][1]["content"][0]["text"]},
    ], "tools": []}


def check_result(result):
    """Require exactly the verified dict that qwen_typo.stream serializes."""
    if (type(result) is not dict
            or set(result) != {"content", "finish_reason", "usage"}
            or type(result["content"]) is not str
            or not result["content"].strip()
            or result["finish_reason"] not in _FINISH):
        raise ValueError("unapproved result shape")
    usage = result["usage"]
    if (type(usage) is not dict or set(usage) != _USAGE or any(
            type(usage[k]) is not int or not 0 <= usage[k] <= 0xFFFFFFFF
            for k in _USAGE)):
        raise ValueError("unapproved result usage")


class Handler(qwen_typo.Handler):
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
            obj = qwen_typo.read_json(self.rfile.read(size))
            qwen_typo.validate(
                obj, state.marker, max_tokens=getattr(state, "max_tokens", qwen_typo.MAX_TOKENS),
            )
            state.accepted = True
            if state.purchase is None:
                self.send_error(403, "preflight only")
                return
            result = state.purchase(chat_of(obj))
            check_result(result)
            if state.marker is not None and result["content"] != state.marker:
                raise ValueError("verified result did not match synthetic marker")
            state.expected = result["content"].encode()
            data = qwen_typo.stream(result)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            state.error = type(exc).__name__
            self.send_error(400, "rejected")


def exercise(executable: Path, purchase: Callable | None, *, marker: str | None = None,
             max_tokens: int | None = None) -> None:
    """Run the real Typo binary through exactly one approved request.

    With purchase=None the validated request is declined, matching the
    qwen_typo preflight. Otherwise purchase(chat) supplies the verified
    result and Typo's printed output must equal its content exactly. An
    optional canonical synthetic marker is supplied to Typo over stdin.
    """
    cap, _explicit = qwen_typo._token_cap(max_tokens)
    if marker is not None:
        qwen_typo.marker_prompt(marker)
    os.umask(0o077)
    with (tempfile.TemporaryDirectory() as d,
          HTTPServer(("127.0.0.1", 0), Handler) as server):
        server.timeout = 15
        server.purchase = purchase
        server.marker = marker
        server.max_tokens = cap
        server.token = secrets.token_hex(32)
        server.error, server.accepted, server.expected = None, False, None
        endpoint = "http://127.0.0.1:%d/v1" % server.server_port
        with qwen_typo.launch(Path(executable).resolve(strict=True), Path(d), endpoint,
                              server.token, prompt_on_stdin=marker is not None,
                              max_tokens=cap) as child:
            try:
                if marker is not None:
                    if child.stdin is None:
                        raise RuntimeError("Typo input channel unavailable")
                    child.stdin.write(qwen_typo.marker_prompt(marker).encode("utf-8"))
                    child.stdin.close()
                    child.stdin = None
                server.handle_request()
                out, err = child.communicate(timeout=15)
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)
        if not server.accepted or server.error:
            raise RuntimeError("request rejected",
                               server.error, child.returncode, len(err))
        if purchase is None:
            return
        if (child.returncode
                or out not in (server.expected, server.expected + b"\n")):
            raise ValueError("Typo output did not match the verified result")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("typo", type=Path)
    parser.add_argument("--preflight", action="store_true", required=True)
    args = parser.parse_args()
    exercise(args.typo, None)
    print("Typo request approved, private preflight stopped before purchase")


if __name__ == "__main__":
    main()
