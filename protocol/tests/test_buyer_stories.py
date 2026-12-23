"""What a buyer does with `timp`: the proxy, limits, refunds and records. See spec/STORIES.md, Consumer."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from timp.cli import AutoPilotProxyServer  # noqa: E402

TOKEN = "timp-local"
PAGE = "https://chat.example"


@contextmanager
def proxy_for(client: Any, **options: Any) -> Iterator[AutoPilotProxyServer]:
    server = AutoPilotProxyServer(("127.0.0.1", 0), client, api_key=TOKEN, **options)
    server.start_background()
    try:
        yield server
    finally:
        server.stop()


def call(
    server: AutoPilotProxyServer, method: str, path: str, body: Any = None, **headers: str
) -> tuple[int, dict[str, str], bytes]:
    """Send one request. Header names are written with `_` for `-`."""
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=120)
    sent = {"Authorization": f"Bearer {TOKEN}"} | {k.replace("_", "-"): v for k, v in headers.items()}
    try:
        conn.request(method, path, None if body is None else json.dumps(body), sent)
        response = conn.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


# --- Web pages cannot spend the wallet ----------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Origin": PAGE + ".evil.example"},
        {"Origin": PAGE + ":444"},
        {"Origin": "http://chat.example"},
        {"Host": "evil.example"},
        {"Host": "evil.example:8787"},
        {"Host": "localhost.evil.example"},
        {"Host": "127.0.0.1@evil.example"},
        {"Origin": PAGE, "Host": "evil.example"},
    ],
)
def test_foreign_web_pages_are_refused_on_every_route(headers: dict[str, str]) -> None:
    calls: list[str] = []
    client = SimpleNamespace(
        list_models=lambda: calls.append("models") or [],
        status=lambda: calls.append("status"),
        proof_snapshot=lambda: calls.append("proof") or {},
        chat=lambda **_: calls.append("chat"),
        chat_stream=lambda **_: calls.append("stream"),
    )
    body = {"model": "m", "input": "x", "messages": [{"role": "user", "content": "x"}]}
    with proxy_for(client, allow_origins=[PAGE]) as server:
        for method, path, sent in (
            ("GET", "/", None),
            ("GET", "/healthz", None),
            ("GET", "/v1/models", None),
            ("GET", "/timp/proof", None),
            ("GET", "/nothing", None),
            ("POST", "/v1/chat/completions", body),
            ("POST", "/v1/responses", body),
            ("OPTIONS", "/v1/chat/completions", None),
            ("PUT", "/v1/models", None),
        ):
            status, answer, _ = call(server, method, path, sent, **headers)
            assert status == 403, (method, path)
            if headers.get("Origin") != PAGE:
                assert not any(name.startswith("access-control") for name in answer)
    assert calls == []


def test_programs_and_allowed_pages_can_use_the_proxy() -> None:
    client = SimpleNamespace(list_models=lambda: [{"id": "m"}])
    with proxy_for(client, allow_origins=[PAGE + "/", "http://localhost:3000"]) as server:
        port = server.server_address[1]
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", "localhost"):
            status, answer, body = call(server, "GET", "/v1/models", Host=host)
            assert status == 200 and json.loads(body)["data"][0]["id"] == "m"
            assert not any(name.startswith("access-control") for name in answer)
        for origin in (PAGE, "http://localhost:3000"):
            for method, path, expected in (("OPTIONS", "/v1/chat/completions", 204), ("GET", "/v1/models", 200)):
                status, answer, _ = call(server, method, path, Origin=origin)
                assert status == expected and answer["access-control-allow-origin"] == origin
                assert answer["vary"] == "Origin"
                assert "Idempotency-Key" in answer["access-control-allow-headers"]


@pytest.mark.parametrize("origin", ["*", "null", "https://*.example", "https://chat.example/page", "chat.example"])
def test_only_exact_origins_can_be_allowed(origin: str) -> None:
    with pytest.raises(ValueError, match="exact origin"):
        AutoPilotProxyServer(("127.0.0.1", 0), SimpleNamespace(), api_key=TOKEN, allow_origins=[origin])


def test_setup_scripts_allow_only_the_page_that_they_come_from() -> None:
    for name in ("demo/setup.sh", "skills/timp/scripts/setup.sh"):
        script = (PROTOCOL.parent / name).read_text("utf-8")
        assert "curl -fsSL https://thefreeintelligencecompany.github.io/" in script
        assert 'TIMP_PROXY_ALLOW_ORIGIN-https://thefreeintelligencecompany.github.io}"' in script
