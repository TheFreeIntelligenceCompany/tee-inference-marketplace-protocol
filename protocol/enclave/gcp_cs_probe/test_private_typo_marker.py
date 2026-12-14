"""Synthetic Typo marker controls; no wallet, RPC or model is used."""

from pathlib import Path
import secrets
import subprocess

import pytest

from private_typo import exercise
import qwen_typo
from qwen_typo import approved_request, validate
from test_private_typo import one_request

_MARKER_PROMPT_PREFIX = "Repeat only this code, without extra words. "


def _result(content):
    return dict(content=content, finish_reason="stop",
                usage=dict(uncached=50, cached=0, visible=3, reasoning=0))


def test_marker_request_changes_only_the_user_text_and_keeps_32_token_cap():
    marker = secrets.token_hex(16)
    ordinary = approved_request()
    marked = approved_request(marker)
    assert marked["max_tokens"] == ordinary["max_tokens"] == 32
    ordinary["messages"][1]["content"][0]["text"] = _MARKER_PROMPT_PREFIX + marker
    assert bool(marked == ordinary)
    validate(marked, marker=marker)
    with pytest.raises(ValueError):
        validate(marked)


def test_marker_mode_rejects_a_changed_token_cap(monkeypatch):
    monkeypatch.setattr(qwen_typo, "MAX_TOKENS", 128)
    with pytest.raises(ValueError, match="32-token profile"):
        approved_request(secrets.token_hex(16))


@pytest.mark.parametrize("bad_marker", [
    "", "A" * 32, "a" * 31, "a" * 33, "../" + "a" * 29, 7,
], ids=["empty", "upper", "short", "long", "pathlike", "integer"])
def test_exercise_rejects_noncanonical_marker_before_launch(bad_marker):
    with pytest.raises(ValueError, match="synthetic marker"):
        exercise("/missing-typo", lambda _chat: pytest.fail("purchase ran"), marker=bad_marker)


def test_handler_requires_exact_marker_before_streaming_verified_result():
    marker = secrets.token_hex(16)
    calls = []

    def purchase(chat):
        calls.append(chat)
        return _result(marker)

    server, status, body = one_request(
        approved_request(marker), purchase=purchase, marker=marker,
    )
    assert status == 200 and server.error is None
    assert bool(calls and calls[0]["messages"][1]["content"] == _MARKER_PROMPT_PREFIX + marker)
    assert bool(server.expected == marker.encode())

    other_marker = secrets.token_hex(16)
    calls.clear()
    server, status, body = one_request(
        approved_request(other_marker), purchase=purchase, marker=marker,
    )
    assert status == 400 and not server.accepted and not calls
    assert other_marker.encode() not in body

    wrong = _result("not the requested marker")
    server, status, body = one_request(
        approved_request(marker), purchase=lambda _chat: wrong, marker=marker,
    )
    assert status == 400 and server.error == "ValueError"
    assert server.expected is None
    assert marker.encode() not in body


def test_marker_stdin_launch_omits_positional_prompt_and_persisted_prompt(tmp_path, monkeypatch):
    captured = {}

    class FakeProcess:
        pass

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(qwen_typo.subprocess, "Popen", fake_popen)
    qwen_typo.launch(Path("/synthetic/typo"), tmp_path, "http://127.0.0.1:1/v1",
                     "fixed-token", prompt_on_stdin=True)
    assert captured["kwargs"]["stdin"] == subprocess.PIPE
    assert qwen_typo.PROMPT not in captured["argv"]
    assert captured["kwargs"]["env"]["TIMP_API_KEY"] == "fixed-token"
    assert qwen_typo.PROMPT not in (tmp_path / "models.json").read_text()


@pytest.mark.skipif(not Path("~/develop/typo-timp-10b9cd/target/debug/typo").expanduser().is_file(),
                    reason="the TIMP Typo binary only exists on the Studio")
def test_real_typo_accepts_the_marker_through_stdin_only():
    marker = secrets.token_hex(16)
    calls = []

    def purchase(chat):
        calls.append(chat)
        return _result(marker)

    binary = Path("~/develop/typo-timp-10b9cd/target/debug/typo").expanduser()
    assert exercise(binary, purchase, marker=marker) is None
    assert bool(calls and calls[0]["messages"][1]["content"] == _MARKER_PROMPT_PREFIX + marker)
