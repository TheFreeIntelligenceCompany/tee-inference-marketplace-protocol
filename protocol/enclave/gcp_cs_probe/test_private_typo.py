"""Strict private-input Typo harness checks. The live tests use the Typo binary."""
import copy
import http.client
from http.server import HTTPServer
from pathlib import Path
import secrets
import threading

import pytest

from qwen_buyer import PROMPT
from qwen_engine import TYPO_SETTINGS
from qwen_link import encode
from qwen_typo import approved_request, read_json
from private_typo import Handler, chat_of, check_result, exercise

VALID = dict(content="42", finish_reason="stop",
             usage=dict(uncached=50, cached=0, visible=3, reasoning=0))
EXPECTED_CHAT = {"messages": [
    {"role": "system", "content": TYPO_SETTINGS["tokenizer"]["system_message"]},
    {"role": "user", "content": PROMPT}], "tools": []}

TYPO = Path("~/develop/typo-timp-10b9cd/target/debug/typo").expanduser()
REAL = pytest.mark.skipif(not TYPO.is_file(),
                          reason="the TIMP Typo binary only exists on the Studio")


def one_request(body, *, purchase=None, path="/v1/chat/completions",
                auth=None, headers=None, marker=None):
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.timeout = 15
    server.token = secrets.token_hex(32)
    server.purchase = purchase
    server.marker = marker
    server.error, server.accepted, server.expected = None, False, None
    worker = threading.Thread(target=server.handle_request, daemon=True)
    worker.start()
    try:
        heads = {"Authorization": "Bearer " + (server.token if auth is None else auth)}
        if headers:
            heads.update(headers)
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=15)
        conn.request("POST", path, encode(body), heads)
        reply = conn.getresponse()
        status, data = reply.status, reply.read()
        conn.close()
    finally:
        worker.join(20)
        server.server_close()
    return server, status, data


def events(raw):
    frames = raw.split(b"\n\n")
    assert frames[-2] == b"data: [DONE]"
    return [read_json(frame[6:]) for frame in frames[:-2]]


def test_chat_keeps_only_the_two_validated_message_strings():
    assert chat_of(approved_request()) == EXPECTED_CHAT


def test_verified_result_shape_is_strict():
    check_result(copy.deepcopy(VALID))
    bad_usage = [
        dict(uncached=1, cached=0, visible=1),      # missing key
        dict(VALID["usage"], extra=0),               # extra key
        dict(VALID["usage"], uncached="50"),         # non-int
        dict(VALID["usage"], visible=-1),            # negative
        dict(VALID["usage"], cached=True),           # bool is not int
        dict(VALID["usage"], reasoning=2 ** 32),     # outside uint32
    ]
    bad = [
        None, "42", [],                              # not a dict
        dict(VALID, extra=1),                        # extra top key
        dict(content="42", finish_reason="stop"),    # missing usage
        dict(VALID, status="complete", model="x"),   # unapproved extra fields
        dict(VALID, content=b"42"),                  # non-str content
        dict(VALID, content="   "),                  # blank content
        dict(VALID, finish_reason=None),
        dict(VALID, finish_reason="bogus"),          # not stop/length
        dict(VALID, usage=None),
    ] + [dict(VALID, usage=u) for u in bad_usage]
    for result in bad:
        with pytest.raises(ValueError):
            check_result(result)


def test_purchase_receives_only_the_validated_chat_and_streams_the_result():
    calls = []

    def purchase(chat):
        calls.append(chat)
        return copy.deepcopy(VALID)

    server, status, raw = one_request(approved_request(), purchase=purchase)
    assert status == 200 and server.accepted and server.error is None
    assert calls == [EXPECTED_CHAT]
    assert server.expected == b"42"
    frames = events(raw)
    assert frames[0]["choices"][0]["delta"]["content"] == "42"
    assert frames[1]["choices"][0]["finish_reason"] == "stop"
    assert frames[2]["usage"] == {"prompt_tokens": 50,
                                "completion_tokens": 3, "total_tokens": 53}


def test_wrong_message_is_rejected_before_purchase():
    def spy(chat):
        raise AssertionError("purchase must not run on an unapproved request")

    for mutate in (
            lambda b: b["messages"][0].update(content="other"),
            lambda b: b["messages"][1]["content"][0].update(text="other"),
            lambda b: b["messages"].append(dict(role="user", content="other"))):
        body = copy.deepcopy(approved_request())
        mutate(body)
        server, status, _ = one_request(body, purchase=spy)
        assert status == 400 and server.error == "ValueError" and not server.accepted


def test_wrong_token_or_path_is_rejected():
    def spy(chat):
        raise AssertionError("purchase must not run on an unapproved request")

    server, status, _ = one_request(approved_request(), purchase=spy,
                                    auth="0" * 64)
    assert status == 400 and not server.accepted
    server, status, _ = one_request(approved_request(), purchase=spy,
                                    path="/v1/other")
    assert status == 400 and not server.accepted


def test_failed_callback_rejects_once_and_is_not_retried():
    calls = []

    def purchase(chat):
        calls.append(chat)
        raise RuntimeError("synthetic failure")

    server, status, _ = one_request(approved_request(), purchase=purchase)
    assert status == 400 and server.error == "RuntimeError"
    assert server.accepted and len(calls) == 1


def test_malformed_purchase_result_is_rejected():
    server, status, _ = one_request(
        approved_request(), purchase=lambda chat: dict(content="42"))
    assert status == 400 and server.error == "ValueError" and server.accepted


def test_no_purchase_is_the_preflight_rejection():
    server, status, _ = one_request(approved_request(), purchase=None)
    assert status == 403 and server.accepted and server.error is None


def test_missing_executable_is_rejected():
    with pytest.raises(FileNotFoundError):
        exercise(Path("/nonexistent-typo-binary"), lambda chat: VALID)


@REAL
def test_real_typo_preflight_rejects_without_purchase():
    assert exercise(TYPO, None) is None


@REAL
def test_real_typo_prints_the_verified_result():
    calls = []

    def purchase(chat):
        calls.append(chat)
        return copy.deepcopy(VALID)

    assert exercise(TYPO, purchase) is None
    assert calls == [EXPECTED_CHAT]
