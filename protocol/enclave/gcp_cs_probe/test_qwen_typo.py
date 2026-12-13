"""Reject incompatible requests before payment. The live test uses the Typo binary."""
import copy
import pytest
from qwen_typo import approved_request, validate, read_json

def test_only_the_pinned_turn_is_accepted():
    approved = approved_request()
    validate(approved)
    for key, invalid in [("model", "other"), ("stream", False), ("max_tokens", 4096),
                         ("tools", []), ("temperature", 1), ("max_tokens", 32.0),
                         ("stream_options", {"include_usage": False})]:
        with pytest.raises(ValueError):
            validate(dict(approved, **{key: invalid}))
    for role in range(len(approved["messages"])):
        other = copy.deepcopy(approved)
        other["messages"][role]["content"] = "other"
        with pytest.raises(ValueError):
            validate(other)
    with pytest.raises(ValueError):
        read_json(b'{"max_tokens":31,"max_tokens":32}')


def test_buyer_requires_the_exact_keeper_and_amount():
    from qwen_typo import check_relay, KEEPER
    ref = {"amount": 53, "tx": "0x" + "e"*64, "block": 12}
    check_relay(ref, 53, KEEPER)
    for amount, sender in [(1, KEEPER), (53, "0x" + "0"*40), (53, None)]:
        with pytest.raises(ValueError):
            check_relay(ref, amount, sender)


def test_sse_preserves_signed_result_and_usage():
    from qwen_typo import stream
    result = dict(content="text", finish_reason="stop",
                  usage=dict(uncached=3, cached=0, visible=2, reasoning=0))
    frames = stream(result).split(b"\n\n")
    events = [read_json(x[6:]) for x in frames[:-2]]
    assert frames[-2] == b"data: [DONE]"
    assert events[0]["choices"][0]["delta"]["content"] == "text"
    assert events[1]["choices"][0]["finish_reason"] == "stop"
    assert events[2]["usage"] == {"prompt_tokens":3, "completion_tokens":2, "total_tokens":5}
