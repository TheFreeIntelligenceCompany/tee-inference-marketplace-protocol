"""M12 verifies dispatch, separate approvals and primary-only accounting."""
from types import SimpleNamespace as NS
from unittest.mock import patch
import sys

import pytest

from private_attestation import bound_settings
from private_engine import PrivateEngine, profile
from private_worker import validate_hello
from test_private_engine import FakeLLMEngine, fake_modules, request_output

CHAT = {"messages": [{"role": "user", "content": "Reply with the first five prime numbers."}], "tools": []}


def test_batch_policy_is_explicit_and_requires_strict_width():
    hello = dict(challenge="ab"*32, runtime="sha256:"+"cd"*32, transport="padded-v1", max_tokens=32)
    validate_hello(dict(hello, batch_size=2))
    assert profile(32) == profile(32, batch_size=1)
    paired = profile(32, batch_size=2)
    assert paired["runtime"]["max_num_seqs"] == 2
    assert paired["runtime"]["batch_policy"]["billing"] == "primary-only"
    assert bound_settings(paired, b"tls", "01"*32)["profile"] == paired
    paired["runtime"]["batch_policy"]["billing"] = "both"
    with pytest.raises(ValueError):
        bound_settings(paired, b"tls", "01"*32)
    for bad in (0, False, True, "2", 2.0, 3, None):
        with pytest.raises(ValueError):
            profile(32, batch_size=bad)
        with pytest.raises(ValueError):
            validate_hello(dict(hello, batch_size=bad))


class Engine(FakeLLMEngine):
    def __init__(self):
        super().__init__()
        self.model_executor = NS(execute_model=lambda **kw: None)
        self.pending = []
        self.actions = []
        self.phase = 0
        self.fault = None

    def add_request(self, request_id, prompt, params):
        super().add_request(request_id, prompt, params)
        self.pending.append((request_id, list(prompt["prompt_token_ids"])))

    def step(self):
        ids = [item[0] for item in self.pending]
        assert len(ids) == 2 and len(set(ids)) == 2 and self.pending[0][1] == self.pending[1][1]
        if self.fault == "split":
            ids = ids[:1]
        if self.fault == "foreign":
            ids[-1] = "another"
        metadata = [NS(request_id=k, seq_data={i: object()}, is_prompt=self.phase == 0)
                    for i, k in enumerate(ids)]
        if self.fault != "missing":
            self.model_executor.execute_model(execute_model_req=NS(seq_group_metadata_list=metadata))
        self.actions.append(len(metadata))
        done = self.phase == 1
        self.phase ^= 1
        outputs = [request_output(k, "suppressed" if i else "answer", [i], finished=done,
                                  reason="stop" if done else None)[0]
                   for i, k in enumerate(ids)]
        if done:
            self.pending.clear()
            self.active = False
        return outputs[::-1]


@pytest.fixture
def paired(tmp_path):
    for name in ("config.json", "tokenizer_config.json", "generation_config.json"):
        (tmp_path / name).write_text("{}")
    modules = fake_modules()
    modules["vllm"].LLM = lambda **kw: NS(llm_engine=Engine())
    with patch.dict(sys.modules, modules):
        yield PrivateEngine(str(tmp_path), batch_size=2)


def test_two_dispatches_and_only_primary_billed(paired):
    output = []
    result = paired.generate_chat(CHAT, 32, output.append, lambda: False)
    assert result["content"] == "".join(output) == "answeranswer"
    assert result["usage"] == dict(uncached=3, visible=2, cached=0, reasoning=0)
    assert paired._engine.actions == [2, 2, 2, 2]


@pytest.mark.parametrize("fault", ["split", "foreign", "missing"])
def test_no_success_if_dispatch_cannot_be_verified(paired, fault):
    paired._engine.fault = fault
    with pytest.raises(RuntimeError, match="batch"):
        paired.generate_chat(CHAT, 32, lambda _: None, lambda: False)
    assert paired.last_finish_reason is None
    assert len(set(Engine.aborted)) == 2


def test_oversize_paired_order_is_rejected_before_signing():
    from test_private_receipt import _setup
    settings = bound_settings(profile(32, batch_size=2), b"tls", "01"*32)
    chat = {"messages": [{"role": "user", "content": "a"*2050}], "tools": []}
    with pytest.raises(ValueError, match="paired prompt bound"):
        _setup(chat, settings)


def test_pair_cancellation_aborts_both_sequences(paired):
    calls = iter([False, False, True])
    with pytest.raises(InterruptedError):
        paired.generate_chat(CHAT, 32, lambda _: None, lambda: next(calls))
    assert len(set(Engine.aborted)) == 2
    assert paired.last_finish_reason is None
