"""Mocked contract tests for private incremental Qwen engine behavior."""

from __future__ import annotations

import sys
import subprocess
from importlib.util import find_spec
import signal
import unittest
from enum import Enum
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from private_engine import PrivateEngine, _VisibleStreamer, _parse_output, profile, validate_chat


class OutputKind(Enum):
    DELTA = 1


class FakeSamplingParams:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self.output_kind = SimpleNamespace(name="DELTA")
        self._real_n = None
        self._all_stop_token_ids = {151643, 151645}
        self._bad_words_token_ids = None
        self.output_text_buffer_length = 0


class FakeScheduler:
    def __init__(self, cache_config):
        self.admitted = []
        self.cache_config = cache_config
        self.block_manager = SimpleNamespace(
            enable_caching=getattr(cache_config, "enable_prefix_caching", None))

    def add_seq_group(self, group):
        self.admitted.append(group)


class FakeSequence:
    eos_token_id = 151645


class FakeGroup:
    def __init__(self, params):
        self.sampling_params = params
        self.seqs = [FakeSequence()]


class FakeTokenizer:
    chat_template = "pinned Qwen template"

    def __init__(self):
        self.last_messages = None
        self.last_tools = None

    def apply_chat_template(self, messages, *, tools, tokenize, add_generation_prompt):
        self.last_messages = messages
        self.last_tools = tools
        assert tokenize is True and add_generation_prompt is True
        return [100, 101, 102]


class FakeLLMEngine:
    outputs = []
    add_error = None
    aborted = []
    cache_overrides = {}
    block_manager_cache_override = None

    def __init__(self):
        values = {
            "enable_prefix_caching": False,
            "cpu_offload_gb": 0.0,
            "swap_space": 0.0,
            "swap_space_bytes": 0,
        }
        values.update(type(self).cache_overrides)
        if "missing_cache_field" in values:
            values.pop(values.pop("missing_cache_field"), None)
        self.cache_config = SimpleNamespace(**values)
        self.scheduler = [FakeScheduler(self.cache_config)]
        if type(self).block_manager_cache_override is not None:
            self.scheduler[0].block_manager.enable_caching = type(self).block_manager_cache_override
        self.steps = list(type(self).outputs)
        self.add_count = 0
        self.model_executor = SimpleNamespace(execute_model=lambda **kw: None)
        self.active = False
        type(self).aborted = []

    def add_request(self, request_id, prompt, params):
        self.add_count += 1
        self.request_id = request_id
        self.prefill = True
        self.active = True
        self.prompt = prompt
        self.params = params
        if type(self).add_error and self.add_count > 1:
            self.params.max_tokens = 31
        self.scheduler[0].add_seq_group(FakeGroup(params))

    def has_unfinished_requests(self):
        return self.active

    def step(self):
        group = SimpleNamespace(request_id=self.request_id, seq_data={0: object()}, is_prompt=self.prefill)
        self.model_executor.execute_model(execute_model_req=SimpleNamespace(seq_group_metadata_list=[group]))
        self.prefill = False
        outputs = self.steps.pop(0)
        for output in outputs:
            output.request_id = self.request_id
            if output.finished:
                self.active = False
        return outputs

    def abort_request(self, request_id):
        type(self).aborted.append(request_id)
        self.active = False
        self.steps.clear()


class FakeLLM:
    constructor_args = None

    def __init__(self, **kwargs):
        type(self).constructor_args = kwargs
        self.llm_engine = FakeLLMEngine()


class FakeAutoTokenizer:
    instance = None

    @classmethod
    def from_pretrained(cls, *args, **kwargs):
        cls.instance = FakeTokenizer()
        return cls.instance


def fake_modules(*, outputs=(), add_error=False, cuda=True, count=1):
    FakeLLMEngine.outputs = list(outputs)
    FakeLLMEngine.add_error = add_error
    FakeLLMEngine.cache_overrides = {}
    FakeLLMEngine.block_manager_cache_override = None
    torch = ModuleType("torch")
    torch.cuda = SimpleNamespace(is_available=lambda: cuda, device_count=lambda: count)
    torch.distributed = SimpleNamespace(
        is_initialized=lambda: False, HashStore=object,
        init_process_group=lambda **kw: None, destroy_process_group=lambda group: None,
        get_backend=lambda group: "gloo", get_world_size=lambda: 1, get_rank=lambda: 0)
    def group():
        return SimpleNamespace(world_size=1, rank=0, cpu_group=object())
    distributed = ModuleType("vllm.distributed")
    distributed.parallel_state = SimpleNamespace(
        get_world_group=group, get_tp_group=group, get_pp_group=group, get_dp_group=group)
    transformers = ModuleType("transformers")
    transformers.AutoTokenizer = FakeAutoTokenizer
    vllm = ModuleType("vllm")
    vllm.__version__ = "0.8.5"
    vllm.LLM = FakeLLM
    vllm.SamplingParams = FakeSamplingParams
    sampling_params = ModuleType("vllm.sampling_params")
    sampling_params.RequestOutputKind = SimpleNamespace(DELTA=OutputKind.DELTA)
    progress = SimpleNamespace(tqdm=SimpleNamespace(set_lock=lambda lock: None))
    return {"tqdm": progress, "torch": torch, "vllm.distributed": distributed, "transformers": transformers, "vllm": vllm,
            "vllm.sampling_params": sampling_params}


def request_output(request_id, text, token_ids, *, finished=False, reason=None):
    completion = SimpleNamespace(
        index=0,
        text=text,
        token_ids=token_ids,
        finish_reason=reason,
    )
    return [SimpleNamespace(request_id=request_id, outputs=[completion], finished=finished)]


class PrivateEngineContractTests(unittest.TestCase):
    def test_live_cache_configuration_is_confirmed_and_fail_closed(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        model_dir = Path(directory.name)
        for name in ("config.json", "tokenizer_config.json", "generation_config.json"):
            (model_dir / name).write_text("{}", encoding="utf-8")
        warmup = request_output("warmup", "OK", [1], finished=True, reason="stop")

        # The supported zero values construct a valid engine. Missing, changed,
        # or uninspectable values must fail before warmup can run.
        modules = fake_modules(outputs=[warmup])
        with patch.dict(sys.modules, modules):
            PrivateEngine(str(model_dir))

        for overrides in (
            {"missing_cache_field": "enable_prefix_caching"},
            {"enable_prefix_caching": True},
            {"enable_prefix_caching": None},
            {"cpu_offload_gb": 1.0},
            {"cpu_offload_gb": "0"},
            {"swap_space": 1.0},
            {"swap_space_bytes": 1},
            {"missing_cache_field": "swap_space_bytes"},
        ):
            with self.subTest(overrides=overrides):
                modules = fake_modules(outputs=[warmup])
                FakeLLMEngine.cache_overrides = overrides
                with patch.dict(sys.modules, modules), self.assertRaises(RuntimeError):
                    PrivateEngine(str(model_dir))
        modules = fake_modules(outputs=[warmup])
        FakeLLMEngine.block_manager_cache_override = True
        with patch.dict(sys.modules, modules), self.assertRaises(RuntimeError):
            PrivateEngine(str(model_dir))

    @unittest.skipUnless(sys.platform == "linux" and find_spec("tqdm") is not None,
                         "requires Linux and the model loader's tqdm dependency")
    def test_disabled_loader_progress_does_not_create_shared_mapping(self):
        # Start fresh so another test cannot have set the process-wide lock.
        subprocess.run([sys.executable, "-B", "-c", """
import private_engine
from private_isolation import _audit_shared_file_mappings
private_engine._offline_environment()
_audit_shared_file_mappings()
from tqdm.auto import tqdm
assert list(tqdm([1], disable=True)) == [1]
_audit_shared_file_mappings()
"""], cwd=Path(__file__).parent, check=True)

    def test_split_private_markers_are_bounded_and_never_streamed(self):
        deltas = []
        streamer = _VisibleStreamer(deltas.append)
        previous_handler = signal.getsignal(signal.SIGALRM)

        def timeout(_signum, _frame):
            raise TimeoutError("streamer blocked on a partial markup token")

        signal.signal(signal.SIGALRM, timeout)
        signal.setitimer(signal.ITIMER_REAL, 1.0)
        try:
            for chunk in ("before<", "thi", "nk>private</thi", "nk>after<tool_", "call>private json"):
                streamer.feed(chunk)
            streamer.finish()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)
        self.assertEqual("".join(deltas), "beforeafter")
        self.assertFalse(any("<" in delta for delta in deltas))

    def test_profile_allows_only_negotiated_caps(self):
        self.assertEqual(profile(32)["sampling"]["max_tokens"], 32)
        self.assertEqual(profile(128)["sampling"]["max_tokens"], 128)
        self.assertEqual(profile(32)["runtime"]["gpu_memory_utilization"], 0.40)
        for value in (0, 33, 64, True, "32"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                profile(value)

    def test_chat_normalizes_messages_and_private_function_schemas(self):
        chat = {
            "messages": [
                {"role": "system", "content": "private system"},
                {"role": "user", "content": "private question"},
                {"role": "assistant", "content": "checking"},
                {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {
                        "name": "lookup", "arguments": {"key": "x"},
                    }},
                ]},
                {"role": "tool", "tool_call_id": "call_1", "content": "private result"},
            ],
            "tools": [{"type": "function", "function": {
                "name": "lookup",
                "description": "look up a key",
                "parameters": {
                    "type": "object",
                    "properties": {"key": {"type": "string"}},
                    "required": ["key"],
                    "additionalProperties": False,
                },
            }}],
        }
        normalized = validate_chat(chat, 128)
        self.assertEqual(set(normalized), {"messages", "tools"})
        self.assertEqual(normalized["messages"], chat["messages"])
        self.assertEqual(normalized["tools"], chat["tools"])
        self.assertEqual(chat["messages"][0]["content"], "private system")

    def test_chat_rejects_unknown_fields_bad_roles_and_bad_tool_schemas(self):
        base = {"messages": [{"role": "user", "content": "hi"}], "tools": []}
        for altered in (
            {**base, "private_override": True},
            {"messages": [{"role": "developer", "content": "x"}], "tools": []},
            {"messages": [{"role": "user", "content": "x", "log": True}], "tools": []},
            {"messages": [{"role": "user", "content": "x"}], "tools": [{"type": "shell"}]},
            {"messages": [{"role": "user", "content": "x"}], "tools": [{"type": "function", "function": {"name": "bad name", "parameters": {"type": "object"}}}]},
            {"messages": [{"role": "user", "content": "x"}], "tools": [{"type": "function", "function": {"name": "fn", "parameters": {"type": "object", "$ref": "#"}}}]},
        ):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                validate_chat(altered, 32)

    def test_tool_parser_rejects_parallel_calls_and_duplicate_json_keys(self):
        chat = {"messages": [{"role": "user", "content": "private"}], "tools": [{
            "type": "function", "function": {"name": "lookup", "parameters": {
                "type": "object", "properties": {"key": {"type": "string"}},
                "required": ["key"], "additionalProperties": False,
            }},
        }]}
        one = '<tool_call>{"name":"lookup","arguments":{"key":"a"}}</tool_call>'
        with self.assertRaises(ValueError):
            _parse_output(one + one, chat)
        duplicate = '<tool_call>{"name":"lookup","arguments":{"key":"a","key":"b"}}</tool_call>'
        with self.assertRaises(ValueError):
            _parse_output(duplicate, chat)

    def test_parser_rejects_reasoning_for_the_nonreasoning_profile(self):
        chat = {"messages": [{"role": "user", "content": "private"}], "tools": []}
        with self.assertRaisesRegex(ValueError, "reasoning"):
            _parse_output("Visible <think>private thoughts</think> answer", chat)

    def test_generation_rejects_split_reasoning_without_leaking_it(self):
        outputs = [
            request_output("job-1", "Before ", [601]),
            request_output("job-1", "<thi", [602]),
            request_output("job-1", "nk>private thoughts</thi", [603]),
            request_output("job-1", "nk> after", [604], finished=True, reason="stop"),
        ]
        engine = self._engine(outputs)
        deltas = []
        with self.assertRaisesRegex(ValueError, "reasoning"):
            engine.generate_chat(
                {"messages": [{"role": "user", "content": "private"}], "tools": []},
                32,
                deltas.append,
                lambda: False,
            )
        self.assertEqual("".join(deltas), "Before  after")
        self.assertNotIn("private thoughts", "".join(deltas))
        self.assertIsNone(engine.last_finish_reason)

    def _engine(self, outputs, *, add_error=False):
        directory = TemporaryDirectory()
        model_dir = Path(directory.name)
        for name in ("config.json", "tokenizer_config.json", "generation_config.json"):
            (model_dir / name).write_text("{}", encoding="utf-8")
        warmup = request_output("warmup", "OK", [1], finished=True, reason="stop")
        modules = fake_modules(outputs=[warmup, *outputs], add_error=add_error)
        patcher = patch.dict(sys.modules, modules)
        patcher.start()
        self.addCleanup(patcher.stop)
        engine = PrivateEngine(str(model_dir))
        self.addCleanup(directory.cleanup)
        return engine

    def test_streams_content_in_incremental_deltas_with_exact_usage(self):
        outputs = [
            request_output("job-1", "Hello", [301, 302]),
            request_output("job-1", " world", [303], finished=True, reason="stop"),
        ]
        engine = self._engine(outputs)
        deltas = []
        result = engine.generate_chat(
            {"messages": [{"role": "user", "content": "private"}], "tools": []},
            32,
            deltas.append,
            lambda: False,
        )
        self.assertEqual(deltas, ["Hello", " world"])
        self.assertEqual(result, {
            "content": "Hello world",
            "finish_reason": "stop",
            "tool_calls": None,
            "usage": {"uncached": 3, "cached": 0, "visible": 3, "reasoning": 0},
        })

    def test_tool_arguments_are_buffered_validated_and_never_streamed(self):
        text1 = "<tool_call>\n{\"name\":\"lookup\",\"arguments\":{\"key\":\"secret\"}}\n</tool_call>"
        outputs = [request_output("job-1", text1, [401, 402], finished=True, reason="stop")]
        engine = self._engine(outputs)
        deltas = []
        result = engine.generate_chat({
            "messages": [{"role": "user", "content": "private"}],
            "tools": [{"type": "function", "function": {
                "name": "lookup", "parameters": {"type": "object", "properties": {
                    "key": {"type": "string"}}, "required": ["key"], "additionalProperties": False,
                },
            }}],
        }, 32, deltas.append, lambda: False)
        self.assertEqual(deltas, [])
        self.assertEqual(result["content"], "")
        self.assertEqual(result["tool_calls"][0]["function"]["arguments"], {"key": "secret"})
        self.assertEqual(result["usage"]["visible"], 2)

    def test_cancel_aborts_the_vllm_request_and_returns_no_partial_result(self):
        outputs = [request_output("job-1", "safe", [501])]
        engine = self._engine(outputs)
        checks = iter((False, False, True))
        deltas = []
        with self.assertRaises(InterruptedError):
            engine.generate_chat(
                {"messages": [{"role": "user", "content": "private"}], "tools": []},
                32,
                deltas.append,
                lambda: next(checks),
            )
        self.assertEqual(deltas, ["safe"])
        self.assertEqual(len(FakeLLMEngine.aborted), 1)

    def test_scheduler_rejects_altered_params_before_addition(self):
        engine = self._engine([], add_error=True)
        with self.assertRaises(ValueError):
            engine.generate_chat(
                {"messages": [{"role": "user", "content": "private"}], "tools": []},
                128,
                lambda delta: None,
                lambda: False,
            )
        self.assertEqual(len(engine.llm.llm_engine.scheduler[0].admitted), 1)


if __name__ == "__main__":
    unittest.main()


def test_single_rank_coordination_is_local_and_released():
    import private_engine as engine
    import pytest
    modules = fake_modules()
    dist = modules["torch"].distributed
    state = modules["vllm.distributed"].parallel_state
    events = []
    store = object()
    dist.HashStore = lambda: store
    dist.init_process_group = lambda **kw: events.append(kw)
    dist.destroy_process_group = events.append
    groups = []
    for name in ("get_world_group", "get_tp_group", "get_pp_group", "get_dp_group"):
        group = getattr(state, name)()
        groups.append(group)
        setattr(state, name, lambda g=group: g)
    handles = [g.cpu_group for g in groups]
    engine._init_local_rank(dist)
    assert events == [dict(backend="nccl", store=store, world_size=1, rank=0)]
    dist.is_initialized = lambda: True
    with pytest.raises(RuntimeError):
        engine._init_local_rank(dist)
    groups[-1].world_size = 2
    with pytest.raises(RuntimeError):
        engine._release_cpu_groups(dist, state)
    assert len(events) == 1
    groups[-1].world_size = 1
    engine._release_cpu_groups(dist, state)
    assert events[1:] == handles
    assert all(g.cpu_group is None for g in groups)
