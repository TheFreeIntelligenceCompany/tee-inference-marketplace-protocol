"""Private offline streaming Qwen engine for the TIMP CS probe.

The module is intentionally importable without PyTorch, CUDA, Transformers, or
vLLM. Those modules are loaded only when a verified local model is opened.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

MODEL_ID = "Qwen/Qwen2.5-7B-Instruct"
MODEL_REVISION = "a09a35458c702b33eeacc393d103063234e8bc28"
VLLM_VERSION = "0.8.5"
MAX_MODEL_LEN = 4096
EOS_TOKEN_ID = 151645
END_OF_TEXT_ID = 151643
ALLOWED_CAPS = (32, 128)
FIXED_DELIVERY_FORMAT = "fixed-v2"
FIXED_DELIVERY_ENCRYPTED_BYTES = 16_384

_SAMPLING = {
    "n": 1, "best_of": 1, "presence_penalty": 0.0,
    "frequency_penalty": 0.0, "repetition_penalty": 1.0,
    "temperature": 0.0, "top_p": 1.0, "top_k": -1,
    "min_p": 0.0, "seed": None, "stop": [],
    "stop_token_ids": [END_OF_TEXT_ID], "bad_words": [],
    "include_stop_str_in_output": False, "ignore_eos": False,
    "min_tokens": 0, "logprobs": None, "prompt_logprobs": None,
    "detokenize": True, "skip_special_tokens": True,
    "spaces_between_special_tokens": True, "logits_processors": None,
    "truncate_prompt_tokens": None, "guided_decoding": None,
    "logit_bias": None, "allowed_token_ids": None, "extra_args": None,
}
_DERIVED_FIELDS = {
    "_all_stop_token_ids", "_bad_words_token_ids", "_real_n",
    "output_text_buffer_length",
}
_SCHEMA_KEYS = {
    "type", "properties", "required", "additionalProperties", "items",
    "enum", "minimum", "maximum", "minLength", "maxLength",
    "minItems", "maxItems", "description", "title",
}
_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MARKERS = ("<think>", "</think>", "<tool_call>", "</tool_call>")


def _cap(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value not in ALLOWED_CAPS:
        raise ValueError("max_tokens must be a negotiated cap of 32 or 128")
    return value


def _sampling_settings(max_tokens: int) -> dict[str, Any]:
    return {**copy.deepcopy(_SAMPLING), "max_tokens": _cap(max_tokens), "output_kind": "DELTA"}


def profile(max_tokens: int = 32, *, batch_size: int = 1) -> dict[str, Any]:
    """Return the current public profile without importing GPU libraries."""
    cap = _cap(max_tokens)
    if type(batch_size) is not int or batch_size not in (1, 2) or (batch_size == 2 and cap != 32):
        raise ValueError("unsupported private batch profile")
    paired = {}
    if batch_size == 2:
        paired["batch_policy"] = {
            "companion": "same-order-duplicate",
            "billing": "primary-only",
            "dispatch": "joint-prefill-and-first-decode",
            "max_prompt_tokens": MAX_MODEL_LEN // 2,
        }
    return {
        "delivery": {
            "format": FIXED_DELIVERY_FORMAT,
            "encrypted_bytes": FIXED_DELIVERY_ENCRYPTED_BYTES,
        },
        "model": {
            "id": MODEL_ID, "revision": MODEL_REVISION,
            "source": "verified-local-directory", "trust_remote_code": False,
            "dtype": "bfloat16", "max_model_len": MAX_MODEL_LEN,
            "device": "cuda", "visible_cuda_devices": 1,
            "cpu_offload_gb": 0, "swap_space_gb": 0,
        },
        "runtime": {
            "vllm_version": VLLM_VERSION, "engine": "LLM",
            "engine_generation": "V0", "mode": "offline",
            "distributed_executor_backend": "uni", "tensor_parallel_size": 1,
            "pipeline_parallel_size": 1, "data_parallel_size": 1,
            "max_num_seqs": batch_size, "gpu_memory_utilization": 0.40, **paired,
            "enforce_eager": True, "enable_prefix_caching": False,
            "generation_config": "vllm", "disable_log_stats": True,
            "progress_bar": False, "vllm_logging": False,
            "offline_mode": True,
        },
        "tokenizer": {
            "source": "same-local-model-directory", "local_files_only": True,
            "trust_remote_code": False, "chat_template": "local-template",
            "eos_token_id": EOS_TOKEN_ID, "pass_to_engine": "prompt-token-ids",
        },
        "request_options": {
            "tool_schemas": "private-per-request", "tool_choice": "auto",
            "parallel_tool_calls": False, "stream": "visible-text-deltas-only",
            "cancellation": "abort-v0-request", "prompt_logging": False,
        },
        "sampling": _sampling_settings(cap),
        "postprocessing": {
            "result": "complete-content-tool-calls-and-token-counts",
            "finish_reason": "stop-or-length", "reasoning": "suppressed",
            "tool_calls": "buffer-then-validate; never-execute",
            "streaming": "visible-content-only",
        },
    }


def historical_profile(signed_profile: Any, payload_profile: Any, max_tokens: int,
                       *, batch_size: int = 1) -> dict[str, Any]:
    """Select one local profile for authenticated historical recovery only.

    Historical callers must supply the profile copied from both the verified
    attested identity and the archived buyer payload. Only the exact current
    fixed-v2 profile or its exact unpadded predecessor is accepted.
    """
    current = profile(max_tokens, batch_size=batch_size)
    legacy = copy.deepcopy(current)
    legacy.pop("delivery")

    def canonical(value: Any) -> bytes:
        try:
            return json.dumps(value, sort_keys=True, separators=(",", ":"),
                              allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("historical profile is not canonical JSON") from exc

    signed = canonical(signed_profile)
    if signed != canonical(payload_profile):
        raise ValueError("historical profile differs between buyer approval and attestation")
    if signed == canonical(current):
        return current
    if signed == canonical(legacy):
        return legacy
    raise ValueError("unapproved execution profile")


def _validate_schema(schema: Any, depth: int = 0) -> None:
    if depth > 16 or not isinstance(schema, dict):
        raise ValueError("tool parameter schema must be a bounded JSON object")
    if set(schema) - _SCHEMA_KEYS:
        raise ValueError("tool parameter schema uses unsupported keywords")
    kind = schema.get("type")
    if kind not in ("object", "array", "string", "integer", "number", "boolean", "null"):
        raise ValueError("tool parameter schema has an unsupported type")
    if "enum" in schema and (not isinstance(schema["enum"], list) or not schema["enum"]):
        raise ValueError("tool schema enum must be a non-empty list")
    if kind == "object":
        props = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(props, dict) or not isinstance(required, list) or any(not isinstance(x, str) for x in required):
            raise ValueError("invalid object schema")
        if set(required) - set(props):
            raise ValueError("required schema fields must be declared")
        if schema.get("additionalProperties", False) is not False:
            raise ValueError("tool object schemas must reject additional properties")
        for child in props.values():
            _validate_schema(child, depth + 1)
    elif kind == "array":
        _validate_schema(schema.get("items"), depth + 1)


def _validate_value(value: Any, schema: dict[str, Any], depth: int = 0) -> None:
    if depth > 16:
        raise ValueError("tool arguments exceed supported nesting")
    kind = schema["type"]
    valid = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "null": lambda v: v is None,
    }[kind](value)
    if not valid or ("enum" in schema and value not in schema["enum"]):
        raise ValueError("tool arguments do not match the declared schema")
    if kind == "object":
        props = schema.get("properties", {})
        if set(value) - set(props) or set(schema.get("required", [])) - set(value):
            raise ValueError("tool arguments have missing or extra object fields")
        for key, child in value.items():
            _validate_value(child, props[key], depth + 1)
    elif kind == "array":
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", 1_000_000):
            raise ValueError("tool array argument is outside declared bounds")
        for item in value:
            _validate_value(item, schema["items"], depth + 1)
    elif kind in ("integer", "number"):
        if value < schema.get("minimum", float("-inf")) or value > schema.get("maximum", float("inf")):
            raise ValueError("tool numeric argument is outside declared bounds")
    elif kind == "string":
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 1_000_000):
            raise ValueError("tool string argument is outside declared bounds")


def validate_chat(chat: dict[str, Any], max_tokens: int) -> dict[str, Any]:
    """Validate and copy the private messages and OpenAI-style function schemas."""
    _cap(max_tokens)
    if not isinstance(chat, dict) or set(chat) != {"messages", "tools"}:
        raise ValueError("chat must contain exactly messages and tools")
    messages, tools = chat["messages"], chat["tools"]
    if not isinstance(messages, list) or not messages or not isinstance(tools, list):
        raise ValueError("messages must be non-empty and tools must be a list")
    names: dict[str, dict[str, Any]] = {}
    for tool in tools:
        if not isinstance(tool, dict) or set(tool) != {"type", "function"} or tool["type"] != "function":
            raise ValueError("only function tool schemas are supported")
        fn = tool["function"]
        if not isinstance(fn, dict) or set(fn) - {"name", "description", "parameters"}:
            raise ValueError("invalid function schema fields")
        name = fn.get("name")
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in names:
            raise ValueError("tool names must be unique simple identifiers")
        if "description" in fn and not isinstance(fn["description"], str):
            raise ValueError("tool description must be text")
        schema = fn.get("parameters")
        _validate_schema(schema)
        names[name] = schema
    normalized: list[dict[str, Any]] = []
    outstanding: set[str] = set()
    for message in messages:
        if not isinstance(message, dict) or not isinstance(message.get("role"), str):
            raise ValueError("each message must have a role")
        role = message["role"]
        allowed = {"role", "content"}
        if role == "tool":
            allowed.add("tool_call_id")
        if role == "assistant":
            allowed.add("tool_calls")
        if role not in {"system", "user", "assistant", "tool"} or set(message) - allowed:
            raise ValueError("unsupported chat role or message field")
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            raise ValueError("message content must be text or null")
        if role in {"system", "user"} and not isinstance(content, str):
            raise ValueError("system and user messages require text")
        item: dict[str, Any] = {"role": role, "content": content}
        if role == "assistant" and "tool_calls" in message:
            calls = message["tool_calls"]
            if not isinstance(calls, list) or not calls:
                raise ValueError("assistant tool_calls must be a non-empty list")
            copied = []
            for call in calls:
                if not isinstance(call, dict) or set(call) != {"id", "type", "function"} or call["type"] != "function":
                    raise ValueError("invalid assistant tool call")
                call_id, fn = call["id"], call["function"]
                if not isinstance(call_id, str) or not call_id or call_id in outstanding:
                    raise ValueError("invalid or duplicate tool call id")
                if not isinstance(fn, dict) or set(fn) != {"name", "arguments"} or fn["name"] not in names:
                    raise ValueError("assistant tool call does not match a declared function")
                _validate_value(fn["arguments"], names[fn["name"]])
                outstanding.add(call_id)
                copied.append(copy.deepcopy(call))
            item["tool_calls"] = copied
        if role == "tool":
            call_id = message.get("tool_call_id")
            if not isinstance(call_id, str) or call_id not in outstanding:
                raise ValueError("tool result has no matching assistant tool call")
            outstanding.remove(call_id)
            item["tool_call_id"] = call_id
        normalized.append(item)
    if outstanding:
        raise ValueError("chat contains unresolved historical tool calls")
    return {"messages": normalized, "tools": copy.deepcopy(tools)}


def _offline_environment() -> None:
    for key, value in {
        "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1", "VLLM_NO_USAGE_STATS": "1",
        "VLLM_USE_V1": "0", "VLLM_CONFIGURE_LOGGING": "0",
    }.items():
        os.environ[key] = value
    logging.getLogger("vllm").disabled = True
    # Even disabled safetensors progress bars otherwise initialize a
    # multiprocessing semaphore. Each child loads its own model in one
    # process. Set the base class lock before any engine imports.
    from tqdm import tqdm
    tqdm.set_lock(threading.RLock())


def _model_directory(path: str) -> Path:
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_dir():
        raise ValueError("model path must be a local model directory")
    resolved = candidate.resolve(strict=True)
    for filename in ("config.json", "tokenizer_config.json", "generation_config.json"):
        if not (resolved / filename).is_file():
            raise ValueError("local model directory is missing required tokenizer or config files")
    return resolved


def _verify_cache_configuration(engine: Any, schedulers: list[Any]) -> None:
    """Confirm the constructed vLLM 0.8.5 V0 cache configuration.

    Constructor arguments alone are not evidence that the live engine kept the
    requested cache policy. These attributes are from the pinned V0
    ``LLMEngine``/``Scheduler``/``BlockSpaceManager`` implementation.
    """
    missing = object()
    cache_config = getattr(engine, "cache_config", missing)
    if cache_config is missing or cache_config is None:
        raise RuntimeError("vLLM live cache configuration is unavailable")
    if getattr(cache_config, "enable_prefix_caching", missing) is not False:
        raise RuntimeError("vLLM live prefix caching is not disabled")
    for name in ("cpu_offload_gb", "swap_space", "swap_space_bytes"):
        value = getattr(cache_config, name, missing)
        if type(value) not in (int, float) or value != 0:
            raise RuntimeError(f"vLLM live {name} is not zero")

    for scheduler in schedulers:
        if getattr(scheduler, "cache_config", missing) is not cache_config:
            raise RuntimeError("vLLM scheduler cache configuration is not the live engine configuration")
        block_manager = getattr(scheduler, "block_manager", missing)
        if block_manager is missing or getattr(block_manager, "enable_caching", missing) is not False:
            raise RuntimeError("vLLM block manager caching is not disabled")


def _validate_sampling(params: Any, cap: int) -> None:
    expected = {**_SAMPLING, "max_tokens": cap}
    fields = set(getattr(type(params), "__struct_fields__", ()) or ())
    if not fields:
        try:
            fields = set(vars(params))
        except TypeError as exc:
            raise ValueError("vLLM sampling parameters are not inspectable") from exc
    for name, wanted in expected.items():
        if getattr(params, name, object()) != wanted:
            raise ValueError(f"vLLM normalized sampling parameter {name} differs from profile")
    if getattr(params, "_all_stop_token_ids", None) != {EOS_TOKEN_ID, END_OF_TEXT_ID}:
        raise ValueError("vLLM effective stop token set differs from profile")
    unsupported = fields - set(expected) - _DERIVED_FIELDS - {"output_kind"}
    if unsupported:
        raise ValueError("vLLM normalized unsupported sampling parameters")
    if getattr(getattr(params, "output_kind", None), "name", None) != "DELTA":
        raise ValueError("vLLM output kind must be DELTA")


def _guard_scheduler(scheduler: Any, expected_cap: Callable[[], int | None]) -> None:
    original = scheduler.add_seq_group

    def guarded(group: Any) -> Any:
        params = getattr(group, "sampling_params", None)
        if params is None:
            raise ValueError("vLLM scheduler admission has no sampling parameters")
        cap = expected_cap()
        if cap is None:
            raise ValueError("vLLM scheduler admission has no negotiated token cap")
        _validate_sampling(params, cap)
        seqs = getattr(group, "seqs", None)
        if seqs is None:
            getter = getattr(group, "get_seqs", None)
            seqs = getter() if callable(getter) else None
        if not isinstance(seqs, (list, tuple)) or len(seqs) != 1:
            raise ValueError("vLLM scheduler admission must contain one sequence")
        if getattr(seqs[0], "eos_token_id", None) != EOS_TOKEN_ID:
            raise ValueError("vLLM sequence EOS differs from fixed profile")
        return original(group)

    scheduler.add_seq_group = guarded


class _VisibleStreamer:
    """Emit ordinary text while withholding reasoning and tool-call markup."""
    def __init__(self, callback: Callable[[str], None]):
        self.callback = callback
        self.pending = ""
        self.state = "visible"

    def feed(self, text: str) -> None:
        if not isinstance(text, str):
            raise ValueError("vLLM produced non-text output")
        self.pending += text
        while self.pending:
            if self.state == "tool":
                self.pending = ""
                return
            marker = "</think>" if self.state == "think" else None
            markers = (marker,) if marker else ("<think>", "<tool_call>")
            matches = [(self.pending.find(token), token) for token in markers if self.pending.find(token) >= 0]
            if matches:
                index, token = min(matches)
                prefix, self.pending = self.pending[:index], self.pending[index + len(token):]
                if self.state == "visible" and prefix:
                    self.callback(prefix)
                self.state = "visible" if token == "</think>" else ("think" if token == "<think>" else "tool")
                continue
            keep = max((n for token in markers for n in range(1, len(token)) if self.pending.endswith(token[:n])), default=0)
            if keep == len(self.pending):
                break
            safe, self.pending = self.pending[:-keep] if keep else self.pending, self.pending[-keep:] if keep else ""
            if self.state == "visible" and safe:
                self.callback(safe)

    def finish(self) -> None:
        if self.state == "visible" and self.pending:
            if any(self.pending.startswith(token) for token in ("<think>", "<tool_call>")):
                self.pending = ""
            else:
                self.callback(self.pending)
        self.pending = ""


def _parse_output(raw: str, chat: dict[str, Any]) -> tuple[str, list[dict[str, Any]] | None]:
    calls: list[dict[str, Any]] = []
    pieces: list[str] = []
    position = 0
    saw_tool_call = False
    tool_schemas = {x["function"]["name"]: x["function"]["parameters"] for x in chat["tools"]}
    while position < len(raw):
        think = raw.find("<think>", position)
        tool = raw.find("<tool_call>", position)
        starts = [(i, kind) for i, kind in ((think, "think"), (tool, "tool")) if i >= 0]
        if not starts:
            if not saw_tool_call:
                pieces.append(raw[position:])
            break
        start, kind = min(starts)
        if not saw_tool_call:
            pieces.append(raw[position:start])
        marker, close = ("<think>", "</think>") if kind == "think" else ("<tool_call>", "</tool_call>")
        end = raw.find(close, start + len(marker))
        if end < 0:
            raise ValueError("model returned an incomplete private markup block")
        if kind == "think":
            raise ValueError("model generated suppressed reasoning under the nonreasoning profile")
        block = raw[start + len(marker):end].strip()
        if kind == "tool":
            def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                result: dict[str, Any] = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate key in model tool-call JSON")
                    result[key] = value
                return result

            try:
                data = json.loads(
                    block,
                    object_pairs_hook=unique_object,
                    parse_constant=lambda value: (_ for _ in ()).throw(
                        ValueError(f"invalid JSON constant {value}")
                    ),
                )
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                raise ValueError("model returned invalid tool-call JSON") from exc
            if not isinstance(data, dict) or set(data) != {"name", "arguments"} or data["name"] not in tool_schemas:
                raise ValueError("model requested an undeclared tool")
            if calls:
                raise ValueError("parallel tool calls are disabled")
            _validate_value(data["arguments"], tool_schemas[data["name"]])
            calls.append({"id": f"call_{len(calls) + 1}", "type": "function", "function": data})
            saw_tool_call = True
            position = end + len(close)
            continue
        position = end + len(close)
    content = "".join(pieces)
    if "</think>" in content or "<tool_call>" in content:
        raise ValueError("model returned malformed private markup")
    return content, calls or None


def _init_local_rank(dist):
    # vLLM 0.8.5 reuses an initialized process group. Keep rendezvous in
    # process rather than starting the default TCP store for one GPU.
    if dist.is_initialized():
        raise RuntimeError("unexpected existing process group")
    dist.init_process_group(backend="nccl", store=dist.HashStore(), world_size=1, rank=0)


def _release_cpu_groups(dist, state):
    # vLLM creates Gloo CPU groups even for world_size=1. Remove them
    # through PyTorch before warmup, without closing arbitrary descriptors.
    import gc
    groups = (state.get_world_group(), state.get_tp_group(),
              state.get_pp_group(), state.get_dp_group())
    if dist.get_world_size() != 1 or dist.get_rank() != 0 or any(
        group.world_size != 1 or group.rank != 0 or group.cpu_group is None
        or dist.get_backend(group.cpu_group) != "gloo" for group in groups
    ):
        raise RuntimeError("expected single-rank CPU coordination groups")
    for group in groups:
        dist.destroy_process_group(group.cpu_group)
        group.cpu_group = None
    gc.collect()


class _BatchDispatch:
    """Observe the synchronous V0 executor, including both prefill and decode.

    The second sequence is a duplicate of the same authorized job. One may
    finish first. Only the first decode must include both sequences.
    """
    def __init__(self, executor):
        original = executor.execute_model
        self.expected = set()
        self.steps = 0

        def checked(*, execute_model_req):
            groups = execute_model_req.seq_group_metadata_list
            ids = {g.request_id for g in groups}
            if (not ids or len(ids) != len(groups) or not ids <= self.expected
                    or any(len(g.seq_data) != 1 for g in groups)
                    or (self.steps < 2 and ids != self.expected)
                    or any(g.is_prompt is not (self.steps == 0) for g in groups)):
                raise RuntimeError("unexpected vLLM batch dispatch")
            output = original(execute_model_req=execute_model_req)
            self.steps += 1
            return output

        executor.execute_model = checked

    def begin(self, ids):
        self.expected = set(ids)
        self.steps = 0

    def finish(self):
        if self.steps < min(2, len(self.expected)):
            raise RuntimeError("required batch dispatch was not observed")


class PrivateEngine:
    """One offline, single-GPU V0 engine with guarded incremental generation."""
    def __init__(self, model_path: str, *, batch_size: int = 1):
        profile(32, batch_size=batch_size)
        self._batch_size = batch_size
        _offline_environment()
        self.model_path = _model_directory(model_path)
        from private_isolation import note_sockets
        note_sockets("entry")
        import torch
        note_sockets("torch")
        if not torch.cuda.is_available() or torch.cuda.device_count() != 1:
            raise RuntimeError("private Qwen engine requires exactly one visible CUDA device")
        note_sockets("cuda")
        from transformers import AutoTokenizer
        self.tokenizer = AutoTokenizer.from_pretrained(
            str(self.model_path), local_files_only=True, trust_remote_code=False, use_fast=True,
        )
        if not getattr(self.tokenizer, "chat_template", None):
            raise RuntimeError("local verified tokenizer has no chat template")
        import vllm
        from vllm import LLM
        if getattr(vllm, "__version__", None) != VLLM_VERSION:
            raise RuntimeError(f"expected vLLM {VLLM_VERSION}")
        from vllm.distributed import parallel_state
        note_sockets("runtime")
        _init_local_rank(torch.distributed)
        note_sockets("rank")
        self.llm = LLM(
            model=str(self.model_path), tokenizer=str(self.model_path),
            tokenizer_mode="auto", trust_remote_code=False, dtype="bfloat16",
            device="cuda", max_model_len=MAX_MODEL_LEN, tensor_parallel_size=1,
            pipeline_parallel_size=1, data_parallel_size=1,
            distributed_executor_backend="uni", max_num_seqs=batch_size,
            max_num_batched_tokens=MAX_MODEL_LEN, gpu_memory_utilization=0.40,
            enforce_eager=True, enable_prefix_caching=False,
            generation_config="vllm", disable_log_stats=True,
            cpu_offload_gb=0, swap_space=0,
        )
        _release_cpu_groups(torch.distributed, parallel_state)
        note_sockets("engine")
        self._engine = getattr(self.llm, "llm_engine", None)
        schedulers = getattr(self._engine, "scheduler", None)
        if self._engine is None or not isinstance(schedulers, list) or len(schedulers) != 1:
            raise RuntimeError("vLLM did not initialize a single V0 scheduler")
        _verify_cache_configuration(self._engine, schedulers)
        for scheduler in schedulers:
            _guard_scheduler(scheduler, lambda: self._admission_cap)
        self._dispatch = _BatchDispatch(self._engine.model_executor)
        self._lock = threading.Lock()
        self._last_finish_reason: str | None = None
        self._request_number = 0
        self._admission_cap: int | None = None
        # A synthetic warmup surfaces CUDA/model initialization errors at startup.
        # The configured maximum is kept small while preserving the same sampler.
        self._warmup()
        # Release any unreachable Python resources created by model setup.
        import gc
        gc.collect()
        note_sockets("warmup")

    @property
    def last_finish_reason(self) -> str | None:
        return self._last_finish_reason

    def _warmup(self) -> None:
        text = "Name the days of the week in order." if self._batch_size == 2 else "Reply with OK."
        chat = {"messages": [{"role": "user", "content": text}], "tools": []}
        # Warmup deliberately uses the regular engine path and does not retain output.
        self.generate_chat(chat, 32, lambda _delta: None, lambda: False, _warmup=True)

    def _sampling_params(self, cap: int) -> Any:
        from vllm import SamplingParams
        from vllm.sampling_params import RequestOutputKind
        options = _sampling_settings(cap)
        options["output_kind"] = RequestOutputKind.DELTA
        return SamplingParams(**options)

    def generate_chat(
        self, chat: dict[str, Any], max_tokens: int,
        on_delta: Callable[[str], None], cancelled: Callable[[], bool],
        *, _warmup: bool = False,
    ) -> dict[str, Any]:
        cap = _cap(max_tokens)
        normalized = validate_chat(chat, cap)
        if not callable(on_delta) or not callable(cancelled):
            raise TypeError("stream and cancellation callbacks must be callable")
        with self._lock:
            self._last_finish_reason = None
            prompt_ids = self.tokenizer.apply_chat_template(
                normalized["messages"], tools=normalized["tools"] or None,
                tokenize=True, add_generation_prompt=True,
            )
            if not isinstance(prompt_ids, (list, tuple)) or any(type(x) is not int for x in prompt_ids):
                raise RuntimeError("approved chat template did not return prompt token ids")
            if len(prompt_ids) + cap > MAX_MODEL_LEN:
                raise ValueError("chat exceeds the 4096-token model context")
            if self._batch_size == 2 and (cap != 32 or len(prompt_ids) > MAX_MODEL_LEN // 2):
                raise ValueError("order exceeds the approved paired batch profile")
            request_id = f"timp-{uuid.uuid4().hex}"
            ids = [request_id] if self._batch_size == 1 else [request_id, request_id + "-copy"]
            streamed_parts: list[str] = []

            def emit_delta(delta: str) -> None:
                streamed_parts.append(delta)
                on_delta(delta)

            streamer = _VisibleStreamer(emit_delta)
            raw_text = ""
            generated = 0
            finish: str | None = None
            admitted = []
            try:
                if cancelled():
                    raise InterruptedError("generation cancelled before admission")
                self._admission_cap = cap
                self._dispatch.begin(ids)
                for item in ids:
                    self._engine.add_request(item, {"prompt_token_ids": list(prompt_ids)},
                                             self._sampling_params(cap))
                    admitted.append(item)
                # The V0 step API yields per-request deltas with DELTA output kind.
                while self._engine.has_unfinished_requests():
                    if cancelled():
                        raise InterruptedError("generation cancelled")
                    outputs = self._engine.step()
                    for output in outputs:
                        if getattr(output, "request_id", None) not in ids:
                            raise RuntimeError("unexpected batch output")
                        if output.request_id != request_id:
                            continue
                        choices = getattr(output, "outputs", ())
                        if len(choices) != 1 or getattr(choices[0], "index", 0) != 0:
                            raise RuntimeError("vLLM returned an unexpected number of choices")
                        choice = choices[0]
                        delta = getattr(choice, "text", None)
                        token_ids = getattr(choice, "token_ids", None)
                        if not isinstance(delta, str) or not isinstance(token_ids, (list, tuple)):
                            raise RuntimeError("vLLM returned malformed text deltas")
                        raw_text += delta
                        generated += len(token_ids)
                        streamer.feed(delta)
                        if getattr(output, "finished", False):
                            finish = getattr(choice, "finish_reason", None)
                if cancelled():
                    raise InterruptedError("generation cancelled")
                self._dispatch.finish()
                if finish not in {"stop", "length"}:
                    raise RuntimeError("vLLM did not return a supported final finish reason")
                if generated > cap:
                    raise RuntimeError("vLLM generated beyond the negotiated token cap")
                content, tool_calls = _parse_output(raw_text, normalized)
                streamer.finish()
                if "".join(streamed_parts) != content:
                    raise RuntimeError("streamed visible text differs from final content")
                self._last_finish_reason = finish
                if _warmup:
                    return {"content": "", "finish_reason": finish, "tool_calls": None,
                            "usage": {"uncached": 0, "cached": 0, "visible": 0, "reasoning": 0}}
                return {
                    "content": content, "finish_reason": finish, "tool_calls": tool_calls,
                    "usage": {"uncached": len(prompt_ids), "cached": 0,
                              "visible": generated, "reasoning": 0},
                }
            except BaseException:
                for item in admitted:
                    try:
                        self._engine.abort_request(item)
                    except Exception:
                        pass
                self._last_finish_reason = None
                raise
            finally:
                self._admission_cap = None
