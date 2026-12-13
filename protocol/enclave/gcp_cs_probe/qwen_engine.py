"""Fixed, offline Qwen2.5-7B inference adapter for vLLM 0.8.5."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

MODEL_ID = "Qwen/Qwen2.5-7B-Instruct"
MODEL_REVISION = "a09a35458c702b33eeacc393d103063234e8bc28"
VLLM_VERSION = "0.8.5"
MAX_MODEL_LEN = 4096
MAX_TOKENS = 32
# The pinned tokenizer handles im_end directly. vLLM 0.8.5 also merges
# endoftext from generation_config.json before admitting the sequence.
EOS_TOKEN_ID = 151645
END_OF_TEXT_ID = 151643

_SAMPLING_EXPECTED = {
    "n": 1,
    "best_of": 1,
    "presence_penalty": 0.0,
    "frequency_penalty": 0.0,
    "repetition_penalty": 1.0,
    "temperature": 0.0,
    "top_p": 1.0,
    "top_k": -1,
    "min_p": 0.0,
    "seed": None,
    "stop": [],
    "stop_token_ids": [END_OF_TEXT_ID],
    "bad_words": [],
    "include_stop_str_in_output": False,
    "ignore_eos": False,
    "max_tokens": MAX_TOKENS,
    "min_tokens": 0,
    "logprobs": None,
    "prompt_logprobs": None,
    "detokenize": True,
    "skip_special_tokens": True,
    "spaces_between_special_tokens": True,
    "logits_processors": None,
    "truncate_prompt_tokens": None,
    "guided_decoding": None,
    "logit_bias": None,
    "allowed_token_ids": None,
    "extra_args": None,
}
_SAMPLING_SETTINGS = {**_SAMPLING_EXPECTED, "output_kind": "FINAL_ONLY"}

# This object is intentionally JSON serializable so callers can commit the
# same profile without importing CUDA or vLLM.
SETTINGS: dict[str, Any] = {
    "model": {
        "id": MODEL_ID,
        "revision": MODEL_REVISION,
        "source": "verified-local-directory",
        "trust_remote_code": False,
        "dtype": "bfloat16",
        "max_model_len": MAX_MODEL_LEN,
        "device": "cuda",
        "visible_cuda_devices": 1,
        "cpu_offload_gb": 0,
        "swap_space_gb": 0,
    },
    "runtime": {
        "vllm_version": VLLM_VERSION,
        "engine": "LLM",
        "engine_generation": "V0",
        "mode": "offline",
        "distributed_executor_backend": "uni",
        "tensor_parallel_size": 1,
        "pipeline_parallel_size": 1,
        "data_parallel_size": 1,
        "max_num_seqs": 1,
        "enforce_eager": True,
        "enable_prefix_caching": False,
        "generation_config": "vllm",
        "disable_log_stats": True,
        "progress_bar": False,
        "offline_mode": True,
    },
    "tokenizer": {
        "source": "same-local-model-directory",
        "local_files_only": True,
        "trust_remote_code": False,
        "chat_template": "local-template",
        "eos_token_id": EOS_TOKEN_ID,
        "chat_format": "one-user-message-with-generation-prompt",
        "pass_to_engine": "prompt-token-ids",
    },
    "request_options": {
        "tools": None,
        "tool_choice": "none",
        "parallel_tool_calls": False,
    },
    "sampling": _SAMPLING_SETTINGS,
    "postprocessing": {
        "result": "completion-text-and-token-counts",
        "decode": "vllm-request-output-text",
        "finish_reason": "vllm-output-finish-reason",
        "strip_whitespace": False,
        "remove_reasoning": False,
        "tools": "unsupported",
    },
}

TYPO_PREAMBLE = "You are Qwen, created by Alibaba Cloud. You are a helpful assistant."
TYPO_SETTINGS = {
    **SETTINGS,
    "tokenizer": {
        **SETTINGS["tokenizer"],
        "chat_format": "fixed-system-and-one-user-message-with-generation-prompt",
        "system_message": TYPO_PREAMBLE + "\n\n<cwd>\n/\n</cwd>",
    },
}

_DERIVED_SAMPLING_FIELDS = {
    "_all_stop_token_ids",
    "_bad_words_token_ids",
    "_real_n",
    "output_text_buffer_length",
}


def _validate_sampling_params(params: Any) -> None:
    """Reject every altered, normalized, or unsupported sampling option."""
    names = set(getattr(type(params), "__struct_fields__", ()))
    if not names:
        try:
            names = set(vars(params))
        except TypeError as exc:
            raise ValueError("vLLM did not provide inspectable sampling parameters") from exc

    for name, expected in _SAMPLING_EXPECTED.items():
        value = getattr(params, name, object())
        if value != expected:
            raise ValueError(f"vLLM sampling parameter {name} differs from the fixed profile")
    if getattr(params, "_all_stop_token_ids", None) != {EOS_TOKEN_ID, END_OF_TEXT_ID}:
        raise ValueError("vLLM effective stop token set differs from the fixed profile")
    unexpected = names - set(_SAMPLING_EXPECTED) - _DERIVED_SAMPLING_FIELDS - {"output_kind"}
    if unexpected:
        raise ValueError("vLLM supplied unsupported sampling parameters")

    output_kind = getattr(params, "output_kind", None)
    if getattr(output_kind, "name", None) != "FINAL_ONLY":
        raise ValueError("vLLM output kind differs from the fixed profile")


def _guard_scheduler(scheduler: Any) -> None:
    """Check params after vLLM defaults are applied and before scheduler admission."""
    original_add_seq_group = scheduler.add_seq_group

    def guarded_add_seq_group(seq_group: Any) -> Any:
        params = getattr(seq_group, "sampling_params", None)
        if params is None:
            raise ValueError("scheduler admission has no sampling parameters")
        _validate_sampling_params(params)
        if len(getattr(seq_group, "seqs", ())) != 1:
            raise ValueError("scheduler admission must contain exactly one sequence")
        if getattr(seq_group.seqs[0], "eos_token_id", None) != EOS_TOKEN_ID:
            raise ValueError("vLLM sequence EOS differs from the fixed profile")
        return original_add_seq_group(seq_group)

    scheduler.add_seq_group = guarded_add_seq_group


def _prepare_offline_environment() -> None:
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_DATASETS_OFFLINE"] = "1"
    os.environ["VLLM_NO_USAGE_STATS"] = "1"
    os.environ["VLLM_USE_V1"] = "0"


def _local_model_directory(model_path: str) -> Path:
    path = Path(model_path)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("model_path must be an existing local model directory")
    resolved = path.resolve(strict=True)
    required = ("config.json", "tokenizer_config.json", "generation_config.json")
    if any(not (resolved / filename).is_file() for filename in required):
        raise ValueError("model directory is missing required local Qwen files")
    return resolved


class Engine:
    """A single visible CUDA GPU serving one fixed-profile request at a time."""

    def __init__(self, model_path: str, *, typo: bool = False):
        self.settings = TYPO_SETTINGS if typo else SETTINGS
        _prepare_offline_environment()
        self.model_path = _local_model_directory(model_path)

        import torch

        if not torch.cuda.is_available() or torch.cuda.device_count() != 1:
            raise RuntimeError("Qwen engine requires exactly one visible CUDA device")

        from transformers import AutoTokenizer

        self.tokenizer = AutoTokenizer.from_pretrained(
            str(self.model_path),
            local_files_only=True,
            trust_remote_code=False,
            use_fast=True,
        )
        if not getattr(self.tokenizer, "chat_template", None):
            raise RuntimeError("local tokenizer has no approved chat template")

        import vllm
        from vllm import LLM

        if vllm.__version__ != VLLM_VERSION:
            raise RuntimeError(f"expected vLLM {VLLM_VERSION}")
        self.llm = LLM(
            model=str(self.model_path),
            tokenizer=str(self.model_path),
            tokenizer_mode="auto",
            trust_remote_code=False,
            dtype="bfloat16",
            device="cuda",
            max_model_len=MAX_MODEL_LEN,
            tensor_parallel_size=1,
            pipeline_parallel_size=1,
            data_parallel_size=1,
            distributed_executor_backend="uni",
            max_num_seqs=1,
            max_num_batched_tokens=MAX_MODEL_LEN,
            enforce_eager=True,
            enable_prefix_caching=False,
            generation_config="vllm",
            disable_log_stats=True,
            cpu_offload_gb=0,
            swap_space=0,
        )

        llm_engine = getattr(self.llm, "llm_engine", None)
        schedulers = getattr(llm_engine, "scheduler", None)
        if llm_engine is None or not isinstance(schedulers, list) or len(schedulers) != 1:
            raise RuntimeError("vLLM did not initialize one V0 scheduler")
        for scheduler in schedulers:
            _guard_scheduler(scheduler)
        self._last_finish_reason: str | None = None
        # Keep cold-start failures out of a buyer's first request path.
        self.generate("Synthetic startup warmup.")

    @property
    def last_finish_reason(self) -> str | None:
        """vLLM's exact finish reason for the most recent successful call."""
        return self._last_finish_reason

    def generate(self, prompt: str) -> tuple[str, int, int]:
        self._last_finish_reason = None
        if not isinstance(prompt, str) or not prompt:
            raise ValueError("prompt must be a non-empty string")

        try:
            messages = [{"role": "user", "content": prompt}]
            system = self.settings["tokenizer"].get("system_message")
            if system is not None:
                messages.insert(0, {"role": "system", "content": system})
            prompt_token_ids = self.tokenizer.apply_chat_template(
                messages,
                tokenize=True,
                add_generation_prompt=True,
            )
        except Exception as exc:
            raise ValueError("local chat template could not encode the prompt") from exc

        if hasattr(prompt_token_ids, "tolist"):
            prompt_token_ids = prompt_token_ids.tolist()
        if prompt_token_ids and isinstance(prompt_token_ids[0], list):
            if len(prompt_token_ids) != 1:
                raise ValueError("tokenizer returned multiple prompt sequences")
            prompt_token_ids = prompt_token_ids[0]
        if not isinstance(prompt_token_ids, list) or not prompt_token_ids:
            raise ValueError("tokenizer returned no prompt token ids")
        if len(prompt_token_ids) + MAX_TOKENS > MAX_MODEL_LEN:
            raise ValueError("prompt exceeds the fixed model context limit")

        from vllm import SamplingParams

        params = SamplingParams(**_SAMPLING_EXPECTED)
        outputs = self.llm.generate(
            {"prompt_token_ids": prompt_token_ids},
            params,
            use_tqdm=False,
        )
        if len(outputs) != 1 or len(outputs[0].outputs) != 1:
            raise RuntimeError("vLLM returned an unexpected number of completions")
        completion = outputs[0].outputs[0]
        output_text = completion.text
        output_token_ids = completion.token_ids
        finish_reason = completion.finish_reason
        if (not isinstance(output_text, str) or not isinstance(output_token_ids, (list, tuple))
                or not 0 < len(output_token_ids) <= MAX_TOKENS
                or any(type(token) is not int or token < 0 for token in output_token_ids)):
            raise RuntimeError("vLLM returned an invalid completion")
        if finish_reason not in ("stop", "length"):
            raise RuntimeError("vLLM returned an unknown completion finish reason")
        self._last_finish_reason = finish_reason
        return output_text, len(prompt_token_ids), len(output_token_ids)
