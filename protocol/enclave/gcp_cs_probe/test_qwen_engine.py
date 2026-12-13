"""Focused tests for the fixed vLLM inference profile."""

import unittest
from enum import Enum
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from qwen_engine import Engine, SETTINGS, _guard_scheduler, _validate_sampling_params


class SamplingParams:
    def __init__(self, **values):
        self.__dict__.update(values)


class OutputKind(Enum):
    FINAL_ONLY = 1


def sampling(**changes):
    values = {
        "n": 1,
        "best_of": 1,
        "temperature": 0.0,
        "top_p": 1.0,
        "top_k": -1,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
        "frequency_penalty": 0.0,
        "presence_penalty": 0.0,
        "max_tokens": 32,
        "min_tokens": 0,
        "seed": None,
        "stop": [],
        "stop_token_ids": [151643],
        "include_stop_str_in_output": False,
        "ignore_eos": False,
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
        "bad_words": [],
        "extra_args": None,
        "output_text_buffer_length": 0,
        "_all_stop_token_ids": {151643, 151645},
        "_bad_words_token_ids": None,
        "_real_n": None,
        "output_kind": OutputKind.FINAL_ONLY,
    }
    values.update(changes)
    return SamplingParams(**values)


class Scheduler:
    def __init__(self):
        self.admitted = []

    def add_seq_group(self, group):
        self.admitted.append(group)


class Group:
    def __init__(self, params):
        self.sampling_params = params
        self.seqs = [SimpleNamespace(eos_token_id=151645)]


class FakeLLM:
    constructor_args = None
    requests = []

    def __init__(self, **kwargs):
        type(self).constructor_args = kwargs
        type(self).requests = []
        self.llm_engine = SimpleNamespace(scheduler=[Scheduler()])

    def generate(self, prompt, params, use_tqdm):
        params.output_kind = OutputKind.FINAL_ONLY
        self.llm_engine.scheduler[0].add_seq_group(Group(params))
        type(self).requests.append((prompt, use_tqdm))
        count = 32 if len(type(self).requests) > 1 else 2
        completion = SimpleNamespace(
            text="mock completion",
            token_ids=(1,) * count,
            finish_reason="length" if count == 32 else "stop",
        )
        return [SimpleNamespace(outputs=[completion])]


class FakeTokenizer:
    chat_template = "approved local template"

    def apply_chat_template(self, messages, *, tokenize, add_generation_prompt):
        if not tokenize or not add_generation_prompt:
            raise AssertionError("expected tokenized chat template with generation prompt")
        self.messages = messages
        return [11, 12, 13]


def runtime_modules(*, cuda_available=True, device_count=1):
    torch = ModuleType("torch")
    torch.cuda = SimpleNamespace(
        is_available=lambda: cuda_available,
        device_count=lambda: device_count,
    )
    transformers = ModuleType("transformers")
    transformers.AutoTokenizer = SimpleNamespace(
        from_pretrained=lambda *args, **kwargs: FakeTokenizer()
    )
    vllm = ModuleType("vllm")
    vllm.__version__ = "0.8.5"
    vllm.LLM = FakeLLM

    class FakeSamplingParams:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)
            self.output_kind = SimpleNamespace(name="CUMULATIVE")
            self.output_text_buffer_length = 0
            self._all_stop_token_ids = {151643, 151645}
            self._bad_words_token_ids = None
            self._real_n = None

    vllm.SamplingParams = FakeSamplingParams
    return {"torch": torch, "transformers": transformers, "vllm": vllm}


class SlottedSamplingParams:
    __slots__ = tuple(sampling().__dict__)
    __struct_fields__ = __slots__

    def __init__(self):
        for name, value in vars(sampling()).items():
            setattr(self, name, value)


class QwenEngineProfileTests(unittest.TestCase):
    def test_settings_are_fixed_greedy_single_sequence_and_32_tokens(self):
        self.assertEqual({key: SETTINGS["sampling"][key] for key in (
            "n", "best_of", "temperature", "top_p", "top_k", "min_p",
            "repetition_penalty", "frequency_penalty", "presence_penalty",
            "max_tokens",
        )}, {
            "n": 1,
            "best_of": 1,
            "temperature": 0.0,
            "top_p": 1.0,
            "top_k": -1,
            "min_p": 0.0,
            "repetition_penalty": 1.0,
            "frequency_penalty": 0.0,
            "presence_penalty": 0.0,
            "max_tokens": 32,
        })

    def test_normalized_profile_is_accepted(self):
        _validate_sampling_params(sampling())

    def test_msgspec_style_struct_fields_are_inspectable(self):
        _validate_sampling_params(SlottedSamplingParams())

    def test_normalized_mutations_and_unsupported_options_are_rejected(self):
        for change in (
            {"temperature": 0.2},
            {"top_k": 40},
            {"max_tokens": 31},
            {"n": 2},
            {"stop": ["secret"]},
            {"stop_token_ids": []},
            {"stop_token_ids": [151643, 7]},
            {"_all_stop_token_ids": {151645}},
            {"guided_decoding": object()},
            {"logits_processors": [object()]},
            {"new_unsupported_option": True},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                _validate_sampling_params(sampling(**change))

    def test_scheduler_guard_checks_post_normalization_before_admission(self):
        scheduler = Scheduler()
        _guard_scheduler(scheduler)
        group = Group(sampling(temperature=0.01))
        with self.assertRaises(ValueError):
            scheduler.add_seq_group(group)
        self.assertEqual(scheduler.admitted, [])

    def test_qwen_end_tokens_are_committed_and_checked(self):
        self.assertEqual(SETTINGS["tokenizer"]["eos_token_id"], 151645)
        self.assertEqual(SETTINGS["sampling"]["stop_token_ids"], [151643])
        scheduler = Scheduler()
        _guard_scheduler(scheduler)
        group = Group(sampling())
        group.seqs[0].eos_token_id = 151643
        with self.assertRaises(ValueError):
            scheduler.add_seq_group(group)
        self.assertFalse(scheduler.admitted)

    def test_scheduler_guard_admits_exact_profile(self):
        scheduler = Scheduler()
        _guard_scheduler(scheduler)
        group = Group(sampling())
        scheduler.add_seq_group(group)
        self.assertEqual(scheduler.admitted, [group])

    def test_import_and_settings_do_not_load_vllm(self):
        self.assertNotIn("vllm", sys.modules)
        self.assertEqual(SETTINGS["sampling"]["max_tokens"], 32)

    def test_last_finish_reason_is_read_only(self):
        engine = object.__new__(Engine)
        engine._last_finish_reason = "length"
        self.assertEqual(engine.last_finish_reason, "length")
        with self.assertRaises(AttributeError):
            engine.last_finish_reason = "stop"

    def test_mocked_local_engine_warmup_and_generation(self):
        FakeLLM.constructor_args = None
        FakeLLM.requests = []
        with TemporaryDirectory() as directory:
            model_dir = Path(directory)
            for filename in ("config.json", "tokenizer_config.json", "generation_config.json"):
                (model_dir / filename).write_text("{}", encoding="utf-8")
            with patch.dict(sys.modules, runtime_modules()):
                engine = Engine(str(model_dir))
                self.assertEqual(len(FakeLLM.requests), 1)  # synthetic startup warmup
                self.assertEqual(FakeLLM.constructor_args["device"], "cuda")
                self.assertEqual(FakeLLM.constructor_args["generation_config"], "vllm")
                self.assertFalse(FakeLLM.constructor_args["enable_prefix_caching"])
                self.assertEqual(engine.generate("synthetic test prompt"),
                                 ("mock completion", 3, 32))
                self.assertEqual(engine.last_finish_reason, "length")
                prompt, use_tqdm = FakeLLM.requests[-1]
                self.assertEqual(prompt, {"prompt_token_ids": [11, 12, 13]})
                self.assertFalse(use_tqdm)

    def test_typo_system_message_is_both_committed_and_rendered(self):
        from qwen_engine import TYPO_SETTINGS
        with TemporaryDirectory() as directory:
            model_dir = Path(directory)
            for filename in ("config.json", "tokenizer_config.json", "generation_config.json"):
                (model_dir / filename).write_text("{}", encoding="utf-8")
            with patch.dict(sys.modules, runtime_modules()):
                engine = Engine(str(model_dir), typo=True)
                engine.generate("test")
                self.assertEqual(engine.settings, TYPO_SETTINGS)
                self.assertNotEqual(engine.settings, SETTINGS)
                self.assertEqual(engine.tokenizer.messages, [
                    dict(role="system", content=TYPO_SETTINGS["tokenizer"]["system_message"]),
                    dict(role="user", content="test")])

    def test_mocked_cpu_only_runtime_is_rejected(self):
        with TemporaryDirectory() as directory:
            model_dir = Path(directory)
            for filename in ("config.json", "tokenizer_config.json", "generation_config.json"):
                (model_dir / filename).write_text("{}", encoding="utf-8")
            with patch.dict(sys.modules, runtime_modules(cuda_available=False, device_count=0)):
                with self.assertRaisesRegex(RuntimeError, "visible CUDA device"):
                    Engine(str(model_dir))


if __name__ == "__main__":
    unittest.main()
