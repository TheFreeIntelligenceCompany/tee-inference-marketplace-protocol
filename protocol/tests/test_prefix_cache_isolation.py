"""Unit tests for per-buyer isolated prefix caching (vLLM cache_salt + fail-closed guard)."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "timp"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "enclave"))

import verified_loader
from timp.provider import (
    DeterministicDevBackend,
    InferenceRequest,
    OpenAICompatBackend,
    ProviderConfig,
    ProviderService,
    _build_service_from_env,
)


class PrefixCacheIsolationTests(unittest.TestCase):
    def test_verified_loader_defaults_to_no_prefix_caching(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TIMP_PREFIX_CACHING_ENABLED", None)
            argv, _ = verified_loader._engine_invocation(pathlib.Path("/tmp/model"))
        self.assertIn("--no-enable-prefix-caching", argv)
        self.assertNotIn("--enable-prefix-caching", argv)

    def test_verified_loader_enables_prefix_caching_when_opted_in(self) -> None:
        with mock.patch.dict(os.environ, {"TIMP_PREFIX_CACHING_ENABLED": "1"}, clear=False):
            argv, _ = verified_loader._engine_invocation(pathlib.Path("/tmp/model"))
        self.assertIn("--enable-prefix-caching", argv)
        self.assertNotIn("--no-enable-prefix-caching", argv)

    def test_verified_loader_deepseek_abliterated_profile_and_dual_model_flags(self) -> None:
        env = {
            "TIMP_MODEL_PROFILE": "deepseek-r1-32b-abliterated",
            "TIMP_PREFIX_CACHING_ENABLED": "1",
            "TIMP_VLLM_PORT": "8001",
            "TIMP_GPU_MEMORY_UTILIZATION": "0.42",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            argv, _ = verified_loader._engine_invocation(pathlib.Path("/tmp/ds-model"))
        self.assertIn("huihui-ai/DeepSeek-R1-Distill-Qwen-32B-abliterated", argv)
        self.assertIn("--enable-prefix-caching", argv)
        self.assertIn("--quantization", argv)
        self.assertIn("fp8", argv)
        self.assertIn("8001", argv)
        self.assertIn("--gpu-memory-utilization", argv)
        self.assertIn("0.42", argv)

    def test_provider_refuses_unsalted_prefix_caching(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {
                "TIMP_BACKEND": "dev",
                "TIMP_SIGNER_MODE": "dev",
                "TIMP_DATA_DIR": td,
                "TIMP_OUTBOX_TOKEN": "test-token",
                "TIMP_PREFIX_CACHING_ENABLED": "1",
                "TIMP_SEND_CACHE_SALT": "0",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                with self.assertRaisesRegex(ValueError, "TIMP_SEND_CACHE_SALT=1"):
                    _build_service_from_env()

    def test_effective_cache_salt_isolates_buyers_and_repeats_for_same_buyer(self) -> None:
        buyer_a = "0x1111111111111111111111111111111111111111"
        buyer_b = "0x2222222222222222222222222222222222222222"
        model = "Qwen/Qwen4-35B-A3B-FP8"

        svc = object.__new__(ProviderService)
        svc._cache_salt_secret = b"\xaa" * 32

        salt_a_1 = svc._derive_effective_cache_salt(buyer_a, model, "session-1")
        salt_a_2 = svc._derive_effective_cache_salt(buyer_a, model, "session-1")
        salt_b_1 = svc._derive_effective_cache_salt(buyer_b, model, "session-1")

        self.assertEqual(salt_a_1, salt_a_2)
        self.assertNotEqual(salt_a_1, salt_b_1)

        # DeterministicDevBackend simulates vLLM prefix caching keyed by cache_salt:
        backend = DeterministicDevBackend(model_id=model)
        shared_msgs = (
            {"role": "system", "content": "You are a helpful confidential coding assistant. " * 20},
            {"role": "user", "content": "Explain TDX."},
        )
        r_a1 = backend.generate(InferenceRequest(model=model, messages=shared_msgs, max_tokens=32, cache_salt=salt_a_1, tenant=buyer_a))
        r_a2 = backend.generate(InferenceRequest(model=model, messages=shared_msgs, max_tokens=32, cache_salt=salt_a_2, tenant=buyer_a))
        r_b1 = backend.generate(InferenceRequest(model=model, messages=shared_msgs, max_tokens=32, cache_salt=salt_b_1, tenant=buyer_b))

        self.assertEqual(r_a1.counts.cached, 0)
        self.assertGreater(r_a2.counts.cached, 0)
        self.assertEqual(r_b1.counts.cached, 0)

    def test_openai_backend_forwards_cache_salt_only_when_enabled(self) -> None:
        captured: list[dict] = []

        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, *_):
                return b'{"model":"Qwen/Qwen4-35B-A3B-FP8","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":6}}}'

        def _fake_urlopen(req, timeout=None):
            import json
            captured.append(json.loads(req.data.decode("utf-8")))
            return _FakeResp()

        req = InferenceRequest(
            model="Qwen/Qwen4-35B-A3B-FP8",
            messages=({"role": "user", "content": "hi"},),
            max_tokens=16,
            cache_salt="opaque-buyer-salt",
        )
        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            b_on = OpenAICompatBackend("http://127.0.0.1:8000", send_cache_salt=True)
            res = b_on.generate(req)
            self.assertEqual(res.counts.cached, 6)
            self.assertEqual(captured[-1].get("cache_salt"), "opaque-buyer-salt")

            b_off = OpenAICompatBackend("http://127.0.0.1:8000", send_cache_salt=False)
            b_off.generate(req)
            self.assertNotIn("cache_salt", captured[-1])


if __name__ == "__main__":
    unittest.main()
