"""Unit and Hypothesis property-based tests for `timp.wire` prompt estimation and ceiling bounds."""

from __future__ import annotations

import json
from typing import Any
import unittest

from hypothesis import given, settings, strategies as st

from timp.wire import (
    IMAGE_URL_CEILING_TOKENS,
    OUTPUT_CEILING_SAFETY_MARGIN,
    PROMPT_CEILING_SAFETY_MARGIN,
    PROMPT_CONVERSATION_OVERHEAD_TOKENS,
    PROMPT_MESSAGE_OVERHEAD_TOKENS,
    RATE_DENOMINATOR,
    MeterCounts,
    compute_charge,
    compute_worst_case_ceiling,
    estimate_prompt_tokens,
)


def _collect_string_utf8_bytes(value: Any) -> int:
    """Sum exact UTF-8 byte lengths of all string leaves (excluding structural overhead)."""
    if isinstance(value, str):
        return len(value.encode("utf-8", errors="replace"))
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, dict):
        return sum(
            _collect_string_utf8_bytes(k) + _collect_string_utf8_bytes(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return sum(_collect_string_utf8_bytes(item) for item in value)
    return 0


_UINT32_MAX = (1 << 32) - 1

_TEXT_STRATEGY = st.text(min_size=0, max_size=120)
_ROLE_STRATEGY = st.sampled_from(["system", "user", "assistant", "tool", "developer"])
_RATE_STRATEGY = st.tuples(
    st.integers(min_value=0, max_value=_UINT32_MAX),
    st.integers(min_value=0, max_value=_UINT32_MAX),
    st.integers(min_value=0, max_value=_UINT32_MAX),
    st.integers(min_value=0, max_value=_UINT32_MAX),
)

_MULTIMODAL_PART_STRATEGY = st.one_of(
    st.fixed_dictionaries({"type": st.just("text"), "text": _TEXT_STRATEGY}),
    st.fixed_dictionaries(
        {
            "type": st.just("image_url"),
            "image_url": st.fixed_dictionaries({"url": _TEXT_STRATEGY}),
        }
    ),
    st.fixed_dictionaries(
        {
            "type": st.just("input_audio"),
            "input_audio": st.fixed_dictionaries({"data": _TEXT_STRATEGY, "format": st.just("wav")}),
        }
    ),
)

_TOOL_CALL_STRATEGY = st.fixed_dictionaries(
    {
        "id": _TEXT_STRATEGY,
        "type": st.just("function"),
        "function": st.fixed_dictionaries(
            {
                "name": _TEXT_STRATEGY,
                "arguments": _TEXT_STRATEGY,
            }
        ),
    }
)


@st.composite
def _message_strategy(draw: st.DrawFn) -> dict[str, Any]:
    msg: dict[str, Any] = {
        "role": draw(_ROLE_STRATEGY),
        "content": draw(
            st.one_of(
                _TEXT_STRATEGY,
                st.none(),
                st.lists(_MULTIMODAL_PART_STRATEGY, min_size=0, max_size=4),
            )
        ),
    }
    if draw(st.booleans()):
        msg["name"] = draw(_TEXT_STRATEGY)
    if draw(st.booleans()):
        msg["tool_calls"] = draw(st.lists(_TOOL_CALL_STRATEGY, min_size=0, max_size=3))
    if draw(st.booleans()):
        msg["tool_call_id"] = draw(_TEXT_STRATEGY)
    if draw(st.booleans()):
        msg["reasoning_content"] = draw(_TEXT_STRATEGY)
    return msg


_MESSAGES_STRATEGY = st.lists(_message_strategy(), min_size=0, max_size=8)


class TestEstimatePromptTokensAndCeiling(unittest.TestCase):
    def test_english_prompt_dominates_utf8_bytes_and_framing(self) -> None:
        messages = [
            {"role": "system", "content": "You are a concise assistant."},
            {"role": "user", "content": "Explain zero-knowledge proofs in two sentences."},
        ]
        est = estimate_prompt_tokens(messages)
        raw_bytes = sum(_collect_string_utf8_bytes(m) for m in messages)
        min_expected = (
            PROMPT_CONVERSATION_OVERHEAD_TOKENS
            + len(messages) * PROMPT_MESSAGE_OVERHEAD_TOKENS
            + raw_bytes
        )
        self.assertGreaterEqual(est, min_expected)

    def test_cjk_prompt_dominates_utf8_bytes(self) -> None:
        # No spaces: word-count heuristic sees 1 word, bytes//3 underestimates worst-case BPE.
        cjk_text = "人工智能推理市场协议在可信执行环境中实现可验证计费与原子结算" * 5
        messages = [{"role": "user", "content": cjk_text}]
        utf8_len = len(cjk_text.encode("utf-8"))
        self.assertEqual(len(cjk_text.split()), 1)
        self.assertGreater(utf8_len, len(cjk_text) * 2)

        est = estimate_prompt_tokens(messages)
        self.assertGreaterEqual(
            est,
            utf8_len + PROMPT_CONVERSATION_OVERHEAD_TOKENS + PROMPT_MESSAGE_OVERHEAD_TOKENS,
        )

    def test_emoji_and_zwj_sequences_dominate_utf8_bytes(self) -> None:
        # 4-byte emojis and multi-codepoint ZWJ sequences.
        emoji_text = "🚀🔥💯🎉👨‍👩‍👧‍👦🏳️‍🌈👩🏽‍💻" * 10
        messages = [{"role": "user", "content": emoji_text}]
        utf8_len = len(emoji_text.encode("utf-8"))

        est = estimate_prompt_tokens(messages)
        self.assertGreaterEqual(
            est,
            utf8_len + PROMPT_CONVERSATION_OVERHEAD_TOKENS + PROMPT_MESSAGE_OVERHEAD_TOKENS,
        )

    def test_dense_json_and_code_dominate_utf8_bytes(self) -> None:
        dense_json = json.dumps(
            {
                "id": "0xdeadbeef",
                "items": [{"k": i, "v": [i, i + 1], "ok": i % 2 == 0} for i in range(25)],
            },
            separators=(",", ":"),
        )
        dense_code = (
            "fn f<T:Copy>(x:&[T])->usize{x.iter().enumerate().map(|(i,_)|i^0xff).sum()}\n" * 6
        )
        messages = [
            {"role": "user", "content": dense_json},
            {"role": "user", "content": dense_code},
        ]
        raw_bytes = len(dense_json.encode("utf-8")) + len(dense_code.encode("utf-8"))
        est = estimate_prompt_tokens(messages)
        self.assertGreaterEqual(
            est,
            raw_bytes + PROMPT_CONVERSATION_OVERHEAD_TOKENS + 2 * PROMPT_MESSAGE_OVERHEAD_TOKENS,
        )

    def test_multimodal_list_content_accounts_for_all_parts(self) -> None:
        text_only = [
            {
                "role": "user",
                "content": [{"type": "text", "text": "Describe this image."}],
            }
        ]
        with_image = [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Describe this image."},
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": "data:image/png;base64," + ("A" * 256),
                            "detail": "high",
                        },
                    },
                ],
            }
        ]
        est_text = estimate_prompt_tokens(text_only)
        est_img = estimate_prompt_tokens(with_image)
        self.assertGreater(est_img, est_text + 256)

    def test_short_image_url_adds_conservative_vision_token_floor(self) -> None:
        self.assertEqual(IMAGE_URL_CEILING_TOKENS, 1600)
        text_only = [
            {
                "role": "user",
                "content": [{"type": "text", "text": "Hi"}],
            }
        ]
        one_image = [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Hi"},
                    {"type": "image_url", "image_url": {"url": "https://a.co/1.png", "detail": "high"}},
                ],
            }
        ]
        two_images = [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Hi"},
                    {"type": "image_url", "image_url": {"url": "https://a.co/1.png", "detail": "high"}},
                    {"type": "image_url", "image_url": {"url": "https://a.co/2.png", "detail": "high"}},
                ],
            }
        ]
        est_text = estimate_prompt_tokens(text_only)
        est_one = estimate_prompt_tokens(one_image)
        est_two = estimate_prompt_tokens(two_images)
        self.assertGreaterEqual(est_one - est_text, IMAGE_URL_CEILING_TOKENS)
        self.assertGreaterEqual(est_two - est_text, 2 * IMAGE_URL_CEILING_TOKENS)

    def test_all_message_fields_included(self) -> None:
        base_msg: dict[str, Any] = {"role": "assistant", "content": None}
        base_est = estimate_prompt_tokens([base_msg])

        enriched_msg: dict[str, Any] = {
            "role": "assistant",
            "name": "planner_agent",
            "content": None,
            "reasoning_content": "Let me call the weather tool for 東京 first.",
            "tool_calls": [
                {
                    "id": "call_abc123",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": '{"city":"東京","units":"celsius"}',
                    },
                }
            ],
            "custom_meta": {"trace_id": "trace-9999"},
        }
        enriched_est = estimate_prompt_tokens([enriched_msg])
        extra_bytes = (
            _collect_string_utf8_bytes(enriched_msg) - _collect_string_utf8_bytes(base_msg)
        )
        self.assertGreater(enriched_est, base_est + extra_bytes)

    def test_multi_turn_deepseek_chat_template_framing(self) -> None:
        messages = [
            {"role": "system", "content": "Be precise."},
            {"role": "user", "content": "Compute 2+2."},
            {
                "role": "assistant",
                "reasoning_content": "2 plus 2 equals 4.",
                "content": "4",
            },
            {"role": "user", "content": "Now in 日本語 with emoji 🎯."},
        ]
        # Simulated rendered DeepSeek-R1/V3 chat template string.
        rendered = (
            "<｜begin▁of▁sentence｜>Be precise."
            "<｜User｜>Compute 2+2."
            "<｜Assistant｜><think>\n2 plus 2 equals 4.\n</think>\n4<｜end▁of▁sentence｜>"
            "<｜User｜>Now in 日本語 with emoji 🎯."
            "<｜Assistant｜><think>\n"
        )
        est = estimate_prompt_tokens(messages)
        # Even if every single UTF-8 byte of the rendered template were 1 token, est bounds it.
        self.assertGreaterEqual(est, len(rendered.encode("utf-8")))

    def test_ceiling_dominates_compute_charge_for_all_bucket_splits(self) -> None:
        messages = [
            {"role": "system", "content": "System prompt"},
            {"role": "user", "content": "Hello 世界 🚀 {\"x\":1}"},
        ]
        max_tokens = 256
        rate_profiles = [
            (3_000_000, 1_000_000, 2_000_000, 4_000_000),
            (1_000_000, 5_000_000, 6_000_000, 2_000_000),  # cached > uncached, visible > reasoning
            (0, 0, 0, 0),
            (1, 1, 1, 1),
            (_UINT32_MAX, _UINT32_MAX, _UINT32_MAX, _UINT32_MAX),
        ]
        prompt_bound = estimate_prompt_tokens(messages) + PROMPT_CEILING_SAFETY_MARGIN
        out_bound = max_tokens + OUTPUT_CEILING_SAFETY_MARGIN

        for rates in rate_profiles:
            ceiling = compute_worst_case_ceiling(messages, max_tokens, rates)
            for uncached, cached in [
                (prompt_bound, 0),
                (0, prompt_bound),
                (prompt_bound // 2, prompt_bound - prompt_bound // 2),
            ]:
                for visible, reasoning in [
                    (out_bound, 0),
                    (0, out_bound),
                    (out_bound // 2, out_bound - out_bound // 2),
                ]:
                    counts = MeterCounts(
                        uncached=uncached,
                        cached=cached,
                        visible=visible,
                        reasoning=reasoning,
                    )
                    charge = compute_charge(counts, rates)
                    self.assertLessEqual(charge, ceiling)

    def test_ceiling_handles_zero_rates_and_custom_prompt_estimator(self) -> None:
        messages = [{"role": "user", "content": "hi"}]
        self.assertEqual(compute_worst_case_ceiling(messages, 16, (0, 0, 0, 0)), 1)

        rates = (1_000_000, 500_000, 2_000_000, 2_000_000)
        ceiling = compute_worst_case_ceiling(
            messages,
            10,
            rates,
            prompt_estimator=lambda _msgs: 100,
        )
        expected_num = (100 + PROMPT_CEILING_SAFETY_MARGIN) * 1_000_000 + (
            10 + OUTPUT_CEILING_SAFETY_MARGIN
        ) * 2_000_000
        expected = (expected_num + RATE_DENOMINATOR - 1) // RATE_DENOMINATOR
        self.assertEqual(ceiling, expected)

    def test_input_validation(self) -> None:
        messages = [{"role": "user", "content": "hi"}]
        rates = (1_000, 500, 2_000, 3_000)

        for bad_max_tokens in (0, -1, True, False, "10"):
            with self.assertRaises(ValueError):
                compute_worst_case_ceiling(messages, bad_max_tokens, rates)  # type: ignore[arg-type]

        for bad_rates in (
            (1, 2, 3),
            (1, 2, 3, 4, 5),
            (-1, 0, 0, 0),
            (True, 0, 0, 0),
            (_UINT32_MAX + 1, 0, 0, 0),
        ):
            with self.assertRaises(ValueError):
                compute_worst_case_ceiling(messages, 10, bad_rates)  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            estimate_prompt_tokens(["not-a-dict"])  # type: ignore[list-item]

        with self.assertRaises(ValueError):
            compute_worst_case_ceiling(
                messages,
                10,
                rates,
                prompt_estimator=lambda _m: True,  # type: ignore[arg-type,return-value]
            )

    def test_deeply_nested_payload_no_recursion_error(self) -> None:
        nested: Any = "leaf"
        for _ in range(1500):
            nested = {"a": [nested]}
        est = estimate_prompt_tokens([{"role": "user", "content": nested}])
        self.assertGreater(est, 1500 * 6)

    def test_lone_surrogates_handled_safely(self) -> None:
        messages = [{"role": "user", "content": "bad\ud800surrogate\udfff"}]
        est = estimate_prompt_tokens(messages)
        self.assertGreater(est, PROMPT_CONVERSATION_OVERHEAD_TOKENS + PROMPT_MESSAGE_OVERHEAD_TOKENS)

    def test_dict_key_order_invariance(self) -> None:
        m1 = [{"role": "user", "content": "hello", "name": "alice"}]
        m2 = [{"name": "alice", "content": "hello", "role": "user"}]
        self.assertEqual(estimate_prompt_tokens(m1), estimate_prompt_tokens(m2))
        rates = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
        self.assertEqual(
            compute_worst_case_ceiling(m1, 64, rates),
            compute_worst_case_ceiling(m2, 64, rates),
        )

    def test_ceiling_rejects_uint128_overflow_and_buyer_reexports_wire(self) -> None:
        from timp import buyer

        self.assertIs(buyer.estimate_prompt_tokens, estimate_prompt_tokens)
        self.assertIs(buyer.compute_worst_case_ceiling, compute_worst_case_ceiling)
        with self.assertRaises(ValueError):
            compute_worst_case_ceiling(
                [{"role": "user", "content": "hi"}],
                1 << 128,
                (1_000_000, 1_000_000, 1_000_000, 1_000_000),
            )


class TestWireCeilingFuzz(unittest.TestCase):
    @settings(max_examples=120, deadline=None)
    @given(messages=_MESSAGES_STRATEGY)
    def test_fuzz_prompt_tokens_dominates_all_field_utf8_bytes(
        self, messages: list[dict[str, Any]]
    ) -> None:
        est = estimate_prompt_tokens(messages)
        raw_bytes = sum(_collect_string_utf8_bytes(m) for m in messages)
        min_bound = (
            PROMPT_CONVERSATION_OVERHEAD_TOKENS
            + len(messages) * PROMPT_MESSAGE_OVERHEAD_TOKENS
            + raw_bytes
        )
        self.assertGreaterEqual(est, min_bound)

    @settings(max_examples=120, deadline=None)
    @given(
        base_text=_TEXT_STRATEGY,
        extra_text=st.text(min_size=1, max_size=64),
        max_tokens=st.integers(min_value=1, max_value=100_000),
        rates=_RATE_STRATEGY,
    )
    def test_fuzz_monotonic_in_content_append(
        self,
        base_text: str,
        extra_text: str,
        max_tokens: int,
        rates: tuple[int, int, int, int],
    ) -> None:
        m1 = [{"role": "user", "content": base_text}]
        m2 = [{"role": "user", "content": base_text + extra_text}]
        self.assertGreater(estimate_prompt_tokens(m2), estimate_prompt_tokens(m1))
        self.assertGreaterEqual(
            compute_worst_case_ceiling(m2, max_tokens, rates),
            compute_worst_case_ceiling(m1, max_tokens, rates),
        )

    @settings(max_examples=120, deadline=None)
    @given(
        messages=_MESSAGES_STRATEGY,
        extra_msg=_message_strategy(),
        max_tokens=st.integers(min_value=1, max_value=100_000),
        rates=_RATE_STRATEGY,
    )
    def test_fuzz_monotonic_in_additional_message(
        self,
        messages: list[dict[str, Any]],
        extra_msg: dict[str, Any],
        max_tokens: int,
        rates: tuple[int, int, int, int],
    ) -> None:
        extended = [*messages, extra_msg]
        self.assertGreater(estimate_prompt_tokens(extended), estimate_prompt_tokens(messages))
        self.assertGreaterEqual(
            compute_worst_case_ceiling(extended, max_tokens, rates),
            compute_worst_case_ceiling(messages, max_tokens, rates),
        )

    @settings(max_examples=120, deadline=None)
    @given(
        messages=_MESSAGES_STRATEGY,
        max_tokens=st.integers(min_value=1, max_value=100_000),
        extra_tokens=st.integers(min_value=0, max_value=10_000),
        rates=_RATE_STRATEGY,
        rate_bump=st.tuples(
            st.integers(min_value=0, max_value=1_000_000),
            st.integers(min_value=0, max_value=1_000_000),
            st.integers(min_value=0, max_value=1_000_000),
            st.integers(min_value=0, max_value=1_000_000),
        ),
    )
    def test_fuzz_monotonic_in_max_tokens_and_rates(
        self,
        messages: list[dict[str, Any]],
        max_tokens: int,
        extra_tokens: int,
        rates: tuple[int, int, int, int],
        rate_bump: tuple[int, int, int, int],
    ) -> None:
        c1 = compute_worst_case_ceiling(messages, max_tokens, rates)
        c2 = compute_worst_case_ceiling(messages, max_tokens + extra_tokens, rates)
        self.assertGreaterEqual(c2, c1)

        bumped_rates = tuple(min(_UINT32_MAX, r + b) for r, b in zip(rates, rate_bump))
        c3 = compute_worst_case_ceiling(messages, max_tokens, bumped_rates)
        self.assertGreaterEqual(c3, c1)

    @settings(max_examples=120, deadline=None)
    @given(
        messages=_MESSAGES_STRATEGY,
        max_tokens=st.integers(min_value=1, max_value=100_000),
        rates=_RATE_STRATEGY,
        in_frac=st.floats(min_value=0.0, max_value=1.0),
        out_frac=st.floats(min_value=0.0, max_value=1.0),
    )
    def test_fuzz_ceiling_always_bounds_actual_charge(
        self,
        messages: list[dict[str, Any]],
        max_tokens: int,
        rates: tuple[int, int, int, int],
        in_frac: float,
        out_frac: float,
    ) -> None:
        prompt_bound = estimate_prompt_tokens(messages) + PROMPT_CEILING_SAFETY_MARGIN
        out_bound = max_tokens + OUTPUT_CEILING_SAFETY_MARGIN
        uncached = int(prompt_bound * in_frac)
        cached = prompt_bound - uncached
        visible = int(out_bound * out_frac)
        reasoning = out_bound - visible

        counts = MeterCounts(
            uncached=uncached,
            cached=cached,
            visible=visible,
            reasoning=reasoning,
        )
        charge = compute_charge(counts, rates)
        ceiling = compute_worst_case_ceiling(messages, max_tokens, rates)
        self.assertLessEqual(charge, ceiling)


if __name__ == "__main__":
    unittest.main()
