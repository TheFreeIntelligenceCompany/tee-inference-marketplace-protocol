"""Conformance checks for the opt-in local strict settings profile."""

from __future__ import annotations

from dataclasses import replace
import unittest
import secrets
import time
from typing import Any

from test_streaming_sse import _streaming_stack
from timp.provider import ProviderError
from timp.wire import canonical_request_job_id, voucher_to_dict

from timp.settings import (
    NormalizedSettings,
    SettingsValidationError,
    compare_settings,
    normalize_settings,
)


class NormalizeSettingsTests(unittest.TestCase):
    def test_defaults_are_explicit_and_canonical(self) -> None:
        settings = normalize_settings({"messages": [{"role": "user", "content": "hi"}]})

        self.assertEqual(
            settings.as_dict(),
            {
                "max_tokens": 256,
                "temperature": 0.0,
                "tool_choice": "none",
                "parallel_tool_calls": False,
                "tools": None,
            },
        )
        self.assertEqual(settings.canonical_json, normalize_settings({"messages": []}).canonical_json)
        self.assertEqual(len(settings.digest), 64)

    def test_tools_get_explicit_openai_compatible_defaults(self) -> None:
        tools = [{"type": "function", "function": {"name": "lookup"}}]

        settings = normalize_settings({"tools": tools}, tools=tools)

        self.assertEqual(settings.tool_choice, "auto")
        self.assertTrue(settings.parallel_tool_calls)

    def test_explicit_supported_settings_are_preserved(self) -> None:
        tools = [{"type": "function", "function": {"name": "lookup"}}]
        settings = normalize_settings(
            {
                "max_tokens": 73,
                "temperature": 0.4,
                "tool_choice": {"type": "function", "function": {"name": "lookup"}},
                "parallel_tool_calls": False,
                "tools": tools,
            },
            tools=tools,
        )

        self.assertEqual(settings.max_tokens, 73)
        self.assertEqual(settings.temperature, 0.4)
        self.assertEqual(settings.tool_choice["function"]["name"], "lookup")
        self.assertFalse(settings.parallel_tool_calls)

    def test_unsupported_or_unknown_parameters_reject(self) -> None:
        for payload in ({"top_p": 0.5}, {"stop": ["END"]}, {"temperature": float("nan")}, {"max_tokens": True}):
            with self.subTest(payload=payload), self.assertRaises(SettingsValidationError):
                normalize_settings(payload)

    def test_settings_ranges_and_provider_token_limit_are_enforced(self) -> None:
        for payload, limit in (({"temperature": 2.1}, 4096), ({"temperature": -0.1}, 4096), ({"max_tokens": 9}, 8)):
            with self.subTest(payload=payload, limit=limit), self.assertRaises(SettingsValidationError):
                normalize_settings(payload, max_token_limit=limit)

    def test_unrepresentable_temperature_raises_validation_error(self) -> None:
        with self.assertRaises(SettingsValidationError):
            normalize_settings({"temperature": 10**1000})

    def test_unhashable_named_tool_choice_raises_validation_error(self) -> None:
        tools = [{"type": "function", "function": {"name": "lookup"}}]
        with self.assertRaises(SettingsValidationError):
            normalize_settings(
                {
                    "tools": tools,
                    "tool_choice": {"type": "function", "function": {"name": ["lookup"]}},
                },
                tools=tools,
            )

    def test_tool_policy_rejects_invalid_combinations(self) -> None:
        with self.assertRaises(SettingsValidationError):
            normalize_settings({"tool_choice": "auto"})
        with self.assertRaises(SettingsValidationError):
            normalize_settings({"tools": [], "parallel_tool_calls": True}, tools=[])

    def test_realized_settings_must_match_authorized_settings_exactly(self) -> None:
        authorized = normalize_settings({"max_tokens": 32, "temperature": 0.25})
        compare_settings(authorized, authorized.as_dict())

        changed = {**authorized.as_dict(), "max_tokens": 31}
        with self.assertRaisesRegex(SettingsValidationError, "max_tokens"):
            compare_settings(authorized, changed)

    def test_tool_schemas_are_part_of_normalized_digest_and_realized_comparison(self) -> None:
        first_tools = [{"type": "function", "function": {"name": "lookup", "description": "first"}}]
        second_tools = [{"type": "function", "function": {"name": "lookup", "description": "second"}}]
        first = normalize_settings({"tools": first_tools}, tools=first_tools)
        second = normalize_settings({"tools": second_tools}, tools=second_tools)

        self.assertNotEqual(first.digest, second.digest)
        with self.assertRaisesRegex(SettingsValidationError, "tools"):
            compare_settings(first, {**first.as_dict(), "tools": second_tools})

    def test_settings_value_is_immutable(self) -> None:
        settings = normalize_settings({})
        self.assertIsInstance(settings, NormalizedSettings)
        with self.assertRaises((AttributeError, TypeError)):
            settings.max_tokens = 8  # type: ignore[misc]


class StrictAdmissionTests(unittest.TestCase):
    def test_both_admission_paths_reject_unsupported_parameters_before_reservation(self) -> None:
        for streaming in (False, True):
            with self.subTest(streaming=streaming), _streaming_stack() as fx:
                service = fx["service"]
                service.strict_settings = True
                wallet = fx["wallet"]
                channel = fx["channel_id"]
                messages = [{"role": "user", "content": "strict admission probe"}]
                salt = secrets.token_bytes(32)
                job_id = canonical_request_job_id(
                    salt, model=service.config.model_id, messages=messages, max_tokens=16
                )
                voucher, voucher_sig = wallet.authorize_job(
                    channel,
                    ceiling=500_000,
                    valid_until=int(time.time()) + 600,
                    job_id=job_id,
                )
                payload = {
                    "channel": "0x" + channel.hex(),
                    "voucher": voucher_to_dict(voucher),
                    "voucher_sig": "0x" + voucher_sig.hex(),
                    "reader_pk": "0x" + wallet.reader_public_key.hex(),
                    "request_salt": "0x" + salt.hex(),
                    "model": service.config.model_id,
                    "messages": messages,
                    "max_tokens": 16,
                    "top_p": 0.5,
                }

                with self.assertRaises(ProviderError) as raised:
                    if streaming:
                        service.handle_infer_stream(payload)
                    else:
                        service.handle_infer(payload)
                self.assertEqual(getattr(raised.exception, "code", None), "strict_settings_invalid")
                summary = fx["journal"].channel_summary(channel)
                self.assertIsNone(summary)

    def test_plain_and_tool_requests_reach_both_backends_with_normalized_settings(self) -> None:
        for streaming in (False, True):
            for with_tools in (False, True):
                with self.subTest(streaming=streaming, with_tools=with_tools), _streaming_stack() as fx:
                    service = fx["service"]
                    service.strict_settings = True
                    wallet = fx["wallet"]
                    channel = fx["channel_id"]
                    messages = [{"role": "user", "content": "strict valid request"}]
                    tools = (
                        [{"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}]
                        if with_tools
                        else None
                    )
                    salt = secrets.token_bytes(32)
                    commitment = {
                        "model": service.config.model_id,
                        "messages": messages,
                        "max_tokens": 16,
                    }
                    payload = {
                        "channel": "0x" + channel.hex(),
                        "reader_pk": "0x" + wallet.reader_public_key.hex(),
                        "request_salt": "0x" + salt.hex(),
                        "model": service.config.model_id,
                        "messages": messages,
                        "max_tokens": 16,
                    }
                    if tools is not None:
                        payload["tools"] = tools
                        payload["tool_choice"] = "auto"
                        payload["parallel_tool_calls"] = True
                        commitment.update(
                            tools=tools,
                            tool_choice="auto",
                            parallel_tool_calls=True,
                        )
                    voucher, signature = wallet.authorize_job(
                        channel,
                        ceiling=500_000,
                        valid_until=int(time.time()) + 600,
                        job_id=canonical_request_job_id(salt, **commitment),
                    )
                    payload.update(voucher=voucher_to_dict(voucher), voucher_sig="0x" + signature.hex())

                    backend = service.backend
                    original_generate = backend.generate
                    observed: list[Any] = []

                    def capture(request: Any) -> Any:
                        observed.append(request)
                        return original_generate(request)

                    backend.generate = capture
                    if streaming:
                        list(service.handle_infer_stream(payload))
                    else:
                        service.handle_infer(payload)

                    self.assertEqual(len(observed), 1)
                    self.assertEqual(observed[0].temperature, 0.0)
                    self.assertEqual(observed[0].max_tokens, 16)
                    self.assertEqual(observed[0].tools, tuple(tools) if tools else None)
                    self.assertEqual(observed[0].tool_choice, "auto" if with_tools else "none")
                    self.assertEqual(observed[0].parallel_tool_calls, with_tools)

    def test_both_admission_paths_reject_silent_token_clamping_before_generation(self) -> None:
        for streaming in (False, True):
            with self.subTest(streaming=streaming), _streaming_stack() as fx:
                service = fx["service"]
                service.strict_settings = True
                service.config = replace(service.config, max_output_tokens=8)
                wallet = fx["wallet"]
                channel = fx["channel_id"]
                messages = [{"role": "user", "content": "clamp rejection"}]
                salt = secrets.token_bytes(32)
                voucher, signature = wallet.authorize_job(
                    channel,
                    ceiling=500_000,
                    valid_until=int(time.time()) + 600,
                    job_id=canonical_request_job_id(
                        salt,
                        model=service.config.model_id,
                        messages=messages,
                        max_tokens=16,
                    ),
                )
                payload = {
                    "channel": "0x" + channel.hex(),
                    "voucher": voucher_to_dict(voucher),
                    "voucher_sig": "0x" + signature.hex(),
                    "reader_pk": "0x" + wallet.reader_public_key.hex(),
                    "request_salt": "0x" + salt.hex(),
                    "model": service.config.model_id,
                    "messages": messages,
                    "max_tokens": 16,
                }
                backend = service.backend
                backend.generate = lambda _request: self.fail("backend must not run")

                with self.assertRaises(ProviderError) as raised:
                    if streaming:
                        service.handle_infer_stream(payload)
                    else:
                        service.handle_infer(payload)
                self.assertEqual(raised.exception.code, "strict_settings_unavailable")
                self.assertIsNone(fx["journal"].channel_summary(channel))

    def test_authenticated_completed_stream_replays_after_new_token_cap_is_lowered(self) -> None:
        with _streaming_stack() as fx:
            service = fx["service"]
            service.strict_settings = True
            wallet = fx["wallet"]
            channel = fx["channel_id"]
            messages = [{"role": "user", "content": "completed strict replay"}]
            salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(
                salt,
                model=service.config.model_id,
                messages=messages,
                max_tokens=16,
            )
            voucher, signature = wallet.authorize_job(
                channel,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + channel.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + signature.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + salt.hex(),
                "model": service.config.model_id,
                "messages": messages,
                "max_tokens": 16,
            }

            backend = service.backend
            original_generate = backend.generate
            generated: list[Any] = []

            def capture(request: Any) -> Any:
                generated.append(request)
                return original_generate(request)

            backend.generate = capture
            first_result = list(service.handle_infer_stream(payload, idempotency_key="strict-replay"))
            self.assertEqual(len(generated), 1)
            self.assertTrue(first_result[-1].get("timp"))

            service.config = replace(service.config, max_output_tokens=8)
            replay_result = list(service.handle_infer_stream(payload, idempotency_key="strict-replay"))
            self.assertTrue(replay_result[-1].get("timp"))
            self.assertEqual(len(generated), 1)

            invalid_signature = bytes([signature[0] ^ 1]) + signature[1:]
            invalid_payload = {**payload, "voucher_sig": "0x" + invalid_signature.hex()}
            with self.assertRaises(ProviderError) as raised:
                service.handle_infer_stream(invalid_payload, idempotency_key="strict-replay")
            self.assertEqual(raised.exception.code, "invalid_voucher_signature")

            fresh_salt = secrets.token_bytes(32)
            fresh_job = canonical_request_job_id(
                fresh_salt,
                model=service.config.model_id,
                messages=messages,
                max_tokens=16,
            )
            fresh_voucher, fresh_signature = wallet.authorize_job(
                channel,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=fresh_job,
            )
            fresh_payload = {
                **payload,
                "request_salt": "0x" + fresh_salt.hex(),
                "voucher": voucher_to_dict(fresh_voucher),
                "voucher_sig": "0x" + fresh_signature.hex(),
            }
            with self.assertRaises(ProviderError) as raised:
                service.handle_infer_stream(fresh_payload, idempotency_key="fresh-request")
            self.assertEqual(raised.exception.code, "strict_settings_unavailable")
            self.assertEqual(len(generated), 1)

    def test_legacy_admission_still_ignores_unknown_engine_extensions(self) -> None:
        with _streaming_stack() as fx:
            # Strict behavior is disabled by default; legacy callers retain their
            # existing permissive parameter handling.
            service = fx["service"]
            wallet = fx["wallet"]
            channel = fx["channel_id"]
            messages = [{"role": "user", "content": "legacy settings probe"}]
            salt = secrets.token_bytes(32)
            voucher, signature = wallet.authorize_job(
                channel,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=canonical_request_job_id(
                    salt,
                    model=service.config.model_id,
                    messages=messages,
                    max_tokens=16,
                ),
            )
            result = service.handle_infer(
                {
                    "channel": "0x" + channel.hex(),
                    "voucher": voucher_to_dict(voucher),
                    "voucher_sig": "0x" + signature.hex(),
                    "reader_pk": "0x" + wallet.reader_public_key.hex(),
                    "request_salt": "0x" + salt.hex(),
                    "model": service.config.model_id,
                    "messages": messages,
                    "max_tokens": 16,
                    "top_p": 0.5,
                }
            )
            self.assertIn("envelope", result)


if __name__ == "__main__":
    unittest.main()
