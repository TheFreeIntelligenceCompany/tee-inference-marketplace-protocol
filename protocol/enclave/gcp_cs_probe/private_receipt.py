"""Private-chat payment receipts for the isolated Confidential Space demo.

The module has no provider, wallet-file, network, model-runtime, or attestation
dependencies. A measured caller supplies its approved identities, settings,
keys, and a synchronous callback that returns one complete final result. Chat
data and the full result remain inside the buyer-encrypted execution package.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address

from timp.execution_evidence import (
    FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES,
    SignedExecutionStatement,
    create_job_commitment,
    decode_fixed_execution_package_v2,
    decode_execution_package,
    encode_fixed_execution_package_v2,
    encode_execution_package,
    encrypted_fixed_execution_package_v2_size,
    encrypted_execution_package_size,
    sign_execution_statement,
    verify_execution_statement,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    MAX_PACKAGE,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    channel_id,
    compute_charge,
    compute_worst_case_ceiling,
    decrypt_delivery,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
    terms_from_dict,
    verify_receipt,
    verify_voucher,
    voucher_from_dict,
)

CHAIN_ID = 84532
CONTRACT = "0xA54538446Add7a6cCbb62087eA9a433eA712806e"
RATES = (1_000_000, 0, 2_000_000, 0)
DEPOSIT = 10_000
SELLER = "0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1"
MAX_CONTEXT_TOKENS = 4096
_SETTINGS_FIELDS = {"profile", "generation", "tls_sha256", "isolation", "privacy"}
_PAYLOAD_FIELDS = {
    "chat", "salt", "terms", "voucher", "voucher_sig", "settings",
    "buyer", "channel_salt", "deposit",
}
_USAGE_FIELDS = {"uncached", "cached", "visible", "reasoning"}
_SAMPLING_FIELDS = {
    "n", "best_of", "presence_penalty", "frequency_penalty",
    "repetition_penalty", "temperature", "top_p", "top_k", "min_p",
    "seed", "stop", "stop_token_ids", "bad_words",
    "include_stop_str_in_output", "ignore_eos", "max_tokens", "min_tokens",
    "logprobs", "prompt_logprobs", "detokenize", "skip_special_tokens",
    "spaces_between_special_tokens", "truncate_prompt_tokens",
    "guided_decoding", "logit_bias", "allowed_token_ids", "extra_args",
    "logits_processors", "output_kind",
}
_GENERATION_RE = re.compile(r"[0-9a-f]{64}\Z")
_TLS_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_UINT32_MAX = (1 << 32) - 1
_POLICY_DOMAIN = b"TIMP/PrivateChatReceiptPolicy/v1\x00"
_JOB_DOMAIN = b"TIMP/PrivateChatJob/v1\x00"
_FIXED_DELIVERY_V2 = {
    "format": "fixed-v2",
    "encrypted_bytes": FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES,
}


def _now() -> int:
    return int(time.time())


def _hex_bytes(value: Any, name: str, length: int | None = None) -> bytes:
    if not isinstance(value, str) or value.startswith(("0x", "0X")) or len(value) % 2:
        raise ValueError(f"{name} must be unprefixed even-length hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} is invalid hex") from exc
    if length is not None and len(raw) != length:
        raise ValueError(f"{name} must be {length} bytes")
    return raw


def _check_json(value: Any, name: str) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{name} must be finite JSON data")
        return
    if isinstance(value, list):
        for item in value:
            _check_json(item, name)
        return
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ValueError(f"{name} must use string object keys")
        for item in value.values():
            _check_json(item, name)
        return
    raise ValueError(f"{name} must be JSON data")


def _canonical_json(value: Any, name: str) -> bytes:
    _check_json(value, name)
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError(f"{name} must be canonical JSON data") from exc


def _canonical_object(value: Any, name: str) -> tuple[dict[str, Any], bytes]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a string-keyed object")
    encoded = _canonical_json(dict(value), name)
    copied = json.loads(encoded)
    if not isinstance(copied, dict):  # pragma: no cover - guarded by Mapping above
        raise ValueError(f"{name} must be an object")
    return copied, encoded


def _settings(value: Any) -> tuple[dict[str, Any], bytes, bytes, int]:
    copied, encoded = _canonical_object(value, "settings")
    if set(copied) != _SETTINGS_FIELDS:
        raise ValueError("settings must contain profile, generation, TLS, isolation, and privacy")
    generation = copied["generation"]
    if not isinstance(generation, str) or not _GENERATION_RE.fullmatch(generation):
        raise ValueError("generation must be 32-byte lowercase hex")
    generation_bytes = bytes.fromhex(generation)
    generation_number = int.from_bytes(generation_bytes[:8], "big")
    if generation_number == 0:
        raise ValueError("generation must have a nonzero uint64 prefix")
    tls_hash = copied["tls_sha256"]
    if not isinstance(tls_hash, str) or not _TLS_SHA256_RE.fullmatch(tls_hash):
        raise ValueError("tls_sha256 must be a 32-byte lowercase SHA-256 hex digest")
    profile = copied["profile"]
    if not isinstance(profile, dict) or not isinstance(profile.get("sampling"), dict):
        raise ValueError("profile must include a sampling object")
    sampling = profile["sampling"]
    unknown = set(sampling) - _SAMPLING_FIELDS
    if unknown:
        raise ValueError("profile contains unsupported sampling fields")
    max_tokens = sampling.get("max_tokens")
    if type(max_tokens) is not int or max_tokens not in (32, 128):
        raise ValueError("sampling max_tokens must be exactly 32 or 128")
    if "delivery" in profile:
        delivery = profile["delivery"]
        if (not isinstance(delivery, dict) or set(delivery) != set(_FIXED_DELIVERY_V2)
                or delivery.get("format") != _FIXED_DELIVERY_V2["format"]
                or type(delivery.get("encrypted_bytes")) is not int
                or delivery["encrypted_bytes"] != _FIXED_DELIVERY_V2["encrypted_bytes"]):
            raise ValueError("profile delivery must exactly select fixed-v2 at 16384 encrypted bytes")
    return copied, encoded, hashlib.sha256(encoded).digest(), generation_number


def _chat(value: Any) -> tuple[dict[str, Any], bytes]:
    copied, encoded = _canonical_object(value, "chat")
    if set(copied) != {"messages", "tools"}:
        raise ValueError("chat must contain exactly messages and tools")
    messages, tools = copied["messages"], copied["tools"]
    if not isinstance(messages, list) or not messages or len(messages) > 256:
        raise ValueError("chat messages must contain 1 to 256 entries")
    for message in messages:
        if not isinstance(message, dict) or not isinstance(message.get("role"), str):
            raise ValueError("each chat message must be an object with a role")
        if message["role"] not in {"system", "developer", "user", "assistant", "tool"}:
            raise ValueError("chat message role is unsupported")
    if tools is not None:
        if not isinstance(tools, list) or len(tools) > 64:
            raise ValueError("chat tools must be null or an array of at most 64 tools")
        if any(not isinstance(tool, dict) for tool in tools):
            raise ValueError("each chat tool must be an object")
    return copied, encoded


def _payload(
    payload: Any, *, allow_expired: bool = False
) -> tuple[dict[str, Any], bytes, bytes, ChannelTerms, JobVoucher, bytes, str]:
    if not isinstance(payload, Mapping) or set(payload) != _PAYLOAD_FIELDS:
        raise ValueError("request must contain exactly the approved private demo fields")
    chat, chat_json = _chat(payload["chat"])
    salt = _hex_bytes(payload["salt"], "salt", 32)
    channel_salt = _hex_bytes(payload["channel_salt"], "channel_salt", 32)
    if type(payload["deposit"]) is not int or payload["deposit"] != DEPOSIT:
        raise ValueError("testnet demo deposit must equal 10000 micro-USDC")
    if not isinstance(payload["buyer"], str):
        raise ValueError("buyer must be an EVM address")
    try:
        buyer = to_checksum_address(payload["buyer"])
    except (TypeError, ValueError) as exc:
        raise ValueError("buyer must be an EVM address") from exc
    terms_data = payload["terms"]
    if not isinstance(terms_data, Mapping) or set(terms_data) != {
        "provider", "meter", "reader", "deadline", "rates", "auth_mode"
    }:
        raise ValueError("channel terms must contain exactly the approved fields")
    if type(terms_data["deadline"]) is not int or type(terms_data["auth_mode"]) is not int:
        raise ValueError("channel deadline and authorization mode must be integers")
    rates = terms_data["rates"]
    if not isinstance(rates, (list, tuple)) or len(rates) != 4 or any(type(rate) is not int for rate in rates):
        raise ValueError("channel rates must contain four integer values")
    terms = terms_from_dict(terms_data)
    voucher_data = payload["voucher"]
    if not isinstance(voucher_data, Mapping) or set(voucher_data) != {
        "channel", "job", "ceiling", "valid_until"
    }:
        raise ValueError("voucher must contain exactly the approved fields")
    if type(voucher_data["ceiling"]) is not int or type(voucher_data["valid_until"]) is not int:
        raise ValueError("voucher ceiling and validity must be integers")
    voucher = voucher_from_dict(voucher_data)
    signature = _hex_bytes(payload["voucher_sig"], "voucher_sig", 65)
    # Validate even before comparing to the Session's settings, and avoid retaining
    # the original mutable object supplied by the caller.
    _settings(payload["settings"])
    if terms.rates != RATES or terms.auth_mode != AUTH_EOA_ONLY:
        raise ValueError("channel rates or authorization mode differ from the approved demo")
    if terms.provider != SELLER:
        raise ValueError("channel provider differs from the pinned testnet seller")
    if terms.meter == "0x0000000000000000000000000000000000000000":
        raise ValueError("meter address must be nonzero")
    expected_channel = channel_id(CHAIN_ID, CONTRACT, buyer, channel_salt, terms, DEPOSIT)
    if voucher.channel != expected_channel:
        raise ValueError("voucher channel does not match buyer-funded channel terms")
    if voucher.ceiling <= 0 or voucher.ceiling > DEPOSIT:
        raise ValueError("voucher ceiling must be within the funded 10000 micro-USDC deposit")
    if (not allow_expired and voucher.valid_until <= _now()) or voucher.valid_until > terms.deadline:
        raise ValueError("voucher is expired or exceeds the channel deadline")
    if not verify_voucher(domain_separator(CHAIN_ID, CONTRACT), voucher, signature, buyer):
        raise ValueError("buyer voucher signature is invalid")
    return chat, chat_json, salt, terms, voucher, signature, buyer


class Session:
    """Make, check, and recover one private-chat inference settlement claim."""

    def __init__(
        self,
        model_id: bytes,
        runtime_id: bytes,
        settings: dict[str, Any],
        attestation_ref: bytes,
        meter: str,
        signer: str,
    ) -> None:
        for name, value in (("model_id", model_id), ("runtime_id", runtime_id), ("attestation_ref", attestation_ref)):
            if not isinstance(value, bytes) or len(value) != 32:
                raise ValueError(f"{name} must be exactly 32 bytes")
        copied_settings, settings_json, settings_id, generation = _settings(settings)
        try:
            meter_address = to_checksum_address(meter)
            signer_address = to_checksum_address(signer)
        except (TypeError, ValueError) as exc:
            raise ValueError("meter and signer must be EVM addresses") from exc
        if int(meter_address, 16) == 0 or int(signer_address, 16) == 0:
            raise ValueError("meter and execution signer must be nonzero")
        self.model_id = model_id
        self.runtime_id = runtime_id
        self.settings = copied_settings
        self._settings_json = settings_json
        self._settings_id = settings_id
        self._generation = generation
        delivery = copied_settings["profile"].get("delivery")
        self._fixed_delivery_bytes = (
            _FIXED_DELIVERY_V2["encrypted_bytes"] if delivery is not None else None
        )
        self._policy_id = keccak(_POLICY_DOMAIN + settings_id + model_id + runtime_id + attestation_ref)
        self.attestation_ref = attestation_ref
        self.meter = meter_address
        self.signer = signer_address
        self.max_tokens = copied_settings["profile"]["sampling"]["max_tokens"]
        model_profile = copied_settings["profile"].get("model", {})
        self.max_model_len = MAX_CONTEXT_TOKENS
        runtime = copied_settings["profile"].get("runtime", {})
        self._paired = isinstance(runtime, Mapping) and runtime.get("max_num_seqs") == 2
        if self._paired:
            policy = runtime.get("batch_policy")
            if (self.max_tokens != 32 or not isinstance(policy, Mapping)
                    or policy.get("max_prompt_tokens") != MAX_CONTEXT_TOKENS // 2
                    or policy.get("billing") != "primary-only"):
                raise ValueError("invalid paired execution policy")
        if isinstance(model_profile, Mapping):
            declared_len = model_profile.get("max_model_len")
            if declared_len is not None:
                if type(declared_len) is not int or not 1 <= declared_len <= MAX_CONTEXT_TOKENS:
                    raise ValueError("profile model max_model_len must be between 1 and 4096")
                self.max_model_len = declared_len

    def _decode_package(self, plaintext: bytes) -> SignedExecutionStatement:
        if self._fixed_delivery_bytes is not None:
            return decode_fixed_execution_package_v2(plaintext)
        return decode_execution_package(plaintext)

    def job(self, chat: dict[str, Any], salt: bytes) -> bytes:
        """Derive the opaque job identifier without retaining private chat data."""
        checked, chat_json = _chat(chat)
        if self._paired:
            from timp.wire import estimate_prompt_tokens

            if estimate_prompt_tokens(checked["messages"], tools=checked["tools"]) > MAX_CONTEXT_TOKENS // 2:
                raise ValueError("order exceeds paired prompt bound")
        if not isinstance(salt, bytes) or len(salt) != 32:
            raise ValueError("salt must be exactly 32 bytes")
        private_job = keccak(
            _JOB_DOMAIN
            + salt
            + keccak(chat_json)
            + self._settings_id
            + self.attestation_ref
            + bytes.fromhex(self.meter[2:])
            + bytes.fromhex(self.signer[2:])
        )
        return create_job_commitment(
            private_job,
            model_id=self.model_id,
            runtime_id=self.runtime_id,
            settings_id=self._settings_id,
            policy_id=self._policy_id,
        ).job_id

    def _preflight(
        self, payload: Mapping[str, Any], *, allow_expired: bool = False
    ) -> tuple[dict[str, Any], ChannelTerms, JobVoucher, bytes, int]:
        chat, _, salt, terms, voucher, voucher_sig, _ = _payload(payload, allow_expired=allow_expired)
        if _canonical_json(payload["settings"], "settings") != self._settings_json:
            raise ValueError("request settings differ from the measured engine settings")
        if terms.meter != self.meter:
            raise ValueError("channel meter differs from the approved meter")
        if voucher.job != self.job(chat, salt):
            raise ValueError("voucher job does not commit to this private chat")
        from timp.wire import estimate_prompt_tokens

        prompt_tokens = estimate_prompt_tokens(chat["messages"], tools=chat["tools"])
        if prompt_tokens + self.max_tokens > self.max_model_len:
            raise ValueError("private chat exceeds the 4096-token model context")
        worst_case = compute_worst_case_ceiling(
            chat["messages"], self.max_tokens, terms.rates, tools=chat["tools"]
        )
        if worst_case > voucher.ceiling:
            raise ValueError("voucher ceiling cannot cover worst-case authorized usage")
        if worst_case > DEPOSIT:
            raise ValueError("worst-case charge exceeds funded testnet deposit")
        return chat, terms, voucher, voucher_sig, prompt_tokens

    def execute(
        self,
        payload: dict[str, Any],
        meter_key: PrivateKey,
        signing_key: PrivateKey,
        generate: Callable[[dict[str, Any]], Mapping[str, Any]],
    ) -> ClaimEnvelope:
        """Generate once and seal one complete final response for the buyer."""
        chat, terms, voucher, voucher_sig, prompt_tokens = self._preflight(payload)
        if address_from_privkey(meter_key) != self.meter:
            raise ValueError("meter key does not match the approved meter")
        if address_from_privkey(signing_key) != self.signer:
            raise ValueError("execution signing key does not match the approved signer")
        if not callable(generate):
            raise ValueError("generation callback is required")

        # The callback is expected to consume its real stream to completion and
        # return only the final object. An exception or any partial marker exits
        # before a receipt or signature is made.
        generated = generate(chat)
        if not isinstance(generated, Mapping):
            raise ValueError("generation callback must return one final result object")
        allowed = {"content", "finish_reason", "usage", "tool_calls", "reasoning_content"}
        if set(generated) - allowed or not {"content", "finish_reason", "usage"}.issubset(generated):
            raise ValueError("generation result fields are incomplete or unsupported")
        content, finish_reason = generated["content"], generated["finish_reason"]
        if not isinstance(content, str):
            raise ValueError("generation content must be text")
        if finish_reason not in {"stop", "length"}:
            raise ValueError("generation finish_reason must be stop or length")
        usage = generated["usage"]
        if not isinstance(usage, Mapping) or set(usage) != _USAGE_FIELDS:
            raise ValueError("generation usage must contain all four receipt counters")
        counts: dict[str, int] = {}
        for name, count in usage.items():
            if type(count) is not int or not 0 <= count <= _UINT32_MAX:
                raise ValueError(f"generation usage {name} must be a uint32")
            counts[name] = count
        input_tokens = counts["uncached"] + counts["cached"]
        output_tokens = counts["visible"] + counts["reasoning"]
        if input_tokens <= 0 or input_tokens > prompt_tokens:
            raise ValueError("generation input usage exceeds the conservative prompt bound")
        if output_tokens > self.max_tokens:
            raise ValueError("generation output usage exceeds negotiated max_tokens")
        if input_tokens + output_tokens > self.max_model_len:
            raise ValueError("generation usage exceeds the approved model context")
        tool_calls = generated.get("tool_calls")
        if tool_calls is not None and not isinstance(tool_calls, list):
            raise ValueError("tool_calls must be an array or null")
        reasoning_content = generated.get("reasoning_content")
        if reasoning_content is not None and not isinstance(reasoning_content, str):
            raise ValueError("reasoning_content must be text or null")

        counters = MeterCounts(**counts)
        charge = compute_charge(counters, terms.rates)
        if charge > voucher.ceiling or charge > DEPOSIT:
            raise ValueError("actual charge exceeds the buyer authorization or testnet deposit")

        result: dict[str, Any] = {
            "status": "complete",
            "model": "sha256:" + self.model_id.hex(),
            "content": content,
            "finish_reason": finish_reason,
            "usage": counts,
        }
        if tool_calls is not None:
            result["tool_calls"] = tool_calls
        if reasoning_content is not None:
            result["reasoning_content"] = reasoning_content
        # Check exact canonical package size before asking the execution key to
        # sign. This catches large private tool arguments without producing a
        # billable claim or a partially signed receipt.
        statement_args = {
            "channel": voucher.channel,
            "job_id": voucher.job,
            "generation": self._generation,
            "model_id": self.model_id,
            "runtime_id": self.runtime_id,
            "settings_id": self._settings_id,
            "policy_id": self._policy_id,
            "attestation_ref": self.attestation_ref,
            "result": result,
        }
        unsigned_size_probe = SignedExecutionStatement(
            **statement_args, signer=self.signer, signature=b"\x00" * 65
        )
        if self._fixed_delivery_bytes is None:
            if encrypted_execution_package_size(unsigned_size_probe) > MAX_PACKAGE:
                raise ValueError("private execution package exceeds on-chain package limit")
        else:
            encrypted_fixed_execution_package_v2_size(unsigned_size_probe)

        statement = sign_execution_statement(signing_key, **statement_args)
        package = (encode_execution_package(statement) if self._fixed_delivery_bytes is None
                   else encode_fixed_execution_package_v2(statement))
        encrypted, release_key = encrypt_delivery(
            voucher.channel, voucher.job, terms.reader, package
        )
        if self._fixed_delivery_bytes is not None and len(encrypted) != self._fixed_delivery_bytes:
            raise ValueError("encrypted package does not match fixed-v2 delivery size")
        receipt = FinalReceipt(
            job=voucher.job,
            counters=counters,
            package_hash=keccak(encrypted),
            release_hash=keccak(release_key),
        )
        envelope = ClaimEnvelope(
            channel=voucher.channel,
            ceiling=voucher.ceiling,
            valid_until=voucher.valid_until,
            voucher_sig=voucher_sig,
            receipt=receipt,
            witness_sig=sign_receipt(
                meter_key, domain_separator(CHAIN_ID, CONTRACT), voucher.channel, receipt
            ),
            encrypted=encrypted,
            release_key=release_key,
        )
        self.check(payload, envelope)
        return envelope

    def check(
        self,
        payload: dict[str, Any],
        envelope: ClaimEnvelope,
        *,
        allow_expired: bool = False,
    ) -> int:
        """Validate the receipt, signatures, and price before keeper broadcast."""
        _, terms, voucher, voucher_sig, _ = self._preflight(payload, allow_expired=allow_expired)
        if not isinstance(envelope, ClaimEnvelope):
            raise ValueError("keeper claim must be a ClaimEnvelope")
        if envelope.channel != voucher.channel or envelope.ceiling != voucher.ceiling:
            raise ValueError("claim channel or ceiling differs from buyer voucher")
        if envelope.valid_until != voucher.valid_until or envelope.voucher_sig != voucher_sig:
            raise ValueError("claim validity or buyer signature differs from voucher")
        if envelope.receipt.job != voucher.job:
            raise ValueError("claim receipt job differs from buyer voucher")
        if (not allow_expired and envelope.valid_until <= _now()):
            raise ValueError("claim is expired")
        if (self._fixed_delivery_bytes is not None
                and len(envelope.encrypted) != self._fixed_delivery_bytes):
            raise ValueError("claim encrypted length differs from approved fixed-v2 delivery size")
        if keccak(envelope.encrypted) != envelope.receipt.package_hash:
            raise ValueError("claim package hash does not match encrypted delivery")
        if keccak(envelope.release_key) != envelope.receipt.release_hash:
            raise ValueError("claim release hash does not match its release key")
        if not verify_receipt(
            domain_separator(CHAIN_ID, CONTRACT), voucher.channel,
            envelope.receipt, envelope.witness_sig, terms.meter,
        ):
            raise ValueError("claim receipt meter signature is invalid")
        charge = compute_charge(envelope.receipt.counters, terms.rates)
        if charge > voucher.ceiling:
            raise ValueError("claim charge exceeds the buyer voucher ceiling")
        if charge > DEPOSIT:
            raise ValueError("claim charge exceeds funded testnet deposit")
        return charge

    def recover(self, payload: dict[str, Any], envelope: ClaimEnvelope, reader_key: Any) -> dict[str, Any]:
        """Verify and decrypt the complete private result for its authorized reader."""
        self.check(payload, envelope, allow_expired=True)
        chat, _, salt, _, voucher, _, _ = _payload(payload, allow_expired=True)
        expected_job = self.job(chat, salt)
        if expected_job != voucher.job:
            raise ValueError("buyer chat and approvals do not match voucher job")
        plaintext = decrypt_delivery(
            envelope.encrypted, envelope.release_key, voucher.channel, voucher.job, reader_key
        )
        statement = self._decode_package(plaintext)
        context = {
            "channel": voucher.channel,
            "job_id": voucher.job,
            "generation": self._generation,
            "model_id": self.model_id,
            "runtime_id": self.runtime_id,
            "settings_id": self._settings_id,
            "policy_id": self._policy_id,
            "attestation_ref": self.attestation_ref,
        }
        result = verify_execution_statement(
            statement,
            approved_signer=self.signer,
            expected_context=context,
            receipt_usage=envelope.receipt.counters,
        )
        usage = result["usage"]
        input_tokens = usage["uncached"] + usage["cached"]
        output_tokens = usage["visible"] + usage["reasoning"]
        from timp.wire import estimate_prompt_tokens

        prompt_tokens = estimate_prompt_tokens(chat["messages"], tools=chat["tools"])
        if input_tokens <= 0 or input_tokens > prompt_tokens:
            raise ValueError("signed input usage exceeds the conservative prompt bound")
        if output_tokens > self.max_tokens:
            raise ValueError("signed output usage exceeds negotiated max_tokens")
        if input_tokens + output_tokens > self.max_model_len:
            raise ValueError("signed usage exceeds the approved model context")
        if result["status"] != "complete":
            raise ValueError("buyer did not authorize an incomplete result")
        if result["model"] != "sha256:" + self.model_id.hex():
            raise ValueError("signed result model identity differs from approved model")
        if result["finish_reason"] not in {"stop", "length"}:
            raise ValueError("signed result is not a complete final response")
        return result
