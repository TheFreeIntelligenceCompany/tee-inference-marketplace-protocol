"""Single-request Qwen receipt and testnet settlement claim construction.

This module deliberately has no network, wallet-file, provider, or attestation
dependencies. A measured caller supplies the already-approved attestation
reference and a generation callback. Its policy identifier describes this
fixed demo profile, while ``attestation_ref`` identifies one live attestation.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from typing import Any

from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address

from timp.execution_evidence import (
    create_job_commitment,
    decode_execution_package,
    encode_execution_package,
    sign_execution_statement,
    verify_execution_statement,
)
from timp.wire import (
    AUTH_EOA_ONLY,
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
DEPOSIT = 1_000
SELLER = "0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1"
MAX_PROMPT_BYTES = 256
MAX_OUTPUT_TOKENS = 32
GENERATION = 1
_POLICY_PREFIX = (
    b"TIMP/Qwen-CS-H100-demo-policy/v1\x00"
    + b"GCP_CONFIDENTIAL_SPACE_PRODUCTION_TDX\x00"
    + b"NVIDIA_H100_CC_ON_SPT\x00"
    + b"QWEN2.5-7B-INSTRUCT_PINNED_MANIFEST\x00"
    + b"VLLM_0.8.5_PINNED_RUNTIME\x00"
)
_PAYLOAD_FIELDS = {
    "prompt",
    "salt",
    "terms",
    "voucher",
    "voucher_sig",
    "settings",
    "buyer",
    "channel_salt",
    "deposit",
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


def _canonical_settings(settings: Any) -> bytes:
    if not isinstance(settings, Mapping) or any(not isinstance(key, str) for key in settings):
        raise ValueError("settings must be a string-keyed object")
    try:
        raw = json.dumps(
            dict(settings), ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("settings must be canonical JSON data") from exc
    return raw


def _prompt(value: Any) -> tuple[str, bytes]:
    if not isinstance(value, str):
        raise ValueError("prompt must be a string")
    raw = value.encode("utf-8")
    if not raw or len(raw) > MAX_PROMPT_BYTES:
        raise ValueError(f"prompt must contain 1 to {MAX_PROMPT_BYTES} UTF-8 bytes")
    return value, raw


def _payload(
    payload: Any, *, allow_expired: bool = False
) -> tuple[str, bytes, ChannelTerms, JobVoucher, bytes, str, bytes]:
    if not isinstance(payload, Mapping) or set(payload) != _PAYLOAD_FIELDS:
        raise ValueError("request must contain exactly the approved demo fields")
    prompt, prompt_raw = _prompt(payload["prompt"])
    salt = _hex_bytes(payload["salt"], "salt", 32)
    channel_salt = _hex_bytes(payload["channel_salt"], "channel_salt", 32)
    if type(payload["deposit"]) is not int or payload["deposit"] != DEPOSIT:
        raise ValueError("testnet demo deposit must equal the approved 1000 micro-USDC")
    if not isinstance(payload["buyer"], str):
        raise ValueError("buyer must be an EVM address")
    buyer = to_checksum_address(payload["buyer"])
    if not isinstance(payload["terms"], Mapping) or set(payload["terms"]) != {
        "provider", "meter", "reader", "deadline", "rates", "auth_mode"
    }:
        raise ValueError("channel terms must contain exactly the approved fields")
    if type(payload["terms"]["deadline"]) is not int or type(payload["terms"]["auth_mode"]) is not int:
        raise ValueError("channel deadline and authorization mode must be integers")
    rates = payload["terms"]["rates"]
    if not isinstance(rates, (list, tuple)) or len(rates) != 4 or any(type(rate) is not int for rate in rates):
        raise ValueError("channel rates must contain four integer values")
    terms = terms_from_dict(payload["terms"])
    if not isinstance(payload["voucher"], Mapping) or set(payload["voucher"]) != {
        "channel", "job", "ceiling", "valid_until"
    }:
        raise ValueError("voucher must contain exactly the approved fields")
    if type(payload["voucher"]["ceiling"]) is not int or type(payload["voucher"]["valid_until"]) is not int:
        raise ValueError("voucher ceiling and validity must be integers")
    voucher = voucher_from_dict(payload["voucher"])
    signature = _hex_bytes(payload["voucher_sig"], "voucher_sig", 65)
    _canonical_settings(payload["settings"])
    if terms.rates != RATES or terms.auth_mode != AUTH_EOA_ONLY:
        raise ValueError("channel rates or authorization mode differ from the approved demo")
    if terms.meter == "0x0000000000000000000000000000000000000000":
        raise ValueError("meter address must be nonzero")
    if terms.provider != SELLER:
        raise ValueError("channel provider differs from the approved testnet seller")
    expected_channel = channel_id(CHAIN_ID, CONTRACT, buyer, channel_salt, terms, DEPOSIT)
    if voucher.channel != expected_channel:
        raise ValueError("voucher channel does not match buyer-funded channel terms")
    if voucher.ceiling != DEPOSIT or voucher.ceiling > DEPOSIT:
        raise ValueError("voucher ceiling must equal the approved 1000 micro-USDC deposit")
    if (not allow_expired and voucher.valid_until <= _now()) or voucher.valid_until > terms.deadline:
        raise ValueError("voucher is expired or exceeds the channel deadline")
    if not verify_voucher(
        domain_separator(CHAIN_ID, CONTRACT), voucher, signature, buyer
    ):
        raise ValueError("buyer voucher signature is invalid")
    return prompt, salt, terms, voucher, signature, buyer, prompt_raw


class Session:
    """Create and independently check one pinned-model inference claim."""

    def __init__(
        self,
        model_id: bytes,
        runtime_id: bytes,
        settings: dict[str, Any],
        attestation_ref: bytes,
        meter: str,
        signer: str,
    ) -> None:
        for name, value in (
            ("model_id", model_id),
            ("runtime_id", runtime_id),
            ("attestation_ref", attestation_ref),
        ):
            if not isinstance(value, bytes) or len(value) != 32:
                raise ValueError(f"{name} must be exactly 32 bytes")
        settings_json = _canonical_settings(settings)
        if "sampling" in settings:
            sampling = settings["sampling"]
            if (
                not isinstance(sampling, Mapping)
                or type(sampling.get("max_tokens")) is not int
                or sampling["max_tokens"] != MAX_OUTPUT_TOKENS
            ):
                raise ValueError("engine settings must authorize exactly 32 output tokens")
        elif type(settings.get("max_tokens")) is not int or settings["max_tokens"] != MAX_OUTPUT_TOKENS:
            raise ValueError("settings must authorize exactly 32 output tokens")
        self.model_id = model_id
        self.runtime_id = runtime_id
        self.settings = json.loads(settings_json)
        self._settings_json = settings_json
        self._settings_id = hashlib.sha256(settings_json).digest()
        self._policy_id = keccak(_POLICY_PREFIX + settings_json)
        self.attestation_ref = attestation_ref
        self.meter = to_checksum_address(meter)
        self.signer = to_checksum_address(signer)
        if int(self.meter, 16) == 0 or int(self.signer, 16) == 0:
            raise ValueError("meter and execution signer must be nonzero")

    def job(self, prompt: str, salt: bytes) -> bytes:
        """Return the opaque job id without retaining the prompt or its salt."""
        _, prompt_raw = _prompt(prompt)
        if not isinstance(salt, bytes) or len(salt) != 32:
            raise ValueError("salt must be exactly 32 bytes")
        private_job = self._private_job(salt, prompt_raw)
        commitment = create_job_commitment(
            private_job,
            model_id=self.model_id,
            runtime_id=self.runtime_id,
            settings_id=self._settings_id,
            policy_id=self._policy_id,
        )
        return commitment.job_id

    def _private_job(self, salt: bytes, prompt_raw: bytes) -> bytes:
        return keccak(
            b"TIMP/QwenRequest/v1\x00"
            + salt
            + keccak(prompt_raw)
            + self.attestation_ref
            + bytes.fromhex(self.meter[2:])
            + bytes.fromhex(self.signer[2:])
        )

    def _preflight(
        self, payload: Mapping[str, Any], *, allow_expired: bool = False
    ) -> tuple[str, ChannelTerms, JobVoucher, bytes, str, bytes]:
        prompt, _, terms, voucher, signature, buyer, prompt_raw = _payload(
            payload, allow_expired=allow_expired
        )
        if _canonical_settings(payload["settings"]) != self._settings_json:
            raise ValueError("request settings differ from the measured engine settings")
        if terms.meter != self.meter:
            raise ValueError("channel meter differs from approved meter")
        if voucher.job != self.job(prompt, _hex_bytes(payload["salt"], "salt", 32)):
            raise ValueError("voucher job does not commit to the request")
        worst_case = compute_worst_case_ceiling(
            [{"role": "user", "content": prompt}],
            MAX_OUTPUT_TOKENS,
            terms.rates,
        )
        if worst_case > voucher.ceiling:
            raise ValueError("buyer voucher ceiling cannot cover worst-case authorized usage")
        return prompt, terms, voucher, signature, buyer, prompt_raw

    def execute(
        self,
        payload: dict[str, Any],
        meter_key: PrivateKey,
        signing_key: PrivateKey,
        generate: Callable[[str], tuple[str, int, int]],
    ) -> ClaimEnvelope:
        """Generate once, encrypt the signed result, and meter its exact token use."""
        prompt, terms, voucher, voucher_sig, _, _ = self._preflight(payload)
        if address_from_privkey(meter_key) != self.meter:
            raise ValueError("meter key does not match approved meter")
        if address_from_privkey(signing_key) != self.signer:
            raise ValueError("execution signing key does not match approved signer")
        if not callable(generate):
            raise ValueError("generation callback is required")
        output, input_tokens, output_tokens = generate(prompt)
        if not isinstance(output, str):
            raise ValueError("generation callback returned invalid completion text")
        if isinstance(input_tokens, bool) or not isinstance(input_tokens, int) or not 0 <= input_tokens <= MAX_PROMPT_BYTES + 96:
            raise ValueError("generation callback returned invalid input token count")
        if isinstance(output_tokens, bool) or not isinstance(output_tokens, int) or not 0 <= output_tokens <= MAX_OUTPUT_TOKENS:
            raise ValueError("generation callback returned invalid output token count")
        if output_tokens != 0 and not output:
            raise ValueError("generation callback returned token usage without completion text")
        engine = getattr(generate, "__self__", None)
        finish_reason = getattr(engine, "last_finish_reason", None)
        if finish_reason is None:
            finish_reason = "length" if output_tokens == MAX_OUTPUT_TOKENS else "stop"
        if finish_reason not in {"stop", "length"}:
            raise ValueError("generation callback returned an unsupported finish reason")
        counters = MeterCounts(input_tokens, 0, output_tokens, 0)
        charge = compute_charge(counters, terms.rates)
        if charge > voucher.ceiling:
            raise ValueError("actual charge exceeds the buyer voucher ceiling")
        channel, job_id = voucher.channel, voucher.job
        result = {
            "status": "complete",
            "model": "sha256:" + self.model_id.hex(),
            "content": output,
            "finish_reason": finish_reason,
            "usage": {
                "uncached": input_tokens,
                "cached": 0,
                "visible": output_tokens,
                "reasoning": 0,
            },
        }
        statement = sign_execution_statement(
            signing_key,
            channel=channel,
            job_id=job_id,
            generation=GENERATION,
            model_id=self.model_id,
            runtime_id=self.runtime_id,
            settings_id=self._settings_id,
            policy_id=self._policy_id,
            attestation_ref=self.attestation_ref,
            result=result,
        )
        package = encode_execution_package(statement)
        encrypted, release_key = encrypt_delivery(
            channel, job_id, terms.reader, package
        )
        receipt = FinalReceipt(
            job=job_id,
            counters=counters,
            package_hash=keccak(encrypted),
            release_hash=keccak(release_key),
        )
        envelope = ClaimEnvelope(
            channel=channel,
            ceiling=voucher.ceiling,
            valid_until=voucher.valid_until,
            voucher_sig=voucher_sig,
            receipt=receipt,
            witness_sig=sign_receipt(
                meter_key, domain_separator(CHAIN_ID, CONTRACT), channel, receipt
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
        """Validate a keeper claim before broadcast and return its micro-USDC charge."""
        _, terms, voucher, voucher_sig, _, _ = self._preflight(
            payload, allow_expired=allow_expired
        )
        if not isinstance(envelope, ClaimEnvelope):
            raise ValueError("keeper claim must be a ClaimEnvelope")
        if (
            envelope.channel != voucher.channel
            or envelope.voucher != voucher
            or envelope.voucher_sig != voucher_sig
        ):
            raise ValueError("claim does not match the buyer voucher")
        if envelope.receipt.job != voucher.job:
            raise ValueError("claim receipt job differs from buyer voucher")
        if (
            (not allow_expired and envelope.valid_until <= _now())
            or envelope.valid_until != voucher.valid_until
        ):
            raise ValueError("claim is expired or has a different validity window")
        if keccak(envelope.encrypted) != envelope.receipt.package_hash:
            raise ValueError("claim package hash does not match encrypted delivery")
        if keccak(envelope.release_key) != envelope.receipt.release_hash:
            raise ValueError("claim release hash does not match its release key")
        if not verify_receipt(
            domain_separator(CHAIN_ID, CONTRACT),
            voucher.channel,
            envelope.receipt,
            envelope.witness_sig,
            terms.meter,
        ):
            raise ValueError("claim receipt meter signature is invalid")
        charge = compute_charge(envelope.receipt.counters, terms.rates)
        if charge > voucher.ceiling:
            raise ValueError("claim charge exceeds the buyer voucher ceiling")
        if charge > DEPOSIT:
            raise ValueError("claim charge exceeds funded testnet deposit")
        return charge

    def recover(
        self,
        payload: dict[str, Any],
        envelope: ClaimEnvelope,
        reader_key: Any,
    ) -> dict[str, Any]:
        """Verify/decrypt a claim already recovered from canonical chain settlement.

        This helper verifies the envelope and inner execution statement. Its caller
        must obtain the envelope from the existing chain-backed RecoveryReader.
        """
        self.check(payload, envelope, allow_expired=True)
        _, _, voucher, _, _, _ = self._preflight(payload, allow_expired=True)
        plaintext = decrypt_delivery(
            envelope.encrypted,
            envelope.release_key,
            voucher.channel,
            voucher.job,
            reader_key,
        )
        statement = decode_execution_package(plaintext)
        _, salt, _, _, _, _, prompt_raw = _payload(payload, allow_expired=True)
        private_job = self._private_job(salt, prompt_raw)
        context = {
            "channel": voucher.channel,
            "job_id": voucher.job,
            "generation": GENERATION,
            "model_id": self.model_id,
            "runtime_id": self.runtime_id,
            "settings_id": self._settings_id,
            "policy_id": self._policy_id,
            "attestation_ref": self.attestation_ref,
        }
        expected = create_job_commitment(
            private_job,
            model_id=self.model_id,
            runtime_id=self.runtime_id,
            settings_id=self._settings_id,
            policy_id=self._policy_id,
        ).job_id
        if expected != voucher.job:
            raise ValueError("buyer prompt and approvals do not match voucher job")
        result = verify_execution_statement(
            statement,
            approved_signer=self.signer,
            expected_context=context,
            receipt_usage=envelope.receipt.counters,
        )
        if result["status"] != "complete":
            raise ValueError("buyer did not authorize an incomplete result")
        return result
