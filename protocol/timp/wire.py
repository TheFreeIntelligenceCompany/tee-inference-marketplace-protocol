"""TIMP v1 wire types, EIP-712 digests, secp256k1 signatures, pricing, and delivery encryption.

Matches `designs/channel/src/BilateralChannel.sol`, `designs/hybrid/src/DeliveryChannel.sol`,
and `B/exchange.py` byte-for-byte.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
import secrets
from typing import Any

from coincurve import PrivateKey as SigningKey
from coincurve import PublicKey as VerifyingKey
from eth_abi import encode as abi_encode
from eth_utils import keccak, to_checksum_address
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.public import PrivateKey as X25519PrivateKey
from nacl.public import PublicKey as X25519PublicKey
from nacl.public import SealedBox

# On-chain package size limits (BilateralChannel.sol)
MIN_PACKAGE = 40
MAX_PACKAGE = 32_768

# Immutable buyer authorization modes (BilateralChannel.sol)
AUTH_EOA_ONLY = 0
AUTH_EIP1271 = 1

# Pricing denominator: micro-USDC per 1,000,000 tokens (DeliveryChannel.sol)
RATE_DENOMINATOR = 1_000_000

# Prompt/ceiling upper-bound framing constants (token units)
PROMPT_CONVERSATION_OVERHEAD_TOKENS = 32
PROMPT_MESSAGE_OVERHEAD_TOKENS = 32
PROMPT_CEILING_SAFETY_MARGIN = 32
OUTPUT_CEILING_SAFETY_MARGIN = 8
IMAGE_URL_CEILING_TOKENS = 1600

# Delivery AAD frame prefix (B/exchange.py)
DELIVERY_FRAME = b"InferenceDeliveryV1/"

# EIP-712 domain constants (BilateralChannel.sol)
DOMAIN_NAME = "BilateralChannel"
DOMAIN_VERSION = "1"
DOMAIN_TYPEHASH: bytes = keccak(
    text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
VOUCHER_TYPEHASH: bytes = keccak(
    text="JobVoucher(bytes32 channel,bytes32 job,uint128 ceiling,uint64 validUntil)"
)
RECEIPT_TYPEHASH: bytes = keccak(
    text=(
        "FinalReceipt(bytes32 channel,bytes32 job,uint32 uncached,uint32 cached,"
        "uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash)"
    )
)
OPEN_CHANNEL_TYPEHASH: bytes = keccak(
    text=(
        "OpenChannel(address buyer,bytes32 salt,address provider,address meter,"
        "bytes32 reader,uint64 deadline,uint32 uncachedRate,uint32 cachedRate,"
        "uint32 visibleRate,uint32 reasoningRate,uint8 authMode,uint128 deposit,"
        "uint256 nonce,uint256 sigDeadline)"
    )
)
WITHDRAW_TO_TYPEHASH: bytes = keccak(
    text="WithdrawTo(address account,address recipient,uint256 nonce,uint256 sigDeadline)"
)
ERC20_PERMIT_TYPEHASH: bytes = keccak(
    text="Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
)

# secp256k1 half-order for EIP-2 low-s enforcement (BilateralChannel.sol)
HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0

_UINT32_MAX = (1 << 32) - 1
_UINT64_MAX = (1 << 64) - 1
_UINT128_MAX = (1 << 128) - 1
_UINT256_MAX = (1 << 256) - 1
_ZERO_BYTES32 = b"\x00" * 32


def _require_bytes(value: bytes, length: int, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise ValueError(f"{name} must be exactly {length} bytes")
    return bytes(value)


def _require_uint(value: int, max_value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= max_value):
        raise ValueError(f"{name} must be an integer in [0, {max_value}]")
    return value


def _to_signing_key(private_key: SigningKey | bytes) -> SigningKey:
    if isinstance(private_key, SigningKey):
        return private_key
    return SigningKey(_require_bytes(private_key, 32, "private_key"))


def _to_x25519_pk(public_key: X25519PublicKey | bytes) -> X25519PublicKey:
    if isinstance(public_key, X25519PublicKey):
        return public_key
    return X25519PublicKey(_require_bytes(public_key, 32, "buyer_x25519_pk"))


def _to_x25519_sk(private_key: X25519PrivateKey | bytes) -> X25519PrivateKey:
    if isinstance(private_key, X25519PrivateKey):
        return private_key
    return X25519PrivateKey(_require_bytes(private_key, 32, "buyer_x25519_sk"))


def _to_hex(data: bytes) -> str:
    return "0x" + data.hex()


def _from_hex(value: str, *, expected_len: int | None = None, name: str = "value") -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a hex string")
    raw_hex = value[2:] if value.startswith(("0x", "0X")) else value
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ValueError(f"{name} is not valid hex") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes, got {len(raw)}")
    return raw


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MeterCounts:
    """Disjoint uint32 token counts for a single inference job."""

    uncached: int
    cached: int
    visible: int
    reasoning: int

    def __post_init__(self) -> None:
        _require_uint(self.uncached, _UINT32_MAX, "uncached")
        _require_uint(self.cached, _UINT32_MAX, "cached")
        _require_uint(self.visible, _UINT32_MAX, "visible")
        _require_uint(self.reasoning, _UINT32_MAX, "reasoning")

    def as_tuple(self) -> tuple[int, int, int, int]:
        return (self.uncached, self.cached, self.visible, self.reasoning)


@dataclass(frozen=True)
class ChannelTerms:
    """Immutable bilateral channel terms matching `BilateralChannel.Terms`."""

    provider: str
    meter: str
    reader: bytes
    deadline: int
    rates: tuple[int, int, int, int]
    auth_mode: int = AUTH_EOA_ONLY

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider", to_checksum_address(self.provider))
        object.__setattr__(self, "meter", to_checksum_address(self.meter))
        object.__setattr__(self, "reader", _require_bytes(self.reader, 32, "reader"))
        _require_uint(self.deadline, _UINT64_MAX, "deadline")
        rates_tuple = tuple(self.rates)
        if len(rates_tuple) != 4:
            raise ValueError("rates must contain exactly 4 uint32 values")
        for idx, rate in enumerate(rates_tuple):
            _require_uint(rate, _UINT32_MAX, f"rates[{idx}]")
        object.__setattr__(self, "rates", rates_tuple)
        _require_uint(self.auth_mode, AUTH_EIP1271, "auth_mode")

    def as_tuple(self) -> tuple[str, str, bytes, int, tuple[int, int, int, int], int]:
        return (self.provider, self.meter, self.reader, self.deadline, self.rates, self.auth_mode)


@dataclass(frozen=True)
class JobVoucher:
    """Buyer-signed per-job spending authorization matching `JobVoucher`."""

    channel: bytes
    job: bytes
    ceiling: int
    valid_until: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "channel", _require_bytes(self.channel, 32, "channel"))
        job = _require_bytes(self.job, 32, "job")
        if job == _ZERO_BYTES32:
            raise ValueError("job must be nonzero")
        object.__setattr__(self, "job", job)
        _require_uint(self.ceiling, _UINT128_MAX, "ceiling")
        _require_uint(self.valid_until, _UINT64_MAX, "valid_until")


@dataclass(frozen=True)
class FinalReceipt:
    """Meter-signed terminal receipt matching `BilateralChannel.Receipt`."""

    job: bytes
    counters: MeterCounts
    package_hash: bytes
    release_hash: bytes

    def __post_init__(self) -> None:
        job = _require_bytes(self.job, 32, "job")
        if job == _ZERO_BYTES32:
            raise ValueError("job must be nonzero")
        object.__setattr__(self, "job", job)
        if not isinstance(self.counters, MeterCounts):
            raise TypeError("counters must be a MeterCounts instance")
        object.__setattr__(
            self, "package_hash", _require_bytes(self.package_hash, 32, "package_hash")
        )
        object.__setattr__(
            self, "release_hash", _require_bytes(self.release_hash, 32, "release_hash")
        )

    def as_tuple(self) -> tuple[bytes, tuple[int, int, int, int], bytes, bytes]:
        return (self.job, self.counters.as_tuple(), self.package_hash, self.release_hash)


@dataclass(frozen=True)
class ClaimEnvelope:
    """Complete self-contained settlement claim matching `DeliveryChannel.Entry`."""

    channel: bytes
    ceiling: int
    valid_until: int
    voucher_sig: bytes
    receipt: FinalReceipt
    witness_sig: bytes
    encrypted: bytes
    release_key: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "channel", _require_bytes(self.channel, 32, "channel"))
        _require_uint(self.ceiling, _UINT128_MAX, "ceiling")
        _require_uint(self.valid_until, _UINT64_MAX, "valid_until")
        object.__setattr__(self, "voucher_sig", _require_bytes(self.voucher_sig, 65, "voucher_sig"))
        if not isinstance(self.receipt, FinalReceipt):
            raise TypeError("receipt must be a FinalReceipt instance")
        object.__setattr__(self, "witness_sig", _require_bytes(self.witness_sig, 65, "witness_sig"))
        encrypted = bytes(self.encrypted)
        if not (MIN_PACKAGE <= len(encrypted) <= MAX_PACKAGE):
            raise ValueError(f"encrypted length must be in [{MIN_PACKAGE}, {MAX_PACKAGE}]")
        object.__setattr__(self, "encrypted", encrypted)
        object.__setattr__(self, "release_key", _require_bytes(self.release_key, 32, "release_key"))

    @property
    def voucher(self) -> JobVoucher:
        return JobVoucher(
            channel=self.channel,
            job=self.receipt.job,
            ceiling=self.ceiling,
            valid_until=self.valid_until,
        )

    def as_claim_args(
        self,
    ) -> tuple[
        bytes,
        int,
        int,
        bytes,
        tuple[bytes, tuple[int, int, int, int], bytes, bytes],
        bytes,
        bytes,
        bytes,
    ]:
        """Arguments tuple for `BilateralChannel.claim(...)` and `DeliveryChannel.Entry`."""
        return (
            self.channel,
            self.ceiling,
            self.valid_until,
            self.voucher_sig,
            self.receipt.as_tuple(),
            self.witness_sig,
            self.encrypted,
            self.release_key,
        )


# ---------------------------------------------------------------------------
# Address & Request ID helpers
# ---------------------------------------------------------------------------


def address_from_pubkey(public_key: VerifyingKey) -> str:
    """Derive the EIP-55 checksummed Ethereum address from a secp256k1 public key."""
    return to_checksum_address(keccak(public_key.format(compressed=False)[1:])[-20:])


def address_from_privkey(private_key: SigningKey | bytes) -> str:
    """Derive the EIP-55 checksummed Ethereum address from a secp256k1 private key."""
    return address_from_pubkey(_to_signing_key(private_key).public_key)


def request_id(salt: bytes, policy: bytes, prompt: bytes) -> bytes:
    """Deterministic private-salt job ID matching `B/exchange.py`."""
    salt_b = _require_bytes(salt, 32, "salt")
    return keccak(abi_encode(["bytes32", "bytes", "bytes"], [salt_b, policy, prompt]))


def canonical_request_job_id(
    salt: bytes,
    *,
    model: str,
    messages: Sequence[Mapping[str, Any]],
    max_tokens: int,
    temperature: float | None = None,
    cache_salt: str | None = None,
    tools: Sequence[Mapping[str, Any]] | None = None,
    tool_choice: Any = None,
    parallel_tool_calls: bool | None = None,
) -> bytes:
    """Bind all inference request parameters into a deterministic 32-byte `job_id`.

    Uses a private 32-byte buyer `salt` so the on-chain `job` ID leaks nothing
    about prompt contents while cryptographically committing to model, messages,
    token limit, temperature, cache policy, and tool-calling parameters.
    """
    policy_obj: dict[str, Any] = {
        "model": str(model),
        "max_tokens": int(max_tokens),
        "temperature": float(temperature) if temperature is not None else None,
        "cache_salt": cache_salt if cache_salt is not None else None,
    }
    if tools is not None:
        policy_obj["tools"] = [dict(t) for t in tools]
    if tool_choice is not None:
        policy_obj["tool_choice"] = tool_choice
    if parallel_tool_calls is not None:
        policy_obj["parallel_tool_calls"] = bool(parallel_tool_calls)
    policy_bytes = json.dumps(policy_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    prompt_bytes = json.dumps(
        [dict(m) for m in messages], sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return request_id(salt, policy_bytes, prompt_bytes)


# ---------------------------------------------------------------------------
# EIP-712 Domain, Channel ID, Digests & secp256k1 Signatures
# ---------------------------------------------------------------------------


def channel_id(
    chain_id: int,
    contract: str,
    buyer: str,
    salt: bytes,
    terms: ChannelTerms,
    deposit: int,
) -> bytes:
    """Compute the deterministic channel ID matching `BilateralChannel.channelFor`."""
    _require_uint(chain_id, (1 << 256) - 1, "chain_id")
    salt_b = _require_bytes(salt, 32, "salt")
    _require_uint(deposit, _UINT128_MAX, "deposit")
    return keccak(
        abi_encode(
            [
                "uint256",
                "address",
                "address",
                "bytes32",
                "(address,address,bytes32,uint64,uint32[4],uint8)",
                "uint128",
            ],
            [
                chain_id,
                to_checksum_address(contract),
                to_checksum_address(buyer),
                salt_b,
                terms.as_tuple(),
                deposit,
            ],
        )
    )


def domain_separator(chain_id: int, contract: str) -> bytes:
    """Compute the EIP-712 domain separator matching `BilateralChannel.domainSeparator`."""
    _require_uint(chain_id, (1 << 256) - 1, "chain_id")
    return keccak(
        abi_encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [
                DOMAIN_TYPEHASH,
                keccak(text=DOMAIN_NAME),
                keccak(text=DOMAIN_VERSION),
                chain_id,
                to_checksum_address(contract),
            ],
        )
    )


def typed_digest(separator: bytes, struct_hash: bytes) -> bytes:
    """Compute `keccak256(0x1901 || domainSeparator || structHash)`."""
    sep = _require_bytes(separator, 32, "separator")
    sh = _require_bytes(struct_hash, 32, "struct_hash")
    return keccak(b"\x19\x01" + sep + sh)


def voucher_digest(separator: bytes, voucher: JobVoucher) -> bytes:
    """Compute the EIP-712 digest matching `BilateralChannel.voucherDigest`."""
    struct_hash = keccak(
        abi_encode(
            ["bytes32", "bytes32", "bytes32", "uint128", "uint64"],
            [
                VOUCHER_TYPEHASH,
                voucher.channel,
                voucher.job,
                voucher.ceiling,
                voucher.valid_until,
            ],
        )
    )
    return typed_digest(separator, struct_hash)


def receipt_digest(separator: bytes, channel: bytes, receipt: FinalReceipt) -> bytes:
    """Compute the EIP-712 digest matching `BilateralChannel.receiptDigest`."""
    ch = _require_bytes(channel, 32, "channel")
    struct_hash = keccak(
        abi_encode(
            ["bytes32", "bytes32", "bytes32", "uint32", "uint32", "uint32", "uint32", "bytes32", "bytes32"],
            [
                RECEIPT_TYPEHASH,
                ch,
                receipt.job,
                *receipt.counters.as_tuple(),
                receipt.package_hash,
                receipt.release_hash,
            ],
        )
    )
    return typed_digest(separator, struct_hash)


def sign_digest(private_key: SigningKey | bytes, digest: bytes) -> bytes:
    """Sign a 32-byte digest with low-s secp256k1 and return 65-byte (r || s || v) with v in {27, 28}."""
    digest_b = _require_bytes(digest, 32, "digest")
    key = _to_signing_key(private_key)
    sig = key.sign_recoverable(digest_b, hasher=None)
    s_val = int.from_bytes(sig[32:64], "big")
    if not (0 < s_val <= HALF_ORDER):
        raise RuntimeError("secp256k1 signer produced non-low-s signature")
    return sig[:64] + bytes([sig[64] + 27])


def recover_signer(digest: bytes, signature: bytes) -> str:
    """Recover the checksummed EVM address from a 65-byte low-s signature, or raise ValueError."""
    digest_b = _require_bytes(digest, 32, "digest")
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
        raise ValueError("signature must be 65 bytes")
    v = signature[64]
    if v not in (27, 28):
        raise ValueError("signature recovery id v must be 27 or 28")
    s_val = int.from_bytes(signature[32:64], "big")
    if not (0 < s_val <= HALF_ORDER):
        raise ValueError("signature s must be in low-s range")
    compact = bytes(signature[:64]) + bytes([v - 27])
    try:
        pubkey = VerifyingKey.from_signature_and_message(compact, digest_b, hasher=None)
    except Exception as exc:
        raise ValueError("invalid secp256k1 signature") from exc
    return address_from_pubkey(pubkey)


def sign_voucher(private_key: SigningKey | bytes, separator: bytes, voucher: JobVoucher) -> bytes:
    """Sign a `JobVoucher` under `separator`."""
    return sign_digest(private_key, voucher_digest(separator, voucher))


def verify_voucher(
    separator: bytes,
    voucher: JobVoucher,
    signature: bytes,
    expected_buyer: str,
) -> bool:
    """Verify a low-s secp256k1 `JobVoucher` signature against `expected_buyer`."""
    try:
        recovered = recover_signer(voucher_digest(separator, voucher), signature)
        return recovered == to_checksum_address(expected_buyer)
    except ValueError:
        return False


def sign_receipt(
    private_key: SigningKey | bytes,
    separator: bytes,
    channel: bytes,
    receipt: FinalReceipt,
) -> bytes:
    """Sign a `FinalReceipt` under `separator`."""
    return sign_digest(private_key, receipt_digest(separator, channel, receipt))


def verify_receipt(
    separator: bytes,
    channel: bytes,
    receipt: FinalReceipt,
    signature: bytes,
    expected_meter: str,
) -> bool:
    """Verify a low-s secp256k1 `FinalReceipt` signature against `expected_meter`."""
    try:
        recovered = recover_signer(receipt_digest(separator, channel, receipt), signature)
        return recovered == to_checksum_address(expected_meter)
    except ValueError:
        return False


def erc20_domain_separator(name: str, version: str, chain_id: int, token: str) -> bytes:
    """Compute an EIP-2612 token EIP-712 domain separator (e.g. Circle USDC v2)."""
    _require_uint(chain_id, _UINT256_MAX, "chain_id")
    return keccak(
        abi_encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [
                DOMAIN_TYPEHASH,
                keccak(text=name),
                keccak(text=version),
                chain_id,
                to_checksum_address(token),
            ],
        )
    )


def open_channel_digest(
    separator: bytes,
    buyer: str,
    salt: bytes,
    terms: ChannelTerms,
    deposit: int,
    nonce: int,
    sig_deadline: int,
) -> bytes:
    """Compute the EIP-712 digest matching `BilateralChannel.openChannelDigest`."""
    salt_b = _require_bytes(salt, 32, "salt")
    _require_uint(deposit, _UINT128_MAX, "deposit")
    _require_uint(nonce, _UINT256_MAX, "nonce")
    _require_uint(sig_deadline, _UINT256_MAX, "sig_deadline")
    struct_hash = keccak(
        abi_encode(
            [
                "bytes32",
                "address",
                "bytes32",
                "address",
                "address",
                "bytes32",
                "uint64",
                "uint32",
                "uint32",
                "uint32",
                "uint32",
                "uint8",
                "uint128",
                "uint256",
                "uint256",
            ],
            [
                OPEN_CHANNEL_TYPEHASH,
                to_checksum_address(buyer),
                salt_b,
                terms.provider,
                terms.meter,
                terms.reader,
                terms.deadline,
                *terms.rates,
                terms.auth_mode,
                deposit,
                nonce,
                sig_deadline,
            ],
        )
    )
    return typed_digest(separator, struct_hash)


def sign_open_channel_request(
    private_key: SigningKey | bytes,
    separator: bytes,
    buyer: str,
    salt: bytes,
    terms: ChannelTerms,
    deposit: int,
    nonce: int,
    sig_deadline: int,
) -> bytes:
    """Sign an `openChannelWithPermit` authorization under `separator`."""
    return sign_digest(
        private_key,
        open_channel_digest(separator, buyer, salt, terms, deposit, nonce, sig_deadline),
    )


def verify_open_channel_request(
    separator: bytes,
    buyer: str,
    salt: bytes,
    terms: ChannelTerms,
    deposit: int,
    nonce: int,
    sig_deadline: int,
    signature: bytes,
) -> bool:
    """Verify a low-s secp256k1 `openChannelWithPermit` signature against `buyer`."""
    try:
        recovered = recover_signer(
            open_channel_digest(separator, buyer, salt, terms, deposit, nonce, sig_deadline),
            signature,
        )
        return recovered == to_checksum_address(buyer)
    except ValueError:
        return False


def withdraw_to_digest(
    separator: bytes,
    account: str,
    recipient: str,
    nonce: int,
    sig_deadline: int,
) -> bytes:
    """Compute the EIP-712 digest matching `BilateralChannel.withdrawToDigest`."""
    _require_uint(nonce, _UINT256_MAX, "nonce")
    _require_uint(sig_deadline, _UINT256_MAX, "sig_deadline")
    struct_hash = keccak(
        abi_encode(
            ["bytes32", "address", "address", "uint256", "uint256"],
            [
                WITHDRAW_TO_TYPEHASH,
                to_checksum_address(account),
                to_checksum_address(recipient),
                nonce,
                sig_deadline,
            ],
        )
    )
    return typed_digest(separator, struct_hash)


def sign_withdraw_to_request(
    private_key: SigningKey | bytes,
    separator: bytes,
    account: str,
    recipient: str,
    nonce: int,
    sig_deadline: int,
) -> bytes:
    """Sign a `withdrawToWithSig` authorization under `separator`."""
    return sign_digest(
        private_key,
        withdraw_to_digest(separator, account, recipient, nonce, sig_deadline),
    )


def verify_withdraw_to_request(
    separator: bytes,
    account: str,
    recipient: str,
    nonce: int,
    sig_deadline: int,
    signature: bytes,
) -> bool:
    """Verify a low-s secp256k1 `withdrawToWithSig` signature against `account`."""
    try:
        recovered = recover_signer(
            withdraw_to_digest(separator, account, recipient, nonce, sig_deadline),
            signature,
        )
        return recovered == to_checksum_address(account)
    except ValueError:
        return False


def erc20_permit_digest(
    token_separator: bytes,
    owner: str,
    spender: str,
    value: int,
    nonce: int,
    deadline: int,
) -> bytes:
    """Compute the EIP-2612 permit digest under `token_separator`."""
    _require_uint(value, _UINT256_MAX, "value")
    _require_uint(nonce, _UINT256_MAX, "nonce")
    _require_uint(deadline, _UINT256_MAX, "deadline")
    struct_hash = keccak(
        abi_encode(
            ["bytes32", "address", "address", "uint256", "uint256", "uint256"],
            [
                ERC20_PERMIT_TYPEHASH,
                to_checksum_address(owner),
                to_checksum_address(spender),
                value,
                nonce,
                deadline,
            ],
        )
    )
    return typed_digest(token_separator, struct_hash)


def sign_erc20_permit(
    private_key: SigningKey | bytes,
    token_separator: bytes,
    owner: str,
    spender: str,
    value: int,
    nonce: int,
    deadline: int,
) -> tuple[int, bytes, bytes]:
    """Sign an EIP-2612 permit and return `(v, r, s)` for `IERC20Permit.permit`."""
    sig = sign_digest(
        private_key,
        erc20_permit_digest(token_separator, owner, spender, value, nonce, deadline),
    )
    return sig[64], sig[:32], sig[32:64]


def verify_erc20_permit(
    token_separator: bytes,
    owner: str,
    spender: str,
    value: int,
    nonce: int,
    deadline: int,
    v: int,
    r: bytes,
    s: bytes,
) -> bool:
    """Verify an EIP-2612 `(v, r, s)` permit signature against `owner`."""
    try:
        r_b = _require_bytes(r, 32, "r")
        s_b = _require_bytes(s, 32, "s")
        if isinstance(v, bool) or not isinstance(v, int) or v not in (27, 28):
            return False
        sig = r_b + s_b + bytes([v])
        recovered = recover_signer(
            erc20_permit_digest(token_separator, owner, spender, value, nonce, deadline),
            sig,
        )
        return recovered == to_checksum_address(owner)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Pricing
# ---------------------------------------------------------------------------


def compute_charge(counts: MeterCounts | Sequence[int], rates: Sequence[int]) -> int:
    """Compute micro-USDC charge: `sum(counts[i] * rates[i]) // 1_000_000` (floored once)."""
    count_tuple = counts.as_tuple() if isinstance(counts, MeterCounts) else tuple(counts)
    rate_tuple = tuple(rates)
    if len(count_tuple) != 4 or len(rate_tuple) != 4:
        raise ValueError("counts and rates must each have 4 elements")
    total = 0
    for idx, (c, r) in enumerate(zip(count_tuple, rate_tuple)):
        _require_uint(c, _UINT32_MAX, f"counts[{idx}]")
        _require_uint(r, _UINT32_MAX, f"rates[{idx}]")
        total += c * r
    return total // RATE_DENOMINATOR


def _utf8_byte_length(value: Any) -> int:
    """Return a deterministic, monotonic UTF-8 byte-length upper bound for any message field.

    Traverses strings, bytes, numbers, booleans, mappings, and sequences iteratively so
    deeply nested JSON, multimodal content lists, and tool-call payloads cannot trigger
    `RecursionError`.
    """
    total = 0
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if isinstance(current, str):
            total += len(current.encode("utf-8", errors="replace"))
        elif isinstance(current, (bytes, bytearray)):
            total += len(current)
        elif isinstance(current, bool):
            total += 4 if current else 5
        elif isinstance(current, (int, float)):
            total += len(str(current).encode("utf-8"))
        elif isinstance(current, Mapping):
            for key, item in current.items():
                # +4 bytes per entry covers JSON/template delimiters (`"":,`).
                total += 4
                stack.append(key)
                stack.append(item)
        elif isinstance(current, Sequence):
            for item in current:
                # +2 bytes per element covers sequence separators / framing.
                total += 2
                stack.append(item)
        else:
            total += len(str(current).encode("utf-8", errors="replace"))
    return total


def _tool_schema_byte_length(tool: Mapping[str, Any]) -> int:
    """Return an upper-bound UTF-8 byte length covering both raw fields and compact JSON framing."""
    raw_len = _utf8_byte_length(tool)
    try:
        json_len = len(json.dumps(tool, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    except TypeError:
        json_len = raw_len
    return max(raw_len, json_len)


def estimate_prompt_tokens(
    messages: Sequence[Mapping[str, Any]],
    *,
    tools: Sequence[Mapping[str, Any]] | None = None,
) -> int:
    """Mathematically airtight upper-bound prompt token estimate for ceiling calculation.

    In byte-level BPE tokenizers (tiktoken, DeepSeek, Llama, Qwen, etc.), every UTF-8 byte
    maps to at most 1 token in the worst case. Bounding each message (and any OpenAI `tools`
    schema definitions) by the UTF-8 byte length across ALL fields (`role`, `content` as str
    or multimodal list, `name`, `tool_calls`, `reasoning_content`, etc.) plus generous
    per-message and conversation chat-template framing overhead makes underestimation
    impossible for CJK, emoji, dense JSON, code, or multi-turn tool conversations.
    """
    total = PROMPT_CONVERSATION_OVERHEAD_TOKENS
    for msg in messages:
        if not isinstance(msg, Mapping):
            raise TypeError("each message must be a mapping")
        total += _utf8_byte_length(msg) + PROMPT_MESSAGE_OVERHEAD_TOKENS
        content = msg.get("content")
        if isinstance(content, Sequence) and not isinstance(content, (str, bytes, bytearray)):
            for part in content:
                if isinstance(part, Mapping) and part.get("type") == "image_url":
                    total += IMAGE_URL_CEILING_TOKENS
    if tools is not None:
        for tool in tools:
            if not isinstance(tool, Mapping):
                raise TypeError("each tool must be a mapping")
            total += _tool_schema_byte_length(tool) + PROMPT_MESSAGE_OVERHEAD_TOKENS
    return total


def compute_worst_case_ceiling(
    messages: Sequence[Mapping[str, Any]],
    max_tokens: int,
    rates: Sequence[int],
    *,
    prompt_estimator: Callable[[Sequence[Mapping[str, Any]]], int] = estimate_prompt_tokens,
    tools: Sequence[Mapping[str, Any]] | None = None,
) -> int:
    """Compute a conservative micro-USDC ceiling covering worst-case input & output rates."""
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
        raise ValueError("max_tokens must be positive")
    rate_tuple = tuple(rates)
    if len(rate_tuple) != 4:
        raise ValueError("rates must contain exactly 4 uint32 values")
    for idx, rate in enumerate(rate_tuple):
        _require_uint(rate, _UINT32_MAX, f"rates[{idx}]")

    if prompt_estimator is estimate_prompt_tokens:
        raw_est = estimate_prompt_tokens(messages, tools=tools)
    else:
        raw_est = prompt_estimator(messages)
        if isinstance(raw_est, bool) or not isinstance(raw_est, int):
            raise ValueError("prompt_estimator must return an integer")
        if tools is not None:
            for tool in tools:
                if not isinstance(tool, Mapping):
                    raise TypeError("each tool must be a mapping")
                raw_est += _tool_schema_byte_length(tool) + PROMPT_MESSAGE_OVERHEAD_TOKENS
    if isinstance(raw_est, bool) or not isinstance(raw_est, int):
        raise ValueError("prompt_estimator must return an integer")
    prompt_est = max(1, raw_est) + PROMPT_CEILING_SAFETY_MARGIN
    max_in_rate = max(rate_tuple[0], rate_tuple[1])
    max_out_rate = max(rate_tuple[2], rate_tuple[3])
    numerator = (
        prompt_est * max_in_rate + (max_tokens + OUTPUT_CEILING_SAFETY_MARGIN) * max_out_rate
    )
    # Ceil division so we never under-authorize due to integer truncation.
    ceiling = (numerator + RATE_DENOMINATOR - 1) // RATE_DENOMINATOR
    ceiling = max(1, ceiling)
    if ceiling > _UINT128_MAX:
        raise ValueError(f"computed ceiling exceeds uint128 max ({_UINT128_MAX})")
    return ceiling


# ---------------------------------------------------------------------------
# Buyer-Bound Delivery Encryption (B/exchange.py)
# ---------------------------------------------------------------------------


def delivery_aad(channel: bytes, job: bytes, reader_pk: X25519PublicKey | bytes) -> bytes:
    """Build the AAD binding `(channel, job, reader_pk)` matching `B/exchange.py`."""
    ch = _require_bytes(channel, 32, "channel")
    jb = _require_bytes(job, 32, "job")
    pk = _to_x25519_pk(reader_pk)
    return DELIVERY_FRAME + ch + jb + bytes(pk)


def encrypt_delivery(
    channel: bytes,
    job: bytes,
    buyer_x25519_pk: X25519PublicKey | bytes,
    plaintext: bytes,
) -> tuple[bytes, bytes]:
    """Seal plaintext for `buyer_x25519_pk` and wrap with a fresh XChaCha20-Poly1305 release key.

    Returns `(encrypted_bytes, release_key)` where `encrypted_bytes = nonce(24) || ciphertext`.
    """
    pk = _to_x25519_pk(buyer_x25519_pk)
    aad = delivery_aad(channel, job, pk)
    inner = SealedBox(pk).encrypt(aad + plaintext)
    release_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(24)
    encrypted = nonce + crypto_aead_xchacha20poly1305_ietf_encrypt(inner, aad, nonce, release_key)
    if not (MIN_PACKAGE <= len(encrypted) <= MAX_PACKAGE):
        raise ValueError(
            f"encrypted package length {len(encrypted)} outside [{MIN_PACKAGE}, {MAX_PACKAGE}]"
        )
    return encrypted, release_key


def decrypt_delivery(
    encrypted_bytes: bytes,
    release_key: bytes,
    channel: bytes,
    job: bytes,
    buyer_x25519_sk: X25519PrivateKey | bytes,
) -> bytes:
    """Unwrap XChaCha20-Poly1305 layer with `release_key` and open SealedBox with `buyer_x25519_sk`."""
    if not isinstance(encrypted_bytes, (bytes, bytearray)) or not (
        MIN_PACKAGE <= len(encrypted_bytes) <= MAX_PACKAGE
    ):
        raise ValueError(f"encrypted_bytes length must be in [{MIN_PACKAGE}, {MAX_PACKAGE}]")
    rel = _require_bytes(release_key, 32, "release_key")
    sk = _to_x25519_sk(buyer_x25519_sk)
    aad = delivery_aad(channel, job, sk.public_key)
    raw = bytes(encrypted_bytes)
    inner = crypto_aead_xchacha20poly1305_ietf_decrypt(raw[24:], aad, raw[:24], rel)
    data = SealedBox(sk).decrypt(inner)
    if not data.startswith(aad):
        raise ValueError("unexpected private frame")
    return data[len(aad) :]


# ---------------------------------------------------------------------------
# JSON Serialization Helpers (HTTP / Outbox Transport)
# ---------------------------------------------------------------------------


def terms_to_dict(terms: ChannelTerms) -> dict[str, Any]:
    return {
        "provider": terms.provider,
        "meter": terms.meter,
        "reader": _to_hex(terms.reader),
        "deadline": terms.deadline,
        "rates": list(terms.rates),
        "auth_mode": terms.auth_mode,
    }


def terms_from_dict(data: Mapping[str, Any]) -> ChannelTerms:
    rates = data["rates"]
    if len(rates) != 4:
        raise ValueError("rates must have 4 elements")
    auth_mode = data.get("auth_mode", AUTH_EOA_ONLY)
    if isinstance(auth_mode, bool) or not isinstance(auth_mode, int):
        raise ValueError("auth_mode must be an integer")
    return ChannelTerms(
        provider=str(data["provider"]),
        meter=str(data["meter"]),
        reader=_from_hex(data["reader"], expected_len=32, name="reader"),
        deadline=int(data["deadline"]),
        rates=(int(rates[0]), int(rates[1]), int(rates[2]), int(rates[3])),
        auth_mode=auth_mode,
    )


def voucher_to_dict(voucher: JobVoucher) -> dict[str, Any]:
    return {
        "channel": _to_hex(voucher.channel),
        "job": _to_hex(voucher.job),
        "ceiling": voucher.ceiling,
        "valid_until": voucher.valid_until,
    }


def voucher_from_dict(data: Mapping[str, Any]) -> JobVoucher:
    return JobVoucher(
        channel=_from_hex(data["channel"], expected_len=32, name="channel"),
        job=_from_hex(data["job"], expected_len=32, name="job"),
        ceiling=int(data["ceiling"]),
        valid_until=int(data["valid_until"]),
    )


def envelope_to_dict(envelope: ClaimEnvelope) -> dict[str, Any]:
    """Serialize a `ClaimEnvelope` to a JSON-compatible dictionary."""
    return {
        "channel": _to_hex(envelope.channel),
        "ceiling": envelope.ceiling,
        "valid_until": envelope.valid_until,
        "voucher_sig": _to_hex(envelope.voucher_sig),
        "receipt": {
            "job": _to_hex(envelope.receipt.job),
            "counters": {
                "uncached": envelope.receipt.counters.uncached,
                "cached": envelope.receipt.counters.cached,
                "visible": envelope.receipt.counters.visible,
                "reasoning": envelope.receipt.counters.reasoning,
            },
            "package_hash": _to_hex(envelope.receipt.package_hash),
            "release_hash": _to_hex(envelope.receipt.release_hash),
        },
        "witness_sig": _to_hex(envelope.witness_sig),
        "encrypted": _to_hex(envelope.encrypted),
        "release_key": _to_hex(envelope.release_key),
    }


def envelope_from_dict(data: Mapping[str, Any]) -> ClaimEnvelope:
    """Deserialize a `ClaimEnvelope` from a JSON-compatible dictionary."""
    receipt_data = data["receipt"]
    counters_data = receipt_data["counters"]
    if isinstance(counters_data, Mapping):
        counters = MeterCounts(
            uncached=int(counters_data["uncached"]),
            cached=int(counters_data["cached"]),
            visible=int(counters_data["visible"]),
            reasoning=int(counters_data["reasoning"]),
        )
    else:
        counters = MeterCounts(
            uncached=int(counters_data[0]),
            cached=int(counters_data[1]),
            visible=int(counters_data[2]),
            reasoning=int(counters_data[3]),
        )
    receipt = FinalReceipt(
        job=_from_hex(receipt_data["job"], expected_len=32, name="receipt.job"),
        counters=counters,
        package_hash=_from_hex(
            receipt_data["package_hash"], expected_len=32, name="receipt.package_hash"
        ),
        release_hash=_from_hex(
            receipt_data["release_hash"], expected_len=32, name="receipt.release_hash"
        ),
    )
    return ClaimEnvelope(
        channel=_from_hex(data["channel"], expected_len=32, name="channel"),
        ceiling=int(data["ceiling"]),
        valid_until=int(data["valid_until"]),
        voucher_sig=_from_hex(data["voucher_sig"], expected_len=65, name="voucher_sig"),
        receipt=receipt,
        witness_sig=_from_hex(data["witness_sig"], expected_len=65, name="witness_sig"),
        encrypted=_from_hex(data["encrypted"], name="encrypted"),
        release_key=_from_hex(data["release_key"], expected_len=32, name="release_key"),
    )
