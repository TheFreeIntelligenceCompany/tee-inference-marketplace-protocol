"""Buyer-bound delivery and typed commitments shared by the local EVM and benchmarks."""
from dataclasses import dataclass
import secrets

from coincurve import PrivateKey as SigningKey
from eth_abi import encode
from eth_utils import keccak
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as unwrap
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as wrap
from nacl.public import PrivateKey, PublicKey, SealedBox

MAX_PACKAGE = 32_768
FRAME = b"InferenceDeliveryV1/"
DOMAIN = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
VOUCHER = keccak(text="Voucher(bytes32 slot,bytes32 job,uint128 ceiling)")
RECEIPT = keccak(text="Receipt(bytes32 slot,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash,bool terminal)")


def request_id(salt: bytes, policy: bytes, prompt: bytes) -> bytes:
    """Salt stays private. Policy includes the model, tokenizer, runtime and generation settings."""
    if len(salt) != 32:
        raise ValueError("require a private random 32-byte salt")
    return keccak(encode(["bytes32", "bytes", "bytes"], [salt, policy, prompt]))


def domain(chain: int, contract: str) -> bytes:
    return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                         [DOMAIN, keccak(text="DeliveryEscrow"), keccak(text="1"), chain, contract]))


def typed(separator: bytes, types: list[str], values: list) -> bytes:
    return keccak(b"\x19\x01" + separator + keccak(encode(types, values)))


def voucher_digest(separator: bytes, slot: bytes, job: bytes, ceiling: int) -> bytes:
    return typed(separator, ["bytes32"] * 3 + ["uint128"], [VOUCHER, slot, job, ceiling])


@dataclass(frozen=True)
class Receipt:
    job: bytes
    counters: tuple[int, int, int, int]
    package_hash: bytes
    release_hash: bytes
    terminal: bool

    def as_tuple(self):
        return (self.job, self.counters, self.package_hash, self.release_hash, self.terminal)

    def digest(self, separator: bytes, slot: bytes) -> bytes:
        return typed(separator, ["bytes32"] * 3 + ["uint32"] * 4 + ["bytes32", "bytes32", "bool"],
                     [RECEIPT, slot, self.job, *self.counters, self.package_hash, self.release_hash, self.terminal])


def sign(key: SigningKey, digest: bytes) -> bytes:
    sig = key.sign_recoverable(digest, hasher=None)
    return sig[:64] + bytes([sig[64] + 27])


def context(slot: bytes, job: bytes, reader: PublicKey) -> bytes:
    if len(slot) != 32 or len(job) != 32:
        raise ValueError("invalid commitment")
    return FRAME + slot + job + bytes(reader)


def seal(slot: bytes, job: bytes, reader: PublicKey, plaintext: bytes) -> tuple[bytes, bytes]:
    """Run in the same measured boundary as metering/signing. Fresh release per full prefix."""
    aad = context(slot, job, reader)
    inner = SealedBox(reader).encrypt(aad + plaintext)
    release = secrets.token_bytes(32)
    nonce = secrets.token_bytes(24)
    encrypted = nonce + wrap(inner, aad, nonce, release)
    if len(encrypted) > MAX_PACKAGE:
        raise ValueError("prefix exceeds the on-chain recovery limit")
    return encrypted, release


def unseal(slot: bytes, job: bytes, reader: PrivateKey, encrypted: bytes, release: bytes) -> bytes:
    if len(encrypted) < 40 or len(encrypted) > MAX_PACKAGE:
        raise ValueError("invalid package length")
    aad = context(slot, job, reader.public_key)
    inner = unwrap(encrypted[24:], aad, encrypted[:24], release)
    data = SealedBox(reader).decrypt(inner)
    if not data.startswith(aad):
        raise ValueError("unexpected private frame")
    return data[len(aad):]


def checkpoint(slot, job, reader, plaintext, counters, terminal):
    """Trusted local delivery fixture. Counters and cumulative plaintext come from the inference runtime."""
    encrypted, release = seal(slot, job, reader, plaintext)
    receipt = Receipt(job, counters, keccak(encrypted), keccak(release), terminal)
    return receipt, encrypted, release
