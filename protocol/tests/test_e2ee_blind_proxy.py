"""End-to-end tests for TIMP-E2EE-v1 Blind-Proxy Confidential Inference.

Proves that a standard OpenAI-compatible aggregator (e.g. OpenRouter) can route,
meter, and bill TIMP inference over its own shared Base USDC channel while seeing
ZERO plaintext prompts or completions — and while preserving per-user KV cache
isolation across different end users sharing the same aggregator channel.
"""

from __future__ import annotations

import json
import pathlib
import secrets
import sys
import tempfile
import time
import unittest

from eth_account import Account
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as X25519PrivateKey

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from timp.e2ee import (
    E2EE_CHUNK_PREFIX,
    E2EE_PREFIX,
    is_e2ee_messages,
    open_e2ee_payload,
    seal_e2ee_request,
)
from timp.enclave import LocalDevSigner
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderService,
    StaticChannelVerifier,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    JobVoucher,
    canonical_request_job_id,
    decrypt_delivery,
    domain_separator,
    sign_voucher,
)


def _make_enclave_and_aggregator(tmpdir: str):
    now = [int(time.time())]
    model_id = "Qwen/Qwen4-35B-A3B-FP8"
    chain_id = 84532
    contract = "0xA54538446Add7a6cCbb62087eA9a433eA712806e"
    # Aggregator (e.g. OpenRouter) holds the on-chain TIMP buyer channel
    aggregator_acct = Account.create()
    aggregator_reader = X25519PrivateKey.generate()
    provider_acct = Account.create()
    signer = LocalDevSigner(secrets.token_bytes(32), model_id=model_id)
    channel = secrets.token_bytes(32)
    terms = ChannelTerms(
        provider=provider_acct.address,
        meter=signer.address,
        reader=bytes(aggregator_reader.public_key),
        deadline=now[0] + 3600,
        rates=(300_000, 60_000, 1_200_000, 1_200_000),
        auth_mode=AUTH_EOA_ONLY,
    )
    verifier = StaticChannelVerifier()
    verifier.register(
        ChannelState(
            channel=channel,
            buyer=aggregator_acct.address,
            deposited=10_000_000,
            spent=0,
            closed=False,
            paid_job=False,
            chain_timestamp=now[0],
            terms=terms,
        )
    )
    cfg = ProviderConfig(
        provider_address=provider_acct.address,
        chain_id=chain_id,
        contract_address=contract,
        model_id=model_id,
        rates=terms.rates,
        min_margin_seconds=60,
        outbox_bearer_token="test-outbox-token",
        prefix_caching_enabled=True,
    )
    journal = AdmissionJournal(pathlib.Path(tmpdir) / "provider.db")
    backend = DeterministicDevBackend(model_id=model_id)
    service = ProviderService(
        config=cfg,
        signer=signer,
        verifier=verifier,
        journal=journal,
        backend=backend,
        clock=lambda: now[0],
    )
    return {
        "service": service,
        "journal": journal,
        "channel": channel,
        "chain_id": chain_id,
        "contract": contract,
        "model_id": model_id,
        "aggregator_acct": aggregator_acct,
        "aggregator_reader": aggregator_reader,
        "now": now,
    }


def _aggregator_submit(fx, e2ee_messages, *, stream: bool = False):
    """Simulate a blind aggregator (OpenRouter) forwarding ciphertext over its shared channel."""
    salt = secrets.token_bytes(32)
    job = canonical_request_job_id(
        salt,
        model=fx["model_id"],
        messages=e2ee_messages,
        max_tokens=128,
        temperature=0.0,
    )
    voucher = JobVoucher(
        channel=fx["channel"],
        job=job,
        ceiling=500_000,
        valid_until=fx["now"][0] + 600,
    )
    sig = sign_voucher(
        bytes(fx["aggregator_acct"].key),
        domain_separator(fx["chain_id"], fx["contract"]),
        voucher,
    )
    payload = {
        "channel": "0x" + fx["channel"].hex(),
        "voucher": {
            "channel": "0x" + fx["channel"].hex(),
            "job": "0x" + job.hex(),
            "ceiling": voucher.ceiling,
            "valid_until": voucher.valid_until,
        },
        "voucher_sig": "0x" + sig.hex(),
        "reader_pk": "0x" + bytes(fx["aggregator_reader"].public_key).hex(),
        "request_salt": "0x" + salt.hex(),
        "model": fx["model_id"],
        "messages": e2ee_messages,
        "max_tokens": 128,
        "temperature": 0.0,
    }
    if stream:
        return list(fx["service"].handle_infer_stream(payload))
    resp = fx["service"].handle_infer(payload)
    # Even after the aggregator decrypts its channel delivery envelope, the
    # inner `content` must STILL be opaque TIMP-E2EE-v1 ciphertext!
    encrypted = bytes.fromhex(resp["encrypted"].removeprefix("0x"))
    release_key = bytes.fromhex(resp["release_key"].removeprefix("0x"))
    delivery = json.loads(
        decrypt_delivery(
            encrypted,
            release_key,
            fx["channel"],
            job,
            fx["aggregator_reader"],
        ).decode("utf-8")
    )
    return resp, delivery


class BlindProxyE2EETests(unittest.TestCase):
    def test_blind_proxy_non_streaming_hides_prompt_and_completion_while_metering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                quote = fx["service"].get_quote()
                enclave_pub = quote["e2ee_x25519_pubkey"]
                self.assertTrue(enclave_pub.startswith("0x") and len(enclave_pub) == 66)

                user_a = X25519PrivateKey.generate()
                user_b = X25519PrivateKey.generate()
                secret_prompt = "TOP_SECRET_MERGER_TERM_SHEET_99421"

                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": secret_prompt}],
                    temperature=0.0,
                )
                self.assertTrue(is_e2ee_messages(wire_msgs))
                # Aggregator cannot see prompt plaintext on the wire
                self.assertNotIn(secret_prompt, json.dumps(wire_msgs))

                _resp, delivery = _aggregator_submit(fx, wire_msgs, stream=False)

                # Aggregator sees cleartext usage for credit billing, but ONLY ciphertext content
                self.assertGreater(delivery["usage"]["uncached"], 0)
                self.assertGreater(delivery["usage"]["visible"], 0)
                self.assertTrue(delivery["content"].startswith(E2EE_PREFIX))
                self.assertNotIn(secret_prompt, delivery["content"])
                self.assertNotIn("deterministic", delivery["content"].lower())

                # User A decrypts the real completion cleanly
                opened = open_e2ee_payload(
                    client_privkey=user_a,
                    expected_enclave_pubkey=enclave_pub,
                    wire_text=delivery["content"],
                )
                self.assertTrue(opened["content"])
                self.assertEqual(opened["finish_reason"], "stop")

                # User B (or the aggregator) cannot decrypt User A's response
                with self.assertRaises(CryptoError):
                    open_e2ee_payload(
                        client_privkey=user_b,
                        expected_enclave_pubkey=enclave_pub,
                        wire_text=delivery["content"],
                    )
            finally:
                fx["journal"].close()

    def test_per_user_cache_salt_isolated_behind_shared_aggregator_channel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                user_b = X25519PrivateKey.generate()
                shared_msgs = [
                    {"role": "system", "content": "Confidential repo context block. " * 25},
                    {"role": "user", "content": "Summarize module A."},
                ]

                _, d_a1 = _aggregator_submit(
                    fx,
                    seal_e2ee_request(enclave_pubkey=enclave_pub, client_privkey=user_a, messages=shared_msgs),
                )
                _, d_a2 = _aggregator_submit(
                    fx,
                    seal_e2ee_request(enclave_pubkey=enclave_pub, client_privkey=user_a, messages=shared_msgs),
                )
                _, d_b1 = _aggregator_submit(
                    fx,
                    seal_e2ee_request(enclave_pubkey=enclave_pub, client_privkey=user_b, messages=shared_msgs),
                )

                # User A gets a cache hit on turn 2; User B behind the SAME aggregator channel gets 0!
                self.assertEqual(d_a1["usage"]["cached"], 0)
                self.assertGreater(d_a2["usage"]["cached"], 0)
                self.assertEqual(d_b1["usage"]["cached"], 0)
            finally:
                fx["journal"].close()

    def test_blind_proxy_streaming_sse_encrypts_every_chunk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": "STREAM_SECRET_ALPHA"}],
                )
                chunks = _aggregator_submit(fx, wire_msgs, stream=True)
                encrypted_deltas = [
                    c["choices"][0]["delta"]["content"]
                    for c in chunks
                    if c.get("choices") and c["choices"][0].get("delta", {}).get("content")
                ]
                self.assertGreater(len(encrypted_deltas), 0)
                decrypted_parts: list[str] = []
                for wire_delta in encrypted_deltas:
                    self.assertTrue(wire_delta.startswith(E2EE_CHUNK_PREFIX))
                    self.assertNotIn("STREAM_SECRET_ALPHA", wire_delta)
                    part = open_e2ee_payload(
                        client_privkey=user_a,
                        expected_enclave_pubkey=enclave_pub,
                        wire_text=wire_delta,
                    )
                    decrypted_parts.append(part.get("content", ""))
                self.assertTrue("".join(decrypted_parts).strip())
                # Final chunk carries cleartext usage for aggregator billing
                final_usage = [c.get("usage") for c in chunks if c.get("usage")]
                self.assertTrue(final_usage and final_usage[-1]["total_tokens"] > 0)
            finally:
                fx["journal"].close()


if __name__ == "__main__":
    unittest.main()
