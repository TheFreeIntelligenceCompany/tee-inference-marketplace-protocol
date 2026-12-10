"""Full multi-service E2E integration test against local Cancun Anvil.

Spawns Anvil, deploys compiled `MockUSDC` and `DeliveryChannel` from
`protocol/contracts/out/`, starts real `ProviderServer` and `BuyerProxyServer`
on ephemeral loopback ports, executes multiple OpenAI `/v1/chat/completions`
requests with zero on-chain writes on the hot path, batch-settles via
`KeeperService` (`settleMany`) including a deliberately corrupted entry to verify
`Skipped` survival, recovers exact plaintexts via `RecoveryReader` from
`RecoveryData` logs, closes the expired channel, withdraws credits, and asserts
exact USDC conservation.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any, Iterator
import unittest
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3

from timp.buyer import BuyerProxyServer, BuyerWallet, default_provider_infer
from timp.enclave import LocalDevSigner
from timp.keeper import KeeperService
from timp.provider import (
    AdmissionJournal,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderServer,
    ProviderService,
    Web3ChannelVerifier,
)
from timp.recovery import RecoveryError, RecoveryReader
from timp.wire import ClaimEnvelope, FinalReceipt, address_from_privkey

PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_OUT = PROTOCOL_ROOT / "contracts" / "out"
MODEL_ID = "timp-e2e-dev-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)  # micro-USDC per 1M tokens


def _load_artifact(contract_name: str) -> dict[str, Any]:
    path = CONTRACTS_OUT / f"{contract_name}.sol" / f"{contract_name}.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Compiled Foundry artifact not found at {path}. "
            f"Run `forge build` in {PROTOCOL_ROOT / 'contracts'} first."
        )
    return json.loads(path.read_text(encoding="utf-8"))


@contextmanager
def _local_anvil() -> Iterator[tuple[Web3, str]]:
    if shutil.which("anvil") is None:
        raise RuntimeError("`anvil` binary not found in PATH")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            "anvil",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--hardfork",
            "cancun",
            "--chain-id",
            "31337",
            "--mnemonic-random",
            "12",
            "--no-cors",
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
        for _ in range(100):
            if proc.poll() is not None:
                stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                raise RuntimeError(f"local Anvil failed to start: {stderr}")
            if w3.is_connected():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("timed out waiting for local Anvil RPC")
        assert w3.eth.chain_id == 31337
        yield w3, rpc_url
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _deploy(w3: Web3, deployer: str, contract_name: str, *ctor_args: Any) -> tuple[Any, list[dict[str, Any]]]:
    artifact = _load_artifact(contract_name)
    abi = artifact["abi"]
    bytecode = artifact["bytecode"]["object"]
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = factory.constructor(*ctor_args).transact({"from": deployer, "gas": 6_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt["status"] == 1, f"failed to deploy {contract_name}"
    return w3.eth.contract(address=receipt["contractAddress"], abi=abi), abi


def _send_signed(w3: Web3, fn: Any, signer_sk: SigningKey) -> Any:
    sender = address_from_privkey(signer_sk)
    tx = fn.build_transaction(
        {
            "from": sender,
            "nonce": w3.eth.get_transaction_count(sender, "pending"),
            "chainId": w3.eth.chain_id,
            "gas": 1_000_000,
        }
    )
    signed = w3.eth.account.sign_transaction(tx, private_key=signer_sk.secret)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt["status"] == 1, f"signed tx {fn.fn_name} reverted"
    return receipt


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    bearer: str,
    idempotency_key: str | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {bearer}",
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    req = Request(
        url,
        data=body,
        headers=headers,
        method="POST",
    )
    with urlopen(req, timeout=timeout) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        data = json.loads(resp.read().decode("utf-8"))
        return resp.status, headers, data


class TestEndToEndAnvil(unittest.TestCase):
    def test_full_lifecycle_inference_batch_settle_recovery_and_withdraw(self) -> None:
        with _local_anvil() as (w3, rpc_url), tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            deployer = w3.eth.accounts[0]
            provider_addr = w3.eth.accounts[1]
            keeper_addr = w3.eth.accounts[2]

            # 1. Deploy MockUSDC + DeliveryChannel from Foundry artifacts.
            usdc, _ = _deploy(w3, deployer, "MockUSDC")
            channel_contract, delivery_abi = _deploy(w3, deployer, "DeliveryChannel", usdc.address)

            # 2. Create buyer keys, fund buyer with ETH + MockUSDC.
            buyer_sk = SigningKey()
            buyer_addr = address_from_privkey(buyer_sk)
            buyer_reader_sk = X25519PrivateKey.generate()
            initial_usdc = 10_000
            deposit_amount = 10_000

            eth_tx = w3.eth.send_transaction(
                {"from": deployer, "to": buyer_addr, "value": 10**18}
            )
            w3.eth.wait_for_transaction_receipt(eth_tx)
            mint_tx = usdc.functions.mint(buyer_addr, initial_usdc).transact({"from": deployer})
            w3.eth.wait_for_transaction_receipt(mint_tx)
            self.assertEqual(usdc.functions.balanceOf(buyer_addr).call(), initial_usdc)

            # 3. Start real ProviderServer on an ephemeral loopback port.
            meter_signer = LocalDevSigner(model_id=MODEL_ID)
            provider_journal = AdmissionJournal(tmp / "provider.db")
            verifier = Web3ChannelVerifier(w3, channel_contract.address, confirmations=1)
            outbox_token = "timp-outbox-secret-" + secrets.token_hex(8)
            provider_service = ProviderService(
                ProviderConfig(
                    provider_address=provider_addr,
                    chain_id=w3.eth.chain_id,
                    contract_address=channel_contract.address,
                    model_id=MODEL_ID,
                    rates=RATES,
                    min_margin_seconds=30,
                    outbox_bearer_token=outbox_token,
                ),
                signer=meter_signer,
                journal=provider_journal,
                backend=DeterministicDevBackend(model_id=MODEL_ID, reasoning_ratio=0.2),
                verifier=verifier,
            )
            provider_server = ProviderServer(("127.0.0.1", 0), provider_service)
            provider_thread = threading.Thread(target=provider_server.serve_forever, daemon=True)
            provider_thread.start()

            # 4. Create BuyerWallet and open the channel on-chain.
            buyer_wallet = BuyerWallet(
                tmp / "buyer.db",
                buyer_sk,
                buyer_reader_sk,
                allow_insecure_http=True,
            )
            latest_ts = int(w3.eth.get_block("latest")["timestamp"])
            deadline = max(int(time.time()), latest_ts) + 3600

            ch_id = buyer_wallet.open_channel(
                w3,
                channel_contract.address,
                provider_server.base_url,
                provider_addr,
                meter_signer.address,
                RATES,
                deposit_amount,
                deadline,
                model=MODEL_ID,
                token_address=usdc.address,
            )
            # Mine 1 block so confirmations=1 sees the funded channel.
            w3.provider.make_request("evm_mine", [])

            # Adapter bridging BuyerProxyServer -> ProviderServer /v1/infer over real HTTP.
            # Supports both nested {"request": {...}} and flattened payloads seamlessly.
            def _http_provider_caller(
                provider_url: str,
                payload: dict[str, Any],
                *,
                timeout: float = 30.0,
            ) -> dict[str, Any]:
                adapted = dict(payload)
                if "request" in adapted and isinstance(adapted["request"], dict):
                    req_obj = adapted.pop("request")
                    for key in ("model", "messages", "temperature", "cache_salt"):
                        if key in req_obj and key not in adapted:
                            adapted[key] = req_obj[key]
                    if "max_tokens" not in adapted:
                        adapted["max_tokens"] = (
                            req_obj.get("max_completion_tokens")
                            or req_obj.get("max_tokens")
                            or 64
                        )
                adapted.setdefault("reader_pk", "0x" + buyer_wallet.reader_public_key.hex())
                return default_provider_infer(
                    provider_url,
                    adapted,
                    timeout=timeout,
                    allow_insecure_http=True,
                )

            api_key = "timp-test-key-" + secrets.token_hex(8)
            buyer_proxy = BuyerProxyServer(
                ("127.0.0.1", 0),
                buyer_wallet,
                api_key,
                default_max_tokens=32,
                voucher_ttl=600,
                provider_caller=_http_provider_caller,
                allow_insecure_http=True,
            )
            buyer_proxy.start_background()

            try:
                # 5. Send multiple OpenAI /v1/chat/completions requests and verify ZERO block delta.
                block_before_inference = w3.eth.block_number
                prompts = [
                    "Summarize bilateral settlement channels in one sentence.",
                    "Explain why off-chain fast paths avoid block latency.",
                    "Describe canonical recovery from DeliveryChannel events.",
                ]
                observed_jobs: list[dict[str, Any]] = []

                for idx, prompt in enumerate(prompts):
                    status, headers, body = _http_post_json(
                        f"{buyer_proxy.base_url}/v1/chat/completions",
                        {
                            "model": MODEL_ID,
                            "messages": [{"role": "user", "content": prompt}],
                            "max_completion_tokens": 24,
                            "temperature": 0,
                        },
                        bearer=api_key,
                        idempotency_key=f"e2e-req-{idx}-{secrets.token_hex(6)}",
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(body["object"], "chat.completion")
                    self.assertEqual(len(body["choices"]), 1)
                    self.assertEqual(headers["x-timp-channel"], "0x" + ch_id.hex())

                    job_bytes = bytes.fromhex(headers["x-timp-job"][2:])
                    charge = int(headers["x-timp-charge"])
                    self.assertGreater(charge, 0)
                    observed_jobs.append(
                        {
                            "job": job_bytes,
                            "charge": charge,
                            "http_content": body["choices"][0]["message"]["content"],
                        }
                    )

                # Critical invariant: block number stayed UNCHANGED during all inference calls!
                self.assertEqual(w3.eth.block_number, block_before_inference)

                # 6. Run KeeperService to batch-settle via settleMany, including a deliberately
                #    corrupted row to verify on-chain `Skipped` survival.
                keeper = KeeperService(
                    w3,
                    channel_contract,
                    sender=keeper_addr,
                    provider_urls=[provider_server.base_url],
                    max_batch=8,
                    deadline_margin_sec=10,
                    auth_headers={"Authorization": f"Bearer {outbox_token}"},
                    allowed_identities_by_origin={
                        provider_server.base_url: [(provider_addr, meter_signer.address)],
                    },
                    confirmations=1,
                )
                polled = keeper.poll_outbox(provider_server.base_url)
                self.assertEqual(len(polled), len(prompts))

                # Build a corrupted envelope with a fresh job ID and invalid release_key
                # (H-3: keeper rejects invalid release_hash offline before broadcasting).
                sample = polled[0]
                bad_job = secrets.token_bytes(32)
                corrupted = ClaimEnvelope(
                    channel=sample.channel,
                    ceiling=sample.ceiling,
                    valid_until=sample.valid_until,
                    voucher_sig=sample.voucher_sig,
                    receipt=FinalReceipt(
                        job=bad_job,
                        counters=sample.receipt.counters,
                        package_hash=sample.receipt.package_hash,
                        release_hash=sample.receipt.release_hash,
                    ),
                    witness_sig=sample.witness_sig,
                    encrypted=sample.encrypted,
                    release_key=bytes(32),
                )

                report = keeper.settle_envelopes(
                    [*polled, corrupted],
                    provider_url=provider_server.base_url,
                )

                self.assertEqual(len(report.tx_hashes), 1)
                self.assertEqual(report.settled_count, len(prompts))
                self.assertEqual(report.skipped_count, 1)
                self.assertEqual(report.skipped[0].reason, "local_invalid:release_hash")
                self.assertEqual(report.skipped[0].job, bad_job)
                self.assertIsNone(report.skipped[0].index)
                # Before confirmation depth is reached, settlements are provisional (not finalized-acked).
                self.assertEqual(len(report.acknowledged), 0)

                # On-chain paidJob state matches exactly at latest.
                for item in observed_jobs:
                    self.assertTrue(channel_contract.functions.paidJob(ch_id, item["job"]).call())
                self.assertFalse(channel_contract.functions.paidJob(ch_id, bad_job).call())

                expected_total_paid = sum(item["charge"] for item in observed_jobs)
                self.assertEqual(report.total_amount, expected_total_paid)

                # Mine 1 block so confirmations=1 sees the settled transaction, then finalize acks.
                w3.provider.make_request("evm_mine", [])
                finalized_acks = keeper.reconcile_pending()
                self.assertEqual(len(finalized_acks), len(prompts))

                # Provider outbox should now be completely drained of unsettled jobs.
                self.assertEqual(keeper.poll_outbox(provider_server.base_url), [])
                self.assertEqual(provider_journal.get_outbox(include_settled=False), [])

                # 7. Simulate buyer losing local HTTP responses and recovering exact plaintext
                #    strictly from canonical on-chain `Delivered` + `RecoveryData` logs.
                recovery_reader = RecoveryReader(
                    w3,
                    channel_contract.address,
                    confirmations=1,
                    abi=delivery_abi,
                )
                for item in observed_jobs:
                    recovered = recovery_reader.recover(ch_id, item["job"], buyer_reader_sk)
                    self.assertEqual(recovered.amount, item["charge"])
                    recovered_json = json.loads(recovered.plaintext.decode("utf-8"))
                    http_content = item["http_content"]
                    matches_direct = http_content == recovered_json["content"]
                    matches_wrapped = False
                    if not matches_direct:
                        try:
                            matches_wrapped = json.loads(http_content) == recovered_json
                        except json.JSONDecodeError:
                            matches_wrapped = False
                    self.assertTrue(
                        matches_direct or matches_wrapped,
                        f"recovered plaintext {recovered_json!r} did not match HTTP {http_content!r}",
                    )

                all_recovered = recovery_reader.recover_channel(ch_id, buyer_reader_sk)
                self.assertEqual(len(all_recovered), len(prompts))

                # An unrelated X25519 key cannot decrypt recovered payloads.
                with self.assertRaises(RecoveryError):
                    recovery_reader.recover(
                        ch_id, observed_jobs[0]["job"], X25519PrivateKey.generate()
                    )

                # 8. Advance chain time past deadline, close channel via KeeperService,
                #    withdraw credits for provider and buyer, and assert exact USDC conservation.
                w3.provider.make_request("evm_setNextBlockTimestamp", [deadline + 1])
                w3.provider.make_request("evm_mine", [])

                closed = keeper.close_expired_channels([ch_id])
                self.assertEqual(len(closed), 1)
                self.assertEqual(closed[0].channel, ch_id)
                self.assertEqual(closed[0].returned, deposit_amount - expected_total_paid)

                # Provider withdraws accrued earnings.
                prov_withdraw_tx = channel_contract.functions.withdraw().transact(
                    {"from": provider_addr}
                )
                prov_receipt = w3.eth.wait_for_transaction_receipt(prov_withdraw_tx)
                self.assertEqual(prov_receipt["status"], 1)

                # Buyer withdraws unused deposit.
                _send_signed(w3, channel_contract.functions.withdraw(), buyer_sk)

                # Exact USDC conservation assertions.
                provider_balance = usdc.functions.balanceOf(provider_addr).call()
                buyer_balance = usdc.functions.balanceOf(buyer_addr).call()
                contract_balance = usdc.functions.balanceOf(channel_contract.address).call()

                self.assertEqual(provider_balance, expected_total_paid)
                self.assertEqual(buyer_balance, initial_usdc - expected_total_paid)
                self.assertEqual(contract_balance, 0)
                self.assertEqual(provider_balance + buyer_balance, initial_usdc)
            finally:
                buyer_proxy.stop()
                provider_server.shutdown()
                provider_server.server_close()
                provider_thread.join(timeout=5.0)
                buyer_wallet.close()
                provider_journal.close()


if __name__ == "__main__":
    unittest.main()
