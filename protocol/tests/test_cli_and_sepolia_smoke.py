"""Tests for standalone TIMP CLIs, Keeper WAL write-ahead, Buyer inverse-lock & /healthz,
and end-to-end execution of `protocol/scripts/base_sepolia_smoke.py` against local Anvil.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any, Iterator
import unittest
from unittest.mock import MagicMock, patch
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_account import Account
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3

from timp.buyer import BuyerProxyServer, BuyerWallet
from timp.keeper import KeeperService, PendingTxIntent
from timp.recovery import DELIVERY_CHANNEL_ABI
from timp.wire import ChannelTerms, address_from_privkey, channel_id as compute_channel_id

PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_OUT = PROTOCOL_ROOT / "contracts" / "out"
SMOKE_SCRIPT = PROTOCOL_ROOT / "scripts" / "base_sepolia_smoke.py"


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


def _deploy(w3: Web3, deployer: str, contract_name: str, *ctor_args: Any) -> Any:
    artifact = _load_artifact(contract_name)
    abi = artifact["abi"]
    bytecode = artifact["bytecode"]["object"]
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = factory.constructor(*ctor_args).transact({"from": deployer, "gas": 6_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt["status"] == 1, f"failed to deploy {contract_name}"
    return w3.eth.contract(address=receipt["contractAddress"], abi=abi)


class TestCLIHelp(unittest.TestCase):
    """Verify standalone CLI entry points exit 0 cleanly on `--help`."""

    def _run_help(self, module_name: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", module_name, "--help"],
            cwd=str(PROTOCOL_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_keeper_help_exits_zero(self) -> None:
        proc = self._run_help("timp.keeper")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("usage:", proc.stdout.lower())

    def test_buyer_help_exits_zero(self) -> None:
        proc = self._run_help("timp.buyer")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("usage:", proc.stdout.lower())

    def test_buyer_resume_intents_help_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "timp.buyer", "resume-intents", "--help"],
            cwd=str(PROTOCOL_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("usage:", proc.stdout.lower())

    def test_recovery_help_exits_zero(self) -> None:
        proc = self._run_help("timp.recovery")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("usage:", proc.stdout.lower())


class TestKeeperWALWriteAhead(unittest.TestCase):
    """Verify Keeper WAL persists PendingTxIntent BEFORE send_raw_transaction and fails closed."""

    def _make_stub_keeper(
        self,
        tx_state_path: Path,
        *,
        send_raw_side_effect: Any,
    ) -> tuple[KeeperService, MagicMock, Any, str]:
        privkey_bytes = secrets.token_bytes(32)
        sender = address_from_privkey(SigningKey(privkey_bytes))
        contract_addr = "0x" + "11" * 20

        eth = MagicMock()
        eth.chain_id = 31337
        eth.gas_price = 1_000_000_000
        eth.max_priority_fee = 100_000_000
        eth.get_block.return_value = {"baseFeePerGas": 1_000_000_000, "timestamp": 1_700_000_000}
        eth.get_transaction_count.side_effect = lambda _addr, block="latest": 7
        eth.get_transaction_receipt.side_effect = Exception("not mined")
        eth.account = Account
        eth.send_raw_transaction.side_effect = send_raw_side_effect

        w3 = SimpleNamespace(eth=eth)
        contract = SimpleNamespace(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)

        keeper = KeeperService(
            w3,
            contract,
            sender=sender,
            private_key=privkey_bytes,
            provider_urls=[],
            tx_state_path=tx_state_path,
        )

        fn = MagicMock()
        fn.fn_name = "settleMany"
        fn.args = ()
        fn._encode_transaction_data.return_value = "0xdeadbeef"

        def _build_tx(params: dict[str, Any]) -> dict[str, Any]:
            tx = dict(params)
            tx["to"] = contract_addr
            tx["value"] = 0
            tx["data"] = "0xdeadbeef"
            return tx

        fn.build_transaction.side_effect = _build_tx
        return keeper, eth, fn, sender

    def test_wal_persisted_before_send_raw_transaction_and_survives_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "keeper-tx-state.json"
            observed_on_disk: dict[str, Any] = {}

            def _crash_on_broadcast(raw_tx: bytes) -> bytes:
                # WAL MUST already exist on disk BEFORE broadcast completes.
                self.assertTrue(
                    tx_state_path.exists(),
                    "PendingTxIntent was not persisted to tx_state_path before send_raw_transaction",
                )
                raw = json.loads(tx_state_path.read_text(encoding="utf-8"))
                intent = PendingTxIntent.from_dict(raw)
                observed_on_disk["intent"] = intent
                observed_on_disk["raw_len"] = len(raw_tx)
                raise RuntimeError("simulated process crash during broadcast")

            keeper, eth, fn, sender = self._make_stub_keeper(
                tx_state_path,
                send_raw_side_effect=_crash_on_broadcast,
            )

            with self.assertRaisesRegex(RuntimeError, "simulated process crash during broadcast"):
                keeper._broadcast_tx(fn, gas=250_000)

            self.assertEqual(eth.send_raw_transaction.call_count, 1)
            self.assertIn("intent", observed_on_disk)
            intent: PendingTxIntent = observed_on_disk["intent"]
            self.assertEqual(intent.chain_id, 31337)
            self.assertEqual(intent.sender.lower(), sender.lower())
            self.assertEqual(intent.nonce, 7)
            self.assertEqual(len(intent.tx_hashes), 1)
            self.assertEqual(intent.bump_count, 0)

            # After the crash, the WAL file must still be intact on disk for recovery on restart.
            self.assertTrue(tx_state_path.exists())
            reloaded = PendingTxIntent.from_dict(
                json.loads(tx_state_path.read_text(encoding="utf-8"))
            )
            self.assertEqual(reloaded.nonce, 7)
            self.assertEqual(reloaded.calldata_hash, intent.calldata_hash)
            self.assertEqual(reloaded.tx_hashes, intent.tx_hashes)

    def test_wal_disk_write_error_fails_closed_before_broadcast(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "keeper-tx-state.json"
            keeper, eth, fn, _sender = self._make_stub_keeper(
                tx_state_path,
                send_raw_side_effect=lambda _raw: b"\xaa" * 32,
            )

            with patch.object(
                keeper,
                "_save_tx_state",
                side_effect=OSError("simulated disk full"),
            ):
                with self.assertRaisesRegex(OSError, "simulated disk full"):
                    keeper._broadcast_tx(fn, gas=250_000)

            # Fail-closed: send_raw_transaction MUST NOT be called if WAL write failed.
            self.assertEqual(eth.send_raw_transaction.call_count, 0)

    def test_corrupt_wal_fails_closed_on_init(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "keeper-tx-state.json"
            tx_state_path.write_text("{corrupt-json", encoding="utf-8")

            privkey_bytes = secrets.token_bytes(32)
            sender = address_from_privkey(SigningKey(privkey_bytes))
            contract_addr = "0x" + "11" * 20

            eth = MagicMock()
            eth.chain_id = 31337
            eth.account = Account
            w3 = SimpleNamespace(eth=eth)
            contract = SimpleNamespace(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)

            with self.assertRaisesRegex(RuntimeError, "failed to load persisted tx state"):
                KeeperService(
                    w3,
                    contract,
                    sender=sender,
                    private_key=privkey_bytes,
                    provider_urls=[],
                    tx_state_path=tx_state_path,
                )

    def test_unlocked_account_nonce_none_fails_closed_when_wal_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "keeper-tx-state.json"
            sender = "0x" + "22" * 20
            contract_addr = "0x" + "11" * 20

            eth = MagicMock()
            eth.chain_id = 31337
            eth.gas_price = 1_000_000_000
            eth.max_priority_fee = 100_000_000
            eth.get_block.return_value = {"baseFeePerGas": 1_000_000_000, "timestamp": 1_700_000_000}
            # Simulate an unlocked-account RPC where get_transaction_count fails/unavailable -> _try_get_nonce returns None.
            eth.get_transaction_count.side_effect = RuntimeError("nonce unavailable")
            eth.get_transaction_receipt.side_effect = Exception("not mined")
            w3 = SimpleNamespace(eth=eth)
            contract = SimpleNamespace(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)

            keeper = KeeperService(
                w3,
                contract,
                sender=sender,
                private_key=None,
                provider_urls=[],
                tx_state_path=tx_state_path,
            )

            fn = MagicMock()
            fn.fn_name = "settleMany"
            fn.args = ()
            fn._encode_transaction_data.return_value = "0xdeadbeef"

            with self.assertRaisesRegex(
                RuntimeError,
                "cannot_broadcast_without_nonce_when_wal_enabled",
            ):
                keeper._broadcast_tx(fn, gas=250_000)

            self.assertEqual(fn.transact.call_count, 0)
            self.assertEqual(eth.send_raw_transaction.call_count, 0)


class TestBuyerOpenChannelAndHealthz(unittest.TestCase):
    """Verify Buyer open_channel inverse-lock deduplication and /healthz last_reconcile_error."""

    def test_open_channel_inverse_lock_returns_ch_id_without_duplicate_tx(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            buyer_sk = SigningKey()
            reader_sk = X25519PrivateKey.generate()
            wallet = BuyerWallet(
                Path(td) / "buyer.db",
                buyer_sk,
                reader_sk,
                allow_insecure_http=True,
                allow_unverified_dev_attestation=True,
            )
            try:
                chain_id = 31337
                contract_addr = "0x" + "22" * 20
                token_addr = "0x" + "33" * 20
                provider_addr = "0x" + "44" * 20
                meter_addr = "0x" + "55" * 20
                salt = secrets.token_bytes(32)
                rates = (300_000, 60_000, 1_200_000, 1_200_000)
                deposit = 10_000
                deadline = int(time.time()) + 3600
                intent_id = "open-inverse-lock-test-1"

                terms = ChannelTerms(
                    provider=provider_addr,
                    meter=meter_addr,
                    reader=wallet.reader_public_key,
                    deadline=deadline,
                    rates=rates,
                )
                expected_ch_id = compute_channel_id(
                    chain_id,
                    contract_addr,
                    wallet.buyer_address,
                    salt,
                    terms,
                    deposit,
                )

                fake_eth = MagicMock()
                fake_eth.chain_id = chain_id
                fake_eth.contract.return_value = MagicMock()
                fake_eth.get_transaction_count.side_effect = AssertionError(
                    "get_transaction_count must not be called when intent is already active"
                )
                fake_eth.send_raw_transaction.side_effect = AssertionError(
                    "send_raw_transaction must not be called when intent is already active"
                )
                fake_w3 = SimpleNamespace(eth=fake_eth)

                result_box: dict[str, Any] = {}

                def _worker() -> None:
                    try:
                        result_box["ch_id"] = wallet.open_channel(
                            fake_w3,  # type: ignore[arg-type]
                            contract_addr,
                            "http://127.0.0.1:9999",
                            provider_addr,
                            meter_addr,
                            rates,
                            deposit,
                            deadline,
                            model="test-model",
                            salt=salt,
                            token_address=token_addr,
                            intent_id=intent_id,
                        )
                    except BaseException as exc:  # pragma: no cover
                        result_box["exc"] = exc

                # Hold _tx_lock so open_channel inserts the pending intent, then blocks on _tx_lock.
                with wallet._tx_lock:
                    t = threading.Thread(target=_worker, daemon=True)
                    t.start()

                    # Wait until open_channel has inserted the intent row into SQLite.
                    deadline_wait = time.monotonic() + 5.0
                    found = False
                    while time.monotonic() < deadline_wait:
                        with wallet._lock:
                            row = wallet._db.execute(
                                "SELECT status FROM channel_open_intents WHERE intent_id = ?",
                                (intent_id,),
                            ).fetchone()
                        if row is not None:
                            found = True
                            break
                        time.sleep(0.01)
                    self.assertTrue(found, "open_channel did not persist intent before waiting on _tx_lock")

                    # Simulate background `resume_open_intents` activating/confirming the intent while holding _tx_lock.
                    with wallet._lock:
                        wallet._db.execute(
                            "UPDATE channel_open_intents SET status = 'confirmed' WHERE intent_id = ?",
                            (intent_id,),
                        )
                        wallet._db.commit()

                # Releasing _tx_lock lets open_channel re-read status=='active' and return ch_id cleanly.
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive(), "open_channel thread did not finish")
                self.assertNotIn("exc", result_box, f"open_channel raised: {result_box.get('exc')}")
                self.assertEqual(result_box["ch_id"], expected_ch_id)
                self.assertEqual(fake_eth.get_transaction_count.call_count, 0)
                self.assertEqual(fake_eth.send_raw_transaction.call_count, 0)
            finally:
                wallet.close()

    def test_healthz_exposes_last_reconcile_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            buyer_sk = SigningKey()
            reader_sk = X25519PrivateKey.generate()
            wallet = BuyerWallet(
                Path(td) / "buyer.db",
                buyer_sk,
                reader_sk,
                allow_insecure_http=True,
                allow_unverified_dev_attestation=True,
            )
            fake_eth = MagicMock()
            fake_eth.chain_id = 31337
            fake_w3 = SimpleNamespace(eth=fake_eth)

            proxy = BuyerProxyServer(
                ("127.0.0.1", 0),
                wallet,
                api_key="test-healthz-key",
                allow_insecure_http=True,
                allow_unverified_dev_attestation=True,
                reconcile_rpc=fake_w3,  # type: ignore[arg-type]
                reconcile_chain_id=31337,
                reconcile_interval=300.0,
                reconcile_on_startup=False,
            )
            proxy.start_background()
            try:
                auth_req = Request(
                    f"{proxy.base_url}/healthz",
                    headers={"Authorization": "Bearer test-healthz-key"},
                )

                # Initially healthy: unauthenticated /healthz omits last_reconcile_error;
                # authenticated /healthz exposes last_reconcile_error == None.
                with urlopen(f"{proxy.base_url}/healthz", timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    unauth_ok = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(unauth_ok["status"], "ok")
                self.assertTrue(unauth_ok["reconcile_ok"])
                self.assertNotIn("last_reconcile_error", unauth_ok)

                with urlopen(auth_req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    auth_ok = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(auth_ok["status"], "ok")
                self.assertTrue(auth_ok["reconcile_ok"])
                self.assertIsNone(auth_ok["last_reconcile_error"])

                # Trigger a reconcile error and confirm:
                # - unauthenticated /healthz reports degraded WITHOUT leaking raw error text
                # - authenticated /healthz reports degraded WITH last_reconcile_error
                with (
                    patch.object(
                        wallet,
                        "resume_open_intents",
                        side_effect=RuntimeError("simulated rpc timeout"),
                    ),
                    patch.object(
                        wallet,
                        "reconcile_expired",
                        return_value={"settled": 0, "settled_pending_amount": 0, "expired": 0},
                    ),
                ):
                    proxy.reconcile_once()

                with urlopen(f"{proxy.base_url}/healthz", timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    unauth_raw = resp.read().decode("utf-8")
                    unauth_degraded = json.loads(unauth_raw)
                self.assertEqual(unauth_degraded["status"], "degraded")
                self.assertFalse(unauth_degraded["reconcile_ok"])
                self.assertNotIn("last_reconcile_error", unauth_degraded)
                self.assertNotIn("simulated rpc timeout", unauth_raw)

                with urlopen(auth_req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    auth_degraded = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(auth_degraded["status"], "degraded")
                self.assertFalse(auth_degraded["reconcile_ok"])
                self.assertIsInstance(auth_degraded["last_reconcile_error"], str)
                self.assertIn("simulated rpc timeout", auth_degraded["last_reconcile_error"])
            finally:
                proxy.stop()
                wallet.close()


class TestBaseSepoliaSmokeOnAnvil(unittest.TestCase):
    """Run `protocol/scripts/base_sepolia_smoke.py` end-to-end against a fresh local Anvil."""

    def test_base_sepolia_smoke_end_to_end_anvil(self) -> None:
        with _local_anvil() as (w3, rpc_url), tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            deployer = w3.eth.accounts[0]

            # 1. Deploy MockUSDC and DeliveryChannel from compiled Foundry artifacts.
            usdc = _deploy(w3, deployer, "MockUSDC")
            channel_contract = _deploy(w3, deployer, "DeliveryChannel", usdc.address)

            # 2. Generate distinct buyer, provider, and keeper EOA keys and fund them.
            buyer_sk = SigningKey()
            provider_sk = SigningKey()
            keeper_sk = SigningKey()
            buyer_addr = address_from_privkey(buyer_sk)
            keeper_addr = address_from_privkey(keeper_sk)

            for addr in (buyer_addr, keeper_addr):
                tx_hash = w3.eth.send_transaction({"from": deployer, "to": addr, "value": 10**18})
                w3.eth.wait_for_transaction_receipt(tx_hash)

            mint_hash = usdc.functions.mint(buyer_addr, 100_000).transact({"from": deployer})
            w3.eth.wait_for_transaction_receipt(mint_hash)

            # 3. Execute base_sepolia_smoke.py as a real subprocess with env-only secrets.
            report_path = tmp / "smoke-report.json"
            env = dict(os.environ)
            env["BUYER_PRIVATE_KEY"] = "0x" + buyer_sk.secret.hex()
            env["PROVIDER_PRIVATE_KEY"] = "0x" + provider_sk.secret.hex()
            env["KEEPER_PRIVATE_KEY"] = "0x" + keeper_sk.secret.hex()
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SMOKE_SCRIPT),
                    "--rpc-url",
                    rpc_url,
                    "--expected-chain-id",
                    "31337",
                    "--contract",
                    channel_contract.address,
                    "--token",
                    usdc.address,
                    "--num-requests",
                    "2",
                    "--deposit",
                    "10000",
                    "--confirmations",
                    "0",
                    "--out",
                    str(report_path),
                ],
                cwd=str(PROTOCOL_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"base_sepolia_smoke.py failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            # 4. Validate JSON calibration report on stdout and in --out file,
            #    and verify state_dir is preserved on exit by default.
            self.assertTrue(report_path.exists(), "smoke runner did not write --out report file")
            report = json.loads(proc.stdout)
            file_report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report, file_report)

            state_dir = Path(report["state_dir"])
            try:
                self.assertTrue(
                    state_dir.is_dir(),
                    f"expected base_sepolia_smoke.py to preserve state_dir on exit: {state_dir}",
                )
                self.assertTrue((state_dir / "buyer.db").exists())
                self.assertTrue((state_dir / "reader.key").exists())
                self.assertTrue((state_dir / "provider.db").exists())
            finally:
                shutil.rmtree(state_dir, ignore_errors=True)

            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["chain_id"], 31337)
            self.assertEqual(report["hot_path"]["num_requests"], 2)
            self.assertEqual(report["hot_path"]["pre_settlement_block_delta"], 0)
            self.assertEqual(report["hot_path"]["buyer_nonce_delta"], 0)
            self.assertEqual(report["hot_path"]["keeper_nonce_delta"], 0)
            self.assertTrue(report["idempotent_retry"]["verified"])
            self.assertEqual(report["idempotent_retry"]["outbox_count_before_settlement"], 2)

            self.assertEqual(report["settlement"]["settled_count"], 2)
            self.assertEqual(report["settlement"]["skipped_count"], 0)
            self.assertEqual(report["settlement"]["outbox_remaining"], 0)
            self.assertEqual(len(report["settlement"]["tx_hashes"]), 1)

            self.assertEqual(report["recovery"]["recovered_count"], 2)
            self.assertTrue(report["recovery"]["all_plaintexts_identical"])
            self.assertEqual(len(report["recovery"]["deliveries"]), 2)

            gas = report["gas_calibration"]
            self.assertEqual(gas["batch_tx_count"], 1)
            self.assertEqual(gas["settled_jobs"], 2)
            self.assertGreater(gas["gas_used"], 0)
            self.assertGreater(gas["gas_per_job"], 0)
            self.assertGreaterEqual(gas["total_l2_fee_wei"], 0)


if __name__ == "__main__":
    unittest.main()
