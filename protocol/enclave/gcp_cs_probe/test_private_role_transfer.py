"""Three-role private purchase using isolated synthetic actor state."""

from __future__ import annotations

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time

from coincurve import PrivateKey
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as ReaderKey
import pytest
import requests
from web3 import Web3
from timp.keeper import KeeperService

import private_client
import private_handoff
import private_release
import private_receipt
import private_relay
import private_trial
import private_transport
import qwen_buyer
import qwen_chain
import qwen_link
from private_attestation import bound_settings
from private_receipt import Session
from private_transport import PRIVATE_TRANSPORT_VERSION, encrypt_delta, open_private_order, receive, send
from timp.wire import address_from_privkey, decrypt_delivery, envelope_from_dict, envelope_to_dict
from test_private_typo_settlement import (
    BUYER_KEY,
    CHAIN_ID,
    DEPOSIT,
    KEEPER_KEY,
    METER_KEY,
    SELLER,
    _assert_funding_matches_order,
    _receive_and_ack_funding,
    _deploy,
    _ephemeral_tls_context,
    _free_loopback_port,
    _run_anvil,
    MNEMONIC,
)


def _write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o600)


def _local_keeper(w3, contract, **kwargs):
    # Anvil uses a 1 gwei priority floor; the test uses only loopback RPC.
    kwargs["max_fee_per_gas_wei"] = 2_000_000_000
    kwargs["max_priority_fee_per_gas_wei"] = 1_000_000_000
    return KeeperService(w3, contract, **kwargs)


@contextmanager
def _local_tls_connect(port):
    with closing(socket.create_connection(("127.0.0.1", port), timeout=10)) as sock:
        with private_transport.client_context().wrap_socket(
                sock, server_hostname="timp-local.invalid") as peer:
            peer.settimeout(30)
            yield peer


def test_buyer_seller_keeper_transfer_uses_only_public_envelope(tmp_path, monkeypatch, capsys):
    """A local buyer recovers after seller custody is unavailable to it."""
    anvil = shutil.which("anvil") or str(Path("~/.foundry/bin/anvil").expanduser())
    protocol_root = Path(__file__).resolve().parents[2]
    mock_artifact = protocol_root / "contracts/out/MockUSDC.sol/MockUSDC.json"
    delivery_artifact = protocol_root / "contracts/out/DeliveryChannel.sol/DeliveryChannel.json"
    if not Path(anvil).is_file() or not mock_artifact.is_file() or not delivery_artifact.is_file():
        pytest.skip("Studio Anvil and copied local contract artifacts are required")

    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)

    rpc_port, buyer_port, collector_port = (_free_loopback_port() for _ in range(3))
    while buyer_port == rpc_port:
        buyer_port = _free_loopback_port()
    while collector_port in {rpc_port, buyer_port}:
        collector_port = _free_loopback_port()

    buyer_dir = tmp_path / "buyer-private"
    seller_dir = tmp_path / "seller-collector"
    keeper_dir = tmp_path / "keeper-private"
    for path in (buyer_dir, seller_dir, keeper_dir):
        path.mkdir(mode=0o700)
    buyer_keys = buyer_dir / "keys"
    buyer_keys.mkdir(mode=0o700)
    buyer_archive = buyer_keys / "trial-one"
    buyer_archive.mkdir(mode=0o700)
    seller_outbox = seller_dir / "outbox.json"
    keeper_outbox = keeper_dir / "outbox.json"
    keeper_key_dir = keeper_dir / "keeper-private"
    keeper_key_dir.mkdir(mode=0o700)
    keeper_key_path = keeper_key_dir / "key"

    reader = ReaderKey.generate()
    _write_private(buyer_keys / "buyer", BUYER_KEY.secret)
    _write_private(buyer_keys / "reader", bytes(reader))
    _write_private(keeper_key_path, KEEPER_KEY.secret)

    plan = private_release.release_plan()
    runtime = plan["expected_runtime"]
    buyer = address_from_privkey(BUYER_KEY)
    keeper = address_from_privkey(KEEPER_KEY)
    meter = address_from_privkey(METER_KEY)
    server_box = ReaderKey.generate()
    tls_dir = tmp_path / "test-tls"
    server_context, tls_der = _ephemeral_tls_context(tls_dir)
    settings_generation = ("01" + "00" * 7) + os.urandom(24).hex()
    settings = bound_settings(private_client.profile(128), tls_der, settings_generation)
    proof = {"identity": {}, "gpu": {}, "google": {"token": "synthetic-local-token"}}

    buyer_listener = None
    collector_listener = None
    anvil_proc = None
    worker = None
    collector = None
    try:
        anvil_proc = _run_anvil(anvil, rpc_port)
        rpc_url = f"http://127.0.0.1:{rpc_port}"
        rpc = None
        for _ in range(100):
            if anvil_proc.poll() is not None:
                raise RuntimeError("local Anvil exited before RPC became ready")
            session = requests.Session()
            session.trust_env = False
            candidate = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5}, session=session))
            if candidate.is_connected():
                rpc = candidate
                break
            time.sleep(0.05)
        if rpc is None or int(rpc.eth.chain_id) != CHAIN_ID:
            raise RuntimeError("local Anvil RPC did not start on the expected chain")
        token = _deploy(rpc, mock_artifact)
        deployed = _deploy(rpc, delivery_artifact, token.address)
        contract_address = Web3.to_checksum_address(deployed.address)
        token_address = Web3.to_checksum_address(token.address)
        token.functions.mint(buyer, DEPOSIT).transact({"from": rpc.eth.accounts[0]})

        # Pin every chain-facing component in this test to the loopback Anvil.
        monkeypatch.setattr(qwen_chain, "RPC_URL", rpc_url)
        monkeypatch.setattr(qwen_chain, "_deployment", lambda: (contract_address, token_address))
        monkeypatch.setattr(private_receipt, "CONTRACT", contract_address)
        monkeypatch.setattr(private_client, "CONTRACT", contract_address)
        monkeypatch.setattr(private_relay, "DELIVERY_CHANNEL_ADDRESS", contract_address)
        monkeypatch.setattr(private_relay, "TEST_USDC_ADDRESS", token_address)
        import private_funding
        monkeypatch.setattr(private_funding, "CONTRACT", contract_address)
        local_contract = rpc.eth.contract(
            address=contract_address, abi=private_relay.DELIVERY_CHANNEL_ABI
        )
        monkeypatch.setattr(private_relay, "_connect", lambda: (rpc, local_contract))
        # Synthetic trust fixture only; this is not Google-signed token evidence.
        synthetic_claims = {
            "swversion": ["261200"],
            "submods": {"nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{
                "hwmodel": "GCP_NVIDIA_H100", "ueid": "0x" + "17" * 20,
                "driver_version": "550.90", "vbios_version": "96.00.00.00.01",
            }]}, "gce": {"instance_name": "synthetic-worker", "instance_id": "123456789"}}
        }
        monkeypatch.setattr(private_client.verify, "verify_google_token",
                            lambda *_a, **_kw: synthetic_claims)
        monkeypatch.setattr(private_client, "_verified_claims",
                            lambda *_a, **_kw: synthetic_claims)
        monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: {"keys": []})
        monkeypatch.setattr(private_client, "appraise_private", lambda bundle, *a, **k:
                            qwen_link.session(bundle, session_factory=Session))
        execution_signer = PrivateKey(os.urandom(32))

        from private_worker import DeliveryQueue
        delivery_queue = DeliveryQueue()
        buyer_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        buyer_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        buyer_listener.bind(("127.0.0.1", buyer_port))
        buyer_listener.listen(1)
        buyer_listener.settimeout(30)
        collector_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        collector_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        collector_listener.bind(("127.0.0.1", collector_port))
        collector_listener.listen(1)
        collector_listener.settimeout(30)
        failures: list[BaseException] = []
        worker_stage = ["accept"]
        canary = private_trial.synthetic("one")["messages"][-1]["content"].split()[-1]
        prompt = f"Return exactly this synthetic marker: {canary}"
        completion = f"synthetic completion {canary}"

        class SyntheticEngine:
            def generate_chat(self, chat, cap, on_delta, cancelled):
                assert cap == 128 and chat["tools"] == [] and not cancelled()
                assert canary in chat["messages"][-1]["content"]
                on_delta(completion)
                return {"content": completion, "finish_reason": "stop",
                        "usage": {"uncached": 20, "cached": 0, "visible": 2, "reasoning": 0}}

        def serve_buyer():
            try:
                worker_stage[0] = "accept"
                raw, _ = buyer_listener.accept()
                with server_context.wrap_socket(raw, server_side=True) as peer:
                    peer.settimeout(30)
                    worker_stage[0] = "read_hello"
                    hello = receive(peer, 65536)
                    if (set(hello) != {"challenge", "runtime", "max_tokens", "transport"}
                            or hello["runtime"] != runtime or hello["max_tokens"] != 128
                            or hello["transport"] != PRIVATE_TRANSPORT_VERSION):
                        raise ValueError("unexpected synthetic buyer proof request")
                    challenge = bytes.fromhex(hello["challenge"])
                    identity = qwen_link.identity(
                        challenge, runtime, qwen_buyer.MODEL, settings,
                        bytes(server_box.public_key).hex(), meter,
                        address_from_privkey(execution_signer),
                    )
                    proof["identity"] = identity
                    execution = qwen_link.session(proof, session_factory=Session)
                    worker_stage[0] = "send_proof"
                    send(peer, proof)
                    worker_stage[0] = "funding_request"
                    public_request = _receive_and_ack_funding(
                        peer, chain, local_contract, token, execution, execution_signer,
                        buyer, meter, DEPOSIT, private_markers=(canary,),
                    )
                    worker_stage[0] = "open_order"
                    sealed = receive(peer, 65536)
                    if set(sealed) != {"sealed"}:
                        raise ValueError("unexpected sealed buyer request")
                    payload = open_private_order(sealed, server_box)
                    _assert_funding_matches_order(public_request, payload)
                    terms = private_receipt.terms_from_dict(payload["terms"])
                    voucher = private_receipt.voucher_from_dict(payload["voucher"])
                    engine = SyntheticEngine()

                    def generate(chat):
                        on_delta_index = 0

                        def emit(text):
                            nonlocal on_delta_index
                            send(peer, encrypt_delta(voucher.job, on_delta_index, text,
                                                     terms.reader, execution_signer))
                            on_delta_index += 1

                        return engine.generate_chat(chat, execution.max_tokens, emit, lambda: False)

                    worker_stage[0] = "execute"
                    envelope = execution.execute(payload, METER_KEY, execution_signer, generate)
                    delivery_queue.put({
                        "envelope": envelope_to_dict(envelope), "buyer": payload["buyer"],
                        "meter": meter,
                    })
                    worker_stage[0] = "send_envelope"
                    send(peer, {"envelope": envelope_to_dict(envelope)})
            except BaseException as exc:
                failures.append(RuntimeError(f"{worker_stage[0]}:{type(exc).__name__}"))
            finally:
                if buyer_listener is not None:
                    buyer_listener.close()

        def serve_collector():
            try:
                raw, _ = collector_listener.accept()
                with server_context.wrap_socket(raw, server_side=True) as peer:
                    peer.settimeout(30)
                    request = receive(peer, 8192)
                    if set(request) != {"pull"}:
                        raise ValueError("invalid collector request")
                    send(peer, {"record": delivery_queue.next(request["pull"], timeout=10)})
            except BaseException as exc:
                failures.append(exc)
            finally:
                if collector_listener is not None:
                    collector_listener.close()

        monkeypatch.setattr(private_client, "connect", lambda: _local_tls_connect(buyer_port))
        monkeypatch.setattr(private_trial, "connect", lambda: _local_tls_connect(collector_port))
        worker = threading.Thread(target=serve_buyer, name="synthetic-buyer-worker", daemon=True)
        worker.start()
        chain = qwen_chain.Chain(BUYER_KEY, SELLER)
        chat = {"messages": [{"role": "user", "content": prompt}], "tools": []}
        try:
            with private_client.connect() as peer:
                approved = private_client.prove(peer, runtime, 128)
                result, buyer_envelope = private_client.purchase(
                    peer, approved, chat, chain, BUYER_KEY, reader, buyer_archive,
                )
        except BaseException:
            worker.join(timeout=10)
            if failures:
                raise AssertionError(f"synthetic worker failed at {failures[0]}") from None
            raise
        worker.join(timeout=10)
        assert not worker.is_alive() and not failures, repr(failures)
        assert result["content"] == completion
        assert (buyer_archive / "approval.sealed").is_file()

        collector = threading.Thread(target=serve_collector, name="synthetic-seller-collector", daemon=True)
        collector.start()
        private_trial.collect(seller_outbox, 1)
        collector.join(timeout=10)
        assert not collector.is_alive() and not failures, repr(failures)
        seller_record = json.loads(seller_outbox.read_text())
        assert len(seller_record["orders"]) == 1
        order = seller_record["orders"][0]
        envelope = envelope_from_dict(order["envelope"])
        assert envelope == buyer_envelope
        assert order["state"] == "pending"

        handoff_script = Path(private_handoff.__file__).resolve()
        py_path = os.pathsep.join((str(handoff_script.parent), str(protocol_root)))
        child_env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": py_path,
                     "PYTHONNOUSERSITE": "1"}
        cli_bootstrap = (
            "import sys; import private_relay; "
            f"private_relay.DELIVERY_CHANNEL_ADDRESS={contract_address!r}; "
            f"private_relay.TEST_USDC_ADDRESS={token_address!r}; "
            "import private_handoff; raise SystemExit(private_handoff.main(sys.argv[1:]))"
        )
        export = subprocess.run(
            [sys.executable, "-c", cli_bootstrap, "export", "--outbox", str(seller_outbox),
             "--channel", "0x" + envelope.channel.hex(),
             "--job", "0x" + envelope.receipt.job.hex()],
            capture_output=True, timeout=15, check=False, env=child_env,
        )
        assert export.returncode == 0, export.stderr.decode("utf-8", errors="replace")
        handoff_bytes = export.stdout
        handoff = json.loads(handoff_bytes)
        assert set(handoff) == {"buyer", "meter", "envelope"}
        assert handoff["buyer"] == buyer and handoff["meter"] == meter

        imported = subprocess.run(
            [sys.executable, "-c", cli_bootstrap, "import", "--outbox", str(keeper_outbox)],
            input=handoff_bytes, capture_output=True, timeout=15, check=False, env=child_env,
        )
        assert imported.returncode == 0, imported.stderr.decode("utf-8", errors="replace")
        assert json.loads(imported.stdout) == {"stored": True}
        assert seller_outbox.parent != keeper_outbox.parent
        assert buyer_archive not in keeper_outbox.parents and buyer_archive not in seller_outbox.parents

        buyer_private_values = (
            BUYER_KEY.secret, BUYER_KEY.secret.hex().encode(),
            bytes(reader), bytes(reader).hex().encode(),
        )
        keeper_private_values = (KEEPER_KEY.secret, KEEPER_KEY.secret.hex().encode())
        for private_value in (canary.encode(), prompt.encode(), completion.encode(),
                              *buyer_private_values, *keeper_private_values):
            assert private_value not in handoff_bytes
        assert b'"chat"' not in handoff_bytes and b'"content"' not in handoff_bytes
        assert not any(path.name == "approval.sealed"
                       for root in (seller_dir, keeper_dir) for path in root.rglob("*"))

        keeper_credit_before = int(local_contract.functions.credit(SELLER).call())
        settled = private_relay.run_keeper(
            keeper_outbox, key_path=keeper_key_path, expected_keeper=keeper,
            channel=envelope.channel, job=envelope.receipt.job,
            service_factory=_local_keeper,
        )
        assert settled["state"] == "settled" and settled["amount"] == 24
        assert int(local_contract.functions.credit(SELLER).call()) - keeper_credit_before == 24
        assert local_contract.functions.paidJob(envelope.channel, envelope.receipt.job).call()
        assert private_relay.status(keeper_outbox, channel=envelope.channel,
                                    job=envelope.receipt.job) == settled

        role_files = [path for root in (seller_dir, keeper_dir) for path in root.rglob("*")
                      if path.is_file()]
        for path in role_files:
            raw = path.read_bytes()
            assert canary.encode() not in raw and prompt.encode() not in raw and completion.encode() not in raw
            assert all(private_value not in raw for private_value in buyer_private_values)
            if path != keeper_key_path:
                assert all(private_value not in raw for private_value in keeper_private_values)
            assert b'"chat"' not in raw and b'"content"' not in raw

        wrong_reader = ReaderKey.generate()
        with pytest.raises((CryptoError, ValueError)):
            decrypt_delivery(envelope.encrypted, envelope.release_key, envelope.channel,
                             envelope.receipt.job, wrong_reader)

        # The buyer now has only its own archived authorization and public tx id.
        # Keep both operator trees in place but inaccessible, and withdraw the
        # live release pin. Historical verification must still use buyer-local
        # sealed approval and the public transaction.
        original_plan_path = private_release.PLAN_PATH
        missing_plan_path = tmp_path / "withdrawn-private-plan.json"
        assert not missing_plan_path.exists()
        seller_mode = stat.S_IMODE(seller_dir.stat().st_mode)
        keeper_mode = stat.S_IMODE(keeper_dir.stat().st_mode)
        private_release.PLAN_PATH = missing_plan_path
        try:
            seller_dir.chmod(0)
            keeper_dir.chmod(0)
            with pytest.raises(ValueError, match="buyer release record unavailable"):
                private_release.release_plan()
            recovered, recovered_envelope, public = private_client.recover(
                chain, runtime, 128, reader, buyer_archive, keeper=keeper,
                tx_hash=settled["tx"], timeout=2,
            )
        finally:
            try:
                seller_dir.chmod(seller_mode)
            finally:
                try:
                    keeper_dir.chmod(keeper_mode)
                finally:
                    private_release.PLAN_PATH = original_plan_path
        assert recovered == result and recovered_envelope == envelope
        assert public["tx"] == settled["tx"] and public["amount"] == 24
        assert recovered["content"] == completion
        assert len({buyer_dir.resolve(), seller_dir.resolve(), keeper_dir.resolve()}) == 3
        captured = capsys.readouterr()
        assert canary not in captured.out and canary not in captured.err
    finally:
        if buyer_listener is not None:
            buyer_listener.close()
        if collector_listener is not None:
            collector_listener.close()
        for thread in (worker, collector):
            if thread is not None and thread.is_alive():
                thread.join(timeout=5)
        if anvil_proc is not None and anvil_proc.poll() is None:
            anvil_proc.terminate()
            anvil_proc.wait(timeout=5)
