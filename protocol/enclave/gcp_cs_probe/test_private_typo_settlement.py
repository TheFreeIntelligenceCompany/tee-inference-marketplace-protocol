"""Opt-in, synthetic, loopback-only Typo-to-Anvil settlement regression.

This exercises the buyer and settlement code with synthetic attestation and
inference. It never contacts Google, Base Sepolia, a deployed service, or a
real RPC endpoint. The only chain is a fresh local Anvil process on loopback.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as BoxPrivateKey
import pytest
import requests
from web3 import Web3
from timp.keeper import KeeperService

import private_client
import private_receipt
import private_relay
from private_release import release_plan
import private_transport
import private_trial
import qwen_buyer
import qwen_chain
import qwen_link
from private_attestation import bound_settings
from private_receipt import Session
from private_transport import PRIVATE_TRANSPORT_VERSION, encrypt_delta, open_private_order, receive, send
from timp.wire import address_from_privkey, envelope_from_dict, envelope_to_dict


RUN = os.environ.get("TIMP_PRIVATE_TYPO_SETTLEMENT_E2E") == "1"
pytestmark = pytest.mark.skipif(
    not RUN,
    reason="set TIMP_PRIVATE_TYPO_SETTLEMENT_E2E=1 on the Mac Studio to run this local proof",
)
TYPO = Path("~/develop/typo-timp-10b9cd/target/debug/typo").expanduser()
SELLER = private_receipt.SELLER
CHAIN_ID = private_receipt.CHAIN_ID
MODEL = qwen_buyer.MODEL
RATES = private_receipt.RATES
DEPOSIT = private_receipt.DEPOSIT
MNEMONIC = "test test test test test test test test test test test junk"
BUYER_KEY = PrivateKey(bytes.fromhex("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"))
KEEPER_KEY = PrivateKey(bytes.fromhex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"))
METER_KEY = PrivateKey(b"m" * 32)


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _ephemeral_tls_context(directory: Path) -> tuple[ssl.SSLContext, bytes]:
    """Create synthetic TLS credentials in a mode-0700 temporary directory."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone

    directory.mkdir(mode=0o700)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "timp-local.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=30)).sign(key, hashes.SHA256()))
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.chmod(0o600)
    cert_path.chmod(0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.load_cert_chain(str(cert_path), str(key_path))
    return context, cert.public_bytes(serialization.Encoding.DER)


def _deploy(w3: Web3, artifact_path: Path, *args):
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    receipt = w3.eth.wait_for_transaction_receipt(
        factory.constructor(*args).transact({"from": w3.eth.accounts[0], "gas": 6_000_000})
    )
    if int(receipt.status) != 1:
        raise AssertionError("local contract deployment failed")
    return w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])


class _SyntheticEngine:
    def __init__(self, cap=32, marker=None):
        self.cap = cap
        self.marker = marker

    def generate_chat(self, chat, cap, on_delta, cancelled):
        assert cap == self.cap
        assert chat["tools"] == []
        assert not cancelled()
        content = "42"
        if self.marker is not None:
            content = self.marker
            for part in (content[index:index + 4] for index in range(0, len(content), 4)):
                on_delta(part)
        else:
            on_delta("4")
            on_delta("2")
        return {
            "content": content, "finish_reason": "stop",
            "usage": {"uncached": 200, "cached": 0, "visible": 2, "reasoning": 0},
        }


def _run_anvil(anvil: str, port: int):
    return subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port),
         "--chain-id", str(CHAIN_ID), "--block-base-fee-per-gas", "1",
         "--mnemonic", MNEMONIC, "--silent"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True,
    )


def _receive_and_ack_funding(peer, chain, contract, token, execution, signer_key,
                             expected_buyer, expected_meter, deposit, *, private_markers=()):
    """Inspect the public request and mined channel before signing its attested ack."""
    import private_funding

    request = receive(peer, 4096)
    if type(request) is not dict or set(request) != {"funding", "terms", "buyer"}:
        raise AssertionError("buyer did not send the exact public funding request first")
    canonical = private_funding.validate_funding(request, expected_meter)
    if qwen_link.encode(request) != qwen_link.encode(canonical):
        raise AssertionError("funding request was not canonical")
    if request["buyer"] != expected_buyer:
        raise AssertionError("public funding request used the wrong buyer")
    request_bytes = qwen_link.encode(request)
    for key in (b'"chat"', b'"content"', b'"salt"', b'"channel_salt"',
                b'"voucher"', b'"voucher_sig"', b'"settings"', b'"job"'):
        if key in request_bytes:
            raise AssertionError("private order fields appeared in public funding")
    for marker in private_markers:
        if marker and marker.encode("utf-8") in request_bytes:
            raise AssertionError("synthetic private marker appeared in public funding")

    channel = bytes.fromhex(canonical["funding"])
    if not chain.open_tx:
        raise AssertionError("channel funding transaction was not recorded")
    mined = chain.w3.eth.get_transaction_receipt(chain.open_tx)
    if int(mined.status) != 1:
        raise AssertionError("expected channel funding transaction did not mine")
    terms = private_receipt.terms_from_dict(canonical["terms"])
    raw_terms, buyer, deposited, spent, closed = contract.functions.state(channel).call()
    if (raw_terms[0] != terms.provider or raw_terms[1] != terms.meter
            or bytes(raw_terms[2]) != terms.reader or int(raw_terms[3]) != terms.deadline
            or tuple(raw_terms[4]) != terms.rates or int(raw_terms[5]) != terms.auth_mode
            or to_checksum_address(buyer) != expected_buyer
            or int(deposited) != deposit or int(spent) != 0 or bool(closed)
            or int(token.functions.balanceOf(contract.address).call()) != deposit):
        raise AssertionError("funding acknowledgement preceded exact untouched channel state")

    proof_ref = execution.attestation_ref
    ack = private_funding.sign_funding_ack(canonical, proof_ref, signer_key)
    if private_funding.verify_funding_ack(ack, canonical, proof_ref, execution.signer) is not None:
        raise AssertionError("attested funding acknowledgement did not verify")
    send(peer, ack)
    return canonical


def _assert_funding_matches_order(request, payload):
    import private_funding

    actual = private_funding.funding_request(payload)
    if qwen_link.encode(request) != qwen_link.encode(actual):
        raise AssertionError("public funding approval did not match the decrypted order")


@pytest.mark.parametrize(("buyer_disconnects", "primary_typo"), (
    (False, False), (True, False), (False, True),
), ids=("typo-complete", "s04-leaves-after-authorization", "primary-one-128"))
def test_real_typo_private_purchase_durable_claim_and_buyer_recovery(
        tmp_path, monkeypatch, buyer_disconnects, primary_typo):
    """Run Typo -> real buyer -> encrypted signed claim -> keeper -> buyer recovery."""
    anvil = shutil.which("anvil") or str(Path("~/.foundry/bin/anvil").expanduser())
    protocol_root = Path(__file__).resolve().parents[2]
    mock_artifact = protocol_root / "contracts/out/MockUSDC.sol/MockUSDC.json"
    delivery_artifact = protocol_root / "contracts/out/DeliveryChannel.sol/DeliveryChannel.json"
    if not TYPO.is_file() or not Path(anvil).is_file() or not mock_artifact.is_file() or not delivery_artifact.is_file():
        pytest.skip("Studio Typo, Anvil, and copied local contract artifacts are required")

    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    rpc_port, tls_port, collector_port = _free_loopback_port(), _free_loopback_port(), _free_loopback_port()
    while tls_port == rpc_port:
        tls_port = _free_loopback_port()
    while collector_port in {rpc_port, tls_port}:
        collector_port = _free_loopback_port()
    proc = None
    cap = 128 if primary_typo else 32
    trial_case = "one" if primary_typo else "typo"
    primary_marker = secrets.token_hex(16) if primary_typo else None
    expected_content = primary_marker if primary_typo else "42"
    root = tmp_path / "buyer-approval"
    root.mkdir(mode=0o700)
    relay_dir = tmp_path / "durable-relay"
    relay_dir.mkdir(mode=0o700)
    outbox = relay_dir / "orders.json"
    tls_dir = tmp_path / "tls"
    server_context, tls_der = _ephemeral_tls_context(tls_dir)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", tls_port))
    listener.listen(1)
    listener.settimeout(45)
    collector_listener = None
    if buyer_disconnects:
        collector_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        collector_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        collector_listener.bind(("127.0.0.1", collector_port))
        collector_listener.listen(1)
        collector_listener.settimeout(5)
    server_errors: list[BaseException] = []
    collector_errors: list[BaseException] = []
    delivered: dict[str, object] = {}
    queued = threading.Event()
    seller_exit = threading.Event()
    server_box = BoxPrivateKey.generate()
    execution_signer = PrivateKey(os.urandom(32))
    generation = ("01" + "00" * 7) + os.urandom(24).hex()
    runtime = release_plan()["expected_runtime"]
    buyer = address_from_privkey(BUYER_KEY)
    keeper = address_from_privkey(KEEPER_KEY)
    meter = address_from_privkey(METER_KEY)
    signer = address_from_privkey(execution_signer)
    settings = bound_settings(private_client.profile(cap), tls_der, generation)
    proof = {"identity": {}, "gpu": {}, "google": {"token": "synthetic-local-token"}}

    try:
        proc = _run_anvil(anvil, rpc_port)
        rpc = f"http://127.0.0.1:{rpc_port}"
        rpc_provider = None
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("local Anvil exited before RPC became ready")
            session = requests.Session()
            session.trust_env = False
            candidate = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 5}, session=session))
            if candidate.is_connected():
                rpc_provider = candidate
                break
            time.sleep(0.05)
        if rpc_provider is None or int(rpc_provider.eth.chain_id) != CHAIN_ID:
            raise RuntimeError("local Anvil RPC did not start on the expected chain")
        w3 = rpc_provider
        token = _deploy(w3, mock_artifact)
        deployed = _deploy(w3, delivery_artifact, token.address)
        contract_address = to_checksum_address(deployed.address)
        token_address = to_checksum_address(token.address)
        token.functions.mint(buyer, DEPOSIT).transact({"from": w3.eth.accounts[0]})

        # Pin every code path to this local Anvil instance and deployed contracts.
        monkeypatch.setattr(qwen_chain, "RPC_URL", rpc)
        monkeypatch.setattr(qwen_chain, "_deployment", lambda: (contract_address, token_address))
        monkeypatch.setattr(private_receipt, "CONTRACT", contract_address)
        monkeypatch.setattr(private_client, "CONTRACT", contract_address)
        monkeypatch.setattr(private_relay, "DELIVERY_CHANNEL_ADDRESS", contract_address)
        monkeypatch.setattr(private_relay, "TEST_USDC_ADDRESS", token_address)
        import private_funding
        monkeypatch.setattr(private_funding, "CONTRACT", contract_address)
        local_contract = w3.eth.contract(address=contract_address, abi=private_relay.DELIVERY_CHANNEL_ABI)
        monkeypatch.setattr(private_relay, "_connect", lambda: (w3, local_contract))
        # Synthetic trust fixture only; this is not Google-signed token evidence.
        synthetic_claims = {
            "swversion": ["261200"],
            "submods": {"nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{
                "hwmodel": "GCP_NVIDIA_H100", "ueid": "0x" + "17" * 20,
                "driver_version": "550.90", "vbios_version": "96.00.00.00.01",
            }]}}
        }
        monkeypatch.setattr(private_client.verify, "verify_google_token",
                            lambda _token, *, jwks: synthetic_claims)
        monkeypatch.setattr(private_client, "_verified_claims",
                            lambda *_a, **_kw: synthetic_claims)
        monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: {"keys": []})

        execution_box = server_box.public_key
        monkeypatch.setattr(private_client, "appraise_private",
                            lambda bundle, *args, **kwargs: qwen_link.session(bundle, session_factory=Session))
        from private_worker import DeliveryQueue
        delivery_queue = DeliveryQueue()
        chain = qwen_chain.Chain(BUYER_KEY, SELLER)

        def serve_purchase():
            try:
                raw, _ = listener.accept()
                with server_context.wrap_socket(raw, server_side=True) as peer:
                    request = receive(peer, 65536)
                    if set(request) != {"challenge", "runtime", "max_tokens", "transport"}:
                        raise ValueError("unexpected buyer proof request")
                    if (request["runtime"] != runtime or request["max_tokens"] != cap
                            or len(request["challenge"]) != 64
                            or request["transport"] != PRIVATE_TRANSPORT_VERSION):
                        raise ValueError("buyer proof request differs from the synthetic profile")
                    live_challenge = bytes.fromhex(request["challenge"])
                    proof["identity"] = qwen_link.identity(
                        live_challenge, runtime, MODEL, settings, bytes(execution_box).hex(), meter, signer,
                    )
                    execution = qwen_link.session(proof, session_factory=Session)
                    send(peer, proof)
                    public_request = _receive_and_ack_funding(
                        peer, chain, local_contract, token, execution, execution_signer,
                        buyer, meter, DEPOSIT,
                        private_markers=(primary_marker,) if primary_marker is not None else (),
                    )
                    sealed = receive(peer, 65536)
                    if set(sealed) != {"sealed"}:
                        raise ValueError("unexpected buyer request envelope")
                    payload = open_private_order(sealed, server_box)
                    _assert_funding_matches_order(public_request, payload)
                    terms = private_receipt.terms_from_dict(payload["terms"])
                    voucher = private_receipt.voucher_from_dict(payload["voucher"])
                    if buyer_disconnects:
                        # The existing buyer disconnect option closes its TLS
                        # connection after authorization; the worker still runs.
                        if peer.recv(1) != b"":
                            raise ValueError("buyer did not disconnect after authorization")
                    engine = _SyntheticEngine(cap, primary_marker)

                    def generate(chat):
                        index = 0

                        def emit(text):
                            nonlocal index
                            frame = encrypt_delta(voucher.job, index, text, terms.reader, execution_signer)
                            if not buyer_disconnects:
                                send(peer, frame)
                            index += 1

                        return engine.generate_chat(chat, execution.max_tokens, emit, lambda: False)

                    envelope = execution.execute(payload, METER_KEY, execution_signer, generate)
                    if buyer_disconnects:
                        delivery_queue.put({
                            "envelope": envelope_to_dict(envelope), "buyer": payload["buyer"],
                            "meter": meter,
                        })
                        queued.set()
                        if not seller_exit.wait(timeout=30):
                            raise TimeoutError("seller fixture was not released after collector custody")
                    else:
                        delivered["envelope"] = envelope
                        send(peer, {"envelope": envelope_to_dict(envelope)})
            except BaseException as exc:
                server_errors.append(exc)
            finally:
                listener.close()

        worker = threading.Thread(target=serve_purchase, name="loopback-private-relay", daemon=True)
        worker.start()

        @contextmanager
        def local_client_connect():
            with closing(socket.create_connection(("127.0.0.1", tls_port), timeout=10)) as sock:
                with private_transport.client_context().wrap_socket(sock, server_hostname="timp-local.invalid") as peer:
                    peer.settimeout(45)
                    yield peer

        @contextmanager
        def local_collector_connect():
            with closing(socket.create_connection(("127.0.0.1", collector_port), timeout=10)) as sock:
                with private_transport.client_context().wrap_socket(sock, server_hostname="timp-local.invalid") as peer:
                    peer.settimeout(45)
                    yield peer

        def serve_collector():
            try:
                assert collector_listener is not None
                raw, _ = collector_listener.accept()
                with server_context.wrap_socket(raw, server_side=True) as peer:
                    request = receive(peer, 8192)
                    if set(request) != {"pull"}:
                        raise ValueError("collector sent an invalid request")
                    record = delivery_queue.next(request["pull"], timeout=10)
                    send(peer, {"record": record})
            except BaseException as exc:
                collector_errors.append(exc)
            finally:
                if collector_listener is not None:
                    collector_listener.close()

        monkeypatch.setattr(private_client, "connect", local_client_connect)
        if buyer_disconnects:
            monkeypatch.setattr(private_trial, "connect", local_collector_connect)
        callback_result: dict[str, object] = {}

        def local_anvil_keeper(w3, contract, **kwargs):
            # Anvil advertises a 1 gwei local priority floor; production keeper
            # fee limits remain untouched and no network endpoint leaves loopback.
            kwargs["max_fee_per_gas_wei"] = 2_000_000_000
            kwargs["max_priority_fee_per_gas_wei"] = 1_000_000_000
            return KeeperService(w3, contract, **kwargs)

        def typo_purchase(chat):
            reader = BoxPrivateKey.generate()
            with private_client.connect() as peer:
                approved = private_client.prove(peer, runtime, cap)
                received, envelope = private_client.purchase(
                    peer, approved, chat, chain, BUYER_KEY, reader, root,
                )
            callback_result["result"] = received
            callback_result["envelope"] = envelope
            callback_result["reader"] = reader
            # Stop the fixture provider before settlement. The collector's
            # independent copy is all the keeper should need to finish.
            worker.join(timeout=10)
            if worker.is_alive() or server_errors:
                raise RuntimeError("provider did not stop cleanly")
            private_relay.store(outbox, delivered["envelope"], buyer=buyer, meter=meter)
            callback_result["settled"] = private_relay.run_keeper(
                outbox, keeper_key=KEEPER_KEY, expected_keeper=keeper,
                service_factory=local_anvil_keeper,
            )
            final, claimed, public = private_client.recover(
                chain, runtime, cap, reader, root, keeper=keeper, timeout=2,
            )
            assert final == received and claimed == envelope
            assert public["tx"] == callback_result["settled"]["tx"]
            return {key: final[key] for key in ("content", "finish_reason", "usage")}

        if buyer_disconnects:
            from qwen_typo import approved_request
            from private_typo import chat_of

            reader = BoxPrivateKey.generate()
            with private_client.connect() as peer:
                approved = private_client.prove(peer, runtime, cap)
                direct = private_client.purchase(
                    peer, approved, chat_of(approved_request()), chain, BUYER_KEY,
                    reader, root, action="disconnect",
                )
            assert direct is None
            assert queued.wait(timeout=10)

            collector = threading.Thread(target=serve_collector, name="loopback-durable-collector", daemon=True)
            collector.start()
            collect_clock = iter((time.monotonic(), time.monotonic() + 1, time.monotonic() + 901))
            monkeypatch.setattr(private_trial, "time", SimpleNamespace(
                monotonic=lambda: next(collect_clock), sleep=lambda _seconds: None,
            ))
            private_trial.collect(outbox, 1)
            collector.join(timeout=10)
            if collector.is_alive() or collector_errors:
                raise RuntimeError("durable collector did not finish cleanly") from (collector_errors[0] if collector_errors else None)
            records = json.loads(outbox.read_text(encoding="utf-8"))["orders"]
            assert len(records) == 1 and records[0]["state"] == "pending"
            assert records[0]["envelope"] == delivery_queue.records[next(iter(delivery_queue.records))]["envelope"]
            assert b'"chat"' not in outbox.read_bytes() and b'"content"' not in outbox.read_bytes()
            collected_env = envelope_from_dict(records[0]["envelope"])
            assert private_relay.status(outbox, channel=collected_env.channel, job=collected_env.receipt.job)["state"] == "pending"
            assert worker.is_alive(), "collector must persist custody before seller exit"
            seller_exit.set()
            worker.join(timeout=10)
            if worker.is_alive() or server_errors:
                raise RuntimeError("seller fixture did not exit cleanly") from (server_errors[0] if server_errors else None)
            with delivery_queue.condition:
                delivery_queue.records.clear()
            callback_result["settled"] = private_relay.run_keeper(
                outbox, keeper_key=KEEPER_KEY, expected_keeper=keeper,
                service_factory=local_anvil_keeper,
            )
            callback_result.update(result=None, reader=reader, envelope=None)
        else:
            import private_typo
            if primary_typo:
                assert private_typo.exercise(
                    TYPO, typo_purchase, marker=primary_marker, max_tokens=cap,
                ) is None
            else:
                assert private_typo.exercise(TYPO, typo_purchase) is None
        worker.join(timeout=10)
        if worker.is_alive():
            raise TimeoutError("loopback inference worker did not finish")
        if server_errors:
            raise AssertionError("synthetic loopback worker failed") from server_errors[0]
        if buyer_disconnects:
            assert callback_result["result"] is None, "disconnect must not return a direct answer"
            env = collected_env
        else:
            assert callback_result["result"]["content"] == expected_content
            assert delivered["envelope"] == callback_result["envelope"]
            env = callback_result["envelope"]
        settled = callback_result["settled"]
        assert settled["state"] == "settled"
        assert settled["amount"] == 204
        assert local_contract.functions.paidJob(env.channel, env.receipt.job).call()
        assert private_relay.status(outbox, channel=env.channel, job=env.receipt.job) == settled

        recovered, recovered_env, public = private_client.recover(
            chain, runtime, cap, callback_result["reader"], root, keeper=keeper, timeout=2,
        )
        assert recovered_env == env
        if buyer_disconnects:
            assert callback_result["result"] is None
            assert recovered["content"] == expected_content
        else:
            assert recovered["content"] == callback_result["result"]["content"] == expected_content
        assert recovered["finish_reason"] == "stop"
        assert public["tx"] == settled["tx"]
        assert public["block"] == settled["block"]
        assert local_contract.functions.credit(SELLER).call() == settled["amount"]

        import private_refund
        monkeypatch.setattr(private_refund, "CONTRACT", contract_address)
        monkeypatch.setattr(private_refund, "DELIVERY_CHANNEL_ADDRESS", contract_address)
        monkeypatch.setattr(private_refund, "TEST_USDC_ADDRESS", token_address)
        monkeypatch.setattr(private_refund, "KEEPER", keeper)
        assert "error" not in w3.provider.make_request("evm_increaseTime", [901])
        assert "error" not in w3.provider.make_request("evm_mine", [])
        refund = private_refund.refund_trial(
            chain, runtime, cap, callback_result["reader"], root, trial_case,
        )
        assert refund["amount"] == DEPOSIT - settled["amount"]
        assert token.functions.balanceOf(buyer).call() == refund["amount"]
        assert local_contract.functions.credit(SELLER).call() == settled["amount"]
        assert private_refund.refund_trial(
            chain, runtime, cap, callback_result["reader"], root, trial_case,
        ) == refund
    finally:
        seller_exit.set()
        try:
            listener.close()
        except OSError:
            pass
        if collector_listener is not None:
            try:
                collector_listener.close()
            except OSError:
                pass
        for thread in (locals().get("worker"), locals().get("collector")):
            if thread is not None and thread.is_alive():
                thread.join(timeout=5)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
