"""Opt-in, synthetic, loopback-only Typo-to-Anvil settlement regression.

This exercises the buyer and settlement code with synthetic attestation and
inference. It never contacts Google, Base Sepolia, a deployed service, or a
real RPC endpoint. The only chain is a fresh local Anvil process on loopback.
"""

from __future__ import annotations

import base64
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import threading
import time

from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as BoxPrivateKey, SealedBox
import pytest
import requests
from web3 import Web3
from timp.keeper import KeeperService

import private_client
import private_receipt
import private_relay
import private_transport
import qwen_buyer
import qwen_chain
import qwen_link
from private_attestation import bound_settings
from private_receipt import Session
from private_transport import decode, encrypt_delta, receive, send
from qwen_link import digest
from timp.wire import address_from_privkey, envelope_to_dict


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
SIGNER_KEY = PrivateKey(b"s" * 32)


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
    def generate_chat(self, chat, cap, on_delta, cancelled):
        assert cap == 32
        assert chat["tools"] == []
        assert not cancelled()
        on_delta("4")
        on_delta("2")
        return {
            "content": "42", "finish_reason": "stop",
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


def test_real_typo_private_purchase_durable_claim_and_buyer_recovery(tmp_path, monkeypatch):
    """Run Typo -> real buyer -> encrypted signed claim -> keeper -> buyer recovery."""
    anvil = shutil.which("anvil") or str(Path("~/.foundry/bin/anvil").expanduser())
    protocol_root = Path(__file__).resolve().parents[2]
    mock_artifact = protocol_root / "contracts/out/MockUSDC.sol/MockUSDC.json"
    delivery_artifact = protocol_root / "contracts/out/DeliveryChannel.sol/DeliveryChannel.json"
    if not TYPO.is_file() or not Path(anvil).is_file() or not mock_artifact.is_file() or not delivery_artifact.is_file():
        pytest.skip("Studio Typo, Anvil, and copied local contract artifacts are required")

    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    rpc_port, tls_port = _free_loopback_port(), _free_loopback_port()
    while rpc_port == tls_port:
        tls_port = _free_loopback_port()
    proc = None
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
    server_errors: list[BaseException] = []
    delivered: dict[str, object] = {}
    server_box = BoxPrivateKey.generate()
    generation = ("01" + "00" * 7) + os.urandom(24).hex()
    challenge = os.urandom(32)
    runtime = "sha256:" + os.urandom(32).hex()
    buyer = address_from_privkey(BUYER_KEY)
    keeper = address_from_privkey(KEEPER_KEY)
    meter = address_from_privkey(METER_KEY)
    signer = address_from_privkey(SIGNER_KEY)
    settings = bound_settings(private_client.profile(32), tls_der, generation)
    proof = {"identity": {}, "gpu": {}, "google": {"token": "synthetic-local-token"}}
    auth = {
        "proof": proof, "tls": tls_der.hex(), "checked_at": int(time.time()),
        "google_public_keys": [], "challenge": challenge.hex(),
    }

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
        local_contract = w3.eth.contract(address=contract_address, abi=private_relay.DELIVERY_CHANNEL_ABI)
        monkeypatch.setattr(private_relay, "_connect", lambda: (w3, local_contract))
        monkeypatch.setattr(private_client.verify, "verify_google_token", lambda token, *, jwks: None)

        model_id = bytes.fromhex(MODEL.removeprefix("sha256:"))
        runtime_id = bytes.fromhex(runtime.removeprefix("sha256:"))
        execution_box = server_box.public_key
        identity = qwen_link.identity(
            challenge, runtime, MODEL, settings, bytes(execution_box).hex(), meter, signer,
        )
        proof["identity"] = identity
        execution = Session(
            model_id=model_id, runtime_id=runtime_id, settings=settings,
            attestation_ref=digest(b"proof", proof), meter=meter, signer=signer,
        )
        approved = (execution, auth)

        def serve_purchase():
            try:
                raw, _ = listener.accept()
                with server_context.wrap_socket(raw, server_side=True) as peer:
                    request = receive(peer, 65536)
                    if set(request) != {"sealed"}:
                        raise ValueError("unexpected buyer request envelope")
                    plaintext = SealedBox(server_box).decrypt(
                        base64.b64decode(request["sealed"], validate=True)
                    )
                    payload = decode(plaintext)
                    terms = private_receipt.terms_from_dict(payload["terms"])
                    voucher = private_receipt.voucher_from_dict(payload["voucher"])
                    engine = _SyntheticEngine()

                    def generate(chat):
                        index = 0

                        def emit(text):
                            nonlocal index
                            send(peer, encrypt_delta(voucher.job, index, text, terms.reader, SIGNER_KEY))
                            index += 1

                        return engine.generate_chat(chat, execution.max_tokens, emit, lambda: False)

                    envelope = execution.execute(payload, METER_KEY, SIGNER_KEY, generate)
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

        monkeypatch.setattr(private_client, "connect", local_client_connect)
        chain = qwen_chain.Chain(BUYER_KEY, SELLER)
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
                chain, runtime, 32, reader, root, keeper=keeper, timeout=2,
            )
            assert final == received and claimed == envelope
            assert public["tx"] == callback_result["settled"]["tx"]
            return {key: final[key] for key in ("content", "finish_reason", "usage")}

        import private_typo
        assert private_typo.exercise(TYPO, typo_purchase) is None
        worker.join(timeout=10)
        if worker.is_alive():
            raise TimeoutError("loopback inference worker did not finish")
        if server_errors:
            raise AssertionError("synthetic loopback worker failed") from server_errors[0]
        assert callback_result["result"]["content"] == "42"
        assert delivered["envelope"] == callback_result["envelope"]

        env = callback_result["envelope"]
        settled = callback_result["settled"]
        assert settled["state"] == "settled"
        assert settled["amount"] == 204
        assert local_contract.functions.paidJob(env.channel, env.receipt.job).call()
        assert private_relay.status(outbox, channel=env.channel, job=env.receipt.job) == settled

        recovered, recovered_env, public = private_client.recover(
            chain, runtime, 32, callback_result["reader"], root, keeper=keeper, timeout=2,
        )
        assert recovered_env == env
        assert recovered["content"] == callback_result["result"]["content"] == "42"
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
            chain, runtime, 32, callback_result["reader"], root, "typo",
        )
        assert refund["amount"] == DEPOSIT - settled["amount"]
        assert token.functions.balanceOf(buyer).call() == refund["amount"]
        assert local_contract.functions.credit(SELLER).call() == settled["amount"]
        assert private_refund.refund_trial(
            chain, runtime, 32, callback_result["reader"], root, "typo",
        ) == refund
    finally:
        try:
            listener.close()
        except OSError:
            pass
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
