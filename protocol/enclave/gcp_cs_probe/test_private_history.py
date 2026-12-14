"""Historical verification uses the paid job, trusted time and independent verifier."""
from copy import deepcopy
from types import SimpleNamespace
import time
from unittest.mock import patch

from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
import pytest

import private_history as history
import private_client as client
import qwen_chain
from private_attestation import bound_settings
from private_engine import profile
from private_receipt import Session
from private_transport import encode
from qwen_buyer import MODEL
from qwen_link import bound_challenge, identity, session
from test_private_attestation import _claims, _local_for
from test_verify import _nonce, AUDIENCE, ISSUER
from timp.wire import address_from_privkey

RUNTIME = "sha256:" + "d" * 64
FUNDING = "0x" + "12" * 32
CLAIM = "0x" + "34" * 32
BLOCK_HASH = b"x" * 32
KEEPER = history.KEEPER


def test_history_reader_cannot_send():
    for operation in ("open", "_send", "settle"):
        assert not hasattr(qwen_chain.DeliveryReader, operation)


@pytest.fixture
def sale(monkeypatch, request):
    import test_verify
    signing = test_verify.VerifyProofTests
    signing.setUpClass()
    signer = signing()
    at = int(time.time()) - 7200
    reader = Reader.generate()
    meter, execution_key, buyer = (PrivateKey() for _ in range(3))
    settings = bound_settings(profile(32), b"tls", "ab"*32)
    h = identity(b"c"*32, RUNTIME, MODEL, settings, "aa"*32,
                 address_from_privkey(meter), address_from_privkey(execution_key))
    gpu = {"result_code": 0, "evidences": [{"synthetic": True}]}
    claims = _claims()
    claims["submods"]["gce"].update(
        instance_name="gpu-job-19", instance_id="123456789"
    )
    # Build the entire sale with the selected signed identity. Changing the
    # token afterward would first break the receipt's proof commitment.
    if hasattr(request, "param"):
        field, value = request.param
        claims["submods"]["gce"][field] = value
    claims.update(iss=ISSUER, aud=AUDIENCE, iat=at-10, exp=at+300,
                  eat_nonce=_nonce(bound_challenge(h, gpu), signer.public_key))
    proof = {"identity": h, "google": signer.make_proof(claims=claims), "gpu": gpu}
    worker = session(proof, session_factory=Session)
    chat = {"messages": [{"role": "user", "content": "synthetic"}], "tools": []}
    with monkeypatch.context() as patch:
        patch.setattr(time, "time", lambda: at)
        payload, terms, _ = client.authorize(worker, chat, buyer, reader)
        envelope = worker.execute(payload, meter, execution_key, lambda _: {
            "content": "test result", "finish_reason": "stop",
            "usage": {"uncached": 5, "cached": 0, "visible": 2, "reasoning": 0}})
        charge = worker.check(payload, envelope)
    # None of these three archived observations can serve as an authority.
    auth = dict(proof=proof, challenge=h["challenge"], tls=b"tls".hex(), payload=payload,
                checked_at=at+9999, google_public_keys={"keys": []}, gpu_appraisal={"verified": False})
    buyer_addr = address_from_privkey(buyer)
    receipt = dict(status=1, transactionHash=bytes.fromhex(FUNDING[2:]), blockHash=BLOCK_HASH,
                   blockNumber=8, to=client.CONTRACT)
    opened = dict(address=client.CONTRACT, blockHash=BLOCK_HASH, blockNumber=8,
                  transactionHash=receipt["transactionHash"],
                  args=dict(channel=envelope.channel, buyer=buyer_addr,
                            provider=client.SELLER, deposited=client.DEPOSIT))
    eth = SimpleNamespace(get_transaction=lambda _: {"from": KEEPER},
                          get_transaction_receipt=lambda _: receipt,
                          get_block=lambda _: {"hash": BLOCK_HASH, "timestamp": at})
    events = SimpleNamespace(Funded=lambda: SimpleNamespace(process_receipt=lambda *a, **kw: [opened]))
    chain = SimpleNamespace(w3=SimpleNamespace(eth=eth), buyer=buyer_addr, provider=client.SELLER,
                            contract=SimpleNamespace(events=events), contract_address=client.CONTRACT,
                            amount=charge, block=10, recover=lambda *_: envelope)
    calls = []
    def appraise(evidence, nonce):
        calls.append(nonce)
        assert evidence == gpu
        return _local_for(proof)
    monkeypatch.setattr(history, "verify_nvidia", appraise)
    monkeypatch.setattr(history.verify, "fetch_google_jwks", lambda: signer.jwks)
    def audit(**kwargs):
        return history.audit(chain, auth, reader, RUNTIME, 32, FUNDING, CLAIM, **kwargs)
    return SimpleNamespace(**locals())


def test_genuine_signatures_rechecked_only_at_funding(sale):
    result = sale.audit(revoked=["runtime:" + RUNTIME])
    assert result["historical_evidence_verified"] and result["delivery_verified"]
    assert result["revoked_now"] and result["stale_for_new_work"]
    assert result["expired_now"] and len(sale.calls) == 1
    assert b"test result" not in encode(result)
    assert sale.proof["google"]["token"].encode() not in encode(result)


def test_historical_unpadded_profile_recovers_only_from_archived_buyer_approval(sale):
    legacy = profile(32)
    legacy.pop("delivery")
    settings = bound_settings(legacy, b"tls", "ab" * 32, historical=True)
    h = identity(bytes.fromhex(sale.h["challenge"]), RUNTIME, MODEL, settings,
                 sale.h["box"], sale.h["meter"], sale.h["signer"])
    claims = deepcopy(sale.claims)
    claims["eat_nonce"] = _nonce(bound_challenge(h, sale.gpu), sale.signer.public_key)
    proof = {"identity": h, "google": sale.signer.make_proof(claims=claims), "gpu": sale.gpu}
    worker = session(proof, session_factory=Session)
    chat = {"messages": [{"role": "user", "content": "synthetic"}], "tools": []}
    with patch.object(time, "time", return_value=sale.at):
        payload, _, _ = client.authorize(worker, chat, sale.buyer, sale.reader)
        envelope = worker.execute(payload, sale.meter, sale.execution_key, lambda _: {
            "content": "test result", "finish_reason": "stop",
            "usage": {"uncached": 5, "cached": 0, "visible": 2, "reasoning": 0}})
        charge = worker.check(payload, envelope)
    auth = dict(sale.auth, proof=proof, payload=payload)
    sale.opened["args"]["channel"] = envelope.channel
    sale.chain.amount = charge
    sale.chain.recover = lambda *_: envelope
    sale.monkeypatch.setattr(history, "verify_nvidia", lambda *_: _local_for(proof))
    result = history.audit(sale.chain, auth, sale.reader, RUNTIME, 32, FUNDING, CLAIM)
    assert result["delivery_verified"] and result["amount"] == charge


def test_historical_appraisal_accepts_normalized_buyer_ueid_pin(sale):
    result = sale.audit(expected_ueid="0x" + "0" * 39 + "1")
    assert result["historical_evidence_verified"]
    assert len(sale.calls) == 1


def test_historical_appraisal_rejects_wrong_buyer_ueid_without_echo(sale):
    expected = "0x" + "18" * 20
    with pytest.raises(ValueError, match="UEID") as exc:
        sale.audit(expected_ueid=expected)
    assert expected not in str(exc.value)
    assert len(sale.calls) == 1


def test_historical_appraisal_independently_matches_signed_instance_pin(sale):
    pin = "gpu-job-19:123456789"
    result = sale.audit(expected_instance=pin)
    assert result["instance_pin_match"] is True
    assert pin not in encode(result).decode("utf-8")
    assert "gpu-job-19" not in encode(result).decode("utf-8")
    assert "123456789" not in encode(result).decode("utf-8")


@pytest.mark.parametrize("pin", ["other-vm:123456789", "gpu-job-19:987654321"])
def test_historical_appraisal_rejects_changed_signed_instance_name_or_id(sale, pin):
    with pytest.raises(ValueError, match="instance pin"):
        sale.audit(expected_instance=pin)
    assert not sale.calls


@pytest.mark.parametrize("sale", [
    ("instance_name", "other-vm"),
    ("instance_id", "987654321"),
], indirect=True)
def test_historical_appraisal_rejects_changed_signed_claim_name_or_id(sale):
    with pytest.raises(ValueError, match="instance pin"):
        sale.audit(expected_instance="gpu-job-19:123456789")
    assert not sale.calls


def test_historical_buyer_ueid_pin_does_not_override_revocation(sale):
    with pytest.raises(ValueError, match="revoked"):
        sale.audit(expected_ueid="0x" + "0" * 39 + "1",
                   original_revoked=("ueid:0x" + "0" * 39 + "1",))
    assert not sale.calls


def test_optional_delivery_controls_preserve_original_settlement(sale):
    result = sale.audit(delivery_controls=True)
    assert result["delivery_controls"] == {
        "outer_claim_amount": sale.charge,
        "execution_rejections": ["S08", "S09"],
        "original_claim_unchanged": True,
    }
    assert result["delivery_verified"] and result["amount"] == sale.charge
    assert b"test result" not in encode(result)


def test_failed_local_controls_preserve_verified_payment(sale, monkeypatch):
    import private_delivery_controls

    def fail(*args, **kwargs):
        raise ValueError("private text")

    monkeypatch.setattr(private_delivery_controls, "run_paid_private_delivery_controls", fail)
    result = sale.audit(delivery_controls=True)
    assert result["delivery_controls"] == {"failed": True}
    assert result["delivery_verified"] and result["amount"] == sale.charge
    assert b"private text" not in encode(result)


def test_untrusted_archived_keys_never_replace_trusted_keys(sale, monkeypatch):
    sale.auth["google_public_keys"] = sale.signer.jwks
    monkeypatch.setattr(history.verify, "fetch_google_jwks", lambda: {"keys": []})
    with pytest.raises(history.verify.VerificationError):
        sale.audit()
    assert not sale.calls


def test_revoked_at_order_rejected(sale):
    with pytest.raises(ValueError, match="revoked"):
        sale.audit(original_revoked=["runtime:" + RUNTIME])
    assert not sale.calls


def test_paired_recovery_rejects_archived_single_profile_before_appraisal(sale):
    with pytest.raises(ValueError, match="unapproved execution profile"):
        sale.audit(batch_size=2)
    assert not sale.calls


def test_history_cli_selects_paired_batch_profile(tmp_path, monkeypatch, capsys):
    import sys
    chain = object()
    monkeypatch.setattr(history, "read_key", lambda *_a: b"r" * 32)
    monkeypatch.setattr(history, "restore", lambda *_a: {
        "proof": {},
        "payload": {"chat": {"messages": [{"role": "user",
                                            "content": "Reply with the first five prime numbers."}],
                               "tools": []}},
    })
    monkeypatch.setattr(history, "DeliveryReader", lambda *_a: chain)
    calls = []
    monkeypatch.setattr(history, "audit", lambda *args, **kwargs: calls.append((args, kwargs)) or {"ok": True})
    monkeypatch.setattr(sys, "argv", ["history", "--keys", str(tmp_path), "--case", "paired",
                                      "--buyer", "buyer", "--runtime", RUNTIME,
                                      "--funding", FUNDING, "--claim", CLAIM])
    history.main()
    assert calls[0][0][0] is chain
    assert calls[0][0][4] == 32
    assert calls[0][1]["batch_size"] == 2
    assert capsys.readouterr().out.strip() == '{"ok": true}'


def test_history_cli_passes_only_explicit_buyer_ueid_to_appraisal(tmp_path, monkeypatch, capsys):
    import sys
    monkeypatch.setattr(history, "read_key", lambda *_a: b"r" * 32)
    monkeypatch.setattr(history, "restore", lambda *_a: {"proof": {}, "payload": {}})
    monkeypatch.setattr(history, "DeliveryReader", lambda *_a: object())
    calls = []
    monkeypatch.setattr(history, "audit", lambda *args, **kwargs: calls.append(kwargs) or {"ok": True})
    expected = "0x" + "17" * 20
    monkeypatch.setattr(sys, "argv", ["history", "--keys", str(tmp_path), "--case", "one",
                                      "--buyer", "buyer", "--runtime", RUNTIME,
                                      "--funding", FUNDING, "--claim", CLAIM,
                                      "--expected-ueid", expected])
    history.main()
    assert calls[0]["expected_ueid"] == expected
    assert capsys.readouterr().out.strip() == '{"ok": true}'


def test_history_cli_passes_explicit_buyer_instance_pin(tmp_path, monkeypatch, capsys):
    import sys
    monkeypatch.setattr(history, "read_key", lambda *_a: b"r" * 32)
    monkeypatch.setattr(history, "restore", lambda *_a: {"proof": {}, "payload": {}})
    monkeypatch.setattr(history, "DeliveryReader", lambda *_a: object())
    calls = []
    monkeypatch.setattr(history, "audit", lambda *args, **kwargs: calls.append(kwargs) or {"ok": True})
    pin = "gpu-job-19:123456789"
    monkeypatch.setattr(sys, "argv", ["history", "--keys", str(tmp_path), "--case", "one",
                                      "--buyer", "buyer", "--runtime", RUNTIME,
                                      "--funding", FUNDING, "--claim", CLAIM,
                                      "--expected-instance", pin])
    history.main()
    assert calls[0]["expected_instance"] == pin
    assert pin not in capsys.readouterr().out


def test_history_cli_rejects_malformed_buyer_ueid_without_echo(tmp_path, monkeypatch, capsys):
    import sys
    expected = "0x" + "0" * 40
    monkeypatch.setattr(sys, "argv", ["history", "--keys", str(tmp_path), "--case", "one",
                                      "--buyer", "buyer", "--runtime", RUNTIME,
                                      "--funding", FUNDING, "--claim", CLAIM,
                                      "--expected-ueid", expected])
    with pytest.raises(SystemExit) as exc:
        history.main()
    assert exc.value.code == 2
    assert expected not in capsys.readouterr().err


@pytest.mark.parametrize("error", ["wrong-channel", "other-tx", "reorg", "later", "failed", "wrong-buyer", "too-late"])
def test_funding_must_be_canonical_and_bound_to_order(sale, error):
    if error == "wrong-channel":
        sale.opened["args"]["channel"] = b"w"*32
    if error == "other-tx":
        sale.receipt["transactionHash"] = b"?"*32
    if error == "reorg":
        sale.receipt["blockHash"] = b"z"*32
    if error == "later":
        sale.chain.block = 7
    if error == "failed":
        sale.receipt["status"] = 0
    if error == "wrong-buyer":
        sale.opened["args"]["buyer"] = client.SELLER
    if error == "too-late":
        sale.eth.get_block = lambda _: {"hash": BLOCK_HASH, "timestamp": sale.at+400}
    with pytest.raises((ValueError, history.verify.VerificationError)):
        sale.audit()
    assert not sale.calls


def test_gpu_appraisal_required_even_when_archive_says_verified(sale, monkeypatch):
    sale.auth["gpu_appraisal"] = _local_for(sale.proof)
    monkeypatch.setattr(history, "verify_nvidia", lambda *_: {"verified": True})
    with pytest.raises(ValueError, match="NVIDIA"):
        sale.audit()


@pytest.mark.parametrize("mismatch", ["requested", "receipt", "block"])
def test_reader_binds_claim_to_requested_transaction(mismatch):
    reader = qwen_chain.DeliveryReader.__new__(qwen_chain.DeliveryReader)
    reader.contract_address = client.CONTRACT
    ref = bytes.fromhex(CLAIM[2:])
    tx = SimpleNamespace(to=client.CONTRACT, hash=ref, blockNumber=11, blockHash=BLOCK_HASH)
    mined = SimpleNamespace(status=1, transactionHash=ref, blockNumber=11, blockHash=BLOCK_HASH)
    if mismatch == "requested":
        tx.hash = mined.transactionHash = b"p" * 32
    if mismatch == "receipt":
        mined.transactionHash = b"p" * 32
    if mismatch == "block":
        tx.blockHash = b"p" * 32
    reader.w3 = SimpleNamespace(eth=SimpleNamespace(
        get_transaction=lambda _: tx, get_transaction_receipt=lambda _: mined,
        get_block=lambda _: SimpleNamespace(hash=BLOCK_HASH)))
    with pytest.raises(qwen_chain.RecoveryError, match="transaction_reference_mismatch"):
        reader.recover(CLAIM, b"c" * 32, b"j" * 32)
