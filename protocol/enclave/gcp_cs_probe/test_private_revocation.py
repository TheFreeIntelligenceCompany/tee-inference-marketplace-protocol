"""H10 software controls for revoked new work and sealed historical recovery."""

import base64
from types import SimpleNamespace

import pytest
from coincurve import PrivateKey
from nacl.public import PrivateKey as ReaderKey

import private_attestation
import private_client
from private_engine import profile
from private_receipt import Session
from private_release import release_plan
from qwen_buyer import MODEL
from qwen_link import identity, session
from timp.wire import address_from_privkey


RUNTIME = release_plan()["expected_runtime"]
GENERATION = "ab" * 32
TLS_DER = b"synthetic TLS certificate DER"
UEID = "0x" + "17" * 20


def test_h10_revoked_identity_is_rejected_before_new_work(monkeypatch):
    approved = profile(32)
    challenge = b"c" * 32
    settings = private_attestation.bound_settings(approved, TLS_DER, GENERATION)
    bundle = _bundle(challenge, settings)
    monkeypatch.setattr(private_attestation, "_verified_claims", lambda *_args, **_kwargs: _claims())

    def appraisal_must_not_run(*_args, **_kwargs):
        raise AssertionError("revoked new work reached local GPU appraisal/session creation")

    monkeypatch.setattr("qwen_buyer.appraise", appraisal_must_not_run)
    with pytest.raises(ValueError, match="revoked"):
        private_attestation.appraise_private(
            bundle, challenge, RUNTIME, approved, TLS_DER, {"keys": []},
            appraisal_must_not_run, revoked=(f"ueid:{UEID}",),
        )


def test_prove_passes_configured_revocations_to_buyer_appraiser(monkeypatch):
    import private_client
    challenge = b"p" * 32
    peer = SimpleNamespace(getpeercert=lambda *, binary_form: TLS_DER)
    bundle = _bundle(challenge, private_attestation.bound_settings(
        profile(32), TLS_DER, GENERATION,
    ))
    revoked = (f"ueid:{UEID}", f"runtime:{RUNTIME}")
    seen = {}
    monkeypatch.setattr(private_client, "secrets", SimpleNamespace(
        token_bytes=lambda _size: challenge,
    ))
    monkeypatch.setattr(private_client, "send", lambda *_a: None)
    monkeypatch.setattr(private_client, "receive", lambda *_a: bundle)
    monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(private_client, "_verified_claims", lambda *_a, **_k: _claims())

    def appraise(*args, **kwargs):
        seen["revoked"] = kwargs["revoked"]
        from qwen_link import session
        return session(bundle, session_factory=Session)

    monkeypatch.setattr(private_client, "appraise_private", appraise)
    _execution, _auth = private_client.prove(peer, RUNTIME, 32, revoked=revoked)
    assert seen["revoked"] == revoked


def test_h10_sealed_prior_purchase_recovers_under_its_original_policy(tmp_path, monkeypatch):
    """A current revocation rejects new approval but preserves prior recovery."""
    tmp_path.chmod(0o700)
    approved = profile(32)
    challenge = b"r" * 32
    settings = private_attestation.bound_settings(approved, TLS_DER, GENERATION)
    reader = ReaderKey.generate()
    worker_box = ReaderKey.generate()
    meter_key, signer_key, buyer_key = PrivateKey(), PrivateKey(), PrivateKey()
    meter, signer = address_from_privkey(meter_key), address_from_privkey(signer_key)
    bundle = {
        "identity": identity(challenge, RUNTIME, MODEL, settings,
                             bytes(worker_box.public_key).hex(), meter, signer),
        "gpu": {"result_code": 0, "evidences": [{"synthetic": "previously appraised"}]},
        "google": {"token": "synthetic-token", "public_key": "11" * 32,
                    "signature": "22" * 64},
    }
    execution = session(bundle, session_factory=Session)
    calls = {"appraisal": 0}

    class Peer:
        def getpeercert(self, *, binary_form):
            assert binary_form is True
            return TLS_DER

    random_values = iter((challenge, b"s" * 32, b"t" * 32))
    monkeypatch.setattr(private_client, "secrets", SimpleNamespace(
        token_bytes=lambda _size: next(random_values),
    ))
    monkeypatch.setattr(private_client, "send", lambda _peer, _message: None)
    monkeypatch.setattr(private_client, "receive", lambda _peer: bundle)
    monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(private_client, "_verified_claims", lambda *_a, **_k: _claims())

    def previously_approved(*_args, **_kwargs):
        calls["appraisal"] += 1
        return execution

    monkeypatch.setattr(private_client, "appraise_private", previously_approved)
    prior_execution, auth = private_client.prove(Peer(), RUNTIME, 32)
    chat = {"messages": [{"role": "user", "content": "synthetic request"}], "tools": []}
    payload, _terms, _channel_salt = private_client.authorize(prior_execution, chat, buyer_key, reader)
    auth.update(payload=payload, start_block=5)
    private_client.archive(tmp_path, auth, reader)

    envelope = execution.execute(
        payload, meter_key, signer_key,
        lambda _chat: {
            "content": "synthetic answer", "finish_reason": "stop", "tool_calls": [],
            "reasoning_content": "", "usage": {"uncached": 1, "cached": 0,
                                                  "visible": 1, "reasoning": 0},
        },
    )
    amount = execution.check(payload, envelope, allow_expired=True)
    keeper = "0x" + "33" * 20
    chain = SimpleNamespace(
        buyer=payload["buyer"],
        provider=private_client.SELLER,
        amount=amount,
        block=19,
        w3=SimpleNamespace(eth=SimpleNamespace(
            get_transaction=lambda _tx: {"from": keeper},
        )),
        recover=lambda _tx, _channel, _job: envelope,
    )

    def current_policy_rejects(*_args, **_kwargs):
        raise ValueError("identity revoked for new work")

    monkeypatch.setattr(private_client, "appraise_private", current_policy_rejects)
    recovered, recovered_envelope, settlement = private_client.recover(
        chain, RUNTIME, 32, reader, tmp_path, keeper=keeper,
        tx_hash="0x" + "44" * 32,
    )

    assert calls["appraisal"] == 1
    assert recovered_envelope == envelope
    assert recovered["content"] == "synthetic answer"
    assert settlement["attestation_ref"]


def _bundle(challenge, settings):
    proof_identity = identity(
        challenge, RUNTIME, MODEL, settings, "55" * 32,
        "0x" + "11" * 20, "0x" + "22" * 20,
    )
    from qwen_link import gpu_nonce
    return {
        "identity": proof_identity,
        "gpu": {"result_code": 0, "evidences": [{
            "arch": "Hopper", "nonce": gpu_nonce(proof_identity).hex(),
            "evidence": base64.b64encode(b"synthetic raw GPU report").decode("ascii"),
            "certificate": base64.b64encode(b"synthetic certificate").decode("ascii"),
        }]},
        "google": {"token": "synthetic-token", "public_key": "11" * 32,
                    "signature": "22" * 64},
    }


def _claims():
    return {
        "swversion": ["261200"],
        "submods": {"nvidia_gpu": {
            "cc_mode": "ON",
            "cc_feature": "SPT",
            "gpus": [{"hwmodel": "GCP_NVIDIA_H100", "ueid": UEID}],
        }},
    }
