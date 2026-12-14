"""Pre-disclosure, reader recovery and seller handoff boundaries."""
import io
import pytest
from types import SimpleNamespace
from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
from nacl.exceptions import CryptoError

import private_client as client
from private_release import release_plan
from test_private_receipt import _setup
from private_transport import receive, send, encrypt_delta
from timp.wire import envelope_to_dict
from qwen_link import digest


LIVE_RUNTIME = release_plan()["expected_runtime"]


class Peer:
    def __init__(self, *replies):
        self.ins, self.outs = io.BytesIO(), io.BytesIO()
        for reply in replies:
            send(self.ins, reply)
        self.ins.seek(0)

    def getpeercert(self, binary_form=False):
        assert binary_form
        return b"actual peer"

    def read(self, n):
        return self.ins.read(n)

    def sendall(self, data):
        self.outs.write(data)


def test_no_disclosure_when_proof_fails(monkeypatch):
    peer = Peer({"wrong": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {})
    def refuse(bundle, challenge, runtime, profile, tls, *_args, **kwargs):
        assert tls == b"actual peer"
        raise ValueError("untrusted")
    monkeypatch.setattr(client, "appraise_private", refuse)
    with pytest.raises(ValueError, match="untrusted"):
        client.prove(peer, LIVE_RUNTIME, 32)
    peer.outs.seek(0)
    hello = receive(peer.outs)
    assert set(hello) == {"challenge", "runtime", "max_tokens", "transport"}
    assert hello["transport"] == "padded-v1"
    assert peer.outs.read() == b""


def test_prove_selects_paired_profile_and_only_adds_batch_size_for_double(monkeypatch):
    from private_engine import profile
    from private_attestation import bound_settings
    tls = b"actual peer"
    selected_profile = profile(32, batch_size=2)
    execution = _setup(settings=bound_settings(selected_profile, tls, "11" * 32))[0]
    runtime = LIVE_RUNTIME
    execution.runtime_id = bytes.fromhex(LIVE_RUNTIME.removeprefix("sha256:"))
    peer = Peer({"synthetic": "proof"})
    seen = {}
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_k: _signed_claims())

    def appraise(bundle, challenge, runtime, selected, tls, jwks, verify_nvidia, **kwargs):
        seen["profile"] = selected
        execution.attestation_ref = client.digest(b"proof", bundle)
        return execution

    monkeypatch.setattr(client, "appraise_private", appraise)
    approved, auth = client.prove(peer, runtime, 32, batch_size=2)
    peer.outs.seek(0)
    hello = receive(peer.outs)
    assert hello["batch_size"] == 2
    assert seen["profile"] == profile(32, batch_size=2)
    assert approved.runtime_id == bytes.fromhex(LIVE_RUNTIME.removeprefix("sha256:"))
    assert approved.max_tokens == 32 and approved._paired is True
    assert approved._buyer_approval_context == client._BuyerApprovalContext(
        runtime, 32, 2, client.encode(selected_profile), tls,
        client.digest(b"proof", {"synthetic": "proof"}), bytes.fromhex(auth["challenge"]),
    )
    assert "_buyer_approval_context" not in auth


def test_prove_rejects_server_profile_for_wrong_batch(monkeypatch):
    from private_engine import profile
    expected = profile(32, batch_size=2)
    wrong = profile(32, batch_size=1)
    peer = Peer({"settings_profile": wrong})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})

    def appraise(bundle, challenge, runtime, selected, tls, jwks, verify_nvidia, **kwargs):
        if bundle["settings_profile"] != selected:
            raise ValueError("profile mismatch")

    monkeypatch.setattr(client, "appraise_private", appraise)
    with pytest.raises(ValueError, match="profile mismatch"):
        client.prove(peer, LIVE_RUNTIME, 32, batch_size=2)
    peer.outs.seek(0)
    assert receive(peer.outs)["batch_size"] == 2


def test_prove_default_hello_has_no_batch_field(monkeypatch):
    execution = _setup()[0]
    peer = Peer({"synthetic": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_k: _signed_claims())
    monkeypatch.setattr(client, "appraise_private", lambda *_a, **_k: execution)
    client.prove(peer, LIVE_RUNTIME, 32)
    peer.outs.seek(0)
    hello = receive(peer.outs)
    assert set(hello) == {"challenge", "runtime", "max_tokens", "transport"}
    assert hello["transport"] == "padded-v1"


def test_prove_validates_and_passes_buyer_ueid_before_prompt(monkeypatch):
    execution = _setup()[0]
    peer = Peer({"synthetic": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_k: _signed_claims())
    seen = {}

    def appraise(*_args, **kwargs):
        seen.update(kwargs)
        return execution

    monkeypatch.setattr(client, "appraise_private", appraise)
    expected = "0x" + "0" * 39 + "A"
    approved = client.prove(peer, LIVE_RUNTIME, 32, expected_ueid=expected)
    assert seen["expected_ueid"] == "0x" + "0" * 39 + "a"
    assert execution._expected_gpu_ueid == "0x" + "0" * 39 + "a"
    assert "expected_ueid" not in approved[1]


def test_prove_binds_buyer_instance_pin_to_signed_claims(monkeypatch):
    execution = _setup()[0]
    peer = Peer({"synthetic": "proof"})
    jwks = {"keys": []}
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: jwks)
    monkeypatch.setattr(client, "appraise_private", lambda *_a, **_k: execution)
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_k: _signed_claims())
    pin = "gpu-job-19:123456789"

    approved = client.prove(
        peer, LIVE_RUNTIME, 32, expected_instance=pin
    )

    assert execution._expected_instance == pin
    assert "expected_instance" not in approved[1]


@pytest.mark.parametrize("swversion", [
    None,
    "261200",
    [],
    ["261200", "261200"],
    ["261201"],
    [261200],
])
def test_prove_rejects_missing_or_unapproved_guest_os_version_without_instance_pin(
        monkeypatch, swversion):
    execution = _setup()[0]
    peer = Peer({"synthetic": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client, "appraise_private", lambda *_a, **_k: execution)
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_k: {"swversion": swversion})

    with pytest.raises(ValueError, match="guest OS version"):
        client.prove(peer, LIVE_RUNTIME, 32)


def test_prove_accepts_exact_guest_os_version_without_instance_pin(monkeypatch):
    execution = _setup()[0]
    peer = Peer({"synthetic": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client, "appraise_private", lambda *_a, **_k: execution)
    monkeypatch.setattr(client, "_verified_claims",
                        lambda *_a, **_k: {"swversion": ["261200"]})

    approved, _auth = client.prove(peer, LIVE_RUNTIME, 32)
    assert approved is execution


def test_prove_rejects_absent_guest_os_version_without_instance_pin(monkeypatch):
    execution = _setup()[0]
    peer = Peer({"synthetic": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client, "appraise_private", lambda *_a, **_k: execution)
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_k: {})

    with pytest.raises(ValueError, match="guest OS version"):
        client.prove(peer, LIVE_RUNTIME, 32)


def test_purchase_rechecks_guest_os_version_before_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    claims = _signed_claims()
    claims["swversion"] = ["261201"]
    monkeypatch.setattr(client.verify, "verify_google_token", lambda *_a, **_k: claims)
    sent = []
    monkeypatch.setattr(client, "send", lambda *_a: sent.append(True))

    with pytest.raises(ValueError, match="guest OS version"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 0
    assert sent == []
    assert not (tmp_path / "approval.sealed").exists()


def test_purchase_rechecks_guest_os_version_after_go_before_sealing(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    calls = {"claims": 0}
    sent = []

    def changing_claims(*_args, **_kwargs):
        calls["claims"] += 1
        claims = _signed_claims()
        if calls["claims"] == 4:
            claims["swversion"] = ["261201"]
        return claims

    monkeypatch.setattr(client.verify, "verify_google_token", changing_claims)
    monkeypatch.setattr(client, "send", lambda _peer, message: sent.append(message))

    with pytest.raises(ValueError, match="guest OS version"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert calls["claims"] == 4
    assert chain.opens == 1
    assert len(sent) == 1 and "funding" in sent[0]


def test_prove_rejects_invalid_buyer_ueid_before_sending_prompt(monkeypatch):
    peer = Peer({"synthetic": "proof"})
    with pytest.raises(ValueError):
        client.prove(peer, LIVE_RUNTIME, 32,
                     expected_ueid="0x" + "0" * 40)
    peer.outs.seek(0)
    assert peer.outs.read() == b""


def test_recovery_rejects_approval_bound_to_single_profile_when_pair_was_selected(monkeypatch):
    from private_engine import profile
    auth = {
        "payload": {"voucher": {"channel": "00" * 32, "job": "11" * 32},
                    "settings": {"profile": profile(32, batch_size=1)}},
        "proof": {"identity": {"settings": {
            "generation": "ab" * 32,
            "profile": profile(32, batch_size=1),
        }}},
        "challenge": "22" * 32,
        "tls": b"actual peer".hex(),
    }

    def check_policy(identity, challenge, runtime, model, settings):
        if identity["settings"]["profile"] != settings["profile"]:
            raise ValueError("batch profile mismatch")

    monkeypatch.setattr(client, "check_policy", check_policy)
    with pytest.raises(ValueError, match="unapproved execution profile"):
        client._recover_approved(None, "sha256:" + "01" * 32, 32, Reader.generate(), auth,
                                 keeper="keeper", tx_hash="claim", batch_size=2)


def test_sealed_authorization_only_reader_can_resume(tmp_path):
    tmp_path.chmod(0o700)
    reader = Reader.generate()
    auth = {"private": "synthetic-marker"}
    client.archive(tmp_path, auth, reader)
    assert b"synthetic-marker" not in (tmp_path/"approval.sealed").read_bytes()
    assert client.restore(tmp_path, reader) == auth
    with pytest.raises(CryptoError):
        client.restore(tmp_path, Reader.generate())
    with pytest.raises(FileExistsError):
        client.archive(tmp_path, auth, reader)
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError):
        client.restore(tmp_path, reader)


def test_stream_finishes_only_if_signed_result_matches():
    session, payload, reader, meter, signer = _setup()
    def generate(_):
        return dict(content="synthetic", finish_reason="stop",
                    usage=dict(uncached=9, cached=0, visible=2, reasoning=0))
    env = session.execute(payload, meter, signer, generate)
    def messages(text):
        delta = encrypt_delta(env.receipt.job, 0, text, bytes(reader.public_key), signer)
        return Peer(delta, {"envelope": envelope_to_dict(env)})
    result, claim = client.finish(messages("synthetic"), session, payload, reader)
    assert result["content"] == "synthetic" and claim == env
    with pytest.raises(ValueError, match="stream"):
        client.finish(messages("wrong"), session, payload, reader)
    with pytest.raises(EOFError):
        client.finish(Peer(), session, payload, reader)


def test_cancel_waits_for_ack_across_verified_inflight_deltas():
    session, payload, reader, _, signer = _setup()
    job = client.voucher_from_dict(payload["voucher"]).job
    def delta(index):
        return encrypt_delta(job, index, "test", bytes(reader.public_key), signer)
    ack = {"cancelled": True}
    client.cancel(Peer(delta(0), delta(1), ack), session, payload, reader)
    with pytest.raises(ValueError):
        client.cancel(Peer(delta(1), ack), session, payload, reader)
    with pytest.raises(EOFError):
        client.cancel(Peer(delta(0)), session, payload, reader)
    with pytest.raises(ValueError):
        client.cancel(Peer(delta(0), {"envelope": {}}), session, payload, reader)


def test_cancel_requires_positive_acknowledgment():
    for replies in ((), ({"envelope": {}},), ({"delta": {}},), ({"cancelled": 1},)):
        with pytest.raises((EOFError, ValueError)):
            client.cancel(Peer(*replies))
    peer = Peer({"cancelled": True})
    client.cancel(peer)
    peer.outs.seek(0)
    assert receive(peer.outs) == {"cancel": True}


def test_cancel_after_first_delta_authenticates_scans_and_discards_until_ack():
    from private_frame_scan import PrivateFrameScanner

    execution, payload, reader, _meter, signer = _setup()
    job = client.voucher_from_dict(payload["voucher"]).job
    marker = "a" * 32
    scanner = PrivateFrameScanner(marker)
    # The actual purchase path observes this sealed request before the stream.
    from private_transport import seal_private_order
    from nacl.public import PrivateKey as BoxPrivateKey
    scanner.observe(seal_private_order(payload, BoxPrivateKey.generate().public_key))
    first = encrypt_delta(job, 0, "private marker " + marker, bytes(reader.public_key), signer)
    second = encrypt_delta(job, 1, "in-flight", bytes(reader.public_key), signer)
    peer = Peer(first, second, {"cancelled": True})

    result = client.cancel_after_first_delta_stream(peer, execution, payload, reader,
                                                    frame_observer=scanner)

    assert result == {"cancelled": True, "authenticated_deltas": 2}
    peer.outs.seek(0)
    assert receive(peer.outs) == {"cancel": True}
    assert peer.outs.read() == b""
    assert scanner._counts["delta"] == 2


@pytest.mark.parametrize("replies", [
    ({"cancelled": True},),
    (),
    ({"envelope": {}},),
    ({"delta": {}},),
])
def test_cancel_after_first_delta_rejects_missing_or_invalid_first_frame(replies):
    execution, payload, reader, _meter, _signer = _setup()
    with pytest.raises((EOFError, ValueError)):
        client.cancel_after_first_delta_stream(
            Peer(*replies), execution, payload, reader,
            frame_observer=SimpleNamespace(observe=lambda _f: None))


def test_cancel_after_first_delta_rejects_noncontiguous_or_terminal_stream():
    execution, payload, reader, _meter, signer = _setup()
    job = client.voucher_from_dict(payload["voucher"]).job
    delta0 = encrypt_delta(job, 0, "first", bytes(reader.public_key), signer)
    delta2 = encrypt_delta(job, 2, "skip", bytes(reader.public_key), signer)
    observer = SimpleNamespace(observe=lambda _f: None)
    with pytest.raises(ValueError):
        client.cancel_after_first_delta_stream(Peer(delta0, delta2, {"cancelled": True}),
                                              execution, payload, reader, frame_observer=observer)
    with pytest.raises(ValueError):
        client.cancel_after_first_delta_stream(Peer(delta0, {"envelope": {}}),
                                              execution, payload, reader, frame_observer=observer)


def test_cancel_after_first_delta_rejects_empty_first_delta():
    execution, payload, reader, _meter, signer = _setup()
    job = client.voucher_from_dict(payload["voucher"]).job
    empty = encrypt_delta(job, 0, "", bytes(reader.public_key), signer)
    with pytest.raises(ValueError, match="cancellation unconfirmed"):
        client.cancel_after_first_delta_stream(
            Peer(empty), execution, payload, reader,
            frame_observer=SimpleNamespace(observe=lambda _f: None))


@pytest.mark.parametrize("failure", ["expired-token", "stale-approval"])
def test_purchase_rejects_expired_or_stale_approval_before_funding(tmp_path, monkeypatch, failure):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    calls = {"token": 0, "appraisal": 0}

    def verify_token(*_args, **_kwargs):
        calls["token"] += 1
        if failure == "expired-token":
            raise ValueError("token_expired")
        return _signed_claims()

    monkeypatch.setattr(client.verify, "verify_google_token", verify_token)
    monkeypatch.setattr(client, "appraise_private", lambda *a, **k: calls.__setitem__("appraisal", 1))
    if failure == "stale-approval":
        approved[1]["checked_at"] = int(client.time.time()) - 210

    with pytest.raises(ValueError):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 0
    assert not (tmp_path / "approval.sealed").exists()


def test_purchase_routes_opt_in_cancel_once_and_does_not_settle_after_ack(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(client, "send", lambda *_args: None)
    calls = []
    result = {"cancelled": True, "authenticated_deltas": 1}

    def cancel_after_delta(*args, **kwargs):
        calls.append((args, kwargs))
        return result

    monkeypatch.setattr(client, "cancel_after_first_delta_stream", cancel_after_delta)
    observer = SimpleNamespace(observe=lambda _frame: None)
    assert client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                           action="cancel", cancel_after_first_delta=True,
                           frame_observer=observer) is result
    assert chain.opens == 1
    assert len(calls) == 1 and calls[0][1] == {"frame_observer": observer}


def test_cancel_after_first_delta_requires_cancel_action_before_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="requires cancellation"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="complete", cancel_after_first_delta=True)
    assert chain.opens == 0


@pytest.mark.parametrize("observer", [None, SimpleNamespace(observe=None)])
def test_cancel_after_first_delta_requires_callable_observer_before_funding_or_disclosure(
        tmp_path, monkeypatch, observer):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))

    with pytest.raises(ValueError, match="observer"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="cancel", cancel_after_first_delta=True,
                        frame_observer=observer)

    assert chain.opens == 0
    assert sent == []
    assert not (tmp_path / "approval.sealed").exists()


def test_purchase_rechecks_token_after_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    calls = {"token": 0}

    def verify_token(*_args, **_kwargs):
        calls["token"] += 1
        if calls["token"] == 3:
            raise ValueError("token_expired")
        return _signed_claims()

    monkeypatch.setattr(client.verify, "verify_google_token", verify_token)
    monkeypatch.setattr(client, "appraise_private", lambda *a, **k: approved[0])
    monkeypatch.setattr(client, "send", lambda *_args: None)

    with pytest.raises(ValueError, match="token_expired"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 1
    assert calls["token"] == 3


def test_purchase_requires_the_same_live_peer_object_even_with_same_certificate(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    different_peer = Peer()
    assert different_peer.getpeercert(binary_form=True) == peer.getpeercert(binary_form=True)
    monkeypatch.setattr(client.verify, "verify_google_token", lambda *_a, **_k: _signed_claims())

    with pytest.raises(ValueError, match="same TLS connection"):
        client.purchase(different_peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 0


@pytest.mark.parametrize("revoked", [
    "ueid:0x" + "17" * 20,
    "driver:550.90",
    "vbios:96.00.00.00.01",
])
def test_purchase_applies_configured_gpu_revocations_before_funding(tmp_path, monkeypatch, revoked):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(client, "appraise_private", lambda *_a, **_k: pytest.fail(
        "purchase must not repeat the local NVAT appraisal",
    ))
    with pytest.raises(ValueError, match="revoked"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect", revoked=(revoked,))
    assert chain.opens == 0


def test_purchase_rechecks_staleness_after_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    times = iter((1000, 1000, 1210))
    monkeypatch.setattr(client.time, "time", lambda: next(times))
    approved[1]["checked_at"] = 1000
    monkeypatch.setattr(client.verify, "verify_google_token", lambda *_a, **_k: _signed_claims())
    monkeypatch.setattr(client, "send", lambda *_args: pytest.fail("disclosure after stale approval"))
    with pytest.raises(ValueError, match="approval expired"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")
    assert chain.opens == 1


@pytest.mark.parametrize("provided", [None, "0x" + "18" * 20])
def test_purchase_cannot_drop_or_change_proof_ueid_pin_before_funding_or_disclosure(
        tmp_path, monkeypatch, provided):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    execution, auth = approved
    expected = "0x" + "17" * 20
    execution._expected_gpu_ueid = expected
    auth["gpu_appraisal"] = {"ueid": str(int("17" * 20, 16))}
    sent = []
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))

    with pytest.raises(ValueError, match="UEID"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect", expected_ueid=provided)

    assert chain.opens == 0
    assert sent == []


def test_purchase_rechecks_pinned_device_before_order_disclosure(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    execution, auth = approved
    expected = "0x" + "17" * 20
    execution._expected_gpu_ueid = expected
    auth["gpu_appraisal"] = {"ueid": str(int("17" * 20, 16))}
    opened = chain.open

    def open_then_change_appraisal(*args, **kwargs):
        result = opened(*args, **kwargs)
        auth["gpu_appraisal"]["ueid"] = str(int("18" * 20, 16))
        return result

    monkeypatch.setattr(chain, "open", open_then_change_appraisal)
    sent = []
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))

    with pytest.raises(ValueError, match="UEID"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect", expected_ueid=expected)

    assert chain.opens == 1
    assert sent == []


@pytest.mark.parametrize("provided", [None, "other-vm:123456789"])
def test_purchase_cannot_drop_or_change_instance_pin_before_funding(
        tmp_path, monkeypatch, provided):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    approved[0]._expected_instance = "gpu-job-19:123456789"
    sent = []
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))

    with pytest.raises(ValueError, match="instance pin"):
        client.purchase(
            peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
            action="disconnect", expected_instance=provided,
        )

    assert chain.opens == 0
    assert sent == []


def test_purchase_rechecks_signed_instance_pin_before_order_disclosure(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    approved[0]._expected_instance = "gpu-job-19:123456789"
    calls = {"claims": 0}
    sent = []

    def changing_claims(*_args, **_kwargs):
        calls["claims"] += 1
        claims = _signed_claims()
        if calls["claims"] == 3:
            claims["submods"]["gce"]["instance_id"] = "987654321"
        return claims

    monkeypatch.setattr(client.verify, "verify_google_token", changing_claims)
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))
    with pytest.raises(ValueError, match="instance pin"):
        client.purchase(
            peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
            action="disconnect", expected_instance="gpu-job-19:123456789",
        )
    assert chain.opens == 1
    assert sent == []


def _purchase_fixture(tmp_path, monkeypatch):
    from test_private_receipt import _setup
    from timp.wire import address_from_privkey
    import private_funding
    from private_attestation import bound_settings
    from private_engine import profile

    tmp_path.chmod(0o700)
    tls = b"actual peer"
    generation = "66" * 32
    settings = bound_settings(profile(32), tls, generation)
    execution, initial, reader, _meter, signer_key = _setup(settings=settings)
    execution._test_signer_key = signer_key
    execution.runtime_id = bytes.fromhex(LIVE_RUNTIME.removeprefix("sha256:"))
    execution.model_id = bytes.fromhex(client.MODEL.removeprefix("sha256:"))
    monkeypatch.setattr(client.verify, "verify_google_token", lambda *_a, **_k: _signed_claims())
    buyer = PrivateKey()
    payload, terms, salt = client.authorize(execution, initial["chat"], buyer, reader)
    proof = {
        "identity": {"challenge": "22" * 32, "box": "55" * 32,
                     "runtime": LIVE_RUNTIME,
                     "model": client.MODEL, "meter": execution.meter,
                     "signer": execution.signer,
                     "settings": settings},
        "gpu": {}, "google": {"token": "synthetic-token"},
    }
    execution.attestation_ref = digest(b"proof", proof)
    execution._buyer_approval_context = client._BuyerApprovalContext(
        LIVE_RUNTIME, 32, 1, client.encode(profile(32)), tls,
        execution.attestation_ref, bytes.fromhex("22" * 32),
    )
    public_funding = private_funding.validate_funding(
        private_funding.funding_request(payload), execution.meter)
    funding_ack = private_funding.sign_funding_ack(
        public_funding, execution.attestation_ref, signer_key)
    peer = Peer(funding_ack)
    execution._approval_peer = peer
    approved = (execution, {
        "proof": proof, "tls": tls.hex(), "checked_at": int(client.time.time()),
        "google_public_keys": {"keys": []}, "challenge": "22" * 32,
        "gpu_appraisal": {"verified": True},
        "rejected": [],
    })
    chain = SimpleNamespace(
        buyer=address_from_privkey(buyer), provider=client.SELLER, opens=0,
        w3=SimpleNamespace(eth=SimpleNamespace(block_number=3)),
    )

    def open_channel(*_args, **_kwargs):
        chain.opens += 1
        return bytes.fromhex(payload["voucher"]["channel"].removeprefix("0x"))

    chain.open = open_channel
    monkeypatch.setattr(client, "authorize", lambda *_args: (payload, terms, salt))
    monkeypatch.setattr(client, "seal_private_order", lambda *_args: {"sealed": "synthetic"})
    return peer, approved, chain, buyer, reader, payload


def _signed_claims():
    return {"swversion": ["261200"], "submods": {"nvidia_gpu": {
        "cc_mode": "ON", "cc_feature": "SPT", "gpus": [{
            "hwmodel": "GCP_NVIDIA_H100", "ueid": "0x" + "17" * 20,
            "driver_version": "550.90", "vbios_version": "96.00.00.00.01",
        }],
    }, "gce": {"instance_name": "gpu-job-19", "instance_id": "123456789"}}}


def test_settled_delivery_fails_private_verification_without_hiding_payment(tmp_path, monkeypatch, capsys):
    """S09. Only report settlement after the canonical chain adapter confirms it."""
    import json
    from types import SimpleNamespace
    import private_trial
    from test_private_receipt import _result
    from timp.wire import voucher_from_dict

    from private_engine import profile
    from private_attestation import bound_settings
    tls = bytes.fromhex("34")
    settings = bound_settings(profile(32), tls, "11" * 32)
    execution, payload, reader, meter, signer = _setup(settings=settings)
    envelope = execution.execute(payload, meter, signer, _result)
    amount = execution.check(payload, envelope)
    voucher = voucher_from_dict(payload["voucher"])
    tx = "0x" + "ab" * 32
    keeper = private_trial.KEEPER
    dummy = {"identity": {"settings": settings}}
    auth = dict(payload=payload, proof=dummy, challenge="22" * 32,
                tls=tls.hex(), start_block=2)
    monkeypatch.setattr(client, "restore", lambda *_: auth)
    monkeypatch.setattr(client, "check_policy", lambda *_: None)
    monkeypatch.setattr(client, "session", lambda *a, **k: execution)

    class Delivered:
        def get_logs(self, **kwargs):
            return [{"transactionHash": bytes.fromhex(tx[2:])}]

    chain = SimpleNamespace(
        buyer=payload["buyer"], provider=client.SELLER, amount=amount,
        block=12, contract=SimpleNamespace(events=SimpleNamespace(Delivered=Delivered)),
        w3=SimpleNamespace(eth=SimpleNamespace(block_number=12, get_transaction=lambda _: {"from": keeper})),
        recover=lambda *_: envelope,
    )
    verification_attempts = []
    def invalid_evidence(*args):
        verification_attempts.append(True)
        raise ValueError("private detail must not reach output")
    monkeypatch.setattr(type(execution), "recover", invalid_evidence)
    with pytest.raises(ValueError):
        private_trial.verify_paid(chain, "sha256:"+"23"*32, 32, reader, tmp_path, "one")
    assert verification_attempts == [True]
    status = json.loads(capsys.readouterr().out)
    assert status == {"settled": True, "verified": False, "tx": tx,
                      "amount": chain.amount, "block": 12, "job": voucher.job.hex(),
                      "channel": voucher.channel.hex()}

    # The canonical transaction also remains visible on a sender or fee mismatch.
    for field in ("keeper", "amount"):
        if field == "keeper":
            chain.w3.eth.get_transaction = lambda _: {"from": client.SELLER}
        else:
            chain.w3.eth.get_transaction = lambda _: {"from": keeper}
            chain.amount += 1
        with pytest.raises(client.SettledButUnverified):
            private_trial.verify_paid(chain, "sha256:"+"23"*32, 32, reader, tmp_path, "one")
        assert json.loads(capsys.readouterr().out) == {**status, "amount": chain.amount}

    def absent(*args):
        raise ValueError("not canonical")
    chain.recover = absent
    with pytest.raises(ValueError, match="canonical"):
        private_trial.verify_paid(chain, "sha256:"+"23"*32, 32, reader, tmp_path, "one")
    assert capsys.readouterr().out == ""
