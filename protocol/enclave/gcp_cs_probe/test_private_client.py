"""Pre-disclosure, reader recovery and seller handoff boundaries."""
import io
import pytest
from nacl.public import PrivateKey as Reader
from nacl.exceptions import CryptoError

import private_client as client
from test_private_receipt import _setup
from private_transport import receive, send, encrypt_delta
from timp.wire import envelope_to_dict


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
        client.prove(peer, "sha256:"+"01"*32, 32)
    peer.outs.seek(0)
    assert set(receive(peer.outs)) == {"challenge", "runtime", "max_tokens"}
    assert peer.outs.read() == b""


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


def test_cancel_requires_positive_acknowledgment():
    for replies in ((), ({"envelope": {}},), ({"delta": {}},), ({"cancelled": 1},)):
        with pytest.raises((EOFError, ValueError)):
            client.cancel(Peer(*replies))
    peer = Peer({"cancelled": True})
    client.cancel(peer)
    peer.outs.seek(0)
    assert receive(peer.outs) == {"cancel": True}
