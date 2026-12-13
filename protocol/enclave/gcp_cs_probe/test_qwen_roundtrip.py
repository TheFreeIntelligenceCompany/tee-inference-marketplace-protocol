"""Separate buyer, worker, and recovery instances, using a fake engine only."""
import copy
import secrets
import time
from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
import pytest

from qwen_buyer import order, seal, MODEL, PROMPT, SETTINGS
from qwen_link import encode, identity, session
from qwen_worker import Worker
from timp.wire import address_from_privkey, envelope_from_dict


class FakeEngine:
    last_finish_reason = "stop"
    calls = 0

    def generate(self, prompt):
        assert prompt == PROMPT
        self.calls += 1
        return "fixture-answer", 41, 2


def test_buyer_rejects_replaced_or_inconsistent_archived_proof():
    from qwen_buyer import check_archive
    from qwen_link import digest
    bundle = {"identity": {"meter": "test"}, "gpu": {"fixture": True}, "google": {}}
    auth = {"identity": bundle["identity"], "ref": digest(b"proof", bundle).hex(),
            "proof": bundle}
    check_archive(auth)
    with pytest.raises(ValueError, match="archived"):
        check_archive(dict(auth, identity={"meter": "different"}))
    with pytest.raises(ValueError, match="archived"):
        check_archive(dict(auth, proof=dict(bundle, gpu={})))


def test_independent_execution_without_shared_job_cache():
    reader, buyer, meter, signer, box = Reader.generate(), PrivateKey(), PrivateKey(), PrivateKey(), Reader.generate()
    h = identity(secrets.token_bytes(32), "sha256:" + "d"*64, MODEL, SETTINGS,
                 bytes(box.public_key).hex(), address_from_privkey(meter), address_from_privkey(signer))
    bundle = dict(identity=h, gpu={"fixture": True}, google={"fixture": True})
    engine = FakeEngine()
    worker = Worker(engine)
    worker.current = time.monotonic(), session(bundle), box, meter, signer
    request, _, _ = order(session(bundle), buyer, reader)
    for wrong in [dict(request, prompt="other"), dict(request, settings={})]:
        with pytest.raises(ValueError):
            worker.serve(seal(wrong, h["box"]))
    assert not engine.calls
    packet = seal(request, h["box"])
    assert PROMPT.encode() not in encode(packet)
    response = worker.serve(packet)
    assert b"fixture-answer" not in encode(response)
    envelope = envelope_from_dict(response)
    assert session(bundle).check(request, envelope) == 45
    with pytest.raises(ValueError):
        worker.serve(packet)
    assert engine.calls == 1
    del worker, engine, box, meter, signer
    changed = copy.deepcopy(bundle)
    changed["identity"]["settings"] = {}
    with pytest.raises(ValueError):
        session(changed).recover(request, envelope, reader)
    assert session(bundle).recover(request, envelope, reader)["content"] == "fixture-answer"


def test_mismatched_inner_result_never_reaches_settlement():
    from unittest.mock import Mock
    from qwen_buyer import verified_charge
    execution = Mock(settings=SETTINGS)
    execution.check.return_value = 45
    execution.recover.return_value = {"status":"complete","model":"other","content":"wrong"}
    with pytest.raises(ValueError, match="result"):
        verified_charge(execution, {"settings": SETTINGS}, Mock(), Mock())
