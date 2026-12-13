"""Qualification harness must not log private canaries or store unchecked records."""
from coincurve import PrivateKey
from private_client import authorize

import pytest

from private_trial import accept_record, synthetic, flags
from test_private_receipt import _setup, _result
from timp.wire import envelope_to_dict


def test_tools_are_private_and_never_executed():
    chat = synthetic("tool")
    assert chat["tools"] and set(chat) == {"messages", "tools"}
    assert synthetic("one") != synthetic("one")
    assert synthetic("one")["messages"][0] == synthetic("two")["messages"][0]
    with pytest.raises(ValueError):
        synthetic("user")


def test_outbox_handoff_rejects_additional_data(tmp_path):
    execution, payload, reader, meter, signer = _setup()
    payload, _, _ = authorize(execution, payload["chat"], PrivateKey(), reader)
    envelope = execution.execute(payload, meter, signer, _result)
    record = dict(envelope=envelope_to_dict(envelope), buyer=payload["buyer"], meter=execution.meter)
    out = tmp_path/"public"/"outbox.json"
    with pytest.raises(ValueError):
        accept_record(out, dict(record, prompt="private"))
    assert not out.exists()
    accept_record(out, record)
    assert payload["chat"]["messages"][1]["content"] not in out.read_text()
    assert "Private reasoning" not in out.read_text()
    assert flags(out.parent, ["Private reasoning"]) == {"files_checked": 2, "markers": 0}
    (out.parent/"diagnostic").write_text("Private reasoning")
    with pytest.raises(ValueError, match="marker"):
        flags(out.parent, ["Private reasoning"])
