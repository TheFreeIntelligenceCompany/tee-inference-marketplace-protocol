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


def test_refund_cli_selects_only_archived_case(tmp_path, monkeypatch, capsys):
    import private_trial
    import private_refund
    import sys
    chain, reader = object(), object()
    monkeypatch.setattr(private_trial, "accounts", lambda *_: (None, reader))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    calls = []
    def refund(*args):
        calls.append(args)
        return {"amount": 10000}
    monkeypatch.setattr(private_refund, "refund_trial", refund)
    monkeypatch.setattr(sys, "argv", ["trial", "refund", "--case", "cancel", "--runtime",
                                    "runtime", "--keys", str(tmp_path), "--buyer", "buyer"])
    private_trial.main()
    assert calls == [(chain, "runtime", 128, reader, tmp_path / "cancel", "cancel")]
    assert capsys.readouterr().out.strip() == '{"amount": 10000}'
