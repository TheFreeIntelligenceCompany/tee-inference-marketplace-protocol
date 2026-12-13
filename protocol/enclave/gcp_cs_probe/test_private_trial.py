"""Qualification harness must not log private canaries or store unchecked records."""
from types import SimpleNamespace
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


def test_collector_does_not_count_idempotent_existing_claim(tmp_path, monkeypatch):
    import private_trial
    from contextlib import contextmanager

    first = {"envelope": {"marker": "duplicate"}, "buyer": "buyer", "meter": "meter"}
    second = {"envelope": {"marker": "new"}, "buyer": "buyer", "meter": "meter"}
    records = iter((first, second))
    sent = []

    class Peer:
        def settimeout(self, _timeout):
            pass

    @contextmanager
    def connect():
        yield Peer()

    def send(_peer, message):
        sent.append(list(message["pull"]))

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "send", send)
    monkeypatch.setattr(private_trial, "receive", lambda _peer: {"record": next(records)})
    monkeypatch.setattr(private_trial, "accept_record", lambda _path, record: (
        SimpleNamespace(channel=b"c", receipt=SimpleNamespace(job=b"j")),
        record is second,
    ))
    private_trial.collect(tmp_path / "relay.json", 1)
    assert len(sent) == 2
    assert sent[0] == []
    assert sent[1] == [private_trial.digest(b"public-claim", first).hex()]


def test_accept_record_reports_new_vs_idempotent_store(tmp_path, monkeypatch):
    import private_relay
    execution, payload, reader, meter, signer = _setup()
    payload, _, _ = authorize(execution, payload["chat"], PrivateKey(), reader)
    envelope = execution.execute(payload, meter, signer, _result)
    record = {"envelope": envelope_to_dict(envelope), "buyer": payload["buyer"],
              "meter": execution.meter}
    outcomes = iter((True, False))
    monkeypatch.setattr(private_relay, "store", lambda *_a, **_k: next(outcomes))
    assert accept_record(tmp_path / "claims.json", record)[1] is True
    assert accept_record(tmp_path / "claims.json", record)[1] is False


def test_cli_revocations_are_repeatable_and_validated(tmp_path, monkeypatch):
    import private_trial
    import sys
    calls = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: calls.append(args.revoked))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "one", "--runtime", "runtime",
                                      "--keys", str(tmp_path), "--buyer", "buyer",
                                      "--revoked", "ueid:0x" + "17" * 20,
                                      "--revoked", "runtime:sha256:" + "01" * 32])
    private_trial.main()
    assert calls == [("runtime:sha256:" + "01" * 32, "ueid:0x" + "17" * 20)]
    monkeypatch.setattr(sys, "argv", ["trial", "prove", "--revoked", "malformed identifier"])
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    assert calls == [("runtime:sha256:" + "01" * 32, "ueid:0x" + "17" * 20)]


@pytest.mark.parametrize("surface", ["clean", "calldata", "topic", "event", "status", "empty"])
def test_public_observations_cover_claim_and_events_without_printing_marker(monkeypatch, surface):
    import private_trial
    import private_relay

    marker = "19ca" * 8
    tx = "0x" + "11" * 32
    def status(path, *, channel, job):
        assert channel == b"a" * 32 and job == b"b" * 32
        return {"state": "settled", "tx": tx, "label": marker if surface == "status" else "ok"}
    monkeypatch.setattr(private_relay, "status", status)
    def data(field):
        return marker.encode() if surface == field else b"opaque"
    logs = [{"topics": [data("topic")], "data": data("event")}]
    eth = SimpleNamespace(
        get_transaction=lambda key: {"hash": bytes.fromhex(key[2:]), "input": data("calldata")},
        get_transaction_receipt=lambda key: {"transactionHash": bytes.fromhex(key[2:]),
                                             "status": 1, "logs": [] if surface == "empty" else logs})
    chain = SimpleNamespace(w3=SimpleNamespace(eth=eth))
    args = (chain, "outbox", SimpleNamespace(channel=b"a"*32, job=b"b"*32), marker)
    if surface == "clean":
        assert private_trial.scan_claim(*args) == 1
    else:
        with pytest.raises(ValueError) as failure:
            private_trial.scan_claim(*args)
        assert marker not in str(failure.value)
