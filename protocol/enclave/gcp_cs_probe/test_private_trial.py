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


def test_single_and_paired_use_the_same_fixed_prime_chat():
    single = synthetic("single")
    paired = synthetic("paired")
    assert single == paired
    assert single == {"messages": [{"role": "user",
                                     "content": "Reply with the first five prime numbers."}],
                      "tools": []}


def test_paired_buy_uses_32_tokens_and_explicit_batch_two(tmp_path, monkeypatch):
    import private_trial
    from contextlib import contextmanager

    buyer, reader, chain, peer = object(), object(), SimpleNamespace(open_tx="0xtx"), object()
    monkeypatch.setattr(private_trial, "accounts", lambda *_a: (buyer, reader))
    monkeypatch.setattr(private_trial, "Chain", lambda *_a: chain)

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "connect", connect)
    seen = {}

    def prove(_peer, runtime, limit, **kwargs):
        seen["prove"] = (runtime, limit, kwargs)
        return (object(), {"rejected": []})

    def purchase(_peer, approved, chat, _chain, _buyer, _reader, root, **kwargs):
        seen["purchase"] = (chat, root.name, kwargs)
        return None

    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "purchase", purchase)
    args = SimpleNamespace(action="buy", case="paired", keys=tmp_path, buyer="buyer",
                           runtime="sha256:" + "01" * 32, revoked=(), outbox=None,
                           expected_ueid="0x" + "17" * 20)
    private_trial.buyer_case(args)
    assert seen["prove"] == (args.runtime, 32, {
        "controls": True, "revoked": (), "batch_size": 2,
        "expected_ueid": args.expected_ueid,
    })
    chat, root_name, purchase_kwargs = seen["purchase"]
    assert chat == synthetic("paired")
    assert root_name == "paired"
    assert purchase_kwargs == {"action": "complete", "revoked": (),
                               "expected_ueid": args.expected_ueid}


def test_buyer_case_carries_instance_pin_from_prove_to_purchase(tmp_path, monkeypatch):
    import private_trial
    from contextlib import contextmanager

    buyer, reader, chain, peer = object(), object(), SimpleNamespace(open_tx="0xtx"), object()
    monkeypatch.setattr(private_trial, "accounts", lambda *_a: (buyer, reader))
    monkeypatch.setattr(private_trial, "Chain", lambda *_a: chain)

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "connect", connect)
    calls = {}

    def prove(_peer, _runtime, _limit, **kwargs):
        calls["prove"] = kwargs
        return object(), {"rejected": []}

    monkeypatch.setattr(private_trial, "prove", prove)

    def purchase(_peer, _approved, _chat, _chain, _buyer, _reader, _root, **kwargs):
        calls["purchase"] = kwargs
        return None

    monkeypatch.setattr(private_trial, "purchase", purchase)
    pin = "gpu-job-19:123456789"
    args = SimpleNamespace(
        action="buy", case="paired", keys=tmp_path, buyer="buyer",
        runtime="sha256:" + "01" * 32, revoked=(), outbox=None,
        expected_ueid=None, expected_instance=pin,
    )
    private_trial.buyer_case(args)
    assert calls["prove"]["expected_instance"] == pin
    assert calls["purchase"]["expected_instance"] == pin


def test_expected_instance_flag_rejects_unsupported_actions_before_credentials(
        monkeypatch, capsys):
    import private_trial
    import sys

    pin = "gpu-job-19:123456789"
    monkeypatch.setattr(private_trial, "accounts", lambda *_a: pytest.fail("credentials loaded"))
    monkeypatch.setattr(sys, "argv", ["trial", "health", "--expected-instance", pin])
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    output = capsys.readouterr().err
    assert pin not in output
    assert "buy" in output or "prove" in output


def test_expected_instance_flag_is_accepted_and_passed_to_buyer_case(
        tmp_path, monkeypatch):
    import private_trial
    import sys

    calls = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: calls.append(args))
    pin = "gpu-job-19:123456789"
    monkeypatch.setattr(sys, "argv", [
        "trial", "buy", "--case", "one", "--keys", str(tmp_path),
        "--buyer", "buyer", "--runtime", "sha256:" + "01" * 32,
        "--expected-instance", pin,
    ])
    private_trial.main()
    assert calls[0].expected_instance == pin


def test_expected_instance_flag_rejects_malformed_value_without_echo(
        monkeypatch, capsys):
    import private_trial
    import sys

    pin = "gpu-job-19:01"
    monkeypatch.setattr(private_trial, "connect", lambda: pytest.fail("connected"))
    monkeypatch.setattr(sys, "argv", ["trial", "prove", "--expected-instance", pin])
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    assert pin not in capsys.readouterr().err


def test_expected_ueid_flag_is_rejected_on_unsupported_trial_actions(monkeypatch, capsys):
    import private_trial
    import sys

    expected = "0x" + "17" * 20
    monkeypatch.setattr(sys, "argv", ["trial", "health", "--expected-ueid", expected])
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    output = capsys.readouterr().err
    assert expected not in output
    assert "buy" in output or "prove" in output


def test_cancel_after_first_delta_flag_is_limited_to_cancel_buy_before_credentials(monkeypatch):
    import private_trial
    import sys

    calls = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: calls.append(args))
    monkeypatch.setattr(private_trial, "accounts", lambda *_a: pytest.fail("credentials loaded"))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "cancel",
                                      "--cancel-after-first-delta", "--keys", "/synthetic",
                                      "--buyer", "synthetic", "--runtime", "sha256:" + "01" * 32])
    private_trial.main()
    assert len(calls) == 1 and calls[0].cancel_after_first_delta is True


def test_cancel_after_first_delta_allows_pre_prompt_observer_gate(monkeypatch):
    import private_trial
    import sys

    seen = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: seen.append(
        (args.wait_for_observer, args.cancel_after_first_delta)))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "cancel",
                                      "--wait-for-observer", "--cancel-after-first-delta",
                                      "--keys", "/synthetic", "--buyer", "synthetic",
                                      "--runtime", "sha256:" + "01" * 32])

    private_trial.main()

    assert seen == [(True, True)]


def test_cancel_after_first_delta_observer_gate_rejects_immediate_cancel(monkeypatch, capsys):
    import private_trial
    import sys

    monkeypatch.setattr(private_trial, "accounts", lambda *_a: pytest.fail("credentials loaded"))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "cancel",
                                      "--wait-for-observer", "--keys", "/synthetic",
                                      "--buyer", "synthetic", "--runtime", "sha256:" + "01" * 32])

    with pytest.raises(SystemExit) as exc:
        private_trial.main()

    assert exc.value.code == 2
    assert "--wait-for-observer" in capsys.readouterr().err


def test_cancel_after_first_delta_buy_uses_scanner_and_reports_only_ack_and_count(
        tmp_path, monkeypatch):
    import private_trial
    from contextlib import contextmanager

    calls = {}
    events = []
    real_synthetic = private_trial.synthetic
    buyer, reader, chain, peer = object(), object(), SimpleNamespace(open_tx="0xtx"), object()
    monkeypatch.setattr(private_trial, "accounts", lambda *_a: (buyer, reader))
    monkeypatch.setattr(private_trial, "Chain", lambda *_a: chain)
    monkeypatch.setattr(private_trial, "trial_archive_path", lambda *_a: tmp_path / "cancel")

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_kw: (
        events.append("proof") or (object(), {"rejected": []})))
    monkeypatch.setattr(private_trial, "_wait_for_observer", lambda: (
        events.append("gate") or "2026-12-13T00:00:00Z"))
    monkeypatch.setattr(private_trial, "synthetic", lambda case: (
        events.append("marker") or real_synthetic(case)))

    class Scanner:
        def __init__(self, marker):
            calls["marker"] = marker

        def summary(self):
            pytest.fail("partial cancellation must not require a final-envelope scan summary")

    monkeypatch.setattr(private_trial, "PrivateFrameScanner", Scanner)

    def purchase(_peer, _approved, chat, _chain, _buyer, _reader, _root, **kwargs):
        events.append("purchase")
        calls["chat"] = chat
        calls["purchase"] = kwargs
        return {"cancelled": True, "authenticated_deltas": 2}

    monkeypatch.setattr(private_trial, "purchase", purchase)
    reports = []
    monkeypatch.setattr(private_trial, "report", lambda **kwargs: reports.append(kwargs))
    args = SimpleNamespace(action="buy", case="cancel", keys=tmp_path, buyer="buyer",
                           runtime="sha256:" + "01" * 32, revoked=(), outbox=None,
                           cancel_after_first_delta=True, expected_ueid=None,
                           wait_for_observer=True)

    private_trial.buyer_case(args)

    assert calls["chat"]["tools"] == []
    assert calls["chat"]["messages"][-1]["content"].startswith("Repeat only this code")
    assert calls["marker"] in calls["chat"]["messages"][-1]["content"]
    assert calls["purchase"]["cancel_after_first_delta"] is True
    assert calls["purchase"]["action"] == "cancel"
    assert events == ["proof", "gate", "marker", "purchase"]
    assert reports[-1] == {"funding": "0xtx", "action": "cancel", "cancelled": True,
                           "authenticated_deltas": 2}


@pytest.mark.parametrize("argv", [
    ["trial", "buy", "--case", "one", "--cancel-after-first-delta"],
    ["trial", "refund", "--case", "cancel", "--cancel-after-first-delta"],
    ["trial", "health", "--cancel-after-first-delta"],
])
def test_cancel_after_first_delta_flag_rejects_unsupported_combinations_before_credentials(
        monkeypatch, capsys, argv):
    import private_trial
    import sys

    monkeypatch.setattr(private_trial, "accounts", lambda *_a: pytest.fail("credentials loaded"))
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    assert "--cancel-after-first-delta" in capsys.readouterr().err


def test_paired_recovery_accepts_any_valid_nonempty_signed_response(tmp_path, monkeypatch, capsys):
    import private_trial
    import timp.wire
    result = {"content": "2, 3, 5, 7, 11", "finish_reason": "stop",
              "usage": {"visible": 10}}
    env = SimpleNamespace(receipt=SimpleNamespace(counters=SimpleNamespace(as_tuple=lambda: (10, 0, 0, 0)), job=b"j"*32),
                          encrypted=b"test", release_key=b"r"*32, channel=b"c"*32)
    calls = []
    monkeypatch.setattr(private_trial, "recover", lambda *args, **kwargs: (
        calls.append(kwargs) or (result, env, {"model": "model", "runtime": "runtime",
                                                "attestation_ref": "ref"})
    ))
    monkeypatch.setattr(private_trial, "restore", lambda *_a: {"payload": {"chat": synthetic("paired")}})
    monkeypatch.setattr(timp.wire, "decrypt_delivery", lambda *_a: (_ for _ in ()).throw(
        private_trial.CryptoError("wrong reader"),
    ))
    assert private_trial.verify_paid(None, "runtime", 32, object(), tmp_path, "paired",
                                     batch_size=2) == result
    assert calls == [{"keeper": private_trial.KEEPER, "batch_size": 2}]
    assert "verified" in capsys.readouterr().out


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
    def refund(*args, batch_size):
        assert batch_size == 1
        calls.append(args)
        return {"amount": 10000}
    monkeypatch.setattr(private_refund, "refund_trial", refund)
    monkeypatch.setattr(sys, "argv", ["trial", "refund", "--case", "cancel", "--runtime",
                                    "runtime", "--keys", str(tmp_path), "--buyer", "buyer"])
    private_trial.main()
    assert calls == [(chain, "runtime", 128, reader, tmp_path / "cancel", "cancel")]
    assert capsys.readouterr().out.strip() == '{"amount": 10000}'


def test_paired_refund_cli_selects_batch_two(tmp_path, monkeypatch):
    import private_trial
    import private_refund
    import sys
    chain, reader = object(), object()
    monkeypatch.setattr(private_trial, "accounts", lambda *_a: (None, reader))
    monkeypatch.setattr(private_trial, "Chain", lambda *_a: chain)
    calls = []
    monkeypatch.setattr(private_refund, "refund_trial",
                        lambda *args, **kwargs: calls.append((args, kwargs)) or {"amount": 10000})
    monkeypatch.setattr(sys, "argv", ["trial", "refund", "--case", "paired", "--runtime",
                                      "runtime", "--keys", str(tmp_path), "--buyer", "buyer"])
    private_trial.main()
    assert calls[0][0] == (chain, "runtime", 32, reader, tmp_path / "paired", "paired")
    assert calls[0][1]["batch_size"] == 2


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


@pytest.mark.parametrize("response", [
    {"probe": "closed"}, {"probe": "changed"}, {"probe": "closed", "extra": "sensitive"},
    {"probe": "unknown-sensitive"},
])
def test_cli_prove_requires_confirmed_teardown_before_reporting_success(monkeypatch, capsys, response):
    import private_trial
    import sys
    from contextlib import contextmanager
    peer = object()
    @contextmanager
    def connect():
        yield peer
    monkeypatch.setattr(private_trial, "connect", connect)
    seen = {}
    execution = SimpleNamespace(attestation_ref=b"r" * 32)
    def prove(_peer, runtime, limit, **kwargs):
        seen.update(runtime=runtime, limit=limit, kwargs=kwargs)
        return execution, {"rejected": []}
    monkeypatch.setattr(private_trial, "prove", prove)
    sent = []
    monkeypatch.setattr(private_trial, "send", lambda _peer, frame: sent.append(frame))
    monkeypatch.setattr(private_trial, "receive", lambda *_: response)
    expected_ueid = "0x" + "17" * 20
    monkeypatch.setattr(sys, "argv", ["trial", "prove", "--runtime", "sha256:" + "01" * 32,
                                      "--case", "paired", "--expected-ueid", expected_ueid])
    if response != {"probe": "closed"}:
        with pytest.raises(ValueError):
            private_trial.main()
        output = capsys.readouterr().out
        assert "sensitive" not in output and "accepted" not in output
        assert ("changed" in output) == (response == {"probe": "changed"})
        return
    private_trial.main()
    assert sent == [{"probe": "finish"}]
    assert seen == {"runtime": "sha256:" + "01" * 32, "limit": 32,
                    "kwargs": {"controls": True, "revoked": (), "batch_size": 2,
                               "expected_ueid": expected_ueid}}
    result = private_trial.json.loads(capsys.readouterr().out)
    assert result.pop("probe_close_roundtrip_ms") >= 0
    assert result == {"controls": [], "proof": "accepted", "ref": (b"r" * 32).hex()}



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
