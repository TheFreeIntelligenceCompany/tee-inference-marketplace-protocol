"""Synthetic archive selection tests; never read real buyer keys."""

import sys
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

import private_history
import private_trial


def test_archive_path_uses_canonical_trial_prefix_and_preserves_legacy_path(tmp_path):
    assert private_trial.trial_archive_path(tmp_path, "one") == tmp_path / "one"
    assert private_trial.trial_archive_path(tmp_path, "one", "7") == tmp_path / "trial-7-one"
    assert private_trial.trial_archive_path(tmp_path, "tool", "12345678") == tmp_path / "trial-12345678-tool"


@pytest.mark.parametrize("trial_id", ["", "0", "01", "123456789", "-1", "1/../x", "１２", "1.0", 1])
def test_archive_path_rejects_noncanonical_or_traversal_trial_id(tmp_path, trial_id):
    with pytest.raises(ValueError):
        private_trial.trial_archive_path(tmp_path, "one", trial_id)


def _args(tmp_path, action, case, trial_id="7"):
    return SimpleNamespace(action=action, case=case, keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=tmp_path / "public" / "outbox.json",
                           typo=None, wait_for_observer=False, trial_id=trial_id)


@pytest.mark.parametrize("action", ["recover", "refund", "scan"])
def test_buyer_actions_use_the_selected_trial_archive(tmp_path, monkeypatch, action):
    chain = SimpleNamespace(open_tx="0xtx")
    reader = object()
    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), reader))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    seen = []
    expected = tmp_path / "trial-7-one"
    if action == "recover":
        monkeypatch.setattr(private_trial, "verify_paid",
                            lambda *args, **_kwargs: seen.append(args[4]))
    elif action == "refund":
        import private_refund
        monkeypatch.setattr(private_refund, "refund_trial",
                            lambda *args, **_kwargs: seen.append(args[4]) or {})
    else:
        monkeypatch.setattr(private_trial, "restore", lambda root, _reader: (
            seen.append(root) or {"payload": {"voucher": {}, "chat": {"messages": [
                {"role": "user", "content": "marker " + "a" * 32}]}}}))
        monkeypatch.setattr(private_trial, "voucher_from_dict", lambda _value: (
            SimpleNamespace(channel=b"c" * 32, job=b"j" * 32)))
        chain.contract = SimpleNamespace(functions=SimpleNamespace(
            paidJob=lambda *_: SimpleNamespace(call=lambda: 0)))
        monkeypatch.setattr(private_trial, "flags", lambda root, _markers: (
            seen.append(root) or {"files_checked": 1, "markers": 0}))
    private_trial.buyer_case(_args(tmp_path, action, "one"))
    assert expected in seen
    assert (tmp_path / "one") not in seen


def test_purchase_uses_new_archive_without_changing_existing_legacy_archive(tmp_path, monkeypatch):
    peer = object()
    chain = SimpleNamespace(open_tx="0xtx")
    legacy = tmp_path / "one"
    legacy.mkdir()
    (legacy / "approval.sealed").write_bytes(b"prior archive")
    seen = []

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (
        object(), {"rejected": []}))
    monkeypatch.setattr(private_trial, "synthetic", lambda _case: {
        "messages": [{"role": "user", "content": "test " + "b" * 32}], "tools": []})
    monkeypatch.setattr(private_trial, "PrivateFrameScanner", lambda _marker: (
        SimpleNamespace(summary=lambda: {"frames_checked": 1, "marker_matches": 0})))

    def purchase(*args, **_kwargs):
        seen.append(args[6])

    monkeypatch.setattr(private_trial, "purchase", purchase)
    private_trial.buyer_case(_args(tmp_path, "buy", "one"))
    assert seen == [tmp_path / "trial-7-one"]
    assert (legacy / "approval.sealed").read_bytes() == b"prior archive"
    assert (tmp_path / "trial-7-one").is_dir()


def test_buy_refuses_to_reuse_an_existing_trial_archive(tmp_path, monkeypatch):
    root = tmp_path / "trial-7-one"
    root.mkdir()
    (root / "approval.sealed").write_bytes(b"prior archive")
    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: object())
    with pytest.raises(ValueError, match="case already started"):
        private_trial.buyer_case(_args(tmp_path, "buy", "one"))
    assert (root / "approval.sealed").read_bytes() == b"prior archive"


def test_trial_id_is_validated_before_wallet_or_network_access(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(private_trial, "accounts", lambda *_: called.append("wallet"))
    monkeypatch.setattr(private_trial, "connect", lambda: called.append("network"))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "one", "--trial-id", "01",
                                      "--runtime", "runtime", "--buyer", "buyer",
                                      "--keys", str(tmp_path)])
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2
    assert called == []


def test_trial_id_is_rejected_for_unsupported_actions_before_network_access(monkeypatch):
    called = []
    monkeypatch.setattr(private_trial, "connect", lambda: called.append("network"))
    monkeypatch.setattr(sys, "argv", ["trial", "health", "--trial-id", "7"])
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2
    assert called == []


def test_historical_verifier_selects_matching_trial_archive(tmp_path, monkeypatch, capsys):
    reader_key = b"synthetic-reader-key"
    seen = []
    monkeypatch.setattr(private_history, "read_key", lambda *_: reader_key)
    monkeypatch.setattr(private_history, "Reader", lambda _key: object())
    monkeypatch.setattr(private_history, "restore", lambda root, _reader: (
        seen.append(root) or {"payload": {"chat": {}}}))
    monkeypatch.setattr(private_history, "DeliveryReader", lambda *_: object())
    monkeypatch.setattr(private_history, "audit", lambda *_a, **_k: {"delivery_verified": True})
    monkeypatch.setattr(sys, "argv", ["history", "--keys", str(tmp_path), "--case", "one",
                                      "--trial-id", "42", "--buyer", "buyer", "--runtime", "runtime",
                                      "--funding", "0x" + "11" * 32, "--claim", "0x" + "22" * 32])
    private_history.main()
    assert seen == [tmp_path / "trial-42-one"]
    assert '"delivery_verified": true' in capsys.readouterr().out
