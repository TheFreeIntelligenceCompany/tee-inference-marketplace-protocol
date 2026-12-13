"""Synthetic seller artifact scans; never use real prompts or markers."""

import base64
import json
from types import SimpleNamespace

import pytest

import private_trial


MARKER = "deadbeef0123456789abcdef01234567"


def _scan_claim_with_field(surface, marker=MARKER, monkeypatch=None):
    import private_relay

    txid = "0x" + "11" * 32
    if surface == "calldata":
        field = base64.urlsafe_b64encode(marker.upper().encode())
    elif surface == "event":
        field = marker.encode().hex().upper().encode()
    else:
        field = b"clean"
    logs = [{"topics": [b"clean"], "data": b"clean"}]
    if surface == "topic":
        logs[0]["topics"] = [base64.b64encode(marker.encode())]
    if surface == "event":
        logs[0]["data"] = field
    receipt = {
        "logs": logs,
        "status": 1,
        "transactionHash": bytes.fromhex(txid[2:]),
    }
    eth = SimpleNamespace(
        get_transaction=lambda _tx: {
            "hash": bytes.fromhex(txid[2:]),
            "input": field if surface == "calldata" else b"clean",
        },
        get_transaction_receipt=lambda _tx: receipt,
    )
    chain = SimpleNamespace(w3=SimpleNamespace(eth=eth))
    voucher = SimpleNamespace(channel=b"c" * 32, job=b"j" * 32)
    if monkeypatch is not None:
        monkeypatch.setattr(private_relay, "status", lambda *_a, **_k: {
            "state": "settled", "tx": txid, "label": "clean",
        })
    return private_trial.scan_claim(chain, "unused-outbox", voucher, marker)


def test_flags_detects_marker_hidden_in_base64_json_string_value(tmp_path, capsys):
    encoded = base64.b64encode(b"prefix:" + MARKER.upper().encode() + b":suffix").decode()
    artifact = tmp_path / "outbox.json"
    artifact.write_text(json.dumps({"nested": {"sealed": encoded}}))
    with pytest.raises(ValueError) as failure:
        private_trial.flags(tmp_path, [MARKER])
    assert str(failure.value) == "private marker observed"
    output = capsys.readouterr()
    assert output == ("", "")
    assert MARKER not in str(failure.value) and str(artifact) not in str(failure.value)


def test_scan_claim_detects_marker_in_base64_transaction_input(monkeypatch):
    with pytest.raises(ValueError, match="marker"):
        _scan_claim_with_field("calldata", monkeypatch=monkeypatch)


def test_scan_claim_detects_uppercase_hex_marker_in_event_data(monkeypatch):
    with pytest.raises(ValueError, match="marker"):
        _scan_claim_with_field("event", monkeypatch=monkeypatch)


@pytest.mark.parametrize("representation", [
    MARKER.encode(),
    MARKER.upper().encode(),
    bytes.fromhex(MARKER),
    MARKER.encode().hex().encode(),
    MARKER.encode().hex().upper().encode(),
    base64.b64encode(MARKER.encode()),
    base64.b64encode(MARKER.encode()).rstrip(b"="),
    base64.urlsafe_b64encode(MARKER.encode()),
    base64.urlsafe_b64encode(MARKER.encode()).rstrip(b"="),
    base64.b64encode(bytes.fromhex(MARKER)),
    base64.b64encode(bytes.fromhex(MARKER)).rstrip(b"="),
    base64.urlsafe_b64encode(bytes.fromhex(MARKER)),
    base64.urlsafe_b64encode(bytes.fromhex(MARKER)).rstrip(b"="),
])
def test_flags_detects_all_marker_encodings_in_artifact_files(tmp_path, representation):
    (tmp_path / "outbox.bin").write_bytes(b"prefix:" + representation + b":suffix")
    with pytest.raises(ValueError, match="marker"):
        private_trial.flags(tmp_path, [MARKER])


def test_clean_artifacts_include_empty_lock_file_and_report_only_counts(tmp_path):
    (tmp_path / ".orders.json.lock").write_bytes(b"")
    (tmp_path / "outbox.json").write_text(json.dumps({"status": "settled", "count": 1}))
    result = private_trial.flags(tmp_path, [MARKER])
    assert result == {"files_checked": 2, "markers": 0}
    assert MARKER not in json.dumps(result)


def test_flags_rejects_subdirectories_in_flat_artifact_folder(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "outbox.json").write_text("{}")
    with pytest.raises(ValueError, match="unsafe observation path"):
        private_trial.flags(tmp_path, [MARKER])


def test_flags_scans_artifact_filename_for_markers(tmp_path):
    (tmp_path / f"{MARKER.upper()}.json").write_text("clean")
    with pytest.raises(ValueError, match="private marker observed"):
        private_trial.flags(tmp_path, [MARKER])


def test_empty_or_symlink_only_inputs_fail_closed(tmp_path):
    with pytest.raises(ValueError, match="observable files"):
        private_trial.flags(tmp_path, [MARKER])
    (tmp_path / ".orders.json.lock").write_bytes(b"")
    with pytest.raises(ValueError, match="observable files"):
        private_trial.flags(tmp_path, [MARKER])
    (tmp_path / ".orders.json.lock").unlink()
    target = tmp_path / "target.json"
    target.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="unsafe observation path"):
        private_trial.flags(tmp_path, [MARKER])


def test_base64_like_length_one_mod_four_json_key_is_not_a_decode_error(tmp_path):
    artifact = tmp_path / "outbox.json"
    artifact.write_text(json.dumps({"A" * 17: "clean-status"}))
    assert private_trial.flags(tmp_path, [MARKER]) == {"files_checked": 1, "markers": 0}


def test_scan_claim_accepts_web3_attribute_dict_and_clean_fields(monkeypatch):
    from web3.datastructures import AttributeDict

    txid = "0x" + "22" * 32
    public = {"state": "settled", "tx": txid, "label": "clean"}
    import private_relay
    monkeypatch.setattr(private_relay, "status", lambda *_a, **_k: public)
    event = AttributeDict.recursive({"topics": [b"clean-topic"], "data": b"clean-event"})
    receipt = {
        "logs": [event],
        "status": 1,
        "transactionHash": bytes.fromhex(txid[2:]),
    }
    eth = SimpleNamespace(
        get_transaction=lambda _tx: {"hash": bytes.fromhex(txid[2:]), "input": b"clean-call"},
        get_transaction_receipt=lambda _tx: receipt,
    )
    chain = SimpleNamespace(w3=SimpleNamespace(eth=eth))
    voucher = SimpleNamespace(channel=b"c" * 32, job=b"j" * 32)
    assert private_trial.scan_claim(chain, "unused", voucher, MARKER) == 1


def test_scan_claim_fails_closed_on_malformed_event_bytes(monkeypatch):
    import private_relay

    txid = "0x" + "33" * 32
    monkeypatch.setattr(private_relay, "status", lambda *_a, **_k: {
        "state": "settled", "tx": txid,
    })
    event = {"topics": [b"topic"], "data": 12}
    receipt = {
        "logs": [event],
        "status": 1,
        "transactionHash": bytes.fromhex(txid[2:]),
    }
    eth = SimpleNamespace(
        get_transaction=lambda _tx: {"hash": bytes.fromhex(txid[2:]), "input": b"calldata"},
        get_transaction_receipt=lambda _tx: receipt,
    )
    chain = SimpleNamespace(w3=SimpleNamespace(eth=eth))
    voucher = SimpleNamespace(channel=b"c" * 32, job=b"j" * 32)
    with pytest.raises(ValueError, match="incomplete public observation"):
        private_trial.scan_claim(chain, "unused", voucher, MARKER)


def test_scan_claim_caps_aggregate_fields_before_extending_topics(monkeypatch):
    import private_relay

    txid = "0x" + "44" * 32
    monkeypatch.setattr(private_trial, "MAX_CLAIM_FIELDS", 3)
    monkeypatch.setattr(private_relay, "status", lambda *_a, **_k: {
        "state": "settled", "tx": txid,
    })
    receipt = {
        "logs": [{"topics": [b"topic"], "data": b"event"}],
        "status": 1,
        "transactionHash": bytes.fromhex(txid[2:]),
    }
    eth = SimpleNamespace(
        get_transaction=lambda _tx: {"hash": bytes.fromhex(txid[2:]), "input": b"calldata"},
        get_transaction_receipt=lambda _tx: receipt,
    )
    chain = SimpleNamespace(w3=SimpleNamespace(eth=eth))
    voucher = SimpleNamespace(channel=b"c" * 32, job=b"j" * 32)
    with pytest.raises(ValueError, match="incomplete public observation"):
        private_trial.scan_claim(chain, "unused", voucher, MARKER)
