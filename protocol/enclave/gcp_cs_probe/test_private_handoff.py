"""Synthetic offline collector-to-keeper handoff tests."""

import io
import json
from pathlib import Path

import pytest

import private_handoff
import private_relay
from private_relay import RelayError, status, store
from test_private_relay import BUYER, CHANNEL, JOB, METER, claim
from timp.wire import envelope_to_dict


def _record(env):
    return {"buyer": BUYER, "meter": METER, "envelope": envelope_to_dict(env)}


def _canonical(value):
    return private_relay._canonical_json(value)


def test_handoff_exports_one_canonical_pending_public_claim_to_separate_outbox(tmp_path):
    collector = tmp_path / "collector" / "outbox.json"
    keeper = tmp_path / "keeper" / "outbox.json"
    env = claim()
    store(collector, env, buyer=BUYER, meter=METER)
    before = collector.read_bytes()

    raw = private_handoff.export_claim(collector, CHANNEL, JOB)
    assert raw == _canonical(_record(env))
    decoded = json.loads(raw)
    assert set(decoded) == {"buyer", "meter", "envelope"}
    assert private_handoff.import_claim(keeper, raw) is True
    assert status(keeper, channel=CHANNEL, job=JOB)["state"] == "pending"
    assert collector.read_bytes() == before
    assert not Path(str(keeper) + ".keeper-state.json").exists()


def test_export_requires_explicit_matching_channel_and_job(tmp_path):
    path = tmp_path / "collector.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    with pytest.raises(ValueError):
        private_handoff.export_claim(path, b"x" * 32, JOB)
    with pytest.raises(ValueError):
        private_handoff.export_claim(path, CHANNEL, b"x" * 32)


def test_export_refuses_settled_or_missing_claim(tmp_path):
    path = tmp_path / "collector.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    db = private_relay._read_db(path)
    db["orders"][0].update({
        "state": "settled", "tx": "0x" + "11" * 32, "block": 1,
        "block_hash": "0x" + "22" * 32, "amount": 3,
    })
    private_relay._write_db(path, db)
    with pytest.raises(ValueError):
        private_handoff.export_claim(path, CHANNEL, JOB)
    with pytest.raises(ValueError):
        private_handoff.export_claim(path, b"x" * 32, JOB)


def test_reimport_after_keeper_settlement_preserves_keeper_db_and_wal(tmp_path):
    keeper = tmp_path / "keeper" / "outbox.json"
    env = claim()
    payload = _canonical(_record(env))
    assert private_handoff.import_claim(keeper, payload) is True
    private_relay._persist_settlement(keeper, CHANNEL, JOB, {
        "tx": "0x" + "11" * 32, "block": 10, "block_hash": "0x" + "22" * 32,
        "amount": 3, "l2_fee_wei": 1, "l1_fee_wei": None,
    })
    wal = keeper.with_name(keeper.name + ".keeper-state.json")
    wal.write_bytes(b"keeper-owned synthetic WAL")
    db_before, wal_before = keeper.read_bytes(), wal.read_bytes()

    assert private_handoff.import_claim(keeper, payload) is False
    assert keeper.read_bytes() == db_before
    assert wal.read_bytes() == wal_before
    assert private_relay._read_db(keeper)["orders"][0]["state"] == "settled"


@pytest.mark.parametrize("mutate", [
    lambda rec: {**rec, "status": "settled"},
    lambda rec: {key: value for key, value in rec.items() if key != "meter"},
])
def test_import_rejects_extra_status_and_missing_fields_without_writing(tmp_path, mutate):
    path = tmp_path / "keeper" / "outbox.json"
    raw = _canonical(mutate(_record(claim())))
    with pytest.raises(ValueError):
        private_handoff.import_claim(path, raw)
    assert not path.exists()


def test_import_rejects_noncanonical_addresses_before_writing(tmp_path):
    record = _record(claim())
    record["buyer"] = record["buyer"].lower()
    with pytest.raises(ValueError):
        private_handoff.import_claim(tmp_path / "keeper.json", _canonical(record))
    assert not (tmp_path / "keeper.json").exists()


def test_import_rejects_duplicate_noncanonical_trailing_or_malformed_json(tmp_path):
    valid = _canonical(_record(claim()))
    duplicate = valid.replace(b'"buyer":', b'"buyer":"' + BUYER.encode() + b'","buyer":', 1)
    payloads = [
        duplicate,
        b" " + valid,
        valid + b"\n",
        valid + b"trailing",
        valid + b"\x00",
    ]
    for raw in payloads:
        with pytest.raises(ValueError):
            private_handoff.import_claim(tmp_path / "keeper.json", raw)
        assert not (tmp_path / "keeper.json").exists()


def test_import_rejects_oversized_input_before_creating_destination(tmp_path, monkeypatch):
    monkeypatch.setattr(private_handoff, "MAX_HANDOFF_BYTES", 64)
    with pytest.raises(ValueError):
        private_handoff.import_claim(tmp_path / "keeper.json", b" " * 65)
    assert not (tmp_path / "keeper.json").exists()


def test_import_rejects_bad_signature_and_conflicting_claim_without_replacing_state(tmp_path):
    path = tmp_path / "keeper.json"
    env = claim()
    record = _record(env)
    record["envelope"]["voucher_sig"] = "00" * 65
    with pytest.raises((ValueError, RelayError)):
        private_handoff.import_claim(path, _canonical(record))
    assert not path.exists()

    valid = claim()
    assert private_handoff.import_claim(path, _canonical(_record(valid))) is True
    before = path.read_bytes()
    conflict = claim(encrypted=b"x" * 64)
    with pytest.raises(RelayError, match="duplicate_order_conflict"):
        private_handoff.import_claim(path, _canonical(_record(conflict)))
    assert path.read_bytes() == before


def test_cli_export_writes_only_the_public_envelope_bytes(tmp_path, monkeypatch):
    source = tmp_path / "collector.json"
    env = claim()
    store(source, env, buyer=BUYER, meter=METER)
    output = io.BytesIO()
    monkeypatch.setattr(private_handoff.sys, "stdout", type("Stdout", (), {"buffer": output})())
    monkeypatch.setattr(private_handoff.sys, "stderr", io.StringIO())
    assert private_handoff.main([
        "export", "--outbox", str(source), "--channel", "0x" + CHANNEL.hex(),
        "--job", "0x" + JOB.hex(),
    ]) == 0
    assert output.getvalue() == _canonical(_record(env))


def test_cli_import_accepts_one_public_payload_from_stdin(tmp_path, monkeypatch):
    payload = _canonical(_record(claim()))
    output = io.StringIO()
    monkeypatch.setattr(private_handoff.sys, "stdin", type("Stdin", (), {
        "buffer": io.BytesIO(payload),
    })())
    monkeypatch.setattr(private_handoff.sys, "stdout", output)
    monkeypatch.setattr(private_handoff.sys, "stderr", io.StringIO())
    assert private_handoff.main(["import", "--outbox", str(tmp_path / "keeper.json")]) == 0
    assert json.loads(output.getvalue()) == {"stored": True}
