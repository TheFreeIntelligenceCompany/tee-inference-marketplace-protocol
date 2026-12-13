"""Only synthetic logs and markers are used here."""
import base64
import hashlib
import json

import pytest

import private_log_scan
from private_log_scan import summarize

MARKERS = ["1af3" * 8, "3afc" * 8, "000a" * 8, "b111" * 8]
TAGS = [hashlib.sha256(m.encode()).hexdigest() for m in MARKERS]


def test_detects_both_representations_without_printing_entries(capsys):
    entries = [{"textPayload": "secret"},
               {"textPayload": "ff" + MARKERS[0].upper() + "12"},
               {"jsonPayload": {"nested": ["3" + MARKERS[1].encode().hex() + "ef"]}},
               {"label": MARKERS[2], "label2": MARKERS[3]}]
    with pytest.raises(ValueError, match="marker detected") as error:
        summarize(entries, TAGS)
    assert str(error.value) == "marker detected in 3 entries"
    assert capsys.readouterr() == ("", "")


def test_clean_report_contains_only_counts():
    result = summarize([{
        "textPayload": "private diagnostic",
        "id": "ff" * 30,
        "encoded": base64.b64encode(b"synthetic clean data").decode("ascii"),
        "fragments": ["ordered", " but clean", " text"],
    }], TAGS)
    assert result == {"entries": 1, "fingerprints": 4, "matches": 0}
    assert "private diagnostic" not in json.dumps(result)


@pytest.mark.parametrize("encoder", [base64.b64encode, base64.urlsafe_b64encode])
def test_detects_marker_inside_standard_or_urlsafe_base64_binary(encoder):
    binary = b"\xfb\xffprefix\x00" + MARKERS[0].encode() + b"\xffsuffix\x00"
    encoded = encoder(binary).decode("ascii")
    if encoder is base64.urlsafe_b64encode:
        encoded = encoded.rstrip("=")
    with pytest.raises(ValueError, match="marker detected"):
        summarize([{"textPayload": encoded}], TAGS)


def test_detects_unpadded_43_character_base64_marker():
    encoded = base64.urlsafe_b64encode(MARKERS[0].encode()).decode("ascii").rstrip("=")
    assert len(encoded) == 43
    with pytest.raises(ValueError, match="marker detected"):
        summarize([{"textPayload": encoded}], TAGS)


def test_detects_marker_split_across_ordered_text_fragments():
    marker = MARKERS[1]
    entries = [{"jsonPayload": {"textFragments": [
        "prefix:" + marker[:9], marker[9:21], marker[21:] + ":suffix",
    ]}}]
    with pytest.raises(ValueError, match="marker detected"):
        summarize(entries, TAGS)


def test_rejects_duplicate_json_fields_and_nonfinite_values():
    with pytest.raises(ValueError, match="invalid log export"):
        private_log_scan._parse_export(b'[{"textPayload":"safe","textPayload":"marker"}]')
    with pytest.raises(ValueError, match="invalid log export"):
        private_log_scan._parse_export(b'[{"value":NaN}]')
    with pytest.raises(ValueError, match="invalid log export"):
        private_log_scan._parse_export(b'[{"value":1e999}]')
    with pytest.raises(ValueError, match="invalid log entry"):
        summarize([{"value": float("inf")}], TAGS)


def test_excessive_hash_window_work_fails_closed(monkeypatch):
    monkeypatch.setattr(private_log_scan, "MAX_HASH_WINDOWS", 1)
    with pytest.raises(ValueError, match="excessive log scan work"):
        summarize([{"textPayload": "a" * 40}], TAGS)


def test_excessive_base64_decode_work_fails_closed(monkeypatch):
    monkeypatch.setattr(private_log_scan, "MAX_DECODED_BYTES", 1)
    encoded = base64.b64encode(MARKERS[0].encode()).decode("ascii")
    with pytest.raises(ValueError, match="excessive log scan work"):
        summarize([{"textPayload": encoded}], TAGS)


@pytest.mark.parametrize("bad", [[], None, [None], [{}], [{}] * 5000])
def test_empty_incomplete_or_capped_input_is_never_a_pass(bad):
    with pytest.raises(ValueError, match="log"):
        summarize(bad, TAGS)


@pytest.mark.parametrize("bad", [[], TAGS[:3], [TAGS[0]] * 4, TAGS[:-1] + ["not a hash"]])
def test_all_four_fingerprints_are_required(bad):
    with pytest.raises(ValueError, match="fingerprints"):
        summarize([{"id": 1}], bad)
