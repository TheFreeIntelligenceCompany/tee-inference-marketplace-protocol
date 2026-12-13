"""Only synthetic logs and markers are used here."""
import hashlib
import json

import pytest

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
    result = summarize([{"textPayload": "private diagnostic", "id": "ff"*30}], TAGS)
    assert result == {"entries": 1, "fingerprints": 4, "matches": 0}
    assert "private diagnostic" not in json.dumps(result)


@pytest.mark.parametrize("bad", [[], None, [None], [{}], [{}] * 5000])
def test_empty_incomplete_or_capped_input_is_never_a_pass(bad):
    with pytest.raises(ValueError, match="log"):
        summarize(bad, TAGS)


@pytest.mark.parametrize("bad", [[], TAGS[:3], [TAGS[0]] * 4, TAGS[:-1] + ["not a hash"]])
def test_all_four_fingerprints_are_required(bad):
    with pytest.raises(ValueError, match="fingerprints"):
        summarize([{"id": 1}], bad)
