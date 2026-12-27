"""A missing or broken reader key file never costs the wallet its key."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from timp.client import _load_or_create_reader_key


def test_no_new_reader_key_for_a_wallet_with_open_channels(tmp_path: Path) -> None:
    db_path, key_path = tmp_path / "wallet.db", tmp_path / "reader.key"
    first = _load_or_create_reader_key(db_path, key_path, None)
    assert bytes(_load_or_create_reader_key(db_path, key_path, None)) == bytes(first)
    assert key_path.stat().st_mode & 0o777 == 0o600 and list(tmp_path.iterdir()) == [key_path]

    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE channels (closed INTEGER)")
        db.execute("INSERT INTO channels VALUES (0)")
    key_path.write_text("not a key: secret-text")
    with pytest.raises(ValueError, match="empty or broken.*reclaim --from-block") as broken:
        _load_or_create_reader_key(db_path, key_path, None)
    assert "secret-text" not in str(broken.value)
    key_path.unlink()
    with pytest.raises(ValueError, match="reader.key is missing.*reclaim --from-block"):
        _load_or_create_reader_key(db_path, key_path, None)
    assert not key_path.exists()
