"""Every production compose file makes new keys at each start (review of 24 December 2026, P1-1)."""

from __future__ import annotations

from pathlib import Path

import pytest

ENCLAVE = Path(__file__).resolve().parents[1] / "enclave"


@pytest.mark.parametrize("name", ["docker-compose.gpu-tdx.yml", "docker-compose.gpu-tdx-dual.yml", "docker-compose.dstack.yml"])
def test_compose_sets_random_keys_for_every_provider(name: str) -> None:
    text = (ENCLAVE / name).read_text()
    providers = text.count("TIMP_SIGNER_MODE:")
    assert providers and text.count('TIMP_EPHEMERAL_KEYS: "1"') == providers
    assert "TIMP_DSTACK_KEY_PATH" not in text
