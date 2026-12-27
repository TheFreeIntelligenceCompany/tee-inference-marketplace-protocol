"""The meter-signed entry is found in the settlement calldata, also when another contract forwarded it."""

from __future__ import annotations

import pytest
from web3 import Web3

from timp.execution_recovery import ExecutionRecoveryError, _settlement_entry
from timp.recovery import DELIVERY_CHANNEL_ABI

CHANNEL, JOB = b"\x11" * 32, b"\x22" * 32


def test_a_forwarded_settlement_call_is_found_in_the_input() -> None:
    contract = Web3().eth.contract(address=Web3.to_checksum_address("0x" + "aa" * 20), abi=DELIVERY_CHANNEL_ABI)
    receipt = (JOB, [1, 2, 3, 4], b"\x33" * 32, b"\x44" * 32)
    entry = (CHANNEL, 100, 200, b"v" * 65, receipt, b"w" * 65, b"package", b"\x55" * 32)
    call = bytes.fromhex(contract.encode_abi("settleMany", args=[[entry]])[2:])
    # Another contract's call: its own selector, then junk that holds a selector too, then our call twice.
    wrapped = b"\xde\xad\xbe\xef" + call[:4] + b"\x01" * 40 + call + b"\x00" * 28 + call

    found = _settlement_entry(contract, {"input": wrapped}, CHANNEL, JOB)

    assert found[:4] == (100, 200, b"v" * 65, b"w" * 65) and found[5] == b"package"
    with pytest.raises(ExecutionRecoveryError, match="missing or ambiguous"):
        _settlement_entry(contract, {"input": wrapped}, CHANNEL, b"\x99" * 32)
