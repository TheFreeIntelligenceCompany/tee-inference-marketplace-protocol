// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BilateralChannel, ChannelToken} from "./BilateralChannel.sol";

/// @title DeliveryChannel
/// @notice Reusable bilateral channels with on-chain recovery logs and isolated batch settlement.
contract DeliveryChannel is BilateralChannel {
    uint256 public constant MAX_BATCH = 16;
    uint128 public constant RATE_DENOMINATOR = 1_000_000;
    uint256 public constant MAX_SKIP_REASON_BYTES = 256;
    uint256 public constant MAX_BATCH_VOUCHER_BYTES = 2_048;
    uint256 private constant WITNESS_SIGNATURE_BYTES = 65;
    /// @dev Worst-case base gas reserve per remaining valid entry: 100k EIP-1271 cap +
    ///      cold `channels[channel]`/`paidJob`/`credit` SLOAD/SSTORE + `ecrecover` +
    ///      `Delivered`/`RecoveryData` base logs + inner-call/loop overhead.
    uint256 private constant PER_REMAINING_ENTRY_BASE_GAS = 260_000;
    uint256 private constant PER_REMAINING_ENTRY_GAS_PER_BYTE = 12;
    uint256 private constant PER_SKIPPED_ENTRY_GAS_RESERVE = 10_000;
    uint256 private constant LOOP_OVERHEAD_GAS_RESERVE = 30_000;

    error InvalidBatchSize();
    error OnlySelf();

    struct Entry {
        bytes32 channel;
        uint128 ceiling;
        uint64 validUntil;
        bytes voucher;
        Receipt receipt;
        bytes witness;
        bytes encrypted;
        bytes32 release;
    }

    event RecoveryData(bytes32 indexed channel, bytes32 indexed job, bytes encrypted, bytes32 release);
    event Skipped(uint256 indexed index, bytes32 indexed channel, bytes32 indexed job, bytes reason);

    constructor(ChannelToken asset) BilateralChannel(asset) {}

    /// @dev Quote micro-USDC per million tokens. Floor once at the terminal receipt.
    function billed(uint32[4] calldata counts, uint32[4] storage rates) internal view override returns (uint128) {
        return super.billed(counts, rates) / RATE_DENOMINATOR;
    }

    function afterDelivery(bytes32 channel, bytes32 job, bytes calldata encrypted, bytes32 release) internal override {
        emit RecoveryData(channel, job, encrypted, release);
    }

    /// @notice Internal batch entry point enforcing the per-entry EIP-1271 gas cap.
    function claimFromBatch(
        bytes32 channel,
        uint128 ceiling,
        uint64 validUntil,
        bytes calldata voucher,
        Receipt calldata receipt,
        bytes calldata witness,
        bytes calldata encrypted,
        bytes32 release
    ) external {
        if (msg.sender != address(this)) revert OnlySelf();
        _claim(channel, ceiling, validUntil, voucher, receipt, witness, encrypted, release, BATCH_EIP1271_GAS_CAP);
    }

    function _entryGasReserve(Entry calldata e) private pure returns (uint256) {
        if (
            e.encrypted.length < MIN_PACKAGE || e.encrypted.length > MAX_PACKAGE
                || e.voucher.length > MAX_BATCH_VOUCHER_BYTES || e.witness.length != WITNESS_SIGNATURE_BYTES
        ) {
            return PER_SKIPPED_ENTRY_GAS_RESERVE;
        }
        return PER_REMAINING_ENTRY_BASE_GAS + e.encrypted.length * PER_REMAINING_ENTRY_GAS_PER_BYTE;
    }

    /// @notice Optional relay batching. Direct `claim` calls remain available for each job.
    ///         A rejected entry cannot roll back another accepted entry, dynamic field bounds
    ///         are pre-checked before inner-call copying, and per-entry EIP-1271 gas +
    ///         size-aware remaining-row gas reserves prevent one malicious entry from starving
    ///         later rows (including short EIP-1271 and max-size packages).
    function settleMany(Entry[] calldata entries) external returns (uint256 accepted) {
        uint256 len = entries.length;
        if (len == 0 || len > MAX_BATCH) revert InvalidBatchSize();

        uint256 remainingReserve;
        for (uint256 i; i < len; ++i) {
            remainingReserve += _entryGasReserve(entries[i]);
        }

        for (uint256 i; i < len; ++i) {
            Entry calldata e = entries[i];
            remainingReserve -= _entryGasReserve(e);

            if (e.encrypted.length < MIN_PACKAGE || e.encrypted.length > MAX_PACKAGE) {
                emit Skipped(i, e.channel, e.receipt.job, abi.encodeWithSelector(InvalidPackageSize.selector));
                continue;
            }
            if (e.voucher.length > MAX_BATCH_VOUCHER_BYTES) {
                emit Skipped(i, e.channel, e.receipt.job, abi.encodeWithSelector(InvalidAuthorization.selector));
                continue;
            }
            if (e.witness.length != WITNESS_SIGNATURE_BYTES) {
                emit Skipped(i, e.channel, e.receipt.job, abi.encodeWithSelector(InvalidReceipt.selector));
                continue;
            }

            bytes memory callData = abi.encodeCall(
                this.claimFromBatch,
                (e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release)
            );
            uint256 reserve = remainingReserve + LOOP_OVERHEAD_GAS_RESERVE;
            uint256 available = gasleft();
            uint256 entryGas = available > reserve ? available - reserve : 0;

            bool ok;
            bytes memory reason;
            assembly ("memory-safe") {
                ok := call(entryGas, address(), 0, add(callData, 32), mload(callData), 0, 0)
                if iszero(ok) {
                    let retSize := returndatasize()
                    if gt(retSize, 256) { retSize := 256 }
                    reason := mload(0x40)
                    mstore(reason, retSize)
                    let dst := add(reason, 32)
                    returndatacopy(dst, 0, retSize)
                    mstore(0x40, add(dst, and(add(retSize, 31), not(31))))
                }
            }
            if (ok) {
                ++accepted;
            } else {
                emit Skipped(i, e.channel, e.receipt.job, reason);
            }
        }
    }
}
