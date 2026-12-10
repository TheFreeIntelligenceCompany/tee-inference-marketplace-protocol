// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BilateralChannel, ChannelToken} from "./BilateralChannel.sol";

/// @title DeliveryChannel
/// @notice Reusable bilateral channels with on-chain recovery logs and isolated batch settlement.
contract DeliveryChannel is BilateralChannel {
    uint256 public constant MAX_BATCH = 16;
    uint128 public constant RATE_DENOMINATOR = 1_000_000;

    error InvalidBatchSize();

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

    /// @notice Optional relay batching. Direct `claim` calls remain available for each job.
    ///         A rejected entry cannot roll back another accepted entry.
    function settleMany(Entry[] calldata entries) external returns (uint256 accepted) {
        uint256 len = entries.length;
        if (len == 0 || len > MAX_BATCH) revert InvalidBatchSize();

        for (uint256 i; i < len; ++i) {
            Entry calldata e = entries[i];
            try this.claim(
                e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release
            ) {
                ++accepted;
            } catch (bytes memory reason) {
                emit Skipped(i, e.channel, e.receipt.job, reason);
            }
        }
    }
}
