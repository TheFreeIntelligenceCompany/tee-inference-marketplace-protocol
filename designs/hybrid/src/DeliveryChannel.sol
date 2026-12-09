// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "channel/BilateralChannel.sol";

/// Reusable channels with a shared delivery event for direct and relayed claims.
contract DeliveryChannel is BilateralChannel {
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
    event Skipped(uint256 indexed index, bytes32 indexed channel, bytes32 indexed job);

    constructor(ChannelToken asset) BilateralChannel(asset) {}

    // Quote micro-USDC per million tokens. Floor once at the terminal receipt.
    function billed(uint32[4] calldata counts, uint32[4] storage rates)
        internal view override returns (uint128) {
        return super.billed(counts, rates) / 1_000_000;
    }

    function afterDelivery(bytes32 channel, bytes32 job, bytes calldata encrypted, bytes32 release)
        internal override {
        emit RecoveryData(channel, job, encrypted, release);
    }

    /// Optional relay optimization. Direct claims remain available for each job.
    /// A rejected row cannot undo another accepted row. Submitted data becomes public.
    function settleMany(Entry[] calldata entries) external returns (uint256 accepted) {
        require(entries.length > 0 && entries.length <= 8, "batch size");
        for (uint256 i; i < entries.length; ++i) {
            Entry calldata e = entries[i];
            try this.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt,
                           e.witness, e.encrypted, e.release) {
                accepted++;
            } catch {
                emit Skipped(i, e.channel, e.receipt.job);
            }
        }
    }
}
