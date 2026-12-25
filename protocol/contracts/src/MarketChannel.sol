// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ChannelToken} from "./BilateralChannel.sol";
import {DeliveryChannel} from "./DeliveryChannel.sol";

/// @title MarketChannel
/// @notice DeliveryChannel with a share of every answer for the creator of the market. The buyer pays
///         exactly what it signed; the share comes out of the provider's part. Both the share and its
///         recipient are fixed for ever, so nobody can raise the fee on open channels.
contract MarketChannel is DeliveryChannel {
    uint256 public constant MAX_FEE_BPS = 500;

    uint256 public immutable feeBps;
    address public immutable feeRecipient;

    error InvalidFee();

    event Fee(bytes32 indexed channel, bytes32 indexed job, uint128 amount);

    constructor(ChannelToken asset, uint256 feeBps_, address feeRecipient_) DeliveryChannel(asset) {
        if (
            feeBps_ > MAX_FEE_BPS || feeRecipient_ == address(0) || feeRecipient_ == address(this)
                || feeRecipient_ == address(asset)
        ) revert InvalidFee();
        feeBps = feeBps_;
        feeRecipient = feeRecipient_;
    }

    /// @dev Rounds down, in favour of the provider. The recipient only gets credit, so a blocked or
    ///      broken recipient cannot stop a settlement.
    function creditProvider(bytes32 channel, bytes32 job, address provider, uint128 amount) internal override {
        uint128 fee = uint128(uint256(amount) * feeBps / 10_000);
        super.creditProvider(channel, job, provider, amount - fee);
        if (fee != 0) {
            credit[feeRecipient] += fee;
            emit Fee(channel, job, fee);
        }
    }
}
