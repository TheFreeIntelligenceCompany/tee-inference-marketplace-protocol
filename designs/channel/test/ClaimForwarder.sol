// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract ClaimForwarder {
    function forward(address channel, bytes calldata payload) external {
        (bool accepted,) = channel.call(payload);
        require(accepted, "forwarded claim failed");
    }
}
