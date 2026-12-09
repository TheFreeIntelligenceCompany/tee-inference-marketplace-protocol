// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Test-only nested call. The outer settlement transaction has four bytes of input.
contract ForwardClaim {
    address immutable target;
    bytes private data;
    constructor(address target_, bytes memory data_) { target = target_; data = data_; }
    function relay() external {
        (bool accepted,) = target.call(data);
        require(accepted);
    }
}
