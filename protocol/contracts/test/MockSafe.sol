// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Local test fixture only: the two Safe calls that scripts/deploy_market.sh makes. Safe's shared master
///         copy is this with a threshold and no owners.
contract MockSafe {
    address[] private owners;
    uint256 public getThreshold;

    constructor(address[] memory owners_, uint256 threshold_) {
        owners = owners_;
        getThreshold = threshold_;
    }

    function getOwners() external view returns (address[] memory) {
        return owners;
    }
}
