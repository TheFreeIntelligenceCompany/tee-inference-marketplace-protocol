// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title SoftwareBlocklist
/// @notice Names software that buyers' clients must stop using. The owner can only add to it. It cannot approve
///         software, remove a name or touch money, and no other contract reads it. See spec/MARKET.md.
contract SoftwareBlocklist {
    error InvalidConfig();
    error NotOwner();

    /// @notice A Safe multi-signature wallet. It changes its own signers, so there is no transfer here.
    address public immutable owner;
    mapping(bytes32 => bool) public isBlocked;

    event Blocked(bytes32 indexed id);

    constructor(address owner_) {
        if (owner_ == address(0)) revert InvalidConfig();
        owner = owner_;
    }

    /// @notice Block software for ever.
    /// @param ids As printed by `timp market software`.
    function blockSoftware(bytes32[] calldata ids) external {
        if (msg.sender != owner) revert NotOwner();
        for (uint256 i; i < ids.length; ++i) {
            isBlocked[ids[i]] = true;
            emit Blocked(ids[i]);
        }
    }

    function areBlocked(bytes32[] calldata ids) external view returns (bool[] memory out) {
        out = new bool[](ids.length);
        for (uint256 i; i < ids.length; ++i) {
            out[i] = isBlocked[ids[i]];
        }
    }
}
