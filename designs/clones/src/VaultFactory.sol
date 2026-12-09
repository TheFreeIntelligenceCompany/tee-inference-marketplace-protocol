// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Deploy immutable ERC-1167 instances of a reviewed settlement implementation.
/// Each caller chooses labels for its vaults. Each vault has its own token balance,
/// storage and signature domain. The delegated implementation controls admission.
contract VaultFactory {
    address public immutable implementation;
    event Created(address indexed owner, bytes32 indexed label, address vault);

    constructor(address implementation_) {
        require(implementation_.code.length != 0, "implementation must contain code");
        implementation = implementation_;
    }

    function creationCode() private view returns (bytes memory) {
        // ERC-1167 runtime prefixed by the ten-byte deployment program.
        return abi.encodePacked(hex"3d602d80600a3d3981f3", hex"363d3d373d3d3d363d73",
            implementation, hex"5af43d82803e903d91602b57fd5bf3");
    }

    function predict(address owner, bytes32 label) public view returns (address) {
        bytes32 salt = keccak256(abi.encode(owner, label));
        bytes32 h = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(creationCode())));
        return address(uint160(uint256(h)));
    }

    function create(bytes32 label) external returns (address vault) {
        require(predict(msg.sender, label).code.length == 0, "vault already exists");
        bytes32 salt = keccak256(abi.encode(msg.sender, label));
        bytes memory code = creationCode();
        assembly ("memory-safe") { vault := create2(0, add(code, 32), mload(code), salt) }
        require(vault != address(0), "vault already exists or create failed");
        emit Created(msg.sender, label, vault);
    }
}
