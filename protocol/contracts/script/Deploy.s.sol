// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ChannelToken} from "../src/BilateralChannel.sol";
import {DeliveryChannel} from "../src/DeliveryChannel.sol";
import {MockUSDC} from "../test/MockUSDC.sol";

interface VmScript {
    function envOr(string calldata name, address defaultValue) external view returns (address);
    function envOr(string calldata name, uint256 defaultValue) external view returns (uint256);
    function startBroadcast() external;
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @notice Deploys DeliveryChannel using TOKEN_ADDRESS from the environment,
///         or deploys a fresh MockUSDC when running on a local chain (31337 / 1337).
contract Deploy {
    VmScript private constant vm = VmScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    error TokenAddressRequired(uint256 chainId);

    function run() external returns (DeliveryChannel channel, address tokenAddr) {
        tokenAddr = vm.envOr("TOKEN_ADDRESS", address(0));
        uint256 deployerKey = vm.envOr("PRIVATE_KEY", uint256(0));

        if (tokenAddr == address(0) && block.chainid != 31337 && block.chainid != 1337) {
            revert TokenAddressRequired(block.chainid);
        }

        if (deployerKey != 0) {
            vm.startBroadcast(deployerKey);
        } else {
            vm.startBroadcast();
        }

        if (tokenAddr == address(0)) {
            tokenAddr = address(new MockUSDC());
        }
        channel = new DeliveryChannel(ChannelToken(tokenAddr));

        vm.stopBroadcast();
    }
}
