// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ChannelToken} from "../src/BilateralChannel.sol";
import {MarketChannel} from "../src/MarketChannel.sol";
import {ProviderMarket} from "../src/ProviderMarket.sol";
import {SoftwareBlocklist} from "../src/SoftwareBlocklist.sol";

interface VmMarketScript {
    function envAddress(string calldata name) external view returns (address);
    function envUint(string calldata name) external view returns (uint256);
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @notice Deploys ProviderMarket, MarketChannel and SoftwareBlocklist. Every value comes from the environment and has no
///         default, because none of them can be changed later. Use scripts/deploy_market.sh.
contract DeployMarket {
    VmMarketScript private constant vm = VmMarketScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    error WrongChain(uint256 actual, uint256 expected);
    error MinBondTooLarge();

    function run() external returns (ProviderMarket market, MarketChannel channel, SoftwareBlocklist blocklist) {
        uint256 expected = vm.envUint("EXPECTED_CHAIN_ID");
        if (block.chainid != expected) revert WrongChain(block.chainid, expected);
        ChannelToken token = ChannelToken(vm.envAddress("TOKEN_ADDRESS"));
        address recipient = vm.envAddress("FEE_RECIPIENT");
        address blocklistOwner = vm.envAddress("BLOCKLIST_OWNER");
        uint256 minBond = vm.envUint("MIN_BOND_MICRO_USDC");
        if (minBond > type(uint128).max) revert MinBondTooLarge();
        uint256 listingFeeBps = vm.envUint("LISTING_FEE_BPS");
        uint256 answerFeeBps = vm.envUint("ANSWER_FEE_BPS");

        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        market = new ProviderMarket(token, uint128(minBond), listingFeeBps, recipient);
        channel = new MarketChannel(token, answerFeeBps, recipient);
        blocklist = new SoftwareBlocklist(blocklistOwner);
        vm.stopBroadcast();
    }
}
