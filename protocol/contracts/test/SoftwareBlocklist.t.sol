// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SoftwareBlocklist} from "../src/SoftwareBlocklist.sol";
import {Vm} from "./DeliveryChannel.t.sol";

contract SoftwareBlocklistTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant SAFE = address(0x5AFE);

    function test_onlyTheOwnerBlocks_andOnlyWhatItNames() external {
        SoftwareBlocklist list = new SoftwareBlocklist(SAFE);
        bytes32[] memory both = new bytes32[](2);
        (both[0], both[1]) = (keccak256("broken"), keccak256("good"));
        bytes32[] memory one = new bytes32[](1);
        one[0] = both[0];

        vm.expectRevert(SoftwareBlocklist.NotOwner.selector);
        list.blockSoftware(one);
        require(!list.areBlocked(both)[0], "blocked by a stranger");

        vm.prank(SAFE);
        list.blockSoftware(one);
        vm.prank(SAFE);
        list.blockSoftware(one); // Twice is harmless.
        bool[] memory state = list.areBlocked(both);
        require(state.length == 2 && state[0] && !state[1], "wrong state");
    }

    function test_constructorRefusesNoOwner() external {
        vm.expectRevert(SoftwareBlocklist.InvalidConfig.selector);
        new SoftwareBlocklist(address(0));
    }
}
