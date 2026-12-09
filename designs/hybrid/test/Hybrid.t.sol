// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "../src/DeliveryChannel.sol";

contract HybridTest {
    function testRejectsInvalidLengths() public {
        DeliveryChannel c = new DeliveryChannel(ChannelToken(address(9)));
        for (uint256 i; i <= 9; i += 9) {
            DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](i);
            (bool ok,) = address(c).call(abi.encodeCall(c.settleMany,(entries)));
            require(!ok);
        }
    }

    function testRejectsUnknownChannelsWithoutCredit() public {
        DeliveryChannel c = new DeliveryChannel(ChannelToken(address(9)));
        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](2);
        require(c.settleMany(entries) == 0 && c.credit(address(this)) == 0);
    }
}

contract PricingProbe is DeliveryChannel {
    uint32[4] private prices = [uint32(300000),30000,1200000,1200000];
    constructor() DeliveryChannel(ChannelToken(address(9))) {}
    function quote(uint32[4] calldata counts) external view returns (uint128) {
        return billed(counts,prices);
    }
}
contract HybridPricingTest {
    function testMixedFractionalPricesFloorOnce() public {
        PricingProbe p = new PricingProbe();
        require(p.quote([uint32(1),0,0,0]) == 0);
        require(p.quote([uint32(1),0,0,1]) == 1);
        require(p.quote([uint32(5),10,0,1]) == 3);
    }
    function testFuzzIntegerReference(uint32 input, uint32 cached, uint32 visible, uint32 reasoning) public {
        PricingProbe p = new PricingProbe();
        uint256 expected = (uint256(input)*300000 + uint256(cached)*30000
            + uint256(visible)*1200000 + uint256(reasoning)*1200000)/1000000;
        require(p.quote([input,cached,visible,reasoning]) == expected);
    }
}
