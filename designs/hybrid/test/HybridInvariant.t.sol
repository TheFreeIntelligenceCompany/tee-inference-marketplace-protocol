// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {DeliveryChannel} from "../src/DeliveryChannel.sol";
import {ChannelToken, BilateralChannel} from "channel/BilateralChannel.sol";
import {MockUSDC} from "baseline/test/MockUSDC.sol";

interface VmHybrid {
    function addr(uint256 key) external returns (address);
    function sign(uint256 key, bytes32 digest) external returns (uint8,bytes32,bytes32);
    function startPrank(address caller) external;
    function stopPrank() external;
    function prank(address caller) external;
    function warp(uint256 t) external;
}

contract HybridHandler {
    VmHybrid private constant vm = VmHybrid(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant BUYER = 0x341;
    uint256 private constant METER = 0x518;
    MockUSDC private token;
    DeliveryChannel private escrow;
    address private buyer;
    address[2] private providers = [address(8181),address(9122)];
    bytes32[2] private lanes;
    uint128[2] private earned;
    bool[2] private finished;
    mapping(uint256 => mapping(bytes32 => bool)) private consumed;
    uint64 private deadline;

    constructor() {
        token = new MockUSDC();
        escrow = new DeliveryChannel(ChannelToken(address(token)));
        buyer = vm.addr(BUYER);
        token.mint(buyer,200);
        deadline = uint64(block.timestamp + 50);
        vm.startPrank(buyer);
        token.approve(address(escrow),200);
        for (uint256 i; i<2; ++i) {
            BilateralChannel.Terms memory t = BilateralChannel.Terms(providers[i],vm.addr(METER+i),
                bytes32(uint256(7)),deadline,[uint32(0),0,1_200_000,0]);
            lanes[i] = escrow.open(bytes32(i),t,100);
        }
        vm.stopPrank();
    }

    function sig(uint256 key,bytes32 h) private returns(bytes memory) {
        (uint8 v,bytes32 r,bytes32 s) = vm.sign(key,h);
        return abi.encodePacked(r,s,v);
    }

    function deliver(uint8 lane, uint8 jobNumber, uint8 count, uint8 cap, bool corruptRelease) external {
        uint256 i = lane % 2;
        bytes32 job = bytes32(uint256(jobNumber % 8 + 1));
        uint32 visible = uint32(count % 20);
        uint128 ceiling = cap % 26;
        bytes memory encrypted = new bytes(80);
        bytes32 release = keccak256(abi.encode(i,job,visible));
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt(job,[uint32(0),0,visible,0],
            keccak256(encrypted),keccak256(abi.encode(release)));
        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](2);
        entries[0] = DeliveryChannel.Entry(lanes[i],ceiling,deadline,
            sig(BUYER,escrow.voucherDigest(lanes[i],job,ceiling,deadline)),receipt,
            sig(METER+i,escrow.receiptDigest(lanes[i],receipt)),encrypted,corruptRelease ? bytes32(0) : release);
        entries[1] = entries[0]; // The second copy must always be skipped.
        uint128 expected = uint128(visible)*12/10;
        bool payableNow = !finished[i] && block.timestamp < deadline && !corruptRelease && !consumed[i][job]
            && expected>0 && expected<=ceiling && ceiling<=100-earned[i];
        require(escrow.settleMany(entries) == (payableNow ? 1 : 0));
        if (payableNow) {
            earned[i] += expected;
            consumed[i][job] = true;
        }
        require(escrow.paidJob(lanes[i],job)==consumed[i][job]);
    }

    function advance(uint8 seconds_) external { vm.warp(block.timestamp + seconds_%10); }
    function closeLane(uint8 lane) external {
        uint256 i = lane%2;
        if (!finished[i] && block.timestamp >= deadline) {
            escrow.close(lanes[i]);
            finished[i] = true;
        }
    }
    function withdraw(uint8 index) external {
        address party = index%3 == 2 ? buyer : providers[index%3];
        if (escrow.credit(party)>0) {
            vm.prank(party);
            escrow.withdraw();
        }
    }
    function verify() external view {
        uint256 remainingLocked;
        uint256 refunds;
        uint256 credits = escrow.credit(buyer);
        for (uint256 i; i<2; ++i) {
            BilateralChannel.Channel memory c = escrow.state(lanes[i]);
            require(c.spent==earned[i] && c.closed==finished[i]);
            require(token.balanceOf(providers[i])+escrow.credit(providers[i])==earned[i]);
            credits += escrow.credit(providers[i]);
            if (finished[i]) refunds += 100-earned[i];
            else remainingLocked += 100-earned[i];
        }
        require(token.balanceOf(buyer)+escrow.credit(buyer)==refunds);
        require(token.balanceOf(address(escrow))==remainingLocked+credits);
    }
}

contract HybridInvariant {
    HybridHandler private handler;
    function setUp() public { handler = new HybridHandler(); }
    function targetContracts() public view returns(address[] memory targets) {
        targets=new address[](1);
        targets[0]=address(handler);
    }
    function invariant_onlyEligibleJobsEarnOnceAndCustodyBalances() public view { handler.verify(); }
}
