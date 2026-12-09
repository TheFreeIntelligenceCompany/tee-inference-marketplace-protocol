// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ChallengeEscrow as Escrow, IExactToken} from "../src/ChallengeEscrow.sol";
import {MockUSDC} from "baseline/test/MockUSDC.sol";

interface Vm {
    function addr(uint256) external returns (address);
    function sign(uint256,bytes32) external returns (uint8,bytes32,bytes32);
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert() external;
}

contract ChallengeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Escrow e;
    MockUSDC t;
    address buyer;
    address provider = address(501);
    address keeper = address(502);
    bytes32 lane;
    bytes32 slot;
    uint64 deadline;
    bytes constant PACKAGE = hex"123412";
    function setUp() public {
        buyer = vm.addr(11);
        t = new MockUSDC();
        e = new Escrow(IExactToken(address(t)));
        t.mint(buyer,3000);
        t.mint(keeper,250);
        vm.prank(buyer); t.approve(address(e),3000);
        vm.prank(keeper); t.approve(address(e),250);
        deadline = uint64(block.timestamp+7 days);
        Escrow.Terms memory terms = Escrow.Terms(provider,vm.addr(12),bytes32(uint256(42)),
            [uint32(3),1,2,4],deadline,2,1500);
        vm.prank(buyer); lane = e.open(bytes32(uint256(14)),terms);
        slot = e.slotId(lane,0);
    }
    function sign(uint256 key,bytes32 d) internal returns(bytes memory) {
        (uint8 v,bytes32 r,bytes32 s) = vm.sign(key,d);
        return abi.encodePacked(r,s,v);
    }
    function proposal(uint128 ceiling) internal returns(Escrow.Proposal[] memory a) {
        a = new Escrow.Proposal[](1);
        a[0] = Escrow.Proposal(0,bytes32(uint256(123)),ceiling,[uint32(100),100,200,50],
            keccak256(PACKAGE),bytes32(uint256(55)),"","");
        (bytes32 v,bytes32 r) = e.digests(slot,a[0]);
        a[0].voucher = sign(11,v);
        a[0].receipt = sign(12,r);
    }
    function one(uint16 index) internal pure returns(uint16[] memory a) {
        a = new uint16[](1);
        a[0] = index;
    }
    function testUnauthorizedInputsAndReplay() public {
        Escrow.Proposal[] memory a = proposal(1200);
        a[0].release = bytes32(uint256(88));
        vm.expectRevert(); e.propose(lane,a);
        a=proposal(1200); a[0].index=1;
        vm.expectRevert(); e.propose(lane,a);
        a=proposal(900); vm.expectRevert(); e.propose(lane,a);
        a=proposal(1600); vm.expectRevert(); e.propose(lane,a);
        a=proposal(1200); e.propose(lane,a);
        vm.expectRevert(); e.propose(lane,a);
    }
    function testChallengePublicationAndExpiryBoundaries() public {
        e.propose(lane,proposal(1200));
        vm.expectRevert(); e.finalize(lane,one(0));
        vm.prank(keeper); e.challenge(slot);
        vm.expectRevert(); e.challenge(slot);
        vm.expectRevert(); e.publish(lane,0,hex"ff");
        vm.prank(provider); e.publish(lane,0,PACKAGE);
        require(e.credit(provider)==1250 && e.credit(buyer)==500);
        vm.expectRevert(); e.publish(lane,0,PACKAGE);
        vm.expectRevert(); e.finalize(lane,one(0));
    }
    function testUnansweredChallengeReturnsPrincipalAndBond() public {
        e.propose(lane,proposal(1200));
        vm.prank(keeper); e.challenge(slot);
        vm.warp(block.timestamp+e.ANSWER());
        vm.expectRevert(); e.publish(lane,0,PACKAGE);
        e.finalize(lane,one(0));
        require(e.credit(provider)==0 && e.credit(buyer)==1500 && e.credit(keeper)==250);
    }
    function testAbsenceOfWatcherAllowsPaymentAfterWindow() public {
        e.propose(lane,proposal(1200));
        vm.warp(block.timestamp+e.WATCH());
        vm.expectRevert(); e.challenge(slot);
        e.finalize(lane,one(0));
        require(e.credit(provider)==1000 && e.credit(buyer)==500);
    }
    function testStalledProviderAndBounds() public {
        vm.expectRevert(); e.finalize(lane,one(0));
        vm.warp(deadline);
        Escrow.Proposal[] memory a = proposal(1200);
        vm.expectRevert(); e.propose(lane,a);
        vm.expectRevert(); e.finalize(lane,one(2));
        e.finalize(lane,one(1));
        require(e.credit(buyer)==1500);
    }

    function testUnfundedWatcherCannotFreezeAndBatchFinalizationIsAtomic() public {
        e.propose(lane,proposal(1200));
        vm.expectRevert(); vm.prank(address(77)); e.challenge(slot);
        (Escrow.Stage st,,,,) = e.jobs(slot);
        require(st == Escrow.Stage.Proposed);
        vm.warp(block.timestamp+e.WATCH());
        uint16[] memory twice = new uint16[](2);
        vm.expectRevert(); e.finalize(lane,twice);
        require(e.credit(provider)==0 && e.credit(buyer)==0);
        e.finalize(lane,one(0));
        vm.prank(provider); e.withdraw();
        require(t.balanceOf(provider)==1000);
        vm.expectRevert(); vm.prank(provider); e.withdraw();
    }

    function testFuzzReturnedPlusPaidEqualsReserve(uint32 generated) public {
        Escrow.Proposal[] memory a = proposal(1200);
        a[0].counters = [uint32(0),0,generated % 601,0];
        (,bytes32 rd) = e.digests(slot,a[0]);
        a[0].receipt = sign(12,rd);
        e.propose(lane,a);
        vm.warp(block.timestamp+e.WATCH());
        e.finalize(lane,one(0));
        uint256 n = uint256(generated % 601)*2;
        require(e.credit(provider)==n && e.credit(buyer)==1500-n);
    }
}
