// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {BatchEscrow as Batch} from "../src/BatchEscrow.sol";
import {MockUSDC} from "base/test/MockUSDC.sol";
import {IToken} from "base/src/DeliveryEscrow.sol";

interface Vm {
    function addr(uint256 key) external pure returns (address);
    function sign(uint256 key, bytes32 digest) external pure returns (uint8,bytes32,bytes32);
    function expectRevert() external;
    function warp(uint256) external;
    function prank(address) external;
    function chainId(uint256) external;
}
contract RedemptionTests {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Batch b;
    MockUSDC token;
    Batch.Config c;
    bytes32 id;
    bytes32[4][2] jobs;

    function setUp() public {
        token = new MockUSDC();
        b = new Batch(IToken(address(token)));
        c.buyer = address(this);
        c.reader = bytes32(uint256(1));
        c.deadline = uint64(block.timestamp + 100);
        c.reserve = 1500;
        c.ceiling = 1200;
        c.rates = [uint32(3),1,2,4];
        for (uint8 lane; lane < 2; lane++) {
            bytes32[4] memory h;
            for (uint8 p; p < 4; p++) {
                jobs[lane][p] = keccak256(abi.encode(lane,p));
                h[p] = b.leaf(p,jobs[lane][p]);
            }
            c.lanes[lane] = Batch.Lane(address(uint160(40+lane)),vm.addr(18+lane), b.root(h));
        }
        token.mint(address(this), 12_000);
        token.approve(address(b), 12_000);
        id = b.open(c,jobs);
    }
    function sig(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key,hash);
        return abi.encodePacked(r,s,v);
    }
    function items(uint8 lane) internal view returns (Batch.Result[4] memory list) {
        for (uint8 p; p < 4; p++) {
            list[p] = Batch.Result(jobs[lane][p], [uint32(100),100,200,50], bytes("fixture"), bytes32(uint256(2)));
        }
    }
    function proof(uint8 lane,uint8 p) internal view returns (bytes32[2] memory) {
        uint8 peer = p < 2 ? 2 : 0;
        return [b.leaf(p^1,jobs[lane][p^1]), b.pair(b.leaf(peer,jobs[lane][peer]),b.leaf(peer+1,jobs[lane][peer+1]))];
    }
    function group(uint8 lane,Batch.Result[4] memory list) internal {
        bytes memory s = sig(18+lane,b.fourDigest(id,lane,list));
        b.settleFour(c,lane,list,s);
    }
    function testIndependentFallbackAndBatchOverlap() public {
        Batch.Result[4] memory list = items(1);
        bytes memory s = sig(19,b.oneDigest(id,1,3,list[3]));
        bytes32[2] memory path = proof(1,3);
        b.settleOne(c,1,3,list[3],path,s);
        require(b.credit(address(41)) == 1000 && b.credit(address(this)) == 500);
        vm.expectRevert();
        b.settleOne(c,1,3,list[3],path,s);
        group(1,list);
        group(0,items(0));
        require(b.credit(address(41)) == 4000 && b.credit(address(40)) == 4000);
        require(b.credit(address(this)) == 4000);
        b.withdraw();
        vm.prank(address(40)); b.withdraw();
        vm.prank(address(41)); b.withdraw();
        require(token.balanceOf(address(b)) == 0);
    }
    function testDifferentJobAndProofFailEvenWithTrustedSignature() public {
        Batch.Result[4] memory list = items(0);
        bytes32[2] memory path = proof(0,2);
        list[2].job = bytes32(uint256(88));
        bytes memory s = sig(18,b.oneDigest(id,0,2,list[2]));
        vm.expectRevert();
        b.settleOne(c,0,2,list[2],path,s);
        list = items(0);
        s = sig(18,b.oneDigest(id,0,2,list[2]));
        path[1] = bytes32(0);
        vm.expectRevert();
        b.settleOne(c,0,2,list[2],path,s);
    }
    function testPerLeafCapBeforeGroupCredit() public {
        Batch.Result[4] memory list = items(0);
        list[3].counters[2] = 1000;
        bytes memory s = sig(18,b.fourDigest(id,0,list));
        vm.expectRevert();
        b.settleFour(c,0,list,s);
        (,uint8 used) = b.state(id);
        require(used == 0 && b.credit(address(40)) == 0);
    }
    function testNoUnsignedAlterationOfReleaseOrCiphertext() public {
        Batch.Result[4] memory list = items(0);
        bytes memory s = sig(18,b.fourDigest(id,0,list));
        list[0].release = 0;
        vm.expectRevert();
        b.settleFour(c,0,list,s);
        list = items(0);
        list[3].ciphertext = bytes("changed");
        vm.expectRevert();
        b.settleFour(c,0,list,s);
    }
    function testWrongMeterOrDomainOrAmendedFundingConfig() public {
        Batch.Result[4] memory list = items(0);
        bytes memory s = sig(19,b.fourDigest(id,0,list));
        vm.expectRevert();
        b.settleFour(c,0,list,s);
        s = sig(18,b.fourDigest(id,0,list));
        c.ceiling = 1300;
        vm.expectRevert();
        b.settleFour(c,0,list,s);
        c.ceiling = 1200;
        vm.chainId(block.chainid + 1);
        vm.expectRevert();
        b.settleFour(c,0,list,s);
    }
    function testProviderLossAndPermissionlessExpiry() public {
        group(1,items(1));
        vm.expectRevert();
        b.expire(c);
        vm.warp(c.deadline);
        vm.prank(address(912)); b.expire(c);
        require(b.credit(address(this)) == 8000 && b.credit(address(41)) == 4000);
        Batch.Result[4] memory list = items(0);
        bytes memory s = sig(18,b.fourDigest(id,0,list));
        vm.expectRevert();
        b.settleFour(c,0,list,s);
        vm.expectRevert();
        b.expire(c);
    }
    function testRootFundingAndReopenRejected() public {
        vm.expectRevert();
        b.open(c,jobs);
        c.salt = bytes32(uint256(123));
        jobs[0][2] = bytes32(uint256(88));
        vm.expectRevert();
        b.open(c,jobs);
    }
    function testSameRequestInTwoFundedLanesRejected() public {
        jobs[1][0] = jobs[0][0];
        bytes32[4] memory h;
        for (uint8 p; p < 4; ++p) h[p] = b.leaf(p,jobs[1][p]);
        c.lanes[1].root = b.root(h);
        token.mint(address(this), 12_000);
        token.approve(address(b), 12_000);
        vm.expectRevert();
        b.open(c,jobs);
    }
    function testFuzzFallbackAnyTicket(uint8 raw) public {
        uint8 p = raw % 4;
        uint8 lane = (raw / 4) % 2;
        Batch.Result[4] memory list = items(lane);
        bytes32[2] memory path = proof(lane,p);
        bytes memory s = sig(18+lane,b.oneDigest(id,lane,p,list[p]));
        b.settleOne(c,lane,p,list[p],path,s);
        (,uint8 used) = b.state(id);
        require(used == uint8(1) << (lane*4+p));
    }
}
