// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BilateralChannel, ChannelToken} from "../src/BilateralChannel.sol";
import {MockUSDC} from "baseline/test/MockUSDC.sol";

interface VmChannel {
    function addr(uint256) external returns (address);
    function sign(uint256, bytes32) external returns (uint8, bytes32, bytes32);
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function expectRevert(bytes calldata) external;
    function warp(uint256) external;
}

contract BilateralChannelTest {
    VmChannel private constant vm = VmChannel(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant BUYER_KEY = 0xB123;
    uint256 private constant METER_KEY = 0xABCD;
    address private constant PROVIDER = address(0x1337);
    address private constant ALTERNATE = address(0xBABE);
    address private buyer;
    MockUSDC private token;
    BilateralChannel private channel;
    uint64 private end;
    bytes32 private first;
    bytes32 private second;
    bytes32 private constant RELEASE = bytes32(uint256(266));

    function setUp() public {
        buyer = vm.addr(BUYER_KEY);
        token = new MockUSDC();
        channel = new BilateralChannel(ChannelToken(address(token)));
        token.mint(buyer, 12_000);
        end = uint64(block.timestamp + 100);
        vm.startPrank(buyer);
        token.approve(address(channel), 12_000);
        first = channel.open(bytes32("A"), terms(PROVIDER), 6_000);
        second = channel.open(bytes32("B"), terms(ALTERNATE), 6_000);
        vm.stopPrank();
    }

    function terms(address provider) private returns (BilateralChannel.Terms memory) {
        return BilateralChannel.Terms(provider, vm.addr(METER_KEY), bytes32(uint256(42)), end,
            [uint32(3), 1, 2, 4]);
    }

    function signature(uint256 key, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function submit(bytes32 id, bytes32 job, uint128 ceiling, uint64 validUntil, uint32 output,
        uint256 payerKey, uint256 witnessKey, bool alteredRelease, string memory failure) private {
        bytes memory pkg = new bytes(64);
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt(job, [uint32(100), 100, output, 50],
            keccak256(pkg), keccak256(abi.encodePacked(RELEASE)));
        bytes memory authorization = signature(payerKey, channel.voucherDigest(id, job, ceiling, validUntil));
        bytes memory proof = signature(witnessKey, channel.receiptDigest(id, receipt));
        if (bytes(failure).length != 0) vm.expectRevert(bytes(failure));
        channel.claim(id, ceiling, validUntil, authorization, receipt, proof, pkg,
            alteredRelease ? bytes32(0) : RELEASE);
    }

    function accept(bytes32 id, bytes32 job) private {
        submit(id, job, 1_200, end, 200, BUYER_KEY, METER_KEY, false, "");
    }

    function testAlternatingJobsPayActualAndReturnCapacity() public {
        for (uint256 i; i < 8; ++i) {
            accept(i % 2 == 0 ? first : second, bytes32(i + 1));
        }
        require(channel.state(first).spent == 4_000 && channel.state(second).spent == 4_000, "spend");
        vm.expectRevert(bytes("active or absent"));
        channel.close(first);
        vm.warp(end);
        channel.close(first);
        channel.close(second);
        require(channel.credit(buyer) == 4_000, "return");
        vm.prank(PROVIDER);
        channel.withdraw();
        vm.prank(ALTERNATE);
        channel.withdraw();
        vm.prank(buyer);
        channel.withdraw();
        require(token.balanceOf(address(channel)) == 0, "conservation");
        require(token.balanceOf(buyer) == 4_000 && token.balanceOf(PROVIDER) == 4_000
            && token.balanceOf(ALTERNATE) == 4_000, "distribution");
    }

    function testRejectSameChannelReplayAndHonorSeparateChannelAuthorization() public {
        bytes32 job = bytes32("one job");
        accept(first, job);
        submit(first, job, 1_200, end, 200, BUYER_KEY, METER_KEY, false, "job already paid or invalid");
        require(!channel.paidJob(second, job), "second channel unavailable");
        accept(second, job);
        require(channel.paidJob(first, job) && channel.paidJob(second, job), "wrong channel dedup");
        require(channel.state(first).spent == 1_000 && channel.state(second).spent == 1_000, "two funded payments");
    }

    function testRejectOverspendWrongWalletWrongMeterAndWrongRelease() public {
        bytes32 job = bytes32("one job");
        submit(first, job, 999, end, 200, BUYER_KEY, METER_KEY, false, "cap");
        submit(first, job, 1_200, end, 200, METER_KEY, METER_KEY, false, "authorization");
        submit(first, job, 1_200, end, 200, BUYER_KEY, BUYER_KEY, false, "receipt");
        submit(first, job, 1_200, end, 200, BUYER_KEY, METER_KEY, true, "delivery");
        require(!channel.paidJob(first, job), "marked after revert");
        accept(first, job);
    }

    function testFrozenAuthorizationCannotHopChannel() public {
        bytes32 job = bytes32("hop");
        bytes memory pkg = new bytes(64);
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt(job, [uint32(100), 100, 200, 50],
            keccak256(pkg), keccak256(abi.encodePacked(RELEASE)));
        bytes memory authorization = signature(BUYER_KEY, channel.voucherDigest(first, job, 1_200, end));
        bytes memory proof = signature(METER_KEY, channel.receiptDigest(second, receipt));
        vm.expectRevert(bytes("authorization"));
        channel.claim(second, 1_200, end, authorization, receipt, proof, pkg, RELEASE);
    }

    function testProviderCannotDrainUncommittedCapacity() public {
        for (uint256 i; i < 5; ++i) accept(first, bytes32(i + 1));
        submit(first, bytes32("sixth"), 1_200, end, 200, BUYER_KEY, METER_KEY, false, "cap");
        submit(first, bytes32("sixth"), 1_000, end, 200, BUYER_KEY, METER_KEY, false, "");
        require(channel.state(first).spent == 6_000, "drain bound");
    }

    function testFuzzCreditsActualOnly(uint32 output) public {
        uint32 count = output % 600;
        uint128 actual = 600 + 2 * uint128(count);
        uint128 maximum = actual + 100;
        bytes32 job = bytes32("fuzzed counts");
        submit(first, job, maximum, end, count, BUYER_KEY, METER_KEY, false, "");
        require(channel.state(first).spent == actual && channel.credit(PROVIDER) == actual, "signed ceiling overcharged");
    }

    function testProviderDisappearsAndAnyoneClosesAtDeadline() public {
        bytes32 job = bytes32("abandoned");
        vm.warp(end);
        submit(first, job, 1_200, end, 200, BUYER_KEY, METER_KEY, false, "claim window");
        channel.close(first);
        vm.expectRevert(bytes("active or absent"));
        channel.close(first);
        require(channel.credit(buyer) == 6_000 && channel.credit(PROVIDER) == 0, "refund");
        vm.prank(buyer);
        channel.withdraw();
        require(token.balanceOf(buyer) == 6_000, "withdraw");
    }
}
