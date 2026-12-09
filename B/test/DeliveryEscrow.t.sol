// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {DeliveryEscrow, IToken} from "../src/DeliveryEscrow.sol";
import {MockUSDC} from "./MockUSDC.sol";

interface Vm {
    function addr(uint256 key) external pure returns (address);
    function sign(uint256 key, bytes32 digest) external pure returns (uint8, bytes32, bytes32);
    function prank(address user) external;
    function expectRevert() external;
    function warp(uint256 t) external;
    function chainId(uint256 chain) external;
}

abstract contract Fixtures {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant BUYER_KEY = 281;
    uint256 internal constant METER_KEY = 918;
    bytes32 internal constant JOB = keccak256("fixture job");
    bytes32 internal constant RELEASE = keccak256("fixture key");
    bytes internal constant PACKAGE = hex"beef"; // structural fixture; Anvil test supplies actual encrypted output
    address internal buyer;
    address internal provider;
    MockUSDC internal token;
    DeliveryEscrow internal escrow;

    function init() internal {
        buyer = vm.addr(BUYER_KEY);
        provider = address(451);
        token = new MockUSDC();
        escrow = new DeliveryEscrow(IToken(address(token)));
        token.mint(buyer, 1_000_000);
        vm.prank(buyer);
        token.approve(address(escrow), 1_000_000);
    }
    function terms(address payee) internal view returns (DeliveryEscrow.Terms memory) {
        return DeliveryEscrow.Terms(payee, vm.addr(METER_KEY), bytes32(uint256(17)),
            uint64(block.timestamp + 100), [uint32(3), 1, 2, 4]);
    }
    function fund(uint256 salt, address payee, uint128 deposit) internal returns (bytes32) {
        DeliveryEscrow.Terms memory t = terms(payee);
        vm.prank(buyer);
        return escrow.open(bytes32(salt), t, deposit);
    }
    function receipt(uint32 visible, bool terminal) internal pure returns (DeliveryEscrow.Receipt memory) {
        return DeliveryEscrow.Receipt(JOB, [uint32(0), 0, visible, 0], keccak256(PACKAGE),
            keccak256(abi.encodePacked(RELEASE)), terminal);
    }
    function sig(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }
    function signatures(bytes32 id, uint128 ceiling, DeliveryEscrow.Receipt memory r)
        internal view returns (bytes memory voucher, bytes memory witness) {
        voucher = sig(BUYER_KEY, escrow.voucherDigest(id, r.job, ceiling));
        witness = sig(METER_KEY, escrow.receiptDigest(id, r));
    }
    function claimValid(bytes32 id, uint128 ceiling, DeliveryEscrow.Receipt memory r) internal {
        (bytes memory v, bytes memory w) = signatures(id, ceiling, r);
        escrow.claim(id, ceiling, v, r, w, PACKAGE, RELEASE);
    }
}

contract DeliveryEscrowTests is Fixtures {
    bytes32 internal id;
    function setUp() public { init(); id = fund(1, provider, 100); }

    function testCumulativeDeltaActualRefundAndWithdraw() public {
        claimValid(id, 60, receipt(8, false));
        claimValid(id, 60, receipt(20, true));
        require(escrow.credit(provider) == 40 && escrow.credit(buyer) == 60);
        vm.prank(provider);
        escrow.withdraw();
        require(token.balanceOf(provider) == 40);
        vm.prank(buyer);
        escrow.withdraw();
        require(token.balanceOf(buyer) == 999_960 && token.balanceOf(address(escrow)) == 0);
    }

    function testNoKeyOrAlteredCiphertextCannotCredit() public {
        DeliveryEscrow.Receipt memory r = receipt(8, false);
        (bytes memory v, bytes memory w) = signatures(id, 100, r);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, bytes32(uint256(123)));
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, hex"abcd", RELEASE);
        require(escrow.credit(provider) == 0);
    }

    function testInvalidSignaturesAndMeterMutations() public {
        DeliveryEscrow.Receipt memory r = receipt(8, false);
        (bytes memory v, bytes memory w) = signatures(id, 100, r);
        vm.expectRevert();
        escrow.claim(id, 100, w, r, w, PACKAGE, RELEASE);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, v, PACKAGE, RELEASE);
        r.counters[2] = 10;
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
    }

    function testAuthCapBackingAndEarlyWithdrawal() public {
        DeliveryEscrow.Receipt memory r = receipt(8, false);
        (bytes memory v, bytes memory w) = signatures(id, 15, r);
        vm.expectRevert();
        escrow.claim(id, 15, v, r, w, PACKAGE, RELEASE);
        (v,w) = signatures(id, 101, r);
        vm.expectRevert();
        escrow.claim(id, 101, v, r, w, PACKAGE, RELEASE);
        vm.expectRevert();
        escrow.expire(id);
        DeliveryEscrow.Terms memory t = terms(address(44));
        vm.expectRevert();
        vm.prank(buyer);
        escrow.open(bytes32(uint256(2)), t, 1_000_000);
    }

    function testExpiryRefundsOnlyUnspentAndPreventsLateClaim() public {
        DeliveryEscrow.Receipt memory r = receipt(8, false);
        (bytes memory v, bytes memory w) = signatures(id, 100, r);
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
        vm.warp(escrow.state(id).terms.deadline);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
        escrow.expire(id);
        require(escrow.credit(buyer) == 84 && escrow.credit(provider) == 16);
        vm.expectRevert();
        escrow.expire(id);
    }

    function testNoCrossDomainOrProviderReplay() public {
        // Even an orphaned config reopened with the original salt cannot reuse the old authority.
        bytes32 other = fund(1, address(943), 100);
        require(id != other);
        DeliveryEscrow.Terms memory changed = terms(provider);
        changed.reader = bytes32(uint256(18));
        require(id != escrow.slotFor(buyer, bytes32(uint256(1)), changed, 100));
        DeliveryEscrow.Receipt memory r = receipt(8, false);
        (bytes memory v, bytes memory w) = signatures(id, 100, r);
        vm.expectRevert();
        escrow.claim(other, 100, v, r, w, PACKAGE, RELEASE);
        vm.chainId(block.chainid + 1);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
    }

    function testStaleAndCrossJobCheckpoints() public {
        claimValid(id, 100, receipt(20, false));
        DeliveryEscrow.Receipt memory r = receipt(18, true);
        r.counters[0] = 12; // cost increased while an individual meter regressed
        (bytes memory v, bytes memory w) = signatures(id, 100, r);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
        r = receipt(21, true);
        r.job = keccak256("second job");
        (v,w) = signatures(id, 100, r);
        vm.expectRevert();
        escrow.claim(id, 100, v, r, w, PACKAGE, RELEASE);
    }
}

contract Handler is Fixtures {
    bytes32[] private ids;
    address private constant OTHER = address(878);
    mapping(bytes32 => uint128) private maxSigned;
    constructor() { init(); ids.push(fund(1, provider, 1000)); }

    function openSlot(uint32 selector) external {
        if (ids.length >= 12) return;
        ids.push(fund(ids.length + 1, selector % 2 == 0 ? provider : OTHER, 1000));
    }
    function checkpoint(uint256 pick, uint32 increment, bool terminal) external {
        bytes32 id = ids[pick % ids.length];
        DeliveryEscrow.Slot memory s = escrow.state(id);
        if (s.closed || block.timestamp >= s.terms.deadline) return;
        uint32 previous = s.counters[2];
        uint32 remaining = 500 - previous;
        if (remaining == 0 && !terminal) return;
        uint32 visible = remaining == 0 ? previous : previous + 1 + (increment % remaining);
        uint128 maximum = uint128(visible) * 2;
        maxSigned[id] = maximum;
        claimValid(id, maximum, receipt(visible, terminal));
    }
    function advance(uint8 step) external { vm.warp(block.timestamp + step % 21); }
    function expireSlot(uint256 pick) external {
        bytes32 id = ids[pick % ids.length];
        DeliveryEscrow.Slot memory s = escrow.state(id);
        if (!s.closed && block.timestamp >= s.terms.deadline) escrow.expire(id);
    }
    function withdrawParty(uint8 select) external {
        address who = select % 3 == 0 ? buyer : select % 3 == 1 ? provider : OTHER;
        if (escrow.credit(who) != 0) {
            vm.prank(who);
            escrow.withdraw();
        }
    }
    function checkAccounting() external view {
        uint256 locked;
        uint256 firstPaid;
        uint256 otherPaid;
        for (uint256 i; i < ids.length; ++i) {
            DeliveryEscrow.Slot memory s = escrow.state(ids[i]);
            require(s.paid <= maxSigned[ids[i]] && s.paid <= s.deposit);
            require(s.paid == uint128(s.counters[2]) * 2);
            if (!s.closed) locked += s.deposit - s.paid;
            if (s.terms.provider == provider) firstPaid += s.paid;
            else otherPaid += s.paid;
        }
        require(firstPaid == token.balanceOf(provider) + escrow.credit(provider));
        require(otherPaid == token.balanceOf(OTHER) + escrow.credit(OTHER));
        uint256 credits = escrow.credit(buyer) + escrow.credit(provider) + escrow.credit(OTHER);
        require(token.balanceOf(address(escrow)) == credits + locked);
        require(token.balanceOf(buyer) + token.balanceOf(address(escrow))
            + token.balanceOf(provider) + token.balanceOf(OTHER) == 1_000_000);
    }
}

contract StatefulEscrowTests {
    Handler internal handler;
    function setUp() public { handler = new Handler(); }
    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }
    function invariant_ConservationCapsAndSeparateProviderBacking() public view {
        handler.checkAccounting();
    }
}
