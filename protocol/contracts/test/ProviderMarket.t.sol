// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ChannelToken} from "../src/BilateralChannel.sol";
import {ProviderMarket} from "../src/ProviderMarket.sol";
import {MockUSDC} from "./MockUSDC.sol";
import {Vm, USDTStyleToken, FeeOnTransferToken, FalseReturnToken, BlacklistableToken} from "./DeliveryChannel.t.sol";

interface VmNonce {
    function getNonce(address account) external view returns (uint64);
}

/// @dev Runs one armed call into the market from inside transfer/transferFrom. It is msg.sender of that call.
contract HookToken is ChannelToken {
    mapping(address => uint256) public balanceOf;
    address public target;
    bytes private hook;
    bool public fired;
    bool public hookOk;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function arm(address target_, bytes calldata data) external {
        (target, hook, fired) = (target_, data, false);
    }

    function act(address market, bytes calldata data) external {
        (bool ok,) = market.call(data);
        require(ok, "act");
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) private {
        if (hook.length != 0) {
            bytes memory data = hook;
            delete hook;
            fired = true;
            (hookOk,) = target.call(data);
        }
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

contract ProviderMarketTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint128 private constant MIN = 100e6;
    uint256 private constant BPS = 250;
    uint256 private constant FEE = 2_500_000; // MIN * BPS / 10_000
    uint256 private constant T0 = 1_000_000;
    bytes32 private constant A = keccak256("model-a");
    bytes32 private constant B = keccak256("model-b");
    address private constant ALICE = address(0xA11CE);
    address private constant BOB = address(0xB0B);
    address private constant TREASURY = address(0xFEE);

    MockUSDC private usdc;
    ProviderMarket private market;

    event Listed(uint256 indexed id, address indexed provider, bytes32 indexed model, uint128 bond);
    event Updated(uint256 indexed id, uint32[4] rates, bytes url);
    event Renewed(uint256 indexed id, uint64 paidUntil, uint256 fee);
    event BondRaised(uint256 indexed id, uint128 bond, uint256 fee);
    event DailyKeySet(address indexed owner, address indexed key);
    event Removed(uint256 indexed id, uint64 unlockAt);
    event BondWithdrawn(uint256 indexed id, address indexed to, uint256 amount);
    event FeesSwept(uint256 amount);

    function setUp() public {
        vm.warp(T0);
        usdc = new MockUSDC();
        market = new ProviderMarket(usdc, MIN, BPS, TREASURY);
        _fund(ALICE);
        _fund(BOB);
    }

    function _fund(address who) private {
        usdc.mint(who, 10_000e6);
        vm.prank(who);
        usdc.approve(address(market), type(uint256).max);
    }

    function _rates() private pure returns (uint32[4] memory) {
        return [uint32(1), 2, 3, 4];
    }

    function _reg(address who, bytes32 model) private returns (uint256) {
        vm.prank(who);
        return market.register(model, _rates(), "https://a", MIN);
    }

    function _exit(uint256 id) private {
        vm.prank(market.get(id).provider);
        market.exit(id);
    }

    function _url(uint256 n) private pure returns (bytes memory) {
        return new bytes(n);
    }

    function test_register_storesPullsAndEmits() public {
        uint256 end = T0 + 30 days;
        vm.expectEmit(true, true, true, true, address(market));
        emit Listed(1, ALICE, A, MIN);
        vm.expectEmit(true, true, true, true, address(market));
        emit Updated(1, _rates(), "https://a");
        vm.expectEmit(true, true, true, true, address(market));
        emit Renewed(1, uint64(end), FEE);
        uint256 id = _reg(ALICE, A);

        ProviderMarket.Listing memory l = market.get(id);
        assert(id == 1 && market.nextId() == 2 && l.provider == ALICE && l.bond == MIN && l.model == A);
        assert(l.paidUntil == end && l.unlockAt == 0 && l.rates[0] == 1 && l.rates[3] == 4);
        assert(keccak256(bytes(l.url)) == keccak256("https://a"));
        assert(usdc.balanceOf(ALICE) == 10_000e6 - MIN - FEE && usdc.balanceOf(address(market)) == MIN + FEE);
        assert(market.accruedFees() == FEE && market.count(A) == 1);
    }

    function test_register_feeRoundsUp() public {
        assert(market.feeFor(MIN + 1) == FEE + 1);
        vm.prank(ALICE);
        market.register(A, _rates(), _url(200), MIN + 1);
        assert(market.accruedFees() == FEE + 1);
        assert(usdc.balanceOf(address(market)) == MIN + 1 + FEE + 1);
    }

    /// Fees sent to the market itself or to the token could never be swept.
    function test_constructor_refusesUnsweepableFeeRecipient() public {
        uint8 nonce = uint8(VmNonce(address(vm)).getNonce(address(this)));
        // The address of the market created next.
        address self = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", address(this), nonce)))));
        vm.expectRevert(ProviderMarket.InvalidConfig.selector);
        new ProviderMarket(usdc, MIN, BPS, self);
        vm.expectRevert(ProviderMarket.InvalidConfig.selector);
        new ProviderMarket(usdc, MIN, BPS, address(usdc));
    }

    function test_register_rejectsBadInput() public {
        vm.startPrank(ALICE);
        vm.expectRevert(ProviderMarket.InvalidListing.selector);
        market.register(bytes32(0), _rates(), "u", MIN);
        vm.expectRevert(ProviderMarket.InvalidListing.selector);
        market.register(A, _rates(), "", MIN);
        vm.expectRevert(ProviderMarket.InvalidListing.selector);
        market.register(A, _rates(), _url(201), MIN);
        vm.expectRevert(ProviderMarket.BondTooSmall.selector);
        market.register(A, _rates(), "u", MIN - 1);
        vm.stopPrank();
    }

    function test_constructor_rejectsBadConfig() public {
        vm.expectRevert(ProviderMarket.InvalidConfig.selector);
        new ProviderMarket(ChannelToken(address(0x1234)), MIN, BPS, TREASURY);
        vm.expectRevert(ProviderMarket.InvalidConfig.selector);
        new ProviderMarket(usdc, 0, BPS, TREASURY);
        vm.expectRevert(ProviderMarket.InvalidConfig.selector);
        new ProviderMarket(usdc, MIN, 1_001, TREASURY);
        vm.expectRevert(ProviderMarket.InvalidConfig.selector);
        new ProviderMarket(usdc, MIN, BPS, address(0));
        new ProviderMarket(usdc, MIN, 1_000, TREASURY);
    }

    function test_exit_locks_bond() public {
        uint256 id = _reg(ALICE, A);
        uint256 unlock = T0 + 7 days;
        vm.expectEmit(true, true, true, true, address(market));
        emit Removed(id, uint64(unlock));
        _exit(id);
        assert(market.count(A) == 0 && market.page(A, 0, 10).length == 0 && market.get(id).unlockAt == unlock);

        vm.warp(unlock - 1);
        vm.prank(ALICE);
        vm.expectRevert(ProviderMarket.BondLocked.selector);
        market.withdraw(id, ALICE);

        vm.warp(unlock);
        vm.expectEmit(true, true, true, true, address(market));
        emit BondWithdrawn(id, ALICE, MIN);
        vm.prank(ALICE);
        market.withdraw(id, ALICE);
        assert(usdc.balanceOf(ALICE) == 10_000e6 - FEE && usdc.balanceOf(address(market)) == FEE);
        assert(market.accruedFees() == FEE && market.get(id).provider == address(0));

        vm.prank(ALICE);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.withdraw(id, ALICE);
    }

    function test_onlyOwner_updateExitWithdraw() public {
        uint256 id = _reg(ALICE, A);
        vm.startPrank(BOB);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.update(id, _rates(), "u");
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.exit(id);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.withdraw(id, BOB);
        vm.stopPrank();
    }

    function test_update_changesRatesAndUrlOnly() public {
        uint256 id = _reg(ALICE, A);
        uint32[4] memory rates = [uint32(9), 8, 7, 6];
        vm.expectEmit(true, true, true, true, address(market));
        emit Updated(id, rates, "https://b");
        vm.prank(ALICE);
        market.update(id, rates, "https://b");
        ProviderMarket.Listing memory l = market.get(id);
        assert(l.rates[0] == 9 && l.rates[3] == 6 && keccak256(bytes(l.url)) == keccak256("https://b"));
        assert(l.bond == MIN && l.model == A && l.paidUntil == T0 + 30 days);

        vm.startPrank(ALICE);
        vm.expectRevert(ProviderMarket.InvalidListing.selector);
        market.update(id, rates, "");
        vm.expectRevert(ProviderMarket.InvalidListing.selector);
        market.update(id, rates, _url(201));
        vm.stopPrank();
    }

    function test_withdraw_activeListingReverts() public {
        uint256 id = _reg(ALICE, A);
        vm.warp(T0 + 100 days);
        vm.prank(ALICE);
        vm.expectRevert(ProviderMarket.BondLocked.selector);
        market.withdraw(id, ALICE);
    }

    function test_removedAndUnknownIds_revert() public {
        uint256 id = _reg(ALICE, A);
        _exit(id);
        vm.warp(T0 + 100 days);
        vm.startPrank(ALICE);
        vm.expectRevert(ProviderMarket.NotActive.selector);
        market.update(id, _rates(), "u");
        vm.expectRevert(ProviderMarket.NotActive.selector);
        market.renew(id);
        vm.expectRevert(ProviderMarket.NotActive.selector);
        market.exit(id);
        vm.expectRevert(ProviderMarket.NotActive.selector);
        market.prune(id);

        market.withdraw(id, ALICE);
        for (uint256 gone = id; gone <= id + 1; ++gone) {
            vm.expectRevert(ProviderMarket.NotProvider.selector);
            market.update(gone, _rates(), "u");
            vm.expectRevert(ProviderMarket.NotActive.selector);
            market.renew(gone);
            vm.expectRevert(ProviderMarket.NotProvider.selector);
            market.exit(gone);
            vm.expectRevert(ProviderMarket.NotActive.selector);
            market.prune(gone);
            vm.expectRevert(ProviderMarket.NotProvider.selector);
            market.withdraw(gone, ALICE);
        }
        vm.stopPrank();
    }

    function test_renew_byAnyoneExtendsAtMostTwoPeriodsAhead() public {
        uint256 id = _reg(ALICE, A);
        uint256 end = T0 + 60 days;
        vm.expectEmit(true, true, true, true, address(market));
        emit Renewed(id, uint64(end), FEE);
        vm.prank(BOB);
        market.renew(id);
        assert(market.get(id).paidUntil == end && usdc.balanceOf(BOB) == 10_000e6 - FEE);
        assert(market.accruedFees() == 2 * FEE);

        vm.warp(T0 + 30 days - 1);
        vm.expectRevert(ProviderMarket.TooEarly.selector);
        market.renew(id);
        vm.warp(T0 + 30 days);
        vm.prank(BOB);
        market.renew(id);
        assert(market.get(id).paidUntil == T0 + 90 days);
    }

    function test_renew_costsTheFeeForItsOwnBond() public {
        vm.prank(ALICE);
        uint256 id = market.register(A, _rates(), "https://a", 3 * MIN);
        uint256 before = market.accruedFees();
        vm.prank(BOB);
        market.renew(id);
        assert(market.accruedFees() - before == 3 * FEE && usdc.balanceOf(BOB) == 10_000e6 - 3 * FEE);
    }

    function test_renew_whenExpiredStartsFromNow() public {
        uint256 id = _reg(ALICE, A);
        vm.warp(T0 + 45 days);
        vm.prank(ALICE);
        market.renew(id);
        assert(market.get(id).paidUntil == T0 + 75 days);
    }

    function test_prune_afterExpiryByStrangerPaysOnlyProvider() public {
        uint256 id = _reg(ALICE, A);
        vm.warp(T0 + 44 days);
        vm.expectRevert(ProviderMarket.NotExpired.selector);
        market.prune(id);

        vm.warp(T0 + 44 days + 1);
        vm.prank(BOB);
        market.prune(id);
        assert(market.count(A) == 0 && market.get(id).unlockAt == T0 + 51 days + 1);

        vm.warp(T0 + 51 days + 1);
        vm.prank(BOB);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.withdraw(id, BOB);
        vm.prank(ALICE);
        market.withdraw(id, ALICE);
        assert(usdc.balanceOf(ALICE) == 10_000e6 - FEE && usdc.balanceOf(BOB) == 10_000e6);
    }

    function _raise(address who, uint256 id, uint128 bond) private returns (uint256 paid) {
        uint256 before = usdc.balanceOf(who);
        vm.prank(who);
        market.raise(id, bond, type(uint256).max);
        return before - usdc.balanceOf(who);
    }

    function test_raise_paysForTheAddedBondAndKeepsThePaidTime() public {
        uint256 id = _reg(ALICE, A);
        vm.expectEmit(true, true, true, true, address(market));
        emit BondRaised(id, 3 * MIN, 2 * FEE);
        assert(_raise(ALICE, id, 3 * MIN) == 2 * MIN + 2 * FEE);

        ProviderMarket.Listing memory l = market.get(id);
        assert(l.bond == 3 * MIN && l.paidUntil == T0 + 30 days && l.unlockAt == 0 && l.provider == ALICE);
        assert(market.accruedFees() == 3 * FEE && usdc.balanceOf(address(market)) == 3 * MIN + 3 * FEE);
        assert(market.count(A) == 1 && market.page(A, 0, 1)[0].listing.bond == 3 * MIN);

        _exit(id);
        vm.warp(T0 + 7 days);
        vm.prank(ALICE);
        market.withdraw(id, ALICE);
        assert(usdc.balanceOf(ALICE) == 10_000e6 - 3 * FEE);
    }

    /// Paying ahead for a small bond and raising it afterwards costs as much as paying for the large bond.
    function test_raise_costsTheWholeTimeThatIsPaidAhead() public {
        uint256 id = _reg(ALICE, A);
        vm.prank(ALICE);
        market.renew(id);
        assert(market.raiseFee(id, 2 * MIN) == 2 * FEE);
        vm.warp(T0 + 15 days);
        assert(_raise(ALICE, id, 2 * MIN) == MIN + FEE + FEE / 2);
        assert(market.get(id).paidUntil == T0 + 60 days);
    }

    /// Otherwise an old listing could show a large bond for an hour at a tiny part of the fee.
    function test_raise_justBeforeExpiryCostsAWholePeriod() public {
        uint256 id = _reg(ALICE, A);
        vm.warp(T0 + 30 days - 1);
        assert(_raise(ALICE, id, 5 * MIN) == 4 * MIN + 4 * FEE);
        assert(market.get(id).paidUntil == T0 + 30 days);
        vm.prank(BOB);
        market.renew(id);
        assert(usdc.balanceOf(BOB) == 10_000e6 - 5 * FEE);
    }

    /// A renewal costs a stranger only the fee of the old, small bond, but can double the fee of the raise.
    function test_raise_strangersRenewalCannotRaiseTheFeeUnnoticed() public {
        uint256 id = _reg(ALICE, A);
        uint256 quoted = market.raiseFee(id, 5 * MIN);
        vm.prank(BOB);
        market.renew(id);
        assert(market.raiseFee(id, 5 * MIN) == 2 * quoted);
        vm.prank(ALICE);
        vm.expectRevert(ProviderMarket.FeeTooHigh.selector);
        market.raise(id, 5 * MIN, quoted);
        vm.prank(ALICE);
        market.raise(id, 5 * MIN, 2 * quoted);
        assert(usdc.balanceOf(ALICE) == 10_000e6 - 5 * MIN - FEE - 2 * quoted);
    }

    function test_raise_refusesWrongBondStateAndCaller() public {
        uint256 id = _reg(ALICE, A);
        vm.prank(BOB);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.raise(id, 2 * MIN, type(uint256).max);
        vm.startPrank(ALICE);
        vm.expectRevert(ProviderMarket.BondTooSmall.selector);
        market.raise(id, MIN, type(uint256).max);
        vm.expectRevert(ProviderMarket.BondTooSmall.selector);
        market.raise(id, MIN - 1, type(uint256).max);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.raise(id + 1, 2 * MIN, type(uint256).max);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.raise(id, type(uint128).max, type(uint256).max);

        vm.warp(T0 + 30 days);
        vm.expectRevert(ProviderMarket.Expired.selector);
        market.raise(id, 2 * MIN, type(uint256).max);
        market.renew(id);
        market.raise(id, 2 * MIN, type(uint256).max);
        market.exit(id);
        vm.expectRevert(ProviderMarket.NotActive.selector);
        market.raise(id, 3 * MIN, type(uint256).max);
        vm.warp(T0 + 37 days);
        market.withdraw(id, ALICE);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.raise(id, 3 * MIN, type(uint256).max);
        vm.stopPrank();
        assert(usdc.balanceOf(ALICE) == 10_000e6 - 3 * FEE && market.accruedFees() == 3 * FEE);
    }

    /// Raising in any number of steps never costs less than one step, nor less than registering the full bond.
    function testFuzz_raise_neverAvoidsTheFee(uint128 low, uint128 middle, uint128 high, uint256 wait, bool ahead) public {
        low = uint128(MIN + low % 1e24);
        middle = low + 1 + middle % 1e24;
        high = middle + 1 + high % 1e24;
        usdc.mint(ALICE, 1e26);
        vm.prank(ALICE);
        uint256 id = market.register(A, _rates(), "u", low);
        if (ahead) {
            vm.prank(ALICE);
            market.renew(id);
        }
        vm.warp(T0 + wait % 30 days);
        uint256 once = market.raiseFee(id, high);
        uint256 end = market.get(id).paidUntil;
        uint256 paid = _raise(ALICE, id, middle) + _raise(ALICE, id, high) - (high - low);
        assert(paid >= once && paid <= once + 1);
        assert(once + market.feeFor(low) >= market.feeFor(high) && market.get(id).paidUntil == end);
        uint256 exact = uint256(high - low) * BPS * (end - block.timestamp);
        assert(once * 10_000 * 30 days >= exact);
        assert(usdc.balanceOf(address(market)) == high + market.accruedFees());
    }

    /// Everything that a stolen daily key can try. Money can only go in, and it belongs to the owner.
    function test_stolenDailyKeyCannotTakeOrRedirectTheBond() public {
        uint256 id = _reg(ALICE, A);
        vm.expectEmit(true, true, true, true, address(market));
        emit DailyKeySet(ALICE, BOB);
        vm.prank(ALICE);
        market.setDailyKey(BOB);
        assert(market.dailyKeyOf(ALICE) == BOB);

        vm.startPrank(BOB);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.exit(id);
        market.setDailyKey(address(0xE71)); // Changes only what belongs to BOB.
        market.update(id, _rates(), "https://b");
        market.raise(id, 2 * MIN, type(uint256).max); // Paid by BOB.
        vm.stopPrank();
        ProviderMarket.Listing memory l = market.get(id);
        assert(l.provider == ALICE && l.bond == 2 * MIN && keccak256(l.url) == keccak256("https://b"));
        assert(market.dailyKeyOf(ALICE) == BOB && usdc.balanceOf(ALICE) == 10_000e6 - MIN - FEE);
        vm.prank(address(0xE71)); // A daily key has no daily key of its own over ALICE's listing.
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.update(id, _rates(), "u");

        _exit(id);
        vm.warp(T0 + 7 days);
        vm.prank(BOB);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.withdraw(id, BOB);
        vm.prank(ALICE);
        market.withdraw(id, ALICE);
        assert(usdc.balanceOf(ALICE) == 10_000e6 - FEE + MIN);
    }

    function test_ownerReplacesTheDailyKeyForAllListingsAtOnce() public {
        uint256 first = _reg(ALICE, A);
        uint256 second = _reg(ALICE, B);
        address next = address(0xD2);
        vm.prank(ALICE);
        market.setDailyKey(BOB);
        vm.prank(ALICE);
        market.setDailyKey(next);
        for (uint256 id = first; id <= second; ++id) {
            vm.startPrank(BOB);
            vm.expectRevert(ProviderMarket.NotProvider.selector);
            market.update(id, _rates(), "u");
            vm.expectRevert(ProviderMarket.NotProvider.selector);
            market.raise(id, 2 * MIN, type(uint256).max);
            vm.stopPrank();
            vm.prank(next);
            market.update(id, _rates(), "new");
        }
        vm.prank(ALICE);
        market.setDailyKey(address(0));
        vm.prank(next);
        vm.expectRevert(ProviderMarket.NotProvider.selector);
        market.update(first, _rates(), "u");
        vm.prank(ALICE);
        market.update(first, _rates(), "u");
    }

    function _assertPage(bytes32 model, uint256[] memory want) private view {
        ProviderMarket.Entry[] memory got = market.page(model, 0, type(uint256).max);
        assert(got.length == want.length && market.count(model) == want.length);
        for (uint256 i; i < want.length; ++i) {
            assert(got[i].id == want[i] && got[i].listing.model == model && got[i].listing.unlockAt == 0);
        }
    }

    function _ids(uint256 n, uint256 packed) private pure returns (uint256[] memory out) {
        out = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = (packed / 10 ** (n - 1 - i)) % 10;
        }
    }

    function test_remove_swapAndPopStaysConsistent() public {
        for (uint256 i; i < 5; ++i) {
            _reg(ALICE, A);
        }
        _reg(BOB, B); // 6
        _exit(1); // first
        _assertPage(A, _ids(4, 5234));
        _exit(5); // the entry that was just moved
        _assertPage(A, _ids(3, 423));
        _exit(2); // middle
        _assertPage(A, _ids(2, 43));
        _exit(3); // last
        _assertPage(A, _ids(1, 4));
        _assertPage(B, _ids(1, 6));
        _exit(4); // only
        _assertPage(A, _ids(0, 0));
        _exit(6);
        _assertPage(B, _ids(0, 0));
    }

    function test_page_bounds() public {
        assert(market.page(A, 0, 10).length == 0);
        for (uint256 i; i < 3; ++i) {
            _reg(ALICE, A);
        }
        assert(market.page(A, 3, 10).length == 0 && market.page(A, type(uint256).max, 1).length == 0);
        assert(market.page(A, 0, 0).length == 0);
        ProviderMarket.Entry[] memory p = market.page(A, 1, 10);
        assert(p.length == 2 && p[0].id == 2 && p[1].id == 3);
        p = market.page(A, 1, 1);
        assert(p.length == 1 && p[0].id == 2);
        assert(market.page(A, 0, type(uint256).max).length == 3);
        assert(market.page(A, 2, type(uint256).max).length == 1);
    }

    function test_blocked_fee_recipient_does_not_stop_market() public {
        BlacklistableToken t = new BlacklistableToken();
        market = new ProviderMarket(t, MIN, BPS, TREASURY);
        t.mint(ALICE, 1_000e6);
        vm.prank(ALICE);
        t.approve(address(market), type(uint256).max);
        t.setBlacklisted(TREASURY, true);

        uint256 id = _reg(ALICE, A);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.sweepFees();
        assert(market.accruedFees() == FEE);

        vm.prank(ALICE);
        market.renew(id);
        _exit(id);
        vm.warp(T0 + 7 days);
        vm.prank(ALICE);
        market.withdraw(id, ALICE);
        assert(t.balanceOf(ALICE) == 1_000e6 - 2 * FEE && market.accruedFees() == 2 * FEE);

        t.setBlacklisted(TREASURY, false);
        vm.expectEmit(true, true, true, true, address(market));
        emit FeesSwept(2 * FEE);
        market.sweepFees();
        assert(t.balanceOf(TREASURY) == 2 * FEE && market.accruedFees() == 0 && t.balanceOf(address(market)) == 0);
    }

    function test_withdraw_toAlternateWhenProviderBlocked() public {
        BlacklistableToken t = new BlacklistableToken();
        market = new ProviderMarket(t, MIN, BPS, TREASURY);
        t.mint(ALICE, 1_000e6);
        vm.prank(ALICE);
        t.approve(address(market), type(uint256).max);
        uint256 id = _reg(ALICE, A);
        _exit(id);
        vm.warp(T0 + 7 days);
        t.setBlacklisted(ALICE, true);

        vm.startPrank(ALICE);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.withdraw(id, ALICE);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.withdraw(id, address(0));
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.withdraw(id, address(market));
        assert(market.get(id).bond == MIN);
        market.withdraw(id, BOB);
        vm.stopPrank();
        assert(t.balanceOf(BOB) == MIN && t.balanceOf(address(market)) == FEE);
    }

    function test_feeOnTransferToken_rejected() public {
        FeeOnTransferToken t = new FeeOnTransferToken();
        market = new ProviderMarket(t, MIN, BPS, TREASURY);
        t.mint(ALICE, 1_000e6);
        vm.startPrank(ALICE);
        t.approve(address(market), type(uint256).max);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.register(A, _rates(), "u", MIN);
        vm.stopPrank();
        assert(market.nextId() == 1 && market.accruedFees() == 0 && t.balanceOf(ALICE) == 1_000e6);
    }

    function test_falseReturnToken_rejected() public {
        market = new ProviderMarket(new FalseReturnToken(), MIN, BPS, TREASURY);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.register(A, _rates(), "u", MIN);
        vm.expectRevert(ProviderMarket.TransferFailed.selector);
        market.sweepFees();
    }

    function test_noReturnToken_fullLifecycle() public {
        USDTStyleToken t = new USDTStyleToken();
        market = new ProviderMarket(ChannelToken(address(t)), MIN, BPS, TREASURY);
        t.mint(ALICE, 1_000e6);
        vm.prank(ALICE);
        t.approve(address(market), type(uint256).max);
        uint256 id = _reg(ALICE, A);
        vm.prank(ALICE);
        market.renew(id);
        _exit(id);
        vm.warp(T0 + 7 days);
        vm.prank(ALICE);
        market.withdraw(id, ALICE);
        market.sweepFees();
        assert(t.balanceOf(ALICE) == 1_000e6 - 2 * FEE && t.balanceOf(TREASURY) == 2 * FEE);
        assert(t.balanceOf(address(market)) == 0);
    }

    /// @dev The token owns listing 1; BOB owns listing 2, so the market holds funds worth stealing.
    function _hookSetup() private returns (HookToken t) {
        t = new HookToken();
        market = new ProviderMarket(t, MIN, BPS, TREASURY);
        t.mint(address(t), 1_000e6);
        t.mint(BOB, 1_000e6);
        t.act(address(market), abi.encodeCall(market.register, (A, _rates(), "u", MIN)));
        _reg(BOB, A);
    }

    function test_reentrancy_withdrawTwiceFails() public {
        HookToken t = _hookSetup();
        t.act(address(market), abi.encodeCall(market.exit, (1)));
        vm.warp(T0 + 7 days);
        bytes memory again = abi.encodeCall(market.withdraw, (1, address(t)));
        t.arm(address(market), again);
        t.act(address(market), again);
        assert(t.fired() && !t.hookOk());
        assert(t.balanceOf(address(t)) == 1_000e6 - FEE);
        assert(t.balanceOf(address(market)) == MIN + 2 * FEE);
    }

    function test_reentrancy_sweepTwicePaysOnce() public {
        HookToken t = _hookSetup();
        t.arm(address(market), abi.encodeCall(market.sweepFees, ()));
        market.sweepFees();
        assert(t.fired() && t.balanceOf(TREASURY) == 2 * FEE && t.balanceOf(address(market)) == 2 * MIN);
    }

    function test_reentrancy_exitDuringWithdrawMovesNothingExtra() public {
        HookToken t = _hookSetup();
        t.act(address(market), abi.encodeCall(market.register, (A, _rates(), "u", MIN)));
        t.act(address(market), abi.encodeCall(market.exit, (1)));
        vm.warp(T0 + 7 days);
        t.arm(address(market), abi.encodeCall(market.exit, (3)));
        t.act(address(market), abi.encodeCall(market.withdraw, (1, address(t))));
        assert(t.hookOk() && market.get(3).bond == MIN && market.get(3).unlockAt != 0);
        assert(t.balanceOf(address(market)) == 2 * MIN + 3 * FEE);
    }

    function test_reentrancy_duringPullCannotTakeFunds() public {
        HookToken t = _hookSetup();
        t.act(address(market), abi.encodeCall(market.exit, (1)));
        vm.warp(T0 + 7 days);
        bytes memory reg = abi.encodeCall(market.register, (A, _rates(), "u", MIN));
        t.act(address(market), reg); // 3, still listed
        bytes memory up = abi.encodeCall(market.raise, (3, 2 * MIN, type(uint256).max));
        bytes memory higher = abi.encodeCall(market.raise, (3, 3 * MIN, type(uint256).max));
        bytes[4] memory inner =
            [abi.encodeCall(market.withdraw, (1, address(t))), abi.encodeCall(market.sweepFees, ()), reg, higher];
        for (uint256 i; i < 2 * inner.length; ++i) {
            t.arm(address(market), inner[i % 4]);
            vm.expectRevert(bytes("act")); // the outer call sees a wrong balance delta
            t.act(address(market), i < 4 ? reg : up);
        }
        assert(market.nextId() == 4 && market.accruedFees() == 3 * FEE && market.get(3).bond == MIN);
        assert(t.balanceOf(address(market)) == 3 * MIN + 3 * FEE && t.balanceOf(TREASURY) == 0);
    }

    function test_reentrancy_exitDuringRaiseLosesNothing() public {
        HookToken t = _hookSetup();
        t.arm(address(market), abi.encodeCall(market.exit, (1)));
        t.act(address(market), abi.encodeCall(market.raise, (1, 2 * MIN, type(uint256).max)));
        assert(t.hookOk() && market.get(1).bond == 2 * MIN && market.get(1).unlockAt != 0);
        vm.warp(T0 + 7 days);
        t.act(address(market), abi.encodeCall(market.withdraw, (1, address(t))));
        assert(t.balanceOf(address(t)) == 1_000e6 - 2 * FEE && t.balanceOf(address(market)) == MIN + 3 * FEE);
    }

    function testFuzz_feeFor_isCeilAndAtMostBond(uint128 bond, uint256 bps) public {
        bps %= 1_001;
        market = new ProviderMarket(usdc, MIN, bps, TREASURY);
        uint256 fee = market.feeFor(bond);
        uint256 exact = uint256(bond) * bps;
        assert(fee * 10_000 >= exact && fee * 10_000 < exact + 10_000 && fee <= bond);
    }

    function testFuzz_registerExitWithdraw_conserves(uint128 bond) public {
        bond = uint128(MIN + bond % (type(uint128).max / 2));
        uint256 fee = market.feeFor(bond);
        usdc.mint(ALICE, uint256(bond) + fee);
        uint256 start = usdc.balanceOf(ALICE);
        vm.startPrank(ALICE);
        uint256 id = market.register(A, _rates(), "u", bond);
        market.exit(id);
        vm.warp(T0 + 7 days);
        market.withdraw(id, ALICE);
        vm.stopPrank();
        market.sweepFees();
        assert(usdc.balanceOf(ALICE) == start - fee && usdc.balanceOf(TREASURY) == fee);
        assert(usdc.balanceOf(address(market)) == 0);
    }
}

contract ProviderMarketHandler {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockUSDC public immutable usdc = new MockUSDC();
    ProviderMarket public immutable market = new ProviderMarket(usdc, 100e6, 250, address(0xFEE));
    uint256 public bonds;
    uint256 public donated;
    uint256 private time = 1_000_000;

    constructor() {
        vm.warp(time);
        for (uint256 i; i < 4; ++i) {
            vm.prank(_actor(i));
            usdc.approve(address(market), type(uint256).max);
        }
    }

    function model(uint256 seed) public pure returns (bytes32) {
        return bytes32(1 + seed % 2);
    }

    function _actor(uint256 seed) private pure returns (address) {
        return address(uint160(0x1000 + seed % 4));
    }

    function _pick(uint256 seed) private view returns (uint256 id, ProviderMarket.Listing memory l) {
        uint256 n = market.nextId() - 1;
        if (n != 0) {
            id = 1 + seed % n;
            l = market.get(id);
        }
    }

    function _active(ProviderMarket.Listing memory l) private pure returns (bool) {
        return l.provider != address(0) && l.unlockAt == 0;
    }

    function register(uint256 who, uint256 modelSeed, uint256 bondSeed) external {
        address a = _actor(who);
        uint128 bond = uint128(100e6 + bondSeed % 1_000e6);
        usdc.mint(a, 2 * uint256(bond));
        uint32[4] memory rates;
        vm.prank(a);
        market.register(model(modelSeed), rates, "u", bond);
        bonds += bond;
    }

    function update(uint256 seed, uint32 rate) external {
        (uint256 id, ProviderMarket.Listing memory l) = _pick(seed);
        if (!_active(l)) return;
        vm.prank(l.provider);
        market.update(id, [rate, rate, rate, rate], "v");
    }

    function renew(uint256 seed, uint256 who) external {
        (uint256 id, ProviderMarket.Listing memory l) = _pick(seed);
        if (!_active(l) || l.paidUntil > time + 30 days) return;
        address a = _actor(who);
        usdc.mint(a, market.feeFor(l.bond));
        vm.prank(a);
        market.renew(id);
    }

    function raise(uint256 seed, uint256 addSeed, bool daily) external {
        (uint256 id, ProviderMarket.Listing memory l) = _pick(seed);
        if (!_active(l) || l.paidUntil <= time) return;
        uint128 bond = l.bond + uint128(1 + addSeed % 1_000e6);
        address a = daily && market.dailyKeyOf(l.provider) != address(0) ? market.dailyKeyOf(l.provider) : l.provider;
        uint256 fee = market.raiseFee(id, bond);
        usdc.mint(a, bond - l.bond + fee);
        uint256 collected = market.accruedFees();
        vm.prank(a);
        market.raise(id, bond, type(uint256).max);
        assert(market.accruedFees() == collected + fee && market.get(id).paidUntil == l.paidUntil);
        bonds += bond - l.bond;
    }

    function setDailyKey(uint256 who, uint256 key) external {
        vm.prank(_actor(who));
        market.setDailyKey(_actor(key));
    }

    function exit(uint256 seed) external {
        (uint256 id, ProviderMarket.Listing memory l) = _pick(seed);
        if (!_active(l)) return;
        vm.prank(l.provider);
        market.exit(id);
    }

    function prune(uint256 seed) external {
        (uint256 id, ProviderMarket.Listing memory l) = _pick(seed);
        if (!_active(l) || time <= l.paidUntil + 14 days) return;
        market.prune(id);
    }

    function withdraw(uint256 seed) external {
        (uint256 id, ProviderMarket.Listing memory l) = _pick(seed);
        if (l.unlockAt == 0 || time < l.unlockAt) return;
        vm.prank(l.provider);
        market.withdraw(id, l.provider);
        bonds -= l.bond;
    }

    function sweep() external {
        market.sweepFees();
    }

    function warp(uint256 secondsSeed) external {
        time += secondsSeed % 20 days;
        vm.warp(time);
    }

    function donate(uint256 amount) external {
        amount %= 1_000e6;
        usdc.mint(address(market), amount);
        donated += amount;
    }
}

contract ProviderMarketInvariant {
    ProviderMarketHandler private handler;

    function setUp() public {
        handler = new ProviderMarketHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_solvency() public view {
        ProviderMarket market = handler.market();
        uint256 owed = handler.bonds() + market.accruedFees();
        uint256 held = handler.usdc().balanceOf(address(market));
        assert(held >= owed);
        assert(held == owed + handler.donated()); // every unswept fee is accounted for
    }

    function invariant_activeListingsIndexedOnce() public view {
        ProviderMarket market = handler.market();
        uint256 n = market.nextId();
        uint256[] memory seen = new uint256[](n);
        for (uint256 m; m < 2; ++m) {
            bytes32 model = handler.model(m);
            ProviderMarket.Entry[] memory p = market.page(model, 0, type(uint256).max);
            assert(p.length == market.count(model));
            for (uint256 i; i < p.length; ++i) {
                assert(p[i].listing.model == model && p[i].listing.unlockAt == 0);
                ++seen[p[i].id];
            }
        }
        for (uint256 id = 1; id < n; ++id) {
            ProviderMarket.Listing memory l = market.get(id);
            assert(seen[id] == (l.provider != address(0) && l.unlockAt == 0 ? 1 : 0));
        }
    }
}
