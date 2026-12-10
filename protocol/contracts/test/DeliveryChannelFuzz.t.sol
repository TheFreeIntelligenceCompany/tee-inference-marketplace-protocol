// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BilateralChannel, ChannelToken, IERC1271} from "../src/BilateralChannel.sol";
import {DeliveryChannel} from "../src/DeliveryChannel.sol";
import {MockUSDC} from "./MockUSDC.sol";

interface FuzzVm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertData) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
}

/// @dev Smart contract buyer wallet implementing EIP-1271 for fuzz & invariant tests.
contract FuzzERC1271Wallet is IERC1271 {
    bytes4 private constant MAGIC = 0x1626ba7e;
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (ecrecover(hash, v, r, s) == owner) return MAGIC;
        return 0xffffffff;
    }
}

/// @dev Malicious EIP-1271 wallet that burns all forwarded gas in an infinite loop.
contract FuzzGasGriefingWallet is IERC1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        uint256 x = 1;
        while (true) {
            x = uint256(keccak256(abi.encodePacked(x)));
        }
        return bytes4(uint32(x));
    }
}

/// @dev Reverting EIP-1271 wallet used as EIP-7702 delegated runtime code in invariant tests.
contract FuzzRevertingWallet is IERC1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        revert("delegated wallet reverted");
    }
}

// =============================================================================
// Multi-Channel, Multi-Provider Fuzz Tests
// =============================================================================

contract DeliveryChannelFuzzTest {
    FuzzVm private constant vm = FuzzVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant BUYER_A_KEY = 0xB101;
    uint256 private constant BUYER_B_KEY = 0xB202;
    uint256 private constant WALLET_OWNER_KEY = 0xC303;
    uint256 private constant METER_A_KEY = 0xD404;
    uint256 private constant METER_B_KEY = 0xE505;

    address private constant PROVIDER_A = address(0x1337);
    address private constant PROVIDER_B = address(0xBABE);
    bytes32 private constant READER_A = bytes32(uint256(42));
    bytes32 private constant READER_B = bytes32(uint256(84));
    bytes32 private constant RELEASE = bytes32(uint256(266));

    uint32[4] private defaultRates = [uint32(300_000), 30_000, 1_200_000, 1_200_000];

    address private buyerA;
    address private buyerB;
    address private meterA;
    address private meterB;
    MockUSDC private token;
    DeliveryChannel private channel;

    function setUp() public {
        buyerA = vm.addr(BUYER_A_KEY);
        buyerB = vm.addr(BUYER_B_KEY);
        meterA = vm.addr(METER_A_KEY);
        meterB = vm.addr(METER_B_KEY);
        token = new MockUSDC();
        channel = new DeliveryChannel(ChannelToken(address(token)));
    }

    function _sign(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _openAs(
        address buyerAddr,
        bytes32 salt,
        address provider,
        address meterAddr,
        bytes32 reader,
        uint64 deadline,
        uint32[4] memory rates,
        uint8 authMode,
        uint128 deposit
    ) private returns (bytes32 ch) {
        token.mint(buyerAddr, deposit);
        vm.startPrank(buyerAddr);
        token.approve(address(channel), deposit);
        ch = channel.open(salt, BilateralChannel.Terms(provider, meterAddr, reader, deadline, rates, authMode), deposit);
        vm.stopPrank();
    }

    function _makeEntry(
        bytes32 ch,
        bytes32 job,
        uint32[4] memory counts,
        uint128 ceiling,
        uint64 validUntil,
        uint256 buyerKey,
        uint256 meterKey,
        bytes memory encrypted,
        bytes32 release
    ) private view returns (DeliveryChannel.Entry memory e) {
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: job,
            counters: counts,
            packageHash: keccak256(encrypted),
            releaseHash: keccak256(abi.encodePacked(release))
        });
        e = DeliveryChannel.Entry({
            channel: ch,
            ceiling: ceiling,
            validUntil: validUntil,
            voucher: _sign(buyerKey, channel.voucherDigest(ch, job, ceiling, validUntil)),
            receipt: receipt,
            witness: _sign(meterKey, channel.receiptDigest(ch, receipt)),
            encrypted: encrypted,
            release: release
        });
    }

    function _claimEntry(DeliveryChannel.Entry memory e) private {
        channel.claim(
            e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release
        );
    }

    // -------------------------------------------------------------------------
    // 1. Pricing & Caps Fuzz Test
    // -------------------------------------------------------------------------

    struct PricingCtx {
        uint64 deadline;
        address provider;
        address otherProvider;
        uint256 meterKey;
        uint256 otherMeterKey;
        address meterAddr;
        address otherMeterAddr;
        bytes32 ch1;
        uint128 expected;
        uint128 deposit2;
    }

    function testFuzz_PricingAndCaps(
        uint32[4] memory counts,
        uint32[4] memory rates,
        uint128 deposit,
        uint128 ceiling,
        uint8 providerSeed
    ) public {
        if (deposit == 0) deposit = 1;
        PricingCtx memory ctx;
        ctx.deadline = uint64(block.timestamp + 1_000);

        bool useA = providerSeed % 2 == 0;
        ctx.provider = useA ? PROVIDER_A : PROVIDER_B;
        ctx.otherProvider = useA ? PROVIDER_B : PROVIDER_A;
        ctx.meterKey = useA ? METER_A_KEY : METER_B_KEY;
        ctx.otherMeterKey = useA ? METER_B_KEY : METER_A_KEY;
        ctx.meterAddr = useA ? meterA : meterB;
        ctx.otherMeterAddr = useA ? meterB : meterA;

        ctx.ch1 = _openAs(
            buyerA,
            bytes32("pricing-1"),
            ctx.provider,
            ctx.meterAddr,
            READER_A,
            ctx.deadline,
            rates,
            channel.AUTH_EOA_ONLY(),
            deposit
        );

        uint256 rawSum = uint256(counts[0]) * uint256(rates[0]) + uint256(counts[1]) * uint256(rates[1])
            + uint256(counts[2]) * uint256(rates[2]) + uint256(counts[3]) * uint256(rates[3]);
        ctx.expected = uint128(rawSum / 1_000_000);

        DeliveryChannel.Entry memory e1 = _makeEntry(
            ctx.ch1, bytes32("job-raw"), counts, ceiling, ctx.deadline, BUYER_A_KEY, ctx.meterKey, new bytes(64), RELEASE
        );

        if (ctx.expected == 0 || ctx.expected > ceiling || ceiling > deposit) {
            vm.expectRevert(BilateralChannel.CapExceeded.selector);
            _claimEntry(e1);
            require(channel.state(ctx.ch1).spent == 0, "rejected claim must not spend");
            require(channel.credit(ctx.provider) == 0, "rejected claim must not credit");
            require(!channel.paidJob(ctx.ch1, bytes32("job-raw")), "rejected job must remain unpaid");
        } else {
            _claimEntry(e1);
            require(channel.state(ctx.ch1).spent == ctx.expected, "spent must equal floored actual");
            require(channel.credit(ctx.provider) == ctx.expected, "credit must equal floored actual");
            require(channel.paidJob(ctx.ch1, bytes32("job-raw")), "valid job must be paid");
        }

        // Second channel on the alternate provider explicitly verifies exact boundaries every run.
        ctx.deposit2 = ctx.expected > 0 ? ctx.expected : 1;
        bytes32 ch2 = _checkPricingBoundaries(
            counts, rates, ctx.deposit2, ctx.deadline, ctx.otherProvider, ctx.otherMeterAddr, ctx.otherMeterKey, ctx.expected
        );

        // Exact conservation across both channels and both providers
        uint256 activeRemaining =
            uint256(deposit - channel.state(ctx.ch1).spent) + uint256(ctx.deposit2 - channel.state(ch2).spent);
        uint256 totalCredits = channel.credit(ctx.provider) + channel.credit(ctx.otherProvider);
        require(
            token.balanceOf(address(channel)) == activeRemaining + totalCredits,
            "escrow conservation failed in pricing fuzz"
        );
    }

    function _checkPricingBoundaries(
        uint32[4] memory counts,
        uint32[4] memory rates,
        uint128 deposit2,
        uint64 deadline,
        address otherProvider,
        address otherMeterAddr,
        uint256 otherMeterKey,
        uint128 expected
    ) private returns (bytes32 ch2) {
        ch2 = _openAs(
            buyerB,
            bytes32("pricing-2"),
            otherProvider,
            otherMeterAddr,
            READER_B,
            deadline,
            rates,
            channel.AUTH_EOA_ONLY(),
            deposit2
        );

        // Zero-charge rejection (counters all zero -> actual == 0 -> CapExceeded)
        DeliveryChannel.Entry memory eZero = _makeEntry(
            ch2,
            bytes32("job-zero"),
            [uint32(0), 0, 0, 0],
            deposit2,
            deadline,
            BUYER_B_KEY,
            otherMeterKey,
            new bytes(64),
            RELEASE
        );
        vm.expectRevert(BilateralChannel.CapExceeded.selector);
        _claimEntry(eZero);

        if (expected > 0) {
            // Over-ceiling rejection (actual == expected > ceiling == expected - 1)
            DeliveryChannel.Entry memory eOverCeil = _makeEntry(
                ch2,
                bytes32("job-over-ceil"),
                counts,
                expected - 1,
                deadline,
                BUYER_B_KEY,
                otherMeterKey,
                new bytes(64),
                RELEASE
            );
            vm.expectRevert(BilateralChannel.CapExceeded.selector);
            _claimEntry(eOverCeil);

            // Over-remaining-deposit rejection (ceiling == expected + 1 > deposit2 == expected)
            DeliveryChannel.Entry memory eOverDep = _makeEntry(
                ch2,
                bytes32("job-over-dep"),
                counts,
                expected + 1,
                deadline,
                BUYER_B_KEY,
                otherMeterKey,
                new bytes(64),
                RELEASE
            );
            vm.expectRevert(BilateralChannel.CapExceeded.selector);
            _claimEntry(eOverDep);

            // Exact floor division acceptance (ceiling == expected == deposit2)
            DeliveryChannel.Entry memory eExact = _makeEntry(
                ch2,
                bytes32("job-exact"),
                counts,
                expected,
                deadline,
                BUYER_B_KEY,
                otherMeterKey,
                new bytes(64),
                RELEASE
            );
            _claimEntry(eExact);
            require(channel.state(ch2).spent == expected, "ch2 spent must equal exact floored value");
            require(channel.credit(otherProvider) == expected, "otherProvider credit must equal exact floored value");
            require(channel.paidJob(ch2, bytes32("job-exact")), "ch2 exact job must be paid");
        }
    }

    // -------------------------------------------------------------------------
    // 2. Mixed-Validity `settleMany` Fuzz Test
    // -------------------------------------------------------------------------

    struct MixCtx {
        uint64 deadline;
        uint128 channelDeposit;
        bytes32 chEoaA;
        bytes32 chEoaB;
        bytes32 ch1271A;
        bytes32 chGriefB;
        uint256 creditABefore;
        uint256 creditBBefore;
        uint256 escrowBefore;
        uint256 expectedAccepted;
        uint256 expectedCreditA;
        uint256 expectedCreditB;
    }

    function _setupMixCtx() private returns (MixCtx memory ctx, DeliveryChannel.Entry memory replayEntry) {
        ctx.deadline = uint64(block.timestamp + 1_000);
        ctx.channelDeposit = 10_000_000;

        FuzzERC1271Wallet wallet = new FuzzERC1271Wallet(vm.addr(WALLET_OWNER_KEY));
        FuzzGasGriefingWallet griefer = new FuzzGasGriefingWallet();

        ctx.chEoaA = _openAs(
            buyerA,
            bytes32("mix-eoa-a"),
            PROVIDER_A,
            meterA,
            READER_A,
            ctx.deadline,
            defaultRates,
            channel.AUTH_EOA_ONLY(),
            ctx.channelDeposit
        );
        ctx.chEoaB = _openAs(
            buyerB,
            bytes32("mix-eoa-b"),
            PROVIDER_B,
            meterB,
            READER_B,
            ctx.deadline,
            defaultRates,
            channel.AUTH_EOA_ONLY(),
            ctx.channelDeposit
        );
        ctx.ch1271A = _openAs(
            address(wallet),
            bytes32("mix-1271-a"),
            PROVIDER_A,
            meterA,
            READER_A,
            ctx.deadline,
            defaultRates,
            channel.AUTH_EIP1271(),
            ctx.channelDeposit
        );
        ctx.chGriefB = _openAs(
            address(griefer),
            bytes32("mix-grief-b"),
            PROVIDER_B,
            meterB,
            READER_B,
            ctx.deadline,
            defaultRates,
            channel.AUTH_EIP1271(),
            ctx.channelDeposit
        );

        // Pre-settle one job so replay scenarios are always valid even at index 0.
        replayEntry = _makeEntry(
            ctx.chEoaA,
            bytes32("pre-settled"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            ctx.deadline,
            BUYER_A_KEY,
            METER_A_KEY,
            new bytes(64),
            RELEASE
        );
        _claimEntry(replayEntry);

        ctx.creditABefore = channel.credit(PROVIDER_A);
        ctx.creditBBefore = channel.credit(PROVIDER_B);
        ctx.escrowBefore = token.balanceOf(address(channel));
    }

    function testFuzz_SettleManyMixedValidity(
        uint8 batchLenSeed,
        uint256 scenarioMask,
        uint16[16] memory countsSeed
    ) public {
        uint256 batchLen = (uint256(batchLenSeed) % 16) + 1;
        (MixCtx memory ctx, DeliveryChannel.Entry memory replayEntry) = _setupMixCtx();
        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](batchLen);

        for (uint256 i; i < batchLen; ++i) {
            uint256 kind = uint256(keccak256(abi.encode(scenarioMask, i))) % 7;
            uint32 visible = uint32(countsSeed[i]) + 1;
            uint128 actual = uint128((uint256(visible) * 1_200_000) / 1_000_000);
            uint128 ceiling = actual + 100;
            bytes32 job = bytes32(i + 1);
            bytes32 rel = keccak256(abi.encode("rel", i, scenarioMask));

            if (kind == 0) {
                entries[i] = _makeEntry(
                    ctx.chEoaA, job, [uint32(0), 0, visible, 0], ceiling, ctx.deadline, BUYER_A_KEY, METER_A_KEY, new bytes(64), rel
                );
                replayEntry = entries[i];
                ++ctx.expectedAccepted;
                ctx.expectedCreditA += actual;
            } else if (kind == 1) {
                entries[i] = _makeEntry(
                    ctx.chEoaB, job, [uint32(0), 0, visible, 0], ceiling, ctx.deadline, BUYER_B_KEY, METER_B_KEY, new bytes(64), rel
                );
                replayEntry = entries[i];
                ++ctx.expectedAccepted;
                ctx.expectedCreditB += actual;
            } else if (kind == 2) {
                entries[i] = _makeEntry(
                    ctx.ch1271A,
                    job,
                    [uint32(0), 0, visible, 0],
                    ceiling,
                    ctx.deadline,
                    WALLET_OWNER_KEY,
                    METER_A_KEY,
                    new bytes(64),
                    rel
                );
                replayEntry = entries[i];
                ++ctx.expectedAccepted;
                ctx.expectedCreditA += actual;
            } else if (kind == 3) {
                entries[i] = _makeEntry(
                    ctx.chEoaA,
                    job,
                    [uint32(0), 0, visible, 0],
                    ceiling,
                    uint64(block.timestamp),
                    BUYER_A_KEY,
                    METER_A_KEY,
                    new bytes(64),
                    rel
                );
            } else if (kind == 4) {
                entries[i] = _makeEntry(
                    ctx.chEoaB, job, [uint32(0), 0, visible, 0], ceiling, ctx.deadline, BUYER_B_KEY, METER_B_KEY, new bytes(64), rel
                );
                entries[i].release = keccak256(abi.encodePacked(rel, "corrupt"));
            } else if (kind == 5) {
                entries[i] = replayEntry;
            } else {
                entries[i] = _makeEntry(
                    ctx.chGriefB,
                    job,
                    [uint32(0), 0, visible, 0],
                    ceiling,
                    ctx.deadline,
                    BUYER_B_KEY,
                    METER_B_KEY,
                    new bytes(64),
                    rel
                );
            }
        }

        vm.recordLogs();
        uint256 accepted = channel.settleMany(entries);
        FuzzVm.Log[] memory logs = vm.getRecordedLogs();

        uint256 skippedCount;
        bytes32 skippedTopic = DeliveryChannel.Skipped.selector;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(channel) && logs[i].topics.length > 0 && logs[i].topics[0] == skippedTopic) {
                ++skippedCount;
            }
        }

        require(accepted == ctx.expectedAccepted, "accepted count mismatch");
        require(skippedCount == batchLen - ctx.expectedAccepted, "Skipped event count mismatch");
        require(channel.credit(PROVIDER_A) == ctx.creditABefore + ctx.expectedCreditA, "PROVIDER_A credit mismatch");
        require(channel.credit(PROVIDER_B) == ctx.creditBBefore + ctx.expectedCreditB, "PROVIDER_B credit mismatch");

        uint256 activeRemaining = uint256(ctx.channelDeposit - channel.state(ctx.chEoaA).spent)
            + uint256(ctx.channelDeposit - channel.state(ctx.chEoaB).spent)
            + uint256(ctx.channelDeposit - channel.state(ctx.ch1271A).spent)
            + uint256(ctx.channelDeposit - channel.state(ctx.chGriefB).spent);
        uint256 totalCredits = channel.credit(PROVIDER_A) + channel.credit(PROVIDER_B);
        require(token.balanceOf(address(channel)) == ctx.escrowBefore, "escrow balance must not change during settleMany");
        require(
            token.balanceOf(address(channel)) == activeRemaining + totalCredits,
            "escrow conservation failed in settleMany"
        );
    }

    // -------------------------------------------------------------------------
    // 3. Close & Withdraw Lifecycle Fuzz Test
    // -------------------------------------------------------------------------

    struct LifeCtx {
        uint64 deadline;
        uint32 visible;
        uint128 actual;
        uint128 deposit;
        address provider;
        uint256 meterKey;
        address meterAddr;
        address buyerAddr;
        uint256 buyerSignKey;
        uint8 authMode;
        bytes32 ch;
    }

    function testFuzz_CloseAndWithdrawLifecycle(
        uint128 extraDepositRaw,
        uint16 visibleTokensRaw,
        uint32 durationRaw,
        bool useEIP1271,
        uint8 providerSeed
    ) public {
        LifeCtx memory ctx;
        ctx.deadline = uint64(block.timestamp + uint64(durationRaw % 1_000_000) + 2);
        ctx.visible = uint32(visibleTokensRaw) + 1;
        ctx.actual = uint128((uint256(ctx.visible) * 1_200_000) / 1_000_000);
        ctx.deposit = ctx.actual + (extraDepositRaw % 1_000_000);

        ctx.provider = providerSeed % 2 == 0 ? PROVIDER_A : PROVIDER_B;
        ctx.meterKey = providerSeed % 2 == 0 ? METER_A_KEY : METER_B_KEY;
        ctx.meterAddr = providerSeed % 2 == 0 ? meterA : meterB;

        if (useEIP1271) {
            FuzzERC1271Wallet wallet = new FuzzERC1271Wallet(vm.addr(WALLET_OWNER_KEY));
            ctx.buyerAddr = address(wallet);
            ctx.buyerSignKey = WALLET_OWNER_KEY;
            ctx.authMode = channel.AUTH_EIP1271();
        } else {
            ctx.buyerAddr = buyerA;
            ctx.buyerSignKey = BUYER_A_KEY;
            ctx.authMode = channel.AUTH_EOA_ONLY();
        }

        ctx.ch = _openAs(
            ctx.buyerAddr,
            bytes32("lifecycle"),
            ctx.provider,
            ctx.meterAddr,
            READER_A,
            ctx.deadline,
            defaultRates,
            ctx.authMode,
            ctx.deposit
        );

        // Partial (or full) spend before deadline
        DeliveryChannel.Entry memory e = _makeEntry(
            ctx.ch,
            bytes32("life-job"),
            [uint32(0), 0, ctx.visible, 0],
            ctx.deposit,
            ctx.deadline,
            ctx.buyerSignKey,
            ctx.meterKey,
            new bytes(64),
            RELEASE
        );
        _claimEntry(e);
        require(channel.state(ctx.ch).spent == ctx.actual, "partial spend mismatch");
        require(channel.credit(ctx.provider) == ctx.actual, "provider credit mismatch");

        // Warp to deadline - 1: close MUST revert
        vm.warp(ctx.deadline - 1);
        vm.expectRevert(BilateralChannel.ChannelActiveOrAbsent.selector);
        channel.close(ctx.ch);

        // Warp to deadline: close MUST succeed
        vm.warp(ctx.deadline);
        channel.close(ctx.ch);
        require(channel.state(ctx.ch).closed, "channel must be closed");
        require(channel.credit(ctx.buyerAddr) == ctx.deposit - ctx.actual, "buyer refund credit mismatch");

        // Double-close MUST revert
        vm.expectRevert(BilateralChannel.ChannelActiveOrAbsent.selector);
        channel.close(ctx.ch);

        // Provider withdraws exact spent amount
        vm.prank(ctx.provider);
        channel.withdraw();
        require(token.balanceOf(ctx.provider) == ctx.actual, "provider withdrawn balance mismatch");
        require(channel.credit(ctx.provider) == 0, "provider credit not zeroed");

        vm.prank(ctx.provider);
        vm.expectRevert(BilateralChannel.NothingToWithdraw.selector);
        channel.withdraw();

        // Buyer withdraws exact unused deposit (or reverts if fully spent)
        uint128 unused = ctx.deposit - ctx.actual;
        if (unused > 0) {
            vm.prank(ctx.buyerAddr);
            channel.withdraw();
            require(token.balanceOf(ctx.buyerAddr) == unused, "buyer withdrawn balance mismatch");
            require(channel.credit(ctx.buyerAddr) == 0, "buyer credit not zeroed");
        } else {
            vm.prank(ctx.buyerAddr);
            vm.expectRevert(BilateralChannel.NothingToWithdraw.selector);
            channel.withdraw();
        }

        // Exact conservation: provider + buyer == deposit, escrow drained to 0
        require(token.balanceOf(ctx.provider) + token.balanceOf(ctx.buyerAddr) == ctx.deposit, "withdraw conservation failed");
        require(token.balanceOf(address(channel)) == 0, "escrow must be drained");
    }
}

// =============================================================================
// Deep Multi-Provider Stateful Invariant Suite
// =============================================================================

contract DeliveryChannelDeepHandler {
    FuzzVm private constant vm = FuzzVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant BUYER0_KEY = 0x3411;
    uint256 private constant BUYER1_KEY = 0x3412;
    uint256 private constant WALLET_OWNER_KEY = 0x3413;
    uint256 private constant METER0_KEY = 0x5181;
    uint256 private constant METER1_KEY = 0x5182;
    uint256 private constant MAX_CHANNELS = 16;

    MockUSDC public immutable token;
    DeliveryChannel public immutable channel;

    address[3] private buyers;
    address[2] private providers = [address(0x8181), address(0x9122)];
    address[2] private meters;
    bytes private delegatedRevCode;

    struct Tracked {
        bytes32 id;
        uint8 buyerIdx;
        uint8 providerIdx;
        uint8 meterIdx;
        uint8 authMode;
        uint64 deadline;
        uint128 deposited;
        uint128 spent;
        bool closed;
    }

    Tracked[] private tracked;
    mapping(bytes32 => mapping(bytes32 => bool)) private consumed;
    uint256 private totalMinted;
    uint256 private saltNonce;

    constructor() {
        token = new MockUSDC();
        channel = new DeliveryChannel(ChannelToken(address(token)));

        buyers[0] = vm.addr(BUYER0_KEY);
        buyers[1] = vm.addr(BUYER1_KEY);
        buyers[2] = address(new FuzzERC1271Wallet(vm.addr(WALLET_OWNER_KEY)));

        meters[0] = vm.addr(METER0_KEY);
        meters[1] = vm.addr(METER1_KEY);

        delegatedRevCode = address(new FuzzRevertingWallet()).code;

        // Seed 3 initial channels covering both EOA buyers (including buyer[1] for EIP-7702)
        // and the EIP-1271 smart-contract wallet buyer across both providers and meters.
        _openInternal(0, 0, 0, 500, 120);
        _openInternal(1, 1, 1, 500, 150);
        _openInternal(2, 0, 1, 500, 180);
    }

    function _buyerKey(uint8 bIdx) private pure returns (uint256) {
        if (bIdx == 0) return BUYER0_KEY;
        if (bIdx == 1) return BUYER1_KEY;
        return WALLET_OWNER_KEY;
    }

    function _meterKey(uint8 mIdx) private pure returns (uint256) {
        return mIdx == 0 ? METER0_KEY : METER1_KEY;
    }

    function _sign(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _openInternal(uint8 bIdx, uint8 pIdx, uint8 mIdx, uint128 deposit, uint64 duration) private {
        address b = buyers[bIdx];
        uint8 authMode = bIdx == 2 ? channel.AUTH_EIP1271() : channel.AUTH_EOA_ONLY();
        // An EOA that currently has EIP-7702 delegated code cannot open a new AUTH_EOA_ONLY channel.
        if (authMode == channel.AUTH_EOA_ONLY() && b.code.length != 0) return;

        uint64 dl = uint64(block.timestamp + duration);
        BilateralChannel.Terms memory t = BilateralChannel.Terms({
            provider: providers[pIdx],
            meter: meters[mIdx],
            reader: bytes32(uint256(7 + bIdx)),
            deadline: dl,
            rates: [uint32(0), 0, 1_200_000, 0],
            authMode: authMode
        });

        token.mint(b, deposit);
        totalMinted += deposit;

        vm.startPrank(b);
        token.approve(address(channel), deposit);
        bytes32 id = channel.open(bytes32(++saltNonce), t, deposit);
        vm.stopPrank();

        tracked.push(
            Tracked({
                id: id,
                buyerIdx: bIdx,
                providerIdx: pIdx,
                meterIdx: mIdx,
                authMode: authMode,
                deadline: dl,
                deposited: deposit,
                spent: 0,
                closed: false
            })
        );
    }

    function open(uint8 buyerSeed, uint8 providerSeed, uint8 meterSeed, uint16 depositSeed, uint16 durationSeed)
        external
    {
        if (tracked.length >= MAX_CHANNELS) return;
        uint8 bIdx = buyerSeed % 3;
        uint8 pIdx = providerSeed % 2;
        uint8 mIdx = meterSeed % 2;
        uint128 deposit = uint128(depositSeed % 5_000) + 100;
        uint64 duration = uint64(durationSeed % 400) + 30;
        _openInternal(bIdx, pIdx, mIdx, deposit, duration);
    }

    function claim(uint8 chanSeed, uint8 jobNum, uint16 countSeed, uint16 ceilingSeed) external {
        Tracked storage tr = tracked[chanSeed % tracked.length];
        bytes32 job = bytes32(uint256(jobNum % 16) + 1);
        uint32 visible = uint32(countSeed % 100) + 1;
        uint128 actual = uint128((uint256(visible) * 1_200_000) / 1_000_000);
        uint128 remaining = tr.deposited - tr.spent;

        if (tr.closed || block.timestamp >= tr.deadline || consumed[tr.id][job] || actual == 0 || actual > remaining) {
            return;
        }

        uint128 headroom = remaining - actual;
        uint128 ceiling = actual + (uint128(ceilingSeed) % (headroom + 1));

        bytes memory encrypted = new bytes(64);
        bytes32 release = keccak256(abi.encode("claim", tr.id, job, visible));
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: job,
            counters: [uint32(0), 0, visible, 0],
            packageHash: keccak256(encrypted),
            releaseHash: keccak256(abi.encodePacked(release))
        });

        bytes memory voucherSig = _sign(_buyerKey(tr.buyerIdx), channel.voucherDigest(tr.id, job, ceiling, tr.deadline));
        bytes memory witnessSig = _sign(_meterKey(tr.meterIdx), channel.receiptDigest(tr.id, receipt));

        channel.claim(tr.id, ceiling, tr.deadline, voucherSig, receipt, witnessSig, encrypted, release);
        tr.spent += actual;
        consumed[tr.id][job] = true;

        require(channel.paidJob(tr.id, job), "direct claim paidJob mismatch");
        require(channel.state(tr.id).spent == tr.spent, "direct claim spent mismatch");
    }

    function _buildBatchEntry(
        uint256 k,
        uint8 chanSeed,
        uint8 jobBase,
        uint16 countSeed,
        uint16 ceilingSeed,
        uint8 corruptMask
    ) private returns (DeliveryChannel.Entry memory entry, bool payableNow) {
        Tracked storage tr = tracked[(uint256(chanSeed) + k) % tracked.length];
        bytes32 job = bytes32(uint256((uint256(jobBase) + k) % 16) + 1);
        uint32 visible = uint32((uint256(countSeed) + k * 7) % 100);
        uint128 ceiling = uint128((uint256(ceilingSeed) + k * 13) % 200);
        bool corruptRelease = ((corruptMask >> k) & 1) != 0;
        uint64 validUntil = (((corruptMask >> (k + 4)) & 1) != 0) ? uint64(block.timestamp) : tr.deadline;

        bytes memory encrypted = new bytes(64);
        bytes32 release = keccak256(abi.encode("batch", tr.id, job, visible, k));
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: job,
            counters: [uint32(0), 0, visible, 0],
            packageHash: keccak256(encrypted),
            releaseHash: keccak256(abi.encodePacked(release))
        });

        entry = DeliveryChannel.Entry({
            channel: tr.id,
            ceiling: ceiling,
            validUntil: validUntil,
            voucher: _sign(_buyerKey(tr.buyerIdx), channel.voucherDigest(tr.id, job, ceiling, validUntil)),
            receipt: receipt,
            witness: _sign(_meterKey(tr.meterIdx), channel.receiptDigest(tr.id, receipt)),
            encrypted: encrypted,
            release: corruptRelease ? bytes32(0) : release
        });

        uint128 actual = uint128((uint256(visible) * 1_200_000) / 1_000_000);
        payableNow = !tr.closed && block.timestamp < validUntil && validUntil <= tr.deadline && !corruptRelease
            && !consumed[tr.id][job] && actual > 0 && actual <= ceiling && ceiling <= tr.deposited - tr.spent;

        if (payableNow) {
            tr.spent += actual;
            consumed[tr.id][job] = true;
        }
    }

    function settleMany(
        uint8 chanSeed,
        uint8 batchSizeSeed,
        uint8 jobBase,
        uint16 countSeed,
        uint16 ceilingSeed,
        uint8 corruptMask
    ) external {
        uint256 batchSize = (uint256(batchSizeSeed) % 4) + 1;
        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](batchSize);
        uint256 expectedAccepted;

        for (uint256 k; k < batchSize; ++k) {
            bool ok;
            (entries[k], ok) = _buildBatchEntry(k, chanSeed, jobBase, countSeed, ceilingSeed, corruptMask);
            if (ok) ++expectedAccepted;
        }

        uint256 accepted = channel.settleMany(entries);
        require(accepted == expectedAccepted, "deep settleMany accepted mismatch");
    }

    function close(uint8 chanSeed) external {
        Tracked storage tr = tracked[chanSeed % tracked.length];
        if (!tr.closed && block.timestamp >= tr.deadline) {
            channel.close(tr.id);
            tr.closed = true;
        }
    }

    function withdraw(uint8 partySeed) external {
        uint256 p = partySeed % 5;
        address party = p < 3 ? buyers[p] : providers[p - 3];
        if (channel.credit(party) > 0) {
            vm.prank(party);
            channel.withdraw();
        }
    }

    function warp(uint16 seconds_) external {
        vm.warp(block.timestamp + (uint256(seconds_) % 120));
    }

    /// @notice Simulates EIP-7702 code delegation (and undelegation) on AUTH_EOA_ONLY buyer[1].
    ///         Existing AUTH_EOA_ONLY channels for buyer[1] must continue settling via strict ECDSA.
    function etchEIP7702(bool delegate) external {
        if (delegate) {
            vm.etch(buyers[1], delegatedRevCode);
        } else {
            vm.etch(buyers[1], hex"");
        }
    }

    function verify() external view {
        uint256 totalActiveRemainingDeposits;
        for (uint256 i; i < tracked.length; ++i) {
            Tracked storage tr = tracked[i];
            BilateralChannel.Channel memory c = channel.state(tr.id);
            require(c.deposited == tr.deposited, "deposited mismatch");
            require(c.spent == tr.spent, "spent mismatch");
            require(c.closed == tr.closed, "closed mismatch");
            require(c.spent <= c.deposited, "spent exceeds deposited");
            if (!c.closed) {
                totalActiveRemainingDeposits += uint256(c.deposited - c.spent);
            }
        }

        uint256 totalUnclaimedCredits = channel.credit(buyers[0]) + channel.credit(buyers[1]) + channel.credit(buyers[2])
            + channel.credit(providers[0]) + channel.credit(providers[1]);

        uint256 totalPartyBalances = token.balanceOf(buyers[0]) + token.balanceOf(buyers[1]) + token.balanceOf(buyers[2])
            + token.balanceOf(providers[0]) + token.balanceOf(providers[1]);

        uint256 escrowBalance = token.balanceOf(address(channel));
        require(
            escrowBalance == totalActiveRemainingDeposits + totalUnclaimedCredits,
            "escrow != activeRemainingDeposits + unclaimedCredits"
        );
        require(escrowBalance + totalPartyBalances == totalMinted, "total supply conservation failed");
    }
}

contract DeliveryChannelDeepInvariant {
    DeliveryChannelDeepHandler private handler;

    function setUp() public {
        handler = new DeliveryChannelDeepHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_conservationAndChannelBounds() public view {
        handler.verify();
    }
}
