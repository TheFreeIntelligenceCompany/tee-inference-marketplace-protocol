// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BilateralChannel, ChannelToken, IERC1271} from "../src/BilateralChannel.sol";
import {DeliveryChannel} from "../src/DeliveryChannel.sol";
import {MockUSDC} from "./MockUSDC.sol";

interface Vm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter)
        external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
}

/// @dev USDT-style token whose transfer/transferFrom return no data.
contract USDTStyleToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// @dev Fee-on-transfer token that delivers 1 unit less than requested.
contract FeeOnTransferToken is ChannelToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount > 0 ? amount - 1 : 0;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount > 0 ? amount - 1 : 0;
        return true;
    }
}

/// @dev Token that returns `false` on transfer/transferFrom without reverting.
contract FalseReturnToken is ChannelToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) external pure returns (bool) {
        return false;
    }
}

/// @dev USDC-style token that can blacklist recipient addresses.
contract BlacklistableToken is ChannelToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blacklisted;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function setBlacklisted(address account, bool status) external {
        blacklisted[account] = status;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(!blacklisted[to], "blacklisted");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(!blacklisted[from] && !blacklisted[to], "blacklisted");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @dev Smart contract buyer wallet implementing EIP-1271.
contract MockERC1271Wallet is IERC1271 {
    bytes4 private constant MAGIC = 0x1626ba7e;
    address public owner;
    bool public active = true;

    constructor(address owner_) {
        owner = owner_;
    }

    function setActive(bool active_) external {
        active = active_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (!active || signature.length != 65) return 0xffffffff;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (ecrecover(hash, v, r, s) == owner) return MAGIC;
        return 0xffffffff;
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }

    function withdrawFrom(DeliveryChannel dc) external {
        dc.withdraw();
    }
}

/// @dev EIP-1271 wallet that always reverts inside isValidSignature.
contract RevertingERC1271Wallet is IERC1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        revert("wallet error");
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }
}

/// @dev Malicious EIP-1271 wallet that burns all forwarded gas in an infinite loop.
contract GasGriefingERC1271Wallet is IERC1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        uint256 x = 1;
        while (true) {
            x = uint256(keccak256(abi.encodePacked(x)));
        }
        return bytes4(uint32(x));
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }
}

/// @dev Malicious EIP-1271 wallet that returns an oversized 64 KiB return-bomb payload.
contract ReturnBombERC1271Wallet is IERC1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        assembly {
            return(0, 65536)
        }
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }
}

/// @dev Honest EIP-1271 wallet that consumes ~65k gas (within the 100k batch cap) before approving.
contract NearCapERC1271Wallet is IERC1271 {
    bytes4 private constant MAGIC = 0x1626ba7e;

    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        uint256 startGas = gasleft();
        bytes32 acc = hash;
        uint256 i;
        while (startGas - gasleft() < 65_000) {
            acc = keccak256(abi.encodePacked(acc, i));
            unchecked {
                ++i;
            }
        }
        if (acc != bytes32(0)) return MAGIC;
        return MAGIC;
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }
}

/// @dev Honest EIP-1271 wallet that consumes ~95k gas (near the 100k batch cap) before approving.
contract Cold95kERC1271Wallet is IERC1271 {
    bytes4 private constant MAGIC = 0x1626ba7e;

    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        uint256 startGas = gasleft();
        bytes32 acc = hash;
        uint256 i;
        while (startGas - gasleft() < 95_000) {
            acc = keccak256(abi.encodePacked(acc, i));
            unchecked {
                ++i;
            }
        }
        if (acc != bytes32(0)) return MAGIC;
        return MAGIC;
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }
}

/// @dev Honest EIP-1271 wallet that requires >100k gas (exceeds batch cap, succeeds via direct claim).
contract HighGasHonestERC1271Wallet is IERC1271 {
    bytes4 private constant MAGIC = 0x1626ba7e;

    function isValidSignature(bytes32 hash, bytes calldata) external pure returns (bytes4) {
        bytes32 acc = hash;
        for (uint256 i; i < 600; ++i) {
            acc = keccak256(abi.encodePacked(acc, i));
        }
        if (acc != bytes32(0)) return MAGIC;
        return MAGIC;
    }

    function approveAndOpen(
        MockUSDC token,
        DeliveryChannel dc,
        bytes32 salt,
        BilateralChannel.Terms calldata terms,
        uint128 deposit
    ) external returns (bytes32) {
        token.approve(address(dc), deposit);
        return dc.open(salt, terms, deposit);
    }
}

/// @dev Test-only nested call forwarder (outer calldata is 4 bytes).
contract ForwardClaim {
    address private immutable target;
    bytes private data;

    constructor(address target_, bytes memory data_) {
        target = target_;
        data = data_;
    }

    function relay() external {
        (bool accepted,) = target.call(data);
        require(accepted, "forward failed");
    }
}

/// @dev Exposes internal `billed` for direct pricing verification.
contract PricingProbe is DeliveryChannel {
    uint32[4] private prices = [uint32(300_000), 30_000, 1_200_000, 1_200_000];

    constructor() DeliveryChannel(ChannelToken(address(9))) {}

    function quote(uint32[4] calldata counts) external view returns (uint128) {
        return billed(counts, prices);
    }
}

contract DeliveryChannelTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 private constant BUYER_KEY = 0xB123;
    uint256 private constant METER_KEY = 0xABCD;
    uint256 private constant WALLET_OWNER_KEY = 0xC456;

    address private constant PROVIDER = address(0x1337);
    address private constant ALTERNATE = address(0xBABE);
    bytes32 private constant READER = bytes32(uint256(42));
    bytes32 private constant RELEASE = bytes32(uint256(266));

    address private buyer;
    address private meter;
    MockUSDC private token;
    DeliveryChannel private channel;
    uint64 private deadline;
    bytes32 private first;
    bytes32 private second;

    // Rates: [300_000, 30_000, 1_200_000, 1_200_000] micro-USDC per 1M tokens
    uint32[4] private defaultRates = [uint32(300_000), 30_000, 1_200_000, 1_200_000];

    function setUp() public {
        buyer = vm.addr(BUYER_KEY);
        meter = vm.addr(METER_KEY);
        token = new MockUSDC();
        channel = new DeliveryChannel(ChannelToken(address(token)));
        deadline = uint64(block.timestamp + 1_000);

        token.mint(buyer, 200_000);
        vm.startPrank(buyer);
        token.approve(address(channel), 200_000);
        first = channel.open(bytes32("A"), _terms(PROVIDER, meter), 100_000);
        second = channel.open(bytes32("B"), _terms(ALTERNATE, meter), 100_000);
        vm.stopPrank();
    }

    function _terms(address provider, address meterAddr) private view returns (BilateralChannel.Terms memory) {
        return BilateralChannel.Terms(provider, meterAddr, READER, deadline, defaultRates, 0);
    }

    function _termsWithAuth(address provider, address meterAddr, uint8 authMode)
        private
        view
        returns (BilateralChannel.Terms memory)
    {
        return BilateralChannel.Terms(provider, meterAddr, READER, deadline, defaultRates, authMode);
    }

    function _sign(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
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
        bytes memory voucherSig = _sign(buyerKey, channel.voucherDigest(ch, job, ceiling, validUntil));
        bytes memory witnessSig = _sign(meterKey, channel.receiptDigest(ch, receipt));
        e = DeliveryChannel.Entry({
            channel: ch,
            ceiling: ceiling,
            validUntil: validUntil,
            voucher: voucherSig,
            receipt: receipt,
            witness: witnessSig,
            encrypted: encrypted,
            release: release
        });
    }

    // -------------------------------------------------------------------------
    // Constructor & Open / Transfer Accounting
    // -------------------------------------------------------------------------

    function testConstructorRejectsZeroToken() public {
        vm.expectRevert(BilateralChannel.ZeroToken.selector);
        new DeliveryChannel(ChannelToken(address(0)));
    }

    function testOpenValidationAndExactTransferAccounting() public {
        BilateralChannel.Terms memory validTerms = _terms(PROVIDER, meter);

        // Duplicate channel
        vm.prank(buyer);
        vm.expectRevert(BilateralChannel.ChannelExists.selector);
        channel.open(bytes32("A"), validTerms, 100_000);

        // Zero provider / meter / reader
        vm.startPrank(buyer);
        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        channel.open(bytes32("zeroP"), _terms(address(0), meter), 100);

        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        channel.open(bytes32("zeroM"), _terms(PROVIDER, address(0)), 100);

        BilateralChannel.Terms memory zeroReader = _terms(PROVIDER, meter);
        zeroReader.reader = bytes32(0);
        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        channel.open(bytes32("zeroR"), zeroReader, 100);

        // Zero deposit / expired deadline
        vm.expectRevert(BilateralChannel.InvalidFunding.selector);
        channel.open(bytes32("zeroDep"), validTerms, 0);

        BilateralChannel.Terms memory expiredTerms = _terms(PROVIDER, meter);
        expiredTerms.deadline = uint64(block.timestamp);
        vm.expectRevert(BilateralChannel.InvalidFunding.selector);
        channel.open(bytes32("expired"), expiredTerms, 100);

        // Invalid authMode (> AUTH_EIP1271)
        vm.expectRevert(BilateralChannel.InvalidAuthMode.selector);
        channel.open(bytes32("badAuth"), _termsWithAuth(PROVIDER, meter, 2), 100);
        vm.stopPrank();

        // Fee-on-transfer token must revert with ShortFunding
        FeeOnTransferToken feeToken = new FeeOnTransferToken();
        DeliveryChannel feeChannel = new DeliveryChannel(feeToken);
        feeToken.mint(buyer, 1_000);
        vm.startPrank(buyer);
        feeToken.approve(address(feeChannel), 1_000);
        vm.expectRevert(BilateralChannel.ShortFunding.selector);
        feeChannel.open(bytes32("fee"), validTerms, 1_000);
        vm.stopPrank();

        // Token returning false must revert with TransferFailed
        FalseReturnToken falseToken = new FalseReturnToken();
        DeliveryChannel falseChannel = new DeliveryChannel(falseToken);
        falseToken.mint(buyer, 1_000);
        vm.prank(buyer);
        vm.expectRevert(BilateralChannel.TransferFailed.selector);
        falseChannel.open(bytes32("false"), validTerms, 1_000);
    }

    function testUSDTStyleNoReturnTokenFullLifecycle() public {
        USDTStyleToken usdt = new USDTStyleToken();
        DeliveryChannel dc = new DeliveryChannel(ChannelToken(address(usdt)));
        usdt.mint(buyer, 5_000);

        vm.startPrank(buyer);
        usdt.approve(address(dc), 5_000);
        bytes32 ch = dc.open(bytes32("usdt"), _terms(PROVIDER, meter), 5_000);
        vm.stopPrank();

        require(usdt.balanceOf(address(dc)) == 5_000, "usdt deposit");

        // 1,000 visible tokens @ 1,200,000 / 1e6 = 1,200 micro-USDC
        bytes memory pkg = new bytes(64);
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: bytes32("usdt-job"),
            counters: [uint32(0), 0, 1_000, 0],
            packageHash: keccak256(pkg),
            releaseHash: keccak256(abi.encodePacked(RELEASE))
        });
        bytes memory voucherSig = _sign(BUYER_KEY, dc.voucherDigest(ch, receipt.job, 2_000, deadline));
        bytes memory witnessSig = _sign(METER_KEY, dc.receiptDigest(ch, receipt));

        dc.claim(ch, 2_000, deadline, voucherSig, receipt, witnessSig, pkg, RELEASE);
        require(dc.credit(PROVIDER) == 1_200, "usdt provider credit");

        vm.warp(deadline);
        dc.close(ch);
        require(dc.credit(buyer) == 3_800, "usdt buyer refund");

        vm.prank(PROVIDER);
        dc.withdraw();
        vm.prank(buyer);
        dc.withdraw();

        require(usdt.balanceOf(address(dc)) == 0, "usdt escrow drained");
        require(usdt.balanceOf(PROVIDER) == 1_200 && usdt.balanceOf(buyer) == 3_800, "usdt balances");
    }

    // -------------------------------------------------------------------------
    // EIP-1271 Buyer Wallet & Strict EOA Meter
    // -------------------------------------------------------------------------

    function testEIP1271BuyerWalletAcceptedAndRevocationRejected() public {
        address walletOwner = vm.addr(WALLET_OWNER_KEY);
        MockERC1271Wallet wallet = new MockERC1271Wallet(walletOwner);
        token.mint(address(wallet), 10_000);

        // Contract wallet cannot open an AUTH_EOA_ONLY channel
        vm.expectRevert(BilateralChannel.InvalidAuthMode.selector);
        wallet.approveAndOpen(token, channel, bytes32("smart-eoa"), _terms(PROVIDER, meter), 10_000);

        bytes32 ch = wallet.approveAndOpen(
            token, channel, bytes32("smart"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );

        // Valid EIP-1271 buyer signature succeeds
        DeliveryChannel.Entry memory e1 = _makeEntry(
            ch, bytes32("j1"), [uint32(0), 0, 1_000, 0], 1_500, deadline, WALLET_OWNER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(e1.channel, e1.ceiling, e1.validUntil, e1.voucher, e1.receipt, e1.witness, e1.encrypted, e1.release);
        require(channel.state(ch).spent == 1_200, "1271 spent");

        // Wrong owner key fails EIP-1271 check
        DeliveryChannel.Entry memory eBadKey = _makeEntry(
            ch, bytes32("j2"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(
            eBadKey.channel,
            eBadKey.ceiling,
            eBadKey.validUntil,
            eBadKey.voucher,
            eBadKey.receipt,
            eBadKey.witness,
            eBadKey.encrypted,
            eBadKey.release
        );

        // Deactivated wallet returns bad magic -> InvalidAuthorization
        wallet.setActive(false);
        DeliveryChannel.Entry memory eRevoked = _makeEntry(
            ch, bytes32("j3"), [uint32(0), 0, 1_000, 0], 1_500, deadline, WALLET_OWNER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(
            eRevoked.channel,
            eRevoked.ceiling,
            eRevoked.validUntil,
            eRevoked.voucher,
            eRevoked.receipt,
            eRevoked.witness,
            eRevoked.encrypted,
            eRevoked.release
        );

        // Reverting EIP-1271 wallet cleanly reverts with InvalidAuthorization
        RevertingERC1271Wallet revWallet = new RevertingERC1271Wallet();
        token.mint(address(revWallet), 10_000);
        bytes32 chRev = revWallet.approveAndOpen(
            token, channel, bytes32("rev"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );
        DeliveryChannel.Entry memory eReverting = _makeEntry(
            chRev, bytes32("j4"), [uint32(0), 0, 1_000, 0], 1_500, deadline, WALLET_OWNER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(
            eReverting.channel,
            eReverting.ceiling,
            eReverting.validUntil,
            eReverting.voucher,
            eReverting.receipt,
            eReverting.witness,
            eReverting.encrypted,
            eReverting.release
        );
    }

    function testMeterStrictlyEOARejectsERC1271Contract() public {
        // Deploy an EIP-1271 wallet whose owner is METER_KEY and register the wallet as `terms.meter`.
        MockERC1271Wallet contractMeter = new MockERC1271Wallet(meter);
        token.mint(buyer, 10_000);
        vm.startPrank(buyer);
        token.approve(address(channel), 10_000);
        bytes32 ch = channel.open(bytes32("contract-meter"), _terms(PROVIDER, address(contractMeter)), 10_000);
        vm.stopPrank();

        // Even though contractMeter.isValidSignature would return 0x1626ba7e for METER_KEY,
        // BilateralChannel MUST verify `c.terms.meter` strictly via EOA ecrecover.
        DeliveryChannel.Entry memory e = _makeEntry(
            ch, bytes32("cm1"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidReceipt.selector);
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);
    }

    // -------------------------------------------------------------------------
    // Low-S Malleability & Signature Validation
    // -------------------------------------------------------------------------

    function testLowSMalleabilityAndMalformedSignaturesRejected() public {
        bytes32 job = bytes32("malleable");
        bytes memory pkg = new bytes(64);
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: job,
            counters: [uint32(0), 0, 1_000, 0],
            packageHash: keccak256(pkg),
            releaseHash: keccak256(abi.encodePacked(RELEASE))
        });

        bytes32 vDigest = channel.voucherDigest(first, job, 2_000, deadline);
        (uint8 vv, bytes32 vr, bytes32 vs) = vm.sign(BUYER_KEY, vDigest);
        bytes memory goodVoucher = abi.encodePacked(vr, vs, vv);
        bytes memory highSVoucher = abi.encodePacked(vr, bytes32(SECP256K1_N - uint256(vs)), vv == 27 ? uint8(28) : uint8(27));
        bytes memory badVVoucher = abi.encodePacked(vr, vs, uint8(29));
        bytes memory shortVoucher = abi.encodePacked(vr, vs);

        bytes32 rDigest = channel.receiptDigest(first, receipt);
        (uint8 rv, bytes32 rr, bytes32 rs) = vm.sign(METER_KEY, rDigest);
        bytes memory goodWitness = abi.encodePacked(rr, rs, rv);
        bytes memory highSWitness = abi.encodePacked(rr, bytes32(SECP256K1_N - uint256(rs)), rv == 27 ? uint8(28) : uint8(27));
        bytes memory zeroSWitness = abi.encodePacked(rr, bytes32(0), rv);

        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(first, 2_000, deadline, highSVoucher, receipt, goodWitness, pkg, RELEASE);

        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(first, 2_000, deadline, badVVoucher, receipt, goodWitness, pkg, RELEASE);

        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(first, 2_000, deadline, shortVoucher, receipt, goodWitness, pkg, RELEASE);

        vm.expectRevert(BilateralChannel.InvalidReceipt.selector);
        channel.claim(first, 2_000, deadline, goodVoucher, receipt, highSWitness, pkg, RELEASE);

        vm.expectRevert(BilateralChannel.InvalidReceipt.selector);
        channel.claim(first, 2_000, deadline, goodVoucher, receipt, zeroSWitness, pkg, RELEASE);

        // Canonical low-s signatures succeed
        channel.claim(first, 2_000, deadline, goodVoucher, receipt, goodWitness, pkg, RELEASE);
        require(channel.paidJob(first, job), "canonical accepted");
    }

    // -------------------------------------------------------------------------
    // Deadline limit, payout to the contract, EIP-7702 buyers
    // -------------------------------------------------------------------------

    function testOpenRefusesDeadlineBeyondThirtyDays() public {
        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        uint64 latest = uint64(block.timestamp + 30 days);

        vm.startPrank(buyer);
        token.approve(address(channel), 2);
        token.mint(buyer, 2);
        terms.deadline = latest + 1;
        vm.expectRevert(BilateralChannel.InvalidFunding.selector);
        channel.open(bytes32("too-long"), terms, 1);
        // A deadline in milliseconds.
        terms.deadline = uint64((block.timestamp + 1 days) * 1_000);
        vm.expectRevert(BilateralChannel.InvalidFunding.selector);
        channel.open(bytes32("millis"), terms, 1);
        terms.deadline = latest;
        channel.open(bytes32("longest"), terms, 1);
        vm.stopPrank();
    }

    function testCreditCannotBeSentToTheContractItself() public {
        vm.warp(deadline);
        channel.close(first);
        uint256 credit = channel.credit(buyer);
        uint256 sigDeadline = block.timestamp + 300;
        bytes memory sig = _sign(BUYER_KEY, channel.withdrawToDigest(buyer, address(channel), 0, sigDeadline));

        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        vm.prank(buyer);
        channel.withdrawTo(address(channel));
        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        channel.withdrawToWithSig(buyer, address(channel), 0, sigDeadline, sig);
        require(channel.credit(buyer) == credit && credit != 0, "credit kept");
    }

    /// @dev Under EIP-7702 a delegated account's code is 0xef0100 and the delegate's address.
    function testEIP7702DelegatedBuyerOpensClaimsAndWithdraws() public {
        vm.etch(buyer, abi.encodePacked(hex"ef0100", address(new RevertingERC1271Wallet())));
        require(buyer.code.length == 23, "delegation designator");
        // The delegate's code is never asked for anything.
        vm.expectCall(buyer, "", 0);

        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        token.mint(buyer, 20_000);
        vm.startPrank(buyer);
        token.approve(address(channel), 10_000);
        bytes32 direct = channel.open(bytes32("7702"), terms, 10_000);
        vm.stopPrank();

        uint256 sigDeadline = block.timestamp + 300;
        bytes memory openSig = _sign(
            BUYER_KEY, channel.openChannelDigest(buyer, bytes32("7702-sig"), terms, 10_000, 0, sigDeadline)
        );
        vm.prank(buyer);
        token.approve(address(channel), 10_000);
        channel.openChannelWithPermit(
            buyer, bytes32("7702-sig"), terms, 10_000, 0, sigDeadline, openSig, sigDeadline, 27, 0, 0
        );

        DeliveryChannel.Entry memory e = _makeEntry(
            direct, bytes32("one"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);
        DeliveryChannel.Entry[] memory batch = new DeliveryChannel.Entry[](1);
        batch[0] = _makeEntry(
            direct, bytes32("two"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        require(channel.settleMany(batch) == 1, "batch claim");

        vm.warp(deadline);
        channel.close(direct);
        address recipient = address(0xCAFE);
        bytes memory wSig = _sign(BUYER_KEY, channel.withdrawToDigest(buyer, recipient, 0, block.timestamp));
        uint256 amount = channel.withdrawToWithSig(buyer, recipient, 0, block.timestamp, wSig);
        require(amount == 7_600 && token.balanceOf(recipient) == 7_600, "withdrawn by signature");
    }

    function testOnlyAnExactDelegationCountsAsAKey() public {
        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        // As long as a delegation, and one byte of ordinary code. EIP-3541 and Foundry refuse other 0xef code.
        bytes[2] memory codes = [abi.encodePacked(hex"600100", address(this)), bytes(hex"00")];
        for (uint256 i; i < codes.length; ++i) {
            vm.etch(buyer, codes[i]);
            vm.prank(buyer);
            vm.expectRevert(BilateralChannel.InvalidAuthMode.selector);
            channel.open(bytes32("not-7702"), terms, 1);
            vm.expectRevert(BilateralChannel.InvalidAuthMode.selector);
            channel.openChannelWithPermit(buyer, bytes32("not-7702"), terms, 1, 0, block.timestamp, "", 0, 27, 0, 0);
        }
    }

    // -------------------------------------------------------------------------
    // H-4 Regression: EIP-7702 Delegation TOCTOU Immunity
    // -------------------------------------------------------------------------

    function testH4AuthEOAOnlyIgnoresSubsequentEIP7702CodeDelegation() public {
        // `first` was opened in setUp() by EOA `buyer` with AUTH_EOA_ONLY.
        // Simulate EIP-7702 delegation deploying a reverting EIP-1271 contract at `buyer`.
        RevertingERC1271Wallet revWallet = new RevertingERC1271Wallet();
        vm.etch(buyer, address(revWallet).code);
        require(buyer.code.length > 0, "buyer must have delegated code");

        // Direct claim MUST still settle via strict ECDSA ecrecover without calling EIP-1271.
        DeliveryChannel.Entry memory eDirect = _makeEntry(
            first,
            bytes32("h4-direct"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(64),
            RELEASE
        );
        channel.claim(
            eDirect.channel,
            eDirect.ceiling,
            eDirect.validUntil,
            eDirect.voucher,
            eDirect.receipt,
            eDirect.witness,
            eDirect.encrypted,
            eDirect.release
        );
        require(channel.paidJob(first, bytes32("h4-direct")), "direct claim after 7702");

        // Batch settlement MUST also settle via strict ECDSA ecrecover.
        DeliveryChannel.Entry[] memory batch = new DeliveryChannel.Entry[](1);
        batch[0] = _makeEntry(
            first,
            bytes32("h4-batch"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(64),
            RELEASE
        );
        uint256 accepted = channel.settleMany(batch);
        require(accepted == 1 && channel.paidJob(first, bytes32("h4-batch")), "batch claim after 7702");

        // Now that `buyer` has code, opening a NEW AUTH_EOA_ONLY channel MUST revert.
        token.mint(buyer, 10_000);
        vm.startPrank(buyer);
        token.approve(address(channel), 10_000);
        vm.expectRevert(BilateralChannel.InvalidAuthMode.selector);
        channel.open(bytes32("h4-new-eoa"), _terms(PROVIDER, meter), 10_000);
        vm.stopPrank();

        // Conversely, an AUTH_EIP1271 channel on a codeless EOA MUST NOT fall back to ECDSA.
        uint256 freshKey = 0xE0A1;
        address freshEoa = vm.addr(freshKey);
        token.mint(freshEoa, 10_000);
        vm.startPrank(freshEoa);
        token.approve(address(channel), 10_000);
        bytes32 ch1271 = channel.open(
            bytes32("h4-1271-eoa"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );
        vm.stopPrank();

        DeliveryChannel.Entry memory e1271 = _makeEntry(
            ch1271,
            bytes32("h4-no-fallback"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            freshKey,
            METER_KEY,
            new bytes(64),
            RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(
            e1271.channel,
            e1271.ceiling,
            e1271.validUntil,
            e1271.voucher,
            e1271.receipt,
            e1271.witness,
            e1271.encrypted,
            e1271.release
        );
    }

    // -------------------------------------------------------------------------
    // Replay & Cross-Channel Isolation
    // -------------------------------------------------------------------------

    function testReplayAndCrossChannelHopRejected() public {
        bytes32 job = bytes32("replay-job");
        DeliveryChannel.Entry memory e1 = _makeEntry(
            first, job, [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(e1.channel, e1.ceiling, e1.validUntil, e1.voucher, e1.receipt, e1.witness, e1.encrypted, e1.release);

        // Same-channel replay rejected
        vm.expectRevert(BilateralChannel.InvalidOrPaidJob.selector);
        channel.claim(e1.channel, e1.ceiling, e1.validUntil, e1.voucher, e1.receipt, e1.witness, e1.encrypted, e1.release);

        // Zero job ID rejected
        DeliveryChannel.Entry memory eZero = _makeEntry(
            first, bytes32(0), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidOrPaidJob.selector);
        channel.claim(
            eZero.channel, eZero.ceiling, eZero.validUntil, eZero.voucher, eZero.receipt, eZero.witness, eZero.encrypted, eZero.release
        );

        // Cross-channel voucher hop rejected
        DeliveryChannel.Entry memory e2 = _makeEntry(
            second, job, [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.claim(second, e2.ceiling, e2.validUntil, e1.voucher, e2.receipt, e2.witness, e2.encrypted, e2.release);

        // Cross-channel receipt hop rejected
        vm.expectRevert(BilateralChannel.InvalidReceipt.selector);
        channel.claim(second, e2.ceiling, e2.validUntil, e2.voucher, e2.receipt, e1.witness, e2.encrypted, e2.release);

        // Separate channel with its own voucher & receipt succeeds for the same job ID
        channel.claim(e2.channel, e2.ceiling, e2.validUntil, e2.voucher, e2.receipt, e2.witness, e2.encrypted, e2.release);
        require(channel.paidJob(first, job) && channel.paidJob(second, job), "independent channels");
    }

    // -------------------------------------------------------------------------
    // Batch Settlement (`settleMany`) & `Skipped` Events
    // -------------------------------------------------------------------------

    function testSettleManyBatchBoundsAndMaxBatch() public {
        DeliveryChannel.Entry[] memory empty = new DeliveryChannel.Entry[](0);
        vm.expectRevert(DeliveryChannel.InvalidBatchSize.selector);
        channel.settleMany(empty);

        DeliveryChannel.Entry[] memory tooMany = new DeliveryChannel.Entry[](channel.MAX_BATCH() + 1);
        vm.expectRevert(DeliveryChannel.InvalidBatchSize.selector);
        channel.settleMany(tooMany);

        // Exact MAX_BATCH (16) valid entries succeed
        uint256 maxBatch = channel.MAX_BATCH();
        DeliveryChannel.Entry[] memory batch = new DeliveryChannel.Entry[](maxBatch);
        for (uint256 i; i < maxBatch; ++i) {
            batch[i] = _makeEntry(
                first,
                bytes32(i + 100),
                [uint32(0), 0, 1_000, 0],
                1_500,
                deadline,
                BUYER_KEY,
                METER_KEY,
                new bytes(64),
                keccak256(abi.encodePacked("rel", i))
            );
        }
        uint256 accepted = channel.settleMany(batch);
        require(accepted == maxBatch, "max batch accepted");
        require(channel.credit(PROVIDER) == maxBatch * 1_200, "max batch credit");
    }

    function testSettleManyPartialFailureEmitsSkippedWithReason() public {
        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](5);
        bytes32 jobA = bytes32("batch-A");
        bytes32 jobB = bytes32("batch-B");
        bytes32 jobC = bytes32("batch-C");
        bytes32 jobD = bytes32("batch-D");

        // [0] Valid
        entries[0] = _makeEntry(
            first, jobA, [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        // [1] Duplicate of [0] -> InvalidOrPaidJob
        entries[1] = entries[0];
        // [2] Bad buyer signature -> InvalidAuthorization
        entries[2] = _makeEntry(
            first, jobB, [uint32(0), 0, 1_000, 0], 1_500, deadline, METER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        // [3] Corrupt release key -> InvalidDelivery
        entries[3] = _makeEntry(
            first, jobC, [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        entries[3].release = bytes32(0);
        // [4] Valid
        entries[4] = _makeEntry(
            first, jobD, [uint32(0), 0, 2_000, 0], 3_000, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );

        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(1, first, jobA, abi.encodeWithSelector(BilateralChannel.InvalidOrPaidJob.selector));

        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(
            2, first, jobB, abi.encodeWithSelector(BilateralChannel.InvalidAuthorization.selector)
        );

        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(3, first, jobC, abi.encodeWithSelector(BilateralChannel.InvalidDelivery.selector));

        uint256 accepted = channel.settleMany(entries);
        require(accepted == 2, "partial batch count");
        require(channel.paidJob(first, jobA) && channel.paidJob(first, jobD), "valid jobs paid");
        require(!channel.paidJob(first, jobB) && !channel.paidJob(first, jobC), "invalid jobs unpaid");
        require(channel.credit(PROVIDER) == 3_600, "partial batch credit");
    }

    function testSettleManyIsolatesGasGriefingAndReturnBombERC1271Wallets() public {
        GasGriefingERC1271Wallet griefer = new GasGriefingERC1271Wallet();
        ReturnBombERC1271Wallet bomber = new ReturnBombERC1271Wallet();
        HighGasHonestERC1271Wallet highGasWallet = new HighGasHonestERC1271Wallet();

        token.mint(address(griefer), 10_000);
        token.mint(address(bomber), 10_000);
        token.mint(address(highGasWallet), 10_000);

        bytes32 chGrief = griefer.approveAndOpen(
            token, channel, bytes32("grief"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );
        bytes32 chBomb = bomber.approveAndOpen(
            token, channel, bytes32("bomb"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );
        bytes32 chHigh = highGasWallet.approveAndOpen(
            token, channel, bytes32("high"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );

        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](4);
        entries[0] = _makeEntry(
            first, bytes32("ok-before"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        entries[1] = _makeEntry(
            chGrief, bytes32("grief-job"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        entries[2] = _makeEntry(
            chBomb, bytes32("bomb-job"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        entries[3] = _makeEntry(
            first, bytes32("ok-after"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );

        // Even with a tight 1M gas budget, neither griefer nor return-bomber can starve ok-after.
        uint256 accepted = channel.settleMany{gas: 1_000_000}(entries);
        require(accepted == 2, "both honest entries must settle");
        require(channel.paidJob(first, bytes32("ok-before")), "ok-before paid");
        require(channel.paidJob(first, bytes32("ok-after")), "ok-after paid");
        require(!channel.paidJob(chGrief, bytes32("grief-job")), "griefer skipped");
        require(!channel.paidJob(chBomb, bytes32("bomb-job")), "bomber skipped");

        // Direct claim() remains uncapped for honest high-gas EIP-1271 wallets.
        DeliveryChannel.Entry memory eHigh = _makeEntry(
            chHigh, bytes32("high-job"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(
            eHigh.channel, eHigh.ceiling, eHigh.validUntil, eHigh.voucher, eHigh.receipt, eHigh.witness, eHigh.encrypted, eHigh.release
        );
        require(channel.paidJob(chHigh, bytes32("high-job")), "direct claim high-gas wallet accepted");

        // External callers cannot invoke claimFromBatch directly.
        vm.expectRevert(DeliveryChannel.OnlySelf.selector);
        channel.claimFromBatch(
            eHigh.channel, eHigh.ceiling, eHigh.validUntil, eHigh.voucher, eHigh.receipt, eHigh.witness, eHigh.encrypted, eHigh.release
        );
    }

    /// @dev Mirrors `_estimate_entry_gas` + the batch minimum in timp/keeper.py. Below this
    ///      limit `settleMany` skips the first valid row for lack of gas.
    function testKeeperBatchGasSettlesEveryRow() public {
        uint256[4] memory sizes = [uint256(1_000), 8_000, 16_000, 32_768];
        for (uint256 s; s < sizes.length; ++s) {
            uint256 per = 280_000 + sizes[s] * 32 + 130 * 16;
            uint256 n = 8;
            while (50_000 + n * per > 6_000_000) --n;
            DeliveryChannel.Entry[] memory e = new DeliveryChannel.Entry[](n);
            bytes memory pkg = new bytes(sizes[s]);
            for (uint256 j; j < pkg.length; ++j) pkg[j] = 0xab;
            for (uint256 i; i < n; ++i) {
                e[i] = _makeEntry(
                    first, keccak256(abi.encode("gas", s, i)), [uint32(0), 0, 100, 0], 200, deadline,
                    BUYER_KEY, METER_KEY, pkg, RELEASE
                );
            }
            bytes memory cd = abi.encodeCall(channel.settleMany, (e));
            uint256 intrinsic = 21_000;
            for (uint256 j; j < cd.length; ++j) intrinsic += cd[j] == 0 ? 4 : 16;
            (bool ok, bytes memory r) = address(channel).call{gas: 100_000 + n * per - intrinsic}(cd);
            require(ok && abi.decode(r, (uint256)) == n, "keeper batch gas skipped a valid row");
        }
    }

    function testL1SettleManyBoundsAndLargePackageReserve() public {
        // Pre-checks reject malformed dynamic fields before inner call copying.
        DeliveryChannel.Entry[] memory bounded = new DeliveryChannel.Entry[](5);
        // [0] encrypted too small (< 40)
        bounded[0] = _makeEntry(
            first, bytes32("l1-small"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(39), RELEASE
        );
        // [1] encrypted too large (> MAX_PACKAGE)
        bounded[1] = _makeEntry(
            first,
            bytes32("l1-big"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(32_769),
            RELEASE
        );
        // [2] oversized voucher (> 2048)
        bounded[2] = _makeEntry(
            first, bytes32("l1-voucher"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        bounded[2].voucher = new bytes(2_049);
        // [3] wrong witness length (!= 65)
        bounded[3] = _makeEntry(
            first, bytes32("l1-witness"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        bounded[3].witness = new bytes(64);
        // [4] valid entry after all skipped entries
        bounded[4] = _makeEntry(
            first, bytes32("l1-valid"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );

        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(
            0, first, bytes32("l1-small"), abi.encodeWithSelector(BilateralChannel.InvalidPackageSize.selector)
        );
        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(
            1, first, bytes32("l1-big"), abi.encodeWithSelector(BilateralChannel.InvalidPackageSize.selector)
        );
        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(
            2, first, bytes32("l1-voucher"), abi.encodeWithSelector(BilateralChannel.InvalidAuthorization.selector)
        );
        vm.expectEmit(true, true, true, true, address(channel));
        emit DeliveryChannel.Skipped(
            3, first, bytes32("l1-witness"), abi.encodeWithSelector(BilateralChannel.InvalidReceipt.selector)
        );

        uint256 acceptedBounded = channel.settleMany(bounded);
        require(acceptedBounded == 1, "only valid bounded entry settles");
        require(channel.paidJob(first, bytes32("l1-valid")), "l1-valid paid");

        // Size-aware reserve protects a later MAX_PACKAGE (32,768B) row from starvation.
        GasGriefingERC1271Wallet griefer = new GasGriefingERC1271Wallet();
        token.mint(address(griefer), 10_000);
        bytes32 chGrief = griefer.approveAndOpen(
            token, channel, bytes32("l1-grief"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );

        DeliveryChannel.Entry[] memory largeBatch = new DeliveryChannel.Entry[](2);
        largeBatch[0] = _makeEntry(
            chGrief, bytes32("l1-grief-job"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        largeBatch[1] = _makeEntry(
            first,
            bytes32("l1-max-pkg"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(32_768),
            RELEASE
        );

        uint256 acceptedLarge = channel.settleMany{gas: 1_200_000}(largeBatch);
        require(acceptedLarge == 1, "max-package row settled");
        require(!channel.paidJob(chGrief, bytes32("l1-grief-job")), "griefer skipped");
        require(channel.paidJob(first, bytes32("l1-max-pkg")), "l1-max-pkg paid");
    }

    function testL1SettleManyConstrainedGasProtectsLaterShortEIP1271Row() public {
        GasGriefingERC1271Wallet griefer = new GasGriefingERC1271Wallet();
        NearCapERC1271Wallet honest1271 = new NearCapERC1271Wallet();

        token.mint(address(griefer), 10_000);
        token.mint(address(honest1271), 10_000);

        bytes32 chGrief = griefer.approveAndOpen(
            token, channel, bytes32("l1-1271-grief"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );
        bytes32 chHonest = honest1271.approveAndOpen(
            token, channel, bytes32("l1-1271-honest"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 10_000
        );

        DeliveryChannel.Entry[] memory batch = new DeliveryChannel.Entry[](2);
        batch[0] = _makeEntry(
            chGrief,
            bytes32("l1-grief-first"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(64),
            RELEASE
        );
        batch[1] = _makeEntry(
            chHonest,
            bytes32("l1-short-1271"),
            [uint32(0), 0, 1_000, 0],
            1_500,
            deadline,
            WALLET_OWNER_KEY,
            METER_KEY,
            new bytes(64),
            RELEASE
        );

        // Under constrained gas (280k), the 260k+ base remaining-row reserve caps the earlier
        // griefer so the later short EIP-1271 row still retains enough gas to settle.
        uint256 accepted = channel.settleMany{gas: 280_000}(batch);
        require(accepted == 1, "later short EIP-1271 row settled");
        require(!channel.paidJob(chGrief, bytes32("l1-grief-first")), "griefer skipped");
        require(channel.paidJob(chHonest, bytes32("l1-short-1271")), "l1-short-1271 paid");
    }

    // -------------------------------------------------------------------------
    // Forwarded Claim Recovery Event
    // -------------------------------------------------------------------------

    function testForwardedClaimEmitsRecoveryData() public {
        bytes32 job = bytes32("forwarded");
        bytes memory pkg = new bytes(80);
        pkg[0] = 0xAB;
        pkg[79] = 0xCD;

        DeliveryChannel.Entry memory e = _makeEntry(
            first, job, [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, pkg, RELEASE
        );
        bytes memory callData = abi.encodeCall(
            BilateralChannel.claim,
            (e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release)
        );
        ForwardClaim forwarder = new ForwardClaim(address(channel), callData);

        vm.expectEmit(true, true, false, true, address(channel));
        emit BilateralChannel.Delivered(first, job, e.receipt.packageHash, 1_200);

        vm.expectEmit(true, true, false, true, address(channel));
        emit DeliveryChannel.RecoveryData(first, job, pkg, RELEASE);

        forwarder.relay();
        require(channel.paidJob(first, job), "forwarded claim settled");
    }

    // -------------------------------------------------------------------------
    // Expiry, Close & Withdraw
    // -------------------------------------------------------------------------

    function testExpiryCloseAndWithdraw() public {
        // validUntil > deadline rejected
        DeliveryChannel.Entry memory pastDeadline = _makeEntry(
            first, bytes32("past"), [uint32(0), 0, 1_000, 0], 1_500, deadline + 1, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidClaimWindow.selector);
        channel.claim(
            pastDeadline.channel,
            pastDeadline.ceiling,
            pastDeadline.validUntil,
            pastDeadline.voucher,
            pastDeadline.receipt,
            pastDeadline.witness,
            pastDeadline.encrypted,
            pastDeadline.release
        );

        // Settle one valid job before expiry
        uint64 shortWindow = uint64(block.timestamp + 100);
        DeliveryChannel.Entry memory okEntry = _makeEntry(
            first, bytes32("ok"), [uint32(0), 0, 1_000, 0], 1_500, shortWindow, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(
            okEntry.channel,
            okEntry.ceiling,
            okEntry.validUntil,
            okEntry.voucher,
            okEntry.receipt,
            okEntry.witness,
            okEntry.encrypted,
            okEntry.release
        );

        // Claim at validUntil reverts
        vm.warp(shortWindow);
        DeliveryChannel.Entry memory expiredVoucher = _makeEntry(
            first, bytes32("exp"), [uint32(0), 0, 1_000, 0], 1_500, shortWindow, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidClaimWindow.selector);
        channel.claim(
            expiredVoucher.channel,
            expiredVoucher.ceiling,
            expiredVoucher.validUntil,
            expiredVoucher.voucher,
            expiredVoucher.receipt,
            expiredVoucher.witness,
            expiredVoucher.encrypted,
            expiredVoucher.release
        );

        // Close before deadline reverts
        vm.expectRevert(BilateralChannel.ChannelActiveOrAbsent.selector);
        channel.close(first);

        // Close unknown channel reverts
        vm.expectRevert(BilateralChannel.ChannelActiveOrAbsent.selector);
        channel.close(bytes32("unknown"));

        // Anyone can close at deadline
        vm.warp(deadline);
        vm.expectEmit(true, false, false, true, address(channel));
        emit BilateralChannel.Closed(first, 98_800);
        channel.close(first);

        // Double close reverts
        vm.expectRevert(BilateralChannel.ChannelActiveOrAbsent.selector);
        channel.close(first);

        // Claim on closed channel reverts
        vm.expectRevert(BilateralChannel.ChannelInactive.selector);
        channel.claim(
            okEntry.channel,
            okEntry.ceiling,
            okEntry.validUntil,
            okEntry.voucher,
            okEntry.receipt,
            okEntry.witness,
            okEntry.encrypted,
            okEntry.release
        );

        // Withdraw provider & buyer credits
        vm.prank(PROVIDER);
        vm.expectEmit(true, false, false, true, address(channel));
        emit BilateralChannel.Withdrawn(PROVIDER, 1_200);
        channel.withdraw();

        vm.prank(PROVIDER);
        vm.expectRevert(BilateralChannel.NothingToWithdraw.selector);
        channel.withdraw();

        vm.prank(buyer);
        channel.withdraw();

        require(token.balanceOf(PROVIDER) == 1_200, "provider balance");
        require(token.balanceOf(buyer) == 98_800, "buyer refund");
        require(token.balanceOf(address(channel)) == 100_000, "second channel still escrowed");
    }

    function testWithdrawToRescuesCreditAndValidatesInputs() public {
        address cleanRecipient = address(0xCAFE);

        // Zero credit reverts even with a valid recipient
        vm.prank(PROVIDER);
        vm.expectRevert(BilateralChannel.NothingToWithdraw.selector);
        channel.withdrawTo(cleanRecipient);

        // Accrue 1,200 micro-USDC credit to PROVIDER
        DeliveryChannel.Entry memory e = _makeEntry(
            first, bytes32("wt-job"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);
        require(channel.credit(PROVIDER) == 1_200, "provider credit accrued");

        // Zero recipient reverts with InvalidIdentity and preserves credit
        vm.prank(PROVIDER);
        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        channel.withdrawTo(address(0));
        require(channel.credit(PROVIDER) == 1_200, "credit preserved after zero-recipient revert");

        // Withdraw to cleanRecipient succeeds, emits Withdrawn & WithdrawnTo, and zeros credit
        vm.prank(PROVIDER);
        vm.expectEmit(true, false, false, true, address(channel));
        emit BilateralChannel.Withdrawn(PROVIDER, 1_200);
        vm.expectEmit(true, true, false, true, address(channel));
        emit BilateralChannel.WithdrawnTo(PROVIDER, cleanRecipient, 1_200);
        channel.withdrawTo(cleanRecipient);

        require(channel.credit(PROVIDER) == 0, "provider credit zeroed");
        require(token.balanceOf(cleanRecipient) == 1_200, "recipient received credit");
        require(token.balanceOf(PROVIDER) == 0, "original provider balance unchanged");

        // Second withdrawal reverts with NothingToWithdraw
        vm.prank(PROVIDER);
        vm.expectRevert(BilateralChannel.NothingToWithdraw.selector);
        channel.withdrawTo(cleanRecipient);
    }

    function testWithdrawToRescuesBlacklistedAddress() public {
        BlacklistableToken blToken = new BlacklistableToken();
        DeliveryChannel dc = new DeliveryChannel(blToken);
        blToken.mint(buyer, 5_000);

        vm.startPrank(buyer);
        blToken.approve(address(dc), 5_000);
        bytes32 ch = dc.open(bytes32("bl-ch"), _terms(PROVIDER, meter), 5_000);
        vm.stopPrank();

        bytes memory pkg = new bytes(64);
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: bytes32("bl-job"),
            counters: [uint32(0), 0, 1_000, 0],
            packageHash: keccak256(pkg),
            releaseHash: keccak256(abi.encodePacked(RELEASE))
        });
        bytes memory voucherSig = _sign(BUYER_KEY, dc.voucherDigest(ch, receipt.job, 2_000, deadline));
        bytes memory witnessSig = _sign(METER_KEY, dc.receiptDigest(ch, receipt));
        dc.claim(ch, 2_000, deadline, voucherSig, receipt, witnessSig, pkg, RELEASE);
        require(dc.credit(PROVIDER) == 1_200, "bl provider credit");

        // Blacklist PROVIDER on the token: regular withdraw() now fails and preserves credit
        blToken.setBlacklisted(PROVIDER, true);
        vm.prank(PROVIDER);
        vm.expectRevert(BilateralChannel.TransferFailed.selector);
        dc.withdraw();
        require(dc.credit(PROVIDER) == 1_200, "credit preserved after blacklist revert");

        // PROVIDER rescues funds via withdrawTo(cleanRecipient)
        address cleanRecipient = address(0xF00D);
        vm.prank(PROVIDER);
        dc.withdrawTo(cleanRecipient);

        require(dc.credit(PROVIDER) == 0, "bl provider credit zeroed");
        require(blToken.balanceOf(cleanRecipient) == 1_200, "clean recipient rescued funds");
        require(blToken.balanceOf(PROVIDER) == 0, "blacklisted provider balance zero");
    }

    // -------------------------------------------------------------------------
    // Dust / Zero-Charge & Package Size Bounds
    // -------------------------------------------------------------------------

    function testDustZeroChargeAndCapBounds() public {
        // 1 uncached token * 300_000 / 1_000_000 == 0 -> CapExceeded
        DeliveryChannel.Entry memory dust = _makeEntry(
            first, bytes32("dust"), [uint32(1), 0, 0, 0], 100, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.CapExceeded.selector);
        channel.claim(dust.channel, dust.ceiling, dust.validUntil, dust.voucher, dust.receipt, dust.witness, dust.encrypted, dust.release);

        // actual (1_200) > ceiling (1_199) -> CapExceeded
        DeliveryChannel.Entry memory overCeil = _makeEntry(
            first, bytes32("over"), [uint32(0), 0, 1_000, 0], 1_199, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.CapExceeded.selector);
        channel.claim(
            overCeil.channel,
            overCeil.ceiling,
            overCeil.validUntil,
            overCeil.voucher,
            overCeil.receipt,
            overCeil.witness,
            overCeil.encrypted,
            overCeil.release
        );

        // ceiling > remaining deposit (100_001 > 100_000) -> CapExceeded
        DeliveryChannel.Entry memory overDep = _makeEntry(
            first, bytes32("overdep"), [uint32(0), 0, 1_000, 0], 100_001, deadline, BUYER_KEY, METER_KEY, new bytes(64), RELEASE
        );
        vm.expectRevert(BilateralChannel.CapExceeded.selector);
        channel.claim(
            overDep.channel,
            overDep.ceiling,
            overDep.validUntil,
            overDep.voucher,
            overDep.receipt,
            overDep.witness,
            overDep.encrypted,
            overDep.release
        );
    }

    function testPackageSizeBounds() public {
        DeliveryChannel.Entry memory tooSmall = _makeEntry(
            first, bytes32("small"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(39), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidPackageSize.selector);
        channel.claim(
            tooSmall.channel,
            tooSmall.ceiling,
            tooSmall.validUntil,
            tooSmall.voucher,
            tooSmall.receipt,
            tooSmall.witness,
            tooSmall.encrypted,
            tooSmall.release
        );

        DeliveryChannel.Entry memory tooLarge = _makeEntry(
            first, bytes32("large"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(32_769), RELEASE
        );
        vm.expectRevert(BilateralChannel.InvalidPackageSize.selector);
        channel.claim(
            tooLarge.channel,
            tooLarge.ceiling,
            tooLarge.validUntil,
            tooLarge.voucher,
            tooLarge.receipt,
            tooLarge.witness,
            tooLarge.encrypted,
            tooLarge.release
        );

        // Exact min (40) and max (32_768) succeed
        DeliveryChannel.Entry memory exactMin = _makeEntry(
            first, bytes32("min"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(40), RELEASE
        );
        channel.claim(
            exactMin.channel,
            exactMin.ceiling,
            exactMin.validUntil,
            exactMin.voucher,
            exactMin.receipt,
            exactMin.witness,
            exactMin.encrypted,
            exactMin.release
        );

        DeliveryChannel.Entry memory exactMax = _makeEntry(
            first, bytes32("max"), [uint32(0), 0, 1_000, 0], 1_500, deadline, BUYER_KEY, METER_KEY, new bytes(32_768), RELEASE
        );
        channel.claim(
            exactMax.channel,
            exactMax.ceiling,
            exactMax.validUntil,
            exactMax.voucher,
            exactMax.receipt,
            exactMax.witness,
            exactMax.encrypted,
            exactMax.release
        );

        require(channel.paidJob(first, bytes32("min")) && channel.paidJob(first, bytes32("max")), "bounds paid");
    }

    // -------------------------------------------------------------------------
    // Pricing Unit & Fuzz Tests
    // -------------------------------------------------------------------------

    function testMixedFractionalPricesFloorOnce() public {
        PricingProbe p = new PricingProbe();
        require(p.quote([uint32(1), 0, 0, 0]) == 0, "dust floors to 0");
        require(p.quote([uint32(1), 0, 0, 1]) == 1, "1.5 floors to 1");
        require(p.quote([uint32(5), 10, 0, 1]) == 3, "3.0 exact");
    }

    function testFuzzPricingMatchesReference(uint32 uncached, uint32 cached, uint32 visible, uint32 reasoning) public {
        PricingProbe p = new PricingProbe();
        uint256 expected = (
            uint256(uncached) * 300_000 + uint256(cached) * 30_000 + uint256(visible) * 1_200_000
                + uint256(reasoning) * 1_200_000
        ) / 1_000_000;
        require(p.quote([uncached, cached, visible, reasoning]) == expected, "fuzz pricing");
    }

    function testFuzzClaimCreditsActualOnly(
        uint16 uncachedRaw,
        uint16 cachedRaw,
        uint16 visibleRaw,
        uint16 reasoningRaw,
        uint16 headroomRaw
    ) public {
        uint32 uncached = uint32(uncachedRaw);
        uint32 cached = uint32(cachedRaw);
        uint32 visible = uint32(visibleRaw) + 1; // guarantees billed >= 1
        uint32 reasoning = uint32(reasoningRaw);

        uint128 actual = uint128(
            (
                uint256(uncached) * 300_000 + uint256(cached) * 30_000 + uint256(visible) * 1_200_000
                    + uint256(reasoning) * 1_200_000
            ) / 1_000_000
        );
        if (actual == 0 || actual > 100_000) return;

        uint128 maxHeadroom = 100_000 - actual;
        uint128 ceiling = actual + (uint128(headroomRaw) % (maxHeadroom + 1));

        DeliveryChannel.Entry memory e = _makeEntry(
            first,
            bytes32("fuzz-job"),
            [uncached, cached, visible, reasoning],
            ceiling,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(64),
            RELEASE
        );
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);

        require(channel.state(first).spent == actual, "spent equals actual");
        require(channel.credit(PROVIDER) == actual, "credit equals actual");
    }

    function testFuzzWithdrawToTransfersCreditAndZerosBalance(address recipient, uint16 visibleRaw) public {
        uint32 visible = uint32(visibleRaw) + 1;
        uint128 actual = uint128((uint256(visible) * 1_200_000) / 1_000_000);

        DeliveryChannel.Entry memory e = _makeEntry(
            first,
            bytes32("fuzz-wt"),
            [uint32(0), 0, visible, 0],
            actual,
            deadline,
            BUYER_KEY,
            METER_KEY,
            new bytes(64),
            RELEASE
        );
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);
        require(channel.credit(PROVIDER) == actual, "fuzz credit accrued");

        if (recipient == address(0) || recipient == address(channel)) {
            vm.prank(PROVIDER);
            vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
            channel.withdrawTo(recipient);
            require(channel.credit(PROVIDER) == actual, "fuzz credit preserved on refused recipient");
            return;
        }

        uint256 recipientBefore = token.balanceOf(recipient);
        vm.prank(PROVIDER);
        channel.withdrawTo(recipient);

        require(channel.credit(PROVIDER) == 0, "fuzz credit zeroed");
        if (recipient == address(channel)) {
            require(token.balanceOf(recipient) == recipientBefore, "self-transfer keeps escrow balance");
        } else {
            require(token.balanceOf(recipient) == recipientBefore + actual, "fuzz recipient credited");
        }

        vm.prank(PROVIDER);
        vm.expectRevert(BilateralChannel.NothingToWithdraw.selector);
        channel.withdrawTo(recipient);
    }

    // -------------------------------------------------------------------------
    // Gasless Onboarding (openChannelWithPermit) & Withdrawal (withdrawToWithSig)
    // -------------------------------------------------------------------------

    function _signPermit(
        uint256 ownerKey,
        address owner,
        address spender,
        uint256 value,
        uint256 nonce,
        uint256 permitDeadline
    ) private view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash =
            keccak256(abi.encode(token.PERMIT_TYPEHASH(), owner, spender, value, nonce, permitDeadline));
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", token.DOMAIN_SEPARATOR(), structHash));
        return vm.sign(ownerKey, digest);
    }

    function testOpenChannelWithPermitRelayerHappyPath() public {
        uint256 gaslessKey = 0xFA57;
        address gaslessBuyer = vm.addr(gaslessKey);
        address relayer = address(0xBEEF);
        require(gaslessBuyer.balance == 0, "buyer has 0 ETH");

        uint128 deposit = 50_000;
        token.mint(gaslessBuyer, deposit);
        require(token.allowance(gaslessBuyer, address(channel)) == 0, "zero initial allowance");

        bytes32 salt = bytes32("gasless-open-1");
        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        uint256 sigDeadline = block.timestamp + 300;
        uint256 permitDeadline = block.timestamp + 300;
        uint256 nonce = channel.openNonces(gaslessBuyer);

        bytes memory openSig = _sign(
            gaslessKey, channel.openChannelDigest(gaslessBuyer, salt, terms, deposit, nonce, sigDeadline)
        );
        (uint8 pv, bytes32 pr, bytes32 ps) =
            _signPermit(gaslessKey, gaslessBuyer, address(channel), deposit, token.nonces(gaslessBuyer), permitDeadline);

        vm.prank(relayer);
        bytes32 ch = channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, nonce, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        require(ch == channel.channelFor(gaslessBuyer, salt, terms, deposit), "channel id");
        BilateralChannel.Channel memory st = channel.state(ch);
        require(st.buyer == gaslessBuyer && st.deposited == deposit && st.spent == 0 && !st.closed, "channel state");
        require(token.balanceOf(gaslessBuyer) == 0, "buyer USDC transferred");
        require(channel.openNonces(gaslessBuyer) == 1, "open nonce incremented");
        require(token.nonces(gaslessBuyer) == 1, "permit nonce incremented");

        // Verify a job settles normally on the gaslessly-opened channel.
        DeliveryChannel.Entry memory e = _makeEntry(
            ch, bytes32("gasless-job-1"), [uint32(0), 0, 1_000, 0], 1_500, deadline, gaslessKey, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);
        require(channel.state(ch).spent == 1_200, "gasless channel claim settled");
    }

    function testOpenChannelWithPermitFrontRunResilience() public {
        uint256 gaslessKey = 0xFA58;
        address gaslessBuyer = vm.addr(gaslessKey);
        address attacker = address(0xBAD);
        address relayer = address(0xBEEF);

        uint128 deposit = 25_000;
        token.mint(gaslessBuyer, deposit);

        bytes32 salt = bytes32("frontrun-salt");
        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        uint256 sigDeadline = block.timestamp + 300;
        uint256 permitDeadline = block.timestamp + 300;
        uint256 nonce = channel.openNonces(gaslessBuyer);

        bytes memory openSig = _sign(
            gaslessKey, channel.openChannelDigest(gaslessBuyer, salt, terms, deposit, nonce, sigDeadline)
        );
        (uint8 pv, bytes32 pr, bytes32 ps) =
            _signPermit(gaslessKey, gaslessBuyer, address(channel), deposit, token.nonces(gaslessBuyer), permitDeadline);

        // Attacker front-runs the ERC-20 permit call in the mempool, consuming the permit nonce.
        vm.prank(attacker);
        token.permit(gaslessBuyer, address(channel), deposit, permitDeadline, pv, pr, ps);
        require(token.nonces(gaslessBuyer) == 1, "permit nonce consumed by attacker");
        require(token.allowance(gaslessBuyer, address(channel)) == deposit, "allowance set by front-run");

        // Relayer's openChannelWithPermit MUST still succeed (try/catch absorbs spent permit).
        vm.prank(relayer);
        bytes32 ch = channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, nonce, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        require(channel.state(ch).buyer == gaslessBuyer && channel.state(ch).deposited == deposit, "opened after front-run");
        require(token.balanceOf(gaslessBuyer) == 0, "deposit pulled after front-run");
        require(channel.openNonces(gaslessBuyer) == 1, "open nonce incremented");
    }

    function testOpenChannelWithPermitRejectsTamperReplayAndExpiry() public {
        uint256 gaslessKey = 0xFA5A;
        address gaslessBuyer = vm.addr(gaslessKey);
        address relayer = address(0xBEEF);

        uint128 deposit = 20_000;
        token.mint(gaslessBuyer, deposit * 2);

        bytes32 salt = bytes32("tamper-salt");
        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        uint256 sigDeadline = block.timestamp + 300;
        uint256 permitDeadline = block.timestamp + 300;

        bytes memory openSig = _sign(
            gaslessKey, channel.openChannelDigest(gaslessBuyer, salt, terms, deposit, 0, sigDeadline)
        );
        (uint8 pv, bytes32 pr, bytes32 ps) =
            _signPermit(gaslessKey, gaslessBuyer, address(channel), deposit, 0, permitDeadline);

        vm.startPrank(relayer);

        // Tampered provider
        BilateralChannel.Terms memory badProvider = _terms(ALTERNATE, meter);
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, badProvider, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Tampered meter
        BilateralChannel.Terms memory badMeter = _terms(PROVIDER, address(0x9999));
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, badMeter, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Tampered deposit
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit - 1, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Tampered deadline
        BilateralChannel.Terms memory badDeadline = _terms(PROVIDER, meter);
        badDeadline.deadline = deadline + 1;
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, badDeadline, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Tampered rates
        BilateralChannel.Terms memory badRates = _terms(PROVIDER, meter);
        badRates.rates[2] = defaultRates[2] + 1;
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, badRates, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Tampered reader
        BilateralChannel.Terms memory badReader = _terms(PROVIDER, meter);
        badReader.reader = bytes32(uint256(999));
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, badReader, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Wrong nonce
        vm.expectRevert(BilateralChannel.InvalidNonce.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, 1, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Expired sigDeadline
        vm.expectRevert(BilateralChannel.SignatureExpired.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, 0, block.timestamp - 1, openSig, permitDeadline, pv, pr, ps
        );

        // Valid execution succeeds
        channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        // Replay of exact same signed request reverts with InvalidNonce
        vm.expectRevert(BilateralChannel.InvalidNonce.selector);
        channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, 0, sigDeadline, openSig, permitDeadline, pv, pr, ps
        );

        vm.stopPrank();
    }

    function testWithdrawToWithSigRelayerHappyPathAndSecurity() public {
        uint256 gaslessKey = 0xFA5B;
        address gaslessBuyer = vm.addr(gaslessKey);
        address relayer = address(0xBEEF);
        address recipient = address(0xCAFE);
        require(gaslessBuyer.balance == 0, "buyer has 0 ETH");

        // 1. Open channel gaslessly for 10_000 mUSDC
        uint128 deposit = 10_000;
        token.mint(gaslessBuyer, deposit);
        bytes32 salt = bytes32("gasless-withdraw-ch");
        BilateralChannel.Terms memory terms = _terms(PROVIDER, meter);
        uint256 sigDeadline = block.timestamp + 300;

        bytes memory openSig = _sign(
            gaslessKey, channel.openChannelDigest(gaslessBuyer, salt, terms, deposit, 0, sigDeadline)
        );
        (uint8 pv, bytes32 pr, bytes32 ps) =
            _signPermit(gaslessKey, gaslessBuyer, address(channel), deposit, 0, sigDeadline);

        vm.prank(relayer);
        bytes32 ch = channel.openChannelWithPermit(
            gaslessBuyer, salt, terms, deposit, 0, sigDeadline, openSig, sigDeadline, pv, pr, ps
        );

        // 2. Settle one job for 1_200 mUSDC, then expire & close channel via relayer
        DeliveryChannel.Entry memory e = _makeEntry(
            ch, bytes32("gw-job"), [uint32(0), 0, 1_000, 0], 1_500, deadline, gaslessKey, METER_KEY, new bytes(64), RELEASE
        );
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);

        vm.warp(deadline);
        vm.prank(relayer);
        channel.close(ch);
        require(channel.credit(gaslessBuyer) == 8_800, "unused credit accrued");

        // 3. Buyer signs withdrawToWithSig off-chain
        uint256 withdrawDeadline = uint256(deadline) + 300;
        bytes memory wSig =
            _sign(gaslessKey, channel.withdrawToDigest(gaslessBuyer, recipient, 0, withdrawDeadline));

        vm.startPrank(relayer);

        // Zero recipient rejected
        vm.expectRevert(BilateralChannel.InvalidIdentity.selector);
        channel.withdrawToWithSig(gaslessBuyer, address(0), 0, withdrawDeadline, wSig);

        // Expired sigDeadline rejected
        vm.expectRevert(BilateralChannel.SignatureExpired.selector);
        channel.withdrawToWithSig(gaslessBuyer, recipient, 0, uint256(deadline) - 1, wSig);

        // Wrong nonce rejected
        vm.expectRevert(BilateralChannel.InvalidNonce.selector);
        channel.withdrawToWithSig(gaslessBuyer, recipient, 1, withdrawDeadline, wSig);

        // Tampered recipient rejected
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.withdrawToWithSig(gaslessBuyer, address(0xDEAD), 0, withdrawDeadline, wSig);

        // Wrong signer rejected
        bytes memory wrongSig =
            _sign(BUYER_KEY, channel.withdrawToDigest(gaslessBuyer, recipient, 0, withdrawDeadline));
        vm.expectRevert(BilateralChannel.InvalidAuthorization.selector);
        channel.withdrawToWithSig(gaslessBuyer, recipient, 0, withdrawDeadline, wrongSig);

        // Valid gasless withdrawal succeeds
        uint256 withdrawn = channel.withdrawToWithSig(gaslessBuyer, recipient, 0, withdrawDeadline, wSig);
        require(withdrawn == 8_800, "withdrawn amount");
        require(token.balanceOf(recipient) == 8_800, "recipient received USDC");
        require(channel.credit(gaslessBuyer) == 0, "credit cleared");
        require(channel.withdrawNonces(gaslessBuyer) == 1, "withdraw nonce incremented");

        // Replay rejected
        vm.expectRevert(BilateralChannel.InvalidNonce.selector);
        channel.withdrawToWithSig(gaslessBuyer, recipient, 0, withdrawDeadline, wSig);

        vm.stopPrank();
    }

    function testWithdrawToWithSigSupportsEIP1271SmartWallet() public {
        address walletOwner = vm.addr(WALLET_OWNER_KEY);
        MockERC1271Wallet wallet = new MockERC1271Wallet(walletOwner);
        address relayer = address(0xBEEF);
        address recipient = address(0xC0FFEE);

        token.mint(address(wallet), 5_000);
        bytes32 ch = wallet.approveAndOpen(
            token, channel, bytes32("smart-withdraw"), _termsWithAuth(PROVIDER, meter, channel.AUTH_EIP1271()), 5_000
        );

        vm.warp(deadline);
        channel.close(ch);
        require(channel.credit(address(wallet)) == 5_000, "wallet credit");

        uint256 wDeadline = uint256(deadline) + 300;
        bytes memory wSig =
            _sign(WALLET_OWNER_KEY, channel.withdrawToDigest(address(wallet), recipient, 0, wDeadline));

        vm.prank(relayer);
        uint256 withdrawn = channel.withdrawToWithSig(address(wallet), recipient, 0, wDeadline, wSig);
        require(withdrawn == 5_000 && token.balanceOf(recipient) == 5_000, "1271 gasless withdraw");
        require(channel.withdrawNonces(address(wallet)) == 1, "1271 withdraw nonce");
    }
}

contract DeliveryChannelColdReserveTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant BUYER_KEY = 0xB123;
    uint256 private constant METER_KEY = 0xABCD;
    uint256 private constant WALLET_OWNER_KEY = 0xC456;

    address private constant PROVIDER = address(0x1337);
    address private constant COLD_PROVIDER = address(0xC01D);
    bytes32 private constant READER = bytes32(uint256(42));
    bytes32 private constant RELEASE = bytes32(uint256(266));

    uint32[4] private defaultRates = [uint32(300_000), 30_000, 1_200_000, 1_200_000];

    address private meter;
    MockUSDC private token;
    DeliveryChannel private channel;
    uint64 private deadline;
    bytes32 private chGrief;
    bytes32 private chCold95k;

    function setUp() public {
        meter = vm.addr(METER_KEY);
        token = new MockUSDC();
        channel = new DeliveryChannel(ChannelToken(address(token)));
        deadline = uint64(block.timestamp + 1_000);

        // Deploy wallets and open channels in setUp() so both the EIP-1271 wallet address
        // and all channel/paidJob/credit storage slots are cold at the start of the test tx.
        GasGriefingERC1271Wallet griefer = new GasGriefingERC1271Wallet();
        Cold95kERC1271Wallet coldWallet = new Cold95kERC1271Wallet();

        token.mint(address(griefer), 10_000);
        token.mint(address(coldWallet), 10_000);

        chGrief = griefer.approveAndOpen(
            token,
            channel,
            bytes32("l1-cold-grief-ch"),
            BilateralChannel.Terms(PROVIDER, meter, READER, deadline, defaultRates, channel.AUTH_EIP1271()),
            10_000
        );
        chCold95k = coldWallet.approveAndOpen(
            token,
            channel,
            bytes32("l1-cold-95k-ch"),
            BilateralChannel.Terms(COLD_PROVIDER, meter, READER, deadline, defaultRates, channel.AUTH_EIP1271()),
            10_000
        );
    }

    function _sign(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _makeEntry(
        bytes32 ch,
        bytes32 job,
        uint256 buyerKey,
        bytes memory encrypted
    ) private view returns (DeliveryChannel.Entry memory e) {
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: job,
            counters: [uint32(0), 0, 1_000, 0],
            packageHash: keccak256(encrypted),
            releaseHash: keccak256(abi.encodePacked(RELEASE))
        });
        e = DeliveryChannel.Entry({
            channel: ch,
            ceiling: 1_500,
            validUntil: deadline,
            voucher: _sign(buyerKey, channel.voucherDigest(ch, job, 1_500, deadline)),
            receipt: receipt,
            witness: _sign(METER_KEY, channel.receiptDigest(ch, receipt)),
            encrypted: encrypted,
            release: RELEASE
        });
    }

    function testL1SettleManyConstrainedGasProtectsCold95kEIP1271Row() public {
        DeliveryChannel.Entry[] memory batch = new DeliveryChannel.Entry[](2);
        batch[0] = _makeEntry(chGrief, bytes32("l1-cold-grief"), BUYER_KEY, new bytes(64));
        // Minimum-size package (40B) exercises the tightest remaining-row reserve bound
        // (260_000 + 40 * 12 = 260_480) with a cold ~95k-gas EIP-1271 wallet and cold
        // channels[channel], paidJob, and credit[COLD_PROVIDER] storage writes.
        batch[1] = _makeEntry(chCold95k, bytes32("l1-cold-95k"), WALLET_OWNER_KEY, new bytes(40));

        // Under constrained gas (340k), the 260k+ base remaining-row reserve caps the earlier
        // griefer right down to the reserve floor so the final cold ~95k EIP-1271 row still
        // retains enough gas to settle.
        uint256 accepted = channel.settleMany{gas: 340_000}(batch);
        require(accepted == 1, "final cold 95k EIP-1271 row settled");
        require(!channel.paidJob(chGrief, bytes32("l1-cold-grief")), "griefer skipped");
        require(channel.paidJob(chCold95k, bytes32("l1-cold-95k")), "l1-cold-95k paid");
        require(channel.credit(COLD_PROVIDER) == 1_200, "cold provider credited");
    }
}

// =============================================================================
// Stateful Invariant Test Suite
// =============================================================================

contract DeliveryChannelHandler {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant BUYER_BASE_KEY = 0x341;
    uint256 private constant METER_BASE_KEY = 0x518;
    uint256 private constant MAX_CHANNELS = 8;

    MockUSDC public immutable token;
    DeliveryChannel public immutable channel;

    address[2] private buyers;
    address[2] private providers = [address(0x8181), address(0x9122)];

    struct Tracked {
        bytes32 id;
        uint8 buyerIdx;
        uint8 providerIdx;
        uint64 deadline;
        uint128 deposited;
        uint128 spent;
        bool closed;
    }

    Tracked[] private tracked;
    mapping(bytes32 => mapping(bytes32 => bool)) private consumed;
    uint256 private totalMinted;
    uint256 private saltNonce;

    function _deploy(ChannelToken asset) internal virtual returns (DeliveryChannel) {
        return new DeliveryChannel(asset);
    }

    function _otherCredit() internal view virtual returns (uint256) {
        return 0;
    }

    constructor() {
        token = new MockUSDC();
        channel = _deploy(ChannelToken(address(token)));
        buyers[0] = vm.addr(BUYER_BASE_KEY);
        buyers[1] = vm.addr(BUYER_BASE_KEY + 1);

        // Seed 2 initial channels
        _openInternal(0, 0, 100, 60);
        _openInternal(1, 1, 100, 80);
    }

    function _sign(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _openInternal(uint8 bIdx, uint8 pIdx, uint128 deposit, uint64 duration) private {
        address b = buyers[bIdx];
        uint64 dl = uint64(block.timestamp + duration);
        BilateralChannel.Terms memory t = BilateralChannel.Terms({
            provider: providers[pIdx],
            meter: vm.addr(METER_BASE_KEY + pIdx),
            reader: bytes32(uint256(7 + bIdx)),
            deadline: dl,
            rates: [uint32(0), 0, 1_200_000, 0],
            authMode: channel.AUTH_EOA_ONLY()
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
                deadline: dl,
                deposited: deposit,
                spent: 0,
                closed: false
            })
        );
    }

    function openChannel(uint8 buyerSeed, uint8 providerSeed, uint8 depositSeed, uint8 durationSeed) external {
        if (tracked.length >= MAX_CHANNELS) return;
        uint8 bIdx = buyerSeed % 2;
        uint8 pIdx = providerSeed % 2;
        uint128 deposit = uint128(depositSeed % 150) + 10;
        uint64 duration = uint64(durationSeed % 120) + 20;
        _openInternal(bIdx, pIdx, deposit, duration);
    }

    function settleBatch(uint8 chanSeed, uint8 jobNum, uint8 count, uint8 cap, bool corruptRelease) external {
        uint256 idx = chanSeed % tracked.length;
        Tracked storage tr = tracked[idx];

        bytes32 job = bytes32(uint256(jobNum % 8) + 1);
        uint32 visible = uint32(count % 20);
        uint128 ceiling = uint128(cap % 26);
        bytes memory encrypted = new bytes(80);
        bytes32 release = keccak256(abi.encode(tr.id, job, visible));

        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt({
            job: job,
            counters: [uint32(0), 0, visible, 0],
            packageHash: keccak256(encrypted),
            releaseHash: keccak256(abi.encodePacked(release))
        });

        DeliveryChannel.Entry[] memory entries = new DeliveryChannel.Entry[](2);
        entries[0] = DeliveryChannel.Entry({
            channel: tr.id,
            ceiling: ceiling,
            validUntil: tr.deadline,
            voucher: _sign(BUYER_BASE_KEY + tr.buyerIdx, channel.voucherDigest(tr.id, job, ceiling, tr.deadline)),
            receipt: receipt,
            witness: _sign(METER_BASE_KEY + tr.providerIdx, channel.receiptDigest(tr.id, receipt)),
            encrypted: encrypted,
            release: corruptRelease ? bytes32(0) : release
        });
        entries[1] = entries[0]; // duplicate must always be skipped

        uint128 expected = (uint128(visible) * 1_200_000) / 1_000_000;
        bool payableNow = !tr.closed && block.timestamp < tr.deadline && !corruptRelease && !consumed[tr.id][job]
            && expected > 0 && expected <= ceiling && ceiling <= tr.deposited - tr.spent;

        uint256 accepted = channel.settleMany(entries);
        require(accepted == (payableNow ? 1 : 0), "batch accepted mismatch");

        if (payableNow) {
            tr.spent += expected;
            consumed[tr.id][job] = true;
        }
        require(channel.paidJob(tr.id, job) == consumed[tr.id][job], "paidJob mismatch");
    }

    function advance(uint8 seconds_) external {
        vm.warp(block.timestamp + (seconds_ % 15));
    }

    function closeChannel(uint8 chanSeed) external {
        uint256 idx = chanSeed % tracked.length;
        Tracked storage tr = tracked[idx];
        if (!tr.closed && block.timestamp >= tr.deadline) {
            channel.close(tr.id);
            tr.closed = true;
        }
    }

    function withdraw(uint8 partySeed) external {
        uint256 p = partySeed % 4;
        address party = p < 2 ? buyers[p] : providers[p - 2];
        if (channel.credit(party) > 0) {
            vm.prank(party);
            channel.withdraw();
        }
    }

    function verify() external view {
        uint256 totalActiveDeposits;
        for (uint256 i; i < tracked.length; ++i) {
            Tracked storage tr = tracked[i];
            BilateralChannel.Channel memory c = channel.state(tr.id);
            require(c.deposited == tr.deposited, "deposited mismatch");
            require(c.spent == tr.spent, "spent mismatch");
            require(c.closed == tr.closed, "closed mismatch");
            require(c.spent <= c.deposited, "overspent");
            if (!c.closed) {
                totalActiveDeposits += uint256(c.deposited - c.spent);
            }
        }

        uint256 totalUnclaimedCredits =
            channel.credit(buyers[0]) + channel.credit(buyers[1]) + channel.credit(providers[0])
                + channel.credit(providers[1]) + _otherCredit();

        uint256 totalPartyBalances =
            token.balanceOf(buyers[0]) + token.balanceOf(buyers[1]) + token.balanceOf(providers[0])
                + token.balanceOf(providers[1]);

        uint256 escrowBalance = token.balanceOf(address(channel));
        require(escrowBalance == totalActiveDeposits + totalUnclaimedCredits, "escrow conservation");
        require(escrowBalance + totalPartyBalances == totalMinted, "total supply conservation");
    }
}

contract DeliveryChannelInvariant {
    DeliveryChannelHandler private handler;

    function setUp() public {
        handler = new DeliveryChannelHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_conservationOfFunds() public view {
        handler.verify();
    }
}
