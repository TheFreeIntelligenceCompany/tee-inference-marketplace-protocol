// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BilateralChannel, ChannelToken} from "../src/BilateralChannel.sol";
import {DeliveryChannel} from "../src/DeliveryChannel.sol";
import {MarketChannel} from "../src/MarketChannel.sol";
import {MockUSDC} from "./MockUSDC.sol";
import {DeliveryChannelHandler, Vm} from "./DeliveryChannel.t.sol";

contract MarketChannelTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant BUYER_KEY = 0xB123;
    uint256 private constant METER_KEY = 0xABCD;
    address private constant PROVIDER = address(0x1337);
    address private constant CREATOR = address(0xFEE);

    event Fee(bytes32 indexed channel, bytes32 indexed job, uint128 amount);

    MockUSDC private token;
    MarketChannel private channel;
    address private buyer;

    function setUp() public {
        buyer = vm.addr(BUYER_KEY);
        token = new MockUSDC();
        channel = new MarketChannel(ChannelToken(address(token)), 100, CREATOR);
        token.mint(buyer, type(uint96).max);
        vm.prank(buyer);
        token.approve(address(channel), type(uint256).max);
    }

    function _open(address provider, uint128 amount) private returns (bytes32) {
        // One micro-USDC per output token, so the number of tokens is the charge.
        uint32[4] memory rates = [uint32(0), 0, 1_000_000, 0];
        vm.prank(buyer);
        return channel.open(
            keccak256(abi.encode(provider, amount)),
            BilateralChannel.Terms(
                provider, vm.addr(METER_KEY), bytes32(uint256(42)), uint64(block.timestamp + 1_000), rates, 0
            ),
            amount
        );
    }

    function _sign(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _entry(bytes32 ch, bytes32 job, uint32 charge, bytes memory package)
        private
        view
        returns (DeliveryChannel.Entry memory)
    {
        bytes32 release = bytes32(uint256(266));
        uint64 validUntil = uint64(block.timestamp + 1_000);
        BilateralChannel.Receipt memory receipt = BilateralChannel.Receipt(
            job, [uint32(0), 0, charge, 0], keccak256(package), keccak256(abi.encodePacked(release))
        );
        return DeliveryChannel.Entry({
            channel: ch,
            ceiling: charge,
            validUntil: validUntil,
            voucher: _sign(BUYER_KEY, channel.voucherDigest(ch, job, charge, validUntil)),
            receipt: receipt,
            witness: _sign(METER_KEY, channel.receiptDigest(ch, receipt)),
            encrypted: package,
            release: release
        });
    }

    function _claim(DeliveryChannel.Entry memory e) private {
        channel.claim(e.channel, e.ceiling, e.validUntil, e.voucher, e.receipt, e.witness, e.encrypted, e.release);
    }

    function test_feeIsSplitFromTheProvidersPart() public {
        bytes32 ch = _open(PROVIDER, 10_000);
        vm.expectEmit(true, true, true, true, address(channel));
        emit Fee(ch, "job", 50);
        _claim(_entry(ch, "job", 5_000, new bytes(1_000)));
        require(channel.credit(PROVIDER) == 4_950 && channel.credit(CREATOR) == 50, "1% to the creator");

        vm.warp(block.timestamp + 1_001);
        channel.close(ch);
        require(channel.credit(buyer) == 5_000, "the buyer pays exactly the charge");

        vm.prank(CREATOR);
        channel.withdraw();
        require(token.balanceOf(CREATOR) == 50, "the creator collects");
    }

    function testFuzz_feeSplitKeepsTheTokenBalance(uint16 feeBps, uint32 charge, bool creatorIsProvider) public {
        channel = new MarketChannel(ChannelToken(address(token)), feeBps % 501, CREATOR);
        vm.prank(buyer);
        token.approve(address(channel), type(uint256).max);
        address provider = creatorIsProvider ? CREATOR : PROVIDER;
        charge = charge == 0 ? 1 : charge;
        bytes32 ch = _open(provider, charge);
        _claim(_entry(ch, "job", charge, new bytes(1_000)));
        uint256 fee = uint256(charge) * (feeBps % 501) / 10_000;
        require(channel.credit(CREATOR) == (creatorIsProvider ? charge : fee), "creator");
        require(creatorIsProvider || channel.credit(provider) == charge - fee, "provider");
        require(token.balanceOf(address(channel)) == charge, "credits equal the money held");
    }

    /// The limits that timp/keeper.py uses must also be enough for the fee.
    function test_keeperGasSettlesFullBatchWithFee() public {
        uint256[4] memory sizes = [uint256(1_000), 8_000, 16_000, 32_768];
        for (uint256 s; s < sizes.length; ++s) {
            uint256 per = 280_000 + sizes[s] * 32 + 130 * 16;
            uint256 n = 8;
            while (50_000 + n * per > 6_000_000) --n;
            bytes memory package = new bytes(sizes[s]);
            for (uint256 j; j < package.length; ++j) package[j] = 0xab;
            DeliveryChannel.Entry[] memory e = new DeliveryChannel.Entry[](n);
            for (uint256 i; i < n; ++i) {
                // Every row has a new provider, so that every row writes a new credit.
                bytes32 ch = _open(address(uint160(0x10000 + s * 100 + i)), 20_000);
                e[i] = _entry(ch, keccak256(abi.encode(s, i)), 20_000, package);
            }
            bytes memory cd = abi.encodeCall(channel.settleMany, (e));
            uint256 intrinsic = 21_000;
            for (uint256 j; j < cd.length; ++j) intrinsic += cd[j] == 0 ? 4 : 16;
            (bool ok, bytes memory r) = address(channel).call{gas: 100_000 + n * per - intrinsic}(cd);
            require(ok && abi.decode(r, (uint256)) == n, "the keeper's gas skipped a valid row");
        }
    }

    function _deploy(uint256 feeBps, address recipient) external {
        new MarketChannel(ChannelToken(address(token)), feeBps, recipient);
    }

    function test_constructorRefusesABadFee() public {
        this._deploy(0, CREATOR);
        this._deploy(500, CREATOR);
        vm.expectRevert(MarketChannel.InvalidFee.selector);
        this._deploy(501, CREATOR);
        vm.expectRevert(MarketChannel.InvalidFee.selector);
        this._deploy(100, address(0));
        vm.expectRevert(MarketChannel.InvalidFee.selector);
        this._deploy(100, address(token));
        // A new contract, so that the address of its first contract is known.
        Deployer deployer = new Deployer();
        address self = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", address(deployer), uint8(1))))));
        vm.expectRevert(MarketChannel.InvalidFee.selector);
        deployer.deploy(ChannelToken(address(token)), self);
        assert(deployer.deploy(ChannelToken(address(token)), CREATOR) == self);
    }
}

contract Deployer {
    function deploy(ChannelToken asset, address recipient) external returns (address) {
        return address(new MarketChannel(asset, 100, recipient));
    }
}

contract MarketChannelHandler is DeliveryChannelHandler {
    address private constant CREATOR = address(0xFEE);

    function _deploy(ChannelToken asset) internal override returns (DeliveryChannel) {
        return new MarketChannel(asset, 500, CREATOR);
    }

    function _otherCredit() internal view override returns (uint256) {
        return channel.credit(CREATOR);
    }
}

contract MarketChannelInvariant {
    MarketChannelHandler private handler;

    function setUp() public {
        handler = new MarketChannelHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_conservationOfFundsWithFee() public view {
        handler.verify();
    }
}
