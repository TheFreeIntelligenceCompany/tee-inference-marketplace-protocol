// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface ChannelToken {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}

/// @title BilateralChannel
/// @notice Abstract bilateral payment channel for a known non-rebasing exact-transfer ERC-20 token.
///         Buyers escrow funds under immutable channel terms; claims settle with a buyer
///         JobVoucher (strict EOA or EIP-1271 per immutable `terms.authMode`) and a TEE meter
///         FinalReceipt (strict EOA ecrecover).
abstract contract BilateralChannel {
    uint256 public constant MIN_PACKAGE = 40;
    uint256 public constant MAX_PACKAGE = 32_768;
    uint256 public constant BATCH_EIP1271_GAS_CAP = 100_000;
    uint8 public constant AUTH_EOA_ONLY = 0;
    uint8 public constant AUTH_EIP1271 = 1;

    bytes32 private constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant VOUCHER =
        keccak256("JobVoucher(bytes32 channel,bytes32 job,uint128 ceiling,uint64 validUntil)");
    bytes32 private constant RECEIPT = keccak256(
        "FinalReceipt(bytes32 channel,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash)"
    );
    uint256 private constant HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    bytes4 private constant EIP1271_MAGIC = 0x1626ba7e;

    error ZeroToken();
    error ChannelExists();
    error InvalidIdentity();
    error InvalidFunding();
    error InvalidAuthMode();
    error TransferFailed();
    error ShortFunding();
    error ChannelInactive();
    error InvalidClaimWindow();
    error InvalidOrPaidJob();
    error InvalidAuthorization();
    error InvalidReceipt();
    error InvalidPackageSize();
    error InvalidDelivery();
    error CapExceeded();
    error ChannelActiveOrAbsent();
    error NothingToWithdraw();

    struct Terms {
        address provider;
        address meter;
        bytes32 reader;
        uint64 deadline;
        uint32[4] rates;
        uint8 authMode;
    }

    struct Channel {
        Terms terms;
        address buyer;
        uint128 deposited;
        uint128 spent;
        bool closed;
    }

    struct Receipt {
        bytes32 job;
        uint32[4] counters;
        bytes32 packageHash;
        bytes32 releaseHash;
    }

    ChannelToken public immutable token;
    mapping(bytes32 => Channel) private channels;
    mapping(bytes32 => mapping(bytes32 => bool)) public paidJob;
    mapping(address => uint256) public credit;

    event Funded(bytes32 indexed channel, address indexed buyer, address indexed provider, uint128 deposited);
    event Delivered(bytes32 indexed channel, bytes32 indexed job, bytes32 packageHash, uint128 amount);
    event Closed(bytes32 indexed channel, uint128 returned);
    event Withdrawn(address indexed account, uint256 amount);
    event WithdrawnTo(address indexed account, address indexed recipient, uint256 amount);

    constructor(ChannelToken token_) {
        if (address(token_) == address(0)) revert ZeroToken();
        token = token_;
    }

    function channelFor(address buyer, bytes32 salt, Terms calldata terms, uint128 deposit)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), buyer, salt, terms, deposit));
    }

    function state(bytes32 channel) external view returns (Channel memory) {
        return channels[channel];
    }

    function open(bytes32 salt, Terms calldata terms, uint128 deposit) external returns (bytes32 channel) {
        channel = channelFor(msg.sender, salt, terms, deposit);
        if (channels[channel].buyer != address(0)) revert ChannelExists();
        if (terms.provider == address(0) || terms.meter == address(0) || terms.reader == bytes32(0)) {
            revert InvalidIdentity();
        }
        if (terms.authMode > AUTH_EIP1271) revert InvalidAuthMode();
        if (terms.authMode == AUTH_EOA_ONLY && msg.sender.code.length != 0) revert InvalidAuthMode();
        if (terms.deadline <= block.timestamp || deposit == 0) revert InvalidFunding();

        // Effects before external token interactions (CEI).
        channels[channel] = Channel(terms, msg.sender, deposit, 0, false);

        uint256 before = token.balanceOf(address(this));
        _safeTransferFrom(msg.sender, address(this), deposit);
        if (token.balanceOf(address(this)) != before + deposit) revert ShortFunding();

        emit Funded(channel, msg.sender, terms.provider, deposit);
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, keccak256("BilateralChannel"), keccak256("1"), block.chainid, address(this)));
    }

    function typedDigest(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function voucherDigest(bytes32 channel, bytes32 job, uint128 ceiling, uint64 validUntil)
        public
        view
        returns (bytes32)
    {
        return typedDigest(keccak256(abi.encode(VOUCHER, channel, job, ceiling, validUntil)));
    }

    function receiptDigest(bytes32 channel, Receipt calldata receipt) public view returns (bytes32) {
        return typedDigest(
            keccak256(
                abi.encode(
                    RECEIPT,
                    channel,
                    receipt.job,
                    receipt.counters[0],
                    receipt.counters[1],
                    receipt.counters[2],
                    receipt.counters[3],
                    receipt.packageHash,
                    receipt.releaseHash
                )
            )
        );
    }

    /// @dev Verifies a strict low-s secp256k1 EOA signature.
    function signedByEOA(bytes32 digest, bytes calldata signature, address expected) private pure returns (bool) {
        if (expected == address(0) || signature.length != 65) return false;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if ((v != 27 && v != 28) || uint256(s) == 0 || uint256(s) > HALF_ORDER) return false;
        return ecrecover(digest, v, r, s) == expected;
    }

    /// @dev Verifies a buyer signature according to the channel's immutable `authMode`:
    ///      - `AUTH_EOA_ONLY`: strict 65-byte low-s secp256k1 ecrecover (ignores `expected.code.length`,
    ///        closing EIP-7702 delegation TOCTOU after open / admission).
    ///      - `AUTH_EIP1271`: requires `expected.code.length > 0` and calls bounded EIP-1271
    ///        `isValidSignature` with a 32-byte return-data copy cap and explicit gas cap.
    function signedByBuyer(
        bytes32 digest,
        bytes calldata signature,
        address expected,
        uint8 authMode,
        uint256 eip1271GasCap
    ) private view returns (bool) {
        if (expected == address(0)) return false;
        if (authMode == AUTH_EOA_ONLY) {
            return signedByEOA(digest, signature, expected);
        }
        if (authMode == AUTH_EIP1271) {
            if (expected.code.length == 0) return false;
            bytes memory callData = abi.encodeCall(IERC1271.isValidSignature, (digest, signature));
            uint256 available = gasleft();
            uint256 callGas = available < eip1271GasCap ? available : eip1271GasCap;
            bool ok;
            bytes4 magic;
            uint256 retSize;
            assembly ("memory-safe") {
                ok := staticcall(callGas, expected, add(callData, 32), mload(callData), 0x00, 0x20)
                retSize := returndatasize()
                if gt(retSize, 31) { magic := mload(0x00) }
            }
            return ok && retSize >= 32 && magic == EIP1271_MAGIC;
        }
        return false;
    }

    function claim(
        bytes32 channel,
        uint128 ceiling,
        uint64 validUntil,
        bytes calldata voucher,
        Receipt calldata receipt,
        bytes calldata witness,
        bytes calldata encrypted,
        bytes32 release
    ) external {
        _claim(channel, ceiling, validUntil, voucher, receipt, witness, encrypted, release, type(uint256).max);
    }

    function _claim(
        bytes32 channel,
        uint128 ceiling,
        uint64 validUntil,
        bytes calldata voucher,
        Receipt calldata receipt,
        bytes calldata witness,
        bytes calldata encrypted,
        bytes32 release,
        uint256 eip1271GasCap
    ) internal {
        Channel storage c = channels[channel];
        if (c.buyer == address(0) || c.closed) revert ChannelInactive();
        if (block.timestamp >= validUntil || validUntil > c.terms.deadline) revert InvalidClaimWindow();
        if (receipt.job == bytes32(0) || paidJob[channel][receipt.job]) revert InvalidOrPaidJob();

        if (
            !signedByBuyer(
                voucherDigest(channel, receipt.job, ceiling, validUntil),
                voucher,
                c.buyer,
                c.terms.authMode,
                eip1271GasCap
            )
        ) {
            revert InvalidAuthorization();
        }
        // Enclave meter key is strictly EOA ecrecover.
        if (!signedByEOA(receiptDigest(channel, receipt), witness, c.terms.meter)) {
            revert InvalidReceipt();
        }

        if (encrypted.length < MIN_PACKAGE || encrypted.length > MAX_PACKAGE) revert InvalidPackageSize();
        if (keccak256(encrypted) != receipt.packageHash || keccak256(abi.encodePacked(release)) != receipt.releaseHash)
        {
            revert InvalidDelivery();
        }

        uint128 actual = billed(receipt.counters, c.terms.rates);
        if (actual == 0 || actual > ceiling || ceiling > c.deposited - c.spent) revert CapExceeded();

        // Effects (CEI).
        paidJob[channel][receipt.job] = true;
        c.spent += actual;
        credit[c.terms.provider] += actual;

        emit Delivered(channel, receipt.job, receipt.packageHash, actual);
        afterDelivery(channel, receipt.job, encrypted, release);
    }

    function afterDelivery(bytes32 channel, bytes32 job, bytes calldata encrypted, bytes32 release) internal virtual {}

    function billed(uint32[4] calldata counts, uint32[4] storage rates) internal view virtual returns (uint128 amount) {
        for (uint256 i; i < 4; ++i) {
            amount += uint128(counts[i]) * rates[i];
        }
    }

    /// @notice Anyone can return unused funds once all signed claim windows have ended.
    function close(bytes32 channel) external {
        Channel storage c = channels[channel];
        if (c.buyer == address(0) || c.closed || block.timestamp < c.terms.deadline) {
            revert ChannelActiveOrAbsent();
        }
        c.closed = true;
        uint128 unused = c.deposited - c.spent;
        credit[c.buyer] += unused;
        emit Closed(channel, unused);
    }

    function withdraw() external {
        uint256 amount = _withdraw(msg.sender);
        emit Withdrawn(msg.sender, amount);
    }

    /// @notice Withdraws accrued credit to `recipient`, allowing recovery if `msg.sender` is token-blacklisted.
    function withdrawTo(address recipient) public {
        uint256 amount = _withdraw(recipient);
        emit Withdrawn(msg.sender, amount);
        emit WithdrawnTo(msg.sender, recipient, amount);
    }

    function _withdraw(address recipient) private returns (uint256 amount) {
        if (recipient == address(0)) revert InvalidIdentity();
        amount = credit[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        // Effects before external token transfer (CEI).
        credit[msg.sender] = 0;

        _safeTransfer(recipient, amount);
    }

    function _safeTransferFrom(address from, address to, uint256 amount) private {
        if (address(token).code.length == 0) revert TransferFailed();
        (bool ok, bytes memory data) =
            address(token).call(abi.encodeCall(ChannelToken.transferFrom, (from, to, amount)));
        if (!ok || (data.length != 0 && (data.length != 32 || !abi.decode(data, (bool))))) {
            revert TransferFailed();
        }
    }

    function _safeTransfer(address to, uint256 amount) private {
        if (address(token).code.length == 0) revert TransferFailed();
        (bool ok, bytes memory data) = address(token).call(abi.encodeCall(ChannelToken.transfer, (to, amount)));
        if (!ok || (data.length != 0 && (data.length != 32 || !abi.decode(data, (bool))))) {
            revert TransferFailed();
        }
    }
}
