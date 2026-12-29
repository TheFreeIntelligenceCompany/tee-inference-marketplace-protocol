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

interface IERC20Permit {
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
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
    /// @dev There is no early close, so this bounds how long a mistyped deadline can lock a deposit.
    uint256 public constant MAX_CHANNEL_DURATION = 30 days;

    bytes32 private constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant VOUCHER =
        keccak256("JobVoucher(bytes32 channel,bytes32 job,uint128 ceiling,uint64 validUntil)");
    bytes32 private constant RECEIPT = keccak256(
        "FinalReceipt(bytes32 channel,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash)"
    );
    bytes32 public constant OPEN_CHANNEL_TYPEHASH = keccak256(
        "OpenChannel(address buyer,bytes32 salt,address provider,address meter,bytes32 reader,uint64 deadline,uint32 uncachedRate,uint32 cachedRate,uint32 visibleRate,uint32 reasoningRate,uint8 authMode,uint128 deposit,uint256 nonce,uint256 sigDeadline)"
    );
    bytes32 public constant WITHDRAW_TO_TYPEHASH =
        keccak256("WithdrawTo(address account,address recipient,uint256 nonce,uint256 sigDeadline)");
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
    error SignatureExpired();
    error InvalidNonce();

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
    mapping(address => uint256) public openNonces;
    mapping(address => uint256) public withdrawNonces;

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
        return _open(msg.sender, salt, terms, deposit);
    }

    /// @notice Opens a channel on behalf of `buyer` using an EIP-712 open authorization and an
    ///         EIP-2612 token permit, enabling gasless USDC-only onboarding via any relayer.
    function openChannelWithPermit(
        address buyer,
        bytes32 salt,
        Terms calldata terms,
        uint128 deposit,
        uint256 nonce,
        uint256 sigDeadline,
        bytes calldata openSig,
        uint256 permitDeadline,
        uint8 permitV,
        bytes32 permitR,
        bytes32 permitS
    ) external returns (bytes32 channel) {
        if (buyer == address(0)) revert InvalidIdentity();
        if (block.timestamp > sigDeadline) revert SignatureExpired();
        if (nonce != openNonces[buyer]) revert InvalidNonce();
        if (terms.authMode > AUTH_EIP1271) revert InvalidAuthMode();
        if (terms.authMode == AUTH_EOA_ONLY && isContract(buyer)) revert InvalidAuthMode();

        bytes32 digest = openChannelDigest(buyer, salt, terms, deposit, nonce, sigDeadline);
        if (!signedByBuyer(digest, openSig, buyer, terms.authMode, type(uint256).max)) {
            revert InvalidAuthorization();
        }

        // Consume nonce before external calls (CEI).
        openNonces[buyer] = nonce + 1;

        // Best-effort EIP-2612 permit: immune to permit front-running DoS because if an attacker
        // front-runs `token.permit(...)`, the allowance is already set and `_safeTransferFrom` succeeds.
        try IERC20Permit(address(token)).permit(
            buyer, address(this), deposit, permitDeadline, permitV, permitR, permitS
        ) {} catch {}

        channel = _open(buyer, salt, terms, deposit);
    }

    function _open(address buyer, bytes32 salt, Terms calldata terms, uint128 deposit)
        private
        returns (bytes32 channel)
    {
        channel = channelFor(buyer, salt, terms, deposit);
        if (channels[channel].buyer != address(0)) revert ChannelExists();
        if (
            buyer == address(0) || terms.provider == address(0) || terms.meter == address(0)
                || terms.reader == bytes32(0)
        ) {
            revert InvalidIdentity();
        }
        if (terms.authMode > AUTH_EIP1271) revert InvalidAuthMode();
        if (terms.authMode == AUTH_EOA_ONLY && isContract(buyer)) revert InvalidAuthMode();
        if (
            terms.deadline <= block.timestamp || terms.deadline - block.timestamp > MAX_CHANNEL_DURATION
                || deposit == 0
        ) revert InvalidFunding();

        // Effects before external token interactions (CEI).
        channels[channel] = Channel(terms, buyer, deposit, 0, false);

        uint256 before = token.balanceOf(address(this));
        _safeTransferFrom(buyer, address(this), deposit);
        if (token.balanceOf(address(this)) != before + deposit) revert ShortFunding();

        emit Funded(channel, buyer, terms.provider, deposit);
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

    function openChannelDigest(
        address buyer,
        bytes32 salt,
        Terms calldata terms,
        uint128 deposit,
        uint256 nonce,
        uint256 sigDeadline
    ) public view returns (bytes32) {
        return typedDigest(
            keccak256(
                abi.encode(
                    OPEN_CHANNEL_TYPEHASH,
                    buyer,
                    salt,
                    terms.provider,
                    terms.meter,
                    terms.reader,
                    terms.deadline,
                    terms.rates[0],
                    terms.rates[1],
                    terms.rates[2],
                    terms.rates[3],
                    terms.authMode,
                    deposit,
                    nonce,
                    sigDeadline
                )
            )
        );
    }

    function withdrawToDigest(address account, address recipient, uint256 nonce, uint256 sigDeadline)
        public
        view
        returns (bytes32)
    {
        return typedDigest(keccak256(abi.encode(WITHDRAW_TO_TYPEHASH, account, recipient, nonce, sigDeadline)));
    }

    /// @dev True for an address with code, except an EIP-7702 delegation (0xef0100 and an address). That is
    ///      still a key, and EIP-3541 stops a contract from having code that starts with 0xef.
    function isContract(address account) private view returns (bool) {
        bytes memory code = account.code;
        return code.length != 0 && !(code.length == 23 && bytes3(code) == 0xef0100);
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
        creditProvider(channel, receipt.job, c.terms.provider, actual);

        emit Delivered(channel, receipt.job, receipt.packageHash, actual);
        afterDelivery(channel, receipt.job, encrypted, release);
    }

    function afterDelivery(bytes32 channel, bytes32 job, bytes calldata encrypted, bytes32 release) internal virtual {}

    function creditProvider(bytes32, bytes32, address provider, uint128 amount) internal virtual {
        credit[provider] += amount;
    }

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
        uint256 amount = _withdrawFor(msg.sender, msg.sender);
        emit Withdrawn(msg.sender, amount);
    }

    /// @notice Withdraws accrued credit to `recipient`, allowing recovery if `msg.sender` is token-blacklisted.
    function withdrawTo(address recipient) public {
        uint256 amount = _withdrawFor(msg.sender, recipient);
        emit Withdrawn(msg.sender, amount);
        emit WithdrawnTo(msg.sender, recipient, amount);
    }

    /// @notice Withdraws `account`'s accrued credit to `recipient` using an EIP-712 signature,
    ///         enabling gasless USDC-only withdrawal via any relayer.
    function withdrawToWithSig(
        address account,
        address recipient,
        uint256 nonce,
        uint256 sigDeadline,
        bytes calldata sig
    ) external returns (uint256 amount) {
        if (account == address(0) || recipient == address(0)) revert InvalidIdentity();
        if (block.timestamp > sigDeadline) revert SignatureExpired();
        if (nonce != withdrawNonces[account]) revert InvalidNonce();

        bytes32 digest = withdrawToDigest(account, recipient, nonce, sigDeadline);
        // The account's own key always counts, also after an EIP-7702 delegation. No key matches a contract.
        if (
            !signedByEOA(digest, sig, account)
                && !signedByBuyer(digest, sig, account, AUTH_EIP1271, type(uint256).max)
        ) {
            revert InvalidAuthorization();
        }

        // Consume nonce before external token transfer (CEI).
        withdrawNonces[account] = nonce + 1;

        amount = _withdrawFor(account, recipient);
        emit Withdrawn(account, amount);
        emit WithdrawnTo(account, recipient, amount);
    }

    function _withdrawFor(address account, address recipient) private returns (uint256 amount) {
        if (recipient == address(0) || recipient == address(this)) revert InvalidIdentity();
        amount = credit[account];
        if (amount == 0) revert NothingToWithdraw();

        // Effects before external token transfer (CEI).
        credit[account] = 0;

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
