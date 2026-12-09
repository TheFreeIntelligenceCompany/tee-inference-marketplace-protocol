// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface ChannelToken {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Research channel for a known non-rebasing exact-transfer ERC-20.
contract BilateralChannel {
    uint256 public constant MAX_PACKAGE = 32_768;
    bytes32 private constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant VOUCHER =
        keccak256("JobVoucher(bytes32 channel,bytes32 job,uint128 ceiling,uint64 validUntil)");
    bytes32 private constant RECEIPT = keccak256(
        "FinalReceipt(bytes32 channel,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash)"
    );
    uint256 private constant HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    struct Terms {
        address provider;
        address meter;
        bytes32 reader;
        uint64 deadline;
        uint32[4] rates;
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

    constructor(ChannelToken token_) {
        require(address(token_) != address(0), "token");
        token = token_;
    }

    function channelFor(address buyer, bytes32 salt, Terms calldata terms, uint128 deposit) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), buyer, salt, terms, deposit));
    }

    function state(bytes32 channel) external view returns (Channel memory) {
        return channels[channel];
    }

    function open(bytes32 salt, Terms calldata terms, uint128 deposit) external returns (bytes32 channel) {
        channel = channelFor(msg.sender, salt, terms, deposit);
        require(channels[channel].buyer == address(0), "exists");
        require(terms.provider != address(0) && terms.meter != address(0) && terms.reader != bytes32(0), "identity");
        require(terms.deadline > block.timestamp && deposit != 0, "funding");
        channels[channel] = Channel(terms, msg.sender, deposit, 0, false);
        uint256 before = token.balanceOf(address(this));
        require(token.transferFrom(msg.sender, address(this), deposit), "transfer");
        require(token.balanceOf(address(this)) == before + deposit, "short funding");
        emit Funded(channel, msg.sender, terms.provider, deposit);
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, keccak256("BilateralChannel"), keccak256("1"), block.chainid, address(this)));
    }

    function typedDigest(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function voucherDigest(bytes32 channel, bytes32 job, uint128 ceiling, uint64 validUntil) public view returns (bytes32) {
        return typedDigest(keccak256(abi.encode(VOUCHER, channel, job, ceiling, validUntil)));
    }

    function receiptDigest(bytes32 channel, Receipt calldata receipt) public view returns (bytes32) {
        return typedDigest(keccak256(abi.encode(RECEIPT, channel, receipt.job, receipt.counters[0], receipt.counters[1],
            receipt.counters[2], receipt.counters[3], receipt.packageHash, receipt.releaseHash)));
    }

    function signedBy(bytes32 digest, bytes calldata signature, address expected) private pure returns (bool) {
        if (signature.length != 65) return false;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        return (v == 27 || v == 28) && uint256(s) <= HALF_ORDER && ecrecover(digest, v, r, s) == expected;
    }

    function claim(bytes32 channel, uint128 ceiling, uint64 validUntil, bytes calldata voucher, Receipt calldata receipt,
        bytes calldata witness, bytes calldata encrypted, bytes32 release) external {
        Channel storage c = channels[channel];
        require(c.buyer != address(0) && !c.closed, "inactive");
        require(block.timestamp < validUntil && validUntil <= c.terms.deadline, "claim window");
        require(receipt.job != bytes32(0) && !paidJob[channel][receipt.job], "job already paid or invalid");
        require(signedBy(voucherDigest(channel, receipt.job, ceiling, validUntil), voucher, c.buyer), "authorization");
        require(signedBy(receiptDigest(channel, receipt), witness, c.terms.meter), "receipt");
        require(encrypted.length >= 40 && encrypted.length <= MAX_PACKAGE, "package size");
        require(keccak256(encrypted) == receipt.packageHash && keccak256(abi.encodePacked(release)) == receipt.releaseHash,
            "delivery");

        uint128 actual = billed(receipt.counters, c.terms.rates);
        require(actual > 0 && actual <= ceiling && ceiling <= c.deposited - c.spent, "cap");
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

    /// Anyone can return unused funds once all signed claim windows have ended.
    function close(bytes32 channel) external {
        Channel storage c = channels[channel];
        require(c.buyer != address(0) && !c.closed && block.timestamp >= c.terms.deadline, "active or absent");
        c.closed = true;
        uint128 unused = c.deposited - c.spent;
        credit[c.buyer] += unused;
        emit Closed(channel, unused);
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        require(amount != 0, "empty");
        credit[msg.sender] = 0;
        require(token.transfer(msg.sender, amount), "transfer");
        emit Withdrawn(msg.sender, amount);
    }
}
