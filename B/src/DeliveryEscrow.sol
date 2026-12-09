// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IToken {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Research escrow for a known, non-rebasing, exact-transfer six-decimal token.
/// A slot funds one request to one provider. The buyer selects the receipt signer.
contract DeliveryEscrow {
    uint256 public constant MAX_PACKAGE = 32_768;
    bytes32 private constant DOMAIN = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant VOUCHER = keccak256("Voucher(bytes32 slot,bytes32 job,uint128 ceiling)");
    bytes32 private constant RECEIPT = keccak256(
        "Receipt(bytes32 slot,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash,bool terminal)"
    );
    uint256 private constant HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    IToken public immutable token;

    struct Terms {
        address provider;
        address signer;
        bytes32 reader; // buyer's X25519 public key, authenticated by the deposit transaction
        uint64 deadline;
        uint32[4] rates; // micro-USDC per token: uncached input, cached input, visible output, private reasoning
    }
    struct Slot {
        Terms terms;
        address buyer;
        uint128 deposit;
        uint128 paid;
        bytes32 activeJob;
        uint32[4] counters;
        bool closed;
    }
    struct Receipt {
        bytes32 job; // salted commitment shared with the measured runtime
        uint32[4] counters;
        bytes32 packageHash;
        bytes32 releaseHash;
        bool terminal;
    }
    mapping(bytes32 => Slot) private slots;
    mapping(address => uint256) public credit;

    event Funded(bytes32 indexed slot, address indexed buyer, address indexed provider);
    // Complete bytes are in the claim call frame. Direct submissions also retain them in transaction input.
    event Delivered(bytes32 indexed slot, bytes32 indexed job, bytes32 packageHash, uint128 total, bool terminal);
    event Returned(bytes32 indexed slot, uint256 amount);

    constructor(IToken token_) {
        require(address(token_) != address(0), "token");
        token = token_;
    }

    function slotFor(address buyer, bytes32 salt, Terms calldata terms, uint128 deposit) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), buyer, salt, terms, deposit));
    }

    function state(bytes32 id) external view returns (Slot memory) { return slots[id]; }

    function open(bytes32 salt, Terms calldata terms, uint128 deposit) external returns (bytes32 id) {
        id = slotFor(msg.sender, salt, terms, deposit);
        require(slots[id].buyer == address(0), "slot exists");
        require(terms.provider != address(0) && terms.signer != address(0) && terms.reader != 0, "identity");
        require(terms.deadline > block.timestamp && deposit != 0, "funding");
        Slot storage s = slots[id];
        s.buyer = msg.sender;
        s.terms = terms;
        s.deposit = deposit;
        require(token.transferFrom(msg.sender, address(this), deposit), "transfer");
        emit Funded(id, msg.sender, terms.provider);
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, keccak256("DeliveryEscrow"), keccak256("1"), block.chainid, address(this)));
    }

    function digest(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function voucherDigest(bytes32 id, bytes32 job, uint128 ceiling) public view returns (bytes32) {
        return digest(keccak256(abi.encode(VOUCHER, id, job, ceiling)));
    }

    function receiptDigest(bytes32 id, Receipt calldata r) public view returns (bytes32) {
        return digest(keccak256(abi.encode(RECEIPT, id, r.job, r.counters[0], r.counters[1],
            r.counters[2], r.counters[3], r.packageHash, r.releaseHash, r.terminal)));
    }

    function signedBy(bytes32 hash, bytes calldata sig, address expected) private pure returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r = bytes32(sig[:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        return (v == 27 || v == 28) && uint256(s) <= HALF_ORDER && ecrecover(hash, v, r, s) == expected;
    }

    function claim(bytes32 id, uint128 ceiling, bytes calldata voucher, Receipt calldata r,
        bytes calldata witness, bytes calldata encrypted, bytes32 release) external {
        Slot storage s = slots[id];
        require(s.buyer != address(0) && !s.closed && block.timestamp < s.terms.deadline, "inactive");
        require(r.job != 0 && (s.activeJob == 0 || s.activeJob == r.job), "job");
        require(signedBy(voucherDigest(id, r.job, ceiling), voucher, s.buyer), "authorization");
        require(signedBy(receiptDigest(id, r), witness, s.terms.signer), "receipt");
        require(encrypted.length > 0 && encrypted.length <= MAX_PACKAGE, "size");
        require(keccak256(encrypted) == r.packageHash && keccak256(abi.encodePacked(release)) == r.releaseHash, "delivery");
        uint128 total;
        for (uint256 i; i < 4; ++i) {
            require(r.counters[i] >= s.counters[i], "regression");
            total += uint128(r.counters[i]) * s.terms.rates[i];
        }
        require(total <= ceiling && ceiling <= s.deposit, "cap");
        require(total > s.paid || r.terminal, "stale");
        s.activeJob = r.job;
        s.counters = r.counters;
        credit[s.terms.provider] += total - s.paid;
        s.paid = total;
        emit Delivered(id, r.job, r.packageHash, total, r.terminal);
        if (r.terminal) finish(id, s);
    }

    function expire(bytes32 id) external {
        Slot storage s = slots[id];
        require(s.buyer != address(0) && !s.closed && block.timestamp >= s.terms.deadline, "active");
        finish(id, s);
    }

    function finish(bytes32 id, Slot storage s) private {
        s.closed = true;
        uint256 unused = s.deposit - s.paid;
        credit[s.buyer] += unused;
        emit Returned(id, unused);
    }

    function withdraw() external {
        uint256 value = credit[msg.sender];
        require(value != 0, "empty");
        credit[msg.sender] = 0;
        require(token.transfer(msg.sender, value), "transfer");
    }
}
