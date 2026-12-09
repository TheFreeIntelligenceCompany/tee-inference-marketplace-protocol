// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IExactToken {
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
}

/// Research profile. Each lane reserves equal, disjoint job slots for a single provider.
contract ChallengeEscrow {
    IExactToken public immutable token;
    uint256 public constant MAX_PACKAGE = 32768;
    uint256 public constant CHALLENGE_BOND = 250; // six-decimal mock token units
    uint64 public constant WATCH = 1 days;
    uint64 public constant ANSWER = 1 hours;
    enum Stage { Unused, Proposed, Challenged, Closed }
    struct Terms { address provider; address signer; bytes32 reader; uint32[4] rates; uint64 deadline;
                   uint16 slots; uint128 reserve; }
    struct Lane { address buyer; Terms terms; }
    struct Job { Stage stage; uint64 deadline; uint128 amount; address challenger; bytes32 packageHash; }
    struct Proposal { uint16 index; bytes32 job; uint128 ceiling; uint32[4] counters; bytes32 packageHash;
                      bytes32 release; bytes voucher; bytes receipt; }
    mapping(bytes32 => Lane) private lanes;
    mapping(bytes32 => Job) public jobs;
    mapping(address => uint256) public credit;
    bytes32 private constant DOMAIN = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant VOUCHER = keccak256("Voucher(bytes32 slot,bytes32 job,uint128 ceiling)");
    bytes32 private constant RECEIPT = keccak256("Receipt(bytes32 slot,bytes32 job,uint32 uncached,uint32 cached,uint32 visible,uint32 reasoning,bytes32 packageHash,bytes32 releaseHash,bool terminal)");
    uint256 private constant HALF = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    event Funded(bytes32 indexed lane, address indexed buyer, address indexed provider);
    event Offered(bytes32 indexed slot, bytes32 indexed job, bytes32 packageHash, bytes32 release, uint64 until);
    event Challenged(bytes32 indexed slot, address indexed watcher, uint64 until);
    event Published(bytes32 indexed slot, bytes32 packageHash); // successful transaction input contains ciphertext
    event Closed(bytes32 indexed slot, uint256 paid, uint256 returned);

    constructor(IExactToken token_) { require(address(token_) != address(0)); token = token_; }

    function laneId(address buyer, bytes32 salt, Terms calldata t) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), buyer, salt, t));
    }

    function slotId(bytes32 lane, uint16 index) public pure returns (bytes32) {
        return keccak256(abi.encode(lane, index));
    }

    function open(bytes32 salt, Terms calldata t) external returns (bytes32 lane) {
        require(t.slots > 0 && t.reserve > 0 && t.deadline > block.timestamp);
        require(t.provider != address(0) && t.signer != address(0) && t.reader != 0);
        lane = laneId(msg.sender, salt, t);
        require(lanes[lane].buyer == address(0));
        lanes[lane] = Lane(msg.sender, t);
        require(token.transferFrom(msg.sender, address(this), uint256(t.reserve) * t.slots));
        emit Funded(lane, msg.sender, t.provider);
    }

    function separator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, keccak256("ChallengeEscrow"), keccak256("1"), block.chainid, address(this)));
    }

    function typed(bytes32 value) private view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", separator(), value));
    }

    function digests(bytes32 slot, Proposal calldata p) public view returns (bytes32 voucher, bytes32 receipt) {
        voucher = typed(keccak256(abi.encode(VOUCHER, slot, p.job, p.ceiling)));
        receipt = typed(keccak256(abi.encode(RECEIPT, slot, p.job, p.counters[0], p.counters[1],
                    p.counters[2], p.counters[3], p.packageHash, keccak256(abi.encodePacked(p.release)), true)));
    }

    function checkSig(bytes calldata sig, bytes32 hash, address signer) private pure {
        require(sig.length == 65);
        uint8 v = uint8(sig[64]);
        bytes32 s = bytes32(sig[32:64]);
        require((v == 27 || v == 28) && uint256(s) <= HALF
                && ecrecover(hash, v, bytes32(sig[:32]), s) == signer);
    }

    function propose(bytes32 lane, Proposal[] calldata items) external {
        Lane storage l = lanes[lane];
        require(l.buyer != address(0) && block.timestamp < l.terms.deadline && items.length != 0);
        for (uint256 i; i < items.length; ++i) {
            Proposal calldata p = items[i];
            require(p.index < l.terms.slots && p.job != 0 && p.packageHash != 0 && p.ceiling <= l.terms.reserve);
            bytes32 slot = slotId(lane, p.index);
            Job storage j = jobs[slot];
            require(j.stage == Stage.Unused);
            (bytes32 v, bytes32 r) = digests(slot, p);
            checkSig(p.voucher, v, l.buyer);
            checkSig(p.receipt, r, l.terms.signer);
            uint128 amount;
            for (uint256 k; k < 4; ++k) amount += uint128(p.counters[k]) * l.terms.rates[k];
            require(amount <= p.ceiling);
            j.stage = Stage.Proposed;
            j.deadline = uint64(block.timestamp) + WATCH;
            j.amount = amount;
            j.packageHash = p.packageHash;
            emit Offered(slot, p.job, p.packageHash, p.release, j.deadline);
        }
    }

    function challenge(bytes32 slot) external {
        Job storage j = jobs[slot];
        require(j.stage == Stage.Proposed && block.timestamp < j.deadline);
        j.stage = Stage.Challenged;
        j.challenger = msg.sender;
        j.deadline = uint64(block.timestamp) + ANSWER;
        require(token.transferFrom(msg.sender, address(this), CHALLENGE_BOND));
        emit Challenged(slot, msg.sender, j.deadline);
    }

    // Anyone retaining the exact encrypted package can cure the availability challenge.
    function publish(bytes32 lane, uint16 index, bytes calldata encrypted) external {
        bytes32 slot = slotId(lane, index);
        Job storage j = jobs[slot];
        require(j.stage == Stage.Challenged && block.timestamp < j.deadline);
        require(encrypted.length != 0 && encrypted.length <= MAX_PACKAGE && keccak256(encrypted) == j.packageHash);
        credit[msg.sender] += CHALLENGE_BOND;
        emit Published(slot, j.packageHash);
        finish(lane, index, j.amount);
    }

    function finalize(bytes32 lane, uint16[] calldata indices) external {
        Lane storage l = lanes[lane];
        require(l.buyer != address(0) && indices.length != 0);
        for (uint256 i; i < indices.length; ++i) {
            uint16 index = indices[i];
            require(index < l.terms.slots);
            Job storage j = jobs[slotId(lane, index)];
            uint128 pay;
            if (j.stage == Stage.Unused) {
                require(block.timestamp >= l.terms.deadline);
            } else {
                require(j.stage != Stage.Closed && block.timestamp >= j.deadline);
                if (j.stage == Stage.Proposed) pay = j.amount;
                else credit[j.challenger] += CHALLENGE_BOND;
            }
            finish(lane, index, pay);
        }
    }

    function finish(bytes32 lane, uint16 index, uint128 paid) private {
        Lane storage l = lanes[lane];
        bytes32 slot = slotId(lane, index);
        jobs[slot].stage = Stage.Closed;
        credit[l.terms.provider] += paid;
        uint128 returned = l.terms.reserve - paid;
        credit[l.buyer] += returned;
        emit Closed(slot, paid, returned);
    }

    function withdraw() external {
        uint256 n = credit[msg.sender];
        require(n != 0);
        credit[msg.sender] = 0;
        require(token.transfer(msg.sender, n));
    }
}
