// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {IToken} from "base/src/DeliveryEscrow.sol";

/// Two independently redeemable provider lanes, each with four prepaid request tickets.
contract BatchEscrow {
    struct Lane { address payee; address meter; bytes32 root; }
    struct Config {
        address buyer;
        bytes32 salt;
        bytes32 reader;
        uint64 deadline;
        uint64 reserve;
        uint64 ceiling;
        uint32[4] rates;
        Lane[2] lanes;
    }
    struct Result { bytes32 job; uint32[4] counters; bytes ciphertext; bytes32 release; }
    struct State { bool funded; uint8 used; }
    mapping(bytes32 => State) public state;
    mapping(address => uint256) public credit;
    IToken public immutable token;
    bytes32 private constant DOMAIN = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant ITEM = keccak256(
        "Result(bytes32 batch,uint8 lane,uint8 position,bytes32 job,bytes32 countersHash,bytes32 ciphertextHash,bytes32 releaseHash)");
    bytes32 private constant GROUP = keccak256("LaneReceipt(bytes32 batch,uint8 lane,bytes32 root)");
    uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    event Opened(bytes32 indexed batch, address indexed buyer);
    event Delivered(bytes32 indexed batch, uint8 indexed lane, uint8 indexed position, bytes32 job, bytes32 ciphertextHash, uint256 amount);
    event Expired(bytes32 indexed batch, uint256 refund);

    constructor(IToken token_) { require(address(token_) != address(0), "token"); token = token_; }
    function idOf(Config calldata c) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), c));
    }
    function leaf(uint8 pos, bytes32 job) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0), pos, job));
    }
    function pair(bytes32 left, bytes32 right) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }
    function root(bytes32[4] memory h) public pure returns (bytes32) {
        return pair(pair(h[0], h[1]), pair(h[2], h[3]));
    }
    function open(Config calldata c, bytes32[4][2] calldata jobs) external returns (bytes32 id) {
        id = idOf(c);
        require(msg.sender == c.buyer && !state[id].funded && c.reader != 0, "identity");
        require(c.deadline > block.timestamp && c.ceiling != 0 && c.reserve >= c.ceiling, "budget");
        bytes32[8] memory assigned;
        for (uint8 lane; lane < 2; ++lane) {
            require(c.lanes[lane].payee != address(0) && c.lanes[lane].meter != address(0), "lane");
            bytes32[4] memory leaves;
            for (uint8 p; p < 4; ++p) {
                require(jobs[lane][p] != 0, "empty job");
                uint8 index = 4 * lane + p;
                for (uint8 j; j < index; ++j) require(assigned[j] != jobs[lane][p], "duplicate job");
                assigned[index] = jobs[lane][p];
                leaves[p] = leaf(p, jobs[lane][p]);
            }
            require(root(leaves) == c.lanes[lane].root, "ticket root");
        }
        state[id].funded = true;
        require(token.transferFrom(msg.sender, address(this), uint256(c.reserve) * 8), "fund");
        emit Opened(id, msg.sender);
    }
    function typed(bytes32 structHash) internal view returns (bytes32) {
        bytes32 separator = keccak256(abi.encode(DOMAIN, keccak256("BatchEscrow"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", separator, structHash));
    }
    function resultHash(bytes32 id, uint8 lane, uint8 p, Result calldata r) public pure returns (bytes32) {
        return keccak256(abi.encode(ITEM, id, lane, p, r.job, keccak256(abi.encode(r.counters)),
            keccak256(r.ciphertext), keccak256(abi.encodePacked(r.release))));
    }
    function oneDigest(bytes32 id, uint8 lane, uint8 p, Result calldata r) public view returns (bytes32) {
        return typed(resultHash(id, lane, p, r));
    }
    function fourDigest(bytes32 id, uint8 lane, Result[4] calldata results) public view returns (bytes32) {
        bytes32[4] memory h;
        for (uint8 p; p < 4; ++p) h[p] = resultHash(id, lane, p, results[p]);
        return typed(keccak256(abi.encode(GROUP, id, lane, root(h))));
    }
    function signed(bytes32 digest, bytes calldata sig, address expected) private pure {
        require(sig.length == 65, "signature length");
        uint8 v = uint8(sig[64]);
        bytes32 s = bytes32(sig[32:64]);
        require((v == 27 || v == 28) && uint256(s) <= HALF_ORDER &&
            ecrecover(digest, v, bytes32(sig[:32]), s) == expected, "signature");
    }
    function bit(uint8 lane, uint8 p) private pure returns (uint8) {
        return uint8(1) << (4 * lane + p);
    }
    function active(Config calldata c, uint8 lane) private view returns (bytes32 id) {
        id = idOf(c);
        require(lane < 2 && state[id].funded && block.timestamp < c.deadline, "inactive");
    }
    function record(Config calldata c, bytes32 id, uint8 lane, uint8 p, Result calldata r) private returns (uint256 cost) {
        require(r.ciphertext.length > 0 && r.ciphertext.length <= 32768, "size");
        for (uint8 i; i < 4; ++i) cost += uint256(c.rates[i]) * r.counters[i];
        require(cost <= c.ceiling, "cap");
        emit Delivered(id, lane, p, r.job, keccak256(r.ciphertext), cost);
    }
    function settleOne(Config calldata c, uint8 lane, uint8 p, Result calldata r, bytes32[2] calldata siblings, bytes calldata sig) external {
        bytes32 id = active(c, lane);
        require(p < 4 && (state[id].used & bit(lane, p)) == 0, "already settled");
        bytes32 h = leaf(p, r.job);
        h = p & 1 == 0 ? pair(h, siblings[0]) : pair(siblings[0], h);
        h = p & 2 == 0 ? pair(h, siblings[1]) : pair(siblings[1], h);
        require(h == c.lanes[lane].root, "proof");
        signed(oneDigest(id, lane, p, r), sig, c.lanes[lane].meter);
        uint256 paid = record(c, id, lane, p, r);
        state[id].used |= bit(lane, p);
        credit[c.lanes[lane].payee] += paid;
        credit[c.buyer] += c.reserve - paid;
    }
    function settleFour(Config calldata c, uint8 lane, Result[4] calldata results, bytes calldata sig) external {
        bytes32 id = active(c, lane);
        uint8 used = state[id].used;
        uint8 laneMask = uint8(15) << (4 * lane);
        require((used & laneMask) != laneMask, "already settled");
        bytes32[4] memory tickets;
        for (uint8 p; p < 4; ++p) tickets[p] = leaf(p, results[p].job);
        require(root(tickets) == c.lanes[lane].root, "tickets");
        signed(fourDigest(id, lane, results), sig, c.lanes[lane].meter);
        uint256 paid;
        uint256 released;
        for (uint8 p; p < 4; ++p) {
            if ((used & bit(lane,p)) != 0) continue;
            paid += record(c, id, lane, p, results[p]);
            released += c.reserve;
        }
        state[id].used = used | laneMask;
        credit[c.lanes[lane].payee] += paid;
        credit[c.buyer] += released - paid;
    }
    function expire(Config calldata c) external {
        bytes32 id = idOf(c);
        uint8 used = state[id].used;
        require(state[id].funded && block.timestamp >= c.deadline && used != 255, "expiry");
        uint256 refunded;
        for (uint8 i; i < 8; ++i) if ((used & (uint8(1) << i)) == 0) refunded += c.reserve;
        state[id].used = 255;
        credit[c.buyer] += refunded;
        emit Expired(id, refunded);
    }
    function withdraw() external {
        uint256 value = credit[msg.sender];
        require(value != 0, "empty");
        credit[msg.sender] = 0;
        require(token.transfer(msg.sender, value), "transfer");
    }
}
