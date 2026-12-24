// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ChannelToken} from "./BilateralChannel.sol";

/// @title ProviderMarket
/// @notice Open list of inference providers. Anyone can list by posting a bond and paying a fee
///         that is proportional to it. There is no owner, pause, upgrade or slashing.
///         A listing is an advertisement and proves nothing: buyers verify each machine themselves.
///         See spec/MARKET.md.
/// @dev `token` must be a known exact-transfer, non-rebasing ERC-20 (USDC).
contract ProviderMarket {
    uint256 public constant PERIOD = 30 days;
    uint256 public constant UNBOND_DELAY = 7 days;
    /// @notice Time after expiry in which only a renewal is possible, so a rival cannot race a late one.
    ///         Long enough to outlast a short pause of the token, during which nobody can renew.
    uint256 public constant PRUNE_GRACE = 14 days;
    uint256 public constant MAX_URL_BYTES = 200;
    uint256 public constant MAX_FEE_BPS = 1_000;

    error InvalidConfig();
    error InvalidListing();
    error BondTooSmall();
    error FeeTooHigh();
    error NotProvider();
    error NotActive();
    error Expired();
    error NotExpired();
    error TooEarly();
    error BondLocked();
    error TransferFailed();

    struct Listing {
        address provider;
        uint64 paidUntil;
        /// @dev Zero while listed. Set to the withdrawal time when the listing is removed.
        uint64 unlockAt;
        uint128 bond;
        bytes32 model;
        uint32[4] rates;
        /// @dev Unchecked bytes. A `string` would let one invalid listing break decoding of a whole page.
        bytes url;
    }

    struct Entry {
        uint256 id;
        Listing listing;
    }

    ChannelToken public immutable token;
    uint128 public immutable minBond;
    /// @notice Fee for each 30-day period, in basis points of the bond.
    uint256 public immutable feeBps;
    address public immutable feeRecipient;

    uint256 public nextId = 1;
    uint256 public accruedFees;
    /// @notice A second key for daily work, chosen by the owner of the listings. It can change and raise
    ///         them, and drain the owner's machines. It can never move a bond or become an owner.
    mapping(address => address) public dailyKeyOf;
    mapping(uint256 => Listing) private _listings;
    mapping(bytes32 => uint256[]) private _active;
    mapping(uint256 => uint256) private _position;

    event Listed(uint256 indexed id, address indexed provider, bytes32 indexed model, uint128 bond);
    event Updated(uint256 indexed id, uint32[4] rates, bytes url);
    event Renewed(uint256 indexed id, uint64 paidUntil, uint256 fee);
    event BondRaised(uint256 indexed id, uint128 bond, uint256 fee);
    event DailyKeySet(address indexed owner, address indexed key);
    event Removed(uint256 indexed id, uint64 unlockAt);
    event BondWithdrawn(uint256 indexed id, address indexed to, uint256 amount);
    event FeesSwept(uint256 amount);

    constructor(ChannelToken token_, uint128 minBond_, uint256 feeBps_, address feeRecipient_) {
        if (
            address(token_).code.length == 0 || minBond_ == 0 || feeBps_ > MAX_FEE_BPS || feeRecipient_ == address(0)
                || feeRecipient_ == address(this) || feeRecipient_ == address(token_)
        ) {
            revert InvalidConfig();
        }
        token = token_;
        minBond = minBond_;
        feeBps = feeBps_;
        feeRecipient = feeRecipient_;
    }

    /// @notice List a machine. `msg.sender` must be the payee that the machine attests to.
    /// @param model keccak256 of the model name.
    /// @param rates Micro-USDC per million tokens: uncached, cached, visible, reasoning.
    function register(bytes32 model, uint32[4] calldata rates, bytes calldata url, uint128 bond)
        external
        returns (uint256 id)
    {
        if (model == bytes32(0)) revert InvalidListing();
        _checkUrl(url);
        if (bond < minBond) revert BondTooSmall();

        id = nextId++;
        uint256 fee = feeFor(bond);
        accruedFees += fee;
        uint64 paidUntil = uint64(block.timestamp + PERIOD);
        _listings[id] = Listing(msg.sender, paidUntil, 0, bond, model, rates, url);
        _position[id] = _active[model].length;
        _active[model].push(id);

        emit Listed(id, msg.sender, model, bond);
        emit Updated(id, rates, url);
        emit Renewed(id, paidUntil, fee);
        _pull(uint256(bond) + fee);
    }

    /// @notice Choose or replace the daily key for all listings of `msg.sender`. Zero removes it.
    function setDailyKey(address key) external {
        dailyKeyOf[msg.sender] = key;
        emit DailyKeySet(msg.sender, key);
    }

    /// @notice Change the advertised price or address. Open payment channels are not affected.
    function update(uint256 id, uint32[4] calldata rates, bytes calldata url) external {
        Listing storage l = _managed(id);
        if (l.unlockAt != 0) revert NotActive();
        _checkUrl(url);
        l.rates = rates;
        l.url = url;
        emit Updated(id, rates, url);
    }

    /// @notice Pay for one more period. Anyone may pay. A listing can be paid at most two periods ahead.
    function renew(uint256 id) external {
        Listing storage l = _listings[id];
        if (l.provider == address(0) || l.unlockAt != 0) revert NotActive();
        uint256 start = l.paidUntil > block.timestamp ? l.paidUntil : block.timestamp;
        if (start > block.timestamp + PERIOD) revert TooEarly();
        uint256 fee = feeFor(l.bond);
        accruedFees += fee;
        l.paidUntil = uint64(start + PERIOD);
        emit Renewed(id, l.paidUntil, fee);
        _pull(fee);
    }

    /// @notice Raise the bond of a current listing to `bond`. The paid time does not change.
    ///         The caller pays the difference and `raiseFee`. The whole bond belongs to the owner.
    /// @param maxFee Highest accepted fee. Anyone can renew the listing just before, and more paid time costs more.
    function raise(uint256 id, uint128 bond, uint256 maxFee) external {
        Listing storage l = _managed(id);
        uint256 fee = raiseFee(id, bond);
        if (fee > maxFee) revert FeeTooHigh();
        uint256 added = bond - l.bond;
        accruedFees += fee;
        l.bond = bond;
        emit BondRaised(id, bond, fee);
        _pull(added + fee);
    }

    /// @notice Leave the market now. The bond can be withdrawn after `UNBOND_DELAY`.
    function exit(uint256 id) external {
        if (_owned(id).unlockAt != 0) revert NotActive();
        _remove(id);
    }

    /// @notice Remove a listing whose fee ran out more than `PRUNE_GRACE` ago. Open to anyone.
    function prune(uint256 id) external {
        Listing storage l = _listings[id];
        if (l.provider == address(0) || l.unlockAt != 0) revert NotActive();
        if (block.timestamp <= l.paidUntil + PRUNE_GRACE) revert NotExpired();
        _remove(id);
    }

    /// @param to Destination, so that a provider blocked by the token issuer can still recover its bond.
    function withdraw(uint256 id, address to) external {
        Listing storage l = _owned(id);
        if (l.unlockAt == 0 || block.timestamp < l.unlockAt) revert BondLocked();
        uint256 amount = l.bond;
        delete _listings[id];
        emit BondWithdrawn(id, to, amount);
        _push(to, amount);
    }

    /// @notice Send collected fees to the fixed recipient. Kept apart from listing so that a
    ///         recipient that cannot receive tokens never blocks the market.
    function sweepFees() external {
        uint256 amount = accruedFees;
        accruedFees = 0;
        emit FeesSwept(amount);
        _push(feeRecipient, amount);
    }

    /// @notice Fee for one period, rounded up.
    function feeFor(uint128 bond) public view returns (uint256) {
        return (uint256(bond) * feeBps + 9_999) / 10_000;
    }

    /// @notice Fee for raising the bond of a current listing to `bond` now, rounded up. It covers the added
    ///         part for the time that is already paid, and for one period at least. Without this minimum,
    ///         raising an old listing just before it expires would be a way around the fee of `register`.
    function raiseFee(uint256 id, uint128 bond) public view returns (uint256) {
        Listing storage l = _listings[id];
        if (l.provider == address(0) || l.unlockAt != 0) revert NotActive();
        if (l.paidUntil <= block.timestamp) revert Expired();
        if (bond <= l.bond) revert BondTooSmall();
        uint256 time = l.paidUntil - block.timestamp;
        if (time < PERIOD) time = PERIOD;
        return (uint256(bond - l.bond) * feeBps * time + 10_000 * PERIOD - 1) / (10_000 * PERIOD);
    }

    function get(uint256 id) external view returns (Listing memory) {
        return _listings[id];
    }

    function count(bytes32 model) external view returns (uint256) {
        return _active[model].length;
    }

    /// @notice Read one page of listings. Includes expired listings that nobody has pruned yet.
    ///         Removal reorders the list, so read all pages at one block.
    function page(bytes32 model, uint256 start, uint256 limit) external view returns (Entry[] memory out) {
        uint256[] storage ids = _active[model];
        uint256 len = ids.length;
        if (start >= len) return out;
        uint256 n = len - start < limit ? len - start : limit;
        out = new Entry[](n);
        for (uint256 i; i < n; ++i) {
            uint256 id = ids[start + i];
            out[i] = Entry(id, _listings[id]);
        }
    }

    function _owned(uint256 id) private view returns (Listing storage l) {
        l = _listings[id];
        if (l.provider == address(0) || l.provider != msg.sender) revert NotProvider();
    }

    /// @dev For work that cannot move a bond: the owner or its daily key.
    function _managed(uint256 id) private view returns (Listing storage l) {
        l = _listings[id];
        address provider = l.provider;
        if (provider == address(0) || (provider != msg.sender && dailyKeyOf[provider] != msg.sender)) {
            revert NotProvider();
        }
    }

    function _checkUrl(bytes calldata url) private pure {
        if (url.length == 0 || url.length > MAX_URL_BYTES) revert InvalidListing();
    }

    function _remove(uint256 id) private {
        Listing storage l = _listings[id];
        uint256[] storage ids = _active[l.model];
        uint256 position = _position[id];
        uint256 last = ids[ids.length - 1];
        ids[position] = last;
        _position[last] = position;
        ids.pop();
        delete _position[id];
        l.unlockAt = uint64(block.timestamp + UNBOND_DELAY);
        emit Removed(id, l.unlockAt);
    }

    function _pull(uint256 amount) private {
        uint256 before = token.balanceOf(address(this));
        _call(abi.encodeCall(ChannelToken.transferFrom, (msg.sender, address(this), amount)));
        if (token.balanceOf(address(this)) != before + amount) revert TransferFailed();
    }

    function _push(address to, uint256 amount) private {
        if (to == address(0) || to == address(this)) revert TransferFailed();
        _call(abi.encodeCall(ChannelToken.transfer, (to, amount)));
    }

    function _call(bytes memory data) private {
        (bool ok, bytes memory ret) = address(token).call(data);
        if (!ok || (ret.length != 0 && (ret.length != 32 || !abi.decode(ret, (bool))))) revert TransferFailed();
    }
}
