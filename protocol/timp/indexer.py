"""Index the open market: read contract events into SQLite and publish one JSON file.

The file feeds the website and the creator's analytics. No client depends on it. See spec/INDEXER.md.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from types import SimpleNamespace
from typing import Any

from eth_utils import keccak, to_checksum_address
from web3 import Web3

from timp.alerts import Alerts
from timp.market import clean_url, model_key
from timp.recovery import _NodeConnection, get_logs_chunked

STEP = 2_000  # Blocks saved in one transaction.
FAILED_ROUNDS = 3  # This many failures in a row are worth an alert.


def _event(name: str, fields: str) -> dict[str, Any]:
    """`fields` is "type name, ...". A leading `*` marks an indexed field."""
    parts = [f.split() for f in fields.split(",")]
    return {
        "type": "event",
        "name": name,
        "anonymous": False,
        "inputs": [{"type": t.lstrip("*"), "name": n, "indexed": t.startswith("*")} for t, n in parts],
    }


MARKET_EVENTS = [
    _event("Listed", "*uint256 id, *address provider, *bytes32 model, uint128 bond"),
    _event("Updated", "*uint256 id, uint32[4] rates, bytes url"),
    _event("Renewed", "*uint256 id, uint64 paidUntil, uint256 fee"),
    _event("BondRaised", "*uint256 id, uint128 bond, uint256 fee"),
    _event("DailyKeySet", "*address owner, *address key"),
    _event("Removed", "*uint256 id, uint64 unlockAt"),
    _event("BondWithdrawn", "*uint256 id, *address to, uint256 amount"),
    _event("FeesSwept", "uint256 amount"),
]
CHANNEL_EVENTS = [
    _event("Funded", "*bytes32 channel, *address buyer, *address provider, uint128 deposited"),
    _event("Delivered", "*bytes32 channel, *bytes32 job, bytes32 packageHash, uint128 amount"),
    _event("Closed", "*bytes32 channel, uint128 returned"),
    # Only a payment contract with a creator fee emits this.
    _event("Fee", "*bytes32 channel, *bytes32 job, uint128 amount"),
]

_GETTERS = [
    {"type": "function", "name": name, "inputs": [], "outputs": [{"type": kind, "name": ""}], "stateMutability": "view"}
    for name, kind in (("minBond", "uint256"), ("feeBps", "uint256"), ("token", "address"), ("feeRecipient", "address"))
]
_GETTERS.append(
    {"type": "function", "name": "credit", "inputs": [{"type": "address", "name": ""}],
     "outputs": [{"type": "uint256", "name": ""}], "stateMutability": "view"}
)  # fmt: skip

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v);
CREATE TABLE IF NOT EXISTS listing(id INTEGER PRIMARY KEY, provider TEXT, model_hash TEXT, bond INTEGER,
    paid_until INTEGER DEFAULT 0, unlock_at INTEGER DEFAULT 0, withdrawn INTEGER DEFAULT 0, listed_ts INTEGER);
CREATE TABLE IF NOT EXISTS price(tx TEXT, log_index INTEGER, block INTEGER, id INTEGER, rates TEXT, url BLOB,
    ts INTEGER, PRIMARY KEY(tx, log_index));
CREATE TABLE IF NOT EXISTS channel(channel TEXT PRIMARY KEY, buyer TEXT, provider TEXT, deposited INTEGER,
    returned INTEGER, ts INTEGER);
CREATE TABLE IF NOT EXISTS job(channel TEXT, job TEXT, gross INTEGER DEFAULT 0, fee INTEGER DEFAULT 0, ts INTEGER,
    PRIMARY KEY(channel, job));
CREATE TABLE IF NOT EXISTS listing_fee(tx TEXT, log_index INTEGER, id INTEGER, amount INTEGER, ts INTEGER,
    PRIMARY KEY(tx, log_index));
CREATE TABLE IF NOT EXISTS daily_key(owner TEXT PRIMARY KEY, key TEXT);
CREATE TABLE IF NOT EXISTS sweep(tx TEXT, log_index INTEGER, amount INTEGER, ts INTEGER, PRIMARY KEY(tx, log_index));
"""


def open_db(path: str | Path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(_SCHEMA)
    return db


def apply(db: sqlite3.Connection, name: str, args: Mapping[str, Any], tx: str, log_index: int, block: int, ts: int) -> None:
    """Store one decoded event. Storing it again changes nothing."""
    a = {k: "0x" + v.hex() if isinstance(v, bytes) and k != "url" else v for k, v in args.items()}
    if name == "Listed":
        db.execute(
            "INSERT OR IGNORE INTO listing(id, provider, model_hash, bond, listed_ts) VALUES(?,?,?,?,?)",
            (a["id"], a["provider"], a["model"], a["bond"], ts),
        )
    elif name == "Updated":
        db.execute(
            "INSERT OR IGNORE INTO price VALUES(?,?,?,?,?,?,?)",
            (tx, log_index, block, a["id"], json.dumps(list(a["rates"])), a["url"], ts),
        )
    elif name == "Renewed":
        db.execute("UPDATE listing SET paid_until = MAX(paid_until, ?) WHERE id = ?", (a["paidUntil"], a["id"]))
        db.execute("INSERT OR IGNORE INTO listing_fee VALUES(?,?,?,?,?)", (tx, log_index, a["id"], a["fee"], ts))
    elif name == "BondRaised":
        db.execute("UPDATE listing SET bond = MAX(bond, ?) WHERE id = ?", (a["bond"], a["id"]))
        db.execute("INSERT OR IGNORE INTO listing_fee VALUES(?,?,?,?,?)", (tx, log_index, a["id"], a["fee"], ts))
    elif name == "DailyKeySet":
        db.execute("INSERT OR REPLACE INTO daily_key VALUES(?,?)", (a["owner"], a["key"]))
    elif name == "Removed":
        db.execute("UPDATE listing SET unlock_at = ? WHERE id = ?", (a["unlockAt"], a["id"]))
    elif name == "BondWithdrawn":
        db.execute("UPDATE listing SET withdrawn = 1 WHERE id = ?", (a["id"],))
    elif name == "FeesSwept":
        db.execute("INSERT OR IGNORE INTO sweep VALUES(?,?,?,?)", (tx, log_index, a["amount"], ts))
    elif name == "Funded":
        db.execute(
            "INSERT OR IGNORE INTO channel VALUES(?,?,?,?,0,?)",
            (a["channel"], a["buyer"], a["provider"], a["deposited"], ts),
        )
    elif name == "Closed":
        db.execute("UPDATE channel SET returned = ? WHERE channel = ?", (a["returned"], a["channel"]))
    elif name in ("Delivered", "Fee"):
        column = "gross" if name == "Delivered" else "fee"
        db.execute(
            f"INSERT INTO job(channel, job, {column}, ts) VALUES(?,?,?,?) "
            f"ON CONFLICT(channel, job) DO UPDATE SET {column} = excluded.{column}",
            (a["channel"], a["job"], a["amount"], ts),
        )


def _read_terms(w3: Any, market: str, contract: str) -> dict[str, int]:
    """The minimum bond and both fees. They are fixed at deployment."""
    listing = w3.eth.contract(address=market, abi=_GETTERS).functions
    payment = w3.eth.contract(address=contract, abi=_GETTERS).functions
    if market == contract or payment.token().call() != listing.token().call():
        raise SystemExit("the payment contract does not belong to this market; check --market and --contract")
    # Nodes report a missing function in many ways, so look for it in the code.
    has_fee = bytes(keccak(text="feeBps()")[:4]) in bytes(w3.eth.get_code(contract))
    return {
        "min_bond": int(listing.minBond().call()),
        "listing_fee_bps": int(listing.feeBps().call()),
        "answer_fee_bps": int(payment.feeBps().call()) if has_fee else 0,
    }


def index_once(
    w3: Any,
    db: sqlite3.Connection,
    market: str,
    contract: str,
    *,
    confirmations: int | None = None,
    start_block: int = 0,
    step: int = STEP,
    chain_id: int | None = None,
) -> None:
    """Read new blocks up to the finalized one. Each step of blocks is saved with its cursor, or not at all."""
    market, contract = to_checksum_address(market), to_checksum_address(contract)
    meta = dict(db.execute("SELECT k, v FROM meta").fetchall())
    identity = {"chain_id": int(w3.eth.chain_id), "market": market, "contract": contract}
    if chain_id is not None and identity["chain_id"] != chain_id:
        raise SystemExit(f"the node has chain {identity['chain_id']}, but the record is for chain {chain_id}")
    if any(k in meta and meta[k] != v for k, v in identity.items()):
        # Not an `Exception`, so that the loop stops instead of retrying.
        raise SystemExit("this database belongs to another chain, market or contract; use another --db")
    if "answer_fee_bps" not in meta:
        terms = _read_terms(w3, market, contract)
        with db:
            db.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)", (identity | terms).items())

    if "block_hash" in meta and Web3.to_hex(w3.eth.get_block(meta["block"])["hash"]) != meta["block_hash"]:
        raise SystemExit(
            f"block {meta['block']} changed after it was indexed (a chain reorganisation); "
            "index into a new --db, and use a larger --confirmations or none"
        )

    decoders = {}
    for address, abi in ((market, MARKET_EVENTS), (contract, CHANNEL_EVENTS)):
        events = w3.eth.contract(address=address, abi=abi).events
        for item in abi:
            signature = f"{item['name']}({','.join(i['type'] for i in item['inputs'])})"
            decoders[address, bytes(keccak(text=signature))] = events[item["name"]]()
    source = SimpleNamespace(
        get_logs=lambda from_block, to_block, argument_filters: w3.eth.get_logs(
            {"address": [market, contract], "fromBlock": from_block, "toBlock": to_block}
        )
    )

    if confirmations is None:
        head = int(w3.eth.get_block("finalized")["number"])
    else:
        head = int(w3.eth.block_number) - confirmations
    blocks: dict[int, Any] = {}

    def get_block(number: int) -> Any:
        if number not in blocks:
            blocks[number] = w3.eth.get_block(number)
        return blocks[number]

    def block_time(number: int) -> int:
        return int(get_block(number)["timestamp"])

    def hash_now(number: int) -> str:
        return Web3.to_hex(w3.eth.get_block(number)["hash"])

    first = meta["block"] + 1 if "block" in meta else start_block
    before_hash = meta.get("block_hash")  # Of the block before the next range.
    for start in range(first, head + 1, step):
        end = min(start + step - 1, head)
        # Read before the logs: a reorganisation in between then shows at the next run.
        end_hash = Web3.to_hex(get_block(end)["hash"])
        if before_hash is None and start:
            before_hash = hash_now(start - 1)
        rows = []
        for log in get_logs_chunked(source, start, end, chunk_size=step):
            event = decoders.get((to_checksum_address(log["address"]), bytes(log["topics"][0])))
            if event is not None:
                number = int(log["blockNumber"])
                decoded = event.process_log(log)
                tx = Web3.to_hex(log["transactionHash"])
                rows.append((decoded["event"], decoded["args"], tx, int(log["logIndex"]), number, block_time(number)))
        # The logs can be of blocks that the chain has dropped since. Then nothing of this range is saved.
        if hash_now(end) != end_hash or (start and hash_now(start - 1) != before_hash):
            raise SystemExit("the chain was reorganised while it was read; index into a new --db")
        before_hash = end_hash
        saved = {**identity, "block": end, "block_time": block_time(end), "block_hash": end_hash}
        with db:
            for row in rows:
                apply(db, *row)
            db.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)", saved.items())

    block = db.execute("SELECT v FROM meta WHERE k = 'block'").fetchone()
    if block is not None:
        with db:
            db.execute("INSERT OR REPLACE INTO meta VALUES('unwithdrawn', ?)", (_unwithdrawn(w3, contract, block[0]),))


def _unwithdrawn(w3: Any, contract: str, block: int) -> int | None:
    """The answer fees that the creator has not withdrawn yet, or None if they cannot be read."""
    try:
        payment = w3.eth.contract(address=contract, abi=_GETTERS).functions
        recipient = payment.feeRecipient().call(block_identifier=block)
        return int(payment.credit(recipient).call(block_identifier=block))
    except Exception:
        return None


def _public_url(raw: bytes) -> str | None:
    try:
        return clean_url(raw.decode("ascii"))
    except ValueError:
        return None


def snapshot(db: sqlite3.Connection, models: Sequence[str] = ()) -> dict[str, Any]:
    """Build the published document. Amounts are integer micro-USDC."""
    meta = dict(db.execute("SELECT k, v FROM meta").fetchall())
    now = meta.get("block_time", 0)
    names = {"0x" + model_key(name).hex(): name for name in models}
    prices = {r["id"]: r for r in db.execute("SELECT * FROM price ORDER BY block, log_index")}  # The last one wins.
    jobs = db.execute(
        "SELECT job.gross, job.fee, job.ts, channel.buyer, channel.provider FROM job "
        "LEFT JOIN channel USING(channel) ORDER BY job.ts"
    ).fetchall()
    earned: dict[str, list[int]] = {}
    for j in jobs:
        total = earned.setdefault(j["provider"], [0, 0, 0])
        total[0] += 1
        total[1] += j["gross"]
        total[2] += j["fee"]

    daily_keys = {r["owner"]: r["key"] for r in db.execute("SELECT * FROM daily_key") if int(r["key"], 16)}
    listings, offers = [], {}
    for x in db.execute("SELECT * FROM listing ORDER BY id"):
        if x["withdrawn"]:
            state = "gone"
        elif x["unlock_at"]:
            state = "leaving"
        else:
            state = "expired" if x["paid_until"] < now else "active"
        price = prices[x["id"]]
        count, gross, fees = earned.get(x["provider"], (0, 0, 0))
        item = {
            "id": x["id"],
            "provider": x["provider"],
            "daily_key": daily_keys.get(x["provider"]),
            "model": names.get(x["model_hash"], x["model_hash"]),
            "url": _public_url(price["url"]),
            "rates": json.loads(price["rates"]),
            "bond": x["bond"],
            "state": state,
            "listed_at": x["listed_ts"],
            "paid_until": x["paid_until"],
            "provider_jobs": count,
            "provider_gross": gross,
            "provider_fees": fees,
        }
        listings.append(item)
        if state == "active" and item["url"]:
            offers.setdefault(item["model"], []).append(item)

    days: dict[str, dict[str, Any]] = {}

    def day(ts: int) -> dict[str, Any]:
        date = time.strftime("%Y-%m-%d", time.gmtime(ts))
        if date not in days:
            zero = dict.fromkeys(("listing_fees", "answer_fees", "gross", "jobs", "new_buyers", "listings"), 0)
            days[date] = {"date": date, **zero, "unique_buyers": set(), "active_providers": set()}
        return days[date]

    seen: set[str] = set()
    for j in jobs:
        row = day(j["ts"])
        row["jobs"] += 1
        row["gross"] += j["gross"]
        row["answer_fees"] += j["fee"]
        if j["buyer"] is None:  # Funded before the first indexed block.
            continue
        row["new_buyers"] += j["buyer"] not in seen
        seen.add(j["buyer"])
        row["unique_buyers"].add(j["buyer"])
        row["active_providers"].add(j["provider"])
    for fee in db.execute("SELECT amount, ts FROM listing_fee"):
        day(fee["ts"])["listing_fees"] += fee["amount"]
    for x in listings:
        day(x["listed_at"])["listings"] += 1
    daily = [days[d] for d in sorted(days)]
    for row in daily:
        row["unique_buyers"] = len(row["unique_buyers"])
        row["active_providers"] = len(row["active_providers"])

    listing_fees = sum(r["listing_fees"] for r in daily)
    swept = db.execute("SELECT COALESCE(SUM(amount), 0) FROM sweep").fetchone()[0]
    return {
        "schema": 1,
        "chain_id": meta.get("chain_id"),
        "block": meta.get("block"),
        "block_time": now,
        "market": meta.get("market"),
        "contract": meta.get("contract"),
        "terms": {k: meta.get(k) for k in ("min_bond", "listing_fee_bps", "answer_fee_bps")},
        "listings": listings,
        "models": [
            {
                "model": model,
                "providers": len({x["provider"] for x in found}),
                "min_rates": [min(column) for column in zip(*(x["rates"] for x in found))],
            }
            for model, found in sorted(offers.items())
        ],
        "creator": {
            "listing_fees": listing_fees,
            "answer_fees": sum(r["answer_fees"] for r in daily),
            "unswept": listing_fees - swept,
            "unwithdrawn": meta.get("unwithdrawn"),
            "daily": daily,
        },
    }


def write_json(path: str | Path, document: Mapping[str, Any]) -> None:
    """Replace the file in one step, so that a reader never sees half of it."""
    target = Path(path)
    handle, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            json.dump(document, file, separators=(",", ":"))
        os.chmod(temporary, 0o644)  # A web server reads it.
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _apply_deployment(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Take the addresses and the first block from a record of deploy_market.sh, and refuse another setting."""
    try:
        record = json.loads(Path(args.deployment).read_text("utf-8"))
        addresses = {"market": str(record["provider_market"]), "contract": str(record["market_channel"])}
        blocks = [int(value) for key, value in record.items() if key.endswith("_block")]
        args.chain_id = int(record["chain_id"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        parser.error(f"cannot read {args.deployment}; give the record that deploy_market.sh wrote")
    for key in ("provider_market", "market_channel"):
        if record.get(f"{key}_confirmed") is not True:
            parser.error(f"the record has no confirmed {key}; check the deployment before you use its record")
    for name, variable in (("market", "TIMP_MARKET_ADDRESS"), ("contract", "TIMP_CONTRACT_ADDRESS")):
        value = addresses[name]
        for label, given in ((variable, os.environ.get(variable)), (f"--{name}", getattr(args, name))):
            if given and given.lower() != value.lower():
                parser.error(f"{label} is {given}, but the record has {value}; remove one of them")
        setattr(args, name, value)
    if blocks:
        if args.start_block not in (None, min(blocks)):
            parser.error(f"--start-block is {args.start_block}, but the record has {min(blocks)}; remove --start-block")
        args.start_block = min(blocks)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m timp.indexer", description="Index the open provider market.")
    parser.add_argument("--rpc-url", default=os.environ.get("TIMP_RPC_URL"))
    parser.add_argument("--market", default=os.environ.get("TIMP_MARKET_ADDRESS"))
    parser.add_argument("--contract", default=os.environ.get("TIMP_CONTRACT_ADDRESS"), help="Payment contract.")
    parser.add_argument("--db", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--deployment", metavar="FILE", help="Record of deploy_market.sh: market, contract, first block.")
    parser.add_argument("--start-block", type=int, help="Block of the first deployment. Used once.")
    parser.add_argument("--confirmations", type=int, help="Read up to head minus N instead of the finalized block.")
    parser.add_argument("--model", action="append", default=[], help="Model name to show instead of its hash.")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=60)
    parser.set_defaults(chain_id=None)  # Only a deployment record says it.
    args = parser.parse_args(argv)
    if args.deployment:
        _apply_deployment(parser, args)
    if not (args.rpc_url and args.market and args.contract):
        parser.error("--rpc-url, --market and --contract (or their TIMP_ variables) are required")
    for name in ("market", "contract"):
        value = getattr(args, name)
        # `is_address` takes capitals that do not match the checksum, which is how a typing error looks.
        mixed = value[2:] not in (value[2:].lower(), value[2:].upper())
        if not Web3.is_address(value) or (mixed and not Web3.is_checksum_address(value)):
            parser.error(f"--{name} is not an address; check it for a typing error")
    if args.confirmations is not None and args.confirmations < 0:
        parser.error("--confirmations cannot be negative")

    try:
        alerts = Alerts.from_env("TIMP indexer", Path(args.db + ".alerts.json"))
    except ValueError as exc:
        parser.error(str(exc))
    w3 = Web3(_NodeConnection(args.rpc_url, request_kwargs={"timeout": 30}))
    db = open_db(args.db)
    failures, shown = 0, None
    try:
        while True:
            try:
                index_once(
                    w3, db, args.market, args.contract,
                    confirmations=args.confirmations, start_block=args.start_block or 0, chain_id=args.chain_id,
                )  # fmt: skip
                document = snapshot(db, args.model) | {"updated_at": int(time.time())}
                write_json(args.out, document)
                failures = 0
                if document["block"] != shown:
                    shown = document["block"]
                    print(f"indexed to block {shown}, {len(document['listings'])} listings", file=sys.stderr)
                if alerts:
                    alerts.update({})
            except SystemExit as exc:
                if alerts:  # The text is one of this file's own, without any address of the node.
                    alerts.update({"stopped": f"the indexer stopped: {exc}"}, unknown={"indexing"})
                raise
            except Exception as exc:
                # Only the type: the message of an RPC error can contain the URL and its API key.
                print(f"indexing failed: {type(exc).__name__}", file=sys.stderr)
                failures += 1
                if alerts and failures >= FAILED_ROUNDS:
                    alerts.update({"indexing": f"indexing keeps failing ({type(exc).__name__}); the file is not updated"})
                elif alerts:
                    alerts.update({}, unknown={"indexing", "stopped"})
            if args.once:
                return int(failures > 0)
            time.sleep(args.interval)
    finally:
        if alerts:
            alerts.close()
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
