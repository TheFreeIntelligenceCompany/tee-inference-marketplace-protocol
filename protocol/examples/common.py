"""What the seller and the keeper share: a chain connection, transactions, and one checked machine."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import ssl
import time
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.exceptions import Web3RPCError

from timp.buyer import (
    GasFeeTooHighError,
    check_tx_fee,
    extract_cert_spki_sha256,
    gas_limits_from_env,
    guard_connection,
)
from timp.market import AttestedTerms, MarketPolicy, clean_url, epoch_nonces

MAX_REPLY_BYTES = 16 * 1024 * 1024
MIN_TIP_WEI = 10_000_000
RECEIPT_SECONDS = 120


class MachineRestarted(RuntimeError):
    """The machine shows another TLS key than the one that was checked."""


def load_account(path: str) -> Any:
    """Read a key file made by `timp key new`."""
    return Account.from_key(Path(path).expanduser().read_text("utf-8").strip())


def connect(rpc_url: str, policy: MarketPolicy) -> Web3:
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    if w3.eth.chain_id != policy.chain_id:
        raise ValueError(f"the node is on chain {w3.eth.chain_id}, but the policy is for {policy.chain_id}")
    return w3


class TransactionWaits(RuntimeError):
    """An earlier transaction of this key is not in a block yet."""


class Sender:
    """Sends the transactions of one key, one after the other, so that a repeated one is never a second payment.

    Call `begin` before you read what is to do. It first finishes a transaction that got stuck, so what you
    read then includes it. It also fixes the next transaction number, and the chain accepts each number once.
    """

    def __init__(self, w3: Web3, account: Any) -> None:
        self.w3, self.account = w3, account
        self.nonce: int | None = None
        self.unfinished: dict[str, Any] | None = None  # Was sent, but nobody has said what became of it.

    def begin(self) -> None:
        self.nonce = None
        if self.unfinished is not None:
            self._finish(self.unfinished)
        nonce = self._mined()
        # Sent by another program with this key, or before a restart. To replace it could undo what it does.
        if self.w3.eth.get_transaction_count(self.account.address, "pending") > nonce:
            raise TransactionWaits("another transaction of this key waits; nothing is sent until it is done")
        self.nonce = nonce

    def _mined(self) -> int:
        return self.w3.eth.get_transaction_count(self.account.address, "latest")

    def _broadcast(self, tx: dict[str, Any]) -> bytes:
        return bytes(self.w3.eth.send_raw_transaction(self.account.sign_transaction(tx).raw_transaction))

    def _finish(self, tx: dict[str, Any]) -> None:
        """Send the same transaction again, at a higher price if the limits allow it, and wait for it."""
        fee, tip = self._fees()
        # Nodes want at least 10% more for a replacement.
        dearer = {
            **tx,
            "maxFeePerGas": max(fee, tx["maxFeePerGas"] * 9 // 8 + 1),
            "maxPriorityFeePerGas": max(tip, tx["maxPriorityFeePerGas"] * 9 // 8 + 1),
        }
        try:
            check_tx_fee(dearer, *gas_limits_from_env())
        except GasFeeTooHighError:
            dearer = tx  # A node may have dropped it, so the old one is worth sending again.
        if self._mined() <= tx["nonce"]:
            try:
                self._broadcast(dearer)
                self.unfinished = dearer
            except Web3RPCError:
                pass  # It is known already, or was mined just now.
        end = time.monotonic() + RECEIPT_SECONDS
        while self._mined() <= tx["nonce"]:
            if time.monotonic() > end:
                raise TransactionWaits(f"transaction number {tx['nonce']} is still not in a block")
            time.sleep(1)
        self.unfinished = None

    def _fees(self) -> tuple[int, int]:
        tip = max(MIN_TIP_WEI, self.w3.eth.max_priority_fee)
        return 2 * self.w3.eth.get_block("latest")["baseFeePerGas"] + tip, tip

    def send(self, call: Any, **options: Any) -> Any:
        """Sign, send and wait. Refuses to sign above TIMP_MAX_FEE_PER_GAS_GWEI and TIMP_MAX_TX_FEE_ETH."""
        if self.nonce is None:
            raise RuntimeError("call begin() before reading the state that this transaction depends on")
        fee, tip = self._fees()
        tx = call.build_transaction(
            {"from": self.account.address, "nonce": self.nonce, "maxFeePerGas": fee, "maxPriorityFeePerGas": tip, **options}
        )
        check_tx_fee(tx, *gas_limits_from_env())
        nonce, self.nonce = self.nonce, None  # After an error, look at the chain again before the next one.
        self.unfinished = tx
        try:
            sent = self._broadcast(tx)
        except Web3RPCError:
            self.unfinished = None  # The node refused it.
            raise
        receipt = self.w3.eth.wait_for_transaction_receipt(sent, timeout=RECEIPT_SECONDS)
        self.unfinished = None
        self.nonce = nonce + 1
        if receipt["status"] != 1:
            raise RuntimeError(f"transaction {Web3.to_hex(sent)} failed")
        return receipt


class Machine:
    """A provider's machine that is trusted only after it passed the policy, and only on that TLS key."""

    def __init__(self, w3: Web3, policy: MarketPolicy, url: str, payee: str) -> None:
        self.w3, self.policy, self.url, self.payee = w3, policy, clean_url(url), Web3.to_checksum_address(payee)
        self.terms: AttestedTerms | None = None

    def check(self) -> AttestedTerms:
        """Verify hardware, software, prices and payee. The TLS and signing keys change at every start."""
        self.terms = None
        terms = self.policy.check_machine(self.url, epoch_nonces(self.w3)[0])
        if terms.provider != self.payee:
            raise ValueError(f"{self.url} pays {terms.provider}, not {self.payee}")
        self.terms = terms
        return terms

    def request(self, method: str, path: str, authorization: str, body: Any = None) -> dict[str, Any]:
        """Send one request. The secret in `authorization` leaves only after the TLS key was compared."""
        terms = self.terms or self.check()
        # No certificate authority vouches for a machine. The hardware report vouches for its key.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        host, _, port = self.url.removeprefix("https://").partition(":")
        conn = http.client.HTTPSConnection(host, int(port or 443), context=context)
        guard = guard_connection(conn, self.policy, 30.0)  # Address check, and a limit on the whole exchange.
        try:
            conn.connect()
            shown = extract_cert_spki_sha256(conn.sock.getpeercert(binary_form=True) or b"").hex()
            if shown != terms.tls_spki.removeprefix("0x"):
                self.terms = None  # Check it again before the next request.
                raise MachineRestarted(f"{self.url} has a new key, so it restarted or is another machine")
            headers = {"Content-Type": "application/json", "Authorization": authorization}
            conn.request(method, path, None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            raw = response.read(MAX_REPLY_BYTES + 1)
            if len(raw) > MAX_REPLY_BYTES:
                raise RuntimeError(f"{self.url} sent more than {MAX_REPLY_BYTES} bytes")
            if response.status != 200:
                raise RuntimeError(f"{self.url} answered HTTP {response.status}: {raw[:200].decode('utf-8', 'replace')}")
            reply = json.loads(raw)
            if not isinstance(reply, dict):
                raise RuntimeError(f"{self.url} did not answer with a JSON object")
            return reply
        finally:
            conn.close()
            guard.close()
