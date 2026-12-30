"""What the seller and the keeper share: a chain connection, transactions, and one checked machine."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import ssl
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.exceptions import TimeExhausted, Web3RPCError

from timp.buyer import check_tx_fee, extract_cert_spki_sha256, gas_limits_from_env, guard_connection
from timp.market import AttestedTerms, MarketPolicy, clean_url, epoch_nonces

MAX_REPLY_BYTES = 16 * 1024 * 1024
MIN_TIP_WEI = 10_000_000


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


class Sender:
    """Sends the transactions of one key, so that a repeated one can never be a second payment.

    Call `begin` before you read what is to do. It fixes the transaction number, and the chain accepts each
    number once. If an earlier transaction arrives after `begin`, the next `send` is refused, and the next
    round sees what that transaction did.
    """

    def __init__(self, w3: Web3, account: Any) -> None:
        self.w3, self.account = w3, account
        self.nonce: int | None = None
        self.waiting: tuple[int, int, int] | None = None  # Number, fee and tip of a transaction that may be stuck.

    def begin(self) -> None:
        # Transactions that still wait are left out, so the next one replaces them.
        self.nonce = self.w3.eth.get_transaction_count(self.account.address, "latest")

    def _fees(self, nonce: int) -> tuple[int, int]:
        tip = max(MIN_TIP_WEI, self.w3.eth.max_priority_fee)
        fee = 2 * self.w3.eth.get_block("latest")["baseFeePerGas"] + tip
        if self.waiting and self.waiting[0] == nonce:  # Nodes want at least 10% more for a replacement.
            fee, tip = max(fee, self.waiting[1] * 9 // 8 + 1), max(tip, self.waiting[2] * 9 // 8 + 1)
        return fee, tip

    def send(self, call: Any, **options: Any) -> Any:
        """Sign, send and wait. Refuses to sign above TIMP_MAX_FEE_PER_GAS_GWEI and TIMP_MAX_TX_FEE_ETH."""
        if self.nonce is None:
            raise RuntimeError("call begin() before reading the state that this transaction depends on")
        nonce = self.nonce
        fee, tip = self._fees(nonce)
        tx = call.build_transaction(
            {"from": self.account.address, "nonce": nonce, "maxFeePerGas": fee, "maxPriorityFeePerGas": tip, **options}
        )
        check_tx_fee(tx, *gas_limits_from_env())
        self.nonce = None  # After an error, only a new look at the chain may lead to another transaction.
        try:
            sent = self.w3.eth.send_raw_transaction(self.account.sign_transaction(tx).raw_transaction)
            receipt = self.w3.eth.wait_for_transaction_receipt(sent, timeout=120)
        except TimeExhausted:
            self.waiting = (nonce, fee, tip)
            raise
        except Web3RPCError as exc:
            if "underpriced" in str(exc) or "already known" in str(exc):
                self.waiting = (nonce, fee, tip)
            raise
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
