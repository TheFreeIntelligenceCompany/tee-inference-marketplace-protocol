"""What the seller and the keeper share: a chain connection, transactions, and one checked machine."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import ssl
from typing import Any

from eth_account import Account
from web3 import Web3

from timp.buyer import check_tx_fee, extract_cert_spki_sha256, gas_limits_from_env, guard_connection
from timp.market import AttestedTerms, MarketPolicy, clean_url, epoch_nonces

MAX_REPLY_BYTES = 16 * 1024 * 1024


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


def send(w3: Web3, account: Any, call: Any, **options: Any) -> Any:
    """Sign, send and wait. Refuses to sign above TIMP_MAX_FEE_PER_GAS_GWEI and TIMP_MAX_TX_FEE_ETH.

    The nonce leaves out transactions that still wait. So a repeated call replaces one that is stuck,
    and never adds a second payment to it.
    """
    nonce = w3.eth.get_transaction_count(account.address, "latest")
    tx = call.build_transaction({"from": account.address, "nonce": nonce, **options})
    check_tx_fee(tx, *gas_limits_from_env())
    sent = w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(sent, timeout=120)
    if receipt["status"] != 1:
        raise RuntimeError(f"transaction {Web3.to_hex(sent)} failed")
    return receipt


class Machine:
    """A provider's machine that is trusted only after it passed the policy, and only on that TLS key."""

    def __init__(self, w3: Web3, policy: MarketPolicy, url: str, payee: str) -> None:
        self.w3, self.policy, self.url, self.payee = w3, policy, clean_url(url), payee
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
