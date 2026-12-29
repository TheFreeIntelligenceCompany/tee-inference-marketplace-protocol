#!/usr/bin/env python3
"""Run a complete open market on this computer, with honest and hostile providers.

Everything is the real code: contracts on a local chain, the provider started from the rendered
mainnet compose file, the keeper, and the buyer client. The hardware is simulated, using
`gpu_simulator.py`, and the policy does not check GPUs. `SimulatedIntel` stands in for Intel's signature check, and lives here so that
no shipped client can be told to accept an unsigned machine.

    uv run python scripts/market_simulator.py [--out FILE]

`--out` also runs the indexer and keeps its file, for example for the website.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
import hmac
from importlib.machinery import ModuleSpec
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest import mock

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL), str(PROTOCOL / "enclave"), str(PROTOCOL / "scripts")]

from eth_account import Account  # noqa: E402
from gpu_simulator import SimulatedMachine, provider_settings  # noqa: E402
from render_compose import market_app_compose, market_policy  # noqa: E402
from web3 import Web3  # noqa: E402

from timp import cli, devnet, indexer, provider  # noqa: E402
from timp.client import TimpClient, TimpConfig  # noqa: E402
from timp.keeper import KeeperService  # noqa: E402
from timp.market import PROVIDER_SLOT, RATES_SLOT, MarketPolicy, model_key  # noqa: E402

RATES = (300_000, 60_000, 1_200_000, 1_200_000)
BOND = 100_000_000
OUTBOX_TOKEN = "simulated-outbox-token"


class SimulatedIntel(ModuleType):
    """A `dcap_qvl` whose root of trust is a key held by this test process."""

    def __init__(self) -> None:
        super().__init__("dcap_qvl")
        self.__spec__ = ModuleSpec("dcap_qvl", None)
        self.key = secrets.token_bytes(32)
        self.calls = 0

    def sign(self, quote: bytes) -> bytes:
        return quote[:-64] + hmac.new(self.key, quote[:-64], hashlib.sha512).digest()

    def get_collateral_and_verify(self, quote: bytes, _url: str | None = None) -> Any:
        self.calls += 1
        if not hmac.compare_digest(self.sign(quote), quote):
            raise ValueError("quote is not signed by Intel")  # As the real library does.
        return SimpleNamespace(status="UpToDate", ppid=b"\x01" * 16)


def usdc(micro: int) -> str:
    """Micro-USDC as `--bond` takes it."""
    return f"{micro // 1_000_000}.{micro % 1_000_000:06d}"


class Provider:
    """One operator: a wallet, a simulated machine and the real provider server."""

    def __init__(
        self,
        market: LocalMarket,
        rates: tuple[int, int, int, int] = RATES,
        *,
        genuine: bool = True,
        compose_edit: tuple[str, str] | None = None,
        payee: str | None = None,
    ) -> None:
        self.market = market
        self.rates = rates
        self.account, self.key_file = market.wallet()
        compose = market.template.replace(PROVIDER_SLOT, payee or self.account.address).replace(
            RATES_SLOT, ",".join(map(str, rates))
        )
        if compose_edit is not None:
            assert compose_edit[0] in compose
            compose = compose.replace(*compose_edit)
        self.machine = SimulatedMachine(app_compose={**market.app_compose, "docker_compose_file": compose})
        if genuine:
            unsigned = self.machine.quote
            self.machine.quote = lambda data: market.intel.sign(unsigned(data))  # type: ignore[method-assign]
        self.port = 0
        self.start()

    def start(self, keep_disk: bool = False) -> None:
        """Start the machine with new keys. As on real hardware, a market machine also erases its disk."""
        journal = self.market.dir / f"{self.account.address}.db"
        for suffix in () if keep_disk else ("", "-wal", "-shm"):
            Path(f"{journal}{suffix}").unlink(missing_ok=True)
        settings = provider_settings(self.machine.compose)
        local = {
            "DSTACK_SOCKET": self.machine.socket_path,
            "TIMP_NVATTEST_BIN": str(self.machine.nvattest),
            "TIMP_UPSTREAM_URL": self.machine.model_url,
            "TIMP_RPC_URL": self.market.rpc_url,
            "TIMP_CONFIRMATIONS": "1",
            "TIMP_OUTBOX_TOKEN": OUTBOX_TOKEN,
            "TIMP_MARKET_ADDRESS": self.market.contract.address,
            "TIMP_JOURNAL_PATH": str(journal),
        }
        with mock.patch.dict(os.environ, {**settings, **local}):
            self.service = provider._build_service_from_env()
        self.server = provider.ProviderServer(("127.0.0.1", self.port), self.service, tls_enabled=True)
        self.port = self.server.server_address[1]
        self.url = f"https://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.service.journal.close()

    def cli(self, *args: str, key_file: Path | None = None) -> int:
        """Run `timp market ...` the way an operator does."""
        return self.market.cli(*args, "--private-key-file", str(key_file or self.key_file))

    def register(self, bond: int = BOND) -> int:
        return self.cli("register", self.url, "--bond", usdc(bond), "--policy", str(self.market.policy_file))

    def list_directly(self, url: str | bytes, rates: tuple[int, int, int, int] = RATES, bond: int = BOND) -> int:
        """List without the command-line checks, as an attacker would."""
        contract = self.market.contract
        self.market.send(self.account, self.market.usdc.functions.approve(contract.address, 2**255))
        listing_id = contract.functions.nextId().call()
        call = contract.functions.register(model_key(self.market.model), list(rates), url.encode() if isinstance(url, str) else url, bond)
        self.market.send(self.account, call)
        return listing_id


class LocalMarket:
    def __init__(self, directory: Path, intel: SimulatedIntel) -> None:
        self.dir = directory
        self.intel = intel
        self.providers: list[Provider] = []
        self.clients: list[TimpClient] = []
        devnet.ensure_contract_artifacts(quiet=True)
        self.anvil, self.w3, self.rpc_url, _port = devnet._start_anvil(0)
        self.owner = self.w3.eth.accounts[0]
        self.usdc, _ = devnet._deploy_contract(self.w3, self.owner, "MockUSDC")
        self.channel, self.channel_abi = devnet._deploy_contract(
            self.w3, self.owner, "MarketChannel", self.usdc.address, 100, self.w3.eth.accounts[9]
        )
        self.contract, _ = devnet._deploy_contract(
            self.w3, self.owner, "ProviderMarket", self.usdc.address, 25_000_000, 100, self.w3.eth.accounts[9]
        )
        self.blocklist, _ = devnet._deploy_contract(self.w3, self.owner, "SoftwareBlocklist", self.owner)

        env_file = (PROTOCOL / "enclave/base-mainnet.env").read_text("utf-8").splitlines()
        env = dict(line.split("=", 1) for line in env_file if line and not line.startswith("#"))
        env |= {
            "TIMP_CHAIN_ID": str(self.w3.eth.chain_id),
            "TIMP_CONTRACT_ADDRESS": self.channel.address,
            "TIMP_PROVIDER_ADDRESS": PROVIDER_SLOT,
            "TIMP_RATES": RATES_SLOT,
        }
        compose_file = (PROTOCOL / "enclave/docker-compose.gpu-tdx.yml").read_text("utf-8")
        self.app_compose = market_app_compose(compose_file, env)
        self.template = self.app_compose["docker_compose_file"]
        self.model = provider_settings(self.template)["TIMP_MODEL_ID"]
        sample = SimulatedMachine(app_compose=self.app_compose)
        platform = {r: sample.registers[r].hex() for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2")}
        sample.close()
        self.policy_data = {
            **market_policy(compose_file, env),
            "platforms": [platform],
            "blocklist": self.blocklist.address,
            "allow_private_hosts": True,
        }
        self.policy = MarketPolicy(self.policy_data)
        self.policy_file = directory / "policy.json"
        self.policy_file.write_text(json.dumps(self.policy_data), "utf-8")
        self.w3.provider.make_request("evm_setIntervalMining", [1])

    def cli(self, *args: str) -> int:
        return cli.main(["market", *args, "--rpc-url", self.rpc_url, "--market", self.contract.address])

    def wallet(self) -> tuple[Any, Path]:
        """Make a key with money, and the file that holds it."""
        account = Account.create()
        self.fund(account.address)
        key_file = self.dir / f"{account.address}.key"
        key_file.write_text(account.key.hex(), "utf-8")
        return account, key_file

    def fund(self, address: str, usdc: int = 10_000_000_000) -> None:
        self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_transaction({"from": self.owner, "to": address, "value": 10**18})
        )
        self.w3.eth.wait_for_transaction_receipt(
            self.usdc.functions.mint(address, usdc).transact({"from": self.owner})
        )

    def send(self, account: Any, call: Any) -> Any:
        tx = call.build_transaction(
            {"from": account.address, "nonce": self.w3.eth.get_transaction_count(account.address)}
        )
        sent = self.w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(sent)
        assert receipt["status"] == 1
        return receipt

    def provider(self, *args: Any, **kwargs: Any) -> Provider:
        self.providers.append(Provider(self, *args, **kwargs))
        return self.providers[-1]

    def buyer(self, **options: Any) -> TimpClient:
        account = Account.create()
        self.fund(account.address)
        client = TimpClient(
            TimpConfig(
                rpc_url=self.rpc_url,
                contract_address=self.channel.address,
                provider_urls=(),
                private_key=account.key.hex(),
                db_path=self.dir / f"{account.address}.wallet.db",
                reader_key_path=self.dir / f"{account.address}.reader",
                confirmations=1,
                auto_recover_timeout_sec=1.0,
                market_address=self.contract.address,
                market_policy=self.policy_file,
                **options,
            )
        )
        self.clients.append(client)
        return client

    def settle(self, *providers: Provider) -> Any:
        """Settle finished jobs. Any account may do this."""
        w3 = Web3(Web3.HTTPProvider(self.rpc_url))
        keeper = KeeperService(
            w3,
            w3.eth.contract(address=self.channel.address, abi=self.channel_abi),
            sender=self.w3.eth.accounts[8],
            provider_urls=[p.url for p in providers],
            deadline_margin_sec=10,
            origin_auth_headers={p.url: {"Authorization": f"Bearer {OUTBOX_TOKEN}"} for p in providers},
            allowed_identities_by_origin={
                p.url: [(p.account.address, p.service.signer.address)] for p in providers
            },
            origin_tls_pins={p.url: p.server.tls_pubkey_sha256 for p in providers},
            confirmations=1,
            quarantine_path=self.dir / "keeper-quarantine.json",
        )
        report = keeper.settle_once()
        # The keeper tells a machine of a payment once it is confirmed, and Anvil mines no block by itself.
        self.w3.provider.make_request("evm_mine", [])
        keeper.settle_once()
        return report

    def close(self) -> None:
        for client in self.clients:
            client.close()
        for item in self.providers:
            try:
                item.stop()
            except OSError:
                pass
            item.machine.close()
        devnet._stop_anvil(self.anvil)


@contextmanager
def local_market() -> Iterator[LocalMarket]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("TIMP_")}
    intel = SimulatedIntel()
    with (
        tempfile.TemporaryDirectory(prefix="timp-market-") as directory,
        mock.patch.dict(os.environ, clean, clear=True),
        mock.patch.dict(sys.modules, {"dcap_qvl": intel}),
    ):
        market = LocalMarket(Path(directory), intel)
        try:
            yield market
        finally:
            market.close()


def main(out: str | None = None) -> int:
    ask = [{"role": "user", "content": "Is this market open?"}]
    with local_market() as market:
        print("\n== Providers list themselves")
        normal = market.provider()
        cheap = market.provider((200_000, 40_000, 800_000, 800_000))
        assert normal.register() == 0 and cheap.register() == 0

        print("\n== One owner keeps its key away and gives daily work to another key, which raises the bond")
        daily, daily_file = market.wallet()
        assert normal.cli("daily-key", daily.address) == 0
        listing = str(market.contract.functions.nextId().call() - 2)
        assert normal.cli("raise", listing, "--bond", usdc(2 * BOND), "--owner", normal.account.address, key_file=daily_file) == 0
        assert normal.cli("exit", listing, key_file=daily_file) == 1

        print("\n== Hostile providers list themselves too")
        spy = market.provider((1, 1, 1, 1), compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
        fake = market.provider((2, 1, 2, 2), genuine=False)
        thief = market.provider((3, 1, 3, 3))
        for attacker, url, name in (
            (spy, spy.url, "changed software"),
            (fake, fake.url, "fake hardware"),
            (thief, cheap.url, "copy of a rival's address"),
            (thief, "https://127.0.0.1:1", "nothing there"),
        ):
            attacker.list_directly(url, attacker.rates)
            print(f"listed: {name}")
        print("\nThe market now shows:")
        market.cli("list", market.model)

        print("\n== A buyer names only the model")
        client = market.buyer()
        started = time.monotonic()
        result = client.chat(market.model, ask, max_tokens=32)
        print(f"{result.content!r} from {result.provider_url} for {result.charge_micro_usdc} micro-USDC "
              f"in {time.monotonic() - started:.1f}s, including the search and deposit")
        assert result.provider_url == cheap.url
        for url, verdict in market_verdicts(client, [normal, cheap, spy, fake]).items():
            print(f"  {url}: {verdict}")

        print("\n== The cheapest provider disappears")
        cheap.stop()
        for attempt in range(2):
            try:
                result = client.chat(market.model, ask, max_tokens=32)
                print(f"request {attempt + 1}: {result.content!r} from {result.provider_url}")
                break
            except Exception as exc:
                print(f"request {attempt + 1}: failed, {str(exc)[:110]}")
        assert result.provider_url == normal.url

        print("\n== Settlement")
        cheap.start()
        report = market.settle(normal)
        earned = market.channel.functions.credit(normal.account.address).call()
        print(f"settled {report.settled_count} job(s), provider can withdraw {earned} micro-USDC")
        assert earned == result.charge_micro_usdc

        print("\n== The daily key stops the machine, but cannot collect")
        assert normal.cli("drain", normal.url, "--policy", str(market.policy_file), "--wait", key_file=daily_file) == 0
        collect = ("collect", "--contract", market.channel.address)
        normal.cli(*collect, key_file=daily_file)
        assert market.channel.functions.credit(normal.account.address).call() == earned
        assert normal.cli(*collect) == 0
        if out is not None:
            db = indexer.open_db(market.dir / "index.db")
            indexer.index_once(market.w3, db, market.contract.address, market.channel.address, confirmations=0)
            indexer.write_json(out, indexer.snapshot(db, [market.model]))
            db.close()
            print(f"\nWrote the file of the indexer to {out}")
        print("\nAll market checks passed.")
    return 0


def market_verdicts(client: TimpClient, providers: list[Provider]) -> dict[str, str]:
    from timp.market import epoch_nonces

    out = {}
    for item in providers:
        try:
            terms = client.registry.policy.check_machine(item.url, epoch_nonces(client.w3)[0])  # type: ignore[union-attr]
            out[item.url] = f"passed, payee {terms.provider}"
        except Exception as exc:
            out[item.url] = f"refused, {exc}"
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run a complete open market on this computer.")
    parser.add_argument("--out", help="Write the file of the indexer here.")
    raise SystemExit(main(parser.parse_args().out))
