"""scripts/deploy_market.sh on a local chain."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from eth_account import Account
import pytest
from web3 import Web3

from timp import devnet, market
from timp.client import TimpConfig

PROTOCOL = Path(__file__).resolve().parents[1]
DEPLOYER = Account.create()
KEY = "0x" + DEPLOYER.key.hex().removeprefix("0x")
RECIPIENT = Account.create().address
SAFE = Account.create().address


@pytest.fixture(scope="module")
def chain(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Any, dict[str, str], Path]]:
    if shutil.which("forge") is None or shutil.which("cast") is None:
        pytest.skip("Foundry is not installed")
    devnet.ensure_contract_artifacts(quiet=True)
    # A copy, so that Foundry's record of the run does not land in the repository.
    root = tmp_path_factory.mktemp("deploy")
    shutil.copytree(PROTOCOL / "contracts", root / "contracts", ignore=shutil.ignore_patterns("broadcast"))
    (root / "scripts").mkdir()
    shutil.copy2(PROTOCOL / "scripts/deploy_market.sh", root / "scripts")
    anvil, w3, rpc_url, _port = devnet._start_anvil(0)
    try:
        w3.eth.wait_for_transaction_receipt(
            w3.eth.send_transaction({"from": w3.eth.accounts[0], "to": DEPLOYER.address, "value": 10**18})
        )
        usdc, _ = devnet._deploy_contract(w3, w3.eth.accounts[0], "MockUSDC")
        env = {
            "RPC_URL": rpc_url, "EXPECTED_CHAIN_ID": str(w3.eth.chain_id), "PRIVATE_KEY": KEY, "TOKEN_ADDRESS": usdc.address,
            "MIN_BOND_MICRO_USDC": "25000000", "LISTING_FEE_BPS": "100", "ANSWER_FEE_BPS": "0", "FEE_RECIPIENT": RECIPIENT,
            "BLOCKLIST_OWNER": SAFE,
        }  # fmt: skip
        yield w3, env, root
    finally:
        devnet._stop_anvil(anvil)


def _run(root: Path, env: dict[str, str], *args: str, typed: str = "") -> subprocess.CompletedProcess[str]:
    clean = {name: value for name, value in os.environ.items() if name not in ("BASESCAN_API_KEY", "DEPLOYMENT_OUT")}
    script = str(root / "scripts/deploy_market.sh")
    return subprocess.run([script, *args], env={**clean, **env}, input=typed, capture_output=True, text=True,
                          timeout=300, start_new_session=True)  # fmt: skip


def test_all_contracts_are_deployed_and_recorded(chain: Any) -> None:
    w3, env, root = chain
    # The committed record, which must stay as it is.
    (root / "deployments").mkdir()
    existing = root / "deployments/base-sepolia.json"
    existing.write_text("keep")
    dry = _run(root, env, "--dry-run")
    assert dry.returncode == 0 and "Nothing was sent" in dry.stdout, dry.stderr
    assert list((root / "deployments").iterdir()) == [existing]

    done = _run(root, env)
    assert done.returncode == 0, done.stdout + done.stderr
    assert KEY[2:] not in done.stdout + done.stderr
    (file,) = [f for f in (root / "deployments").iterdir() if f != existing]
    assert existing.read_text() == "keep" and file.name.startswith("market-31337-")
    record = json.loads(file.read_text())
    for key, name, fee in (("provider_market", "ProviderMarket", 100), ("market_channel", "MarketChannel", 0)):
        abi = devnet._load_artifact(name)["abi"]
        contract = w3.eth.contract(address=w3.to_checksum_address(record[key]), abi=abi).functions
        assert (contract.feeBps().call(), contract.feeRecipient().call(), contract.token().call()) == (
            fee, RECIPIENT, env["TOKEN_ADDRESS"],
        )  # fmt: skip
    abi = devnet._load_artifact("SoftwareBlocklist")["abi"]
    blocklist = w3.eth.contract(address=w3.to_checksum_address(record["software_blocklist"]), abi=abi)
    assert blocklist.functions.owner().call() == SAFE
    assert record["min_bond_micro_usdc"] == 25_000_000
    assert "Minimum bond 25.00 USDC" in done.stdout and "Answer fee 0.00%" in done.stdout
    assert "1.00% of the bond for each 30 days: 0.25 USDC" in done.stdout
    assert f"--market-policy --deployment {file}" in done.stdout and f"timp.indexer --rpc-url \"$RPC_URL\" --deployment {file}" in done.stdout

    again = _run(root, {**env, "DEPLOYMENT_OUT": str(existing)})
    assert again.returncode == 1 and "never overwritten" in again.stderr and existing.read_text() == "keep"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"LISTING_FEE_BPS": ""}, "LISTING_FEE_BPS is not set"),
        ({"ANSWER_FEE_BPS": ""}, "ANSWER_FEE_BPS is not set"),
        ({"FEE_RECIPIENT": ""}, "FEE_RECIPIENT is not set"),
        ({"FEE_RECIPIENT": RECIPIENT.lower()}, "FEE_RECIPIENT is not a checksummed address"),
        ({"BLOCKLIST_OWNER": ""}, "BLOCKLIST_OWNER is not set"),
        ({"BLOCKLIST_OWNER": SAFE.lower()}, "BLOCKLIST_OWNER is not a checksummed address"),
        ({"ANSWER_FEE_BPS": "501"}, "at most 500"),
        ({"LISTING_FEE_BPS": "1%"}, "whole number"),
        ({"EXPECTED_CHAIN_ID": "8453", "EXPECTED_SAFE_OWNER": SAFE}, "EXPECTED_CHAIN_ID is 8453"),
        ({"TOKEN_ADDRESS": RECIPIENT}, "no contract at TOKEN_ADDRESS"),
        ({"TOKEN_ADDRESS": "a contract that is no token"}, "not a token with 6 decimals"),
    ],
)
def test_deployment_stops_before_it_sends_anything(chain: Any, change: dict[str, str], message: str) -> None:
    w3, env, root = chain
    if "no token" in change.get("TOKEN_ADDRESS", ""):
        other, _ = devnet._deploy_contract(w3, w3.eth.accounts[0], "DeliveryChannel", env["TOKEN_ADDRESS"])
        change = {"TOKEN_ADDRESS": other.address}
    block = w3.eth.block_number
    result = _run(root, {**env, **change})
    assert result.returncode == 1 and message in result.stderr, result.stderr
    assert w3.eth.block_number == block


def test_mainnet_needs_native_usdc_and_two_safes_of_the_expected_owner(chain: Any) -> None:
    w3, env, root = chain
    subprocess.run(["forge", "build"], cwd=root / "contracts", check=True, capture_output=True)
    artifact = json.loads((root / "contracts/out/MockSafe.sol/MockSafe.json").read_text())
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    owner, other = SAFE, RECIPIENT

    def safe(owners: list[str], threshold: int) -> str:
        sent = factory.constructor(owners, threshold).transact({"from": w3.eth.accounts[0]})
        return w3.eth.wait_for_transaction_receipt(sent)["contractAddress"]

    good, master_copy = safe([other, owner], 2), safe([], 1)
    native = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    w3.provider.make_request("anvil_setCode", [native, Web3.to_hex(w3.eth.get_code(env["TOKEN_ADDRESS"]))])
    base = {**env, "EXPECTED_CHAIN_ID": "8453", "TOKEN_ADDRESS": native, "EXPECTED_SAFE_OWNER": owner,
            "FEE_RECIPIENT": good, "BLOCKLIST_OWNER": good}  # fmt: skip
    w3.provider.make_request("anvil_setChainId", [8453])
    try:
        block = w3.eth.block_number
        refused = [
            ({"EXPECTED_SAFE_OWNER": ""}, "EXPECTED_SAFE_OWNER is not set"),
            ({"EXPECTED_SAFE_OWNER": owner.lower()}, "EXPECTED_SAFE_OWNER is not a checksummed address"),
            ({"TOKEN_ADDRESS": env["TOKEN_ADDRESS"]}, "must be 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        ]
        stranger, too_high = safe([other], 1), safe([owner], 2)
        block = w3.eth.block_number
        for name in ("FEE_RECIPIENT", "BLOCKLIST_OWNER"):
            refused += [
                ({name: Account.create().address}, f"there is no Safe at {name}"),
                ({name: env["TOKEN_ADDRESS"]}, f"there is no Safe at {name}"),
                ({name: master_copy}, f"there is no Safe at {name}"),
                ({name: too_high}, f"there is no Safe at {name}"),
                ({name: stranger}, f"is not an owner of the Safe at {name}"),
            ]
        for change, message in refused:
            result = _run(root, {**base, **change})
            assert result.returncode == 1 and message in result.stderr, (change, result.stderr)
        passed = _run(root, base, "--dry-run")
        assert passed.returncode == 0, passed.stdout + passed.stderr
        for name in ("FEE_RECIPIENT", "BLOCKLIST_OWNER"):
            assert f"{name} {good} is a Safe: 2 of 2 owners, [{other}, {owner}]" in passed.stdout
        assert w3.eth.block_number == block

        # TEST-003: nothing is sent without the chain ID, typed, or --yes.
        out = root / "confirmed.json"
        alone = safe([owner], 1)
        real = {**base, "BLOCKLIST_OWNER": alone, "MIN_BOND_MICRO_USDC": "999999", "DEPLOYMENT_OUT": str(out)}
        block = w3.eth.block_number
        for typed in ("", "\n", "84532\n", "yes\n"):
            result = _run(root, real, typed=typed)
            assert result.returncode == 1 and "nothing was sent" in result.stderr, result.stderr
            assert not out.exists() and w3.eth.block_number == block
        assert "threshold is 1" in result.stderr and "under 1 USDC" in result.stderr
        for args, typed in ((("--yes",), ""), ((), "8453\n")):
            result = _run(root, real, *args, typed=typed)
            assert result.returncode == 0, result.stdout + result.stderr
            assert json.loads(out.read_text())["market_channel_confirmed"]
            out.unlink()

        w3.provider.make_request("anvil_setChainId", [84532])
        result = _run(root, {**env, "EXPECTED_CHAIN_ID": "84532"})
        assert "must be 0x036CbD53842c5426634e7929541eC2318f3dCF7e" in result.stderr
    finally:
        w3.provider.make_request("anvil_setChainId", [31337])


def test_older_script_never_overwrites_a_record(chain: Any) -> None:
    _, env, root = chain
    shutil.copy2(PROTOCOL / "scripts/deploy_base_mainnet.sh", root / "scripts")
    (root / "deployments").mkdir(exist_ok=True)
    mainnet = root / "deployments/base-mainnet.json"
    mainnet.write_text("keep")
    script = str(root / "scripts/deploy_base_mainnet.sh")
    run_env = {**os.environ, "BASE_MAINNET_RPC": env["RPC_URL"], "PRIVATE_KEY": KEY, "TOKEN_ADDRESS": env["TOKEN_ADDRESS"],
               "BASESCAN_API_KEY": ""}  # fmt: skip

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run([script, "--allow-any-chain"], env=run_env, capture_output=True, text=True, timeout=300)

    done = run()
    assert done.returncode == 0, done.stdout + done.stderr
    record = root / "deployments/delivery-31337.json"
    assert json.loads(record.read_text())["network"] == "chain-31337" and mainnet.read_text() == "keep"
    first = record.read_text()
    again = run()
    assert again.returncode == 1 and "never overwritten" in again.stderr and record.read_text() == first


def test_collect_refuses_the_payment_contract_as_recipient(
    chain: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w3, env, _ = chain
    channels, _abi = devnet._deploy_contract(w3, w3.eth.accounts[0], "DeliveryChannel", env["TOKEN_ADDRESS"])
    key = tmp_path / "key"
    key.write_text(KEY)
    key.chmod(0o600)
    parser = argparse.ArgumentParser()
    market.add_cli(parser.add_subparsers())
    args = parser.parse_args(
        ["market", "collect", "--rpc-url", env["RPC_URL"], "--market", env["TOKEN_ADDRESS"],
         "--contract", channels.address, "--private-key-file", str(key), "--to", channels.address]
    )  # fmt: skip
    with pytest.raises(ValueError, match="payment contract itself"):
        market.run_cli(args)


@pytest.mark.parametrize("seconds", [29 * 86_400 + 1, 1_900_000_000])
def test_client_refuses_a_deposit_longer_than_the_contract_allows(seconds: int) -> None:
    with pytest.raises(ValueError, match="at most 29 days"):
        TimpConfig(
            rpc_url="http://127.0.0.1:1", contract_address=RECIPIENT, provider_urls=(), private_key=KEY,
            channel_deadline_sec=seconds,
        )  # fmt: skip


def test_failed_deployment_leaves_no_record(chain: Any, tmp_path: Path) -> None:
    _, env, root = chain
    out = tmp_path / "record.json"
    result = _run(root, {**env, "PRIVATE_KEY": Account.create().key.hex(), "DEPLOYMENT_OUT": str(out)})
    assert result.returncode == 1 and "nothing was deployed" in result.stderr
    assert not out.exists()
    again = _run(root, {**env, "DEPLOYMENT_OUT": str(out)})  # The failed run must not stand in the way.
    assert again.returncode == 0 and json.loads(out.read_text())["market_channel_confirmed"], again.stderr


def _shim(directory: Path, name: str, script: str) -> None:
    real = shutil.which(name)
    file = directory / name
    file.write_text(f'#!/bin/bash\nREAL={real}\n[ "$2" = --help ] && exec "$REAL" "$@"\n{script}\n')
    file.chmod(0o755)


@pytest.mark.parametrize("node_answers", [True, False])
@pytest.mark.parametrize("ending", ["exit 1", "kill -INT 0; sleep 1; exit 1"])
def test_sent_contracts_are_recorded_when_the_deployment_breaks_off(
    chain: Any, tmp_path: Path, node_answers: bool, ending: str
) -> None:
    w3, env, root = chain
    run = root / "contracts/broadcast/DeployMarket.s.sol/31337/run-latest.json"
    strip = f"""python3 -c 'import json; p="{run}"; d=json.load(open(p)); d["receipts"]=[]; json.dump(d, open(p, "w"))'"""
    _shim(tmp_path, "forge", f'"$REAL" "$@"\n{strip}\n{ending}')
    _shim(tmp_path, "cast", f'[ "$1" = receipt ] && {"false" if node_answers else "true"} && exit 1\nexec "$REAL" "$@"')
    out = tmp_path / "record.json"
    result = _run(root, {**env, "DEPLOYMENT_OUT": str(out), "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert result.returncode != 0
    record = json.loads(out.read_text())
    for key in ("provider_market", "market_channel", "software_blocklist"):
        assert w3.eth.get_code(w3.to_checksum_address(record[key])) and record[f"{key}_confirmed"] is node_answers
    assert "nothing was deployed" not in result.stderr


@pytest.mark.parametrize("lost", ["all", "second"])
def test_contracts_are_recorded_when_the_node_took_them_without_an_answer(
    chain: Any, tmp_path: Path, lost: str
) -> None:
    w3, env, root = chain
    run = root / "contracts/broadcast/DeployMarket.s.sol/31337/run-latest.json"
    first = 0 if lost == "all" else 1
    strip = f"""python3 -c '
import json
d = json.load(open("{run}"))
d["receipts"] = d["receipts"][:{first}]
for tx in d["transactions"][{first}:]:
    tx["hash"] = None
json.dump(d, open("{run}", "w"))'"""
    _shim(tmp_path, "forge", f'"$REAL" "$@"\n{strip}\nexit 1')
    out = tmp_path / "record.json"
    result = _run(root, {**env, "DEPLOYMENT_OUT": str(out), "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert result.returncode != 0 and "nothing was deployed" not in result.stderr
    record = json.loads(out.read_text())
    for key in ("provider_market", "market_channel", "software_blocklist"):
        assert w3.eth.get_code(w3.to_checksum_address(record[key])) and record[f"{key}_confirmed"] is True


@pytest.mark.parametrize("ending", ["\r", "\n", "zz"])
def test_malformed_key_is_not_printed(chain: Any, ending: str) -> None:
    _, env, root = chain
    result = _run(root, {**env, "PRIVATE_KEY": KEY + ending})
    assert result.returncode == 1 and "not a 32-byte hex key" in result.stderr
    assert KEY[2:] not in result.stdout + result.stderr
