"""scripts/deploy_market.sh on a local chain."""

from __future__ import annotations

from collections.abc import Iterator
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from eth_account import Account
import pytest

from timp import devnet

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


def _run(root: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    clean = {name: value for name, value in os.environ.items() if name not in ("BASESCAN_API_KEY", "DEPLOYMENT_OUT")}
    script = str(root / "scripts/deploy_market.sh")
    return subprocess.run([script, *args], env={**clean, **env}, capture_output=True, text=True, timeout=300,
                          start_new_session=True)  # fmt: skip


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
        ({"EXPECTED_CHAIN_ID": "8453"}, "EXPECTED_CHAIN_ID is 8453"),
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


def test_mainnet_blocklist_needs_an_existing_safe(chain: Any, tmp_path: Path) -> None:
    w3, env, root = chain
    _shim(tmp_path, "cast", '[ "$1" = chain-id ] && echo 8453 && exit 0\nexec "$REAL" "$@"')
    block = w3.eth.block_number
    result = _run(root, {**env, "EXPECTED_CHAIN_ID": "8453", "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert result.returncode == 1 and "there is no Safe at BLOCKLIST_OWNER" in result.stderr
    assert w3.eth.block_number == block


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
