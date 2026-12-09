"""Same bytecode and eight-job control as B, with a different custody address per provider."""
import hashlib
import json
import secrets
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0,str(ROOT / 'B'))
from exchange import domain
from local_evm import Experiment, local_chain


def measure(w3):
    case = json.loads((ROOT / 'integration/workload.json').read_text())
    exp = Experiment(w3,initial_balance=12_000)
    implementation = exp.escrow
    factory_art = json.loads((HERE/'out/VaultFactory.sol/VaultFactory.json').read_text())
    constructor = w3.eth.contract(abi=factory_art['abi'],bytecode=factory_art['bytecode']['object'])
    deploy = exp.send(constructor.constructor(implementation.address),exp.provider)
    factory = w3.eth.contract(address=deploy.contractAddress,abi=factory_art['abi'])
    gas = {}
    calldata = transactions = asset_checks = 0

    def count(tx, kind):
        nonlocal transactions,calldata
        transactions += 1
        gas[kind] = gas.get(kind,0) + tx.gasUsed
        calldata += len(w3.eth.get_transaction(tx.transactionHash).input)

    def select(vault, provider):
        exp.escrow = vault
        exp.separator = domain(w3.eth.chain_id,vault.address)
        assert exp.separator == vault.functions.domainSeparator().call()
        exp.provider = provider

    vaults = []
    providers = [w3.eth.accounts[0],w3.eth.accounts[2]]
    for i, provider in enumerate(providers):
        label = hashlib.sha256(provider.encode()).digest()
        addr = factory.functions.predict(exp.buyer,label).call()
        count(exp.send(factory.functions.create(label),exp.buyer),'create_vault')
        assert len(w3.eth.get_code(addr)) == 45
        allowance = exp.send(exp.token.functions.approve(addr,6000),exp.buyer)
        if i == 1:  # baseline excludes one initial allowance per buyer, not one per vault.
            count(allowance,'additional_approval')
        vaults.append(w3.eth.contract(address=addr,abi=implementation.abi))

    for i in range(case['jobs']):
        n = i % len(providers)
        select(vaults[n],providers[n])
        exp.job = hashlib.sha256(f'baseline-public-fixture-{i}'.encode()).digest()
        slot, _ = exp.fund()
        count(w3.eth.get_transaction_receipt(w3.eth.get_block('latest').transactions[0]),'fund')
        plain = secrets.token_bytes(case['response_bytes_per_job'])
        args = exp.make_claim(slot,plain,tuple(case['counters']))
        if i == 0:
            # Test on a throwaway fork so failure gas is separate from the honest lifecycle.
            snap = exp.rpc("evm_snapshot")
            other = vaults[1]
            assert other.functions.domainSeparator().call() != exp.separator
            exp.send(other.functions.claim(*args),exp.relay,ok=False)
            assert other.functions.credit(providers[0]).call() == 0
            assert exp.rpc("evm_revert",[snap])
        tx = exp.send(exp.escrow.functions.claim(*args),exp.relay)
        exp.recover(slot,tx.transactionHash,plain)
        asset_checks += 1
        count(tx,'claim')

    for vault,provider in zip(vaults,providers):
        select(vault,provider)
        assert vault.functions.credit(provider).call()==4000 and vault.functions.credit(exp.buyer).call()==2000
        for party in (provider,exp.buyer):
            count(exp.send(vault.functions.withdraw(),party),'withdraw')
        assert exp.token.functions.balanceOf(vault.address).call()==0
    assert exp.token.functions.balanceOf(exp.buyer).call()==4000
    assert all(exp.token.functions.balanceOf(provider).call()==4000 for provider in providers)
    return dict(mechanism='Two deterministic ERC-1167 vaults using B settlement bytecode',jobs=case['jobs'],
                total_paid=8000,returned=4000,retrieved_jobs=asset_checks,total_gas=sum(gas.values()),
                gas_by_phase=gas,transactions=transactions,calldata_bytes=calldata,
                factory_deploy_gas_excluded=deploy.gasUsed,
                caveats='One shared initial allowance excluded. Extra approval and both clone deployments included. Same full-calldata and attested signer assumptions as B.')


if __name__ == '__main__':
    with local_chain() as chain:
        print(json.dumps(measure(chain),indent=2))
