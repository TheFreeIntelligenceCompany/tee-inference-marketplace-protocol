"""Eight paid jobs across two providers, on ephemeral Cancun Anvil."""
import hashlib
import json
import secrets
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'B'))
from local_evm import Experiment, local_chain


def main():
    case = json.loads((ROOT/'integration/workload.json').read_text())
    with local_chain() as w3:
        e = Experiment(w3,initial_balance=12_000)
        providers = [w3.eth.accounts[0], w3.eth.accounts[2]]
        gas = {'fund':0,'claim':0,'withdraw':0}
        calldata = 0
        def count(txhash):
            return len(w3.eth.get_transaction(txhash).input)
        for index in range(case['jobs']):
            e.provider = providers[index % 2]
            e.job = hashlib.sha256(f'baseline-public-fixture-{index}'.encode()).digest()
            slot, open_gas = e.fund()
            gas['fund'] += open_gas
            calldata += count(w3.eth.get_block('latest').transactions[0])
            data = secrets.token_bytes(case['response_bytes_per_job'])
            claim = e.make_claim(slot,data,tuple(case['counters']))
            tx = e.send(e.escrow.functions.claim(*claim), e.relay)
            e.recover(slot,tx.transactionHash,data)
            gas['claim'] += tx.gasUsed
            calldata += count(tx.transactionHash)
        assert e.escrow.functions.credit(e.buyer).call() == 4000
        for party in providers:
            assert e.escrow.functions.credit(party).call() == 4000
        for address in [*providers,e.buyer]:
            tx = e.send(e.escrow.functions.withdraw(),address)
            gas['withdraw'] += tx.gasUsed
            calldata += count(tx.transactionHash)
        return {'implementation':'B per-request escrow with calldata recovery','jobs':case['jobs'],
                'total_paid':8000,'returned':4000,'transactions':19,'calldata_bytes':calldata,
                'gas_by_phase':gas,'total_gas':sum(gas.values()),
                'gas_per_job':sum(gas.values()) / case['jobs'],
                'excluded':'deploy, mint, native fee funding and one ERC-20 allowance',
                'retrieved_jobs':case['jobs'],'evm':'cancun','client':w3.client_version}


if __name__ == '__main__':
    print(json.dumps(main(),indent=2))
