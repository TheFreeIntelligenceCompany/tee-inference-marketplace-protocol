"""Read recorded EVM runs. Fail on missing settlement, refunds, or recovery results."""
import json
from pathlib import Path
import argparse
from tooling.pricing import break_even_gwei

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {'Per-request escrow':'integration/baseline_cost.json',
           'Two minimal-proxy vaults':'designs/clones/result.json',
           'Bilateral channel':'designs/channel/result.json',
           'Batch':'designs/batch/result.json',
           'Availability challenge':'designs/challenge/result.json',
           'Dynamic batch + recovery events':'designs/hybrid/result.json'}


def read_cases(fresh=None):
    spec = json.loads((ROOT/'integration/workload.json').read_text())
    jobs = spec['jobs']
    expected = {'jobs':jobs, 'retrieved_jobs':jobs, 'total_paid':jobs*spec['actual_per_job'],
                'returned':jobs*(spec['reserve_per_job']-spec['actual_per_job'])}
    for name, path in SOURCES.items():
        source = ROOT/path
        if fresh is not None:
            key = 'baseline' if path.startswith('integration/') else source.parent.name
            source = fresh/(key+'.json')
        result = json.loads(source.read_text())
        for k,value in expected.items():
            if result.get(k) != value:
                raise ValueError(f'{path} failed common workload requirement {k} = {value}')
        for k in ('total_gas','transactions','calldata_bytes'):
            if type(result[k]) is not int or result[k] <= 0:
                raise ValueError(f'{path} invalid {k}')
        yield name,result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fresh', nargs='?', type=Path, help='fresh JSON directory from check-designs.sh')
    args = parser.parse_args()
    print('| Design | Transactions | Calldata bytes | Gas | Gas/job | Break-even gwei |')
    print('| --- | ---: | ---: | ---: | ---: | ---: |')
    for name,r in read_cases(args.fresh):
        avg = r['total_gas']/r['jobs']
        limit = break_even_gwei(avg,2000,.001)
        print(f"| {name} | {r['transactions']:,} | {r['calldata_bytes']:,} | {r['total_gas']:,} | {avg:,.0f} | {limit:.5f} |")
    print('\nBreak-even values assume $2,000/ETH, $0.001 per job, and that settlement can consume the full inference revenue. They exclude compute, storage, data publication fees on other chains and capital costs.')


if __name__ == '__main__':
    main()
