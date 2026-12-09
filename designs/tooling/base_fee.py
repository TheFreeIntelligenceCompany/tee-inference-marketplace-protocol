"""Read-only Base fee estimate for B's local 1 KiB claim and provider withdrawal."""
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import secrets
import sys
import urllib.request

from eth_abi import encode
from eth_utils import keccak
import rlp

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'B'))
from local_evm import Experiment, local_chain

RPC = 'https://mainnet.base.org'
ORACLE = '0x420000000000000000000000000000000000000F'


def rpc(method, params):
    req = urllib.request.Request(RPC, data=json.dumps(
        dict(jsonrpc='2.0', id=1, method=method, params=params)).encode(),headers={'Content-Type':'application/json','User-Agent':'tee-marketplace-research/1.0'})
    with urllib.request.urlopen(req,timeout=15) as response:
        message = json.load(response)
    if 'error' in message:
        raise ValueError(message['error'])
    return message['result']


def oracle(signature, kind, value, block):
    call = keccak(text=signature)[:4] + encode([kind],[value])
    return int(rpc('eth_call',[{'to':ORACLE,'data':'0x'+call.hex()},block]),16)


def main():
    if int(rpc('eth_chainId',[]),16) != 8453:
        raise ValueError('wrong network for Base GasPriceOracle')
    block = rpc('eth_getBlockByNumber',['latest',False])
    tag, base = block['number'], int(block['baseFeePerGas'],16)
    tip = int(rpc('eth_maxPriorityFeePerGas',[]),16)
    with urllib.request.urlopen('https://api.coinbase.com/v2/prices/ETH-USD/spot',timeout=15) as r:
        eth_usd = Decimal(json.load(r)['data']['amount'])
    rows = []
    with local_chain() as w3:
        e = Experiment(w3)
        slot, _ = e.fund()
        args = e.make_claim(slot,secrets.token_bytes(1024))
        claim = e.send(e.escrow.functions.claim(*args),e.relay)
        withdraw = e.send(e.escrow.functions.withdraw(),e.provider)
        for name,receipt in [('claim',claim),('withdraw',withdraw)]:
            tx = w3.eth.get_transaction(receipt.transactionHash)
            # No signature here. This fee oracle only consumes transaction bytes.
            unsigned = b'\x02' + rlp.encode([8453,tx.nonce,tip,2*base+tip,
                receipt.gasUsed + 10000,bytes.fromhex(tx.to[2:]),0,bytes(tx.input),[]])
            l1 = oracle('getL1Fee(bytes)','bytes',unsigned,tag)
            operator = oracle('getOperatorFee(uint256)','uint256',receipt.gasUsed,tag)
            execution = receipt.gasUsed * (base+tip)
            rows.append(dict(action=name,local_cancun_gas=receipt.gasUsed,unsigned_bytes=len(unsigned),
                             l2_execution_wei=execution,l1_oracle_wei=l1,operator_oracle_wei=operator,
                             estimate_wei=execution+l1+operator))
    total = sum(row['estimate_wei'] for row in rows)
    return dict(observed_utc=datetime.now(timezone.utc).isoformat(),chain='Base mainnet read-only RPC',
                block=int(tag,16),block_hash=block['hash'],base_fee_wei=base,suggested_tip_wei=tip,
                oracle=ORACLE,eth_usd_spot=str(eth_usd),fee_estimate_usd=str(Decimal(total)*eth_usd/10**18),
                rows=rows,scope='one local B claim plus provider withdraw; no chain transaction submitted')


if __name__ == '__main__':
    print(json.dumps(main(),indent=2))
