"""Measure asynchronous batching with archive recovery from canonical contract logs."""
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen

from eth_utils import keccak
from web3.logs import DISCARD

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0,str(ROOT/'B'))
sys.path.insert(0,str(ROOT/'designs/channel'))
import client
from fast_path import open_authorized
from exchange import SigningKey, request_id, unseal
from local_evm import Experiment, address, local_chain


def deploy(exp, name, *args):
    f = ROOT/'.cache/hybrid/out'/f'{name}.sol'/f'{name}.json'
    artifact = json.loads(f.read_text())
    factory = exp.w3.eth.contract(abi=artifact['abi'],bytecode=artifact['bytecode']['object'])
    tx = exp.send(factory.constructor(*args),exp.provider)
    return exp.w3.eth.contract(address=tx.contractAddress,abi=artifact['abi'])


def recover(observer, channel, job, reader):
    """Start with channel+job, ignore transaction input and verify matching canonical events."""
    c, w3 = observer.contract, observer.w3
    block = observer.block()
    where = dict(from_block=0,to_block=block.number,argument_filters={'channel':channel,'job':job})
    delivery = c.events.Delivered().get_logs(**where)
    recovery = c.events.RecoveryData().get_logs(**where)
    if len(delivery) != 1 or len(recovery) != 1:
        raise ValueError('canonical delivery and recovery record missing or ambiguous')
    event, record = delivery[0], recovery[0]
    tx = w3.eth.get_transaction_receipt(event.transactionHash)
    if not (event.transactionHash == record.transactionHash and tx.status == 1 and
            event.blockHash == record.blockHash == tx.blockHash and
            w3.eth.get_block(tx.blockNumber).hash == tx.blockHash and
            keccak(record.args.encrypted) == event.args.packageHash):
        raise ValueError('mismatched delivery and archive data')
    observer.canonical(block)
    return unseal(channel,job,reader,record.args.encrypted,record.args.release)


class MillionTokenProvider(client.Provider):
    def billed(self, counts):
        return super().billed(counts) // 1_000_000


def fetch_prepared(wire):
    """One-shot loopback transport. The buyer decrypts locally with an enrolled key."""
    class Reply(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type','application/octet-stream')
            self.send_header('Content-Length',str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def log_message(self, *_):
            pass
    with HTTPServer(('127.0.0.1',0),Reply) as server:
        t = threading.Thread(target=server.handle_request,daemon=True)
        t.start()
        with urlopen(f'http://127.0.0.1:{server.server_port}/result',timeout=5) as reply:
            received = reply.read()
        t.join(timeout=5)
        return received


def trial(w3,tmp):
    case = json.loads((ROOT/'integration/workload.json').read_text())
    e = Experiment(w3,initial_balance=12_000)
    c = deploy(e,'DeliveryChannel',e.token.address)
    e.send(e.token.functions.approve(c.address,12000),e.buyer)
    observer = client.Observer(w3,c,confirmations=1)
    providers = [w3.eth.accounts[0],w3.eth.accounts[2]]
    phases, log = {}, []
    def record(tx,phase):
        phases[phase] = phases.get(phase,0) + tx.gasUsed
        log.append({'phase':phase,'gas':tx.gasUsed,'bytes':len(w3.eth.get_transaction(tx.transactionHash).input)})
    deadline = w3.eth.get_block('latest').timestamp+1800
    rates = [rate*1_000_000 for rate in case['rates']]
    rows = []
    with ExitStack() as stack:
        wallet_db = stack.enter_context(client.Journal(tmp/'wallet.db'))
        wallet = client.Wallet(observer,wallet_db,e.wallet,e.reader)
        for i,provider in enumerate(providers):
            provider_db = stack.enter_context(client.Journal(tmp/f'provider-{i}.db'))
            meter = SigningKey()
            salt = secrets.token_bytes(32)
            terms = (provider,address(meter),bytes(e.reader.public_key),deadline,rates)
            channel = c.functions.channelFor(e.buyer,salt,terms,6000).call()
            record(e.send(c.functions.open(salt,terms,6000),e.buyer),'fund')
            rows.append((channel,MillionTokenProvider(observer,provider_db,provider,meter,rates),terms))
        e.rpc('evm_mine')
        before = w3.eth.block_number
        entries, work = [], []
        for i in range(case['jobs']):
            channel, provider, terms = rows[i % 2]
            job = request_id(secrets.token_bytes(32),channel,b'synthetic model request')
            plain = secrets.token_bytes(case['response_bytes_per_job'])
            v = client.Voucher(channel,job,case['ceiling_per_job'],deadline)
            authorization = wallet.issue(v,terms)
            provider.prepare(v,authorization,provider.admit(v,authorization),plain,case['counters'])
            data = provider.journal.outbox(observer.separator,e.buyer,channel,job)
            packet = fetch_prepared(data)
            opened, due = open_authorized(c,observer.separator,packet,v,terms,e.buyer,e.reader)
            assert opened == plain and due == case['actual_per_job']
            if i == 0:
                # Change only the release argument using the same signed receipt.
                _, args = c.decode_function_input(data)
                opened_receipt = args['receipt']
                invalid = c.encode_abi('claim', args=[channel,v.ceiling,v.valid_until,authorization,
                    (job,opened_receipt['counters'],opened_receipt['packageHash'],opened_receipt['releaseHash']),
                    args['witness'],args['encrypted'],bytes(32)])
                try:
                    open_authorized(c,observer.separator,bytes.fromhex(invalid[2:]),v,terms,e.buyer,e.reader)
                except ValueError:
                    pass
                else:
                    raise AssertionError('invalid release accepted before settlement')
            fn, fields = c.decode_function_input(data)
            assert fn.fn_name == 'claim'
            receipt = fields['receipt']
            entry = (channel, v.ceiling, v.valid_until, fields['voucher'],
                     (receipt['job'],receipt['counters'],receipt['packageHash'],receipt['releaseHash']),
                     fields['witness'],fields['encrypted'],fields['release'])
            entries.append(entry)
            work.append((channel,job,plain,data))

    assert w3.eth.block_number == before

    # Test a forwarded claim and an incomplete batch on disposable branches.
    snap = e.rpc('evm_snapshot')
    channel,job,plain,data = work[0]
    f = deploy(e,'ForwardClaim',c.address,data)
    forwarded = e.send(f.functions.relay(),e.relay)
    e.rpc('evm_mine')
    assert len(w3.eth.get_transaction(forwarded.transactionHash).input) == 4
    assert recover(observer,channel,job,e.reader) == plain
    try:
        observer.recover(channel,job,e.reader)
    except ValueError:
        pass
    else:
        raise AssertionError('direct-call reader unexpectedly located nested calldata')
    assert e.rpc('evm_revert',[snap])
    snap = e.rpc('evm_snapshot')
    damaged = (*entries[1][:-1], bytes(32))
    tx = e.send(c.functions.settleMany([entries[0],damaged]),e.relay)
    assert len(c.events.Skipped().process_receipt(tx,errors=DISCARD)) == 1
    assert c.functions.paidJob(work[0][0],work[0][1]).call()
    assert not c.functions.paidJob(work[1][0],work[1][1]).call()
    assert e.rpc('evm_revert',[snap])

    tx = e.send(c.functions.settleMany(entries),e.relay)
    assert not c.events.Skipped().process_receipt(tx,errors=DISCARD)
    record(tx,'settle_batch')
    e.rpc('evm_mine')
    for channel,job,plain,_ in work:
        assert recover(observer,channel,job,e.reader) == plain
    e.rpc('evm_setNextBlockTimestamp',[deadline])
    for channel,_,_ in rows:
        record(e.send(c.functions.close(channel),e.relay),'close')
    for party,amount in [(providers[0],4000),(providers[1],4000),(e.buyer,4000)]:
        assert c.functions.credit(party).call()==amount
        record(e.send(c.functions.withdraw(),party),'withdraw')
    assert e.token.functions.balanceOf(c.address).call()==0
    return dict(mechanism='Reusable bilateral allocations, optional shared batch relay, per-job recovery logs',
                total_paid=8000,returned=4000,jobs=8,retrieved_jobs=8,total_gas=sum(phases.values()),
                transactions=len(log),calldata_bytes=sum(t['bytes'] for t in log),gas_by_phase=phases,
                receipts=log,pre_settlement_http_deliveries=8,pre_settlement_block_delta=0,negative_checks=['forwarded claim with four-byte outer input recovered from event',
                'direct-call observer rejected forwarded calldata','mixed-validity batch paid only the valid job'],
                caveats='Historical log availability, measured signer and timely claim required; release bytes may be visible even if a claim is skipped. Excludes deploy, mint, one allowance and disposable negative-control branches.')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as td, local_chain() as w3:
        print(json.dumps(trial(w3,Path(td)),indent=2))
