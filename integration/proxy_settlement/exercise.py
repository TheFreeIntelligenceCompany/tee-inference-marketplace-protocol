"""Authenticated loopback chat with A's signed usage and the hybrid's off-chain and on-chain readers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from web3.logs import DISCARD

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path[:0] = [str(ROOT/'A'), str(ROOT/'B'), str(ROOT/'designs/channel'), str(ROOT/'designs/hybrid')]
import client
import lab
from exchange import request_id
from fast_path import open_authorized
from local_evm import Experiment, address, local_chain
from measure import MillionTokenProvider, deploy, recover

PIN = 'fc9122fd7e6fc8af5ee841360484f4d76f646824bfc7c06a036a8fda6bddf6c2'
RATES = [3_000_000, 1_000_000, 2_000_000, 4_000_000]  # micro-USDC per million tokens
MAX_TOKENS = 5
REASONING = 1


def report(body, job, content, created):
    generated = body['output'] + body['reasoning']
    return {'object':'chat.completion', 'model':PIN, 'id':'chatcmpl-' + job.hex(), 'created':created,
            'choices':[{'index':0, 'message':{'role':'assistant','content':content}, 'finish_reason':'length'}],
            'usage':{'prompt_tokens':body['input'], 'completion_tokens':generated,
                     'total_tokens':body['input'] + generated,
                     'prompt_tokens_details':{'cached_tokens':body['cached']},
                     'completion_tokens_details':{'reasoning_tokens':body['reasoning']}}}


def disjoint(body):
    return [body['input'] - body['cached'], body['cached'], body['output'], body['reasoning']]


@dataclass
class Completed:
    voucher: client.Voucher
    wire: bytes
    reply: dict
    paid: int
    counters: list
    envelope: dict


class Gateway:
    def __init__(self, evm, contract, wallet, provider, observer, channel, terms):
        self.e, self.c = evm, contract
        self.wallet, self.provider, self.observer, self.channel, self.terms = wallet, provider, observer, channel, terms
        self.model = lab.Loaded(lab.MODEL,PIN)
        cpu, gpu, session = (Ed25519PrivateKey.generate() for _ in range(3))
        topology = ['rank0','rank1']
        self.verifier = lab.FixtureVerifier(lab.pub(cpu),lab.pub(gpu),topology,PIN)
        now, challenge = int(time.time()), secrets.token_hex(32)
        self.lease = self.verifier.verify(lab.issue(cpu,gpu,session,PIN,challenge,topology,now),challenge,now)
        self.engine = lab.Engine(self.model,session,ranks=2)
        self.completed = []
        self.inferences = 0

    def verify_packet(self, packet, job, prompt_count):
        evidence, visible, reply = packet['meter'], packet['visible_ids'], packet['reply']
        self.verifier.check_lease(self.lease,int(time.time()))
        body = lab.verify_usage(self.lease,evidence,visible,job.hex(),prompt_count,MAX_TOKENS)
        if body['reasoning'] != REASONING or body['output'] + body['reasoning'] != MAX_TOKENS:
            raise ValueError('generation policy mismatch')
        text = ' '.join(self.model.tokens[i] for i in visible)
        if reply != report(body,job,text,reply['created']):
            raise ValueError('HTTP reply does not represent the signed output and usage')
        return body

    def complete(self, req):
        allowed = {'model','messages','temperature','stream','max_completion_tokens'}
        if not isinstance(req,dict) or set(req) - allowed or req.get('model') != PIN:
            raise ValueError('unsupported request or model')
        if (req.get('stream',False) is not False or req.get('temperature',0) != 0
                or type(req.get('max_completion_tokens')) is not int or req['max_completion_tokens'] != MAX_TOKENS):
            raise ValueError('request outside pinned generation policy')
        messages = req.get('messages')
        if (not isinstance(messages,list) or len(messages) != 1 or not isinstance(messages[0],dict)
                or set(messages[0]) != {'role','content'} or messages[0]['role'] != 'user'
                or not isinstance(messages[0]['content'],str)):
            raise ValueError('one user message required')
        prompt = messages[0]['content']
        tokens = prompt.split()
        if not 1 <= len(tokens) <= 3 or any(t not in self.model.tokens for t in tokens):
            raise ValueError('unsupported fixture vocabulary or prompt length')
        ceiling = (len(tokens)*max(RATES[:2]) + MAX_TOKENS*max(RATES[2:]) + 999999)//1000000
        policy = lab.encode({'model':PIN,'template':'one-user-whitespace-v1','limit':MAX_TOKENS,
                             'reasoning':REASONING,'temperature':0,'channel':self.channel.hex(),'ceiling':ceiling})
        job = request_id(secrets.token_bytes(32),policy,prompt.encode())
        v = client.Voucher(self.channel,job,ceiling,self.terms[3])
        auth = self.wallet.issue(v,self.terms)
        enrollment = self.provider.admit(v,auth)
        self.verifier.check_lease(self.lease,int(time.time()))
        self.inferences += 1  # Wallet and provider reservations have both committed.
        visible, envelope = self.engine.run(prompt,tenant='fixture-buyer',request=job.hex(),
                                            limit=MAX_TOKENS,reasoning=REASONING)
        body = lab.verify_usage(self.lease,envelope,visible,job.hex(),len(tokens),MAX_TOKENS)
        reply = report(body,job,' '.join(self.model.tokens[i] for i in visible),int(time.time()))
        packet = {'reply':reply,'visible_ids':visible,'meter':envelope}
        verified = self.verify_packet(packet,job,len(tokens))
        counters = disjoint(verified)
        self.provider.prepare(v,auth,enrollment,lab.encode(packet),counters)
        wire = self.provider.journal.outbox(self.observer.separator,self.e.buyer,self.channel,job)
        data, due = open_authorized(self.c,self.observer.separator,wire,v,self.terms,self.e.buyer,self.e.reader)
        decoded = json.loads(data)
        assert self.verify_packet(decoded,job,len(tokens)) == verified
        _, fields = self.c.decode_function_input(wire)
        assert list(fields['receipt']['counters']) == counters
        self.completed.append(Completed(v,wire,decoded['reply'],due,counters,envelope))
        return decoded['reply'], due


def http_roundtrip(gateway):
    bearer = secrets.token_hex(24)
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            due = None
            if self.path != '/v1/chat/completions':
                status, data = 404, {'error':{'message':'unknown endpoint'}}
            elif not secrets.compare_digest(self.headers.get('Authorization',''),'Bearer ' + bearer):
                status, data = 401, {'error':{'message':'invalid fixture key'}}
            else:
                try:
                    length = int(self.headers.get('Content-Length','0'))
                    if not 0 < length <= 8192:
                        raise ValueError('request size')
                    data,due = gateway.complete(json.loads(self.rfile.read(length)))
                    status = 200
                except (ValueError,InvalidSignature) as exc:
                    status, data = 400, {'error':{'message':str(exc)}}
            encoded = lab.encode(data)
            self.send_response(status)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(encoded)))
            if due is not None: self.send_header('x-fixture-charge',str(due))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self,*args):
            pass

    with HTTPServer(('127.0.0.1',0),Handler) as server, ThreadPoolExecutor(max_workers=1) as executor:
        server.timeout = .1
        origin = f'http://127.0.0.1:{server.server_port}'
        cli = executor.submit(subprocess.run,['node',str(HERE/'chat_client.mjs'),origin,PIN],
                              env={**os.environ,'FIXTURE_CLIENT_TOKEN':bearer},
                              capture_output=True,text=True,timeout=30)
        while not cli.done(): server.handle_request()
        result = cli.result()
        if result.returncode: raise RuntimeError(result.stderr)
        return json.loads(result.stdout)


def run(w3, tmp):
    e = Experiment(w3,initial_balance=100)
    c = deploy(e,'DeliveryChannel',e.token.address)
    e.send(e.token.functions.approve(c.address,100),e.buyer)
    deadline = w3.eth.get_block('latest').timestamp+1800
    terms = (e.provider,address(e.meter),bytes(e.reader.public_key),deadline,RATES)
    salt = secrets.token_bytes(32)
    channel = c.functions.channelFor(e.buyer,salt,terms,100).call()
    e.send(c.functions.open(salt,terms,100),e.buyer)
    e.rpc('evm_mine')
    observer = client.Observer(w3,c,confirmations=1)
    with client.Journal(tmp/'wallet.db') as wallet_db, client.Journal(tmp/'admission.db') as provider_db:
        gw = Gateway(e,c,client.Wallet(observer,wallet_db,e.wallet,e.reader),
                     MillionTokenProvider(observer,provider_db,e.provider,e.meter,RATES),observer,channel,terms)
        start = w3.eth.block_number
        http = http_roundtrip(gw)
        assert w3.eth.block_number == start and gw.inferences == len(http) == len(gw.completed) == 2
        entries = []
        for work in gw.completed:
            _, f = c.decode_function_input(work.wire)
            r = f['receipt']
            entries.append((channel,work.voucher.ceiling,work.voucher.valid_until,f['voucher'],
                            (r['job'],r['counters'],r['packageHash'],r['releaseHash']),f['witness'],f['encrypted'],f['release']))
        # The HTTP client has received both verified responses and disconnected.
        tx = e.send(c.functions.settleMany(entries),e.relay)
        assert not c.events.Skipped().process_receipt(tx,errors=DISCARD)
        e.rpc('evm_mine')
        events = {bytes(log.args.job):log.args.amount for log in c.events.Delivered().process_receipt(tx,errors=DISCARD)}
        assert len(events) == 2
        evidence = []
        for observed, saved, expected_text in zip(http,gw.completed,['blue green gold red','green gold red blue']):
            v, n = saved.voucher, len(observed['prompt'].split())
            recovered = json.loads(recover(observer,channel,v.job,e.reader))
            verified = gw.verify_packet(recovered,v.job,n)
            expected_usage = {'input':n,'cached':0,'output':MAX_TOKENS,'reasoning':REASONING}
            assert observed['body'] == recovered['reply'] == saved.reply
            assert observed['normalized']['content'] == expected_text and observed['normalized']['usage'] == expected_usage
            assert recovered['meter'] == saved.envelope and disjoint(verified) == saved.counters
            actual = sum(a*b for a,b in zip(saved.counters,RATES))//1000000
            assert actual == events[v.job] == observed['charge'] == saved.paid <= v.ceiling
            corrupted = deepcopy(recovered)
            corrupted['meter']['body']['reasoning'] += 1
            try: gw.verify_packet(corrupted,v.job,n)
            except InvalidSignature: pass
            else: raise AssertionError('tampered A meter accepted')
            evidence.append(dict(prompt=observed['prompt'],reply=expected_text,usage=observed['body']['usage'],
                                 counters=saved.counters,authorized=v.ceiling,paid=actual,
                                 recovered_identical_http_response=True,verified_meter_signature=True))
        total = sum(events.values())
        assert total == 39
        e.rpc('evm_setNextBlockTimestamp',[deadline])
        e.send(c.functions.close(channel),e.relay)
        e.send(c.functions.withdraw(),e.provider)
        e.send(c.functions.withdraw(),e.buyer)
        assert e.token.functions.balanceOf(e.provider).call() == total
        assert e.token.functions.balanceOf(e.buyer).call() == 100-total
        assert e.token.functions.balanceOf(c.address).call() == 0
    return {'model_id':PIN,'environment':'Loopback HTTP, CPU fixture with software trust roots, local Cancun Anvil and mock USDC',
            'http_client':'independent Node fetch and D.normalizeEngineResponse', 'requests':evidence,
            'inference_calls':2,'pre_settlement_block_delta':0,'settled_in_one_relay_transaction':True,
            'provider_withdrawn':total,'buyer_withdrawn':100-total,
            'negative_checks':['invalid bearer','unpinned model','excess generation limit','changed signed reasoning count']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out',type=Path)
    args = parser.parse_args()
    with local_chain() as w3, TemporaryDirectory() as td:
        data = json.dumps(run(w3,Path(td)),indent=2)
        if args.out: args.out.write_text(data+'\n')
        print(data)
