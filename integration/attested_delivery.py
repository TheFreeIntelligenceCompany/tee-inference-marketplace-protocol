"""Local cross-phase experiment. The verifier/translator is explicitly a trusted fixture."""
from copy import deepcopy
import json
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'A'), str(ROOT/'B')]
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import lab
import exchange
from local_evm import Experiment, local_chain


def translate(verifier, lease, now, request, signed_usage, visible, input_count,
              max_generated, slot, reader_key, separator, meter_key):
    verifier.check_lease(lease, now)
    body = lab.verify_usage(lease, signed_usage, visible, request.hex(), input_count, max_generated)
    package = lab.encode({'model':body['model'], 'request':body['request'], 'visible_ids':visible})
    counts = (body['input'] - body['cached'], body['cached'], body['output'], body['reasoning'])
    receipt, encrypted, release = exchange.checkpoint(slot, request, reader_key, package, counts, True)
    return receipt.as_tuple(), exchange.sign(meter_key, receipt.digest(separator,slot)), encrypted, release


def main():
    model_id = lab.identity(lab.snapshot(lab.MODEL))
    model = lab.Loaded(lab.MODEL, model_id)
    roots = [Ed25519PrivateKey.generate() for _ in range(2)]
    session = Ed25519PrivateKey.generate()
    topology = ['rank0','rank1']
    verifier = lab.FixtureVerifier(*(lab.pub(k) for k in roots), topology, model_id)
    challenge = secrets.token_hex(32)
    lease = verifier.verify(lab.issue(*roots, session, model_id, challenge, topology, 1), challenge, 1)
    engine = lab.Engine(model,session,ranks=2)
    prompt = ' '.join(model.tokens[:2])
    report = []
    with local_chain() as w3:
        exp = Experiment(w3)
        for cached in (False,True):
            slot, _ = exp.fund()
            policy = lab.encode({'model':model_id,'generation':5,'reasoning':1,'reader':bytes(exp.reader.public_key).hex()})
            job = exchange.request_id(secrets.token_bytes(32),policy,prompt.encode())
            exp.job = job
            ceiling = 40
            voucher = exchange.sign(exp.wallet,exchange.voucher_digest(exp.separator,slot,job,ceiling))
            # From here onward the buyer can be offline. Translator has no buyer signing key.
            visible, evidence = engine.run(prompt, tenant='one', request=job.hex(), limit=5, reasoning=1)
            def gateway(envelope):
                return translate(verifier,lease,2,job,envelope,visible,2,5,slot,
                                 exp.reader.public_key,exp.separator,exp.meter)
            damaged = deepcopy(evidence)
            damaged['body']['output'] += 1
            try:
                gateway(damaged)
            except InvalidSignature:
                pass
            else:
                raise AssertionError('modified usage accepted')
            fields = gateway(evidence)
            prior = exp.escrow.functions.credit(exp.provider).call()
            tx = exp.send(exp.escrow.functions.claim(slot,ceiling,voucher,*fields),exp.relay)
            expected = lab.encode({'model':model_id,'request':job.hex(),'visible_ids':visible})
            exp.recover(slot,tx.transactionHash,expected)
            charge = exp.escrow.functions.credit(exp.provider).call() - prior
            assert charge == (14 if cached else 18)
            report.append({'cache_hit':cached,'input':2,'reasoning':1,'visible':4,'authorized':ceiling,'paid':charge,
                           'reader_recovered':True,'tampered_receipt_rejected':True})
    print(json.dumps({'environment':'CPU model, software attestation roots, ephemeral Anvil, mock USDC','requests':report},indent=2))


if __name__ == '__main__':
    main()
