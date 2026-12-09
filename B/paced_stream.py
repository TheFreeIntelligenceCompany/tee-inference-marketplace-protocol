"""Wall-clock exercise of B3's signing and full-prefix recovery pipeline."""
import argparse
import json
import math
import platform
import secrets
import time
from stream import Authorizations, CHUNK, PrivateKey, SigningKey, checkpoint, domain, sign, unseal, verify


def sample(scheme, rate, seconds):
    total = rate*seconds
    slot,job = secrets.token_bytes(32),secrets.token_bytes(32)
    ds = domain(31337,'0x'+'01'*20)
    auth = Authorizations(scheme,rate,total,SigningKey(),slot,job,ds)
    reader,meter = PrivateKey.generate(),SigningKey()
    start = time.monotonic()
    lag, processing = [], []
    over_next_chunk = 0
    for begin in range(0,total,CHUNK):
        end = min(begin+CHUNK,total)
        target = start+end/rate
        delay = target-time.monotonic()
        if delay>0:
            time.sleep(delay)
        ready = time.monotonic()
        auth.before_chunk(begin,end)
        if end>auth.ceiling:
            raise ValueError('unfunded stream')
        content = b'word'*end
        r,encrypted,release = checkpoint(slot,job,reader.public_key,content,(0,0,end,0),end==total)
        digest = r.digest(ds,slot)
        verify(meter.public_key,digest,sign(meter,digest))
        if unseal(slot,job,reader,encrypted,release) != content:
            raise ValueError('stream decryption mismatch')
        done = time.monotonic()
        processing.append((done-ready)*1000)
        lag.append((done-target)*1000)
        if end<total and done > start+min(end+CHUNK,total)/rate:
            over_next_chunk += 1
    wall = time.monotonic()-start
    def p95(samples):
        return round(sorted(samples)[math.ceil(.95*len(samples))-1],3)
    return dict(scheme=scheme,offered_tps=rate,achieved_tps=round(total/wall,2),tokens=total,
                chunks=len(processing),seconds=round(wall,4),signatures=auth.signed,
                p95_processing_ms=p95(processing),p95_after_release_schedule_ms=p95(lag),
                chunks_still_processing_at_next_arrival=over_next_chunk)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds',type=int,default=2,choices=range(1,9))
    args = parser.parse_args()
    measurements = [sample(s,r,args.seconds) for r in [50,100,250,500,1000]
                    for s in ['per-chunk','rolling','cumulative']]
    print(json.dumps(dict(host=platform.platform(),python=platform.python_version(),rows=measurements,
                          scope='single CPU stream, eight tokens/chunk, wall-clock arrivals, real crypto, no GPU or network transfer'),indent=2))
