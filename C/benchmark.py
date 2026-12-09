"""Timed on local durable files. Prints machine-readable results without network access."""
import json
import math
import platform
import statistics
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from economics import simulate
from recovery import Journal


def summary(ns):
    return {'n':len(ns), 'median_ms':round(statistics.median(ns)/1e6,4),
            'p95_ms':round(sorted(ns)[math.ceil(.95*len(ns))-1]/1e6,4)}


def main():
    timings = {name:[] for name in ['checkpoint','keeper_claim','retrieve','cancel','timeout','migrate']}
    def measure(name, action, *args):
        start = time.perf_counter_ns()
        value = action(*args)
        timings[name].append(time.perf_counter_ns()-start)
        return value
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(100):
            journal = Journal(Path(tmp) / str(i))
            journal.open(128, 10)
            key = AESGCM.generate_key(256)
            epoch = measure('migrate', journal.migrate)
            measure('checkpoint', journal.checkpoint, epoch, 0, 1, key, b'a'*32)
            measure('cancel', journal.cancel)
            measure('keeper_claim', Journal(journal.path).claim, 9)
            measure('timeout', journal.timeout, 10)
            record = measure('retrieve', journal.transcript, 32)
            assert Journal.decode(bytes.fromhex(record['request']),32,key,bytes.fromhex(record['ciphertext']),bytes.fromhex(record['release'])) == b'a'*32
    return {'host':platform.platform(), 'python':platform.python_version(), 'timings':{k:summary(v) for k,v in timings.items()},
            'simulation':{'unguarded':simulate(False),'guarded_one_identity':simulate(True),'guarded_eight_identities':simulate(True,8)}}


if __name__ == '__main__':
    print(json.dumps(main(),indent=2))
