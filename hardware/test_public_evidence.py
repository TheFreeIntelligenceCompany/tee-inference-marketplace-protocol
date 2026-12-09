import gzip
import hashlib
import json
from pathlib import Path
import unittest
import dcap_qvl
from public_evidence import check_cpu, gpu_summary


class ProductionEvidence(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parent
        self.files = json.loads(gzip.decompress((root/'public-sample.json.gz').read_bytes()))
        self.report = json.loads((root/'public-result.json').read_text())

    def test_replay_signed_cpu_and_check_archived_gpu_input(self):
        for i, row in enumerate(self.report['workers']):
            s = self.files[f'cpu-{i}.json']
            quote = bytes.fromhex(s['quote'])
            collateral = dcap_qvl.QuoteCollateralV3.from_json(json.dumps(s['collateral']))
            self.assertEqual(hashlib.sha256(quote).hexdigest(),row['quote_sha256'])
            self.assertEqual(s['nonce'],self.report['nonce'])
            cpu = check_cpu(quote,s['key'],s['nonce'],collateral,s['at'])
            self.assertEqual(cpu['mrtd'],row['mrtd'])
            with self.assertRaises(ValueError):
                check_cpu(quote,s['key'],'00'*32,collateral,s['at'])
            gpu = self.files[f'gpu-{i}.json']
            self.assertEqual(hashlib.sha256(json.dumps(gpu).encode()).hexdigest(),row['gpu_evidence_sha256'])
            self.assertEqual(len(gpu),8)
            self.assertTrue(all(x['nonce'] == s['nonce'] for x in gpu))
        self.assertFalse(gpu_summary({'result_code':0,'claims':[]},'00'*32,8)['local_gpu_appraisal'])
