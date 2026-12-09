"""Appraise publicly offered production evidence without an account or an inference call.

Usage: uv run --python 3.12 --with-requirements A/requirements.txt python
hardware/public_evidence.py OUTPUT_DIR [--nvattest /path/to/nvattest].
The optional verifier executes on the buyer's machine against raw device evidence.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import time
import urllib.parse
import urllib.request

import dcap_qvl

MODEL = 'deepseek-ai/DeepSeek-V4.1-Flash-1017'
ENDPOINT = 'https://cloud-api.near.ai/v1/attestation/report'


def fetch():
    nonce = secrets.token_hex(32)
    params = urllib.parse.urlencode({'model':MODEL, 'signing_algo':'ed25519', 'nonce':nonce})
    with urllib.request.urlopen(ENDPOINT+'?'+params, timeout=45) as response:
        data = json.load(response)
    return nonce, data


def check_cpu(quote, key, nonce, collateral, when):
    result = dcap_qvl.verify(quote,collateral,when)
    signed = dcap_qvl.parse_quote(quote)
    if not signed.is_tdx() or signed.report.report_data != bytes.fromhex(key+nonce):
        raise ValueError('TDX signing key or challenge mismatch')
    if int.from_bytes(signed.report.td_attributes,'little') & 1:
        raise ValueError('debug TD')
    if result.status != 'UpToDate' or result.advisory_ids:
        raise ValueError('CPU TCB status does not meet this experiment policy')
    return dict(cpu_tcb=result.status, cpu_debug=False, cpu_binds_key_and_nonce=True,
                mrtd=signed.report.mr_td.hex())


def inspect(nonce, data, folder, nvattest=None):
    folder.mkdir(parents=True,exist_ok=True)
    rows = []
    when = int(time.time())
    for i, report in enumerate(data['model_attestations']):
        if report['model_name'] != MODEL or report['request_nonce'] != nonce or report['signing_algo'] != 'ed25519':
            raise ValueError('unexpected report identity')
        key = report['signing_public_key']
        if key != report['signing_address'] or len(bytes.fromhex(key)) != 32:
            raise ValueError('invalid Ed25519 service identity')
        quote = bytes.fromhex(report['intel_quote'])
        collateral = asyncio.run(dcap_qvl.get_collateral_from_pcs(quote))
        cpu = check_cpu(quote,key,nonce,collateral,when)
        payload = json.loads(report['nvidia_payload'])
        gpu = payload['evidence_list']
        if payload['nonce'] != nonce or not gpu or not all(d['nonce']==nonce for d in gpu):
            raise ValueError('missing device evidence or envelope nonce mismatch')
        raw = json.dumps(gpu).encode()
        evidence_file = folder / f'gpu-{i}.json'
        evidence_file.write_bytes(raw)
        # Save only public fields required for a historical CPU replay.
        cpu_fixture = dict(quote=quote.hex(), key=key, nonce=nonce, at=when,
                           collateral=json.loads(collateral.to_json()))
        (folder / f'cpu-{i}.json').write_text(json.dumps(cpu_fixture))
        row = dict(**cpu, public_signing_key=key, quote_sha256=hashlib.sha256(quote).hexdigest(),
                   reported_arch=payload['arch'],device_records=len(gpu),
                   gpu_evidence_sha256=hashlib.sha256(raw).hexdigest())
        if nvattest:
            run = subprocess.run([nvattest,'attest','--device','gpu','--verifier','local',
                '--gpu-evidence-source','file','--gpu-evidence-file',str(evidence_file),
                '--nonce',nonce,'--format','json'],capture_output=True,timeout=180)
            result = json.loads(run.stdout)
            row.update(gpu_summary(result,nonce,len(gpu)))
            row['local_gpu_appraisal'] &= run.returncode == 0
        rows.append(row)
    if not rows:
        raise ValueError('no model worker reports')
    return dict(endpoint=ENDPOINT,model_label=MODEL,unix_time=when,nonce=nonce,workers=rows,
                inference_performed=False,loaded_checkpoint_proven=False,fabric_verified=False)


def gpu_summary(result, nonce, expected):
    claims = result.get('claims',[])
    passed = (result['result_code'] == 0 and len(claims)==expected
              and len({c.get('ueid') for c in claims})==expected
              and all(c.get('ueid') and c.get('eat_nonce')==nonce and c.get('secboot') is True
                      and c.get('dbgstat')=='disabled' and c.get('measres')=='success'
                      and c.get('x-nvidia-gpu-attestation-report-signature-verified') is True for c in claims))
    return dict(nvattest_code=result['result_code'],nvattest_message=result.get('result_message'),
                claimed_device_count=len(claims),local_gpu_appraisal=bool(passed),
                hwmodels=sorted({c['hwmodel'] for c in claims if c.get('hwmodel')}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output',type=Path)
    p.add_argument('--nvattest')
    a = p.parse_args()
    n, data = fetch()
    result = inspect(n,data,a.output,a.nvattest)
    print(json.dumps(result,indent=2))
    if a.nvattest and not all(r['local_gpu_appraisal'] for r in result['workers']):
        raise SystemExit(1)
