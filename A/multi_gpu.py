"""One-node HGX Hopper PPCIe, 8 GPU / 4 switch research profile."""
import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import time

import dcap_qvl
from hardware import (REGISTERS, appraise_gpu, collect_quote, consume, nv_claims,
                      pending, state_db, tdx_quote)
from lab import HERE, Ed25519PrivateKey, digest, pub, require, signed, tagged, verified

MANIFEST = HERE / "fixtures" / "qwen" / "manifest.json"
VLLM = "0.31.0"
PROMPT = "Complete the sequence: one, two, three,"
ZERO_PDI = "0000000000000000"


def check_files(directory):
    required = json.loads(MANIFEST.read_text())["files"]
    require({p.name for p in directory.iterdir()} == set(required), "unexpected or missing model files")
    for name, expected in required.items():
        path = directory / name
        require(path.is_file() and not path.is_symlink(), "model file type")
        with path.open("rb") as stream:
            check = hashlib.file_digest(stream, "sha256").hexdigest()
        require(check == expected, "model digest " + name)


def rank_identity(worker):
    import torch
    props = torch.cuda.get_device_properties(torch.cuda.current_device())
    return {"rank": worker.rank, "uuid": str(props.uuid).lower().removeprefix("gpu-")}


def appraise_fabric(gpus, switches, ranks, policy, nonce):
    mapping = sorted(policy["ranks"], key=lambda r: r["rank"])
    require(len(mapping) == len(gpus) == len(ranks) == 8 and
            len(switches) == len(policy["switches"]) == 4, "HGX inventory")
    require([r["rank"] for r in mapping] == list(range(8)), "rank set")
    require(sorted(ranks, key=lambda r: r["rank"]) ==
            [{"rank": r["rank"], "uuid": r["uuid"]} for r in mapping], "worker UUID map")
    require(len({r["uuid"] for r in mapping}) == len({r["gpu_ueid"] for r in mapping}) == 8,
            "duplicate GPU or worker")
    gpu_pdis = {r["pdi"].upper() for r in mapping}
    switch_pdis = {s["pdi"].upper() for s in policy["switches"]}
    require(len(gpu_pdis) == 8 and len(switch_pdis) == 4 and ZERO_PDI not in gpu_pdis | switch_pdis,
            "expected physical interfaces")
    by_device = {c["ueid"]: c for c in gpus}
    for r in mapping:
        gpu = by_device[r["gpu_ueid"]]
        appraise_gpu([gpu], nonce, r)
        neighbours = {v.upper() for v in gpu["x-nvidia-gpu-switch-pdis"]} - {ZERO_PDI}
        require(neighbours == switch_pdis, "GPU to switch links")
    require(len({s["ueid"] for s in policy["switches"]}) == 4, "duplicate switch")
    by_device = {s["ueid"]: s for s in switches}
    for expected in policy["switches"]:
        s = by_device[expected["ueid"]]
        require(s["x-nvidia-device-type"] == "nvswitch" and s["secboot"] is True and
                s["dbgstat"] == "disabled" and s["measres"] == "success" and s["eat_nonce"] == nonce
                and s["x-nvidia-switch-bios-version"] == expected["bios"], "switch claims")
        for field in ("attestation-report-nonce-match", "attestation-report-signature-verified",
                      "attestation-report-cert-chain-fwid-match", "bios-rim-signature-verified"):
            require(s["x-nvidia-switch-" + field] is True, "switch verification " + field)
        for k in ("bios-rim", "attestation-report"):
            chain = s["x-nvidia-switch-" + k + "-cert-chain"]
            require(chain["x-nvidia-cert-status"] == "valid" and chain["x-nvidia-cert-ocsp-status"]
                    == "good", "switch collateral")
        require(s["x-nvidia-switch-pdi"].upper() == expected["pdi"].upper() and
                {v.upper() for v in s["x-nvidia-switch-gpu-pdis"]} == gpu_pdis, "switch to GPU links")


def collect(directory, dest):
    require(os.environ.get("HF_HUB_OFFLINE") == "1", "require offline model loading")
    require(importlib.metadata.version("vllm") == VLLM, "vLLM version")
    require(subprocess.check_output(["nvidia-smi", "conf-compute", "-mgm"], text=True).strip()
            == "Multi-GPU Mode: Protected PCIe", "Hopper protected PCIe profile")
    require(subprocess.check_output(["nvidia-smi", "conf-compute", "-d"], text=True).strip()
            == "DevTools Mode: OFF", "devtools")
    check_files(directory)
    from vllm import LLM, SamplingParams
    llm = LLM(model=str(directory), tokenizer=str(directory), tensor_parallel_size=8,
              distributed_executor_backend="mp", dtype="bfloat16", load_format="safetensors",
              trust_remote_code=False, max_model_len=4096, enforce_eager=True, seed=704)
    ranks = llm.collective_rpc(rank_identity)
    require(len(ranks) == 8 and len({r["uuid"] for r in ranks}) == 8, "worker inventory")
    nonce = input("Loaded. Enter the fresh 64-hex-digit buyer challenge: ").strip()
    require(len(bytes.fromhex(nonce)) == 32, "nonce")
    evidence = {}
    for dev, n in (("gpu", 8), ("nvswitch", 4)):
        raw = subprocess.check_output(["nvattest", "collect-evidence", "--device", dev,
                                       "--nonce", nonce, "--format", "json"])
        obj = json.loads(raw)
        require(obj["result_code"] == 0 and len(obj["evidences"]) == n, dev + " evidence")
        evidence[dev] = obj["evidences"]
    generated = llm.generate([PROMPT], SamplingParams(temperature=0, max_tokens=16, ignore_eos=True),
                             use_tqdm=False)[0]
    ids = list(generated.outputs[0].token_ids)
    require(len(ids) == 16, "incomplete inference")
    key = Ed25519PrivateKey.generate()
    receipt = signed(key, "research/tp8-receipt/v1", {"nonce": nonce, "prompt": PROMPT, "ids": ids})
    binding = {"nonce": nonce, "receipt_key": pub(key), "ranks": ranks, "vllm": VLLM,
               "launcher": digest(Path(__file__).read_bytes()), "manifest": digest(MANIFEST.read_bytes()),
               "evidence": digest(tagged("research/tp8-devices/v1", evidence))}
    data = hashlib.sha512(tagged("research/tp8-run/v1", binding)).digest()
    bundle = {"binding": binding, "receipt": receipt, "evidence": evidence,
              "quote": collect_quote(data).hex()}
    with dest.open("x") as stream:
        json.dump(bundle, stream)


def verify(bundle, policy, db):
    binding = bundle["binding"]
    nonce = binding["nonce"]
    pending(db, nonce)
    require(binding["manifest"] == digest(MANIFEST.read_bytes()) and binding["vllm"] == VLLM
            and binding["launcher"] == digest(Path(__file__).read_bytes()), "workload pins")
    quote = bytes.fromhex(bundle["quote"])
    report = tdx_quote(quote, asyncio.run(dcap_qvl.get_collateral_from_pcs(quote)), int(time.time()))
    require(all(getattr(report, k).hex() == policy["tdx"][k] for k in REGISTERS), "TD pins")
    require(report.report_data == hashlib.sha512(tagged("research/tp8-run/v1", binding)).digest(),
            "TD report data")
    evidence = bundle["evidence"]
    require(binding["evidence"] == digest(tagged("research/tp8-devices/v1", evidence)), "evidence hash")
    require(len(evidence["gpu"]) == 8 and len(evidence["nvswitch"]) == 4, "inventory")
    gpus = nv_claims("gpu", evidence["gpu"], nonce)
    switches = nv_claims("nvswitch", evidence["nvswitch"], nonce)
    appraise_fabric(gpus, switches, binding["ranks"], policy, nonce)
    receipt = verified(binding["receipt_key"], "research/tp8-receipt/v1", bundle["receipt"])
    require(receipt["nonce"] == nonce and receipt["prompt"] == PROMPT and
            len(receipt["ids"]) == 16 and all(type(t) is int and 0 <= t < 152064 for t in receipt["ids"]),
            "invalid run receipt")
    consume(db, nonce)
    return {"verified": "pinned 8-rank / 4-switch measured execution", "receipt": receipt}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("collect")
    run.add_argument("directory", type=Path)
    run.add_argument("dest", type=Path)
    appraise = sub.add_parser("verify")
    for arg in ("bundle", "policy", "db"):
        appraise.add_argument(arg, type=Path)
    args = parser.parse_args()
    if args.cmd == "collect":
        collect(args.directory, args.dest)
    else:
        print(json.dumps(verify(json.loads(args.bundle.read_text()), json.loads(args.policy.read_text()),
                                state_db(args.db)), indent=2))
