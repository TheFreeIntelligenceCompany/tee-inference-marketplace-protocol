"""Single-Hopper/TDX acceptance experiment. Requires buyer-selected measured launcher."""
import argparse
import asyncio
import hashlib
import json
import platform
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

import dcap_qvl
from lab import HERE, MODEL, Loaded, Ed25519PrivateKey, digest, encode, identity, pub, require
from lab import signed, snapshot, tagged, verified

REGISTERS = ("mr_td", "rt_mr0", "rt_mr1", "rt_mr2", "rt_mr3", "mr_config_id",
             "td_attributes", "xfam")
ARCHIVE = HERE / "fixtures" / "dcap"
ARCHIVE_TIME = 1750377600  # 2025-06-20 00:00 UTC
TSM = Path("/sys/kernel/config/tsm/report")


def tdx_quote(data, collateral, when):
    result = dcap_qvl.verify(data, collateral, when)
    require(result.status == "UpToDate" and not result.advisory_ids, "Intel TCB policy")
    parsed = dcap_qvl.parse_quote(data)
    require(parsed.is_tdx(), "expected TDX")
    report = parsed.report
    require(int.from_bytes(report.td_attributes, "little") & 1 == 0, "debug TD")
    return report


def archive():
    data = (ARCHIVE / "tdx_quote").read_bytes()
    collateral = dcap_qvl.QuoteCollateralV3.from_json((ARCHIVE / "tdx_quote_collateral.json").read_text())
    report = tdx_quote(data, collateral, ARCHIVE_TIME)
    return {"scope": "archived Intel TDX signature and collateral",
            "verification_time": ARCHIVE_TIME, "quote_sha256": digest(data),
            "mr_td": report.mr_td.hex(), "live_inference_verified": False}


def state_db(filename):
    db = sqlite3.connect(filename)
    db.execute("CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, issued INTEGER NOT NULL)")
    return db


def challenge(db):
    nonce = secrets.token_hex(32)
    with db:
        db.execute("INSERT INTO challenges VALUES (?, ?)", (nonce, int(time.time())))
    return nonce


def bound_data(body):
    return hashlib.sha512(tagged("research/tdx-gpu-run/v1", body)).digest()


def collect_quote(report_data):
    report_dir = Path(tempfile.mkdtemp(dir=TSM))
    try:
        require((report_dir / "provider").read_text().strip() == "tdx_guest", "expected tdx_guest")
        (report_dir / "inblob").write_bytes(report_data)
        quote = (report_dir / "outblob").read_bytes()
    finally:
        report_dir.rmdir()
    return quote


def collect(nonce):
    require(len(bytes.fromhex(nonce)) == 32, "32-byte challenge required")
    require(TSM.is_dir(), "requires Linux TDX configfs")
    mode = subprocess.check_output(["nvidia-smi", "conf-compute", "-f"], text=True).strip()
    devtools = subprocess.check_output(["nvidia-smi", "conf-compute", "-d"], text=True).strip()
    require(mode == "CC status: ON" and devtools == "DevTools Mode: OFF", "GPU CC mode")
    raw = subprocess.check_output(["nvattest", "collect-evidence", "--device", "gpu",
                                   "--nonce", nonce, "--format", "json"])
    evidence = json.loads(raw)
    require(evidence["result_code"] == 0 and len(evidence["evidences"]) == 1, "one physical GPU")
    import torch
    require(torch.cuda.device_count() == 1, "one CUDA device")
    model = Loaded(MODEL, identity(snapshot(MODEL)))
    weights = torch.tensor(model.weights, dtype=torch.int8, device="cuda:0")
    state = model.tokens.index("red")
    output = []
    for _ in range(4):
        state = int(torch.argmax(weights[state]).item())
        output.append(state)
    key = Ed25519PrivateKey.generate()
    body = {"nonce": nonce, "model": model.model_id, "launcher": digest(Path(__file__).read_bytes()),
            "receipt_key": pub(key), "gpu_evidence_sha256": digest(encode(evidence["evidences"])),
            "mode": mode, "devtools": devtools}
    receipt = signed(key, "research/cuda-run/v1", {"nonce": nonce, "model": model.model_id,
                     "input_ids": [0], "output_ids": output})
    quote = collect_quote(bound_data(body))
    return {"binding": body, "gpu_evidence": evidence["evidences"], "quote": quote.hex(),
            "receipt": receipt}


def appraise_gpu(claims, nonce, policy):
    require(len(claims) == 1, "single device profile")
    gpu = claims[0]
    for name, expected in {"x-nvidia-device-type": "gpu", "secboot": True, "dbgstat": "disabled",
                           "measres": "success", "eat_nonce": nonce,
                           "ueid": policy["gpu_ueid"], "hwmodel": policy["gpu_hwmodel"],
                           "x-nvidia-gpu-driver-version": policy["gpu_driver"],
                           "x-nvidia-gpu-vbios-version": policy["gpu_vbios"]}.items():
        require(gpu.get(name) == expected and type(gpu[name]) is type(expected), "GPU claim " + name)
    require(gpu.get("x-nvidia-attestation-warning") in (None, False), "GPU warning")
    for key in ("attestation-report-nonce-match", "attestation-report-signature-verified",
                "attestation-report-cert-chain-fwid-match", "driver-rim-signature-verified",
                "vbios-rim-signature-verified"):
        require(gpu.get("x-nvidia-gpu-" + key) is True, "GPU verification " + key)
    for key in ("attestation-report", "vbios-rim", "driver-rim"):
        chain = gpu["x-nvidia-gpu-" + key + "-cert-chain"]
        require(chain["x-nvidia-cert-status"] == "valid" and
                chain["x-nvidia-cert-ocsp-status"] == "good", "GPU collateral " + key)


def nv_claims(device, evidence, nonce):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "evidence.json"
        path.write_bytes(encode(evidence))
        raw = subprocess.check_output(["nvattest", "attest", "--device", device, "--verifier", "local",
            f"--{device}-evidence-source", "file", f"--{device}-evidence-file", str(path),
            "--nonce", nonce, "--format", "json"], timeout=180)
    result = json.loads(raw)
    require(result["result_code"] == 0, "NVIDIA verifier")
    return result["claims"]


def pending(db, nonce):
    row = db.execute("SELECT issued FROM challenges WHERE nonce=?", (nonce,)).fetchone()
    require(row and 0 <= int(time.time()) - row[0] < 300, "missing, spent or expired buyer challenge")


def consume(db, nonce):
    with db:
        deleted = db.execute("DELETE FROM challenges WHERE nonce=? AND issued>? AND issued<=?",
                             (nonce, int(time.time()) - 300, int(time.time())))
        require(deleted.rowcount == 1, "challenge already consumed or expired")


def verify_live(bundle, policy, db):
    body = bundle["binding"]
    nonce = body["nonce"]
    pending(db, nonce)
    require(body["model"] == policy["model"] and body["launcher"] == policy["launcher"],
            "buyer application pins")
    require(body["mode"] == "CC status: ON" and body["devtools"] == "DevTools Mode: OFF", "GPU mode")
    require(digest(encode(bundle["gpu_evidence"])) == body["gpu_evidence_sha256"], "GPU binding")
    quote = bytes.fromhex(bundle["quote"])
    collateral = asyncio.run(dcap_qvl.get_collateral_from_pcs(quote))
    report = tdx_quote(quote, collateral, int(time.time()))
    require(report.report_data == bound_data(body), "TDX report data")
    require(all(getattr(report, k).hex() == policy["tdx"][k] for k in REGISTERS),
            "reference TD measurements")
    claims = nv_claims("gpu", bundle["gpu_evidence"], nonce)
    appraise_gpu(claims, nonce, policy)
    receipt = verified(body["receipt_key"], "research/cuda-run/v1", bundle["receipt"])
    model = Loaded(MODEL, policy["model"])
    output, state = [], model.tokens.index("red")
    for _ in range(4):
        state = model.step(state, 1)
        output.append(state)
    require(receipt == {"nonce": nonce, "model": model.model_id, "input_ids": [0],
                        "output_ids": output}, "known-answer workload")
    consume(db, nonce)
    return {"scope": "single GPU known-answer run, subject to measured-launcher assumptions",
            "quote_sha256": digest(quote), "receipt": receipt, "device": policy["gpu_ueid"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("archive")
    sub.add_parser("preflight")
    sub.add_parser("challenge").add_argument("state_db")
    sub.add_parser("collect").add_argument("nonce")
    verify = sub.add_parser("verify")
    verify.add_argument("bundle", type=Path)
    verify.add_argument("policy", type=Path)
    verify.add_argument("state_db")
    args = parser.parse_args()
    if args.cmd == "archive":
        obj = archive()
    elif args.cmd == "preflight":
        obj = {"host": platform.platform(), "tsm_report": TSM.is_dir(),
               "nvattest": shutil.which("nvattest"), "nvidia_smi": shutil.which("nvidia-smi"),
               "model": identity(snapshot(MODEL)), "launcher": digest(Path(__file__).read_bytes())}
    elif args.cmd == "challenge":
        print(challenge(state_db(args.state_db)))
        return
    elif args.cmd == "collect":
        obj = collect(args.nonce)
    else:
        obj = verify_live(json.loads(args.bundle.read_text()), json.loads(args.policy.read_text()),
                          state_db(args.state_db))
    print(json.dumps(obj, indent=2))


if __name__ == "__main__":
    main()
