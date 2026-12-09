"""Prepare NVIDIA public archives for the file-input nvattest verifier."""
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
from urllib.request import urlopen
import zipfile

WHEEL = ("https://files.pythonhosted.org/packages/34/73/6ef820c55fd563e43d2f92b1944ed9c2"
         "b98a830c6d951c8dca268a754340/nv_local_gpu_verifier-2.7.3-py3-none-any.whl")
SAMPLE = ("https://raw.githubusercontent.com/NVIDIA/attestation-sdk/"
          "e1f9881ccb82d129070b3ea30d9f3092408ace37/common-test-data/serialized_test_evidence/hopper_evidence.json")
NONCE = "931d8dd0add203ac3d8b4fbde75e115278eefcdceac5b87671a748f32364dfcb"


def main(directory):
    directory.mkdir(exist_ok=True, parents=True)
    data = urlopen(WHEEL, timeout=30).read()
    if hashlib.sha256(data).hexdigest() != "27259ce3d828ca102db17f4b70c7b85c1882a55f99153eb706fcb1866db0fe7a":
        raise ValueError("archive digest")
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        report = bytes.fromhex(package.read("verifier/samples/hopperAttestationReport.txt").decode())
        chain = package.read("verifier/samples/hopperCertChain.txt")
    evidence = {"arch": "HOPPER", "certificate": base64.b64encode(chain).decode(),
                "evidence": base64.b64encode(report).decode(), "nonce": NONCE}
    (directory / "driver550.json").write_text(json.dumps([evidence]))
    (directory / "driver590.json").write_bytes(urlopen(SAMPLE, timeout=30).read())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
