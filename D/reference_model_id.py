"""Independent implementation of D1 for the supplied synthetic model files."""

from hashlib import sha256
import json
from pathlib import Path


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def main():
    root = Path(__file__).resolve().parent / "fixtures" / "model"
    roles = {
        "architecture.json": "architecture",
        "template.txt": "chat-template",
        "tokenizer.json": "tokenizer",
        "weights.dat": "weights",
    }
    files = []
    for name, role in sorted(roles.items()):
        data = (root / name).read_bytes()
        files.append({"path": name, "role": role, "size": len(data), "digest": digest(data)})
    manifest = {"version": 1, "quantization": "synthetic-int8", "files": files}
    encoded = json.dumps(manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    print(digest(b"market.model.v1\x00" + encoded.encode("utf-8")))


if __name__ == "__main__":
    main()
