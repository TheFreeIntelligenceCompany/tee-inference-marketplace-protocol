"""Create isolated test-only identities. Print public addresses only."""
import os
from pathlib import Path
from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as Reader


def init():
    os.umask(0o077)
    root = Path("private")
    root.mkdir(mode=0o700)
    for name in ("buyer", "seller"):
        key = PrivateKey()
        with (root / name).open("xb") as f:
            f.write(key.secret)
        address = to_checksum_address(keccak(key.public_key.format(compressed=False)[1:])[-20:])
        print(name, address)
        (root / (name + ".address")).write_text(address)
    with (root / "reader").open("xb") as f:
        f.write(bytes(Reader.generate()))


if __name__ == "__main__":
    init()
