#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
runtime_image=node@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
node build-trials/fixture.mjs > "$tmp/host.json"
# Only input source files enter the disposable, network-isolated builder.
tar -cf - build-trials/fixture.mjs governance.mjs identity.mjs fixtures/runtime | \
  docker run --rm --network none -i "$runtime_image" sh -ec \
    'mkdir /tmp/src; cd /tmp/src; tar -xf -; node build-trials/fixture.mjs' > "$tmp/container.json"
python3 - "$tmp" "$runtime_image" <<'PY'
import json,sys
from pathlib import Path
paths = Path(sys.argv[1])
a,b = (json.loads((paths/k).read_text()) for k in ('host.json','container.json'))
if a.pop('content') != b.pop('content') or a['runtime'] != b['runtime']:
    raise ValueError('different artifact bytes or runtime identities')
print(json.dumps(dict(host=a, container=b, image=sys.argv[2], identical_bytes=True),indent=2))
PY
