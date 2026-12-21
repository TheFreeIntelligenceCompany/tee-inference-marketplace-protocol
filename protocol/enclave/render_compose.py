#!/usr/bin/env python3
"""Fill a compose template with literal values before `phala deploy`.

dstack measures the text of the compose file into RTMR3, but not the values of `${VAR}`
placeholders. An image or upstream URL left as a placeholder could be swapped without changing
the attestation. This writes every non-secret value into the file so RTMR3 covers it, and leaves
only the secrets below as placeholders for Phala's encrypted environment.

    python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml > compose.rendered.yml
"""

from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path
import re
import sys

SECRETS = frozenset({"HF_TOKEN", "TIMP_OUTBOX_TOKEN", "TIMP_RPC_URL", "TIMP_UPSTREAM_API_KEY"})
_PLACEHOLDER = re.compile(r"(?<!\$)\$\{([A-Z0-9_]+)(?::([-?])([^}]*))?\}")
_IMAGE = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)


def render(template: str, env: Mapping[str, str]) -> str:
    def fill(match: re.Match[str]) -> str:
        name, kind, arg = match.groups()
        if name in SECRETS:
            return match.group(0)
        value = env.get(name, "")
        if not value:
            if kind != "-":
                raise ValueError(f"{name} is required: {arg or 'no value set'}")
            value = arg
        if re.search(r'["\\$\n]', value):
            raise ValueError(f"{name} contains a character that is unsafe in the compose file")
        return value

    # Comments are dropped from substitution so prose mentioning ${VAR} cannot fail the render.
    lines = [
        line if line.lstrip().startswith("#") else _PLACEHOLDER.sub(fill, line)
        for line in template.splitlines(keepends=True)
    ]
    rendered = "".join(lines)
    for line in rendered.splitlines():
        rest = _PLACEHOLDER.sub("", line).replace("$$", "")
        if "$" in rest and not line.lstrip().startswith("#"):
            raise ValueError(f"unsupported placeholder would stay unmeasured: {line.strip()!r}")
    for image in _IMAGE.findall(rendered):
        if not re.search(r"@sha256:[0-9a-f]{64}$", image):
            raise ValueError(f"image must be pinned by @sha256 digest, got {image!r}")
    return rendered


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    try:
        sys.stdout.write(render(Path(sys.argv[1]).read_text(encoding="utf-8"), os.environ))
    except ValueError as exc:
        raise SystemExit(f"error: {exc}") from None
