#!/usr/bin/env python3
"""Fill a compose template with literal values before `phala deploy`.

dstack measures the text of the compose file into RTMR3, but not the values of `${VAR}`
placeholders. An image or upstream URL left as a placeholder could be swapped without changing
the attestation. This writes every non-secret value into the file so RTMR3 covers it, and leaves
only the secrets below as placeholders for Phala's encrypted environment.

    python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml > compose.rendered.yml

With `--market` it writes the whole dstack app-compose document for an open-market provider.
With `--market-policy` it writes the matching buyer policy, with empty `platforms` and `gpus`.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

SECRETS = frozenset({"HF_TOKEN", "TIMP_OUTBOX_TOKEN", "TIMP_RPC_URL", "TIMP_UPSTREAM_API_KEY"})
_PLACEHOLDER = re.compile(r"(?<!\$)\$\{([A-Z0-9_]+)(?::([-?])([^}]*))?\}")
_IMAGE = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)


# In the open market the operator is a stranger, so nothing from an earlier boot may survive.
# dstack keeps Docker's own storage on the data disk and restarts the containers found there, which
# the measurements do not show. These settings wipe the disk at every start and lock it with a
# random key. That leaves no key service, so there are no encrypted variables and no dstack gateway.
MARKET_APP_COMPOSE: dict[str, Any] = {
    "manifest_version": "3",
    "runner": "docker-compose",
    "key_provider": "none",
    "kms_enabled": False,
    "local_key_provider_enabled": False,
    "gateway_enabled": False,
    "allowed_envs": [],
    "public_logs": False,
    "public_sysinfo": False,
    "public_tcbinfo": True,
    "no_instance_id": True,
    "secure_time": True,
    "requirements": {"platforms": ["dstack-tdx"], "ephemeral_data_disk": True},
}


def market_app_compose(template: str, env: Mapping[str, str]) -> dict[str, Any]:
    # Buyers compare these two with a fixed pattern, so a wrong form would only fail much later.
    for name, pattern, example in (
        ("TIMP_PROVIDER_ADDRESS", r"@PROVIDER@|0x[0-9a-fA-F]{40}", "0x and 40 hexadecimal digits"),
        ("TIMP_RATES", r"@RATES@|\d{1,10}(,\d{1,10}){3}", "four numbers without spaces, as in 300000,60000,1200000,1200000"),
    ):
        # The compose file has default prices, and `render` reports a missing payee.
        if env.get(name) and not re.fullmatch(pattern, env[name]):
            raise ValueError(f"{name} must be {example}")
    market = {"TIMP_EPHEMERAL_KEYS": "1", "TIMP_OPERATOR_CONFIG": "/dstack/.host-shared/.user-config"}
    compose = render(template, {**env, **market}, keep_secrets=False)
    return {**MARKET_APP_COMPOSE, "name": "timp-provider", "docker_compose_file": compose}


def market_policy(template: str, env: Mapping[str, str]) -> dict[str, Any]:
    """Write a buyer policy for this software. Its author adds the platforms and GPUs that they trust."""
    approved = market_app_compose(template, {**env, "TIMP_PROVIDER_ADDRESS": "@PROVIDER@", "TIMP_RATES": "@RATES@"})
    compose = approved.pop("docker_compose_file")
    del approved["name"]
    model = re.search(r'^\s*TIMP_MODEL_ID: "([^"]+)"', compose, re.MULTILINE)
    if model is None:
        raise ValueError("the compose file does not set TIMP_MODEL_ID")
    return {
        "chain_id": int(env["TIMP_CHAIN_ID"]),
        "contract": env["TIMP_CONTRACT_ADDRESS"],
        "models": {model[1]: {"compose": compose, "app_compose": approved}},
        "platforms": [],
        "gpus": [],
    }


def render(template: str, env: Mapping[str, str], *, keep_secrets: bool = True) -> str:
    def fill(match: re.Match[str]) -> str:
        name, kind, arg = match.groups()
        if name in SECRETS:
            return match.group(0) if keep_secrets else ""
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
    args = [a for a in sys.argv[1:] if a not in ("--market", "--market-policy")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    try:
        text = Path(args[0]).read_text(encoding="utf-8")
        if "--market-policy" in sys.argv:
            sys.stdout.write(json.dumps(market_policy(text, os.environ), indent=2))
        elif "--market" in sys.argv:
            sys.stdout.write(json.dumps(market_app_compose(text, os.environ), indent=2))
        else:
            sys.stdout.write(render(text, os.environ))
    except ValueError as exc:
        raise SystemExit(f"error: {exc}") from None
