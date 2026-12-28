#!/usr/bin/env python3
"""Fill a compose template with literal values before `phala deploy`.

dstack measures the text of the compose file into RTMR3, but not the values of `${VAR}`
placeholders. An image or upstream URL left as a placeholder could be swapped without changing
the attestation. This writes every non-secret value into the file so RTMR3 covers it, and leaves
only the secrets below as placeholders for Phala's encrypted environment.

    python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml > compose.rendered.yml

With `--market` it writes the whole dstack app-compose document for an open-market provider.
With `--market-policy` it writes the matching buyer policy, with empty `platforms` and `gpus`.
With `--hosted FILE` as well, it approves machines of a host with a key service, such as Phala Cloud.
FILE is the output of `phala cvms attestation NAME --json` for a machine that runs the rendered file.
With `--deployment FILE`, both take the chain and the contract addresses from a record of
`scripts/deploy_market.sh`. A policy for Base mainnet needs one.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

# Phala Cloud's own start script, which only checks the signature of its user config (read on 28 December 2026).
KNOWN_INIT_SCRIPTS = frozenset({"31bdb7e71f97cdfdbb9360976dfc7bc30edfb4cce58cbfe43e9481db6a5dd605"})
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
    market = {"TIMP_OPERATOR_CONFIG": "/dstack/.host-shared/.user-config"}
    compose = render(template, {**env, **market}, keep_secrets=False)
    # Last, so that the untouched example first names what is still missing.
    if re.search(r"(sha256:|0x)0{64}\b", compose):
        raise ValueError(
            "a digest is still all zeros; copy the digests of the release that the policy approves into "
            "the image and TIMP_EXECUTION_ variables"
        )
    return {**MARKET_APP_COMPOSE, "name": "timp-provider", "docker_compose_file": compose}


def hosted_app_compose(path: str, compose: str) -> dict[str, Any]:
    """Read what a host such as Phala Cloud made of our compose file, for a machine that runs it."""
    try:
        text = Path(path).read_text(encoding="utf-8")
        document = json.loads(json.loads(text[text.index("{") :])["tcb_info"]["app_compose"])
        running = document["docker_compose_file"]
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError(f"{path} holds no app-compose; give the output of `phala cvms attestation NAME --json`") from None
    if running.strip("\n") != compose.strip("\n"):
        raise ValueError(f"the machine in {path} runs another compose file than this template and these settings give")
    scripts = document.get("init_script") or []
    for script in [scripts] if isinstance(scripts, str) else scripts:
        if hashlib.sha256(script.encode()).hexdigest() not in KNOWN_INIT_SCRIPTS:
            raise ValueError("the host runs an unknown init_script as root; read it, then add its hash to KNOWN_INIT_SCRIPTS")
    return document


def market_policy(template: str, env: Mapping[str, str], hosted: str | None = None) -> dict[str, Any]:
    """Write a buyer policy for this software. Its author adds the platforms and GPUs that they trust."""
    slots = {**env, "TIMP_PROVIDER_ADDRESS": "@PROVIDER@", "TIMP_RATES": "@RATES@"}
    if hosted:
        approved = hosted_app_compose(hosted, render(template, env))
        approved["docker_compose_file"] = render(template, slots)
    else:
        approved = market_app_compose(template, slots)
    compose = approved.pop("docker_compose_file")
    approved.pop("name", None)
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


def read_deployment(path: str, env: Mapping[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    """Read a record of deploy_market.sh into variables for the compose file and into fields of the policy."""
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError(f"cannot read {path}; give the record that deploy_market.sh wrote") from None
    if not isinstance(record, dict) or type(record.get("chain_id")) is not int:
        raise ValueError(f"{path} has no chain_id; give the record that deploy_market.sh wrote")
    for key in ("provider_market", "market_channel", "software_blocklist"):
        if record.get(f"{key}_confirmed") is not True or not re.fullmatch(r"0x[0-9a-fA-F]{40}", str(record.get(key))):
            raise ValueError(f"the record has no confirmed {key}; check the deployment before you use its record")
    values = {"TIMP_CHAIN_ID": str(record["chain_id"]), "TIMP_CONTRACT_ADDRESS": record["market_channel"]}
    for name, value in values.items():
        if env.get(name) and env[name].lower() != value.lower():
            raise ValueError(f"{name} is {env[name]}, but the record has {value}; unset it or give another record")
        # The same address in other letter case is another compose file, so keep the operator's spelling.
        values[name] = env.get(name) or value
    return values, {"market": record["provider_market"], "blocklist": record["software_blocklist"]}


def _prices(compose: str) -> str | None:
    """The four prices of a compose file for people: it holds micro-USDC per million tokens."""
    rates = re.search(r'^\s*TIMP_RATES: "(\d+),(\d+),(\d+),(\d+)"', compose, re.MULTILINE)
    if rates is None:
        return None
    parts = []
    for name, micro in zip(("input", "cached input", "output", "reasoning"), rates.groups()):
        whole, fraction = divmod(int(micro), 1_000_000)
        parts.append(f"{name} {whole}.{f'{fraction:06d}'.rstrip('0').ljust(2, '0')} USDC")
    return "Prices per million tokens: " + ", ".join(parts)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("template", help="compose template")
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--market", action="store_true", help="write the app-compose of an open-market provider")
    kind.add_argument("--market-policy", action="store_true", help="write the matching buyer policy")
    parser.add_argument("--deployment", metavar="FILE", help="record of deploy_market.sh")
    parser.add_argument("--hosted", metavar="FILE", help="with --market-policy: attestation of a machine on Phala Cloud")
    args = parser.parse_args(argv)
    if args.hosted and not args.market_policy:
        parser.error("--hosted needs --market-policy")
    if args.deployment and not (args.market or args.market_policy):
        parser.error("--deployment needs --market or --market-policy")
    try:
        text = Path(args.template).read_text(encoding="utf-8")
        env: Mapping[str, str] = os.environ
        fields: dict[str, str] = {}
        if args.deployment:
            values, fields = read_deployment(args.deployment, env)
            env = {**env, **values}
        if args.market_policy:
            policy = market_policy(text, env, args.hosted)
            if policy["chain_id"] == 8453 and not args.deployment:
                raise ValueError("a policy for Base mainnet needs --deployment with the record of the market")
            sys.stdout.write(json.dumps({**policy, **fields}, indent=2))
        elif args.market:
            document = market_app_compose(text, env)
            if not env.get("TIMP_RATES"):  # A typing error in the env file also ends here.
                raise ValueError("TIMP_RATES is not set; write your four prices without spaces, as in 300000,60000,1200000,1200000")
            sys.stdout.write(json.dumps(document, indent=2))
            if prices := _prices(document["docker_compose_file"]):
                print(prices, file=sys.stderr)
        else:
            sys.stdout.write(render(text, env))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: {exc}") from None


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
    main()
