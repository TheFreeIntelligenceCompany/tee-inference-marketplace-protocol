"""In-chat `/timp` slash command for Hermes Agent.

Exposes all wallet and verification commands directly inside Hermes chat/TUI without
requiring an LLM turn:
  /timp setup | status | fund | qr | proof | verify [url] | reclaim | withdraw <0xDest> [--confirm]
"""

from __future__ import annotations

import json

try:
    from . import runtime as _rt
except ImportError:
    import runtime as _rt  # type: ignore[no-redef]

USAGE = (
    "Usage: /timp setup | status | fund | qr | proof | verify [url] | "
    "reclaim | withdraw <0xDestination> [--confirm]"
)


def _cmd_setup(*, auto_install: bool = True) -> str:
    lines: list[str] = ["TIMP Wallet Setup (Base)", "========================"]
    verifier_line: str
    if auto_install:
        try:
            bin_path = _rt.ensure_verifier_installed()
            verifier_line = f"installed ({bin_path})"
        except Exception as exc:
            verifier_line = f"not installed ({exc})"
    else:
        found = _rt.find_timp_binary()
        verifier_line = f"installed ({found})" if found else "not installed (run `/timp setup`)"

    try:
        key_path, address, created = _rt.load_or_create_wallet()
    except Exception as exc:
        lines.append(f"Verifier:     {verifier_line}")
        lines.append(f"Error:        could not initialize wallet ({exc})")
        return "\n".join(lines)

    label = "Created key:" if created else "Wallet key: "
    lines.append(f"{label}  {key_path}")
    lines.append(f"Address:      {address}")
    lines.append(f"Verifier:     {verifier_line}")
    qr = _rt.render_qr_ascii(f"ethereum:{address}@{_rt.DEFAULT_CHAIN_ID}")
    if qr:
        lines.append("")
        lines.append("Scan to fund on Base (USDC + ETH):")
        lines.append(qr)
    try:
        bal = _rt.fetch_balances(address)
        lines.append(
            f"Balances:     {_rt.format_units(bal.eth_wei, 18, 6)} ETH  |  "
            f"{_rt.format_units(bal.usdc_micro, 6, 6)} USDC"
        )
    except Exception as exc:
        lines.append(f"Balances:     unavailable ({exc})")
    lines.append(
        "Suggested:    $1-$5 USDC + ~$0.05 Base ETH for gas "
        "(1,000+ short prompts per dollar; reclaimable via `/timp withdraw`)."
    )
    lines.append(f"USDC token:   {_rt.DEFAULT_USDC_ADDRESS}")
    lines.append(f"Next:         select provider `timp` (model `{_rt.DEFAULT_MODEL}`) or ask Hermes to use TIMP.")
    return "\n".join(lines)


def _cmd_status() -> str:
    timp_bin = _rt.find_timp_binary()
    nvat = _rt.find_nvattest(timp_bin)
    wallet_key = _rt.find_wallet_key_file()
    ep = _rt.get_proxy().current()
    lines = [
        f"TIMP Status ({_rt.DEFAULT_NETWORK_NAME})",
        "==================",
        f"Market:       {_rt.market_address()}",
        f"Contract:     {_rt.contract_address()}",
        f"RPC:          {_rt.redact_url(_rt.rpc_url())}",
        f"Verifier:     {'installed (' + str(timp_bin) + ')' if timp_bin else 'not installed (run `/timp setup`)'}",
        f"NVIDIA GPU:   {'nvattest ready' if nvat else 'nvattest missing (run `/timp setup`)'}",
    ]
    if wallet_key is not None:
        try:
            addr = _rt.derive_wallet_address(wallet_key)
            lines.append(f"Wallet key:   {wallet_key}")
            lines.append(f"Address:      {addr}")
            bal = _rt.fetch_balances(addr)
            lines.append(
                f"Balances:     {_rt.format_units(bal.eth_wei, 18, 6)} ETH  |  "
                f"{_rt.format_units(bal.usdc_micro, 6, 6)} USDC"
            )
        except Exception as exc:
            lines.append(f"Wallet:       error ({exc})")
    else:
        lines.append("Wallet:       not initialized (run `/timp setup`)")
    lines.append(f"Local proxy:  {'RUNNING (' + ep.base_url + ')' if ep else 'NOT RUNNING (starts lazily on first TIMP call)'}")
    return "\n".join(lines)


def _cmd_proof() -> str:
    try:
        proof = _rt.fetch_proof()
    except Exception as exc:
        return f"TIMP Proof: {exc}"
    return "TIMP Live Proof\n===============\n" + json.dumps(proof, indent=2)


def _cmd_verify(rest: str) -> str:
    try:
        res = _rt.verify_provider(rest.strip() or None)
    except Exception as exc:
        return f"TIMP Verify: {exc}"
    if res["ok"]:
        return f"TIMP Verify OK ({res['command']})\n{res['output']}"
    return f"TIMP Verify FAILED ({res['command']})\n{res['error'] or res['output']}"


def _cmd_reclaim() -> str:
    try:
        out = _rt.reclaim_channels()
        return f"TIMP Reclaim ({_rt.DEFAULT_NETWORK_NAME})\n  {out}"
    except Exception as exc:
        return f"TIMP Reclaim failed: {exc}"


def _cmd_withdraw(rest: str) -> str:
    tokens = rest.split()
    dest = ""
    confirm = False
    for tok in tokens:
        if tok == "--confirm":
            confirm = True
        elif tok == "--dry-run":
            confirm = False
        elif not tok.startswith("-") and not dest:
            dest = tok
        else:
            return f"Unexpected argument {tok!r}. Usage: /timp withdraw <0xDestination> [--confirm]"
    if not dest:
        return "Usage: /timp withdraw <0xDestination> [--confirm]"
    try:
        res = _rt.withdraw_usdc(dest, confirm=confirm)
    except Exception as exc:
        return f"TIMP Withdraw failed: {exc}"
    lines = [
        f"TIMP Withdraw ({res['network']})",
        f"  From:        {res['from']}",
        f"  Destination: {res['destination']}",
        f"  Balances:    {res['eth']} ETH  |  {res['usdc']} USDC",
    ]
    if res["mode"] == "preview":
        lines.append("  Mode:        preview (no transaction sent)")
        lines.append(f"  To execute:  {res['next_command']}")
    elif res.get("status") == "confirmed":
        lines.append(f"  Sent:        {res['usdc']} USDC -> {res['destination']} (block {res['block']})")
        lines.append(f"  BaseScan:    {res['explorer_url']}")
    elif res.get("status") == "no_free_usdc":
        lines.append("  Result:      no free USDC available to transfer.")
    return "\n".join(lines)


def timp_command(raw_args: str = "") -> str:
    """Handler for `/timp <subcommand> [args]` in Hermes CLI, TUI, and gateways."""
    text = (raw_args or "").strip()
    if not text:
        return _cmd_status()
    name, _, rest = text.partition(" ")
    sub = name.lower()
    if sub == "setup":
        return _cmd_setup(auto_install=True)
    if sub in ("fund", "qr"):
        return _cmd_setup(auto_install=False)
    if sub == "status":
        return _cmd_status()
    if sub == "proof":
        return _cmd_proof()
    if sub == "verify":
        return _cmd_verify(rest)
    if sub == "reclaim":
        return _cmd_reclaim()
    if sub == "withdraw":
        return _cmd_withdraw(rest)
    return f"Unknown /timp subcommand {name!r}.\n{USAGE}"
