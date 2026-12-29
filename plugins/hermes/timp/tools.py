"""Tool handlers for the TIMP Hermes Agent standalone plugin."""

from __future__ import annotations

import json
from typing import Any

try:
    from . import runtime as _rt
except ImportError:
    import runtime as _rt  # type: ignore[no-redef]


def check_timp_available() -> bool:
    """Read-only status/verify tools stay available even before setup so the agent can guide users."""
    return True


def check_timp_ready() -> bool:
    """Paid inference requires both the local verifier and a wallet key."""
    return _rt.find_timp_binary() is not None and _rt.find_wallet_key_file() is not None


def _json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=False)


def handle_timp_status(_args: dict[str, Any] | None = None, **_kwargs: Any) -> str:
    timp_bin = _rt.find_timp_binary()
    nvat = _rt.find_nvattest(timp_bin)
    wallet_key = _rt.find_wallet_key_file()
    ep = _rt.get_proxy().current()
    result: dict[str, Any] = {
        "network": f"{_rt.DEFAULT_NETWORK_NAME} ({_rt.DEFAULT_CHAIN_ID})",
        "rpc": _rt.redact_url(_rt.rpc_url()),
        "market_contract": _rt.market_address(),
        "payment_contract": _rt.contract_address(),
        "verifier_installed": timp_bin is not None,
        "timp_binary": str(timp_bin) if timp_bin else None,
        "nvattest_installed": nvat is not None,
        "wallet_initialized": wallet_key is not None,
        "wallet_path": str(wallet_key) if wallet_key else None,
        "proxy_running": ep is not None,
        "proxy_url": ep.base_url if ep else None,
    }
    if wallet_key is not None:
        try:
            addr = _rt.derive_wallet_address(wallet_key)
            result["address"] = addr
            bal = _rt.fetch_balances(addr)
            result["eth_balance"] = _rt.format_units(bal.eth_wei, 18, 6)
            result["usdc_balance"] = _rt.format_units(bal.usdc_micro, 6, 6)
        except Exception as exc:
            result["balance_error"] = str(exc)
    else:
        result["next_step"] = "Run `/timp setup` in Hermes to install the verifier and create a Base wallet."
    return _json(result)


def handle_timp_proof(_args: dict[str, Any] | None = None, **_kwargs: Any) -> str:
    try:
        proof = _rt.fetch_proof()
        return _json({"ok": True, "proof": proof})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


def handle_timp_verify_provider(args: dict[str, Any] | None = None, **_kwargs: Any) -> str:
    args = args or {}
    provider_url = args.get("provider_url")
    try:
        res = _rt.verify_provider(str(provider_url) if provider_url else None)
        return _json(res)
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


def handle_timp_private_inference(args: dict[str, Any] | None = None, **_kwargs: Any) -> str:
    args = args or {}
    prompt = str(args.get("prompt") or "").strip()
    if not prompt:
        return _json({"error": "prompt is required"})
    system = args.get("system")
    model = args.get("model")
    max_tokens = args.get("max_tokens", 1024)
    try:
        res = _rt.run_private_inference(
            prompt=prompt,
            model=str(model) if model else None,
            max_tokens=int(max_tokens) if max_tokens is not None else 1024,
            system=str(system) if system else None,
        )
        return _json(res)
    except Exception as exc:
        return _json({"error": str(exc)})
