"""TIMP Model Provider plugin for Hermes Agent (`kind: model-provider`).

Registers `timp` (alias `tee`) as an OpenAI-compatible inference backend backed by a
lazily-started local verifying TIMP proxy on Base mainnet.
"""

from __future__ import annotations

import logging
from typing import Any

try:
    from . import proxy as _proxy
except ImportError:
    import proxy as _proxy  # type: ignore[no-redef]

logger = logging.getLogger(__name__)

# Support Hermes Agent >= 1.1 (`hermes_sdk.providers`), legacy `providers.base`, and standalone tests.
_ProviderProfileBase: Any = None
_register_provider: Any = None

try:
    from hermes_sdk.providers import ProviderProfile as _ProviderProfileBase  # type: ignore[import-not-found]
except ImportError:
    try:
        from providers.base import ProviderProfile as _ProviderProfileBase  # type: ignore[import-not-found]
    except ImportError:
        _ProviderProfileBase = None

try:
    from providers import register_provider as _register_provider  # type: ignore[import-not-found]
except ImportError:
    _register_provider = None


def classify_api_error(error: Any, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
    """Surface actionable, non-retryable guidance for TIMP billing/attestation errors."""
    text = str(error or "")
    lower = text.lower()
    if "wallet is empty" in lower or "insufficient" in lower or "no wallet" in lower:
        return {
            "retryable": False,
            "message": (
                "TIMP wallet needs funding on Base mainnet (USDC + ~$0.05 ETH for gas). "
                "Run `/timp setup` or `hermes timp status`."
            ),
        }
    if "attestation" in lower or "nvattest" in lower or "spki" in lower or "quote" in lower:
        return {
            "retryable": False,
            "message": f"TIMP hardware attestation check refused the provider (no funds spent): {text}",
        }
    if "not installed" in lower:
        return {
            "retryable": False,
            "message": "TIMP verifier is not installed. Run `/timp setup` in Hermes.",
        }
    return None


def account_status() -> dict[str, Any]:
    """Lightweight status for Hermes model picker / `hermes doctor` (never starts proxy)."""
    timp_bin = _proxy.find_timp_binary()
    wallet_key = _proxy.find_wallet_key_file()
    ep = _proxy.get_proxy().current()
    ready = timp_bin is not None and wallet_key is not None
    return {
        "authenticated": ready,
        "provider": "timp",
        "network": "Base (8453)",
        "market_contract": _proxy.DEFAULT_MARKET_ADDRESS,
        "payment_contract": _proxy.DEFAULT_CONTRACT_ADDRESS,
        "verifier_installed": timp_bin is not None,
        "wallet_initialized": wallet_key is not None,
        "proxy_running": ep is not None,
        "proxy_url": ep.base_url if ep else _proxy.DEFAULT_PROXY_URL,
        "hint": None if ready else "Run `/timp setup` in Hermes to install the verifier and create a Base wallet.",
    }


def resolve_credentials(*_args: Any, **_kwargs: Any) -> dict[str, str]:
    """Lazily start the local verifying TIMP proxy and return its loopback URL + bearer token."""
    ep = _proxy.get_proxy().ensure_started()
    return {"base_url": ep.base_url, "api_key": ep.api_key}


def build_profile() -> Any:
    """Build the Hermes `ProviderProfile` for TIMP."""
    fields: dict[str, Any] = {
        "name": "timp",
        "aliases": ("tee",),
        "display_name": "TIMP (TEE Private Inference)",
        "description": (
            "Hardware-attested private AI inference (Intel TDX + NVIDIA H200) "
            "settled in USDC on Base mainnet via local verifying proxy."
        ),
        "signup_url": "https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol",
        "api_mode": "chat_completions",
        "auth_type": "api_key",
        "base_url": _proxy.DEFAULT_PROXY_URL,
        "env_vars": ("TIMP_API_KEY",),
        "base_url_env_var": "TIMP_PROXY_URL",
        "supports_health_check": True,
        "supports_model_listing": True,
        "supports_streaming": True,
        "ambient_credentials": True,
        "static_models": (_proxy.DEFAULT_MODEL,),
        "fallback_models": (_proxy.DEFAULT_MODEL,),
        "model_capabilities": {
            _proxy.DEFAULT_MODEL: {
                "context_window": 131_072,
                "max_output_tokens": 2_048,
                "reasoning": True,
                "tools": True,
                "vision": False,
            }
        },
        "classify_api_error": classify_api_error,
        "account_status": account_status,
        "auth_handler": resolve_credentials,
    }
    if _ProviderProfileBase is None:
        return fields
    # Pass only fields accepted by the host Hermes version's ProviderProfile dataclass.
    known = getattr(_ProviderProfileBase, "__dataclass_fields__", None)
    if known:
        filtered = {k: v for k, v in fields.items() if k in known}
    else:
        filtered = fields
    return _ProviderProfileBase(**filtered)


profile = build_profile()


def register() -> Any:
    """Entry point for both directory-plugin import and pip `hermes_agent.plugins` discovery."""
    if _register_provider is not None and _ProviderProfileBase is not None:
        _register_provider(profile)
    return profile


if _register_provider is not None and _ProviderProfileBase is not None:
    register()


__all__ = [
    "profile",
    "build_profile",
    "register",
    "resolve_credentials",
    "account_status",
    "classify_api_error",
]
