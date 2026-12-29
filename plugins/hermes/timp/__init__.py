"""TIMP standalone plugin for Hermes Agent.

Registers:
  - 4 tools (`timp_status`, `timp_proof`, `timp_verify_provider`, `timp_private_inference`)
  - `/timp` in-chat slash command (`setup|status|fund|qr|proof|verify|reclaim|withdraw`)
  - `hermes timp` CLI subcommand
  - Bundled `timp` skill
"""

from __future__ import annotations

from pathlib import Path

try:
    from . import cli as _cli
    from . import commands as _commands
    from . import schemas as _schemas
    from . import tools as _tools
except ImportError:
    import cli as _cli  # type: ignore[no-redef]
    import commands as _commands  # type: ignore[no-redef]
    import schemas as _schemas  # type: ignore[no-redef]
    import tools as _tools  # type: ignore[no-redef]

TOOLSET = "timp"

_TOOLS = (
    ("timp_status", _schemas.TIMP_STATUS_SCHEMA, _tools.handle_timp_status, _tools.check_timp_available, "🔐"),
    ("timp_proof", _schemas.TIMP_PROOF_SCHEMA, _tools.handle_timp_proof, _tools.check_timp_available, "🧾"),
    ("timp_verify_provider", _schemas.TIMP_VERIFY_PROVIDER_SCHEMA, _tools.handle_timp_verify_provider, _tools.check_timp_available, "🛡️"),
    ("timp_private_inference", _schemas.TIMP_PRIVATE_INFERENCE_SCHEMA, _tools.handle_timp_private_inference, _tools.check_timp_ready, "🧠"),
)


def register(ctx) -> None:
    """Hermes Agent plugin entry point."""
    for name, schema, handler, check_fn, emoji in _TOOLS:
        ctx.register_tool(
            name=name,
            toolset=TOOLSET,
            schema=schema,
            handler=handler,
            check_fn=check_fn,
            emoji=emoji,
        )
    ctx.register_command(
        "timp",
        handler=_commands.timp_command,
        description="Manage TIMP Base wallet, verify hardware attestation, and inspect live proofs",
        args_hint="setup | status | fund | qr | proof | verify [url] | reclaim | withdraw <0xDest> [--confirm]",
    )
    ctx.register_cli_command(
        name="timp",
        help="Set up and manage your TIMP Base mainnet wallet and verifier",
        description="TIMP (TEE Inference Marketplace Protocol) wallet, attestation, and withdrawal commands.",
        setup_fn=_cli.setup_cli,
        handler_fn=_cli.handle_cli,
    )
    skill_dir = Path(__file__).resolve().parent / "skills" / "timp"
    if skill_dir.is_dir() and hasattr(ctx, "register_skill"):
        ctx.register_skill("timp", str(skill_dir))


__all__ = ["register", "TOOLSET"]
