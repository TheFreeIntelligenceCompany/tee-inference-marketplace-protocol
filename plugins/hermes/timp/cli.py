"""`hermes timp` CLI subcommand wiring."""

from __future__ import annotations

try:
    from . import commands as _commands
except ImportError:
    import commands as _commands  # type: ignore[no-redef]


def setup_cli(parser) -> None:
    parser.add_argument(
        "action",
        nargs="?",
        choices=["setup", "status", "fund", "qr", "proof", "verify", "reclaim", "withdraw"],
        default="status",
        help="TIMP wallet or verification action (default: status)",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="",
        help="Optional provider URL (for `verify`) or 0x destination address (for `withdraw`)",
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Confirm and broadcast on-chain USDC transfer (required for `withdraw`)",
    )


def handle_cli(args) -> None:
    action = getattr(args, "action", "status") or "status"
    target = (getattr(args, "target", "") or "").strip()
    confirm = bool(getattr(args, "confirm", False))
    parts = [action]
    if target:
        parts.append(target)
    if confirm and action == "withdraw":
        parts.append("--confirm")
    print(_commands.timp_command(" ".join(parts)))
