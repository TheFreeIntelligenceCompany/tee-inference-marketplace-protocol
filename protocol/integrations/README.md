# TIMP Coding-Agent Harness Integrations

Drop **TIMP** (private, hardware-attested AI inference paid in USDC on Base) into **any** coding-agent harness — Claude Code, Cursor, Codex, OpenCode, or Typo — without modifying the harness itself.

## What's Included

| File | Installs To | Purpose |
| :--- | :--- | :--- |
| [`timp-helper.sh`](timp-helper.sh) | `~/.local/bin/timp-helper` | Safe, read-only CLI helper (`status`, `proof`, `keeper`) that passes bearer auth via `curl -K -` stdin (never exposing tokens in `ps` argv or touching `wallet.key`). |
| [`timp-skill/SKILL.md`](timp-skill/SKILL.md) | `~/.agents/skills/timp/SKILL.md` | Standard Agent Skill teaching any coding harness how to check balances, inspect `/timp/proof`, verify `/keeper`, and operate `timp up`. |
| [`claude-commands/timp.md`](claude-commands/timp.md) | `~/.claude/commands/timp.md` | **`/timp`** (and `/timp fund`) slash command inside Claude Code. |
| [`claude-commands/proof.md`](claude-commands/proof.md) | `~/.claude/commands/proof.md` | **`/proof`** slash command inside Claude Code — prints live `verified_dcap_v3` `MRTD`/`RTMR3`/SPKI, Base Sepolia channel balances, and latest EIP-712 receipt. |
| [`claude-commands/keeper.md`](claude-commands/keeper.md) | `~/.claude/commands/keeper.md` | **`/keeper`** slash command inside Claude Code — checks live Keeper `/api/status` or Base Sepolia `DeliveryChannel` liveness. |

## Install (1 Command)

```bash
./protocol/integrations/install.sh
```

## Usage With Any OpenAI-Compatible Harness

1. **Start the local TIMP proxy** (strict Intel PCS DCAP enabled automatically via the signed registry):
   ```bash
   ./protocol/scripts/timp-up-sepolia.sh
   ```
2. **Point your harness at the local proxy:**
   ```bash
   export OPENAI_BASE_URL=http://127.0.0.1:18799/v1
   export OPENAI_API_KEY="$(cat ~/.typo/timp/proxy.token)"   # or your own TIMP_PROXY_TOKEN
   ```
3. **Inspect proofs anytime:**
   - In **Claude Code:** run `/timp`, `/proof`, or `/keeper`.
   - In **any terminal or agent:** run `~/.local/bin/timp-helper status`, `~/.local/bin/timp-helper proof`, or `~/.local/bin/timp-helper keeper`.
