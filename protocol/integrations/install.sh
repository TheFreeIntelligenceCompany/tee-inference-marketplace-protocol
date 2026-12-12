#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 1. Install portable Agent Skill (~/.agents/skills/timp/SKILL.md)
mkdir -p "$HOME/.agents/skills/timp"
cp "$SCRIPT_DIR/timp-skill/SKILL.md" "$HOME/.agents/skills/timp/SKILL.md"

# 2. Install Claude Code slash commands (~/.claude/commands/{timp,proof,keeper}.md)
mkdir -p "$HOME/.claude/commands"
cp "$SCRIPT_DIR/claude-commands/timp.md" "$HOME/.claude/commands/timp.md"
cp "$SCRIPT_DIR/claude-commands/proof.md" "$HOME/.claude/commands/proof.md"
cp "$SCRIPT_DIR/claude-commands/keeper.md" "$HOME/.claude/commands/keeper.md"

echo "Installed TIMP Agent Skill -> $HOME/.agents/skills/timp/SKILL.md"
echo "Installed Claude Code commands -> $HOME/.claude/commands/{timp,proof,keeper}.md"
