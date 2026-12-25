#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Copies $1 to $2. A different file that is already there is kept as a backup.
install_file() {
  if [[ -f "$2" ]] && ! cmp -s "$1" "$2"; then
    local backup
    backup="$(mktemp "$2.bak.XXXXXX")"
    cp "$2" "$backup"
    echo "Your earlier $2 is kept as $backup"
  fi
  mkdir -p "$(dirname "$2")"
  cp "$1" "$2"
}

# 1. Install safe read-only helper (~/.local/bin/timp-helper)
install_file "$SCRIPT_DIR/timp-helper.sh" "$HOME/.local/bin/timp-helper"
chmod +x "$HOME/.local/bin/timp-helper"

# 2. Install portable Agent Skill (~/.agents/skills/timp/SKILL.md)
install_file "$SCRIPT_DIR/timp-skill/SKILL.md" "$HOME/.agents/skills/timp/SKILL.md"

# 3. Install Claude Code slash commands (~/.claude/commands/{timp,proof,keeper}.md)
for name in timp proof keeper; do
  install_file "$SCRIPT_DIR/claude-commands/$name.md" "$HOME/.claude/commands/$name.md"
done

echo "Installed TIMP helper        -> $HOME/.local/bin/timp-helper"
echo "Installed TIMP Agent Skill   -> $HOME/.agents/skills/timp/SKILL.md"
echo "Installed Claude Code cmds   -> $HOME/.claude/commands/{timp,proof,keeper}.md"
