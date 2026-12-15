#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Set / Rotate in Keychain
# @raycast.mode fullOutput

# Optional parameters:
# @raycast.packageName Keychain Secrets
# @raycast.argument1 { "type": "text", "placeholder": "Variable name (e.g. OPENAI_API_KEY)" }
# @raycast.argument2 { "type": "text", "placeholder": "New secret value", "secure": true }
# @raycast.argument3 { "type": "dropdown", "placeholder": "Scope (default: auto/shell+gui)", "optional": true, "data": [{"title": "Auto (keep existing scope, or shell+gui)", "value": "auto"}, {"title": "MCP / kc exec only (not in interactive shell)", "value": "mcp"}] }

# Documentation:
# @raycast.description Store or rotate a secret in macOS Keychain (zero plaintext on disk).
# @raycast.author Fulv1

set -euo pipefail

KEY="$1"
VALUE="$2"
SCOPE="${3:-auto}"

if [ -z "$KEY" ] || [ -z "$VALUE" ]; then
  echo "Error: both a variable name and a secret value are required."
  exit 1
fi

EXTRA_FLAG=""
if [ "$SCOPE" = "mcp" ]; then
  EXTRA_FLAG="--mcp-only"
fi

printf '%s' "$VALUE" | "$HOME/.local/bin/kc" set-stdin "$KEY" $EXTRA_FLAG
unset VALUE

echo ""
echo "Zero plaintext written to disk (.zshrc / .bashrc / config.fish / MCP JSON untouched)."
echo "- New terminals (zsh, bash, fish) load shell+gui secrets automatically from Keychain."
echo "- GUI apps receive shell+gui secrets immediately via launchctl."
echo "- MCP servers wrapped with 'kc exec' pick it up on next reload."
