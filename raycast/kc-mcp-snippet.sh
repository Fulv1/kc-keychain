#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Copy MCP / CLI Wrapper
# @raycast.mode fullOutput

# Optional parameters:
# @raycast.packageName Keychain Secrets
# @raycast.argument1 { "type": "text", "placeholder": "Variable name (e.g. OPENAI_API_KEY)" }

# Documentation:
# @raycast.description Copy zero-plaintext MCP JSON block to clipboard and show CLI / Raycast usage.
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" snippet "$1" --copy
