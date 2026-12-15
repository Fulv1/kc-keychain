#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Copy MCP / CLI Wrapper
# @raycast.mode fullOutput

# Optional parameters:
# @raycast.packageName Keychain Secrets
# kc-managed-dropdown
# @raycast.argument1 {"type": "dropdown", "placeholder": "Select secret in Keychain", "data": [{"title": "Run kc sync-raycast to populate", "value": ""}]}

# Documentation:
# @raycast.description Pick a secret from a dropdown, copy its zero-plaintext MCP JSON block, and display CLI / Raycast usage.
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" snippet "$1" --copy
