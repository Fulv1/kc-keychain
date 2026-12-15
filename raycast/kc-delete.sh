#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Delete from Keychain
# @raycast.mode compact

# Optional parameters:
# @raycast.packageName Keychain Secrets
# @raycast.argument1 { "type": "text", "placeholder": "Variable name" }

# Documentation:
# @raycast.description Delete a secret from macOS Keychain, launchctl, and shell/MCP registries.
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" delete "$1"
