#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Cockpit & Audit (Keychain)
# @raycast.mode fullOutput

# Optional parameters:
# @raycast.packageName Keychain Secrets

# Documentation:
# @raycast.description List all secrets stored in macOS Keychain (lengths and SHA-256[:8] prefixes only, never values).
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" status
