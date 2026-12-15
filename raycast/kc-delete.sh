#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Delete from Keychain
# @raycast.mode compact

# Optional parameters:
# @raycast.packageName Keychain Secrets
# kc-managed-dropdown
# @raycast.argument1 {"type": "dropdown", "placeholder": "Select secret in Keychain", "data": [{"title": "Run kc sync-raycast to populate", "value": ""}]}

# Documentation:
# @raycast.description Pick a secret from a dropdown and delete it from macOS Keychain, launchctl, and registries.
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" delete "$1"
