#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Copy Value (Concealed)
# @raycast.mode compact

# Optional parameters:
# @raycast.packageName Keychain Secrets
# kc-managed-dropdown
# @raycast.argument1 {"type": "dropdown", "placeholder": "Select secret in Keychain", "data": [{"title": "Run kc sync-raycast to populate", "value": ""}]}

# Documentation:
# @raycast.description Pick a secret from a dropdown and copy its live Keychain value (ConcealedType: hidden from Raycast Clipboard History, auto-clears in 45s).
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" copy "$1"
