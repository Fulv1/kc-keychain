#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Rotate Existing in Keychain
# @raycast.mode fullOutput

# Optional parameters:
# @raycast.packageName Keychain Secrets
# kc-managed-dropdown
# @raycast.argument1 {"type": "dropdown", "placeholder": "Select secret in Keychain", "data": [{"title": "Run kc sync-raycast to populate", "value": ""}]}
# @raycast.argument2 {"type": "text", "placeholder": "New secret value", "secure": true}

# Documentation:
# @raycast.description Pick an existing Keychain secret from a dropdown and update its value in place.
# @raycast.author Fulv1

set -euo pipefail

KEY="$1"
VALUE="$2"

if [ -z "$KEY" ] || [ -z "$VALUE" ]; then
  echo "Error: select a secret and paste the new value."
  exit 1
fi

printf '%s' "$VALUE" | "$HOME/.local/bin/kc" set-stdin "$KEY"
unset VALUE
