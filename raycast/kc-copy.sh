#!/bin/bash

# Required parameters:
# @raycast.schemaVersion 1
# @raycast.title Secret: Copy Value (Concealed)
# @raycast.mode compact

# Optional parameters:
# @raycast.packageName Keychain Secrets
# @raycast.argument1 { "type": "text", "placeholder": "Variable name (e.g. OPENAI_API_KEY)" }

# Documentation:
# @raycast.description Copy secret to clipboard using NSPasteboard ConcealedType (ignored by Raycast Clipboard History, auto-clears in 45s).
# @raycast.author Fulv1

set -euo pipefail
"$HOME/.local/bin/kc" copy "$1"
