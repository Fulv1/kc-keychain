#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"

mkdir -p "${BIN_DIR}"
ln -sf "${REPO_DIR}/bin/kc" "${BIN_DIR}/kc"
echo "Installed symlink: ${BIN_DIR}/kc -> ${REPO_DIR}/bin/kc"

echo ""
echo "Optional shell auto-loading (loads 'shell+gui' secrets in RAM at terminal startup):"
echo "  zsh  (~/.zshrc):                         [ -x \"\$HOME/.local/bin/kc\" ] && eval \"\$(\"\$HOME/.local/bin/kc\" env sh)\""
echo "  bash (~/.bashrc):                        [ -x \"\$HOME/.local/bin/kc\" ] && eval \"\$(\"\$HOME/.local/bin/kc\" env sh)\""
echo "  fish (~/.config/fish/conf.d/kc.fish):    test -x \$HOME/.local/bin/kc; and \$HOME/.local/bin/kc env fish | source"
echo ""
echo "Optional Raycast Script Commands (with auto-synced variable dropdowns):"
echo "  mkdir -p ~/.Raycast/Scripts-Dir && cp \"${REPO_DIR}\"/raycast/*.sh ~/.Raycast/Scripts-Dir/"
echo "  kc sync-raycast ~/.Raycast/Scripts-Dir"
