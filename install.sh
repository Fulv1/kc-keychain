#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"

mkdir -p "${BIN_DIR}"
rm -f "${BIN_DIR}/kc"
# Copy (do NOT symlink) into ~/.local/bin: macOS TCC blocks GUI apps like Claude Desktop
# from opening symlink targets located inside ~/Documents, ~/Desktop, or ~/Downloads ([Errno 1] Operation not permitted).
install -m 0755 "${REPO_DIR}/bin/kc" "${BIN_DIR}/kc"
xattr -c "${BIN_DIR}/kc" 2>/dev/null || true
echo "Installed binary copy: ${BIN_DIR}/kc"

echo ""
echo "Optional shell auto-loading (loads 'shell+gui' secrets in RAM at terminal startup):"
echo "  zsh  (~/.zshrc):                         [ -x \"\$HOME/.local/bin/kc\" ] && eval \"\$(\"\$HOME/.local/bin/kc\" env sh)\""
echo "  bash (~/.bashrc):                        [ -x \"\$HOME/.local/bin/kc\" ] && eval \"\$(\"\$HOME/.local/bin/kc\" env sh)\""
echo "  fish (~/.config/fish/conf.d/kc.fish):    test -x \$HOME/.local/bin/kc; and \$HOME/.local/bin/kc env fish | source"
