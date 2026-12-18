#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARE_DIR="${HOME}/.local/share/kc-keychain"
BIN_DIR="${HOME}/.local/bin"

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"
NODE_BIN="$(command -v node || true)"
if [ -z "${NODE_BIN}" ]; then
  echo "Error: Node.js (>= 22) is required to run kc." >&2
  exit 1
fi

if [ ! -f "${REPO_DIR}/dist/cli.js" ]; then
  echo "Building TypeScript sources..."
  (cd "${REPO_DIR}" && ([ -d node_modules ] || npm install --no-audit --no-fund) && npm run build)
fi

mkdir -p "${SHARE_DIR}/dist" "${BIN_DIR}"
rsync -a --delete "${REPO_DIR}/dist/" "${SHARE_DIR}/dist/"
cp "${REPO_DIR}/package.json" "${SHARE_DIR}/package.json"

# Install a real wrapper file (never a symlink into ~/Documents, which macOS TCC blocks for GUI MCP hosts)
cat > "${BIN_DIR}/kc" <<EOF
#!/bin/sh
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:\${PATH:-}"
exec "${NODE_BIN}" "\${HOME}/.local/share/kc-keychain/dist/cli.js" "\$@"
EOF
chmod 0755 "${BIN_DIR}/kc"
xattr -cr "${SHARE_DIR}" "${BIN_DIR}/kc" 2>/dev/null || true

echo "Installed TCC-safe runtime to ${SHARE_DIR} and launcher ${BIN_DIR}/kc"

RAY_EXT_OUT="${HOME}/.config/raycast/extensions/kc-keychain"
RAY_CLI="${REPO_DIR}/raycast-extension/node_modules/.bin/ray"
if [ -d "${RAY_EXT_OUT}" ] && [ -x "${RAY_CLI}" ]; then
  (cd "${REPO_DIR}/raycast-extension" && "${RAY_CLI}" build -o "${RAY_EXT_OUT}")
  echo "Updated live Raycast extension at ${RAY_EXT_OUT}"
fi
