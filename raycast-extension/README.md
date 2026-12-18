# Keychain Secrets (kc)

Manage macOS Keychain secrets and generate zero-plaintext `kc exec` snippets for shells, scripts, and Model Context Protocol (MCP) servers.

## Features

- **Zero-Decryption Fast List**: inspects item presence and timestamps in a single batched Keychain pass (~25 ms) without decrypting secret values while browsing.
- **Scoped Secrets**: separate `shell+gui` auto-exported variables from `mcp-only` secrets injected on demand via `kc exec`.
- **Concealed Clipboard**: copies secrets with `{ concealed: true }` so Raycast Clipboard History and password-aware clipboard managers ignore them.
- **JWT Expiry Inspection**: highlights expiring and expired JWT tokens directly in the list.
- **Linked Keychain Sync**: propagates shared secrets across linked profiles declared in `~/.config/mac-env/local-integrations.json`.
