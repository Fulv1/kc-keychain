# Keychain Secrets (kc)

Store, rotate, and inject macOS Keychain secrets into shells (`zsh`, `bash`, `fish`), CLI tools, and Model Context Protocol (MCP) servers with zero plaintext on disk.

## Features

- **Manage Keychain Secrets**: Search secrets by name, filter by scope (`shell+gui` vs `mcp-only`), inspect character length and 8-char SHA-256 verification prefixes, and view decoded JWT expiration status without exposing secret values.
- **Concealed Clipboard Copy**: Press `Enter` to copy any secret using `{ concealed: true }` so Raycast Clipboard History and macOS clipboard managers skip recording it.
- **Modal Rotation & Creation Forms**: Add or rotate secrets inside a persistent Raycast `<Form>` via stdin hex writes (`security -i`) so secrets never appear in `ps aux` arguments.
- **One-Keystroke MCP Snippets**: Copy ready-to-paste `kc exec` wrappers for Raycast AI MCP, Claude Desktop, Cursor, or Devin.

## Companion CLI (`kc`)

Install the companion `kc` CLI from [Fulv1/kc-keychain](https://github.com/Fulv1/kc-keychain) (`./install.sh`) to inject secrets in RAM across terminals and MCP servers.
