# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- Homebrew tap formula (`brew install Fulv1/tap/kc-keychain`).
- Raycast Store submission (`raycast/extensions`).

## [2.1.0] - 2026-12-18

### Added
- **Windows 11 & Raycast for Windows Support**: enabled `["macOS", "Windows"]` in the Raycast extension manifest, single-call zero-decryption `CredEnumerateW` batch metadata in Windows Credential Manager, Windows 11 Clipboard History & Cloud-Sync exclusion flags (`CanIncludeInClipboardHistory = 0`) with 45s auto-wipe in `kc copy`, and `CONIN$`/`CONOUT$` interactive console gating in `kc reveal`.

## [2.0.0] - 2026-12-17

### Changed
- **Unified TypeScript Core (`Node.js >= 22`, zero runtime npm dependencies)**: consolidated the CLI and the Raycast extension onto a single strict TypeScript engine (`src/core/{jwt,keystore,vault}.ts`), eliminating dual-language drift between Python and TypeScript.
- **~25ms Zero-Decryption Listing**: `kc status` and the Raycast list view now query item existence and `cdat`/`mdat` timestamps in a single batched `security -i` pass without `-w` and serve cached `length` / `sha256[:8]` / JWT expiry metadata invalidated automatically on `mdat` changes (~60x faster, zero secrets decrypted during list browsing).
- **Non-Blocking Raycast Extension**: replaced all synchronous `spawnSync` calls with async IPC and `LocalStorage` warm caching (`0ms` initial paint), added declarative extension preferences, and added the `Sync Linked Keychain Targets` command.
- **Cross-Platform Keystore Adapter & Hardening**: added strict `^[A-Za-z0-9_.:@-]{1,128}$` identifier validation before every keystore call, atomic `0600` `tmp`+`fsync`+`rename` writes, PowerShell (`kc env pwsh`) support, and Windows Credential Manager / Linux `secret-tool` adapters.
- **Visual Identity & Architecture Docs**: refreshed brand assets (`docs/assets/logo.svg`, `banner.svg`, Raycast icon) and added [ARCHITECTURE.md](ARCHITECTURE.md).

## [1.3.0] - 2026-12-17

### Added
- `kc sync [NAME...]`: re-copy secrets to linked Keychain items declared in `sync_on_set` (`local-integrations.json`), creating missing targets.
- `sync_on_set` targets accept `"create": true` so `kc set` creates missing target items automatically.
- `kc status` reports pending sync targets and stale `extra_keychain_views` entries.

## [1.2.0] - 2026-12-16

### Added
- Audit metadata tracking (`updated_at`, `updated_by`, and `action`) in both the CLI and Raycast extension, falling back to native Keychain `mdat`/`cdat` timestamps.

## [1.1.0] - 2026-12-15

### Added
- Native TypeScript/React Raycast extension (`raycast-extension/`) and `kc sync-raycast` subcommand.

## [1.0.0] - 2026-12-15

### Added
- Initial macOS Keychain CLI (`set`, `status`, `exec`, `copy`, `reveal`, `rename`, `delete`) with `NSPasteboard` concealed clipboard wipe and `shell+gui` vs `mcp-only` scopes.

[Unreleased]: ../../compare/v2.0.0...HEAD
[2.0.0]: ../../releases/tag/v2.0.0
[1.3.0]: ../../releases/tag/v1.3.0
[1.2.0]: ../../releases/tag/v1.2.0
[1.1.0]: ../../releases/tag/v1.1.0
[1.0.0]: ../../releases/tag/v1.0.0
