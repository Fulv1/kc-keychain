<div align="center">

<img src="docs/assets/banner.svg" alt="kc-keychain: Zero-plaintext OS Keystore secret manager and process injector" width="100%">

<br>

<a href="CHANGELOG.md"><img src="docs/assets/badges/version.svg" alt="version 2.0.0"></a>
<a href="#quick-start"><img src="docs/assets/badges/status.svg" alt="status: stable"></a>
<a href="#tests"><img src="docs/assets/badges/tests.svg" alt="tests: 14/14 passing"></a>
<a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="license: MIT"></a>

### Keep API keys out of `.zshrc`, `.env`, MCP config files, and clipboard history.

[Why I built this](#why-i-built-this) · [What you get](#what-you-get) · [How it works](#how-it-works) · [Quick start](#quick-start) · [MCP & Raycast](#mcp--raycast) · [Roadmap](#roadmap) · [Architecture & Security](ARCHITECTURE.md) · [Tests](#tests)

</div>

---

## Why I built this

Working in cybersecurity, I am obsessed with security hygiene and firmly believe you have to apply the same rigor to yourself first. At the same time, I am always looking to simplify my daily habits and remove friction from my workflows. When I inspected my own laptop after wiring a dozen local CLI tools and Model Context Protocol (MCP) servers, the reality was humbling: long-lived API keys had quietly crept into shell startup files, multiple JSON/TOML client configs, and my clipboard manager's local SQLite history.

I wanted to turn that good security practice into an effortless daily habit and package it so anyone could adopt it in minutes, without needing a cloud vault, a background daemon holding a master key in memory, or a heavy npm dependency tree in the shell startup path. Every modern OS already ships with a built-in encrypted credential store (macOS Keychain, Windows Credential Manager, Linux `libsecret`), yet most of us bypass it because the raw OS commands are clunky, slow to script, and easy to leak in `ps aux`.

**`kc-keychain` turns the native OS keystore into a fast, zero-dependency CLI (`kc`) and a native Raycast cockpit, keeping zero plaintext secrets on disk and injecting credentials into child processes in RAM only.**

## What you get

<table>
<tr>
<td width="33%" valign="top">

### Scoped RAM Injection
Separate `shell+gui` variables (auto-loaded in `zsh`, `bash`, `fish`, PowerShell, and `launchctl`) from `mcp-only` secrets that stay isolated from interactive shells and enter RAM only via `kc exec`.

</td>
<td width="33%" valign="top">

### ~25 ms Zero-Decrypt Index
`kc status` and the Raycast list verify all items in a single batched `security -i` pass (`~25 ms` for 30 keys) using cached `sha256[:8]` and JWT expiry metadata, without decrypting a single secret on list.

</td>
<td width="33%" valign="top">

### Supply-Chain & Leak Guards
Written in strict TypeScript on Node.js 22+ with **zero runtime npm dependencies**. `kc copy` sets `NSPasteboard` `ConcealedType` and wipes the clipboard after 45s; `kc reveal` enforces a real `/dev/tty`.

</td>
</tr>
</table>

## How it works

```mermaid
%%{init: {'theme':'base', 'themeVariables': {'fontFamily':'IBM Plex Sans, Segoe UI, Helvetica, sans-serif', 'fontSize':'14px', 'lineColor':'#64748B', 'edgeLabelBackground':'#F1F5F9'}}}%%
flowchart LR
    S1["1 · kc set / Raycast"] -- "stdin hex (-i)" --> KC["OS Keystore (mac-env)"]
    KC -- "shell+gui" --> SH["2 · zsh / bash / fish / pwsh"]
    KC -- "mcp-only" --> EX["3 · kc exec -- mcp-server"]
    KC -- "ConcealedType" --> CB["4 · Clipboard (45s wipe)"]
    classDef step fill:#0055FF,stroke:#00E1FF,color:#ffffff
    classDef gate fill:#071526,stroke:#00F5A0,stroke-width:2px,color:#ffffff
    class SH,EX,CB step
    class S1,KC gate
```

| # | Command | What happens |
|---|---|---|
| 1 | `kc set OPENAI_API_KEY` | Prompts with terminal echo off and writes to the OS keystore over `stdin` (never visible in `ps aux`). |
| 2 | `kc set DB_PASS --mcp-only` | Stores the secret without exporting it to interactive shells or `launchctl`. |
| 3 | `kc` *(or `kc status [--json]`)* | Lists stored names, scope, length, `sha256[:8]` prefix, JWT expiry, and last-modified actor in ~25 ms without decrypting secrets. |
| 4 | `kc exec DB_PASS -- psql` | Injects `DB_PASS` into the child process environment in RAM and spawns `psql` directly. |
| 5 | `kc copy OPENAI_API_KEY` | Copies with `org.nspasteboard.ConcealedType` (skipped by Raycast / Maccy / Paste) and clears in 45s. |
| 6 | `kc reveal OPENAI_API_KEY` | Confirms on `/dev/tty` in a real human terminal; refuses pipes, `TERM=dumb`, and CI/headless runners. |
| 7 | `kc sync [NAME...]` | Propagates secrets to linked keystore items declared in `sync_on_set` (`local-integrations.json`), creating missing targets. |

> [!TIP]
> When two tools expect different environment variable names for the same credential, store it once and alias on the fly: `kc exec VT_APIKEY=VIRUSTOTAL_API_KEY -- my-tool`.

## Quick start

### Requirements
- **Node.js 22+** (zero runtime npm packages; built-in `node:*` modules only)
- **macOS** (`/usr/bin/security` + `/usr/bin/osascript`), **Windows** (Credential Manager), or **Linux** (`secret-tool` / `xclip`)

```bash
git clone https://github.com/Fulv1/kc-keychain.git
cd kc-keychain
npm install && npm run build
./install.sh
```

*(On Windows PowerShell: `.\install.ps1`)*

Ensure `~/.local/bin` is on your `PATH`, then optionally load `shell+gui` variables at shell startup:

```bash
# zsh (~/.zshrc) or bash (~/.bashrc)
[ -x "$HOME/.local/bin/kc" ] && eval "$("$HOME/.local/bin/kc" env sh)"
```

```fish
# fish (~/.config/fish/conf.d/kc.fish)
test -x $HOME/.local/bin/kc; and $HOME/.local/bin/kc env fish | source
```

```powershell
# PowerShell ($PROFILE)
kc env pwsh | Invoke-Expression
```

## MCP & Raycast

### Zero-Plaintext MCP Server Configs (`mcp_config.json` / `claude_desktop_config.json` / `config.toml`)

Remove secret values from `"env"` blocks and let `kc exec` inject them in memory when the MCP host launches the server:

```json
{
  "mcpServers": {
    "brave-search": {
      "command": "/Users/yourname/.local/bin/kc",
      "args": [
        "exec",
        "BRAVE_API_KEY",
        "--",
        "/Users/yourname/.local/bin/mcp-server-brave-search"
      ]
    }
  }
}
```

*(JSON MCP configs do not expand `~` or `$HOME`: run `kc snippet BRAVE_API_KEY --copy` to generate the ready-to-paste block with your absolute path.)*

### Native Raycast Extension (`raycast-extension/`)

The Raycast extension shares the exact same TypeScript core (`src/core/`) as the `kc` CLI, runs 100% asynchronously with instant cached rendering, and works out of the box even before installing the CLI:

- **Manage Keychain Secrets**: searchable list with scope filtering (`shell+gui`, `mcp-only`, external), decoded JWT expiry badges (`exp YYYY-MM-DD`, expiring-soon warnings), `sha256[:8]` rotation checks, concealed clipboard copy (`{ concealed: true }`), modal rotation (`Cmd+E`), scope toggle (`Cmd+T`), linked target sync (`Cmd+S`), and one-keystroke MCP snippet copy.
- **Add or Rotate Keychain Secret**: dedicated form that preserves input state across window switches.
- **Sync Linked Keychain Targets**: one-step propagation across external profiles declared in `local-integrations.json`.

```bash
cd raycast-extension
npm install && npm run build
# Open Raycast -> "Import Extension" -> select raycast-extension/
```

## Design & Security Choices

Read **[ARCHITECTURE.md](ARCHITECTURE.md)** for the full breakdown of:
- Threat model and explicit non-goals (unlocked login Keychain boundaries);
- Why the CLI has zero runtime npm dependencies;
- How batched `security -i` metadata queries + `mdat`-invalidated fingerprints cut list latency from `1.7s` to `~25ms` while eliminating unnecessary secret decryption;
- How strict identifier allowlisting prevents command injection into `security -i`.

## Roadmap

- [ ] **Homebrew Tap Formula (`v2.1`)**: single-command installation via `brew install Fulv1/tap/kc-keychain`.
- [ ] **Proactive Expiry Filter (`v2.1`)**: `kc status --expiring 14d` and Raycast quick filter for JWTs and API tokens nearing expiration.
- [ ] **Optional Touch ID / Biometric Gate (`v2.2`)**: opt-in `--biometric` flag (`SecAccessControl` `.userPresence`) for production secrets requiring explicit Touch ID / Apple Watch confirmation on read, while keeping daily dev/MCP keys frictionless.
- [ ] **`.env.example` Hydration (`v2.2`)**: `kc init --from .env.example` to onboard a project's required secret names into Keychain in one interactive pass without ever creating a `.env` file.
- [ ] **Raycast Store Publication**: official release on `raycast/extensions`.

## Tests

Run the unit and live macOS Keychain integration suite (uses isolated ephemeral services `kc-unit-test-ephemeral-v2` and temporary config directories, never touching your real secrets):

```bash
npm test
```

---

Crafted and maintained by [@Fulv1](https://github.com/Fulv1) · Released under the [MIT License](LICENSE).
