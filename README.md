<div align="center">

<img src="docs/assets/banner.svg" alt="kc-keychain: Zero-plaintext macOS Keychain secret injector" width="100%">

<br>

<a href="CHANGELOG.md"><img src="docs/assets/badges/version.svg" alt="version 1.3.0"></a>
<a href="#quick-start"><img src="docs/assets/badges/status.svg" alt="status: stable"></a>
<a href="#tests"><img src="docs/assets/badges/tests.svg" alt="tests: 8/8 passing"></a>
<a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="license: MIT"></a>

### Keep API keys out of `.zshrc`, `.env`, MCP JSON files, and clipboard history on macOS.

[Why](#why) · [What you get](#what-you-get) · [How it works](#how-it-works) · [Quick start](#quick-start) · [MCP & Raycast](#mcp--raycast) · [Safeguards](#safeguards) · [Tests](#tests)

</div>

---

## Why

Developers who run local CLI tools, Raycast extensions, and Model Context Protocol (MCP) servers on macOS end up scattering long-lived API tokens in plaintext across `~/.zshrc`, `~/.bashrc`, `claude_desktop_config.json`, Cursor/Devin MCP configs, and clipboard managers. One accidental `cat ~/.zshrc`, dotfile backup, or AI coding agent file read exposes every key at once.

macOS ships with a built-in encrypted login Keychain (`/usr/bin/security`), but its raw CLI flags are awkward, easy to leak in `ps aux`, and painful to wire across `zsh`, `bash`, `fish`, and JSON-only MCP server definitions.

**`kc-keychain` gives you a single zero-dependency `kc` command that stores secrets in macOS Keychain and injects them into shells, scripts, and MCP servers in RAM only.**

## What you get

<table>
<tr>
<td width="33%" valign="top">

### Scoped RAM Injection
Split secrets between `shell+gui` (auto-loaded in `zsh`, `bash`, `fish`, and `launchctl`) and `mcp-only` (never in interactive terminals, injected per process with `kc exec`).

</td>
<td width="33%" valign="top">

### Zero-Plaintext MCP Configs
Wrap any stdio MCP server in Claude Desktop, Cursor, Devin, or Raycast with `kc exec VAR -- cmd`. Supports `DST=SRC` aliasing so multiple tools share one Keychain entry.

</td>
<td width="33%" valign="top">

### Clipboard & AI Leak Guards
`kc copy` tags `NSPasteboard` with `ConcealedType` so Raycast and clipboard managers ignore it, then wipes it in 45s. `kc reveal` refuses pipes and AI agent sessions.

</td>
</tr>
</table>

## How it works

```mermaid
%%{init: {'theme':'base', 'themeVariables': {'fontFamily':'IBM Plex Sans, Segoe UI, Helvetica, sans-serif', 'fontSize':'14px', 'lineColor':'#64748B', 'edgeLabelBackground':'#F1F5F9'}}}%%
flowchart LR
    S1["1 · kc set / Raycast"] -- "stdin hex (-i)" --> KC["macOS Keychain (mac-env)"]
    KC -- "shell+gui" --> SH["2 · zsh / bash / fish"]
    KC -- "mcp-only" --> EX["3 · kc exec -- mcp-server"]
    KC -- "ConcealedType" --> CB["4 · Clipboard (45s wipe)"]
    classDef step fill:#2563EB,stroke:#1E40AF,color:#ffffff
    classDef gate fill:#0F172A,stroke:#34D399,stroke-width:2px,color:#ffffff
    class SH,EX,CB step
    class S1,KC gate
```

| # | Command | What happens |
|---|---|---|
| 1 | `kc set OPENAI_API_KEY` | Reads the secret with echo disabled and writes it to macOS Keychain via `security -i` stdin hex (never visible in `ps aux`). |
| 2 | `kc set DB_PASS --mcp-only` | Stores the secret in Keychain without exporting it to interactive shells or `launchctl`. |
| 3 | `kc` (or `kc status`) | Prints stored variable names, scope, character count, and an 8-char SHA-256 prefix for blind rotation checks. Never prints values. Also shows last-modified time and actor. |
| 4 | `kc exec DB_PASS -- psql` | Injects `DB_PASS` into the child process environment in RAM and `exec`s `psql` directly. |
| 5 | `kc copy OPENAI_API_KEY` | Copies the secret with `org.nspasteboard.ConcealedType` (hidden from Raycast Clipboard History) and clears it after 45 seconds. |
| 6 | `kc reveal OPENAI_API_KEY` | Prompts on `/dev/tty` in a real human terminal; refuses non-TTY pipes and AI coding agent environments. |
| 7 | `kc sync [NAME...]` | Re-copies secrets to the extra Keychain items declared in `sync_on_set` (`~/.config/mac-env/local-integrations.json`), creating missing targets. Prints only hash prefixes. |

> [!TIP]
> When two tools expect different environment variable names for the same API key, store it once and alias on the fly: `kc exec OTHER_TOOL_KEY=MY_API_KEY -- other-tool`.

## Quick start

```bash
git clone https://github.com/Fulv1/kc-keychain.git
cd kc-keychain
./install.sh
```

Ensure `~/.local/bin` is on your `PATH`, then optionally add automatic `shell+gui` loading to the shells you use:

```bash
# zsh (~/.zshrc) or bash (~/.bashrc)
[ -x "$HOME/.local/bin/kc" ] && eval "$("$HOME/.local/bin/kc" env sh)"
```

```fish
# fish (~/.config/fish/conf.d/kc.fish)
test -x $HOME/.local/bin/kc; and $HOME/.local/bin/kc env fish | source
```

### Requirements

| Tool | Used for | Needed? |
|---|---|---|
| macOS (`/usr/bin/security`, `/usr/bin/osascript`) | Login Keychain storage and `NSPasteboard` concealed clipboard | Required |
| Python 3.9+ (`/usr/bin/python3`) | Standard-library CLI runtime (zero `pip` packages) | Required |
| Raycast | Optional GUI cockpit via `raycast/*.sh` Script Commands | Optional |

## MCP & Raycast

### Claude Desktop, Cursor, or Devin (`mcp_config.json`)

Remove secret values from `"env"` and let `kc exec` inject them in memory at server startup:

```json
{
  "mcpServers": {
    "brave-search": {
      "command": "/Users/yourname/.local/bin/kc",
      "args": [
        "exec",
        "BRAVE_API_KEY",
        "--",
        "/opt/homebrew/bin/npx",
        "-y",
        "@modelcontextprotocol/server-brave-search"
      ]
    }
  }
}
```

*(JSON MCP configs do not expand `~` or `$HOME`: run `kc snippet BRAVE_API_KEY --copy` to generate the exact block with your absolute home path.)*

### Raycast AI MCP UI

In Raycast **Settings -> AI -> MCP**, edit any stdio server:
- **Command**: `/Users/yourname/.local/bin/kc`
- **Arguments**: `["exec", "BRAVE_API_KEY", "--", "/opt/homebrew/bin/npx", "-y", "@modelcontextprotocol/server-brave-search"]`
- **Environment**: delete the secret variable row; keep only non-secret URLs or flags.

### Native Raycast Extension (`raycast-extension/`)

A full TypeScript/React Raycast extension (`@raycast/api`) lives in `raycast-extension/` and is ready for both local installation and Raycast Store submission:
- **Manage Keychain Secrets**: real-time searchable `<List>` with scope filter (`shell+gui`, `mcp-only`, external), decoded JWT expiration badges (`exp YYYY-MM-DD`, expiring-soon warnings), blind `sha256[:8]` verification prefixes, one-key concealed copy (`Clipboard.copy` with `{ concealed: true }`), modal rotation `<Form>` (`Cmd+E`), scope toggle (`Cmd+T`), and one-keystroke MCP JSON / Raycast MCP argument copy.
- **Add or Rotate Keychain Secret**: dedicated `<Form>` command that preserves input state across window switches.

```bash
cd raycast-extension
npm install && npm run build
# Then run "Import Extension" in Raycast and select raycast-extension/
```

### Lightweight Raycast Script Commands (`raycast/`)

If you prefer standalone bash Script Commands without Node.js, copy `raycast/*.sh` into your Raycast Script Directory (for example `~/.Raycast/Scripts-Dir/`) and run `kc sync-raycast` once. Every subsequent `kc set`, `rename`, or `delete` automatically refreshes the searchable variable dropdowns (variable names only, never values).

## Safeguards

- **No `argv` leakage on write**: `kc` pipes hex-encoded payloads into `/usr/bin/security -i` over `stdin` instead of passing `-w <secret>` on the command line.
- **Concealed clipboard**: `kc copy` sets `org.nspasteboard.ConcealedType`, `org.nspasteboard.TransientType`, and `org.nspasteboard.AutoGeneratedType` via AppKit `NSPasteboard` so compliant clipboard managers (Raycast, Maccy, Paste, Alfred) skip recording the entry, then clears the pasteboard after 45 seconds if unchanged.
- **Anti-agent `reveal` lock**: `kc reveal` verifies both `stdin.isatty()` and `stdout.isatty()`, rejects known AI agent environment markers (`CLAUDECODE`, `CODEX_*`, `CURSOR_AGENT`, `DEVIN_*`, `AIDER*`), and requires pressing Enter directly on `/dev/tty`.
- **Safe shell quoting**: `kc env sh` and `kc env fish` escape single quotes, backslashes, and `$` expansions so arbitrary password characters never execute or truncate on shell startup.

> [!IMPORTANT]
> Secrets stored in the macOS login Keychain are accessible while your macOS user account is logged in. `kc-keychain` protects against plaintext files, dotfile leaks, clipboard history persistence, and accidental LLM stdout capture, not against root or same-UID malware running on an unlocked Mac.

## Tests

Run the unit and macOS Keychain integration suite (uses an isolated ephemeral service `kc-unit-test-ephemeral` and temporary config directory, touching none of your real secrets):

```bash
python3 -m unittest discover -s tests -v
```

---

Maintained by [@Fulv1](https://github.com/Fulv1) · Released under the [MIT License](LICENSE).
