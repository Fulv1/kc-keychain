# Security Policy

Never commit live credentials, API keys, private keys, or personal data to this repository.

## Supported Versions

| Version | Supported |
|---|---|
| `2.0.x` | Yes |
| `< 2.0` | Security fixes only |

## Threat Model & Boundaries

- `kc-keychain` eliminates plaintext secrets from shell rc files (`~/.zshrc`, `~/.bashrc`, `config.fish`, `$PROFILE`), MCP client JSON/TOML configs, `ps aux` command-line arguments, clipboard history databases, and non-interactive stdout pipes.
- Listing secrets (`kc status` and the Raycast list view) never decrypts secret payloads; it verifies item metadata (`cdat`/`mdat`) and reads cached non-secret fingerprints (`length`, `sha256[:8]`, JWT expiry).
- Secrets reside in the user's OS credential store (macOS login Keychain, Windows Credential Manager, or Linux Secret Service), which is unlocked while the user session is logged in. Local processes running under the same OS user UID can query unlocked items unless per-item OS ACL prompts are configured. See [ARCHITECTURE.md](ARCHITECTURE.md) for the full threat model.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

- Use [GitHub Private Vulnerability Reporting](../../security/advisories/new) on this repository, or contact **Fulv1** (`@Fulv1`) privately on GitHub.
- Include a minimal reproduction with synthetic data only, affected versions, and potential impact.
- You can expect an initial response within 7 days.
