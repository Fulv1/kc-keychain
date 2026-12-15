# Security Policy

Never commit live credentials, API keys, private keys, or personal data to this repository.

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
| `< 1.0` | No |

## Threat Model & Boundaries

- `kc-keychain` eliminates plaintext secrets from shell rc files (`~/.zshrc`, `~/.bashrc`, `config.fish`), MCP client JSON configs, `ps aux` command-line arguments, clipboard history databases, and non-interactive AI agent stdout pipes.
- Secrets reside in the user's macOS login Keychain, which is unlocked while the macOS user session is logged in. Local processes running under the same macOS UID can query unlocked login Keychain items unless per-item ACL prompts are configured in Keychain Access.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

- Use [GitHub Private Vulnerability Reporting](../../security/advisories/new) on this repository, or contact **Fulv1** (`@Fulv1`) privately on GitHub.
- Include a minimal reproduction with synthetic data only, affected versions, and potential impact.
- You can expect an initial response within 7 days.
