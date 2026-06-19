# Security Policy

## Supported Versions

We release patches for security vulnerabilities. Which versions are eligible for receiving such patches depends on the CVSS v3.0 Rating:

| Version | Supported          |
| ------- | ------------------ |
| 0.5.x   | :white_check_mark: |
| < 0.5   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly:

1. **Do not** open a public GitHub issue
2. Email security details to: [security@voicebox.sh](mailto:security@voicebox.sh)
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

We will:
- Acknowledge receipt within 48 hours
- Provide a timeline for addressing the issue
- Keep you informed of progress
- Credit you in the security advisory (if desired)

## Security Best Practices

### For Users

- **Keep Voicebox updated** - Updates include security patches
- **Verify downloads** - Only download from official releases
- **Local processing** - Voice data stays on your machine
- **Network security** - Use HTTPS when connecting to remote servers

### For Developers

- **Dependencies** - Keep all dependencies up to date
- **Code review** - All PRs require review before merging
- **Secrets** - Never commit API keys or signing keys
- **Signing** - All releases are cryptographically signed

## Threat Model & Trust Boundary

Voicebox is a single-user, local-first desktop app. The backend API (REST +
MCP) binds to `127.0.0.1:17493` by default.

- **Loopback (default):** the API does not require a token, matching the
  documented single-user local trust model. It is hardened against the two
  ways a *remote* attacker can still reach a loopback server:
  - a **Host-header allowlist** rejects DNS-rebinding (only loopback names,
    IP-literal hosts, and `VOICEBOX_ALLOWED_HOSTS` are accepted);
  - an **Origin check** rejects cross-origin state-changing requests, so a
    malicious web page you visit cannot drive `/generate`, `/speak`, etc.
  Set `VOICEBOX_REQUIRE_AUTH=1` to additionally require the token on loopback.
- **Remote bind (non-loopback):** a bearer **token is mandatory**. The server
  refuses protected routes without it and prints the token at startup
  (`API auth required. Token: …`). Provide it via the
  `Authorization: Bearer <token>` header, the `X-Voicebox-Token` header, or a
  `?token=` query parameter (used by media/SSE URLs that can't set headers).
  Override the generated token with `VOICEBOX_AUTH_TOKEN`.

### Local Processing

Voicebox processes all audio locally by default. Your voice data never leaves
your machine unless you explicitly enable remote server mode. Captures
(dictation audio + transcripts) are stored unencrypted in your data directory;
treat that directory as sensitive.

### Remote Server Mode

When exposing the backend off-host:
- A token is required (above). Still prefer a **reverse proxy or VPN
  (Tailscale/WireGuard)** as the primary control — see the Remote Mode docs.
- Use HTTPS (terminate TLS at the proxy).
- Restrict the firewall to known client IPs.

### Auto-Updates

- Updates are cryptographically signed (minisign)
- Signature verification happens before installation
- Only HTTPS endpoints are allowed

### Supply Chain (CUDA sidecar)

The optional CUDA sidecar is downloaded from GitHub Releases, integrity-checked
(SHA-256) and, when a release signing key is configured
(`VOICEBOX_CUDA_MINISIGN_PUBKEY`), verified with a **minisign** signature before
it is executed.

### Uploads

Audio uploads and ZIP imports are size-capped and screened for decompression
bombs to prevent disk/memory exhaustion (tune via `VOICEBOX_MAX_*`).

### Desktop Webview

The Tauri webview runs under a Content-Security-Policy, cannot execute shell
commands, and has production devtools and the global Tauri API disabled.

## Disclosure Timeline

- **Day 0**: Vulnerability reported
- **Day 1-2**: Initial assessment and acknowledgment
- **Day 3-7**: Investigation and fix development
- **Day 8-14**: Testing and release preparation
- **Day 15+**: Public disclosure (if applicable)

Timeline may vary based on severity and complexity.

## Security Updates

Security updates will be:
- Released as patch versions (e.g., 0.3.2)
- Documented in CHANGELOG.md
- Announced via GitHub releases
- Automatically delivered via auto-updater

---

Thank you for helping keep Voicebox secure! 🔒
