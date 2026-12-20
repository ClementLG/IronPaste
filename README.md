<p align="center">
  <img src="logo_ironpaste.png" alt="IronPaste Logo" width="200"/>
</p>
<h1 align="center">IronPaste</h1>

<p align="center">
    <img src="https://img.shields.io/badge/Python-3.11+-blue.svg" alt="Python">
    <img src="https://img.shields.io/badge/-Flask-grey?style=flat&logo=flask" alt="Flask">
    <img src="https://img.shields.io/badge/-Docker-grey?logo=docker" alt="Docker">
  <a href="https://github.com/ClementLG/IronPaste/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/ClementLG/IronPaste" alt="License">
  </a>
</p>

IronPaste is a hardened, zero-knowledge web application for sharing text and code. Encryption, decryption, and syntax highlighting happen exclusively inside the user's browser, with zero external CDN dependencies.

## Features

- **Post-Quantum Resistant End-to-End Encryption (NIST / ANSSI Standards)**: Pastes (text **and** language choice) are padded to 256-byte buckets and encrypted in the browser with purely symmetric **AES-256-GCM**, **PBKDF2-HMAC-SHA512 (600,000 default / 1,000,000 High iterations)**, 256-bit salts, and 256-bit generated passwords (43 chars). With no RSA/ECC vulnerable to Shor's algorithm and a >= 128-bit post-quantum security margin against Grover's algorithm, encrypted pastes resist *"Harvest Now, Decrypt Later"* attacks—100% native Web Crypto compatible across all desktop and mobile browsers without WebAssembly.
- **Strictly Ephemeral (1 Minute to 30 Days Max)**: Every paste requires a bounded expiration (presets or custom duration, strictly capped at 30 days on both client and server—no "Never" option).
- **Authenticated Deletion**: Every paste generates a 256-bit random deletion token shown once to the creator. Only its SHA-256 hash is stored server-side and verified in constant time.
- **Configurable Read Limits & Atomic Burn-After-Reading**: Choose unlimited reads, burn-after-reading (1 view), or a custom read limit (2–10,000) with live read-counter banners (`Read X of Y`) and explicit confirmation before the final destructive read.
- **Local SVG QR Code Sharing**: Generate a crisp QR code 100% locally in your browser (zero external requests) that updates live when toggling the `#password` URL fragment.
- **Local File Download**: Export any decrypted paste directly to a local file with automatic extension matching its language.
- **Privacy-First Markdown Rendering**: Pure-DOM Markdown preview (zero `innerHTML`) with instant Raw/Rendered toggle, strict link scheme allowlist (`https://`, `http://`, `mailto:`), and automatic blocking of external tracking images.
- **Global Storage Quotas & Auto-Purge**: Configurable disk (`MAX_TOTAL_STORAGE_MB`) and paste-count (`MAX_PASTE_COUNT`) quotas protect against storage DoS, automatically purging expired pastes before returning HTTP `507`.
- **Self-Hosted UI & Client-Side Syntax Highlighting**: Zero third-party CDNs or trackers. Syntax highlighting runs locally in the browser using pure DOM nodes for both encrypted and public pastes.
- **Dark & Light Mode**: Automatic system theme detection with manual toggle.

## Security Hardening

- **Strict Content Security Policy**: `default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `object-src 'none'`.
- **Privacy Headers**: `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow, noarchive`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, plus `/robots.txt` disallowing crawling.
- **URL Fragment Hygiene**: Optional password fragments (`#...`) are URI-encoded cleanly and stripped from the browser URL bar via `history.replaceState` after decryption.
- **Abuse Protection**: Built-in `Flask-Limiter` rate limiting, strict JSON schema validation, and `MAX_CONTENT_LENGTH` request size enforcement.
- **Hardened Container**: Non-root container user, read-only root filesystem, dropped Linux capabilities (`cap_drop: [ALL]`), `no-new-privileges`, and `.dockerignore`.

## Quick Start with Docker

1. **Clone the repository:**
   ```bash
   git clone https://github.com/ClementLG/IronPaste.git
   cd IronPaste
   ```

2. **Create `.env` from `.env.example`:**
   ```bash
   cp .env.example .env
   ```
   Generate a strong `SECRET_KEY` (at least 32 characters):
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   > **Note:** Web Crypto API requires HTTPS (or `localhost`). In production, deploy behind a TLS-terminating reverse proxy (Caddy, Nginx, Traefik) with `TRUSTED_PROXY_COUNT=1` and `FORCE_HTTPS=true`. For local HTTP testing on `localhost`, set `FORCE_HTTPS=false`.

3. **Launch:**
   ```bash
   docker compose up -d --build
   ```
   The application listens on `http://127.0.0.1:5005`.

### Privacy Tip for Production Logs

By default Gunicorn prints access logs to stdout. To avoid logging client IPs or paste IDs in production, override the command with `--access-logfile /dev/null` and disable access logs in your reverse proxy for paste routes.

## API Overview

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/pastes` (alias: `/create`) | Create a paste. Returns `201` with `{"id", "delete_token"}`. |
| `POST` | `/api/pastes/<paste_id>/read` | Atomically read a paste (increments/burns if `maxReads` is set). |
| `DELETE` | `/api/pastes/<paste_id>` (alias: `/api/delete/<paste_id>`) | Delete a paste. Requires header `X-Delete-Token: <token>` (or JSON `{"delete_token": "..."}`). |
| `GET` | `/health` | Health check endpoint returning `{"status": "ok"}`. |

## CLI Client (`ironpaste_cli.py`)

A standalone zero-knowledge Python CLI client is included in [cli/ironpaste_cli.py](cli/ironpaste_cli.py) (100% interoperable with the browser's `v: 2` AES-256-GCM / PBKDF2-SHA512 format):

```bash
pip install -r cli/requirements.txt
export IRONPASTE_URL="https://paste.example.com"

# Pipe logs with burn-after-reading and 1h expiration
journalctl -u nginx -n 100 | python cli/ironpaste_cli.py send --expire 1h --reads 1

# Fetch & decrypt in the terminal
python cli/ironpaste_cli.py get "https://paste.example.com/<id>#<password>"
```

See [cli/README.md](cli/README.md) for the complete CLI documentation and security notes.

## CLI Commands (Server)

- `flask init-db` — Create database tables.
- `flask cleanup-expired` — Immediately purge all expired pastes (can be scheduled via cron).

## Running Tests

```bash
python -m unittest discover -s tests -v
node tests/test_client_crypto.mjs
```

## Disclaimer

Anyone hosting an instance of IronPaste is responsible for operating it in compliance with applicable laws. Because encrypted pastes are end-to-end encrypted in the browser, the server operator has no technical ability to inspect their content.

## License

This project is licensed under the GPLv3 License. See [LICENSE](LICENSE) for details.
