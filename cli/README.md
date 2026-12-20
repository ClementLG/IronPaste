# IronPaste CLI

Standalone, zero-knowledge Python CLI client for **IronPaste**.

All encryption and decryption happen locally on your machine using the exact same **Envelope v2** protocol as the IronPaste web UI (**AES-256-GCM**, **PBKDF2-HMAC-SHA512** 600k/1M iterations, 256-bit salt, 256-byte bucket size padding, and AAD header binding). Pastes created in the CLI decrypt natively in any browser, and pastes created in the browser decrypt natively in the CLI.

---

## Requirements & Installation

Requires **Python 3.10+** and a single dependency (`cryptography`):

```bash
pip install -r cli/requirements.txt
```

Set your IronPaste instance URL once in your shell profile:

- **Linux / macOS (bash/zsh):**
  ```bash
  export IRONPASTE_URL="https://paste.example.com"
  alias ironpaste="python3 /path/to/IronPaste/cli/ironpaste_cli.py"
  ```
- **Windows (PowerShell):**
  ```powershell
  $env:IRONPASTE_URL = "https://paste.example.com"
  function ironpaste { python "D:\DEV\IronPaste\cli\ironpaste_cli.py" @args }
  ```

You can also pass `--url https://paste.example.com` directly to any command.

---

## Usage

### 1. Send a paste (`send`)

By default, `send` encrypts locally with a freshly generated **43-character (258-bit)** post-quantum-grade random password, sets expiration to **1 day**, and prints the URL, password, and one-time deletion token separately.

```bash
# Pipe logs or command output (burn after reading, expires in 1 hour)
journalctl -u nginx -n 100 | python cli/ironpaste_cli.py send --expire 1h --reads 1

# Upload a file (language auto-detected from extension, 3 allowed reads, expires in 7 days)
python cli/ironpaste_cli.py send config.yaml --expire 7d --reads 3

# Use High KDF strength (1,000,000 PBKDF2-SHA512 iterations)
python cli/ironpaste_cli.py send secret.md --kdf high --expire 30d

# Prompt interactively for a custom password (hidden input, not saved in shell history)
python cli/ironpaste_cli.py send notes.txt --prompt-password --expire 12h

# Include #password directly in the printed URL
echo "my secret" | python cli/ironpaste_cli.py send --expire 10m --reads 1 --with-password

# Machine-readable JSON output for scripts/CI
cat artifact.log | python cli/ironpaste_cli.py send --expire 1h --json
```

**Supported durations (`-e` / `--expire`):**
- Strictly bounded between **1 minute (`60s` / `1m`)** and **30 days (`30d` / `2592000s`)**.
- Examples: `5m`, `1h`, `12h`, `1d`, `7d`, `30d`, or raw integer seconds.

**All `send` options:**
| Option | Description |
| :--- | :--- |
| `file` | Optional UTF-8 file path (reads from `stdin` if omitted). Max 1 MiB. |
| `-e, --expire` | Lifetime (`1m` to `30d`, default `1d`). |
| `-r, --reads` | Max reads (`1` = burn after reading, up to `10000`). Omit for unlimited. |
| `-l, --language` | Format/highlighting (`text`, `markdown`, `python`, `json`, `yaml`, `bash`, etc.). |
| `--kdf` | `standard` (600k SHA-512, default) or `high` (1M SHA-512). |
| `--prompt-password` | Prompt securely via `getpass` for a custom password. |
| `--password-env VAR` | Read password from environment variable `VAR`. |
| `--with-password` | Append `#password` fragment to the printed URL. |
| `--no-encrypt` | Upload in plain text (not recommended for secrets). |
| `--json` | Output result as JSON. |

---

### 2. Read & decrypt a paste (`get`)

Plaintext is written cleanly to `stdout` (pipe-friendly), while read-count and burn notices go to `stderr`.

```bash
# Decrypt using a URL with #fragment (quote the URL in bash/zsh so # isn't treated as a comment!)
python cli/ironpaste_cli.py get "https://paste.example.com/AbCdEf0123456789#MyPassword"

# Decrypt with interactive hidden password prompt (up to 3 local retries, even on burned pastes)
python cli/ironpaste_cli.py get https://paste.example.com/AbCdEf0123456789

# Using bare paste ID (uses IRONPASTE_URL) and saving safely to a 0600 file
python cli/ironpaste_cli.py get AbCdEf0123456789 --output secret.txt
```

**All `get` options:**
| Option | Description |
| :--- | :--- |
| `target` | Full paste URL (with or without `#password`) or bare paste ID. |
| `--password-env VAR` | Read decryption password from environment variable `VAR`. |
| `-o, --output FILE` | Write plaintext to `FILE` (`0600` permissions on POSIX; refuses overwrite without `--force`). |
| `--force` | Allow overwriting an existing file with `-o`. |

---

### 3. Delete a paste (`delete`)

```bash
# Interactive hidden prompt for the deletion token (recommended — stays out of shell history)
python cli/ironpaste_cli.py delete https://paste.example.com/AbCdEf0123456789

# Or pass token via environment variable
export DEL_TOK="..."
python cli/ironpaste_cli.py delete AbCdEf0123456789 --token-env DEL_TOK
```

---

## Real-World Sysadmin & Network Admin Recipes (Pipes)

Because `send` reads from `stdin` when no file argument is given, you can pipe any diagnostic command, log stream, firewall dump, or network config directly into an end-to-end encrypted, self-destructing paste.

### System & Container Logs

```bash
# Export the last 200 lines of a failing systemd service (burn after 1 read, 1h TTL)
journalctl -u nginx --since "1 hour ago" -n 200 --no-pager | ironpaste send --expire 1h --reads 1

# Capture kernel / OOM-killer / hardware messages
dmesg -T | tail -n 150 | ironpaste send --expire 2h --reads 3

# Export stdout + stderr from a Docker container for a teammate
docker logs --tail 300 api-prod 2>&1 | ironpaste send --expire 1h --reads 2

# Share a filtered grep from an application log
grep -iE "error|timeout|refused" /var/log/syslog | tail -n 200 | ironpaste send --expire 2h --reads 2
```

### Network Troubleshooting & Firewall Audits

```bash
# Share interface addressing, routing table, and DNS config in one paste
{ ip -br addr; echo "--- ROUTES ---"; ip route; echo "--- DNS ---"; cat /etc/resolv.conf; } \
  | ironpaste send --expire 1h --reads 2

# Dump listening ports / active sockets (burn after reading)
sudo ss -tulpn | ironpaste send --expire 30m --reads 1

# Export an nftables or iptables ruleset with High KDF (1M SHA-512)
sudo nft list ruleset | ironpaste send --expire 1h --reads 1 --kdf high

# Share an MTR path quality report
mtr -r -c 10 1.1.1.1 | ironpaste send --expire 1h --reads 3

# Capture 100 packets of a TLS/DNS troubleshooting session (text summary)
sudo tcpdump -nn -c 100 port 53 2>&1 | ironpaste send --expire 30m --reads 1

# Inspect and share a remote TLS certificate chain
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -text \
  | ironpaste send --expire 1h --reads 3

# Export a switch/router config directly from SSH without writing it to local disk
ssh admin@sw-core-01 "show running-config" | ironpaste send --expire 30m --reads 1 --kdf high
```

### Secrets, Infra & DevOps Handoff

```bash
# Share a WireGuard client config (burn after 1 read, 15 min TTL, High KDF)
cat /etc/wireguard/clients/alice.conf | ironpaste send --expire 15m --reads 1 --kdf high

# Share a Terraform plan output (strip ANSI colors with -no-color)
terraform plan -no-color | ironpaste send --expire 2h --reads 5

# Share a YAML/JSON Kubernetes manifest with syntax highlighting
kubectl get deployment web -n prod -o yaml | ironpaste send -l yaml --expire 1h --reads 2

# Share a diff during an incident review
git diff HEAD~1 | ironpaste send --expire 2h --reads 3
```

### Windows / PowerShell Admin Pipes

```powershell
# Export the last 50 Windows System Event Log errors
Get-EventLog -LogName System -EntryType Error -Newest 50 | Format-Table -AutoSize | Out-String | ironpaste send --expire 1h --reads 2

# Export full network configuration and routing table
(ipconfig /all; route print) | Out-String | ironpaste send --expire 30m --reads 1
```

### Receiving & Piping on a Remote Server (`get`)

Because `get` writes decrypted plaintext strictly to `stdout` (and read/burn notices to `stderr`), it composes cleanly with pipes:

```bash
# Decrypt a JSON payload and pretty-print it with jq
ironpaste get "https://paste.example.com/<id>#<password>" | jq .

# Decrypt directly into a restricted 0600 file on a remote host (refuses overwrite without --force)
ironpaste get "https://paste.example.com/<id>#<password>" -o /etc/wireguard/wg0.conf

# Read a long log export in a pager
ironpaste get "https://paste.example.com/<id>#<password>" | less
```

---

## Security Notes

- **Zero-Knowledge**: `#password` fragments are parsed and stripped locally; they are never sent in HTTP requests.
- **HTTPS Enforced**: Plain `http://` is automatically refused for remote hosts (only `localhost` / `127.0.0.1` / `::1` are allowed without `--allow-insecure-http`).
- **No Redirect Following**: HTTP redirects (`301`/`302`/`307`/`308`) are blocked so deletion tokens and encrypted payloads can never be redirected to another host or downgraded to HTTP.
- **Shell History Hygiene**: Avoid putting secrets directly in command arguments—prefer automatic password generation, `--prompt-password`, interactive prompts, or `--password-env` / `--token-env`.
- **Safe File Output**: `--output` creates files with `0600` permissions on Linux/macOS and never clobbers existing files unless `--force` is specified.
