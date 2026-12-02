# bugsweb

Authorized web reconnaissance, false-positive / noise filtering, and structured JSON + Markdown reporting tool in Python.

## Features
- **Scope & Wildcard Support:** Checks authorized domains from `scope.txt` (including `*.domain.com` patterns), supports custom scope files via `--scope`, and allows bypassing scope checks for quick authorized testing via `--no-scope`.
- **Recon & Exposure Signals:** Resolves target IPs, inspects response headers, tests arbitrary/wildcard `Origin` reflection with credentials (`CORS`), checks common sensitive and public paths, and checks direct TCP connectivity to standard database ports (`3306`, `5432`, `27017`, `6379`, `1433`).
- **False-Positive & Noise Filtering:** Compares responses against a random non-existent path signature and home-page baseline length, filters common soft-404 / block / WAF text markers, and tags low-signal items (`Informational`) separately from candidate signals (`Medium` / `High`) that still require manual impact verification.
- **Structured Reports:** Saves timestamped `.json` and `.md` reports inside `reports/` with resolved IPs, validation notes, evidence, verification steps, and remediation guidance.

## Requirements
- Python 3.10+
- `requests` library

## Installation
```bash
cd ~/bugsweb
pip install requests
