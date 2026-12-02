Markdown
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
Commands & Usage
1. Add Authorized Targets to scope.txt
Plaintext
example.com
*.example.com
teachwithx.vedx.workers.dev
2. Run Scan Using scope.txt
Bash
cd ~/bugsweb && python3 scanner.py teachwithx.vedx.workers.dev
3. Run Scan Without Editing scope.txt (--no-scope)
Bash
cd ~/bugsweb && python3 scanner.py teachwithx.vedx.workers.dev --no-scope
4. Run Scan Using a Custom Scope File (--scope)
Bash
cd ~/bugsweb && python3 scanner.py target.example.com --scope custom_scope.txt
5. View Generated Reports
Bash
# List generated reports
ls -lh ~/bugsweb/reports/

# View latest Markdown report
cat "$(ls -t ~/bugsweb/reports/*.md | head -n 1)"

# View latest JSON report
cat "$(ls -t ~/bugsweb/reports/*.json | head -n 1)"
6. Update GitHub Repository
Bash
cd ~/bugsweb && git status && git add . && git commit -m "Update scanner, reporter, and README" && git push
Notes & Safe Testing
Test only targets where you have explicit authorization or an active bug bounty program scope.

Automated checks highlight potential signals and misconfigurations—always verify real impact manually and avoid destructive testing or unauthorized access.


*Verification:* `~/bugsweb/README.md` save karne ke baad `cat ~/bugsweb/README.md` chala
