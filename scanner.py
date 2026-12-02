import argparse
import fnmatch
import socket
import uuid
from urllib.parse import urljoin
import requests
from reporter import save_reports

HEADERS = {"User-Agent": "BugsWeb-Authorized-Audit/2.0"}
SENSITIVE_PATHS = [
    "/.env",
    "/.env.bak",
    "/.git/HEAD",
    "/config.php",
    "/backup.zip",
    "/dump.sql",
    "/database.sql",
    "/actuator/env",
    "/server-status",
]
PUBLIC_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
]
DB_PORTS = {
    3306: "MySQL",
    5432: "PostgreSQL",
    27017: "MongoDB",
    6379: "Redis",
    1433: "MSSQL",
}
SOFT_404_MARKERS = (
    "page not found",
    "404 not found",
    "does not exist",
    "access denied",
    "cloudflare",
    "attention required",
    "just a moment",
)


def normalize_host(raw: str) -> str:
    return raw.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]


def load_scope(path: str = "scope.txt") -> list[str]:
    try:
        return [
            normalize_host(line)
            for line in open(path, encoding="utf-8")
            if line.strip() and not line.strip().startswith("#")
        ]
    except FileNotFoundError:
        return []


def is_in_scope(host: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    target = normalize_host(host)
    return any(target == p or fnmatch.fnmatchcase(target, p) for p in patterns)


def resolve_ips(host: str) -> list[str]:
    ips = set()
    try:
        for info in socket.getaddrinfo(host, None):
            ips.add(info[4][0])
    except socket.gaierror:
        pass
    return sorted(ips)


def get_random_404_signature(base_url: str) -> tuple[int | None, int]:
    rand_url = urljoin(base_url + "/", f"nonexistent-{uuid.uuid4().hex[:10]}")
    try:
        r = requests.get(rand_url, headers=HEADERS, timeout=8, allow_redirects=True)
        return r.status_code, len(r.content)
    except requests.RequestException:
        return None, 0


def is_false_positive_200(resp: requests.Response, baseline_len: int, rand_status: int | None, rand_len: int) -> bool:
    body = resp.text.lower()
    if any(m in body for m in SOFT_404_MARKERS):
        return True
    if rand_status == 200 and rand_len > 0 and abs(len(resp.content) - rand_len) < 50:
        return True
    if baseline_len > 0 and abs(len(resp.content) - baseline_len) < 35:
        return True
    return False


def check_db_ports(ips: list[str], timeout: float = 1.5) -> list[dict]:
    results = []
    ipv4_ips = [ip for ip in ips if ":" not in ip]
    for ip in ipv4_ips[:2]:
        for port, db_name in DB_PORTS.items():
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    results.append({
                        "title": f"Exposed {db_name} Port ({port})",
                        "severity": "High",
                        "likely_false_positive": False,
                        "url": f"tcp://{ip}:{port}",
                        "validation_note": "Direct TCP connection to database port succeeded; verify if behind CDN/WAF or genuinely public DB.",
                        "evidence": f"TCP connect open on {ip}:{port} ({db_name})",
                        "verification_steps": "Confirm IP belongs to target origin (not CDN/shared proxy) and check whether unauthenticated access is possible without brute-forcing.",
                        "remediation": "Restrict database ports via firewall/security group to trusted internal/application hosts only.",
                    })
            except OSError:
                continue
    return results


def audit_target(host: str, scope_path: str = "scope.txt", bypass_scope: bool = False) -> None:
    target = normalize_host(host)
    patterns = load_scope(scope_path)

    if not bypass_scope and not is_in_scope(target, patterns):
        print(f"[-] '{target}' scope ({scope_path}) mein nahi hai. --no-scope use karein ya scope.txt mein add karein.")
        return

    ips = resolve_ips(target)
    base_url = f"https://{target}"
    findings: list[dict] = []

    try:
        home = requests.get(base_url, headers=HEADERS, timeout=10)
    except requests.RequestException as exc:
        print(f"[-] Connection failed: {exc}")
        return

    baseline_len = len(home.content)
    rand_status, rand_len = get_random_404_signature(base_url)
    hdrs = {k.lower(): v for k, v in home.headers.items()}

    # 1. Missing headers (marked likely low-value noise unless tied to an impact)
    missing = [
        h for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
        if h not in hdrs
    ]
    if missing:
        findings.append({
            "title": "Missing HTTP Security Headers",
            "severity": "Informational",
            "likely_false_positive": True,
            "url": base_url,
            "validation_note": "Often treated as hardening/informational rather than a standalone valid bug.",
            "evidence": f"Missing headers: {', '.join(missing)}",
            "verification_steps": "Check if a concrete vulnerability (such as XSS or framing a sensitive action) exists where the missing header adds impact.",
            "remediation": "Add CSP, HSTS, X-Frame-Options, and X-Content-Type-Options at web server/CDN level.",
        })

    # 2. CORS check with arbitrary origin reflection
    evil_origin = "https://evil-check.example"
    try:
        cors_r = requests.get(base_url, headers={**HEADERS, "Origin": evil_origin}, timeout=8)
        acao = cors_r.headers.get("Access-Control-Allow-Origin", "")
        acac = cors_r.headers.get("Access-Control-Allow-Credentials", "").lower()
        if (acao == evil_origin or acao == "*") and acac == "true":
            findings.append({
                "title": "Potentially Permissive CORS with Credentials",
                "severity": "Medium",
                "likely_false_positive": False,
                "url": base_url,
                "validation_note": "Origin reflected or wildcarded with Access-Control-Allow-Credentials: true.",
                "evidence": f"ACAO={acao}, ACAC={acac}",
                "verification_steps": "Test if authenticated user/API endpoints return sensitive data with this CORS policy.",
                "remediation": "Enforce a strict allowlist of trusted origins and avoid reflecting untrusted Origin headers with credentials.",
            })
    except requests.RequestException:
        pass

    # 3. Sensitive paths
    for p in SENSITIVE_PATHS:
        url = urljoin(base_url + "/", p.lstrip("/"))
        try:
            r = requests.get(url, headers=HEADERS, timeout=8, allow_redirects=True)
        except requests.RequestException:
            continue

        if r.status_code == 200 and not is_false_positive_200(r, baseline_len, rand_status, rand_len):
            findings.append({
                "title": f"Potentially Exposed Sensitive Path: {p}",
                "severity": "High",
                "likely_false_positive": False,
                "url": r.url,
                "validation_note": "HTTP 200 returned without matching random-404 or block page patterns.",
                "evidence": f"HTTP {r.status_code}, bytes={len(r.content)}, snippet={r.text[:120].strip()!r}",
                "verification_steps": "Inspect response carefully to confirm real secrets, credentials, or internal config are exposed (not a generic HTML page).",
                "remediation": "Block access to sensitive files/directories and rotate any exposed secrets immediately.",
            })

    # 4. Public discovery paths (informational)
    for p in PUBLIC_PATHS:
        url = urljoin(base_url + "/", p.lstrip("/"))
        try:
            r = requests.get(url, headers=HEADERS, timeout=8, allow_redirects=True)
        except requests.RequestException:
            continue
        if r.status_code == 200 and not is_false_positive_200(r, baseline_len, rand_status, rand_len):
            findings.append({
                "title": f"Public Discovery File: {p}",
                "severity": "Informational",
                "likely_false_positive": True,
                "url": r.url,
                "validation_note": "Normal public file; check only if internal/staging URLs or sensitive notes are listed inside.",
                "evidence": f"HTTP {r.status_code}, bytes={len(r.content)}",
                "remediation": "Ensure no internal/restricted endpoints are disclosed in public metadata files.",
            })

    # 5. Direct DB port signals
    findings.extend(check_db_ports(ips))

    json_p, md_p = save_reports(target, ips, findings)
    print(f"[+] Saved JSON: {json_p}")
    print(f"[+] Saved Markdown: {md_p}")


def main() -> None:
    parser = argparse.ArgumentParser(description="BugsWeb Authorized Audit Scanner")
    parser.add_argument("target", help="Authorized target domain (e.g. example.com)")
    parser.add_argument("--scope", default="scope.txt", help="Path to scope file")
    parser.add_argument("--no-scope", action="store_true", help="Skip scope file check")
    args = parser.parse_args()
    audit_target(args.target, scope_path=args.scope, bypass_scope=args.no_scope)


if __name__ == "__main__":
    main()
