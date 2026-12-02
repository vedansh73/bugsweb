import argparse
import fnmatch
import socket
from urllib.parse import urljoin
import requests
from reporter import save_reports

HEADERS = {"User-Agent": "BugsWeb-Authorized-Audit/1.0"}
PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.env",
    "/.git/HEAD",
]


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


def is_soft_404(resp: requests.Response, baseline_len: int) -> bool:
    text = resp.text.lower()
    if any(k in text for k in ("page not found", "404 not found", "does not exist", "access denied")):
        return True
    if baseline_len > 0 and abs(len(resp.content) - baseline_len) < 40 and resp.status_code == 200:
        return True
    return False


def audit_target(host: str, scope_path: str = "scope.txt", bypass_scope: bool = False) -> None:
    target = normalize_host(host)
    patterns = load_scope(scope_path)

    if not bypass_scope and not is_in_scope(target, patterns):
        print(f"[-] '{target}' scope ({scope_path}) mein nahi hai.")
        print("    Ya to scope.txt mein add karein, ya --no-scope flag ke saath run karein.")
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
    hdrs = {k.lower(): v for k, v in home.headers.items()}

    missing = [
        h for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
        if h not in hdrs
    ]
    if missing:
        findings.append({
            "title": "Missing HTTP Security Headers",
            "confidence": "Informational / Low-Signal",
            "url": base_url,
            "validation_note": "Header absence alone is not always an exploitable bug; verify context.",
            "evidence": f"Missing: {', '.join(missing)}",
            "remediation": "Configure appropriate CSP, HSTS, X-Frame-Options, and X-Content-Type-Options headers.",
        })

    acao = hdrs.get("access-control-allow-origin", "")
    acac = hdrs.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append({
            "title": "Permissive CORS with Credentials",
            "confidence": "Needs Manual Verification",
            "url": base_url,
            "validation_note": "Wildcard origin with credentials is risky; confirm authenticated sensitive endpoint impact.",
            "evidence": f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
            "remediation": "Restrict allowed origins to a strict allowlist instead of '*'.",
        })

    for p in PATHS:
        url = urljoin(base_url + "/", p.lstrip("/"))
        try:
            r = requests.get(url, headers=HEADERS, timeout=8, allow_redirects=True)
        except requests.RequestException:
            continue

        if r.status_code == 200 and not is_soft_404(r, baseline_len):
            if p in ("/.env", "/.git/HEAD"):
                conf = "High (Verify Sensitivity)"
                note = "Returned HTTP 200 without soft-404 markers; verify whether real secrets/repo metadata are exposed."
            else:
                conf = "Informational"
                note = "Standard public discovery/metadata file reachable."
            findings.append({
                "title": f"Reachable Path: {p}",
                "confidence": conf,
                "url": r.url,
                "validation_note": note,
                "evidence": f"HTTP {r.status_code}, bytes={len(r.content)}, server={r.headers.get('Server', 'N/A')}",
                "remediation": "Block access to sensitive dotfiles/configs at web server or reverse proxy level.",
            })

    json_p, md_p = save_reports(target, ips, findings)
    print(f"[+] Saved JSON: {json_p}")
    print(f"[+] Saved Markdown: {md_p}")


def main() -> None:
    parser = argparse.ArgumentParser(description="BugsWeb Authorized Audit Scanner")
    parser.add_argument("target", help="Authorized target domain (e.g. example.com)")
    parser.add_argument("--scope", default="scope.txt", help="Path to scope file (default: scope.txt)")
    parser.add_argument("--no-scope", action="store_true", help="Skip scope file check for quick authorized testing")
    args = parser.parse_args()
    audit_target(args.target, scope_path=args.scope, bypass_scope=args.no_scope)


if __name__ == "__main__":
    main()
