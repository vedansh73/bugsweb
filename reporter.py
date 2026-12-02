import json
from datetime import datetime, timezone
from pathlib import Path


def save_reports(
    target: str,
    resolved_ips: list[str],
    findings: list[dict],
    out_dir: str = "reports",
) -> tuple[Path, Path]:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    base = f"{target.replace('/', '_')}_{ts}"
    json_path = Path(out_dir) / f"{base}.json"
    md_path = Path(out_dir) / f"{base}.md"

    payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "resolved_ips": resolved_ips,
        "findings_count": len(findings),
        "findings": findings,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        f"# Bug Bounty Assessment Report: {target}",
        f"- **Generated (UTC):** {payload['generated_utc']}",
        f"- **Resolved IPs:** {', '.join(resolved_ips) if resolved_ips else 'N/A'}",
        f"- **Total Candidate Findings:** {len(findings)}",
        "",
    ]
    for idx, f in enumerate(findings, 1):
        lines.extend([
            f"## {idx}. {f['title']} [{f['confidence']}]",
            f"- **URL / Endpoint:** `{f['url']}`",
            f"- **Validation Note:** {f['validation_note']}",
            f"- **Evidence:** {f['evidence']}",
            f"- **Remediation:** {f['remediation']}",
            "",
        ])
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path
