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

    actionable = [f for f in findings if not f.get("likely_false_positive")]
    payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "resolved_ips": resolved_ips,
        "total_findings": len(findings),
        "actionable_candidates": len(actionable),
        "findings": findings,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        f"# Security Assessment Report: {target}",
        f"- **Generated (UTC):** {payload['generated_utc']}",
        f"- **Resolved IPs:** {', '.join(resolved_ips) if resolved_ips else 'N/A'}",
        f"- **Total Signals:** {len(findings)} | **Actionable Candidates:** {len(actionable)}",
        "",
    ]
    for idx, f in enumerate(findings, 1):
        fp_tag = "Likely False-Positive / Noise" if f.get("likely_false_positive") else "Candidate Signal (Verify Impact)"
        lines.extend([
            f"## {idx}. {f['title']} [{f['severity']} | {fp_tag}]",
            f"- **Target / Endpoint:** `{f['url']}`",
            f"- **Why It Triggered / Validation:** {f['validation_note']}",
            f"- **Evidence:** {f['evidence']}",
            f"- **How to Confirm Valid Bug:** {f['verification_steps']}",
            f"- **Remediation:** {f['remediation']}",
            "",
        ])
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path
