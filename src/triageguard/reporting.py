"""Report Exporters: Executive INCIDENT_REPORT.md and SARIF v2.1.0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List


def export_sarif(scan_report: Dict[str, Any]) -> Dict[str, Any]:
    """Export vulnerability & cloud misconfiguration findings in SARIF v2.1.0 format."""
    rules: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []

    for f in scan_report.get("findings") or []:
        rules.append(
            {
                "id": f["id"],
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "properties": {
                    "tags": ["security", f["category"], f["nist_csf"], f["soc2"], f["pci_dss"]],
                    "security-severity": str(f["contextual_risk_score"]),
                },
            }
        )
        results.append(
            {
                "ruleId": f["id"],
                "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
                "message": {"text": f"{f['evidence']} Remediation: {f['remediation_hint']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TriageGuard",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def export_incident_markdown(bundle: Dict[str, Any]) -> str:
    """Generate a clear, distributed-team-ready Executive Incident & Posture Report."""
    det = bundle["detection"]
    tri = bundle["triage"]
    scan = bundle["scan"]
    rem = bundle["remediation"]

    lines: List[str] = [
        "# TriageGuard — Incident Triage & Cloud Posture Report",
        "",
        "## 1. Executive Summary",
        f"- **Raw Telemetry Processed:** {det['raw_events_processed']} multi-source events (Linux Auth, Container EDR, Network Firewall, AWS CloudTrail)",
        f"- **Noise Reduction:** {det['raw_events_processed']} raw events → **{det['alerts_fired']} alerts** → **{tri['incidents_triaged']} correlated incidents** (**{tri['true_positives']} confirmed critical intrusion**, **{tri['noise_suppressed']} blocked noise auto-closed**)",
        f"- **Posture & Vulnerability Scan:** {scan['total_findings']} findings ({scan['critical_count']} Critical, {scan['kev_count']} CISA KEV actively exploited)",
        f"- **Verified Remediation:** Re-scanning TriageGuard's patched Dockerfile, requirements.txt, and Terraform reduced findings from **{rem['before_total_findings']} → {rem['after_total_findings']}** (Verified Clean: `{rem['verified_clean']}`)",
        "",
        "## 2. Correlated Security Incidents",
        "",
    ]

    for inc in tri["incidents"]:
        t = inc["triage"]
        lines.extend(
            [
                f"### {inc['incident_id']}: {inc['title']} (`{t['verdict']}`)",
                f"- **Time Window:** `{inc['start_time']}` → `{inc['end_time']}`",
                f"- **Severity / Confidence:** **{inc['severity']}** ({t['confidence']})",
                f"- **Entity Pivots:** `{', '.join(inc['pivots'])}`",
                f"- **MITRE ATT&CK:** {', '.join(inc['mitre_attack'])}",
                f"- **Compliance Impact:** NIST CSF `{', '.join(inc['nist_csf'])}` | SOC 2 `{', '.join(inc['soc2'])}` | PCI-DSS `{', '.join(inc['pci_dss'])}`",
                "",
                f"**Analyst Summary:** {t['executive_summary']}",
                "",
            ]
        )
        if t.get("root_cause_links"):
            lines.append("**Root-Cause Infrastructure Links (Posture → Runtime):**")
            for link in t["root_cause_links"]:
                lines.append(f"- {link}")
            lines.append("")

        lines.append("**Chronological Kill-Chain Timeline:**")
        for ev in inc["timeline"]:
            lines.append(f"1. `{ev['timestamp']}` [{ev['source']}] **{ev['title']}** — {ev['evidence']}")
        lines.append("")

        lines.append("**Recommended Containment Plan (Human-Approval Gated):**")
        for step in t.get("containment_actions") or []:
            gate = "REQUIRES APPROVAL" if step.get("requires_human_approval") else "AUTO-SAFE"
            lines.append(f"- Step {step['step']} (`{gate}`): {step['action']}  \n  `{step['command']}`")
        lines.append("")

    lines.extend(
        [
            "## 3. Contextual Vulnerability & Cloud Posture Prioritization",
            "",
            "| ID | Category | Severity | CVSS | CISA KEV | Context Risk | NIST CSF | SOC 2 | Remediation |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- | :--- |",
        ]
    )
    for f in scan["findings"]:
        kev = "YES" if f["in_cisa_kev"] else "No"
        lines.append(
            f"| `{f['id']}` | {f['category']} | **{f['severity']}** | {f['cvss']} | **{kev}** "
            f"| **{f['contextual_risk_score']}** | {f['nist_csf'].split(' ')[0]} | {f['soc2'].split(' ')[0]} | {f['remediation_hint']} |"
        )

    lines.extend(["", "## 4. Verified Remediation Diffs (Before → After Re-Scan)", ""])
    for fname, diff_text in rem["diffs"].items():
        lines.append(f"### `{fname}`")
        lines.append("```diff")
        lines.append(diff_text.rstrip())
        lines.append("```")
        lines.append("")

    return "\n".join(lines)


def save_all_reports(bundle: Dict[str, Any], output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "triage_result.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    (output_dir / "INCIDENT_REPORT.md").write_text(export_incident_markdown(bundle), encoding="utf-8")
    (output_dir / "triageguard.sarif.json").write_text(
        json.dumps(export_sarif(bundle["scan"]), indent=2), encoding="utf-8"
    )
