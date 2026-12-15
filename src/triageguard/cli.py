"""CLI & Pipeline Orchestrator for TriageGuard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from triageguard.ai_triage import triage_incidents
from triageguard.correlator import correlate_alerts
from triageguard.dashboard import serve_dashboard
from triageguard.detector import run_detections
from triageguard.remediator import generate_and_verify_remediation
from triageguard.reporting import save_all_reports
from triageguard.scanner import run_full_scan


def run_pipeline(
    target_dir: Path = Path("sample_target"),
    rules_path: Path = Path("rules/detections.json"),
    output_dir: Path = Path("reports"),
    mode: str = "auto",
    model: str = "gemini-2.5-flash",
) -> Dict[str, Any]:
    """Execute the full TriageGuard pipeline end to end."""
    scan_report = run_full_scan(target_dir)
    detection_report = run_detections(target_dir / "logs" / "telemetry.jsonl", rules_path)
    incidents = correlate_alerts(detection_report["alerts"])
    triage_report = triage_incidents(incidents, scan_report, mode=mode, model=model)
    remediation_report = generate_and_verify_remediation(target_dir, output_dir, scan_report)

    bundle = {
        "scan": scan_report,
        "detection": detection_report,
        "triage": triage_report,
        "remediation": remediation_report,
    }
    save_all_reports(bundle, output_dir)
    return bundle


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="triageguard",
        description="TriageGuard: Lean AI-assisted SecOps triage, vulnerability prioritization, and IR pipeline",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run scan, SIEM detection, correlation, AI triage, and fix verification")
    p_run.add_argument("--target", default="sample_target")
    p_run.add_argument("--rules", default="rules/detections.json")
    p_run.add_argument("--output-dir", default="reports")
    p_run.add_argument("--mode", choices=["auto", "deterministic", "gemini"], default="auto")
    p_run.add_argument("--model", default="gemini-2.5-flash")

    p_dash = sub.add_parser("dashboard", help="Launch local TriageGuard web dashboard")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8085)
    p_dash.add_argument("--target", default="sample_target")
    p_dash.add_argument("--rules", default="rules/detections.json")
    p_dash.add_argument("--output-dir", default="reports")
    p_dash.add_argument("--mode", choices=["auto", "deterministic", "gemini"], default="auto")
    p_dash.add_argument("--model", default="gemini-2.5-flash")

    args = parser.parse_args(argv)

    if args.command == "run":
        out = Path(args.output_dir)
        bundle = run_pipeline(
            target_dir=Path(args.target),
            rules_path=Path(args.rules),
            output_dir=out,
            mode=args.mode,
            model=args.model,
        )
        det, tri, rem = bundle["detection"], bundle["triage"], bundle["remediation"]
        print("=== TriageGuard Summary ===")
        print(
            f"  Telemetry : {det['raw_events_processed']} raw events -> "
            f"{det['alerts_fired']} alerts -> {tri['incidents_triaged']} incidents "
            f"({tri['true_positives']} critical intrusion, {tri['noise_suppressed']} blocked noise)"
        )
        print(
            f"  Posture   : {rem['before_total_findings']} findings "
            f"({rem['before_critical']} Critical, {rem['before_kev']} CISA KEV)"
        )
        print(
            f"  After Fix : {rem['after_total_findings']} findings "
            f"(verified_clean={rem['verified_clean']})"
        )
        print(f"  Triage AI : {tri['triage_mode']} ({tri['model']})")
        print(f"  Reports   : {out.resolve()}/INCIDENT_REPORT.md, triageguard.sarif.json, remediated/")
        return 0

    if args.command == "dashboard":
        out = Path(args.output_dir)
        serve_dashboard(
            run_fn=lambda: run_pipeline(
                target_dir=Path(args.target),
                rules_path=Path(args.rules),
                output_dir=out,
                mode=args.mode,
                model=args.model,
            ),
            output_dir=out,
            host=args.host,
            port=args.port,
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
