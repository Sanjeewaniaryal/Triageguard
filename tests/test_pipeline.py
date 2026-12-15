"""End-to-end and component verification tests for TriageGuard."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from triageguard.cli import run_pipeline

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestTriageGuardPipeline(unittest.TestCase):
    def test_full_pipeline_correlation_prioritization_and_remediation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            bundle = run_pipeline(
                target_dir=REPO_ROOT / "sample_target",
                rules_path=REPO_ROOT / "rules" / "detections.json",
                output_dir=out_dir,
                mode="deterministic",
            )

            # 1) Scanner finds container + Terraform + dependency CVEs and ranks CISA KEV #1
            scan = bundle["scan"]
            self.assertEqual(scan["total_findings"], 11)
            self.assertEqual(scan["kev_count"], 1)
            self.assertTrue(scan["findings"][0]["in_cisa_kev"])
            self.assertEqual(scan["findings"][0]["id"], "CVE-2020-14343")

            # 2) SIEM detector filters benign noise (single typo login, backup-bot, healthcheck)
            det = bundle["detection"]
            self.assertEqual(det["raw_events_processed"], 15)
            self.assertEqual(det["alerts_fired"], 6)
            self.assertGreaterEqual(det["noise_events_filtered"], 5)

            # 3) Correlator unifies the 5 intrusion alerts across 4 sources into INC-001
            tri = bundle["triage"]
            self.assertEqual(tri["incidents_triaged"], 2)
            self.assertEqual(tri["true_positives"], 1)
            self.assertEqual(tri["noise_suppressed"], 1)

            inc1 = tri["incidents"][0]
            self.assertEqual(inc1["incident_id"], "INC-001")
            self.assertTrue(inc1["multi_stage"])
            self.assertEqual(inc1["alert_count"], 5)
            self.assertEqual(len(inc1["sources"]), 4)
            self.assertEqual(inc1["triage"]["verdict"], "TRUE_POSITIVE_CRITICAL")
            self.assertGreaterEqual(len(inc1["triage"]["root_cause_links"]), 3)
            self.assertTrue(all(a["requires_human_approval"] for a in inc1["triage"]["containment_actions"]))

            # 4) Closed-loop remediation clears 100% of findings on re-scan
            rem = bundle["remediation"]
            self.assertEqual(rem["before_total_findings"], 11)
            self.assertEqual(rem["after_total_findings"], 0)
            self.assertTrue(rem["verified_clean"])

            # 5) Output artifacts exist and SARIF is valid v2.1.0
            self.assertTrue((out_dir / "INCIDENT_REPORT.md").exists())
            sarif = json.loads((out_dir / "triageguard.sarif.json").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 11)


if __name__ == "__main__":
    unittest.main()
