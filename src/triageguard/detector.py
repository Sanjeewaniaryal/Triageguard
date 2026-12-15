"""SIEM / EDR Detection Engine evaluating JSONL telemetry against declarative Sigma-style rules."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class Alert:
    alert_id: str
    rule_id: str
    title: str
    severity: str
    timestamp: str
    source: str
    host: str
    container: str
    src_ip: str
    iam_principal: str
    mitre_attack: str
    nist_csf: str
    soc2: str
    pci_dss: str
    evidence: str
    event_count: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def load_telemetry(log_path: Path) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def run_detections(log_path: Path, rules_path: Path) -> Dict[str, Any]:
    """Evaluate raw Linux, Container EDR, Firewall, and CloudTrail logs against detection rules."""
    events = load_telemetry(log_path)
    rules = json.loads(rules_path.read_text(encoding="utf-8"))
    alerts: List[Alert] = []
    counter = 1

    for rule in rules:
        mtype = rule["match_type"]
        src_events = [
            e for e in events if e.get("source") == rule["source"] and e.get("event_type") == rule["event_type"]
        ]

        if mtype == "threshold":
            group_field = rule["group_by"]
            threshold = int(rule["threshold"])
            grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for ev in src_events:
                grouped[str(ev.get(group_field, "unknown"))].append(ev)

            for group_val, grp_events in grouped.items():
                if len(grp_events) < threshold:
                    continue
                # Check if the same IP subsequently achieved a successful login!
                followup_success = [
                    e
                    for e in events
                    if e.get("source") == "linux_auth"
                    and e.get("event_type") == "ssh_login_success"
                    and e.get("src_ip") == group_val
                ]
                latest = followup_success[-1] if followup_success else grp_events[-1]
                sev = "CRITICAL" if followup_success else rule["severity"]
                extra = (
                    f" FOLLOWED BY SUCCESSFUL ROOT/SSH LOGIN ({followup_success[-1]['message']})."
                    if followup_success
                    else "."
                )
                alerts.append(
                    Alert(
                        alert_id=f"ALT-{counter:03d}",
                        rule_id=rule["id"],
                        title=rule["title"],
                        severity=sev,
                        timestamp=latest["timestamp"],
                        source=latest["source"],
                        host=latest.get("host", ""),
                        container=latest.get("container", ""),
                        src_ip=group_val,
                        iam_principal=latest.get("iam_principal", ""),
                        mitre_attack=rule["mitre_attack"],
                        nist_csf=rule["nist_csf"],
                        soc2=rule["soc2"],
                        pci_dss=rule["pci_dss"],
                        evidence=f"{len(grp_events)} failed logins from {group_val}{extra}",
                        event_count=len(grp_events) + len(followup_success),
                    )
                )
                counter += 1

        elif mtype == "regex":
            field = rule["field"]
            pattern = rule["pattern"]
            exclude_prefix = rule.get("exclude_internal_src_prefix", "")
            for ev in src_events:
                if exclude_prefix and str(ev.get("src_ip", "")).startswith(exclude_prefix):
                    continue
                if re.search(pattern, str(ev.get(field, "")), re.IGNORECASE):
                    alerts.append(
                        Alert(
                            alert_id=f"ALT-{counter:03d}",
                            rule_id=rule["id"],
                            title=rule["title"],
                            severity=rule["severity"],
                            timestamp=ev["timestamp"],
                            source=ev["source"],
                            host=ev.get("host", ""),
                            container=ev.get("container", ""),
                            src_ip=ev.get("src_ip", ""),
                            iam_principal=ev.get("iam_principal", ""),
                            mitre_attack=rule["mitre_attack"],
                            nist_csf=rule["nist_csf"],
                            soc2=rule["soc2"],
                            pci_dss=rule["pci_dss"],
                            evidence=ev.get("message", str(ev.get(field, ""))),
                        )
                    )
                    counter += 1

        elif mtype == "exact":
            field = rule["field"]
            expected = rule["value"]
            for ev in src_events:
                if ev.get(field) == expected:
                    alerts.append(
                        Alert(
                            alert_id=f"ALT-{counter:03d}",
                            rule_id=rule["id"],
                            title=rule["title"],
                            severity=rule["severity"],
                            timestamp=ev["timestamp"],
                            source=ev["source"],
                            host=ev.get("host", ""),
                            container=ev.get("container", ""),
                            src_ip=ev.get("src_ip", ""),
                            iam_principal=ev.get("iam_principal", ""),
                            mitre_attack=rule["mitre_attack"],
                            nist_csf=rule["nist_csf"],
                            soc2=rule["soc2"],
                            pci_dss=rule["pci_dss"],
                            evidence=ev.get("message", ""),
                        )
                    )
                    counter += 1

        elif mtype == "port_list":
            ports = set(rule["ports"])
            req_action = rule.get("action")
            for ev in src_events:
                if ev.get("dst_port") in ports and (not req_action or ev.get("action") == req_action):
                    alerts.append(
                        Alert(
                            alert_id=f"ALT-{counter:03d}",
                            rule_id=rule["id"],
                            title=rule["title"],
                            severity=rule["severity"],
                            timestamp=ev["timestamp"],
                            source=ev["source"],
                            host=ev.get("host", ""),
                            container=ev.get("container", ""),
                            src_ip=ev.get("src_ip", ""),
                            iam_principal=ev.get("iam_principal", ""),
                            mitre_attack=rule["mitre_attack"],
                            nist_csf=rule["nist_csf"],
                            soc2=rule["soc2"],
                            pci_dss=rule["pci_dss"],
                            evidence=f"{ev.get('message', '')} -> {ev.get('dst_ip')}:{ev.get('dst_port')}",
                        )
                    )
                    counter += 1

    alerts.sort(key=lambda a: a.timestamp)
    return {
        "raw_events_processed": len(events),
        "alerts_fired": len(alerts),
        "noise_events_filtered": len(events) - sum(a.event_count for a in alerts),
        "alerts": [a.to_dict() for a in alerts],
    }
