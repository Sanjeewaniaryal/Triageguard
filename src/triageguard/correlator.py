"""Multi-Source Incident Correlator.

Method:
  Links disconnected alerts across Linux auth, Container EDR, AWS CloudTrail,
  and Network Firewall into unified Incidents whenever they share an entity
  pivot (affected container, external source IP, or AWS IAM principal).
  This eliminates L1 alert silos and reconstructs the true kill chain.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _entities_for_alert(alert: Dict[str, Any]) -> Set[str]:
    entities: Set[str] = set()
    if alert.get("container"):
        entities.add(f"container:{alert['container']}")
    src_ip = str(alert.get("src_ip", ""))
    if src_ip and not src_ip.startswith("10."):
        entities.add(f"ext_ip:{src_ip}")
    if alert.get("iam_principal"):
        entities.add(f"iam:{alert['iam_principal']}")
    return entities


def correlate_alerts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Group related alerts into chronological multi-stage Incidents using entity pivots."""
    clusters: List[Dict[str, Any]] = []

    for alert in sorted(alerts, key=lambda a: a["timestamp"]):
        alert_entities = _entities_for_alert(alert)
        matched = None
        for cluster in clusters:
            if cluster["entities"] & alert_entities:
                matched = cluster
                break
        if matched is None:
            clusters.append({"entities": set(alert_entities), "alerts": [alert]})
        else:
            matched["entities"].update(alert_entities)
            matched["alerts"].append(alert)

    # Sort clusters by highest severity then alert count
    clusters.sort(
        key=lambda c: (max(SEV_ORDER.get(a["severity"], 0) for a in c["alerts"]), len(c["alerts"])),
        reverse=True,
    )

    incidents: List[Dict[str, Any]] = []
    for idx, cluster in enumerate(clusters, start=1):
        c_alerts = cluster["alerts"]
        max_sev = max(c_alerts, key=lambda a: SEV_ORDER.get(a["severity"], 0))["severity"]
        sources = sorted({a["source"] for a in c_alerts})
        mitre = list(dict.fromkeys(a["mitre_attack"] for a in c_alerts))
        nist = list(dict.fromkeys(a["nist_csf"] for a in c_alerts))
        soc2 = list(dict.fromkeys(a["soc2"] for a in c_alerts))
        pci = list(dict.fromkeys(a["pci_dss"] for a in c_alerts))

        is_multi_stage = len(c_alerts) >= 2 and len(sources) >= 2
        title = (
            f"Multi-Stage Container-to-Cloud Intrusion ({', '.join(sources)})"
            if is_multi_stage
            else c_alerts[0]["title"]
        )
        incidents.append(
            {
                "incident_id": f"INC-{idx:03d}",
                "title": title,
                "severity": max_sev,
                "multi_stage": is_multi_stage,
                "start_time": c_alerts[0]["timestamp"],
                "end_time": c_alerts[-1]["timestamp"],
                "sources": sources,
                "pivots": sorted(cluster["entities"]),
                "alert_count": len(c_alerts),
                "mitre_attack": mitre,
                "nist_csf": nist,
                "soc2": soc2,
                "pci_dss": pci,
                "timeline": c_alerts,
            }
        )

    return incidents
