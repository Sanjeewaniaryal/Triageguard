# Incident Response Playbooks (NIST CSF 2.0 & SOC 2 Aligned)

These concise operational runbooks define the human-in-the-loop response procedure executed after TriageGuard flags a confirmed True Positive.

---

## Playbook 1: Container-to-Cloud Credential Compromise (`INC-001`)
**Triggers:** `SIG-001` (SSH brute force + login) + `SIG-002` (container shell/secret read) + `SIG-003` (`iam:CreateAccessKey`) + `SIG-005` (C2 egress)
**Frameworks:** NIST CSF `DE.CM-01`, `DE.CM-09`, `RS.MI-01`, `RC.RP-03` | SOC 2 `CC6.1`, `CC6.6`, `CC7.2` | PCI-DSS `Req 1.3`, `Req 7.2`, `Req 10.2`

1. **Triage & Confirm (Detect — `DE.AE-02`):**
   - Validate correlated timeline across Linux auth, container runtime, CloudTrail, and firewall logs.
   - Preserve volatile evidence (container logs, `/proc` snapshot, CloudTrail event IDs) before terminating the workload.
2. **Contain — Human Approval Required (Respond — `RS.MI-01`):**
   - Disconnect compromised container from production network (`docker network disconnect prod-net <container>`).
   - Deactivate newly created rogue IAM access keys and revoke active STS sessions (`aws iam update-access-key --status Inactive`).
   - Block source IP and C2 destination IP at network ACL / firewall boundary.
3. **Eradicate & Patch Root Cause (Protect — `PR.AA-05`, `PR.IR-01`):**
   - Remove port `22` from `0.0.0.0/0` in Terraform Security Groups; enforce bastion/VPN or AWS SSM.
   - Replace wildcard IAM `Action: "*"` with least-privilege scoped permissions.
   - Remove hardcoded secrets from `Dockerfile`, run as non-root `USER`, and rotate all exposed secrets.
4. **Recover & Verify (Recover — `RC.RP-03`):**
   - Re-scan patched container & IaC configs with TriageGuard/Trivy to verify `0` critical/KEV findings before redeploying.
   - Publish post-incident report (`INCIDENT_REPORT.md`) with compliance impact for SOC 2 audit evidence.

---

## Playbook 2: Perimeter Port Scan — Already Blocked (`INC-002`)
**Triggers:** `SIG-006` (`inbound_scan`, firewall `action=DENY`)
**Frameworks:** NIST CSF `DE.CM-01`, `RS.AN-03` | SOC 2 `CC6.6`

1. **Verify Zero Follow-Up Activity:** Confirm correlator found no matching host, container, or IAM events from the scanner IP.
2. **Auto-Deprioritize:** Record source IP in watchlist and close without paging on-call analysts.
