# TriageGuard — Problem-Driven SecOps Triage, Posture & Incident Response Pipeline

A lean, reproducible **Security Operations (SecOps) and Vulnerability Management pipeline** built in pure Python (with optional **Google Gemini** AI triage and **Trivy** scanning). Zero unnecessary dependencies, zero boilerplate—every module maps directly to a real operational security failure mode.

---

## 1. The Problem

Modern engineering teams run containerized Linux workloads on cloud infrastructure (AWS/GCP), monitored by separate vulnerability scanners, endpoint/container detectors, firewalls, and cloud audit logs. In practice, this architecture breaks down in four specific ways:

1. **Alert Silos & L1 Analyst Fatigue:**
   A single 3-minute container-to-cloud intrusion leaves fragments across *four different logs* (Linux `sshd`, Container EDR, AWS CloudTrail, and Network Firewall), buried inside routine operational noise (health checks, automated backups, single mistyped passwords, and blocked internet port scans). When each alert is reviewed in isolation, analysts drown in noise while the real kill chain goes unseen.
2. **CVSS-Only Vulnerability Prioritization Fails:**
   Dependency and infrastructure scanners dump flat lists of findings sorted only by base CVSS score. Without runtime context—such as whether a CVE is actively exploited (**CISA KEV**), whether the container is **internet-exposed**, or whether it executes as **`root`**—teams waste cycles on low-risk bugs while leaving exploitable paths open.
3. **The Gap Between Detection, Compliance & Remediation:**
   Detecting a misconfiguration or intrusion is only half the job. In regulated environments (**SOC 2**, **PCI-DSS**, **NIST CSF 2.0**), analysts must still tie runtime incidents back to their root-cause infrastructure flaws, document control impact clearly for distributed teams, and hand developers verified code/IaC fixes rather than vague warnings.
4. **Unsafe "Autonomous" AI in Security:**
   Letting an LLM blindly execute firewall blocks or IAM revocations in production introduces outage and hallucination risk. AI adds real SecOps value only when **deterministic engines handle detection and verification**, while AI accelerates **triage, correlation narrative, compliance mapping, and human-approved response drafting**.

---

## 2. The Method Applied

TriageGuard addresses each failure mode with a clear, 5-stage pipeline that separates **deterministic security engineering** from **AI-assisted analysis**:

```mermaid
flowchart LR
    A["Target Stack<br/>(Dockerfile, requirements.txt,<br/>AWS main.tf, 4-Source Logs)"] --> B["1. Posture & KEV Scanner<br/>(Trivy + Native Rules)"]
    A --> C["2. SIEM/EDR Detector<br/>(Sigma-Style Rules)"]
    C --> D["3. Entity-Pivot Correlator<br/>(Container / IP / IAM)"]
    B --> E["4. AI Triage & Compliance<br/>(Gemini + Root-Cause Link +<br/>NIST CSF / SOC 2 / PCI)"]
    D --> E
    E --> F["5. Closed-Loop Remediator<br/>(Human-Gated Containment +<br/>Patched IaC Re-Scan)"]
```

### Stage 1 — Multi-Layer Posture Scanning & Contextual Risk Scoring (`src/triageguard/scanner.py`)
- Audits three layers together: **Container (`Dockerfile`)**, **Cloud IaC (`infra/main.tf`)**, and **Application Dependencies (`requirements.txt`)**, invoking **Trivy** automatically if installed on `PATH` and falling back to deterministic native rules so runs are reproducible anywhere.
- Replaces naive CVSS sorting with an explicit **Contextual Risk Score** capped at `10.0`:
  $$\text{RiskScore} = \min\Big(10.0,\; \text{CVSS} + 2.5 \cdot \mathbb{I}[\text{CISA KEV}] + 1.0 \cdot \mathbb{I}[\text{Internet Exposed}] + 0.5 \cdot \mathbb{I}[\text{Runs as Root}]\Big)$$
- This surfaces actively exploited dependencies (`CVE-2020-14343`) and critical cloud/container exposures above non-exploited noise.

### Stage 2 — Declarative Sigma-Style Detection (`src/triageguard/detector.py`, `rules/detections.json`)
- Evaluates raw multi-source telemetry (`linux_auth`, `container_edr`, `aws_cloudtrail`, `network_fw`) against declarative JSON detection rules supporting **grouped thresholds** (`>= 3` failed SSH logins per IP + follow-up root login verification), **process regexes**, **exact CloudTrail IAM actions**, and **suspicious egress ports**.
- Benign operational traffic (a single user typo, internal Postgres traffic, scheduled backups, health checks) is filtered cleanly before reaching triage.

### Stage 3 — Entity-Pivot Incident Correlation (`src/triageguard/correlator.py`)
- Instead of ticketing each alert separately, the correlator clusters chronological alerts that share an entity pivot (`container:<id>`, `ext_ip:<ip>`, or `iam:<principal>`).
- Result: **15 raw telemetry events → 6 rule alerts → 2 unified incidents**:
  - `INC-001` (**CRITICAL**): Reconstructs the complete 3-minute kill chain (`SSH Brute Force + Root Login → Container Shell & /etc/shadow Read → AWS iam:CreateAccessKey → External S3 Customer Export Read → Outbound C2 Port 4444`).
  - `INC-002` (**LOW**): Isolates a blocked perimeter port scan (`action=DENY`) with zero downstream activity.

### Stage 4 — Constrained AI Triage, Root-Cause Linking & Compliance Mapping (`src/triageguard/ai_triage.py`)
- Uses **Google Gemini** (`gemini-2.5-flash` via `GEMINI_API_KEY`, with a reproducible zero-key deterministic engine when unset) constrained to structured JSON output.
- **Cross-links Runtime to Posture:** Explicitly connects `INC-001`'s live alerts back to the exact scanner findings that made each step possible (`IAC-001`/`CONT-004` exposed SSH → `CONT-002`/`CONT-003` root + hardcoded ENV secret → `IAC-003`/`IAC-002` wildcard IAM + public S3).
- Maps every finding and incident to **MITRE ATT&CK**, **NIST CSF 2.0** (`Identify`, `Protect`, `Detect`, `Respond`, `Recover`), **SOC 2** (`CC6.1`, `CC6.2`, `CC6.6`, `CC7.1`, `CC7.2`, `CC8.1`), and **PCI-DSS**.
- Enforces a **human-in-the-loop gate** (`requires_human_approval: true`) on every containment command (`docker network disconnect`, `aws iam update-access-key`, NACL block) rather than auto-mutating production.

### Stage 5 — Closed-Loop Remediation Verification (`src/triageguard/remediator.py`)
- Rather than stopping at recommendations, TriageGuard generates hardened replacements for `Dockerfile`, `requirements.txt`, and `infra/main.tf` with unified diffs, writes them to `reports/remediated/`, and **re-runs the exact same scanner** to objectively verify that all findings are eliminated.

---

## 3. Verified Reproducible Results

Running the full pipeline on the included target stack produces:

| Metric | Before TriageGuard | After TriageGuard |
| :--- | :---: | :---: |
| **Alert Noise Reduction** | 15 raw events across 4 tools | **2 correlated incidents** (1 confirmed intrusion, 1 auto-closed blocked noise) |
| **Posture & CVE Findings** | **11 findings** (6 Critical, 1 CISA KEV) | **0 findings** (`verified_clean=True` on automated re-scan) |
| **Compliance & IR Output** | Manual spreadsheets & scattered logs | Auto-generated `INCIDENT_REPORT.md`, `IR_PLAYBOOKS.md`, and **SARIF v2.1.0** |

---

## 4. Reproduce in 10 Seconds

### Run the Full End-to-End Pipeline (Zero Dependencies, No API Key Required)
```bash
PYTHONPATH=src python3 -m triageguard run --mode deterministic
```
Outputs generated in `reports/`:
- `reports/INCIDENT_REPORT.md` — Executive triage report, kill-chain timeline, root-cause links, and diffs
- `reports/triageguard.sarif.json` — SARIF v2.1.0 report for CI/CD & GitHub Security
- `reports/remediated/` — Hardened `Dockerfile`, `requirements.txt`, and `infra/main.tf`

### Run with Live Google Gemini AI Triage
```bash
export GEMINI_API_KEY="your-gemini-api-key"
PYTHONPATH=src python3 -m triageguard run --mode gemini --model gemini-2.5-flash
```

### Launch the Local SecOps Web Dashboard
```bash
PYTHONPATH=src python3 -m triageguard dashboard --port 8085
```
Open `http://127.0.0.1:8085` to inspect correlated incidents, prioritized KEV/IaC findings, human-gated containment commands, and verified remediation diffs.

### Run Automated Verification Tests
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### Run via Docker
```bash
docker build -t triageguard .
docker run -p 8085:8085 -e GEMINI_API_KEY="$GEMINI_API_KEY" triageguard
```

---

## 5. Minimal Project Structure

```text
triageguard/
├── README.md                    # Problem statement, methodology, and reproducible results
├── IR_PLAYBOOKS.md              # Standardized NIST CSF 2.0 & SOC 2 response playbooks
├── sample_target/               # Vulnerable Dockerfile, requirements.txt, AWS main.tf, 4-source JSONL logs
├── rules/detections.json        # Declarative Sigma-style detection rules (MITRE / NIST / SOC 2 / PCI)
├── src/triageguard/
│   ├── scanner.py               # Trivy + native container/IaC/CVE scanner + CISA KEV context scorer
│   ├── detector.py              # Multi-source SIEM/EDR rule engine
│   ├── correlator.py            # Entity-pivot incident timeline correlator
│   ├── ai_triage.py             # Gemini AI triage & compliance mapper (with zero-key fallback)
│   ├── remediator.py            # Generates patched configs + unified diffs + automated re-scan proof
│   ├── reporting.py             # Exports INCIDENT_REPORT.md & SARIF v2.1.0
│   ├── dashboard.py             # Minimal local SecOps web UI
│   └── cli.py                   # CLI entrypoint (`run`, `dashboard`)
└── tests/test_pipeline.py       # End-to-end automated verification tests
```
