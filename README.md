# SentinelTrace-DFIR

**Enterprise Digital Forensics, Incident Response (DFIR), and SOC Threat Hunting Workbench**

SentinelTrace-DFIR is an end-to-end defensive security engineering platform that ingests multi-source enterprise telemetry, enforces SHA-256 Chain of Custody in SQLite before parsing, correlates cross-platform attacker activity with MITRE ATT&CK and Cyber Kill Chain mappings, performs static phishing/malware triage and Scapy PCAP beacon analysis, generates automated SOAR containment playbooks, and exports audit-ready **NIST SP 800-61** incident reports.

---

## Problem Statement

Modern enterprise intrusions span email gateways, Windows endpoints, Linux servers, cloud identity control planes, and perimeter networks. SOC analysts and DFIR responders routinely face three operational bottlenecks:

1. **Telemetry Fragmentation:** Email headers (`.eml`), Windows Security/Sysmon logs, KAPE triage artifacts, Linux `auth.log`, cloud audit trails, and `.pcap` captures reside in siloed formats with inconsistent timestamps and schemas.
2. **Evidence Integrity & Epistemic Drift:** Ad-hoc triage scripts frequently parse files without cryptographic Chain-of-Custody tracking and conflate verified forensic facts with unconfirmed analytical inferences.
3. **Slow Containment & Reporting:** Translating raw detections into prioritized, reversible containment actions and standardized NIST SP 800-61 executive/technical reports creates critical response delays.

SentinelTrace-DFIR solves these challenges with a unified, deterministic, strictly defensive Python workbench.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Sources["Synthetic Multi-Source Telemetry"]
        EML["Phishing (.eml)"]
        WIN["Windows & Sysmon (.csv)"]
        KAPE["KAPE Triage (.json)"]
        LNX["Linux auth.log"]
        CLD["Cloud Audit (.json)"]
        PCAP["Network (.pcap)"]
    end

    subgraph Custody["Chain of Custody"]
        LOCKER["Evidence Locker (SHA-256 + SQLite)"]
    end

    subgraph Engines["Forensic & Detection Engines"]
        PHISH["Static Phishing & CyberChef Decoder"]
        SIEM["SIEM Correlation & KQL/SPL Engine"]
        NET["Scapy PCAP & Beacon Analyzer"]
        TI["Offline Threat Intel JSON"]
    end

    subgraph Response["Response & Reporting"]
        SOAR["SOAR Playbook Engine (MITRE-Triggered)"]
        NIST["NIST SP 800-61 Report (MD + JSON)"]
        UI["Streamlit SOC Analyst Workbench"]
    end

    Sources --> LOCKER
    LOCKER --> PHISH
    LOCKER --> SIEM
    LOCKER --> NET
    TI --> PHISH
    TI --> SIEM
    TI --> NET
    PHISH --> SOAR
    SIEM --> SOAR
    NET --> SOAR
    PHISH --> NIST
    SIEM --> NIST
    NET --> NIST
    SOAR --> NIST
    NIST --> UI
    SIEM --> UI
```

---

## DFIR & SOC Competency Mapping

| Competency Area | Enterprise / Advisory Skill Alignment | SentinelTrace-DFIR Implementation |
|---|---|---|
| **Evidence Handling & Governance** | Forensic Chain of Custody, non-repudiation, auditability | `EvidenceLocker` hashes every raw file (SHA-256) and logs immutable custody & verification audits in SQLite before parsing |
| **Endpoint & Log Forensics** | Windows Event Log & Sysmon triage, KAPE artifact correlation, Linux log analysis | Normalizes Security IDs (`4624`, `4625`, `4672`, `4688`, `4698`, `7045`), Sysmon (`1`, `3`, `11`, `13`), KAPE JSON, `auth.log`, and Cloud audit logs |
| **Threat Hunting & SIEM Engineering** | KQL/SPL-style querying, MITRE ATT&CK & Cyber Kill Chain mapping | Safe KQL/SPL query parser (`search_events`) and deterministic multi-stage correlation rules separating `CONFIRMED_FINDING` vs. `HYPOTHESIS` |
| **Email & Static Malware Triage** | Header forensics, deobfuscation, safe IOC handling | SPF/DKIM/DMARC & Reply-To spoofing checks, magic-byte inspection, multi-layer Base64/UTF-16LE/Hex/URL/XOR decoder, automatic `hxxp://` & `[.]` defanging |
| **Network Forensics** | Packet inspection, C2 beacon cadence & DNS tunneling detection | Scapy PCAP dissector computing DNS label Shannon entropy and TCP SYN inter-arrival jitter (`CV`) to flag periodic beacons |
| **Incident Response & SOAR** | NIST SP 800-61 lifecycle, containment & eradication playbooks | MITRE-mapped reversible containment playbooks and 7-section NIST SP 800-61 Markdown/JSON report generator |

---

## Key Capabilities

- **Strict Epistemic Separation (`CONFIRMED_FINDING` vs. `HYPOTHESIS`):** Every finding and timeline entry explicitly distinguishes deterministic log/packet evidence from analytical inference requiring additional triage.
- **Chain-of-Custody Enforcement:** Read-only artifact ingestion with SHA-256 verification and tamper/missing detection (`INTACT`, `TAMPERED`, `MISSING`).
- **Static-Only Triage & CyberChef Decoder:** Inspects magic bytes, extracts printable strings, and decodes Base64, UTF-16LE PowerShell `-EncodedCommand`, Hex, URL-encoding, and single-byte XOR without ever executing untrusted payloads.
- **Offline Threat Intelligence:** Deterministic IOC enrichment via local JSON feeds (`data/threat_intel_offline.json`) requiring zero live external API keys.
- **Interactive SOC Workbench (`Streamlit`):** Executive KPI dashboard, KQL/SPL hunting console, MITRE ATT&CK breakdown, live CyberChef decoder, Scapy beacon visualizer, and one-click NIST SP 800-61 report export.

---

## Quickstart Setup

### 1. Create Virtual Environment & Install Dependencies

```bash
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux/macOS:
# source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure Environment (Optional)

```bash
cp .env.example .env
```

All workflows run out-of-the-box with offline JSON threat intelligence; no external API keys are required.

### 3. Run the End-to-End DFIR Pipeline

```bash
python -m src.main
```

This registers raw evidence in `reports/evidence_custody.db`, correlates all telemetry sources, triggers SOAR playbooks, and writes:
- `reports/incident_report.md`
- `reports/incident_report.json`

### 4. Launch the Streamlit SOC Analyst Workbench

```bash
streamlit run src/dashboard/app.py
```

The workbench sidebar provides two operational modes:
- **Demo Case (`CASE-2026-001`):** Loads the built-in 5-stage multi-source intrusion dataset for walkthroughs and detection demonstrations.
- **Live Evidence Upload (Client Triage):** Allows analysts or clients to upload custom `.csv` (Windows/Sysmon), `.log` (Linux `auth.log`), `.eml` (suspicious email), `.pcap` (network capture), or `.json` (Cloud/KAPE) files directly in the browser, enter a custom **Case ID** and **Lead Analyst Name**, and execute the full SHA-256 Evidence Locker, correlation, SOAR playbook, and NIST SP 800-61 report export pipeline live.

### 5. Launch the FastAPI Automation Service

```bash
uvicorn src.api.server:app --host 127.0.0.1 --port 8000
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

#### Automation Endpoints & `curl` Examples

- **Health & Loaded Detection Rules (`GET /health`):**
  ```bash
  curl -s http://127.0.0.1:8000/health
  ```
- **Run Automated End-to-End Triage (`POST /api/v1/triage/run`):**
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/v1/triage/run \
    -H "Content-Type: application/json" \
    -d '{"case_id": "CASE-2026-001", "analyst_name": "SOC-Automation"}'
  ```
- **Execute KQL/SPL Threat Hunt (`POST /api/v1/hunt/kql`):**
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/v1/hunt/kql \
    -H "Content-Type: application/json" \
    -d '{"case_id": "CASE-2026-001", "query": "event_code == '\''4688'\'' AND user contains '\''evance'\''"}'
  ```
- **Verify SQLite Chain-of-Custody Integrity (`GET /api/v1/evidence/verify`):**
  ```bash
  curl -s "http://127.0.0.1:8000/api/v1/evidence/verify?case_id=CASE-2026-001"
  ```

### 6. Run the Automated Test Suite

```bash
pytest -v
```

---

## Sample Investigation Findings (`CASE-2026-001`)

Running the pipeline against the synthetic 5-stage intrusion dataset (`python -m src.main`) produces:

- **Evidence Locker Integrity:** `6/6 INTACT`
- **Normalized SIEM Events:** `40` across Windows Security/Sysmon, Linux `auth.log`, Cloud Audit, and KAPE triage
- **Confirmed Findings (`CONFIRMED_FINDING`):** `11`
  - `EML-001` / `EML-002`: Spoofed `Reply-To`, `SPF=fail`, `DKIM=fail`, `DMARC=fail`, and Base64/Hex-encoded staging URLs (`T1566.001`, `T1027`)
  - `SIEM-001`: Windows brute force (`4625` x6) followed by privileged RDP logon (`4624`, `4672`) from `192[.]0[.]2[.]88` (`T1110.001`)
  - `SIEM-002`: Encoded PowerShell (`-EncodedCommand`) spawned by `OUTLOOK.EXE` (`4688`, Sysmon `1`) (`T1059.001`)
  - `SIEM-003`: Multi-mechanism persistence via Scheduled Task (`4698`), Service (`7045`), Registry Run key (Sysmon `13`), and Temp binary drop (Sysmon `11`) corroborated by KAPE (`T1053.005`)
  - `SIEM-004`: SMB lateral movement (`net.exe` -> `\\WS-ENG-019\ADMIN$`, Sysmon `3`, Event `4624`) (`T1021.002`)
  - `SIEM-006`: Linux SSH brute force -> `svc_deploy` compromise, unauthorized `sudo`, and backdoor user `backup_adm` (`T1548.003`)
  - `SIEM-007`: Entra ID MFA-bypassed sign-in, Exchange `New-InboxRule` forwarding, and AWS `CreateAccessKey` (`T1114.003`)
  - `SIEM-008` / `PCAP-001` / `PCAP-002`: Periodic 60s low-jitter HTTP C2 beacons to `203[.]0[.]113[.]99:8080` (`T1071.001`) and 6 high-entropy hex-encoded DNS tunneling queries (`T1048.003`)
- **Analytical Hypotheses (`HYPOTHESIS`):** `4` (including unverified execution state on `WS-ENG-019` and cross-platform operator attribution)
- **SOAR Playbooks Triggered:** `14` reversible containment, eradication, and triage verification playbooks

---

## Project Structure

```text
SentinelTrace-DFIR/
├── data/                         # 100% synthetic telemetry & offline TI feed
├── reports/                      # Generated NIST SP 800-61 reports & custody DB
├── screenshots/                  # Workbench screenshots
├── src/
│   ├── api/server.py             # FastAPI REST SOC automation service
│   ├── dashboard/app.py          # Streamlit SOC Analyst Workbench (Demo + Live Upload)
│   ├── detectors/                # SIEM normalization, correlation & KQL engine
│   ├── forensics/                # Evidence Locker, static triage & PCAP analyzer
│   ├── reporting/                # NIST SP 800-61 Markdown & JSON generators
│   ├── soar/                     # MITRE-mapped SOAR containment playbooks
│   ├── utils/                    # Synthetic generator, IOC defanging & schemas
│   └── main.py                   # End-to-end CLI pipeline orchestrator
├── tests/                        # Pytest unit & integration suite
├── .env.example
├── .gitignore
├── pyproject.toml
└── requirements.txt
```

---

## Future Roadmap

- **Webhook & SIEM Push Integrations:** Stream real-time alerts from FastAPI endpoints directly to Slack, Microsoft Sentinel, or Splunk HEC.
- **YARA & Sigma Rule Support:** Import community Sigma detection rules and static YARA signatures alongside built-in correlation logic.
- **EVTX & PCAPNG Native Support:** Extend ingestion to raw binary `.evtx` files via `python-evtx` and multi-interface `.pcapng` streams.
- **Automated Memory Artifact Ingestion:** Integrate Volatility3 JSON plugin outputs into the KAPE/endpoint correlation timeline.

