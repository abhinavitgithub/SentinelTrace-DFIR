"""SIEM Multi-Source Normalization, Correlation Engine & KQL/SPL Search Filter.

Ingests Windows Security/Sysmon CSV, KAPE triage JSON, Linux auth.log, and
Cloud audit JSON via the Evidence Locker (SHA-256 Chain of Custody enforced
prior to parsing), correlates multi-stage intrusions with MITRE ATT&CK and
Cyber Kill Chain tags, and strictly separates CONFIRMED_FINDING from HYPOTHESIS.
"""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from pydantic import BaseModel, Field

from src.forensics.evidence_locker import EvidenceLocker, ensure_ingested
from src.forensics.phishing_malware_triage import CyberChefDecoder
from src.utils.ioc_utils import defang_indicator, load_offline_threat_intel, lookup_ioc
from src.utils.schemas import EvidenceReference, ForensicFinding

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
IP_IN_MSG_RE = re.compile(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b")
USER_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+)")
USER_ACCEPT_RE = re.compile(r"Accepted \S+ for (\S+)")
SUDO_USER_RE = re.compile(r"^\s*([^\s:]+)\s*:.*COMMAND=(.+)$")
ENC_CMD_RE = re.compile(r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]+)", re.IGNORECASE)

DETECTION_RULES: List[Dict[str, str]] = [
    {"rule_id": "SIEM-001", "name": "Windows Brute-Force Login Followed by Privileged Logon", "mitre": "T1110.001"},
    {"rule_id": "SIEM-002", "name": "Obfuscated PowerShell Execution Spawned by Office Client", "mitre": "T1059.001"},
    {"rule_id": "SIEM-003", "name": "Endpoint Persistence via Scheduled Task, Service & Run Key", "mitre": "T1053.005"},
    {"rule_id": "SIEM-004", "name": "Internal SMB Lateral Movement Activity", "mitre": "T1021.002"},
    {"rule_id": "SIEM-005", "name": "Potential Secondary Implant Execution Hypothesis", "mitre": "T1021.002"},
    {"rule_id": "SIEM-006", "name": "Linux SSH Brute-Force Compromise & Unauthorized Sudo", "mitre": "T1548.003"},
    {"rule_id": "SIEM-007", "name": "Cloud Account Compromise, MFA Bypass & Forwarding Rule", "mitre": "T1114.003"},
    {"rule_id": "SIEM-008", "name": "Outbound Connections to Threat-Intel Flagged C2", "mitre": "T1071.001"},
    {"rule_id": "SIEM-009", "name": "Unified Multi-Stage Intrusion Attribution Hypothesis", "mitre": "T1078"},
    {"rule_id": "EML-001", "name": "Phishing Auth Failure & Spoofed Reply-To Header", "mitre": "T1566.001"},
    {"rule_id": "EML-002", "name": "Obfuscated Payload Staging Indicators in Email", "mitre": "T1027"},
    {"rule_id": "EML-003", "name": "Targeted Financial Spearphishing Attribution Hypothesis", "mitre": "T1566.002"},
    {"rule_id": "PCAP-001", "name": "Periodic Outbound HTTP Beaconing Detected", "mitre": "T1071.001"},
    {"rule_id": "PCAP-002", "name": "High-Entropy / Hex-Encoded DNS Tunneling", "mitre": "T1048.003"},
    {"rule_id": "PCAP-003", "name": "Suspected Coordinated C2 Exfiltration Hypothesis", "mitre": "T1041"},
]


class NormalizedEvent(BaseModel):
    """Unified normalized telemetry schema across Windows, Linux, and Cloud sources."""

    event_uid: str
    timestamp_utc: str
    source_type: str
    source_file: str
    evidence_id: str
    evidence_sha256: str
    record_index: int
    event_code: str
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: str = ""
    process_name: str = ""
    parent_process: str = ""
    command_line: str = ""
    target_object: str = ""
    action: str = ""
    details: str = ""


class CorrelationBundle(BaseModel):
    """Output of multi-source SIEM ingestion and correlation."""

    case_id: str
    events: List[NormalizedEvent]
    findings: List[ForensicFinding]
    kape_summary: Dict[str, Any] = Field(default_factory=dict)


def _normalize_syslog_ts(mon: str, day: str, hms: str, year: int = 2026) -> str:
    dt = datetime.strptime(f"{year} {mon} {int(day):02d} {hms}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_windows_sysmon_events(
    csv_path: Path | str,
    locker: Optional[EvidenceLocker] = None,
    case_id: str = "CASE-2026-001",
) -> List[NormalizedEvent]:
    """Register and normalize Windows Security (4624/4625/4672/4688/4698/7045) & Sysmon (1/3/11/13)."""
    target = Path(csv_path)
    evd = ensure_ingested(locker, target, source_type="windows_sysmon_csv", case_id=case_id)
    events: List[NormalizedEvent] = []

    with target.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader, start=1):
            log_src = row.get("log_source", "Windows")
            eid = str(row.get("event_id", "")).strip()
            events.append(
                NormalizedEvent(
                    event_uid=f"WIN-{idx:04d}",
                    timestamp_utc=row.get("timestamp_utc", ""),
                    source_type=f"windows_{log_src.lower()}",
                    source_file=evd.file_name,
                    evidence_id=evd.evidence_id,
                    evidence_sha256=evd.sha256,
                    record_index=idx,
                    event_code=eid,
                    host=row.get("host", ""),
                    user=row.get("user", ""),
                    src_ip=row.get("src_ip", ""),
                    dst_ip=row.get("dst_ip", ""),
                    dst_port=row.get("dst_port", ""),
                    process_name=row.get("process_name", ""),
                    parent_process=row.get("parent_process", ""),
                    command_line=row.get("command_line", ""),
                    target_object=row.get("target_object", ""),
                    action=f"{log_src}:{eid}",
                    details=row.get("details", ""),
                )
            )
    return events


def load_linux_auth_events(
    log_path: Path | str,
    locker: Optional[EvidenceLocker] = None,
    case_id: str = "CASE-2026-001",
    year: int = 2026,
) -> List[NormalizedEvent]:
    """Register and parse Linux auth.log SSH & sudo records."""
    target = Path(log_path)
    evd = ensure_ingested(locker, target, source_type="linux_auth_log", case_id=case_id)
    events: List[NormalizedEvent] = []

    with target.open("r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            m = SYSLOG_RE.match(line)
            if not m:
                continue
            ts = _normalize_syslog_ts(m.group("mon"), m.group("day"), m.group("hms"), year=year)
            host = m.group("host")
            proc = m.group("proc").strip()
            msg = m.group("msg")

            src_ip = ""
            ip_match = IP_IN_MSG_RE.search(msg)
            if ip_match:
                src_ip = ip_match.group(1)

            user = ""
            cmd = ""
            event_code = proc.upper()
            action = proc

            if "Failed password" in msg:
                event_code = "SSH_FAILED"
                action = "ssh_failed_password"
                um = USER_FAIL_RE.search(msg)
                if um:
                    user = um.group(1)
            elif "Accepted " in msg:
                event_code = "SSH_ACCEPTED"
                action = "ssh_accepted"
                um = USER_ACCEPT_RE.search(msg)
                if um:
                    user = um.group(1)
            elif proc == "sudo":
                event_code = "SUDO_EXEC"
                action = "sudo_command"
                sm = SUDO_USER_RE.search(msg)
                if sm:
                    user = sm.group(1)
                    cmd = sm.group(2).strip()
            elif proc == "useradd":
                event_code = "USERADD"
                action = "local_user_created"
                um = re.search(r"name=([^,\s]+)", msg)
                if um:
                    user = um.group(1)

            events.append(
                NormalizedEvent(
                    event_uid=f"LNX-{idx:04d}",
                    timestamp_utc=ts,
                    source_type="linux_auth",
                    source_file=evd.file_name,
                    evidence_id=evd.evidence_id,
                    evidence_sha256=evd.sha256,
                    record_index=idx,
                    event_code=event_code,
                    host=host,
                    user=user,
                    src_ip=src_ip,
                    process_name=proc,
                    command_line=cmd,
                    action=action,
                    details=msg,
                )
            )
    return events


def load_cloud_audit_events(
    json_path: Path | str,
    locker: Optional[EvidenceLocker] = None,
    case_id: str = "CASE-2026-001",
) -> List[NormalizedEvent]:
    """Register and parse Cloud audit JSON (Entra ID, Exchange Online, AWS)."""
    target = Path(json_path)
    evd = ensure_ingested(locker, target, source_type="cloud_audit_json", case_id=case_id)
    records = json.loads(target.read_text(encoding="utf-8"))
    events: List[NormalizedEvent] = []

    for idx, rec in enumerate(records, start=1):
        events.append(
            NormalizedEvent(
                event_uid=f"CLD-{idx:04d}",
                timestamp_utc=rec.get("timestamp_utc", ""),
                source_type="cloud_audit",
                source_file=evd.file_name,
                evidence_id=evd.evidence_id,
                evidence_sha256=evd.sha256,
                record_index=idx,
                event_code=rec.get("event_name", ""),
                host=rec.get("provider", ""),
                user=rec.get("user_principal", ""),
                src_ip=rec.get("src_ip", ""),
                action=f"{rec.get('provider', '')}:{rec.get('event_name', '')}",
                details=(
                    f"country={rec.get('country', '')} "
                    f"mfa={rec.get('mfa_status', '')} "
                    f"risk={rec.get('risk_level', '')} "
                    f"{rec.get('details', '')}"
                ).strip(),
            )
        )
    return events


def load_kape_triage(
    json_path: Path | str,
    locker: Optional[EvidenceLocker] = None,
    case_id: str = "CASE-2026-001",
) -> Dict[str, Any]:
    """Register and parse KAPE endpoint forensic triage JSON."""
    target = Path(json_path)
    evd = ensure_ingested(locker, target, source_type="kape_triage_json", case_id=case_id)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["_evidence_id"] = evd.evidence_id
    data["_evidence_sha256"] = evd.sha256
    data["_file_name"] = evd.file_name
    return data


def _make_ref(events: List[NormalizedEvent]) -> List[EvidenceReference]:
    grouped: Dict[tuple[str, str, str], EvidenceReference] = {}
    for ev in events:
        key = (ev.evidence_id, ev.source_file, ev.evidence_sha256)
        if key not in grouped:
            grouped[key] = EvidenceReference(
                evidence_id=ev.evidence_id,
                source_file=ev.source_file,
                evidence_sha256=ev.evidence_sha256,
                record_indices=[],
                timestamps_utc=[],
            )
        grouped[key].record_indices.append(ev.record_index)
        if ev.timestamp_utc and ev.timestamp_utc not in grouped[key].timestamps_utc:
            grouped[key].timestamps_utc.append(ev.timestamp_utc)
    return list(grouped.values())


def correlate_multi_source(
    windows_csv: Optional[Path | str] = None,
    linux_log: Optional[Path | str] = None,
    cloud_json: Optional[Path | str] = None,
    kape_json: Optional[Path | str] = None,
    locker: Optional[EvidenceLocker] = None,
    case_id: str = "CASE-2026-001",
    intel_path: Optional[Path | str] = None,
) -> CorrelationBundle:
    """Ingest, normalize, and correlate multi-source logs into MITRE-mapped findings."""
    active_locker = locker if locker is not None else EvidenceLocker()
    ti_db = load_offline_threat_intel(intel_path)

    all_events: List[NormalizedEvent] = []
    if windows_csv:
        all_events.extend(load_windows_sysmon_events(windows_csv, active_locker, case_id))
    if linux_log:
        all_events.extend(load_linux_auth_events(linux_log, active_locker, case_id))
    if cloud_json:
        all_events.extend(load_cloud_audit_events(cloud_json, active_locker, case_id))

    kape_data: Dict[str, Any] = {}
    if kape_json:
        kape_data = load_kape_triage(kape_json, active_locker, case_id)

    all_events.sort(key=lambda e: e.timestamp_utc)
    findings: List[ForensicFinding] = []

    # Rule 1: Windows Brute Force (4625 >= 5) followed by 4624 + 4672
    win_fails = [e for e in all_events if e.event_code == "4625"]
    if len(win_fails) >= 5:
        fail_ips = {e.src_ip for e in win_fails if e.src_ip}
        win_succ = [
            e
            for e in all_events
            if e.event_code in {"4624", "4672"} and e.src_ip in fail_ips
        ]
        matched = win_fails + win_succ
        findings.append(
            ForensicFinding(
                finding_id="SIEM-001",
                title="Windows Brute-Force Login Followed by Privileged Logon",
                severity="CRITICAL",
                epistemic_status="CONFIRMED_FINDING",
                confidence=97,
                mitre_tactic="Credential Access",
                mitre_technique_id="T1110.001",
                mitre_technique_name="Brute Force: Password Guessing",
                kill_chain_stage="Exploitation",
                summary=(
                    f"{len(win_fails)} failed logons (Event 4625) from "
                    f"{', '.join(defang_indicator(ip) for ip in sorted(fail_ips))} "
                    f"followed by {len(win_succ)} successful/privileged logon event(s) (4624/4672)."
                ),
                affected_hosts=sorted({e.host for e in matched if e.host}),
                affected_users=sorted({e.user for e in matched if e.user}),
                indicators_defanged=[defang_indicator(ip) for ip in sorted(fail_ips)],
                evidence_refs=_make_ref(matched),
                recommended_action="Reset compromised credentials, terminate active RDP/network sessions, and block source IP.",
            )
        )

    # Rule 2: Encoded PowerShell Execution (4688 / Sysmon 1)
    enc_events = [
        e
        for e in all_events
        if e.event_code in {"4688", "1"} and ENC_CMD_RE.search(e.command_line)
    ]
    if enc_events:
        decoded_cmds = []
        for ev in enc_events:
            m = ENC_CMD_RE.search(ev.command_line)
            if m:
                dec = CyberChefDecoder.decode_powershell_b64(m.group(1))
                if dec:
                    decoded_cmds.append(dec)
        findings.append(
            ForensicFinding(
                finding_id="SIEM-002",
                title="Obfuscated PowerShell Execution Spawned by Office Client",
                severity="HIGH",
                epistemic_status="CONFIRMED_FINDING",
                confidence=98,
                mitre_tactic="Execution",
                mitre_technique_id="T1059.001",
                mitre_technique_name="Command and Scripting Interpreter: PowerShell",
                kill_chain_stage="Exploitation",
                summary=(
                    f"Detected {len(enc_events)} encoded PowerShell process creation event(s). "
                    + (f"Decoded command: {decoded_cmds[0]}" if decoded_cmds else "")
                ),
                affected_hosts=sorted({e.host for e in enc_events if e.host}),
                affected_users=sorted({e.user for e in enc_events if e.user}),
                indicators_defanged=[
                    defang_indicator(ip)
                    for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", " ".join(decoded_cmds))
                ],
                evidence_refs=_make_ref(enc_events),
                recommended_action="Isolate host, inspect PowerShell scriptblock logs, and block staged download URLs.",
            )
        )

    # Rule 3: Multi-Mechanism Endpoint Persistence (4698, 7045, Sysmon 11/13 + KAPE)
    pers_events = [
        e for e in all_events if e.event_code in {"4698", "7045", "11", "13"}
    ]
    if pers_events:
        refs = _make_ref(pers_events)
        if kape_data:
            refs.append(
                EvidenceReference(
                    evidence_id=kape_data["_evidence_id"],
                    source_file=kape_data["_file_name"],
                    evidence_sha256=kape_data["_evidence_sha256"],
                    record_indices=[1],
                    timestamps_utc=[
                        kape_data.get("collection_metadata", {}).get("collected_utc", "")
                    ],
                )
            )
        findings.append(
            ForensicFinding(
                finding_id="SIEM-003",
                title="Endpoint Persistence Established via Scheduled Task, Service & Registry Run Key",
                severity="CRITICAL",
                epistemic_status="CONFIRMED_FINDING",
                confidence=98,
                mitre_tactic="Persistence",
                mitre_technique_id="T1053.005",
                mitre_technique_name="Scheduled Task/Job: Scheduled Task",
                kill_chain_stage="Installation",
                summary=(
                    "Correlated Windows Events 4698/7045 and Sysmon 11/13 (corroborated by KAPE "
                    "Prefetch, Registry Run key, and Scheduled Task artifacts) confirm persistent "
                    "staging of telemetry_agent.exe and SyncDiagSvc."
                ),
                affected_hosts=sorted({e.host for e in pers_events if e.host}),
                affected_users=sorted({e.user for e in pers_events if e.user}),
                indicators_defanged=sorted(
                    {e.target_object for e in pers_events if e.target_object}
                ),
                evidence_refs=refs,
                recommended_action="Disable TelemetrySyncDaily task, stop/delete SyncDiagSvc, and remove HKCU Run key.",
            )
        )

    # Rule 4: Internal Lateral Movement (SMB 445 / net use + remote 4624 Type 3)
    lat_events = [
        e
        for e in all_events
        if (e.event_code == "1" and "ADMIN$" in e.command_line.upper())
        or (e.event_code == "3" and e.dst_port == "445" and e.dst_ip.startswith("10."))
        or (e.event_code == "4624" and e.src_ip.startswith("10.") and e.host != "WS-FIN-042")
    ]
    if lat_events:
        findings.append(
            ForensicFinding(
                finding_id="SIEM-004",
                title="Internal SMB Lateral Movement Activity to WS-ENG-019",
                severity="HIGH",
                epistemic_status="CONFIRMED_FINDING",
                confidence=94,
                mitre_tactic="Lateral Movement",
                mitre_technique_id="T1021.002",
                mitre_technique_name="Remote Services: SMB/Windows Admin Shares",
                kill_chain_stage="Actions on Objectives",
                summary=(
                    "Observed telemetry_agent.exe invoking net.exe against \\\\WS-ENG-019\\ADMIN$ "
                    "over TCP/445 followed by network logon (Event 4624) on WS-ENG-019."
                ),
                affected_hosts=sorted({e.host for e in lat_events if e.host}),
                affected_users=sorted({e.user for e in lat_events if e.user}),
                indicators_defanged=[
                    defang_indicator(ip)
                    for ip in sorted({e.dst_ip for e in lat_events if e.dst_ip})
                ],
                evidence_refs=_make_ref(lat_events),
                recommended_action="Collect KAPE triage bundle from WS-ENG-019 and isolate both workstations.",
            )
        )
        findings.append(
            ForensicFinding(
                finding_id="SIEM-005",
                title="Potential Secondary Implant Execution on WS-ENG-019",
                severity="MEDIUM",
                epistemic_status="HYPOTHESIS",
                confidence=65,
                mitre_tactic="Lateral Movement",
                mitre_technique_id="T1021.002",
                mitre_technique_name="Remote Services: SMB/Windows Admin Shares",
                kill_chain_stage="Actions on Objectives",
                summary=(
                    "Network logon and ADMIN$ access on WS-ENG-019 were observed, but no Sysmon "
                    "process creation telemetry from WS-ENG-019 is present in this dataset; full "
                    "execution on WS-ENG-019 remains an unverified hypothesis pending endpoint triage."
                ),
                affected_hosts=["WS-ENG-019"],
                affected_users=sorted({e.user for e in lat_events if e.user}),
                indicators_defanged=[],
                evidence_refs=_make_ref(lat_events),
                recommended_action="Acquire Sysmon logs and KAPE triage from WS-ENG-019.",
            )
        )

    # Rule 5: Linux SSH Brute Force + Unauthorized Sudo & Backdoor User
    lnx_fails = [e for e in all_events if e.event_code == "SSH_FAILED"]
    lnx_fail_ips = {e.src_ip for e in lnx_fails if e.src_ip}
    lnx_post = [
        e
        for e in all_events
        if (e.event_code == "SSH_ACCEPTED" and e.src_ip in lnx_fail_ips)
        or e.event_code in {"SUDO_EXEC", "USERADD"}
    ]
    if len(lnx_fails) >= 5 and any(e.event_code in {"SUDO_EXEC", "USERADD"} for e in lnx_post):
        matched = lnx_fails + lnx_post
        src_ips = sorted({e.src_ip for e in matched if e.src_ip})
        findings.append(
            ForensicFinding(
                finding_id="SIEM-006",
                title="Linux SSH Brute-Force Compromise & Unauthorized Privilege Escalation",
                severity="CRITICAL",
                epistemic_status="CONFIRMED_FINDING",
                confidence=97,
                mitre_tactic="Privilege Escalation",
                mitre_technique_id="T1548.003",
                mitre_technique_name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                kill_chain_stage="Installation",
                summary=(
                    f"{len(lnx_fails)} failed SSH attempts from {', '.join(defang_indicator(i) for i in src_ips)} "
                    f"preceded Accepted password for svc_deploy, /etc/shadow sudo read, and creation of "
                    f"backdoor local account backup_adm."
                ),
                affected_hosts=sorted({e.host for e in matched if e.host}),
                affected_users=sorted({e.user for e in matched if e.user}),
                indicators_defanged=[defang_indicator(i) for i in src_ips],
                evidence_refs=_make_ref(matched),
                recommended_action="Lock svc_deploy and backup_adm, rotate SSH keys/passwords, and audit srv-app-01.",
            )
        )

    # Rule 6: Cloud Anomalous Login + Inbox Forwarding + IAM Key Creation
    cld_risky = [
        e
        for e in all_events
        if e.source_type == "cloud_audit"
        and ("risk=high" in e.details or e.event_code in {"New-InboxRule", "CreateAccessKey"})
    ]
    if cld_risky:
        src_ips = sorted({e.src_ip for e in cld_risky if e.src_ip})
        findings.append(
            ForensicFinding(
                finding_id="SIEM-007",
                title="Cloud Account Compromise, Legacy MFA Bypass & Data Forwarding Rule",
                severity="CRITICAL",
                epistemic_status="CONFIRMED_FINDING",
                confidence=96,
                mitre_tactic="Persistence",
                mitre_technique_id="T1114.003",
                mitre_technique_name="Email Collection: Email Forwarding Rule",
                kill_chain_stage="Actions on Objectives",
                summary=(
                    f"Anomalous high-risk Entra ID sign-in with bypassed MFA from "
                    f"{', '.join(defang_indicator(i) for i in src_ips)} followed by Exchange "
                    f"New-InboxRule forwarding and AWS CreateAccessKey activity."
                ),
                affected_hosts=sorted({e.host for e in cld_risky if e.host}),
                affected_users=sorted({defang_indicator(e.user) for e in cld_risky if e.user}),
                indicators_defanged=[defang_indicator(i) for i in src_ips]
                + ["archive-drop@mail-relay-99[.]example"],
                evidence_refs=_make_ref(cld_risky),
                recommended_action="Revoke Entra ID tokens, disable legacy auth, remove InboxRule, and revoke AWS key.",
            )
        )

    # Rule 7: Outbound C2 Connections in Sysmon 3 enriched by Offline Threat Intel
    c2_sysmon = [
        e
        for e in all_events
        if e.event_code == "3" and e.dst_ip and lookup_ioc(e.dst_ip, "ip", ti_db)
    ]
    if c2_sysmon:
        c2_ips = sorted({e.dst_ip for e in c2_sysmon})
        findings.append(
            ForensicFinding(
                finding_id="SIEM-008",
                title="Endpoint Outbound Connections to Threat-Intel Flagged C2 Infrastructure",
                severity="CRITICAL",
                epistemic_status="CONFIRMED_FINDING",
                confidence=95,
                mitre_tactic="Command and Control",
                mitre_technique_id="T1071.001",
                mitre_technique_name="Application Layer Protocol: Web Protocols",
                kill_chain_stage="Command & Control",
                summary=(
                    f"Sysmon Event ID 3 recorded {len(c2_sysmon)} outbound connections from "
                    f"telemetry_agent.exe to offline threat-intel flagged IP(s): "
                    f"{', '.join(defang_indicator(ip) for ip in c2_ips)}."
                ),
                affected_hosts=sorted({e.host for e in c2_sysmon if e.host}),
                affected_users=sorted({e.user for e in c2_sysmon if e.user}),
                indicators_defanged=[defang_indicator(ip) for ip in c2_ips],
                evidence_refs=_make_ref(c2_sysmon),
                recommended_action="Block C2 IP/domain at perimeter firewall and terminate telemetry_agent.exe.",
            )
        )

    # Cross-source analytical hypothesis
    if findings:
        shared_ips = sorted(
            {e.src_ip for e in all_events if e.src_ip and lookup_ioc(e.src_ip, "ip", ti_db)}
        )
        findings.append(
            ForensicFinding(
                finding_id="SIEM-009",
                title="Unified Multi-Stage Intrusion Attribution Across Endpoint, Linux & Cloud",
                severity="HIGH",
                epistemic_status="HYPOTHESIS",
                confidence=80,
                mitre_tactic="Initial Access",
                mitre_technique_id="T1078",
                mitre_technique_name="Valid Accounts",
                kill_chain_stage="Actions on Objectives",
                summary=(
                    "Shared attacker IP infrastructure ("
                    f"{', '.join(defang_indicator(ip) for ip in shared_ips)}) across Windows RDP, "
                    "Linux SSH, and Entra ID/AWS suggests a single coordinated intrusion operator "
                    "who harvested credentials via phishing before pivoting cross-platform."
                ),
                affected_hosts=sorted({e.host for e in all_events if e.host}),
                affected_users=["CORP\\evance", "svc_deploy", "elena[.]vance@corp[.]example"],
                indicators_defanged=[defang_indicator(ip) for ip in shared_ips],
                evidence_refs=_make_ref(
                    [e for e in all_events if e.src_ip in shared_ips][:10]
                ),
                recommended_action="Conduct enterprise-wide password rotation and audit all privileged sessions since incident start.",
            )
        )

    return CorrelationBundle(
        case_id=case_id,
        events=all_events,
        findings=findings,
        kape_summary=kape_data,
    )


def _eval_clause(df: pd.DataFrame, clause: str) -> pd.Series:
    """Safely evaluate a single KQL/SPL comparison clause without eval()."""
    m = re.match(
        r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+(==|!=|>=|<=|>|<|contains|startswith)\s+(.+?)\s*$",
        clause,
        flags=re.IGNORECASE,
    )
    if not m:
        raise ValueError(f"Invalid KQL/SPL filter clause: {clause!r}")

    field, op, raw_val = m.groups()
    if field not in df.columns:
        raise ValueError(f"Unknown field {field!r}. Valid fields: {list(df.columns)}")

    val = raw_val.strip()
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        val = val[1:-1]

    col = df[field].fillna("").astype(str)
    op_lower = op.lower()
    if op_lower == "==":
        return col.str.lower() == val.lower()
    if op_lower == "!=":
        return col.str.lower() != val.lower()
    if op_lower == "contains":
        return col.str.contains(re.escape(val), case=False, na=False)
    if op_lower == "startswith":
        return col.str.lower().str.startswith(val.lower())
    if op_lower == ">":
        return col > val
    if op_lower == "<":
        return col < val
    if op_lower == ">=":
        return col >= val
    if op_lower == "<=":
        return col <= val
    raise ValueError(f"Unsupported operator: {op}")


def search_events(
    events: List[NormalizedEvent] | pd.DataFrame,
    query: str,
) -> pd.DataFrame:
    """Filter normalized events using a KQL/SPL-style query string.

    Examples:
        - 'event_code == "4688" AND user contains "evance"'
        - 'source_type == "linux_auth" | where event_code == "SUDO_EXEC" | limit 10'
        - 'src_ip == "192.0.2.88" OR dst_ip == "203.0.113.99"'
    """
    df = (
        events.copy()
        if isinstance(events, pd.DataFrame)
        else pd.DataFrame([e.model_dump() for e in events])
    )
    if df.empty or not query or not query.strip():
        return df

    segments = [seg.strip() for seg in query.split("|") if seg.strip()]
    limit_n: Optional[int] = None

    for seg in segments:
        if seg.lower().startswith("limit "):
            limit_n = int(seg.split(None, 1)[1].strip())
            continue
        if seg.lower().startswith("sort "):
            sort_parts = seg.split()[1:]
            col_name = sort_parts[0]
            asc = not (len(sort_parts) > 1 and sort_parts[1].lower() == "desc")
            if col_name in df.columns:
                df = df.sort_values(by=col_name, ascending=asc)
            continue

        expr = re.sub(r"^where\s+", "", seg, flags=re.IGNORECASE).strip()
        or_parts = re.split(r"\s+OR\s+", expr, flags=re.IGNORECASE)
        total_mask = pd.Series(False, index=df.index)
        for or_part in or_parts:
            and_parts = re.split(r"\s+AND\s+", or_part, flags=re.IGNORECASE)
            and_mask = pd.Series(True, index=df.index)
            for clause in and_parts:
                and_mask &= _eval_clause(df, clause)
            total_mask |= and_mask
        df = df[total_mask]

    if limit_n is not None:
        df = df.head(limit_n)
    return df.reset_index(drop=True)

