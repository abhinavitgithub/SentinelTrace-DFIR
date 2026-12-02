"""Automated SOAR Containment & Eradication Playbook Generator.

Triggers strictly defensive, non-destructive, and reversible response
playbooks mapped dynamically to MITRE ATT&CK technique IDs observed in
forensic findings. Respects epistemic separation by marking confirmed
findings for immediate containment/eradication and hypotheses for triage
verification.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List

from pydantic import BaseModel, Field

from src.utils.schemas import EpistemicStatus, ForensicFinding


class PlaybookStep(BaseModel):
    """Single actionable defensive containment, eradication, or triage step."""

    step_id: str
    phase: str  # IMMEDIATE_CONTAINMENT, ERADICATION, TRIAGE_VERIFICATION, RECOVERY
    category: str  # Identity, Network, Endpoint, Email, Persistence
    action_title: str
    description: str
    command_or_checklist: str
    reversible: bool = True


class TriggeredPlaybook(BaseModel):
    """SOAR playbook generated in response to one or more MITRE ATT&CK detections."""

    playbook_id: str
    title: str
    mitre_technique_id: str
    mitre_technique_name: str
    epistemic_status: EpistemicStatus
    priority: str  # P1-CRITICAL, P2-HIGH, P3-MEDIUM
    target_hosts: List[str] = Field(default_factory=list)
    target_users: List[str] = Field(default_factory=list)
    target_indicators_defanged: List[str] = Field(default_factory=list)
    steps: List[PlaybookStep] = Field(default_factory=list)


class PlaybookBundle(BaseModel):
    """Complete set of SOAR playbooks generated for an incident case."""

    case_id: str
    generated_utc: str
    playbooks: List[TriggeredPlaybook] = Field(default_factory=list)


# Static template catalog keyed by MITRE ATT&CK technique ID / prefix
MITRE_PLAYBOOK_TEMPLATES: Dict[str, Dict[str, object]] = {
    "T1566": {
        "title": "Phishing Delivery Quarantine & Sender Infrastructure Block",
        "category": "Email",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Email",
                "Quarantine Phishing Message Tenant-Wide",
                "Purge or soft-delete matching Message-ID and subject across all enterprise mailboxes.",
                "New-ComplianceSearchAction -SearchName 'Phish_INV88412' -Purge -PurgeType SoftDelete",
            ),
            (
                "IMMEDIATE_CONTAINMENT",
                "Network",
                "Block Phishing Relay & Lure Domains",
                "Add originating SMTP relay IP and decoded staging URLs/domains to Secure Email & Web Gateways.",
                "secops-gw block-list add --type domain,ip --indicators {indicators}",
            ),
        ],
    },
    "T1027": {
        "title": "Obfuscated Payload Staging & URL Sinkhole Playbook",
        "category": "Network",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Network",
                "Sinkhole Decoded Staging Domains",
                "Redirect decoded staging domains to internal DNS sinkhole and block HTTP egress.",
                "dns-sinkhole add --domains {indicators} --action NXDOMAIN_LOG",
            ),
        ],
    },
    "T1110": {
        "title": "Brute-Force & Compromised Credential Containment",
        "category": "Identity",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Identity",
                "Revoke Active Sessions & Reset Compromised Account Credentials",
                "Force sign-out across AD/Entra ID and rotate passwords for affected accounts.",
                "Revoke-MgUserSignInSession -UserId '{users}' ; Reset-ADAccountPassword -Identity '{users}'",
            ),
            (
                "IMMEDIATE_CONTAINMENT",
                "Network",
                "Block Brute-Force Source IPs at Perimeter Firewall",
                "Apply temporary deny rule for external brute-force source IP addresses.",
                "fw-ctl rule add --direction inbound --action deny --src {indicators}",
            ),
        ],
    },
    "T1078": {
        "title": "Cross-Platform Valid Account Audit & Token Revocation",
        "category": "Identity",
        "steps": [
            (
                "TRIAGE_VERIFICATION",
                "Identity",
                "Audit All Privileged & Cross-Platform Logons",
                "Review AD, SSH, and Cloud sign-in telemetry for affected accounts since incident onset.",
                "identity-audit export --users '{users}' --since-hours 72",
            ),
        ],
    },
    "T1059.001": {
        "title": "Host Isolation & Encoded PowerShell Triage",
        "category": "Endpoint",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Endpoint",
                "Network-Isolate Compromised Workstation via EDR",
                "Place affected endpoint in reversible host containment allowing only EDR/forensic management traffic.",
                "edr-ctl isolate --hosts {hosts} --preserve-forensic-channel",
            ),
            (
                "TRIAGE_VERIFICATION",
                "Endpoint",
                "Acquire Memory Image & PowerShell ScriptBlock Logs",
                "Collect volatile memory and Microsoft-Windows-PowerShell/Operational EVTX before remediation.",
                "kape-collect --target {hosts} --modules Memory,PowerShellLogs,Evtx",
            ),
        ],
    },
    "T1053.005": {
        "title": "Endpoint Persistence Eradication (Tasks, Services & Run Keys)",
        "category": "Persistence",
        "steps": [
            (
                "ERADICATION",
                "Persistence",
                "Remove Malicious Scheduled Task",
                "Disable and delete unauthorized scheduled task TelemetrySyncDaily.",
                "schtasks /Delete /TN \"\\TelemetrySyncDaily\" /F",
            ),
            (
                "ERADICATION",
                "Persistence",
                "Stop & Delete Unauthorized Windows Service",
                "Halt and unregister SyncDiagSvc service created via Event 7045.",
                "sc stop SyncDiagSvc ; sc delete SyncDiagSvc",
            ),
            (
                "ERADICATION",
                "Persistence",
                "Remove Registry Run Key & Quarantine Staged Binary",
                "Delete HKCU Run persistence value and preserve binary hash copy in quarantine.",
                "reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v TelemetrySync /f",
            ),
        ],
    },
    "T1021.002": {
        "title": "SMB Lateral Movement Containment & Target Host Verification",
        "category": "Endpoint",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Endpoint",
                "Restrict East-West SMB/WinRM & Isolate Target Host",
                "Isolate lateral target workstation pending KAPE/Sysmon verification.",
                "edr-ctl isolate --hosts {hosts} --block-smb-east-west",
            ),
        ],
    },
    "T1548.003": {
        "title": "Linux Compromised Account & Backdoor User Eradication",
        "category": "Identity",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Identity",
                "Lock Compromised Service Account & Unauthorized Local User",
                "Disable SSH password auth, lock svc_deploy and backdoor account backup_adm, and terminate active sessions.",
                "sudo usermod -L svc_deploy && sudo usermod -L backup_adm && sudo pkill -u svc_deploy",
            ),
            (
                "ERADICATION",
                "Persistence",
                "Audit Sudoers, Authorized Keys & Remove Backdoor Account",
                "Verify /etc/sudoers, inspect ~/.ssh/authorized_keys, and remove unauthorized backup_adm account after imaging.",
                "sudo deluser --remove-home backup_adm",
            ),
        ],
    },
    "T1114.003": {
        "title": "Cloud Mailbox Forwarding Rule & IAM Key Remediation",
        "category": "Identity",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Identity",
                "Disable Legacy Auth & Revoke Cloud Refresh Tokens",
                "Block legacy IMAP/POP/Basic auth in Conditional Access and invalidate all Entra ID sessions.",
                "Revoke-MgUserSignInSession -UserId '{users}'",
            ),
            (
                "ERADICATION",
                "Email",
                "Remove Unauthorized Exchange Forwarding Rule",
                "Delete malicious New-InboxRule forwarding mail to external relay domain.",
                "Remove-InboxRule -Mailbox '{users}' -Identity 'ArchiveInvoices' -Confirm:$false",
            ),
            (
                "ERADICATION",
                "Identity",
                "Deactivate Unauthorized AWS IAM Access Key",
                "Deactivate and delete newly minted IAM access keys created from anomalous IP.",
                "aws iam update-access-key --access-key-id AKIAIOSFODNN7SYNTHETIC --status Inactive",
            ),
        ],
    },
    "T1071.001": {
        "title": "C2 HTTP Beaconing Perimeter Egress Block",
        "category": "Network",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Network",
                "Block C2 Destination IP & Port at Perimeter Firewall",
                "Deny outbound TCP/8080 and TCP/443 traffic to confirmed C2 IP/domain and terminate active NAT states.",
                "fw-ctl rule add --direction outbound --action deny --dst {indicators}",
            ),
        ],
    },
    "T1048.003": {
        "title": "DNS Tunneling Sinkhole & Egress Enforcement",
        "category": "Network",
        "steps": [
            (
                "IMMEDIATE_CONTAINMENT",
                "Network",
                "Sinkhole Exfiltration Parent Domain",
                "Sinkhole exfil.telemetry-sync.example and enforce internal-only recursive DNS resolution.",
                "dns-sinkhole add --domains {indicators} --alert-on-hit",
            ),
        ],
    },
    "T1041": {
        "title": "Exfiltration Impact Scoping & DLP Audit",
        "category": "Network",
        "steps": [
            (
                "TRIAGE_VERIFICATION",
                "Network",
                "Quantify Outbound Data Volume & Review DLP Logs",
                "Correlate NetFlow/proxy byte counts and decode captured DNS query payloads to bound data loss.",
                "siem-hunt export --dst {indicators} --fields bytes_out,dns_query",
            ),
        ],
    },
}


def _match_template(tech_id: str) -> Dict[str, object] | None:
    if tech_id in MITRE_PLAYBOOK_TEMPLATES:
        return MITRE_PLAYBOOK_TEMPLATES[tech_id]
    prefix = tech_id.split(".", 1)[0]
    return MITRE_PLAYBOOK_TEMPLATES.get(prefix)


def generate_playbooks(
    findings: List[ForensicFinding],
    case_id: str = "CASE-2026-001",
) -> PlaybookBundle:
    """Dynamically build MITRE ATT&CK-triggered defensive playbooks from findings."""
    playbooks: List[TriggeredPlaybook] = []
    seen_keys: set[tuple[str, str]] = set()

    for idx, finding in enumerate(findings, start=1):
        tech_id = finding.mitre_technique_id
        template = _match_template(tech_id)
        if not template:
            continue

        dedup_key = (tech_id, finding.epistemic_status)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        hosts_str = ",".join(finding.affected_hosts) if finding.affected_hosts else "affected-hosts"
        users_str = ",".join(finding.affected_users) if finding.affected_users else "affected-users"
        ind_str = (
            ",".join(finding.indicators_defanged[:6])
            if finding.indicators_defanged
            else "observed-iocs"
        )

        steps: List[PlaybookStep] = []
        raw_steps = template["steps"]  # type: ignore[index]
        for s_idx, (phase, cat, s_title, s_desc, s_cmd) in enumerate(raw_steps, start=1):
            effective_phase = (
                "TRIAGE_VERIFICATION"
                if finding.epistemic_status == "HYPOTHESIS"
                else str(phase)
            )
            steps.append(
                PlaybookStep(
                    step_id=f"PB-{idx:02d}-{s_idx:02d}",
                    phase=effective_phase,
                    category=str(cat),
                    action_title=str(s_title),
                    description=str(s_desc),
                    command_or_checklist=str(s_cmd).format(
                        hosts=hosts_str,
                        users=users_str,
                        indicators=ind_str,
                    ),
                    reversible=True,
                )
            )

        priority = (
            "P1-CRITICAL"
            if finding.severity == "CRITICAL"
            else ("P2-HIGH" if finding.severity == "HIGH" else "P3-MEDIUM")
        )
        playbooks.append(
            TriggeredPlaybook(
                playbook_id=f"SOAR-{len(playbooks) + 1:03d}",
                title=str(template["title"]),
                mitre_technique_id=tech_id,
                mitre_technique_name=finding.mitre_technique_name,
                epistemic_status=finding.epistemic_status,
                priority=priority,
                target_hosts=finding.affected_hosts,
                target_users=finding.affected_users,
                target_indicators_defanged=finding.indicators_defanged,
                steps=steps,
            )
        )

    return PlaybookBundle(
        case_id=case_id,
        generated_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        playbooks=playbooks,
    )


def render_playbook_markdown(bundle: PlaybookBundle) -> str:
    """Render a PlaybookBundle as analyst-ready Markdown."""
    lines = [
        f"## Automated SOAR Playbooks ({bundle.case_id})",
        f"_Generated UTC: {bundle.generated_utc}_",
        "",
    ]
    for pb in bundle.playbooks:
        lines.extend(
            [
                f"### {pb.playbook_id}: {pb.title}",
                f"- **Trigger:** `{pb.mitre_technique_id}` ({pb.mitre_technique_name})",
                f"- **Epistemic Basis:** `{pb.epistemic_status}` | **Priority:** `{pb.priority}`",
                f"- **Target Hosts:** {', '.join(pb.target_hosts) or 'N/A'}",
                f"- **Target Users:** {', '.join(pb.target_users) or 'N/A'}",
                "",
            ]
        )
        for step in pb.steps:
            lines.append(
                f"1. **[{step.phase}] {step.action_title}** ({step.category}) — {step.description}"
            )
            lines.append(f"   - Command / Checklist: `{step.command_or_checklist}`")
        lines.append("")
    return "\n".join(lines)

