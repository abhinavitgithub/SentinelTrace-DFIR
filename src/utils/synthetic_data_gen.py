"""Deterministic 100% synthetic multi-stage cyberattack dataset generator.

Generates a coherent 5-stage enterprise intrusion scenario across email,
Windows Security/Sysmon, KAPE triage JSON, Linux auth.log, Cloud audit JSON,
Scapy PCAP network traffic, and an offline threat-intelligence JSON feed.

All IP addresses use RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) or RFC 1918 private ranges (10.10.0.0/16),
and all domains use .example / .local reserved suffixes.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import json
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Dict, List

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap

BASE_TIME = datetime(2026, 11, 18, 8, 15, 0, tzinfo=timezone.utc)

# Consistent synthetic SHA-256 values for benign simulated binary placeholders
SYNTHETIC_AGENT_PAYLOAD = (
    b"SENTINELTRACE_SYNTHETIC_BINARY_PLACEHOLDER_TELEMETRY_AGENT_V1\n"
    b"C2_ENDPOINT=hxxp://c2-heartbeat.telemetry-sync.example:8080/api/v1/beacon\n"
    b"HOST_TAG=WS-FIN-042\n"
)
SYNTHETIC_AGENT_SHA256 = hashlib.sha256(SYNTHETIC_AGENT_PAYLOAD).hexdigest()

SYNTHETIC_SVC_PAYLOAD = (
    b"SENTINELTRACE_SYNTHETIC_SERVICE_PLACEHOLDER_SYNCDIAGSVC\n"
    b"CONFIG=simulated_persistence_service\n"
)
SYNTHETIC_SVC_SHA256 = hashlib.sha256(SYNTHETIC_SVC_PAYLOAD).hexdigest()


def _iso(offset_minutes: float, offset_seconds: float = 0.0) -> str:
    dt = BASE_TIME + timedelta(minutes=offset_minutes, seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _syslog_ts(offset_minutes: float, offset_seconds: float = 0.0) -> str:
    dt = BASE_TIME + timedelta(minutes=offset_minutes, seconds=offset_seconds)
    return dt.strftime("%b %d %H:%M:%S")


def generate_phishing_eml(output_path: Path) -> Path:
    """Stage 1: Generate a synthetic spearphishing email with spoofed headers and Base64 lure."""
    lure_url = "http://cdn-update.telemetry-sync.example/stage2/invoice_viewer.ps1"
    encoded_lure = base64.b64encode(lure_url.encode("utf-8")).decode("ascii")

    hex_marker = "c2-heartbeat.telemetry-sync.example".encode("utf-8").hex()

    msg = EmailMessage()
    msg["From"] = '"Acme Payroll Support" <billing-notices@acme-support.example>'
    msg["To"] = "Elena Vance <elena.vance@corp.example>"
    msg["Reply-To"] = "reconcile-desk@mail-relay-99.example"
    msg["Return-Path"] = "<bounce-4419@mail-relay-99.example>"
    msg["Subject"] = "URGENT: Q4 Wire Remittance Verification Required (#INV-88412)"
    msg["Date"] = "Wed, 18 Nov 2026 08:15:00 +0000"
    msg["Message-ID"] = "<20261118081500.88412@mail-relay-99.example>"
    msg["Received"] = (
        "from smtp-out.mail-relay-99.example ([198.51.100.44]) "
        "by mx1.corp.example with ESMTPS id q94k22a; Wed, 18 Nov 2026 08:15:00 +0000"
    )
    msg["Authentication-Results"] = (
        "mx1.corp.example; "
        "spf=fail (mx1.corp.example: domain of billing-notices@acme-support.example "
        "does not designate 198.51.100.44 as permitted sender) smtp.mailfrom=mail-relay-99.example; "
        "dkim=fail header.d=acme-support.example; "
        "dmarc=fail (p=REJECT dis=NONE) header.from=acme-support.example"
    )
    msg["X-Originating-IP"] = "[198.51.100.44]"

    body_text = (
        "Hello Elena,\n\n"
        "Please review the attached remittance notice immediately to prevent settlement delay.\n"
        f"Reference Portal Token (Base64): {encoded_lure}\n"
        f"Fallback Diagnostic Tag (Hex): {hex_marker}\n"
        "Direct Staging Link: http://cdn-update.telemetry-sync.example/portal/login\n\n"
        "Regards,\nAcme Payroll Reconciliation Desk\n"
    )
    msg.set_content(body_text)

    attachment_content = (
        "# Synthetic benign triage artifact (100% non-executable simulation text)\n"
        f"# LURE_URL_B64={encoded_lure}\n"
        f"# C2_DOMAIN_HEX={hex_marker}\n"
        "SIMULATED_STAGE=phishing_attachment_lure\n"
    ).encode("utf-8")

    msg.add_attachment(
        attachment_content,
        maintype="text",
        subtype="plain",
        filename="remittance_notice_88412.txt",
    )

    output_path.write_bytes(msg.as_bytes())
    return output_path


def generate_windows_sysmon_csv(output_path: Path) -> Path:
    """Stages 2-5: Generate correlated Windows Security & Sysmon events CSV."""
    ps_script = (
        "Write-Output 'SIMULATED_STAGE2=http://cdn-update.telemetry-sync.example/stage2/invoice_viewer.ps1';"
        "Write-Output 'SIMULATED_C2=203.0.113.99'"
    )
    ps_encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")

    fieldnames = [
        "timestamp_utc",
        "log_source",
        "event_id",
        "host",
        "user",
        "logon_type",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "dst_hostname",
        "process_name",
        "parent_process",
        "command_line",
        "target_object",
        "hashes",
        "details",
    ]

    rows: List[Dict[str, str]] = [
        # Baseline normal logon
        {
            "timestamp_utc": _iso(2),
            "log_source": "WindowsSecurity",
            "event_id": "4624",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "2",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "10.10.20.42",
            "dst_port": "0",
            "dst_hostname": "WS-FIN-042.corp.local",
            "process_name": "winlogon.exe",
            "parent_process": "smss.exe",
            "command_line": "",
            "target_object": "",
            "hashes": "",
            "details": "Interactive workstation unlock",
        },
        # Stage 2: Password brute force failures (4625)
        *[
            {
                "timestamp_utc": _iso(10, offset_seconds=i * 4),
                "log_source": "WindowsSecurity",
                "event_id": "4625",
                "host": "WS-FIN-042",
                "user": "CORP\\evance",
                "logon_type": "3",
                "src_ip": "192.0.2.88",
                "src_port": str(51200 + i),
                "dst_ip": "10.10.20.42",
                "dst_port": "445",
                "dst_hostname": "WS-FIN-042.corp.local",
                "process_name": "",
                "parent_process": "",
                "command_line": "",
                "target_object": "",
                "hashes": "",
                "details": "FailureReason=0xC000006A Bad password",
            }
            for i in range(6)
        ],
        # Stage 2: Successful compromised logon (4624) + Special privileges (4672)
        {
            "timestamp_utc": _iso(11, 5),
            "log_source": "WindowsSecurity",
            "event_id": "4624",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "10",
            "src_ip": "192.0.2.88",
            "src_port": "51290",
            "dst_ip": "10.10.20.42",
            "dst_port": "3389",
            "dst_hostname": "WS-FIN-042.corp.local",
            "process_name": "svchost.exe",
            "parent_process": "services.exe",
            "command_line": "",
            "target_object": "",
            "hashes": "",
            "details": "RemoteInteractive logon after brute-force burst",
        },
        {
            "timestamp_utc": _iso(11, 6),
            "log_source": "WindowsSecurity",
            "event_id": "4672",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "10",
            "src_ip": "192.0.2.88",
            "src_port": "51290",
            "dst_ip": "10.10.20.42",
            "dst_port": "3389",
            "dst_hostname": "WS-FIN-042.corp.local",
            "process_name": "",
            "parent_process": "",
            "command_line": "",
            "target_object": "",
            "hashes": "",
            "details": "PrivilegeList=SeDebugPrivilege SeImpersonatePrivilege",
        },
        # Stage 3: Encoded PowerShell spawned from Outlook (4688 & Sysmon 1)
        {
            "timestamp_utc": _iso(15),
            "log_source": "WindowsSecurity",
            "event_id": "4688",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "2",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "",
            "dst_port": "0",
            "dst_hostname": "",
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "parent_process": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
            "command_line": f"powershell.exe -NoP -W Hidden -EncodedCommand {ps_encoded}",
            "target_object": "",
            "hashes": "",
            "details": "Process creation logged by Windows Security 4688",
        },
        {
            "timestamp_utc": _iso(15, 1),
            "log_source": "Sysmon",
            "event_id": "1",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "2",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "",
            "dst_port": "0",
            "dst_hostname": "",
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "parent_process": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
            "command_line": f"powershell.exe -NoP -W Hidden -EncodedCommand {ps_encoded}",
            "target_object": "",
            "hashes": f"SHA256={SYNTHETIC_AGENT_SHA256}",
            "details": "Sysmon ProcessCreate GUID={11111111-2222-3333-4444-555555555555}",
        },
        # Stage 3: Staging file drop (Sysmon 11)
        {
            "timestamp_utc": _iso(16),
            "log_source": "Sysmon",
            "event_id": "11",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "",
            "dst_port": "0",
            "dst_hostname": "",
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "parent_process": "",
            "command_line": "",
            "target_object": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
            "hashes": f"SHA256={SYNTHETIC_AGENT_SHA256}",
            "details": "Sysmon FileCreate in user Temp directory",
        },
        # Stage 3: Persistence - Scheduled Task (4698), Service Install (7045), Registry Run Key (Sysmon 13)
        {
            "timestamp_utc": _iso(18),
            "log_source": "WindowsSecurity",
            "event_id": "4698",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "",
            "dst_port": "0",
            "dst_hostname": "",
            "process_name": "C:\\Windows\\System32\\schtasks.exe",
            "parent_process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": 'schtasks.exe /Create /TN "TelemetrySyncDaily" /TR "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe" /SC ONLOGON',
            "target_object": "\\TelemetrySyncDaily",
            "hashes": "",
            "details": "Scheduled task created for logon persistence",
        },
        {
            "timestamp_utc": _iso(19),
            "log_source": "WindowsSecurity",
            "event_id": "7045",
            "host": "WS-FIN-042",
            "user": "NT AUTHORITY\\SYSTEM",
            "logon_type": "",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "",
            "dst_port": "0",
            "dst_hostname": "",
            "process_name": "C:\\Windows\\System32\\services.exe",
            "parent_process": "",
            "command_line": "",
            "target_object": "SyncDiagSvc",
            "hashes": f"SHA256={SYNTHETIC_SVC_SHA256}",
            "details": "ServiceName=SyncDiagSvc ImagePath=C:\\ProgramData\\SyncHelper\\svc_host.exe StartType=auto",
        },
        {
            "timestamp_utc": _iso(20),
            "log_source": "Sysmon",
            "event_id": "13",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "",
            "dst_port": "0",
            "dst_hostname": "",
            "process_name": "C:\\Windows\\System32\\reg.exe",
            "parent_process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v TelemetrySync /t REG_SZ /d "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe" /f',
            "target_object": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\TelemetrySync",
            "hashes": "",
            "details": "SetValue: C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
        },
        # Stage 4: Lateral movement to WS-ENG-019
        {
            "timestamp_utc": _iso(35),
            "log_source": "Sysmon",
            "event_id": "1",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "",
            "src_ip": "10.10.20.42",
            "src_port": "0",
            "dst_ip": "10.10.20.19",
            "dst_port": "445",
            "dst_hostname": "WS-ENG-019.corp.local",
            "process_name": "C:\\Windows\\System32\\net.exe",
            "parent_process": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
            "command_line": "net.exe use \\\\WS-ENG-019\\ADMIN$ /user:CORP\\evance",
            "target_object": "\\\\WS-ENG-019\\ADMIN$",
            "hashes": "",
            "details": "Admin share lateral movement command",
        },
        {
            "timestamp_utc": _iso(35, 3),
            "log_source": "Sysmon",
            "event_id": "3",
            "host": "WS-FIN-042",
            "user": "CORP\\evance",
            "logon_type": "",
            "src_ip": "10.10.20.42",
            "src_port": "54821",
            "dst_ip": "10.10.20.19",
            "dst_port": "445",
            "dst_hostname": "WS-ENG-019.corp.local",
            "process_name": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
            "parent_process": "",
            "command_line": "",
            "target_object": "",
            "hashes": f"SHA256={SYNTHETIC_AGENT_SHA256}",
            "details": "Protocol=tcp Outbound SMB connection to internal workstation",
        },
        {
            "timestamp_utc": _iso(35, 5),
            "log_source": "WindowsSecurity",
            "event_id": "4624",
            "host": "WS-ENG-019",
            "user": "CORP\\evance",
            "logon_type": "3",
            "src_ip": "10.10.20.42",
            "src_port": "54821",
            "dst_ip": "10.10.20.19",
            "dst_port": "445",
            "dst_hostname": "WS-ENG-019.corp.local",
            "process_name": "",
            "parent_process": "",
            "command_line": "",
            "target_object": "",
            "hashes": "",
            "details": "Network logon from WS-FIN-042 on WS-ENG-019",
        },
        # Stage 5: Outbound C2 connections (Sysmon 3)
        *[
            {
                "timestamp_utc": _iso(45 + i),
                "log_source": "Sysmon",
                "event_id": "3",
                "host": "WS-FIN-042",
                "user": "CORP\\evance",
                "logon_type": "",
                "src_ip": "10.10.20.42",
                "src_port": str(60100 + i),
                "dst_ip": "203.0.113.99",
                "dst_port": "8080",
                "dst_hostname": "c2-heartbeat.telemetry-sync.example",
                "process_name": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
                "parent_process": "",
                "command_line": "",
                "target_object": "",
                "hashes": f"SHA256={SYNTHETIC_AGENT_SHA256}",
                "details": "Protocol=tcp Periodic outbound HTTP beacon",
            }
            for i in range(4)
        ],
    ]

    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return output_path


def generate_kape_triage_bundle(output_path: Path) -> Path:
    """Stage 3: Generate simulated KAPE endpoint forensic triage JSON."""
    bundle = {
        "collection_metadata": {
            "tool": "KAPE-Synthetic-Collector",
            "hostname": "WS-FIN-042",
            "domain": "CORP.LOCAL",
            "ip_address": "10.10.20.42",
            "collected_utc": _iso(60),
        },
        "prefetch": [
            {
                "executable": "OUTLOOK.EXE",
                "prefetch_file": "OUTLOOK.EXE-5F2C9011.pf",
                "run_count": 42,
                "last_run_utc": _iso(14),
                "path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
            },
            {
                "executable": "POWERSHELL.EXE",
                "prefetch_file": "POWERSHELL.EXE-A1B2C3D4.pf",
                "run_count": 3,
                "last_run_utc": _iso(15),
                "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            },
            {
                "executable": "TELEMETRY_AGENT.EXE",
                "prefetch_file": "TELEMETRY_AGENT.EXE-99AA11BB.pf",
                "run_count": 5,
                "last_run_utc": _iso(48),
                "path": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
                "sha256": SYNTHETIC_AGENT_SHA256,
            },
        ],
        "registry_run_keys": [
            {
                "hive": "HKCU",
                "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value_name": "TelemetrySync",
                "value_data": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
                "last_write_utc": _iso(20),
            }
        ],
        "scheduled_tasks": [
            {
                "task_name": "\\TelemetrySyncDaily",
                "author": "CORP\\evance",
                "created_utc": _iso(18),
                "trigger": "OnLogon",
                "action_exec": "C:\\Users\\evance\\AppData\\Local\\Temp\\telemetry_agent.exe",
                "enabled": True,
            }
        ],
        "services": [
            {
                "service_name": "SyncDiagSvc",
                "image_path": "C:\\ProgramData\\SyncHelper\\svc_host.exe",
                "start_type": "Auto",
                "installed_utc": _iso(19),
                "sha256": SYNTHETIC_SVC_SHA256,
            }
        ],
    }
    output_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return output_path


def generate_linux_auth_log(output_path: Path) -> Path:
    """Stages 2 & 4: Generate synthetic Linux SSH brute-force and sudo escalation log."""
    lines = [
        f"{_syslog_ts(5)} srv-app-01 sshd[4102]: Accepted publickey for ops_admin from 10.10.5.12 port 49810 ssh2",
    ]
    for i in range(8):
        user = ["root", "admin", "ubuntu", "svc_deploy"][i % 4]
        lines.append(
            f"{_syslog_ts(22, i * 3)} srv-app-01 sshd[{4200 + i}]: Failed password for {'invalid user ' if user != 'svc_deploy' else ''}{user} from 192.0.2.88 port {52100 + i} ssh2"
        )
    lines.extend(
        [
            f"{_syslog_ts(23, 10)} srv-app-01 sshd[4250]: Accepted password for svc_deploy from 192.0.2.88 port 52199 ssh2",
            f"{_syslog_ts(23, 11)} srv-app-01 sshd[4250]: pam_unix(sshd:session): session opened for user svc_deploy(uid=1004) by (uid=0)",
            f"{_syslog_ts(25, 2)} srv-app-01 sudo: svc_deploy : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow",
            f"{_syslog_ts(26, 4)} srv-app-01 sudo: svc_deploy : TTY=pts/1 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash backup_adm",
            f"{_syslog_ts(26, 5)} srv-app-01 useradd[4312]: new user: name=backup_adm, UID=1009, GID=1009, home=/home/backup_adm, shell=/bin/bash",
        ]
    )
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def generate_cloud_audit_json(output_path: Path) -> Path:
    """Stages 2 & 4: Generate synthetic AWS/Entra ID anomalous login & inbox rule audit log."""
    events = [
        {
            "timestamp_utc": _iso(1),
            "provider": "EntraID",
            "event_name": "UserLoggedIn",
            "user_principal": "elena.vance@corp.example",
            "src_ip": "10.10.20.42",
            "country": "US",
            "mfa_status": "passed",
            "risk_level": "low",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "details": "Normal corporate workstation sign-in",
        },
        {
            "timestamp_utc": _iso(28),
            "provider": "EntraID",
            "event_name": "UserLoggedIn",
            "user_principal": "elena.vance@corp.example",
            "src_ip": "192.0.2.88",
            "country": "XZ",
            "mfa_status": "bypassed_legacy_auth",
            "risk_level": "high",
            "user_agent": "python-requests/2.31.0-sim",
            "details": "Impossible travel / legacy IMAP auth bypass from foreign IP 192.0.2.88",
        },
        {
            "timestamp_utc": _iso(30),
            "provider": "ExchangeOnline",
            "event_name": "New-InboxRule",
            "user_principal": "elena.vance@corp.example",
            "src_ip": "192.0.2.88",
            "country": "XZ",
            "mfa_status": "session_token",
            "risk_level": "high",
            "user_agent": "ExchangeAdminSession",
            "details": "RuleName=ArchiveInvoices ForwardTo=archive-drop@mail-relay-99.example DeleteMessage=True",
        },
        {
            "timestamp_utc": _iso(32),
            "provider": "AWS",
            "event_name": "CreateAccessKey",
            "user_principal": "elena.vance@corp.example",
            "src_ip": "192.0.2.88",
            "country": "XZ",
            "mfa_status": "assumed_role",
            "risk_level": "high",
            "user_agent": "aws-cli/2.15.0-sim",
            "details": "Created secondary IAM access key AKIAIOSFODNN7SYNTHETIC for svc-finance-export",
        },
    ]
    output_path.write_text(json.dumps(events, indent=2), encoding="utf-8")
    return output_path


def generate_c2_pcap(output_path: Path) -> Path:
    """Stage 5: Generate synthetic PCAP with DNS tunneling and periodic HTTP C2 beacons."""
    packets = []
    base_epoch = BASE_TIME.timestamp() + 45 * 60  # starts at +45m

    src_mac = "02:00:00:00:00:42"
    gw_mac = "02:00:00:00:00:01"

    # 1. Baseline normal DNS + HTTP
    normal_domains = ["portal.corp.example", "intranet.corp.local", "time.corp.local"]
    for idx, domain in enumerate(normal_domains):
        pkt = (
            Ether(src=src_mac, dst=gw_mac)
            / IP(src="10.10.20.42", dst="10.10.1.10")
            / UDP(sport=53000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain))
        )
        pkt.time = base_epoch + idx * 5.0
        packets.append(pkt)

    # 2. Suspicious DNS tunneling queries (high-entropy hex-encoded subdomains)
    tunnel_chunks = [
        "656c656e612e76616e636540636f72702e6578616d706c65",
        "494e562d38383431322d776972652d72656d697474616e63",
        "7376635f6465706c6f793a31302e31302e33302e31353a70",
        "6b65793d414b4941494f53464f444e4e3753594e544845",
        "63322d73657373696f6e2d393931322d636865636b696e",
        "657866696c2d626c6f636b2d3030362d66696e616e6365",
    ]
    for idx, chunk in enumerate(tunnel_chunks):
        qname = f"{chunk}.exfil.telemetry-sync.example"
        pkt = (
            Ether(src=src_mac, dst=gw_mac)
            / IP(src="10.10.20.42", dst="10.10.1.10")
            / UDP(sport=54100 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = base_epoch + 15.0 + idx * 3.0
        packets.append(pkt)

    # 3. Periodic HTTP C2 Beacons (~60s interval, very low jitter) to 203.0.113.99:8080
    beacon_offsets = [0.0, 60.2, 120.0, 180.5, 240.1, 300.3, 360.0]
    for idx, offset in enumerate(beacon_offsets):
        t = base_epoch + 40.0 + offset
        sport = 60200 + idx
        http_req = (
            f"GET /api/v1/beacon?host=WS-FIN-042&seq={idx + 1} HTTP/1.1\r\n"
            "Host: c2-heartbeat.telemetry-sync.example:8080\r\n"
            "User-Agent: TelemetrySyncAgent/1.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")

        syn = (
            Ether(src=src_mac, dst=gw_mac)
            / IP(src="10.10.20.42", dst="203.0.113.99")
            / TCP(sport=sport, dport=8080, flags="S", seq=1000 + idx * 100)
        )
        syn.time = t

        push = (
            Ether(src=src_mac, dst=gw_mac)
            / IP(src="10.10.20.42", dst="203.0.113.99")
            / TCP(sport=sport, dport=8080, flags="PA", seq=1001 + idx * 100, ack=2001)
            / Raw(load=http_req)
        )
        push.time = t + 0.05

        resp = (
            Ether(src=gw_mac, dst=src_mac)
            / IP(src="203.0.113.99", dst="10.10.20.42")
            / TCP(sport=8080, dport=sport, flags="PA", seq=2001, ack=1001 + idx * 100 + len(http_req))
            / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"cmd\":\"sleep\"}")
        )
        resp.time = t + 0.12

        packets.extend([syn, push, resp])

    packets.sort(key=lambda p: float(p.time))
    wrpcap(str(output_path), packets)
    return output_path


def generate_offline_threat_intel(output_path: Path) -> Path:
    """Generate offline threat-intelligence JSON fallback for deterministic enrichment."""
    intel = {
        "ips": {
            "192.0.2.88": {
                "reputation": "malicious",
                "category": "brute_force_and_credential_abuse",
                "confidence": 92,
                "source": "SentinelTrace-Offline-TI",
            },
            "198.51.100.44": {
                "reputation": "suspicious",
                "category": "phishing_smtp_relay",
                "confidence": 85,
                "source": "SentinelTrace-Offline-TI",
            },
            "203.0.113.99": {
                "reputation": "malicious",
                "category": "c2_infrastructure",
                "confidence": 96,
                "source": "SentinelTrace-Offline-TI",
            },
        },
        "domains": {
            "telemetry-sync.example": {
                "reputation": "malicious",
                "category": "c2_and_exfiltration_domain",
                "confidence": 95,
                "source": "SentinelTrace-Offline-TI",
            },
            "c2-heartbeat.telemetry-sync.example": {
                "reputation": "malicious",
                "category": "c2_beacon_endpoint",
                "confidence": 97,
                "source": "SentinelTrace-Offline-TI",
            },
            "exfil.telemetry-sync.example": {
                "reputation": "malicious",
                "category": "dns_tunneling",
                "confidence": 94,
                "source": "SentinelTrace-Offline-TI",
            },
            "mail-relay-99.example": {
                "reputation": "suspicious",
                "category": "phishing_infrastructure",
                "confidence": 84,
                "source": "SentinelTrace-Offline-TI",
            },
        },
        "hashes": {
            SYNTHETIC_AGENT_SHA256: {
                "reputation": "malicious",
                "family": "Synthetic.TelemetryAgent.Sim",
                "confidence": 95,
                "source": "SentinelTrace-Offline-TI",
            },
            SYNTHETIC_SVC_SHA256: {
                "reputation": "suspicious",
                "family": "Synthetic.SyncDiagSvc.Sim",
                "confidence": 88,
                "source": "SentinelTrace-Offline-TI",
            },
        },
    }
    output_path.write_text(json.dumps(intel, indent=2), encoding="utf-8")
    return output_path


def generate_all(data_dir: Path | str = "data") -> Dict[str, Path]:
    """Generate the complete 5-stage synthetic attack dataset into `data_dir`."""
    target = Path(data_dir)
    target.mkdir(parents=True, exist_ok=True)

    return {
        "phishing_eml": generate_phishing_eml(target / "phishing_sample.eml"),
        "windows_sysmon_csv": generate_windows_sysmon_csv(target / "windows_sysmon_events.csv"),
        "kape_triage_json": generate_kape_triage_bundle(target / "kape_triage_bundle.json"),
        "linux_auth_log": generate_linux_auth_log(target / "linux_auth.log"),
        "cloud_audit_json": generate_cloud_audit_json(target / "cloud_audit.json"),
        "c2_traffic_pcap": generate_c2_pcap(target / "c2_traffic.pcap"),
        "offline_threat_intel": generate_offline_threat_intel(target / "threat_intel_offline.json"),
    }


if __name__ == "__main__":
    generated = generate_all()
    for label, path in generated.items():
        print(f"[GENERATED] {label}: {path} ({path.stat().st_size} bytes)")

