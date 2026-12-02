# Incident Investigation Report — CASE-2026-001

**Classification:** CRITICAL | **Lead Analyst:** SOC-Lead-Analyst | **Standard:** NIST SP 800-61 | **Generated (UTC):** 2026-12-02T19:14:52Z
**Incident Window (UTC):** `2026-11-18T08:16:00Z` → `2026-11-18T09:06:40Z`

---

## 1. Executive Summary

Investigation led by SOC-Lead-Analyst across 6 registered evidence artifact(s), yielding 11 confirmed finding(s) and 4 analytical hypothesis item(s) mapped to MITRE ATT&CK and the Cyber Kill Chain.

- **Confirmed Findings (`CONFIRMED_FINDING`):** 11
- **Analytical Hypotheses (`HYPOTHESIS`):** 4
- **Unverified Risk Note (`HYPOTHESIS`):** Analytical hypotheses highlight potential unverified lateral execution or broader campaign attribution requiring targeted endpoint/network verification.

### Confirmed Findings Overview
| ID | Epistemic Status | Severity | MITRE ATT&CK | Kill Chain | Title |
|---|---|---|---|---|---|
| EML-001 | `CONFIRMED_FINDING` | HIGH | `T1566.001` (Initial Access) | Delivery | Phishing Email Authentication Failure & Spoofed Reply-To Header |
| EML-002 | `CONFIRMED_FINDING` | HIGH | `T1027` (Defense Evasion) | Weaponization | Obfuscated Payload Staging Indicators Decoded in Phishing Artifact |
| SIEM-001 | `CONFIRMED_FINDING` | CRITICAL | `T1110.001` (Credential Access) | Exploitation | Windows Brute-Force Login Followed by Privileged Logon |
| SIEM-002 | `CONFIRMED_FINDING` | HIGH | `T1059.001` (Execution) | Exploitation | Obfuscated PowerShell Execution Spawned by Office Client |
| SIEM-003 | `CONFIRMED_FINDING` | CRITICAL | `T1053.005` (Persistence) | Installation | Endpoint Persistence Established via Scheduled Task, Service & Registry Run Key |
| SIEM-004 | `CONFIRMED_FINDING` | HIGH | `T1021.002` (Lateral Movement) | Actions on Objectives | Internal SMB Lateral Movement Activity to WS-ENG-019 |
| SIEM-006 | `CONFIRMED_FINDING` | CRITICAL | `T1548.003` (Privilege Escalation) | Installation | Linux SSH Brute-Force Compromise & Unauthorized Privilege Escalation |
| SIEM-007 | `CONFIRMED_FINDING` | CRITICAL | `T1114.003` (Persistence) | Actions on Objectives | Cloud Account Compromise, Legacy MFA Bypass & Data Forwarding Rule |
| SIEM-008 | `CONFIRMED_FINDING` | CRITICAL | `T1071.001` (Command and Control) | Command & Control | Endpoint Outbound Connections to Threat-Intel Flagged C2 Infrastructure |
| PCAP-001 | `CONFIRMED_FINDING` | CRITICAL | `T1071.001` (Command and Control) | Command & Control | Periodic Outbound HTTP Beaconing Detected |
| PCAP-002 | `CONFIRMED_FINDING` | HIGH | `T1048.003` (Exfiltration) | Actions on Objectives | High-Entropy / Hex-Encoded DNS Queries (DNS Tunneling Indicator) |

### Analytical Hypotheses Requiring Further Triage
- **EML-003 [`HYPOTHESIS` | Confidence 72% | `T1566.002`]:** Targeted Financial Spearphishing Campaign Attribution — Invoice-themed lure and relay infrastructure suggest a targeted financial spearphishing campaign aimed at compromising victim credentials and staging stage-2 tooling; requires correlation with endpoint and cloud login telemetry to confirm execution.
- **SIEM-005 [`HYPOTHESIS` | Confidence 65% | `T1021.002`]:** Potential Secondary Implant Execution on WS-ENG-019 — Network logon and ADMIN$ access on WS-ENG-019 were observed, but no Sysmon process creation telemetry from WS-ENG-019 is present in this dataset; full execution on WS-ENG-019 remains an unverified hypothesis pending endpoint triage.
- **SIEM-009 [`HYPOTHESIS` | Confidence 80% | `T1078`]:** Unified Multi-Stage Intrusion Attribution Across Endpoint, Linux & Cloud — Shared attacker IP infrastructure (192[.]0[.]2[.]88) across Windows RDP, Linux SSH, and Entra ID/AWS suggests a single coordinated intrusion operator who harvested credentials via phishing before pivoting cross-platform.
- **PCAP-003 [`HYPOTHESIS` | Confidence 78% | `T1041`]:** Suspected Coordinated C2 Channel & Staged Data Exfiltration — Hex-decoded DNS query labels and HTTP beacon URIs suggest staged credential and invoice metadata exfiltration over dual C2/DNS channels; total exfiltrated data scope beyond captured packets remains unverified.

---

## 2. Detection & Triage

- **Chain of Custody Verification:** `6/6 INTACT`
- **Phishing Email Triage:** Subject `URGENT: Q4 Wire Remittance Verification Required (#INV-88412)` | SPF=`fail`, DKIM=`fail`, DMARC=`fail`, Reply-To Mismatch=`True`, Decoded Layers=`2`
- **PCAP Network Triage:** Total Packets=`30`, DNS Anomalies=`6`, C2 Beacon Candidates=`1`

### Evidence Locker Chain-of-Custody Ledger
| Evidence ID | File | Source Type | Size (B) | SHA-256 | Integrity |
|---|---|---|---|---|---|
| EVD-FCD8AFBFB839 | `phishing_sample.eml` | phishing_eml | 2183 | `fcd8afbfb839f8dd12770089602068454bcb982ea9d4d1c4eaa61bb73fe79709` | `INTACT` |
| EVD-23CF9FEE3335 | `c2_traffic.pcap` | network_pcap | 4157 | `23cf9fee3335da19e5f3c527247583380d6ef78e0e3ef6424950a72ce88fcee1` | `INTACT` |
| EVD-E29A0EDCBDB5 | `windows_sysmon_events.csv` | windows_sysmon_csv | 6539 | `e29a0edcbdb5ebd8fd505da78514c2c667d04bb0d65a401657f4e5a104c78001` | `INTACT` |
| EVD-85F2AE5BE7A3 | `linux_auth.log` | linux_auth_log | 1623 | `85f2ae5be7a3c32db2ecb8bfb4cb7f8703099c6e7ec36302f21d052c38c25840` | `INTACT` |
| EVD-06B92F4BFD6B | `cloud_audit.json` | cloud_audit_json | 1694 | `06b92f4bfd6b98c9afdbb42914f58a6ad8ef3014be27e8ff1fdda217d0452246` | `INTACT` |
| EVD-D99FF5138622 | `kape_triage_bundle.json` | kape_triage_json | 2022 | `d99ff51386220b324eef9fd32640bad74d78407827c8b7b9e20b8e41f54bd56d` | `INTACT` |

---

## 3. Scoping

### Confirmed Scope (`CONFIRMED_FINDING`)
- **Affected Hosts / Platforms:** `10[.]10[.]20[.]42`, `AWS`, `EntraID`, `ExchangeOnline`, `WS-ENG-019`, `WS-FIN-042`, `srv-app-01`
- **Affected Accounts / Identities:** `CORP\evance`, `Elena Vance <elena[.]vance@corp[.]example>`, `NT AUTHORITY\SYSTEM`, `admin`, `backup_adm`, `elena[.]vance@corp[.]example`, `root`, `svc_deploy`, `ubuntu`
- **KAPE Corroborated Artifacts:** Prefetch=3, RunKeys=1, ScheduledTasks=1, Services=1

### Suspected / Unverified Scope (`HYPOTHESIS`)
- WS-ENG-019 full process execution state (no Sysmon process logs collected yet)
- Total volume/contents of staged data potentially exfiltrated prior to PCAP capture

---

## 4. Chronological Timeline

| UTC Timestamp | Source | Host / Identity | MITRE | Kill Chain | Status | Summary | Evidence SHA-256 (Prefix) |
|---|---|---|---|---|---|---|---|
| `2026-11-18T08:16:00Z` | `cloud_audit.json` | EntraID (elena.vance@corp.example) | `T1078.004` | Exploitation | `CONFIRMED_FINDING` | [EntraID:UserLoggedIn] country=US mfa=passed risk=low Normal corporate workstation sign-in | `06b92f4bfd6b` |
| `2026-11-18T08:17:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1078` | Exploitation | `CONFIRMED_FINDING` | [WindowsSecurity:4624] Interactive workstation unlock | `e29a0edcbdb5` |
| `2026-11-18T08:20:00Z` | `linux_auth.log` | srv-app-01 (ops_admin) | `T1078` | Exploitation | `CONFIRMED_FINDING` | [ssh_accepted] Accepted publickey for ops_admin from 10.10.5.12 port 49810 ssh2 | `85f2ae5be7a3` |
| `2026-11-18T08:25:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1110.001` | Exploitation | `CONFIRMED_FINDING` | [WindowsSecurity:4625] FailureReason=0xC000006A Bad password | `e29a0edcbdb5` |
| `2026-11-18T08:25:04Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1110.001` | Exploitation | `CONFIRMED_FINDING` | [WindowsSecurity:4625] FailureReason=0xC000006A Bad password | `e29a0edcbdb5` |
| `2026-11-18T08:26:05Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1078` | Exploitation | `CONFIRMED_FINDING` | [WindowsSecurity:4624] RemoteInteractive logon after brute-force burst | `e29a0edcbdb5` |
| `2026-11-18T08:26:06Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1078` | Privilege Escalation | `CONFIRMED_FINDING` | [WindowsSecurity:4672] PrivilegeList=SeDebugPrivilege SeImpersonatePrivilege | `e29a0edcbdb5` |
| `2026-11-18T08:30:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1059.001` | Exploitation | `CONFIRMED_FINDING` | [WindowsSecurity:4688] Process creation logged by Windows Security 4688 \| Cmd: powershell.exe -NoP -W Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMASQBN | `e29a0edcbdb5` |
| `2026-11-18T08:30:01Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1059.001` | Exploitation | `CONFIRMED_FINDING` | [Sysmon:1] Sysmon ProcessCreate GUID={11111111-2222-3333-4444-555555555555} \| Cmd: powershell.exe -NoP -W Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMASQBN | `e29a0edcbdb5` |
| `2026-11-18T08:31:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1105` | Installation | `CONFIRMED_FINDING` | [Sysmon:11] Sysmon FileCreate in user Temp directory | `e29a0edcbdb5` |
| `2026-11-18T08:33:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1053.005` | Installation | `CONFIRMED_FINDING` | [WindowsSecurity:4698] Scheduled task created for logon persistence \| Cmd: schtasks.exe /Create /TN "TelemetrySyncDaily" /TR "C:\Users\evance\AppData\Local\Temp\tele | `e29a0edcbdb5` |
| `2026-11-18T08:34:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (NT AUTHORITY\SYSTEM) | `T1543.003` | Installation | `CONFIRMED_FINDING` | [WindowsSecurity:7045] ServiceName=SyncDiagSvc ImagePath=C:\ProgramData\SyncHelper\svc_host.exe StartType=auto | `e29a0edcbdb5` |
| `2026-11-18T08:35:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1547.001` | Installation | `CONFIRMED_FINDING` | [Sysmon:13] SetValue: C:\Users\evance\AppData\Local\Temp\telemetry_agent.exe \| Cmd: reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v TelemetrySync /t REG_SZ  | `e29a0edcbdb5` |
| `2026-11-18T08:37:00Z` | `linux_auth.log` | srv-app-01 (root) | `T1110.001` | Exploitation | `CONFIRMED_FINDING` | [ssh_failed_password] Failed password for invalid user root from 192.0.2.88 port 52100 ssh2 | `85f2ae5be7a3` |
| `2026-11-18T08:37:03Z` | `linux_auth.log` | srv-app-01 (admin) | `T1110.001` | Exploitation | `CONFIRMED_FINDING` | [ssh_failed_password] Failed password for invalid user admin from 192.0.2.88 port 52101 ssh2 | `85f2ae5be7a3` |
| `2026-11-18T08:38:10Z` | `linux_auth.log` | srv-app-01 (svc_deploy) | `T1078` | Exploitation | `CONFIRMED_FINDING` | [ssh_accepted] Accepted password for svc_deploy from 192.0.2.88 port 52199 ssh2 | `85f2ae5be7a3` |
| `2026-11-18T08:38:11Z` | `linux_auth.log` | srv-app-01 (unknown) | `T1078` | Execution | `CONFIRMED_FINDING` | [sshd] pam_unix(sshd:session): session opened for user svc_deploy(uid=1004) by (uid=0) | `85f2ae5be7a3` |
| `2026-11-18T08:40:02Z` | `linux_auth.log` | srv-app-01 (svc_deploy) | `T1548.003` | Installation | `CONFIRMED_FINDING` | [sudo_command] svc_deploy : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow \| Cmd: /bin/cat /etc/shadow | `85f2ae5be7a3` |
| `2026-11-18T08:41:04Z` | `linux_auth.log` | srv-app-01 (svc_deploy) | `T1548.003` | Installation | `CONFIRMED_FINDING` | [sudo_command] svc_deploy : TTY=pts/1 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash backup_adm \| Cmd: /usr/sbin/useradd -m -s /bin/bash backup_adm | `85f2ae5be7a3` |
| `2026-11-18T08:41:05Z` | `linux_auth.log` | srv-app-01 (backup_adm) | `T1136.001` | Installation | `CONFIRMED_FINDING` | [local_user_created] new user: name=backup_adm, UID=1009, GID=1009, home=/home/backup_adm, shell=/bin/bash | `85f2ae5be7a3` |
| `2026-11-18T08:43:00Z` | `cloud_audit.json` | EntraID (elena.vance@corp.example) | `T1078.004` | Exploitation | `CONFIRMED_FINDING` | [EntraID:UserLoggedIn] country=XZ mfa=bypassed_legacy_auth risk=high Impossible travel / legacy IMAP auth bypass from foreign IP 192.0.2.88 | `06b92f4bfd6b` |
| `2026-11-18T08:45:00Z` | `cloud_audit.json` | ExchangeOnline (elena.vance@corp.example) | `T1114.003` | Actions on Objectives | `CONFIRMED_FINDING` | [ExchangeOnline:New-InboxRule] country=XZ mfa=session_token risk=high RuleName=ArchiveInvoices ForwardTo=archive-drop@mail-relay-99.example DeleteMessage=True | `06b92f4bfd6b` |
| `2026-11-18T08:47:00Z` | `cloud_audit.json` | AWS (elena.vance@corp.example) | `T1098.001` | Installation | `CONFIRMED_FINDING` | [AWS:CreateAccessKey] country=XZ mfa=assumed_role risk=high Created secondary IAM access key AKIAIOSFODNN7SYNTHETIC for svc-finance-export | `06b92f4bfd6b` |
| `2026-11-18T08:50:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1059.001` | Exploitation | `CONFIRMED_FINDING` | [Sysmon:1] Admin share lateral movement command \| Cmd: net.exe use \\WS-ENG-019\ADMIN$ /user:CORP\evance | `e29a0edcbdb5` |
| `2026-11-18T08:50:03Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | [Sysmon:3] Protocol=tcp Outbound SMB connection to internal workstation | `e29a0edcbdb5` |
| `2026-11-18T08:50:05Z` | `windows_sysmon_events.csv` | WS-ENG-019 (CORP\evance) | `T1078` | Exploitation | `CONFIRMED_FINDING` | [WindowsSecurity:4624] Network logon from WS-FIN-042 on WS-ENG-019 | `e29a0edcbdb5` |
| `2026-11-18T09:00:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | [Sysmon:3] Protocol=tcp Periodic outbound HTTP beacon | `e29a0edcbdb5` |
| `2026-11-18T09:00:15Z` | `c2_traffic.pcap` | 10[.]10[.]20[.]42 | `T1048.003` | Actions on Objectives | `CONFIRMED_FINDING` | High-entropy DNS tunneling query: 656c656e612e76616e636540636f72702e6578616d706c65[.]exfil[.]telemetry-sync[.]example (long_label=48, hex_encoded_payload) | `23cf9fee3335` |
| `2026-11-18T09:00:18Z` | `c2_traffic.pcap` | 10[.]10[.]20[.]42 | `T1048.003` | Actions on Objectives | `CONFIRMED_FINDING` | High-entropy DNS tunneling query: 494e562d38383431322d776972652d72656d697474616e63[.]exfil[.]telemetry-sync[.]example (long_label=48, hex_encoded_payload) | `23cf9fee3335` |
| `2026-11-18T09:00:40Z` | `c2_traffic.pcap` | 10[.]10[.]20[.]42 | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | Periodic HTTP beacon GET hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=1 | `23cf9fee3335` |
| `2026-11-18T09:01:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | [Sysmon:3] Protocol=tcp Periodic outbound HTTP beacon | `e29a0edcbdb5` |
| `2026-11-18T09:01:40Z` | `c2_traffic.pcap` | 10[.]10[.]20[.]42 | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | Periodic HTTP beacon GET hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=2 | `23cf9fee3335` |
| `2026-11-18T09:02:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | [Sysmon:3] Protocol=tcp Periodic outbound HTTP beacon | `e29a0edcbdb5` |
| `2026-11-18T09:03:00Z` | `windows_sysmon_events.csv` | WS-FIN-042 (CORP\evance) | `T1071.001` | Command & Control | `CONFIRMED_FINDING` | [Sysmon:3] Protocol=tcp Periodic outbound HTTP beacon | `e29a0edcbdb5` |
| `2026-11-18T09:06:40Z` | `Cross-Source Correlation` | WS-ENG-019 / External Actor | `T1021.002` | Actions on Objectives | `HYPOTHESIS` | Analytical hypotheses requiring additional endpoint/network scoping beyond currently ingested telemetry. | `e29a0edcbdb5` |
| `Wed, 18 Nov 2026 08:15:00 +0000` | `phishing_sample.eml` | Elena Vance <elena[.]vance@corp[.]example> | `T1566.001` | Delivery | `CONFIRMED_FINDING` | Spearphishing email 'URGENT: Q4 Wire Remittance Verification Required (#INV-88412)' delivered with SPF=fail, DKIM=fail, DMARC=fail and spoofed Reply-To. | `fcd8afbfb839` |

---

## 5. Defanged Indicators of Compromise (IOCs)

- **URLs (Defanged):** `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=1`, `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=2`, `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=3`, `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=4`, `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=5`, `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=6`, `hxxp://c2-heartbeat[.]telemetry-sync[.]example:8080/api/v1/beacon?host=WS-FIN-042&seq=7`, `hxxp://cdn-update[.]telemetry-sync[.]example/portal/login`, `hxxp://cdn-update[.]telemetry-sync[.]example/stage2/invoice_viewer.ps1`
- **Domains (Defanged):** `494e562d38383431322d776972652d72656d697474616e63[.]exfil[.]telemetry-sync[.]example`, `63322d73657373696f6e2d393931322d636865636b696e[.]exfil[.]telemetry-sync[.]example`, `656c656e612e76616e636540636f72702e6578616d706c65[.]exfil[.]telemetry-sync[.]example`, `657866696c2d626c6f636b2d3030362d66696e616e6365[.]exfil[.]telemetry-sync[.]example`, `6b65793d414b4941494f53464f444e4e3753594e544845[.]exfil[.]telemetry-sync[.]example`, `7376635f6465706c6f793a31302e31302e33302e31353a70[.]exfil[.]telemetry-sync[.]example`, `acme-support[.]example`, `c2-heartbeat[.]telemetry-sync[.]example`, `cdn-update[.]telemetry-sync[.]example`, `mail-relay-99[.]example`, `mx1[.]corp[.]example`, `smtp-out[.]mail-relay-99[.]example`
- **IP Addresses (Defanged):** `192[.]0[.]2[.]88`, `198[.]51[.]100[.]44`, `203[.]0[.]113[.]99`
- **SHA-256 Hashes:** `46811d15a55e80152cb0e4c113cef6be44cc805ebdce3a19b9c1dba06c7def23`, `751766f87df51a8008abe54e737778c20de08de8712d96d5819bc33696b7361e`, `886e1d727370f872076595de7e7e0a18cd6548b36a58127a8531fda68e6fbba4`
- **Persistence Artifacts:** `C:\Users\evance\AppData\Local\Temp\telemetry_agent.exe`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TelemetrySync`, `SyncDiagSvc`, `\TelemetrySyncDaily`

---

## 6. Containment & Eradication Playbook

### SOAR-001: Phishing Delivery Quarantine & Sender Infrastructure Block (`T1566.001` | `CONFIRMED_FINDING` | P2-HIGH)
- **[IMMEDIATE_CONTAINMENT] Quarantine Phishing Message Tenant-Wide:** Purge or soft-delete matching Message-ID and subject across all enterprise mailboxes.
  - Action: `New-ComplianceSearchAction -SearchName 'Phish_INV88412' -Purge -PurgeType SoftDelete`
- **[IMMEDIATE_CONTAINMENT] Block Phishing Relay & Lure Domains:** Add originating SMTP relay IP and decoded staging URLs/domains to Secure Email & Web Gateways.
  - Action: `secops-gw block-list add --type domain,ip --indicators 198[.]51[.]100[.]44,acme-support[.]example,c2-heartbeat[.]telemetry-sync[.]example,cdn-update[.]telemetry-sync[.]example,hxxp://cdn-update[.]telemetry-sync[.]example/portal/login,hxxp://cdn-update[.]telemetry-sync[.]example/stage2/invoice_viewer.ps1`

### SOAR-002: Obfuscated Payload Staging & URL Sinkhole Playbook (`T1027` | `CONFIRMED_FINDING` | P2-HIGH)
- **[IMMEDIATE_CONTAINMENT] Sinkhole Decoded Staging Domains:** Redirect decoded staging domains to internal DNS sinkhole and block HTTP egress.
  - Action: `dns-sinkhole add --domains hxxp://cdn-update[.]telemetry-sync[.]example/portal/login,hxxp://cdn-update[.]telemetry-sync[.]example/stage2/invoice_viewer.ps1,acme-support[.]example,c2-heartbeat[.]telemetry-sync[.]example,cdn-update[.]telemetry-sync[.]example,mail-relay-99[.]example --action NXDOMAIN_LOG`

### SOAR-003: Phishing Delivery Quarantine & Sender Infrastructure Block (`T1566.002` | `HYPOTHESIS` | P3-MEDIUM)
- **[TRIAGE_VERIFICATION] Quarantine Phishing Message Tenant-Wide:** Purge or soft-delete matching Message-ID and subject across all enterprise mailboxes.
  - Action: `New-ComplianceSearchAction -SearchName 'Phish_INV88412' -Purge -PurgeType SoftDelete`
- **[TRIAGE_VERIFICATION] Block Phishing Relay & Lure Domains:** Add originating SMTP relay IP and decoded staging URLs/domains to Secure Email & Web Gateways.
  - Action: `secops-gw block-list add --type domain,ip --indicators hxxp://cdn-update[.]telemetry-sync[.]example/portal/login,hxxp://cdn-update[.]telemetry-sync[.]example/stage2/invoice_viewer.ps1`

### SOAR-004: Brute-Force & Compromised Credential Containment (`T1110.001` | `CONFIRMED_FINDING` | P1-CRITICAL)
- **[IMMEDIATE_CONTAINMENT] Revoke Active Sessions & Reset Compromised Account Credentials:** Force sign-out across AD/Entra ID and rotate passwords for affected accounts.
  - Action: `Revoke-MgUserSignInSession -UserId 'CORP\evance' ; Reset-ADAccountPassword -Identity 'CORP\evance'`
- **[IMMEDIATE_CONTAINMENT] Block Brute-Force Source IPs at Perimeter Firewall:** Apply temporary deny rule for external brute-force source IP addresses.
  - Action: `fw-ctl rule add --direction inbound --action deny --src 192[.]0[.]2[.]88`

### SOAR-005: Host Isolation & Encoded PowerShell Triage (`T1059.001` | `CONFIRMED_FINDING` | P2-HIGH)
- **[IMMEDIATE_CONTAINMENT] Network-Isolate Compromised Workstation via EDR:** Place affected endpoint in reversible host containment allowing only EDR/forensic management traffic.
  - Action: `edr-ctl isolate --hosts WS-FIN-042 --preserve-forensic-channel`
- **[TRIAGE_VERIFICATION] Acquire Memory Image & PowerShell ScriptBlock Logs:** Collect volatile memory and Microsoft-Windows-PowerShell/Operational EVTX before remediation.
  - Action: `kape-collect --target WS-FIN-042 --modules Memory,PowerShellLogs,Evtx`

### SOAR-006: Endpoint Persistence Eradication (Tasks, Services & Run Keys) (`T1053.005` | `CONFIRMED_FINDING` | P1-CRITICAL)
- **[ERADICATION] Remove Malicious Scheduled Task:** Disable and delete unauthorized scheduled task TelemetrySyncDaily.
  - Action: `schtasks /Delete /TN "\TelemetrySyncDaily" /F`
- **[ERADICATION] Stop & Delete Unauthorized Windows Service:** Halt and unregister SyncDiagSvc service created via Event 7045.
  - Action: `sc stop SyncDiagSvc ; sc delete SyncDiagSvc`
- **[ERADICATION] Remove Registry Run Key & Quarantine Staged Binary:** Delete HKCU Run persistence value and preserve binary hash copy in quarantine.
  - Action: `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TelemetrySync /f`

### SOAR-007: SMB Lateral Movement Containment & Target Host Verification (`T1021.002` | `CONFIRMED_FINDING` | P2-HIGH)
- **[IMMEDIATE_CONTAINMENT] Restrict East-West SMB/WinRM & Isolate Target Host:** Isolate lateral target workstation pending KAPE/Sysmon verification.
  - Action: `edr-ctl isolate --hosts WS-ENG-019,WS-FIN-042 --block-smb-east-west`

### SOAR-008: SMB Lateral Movement Containment & Target Host Verification (`T1021.002` | `HYPOTHESIS` | P3-MEDIUM)
- **[TRIAGE_VERIFICATION] Restrict East-West SMB/WinRM & Isolate Target Host:** Isolate lateral target workstation pending KAPE/Sysmon verification.
  - Action: `edr-ctl isolate --hosts WS-ENG-019 --block-smb-east-west`

### SOAR-009: Linux Compromised Account & Backdoor User Eradication (`T1548.003` | `CONFIRMED_FINDING` | P1-CRITICAL)
- **[IMMEDIATE_CONTAINMENT] Lock Compromised Service Account & Unauthorized Local User:** Disable SSH password auth, lock svc_deploy and backdoor account backup_adm, and terminate active sessions.
  - Action: `sudo usermod -L svc_deploy && sudo usermod -L backup_adm && sudo pkill -u svc_deploy`
- **[ERADICATION] Audit Sudoers, Authorized Keys & Remove Backdoor Account:** Verify /etc/sudoers, inspect ~/.ssh/authorized_keys, and remove unauthorized backup_adm account after imaging.
  - Action: `sudo deluser --remove-home backup_adm`

### SOAR-010: Cloud Mailbox Forwarding Rule & IAM Key Remediation (`T1114.003` | `CONFIRMED_FINDING` | P1-CRITICAL)
- **[IMMEDIATE_CONTAINMENT] Disable Legacy Auth & Revoke Cloud Refresh Tokens:** Block legacy IMAP/POP/Basic auth in Conditional Access and invalidate all Entra ID sessions.
  - Action: `Revoke-MgUserSignInSession -UserId 'elena[.]vance@corp[.]example'`
- **[ERADICATION] Remove Unauthorized Exchange Forwarding Rule:** Delete malicious New-InboxRule forwarding mail to external relay domain.
  - Action: `Remove-InboxRule -Mailbox 'elena[.]vance@corp[.]example' -Identity 'ArchiveInvoices' -Confirm:$false`
- **[ERADICATION] Deactivate Unauthorized AWS IAM Access Key:** Deactivate and delete newly minted IAM access keys created from anomalous IP.
  - Action: `aws iam update-access-key --access-key-id AKIAIOSFODNN7SYNTHETIC --status Inactive`

### SOAR-011: C2 HTTP Beaconing Perimeter Egress Block (`T1071.001` | `CONFIRMED_FINDING` | P1-CRITICAL)
- **[IMMEDIATE_CONTAINMENT] Block C2 Destination IP & Port at Perimeter Firewall:** Deny outbound TCP/8080 and TCP/443 traffic to confirmed C2 IP/domain and terminate active NAT states.
  - Action: `fw-ctl rule add --direction outbound --action deny --dst 203[.]0[.]113[.]99`

### SOAR-012: Cross-Platform Valid Account Audit & Token Revocation (`T1078` | `HYPOTHESIS` | P2-HIGH)
- **[TRIAGE_VERIFICATION] Audit All Privileged & Cross-Platform Logons:** Review AD, SSH, and Cloud sign-in telemetry for affected accounts since incident onset.
  - Action: `identity-audit export --users 'CORP\evance,svc_deploy,elena[.]vance@corp[.]example' --since-hours 72`

### SOAR-013: DNS Tunneling Sinkhole & Egress Enforcement (`T1048.003` | `CONFIRMED_FINDING` | P2-HIGH)
- **[IMMEDIATE_CONTAINMENT] Sinkhole Exfiltration Parent Domain:** Sinkhole exfil.telemetry-sync.example and enforce internal-only recursive DNS resolution.
  - Action: `dns-sinkhole add --domains 494e562d38383431322d776972652d72656d697474616e63[.]exfil[.]telemetry-sync[.]example,63322d73657373696f6e2d393931322d636865636b696e[.]exfil[.]telemetry-sync[.]example,656c656e612e76616e636540636f72702e6578616d706c65[.]exfil[.]telemetry-sync[.]example,657866696c2d626c6f636b2d3030362d66696e616e6365[.]exfil[.]telemetry-sync[.]example,6b65793d414b4941494f53464f444e4e3753594e544845[.]exfil[.]telemetry-sync[.]example,7376635f6465706c6f793a31302e31302e33302e31353a70[.]exfil[.]telemetry-sync[.]example --alert-on-hit`

### SOAR-014: Exfiltration Impact Scoping & DLP Audit (`T1041` | `HYPOTHESIS` | P2-HIGH)
- **[TRIAGE_VERIFICATION] Quantify Outbound Data Volume & Review DLP Logs:** Correlate NetFlow/proxy byte counts and decode captured DNS query payloads to bound data loss.
  - Action: `siem-hunt export --dst 203[.]0[.]113[.]99,494e562d38383431322d776972652d72656d697474616e63[.]exfil[.]telemetry-sync[.]example,63322d73657373696f6e2d393931322d636865636b696e[.]exfil[.]telemetry-sync[.]example,656c656e612e76616e636540636f72702e6578616d706c65[.]exfil[.]telemetry-sync[.]example,657866696c2d626c6f636b2d3030362d66696e616e6365[.]exfil[.]telemetry-sync[.]example,6b65793d414b4941494f53464f444e4e3753594e544845[.]exfil[.]telemetry-sync[.]example --fields bytes_out,dns_query`

---

## 7. Root Cause & Lessons Learned

### Root Causes
- Lack of strict DMARC p=reject enforcement allowed spoofed external remittance lure delivery.
- Legacy authentication protocol allowed Entra ID sign-in with MFA bypass from anomalous IP.
- Unrestricted PowerShell -EncodedCommand execution from Office child process (OUTLOOK.EXE).
- Weak credential hygiene on Linux SSH service account (svc_deploy) and unrestricted sudo rule.

### Lessons Learned & Defensive Improvements
- Enforce DMARC reject policy and external sender warning banners.
- Disable legacy authentication protocols in Entra ID and require phishing-resistant MFA.
- Deploy Attack Surface Reduction (ASR) rules blocking Office-to-PowerShell child processes and enable Constrained Language Mode.
- Enforce SSH key-only authentication, remove password auth, and restrict sudoers least-privilege.
- Deploy egress DNS/HTTP proxy inspection with automated alerts on periodic low-jitter beaconing.
