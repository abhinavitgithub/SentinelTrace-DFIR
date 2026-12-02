"""SentinelTrace-DFIR Streamlit SOC Analyst Workbench.

Supports both Demo Case (CASE-2026-001) exploration and Live Evidence Upload
(Client Triage) for custom .csv, .log, .eml, .pcap, and .json artifacts.

Run with:
    streamlit run src/dashboard/app.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Dict, Optional

import pandas as pd
import streamlit as st

# Ensure project root is importable when launched via `streamlit run src/dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.detectors.siem_correlation_engine import search_events
from src.forensics.phishing_malware_triage import CyberChefDecoder
from src.main import InvestigationResult, run_investigation
from src.reporting.ir_report_generator import render_report_markdown
from src.soar.playbook_engine import render_playbook_markdown
from src.utils.synthetic_data_gen import generate_all

st.set_page_config(
    page_title="SentinelTrace-DFIR | SOC Analyst Workbench",
    page_icon="🛡️",
    layout="wide",
)

MODE_DEMO = "Demo Case (CASE-2026-001)"
MODE_UPLOAD = "Live Evidence Upload (Client Triage)"
REQUIRED_DEMO_FILES = (
    "phishing_sample.eml",
    "windows_sysmon_events.csv",
    "kape_triage_bundle.json",
    "linux_auth.log",
    "cloud_audit.json",
    "c2_traffic.pcap",
    "threat_intel_offline.json",
)


def _ensure_runtime_bootstrap(
    data_dir: Path | str = "data", reports_dir: Path | str = "reports"
) -> None:
    """Ensure `reports/` exists and synthetic `data/` files exist on fresh deployments."""
    data_path = Path(data_dir)
    reports_path = Path(reports_dir)
    reports_path.mkdir(parents=True, exist_ok=True)
    if not data_path.exists() or not any(data_path.iterdir()) or not all(
        (data_path / fname).is_file() for fname in REQUIRED_DEMO_FILES
    ):
        generate_all(data_path)


def _sanitize_case_slug(case_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", case_id.strip())
    return cleaned or "CASE-LIVE-001"


@st.cache_resource(show_spinner="Running Demo DFIR Investigation Pipeline...")
def _load_demo_investigation(
    case_id: str, analyst_name: str, data_dir: str, reports_dir: str, db_path: str
) -> InvestigationResult:
    return run_investigation(
        data_dir=data_dir,
        reports_dir=reports_dir,
        db_path=db_path,
        case_id=case_id,
        analyst_name=analyst_name,
    )


def _classify_uploaded_files(
    uploaded_files: list, staging_dir: Path
) -> Dict[str, Optional[Path]]:
    """Save uploaded artifacts safely into `staging_dir` and route by file type."""
    staging_dir.mkdir(parents=True, exist_ok=True)
    routed: Dict[str, Optional[Path]] = {
        "windows_csv": None,
        "linux_log": None,
        "eml": None,
        "pcap": None,
        "cloud_json": None,
        "kape_json": None,
    }

    for up in uploaded_files:
        safe_name = Path(up.name).name
        dest = staging_dir / safe_name
        dest.write_bytes(up.getvalue())
        suffix = dest.suffix.lower()

        if suffix == ".csv":
            routed["windows_csv"] = dest
        elif suffix == ".log":
            routed["linux_log"] = dest
        elif suffix == ".eml":
            routed["eml"] = dest
        elif suffix in {".pcap", ".pcapng"}:
            routed["pcap"] = dest
        elif suffix == ".json":
            try:
                parsed = json.loads(dest.read_text(encoding="utf-8"))
                if isinstance(parsed, list):
                    routed["cloud_json"] = dest
                elif isinstance(parsed, dict):
                    routed["kape_json"] = dest
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    return routed


def main() -> None:
    _ensure_runtime_bootstrap()
    st.title("🛡️ SentinelTrace-DFIR — SOC Analyst & DFIR Workbench")
    st.caption(
        "Multi-Source Telemetry Correlation • SHA-256 Chain of Custody • Static Triage • Scapy PCAP • SOAR • NIST SP 800-61"
    )

    res: Optional[InvestigationResult] = None

    with st.sidebar:
        st.header("Investigation Mode")
        mode = st.radio(
            "Select Mode",
            [MODE_DEMO, MODE_UPLOAD],
            index=0,
        )

        st.divider()
        if mode == MODE_DEMO:
            st.subheader("Demo Case Configuration")
            case_id = st.text_input("Case ID", value="CASE-2026-001")
            analyst_name = st.text_input("Analyst Name", value="SOC-Lead-Analyst")
            data_dir = st.text_input("Data Directory", value="data")
            reports_dir = st.text_input("Reports Directory", value="reports")
            db_path = st.text_input("Evidence Locker DB", value="reports/evidence_custody.db")

            if st.button("🔄 Re-run Demo Investigation", use_container_width=True):
                st.cache_resource.clear()

            res = _load_demo_investigation(
                case_id, analyst_name, data_dir, reports_dir, db_path
            )
        else:
            st.subheader("Live Client Evidence Upload")
            case_id = st.text_input("Custom Case ID", value="CLIENT-INC-2026-01")
            analyst_name = st.text_input("Lead Analyst Name", value="DFIR-Responder")
            uploaded_files = st.file_uploader(
                "Upload Telemetry & Evidence Files",
                type=["csv", "log", "eml", "pcap", "json"],
                accept_multiple_files=True,
                help="Upload Windows/Sysmon (.csv), Linux auth (.log), Email (.eml), Network (.pcap), or Cloud/KAPE (.json).",
            )

            run_live = st.button(
                "🚀 Run Live Triage Pipeline",
                type="primary",
                use_container_width=True,
                disabled=not uploaded_files,
            )

            if run_live and uploaded_files:
                slug = _sanitize_case_slug(case_id)
                staging_dir = Path("reports") / "uploads" / slug
                routed = _classify_uploaded_files(uploaded_files, staging_dir)
                live_reports_dir = staging_dir / "output"
                live_db = live_reports_dir / "evidence_custody.db"

                with st.spinner("Hashing raw evidence & executing DFIR correlation..."):
                    live_res = run_investigation(
                        data_dir="data",
                        reports_dir=live_reports_dir,
                        db_path=live_db,
                        case_id=case_id,
                        analyst_name=analyst_name,
                        custom_artifacts=routed,
                        intel_path="data/threat_intel_offline.json",
                    )
                st.session_state["live_result"] = live_res
                st.success(
                    f"Completed live triage for {case_id} ({len(live_res.custody_records)} artifacts hashed)."
                )

            res = st.session_state.get("live_result")

    if res is None:
        st.info(
            "Upload one or more `.csv`, `.log`, `.eml`, `.pcap`, or `.json` files in the sidebar "
            "and click **Run Live Triage Pipeline** to begin live client triage."
        )
        return

    report = res.incident_report

    # Executive KPI Metrics
    intact_count = sum(1 for v in res.verifications if v.status == "INTACT")
    total_iocs = sum(len(v) for v in report.indicators_of_compromise.values())

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Normalized Events", len(res.siem_bundle.events))
    col2.metric("Confirmed Findings", len(report.confirmed_findings))
    col3.metric("Hypotheses", len(report.hypotheses))
    col4.metric("Defanged IOCs", total_iocs)
    col5.metric("Evidence Integrity", f"{intact_count}/{len(res.verifications)} INTACT")

    st.caption(
        f"**Active Case:** `{res.case_id}` | **Lead Analyst:** `{res.analyst_name}` | "
        f"**Mode:** `{mode}`"
    )

    tabs = st.tabs(
        [
            "🔍 Threat Hunting (KQL/SPL)",
            "🎯 MITRE ATT&CK & Findings",
            "📧 Phishing & CyberChef Decoder",
            "🌐 PCAP & C2 Beacons",
            "🔐 Custody, SOAR & NIST Export",
        ]
    )

    # Tab 1: Interactive KQL/SPL Threat Hunting Explorer
    with tabs[0]:
        st.subheader("KQL / SPL-Style Event Search & Threat Hunting")
        if not res.siem_bundle.events:
            st.info("No log-based SIEM events were ingested in this case (e.g., EML/PCAP-only upload).")
        else:
            presets = {
                "All Normalized Events": "",
                "Encoded PowerShell Execution (Event 4688 / Sysmon 1)": "event_code == '4688' OR event_code == '1'",
                "Attacker IP 192.0.2.88 Activity": "src_ip == '192.0.2.88'",
                "Linux SSH Compromise & Sudo Escalation": "source_type == 'linux_auth' | where event_code == 'SUDO_EXEC' OR event_code == 'USERADD' OR event_code == 'SSH_ACCEPTED'",
                "Persistence Mechanisms (4698, 7045, Sysmon 11/13)": "event_code == '4698' OR event_code == '7045' OR event_code == '11' OR event_code == '13'",
                "Cloud Risky Events (Entra ID / Exchange / AWS)": "source_type == 'cloud_audit'",
            }
            preset_choice = st.selectbox("Quick Hunting Queries", list(presets.keys()))
            query = st.text_input(
                "KQL/SPL Filter Query",
                value=presets[preset_choice],
                placeholder="e.g., event_code == '4688' AND user contains 'evance' | limit 20",
            )

            events_df = pd.DataFrame([e.model_dump() for e in res.siem_bundle.events])
            try:
                filtered_df = search_events(events_df, query) if query.strip() else events_df
                st.info(f"Showing **{len(filtered_df)}** of **{len(events_df)}** normalized events")
                st.dataframe(
                    filtered_df[
                        [
                            "timestamp_utc",
                            "source_type",
                            "event_code",
                            "host",
                            "user",
                            "src_ip",
                            "dst_ip",
                            "process_name",
                            "command_line",
                            "details",
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
            except ValueError as exc:
                st.error(f"Query syntax error: {exc}")

    # Tab 2: MITRE ATT&CK & Cyber Kill Chain Matrix
    with tabs[1]:
        st.subheader("MITRE ATT&CK & Cyber Kill Chain Findings")
        all_findings = report.confirmed_findings + report.hypotheses
        if not all_findings:
            st.info("No malicious findings triggered across the uploaded artifacts.")
        else:
            status_filter = st.multiselect(
                "Filter by Epistemic Status",
                ["CONFIRMED_FINDING", "HYPOTHESIS"],
                default=["CONFIRMED_FINDING", "HYPOTHESIS"],
            )
            rows = [
                {
                    "ID": f.finding_id,
                    "Epistemic Status": f.epistemic_status,
                    "Severity": f.severity,
                    "Confidence %": f.confidence,
                    "MITRE Tactic": f.mitre_tactic,
                    "Technique": f"{f.mitre_technique_id} — {f.mitre_technique_name}",
                    "Kill Chain": f.kill_chain_stage,
                    "Title": f.title,
                    "Hosts": ", ".join(f.affected_hosts),
                    "Defanged IOCs": ", ".join(f.indicators_defanged[:4]),
                }
                for f in all_findings
                if f.epistemic_status in status_filter
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        st.markdown("#### Unified Chronological Attack Timeline (UTC)")
        if report.chronological_timeline:
            tl_df = pd.DataFrame([t.model_dump() for t in report.chronological_timeline])
            st.dataframe(tl_df, use_container_width=True, hide_index=True)
        else:
            st.info("No timeline entries generated.")

    # Tab 3: Phishing Header & CyberChef Static Decoder
    with tabs[2]:
        st.subheader("Phishing Email (.eml) Static Triage & CyberChef Decoder")
        eml = res.eml_report
        if eml is None:
            st.info("No `.eml` email artifact was ingested in this case.")
        else:
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("SPF", eml.auth_results.spf.upper())
            c2.metric("DKIM", eml.auth_results.dkim.upper())
            c3.metric("DMARC", eml.auth_results.dmarc.upper())
            c4.metric("Reply-To Mismatch", "YES" if eml.reply_to_mismatch else "NO")

            st.markdown(
                f"- **Subject:** `{eml.subject}`\n"
                f"- **From (Defanged):** `{eml.from_address}`\n"
                f"- **Reply-To (Defanged):** `{eml.reply_to_address}`\n"
                f"- **Originating IPs:** {', '.join(f'`{ip}`' for ip in eml.originating_ips_defanged) or 'None'}\n"
                f"- **Extracted URLs (Defanged):** {', '.join(f'`{u}`' for u in eml.extracted_urls_defanged) or 'None'}"
            )

            if eml.decoded_layers:
                st.markdown("#### Automatically Decoded Payload Layers")
                st.dataframe(
                    pd.DataFrame([d.model_dump() for d in eml.decoded_layers]),
                    use_container_width=True,
                    hide_index=True,
                )

            if eml.attachments:
                st.markdown("#### Static Attachment Inspection (No Execution)")
                st.dataframe(
                    pd.DataFrame(
                        [
                            {
                                "Filename": a.filename,
                                "Content-Type": a.content_type,
                                "Size (B)": a.size_bytes,
                                "Magic Type": a.magic_type,
                                "SHA-256": a.sha256,
                            }
                            for a in eml.attachments
                        ]
                    ),
                    use_container_width=True,
                    hide_index=True,
                )

        st.divider()
        st.markdown("#### Interactive CyberChef-Style Static Decoder")
        raw_input = st.text_area(
            "Encoded Token (Base64, PowerShell UTF-16LE Base64, Hex, or URL)",
            value="aHR0cDovL2Nkbi11cGRhdGUudGVsZW1ldHJ5LXN5bmMuZXhhbXBsZS9zdGFnZTIvaW52b2ljZV92aWV3ZXIucHMx",
        )
        codec = st.selectbox("Decoder Operation", ["auto", "b64", "ps_b64", "hex", "url"])
        if st.button("Decode Static Payload"):
            if codec == "auto":
                layers = CyberChefDecoder.auto_decode_tokens(raw_input)
                if layers:
                    for layer in layers:
                        st.success(f"[{layer.codec}] {layer.decoded_text}")
                else:
                    st.warning("No decodable layers detected.")
            else:
                try:
                    st.success(CyberChefDecoder.decode_recipe(raw_input, [codec]))
                except ValueError as exc:
                    st.error(str(exc))

    # Tab 4: PCAP Network & C2 Beacon Visualizer
    with tabs[3]:
        st.subheader("Scapy PCAP Network Forensics & C2 Beacon Analysis")
        pcap = res.pcap_report
        if pcap is None:
            st.info("No `.pcap` network capture was ingested in this case.")
        else:
            p1, p2, p3, p4 = st.columns(4)
            p1.metric("Total Packets", pcap.total_packets)
            p2.metric("DNS Queries", pcap.dns_queries_total)
            p3.metric("DNS Tunneling Anomalies", len(pcap.dns_anomalies))
            p4.metric("C2 Beacon Candidates", len(pcap.beacon_candidates))

            if pcap.protocol_counts:
                st.markdown("#### Protocol Breakdown")
                proto_df = pd.DataFrame(
                    [{"Protocol": k, "Packets": v} for k, v in pcap.protocol_counts.items()]
                ).set_index("Protocol")
                st.bar_chart(proto_df)

            if pcap.beacon_candidates:
                st.markdown("#### Detected Periodic C2 Beacons (Low-Jitter Analysis)")
                st.dataframe(
                    pd.DataFrame([b.model_dump() for b in pcap.beacon_candidates]),
                    use_container_width=True,
                    hide_index=True,
                )

            if pcap.dns_anomalies:
                st.markdown("#### DNS Tunneling / High-Entropy Subdomain Anomalies")
                st.dataframe(
                    pd.DataFrame([d.model_dump() for d in pcap.dns_anomalies]),
                    use_container_width=True,
                    hide_index=True,
                )

            if pcap.http_transactions:
                st.markdown("#### Extracted HTTP C2 Transactions (Defanged)")
                st.dataframe(
                    pd.DataFrame([h.model_dump() for h in pcap.http_transactions]),
                    use_container_width=True,
                    hide_index=True,
                )

    # Tab 5: Evidence Locker, SOAR Playbooks & NIST Report Export
    with tabs[4]:
        st.subheader("SHA-256 Chain-of-Custody Evidence Locker")
        custody_df = pd.DataFrame([r.model_dump() for r in res.custody_records])
        st.dataframe(custody_df, use_container_width=True, hide_index=True)

        if st.button("Verify Evidence Integrity Now"):
            latest = res.locker.verify_all(case_id=res.case_id)
            st.dataframe(
                pd.DataFrame([v.model_dump() for v in latest]),
                use_container_width=True,
                hide_index=True,
            )

        st.divider()
        st.subheader("SOAR Automated Containment & Eradication Playbooks")
        if res.playbook_bundle.playbooks:
            st.markdown(render_playbook_markdown(res.playbook_bundle))
        else:
            st.info("No SOAR playbooks were triggered for this case.")

        st.divider()
        st.subheader("One-Click NIST SP 800-61 Report Export")
        md_text = render_report_markdown(report)
        json_text = json.dumps(report.model_dump(), indent=2)
        dl1, dl2 = st.columns(2)
        dl1.download_button(
            "⬇️ Download NIST SP 800-61 Markdown Report",
            data=md_text,
            file_name=f"{_sanitize_case_slug(res.case_id)}_incident_report.md",
            mime="text/markdown",
            use_container_width=True,
        )
        dl2.download_button(
            "⬇️ Download Structured JSON Report",
            data=json_text,
            file_name=f"{_sanitize_case_slug(res.case_id)}_incident_report.json",
            mime="application/json",
            use_container_width=True,
        )


if __name__ == "__main__":
    main()
