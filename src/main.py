"""End-to-end CLI pipeline orchestrator for SentinelTrace-DFIR.

Supports both full demo dataset execution and custom client-uploaded
evidence triage (`run_investigation`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from src.detectors.siem_correlation_engine import (
    CorrelationBundle,
    correlate_multi_source,
)
from src.forensics.evidence_locker import (
    CustodyVerification,
    EvidenceLocker,
    EvidenceRecord,
)
from src.forensics.pcap_analyzer import PcapAnalysisReport, analyze_pcap
from src.forensics.phishing_malware_triage import EmlTriageReport, triage_eml
from src.reporting.ir_report_generator import (
    IncidentReport,
    build_incident_report,
    export_reports,
)
from src.soar.playbook_engine import PlaybookBundle, generate_playbooks
from src.utils.synthetic_data_gen import generate_all


@dataclass
class InvestigationResult:
    """Complete in-memory bundle produced by an end-to-end investigation run."""

    case_id: str
    analyst_name: str
    locker: EvidenceLocker
    custody_records: List[EvidenceRecord]
    verifications: List[CustodyVerification]
    eml_report: Optional[EmlTriageReport]
    pcap_report: Optional[PcapAnalysisReport]
    siem_bundle: CorrelationBundle
    playbook_bundle: PlaybookBundle
    incident_report: IncidentReport
    exported_paths: Dict[str, Path]


def run_investigation(
    data_dir: Path | str = "data",
    reports_dir: Path | str = "reports",
    db_path: Path | str = "reports/evidence_custody.db",
    case_id: str = "CASE-2026-001",
    analyst_name: str = "SOC-Analyst",
    regenerate_data: bool = False,
    custom_artifacts: Optional[Dict[str, Optional[Path | str]]] = None,
    intel_path: Optional[Path | str] = None,
) -> InvestigationResult:
    """Execute the full SentinelTrace-DFIR pipeline from raw evidence to NIST reports.

    When `custom_artifacts` is provided (Live Evidence Upload mode), only the
    explicitly supplied artifact paths (`eml`, `pcap`, `windows_csv`, `linux_log`,
    `cloud_json`, `kape_json`) are ingested and correlated.
    """
    data_path = Path(data_dir)
    reports_path = Path(reports_dir)
    reports_path.mkdir(parents=True, exist_ok=True)

    resolved_intel = (
        Path(intel_path) if intel_path else data_path / "threat_intel_offline.json"
    )

    if custom_artifacts is not None:
        eml_path = Path(custom_artifacts["eml"]) if custom_artifacts.get("eml") else None
        pcap_path = Path(custom_artifacts["pcap"]) if custom_artifacts.get("pcap") else None
        win_csv = Path(custom_artifacts["windows_csv"]) if custom_artifacts.get("windows_csv") else None
        lnx_log = Path(custom_artifacts["linux_log"]) if custom_artifacts.get("linux_log") else None
        cld_json = Path(custom_artifacts["cloud_json"]) if custom_artifacts.get("cloud_json") else None
        kape_json = Path(custom_artifacts["kape_json"]) if custom_artifacts.get("kape_json") else None
    else:
        required_inputs = [
            data_path / "phishing_sample.eml",
            data_path / "windows_sysmon_events.csv",
            data_path / "kape_triage_bundle.json",
            data_path / "linux_auth.log",
            data_path / "cloud_audit.json",
            data_path / "c2_traffic.pcap",
            data_path / "threat_intel_offline.json",
        ]
        if regenerate_data or not all(p.is_file() for p in required_inputs):
            generate_all(data_path)

        eml_path = data_path / "phishing_sample.eml"
        pcap_path = data_path / "c2_traffic.pcap"
        win_csv = data_path / "windows_sysmon_events.csv"
        lnx_log = data_path / "linux_auth.log"
        cld_json = data_path / "cloud_audit.json"
        kape_json = data_path / "kape_triage_bundle.json"

    locker = EvidenceLocker(db_path=db_path)

    eml_report = (
        triage_eml(eml_path, locker=locker, case_id=case_id, intel_path=resolved_intel)
        if eml_path and eml_path.is_file()
        else None
    )
    pcap_report = (
        analyze_pcap(pcap_path, locker=locker, case_id=case_id, intel_path=resolved_intel)
        if pcap_path and pcap_path.is_file()
        else None
    )
    siem_bundle = correlate_multi_source(
        windows_csv=win_csv if win_csv and win_csv.is_file() else None,
        linux_log=lnx_log if lnx_log and lnx_log.is_file() else None,
        cloud_json=cld_json if cld_json and cld_json.is_file() else None,
        kape_json=kape_json if kape_json and kape_json.is_file() else None,
        locker=locker,
        case_id=case_id,
        intel_path=resolved_intel,
    )

    # Record analyst collector attribution in custody verification audit
    verifications = locker.verify_all(case_id=case_id)
    custody_records = locker.list_records(case_id=case_id)

    all_findings = []
    if eml_report is not None:
        all_findings.extend(eml_report.findings)
    all_findings.extend(siem_bundle.findings)
    if pcap_report is not None:
        all_findings.extend(pcap_report.findings)

    playbook_bundle = generate_playbooks(all_findings, case_id=case_id)

    incident_report = build_incident_report(
        case_id=case_id,
        custody_records=custody_records,
        verifications=verifications,
        eml_report=eml_report,
        pcap_report=pcap_report,
        siem_bundle=siem_bundle,
        playbook_bundle=playbook_bundle,
        analyst_name=analyst_name,
    )
    exported_paths = export_reports(incident_report, reports_dir=reports_path)

    return InvestigationResult(
        case_id=case_id,
        analyst_name=analyst_name,
        locker=locker,
        custody_records=custody_records,
        verifications=verifications,
        eml_report=eml_report,
        pcap_report=pcap_report,
        siem_bundle=siem_bundle,
        playbook_bundle=playbook_bundle,
        incident_report=incident_report,
        exported_paths=exported_paths,
    )


def main() -> None:
    """CLI entrypoint for `python -m src.main`."""
    parser = argparse.ArgumentParser(
        description="SentinelTrace-DFIR End-to-End Investigation Pipeline"
    )
    parser.add_argument("--data-dir", default="data", help="Telemetry directory")
    parser.add_argument("--reports-dir", default="reports", help="Output reports directory")
    parser.add_argument(
        "--db-path",
        default="reports/evidence_custody.db",
        help="SQLite Evidence Locker path",
    )
    parser.add_argument("--case-id", default="CASE-2026-001", help="Investigation case ID")
    parser.add_argument("--analyst", default="SOC-Analyst", help="Lead analyst name")
    parser.add_argument(
        "--regenerate-data",
        action="store_true",
        help="Regenerate synthetic dataset before running",
    )
    args = parser.parse_args()

    res = run_investigation(
        data_dir=args.data_dir,
        reports_dir=args.reports_dir,
        db_path=args.db_path,
        case_id=args.case_id,
        analyst_name=args.analyst,
        regenerate_data=args.regenerate_data,
    )

    intact = sum(1 for v in res.verifications if v.status == "INTACT")
    print("=" * 68)
    print(f"SentinelTrace-DFIR Investigation Complete | Case: {res.case_id}")
    print("=" * 68)
    print(f"Evidence Locker Integrity : {intact}/{len(res.verifications)} INTACT")
    print(f"Normalized SIEM Events    : {len(res.siem_bundle.events)}")
    print(f"Confirmed Findings        : {len(res.incident_report.confirmed_findings)}")
    print(f"Analytical Hypotheses     : {len(res.incident_report.hypotheses)}")
    print(f"SOAR Playbooks Triggered  : {len(res.playbook_bundle.playbooks)}")
    print(f"JSON Report               : {res.exported_paths['json']}")
    print(f"Markdown Report           : {res.exported_paths['markdown']}")
    print("=" * 68)


if __name__ == "__main__":
    main()
