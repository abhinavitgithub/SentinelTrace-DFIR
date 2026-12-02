"""FastAPI REST Automation Service for SentinelTrace-DFIR.

Run locally with:
    uvicorn src.api.server:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from src.detectors.siem_correlation_engine import (
    DETECTION_RULES,
    correlate_multi_source,
    search_events,
)
from src.forensics.evidence_locker import EvidenceLocker
from src.main import run_investigation

load_dotenv()

DEFAULT_DATA_DIR = os.getenv("SENTINELTRACE_DATA_DIR", "data")
DEFAULT_REPORTS_DIR = os.getenv("SENTINELTRACE_REPORTS_DIR", "reports")
DEFAULT_DB_PATH = os.getenv("SENTINELTRACE_DB_PATH", "reports/evidence_custody.db")

app = FastAPI(
    title="SentinelTrace-DFIR Automation API",
    description=(
        "Enterprise DFIR, SIEM Correlation, Evidence Custody Verification, "
        "and SOAR Automation REST Service."
    ),
    version="1.0.0",
)


class TriageRunRequest(BaseModel):
    """Payload to trigger an end-to-end automated triage investigation."""

    case_id: str = Field(default="CASE-2026-001", min_length=1)
    analyst_name: str = Field(default="SOC-Automation", min_length=1)
    data_dir: Optional[str] = None
    reports_dir: Optional[str] = None
    db_path: Optional[str] = None
    regenerate_data: bool = False


class KqlHuntRequest(BaseModel):
    """Payload to run a KQL/SPL-style threat hunting query over normalized telemetry."""

    query: str = Field(default="", description="KQL/SPL filter expression")
    case_id: str = Field(default="CASE-2026-001", min_length=1)
    data_dir: Optional[str] = None
    db_path: Optional[str] = None


@app.get("/health")
def health_check() -> Dict[str, Any]:
    """Return service health status and loaded detection rules count."""
    return {
        "status": "ok",
        "service": "SentinelTrace-DFIR",
        "version": app.version,
        "loaded_rules_count": len(DETECTION_RULES),
        "rules": DETECTION_RULES,
    }


@app.post("/api/v1/triage/run")
def run_triage_endpoint(req: TriageRunRequest) -> Dict[str, Any]:
    """Trigger end-to-end triage and return findings, defanged IOCs, and SOAR playbooks."""
    data_dir = Path(req.data_dir or DEFAULT_DATA_DIR)
    reports_dir = Path(req.reports_dir or DEFAULT_REPORTS_DIR)
    db_path = Path(req.db_path or DEFAULT_DB_PATH)

    if not req.regenerate_data and not data_dir.exists():
        raise HTTPException(
            status_code=404, detail=f"Data directory not found: {data_dir}"
        )

    res = run_investigation(
        data_dir=data_dir,
        reports_dir=reports_dir,
        db_path=db_path,
        case_id=req.case_id,
        analyst_name=req.analyst_name,
        regenerate_data=req.regenerate_data,
    )

    intact_count = sum(1 for v in res.verifications if v.status == "INTACT")
    report = res.incident_report

    return {
        "case_id": res.case_id,
        "analyst_name": res.analyst_name,
        "severity": report.severity,
        "evidence_integrity": f"{intact_count}/{len(res.verifications)} INTACT",
        "normalized_events_count": len(res.siem_bundle.events),
        "confirmed_findings": [f.model_dump() for f in report.confirmed_findings],
        "hypotheses": [h.model_dump() for h in report.hypotheses],
        "defanged_iocs": report.indicators_of_compromise,
        "soar_playbooks": [pb.model_dump() for pb in res.playbook_bundle.playbooks],
        "exported_reports": {k: str(v) for k, v in res.exported_paths.items()},
    }


@app.post("/api/v1/hunt/kql")
def hunt_kql_endpoint(req: KqlHuntRequest) -> Dict[str, Any]:
    """Execute a KQL/SPL-style threat hunting query across normalized telemetry."""
    data_dir = Path(req.data_dir or DEFAULT_DATA_DIR)
    if not data_dir.is_dir():
        raise HTTPException(
            status_code=404, detail=f"Data directory not found: {data_dir}"
        )

    db_path = Path(req.db_path or DEFAULT_DB_PATH)
    locker = EvidenceLocker(db_path=db_path)

    win_csv = data_dir / "windows_sysmon_events.csv"
    lnx_log = data_dir / "linux_auth.log"
    cld_json = data_dir / "cloud_audit.json"
    kape_json = data_dir / "kape_triage_bundle.json"
    intel_json = data_dir / "threat_intel_offline.json"

    bundle = correlate_multi_source(
        windows_csv=win_csv if win_csv.is_file() else None,
        linux_log=lnx_log if lnx_log.is_file() else None,
        cloud_json=cld_json if cld_json.is_file() else None,
        kape_json=kape_json if kape_json.is_file() else None,
        locker=locker,
        case_id=req.case_id,
        intel_path=intel_json if intel_json.is_file() else None,
    )

    try:
        matched_df = search_events(bundle.events, req.query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    records: List[Dict[str, Any]] = matched_df.to_dict(orient="records")
    return {
        "case_id": req.case_id,
        "query": req.query,
        "total_events_scanned": len(bundle.events),
        "total_matched": len(records),
        "events": records,
    }


@app.get("/api/v1/evidence/verify")
def verify_evidence_endpoint(
    case_id: Optional[str] = Query(default=None),
    db_path: Optional[str] = Query(default=None),
) -> Dict[str, Any]:
    """Audit SQLite Chain-of-Custody SHA-256 hashes and report INTACT vs TAMPERED."""
    target_db = Path(db_path or DEFAULT_DB_PATH)
    if not target_db.is_file():
        raise HTTPException(
            status_code=404, detail=f"Evidence Locker DB not found: {target_db}"
        )

    locker = EvidenceLocker(db_path=target_db)
    verifications = locker.verify_all(case_id=case_id)
    if not verifications:
        return {
            "case_id": case_id,
            "overall_status": "EMPTY",
            "total_records": 0,
            "intact_count": 0,
            "tampered_count": 0,
            "missing_count": 0,
            "verifications": [],
        }

    intact_cnt = sum(1 for v in verifications if v.status == "INTACT")
    tampered_cnt = sum(1 for v in verifications if v.status == "TAMPERED")
    missing_cnt = sum(1 for v in verifications if v.status == "MISSING")
    overall = "INTACT" if (tampered_cnt == 0 and missing_cnt == 0) else "COMPROMISED"

    return {
        "case_id": case_id,
        "overall_status": overall,
        "total_records": len(verifications),
        "intact_count": intact_cnt,
        "tampered_count": tampered_cnt,
        "missing_count": missing_cnt,
        "verifications": [v.model_dump() for v in verifications],
    }

