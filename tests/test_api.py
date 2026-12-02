"""Tests for FastAPI REST automation service and partial live-upload pipeline."""

from __future__ import annotations

import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from src.api.server import app
from src.main import run_investigation

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["loaded_rules_count"] >= 15
    assert len(body["rules"]) == body["loaded_rules_count"]


def test_triage_hunt_and_evidence_verify_endpoints(
    synthetic_case_dir: Path, tmp_path: Path
) -> None:
    # Copy synthetic fixtures into a dedicated writable directory for tamper testing
    case_data = tmp_path / "data"
    shutil.copytree(synthetic_case_dir, case_data)
    reports_dir = tmp_path / "reports"
    db_path = reports_dir / "api_custody.db"

    # 1. Trigger end-to-end triage
    triage_resp = client.post(
        "/api/v1/triage/run",
        json={
            "case_id": "CASE-API-001",
            "analyst_name": "API-Test-Analyst",
            "data_dir": str(case_data),
            "reports_dir": str(reports_dir),
            "db_path": str(db_path),
        },
    )
    assert triage_resp.status_code == 200
    triage_data = triage_resp.json()
    assert triage_data["case_id"] == "CASE-API-001"
    assert triage_data["evidence_integrity"] == "6/6 INTACT"
    assert len(triage_data["confirmed_findings"]) >= 11
    assert len(triage_data["hypotheses"]) >= 4
    assert len(triage_data["soar_playbooks"]) >= 7
    assert "urls_defanged" in triage_data["defanged_iocs"]

    # 2. KQL Hunt endpoint
    hunt_resp = client.post(
        "/api/v1/hunt/kql",
        json={
            "case_id": "CASE-API-001",
            "query": "event_code == '4688' AND user contains 'evance'",
            "data_dir": str(case_data),
            "db_path": str(db_path),
        },
    )
    assert hunt_resp.status_code == 200
    hunt_data = hunt_resp.json()
    assert hunt_data["total_matched"] == 1
    assert hunt_data["events"][0]["host"] == "WS-FIN-042"

    # Invalid KQL syntax returns HTTP 400
    bad_hunt = client.post(
        "/api/v1/hunt/kql",
        json={
            "case_id": "CASE-API-001",
            "query": "invalid_col == 'x'",
            "data_dir": str(case_data),
            "db_path": str(db_path),
        },
    )
    assert bad_hunt.status_code == 400

    # 3. Evidence Integrity Verify endpoint (INTACT -> TAMPERED)
    verify_ok = client.get(
        "/api/v1/evidence/verify",
        params={"case_id": "CASE-API-001", "db_path": str(db_path)},
    )
    assert verify_ok.status_code == 200
    v_data = verify_ok.json()
    assert v_data["overall_status"] == "INTACT"
    assert v_data["intact_count"] == 6
    assert v_data["tampered_count"] == 0

    # Simulate tampering with raw evidence after ingestion
    with (case_data / "linux_auth.log").open("a", encoding="utf-8") as fh:
        fh.write("Dec  3 00:00:00 srv-app-01 sshd[9999]: tampered line\n")

    verify_tampered = client.get(
        "/api/v1/evidence/verify",
        params={"case_id": "CASE-API-001", "db_path": str(db_path)},
    )
    assert verify_tampered.status_code == 200
    t_data = verify_tampered.json()
    assert t_data["overall_status"] == "COMPROMISED"
    assert t_data["tampered_count"] == 1
    assert t_data["intact_count"] == 5


def test_partial_live_upload_mode_eml_only(
    synthetic_case_dir: Path, tmp_path: Path
) -> None:
    """Verify Mode B live upload works cleanly with a subset of artifact types."""
    reports_dir = tmp_path / "live_reports"
    res = run_investigation(
        data_dir=synthetic_case_dir,
        reports_dir=reports_dir,
        db_path=reports_dir / "live.db",
        case_id="CLIENT-LIVE-99",
        analyst_name="Jane-Doe",
        custom_artifacts={"eml": synthetic_case_dir / "phishing_sample.eml"},
        intel_path=synthetic_case_dir / "threat_intel_offline.json",
    )
    assert res.eml_report is not None
    assert res.pcap_report is None
    assert len(res.custody_records) == 1
    assert res.verifications[0].status == "INTACT"
    assert res.incident_report.executive_summary["lead_analyst"] == "Jane-Doe"
    assert res.exported_paths["markdown"].is_file()

