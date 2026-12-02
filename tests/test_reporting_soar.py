"""Tests for SOAR playbook engine, NIST SP 800-61 report generator, and CLI pipeline."""

from __future__ import annotations

import json
from pathlib import Path

from src.main import run_investigation
from src.reporting.ir_report_generator import render_report_markdown
from src.soar.playbook_engine import render_playbook_markdown


def test_end_to_end_pipeline_soar_and_nist_report(
    synthetic_case_dir: Path, tmp_path: Path
) -> None:
    reports_dir = tmp_path / "reports"
    db_path = reports_dir / "custody.db"

    res = run_investigation(
        data_dir=synthetic_case_dir,
        reports_dir=reports_dir,
        db_path=db_path,
        case_id="CASE-E2E-001",
    )

    # Chain of Custody integrity
    assert len(res.verifications) == 6
    assert all(v.status == "INTACT" for v in res.verifications)

    # SOAR playbooks dynamically triggered and epistemic-aware
    assert len(res.playbook_bundle.playbooks) >= 7
    for pb in res.playbook_bundle.playbooks:
        assert pb.steps
        if pb.epistemic_status == "HYPOTHESIS":
            assert all(s.phase == "TRIAGE_VERIFICATION" for s in pb.steps)
        assert all(s.reversible is True for s in pb.steps)

    pb_md = render_playbook_markdown(res.playbook_bundle)
    assert "Automated SOAR Playbooks" in pb_md

    # NIST SP 800-61 7 mandatory sections in Markdown & JSON
    json_path = res.exported_paths["json"]
    md_path = res.exported_paths["markdown"]
    assert json_path.is_file()
    assert md_path.is_file()

    md_content = render_report_markdown(res.incident_report)
    for section in [
        "## 1. Executive Summary",
        "## 2. Detection & Triage",
        "## 3. Scoping",
        "## 4. Chronological Timeline",
        "## 5. Defanged Indicators of Compromise (IOCs)",
        "## 6. Containment & Eradication Playbook",
        "## 7. Root Cause & Lessons Learned",
    ]:
        assert section in md_content

    assert "CONFIRMED_FINDING" in md_content
    assert "HYPOTHESIS" in md_content
    assert "hxxp://" in md_content

    loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded_json["case_id"] == "CASE-E2E-001"
    assert len(loaded_json["confirmed_findings"]) >= 9
    assert len(loaded_json["hypotheses"]) >= 3

