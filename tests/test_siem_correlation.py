"""Tests for multi-source SIEM normalization, correlation rules, and KQL search."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.detectors.siem_correlation_engine import (
    correlate_multi_source,
    search_events,
)
from src.forensics.evidence_locker import EvidenceLocker


def test_siem_multi_source_correlation(synthetic_case_dir: Path, tmp_path: Path) -> None:
    locker = EvidenceLocker(tmp_path / "siem_custody.db")
    bundle = correlate_multi_source(
        windows_csv=synthetic_case_dir / "windows_sysmon_events.csv",
        linux_log=synthetic_case_dir / "linux_auth.log",
        cloud_json=synthetic_case_dir / "cloud_audit.json",
        kape_json=synthetic_case_dir / "kape_triage_bundle.json",
        locker=locker,
        case_id="CASE-SIEM",
        intel_path=synthetic_case_dir / "threat_intel_offline.json",
    )

    assert len(bundle.events) >= 35
    event_codes = {e.event_code for e in bundle.events}
    for required_code in {"4624", "4625", "4672", "4688", "4698", "7045", "1", "3", "11", "13"}:
        assert required_code in event_codes

    confirmed = [f for f in bundle.findings if f.epistemic_status == "CONFIRMED_FINDING"]
    hypotheses = [f for f in bundle.findings if f.epistemic_status == "HYPOTHESIS"]
    assert len(confirmed) >= 7
    assert len(hypotheses) >= 2

    mitre_ids = {f.mitre_technique_id for f in bundle.findings}
    assert "T1110.001" in mitre_ids
    assert "T1059.001" in mitre_ids
    assert "T1053.005" in mitre_ids
    assert "T1548.003" in mitre_ids
    assert "T1114.003" in mitre_ids
    assert "T1071.001" in mitre_ids

    # All findings must preserve evidence provenance
    for finding in bundle.findings:
        assert len(finding.evidence_refs) >= 1
        assert len(finding.evidence_refs[0].evidence_sha256) == 64


def test_kql_spl_search_operators(synthetic_case_dir: Path, tmp_path: Path) -> None:
    locker = EvidenceLocker(tmp_path / "kql_custody.db")
    bundle = correlate_multi_source(
        windows_csv=synthetic_case_dir / "windows_sysmon_events.csv",
        linux_log=synthetic_case_dir / "linux_auth.log",
        cloud_json=synthetic_case_dir / "cloud_audit.json",
        locker=locker,
        case_id="CASE-KQL",
        intel_path=synthetic_case_dir / "threat_intel_offline.json",
    )

    res_ps = search_events(
        bundle.events,
        "event_code == '4688' AND command_line contains 'EncodedCommand'",
    )
    assert len(res_ps) == 1

    res_or = search_events(
        bundle.events,
        "event_code == '4698' OR event_code == '7045'",
    )
    assert len(res_or) == 2

    res_pipe = search_events(
        bundle.events,
        "source_type == 'linux_auth' | where event_code == 'SSH_FAILED' | limit 3",
    )
    assert len(res_pipe) == 3

    res_prefix = search_events(bundle.events, "src_ip startswith '192.0.2.'")
    assert len(res_prefix) >= 10

    with pytest.raises(ValueError):
        search_events(bundle.events, "nonexistent_col == 'foo'")

