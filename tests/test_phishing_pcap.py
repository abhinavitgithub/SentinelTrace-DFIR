"""Tests for static phishing/malware triage, CyberChef decoder, and Scapy PCAP analyzer."""

from __future__ import annotations

import base64
from pathlib import Path

from src.forensics.evidence_locker import EvidenceLocker
from src.forensics.pcap_analyzer import analyze_pcap
from src.forensics.phishing_malware_triage import (
    CyberChefDecoder,
    identify_magic_bytes,
    triage_artifact,
    triage_eml,
)


def test_cyberchef_decoders_and_magic_bytes() -> None:
    raw_url = "http://cdn-update.telemetry-sync.example/stage2/invoice_viewer.ps1"
    b64 = base64.b64encode(raw_url.encode("utf-8")).decode("ascii")
    assert CyberChefDecoder.decode_recipe(b64, ["b64"]) == raw_url

    ps_cmd = "Write-Output 'SIMULATED_CHECK'"
    ps_b64 = base64.b64encode(ps_cmd.encode("utf-16le")).decode("ascii")
    assert CyberChefDecoder.decode_powershell_b64(ps_b64) == ps_cmd

    hex_str = "telemetry-sync.example".encode("utf-8").hex()
    assert CyberChefDecoder.decode_hex(hex_str) == "telemetry-sync.example"

    xored = CyberChefDecoder.decode_xor(b"abc", 0x42)
    assert CyberChefDecoder.decode_xor(xored, 0x42) == b"abc"

    assert "PE/COFF" in identify_magic_bytes(b"MZ\x90\x00")
    assert "PDF" in identify_magic_bytes(b"%PDF-1.7")


def test_eml_static_triage(synthetic_case_dir: Path, tmp_path: Path) -> None:
    locker = EvidenceLocker(tmp_path / "eml_custody.db")
    report = triage_eml(
        synthetic_case_dir / "phishing_sample.eml",
        locker=locker,
        case_id="CASE-EML",
        intel_path=synthetic_case_dir / "threat_intel_offline.json",
    )

    assert report.auth_results.spf == "fail"
    assert report.auth_results.dkim == "fail"
    assert report.auth_results.dmarc == "fail"
    assert report.reply_to_mismatch is True
    assert len(report.decoded_layers) >= 2
    assert any(u.startswith("hxxp://") for u in report.extracted_urls_defanged)
    assert all("http://" not in u for u in report.extracted_urls_defanged)
    assert len(report.attachments) == 1
    assert len(report.attachments[0].sha256) == 64

    statuses = {f.epistemic_status for f in report.findings}
    assert statuses == {"CONFIRMED_FINDING", "HYPOTHESIS"}


def test_static_artifact_triage(tmp_path: Path) -> None:
    sample = tmp_path / "suspicious.txt"
    sample.write_text(
        "Indicator=http://bad-host.example/payload\n", encoding="utf-8"
    )
    locker = EvidenceLocker(tmp_path / "art_custody.db")
    report = triage_artifact(sample, locker=locker, case_id="CASE-ART")
    assert report.magic_type == "UTF-8/ASCII Text"
    assert "hxxp://bad-host[.]example/payload" in report.iocs_defanged["urls"]


def test_pcap_analyzer_detects_dns_tunnel_and_beacons(
    synthetic_case_dir: Path, tmp_path: Path
) -> None:
    locker = EvidenceLocker(tmp_path / "pcap_custody.db")
    report = analyze_pcap(
        synthetic_case_dir / "c2_traffic.pcap",
        locker=locker,
        case_id="CASE-PCAP",
        intel_path=synthetic_case_dir / "threat_intel_offline.json",
    )

    assert report.total_packets == 30
    assert report.dns_queries_total == 9
    assert len(report.dns_anomalies) == 6
    assert len(report.http_transactions) == 7
    assert len(report.beacon_candidates) == 1

    beacon = report.beacon_candidates[0]
    assert beacon.dst_ip_defanged == "203[.]0[.]113[.]99"
    assert beacon.dst_port == 8080
    assert 59.0 <= beacon.mean_interval_sec <= 61.0
    assert beacon.jitter_cv <= 0.05
    assert "203[.]0[.]113[.]99" in report.threat_intel_hits

    statuses = {f.epistemic_status for f in report.findings}
    assert statuses == {"CONFIRMED_FINDING", "HYPOTHESIS"}

