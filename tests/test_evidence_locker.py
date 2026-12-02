"""Tests for SQLite Evidence Locker and SHA-256 Chain-of-Custody integrity."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.forensics.evidence_locker import EvidenceLocker


def test_ingest_and_verify_intact(tmp_path: Path) -> None:
    sample = tmp_path / "sample.log"
    payload = b"synthetic log line\n"
    sample.write_bytes(payload)
    locker = EvidenceLocker(tmp_path / "custody.db")

    rec = locker.ingest_file(sample, source_type="test_log", case_id="CASE-TEST")
    assert rec.integrity_status == "INTACT"
    assert len(rec.sha256) == 64
    assert rec.file_size_bytes == len(payload)

    ver = locker.verify_file(rec.evidence_id)
    assert ver.status == "INTACT"
    assert ver.observed_sha256 == rec.sha256


def test_tamper_detection_and_missing_file(tmp_path: Path) -> None:
    sample = tmp_path / "evidence.txt"
    sample.write_text("original evidence", encoding="utf-8")
    locker = EvidenceLocker(tmp_path / "custody.db")

    rec = locker.ingest_file(sample, source_type="text", case_id="CASE-TAMPER")
    # Simulate external tampering on disk
    sample.write_text("tampered evidence", encoding="utf-8")
    tampered = locker.verify_file(rec.evidence_id)
    assert tampered.status == "TAMPERED"
    assert tampered.observed_sha256 != tampered.expected_sha256

    # Simulate deleted artifact
    sample.unlink()
    missing = locker.verify_file(rec.evidence_id)
    assert missing.status == "MISSING"
    assert missing.observed_sha256 is None


def test_idempotent_ingest_and_audit_trail(tmp_path: Path) -> None:
    sample = tmp_path / "dup.json"
    sample.write_text('{"ok": true}', encoding="utf-8")
    locker = EvidenceLocker(tmp_path / "custody.db")

    r1 = locker.ingest_file(sample, source_type="json", case_id="CASE-DUP")
    r2 = locker.ingest_file(sample, source_type="json", case_id="CASE-DUP")
    assert r1.evidence_id == r2.evidence_id

    audit = locker.get_audit_log(r1.evidence_id)
    actions = [entry["action"] for entry in audit]
    assert actions == ["INGEST", "REVERIFY_INGEST"]


def test_missing_ingest_raises(tmp_path: Path) -> None:
    locker = EvidenceLocker(tmp_path / "custody.db")
    with pytest.raises(FileNotFoundError):
        locker.ingest_file(tmp_path / "nonexistent.bin", source_type="bin")
