"""Evidence Locker & SQLite Chain-of-Custody ledger for SentinelTrace-DFIR.

Every raw evidence artifact MUST be hashed (SHA-256) and registered in SQLite
prior to parsing, decoding, or correlation. Raw files are treated strictly as
read-only inputs and never mutated in place.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()

DEFAULT_CUSTODY_DB_PATH = Path(
    os.getenv("SENTINELTRACE_DB_PATH", "reports/evidence_custody.db")
)


class EvidenceRecord(BaseModel):
    """Chain-of-Custody record for a registered forensic artifact."""

    evidence_id: str
    case_id: str
    file_name: str
    file_path: str
    source_type: str
    sha256: str
    file_size_bytes: int
    ingested_utc: str
    collector: str
    integrity_status: str = Field(default="INTACT")


class CustodyVerification(BaseModel):
    """Result of verifying an artifact on disk against its stored SHA-256 hash."""

    evidence_id: str
    file_path: str
    expected_sha256: str
    observed_sha256: Optional[str] = None
    status: str  # INTACT, TAMPERED, MISSING
    verified_utc: str


class EvidenceLocker:
    """SQLite-backed Chain-of-Custody Evidence Locker."""

    def __init__(self, db_path: Path | str = DEFAULT_CUSTODY_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chain_of_custody (
                    evidence_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_size_bytes INTEGER NOT NULL,
                    ingested_utc TEXT NOT NULL,
                    collector TEXT NOT NULL,
                    integrity_status TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS custody_audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    sha256_observed TEXT,
                    notes TEXT
                )
                """
            )
            conn.commit()

    @staticmethod
    def compute_sha256(file_path: Path | str) -> str:
        """Compute streaming SHA-256 hex digest without altering the file."""
        target = Path(file_path)
        digest = hashlib.sha256()
        with target.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _log_audit(
        self,
        conn: sqlite3.Connection,
        evidence_id: str,
        action: str,
        actor: str,
        sha256_observed: Optional[str],
        notes: str = "",
    ) -> None:
        conn.execute(
            """
            INSERT INTO custody_audit_log (
                evidence_id, action, actor, timestamp_utc, sha256_observed, notes
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (evidence_id, action, actor, self._utc_now(), sha256_observed, notes),
        )

    def ingest_file(
        self,
        file_path: Path | str,
        source_type: str,
        case_id: str = "CASE-2026-001",
        collector: str = "SentinelTrace-Ingestor",
    ) -> EvidenceRecord:
        """Hash a raw evidence file and record its Chain-of-Custody entry before parsing."""
        target = Path(file_path).resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Evidence file not found: {target}")

        sha256 = self.compute_sha256(target)
        size_bytes = target.stat().st_size
        now_utc = self._utc_now()
        evidence_id = f"EVD-{sha256[:12].upper()}"

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM chain_of_custody WHERE evidence_id = ? AND case_id = ?",
                (evidence_id, case_id),
            ).fetchone()

            if existing:
                self._log_audit(
                    conn,
                    evidence_id,
                    "REVERIFY_INGEST",
                    collector,
                    sha256,
                    f"Artifact already registered from {target.name}",
                )
                conn.commit()
                return EvidenceRecord(**dict(existing))

            # Handle hash collision across cases or distinct file re-registration
            record = EvidenceRecord(
                evidence_id=evidence_id if not self._id_exists(conn, evidence_id) else f"EVD-{sha256[:12].upper()}-{case_id}",
                case_id=case_id,
                file_name=target.name,
                file_path=str(target),
                source_type=source_type,
                sha256=sha256,
                file_size_bytes=size_bytes,
                ingested_utc=now_utc,
                collector=collector,
                integrity_status="INTACT",
            )
            conn.execute(
                """
                INSERT INTO chain_of_custody (
                    evidence_id, case_id, file_name, file_path, source_type,
                    sha256, file_size_bytes, ingested_utc, collector, integrity_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.evidence_id,
                    record.case_id,
                    record.file_name,
                    record.file_path,
                    record.source_type,
                    record.sha256,
                    record.file_size_bytes,
                    record.ingested_utc,
                    record.collector,
                    record.integrity_status,
                ),
            )
            self._log_audit(
                conn,
                record.evidence_id,
                "INGEST",
                collector,
                sha256,
                f"Initial Chain-of-Custody registration for {target.name} ({size_bytes} bytes)",
            )
            conn.commit()
            return record

    @staticmethod
    def _id_exists(conn: sqlite3.Connection, evidence_id: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM chain_of_custody WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        return row is not None

    def verify_file(
        self, evidence_id: str, actor: str = "SentinelTrace-Verifier"
    ) -> CustodyVerification:
        """Recompute SHA-256 on disk and verify Chain-of-Custody integrity."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM chain_of_custody WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
            if not row:
                raise KeyError(f"Unknown evidence_id: {evidence_id}")

            target = Path(row["file_path"])
            now_utc = self._utc_now()
            if not target.is_file():
                status = "MISSING"
                observed = None
            else:
                observed = self.compute_sha256(target)
                status = "INTACT" if observed == row["sha256"] else "TAMPERED"

            conn.execute(
                "UPDATE chain_of_custody SET integrity_status = ? WHERE evidence_id = ?",
                (status, evidence_id),
            )
            self._log_audit(
                conn,
                evidence_id,
                f"VERIFY_{status}",
                actor,
                observed,
                f"Integrity verification result: {status}",
            )
            conn.commit()

            return CustodyVerification(
                evidence_id=evidence_id,
                file_path=str(target),
                expected_sha256=row["sha256"],
                observed_sha256=observed,
                status=status,
                verified_utc=now_utc,
            )

    def verify_all(self, case_id: Optional[str] = None) -> List[CustodyVerification]:
        """Verify integrity of all registered evidence items (optionally filtered by case)."""
        records = self.list_records(case_id=case_id)
        return [self.verify_file(rec.evidence_id) for rec in records]

    def get_record(self, evidence_id: str) -> Optional[EvidenceRecord]:
        """Fetch a single Chain-of-Custody record."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM chain_of_custody WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
            return EvidenceRecord(**dict(row)) if row else None

    def list_records(self, case_id: Optional[str] = None) -> List[EvidenceRecord]:
        """List all Chain-of-Custody records."""
        with self._connect() as conn:
            if case_id:
                rows = conn.execute(
                    "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY ingested_utc",
                    (case_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM chain_of_custody ORDER BY ingested_utc"
                ).fetchall()
            return [EvidenceRecord(**dict(r)) for r in rows]

    def get_audit_log(self, evidence_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve Chain-of-Custody audit trail entries."""
        with self._connect() as conn:
            if evidence_id:
                rows = conn.execute(
                    "SELECT * FROM custody_audit_log WHERE evidence_id = ? ORDER BY audit_id",
                    (evidence_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM custody_audit_log ORDER BY audit_id"
                ).fetchall()
            return [dict(r) for r in rows]


def ensure_ingested(
    locker: Optional[EvidenceLocker],
    file_path: Path | str,
    source_type: str,
    case_id: str = "CASE-2026-001",
) -> EvidenceRecord:
    """Ensure a file is registered in the Evidence Locker prior to parsing."""
    active_locker = locker if locker is not None else EvidenceLocker()
    return active_locker.ingest_file(
        file_path=file_path, source_type=source_type, case_id=case_id
    )

