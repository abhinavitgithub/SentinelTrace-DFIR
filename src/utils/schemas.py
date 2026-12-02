"""Shared Pydantic schemas enforcing epistemic separation and traceability."""

from __future__ import annotations

from typing import List, Literal, Optional

from pydantic import BaseModel, Field

EpistemicStatus = Literal["CONFIRMED_FINDING", "HYPOTHESIS"]


class EvidenceReference(BaseModel):
    """Exact provenance pointer tying a finding back to an Evidence Locker item."""

    evidence_id: str
    source_file: str
    evidence_sha256: str
    record_indices: List[int] = Field(default_factory=list)
    timestamps_utc: List[str] = Field(default_factory=list)


class ForensicFinding(BaseModel):
    """Unified finding model with mandatory CONFIRMED_FINDING vs HYPOTHESIS separation."""

    finding_id: str
    title: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    epistemic_status: EpistemicStatus
    confidence: int = Field(ge=0, le=100)
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    kill_chain_stage: str
    summary: str
    affected_hosts: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    indicators_defanged: List[str] = Field(default_factory=list)
    evidence_refs: List[EvidenceReference] = Field(default_factory=list)
    recommended_action: Optional[str] = None

