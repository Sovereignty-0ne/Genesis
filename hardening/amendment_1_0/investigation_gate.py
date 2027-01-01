"""
HARDENING AMENDMENT 1.0 — Section 2: Investigation Gate
DETECTED -> INVESTIGATING -> REMEDIATION | QUARANTINED
Timeout escalates to quarantine; does not establish guilt.
Auditor locator: stable, read-only, role-scoped.
Status: IMPLEMENTED / NOT_EXECUTED
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Optional


class InvestigationState(Enum):
    DETECTED = "detected"
    INVESTIGATING = "investigating"
    REMEDIATION = "remediation"
    QUARANTINED = "quarantined"


class InvestigationOutcome(Enum):
    BENIGN_DRIFT = "benign_drift"
    THREAT_CONFIRMED = "threat_confirmed"
    TIMEOUT_ESCALATION = "timeout_escalation"
    UNRESOLVED = "unresolved"


@dataclass
class MismatchTuple:
    expected_profile: str
    observed_profile: str
    file_path: str
    commit_sha: str


@dataclass
class InvestigationRecord:
    investigation_id: str
    mismatch: MismatchTuple
    state: InvestigationState
    investigator_id: Optional[str] = None
    started_at: Optional[datetime] = None
    deadline_at: Optional[datetime] = None
    findings: Optional[str] = None
    confidence: Optional[str] = None
    disposition: Optional[InvestigationOutcome] = None
    remediation_link: Optional[str] = None
    evidence_references: list[str] = field(default_factory=list)
    scar_event_refs: list[str] = field(default_factory=list)

    def locator(self) -> str:
        """Stable evidence locator for authorized auditors."""
        return f"INV://{self.investigation_id}/{self.state.value}"


class InvestigationGate:
    """Deterministic timeout. Timeout = quarantine, not guilt.
    Auditor retrieval is read-only and role-scoped."""

    DEFAULT_TIMEOUT = timedelta(hours=24)

    def __init__(self, clock_fn=None):
        self._clock = clock_fn or (lambda: datetime.now(timezone.utc))
        self._records: dict[str, InvestigationRecord] = {}

    def detect(self, inv_id: str, mismatch: MismatchTuple) -> InvestigationRecord:
        rec = InvestigationRecord(
            investigation_id=inv_id,
            mismatch=mismatch,
            state=InvestigationState.DETECTED,
        )
        self._records[inv_id] = rec
        return rec

    def begin_investigation(self, inv_id: str, investigator_id: str) -> InvestigationRecord:
        rec = self._records[inv_id]
        if rec.state != InvestigationState.DETECTED:
            raise ValueError(f"cannot investigate from {rec.state.value}")
        rec.state = InvestigationState.INVESTIGATING
        rec.investigator_id = investigator_id
        rec.started_at = self._clock()
        rec.deadline_at = rec.started_at + self.DEFAULT_TIMEOUT
        return rec

    def classify_benign(self, inv_id: str, findings: str, confidence: str,
                        remediation_link: str) -> InvestigationRecord:
        rec = self._records[inv_id]
        self._require_investigating(rec)
        rec.state = InvestigationState.REMEDIATION
        rec.findings = findings
        rec.confidence = confidence
        rec.disposition = InvestigationOutcome.BENIGN_DRIFT
        rec.remediation_link = remediation_link
        return rec

    def classify_threat(self, inv_id: str, findings: str, confidence: str) -> InvestigationRecord:
        rec = self._records[inv_id]
        self._require_investigating(rec)
        rec.state = InvestigationState.QUARANTINED
        rec.findings = findings
        rec.confidence = confidence
        rec.disposition = InvestigationOutcome.THREAT_CONFIRMED
        return rec

    def check_timeout(self, inv_id: str) -> InvestigationRecord:
        """Timeout escalates to quarantine. Does not establish guilt."""
        rec = self._records[inv_id]
        if rec.state != InvestigationState.INVESTIGATING:
            return rec
        if self._clock() >= rec.deadline_at:
            rec.state = InvestigationState.QUARANTINED
            rec.disposition = InvestigationOutcome.TIMEOUT_ESCALATION
            rec.findings = "deadline exceeded; automatic escalation; not a guilt finding"
        return rec

    def auditor_retrieve(self, inv_id: str, auditor_role: str) -> dict:
        """Read-only retrieval. Role-scoped. No mutation authority."""
        if auditor_role not in ("owner", "authorized_auditor", "admin"):
            raise PermissionError("role not authorized for investigation retrieval")
        rec = self._records[inv_id]
        return {
            "locator": rec.locator(),
            "state": rec.state.value,
            "mismatch_tuple": {
                "expected_profile": rec.mismatch.expected_profile,
                "observed_profile": rec.mismatch.observed_profile,
                "file_path": rec.mismatch.file_path,
                "commit_sha": rec.mismatch.commit_sha,
            },
            "investigator_id": rec.investigator_id,
            "started_at": rec.started_at.isoformat() if rec.started_at else None,
            "deadline_at": rec.deadline_at.isoformat() if rec.deadline_at else None,
            "findings": rec.findings,
            "confidence": rec.confidence,
            "disposition": rec.disposition.value if rec.disposition else None,
            "remediation_link": rec.remediation_link,
            "evidence_references": list(rec.evidence_references),
            "scar_event_refs": list(rec.scar_event_refs),
            "read_only": True,
            "mutation_authority": False,
        }

    def _require_investigating(self, rec: InvestigationRecord) -> None:
        if rec.state != InvestigationState.INVESTIGATING:
            raise ValueError(f"requires INVESTIGATING, got {rec.state.value}")
