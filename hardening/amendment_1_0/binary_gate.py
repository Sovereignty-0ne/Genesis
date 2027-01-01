"""
HARDENING AMENDMENT 1.0 — Section 4: Five-Status Binary Gate
Binary Gate is a pure function of mandatory requirement statuses.
It may not invent a more favorable status than the worst mandatory status.
Status: IMPLEMENTED / NOT_EXECUTED
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class VerificationStatus(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"
    UNPROVEN = "UNPROVEN"
    BLOCKED = "BLOCKED"


class BinaryGateDisposition(Enum):
    ELIGIBLE = "ELIGIBLE"
    REJECT = "REJECT"
    ESCALATE = "ESCALATE"
    NOT_ELIGIBLE = "NOT_ELIGIBLE"


@dataclass
class RequirementEvidence:
    requirement_id: str
    verification_status: VerificationStatus
    mandatory: bool
    implementation_symbol: Optional[str] = None
    implementation_revision: Optional[str] = None
    test_invocation_reference: Optional[str] = None
    test_execution_reference: Optional[str] = None
    evidence_reference: Optional[str] = None
    supersedes_evidence_reference: Optional[str] = None


class BinaryGate:
    """Pure function: disposition = f(mandatory statuses).
    No independent opinion. No status laundering."""

    _RANK = {
        VerificationStatus.PASS: 0,
        VerificationStatus.NOT_RUN: 1,
        VerificationStatus.UNPROVEN: 2,
        VerificationStatus.BLOCKED: 3,
        VerificationStatus.FAIL: 4,
    }

    def evaluate(self, requirements: list[RequirementEvidence]) -> BinaryGateDisposition:
        mandatory = [r for r in requirements if r.mandatory]
        if not mandatory:
            return BinaryGateDisposition.NOT_ELIGIBLE
        worst = max(mandatory, key=lambda r: self._RANK[r.verification_status])
        if worst.verification_status == VerificationStatus.PASS:
            # all mandatory PASS
            return BinaryGateDisposition.ELIGIBLE
        if worst.verification_status == VerificationStatus.FAIL:
            return BinaryGateDisposition.REJECT
        # NOT_RUN, UNPROVEN, BLOCKED
        return BinaryGateDisposition.ESCALATE

    def assert_not_laundered(self, requirements: list[RequirementEvidence]) -> None:
        """Negative: mixed PASS/NOT_RUN must not yield ELIGIBLE."""
        d = self.evaluate(requirements)
        statuses = {r.verification_status for r in requirements if r.mandatory}
        if VerificationStatus.NOT_RUN in statuses and d == BinaryGateDisposition.ELIGIBLE:
            raise AssertionError("laundering: NOT_RUN promoted to ELIGIBLE")
        if VerificationStatus.UNPROVEN in statuses and d == BinaryGateDisposition.ELIGIBLE:
            raise AssertionError("laundering: UNPROVEN promoted to ELIGIBLE")
        if VerificationStatus.BLOCKED in statuses and d == BinaryGateDisposition.ELIGIBLE:
            raise AssertionError("laundering: BLOCKED promoted to ELIGIBLE")
        if VerificationStatus.FAIL in statuses and d != BinaryGateDisposition.REJECT:
            raise AssertionError("laundering: FAIL did not produce REJECT")
