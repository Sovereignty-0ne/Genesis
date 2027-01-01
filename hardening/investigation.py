"""Bounded investigation gate with append-only, auditor-scoped evidence retrieval.

The event_sink must be wired to the production SCAR append adapter before deployment.
This module never treats timeout as guilt; timeout is a containment trigger only.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from hashlib import sha256
import json
from typing import Callable, Iterable

class InvestigationState(str, Enum):
    DETECTED = "DETECTED"
    INVESTIGATING = "INVESTIGATING"
    REMEDIATION = "REMEDIATION"
    QUARANTINED = "QUARANTINED"

@dataclass(frozen=True)
class Mismatch:
    expected_profile: str
    observed_profile: str
    file_path: str
    commit_sha: str

    def __post_init__(self):
        if not all(isinstance(v, str) and v.strip() for v in (
            self.expected_profile, self.observed_profile, self.file_path, self.commit_sha
        )):
            raise ValueError("mismatch tuple fields must be non-empty strings")

@dataclass(frozen=True)
class InvestigationEvent:
    event_id: str
    investigation_id: str
    sequence: int
    event_type: str
    state: InvestigationState
    timestamp: str
    actor_id: str
    mismatch: Mismatch
    deadline: str
    evidence_locator: str
    evidence_references: tuple[str, ...] = ()
    findings: str = ""
    disposition: str = ""
    timeout_is_guilt: bool = False

class AppendOnlyInvestigationLedger:
    """Reference append-only store; production must supply durable SCAR sink."""
    def __init__(self, event_sink: Callable[[dict], None]):
        if not callable(event_sink):
            raise ValueError("a SCAR event_sink is mandatory")
        self._sink = event_sink
        self._events: list[InvestigationEvent] = []
        self._heads: dict[str, str] = {}

    def append(self, event: InvestigationEvent) -> None:
        if event.sequence != sum(1 for e in self._events if e.investigation_id == event.investigation_id) + 1:
            raise ValueError("non-contiguous investigation sequence")
        body = {
            "event_id": event.event_id, "investigation_id": event.investigation_id,
            "sequence": event.sequence, "event_type": event.event_type,
            "state": event.state.value, "timestamp": event.timestamp,
            "actor_id": event.actor_id, "mismatch": event.mismatch.__dict__,
            "deadline": event.deadline, "evidence_locator": event.evidence_locator,
            "evidence_references": list(event.evidence_references),
            "findings": event.findings, "disposition": event.disposition,
            "timeout_is_guilt": event.timeout_is_guilt,
            "previous_event_digest": self._heads.get(event.investigation_id, ""),
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        digest = sha256(canonical).hexdigest()
        body["event_digest"] = digest
        self._sink(body)
        self._events.append(event)
        self._heads[event.investigation_id] = digest

    def retrieve(self, locator: str, *, auditor_id: str, authorized_locators: Iterable[str]) -> tuple[InvestigationEvent, ...]:
        if not auditor_id or locator not in set(authorized_locators):
            raise PermissionError("auditor is not authorized for this evidence locator")
        found = tuple(e for e in self._events if e.evidence_locator == locator)
        if not found:
            raise KeyError("evidence locator not found")
        return found

@dataclass
class Investigation:
    investigation_id: str
    mismatch: Mismatch
    opened_by: str
    opened_at: datetime
    _deadline: datetime
    evidence_locator: str
    ledger: AppendOnlyInvestigationLedger
    @property
    def deadline(self) -> datetime:
        return self._deadline

    state: InvestigationState = InvestigationState.DETECTED
    _sequence: int = 0
    _event_counter: int = 0

    @classmethod
    def detect(cls, investigation_id: str, mismatch: Mismatch, actor_id: str,
               ledger: AppendOnlyInvestigationLedger, *, now: datetime,
               timeout: timedelta) -> "Investigation":
        if not investigation_id or not actor_id or timeout <= timedelta(0):
            raise ValueError("id, actor and positive bounded timeout are required")
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        locator = "scar://investigation/" + investigation_id
        item = cls(investigation_id, mismatch, actor_id, now, now + timeout, locator, ledger)
        item._emit("INVESTIGATION_DETECTED", actor_id, now)
        return item

    def _emit(self, event_type: str, actor: str, at: datetime, *,
              refs: tuple[str, ...] = (), findings: str = "", disposition: str = "") -> None:
        self._sequence += 1
        self._event_counter += 1
        event_id = sha256(f"{self.investigation_id}:{self._sequence}:{event_type}".encode()).hexdigest()
        self.ledger.append(InvestigationEvent(
            event_id, self.investigation_id, self._sequence, event_type, self.state,
            at.astimezone(timezone.utc).isoformat(), actor, self.mismatch,
            self.deadline.astimezone(timezone.utc).isoformat(), self.evidence_locator,
            refs, findings, disposition, False))

    def begin(self, investigator_id: str, *, now: datetime) -> None:
        self._check_time(now)
        if self.state != InvestigationState.DETECTED:
            raise ValueError("investigation can begin only from DETECTED")
        if now >= self.deadline:
            self._timeout(investigator_id, now)
            return
        self.state = InvestigationState.INVESTIGATING
        self._emit("INVESTIGATION_STARTED", investigator_id, now)

    def resolve(self, investigator_id: str, *, now: datetime, findings: str,
                evidence_references: tuple[str, ...], disposition: str) -> None:
        self._check_time(now)
        if self.state != InvestigationState.INVESTIGATING:
            raise ValueError("resolution requires INVESTIGATING")
        if now >= self.deadline:
            self._timeout(investigator_id, now)
            return
        if not findings.strip() or not evidence_references or not disposition.strip():
            raise ValueError("findings, evidence references and disposition are required")
        target = InvestigationState.REMEDIATION if disposition == "REMEDIATION" else InvestigationState.QUARANTINED
        self.state = target
        self._emit("INVESTIGATION_RESOLVED", investigator_id, now,
                   refs=evidence_references, findings=findings, disposition=disposition)

    def enforce_deadline(self, *, now: datetime) -> None:
        self._check_time(now)
        if self.state in (InvestigationState.DETECTED, InvestigationState.INVESTIGATING) and now >= self.deadline:
            self._timeout("system:deadline-enforcer", now)

    def _timeout(self, actor: str, now: datetime) -> None:
        self.state = InvestigationState.QUARANTINED
        self._emit("INVESTIGATION_TIMEOUT_QUARANTINED", actor, now,
                   findings="Classification deadline expired; cause remains unclassified.",
                   disposition="QUARANTINED_TIMEOUT")

    @staticmethod
    def _check_time(now: datetime) -> None:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
