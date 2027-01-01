from datetime import datetime, timedelta, timezone
import pytest
from hardening.investigation import (
    AppendOnlyInvestigationLedger, Investigation, InvestigationState, Mismatch,
)

def setup_case(timeout=timedelta(seconds=30)):
    persisted=[]
    ledger=AppendOnlyInvestigationLedger(persisted.append)
    now=datetime(2026,12,31,12,tzinfo=timezone.utc)
    mismatch=Mismatch("BLAKE3-512","SHA-256","src/leaf.py","a"*40)
    case=Investigation.detect("inv-001",mismatch,"owner",ledger,now=now,timeout=timeout)
    return case,ledger,persisted,now

def test_detect_investigate_resolve_and_retrieve_auditor_trail():
    case,ledger,persisted,now=setup_case()
    case.begin("investigator-7",now=now+timedelta(seconds=1))
    case.resolve("investigator-7",now=now+timedelta(seconds=2),
                 findings="Stale module pinned by old build manifest.",
                 evidence_references=("commit:a"*1,"artifact:build-22"),
                 disposition="REMEDIATION")
    assert case.state is InvestigationState.REMEDIATION
    events=ledger.retrieve(case.evidence_locator,auditor_id="auditor-1",
                           authorized_locators=(case.evidence_locator,))
    assert [e.sequence for e in events]==[1,2,3]
    assert events[0].mismatch.observed_profile=="SHA-256"
    assert persisted[-1]["previous_event_digest"]

def test_timeout_quarantines_without_attributing_guilt():
    case,ledger,_,now=setup_case(timedelta(seconds=5))
    case.begin("investigator-7",now=now+timedelta(seconds=1))
    case.enforce_deadline(now=now+timedelta(seconds=5))
    assert case.state is InvestigationState.QUARANTINED
    event=ledger.retrieve(case.evidence_locator,auditor_id="auditor",
                          authorized_locators=(case.evidence_locator,))[-1]
    assert event.disposition=="QUARANTINED_TIMEOUT"
    assert event.timeout_is_guilt is False
    assert "unclassified" in event.findings

def test_auditor_cannot_retrieve_without_explicit_locator_authority():
    case,ledger,_,_=setup_case()
    with pytest.raises(PermissionError):
        ledger.retrieve(case.evidence_locator,auditor_id="auditor",authorized_locators=())

def test_missing_investigation_evidence_cannot_resolve():
    case,_,_,now=setup_case()
    case.begin("investigator",now=now+timedelta(seconds=1))
    with pytest.raises(ValueError):
        case.resolve("investigator",now=now+timedelta(seconds=2),
                     findings="cause",evidence_references=(),disposition="REMEDIATION")

def test_deadline_cannot_be_extended_by_investigator():
    case,_,_,now=setup_case()
    original=case.deadline
    with pytest.raises(AttributeError):
        case.deadline=original+timedelta(days=1)
