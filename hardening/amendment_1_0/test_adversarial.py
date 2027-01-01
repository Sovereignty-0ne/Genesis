"""
HARDENING AMENDMENT 1.0 — Adversarial Tests
Each test invokes actual implementation symbols.
Status: IMPLEMENTED / NOT_EXECUTED
"""

import hashlib
import hmac

from hardening.amendment_1_0.kmac_domain_separation import (
    KMACDomainSeparation, KMACUseSite, KMACDomainError)
from hardening.amendment_1_0.investigation_gate import (
    InvestigationGate, MismatchTuple, InvestigationState, InvestigationOutcome)
from hardening.amendment_1_0.binary_gate import (
    BinaryGate, RequirementEvidence, VerificationStatus, BinaryGateDisposition)
from hardening.amendment_1_0.vault_custody import (
    VaultCustodyEnforcer, VaultGrant, VaultType, VaultAccessError)


# ── KMAC stand-in (real KMAC256 requires pysha3; HMAC-SHA3-512
#    used here ONLY as structural stand-in for test wiring).
#    Production must swap in actual KMAC256 per SP 800-185.

def _kmac_standin(key, data, custom, length):
    return hmac.new(key, data + custom.encode(), hashlib.sha3_512).digest()[:length]


def test_kmac_cross_domain_rejection():
    sep = KMACDomainSeparation(_kmac_standin)
    key, data = b"key", b"data"
    assert sep.reject_cross_domain(KMACUseSite.RATCHET, KMACUseSite.OPAUTH, key, data)
    assert sep.reject_cross_domain(KMACUseSite.OPAUTH, KMACUseSite.SESSION, key, data)
    assert sep.reject_cross_domain(KMACUseSite.SESSION, KMACUseSite.RATCHET, key, data)


def test_kmac_no_rederive():
    sep = KMACDomainSeparation(_kmac_standin)
    sep.derive(KMACUseSite.RATCHET, b"k", b"d")
    try:
        sep.derive(KMACUseSite.RATCHET, b"k", b"d")
        assert False, "re-derivation must be denied"
    except KMACDomainError:
        pass


def test_investigation_timeout_escalation_not_guilt():
    clock = {"t": 0}
    def fake_clock():
        from datetime import datetime, timezone, timedelta
        return datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=clock["t"])
    gate = InvestigationGate(clock_fn=fake_clock)
    mt = MismatchTuple("BLAKE3-512", "SHA-256", "src/merkle.py", "abc123")
    gate.detect("inv-1", mt)
    gate.begin_investigation("inv-1", "investigator-a")
    clock["t"] = 25 * 3600  # past 24h deadline
    rec = gate.check_timeout("inv-1")
    assert rec.state == InvestigationState.QUARANTINED
    assert rec.disposition == InvestigationOutcome.TIMEOUT_ESCALATION
    assert "not a guilt finding" in rec.findings


def test_auditor_locator_readonly():
    gate = InvestigationGate()
    mt = MismatchTuple("BLAKE3-512", "SHA-256", "src/merkle.py", "abc123")
    gate.detect("inv-2", mt)
    gate.begin_investigation("inv-2", "investigator-b")
    result = gate.auditor_retrieve("inv-2", "authorized_auditor")
    assert result["read_only"] is True
    assert result["mutation_authority"] is False
    assert result["locator"].startswith("INV://inv-2/")
    try:
        gate.auditor_retrieve("inv-2", "unauthorized")
        assert False
    except PermissionError:
        pass


def test_binary_gate_not_run_blocked():
    gate = BinaryGate()
    reqs = [
        RequirementEvidence("r1", VerificationStatus.PASS, True),
        RequirementEvidence("r2", VerificationStatus.NOT_RUN, True),
        RequirementEvidence("r3", VerificationStatus.BLOCKED, True),
    ]
    d = gate.evaluate(reqs)
    assert d == BinaryGateDisposition.ESCALATE
    gate.assert_not_laundered(reqs)


def test_binary_gate_fail_rejects():
    gate = BinaryGate()
    reqs = [
        RequirementEvidence("r1", VerificationStatus.PASS, True),
        RequirementEvidence("r2", VerificationStatus.FAIL, True),
    ]
    assert gate.evaluate(reqs) == BinaryGateDisposition.REJECT


def test_binary_gate_all_pass_eligible():
    gate = BinaryGate()
    reqs = [RequirementEvidence(f"r{i}", VerificationStatus.PASS, True) for i in range(5)]
    assert gate.evaluate(reqs) == BinaryGateDisposition.ELIGIBLE


def test_vault_revocation_blocks():
    from datetime import datetime, timezone, timedelta
    enc = VaultCustodyEnforcer(clock_fn=lambda: datetime(2026, 6, 1, tzinfo=timezone.utc))
    g = VaultGrant("g1", VaultType.PRIVATE_OWNER, "owner-1", "recipient-1",
                   "purpose", "private", frozenset({"read"}),
                   datetime(2026, 1, 1, tzinfo=timezone.utc),
                   datetime(2026, 12, 31, tzinfo=timezone.utc))
    enc.issue_grant(g)
    assert enc.authorize("g1", VaultType.PRIVATE_OWNER, "read", "recipient-1")
    enc.revoke("g1")
    assert not enc.authorize("g1", VaultType.PRIVATE_OWNER, "read", "recipient-1")


def test_vault_expiry_blocks():
    from datetime import datetime, timezone, timedelta
    now = {"t": datetime(2026, 6, 1, tzinfo=timezone.utc)}
    enc = VaultCustodyEnforcer(clock_fn=lambda: now["t"])
    g = VaultGrant("g2", VaultType.LIVING_ROOM, "owner-1", "recipient-2",
                   "purpose", "shared", frozenset({"read"}),
                   datetime(2026, 1, 1, tzinfo=timezone.utc),
                   datetime(2026, 6, 15, tzinfo=timezone.utc))
    enc.issue_grant(g)
    assert enc.authorize("g2", VaultType.LIVING_ROOM, "read", "recipient-2")
    now["t"] = datetime(2026, 7, 1, tzinfo=timezone.utc)
    assert not enc.authorize("g2", VaultType.LIVING_ROOM, "read", "recipient-2")


def test_deletion_category_immutable_rejected():
    enc = VaultCustodyEnforcer()
    result = enc.delete_request("immutable_audit_evidence")
    assert result.startswith("REJECT")
    result2 = enc.delete_request("private_content")
    assert "eligible" in result2
