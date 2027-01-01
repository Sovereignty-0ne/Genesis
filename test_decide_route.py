"""Adversarial tests for decide_route — fail-closed routing, not final authority."""
from datetime import datetime, timezone

from decide_route import decide_route

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
VALID = {
    "approval_id": "apr-001",
    "actor_id": "human:appel",
    "policy_epoch": 1,
    "expires_at": "2026-12-31T00:00:00Z",
    "scope": ["read"],
}


def test_empty_constraints_denied():
    d = decide_route("e1", "run", "target", {}, now=NOW)
    assert d.route == "deny"
    assert "empty" in d.reason


def test_signed_true_alone_denied():
    """Audit finding: {"signed": true} must NOT route as allowed."""
    d = decide_route("e1", "run", "target", {"signed": True}, now=NOW)
    assert d.route == "deny"
    assert "unknown" in d.reason or "missing" in d.reason


def test_unknown_keys_denied():
    bad = dict(VALID)
    bad["forged"] = True
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"
    assert "unknown" in d.reason


def test_missing_required_denied():
    incomplete = {"approval_id": "x", "actor_id": "y"}
    d = decide_route("e1", "run", "target", incomplete, now=NOW)
    assert d.route == "deny"
    assert "missing" in d.reason


def test_empty_approval_id_denied():
    bad = dict(VALID)
    bad["approval_id"] = "  "
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"


def test_empty_scope_denied():
    bad = dict(VALID)
    bad["scope"] = []
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"


def test_policy_epoch_must_be_int():
    bad = dict(VALID)
    bad["policy_epoch"] = "1"
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"


def test_boolean_policy_epoch_denied():
    bad = dict(VALID)
    bad["policy_epoch"] = True
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"


def test_malformed_expiry_denied():
    bad = dict(VALID)
    bad["expires_at"] = "tomorrow"
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"
    assert "ISO-8601" in d.reason


def test_timezone_naive_expiry_denied():
    bad = dict(VALID)
    bad["expires_at"] = "2026-12-31T00:00:00"
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"
    assert "timezone" in d.reason


def test_expired_envelope_denied():
    bad = dict(VALID)
    bad["expires_at"] = "2026-12-08T11:59:59Z"
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"
    assert "expired" in d.reason


def test_expiry_at_current_time_denied():
    bad = dict(VALID)
    bad["expires_at"] = "2026-12-08T12:00:00Z"
    d = decide_route("e1", "run", "target", bad, now=NOW)
    assert d.route == "deny"
    assert "expired" in d.reason


def test_force_delete_escalates():
    d = decide_route("e1", "force delete", "repo", VALID, now=NOW)
    assert d.route == "human"


def test_push_main_denied():
    d = decide_route("e1", "push commit", "refs/heads/main", VALID, now=NOW)
    assert d.route == "deny"


def test_valid_constraints_allow_routing_proposal():
    d = decide_route("e1", "run tests", "feature-branch", VALID, now=NOW)
    assert d.route == "devassist420"


def test_malformed_envelope_id():
    d = decide_route("", "run", "t", VALID, now=NOW)
    assert d.route == "deny"


def test_naive_current_time_denied():
    naive_now = datetime(2026, 12, 8, 12, 0)
    d = decide_route("e1", "run", "target", VALID, now=naive_now)
    assert d.route == "deny"
    assert "current time" in d.reason
