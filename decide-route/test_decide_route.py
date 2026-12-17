"""Adversarial tests for decide_route — fail-closed authorization."""
from decide_route import decide_route

VALID = {
    "approval_id": "apr-001",
    "actor_id": "human:appel",
    "policy_epoch": 1,
    "expires_at": "2026-12-31T00:00:00Z",
    "scope": ["read"],
}


def test_empty_constraints_denied():
    d = decide_route("e1", "run", "target", {})
    assert d.route == "deny"
    assert "empty" in d.reason


def test_signed_true_alone_denied():
    """Audit finding: {\"signed\": true} must NOT route as allowed."""
    d = decide_route("e1", "run", "target", {"signed": True})
    assert d.route == "deny"
    assert "unknown" in d.reason or "missing" in d.reason


def test_unknown_keys_denied():
    bad = dict(VALID)
    bad["forged"] = True
    d = decide_route("e1", "run", "target", bad)
    assert d.route == "deny"
    assert "unknown" in d.reason


def test_missing_required_denied():
    incomplete = {"approval_id": "x", "actor_id": "y"}
    d = decide_route("e1", "run", "target", incomplete)
    assert d.route == "deny"
    assert "missing" in d.reason


def test_empty_approval_id_denied():
    bad = dict(VALID)
    bad["approval_id"] = "  "
    d = decide_route("e1", "run", "target", bad)
    assert d.route == "deny"


def test_empty_scope_denied():
    bad = dict(VALID)
    bad["scope"] = []
    d = decide_route("e1", "run", "target", bad)
    assert d.route == "deny"


def test_policy_epoch_must_be_int():
    bad = dict(VALID)
    bad["policy_epoch"] = "1"
    d = decide_route("e1", "run", "target", bad)
    assert d.route == "deny"


def test_force_delete_escalates():
    d = decide_route("e1", "force delete", "repo", VALID)
    assert d.route == "human"


def test_push_main_denied():
    d = decide_route("e1", "push commit", "refs/heads/main", VALID)
    assert d.route == "deny"


def test_valid_constraints_allow():
    d = decide_route("e1", "run tests", "feature-branch", VALID)
    assert d.route == "devassist420"


def test_malformed_envelope_id():
    d = decide_route("", "run", "t", VALID)
    assert d.route == "deny"
