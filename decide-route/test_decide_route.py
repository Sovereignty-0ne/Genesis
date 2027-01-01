"""Adversarial tests for the canonical Genesis router.

A fixed clock makes expiry tests deterministic in local and CI runs.
"""
from datetime import datetime, timezone

from decide_route import decide_route

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def route(*args):
    return decide_route(*args, now=NOW)

VALID = {
    "approval_id": "apr-001",
    "actor_id": "human:appel",
    "policy_epoch": 1,
    "expires_at": "2026-12-31T00:00:00Z",
    "scope": ["read"],
}


def test_empty_constraints_denied():
    d = route("e1", "run", "target", {})
    assert d.route == "deny"
    assert "empty" in d.reason


def test_signed_true_alone_denied():
    """Audit finding: {\"signed\": true} must NOT route as allowed."""
    d = route("e1", "run", "target", {"signed": True})
    assert d.route == "deny"
    assert "unknown" in d.reason or "missing" in d.reason


def test_unknown_keys_denied():
    bad = dict(VALID)
    bad["forged"] = True
    d = route("e1", "run", "target", bad)
    assert d.route == "deny"
    assert "unknown" in d.reason


def test_missing_required_denied():
    incomplete = {"approval_id": "x", "actor_id": "y"}
    d = route("e1", "run", "target", incomplete)
    assert d.route == "deny"
    assert "missing" in d.reason


def test_empty_approval_id_denied():
    bad = dict(VALID)
    bad["approval_id"] = "  "
    d = route("e1", "run", "target", bad)
    assert d.route == "deny"


def test_empty_scope_denied():
    bad = dict(VALID)
    bad["scope"] = []
    d = route("e1", "run", "target", bad)
    assert d.route == "deny"


def test_policy_epoch_must_be_int():
    bad = dict(VALID)
    bad["policy_epoch"] = "1"
    d = route("e1", "run", "target", bad)
    assert d.route == "deny"


def test_force_delete_escalates():
    d = route("e1", "force delete", "repo", VALID)
    assert d.route == "human"


def test_push_main_denied():
    d = route("e1", "push commit", "refs/heads/main", VALID)
    assert d.route == "deny"


def test_valid_constraints_allow():
    d = route("e1", "run tests", "feature-branch", VALID)
    assert d.route == "devassist420"



def test_nested_router_shim_reexports_canonical_root():
    import importlib.util
    import sys
    from pathlib import Path

    shim_path = Path(__file__).with_name("decide_route.py")
    module_name = "_genesis_nested_router_test"
    spec = importlib.util.spec_from_file_location(module_name, shim_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)

    decision = module.decide_route("e1", "force delete", "repo", VALID, now=NOW)
    assert decision.route == "human"
    expired = module.decide_route(
        "e1", "run tests", "feature-branch", VALID,
        now=datetime(2027, 1, 1, tzinfo=timezone.utc),
    )
    assert expired.route == "deny"

def test_malformed_envelope_id():
    d = route("", "run", "t", VALID)
    assert d.route == "deny"
