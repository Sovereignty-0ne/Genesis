from integration.parallel_runtime import route_genesis_envelope
from task_envelope import TaskEnvelope


VALID = {
    "approval_id": "approval-test",
    "actor_id": "human:test",
    "policy_epoch": 1,
    "expires_at": "2099-01-01T00:00:00Z",
    "scope": ["read"],
}


def envelope(intent="inspect", target="workspace", constraints=None):
    return TaskEnvelope(
        envelope_id="task-001",
        ts="2026-11-09T12:00:00Z",
        actor="human:test",
        intent=intent,
        target=target,
        constraints=dict(VALID if constraints is None else constraints),
        parent_hash="0" * 128,
    )


def test_valid_genesis_handoff_is_only_a_route_proposal():
    handoff = route_genesis_envelope(envelope())
    assert handoff.decision.route == "devassist420"
    assert handoff.admitted_for_authorization is True


def test_missing_authorization_constraints_fail_closed():
    handoff = route_genesis_envelope(envelope(constraints={}))
    assert handoff.decision.route == "deny"
    assert handoff.admitted_for_authorization is False


def test_direct_main_push_is_denied():
    handoff = route_genesis_envelope(envelope("push commit", "refs/heads/main"))
    assert handoff.decision.route == "deny"


def test_force_delete_escalates_to_human():
    handoff = route_genesis_envelope(envelope("force delete", "workspace"))
    assert handoff.decision.route == "human"


def test_non_genesis_envelope_rejected():
    try:
        route_genesis_envelope({"envelope_id": "forged"})
    except TypeError:
        return
    raise AssertionError("non-Genesis envelope must be rejected")
