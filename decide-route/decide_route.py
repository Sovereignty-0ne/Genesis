"""decide_route: fail-closed router for Genesis → GateOne.

Authorization contract (strict):
- envelope_id, intent, target required non-empty strings
- constraints must be a dict with ONLY allowlisted keys
- required constraint keys: approval_id, actor_id, policy_epoch, expires_at, scope
- empty constraints → deny
- unknown constraint keys → deny
- missing required keys → deny
- force-delete → human escalation
- direct push to main → deny

A nonempty dict alone is NEVER sufficient. Digest is NOT authorization.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

ALLOWED_CONSTRAINT_KEYS = frozenset({
    "approval_id",
    "actor_id",
    "policy_epoch",
    "expires_at",
    "scope",
    "notes",
})

REQUIRED_CONSTRAINT_KEYS = frozenset({
    "approval_id",
    "actor_id",
    "policy_epoch",
    "expires_at",
    "scope",
})


@dataclass(frozen=True)
class RouteDecision:
    envelope_id: str
    route: str  # deny | human | devassist420
    reason: str


def _deny(envelope_id: str, reason: str) -> RouteDecision:
    return RouteDecision(envelope_id=envelope_id or "", route="deny", reason=reason)


def decide_route(
    envelope_id: str,
    intent: str,
    target: str,
    constraints: dict,
) -> RouteDecision:
    if not envelope_id or not isinstance(envelope_id, str):
        return _deny(envelope_id if isinstance(envelope_id, str) else "", "malformed: missing envelope_id")
    if not intent or not isinstance(intent, str):
        return _deny(envelope_id, "malformed: missing intent")
    if not target or not isinstance(target, str):
        return _deny(envelope_id, "malformed: missing target")
    if not isinstance(constraints, dict):
        return _deny(envelope_id, "malformed: constraints must be dict")

    if len(constraints) == 0:
        return _deny(envelope_id, "fail-closed: empty constraints")

    unknown = set(constraints.keys()) - ALLOWED_CONSTRAINT_KEYS
    if unknown:
        return _deny(envelope_id, f"fail-closed: unknown constraint keys: {sorted(unknown)}")

    missing = REQUIRED_CONSTRAINT_KEYS - set(constraints.keys())
    if missing:
        return _deny(envelope_id, f"fail-closed: missing required constraints: {sorted(missing)}")

    approval_id = constraints.get("approval_id")
    actor_id = constraints.get("actor_id")
    policy_epoch = constraints.get("policy_epoch")
    expires_at = constraints.get("expires_at")
    scope = constraints.get("scope")

    if not isinstance(approval_id, str) or not approval_id.strip():
        return _deny(envelope_id, "fail-closed: approval_id must be non-empty string")
    if not isinstance(actor_id, str) or not actor_id.strip():
        return _deny(envelope_id, "fail-closed: actor_id must be non-empty string")
    if not isinstance(policy_epoch, int) or policy_epoch < 0:
        return _deny(envelope_id, "fail-closed: policy_epoch must be non-negative int")
    if not isinstance(expires_at, str) or not expires_at.strip():
        return _deny(envelope_id, "fail-closed: expires_at must be non-empty string")
    if not isinstance(scope, list) or not all(isinstance(s, str) and s for s in scope):
        return _deny(envelope_id, "fail-closed: scope must be non-empty list of strings")
    if len(scope) == 0:
        return _deny(envelope_id, "fail-closed: scope must be non-empty list of strings")

    low = intent.lower()
    if "delete" in low and "force" in low:
        return RouteDecision(
            envelope_id=envelope_id,
            route="human",
            reason="force-delete requires human escalation",
        )
    if "main" in target.lower() and "push" in low:
        return _deny(envelope_id, "direct push to main blocked; PR required")

    return RouteDecision(
        envelope_id=envelope_id,
        route="devassist420",
        reason="allowed: strict constraints satisfied, no escalation trigger",
    )
