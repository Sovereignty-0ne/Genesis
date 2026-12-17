"""decide_route: fail-closed router for Genesis → GateOne.

Authorization contract (strict):
- envelope_id, intent, target required non-empty strings
- constraints must be a dict with ONLY allowlisted keys
- required constraint keys: approval_id, actor_id, policy_epoch, expires_at, scope
- empty constraints → deny
- unknown constraint keys → deny
- missing required keys → deny
- expiry must be timezone-aware ISO-8601 and strictly in the future
- force-delete → human escalation
- direct push to main → deny

A nonempty dict alone is NEVER sufficient. Digest is NOT authorization.
Genesis routing remains a proposal; GateOne performs final authorization.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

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
    *,
    now: datetime | None = None,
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
    if not isinstance(policy_epoch, int) or isinstance(policy_epoch, bool) or policy_epoch < 0:
        return _deny(envelope_id, "fail-closed: policy_epoch must be non-negative int")
    if not isinstance(expires_at, str) or not expires_at.strip():
        return _deny(envelope_id, "fail-closed: expires_at must be non-empty string")

    try:
        normalized_expiry = expires_at[:-1] + "+00:00" if expires_at.endswith(("Z", "z")) else expires_at
        expiry = datetime.fromisoformat(normalized_expiry)
    except (ValueError, OverflowError):
        return _deny(envelope_id, "fail-closed: expires_at must be valid ISO-8601")

    if expiry.tzinfo is None or expiry.utcoffset() is None:
        return _deny(envelope_id, "fail-closed: expires_at must include a timezone")

    current_time = now if now is not None else datetime.now(timezone.utc)
    if current_time.tzinfo is None or current_time.utcoffset() is None:
        return _deny(envelope_id, "fail-closed: current time must include a timezone")
    if expiry <= current_time:
        return _deny(envelope_id, "fail-closed: envelope expired")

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
