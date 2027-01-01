"""Parallel-12 adapter for the canonical Genesis envelope and router.

This adapter does not authorize execution. It validates and routes a frozen
Genesis TaskEnvelope; GateOne and Sovereignty-AI-Gate remain independent gates.
"""
from __future__ import annotations

from dataclasses import dataclass

from decide_route import RouteDecision, decide_route
from task_envelope import TaskEnvelope


@dataclass(frozen=True)
class GenesisHandoff:
    envelope: TaskEnvelope
    decision: RouteDecision

    @property
    def admitted_for_authorization(self) -> bool:
        # "devassist420" means route proposal only, never an authorization grant.
        return self.decision.route == "devassist420"


def route_genesis_envelope(envelope: TaskEnvelope) -> GenesisHandoff:
    if not isinstance(envelope, TaskEnvelope):
        raise TypeError("envelope must be a canonical Genesis TaskEnvelope")
    decision = decide_route(
        envelope_id=envelope.envelope_id,
        intent=envelope.intent,
        target=envelope.target,
        constraints=envelope.to_dict()["constraints"],
    )
    return GenesisHandoff(envelope=envelope, decision=decision)
