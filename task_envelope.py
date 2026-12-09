"""TaskEnvelope v2: immutable Genesis provenance, not authorization.

The canonical digest covers the unsigned payload. signature_b64 is carried
alongside the digest and signs bytes.fromhex(digest); it is deliberately
excluded from the digest to avoid a circular signature construction.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, asdict, replace
from typing import Any, Callable

SCHEMA_VERSION = "sovereignty.genesis.task-envelope.v2"
REQUIRED_FIELDS = (
    "schema_version",
    "envelope_id",
    "ts",
    "actor",
    "intent",
    "target",
    "constraints",
    "parent_hash",
    "approval_id",
    "signature_b64",
    "digest",
)


def _canon(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


@dataclass(frozen=True)
class TaskEnvelope:
    envelope_id: str
    ts: str
    actor: str
    intent: str
    target: str
    constraints: dict
    parent_hash: str
    # These fields are populated only when a Gate-bound request is prepared.
    approval_id: str | None = None
    signature_b64: str | None = None

    def __post_init__(self) -> None:
        for field in ("envelope_id", "ts", "actor", "intent", "target", "parent_hash"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} required")
        if not isinstance(self.constraints, dict):
            raise ValueError("constraints must be dict")
        if len(self.parent_hash) != 64:
            raise ValueError("parent_hash must be 64-hex SHA-256")
        try:
            bytes.fromhex(self.parent_hash)
        except ValueError as exc:
            raise ValueError("parent_hash must be 64-hex SHA-256") from exc
        if self.approval_id is not None and (
            not isinstance(self.approval_id, str) or not self.approval_id.strip()
        ):
            raise ValueError("approval_id must be non-empty when supplied")
        if self.signature_b64 is not None and (
            not isinstance(self.signature_b64, str) or not self.signature_b64.strip()
        ):
            raise ValueError("signature_b64 must be non-empty when supplied")

    @property
    def schema_version(self) -> str:
        return SCHEMA_VERSION

    def digest(self) -> str:
        """Hash the canonical unsigned payload; never hash signature_b64."""
        body = {
            "schema_version": SCHEMA_VERSION,
            "envelope_id": self.envelope_id,
            "ts": self.ts,
            "actor": self.actor,
            "intent": self.intent,
            "target": self.target,
            "constraints": self.constraints,
            "parent_hash": self.parent_hash,
            "approval_id": self.approval_id,
        }
        return hashlib.sha256(_canon(body)).hexdigest()

    def signed(self, signer: Callable[[bytes], bytes]) -> "TaskEnvelope":
        """Return a signed copy using an owner-controlled injected signer.

        The signer receives the 32-byte SHA-256 digest. Genesis does not own,
        generate, or persist the private signing key.
        """
        if not callable(signer):
            raise TypeError("an owner-controlled signer callback is required")
        signature = signer(bytes.fromhex(self.digest()))
        if not isinstance(signature, bytes) or not signature:
            raise ValueError("signer must return non-empty signature bytes")
        return replace(self, signature_b64=base64.b64encode(signature).decode("ascii"))

    def to_dict(self) -> dict:
        document = asdict(self)
        document["schema_version"] = SCHEMA_VERSION
        document["digest"] = self.digest()
        return document

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)
