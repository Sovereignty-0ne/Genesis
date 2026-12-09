"""TaskEnvelope v3: BLAKE3-512 integrity and ML-DSA-87 signature binding.

The canonical digest covers the unsigned payload. signature_b64 is carried
alongside the digest and signs bytes.fromhex(digest); it is deliberately
excluded from the digest to avoid circular signing.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, asdict, replace
from typing import Any, Callable

from blake3 import blake3

SCHEMA_VERSION = "sovereignty.genesis.task-envelope.v3"
HASH_ALGORITHM = "BLAKE3-512"
SIGNATURE_ALGORITHM = "ML-DSA-87"
REQUIRED_FIELDS = (
    "schema_version",
    "hash_algorithm",
    "signature_algorithm",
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
    approval_id: str | None = None
    signature_b64: str | None = None

    def __post_init__(self) -> None:
        for field in ("envelope_id", "ts", "actor", "intent", "target", "parent_hash"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} required")
        if not isinstance(self.constraints, dict):
            raise ValueError("constraints must be dict")
        if len(self.parent_hash) != 128:
            raise ValueError("parent_hash must be 128-hex BLAKE3-512")
        try:
            bytes.fromhex(self.parent_hash)
        except ValueError as exc:
            raise ValueError("parent_hash must be 128-hex BLAKE3-512") from exc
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

    @property
    def hash_algorithm(self) -> str:
        return HASH_ALGORITHM

    @property
    def signature_algorithm(self) -> str:
        return SIGNATURE_ALGORITHM

    def digest(self) -> str:
        """Return 512-bit BLAKE3 over the canonical unsigned payload."""
        body = {
            "schema_version": SCHEMA_VERSION,
            "hash_algorithm": HASH_ALGORITHM,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "envelope_id": self.envelope_id,
            "ts": self.ts,
            "actor": self.actor,
            "intent": self.intent,
            "target": self.target,
            "constraints": self.constraints,
            "parent_hash": self.parent_hash,
            "approval_id": self.approval_id,
        }
        return blake3(_canon(body)).hexdigest(length=64)

    def signed(self, signer: Callable[[bytes], bytes]) -> "TaskEnvelope":
        """Return a signed copy using an owner-controlled ML-DSA-87 signer.

        The signer receives the 64-byte BLAKE3-512 digest. Genesis does not
        generate, own, or persist the private signing key.
        """
        if not callable(signer):
            raise TypeError("an owner-controlled ML-DSA-87 signer callback is required")
        signature = signer(bytes.fromhex(self.digest()))
        if not isinstance(signature, bytes) or not signature:
            raise ValueError("signer must return non-empty signature bytes")
        return replace(self, signature_b64=base64.b64encode(signature).decode("ascii"))

    def to_dict(self) -> dict:
        document = asdict(self)
        document["schema_version"] = SCHEMA_VERSION
        document["hash_algorithm"] = HASH_ALGORITHM
        document["signature_algorithm"] = SIGNATURE_ALGORITHM
        document["digest"] = self.digest()
        return document

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)
