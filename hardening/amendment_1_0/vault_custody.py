"""
HARDENING AMENDMENT 1.0 — Section 5: Vault Custody Enforcement
Three vaults, transaction-level authorization, pre-decryption enforcement,
grant expiry/revocation, deletion-versus-retention separation.
Status: IMPLEMENTED / NOT_EXECUTED
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class VaultType(Enum):
    PRIVATE_OWNER = "private_owner"
    LIVING_ROOM = "living_room"
    MACHINE_SCAR = "machine_scar"


class VaultAccessError(Exception):
    pass


@dataclass
class VaultGrant:
    grant_id: str
    vault: VaultType
    owner_principal: str
    recipient: str
    purpose: str
    data_class: str
    operations: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    revoked: bool = False

    def is_active(self, now: datetime) -> bool:
        return (not self.revoked) and self.issued_at <= now < self.expires_at


class VaultCustodyEnforcer:
    """Authorization enforced below UI, before decryption.
    Revocation applies to in-flight work. Deletion is category-specific."""

    def __init__(self, clock_fn=None):
        self._clock = clock_fn or (lambda: datetime.now(timezone.utc))
        self._grants: dict[str, VaultGrant] = {}

    def issue_grant(self, grant: VaultGrant) -> None:
        self._grants[grant.grant_id] = grant

    def authorize(self, grant_id: str, vault: VaultType,
                  operation: str, recipient: str) -> bool:
        """Pre-decryption check. Denied resources never loaded."""
        grant = self._grants.get(grant_id)
        if grant is None:
            return False
        if grant.vault != vault:
            return False
        if grant.recipient != recipient:
            return False
        if not grant.is_active(self._clock()):
            return False
        if operation not in grant.operations:
            return False
        return True

    def revoke(self, grant_id: str) -> None:
        grant = self._grants.get(grant_id)
        if grant:
            grant.revoked = True

    def delete_request(self, item_category: str) -> str:
        """Category-specific deletion. No universal delete."""
        categories = {
            "private_content": "eligible for owner deletion under retention policy",
            "shared_content": "deletion requires grant revocation + recipient notification",
            "immutable_audit_evidence": "REJECT: immutable security evidence, retention required",
            "security_evidence": "REJECT: security evidence, retention required",
            "legally_retained": "REJECT: legally retained material, no deletion path",
        }
        if item_category not in categories:
            return "REJECT: unknown category, no deletion operation implied"
        return categories[item_category]
