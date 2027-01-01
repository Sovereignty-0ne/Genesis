"""
HARDENING AMENDMENT 1.0 — Section 1: KMAC Domain Separation
Contract: SOV-KMAC256-RATCHET-v1, SOV-KMAC256-OPAUTH-v1, SOV-KMAC256-SESSION-v1
No HMAC fallback. Cross-domain outputs rejected.
Status: IMPLEMENTED / NOT_EXECUTED
"""

from __future__ import annotations

from enum import Enum
from typing import Optional


class KMACUseSite(Enum):
    RATCHET = "SOV-KMAC256-RATCHET-v1"
    OPAUTH = "SOV-KMAC256-OPAUTH-v1"
    SESSION = "SOV-KMAC256-SESSION-v1"


class KMACDomainError(Exception):
    """Cross-domain key or MAC presented at wrong use site."""


class KMACDomainSeparation:
    """Three KMAC256 use sites. Distinct customization strings.
    Each site's output is bound to its string; cross-site acceptance is denied."""

    OUTPUT_LENGTH = 32  # 256-bit security strength

    def __init__(self, kmac_fn):
        """kmac_fn: callable(key, data, custom, length) -> bytes"""
        self._kmac = kmac_fn
        self._derived: dict[KMACUseSite, bytes] = {}

    def derive(self, site: KMACUseSite, key: bytes, data: bytes) -> bytes:
        if site in self._derived:
            raise KMACDomainError(f"re-derivation at {site.value} not permitted")
        out = self._kmac(key, data, site.value, self.OUTPUT_LENGTH)
        self._derived[site] = out
        return out

    def authenticate(self, site: KMACUseSite, key: bytes, data: bytes) -> bytes:
        return self._kmac(key, data, site.value, self.OUTPUT_LENGTH)

    def verify(self, site: KMACUseSite, key: bytes, data: bytes, mac: bytes) -> bool:
        expected = self.authenticate(site, key, data)
        return expected == mac

    def reject_cross_domain(self, source_site: KMACUseSite,
                            target_site: KMACUseSite,
                            key: bytes, data: bytes) -> bool:
        """Negative test: MAC from source_site must fail at target_site."""
        if source_site == target_site:
            raise ValueError("source and target must differ")
        mac = self.authenticate(source_site, key, data)
        return not self.verify(target_site, key, data, mac)
