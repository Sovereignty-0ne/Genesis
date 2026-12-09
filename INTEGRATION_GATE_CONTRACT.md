# Genesis → GateOne Adapter Contract

**Envelope schema:** `sovereignty.genesis.task-envelope.v3`

**Status:** Genesis defines a non-circular v3 signing digest. GateOne has a fail-closed adapter, a local SQLite trust-provider implementation, and a local composition root. A real cross-repository CI run is pending; the integration is not yet production-approved.

## Authority boundary

- Genesis creates canonical `TaskEnvelope` data and proposes routing.
- Genesis route decisions and approval fields are claims to validate, never authorization.
- GateOne alone issues the final `AuthorizationDecision` through `SovereignAuthority.authorize_operation`.
- The GateOne adapter never executes tools or grants authority on its own.
- Sovereignty-AI-Gate consumes independently verified Gate authorization; it does not mint Gate authority.
- SCAR records provenance and outcomes; it does not grant authority.

## Canonical v3 envelope and signature

The v3 digest is BLAKE3-512 over canonical UTF-8 JSON with sorted keys and compact separators. The digest body contains:

- `schema_version`
- `hash_algorithm` (`BLAKE3-512`)
- `signature_algorithm` (`ML-DSA-87`)
- `envelope_id`
- `ts`
- `actor`
- `intent`
- `target`
- `constraints`
- `parent_hash`
- `approval_id`

**`signature_b64` and `digest` are excluded from the digest body.** The signer signs the 64-byte value represented by `bytes.fromhex(digest)`; the resulting signature is base64-encoded and carried in `signature_b64`. This avoids the circular construction in which a signature would otherwise need to sign a digest that already includes itself.

Genesis accepts an owner-controlled signer callback. Genesis does not generate, own, or persist the private signing key. GateOne rejects unsupported schema versions and verifies the signature against its owner-authorized actor-key registry.

## Field mapping and validation

| Genesis field | GateOne binding |
|---|---|
| `schema_version` | Must equal `sovereignty.genesis.task-envelope.v3` |
| `envelope_id` | Provenance metadata and atomic replay reservation |
| `ts` | Timezone-aware creation time; bounded freshness and future skew |
| `actor` | Must equal Gate requester and verified identity |
| `intent` | Must equal the explicit `genesis_intent` on the Gate request |
| `target` | Must equal `OperationRequest.resource_id` |
| `constraints.scope` | Must be a subset of Gate capability scopes and pass Gate operation checks |
| `constraints.approval_id` | Checked by Gate approval verifier against actor, target, intent, and envelope digest |
| `constraints.expires_at` | Timezone-aware; expired envelopes are denied |
| `constraints.policy_epoch` | Checked by active-policy-epoch verifier |
| `parent_hash` | Checked by authoritative Genesis/SCAR parent-chain verifier |
| `signature_b64` | Verified over the v3 unsigned-payload digest |
| `digest` | Recomputed and compared before trust checks |
| `envelope_id` + digest | Atomically reserved by replay guard |

## GateOne trust-provider composition

GateOne's `src/sia/production_trust.py` provides concrete local SQLite callbacks for actor-key verification, parent membership, active policy epoch, approval binding, replay reservation, and hash-chained denial evidence.

The current actor-signature implementation is **ML-DSA-87** through the local liboqs backend. Falcon is not configured in this envelope profile. Hardware-backed custody and remote quorum are not established by this integration. The module exposes owner-only provisioning methods; they must remain outside MCP and network-facing provider surfaces.

GateOne now composes these callbacks through `src/sia/genesis_runtime.py:LocalGenesisGateRuntime`. Its cross-repository test imports the pinned Genesis submodule, creates a real ML-DSA-87 signature using a test key, provisions the actual SQLite trust store, and submits the resulting v3 envelope through the GateOne adapter. That test still delegates the final `authorize_operation` call to a recording test authority; it does not prove the complete production policy engine, production key custody, or the live request-serving surface. Durable denial-chain verification is covered by the trust-store integration test.

## Security status

Genesis remains **NOT_SECURITY_APPROVED** until:
1. v3 envelope serialization and signature verification pass current cross-repository CI;
2. the real GateOne policy engine is exercised end-to-end rather than through a test authority;
3. the owner-selected production signature profile is implemented and verified (current v3 is BLAKE3-512 + ML-DSA-87; Falcon is not configured);
4. production key custody, replay resistance, and denial persistence are independently assessed;
5. the independent G01–G06 audit findings are re-audited;
6. the owner separately approves any deployment.

The GateOne Docker image's dashboard healthcheck is not an authorization healthcheck. Do not expose the dashboard as the Gate authorization API.

## Validation

All statuses must be read from current workflow runs. A prior run, test double, or source pin is not evidence of a current production pass.
