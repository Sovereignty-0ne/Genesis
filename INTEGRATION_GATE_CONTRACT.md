# Genesis → GateOne Adapter Contract

**Envelope schema:** `sovereignty.genesis.task-envelope.v2`

**Status:** Genesis now defines a non-circular signing digest. GateOne has a fail-closed adapter and a concrete local SQLite trust-provider implementation. A production request-serving composition root and end-to-end cross-repository run are still pending.

## Authority boundary

- Genesis creates canonical `TaskEnvelope` data and proposes routing.
- Genesis route decisions and approval fields are claims to validate, never authorization.
- GateOne alone issues the final `AuthorizationDecision` through `SovereignAuthority.authorize_operation`.
- The GateOne adapter never executes tools or grants authority on its own.
- Sovereignty-AI-Gate consumes independently verified Gate authorization; it does not mint Gate authority.
- SCAR records provenance and outcomes; it does not grant authority.

## Canonical v2 envelope and signature

The v2 digest is SHA-256 over canonical UTF-8 JSON with sorted keys and compact separators. The digest body contains:

- `schema_version`
- `envelope_id`
- `ts`
- `actor`
- `intent`
- `target`
- `constraints`
- `parent_hash`
- `approval_id`

**`signature_b64` and `digest` are excluded from the digest body.** The signer signs the 32-byte value represented by `bytes.fromhex(digest)`; the resulting signature is base64-encoded and carried in `signature_b64`. This avoids the circular construction in which a signature would otherwise need to sign a digest that already includes itself.

Genesis accepts an owner-controlled signer callback. Genesis does not generate, own, or persist the private signing key. GateOne rejects unsupported schema versions and verifies the signature against its owner-authorized actor-key registry.

## Field mapping and validation

| Genesis field | GateOne binding |
|---|---|
| `schema_version` | Must equal `sovereignty.genesis.task-envelope.v2` |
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
| `signature_b64` | Verified over the v2 unsigned-payload digest |
| `digest` | Recomputed and compared before trust checks |
| `envelope_id` + digest | Atomically reserved by replay guard |

## GateOne trust-provider composition

GateOne's `src/sia/production_trust.py` provides concrete local SQLite callbacks for actor-key verification, parent membership, active policy epoch, approval binding, replay reservation, and hash-chained denial evidence.

The current actor-signature implementation is **Ed25519**, with software-managed local key material. It is not ML-DSA, Falcon, hardware-backed custody, or a remote quorum. The module exposes owner-only provisioning methods; they must remain outside MCP and network-facing provider surfaces.

The remaining GateOne wiring work is to compose these callbacks with the authorization adapter in the actual local request runtime, test the composition against the real SQLite store, and prove durable SCAR/evidence integration. Unit tests with callback doubles do not prove those production properties.

## Security status

Genesis remains **NOT_SECURITY_APPROVED** until:
1. v2 envelope serialization and signature verification pass cross-repository tests;
2. GateOne's real local trust store is composed into the authorization request path;
3. real-key positive and negative tests pass, including replay and denial persistence;
4. the independent G01–G06 audit findings are re-audited;
5. the owner separately approves any deployment.

The GateOne Docker image's dashboard healthcheck is not an authorization healthcheck. Do not expose the dashboard as the Gate authorization API.

## Validation

All statuses must be read from current workflow runs. A prior run, test double, or source pin is not evidence of a current production pass.
