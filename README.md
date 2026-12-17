[![Genesis CI](https://github.com/AppelJr/Genesis/actions/workflows/genesis-ci.yml/badge.svg)](https://github.com/AppelJr/Genesis/actions/workflows/genesis-ci.yml)
# Genesis

Origin layer of the Sovereignty stack.

Genesis routes. It never invents authority.

Every TaskEnvelope, route request, and model invocation originates here as a Genesis event before GateOne weighs it and Sovereignty-AI-Gate executes it. Four-layer split: Genesis routes, Gate authorizes, DevAssist420 executes, Evidence records.

- Offline-first, provider-neutral
- Dedicated branches per AI (Claude, Grok/Ara, GPT/Codex, Copilot, DuckAI); PRs only, no direct push to main
- SCAR-hashed from commit zero
- Fail-closed: malformed envelopes rejected, never silently repaired

## Seed provenance (separated digests)

| Label | Algorithm | Value |
|---|---|---|
| Seed string | literal | `sovereignty-one:genesis:origin-layer:v0` |
| Seed digest | SHA-256 of seed string | `11f6ee3af76fd96e05b6ef3b786395e37c288c26f22f6bc7c4dfd4f693a5ad6a` |
| Genesis event hash | SHA-256 of `prev \|\| canon(full event body)` | `76522a846a3611d712ef4990b57cb2ec9baf238313f3fa07fe54305076077764` |
| Timestamp | ISO-8601 | `2026-10-19T19:14:00Z` |

Do not conflate seed digest with event hash. They are different values for different purposes.

## Authorization contract

`decide_route` requires ALL of:

- `approval_id` (non-empty string)
- `actor_id` (non-empty string)
- `policy_epoch` (non-negative int)
- `expires_at` (non-empty string)
- `scope` (non-empty list of strings)

Unknown constraint keys are rejected. Empty constraints are rejected. A field like `{"signed": true}` alone is **never** sufficient.

## SCAR integrity

`event_hash` covers `seq`, `ts`, `kind`, `actor`, `payload`, and `prev`. Metadata tampering is detectable by `verify()`.

## Status

Remediation against read-only audit G01–G06 in progress on `grok-branch`. Not security-approved until adversarial tests pass and gates are re-audited.
