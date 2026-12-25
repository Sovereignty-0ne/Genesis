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


## Device SCAR Evidence Update — 2026-12-15

A December 2026 iSH recovery session recorded a device-side Ed25519 evidence chain. The captured terminal evidence includes successful OpenSSH verification of the `scar-event.json` signature for signer `Derek` under namespace `scar`, plus a tamper test that rejected a modified event. The event and attribution receipt signatures were reported verified in the recovery session. The owner reports that final-seal signature verification was also executed earlier in shell history; the supplied final-seal excerpt captures the SHA3-512 digests and final status output, but not the verifier's `Good "scar" signature` line itself.

Final-seal manifest SHA3-512:

```text
2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471
```

Final-seal signature-file SHA3-512:

```text
cb85d1540363e30d1fb693a839d0b0995a054ae3abdf5166d79c962107d54633fef1e7b6c79c43f44d221f2ba002461fbda925209412fd8cee02797b0406c902
```

The recovery dump reports `operations.jsonl` as 21 valid JSON records, including the owner-requested shell-recovery event. These device-side signatures and digests establish evidence for the named artifacts only. They do **not** by themselves prove that this repository's runtime emits signed SCAR records, that a remote/Merkle anchor exists, or that the separate recovery delivery archive was completed. Preserve those distinctions in repository-specific implementation and release claims. The device recovery record also reports `commands.history` absent at its configured path and `scarlog.sh` not persisted; those remain open recovery-tooling items.
