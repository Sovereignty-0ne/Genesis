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
| Genesis event hash | SHA-256 of `prev || canon(full event body)` | `76522a846a3611d712ef4990b57cb2ec9baf238313f3fa07fe54305076077764` |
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

## Persistent SCAR ledger

The Genesis ledger uses an immutable sequence-zero root at
`scar-ledger/genesis-event.json` and continues with append-only records in
`scar-ledger/events/`. A new process or session must reopen this same ledger;
it must not create a replacement lineage or silently treat an empty directory
as a verified Genesis history.

Verify the persistent ledger from the repository root:

```sh
python3 scar_ledger_cli.py verify --events-dir scar-ledger/events
```

Verification requires the persistent Genesis root and reports the current
head sequence, event type, actor, timestamp, predecessor hash, event hash,
and Genesis root hash. A missing or invalid root is a continuity failure, not
a successful empty-ledger verification. Signed appends reload and verify the
existing chain before assigning the next sequence; existing event files are
never overwritten.

The sequence-zero root is the origin of the lineage. Subsequent sessions
append new events to that lineage and reference the preceding event hash.
A new installation or intentionally separate lineage must be explicitly
identified rather than presented as a continuation.

## Status

Remediation against read-only audit G01–G06 in progress on `grok-branch`. Not security-approved until adversarial tests pass and gates are re-audited.


## SCAR device-signature evidence — 2026-12-29

**Correction: the owner-provided device event is signed and its Ed25519 signature was successfully verified. It must not be described as unsigned, awaiting signature, or signature-unverified.**

Evidence supplied from the owner's iSH terminal:

- Evidence reference: `device-scar-001` (event timestamp `2026-12-11T14:03:00Z`).
- Signature: SSHSIG / Ed25519, namespace `scar`; detached signature file `event.json.sig`.
- Verification: `ssh-keygen -Y verify` returned `Good "scar" signature for Derek` with key fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0` — **PASS**.
- Event-byte digest: SHA-256 `5f871b11155e1c0f3240766b58960213644a63e1cdd99490f0ab5a86c5af8f25`; `sha256sum -c` returned `event.json: OK` — **PASS**.
- Bundle integrity: `bundle.sha256` verification returned OK for `event.json`, `event.json.sig`, `allowed_signers`, and `verification.txt` — **PASS**.

These results establish the signature and the listed SHA-256 file-integrity checks for the supplied device evidence. They do **not** establish other properties:

| Property | Evidence status |
|---|---|
| Device event Ed25519 signature | **SIGNED / VERIFIED — PASS** |
| Event and bundle SHA-256 integrity checks | **PASS** |
| Provider token/billing measurement | **PENDING_MEASUREMENT** (event payload) |
| Persistent SCAR ledger append/read-back | **NOT_ESTABLISHED** |
| BLAKE3 event hash / chain finalization | **NOT_ESTABLISHED** |
| Merkle inclusion proof | **NOT_ESTABLISHED** |
| ML-DSA-87 signature on this SCAR event | **NOT_ESTABLISHED** |
| ML-DSA-87 + Ed25519 dual-signature on this SCAR event | **NOT_ESTABLISHED** |

Do not transfer the Ed25519 PASS to ledger persistence, BLAKE3, Merkle, ML-DSA-87, or ULPA accounting. Conversely, do not downgrade this verified Ed25519 signature to `UNSIGNED` because those separate controls remain open. GateOne task-authorization ML-DSA-87 evidence is a distinct artifact and is not proof of ML-DSA-87 signing of this SCAR event.

Provenance note: this status records the owner's supplied terminal transcript; it is not a claim that this repository independently re-ran verification or that the event has been appended to a repository ledger. Preserve the original event bytes and signature unchanged.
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

## Parallel-12 / 60-Pipe Control Plane

The implementation contract defines 60 normally-closed logical pipeline slots with a federation-wide ceiling of 12 concurrent execution lanes. The current DevAssist420 semaphore enforces 12 only across processes sharing the same host and configured lease directory; a federation-wide cross-host cap remains BLOCKED / UNPROVEN. These are not 60 provider lanes: the canonical federation manifest lists four provider lanes (OpenAI, Anthropic, xAI, Local), with external provider drivers not yet bound to DevAssist420's inference path. Every authenticated session sign-in/sign-out and every side-effecting invocation requires task-bound authorization and evidence. See [the control-plane contract](docs/architecture/PARALLEL-12-60-PIPE-CONTROL-PLANE-v1.md) and [the machine-readable 60-slot registry](integration/sovereignty-pipes/pipeline-registry.json). Runtime activation remains blocked pending exact-commit integration and verification.
