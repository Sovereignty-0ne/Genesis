# Parallel-12 / 60-Pipe Control Plane Contract

**Contract ID:** `SOVEREIGNTY_PARALLEL12_PIPE_CONTROL/1.0`  
**State:** implementation proposal; runtime binding and conformance evidence required  
**Owner:** Human Owner  
**Coordinator:** DevAssist420 (routing only)  
**Authorization authority:** GateOne (sole final task-bound authorization issuer)  
**Policy enforcement:** Sovereignty-AI-Gate (receipt consumer/enforcer)  
**Risk assessment:** Sovereignty-Risk-Engine-Runtime-Assurance (assessment only)  
**Evidence:** SCAR; usage accounting: ULPA

## 1. Purpose and scope

Define a resource-efficient, approval-gated control plane for the Parallel-12 repository federation and a registry capacity of 60 logical pipelines.

The number **60** describes the maximum registered logical pipeline slots. It does **not** mean 60 providers, 60 concurrent executions, 60 active credentials, or 60 network connections. The current Genesis federation manifest registers four provider lanes (OpenAI, Anthropic, xAI, and Local); this contract does not silently expand that provider allowlist.

The scheduler has a hard ceiling of **12 concurrently active execution lanes**. Twelve is a maximum, not a minimum. Idle lanes remain closed and consume no provider calls, credentials, network egress, or model tokens.

This document is a contract only. A listed control is not considered implemented or enforced until it is bound to runtime code and verified on an exact commit.

## 2. Authority and control-plane separation

The authority chain is:

`Human Owner → Genesis TaskEnvelope → GateOne authorization decision/receipt → Sovereignty-AI-Gate policy enforcement → DevAssist420 dispatch → approved adapter → SCAR + ULPA → independent verification`

- **Human Owner:** approves or denies each task and its bounded capabilities.
- **Genesis:** creates immutable task and route-proposal records; it does not grant authority.
- **GateOne:** sole issuer of the final, task-bound authorization decision and signed authorization receipt.
- **Sovereignty-AI-Gate:** verifies and enforces the GateOne receipt; it cannot mint, widen, or renew authority.
- **Risk Engine:** returns typed risk evidence; it cannot authorize or dispatch.
- **DevAssist420:** classifies, schedules, deduplicates, and dispatches; it has no authority.
- **Council/review agents:** provide evaluation only. Review participation is not approval.
- **SCAR:** records execution and security evidence.
- **ULPA:** records per-invocation numerical usage and cost evidence; it is not an authority gate or a SCAR replacement.

No provider, model, agent, connector, CI workflow, or dashboard may approve its own invocation.

## 3. Pipeline registry and concurrency

### 3.1 Registry rules

- Reserve stable logical pipeline identifiers `pipeline-001` through `pipeline-060`. Keep these distinct from the canonical provider-lane identifiers `pipe-01` through `pipe-04`. The machine-readable registry is `integration/sovereignty-pipes/pipeline-registry.json`; it currently defines all 60 slots as `CLOSED / UNCONFIGURED` with no adapter or provider-lane binding.
- Each slot must have a versioned definition, owner, purpose, allowed task classes, capability requirements, adapter binding, credential scope, memory namespace, egress allowlist, budget policy, evidence profile, and lifecycle state.
- A slot without a complete, verified definition is `UNCONFIGURED` and unavailable.
- Every inference task must carry `pipeline_id` inside the GateOne-signed `task_payload.input`; missing, unknown, closed, or unconfigured slots are rejected before adapter preflight. Never accept the ID from an unsigned header or local routing hint.
- Initial state for every slot is `CLOSED`.
- Enabling a slot requires an owner-approved change to its registry definition and a verified GateOne authorization path.
- The registry must not infer provider enablement from the existence of an adapter or credential.
- Provider lanes and logical pipelines are different dimensions. One provider adapter may serve an explicitly authorized pipeline; a pipeline may also be local-only and require no external provider.

### 3.2 Scheduler rules

- Federation-wide active execution limit: **12**. This is the normative global ceiling, not merely a per-process target.
- A local filesystem semaphore enforces this ceiling only across processes sharing the same host and the same configured lease directory. That is a partial control, not proof of a federation-wide cap. Until a shared atomic lease authority is verified across all execution hosts, cross-host parallel dispatch remains **BLOCKED / UNPROVEN**.
- Allocate a concurrency token only after identity, task scope, owner approval, policy, risk, budget, and evidence preflight pass.
- Release the token on completion, denial, timeout, cancellation, or verified failure cleanup.
- One primary executor per task by default.
- Additional council reviewers are optional, read-only, and require explicit scope approval. No broadcast/fan-out to all providers.
- Conflicting file or resource scopes serialize. One writer owns a scope at a time; reviewers remain read-only.
- A retry is a new provider invocation for ULPA accounting and must remain within the task's approved retry and budget limits.
- Queue pressure never widens the concurrency cap or relaxes policy.

## 4. Approval, identity, sign-in, and sign-out

Every actor or service session must emit a sign-in event and a corresponding sign-out/closure event. This includes owner-facing sessions, agent sessions, provider adapters, service identities, and delegated execution sessions where the integration exposes those boundaries.

Sign-in establishes an authenticated session only. It does **not** authorize task execution.

Before every side-effecting operation and every provider invocation:

1. Validate authenticated identity and session state.
2. Resolve the immutable task ID and exact task digest.
3. Verify the explicit owner decision for that task and scope.
4. Obtain and validate the GateOne task-bound receipt.
5. Verify issuer, audience, identity, capability, scopes, policy hash, provenance sequence, issued/expiry times, and signature.
6. Recheck policy and risk immediately before dispatch.
7. Verify the adapter, credential namespace, egress allowlist, and remaining budget.
8. Record the authorization decision and invocation intent.
9. Execute only the approved operation.
10. Record result, numerical usage, and evidence; close the session or lease when its scope ends.

No blanket standing approval is implied. A task receipt cannot be reused for a different task, provider, model, capability, repository, branch, file scope, network destination, or budget. Any widening requires a new owner decision and a new receipt.

Sign-out must close the session, revoke or expire task-scoped leases, stop new work, account for in-flight work, and append a closure event. If a session disappears without a clean sign-out, record an abnormal-closure event when detected; never synthesize a successful sign-out.

Denied, expired, malformed, replayed, and policy-blocked requests are recorded as denials. Do not execute them.

## 5. Resource and cost controls

- Default to local execution when the approved task can be completed locally.
- Use one primary provider only when the task requires it and that provider lane is currently configured and authorized.
- No speculative provider fan-out, background model polling, or automatic council invocation.
- Cache reuse is permitted only when the data classification, owner policy, namespace isolation, and freshness rules explicitly allow it. Otherwise caching is disabled.
- Deduplication may collapse equivalent pending work only within the same owner, task scope, policy epoch, and privacy namespace.
- Enforce per-task token, request, time, concurrency, and monetary ceilings before each invocation.
- Enforce per-provider and global budgets; stop dispatch at the limit.
- Retries, corrections, discarded outputs, cache hits, and failed calls must be numerically represented without capturing prompt or completion content.
- Estimated provider cost must be labeled `ESTIMATED`; only reconciled billing evidence may be labeled `VERIFIED`.
- Never report estimated cache savings or hypothetical savings as realized savings.

## 6. Provider and network isolation

The current provider registry remains limited to the four manifest lanes:

| Lane | Provider | Current manifest state |
|---|---|---|
| `pipe-01` | OpenAI | Driver present; not bound to DevAssist420 |
| `pipe-02` | Anthropic | Driver present; not bound to DevAssist420 |
| `pipe-03` | xAI | Driver present; not bound to DevAssist420 |
| `pipe-04` | Local | Loopback adapter present; configuration required |

This table describes the manifest's reported state, not a live runtime PASS.

- External provider execution is blocked until the adapter is connected through GateOne, credential scope is isolated, egress is allowlisted, and invocation accounting/evidence are verified.
- DevAssist420's currently described inference adapter is loopback HTTP only. Do not infer public network access.
- Unconfigured provider lanes are absent from the enabled registry.
- Each provider has its own adapter, credential scope, memory namespace, and evidence stream.
- No credential or secret is copied into a task envelope, SCAR record, repository, dashboard, or provider-visible content unless a separate approved secret-delivery mechanism explicitly requires it.

## 7. Evidence contract

Every sign-in, sign-out, task decision, dispatch, provider invocation, retry, denial, timeout, cancellation, and abnormal closure must produce a structured event with, at minimum:

- `who`, `what`, `when`, `where`, `why`, `how`
- `task_id`, `task_digest`, `session_id`, `invocation_id`
- `authorization_id`, `identity_id`, `capability_id`, `scopes`
- `policy_version`, `policy_hash`, `provenance_sequence`
- `memory_loaded`, `network_accessed`, `files_changed`
- `provider`, `model`, `adapter_id`, `credential_scope_id`
- `result`, `status`, `failure_code` where applicable
- `source_commit`, `evidence_digest`

SCAR integrity requirements follow the canonical Genesis manifest: new GateOne/DevAssist420 SCAR events use BLAKE3-512; existing SHA3-512 records are read/verified as legacy and never rewritten. GitSovereign repository-operation evidence uses its BLAKE3-512 integrity chain. Signature authenticity is a separate property: do not claim ML-DSA-87 signing unless the actual FIPS 204 signer, key identity, and verification result are present. The manifest currently identifies GateOne SCAR signing as Ed25519; do not relabel that as ML-DSA.

ULPA remains a separate per-provider-invocation accounting ledger using the profile in its own accepted contract. Record numeric input/output/cached/discarded/retry/correction quantities and billing classification only. Do not store prompts, completions, or private memory in ULPA. The accepted `SOV-CRYPTO-HASH-BOUNDARY/1.0.0` profile applies BLAKE3 to ULPA application/invocation accounting. The ULPA ledger remains separate from SCAR and retains its own `ULPA-BLAKE3-256-V1` profile, canonicalization, genesis, and legacy read/verify rules. Genesis manifests and repository mirrors must be reconciled to that accepted profile; do not combine ULPA events or hashes with SCAR. The Genesis manifest and ULPA repository contract must remain reconciled by reviewed, versioned changes.

If required SCAR or ULPA recording fails, protected external execution fails closed. Preserve a retryable evidence spool without silently claiming a completed append.

## 8. Circuit-board integration model

The circuit board is a registry and policy-controlled connection map, not a mesh of unrestricted direct links.

Each module connection must declare:

- source module and destination module;
- interface/schema version;
- direction and allowed operation set;
- identity and capability requirements;
- task ID and authorization receipt requirements;
- data classification and memory boundary;
- network/egress policy;
- budget and concurrency cost;
- evidence events and failure behavior.

Default connection state is `DISCONNECTED`. A connection becomes `ELIGIBLE` only after contract validation. It becomes `ACTIVE` only for a specific approved task and is closed when that task ends. No module may use a neighboring module's credentials or authority.

## 9. Required state machine

`CLOSED → REQUESTED → OWNER_APPROVED → GATEONE_AUTHORIZED → POLICY_VERIFIED → RISK_ASSESSED → BUDGET_RESERVED → ACTIVE → COMPLETED → EVIDENCE_VERIFIED → CLOSED`

Any failed or missing precondition transitions to `DENIED`, `BLOCKED`, or `FAILED`, followed by evidence capture and closure. There is no automatic transition from a failure state back to `ACTIVE`. A retry requires a new preflight and must respect the original approved retry budget.

## 10. Activation and verification gates

A pipeline remains closed until all applicable gates are verified on the exact source commit:

1. repository provenance and owner write scope verified;
2. schema and adapter contract validated;
3. identity and sign-in/sign-out lifecycle verified;
4. task-bound owner decision and GateOne receipt verified;
5. Sovereignty-AI-Gate receipt enforcement verified;
6. risk engine assessment verified as non-authoritative;
7. concurrency cap and scope-lock behavior tested;
8. credential isolation and egress allowlist tested;
9. budget and retry accounting tested;
10. SCAR chain continuity and actual signer verification tested;
11. ULPA numerical records and billing classification tested;
12. failure injection confirms fail-closed behavior;
13. dashboard projection is read-only and evidence-derived;
14. required tests and independent verification pass on the exact commit.

Until then the state is `NOT_ENABLED`, `NOT_RUN`, `BLOCKED`, `UNPROVEN`, or `INSUFFICIENT_EVIDENCE` as applicable. CI status alone does not prove runtime wiring.

## 11. Rollout sequence

1. Freeze this contract and preserve the existing canonical provider registry.
2. Reconcile all twelve repository identities, pins, working branches, and existing PRs.
3. Bind the event envelope and task lifecycle across Genesis and GateOne.
4. Verify GateOne authorization and Sovereignty-AI-Gate enforcement.
5. Bind the DevAssist420 scheduler with a hard 12-token concurrency semaphore; then verify a shared atomic lease authority across every execution host before claiming the federation-wide ceiling.
6. Add provider adapters one at a time; keep unbound lanes closed.
7. Bind SCAR and ULPA independently and verify their distinct chains.
8. Add read-only dashboard projections.
9. Run exact-head conformance and failure-injection checks.
10. Request separate owner decisions for merge, release, and deployment. This implementation acceptance does not grant those permissions.

## 12. Explicit non-goals

This contract does not authorize or claim: 60 active provider lanes; automatic provider fan-out; silent background use; unlimited or standing approval; direct provider authority; council voting authority; auto-merge; protected-main writes; upstream propagation; deployment; key rotation; private-key storage in repositories; ML-DSA signing without a verified implementation; runtime PASS based only on documentation or CI; or a Knowledge Seal.
