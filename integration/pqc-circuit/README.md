# Genesis → Sovereignty PQC Circuit

Genesis is the provenance and event-origin layer. It creates the route envelope and event identity; it does not select cryptographic implementations, hold signing secrets, or grant authorization.

## Binding rules

- GateOne independently authorizes each operation.
- Genesis envelope digest and parent-chain checks remain mandatory.
- Cryptographic providers are selected by GateOne's explicit capability registry.
- SCAR records provenance and outcomes; it is not an authorization source.
- A provider is not production-enabled merely because its source repository is pinned.

## Source set

The integration host pins these source repositories at exact commits. ML-KEM-native and ML-DSA-native are candidate native providers. SLH-DSA-C and ML-KEM-libjade remain quarantined pending their own production-readiness gates. BLAKE3 is an integrity hash option, not a post-quantum signature or KEM. Swift Crypto is supporting infrastructure, not assumed to implement the selected PQC algorithms. TSC is governance metadata only.

## Status

`SOURCE_CONTRACT_LINKED_RUNTIME_NOT_ACTIVATED`

No claim of compiled native bindings, ACVP execution, hardware key custody, durable SCAR deployment, or production activation is made by this contract.
