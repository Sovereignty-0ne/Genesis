# SCAR Ledger Module

Append-only hash-chained event log. Fail-closed verification.

## Genesis chain layout

- \`genesis-event.json\` is the immutable sequence-zero root.
- \`events/00000001.json\` and subsequent files extend that root.
- The writer automatically discovers \`../genesis-event.json\` when
  \`--events-dir scar-ledger/events\` is supplied.
- Existing event files are never overwritten. Durable appends reload and
  verify the complete chain while holding an exclusive POSIX file lock.

## Device-signed event ingestion

The private signing key remains on the device. Copy or retain the signed
bundle on that device and run from the Genesis repository root:

\`\`\`sh
python3 scar_ledger_cli.py verify --events-dir scar-ledger/events

python3 scar_ledger_cli.py append-signed \\
  --events-dir scar-ledger/events \\
  --event "$HOME/scar/event.json" \\
  --signature "$HOME/scar/event.json.sig" \\
  --allowed-signers "$HOME/scar/allowed_signers" \\
  --identity Derek \\
  --namespace scar

python3 scar_ledger_cli.py verify --events-dir scar-ledger/events
\`\`\`

The append command verifies the OpenSSH Ed25519 signature before writing,
preserves the exact signed event bytes, signature, and public signer file in
the chain payload, rejects duplicate source-event digests, and reloads the
ledger to verify persistence. It does not claim that pending token counts are
measured. The printed sequence, predecessor, and event hash are the actual
local ledger values returned after verification.

No external ledger or remote service is contacted by this CLI.
