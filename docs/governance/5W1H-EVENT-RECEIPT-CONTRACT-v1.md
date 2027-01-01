# 5W1H Event Receipt Contract v1

Genesis records task-origin and routing events. It does not grant execution authority.

Each event uses the shared schema at `schemas/5w1h-event-receipt-v1.schema.json`.

| Field | Meaning |
|---|---|
| who | Actor or accountable process |
| what | Exact event or operation |
| when_utc | UTC RFC 3339 timestamp |
| where | Repository, device, service, resource, or path |
| why | Purpose or triggering condition |
| how | Tool, mechanism, and execution path |

Every receipt also records the task-bound authorization decision and scope, memory/network observability, changed files, result, and evidence references. Unknown observations remain explicit; they are never converted into a successful result.

A PASS requires evidence for the operation itself. Schema validation alone does not establish execution success.
