# szejo.api/v1

The contract bot, build, and atlas share. It lives in this directory.

| File | What |
| --- | --- |
| `openapi.json` | Routes, schemas, scopes, and audit events. OpenAPI 3.1 |
| `schemas/audit-event.v1.schema.json` | One audit event |
| `schemas/audit-log.v1.schema.json` | The `audit.json` document |
| `conformance/audit-chain.v1.json` | Hash-chain vectors, written by `conformance/generate_audit_vectors.py` |

szejod serves the build routes whose `x-status` is `implemented`.
