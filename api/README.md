# szejo.api/v1

`openapi.json` is the contract bot, build, and atlas share. Schemas are in `schemas/`. The audit-chain vectors are `conformance/audit-chain.v1.json`, produced by `conformance/generate_audit_vectors.py`.

Do not copy routes, scopes, or event names into this file. Edit `openapi.json`. A route table here is a second contract.

Contract changes land in this repo first, in their own PR. Bot and atlas follow.

The audit hash is the UTF-8 SHA-256 of `json.dumps(event_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`. `previous_hash` chains the events. The generator is the reference.

Identity is the verified token. No request header is identity. Secrets cross the API only as `vault://service/name#vN`, except the fields `openapi.json` marks as a one-time value.

Atlas migration steps are the `szejo-api` skill.
