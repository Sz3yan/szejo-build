# `.szejo/` layout

The CLI finds this directory by walking parents of the current working directory
until it sees a folder named `.szejo`. That folder's parent is the repo root.

## Committed vs local

| Path | Role |
| --- | --- |
| `*.example.json` | Committed templates. Safe for a public repo. |
| `*.json` (no `.example`) | Local/runtime configs. Gitignored. Copy from the matching example. |
| `environment.json` | Shared Cursor cloud-agent environment. Committed on purpose; source for `make environment`. |

Commands that write under `.szejo/` must be idempotent: re-running them with the
same inputs leaves the same files.

## Examples in this skeleton

- `network.example.json` — host and egress shape for later `szejo network` commands
- `sandbox.example.json` — sandbox defaults for later `szejo sandbox`
- `secrets.example.json` — placeholders for later sops+age wiring (no real secrets)

Copy an example to the non-example name only on a machine you control. Never
commit real hostnames, IPs, keys, or tokens.
