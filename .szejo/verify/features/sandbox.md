# Sandbox

`szejo sandbox` runs untrusted commands in a locked-down container: not root, read-only root filesystem, every capability dropped, no network unless the spec allows an egress proxy, and pid and memory limits. Every create and down writes an audit event. The settings come from `.szejo/sandbox.json`.

## Sub-features

- `sandbox-create` starts one from the spec, or claims a warm pool container, and prints its id.
- `sandbox-exec` runs a command in it and passes the exit code back.
- `sandbox-ls` lists sandboxes from Docker labels; `sandbox-down` removes one or all and is safe to repeat.
- `sandbox-limits` covers the user, the read-only root, the dropped capabilities, no network, and the pid and memory limits.
- `sandbox-egress` lets an allowlisted host through the egress proxy and refuses everything else.

## How to get to it (user POV)

- `szejo sandbox <command>` at the box's terminal, in a directory with `.szejo/sandbox.json`.

## Driving it with szb and curl

Preconditions:

- Docker is up (`scripts/cloud-setup` starts it in a cloud session).
- `eval "$(szb env)"`, then `H=$(mktemp -d); mkdir -p $H/.szejo; cp -r <repo>/.szejo/schemas $H/.szejo/; cd $H`.
- `sed 's/"size": 1/"size": 0/' <repo>/.szejo/sandbox.example.json > .szejo/sandbox.json`, so no warm pool starts.

Steps:

- **Create.** `szejo sandbox create` prints `sb-<12 hex>`, exit 0. `szejo sandbox ls` shows it `active running` on `busybox:1.37.0`.
- **Not root.** `szejo sandbox exec <id> -- id -u` prints `65534`, exit 0.
- **Read-only root.** `szejo sandbox exec <id> -- sh -c 'touch /x'` prints `Read-only file system`, exit 1.
- **No capabilities.** `szejo sandbox exec <id> -- sh -c 'grep CapBnd /proc/self/status'` prints `CapBnd:	0000000000000000`.
- **No network.** `szejo sandbox exec <id> -- sh -c 'wget -T 2 -q -O - http://192.0.2.1/'` says `Network is unreachable`, exit 1.
- **Down.** `szejo sandbox down <id>`, exit 0. Then `szejo sandbox ls` lists nothing.
- **Audit.** `.szejo/audit.json` holds `build.sandbox.created` and a matching removal event for the id.
- **Full limits and egress.** `pytest tests/test_sandbox_escape.py tests/test_sandbox_egress.py`. These cover the fork bomb, memory limit, Docker socket, privileged specs, and allowed and refused egress hosts.

## Gotchas

- Without a running Docker every command fails. In tests that is now a failure, not a skip.
- `pool.size` of 1 or more starts a warm container on create. Set it to 0 for a single journey so `down` leaves nothing behind.
- The escape and egress tests build `szejo-sandbox-escape:test` and `szejo-sandbox-egress:test` from Docker Hub images only. They reuse those images when present, so rebuild them after changing a fixture Dockerfile.
