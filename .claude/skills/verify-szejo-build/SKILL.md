---
name: verify-szejo-build
description: Prove a szejo-build change by driving the szejo CLI and running the local gate.
---

# Verify szejo-build

Drive the installed `szejo` command (fallback `python -m szejo`), not an imported helper alone.

Record the command, stdout, stderr, and exit code under `/tmp/verify-szejo-build/<run-id>/`.

When Docker is missing, the compose, egress, and escape drives are inconclusive. Still run the gate. Do not skip or delete those tests.

Stop only daemon processes you started, by PID. Leave the proof directory in place.
