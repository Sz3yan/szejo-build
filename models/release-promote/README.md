# Release promote model

```mermaid
flowchart LR
  I[idle] -->|promote or rollback| A[asked] -->|approve| C[health check] -->|2xx| L[live switches] --> I
  A -->|not approved| I
  C -->|no 2xx| I
```

`ReleasePromote.tla` models `szejo promote` and `szejo rollback` as `src/szejo/promote.py` does them, one command at a time.

| Invariant | Meaning | Test that mirrors it |
|---|---|---|
| NoUnapprovedLive | production only switches to a release approved for that switch | `tests/test_promote.py`, not approved changes nothing |
| LiveIsBuilt | only a built commit goes live | `tests/test_promote.py` |
| LiveIsLastSwitch | production is the last release that passed its health check | `tests/test_promote.py`, a failed health check |

`ReleasePromote.cfg` must pass. `ReleasePromoteNoApproval.cfg` removes the approval requirement and must fail NoUnapprovedLive. `tests/test_release_model.py` runs both in TLC and needs Java 11 or later; the jar is downloaded once and checked against its pinned sha256.

The model does not cover two commands running at once on one app.
