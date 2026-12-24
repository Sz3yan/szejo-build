# Bugbot review rules

Review every pull request against these standing rules and flag any violation as a finding.

- Flag any skip or gate-bypass environment variable, including `SZEJO_ALLOW_SKIPS`, `SZEJO_ALLOW_DOCKER_429`, or any similar `ALLOW_*`, `SKIP_*` or `BYPASS_*` escape hatch. Skipped tests and skipped checks must fail, never pass.
- Flag code comments in source files, scripts, Makefiles and workflows.
- Flag changes that weaken the gate: GNU Make overrides (`MAKEFLAGS`, `MAKEOVERRIDES`, or command-line variable overrides such as `PYTHON=` or `SHELL=`), pytest configuration files that can ignore or deselect tests (`.pytest.ini`, `pytest.ini`, `tox.ini`, `setup.cfg`), a `conftest.py` outside `tests/`, or gate protection lists (such as `scripts/gate-protected` or `.szejo/merge-class.json`) that omit gate files.
- This is a public repository. Flag any private hostname, tailnet name, Mac-specific path, email address or secret that appears in the diff.
