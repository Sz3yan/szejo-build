.PHONY: types verify-pr environment check-environment check gate gate-checks gate-status hooks merge ship verify-smoke ui-sync check-ui

SZEJO_ENV := .szejo/environment.json
CURSOR_ENV := .cursor/environment.json
SZEJO_UI_REF := f1018f66cae94e0ac8c7da832444feb85fc6282a

environment:
	python3 -c 'import json, pathlib; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); pathlib.Path("$(CURSOR_ENV)").write_text(json.dumps(src, indent=2) + "\n")'

check-environment:
	python3 -c 'import json, pathlib, sys; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); actual=json.loads(pathlib.Path("$(CURSOR_ENV)").read_text()); sys.exit(0 if actual == src else 1)'

types:
	python3 -m mypy
	scripts/mypy-ratchet

check:
	ruff check src tests
	python3 -m mypy
	scripts/mypy-ratchet
	ruff format --check src tests
	pytest
	scripts/hygiene
	$(MAKE) check-environment

gate-checks:
	ruff check src tests
	python3 -m mypy
	scripts/mypy-ratchet
	ruff format --check src tests
	@if docker info >/dev/null 2>&1; then pytest; else echo "docker unavailable: tests/test_sandbox_egress.py not run (inconclusive)"; pytest --ignore=tests/test_sandbox_egress.py; fi
	scripts/hygiene
	$(MAKE) check-environment
	scripts/verify-smoke

verify-smoke:
	scripts/verify-smoke

ui-sync:
	scripts/ui-sync $(SZEJO_UI_REF)

check-ui:
	scripts/ui-sync $(SZEJO_UI_REF) --check

gate:
	scripts/gate run

gate-status:
	scripts/gate status

hooks:
	scripts/gate hooks

verify-pr:
	scripts/gate verify $(PR)

merge:
	scripts/gate merge $(PR)

ship:
	scripts/gate ship $(PR)
