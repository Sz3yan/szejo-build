.PHONY: types verdict probe verify-pr environment check-environment check gate gate-checks gate-status hooks merge ship verify-smoke ui-sync check-ui

ifneq ($(strip $(foreach flag,i n q t,$(findstring $(flag),$(filter-out --% -I%,$(firstword -$(MAKEFLAGS)))))),)
$(error make -i, -n, -q and -t skip or ignore the checks, so this Makefile refuses them)
endif

override SHELL := /bin/sh
override .SHELLFLAGS := -c
override MAKE := make -f Makefile

ifneq ($(firstword $(MAKEFILE_LIST)),Makefile)
$(error run the recipes from Makefile: another makefile was read first)
endif
ifneq ($(strip $(shell find . -maxdepth 1 \( -iname makefile -o -iname gnumakefile \) ! -name Makefile)),)
$(error remove the GNUmakefile or makefile at the repo root: make would read it instead)
endif

override SZEJO_ENV := .szejo/environment.json
override CURSOR_ENV := .cursor/environment.json

override define NO_STRAY_CONFTEST
@found=$$(find . \( \( -name .git -o -name .venv -o -name venv -o -name .venv-nightly -o -name node_modules \) ! -path './tests/*' \) -prune -o -iname conftest.py ! -path './tests/conftest.py' -print && { test ! -d tests || find -L ./tests -iname conftest.py ! -path './tests/conftest.py' -print; }) || exit 1; \
test -z "$$found" || { echo "error: conftest.py other than tests/conftest.py can drop tests from the run:" $$(printf '%s\n' $$found | sort -u) >&2; exit 1; }
endef

SZEJO_UI_REF := v0.2.0

environment:
	python3 -c 'import json, pathlib; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); pathlib.Path("$(CURSOR_ENV)").write_text(json.dumps(src, indent=2) + "\n")'

check-environment:
	python3 -c 'import json, pathlib, sys; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); actual=json.loads(pathlib.Path("$(CURSOR_ENV)").read_text()); sys.exit(0 if actual == src else 1)'

types:
	python3 -m mypy
	scripts/mypy-ratchet

check:
	$(NO_STRAY_CONFTEST)
	ruff check src tests
	python3 -m mypy
	scripts/mypy-ratchet
	ruff format --check src tests
	env -u PYTEST_ADDOPTS -u PYTEST_PLUGINS scripts/live-bot run pytest -c pyproject.toml
	scripts/hygiene
	$(MAKE) check-environment

gate-checks:
	@docker info >/dev/null 2>&1 || { echo "error: Docker is unavailable; make gate-checks needs it to run the whole suite, including tests/test_sandbox_egress.py" >&2; exit 1; }
	$(NO_STRAY_CONFTEST)
	ruff check src tests
	python3 -m mypy
	scripts/mypy-ratchet
	ruff format --check src tests
	env -u PYTEST_ADDOPTS -u PYTEST_PLUGINS scripts/live-bot run pytest -c pyproject.toml --junitxml="$$(git rev-parse --git-path gate-junit.xml)"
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

verdict:
	scripts/gate verdict

probe:
	scripts/probe --all

hooks:
	scripts/gate hooks

verify-pr:
	scripts/gate verify $(PR)

merge:
	scripts/gate merge $(PR)

ship:
	scripts/gate ship $(PR)

kit-release:
	scripts/kit-release build $(VERSION)
