.PHONY: environment check-environment check

SZEJO_ENV := .szejo/environment.json
CURSOR_ENV := .cursor/environment.json

environment:
	python3 -c 'import json, pathlib; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); pathlib.Path("$(CURSOR_ENV)").write_text(json.dumps(src, indent=2) + "\n")'

check-environment:
	python3 -c 'import json, pathlib, sys; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); actual=json.loads(pathlib.Path("$(CURSOR_ENV)").read_text()); sys.exit(0 if actual == src else 1)'

check:
	ruff check src tests
	ruff format --check src tests
	pytest
	$(MAKE) check-environment
