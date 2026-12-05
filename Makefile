.PHONY: environment check-environment

SZEJO_ENV := .szejo/environment.json
CURSOR_ENV := .cursor/environment.json

environment:
	python3 -c 'import json, pathlib; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); out=dict(src); out["generated"]=True; pathlib.Path("$(CURSOR_ENV)").write_text(json.dumps(out, indent=2) + "\n")'

check-environment:
	python3 -c 'import json, pathlib, sys; src=json.loads(pathlib.Path("$(SZEJO_ENV)").read_text()); expected=dict(src); expected["generated"]=True; actual=json.loads(pathlib.Path("$(CURSOR_ENV)").read_text()); sys.exit(0 if actual == expected else 1)'
