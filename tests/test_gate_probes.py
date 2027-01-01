import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

RUN_TESTS = (
    "live-bot run pytest -c pyproject.toml --junitxml=.git/gate-junit.xml"
    " addopts=unset plugins=unset"
)

LINT_CASES = {
    "F401": "import os\n",
    "BLE001": "def f():\n    try:\n        return 1\n    except Exception:\n        return 2\n",
    "S110": "def f():\n    try:\n        return 1\n    except Exception:\n        pass\n",
    "SIM105": "def f():\n    try:\n        int('a')\n    except ValueError:\n        pass\n",
}


@pytest.fixture
def scratch(tmp_path):
    shutil.copy(ROOT / "pyproject.toml", tmp_path / "pyproject.toml")
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    return tmp_path


def tool(scratch: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", *args],
        cwd=scratch,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_clean_scratch_project_passes_every_tool(scratch):
    (scratch / "src" / "probe.py").write_text("X: int = 1\n")
    (scratch / "tests" / "test_probe.py").write_text("def test_ok():\n    assert True\n")
    assert tool(scratch, "ruff", "check", "--no-cache", "src", "tests").returncode == 0
    assert tool(scratch, "ruff", "format", "--check", "--no-cache", "src", "tests").returncode == 0
    assert tool(scratch, "mypy", "--config-file", "pyproject.toml").returncode == 0
    assert tool(scratch, "pytest", "-q", "-p", "no:cacheprovider").returncode == 0


@pytest.mark.parametrize("code", sorted(LINT_CASES))
def test_ruff_check_fails_on_each_rule_the_gate_relies_on(scratch, code):
    (scratch / "src" / "probe.py").write_text(LINT_CASES[code])
    result = tool(scratch, "ruff", "check", "--no-cache", "src")
    assert result.returncode != 0
    assert code in result.stdout


def test_ruff_format_check_fails_on_unformatted_code(scratch):
    (scratch / "src" / "probe.py").write_text("x=1\n")
    assert tool(scratch, "ruff", "format", "--check", "--no-cache", "src").returncode != 0


def test_mypy_fails_on_a_type_error(scratch):
    (scratch / "src" / "probe.py").write_text("x: int = 'a'\n")
    assert tool(scratch, "mypy", "--config-file", "pyproject.toml").returncode != 0


def test_pytest_fails_on_a_failing_test(scratch):
    (scratch / "tests" / "test_probe.py").write_text("def test_bad():\n    assert False\n")
    assert tool(scratch, "pytest", "-q", "-p", "no:cacheprovider").returncode != 0


def test_gitleaks_catches_a_planted_key(scratch):
    gitleaks = shutil.which("gitleaks") or str(Path.home() / ".local/bin/gitleaks")
    if not Path(gitleaks).exists():
        pytest.skip("gitleaks is installed by the gate on first run")
    planted = "AKIA" + "IOSFODNN7" + "EXAMPLQ"
    (scratch / "src" / "probe.py").write_text(f'AWS = "{planted}"\n')
    result = subprocess.run(
        [gitleaks, "dir", "--no-banner", "--redact", "--exit-code", "1", "src"],
        cwd=scratch,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0


def gate_checks(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    log = tmp_path / "calls.log"
    for name in (
        "bin/ruff",
        "bin/python3",
        "scripts/live-bot",
        "scripts/mypy-ratchet",
        "scripts/hygiene",
        "scripts/verify-smoke",
    ):
        stub = tmp_path / name
        stub.parent.mkdir(exist_ok=True)
        record = f"{stub.name} $*"
        if stub.name == "live-bot":
            record += " addopts=${PYTEST_ADDOPTS-unset} plugins=${PYTEST_PLUGINS-unset}"
        stub.write_text(f'#!/bin/sh\necho "{record}" >> "{log}"\n')
        stub.chmod(0o755)
    shutil.copy(ROOT / "Makefile", tmp_path / "Makefile")
    git(tmp_path, "init", "-q")
    inherited = {k: v for k, v in os.environ.items() if not k.startswith(("MAKE", "MFLAGS"))}
    result = subprocess.run(
        ["make", "gate-checks"],
        cwd=tmp_path,
        env=inherited | {"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"} | env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, log.read_text().splitlines() if log.exists() else []


def test_gate_checks_fails_before_any_step_when_docker_is_unavailable(tmp_path):
    result, calls = gate_checks(tmp_path, DOCKER_HOST="unix:///nonexistent.sock")
    assert result.returncode != 0
    assert "Docker is unavailable" in result.stderr
    assert "tests/test_sandbox_egress.py" in result.stderr
    assert calls == []


def test_gate_checks_runs_the_whole_suite_when_docker_answers(tmp_path):
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text("#!/bin/sh\nexit 0\n")
    docker.chmod(0o755)
    result, calls = gate_checks(tmp_path)
    assert result.returncode == 0, result.stderr
    assert [call for call in calls if call.startswith("live-bot")] == [RUN_TESTS]


def test_gate_checks_drops_inherited_pytest_options(tmp_path):
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text("#!/bin/sh\nexit 0\n")
    docker.chmod(0o755)
    result, calls = gate_checks(tmp_path, PYTEST_ADDOPTS="-k nothing", PYTEST_PLUGINS="x")
    assert result.returncode == 0, result.stderr
    assert RUN_TESTS in calls


PLANTED_COMMENTS = {
    "a.js": "const a = 1; // why\n",
    "a.mjs": "/* why */\nexport const a = 1;\n",
    "a.cjs": "module.exports = 1; /* why */\n",
    "a.ts": "const a: number = 1; // why\n",
    "a.tsx": "export const A = () => <p>{/* why */}</p>;\n",
    "a.jsx": "export const A = () => (\n  <p>\n    {/* why */}\n  </p>\n);\n",
    "a.jsonc": '{\n  // why\n  "a": 1\n}\n',
    "a.css": "a {\n  color: red; /* why */\n}\n",
    "a.astro": "---\nconst a = 1;\n---\n<!-- why -->\n<p>{a}</p>\n",
    "front.astro": "---\n// why\n---\n<p />\n",
    "expression.astro": "<p>{/* why */}</p>\n",
    "script.astro": "<script>\n  // why\n</script>\n",
    "style.astro": "<style>\n  /* why */\n</style>\n",
    "a.yaml": "a: 1  # why\n",
    "a.yml": "# why\na: 1\n",
    "after_block.yaml": "a:\n  |\n    # text\nb: 1  # why\n",
    "after_regex.js": "const a = /[\"'`]/; // why\n",
    "after_division.js": "const a = (1) / 2; // why\n",
    "after_template.js": "const a = `//${'x'}`; // why\n",
    "after_markup.tsx": "const a = <p>it's</p>; // why\n",
    "inside_template.js": "const a = `${1 /* why */}`;\n",
    "described.js": "/** Adds one. */\nconst a = 1;\n",
    "described_type.js": "/** @param {number} a the count */\nconst f = (a) => a;\n",
    "explained.js": "// eslint-disable-next-line no-console -- why\n",
    "tool": "#!/usr/bin/env node\n// why\n",
}

CLEAN_SOURCES = {
    "urls.js": (
        "const a = 'https://example.com/a';\n"
        'const b = "/* text */";\n'
        "const c = `https://example.com/${a}//b`;\n"
        "const d = /^https:\\/\\/[/*]+/;\n"
    ),
    "pragmas.ts": (
        "#!/usr/bin/env node\n"
        "// @ts-check\n"
        '/// <reference types="node" />\n'
        "/* eslint-disable no-console */\n"
        "// eslint-disable-next-line\n"
        "// @ts-expect-error\n"
        "// @ts-ignore\n"
        "// prettier-ignore\n"
        "/** @type {Map<string, {a: number}>} */\n"
        "/**\n * @typedef {{a: string,\n *   b: number}} Pair\n * @param {string} [id]\n"
        " * @returns {void}\n */\n"
        "const id = <const>'x';\n"
    ),
    "page.tsx": (
        "export const A = <T,>(a: T) => (\n"
        "  <>\n    <a href='https://example.com'>https://example.com // it's /* text */</a>\n"
        "  </>\n);\n"
    ),
    "page.astro": (
        "---\nconst url = 'https://example.com';\n---\n"
        "<!-- prettier-ignore -->\n"
        '<a href="https://example.com">see https://example.com // here</a>\n'
        "<p>it's {url}</p>\n<br>\n"
        "<style>\n  a { background: url(https://example.com/a.png); }\n</style>\n"
    ),
    "page.css": (
        "/* stylelint-disable */\n"
        "a { background: url(https://example.com//*.png); content: '/* text */'; }\n"
    ),
    "page.yaml": (
        "# yaml-language-server: $schema=https://example.com/s.json\n"
        "# yamllint disable rule:line-length\n"
        "url: https://example.com/#part\n"
        "plain: it's#not\n"
        "quoted: 'a # b'\n"
        'double: "a\n  # b"\n'
        "flow: [a, '# b']\n"
        "run: |\n  echo one\n  # part of the script\n"
        "steps:\n  - >-\n    # text\n"
    ),
}


def hygiene(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "hygiene"), str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("name", sorted(PLANTED_COMMENTS))
def test_hygiene_fails_on_a_planted_comment_in_every_language(tmp_path, name):
    (tmp_path / name).write_text(PLANTED_COMMENTS[name])
    result = hygiene(tmp_path)
    assert result.returncode == 1
    assert result.stdout.startswith(f"{name}:")
    assert "remove the comment" in result.stdout


@pytest.mark.parametrize("name", sorted(CLEAN_SOURCES))
def test_hygiene_passes_urls_strings_and_tool_pragmas(tmp_path, name):
    (tmp_path / name).write_text(CLEAN_SOURCES[name])
    result = hygiene(tmp_path)
    assert (result.returncode, result.stdout) == (0, "")


@pytest.mark.parametrize(
    ("name", "source"),
    [("a.js", "const a = 'open;\n"), ("a.css", "/* open\n"), ("a.yaml", "a: 'open\n")],
)
def test_hygiene_fails_on_a_file_it_cannot_lex(tmp_path, name, source):
    (tmp_path / name).write_text(source)
    result = hygiene(tmp_path)
    assert result.returncode == 1
    assert "fix the syntax" in result.stdout


@pytest.mark.parametrize("entry", ["vendor/", "vendor/*.css", "vendor/lib.css"])
def test_hygiene_allowlist_covers_vendored_files_and_nothing_else(tmp_path, entry):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "lib.css").write_text("/* theirs */\n")
    (tmp_path / "ours.css").write_text("/* ours */\n")
    (tmp_path / ".hygiene-allow").write_text(f"{entry}\n")
    result = hygiene(tmp_path)
    assert result.returncode == 1
    assert [line.split(":")[0] for line in result.stdout.splitlines()] == ["ours.css"]


def test_hygiene_still_checks_addresses_in_an_allowlisted_file(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "lib.css").write_text("a { b: url(http://" + "192" + ".168.1.2/) }\n")
    (tmp_path / ".hygiene-allow").write_text("vendor/\n")
    assert "personal address" in hygiene(tmp_path).stdout


PLANTED_SKIPS = {
    "call": "import pytest\n\ndef test_a():\n    pytest.skip('x')\n",
    "mark": "import pytest\n\n@pytest.mark.skip\ndef test_a():\n    pass\n",
    "bot": (
        "import pytest\n\npytestmark = [pytest.mark.bot, pytest.mark.skipif(True, reason='x')]\n\n"
        "def test_a():\n    pass\n"
    ),
    "module": "import pytest\n\npytest.skip('x', allow_module_level=True)\n",
    "import": "import pytest\n\npytest.importorskip('no_such_module')\n",
    "unrun_xfail": ("import pytest\n\n@pytest.mark.xfail(run=False)\ndef test_a():\n    pass\n"),
}


def pytest_with_the_gate_conftest(
    scratch: Path, source: str, **env: str
) -> subprocess.CompletedProcess[str]:
    shutil.copy(ROOT / "tests" / "conftest.py", scratch / "tests" / "conftest.py")
    (scratch / "tests" / "test_probe.py").write_text(source)
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=scratch,
        env=os.environ | env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("kind", sorted(PLANTED_SKIPS))
def test_a_planted_skip_fails_pytest(scratch, kind):
    result = pytest_with_the_gate_conftest(scratch, PLANTED_SKIPS[kind])
    assert result.returncode != 0
    assert "skipped instead of run" in result.stdout


def test_an_expected_failure_that_ran_still_passes(scratch):
    source = "import pytest\n\n@pytest.mark.xfail\ndef test_a():\n    assert False\n"
    assert pytest_with_the_gate_conftest(scratch, source).returncode == 0


def test_live_bot_run_fails_loudly_and_runs_nothing_without_a_bot_checkout(tmp_path):
    marker = tmp_path / "ran"
    root = tmp_path / "other-run"
    root.mkdir()
    (root / "bot.env").write_text("export SZEJO_BOT_URL=http://127.0.0.1:1\n")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "live-bot"), "run", "touch", str(marker)],
        env=os.environ
        | {"SZEJO_BOT_CHECKOUT": str(tmp_path / "none"), "SZEJO_LIVE_BOT_ROOT": str(root)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "SZEJO_BOT_CHECKOUT" in result.stderr
    assert not marker.exists()
    assert (root / "bot.env").exists()


SY_ONLY_PATHS = (
    "src/szejo/auth.py",
    "src/szejo/secrets.py",
    "src/szejo/vault_ref.py",
    "src/szejo/release_key.py",
    "src/szejo/oidc_client.py",
    "src/szejo/passkey.py",
    "src/szejo/token_store.py",
    "src/szejo/approve_cli.py",
    "src/szejo/server.py",
    "src/szejo/hostconfig.py",
    "src/szejo/router.py",
    "network/clients/app.json",
    "infra/cloudflare/zone.tf",
    "infra/dns-records.json",
    "tunnel.yml",
    ".env",
    ".env.production",
    "src/szejo/envsync.py",
    "szejo-build.docker-compose.yaml",
    "ui/console.css",
    "ui/szejo-ui/tokens.css",
    "console/worker.js",
    "src/szejo/console.py",
    "pyproject.toml",
    "uv.lock",
    "requirements.lock",
    "package.json",
    "package-lock.json",
    "scripts/ui-sync",
    "scripts/gate",
    "scripts/gate-protected",
    "scripts/merge-class",
    ".szejo/merge-class.json",
    "scripts/verdict",
    "scripts/probe",
    "probes.json",
    "models/release-promote/ReleasePromote.tla",
    "tests/test_gate_hardening.py",
    "tests/test_verdict.py",
    "tests/test_probe.py",
    "tests/test_release_model.py",
    "scripts/hygiene",
    "scripts/verify-bootstrap",
    "scripts/mypy-ratchet",
    "scripts/edit-check",
    "scripts/live-bot",
    "scripts/kit-sync",
    "scripts/kit.manifest",
    "scripts/kit-config",
    "scripts/kit-release",
    "scripts/kit-bootstrap",
    "scripts/kit-rollout",
    "scripts/merge-verdict",
    "scripts/deploy-smoke",
    ".szejo/kit.json",
    ".szejo/smoke.json",
    ".hygiene-allow-data",
    ".hygiene-allow",
    "Makefile",
    ".githooks/pre-push",
    "tests/conftest.py",
    "tests/test_gate_probes.py",
    "src/szejo/release.py",
    ".gitleaksignore",
    ".claude/settings.json",
    ".szejo/verify/README.md",
    ".szejo/verify/szb",
    ".szejo/verify/features/checks.md",
    ".claude/skills/n\u00e9w/SKILL.md",
    "AGENTS.md",
    "CLAUDE.md",
    ".hygiene-roots",
    ".szejo/toolchain.sh",
    ".szejo/build.example.json",
    ".szejo/schemas/build.schema.json",
    ".cursor/install.sh",
    ".cursor/rules/new.mdc",
)

ORDINARY_PATHS = (
    "src/szejo/builder.py",
    "src/szejo/previews.py",
    "src/szejo/history.py",
    "src/szejo/metrics.py",
    "README.md",
)

MERGE_CLASS = ROOT / "scripts" / "merge-class"
MERGE_CONFIG = ROOT / ".szejo" / "merge-class.json"
GATE_PROTECTED = ROOT / "scripts" / "gate-protected"


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def write(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path: Path) -> Path:
    repo = tmp_path / "history"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, "src/szejo/auth.py", "SIGN_IN = 'a line long enough to count as a rename'\n")
    commit(repo, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    return repo


def run_on_pr(repo: Path, script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), "main", "pr", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


def merge_class(repo: Path, config: Path = MERGE_CONFIG) -> subprocess.CompletedProcess[str]:
    return run_on_pr(repo, MERGE_CLASS, str(config))


@pytest.mark.parametrize("name", SY_ONLY_PATHS)
def test_merge_class_waits_for_sy_on_a_sy_only_path(history: Path, name: str) -> None:
    write(history, name, "changed\n")
    commit(history, "change")
    result = merge_class(history)
    assert result.returncode == 3, result.stdout + result.stderr
    assert result.stdout.startswith("WAITS-FOR-SY: 1 of 1")
    assert ascii(name)[1:-1] in result.stdout


@pytest.mark.parametrize("name", ORDINARY_PATHS)
def test_merge_class_lets_ordinary_code_auto_merge(history: Path, name: str) -> None:
    write(history, name, "changed\n")
    commit(history, "change")
    result = merge_class(history)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("AUTO-MERGE")


@pytest.mark.parametrize(
    "name",
    [
        ".szejo/toolchain.sh",
        ".szejo/bin/szejo",
        ".cursor/install.sh",
        ".cursor/rules/new.mdc",
        ".hygiene-roots",
    ],
)
def test_gate_protected_flags_environment_and_hygiene_root_paths(history: Path, name: str) -> None:
    write(history, name, "changed\n")
    commit(history, "change")
    result = run_on_pr(history, GATE_PROTECTED)
    assert result.returncode == 3, result.stdout + result.stderr
    assert f"gate machinery changed: {name}" in result.stdout.splitlines()


def test_the_path_list_is_tracked_by_git() -> None:
    git(ROOT, "ls-files", "--error-unmatch", ".szejo/merge-class.json")


def test_merge_class_names_the_category_and_only_the_sy_only_path(history: Path) -> None:
    write(history, "pyproject.toml", "changed\n")
    write(history, "src/szejo/builder.py", "changed\n")
    commit(history, "change")
    result = merge_class(history)
    assert result.returncode == 3
    assert "WAITS-FOR-SY: 1 of 2" in result.stdout
    assert "dependencies and szejo-ui bumps: pyproject.toml" in result.stdout
    assert "builder.py" not in result.stdout


@pytest.mark.parametrize("action", ["delete", "rename"])
def test_merge_class_sees_a_sy_only_file_that_left(history: Path, action: str) -> None:
    if action == "delete":
        git(history, "rm", "-q", "src/szejo/auth.py")
    else:
        git(history, "mv", "src/szejo/auth.py", "src/szejo/plain.py")
    commit(history, action)
    result = merge_class(history)
    assert result.returncode == 3
    assert "src/szejo/auth.py" in result.stdout


def test_merge_class_takes_another_repo_s_path_list_and_still_guards_itself(
    history: Path, tmp_path: Path
) -> None:
    config = tmp_path / "other.json"
    config.write_text('{"version": 1, "sy_only": {"billing": ["billing/**"]}}')
    write(history, "src/szejo/passkey.py", "changed\n")
    commit(history, "change")
    assert merge_class(history, config).returncode == 0
    write(history, "billing/plan.py", "changed\n")
    write(history, ".szejo/merge-class.json", "{}\n")
    commit(history, "more")
    result = merge_class(history, config)
    assert result.returncode == 3
    assert "billing: billing/plan.py" in result.stdout
    assert "gate machinery: .szejo/merge-class.json" in result.stdout


@pytest.mark.parametrize(
    "text", [None, "not json", "[]", '{"sy_only": {}}', '{"sy_only": {"a": "b"}}']
)
def test_merge_class_never_passes_without_a_usable_path_list(
    history: Path, tmp_path: Path, text: str | None
) -> None:
    config = tmp_path / "config.json"
    if text is not None:
        config.write_text(text)
    result = merge_class(history, config)
    assert result.returncode == 2
    assert "AUTO-MERGE" not in result.stdout


@pytest.mark.parametrize(
    "name",
    [
        ".szejo/verify/szb",
        ".szejo/verify/features/new.md",
        ".claude/skills/new/run",
        ".claude/skills/n\u00e9w/SKILL.md",
        "scripts/merge-class",
        ".szejo/merge-class.json",
    ],
)
def test_gate_protected_flags_verification_skills_and_merge_class(history: Path, name: str) -> None:
    write(history, name, "changed\n")
    commit(history, "change")
    result = run_on_pr(history, GATE_PROTECTED)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "gate machinery changed" in result.stdout


GH_STUB = """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

state = Path(os.environ["GH_STUB_STATE"])
world = json.loads((state / "world.json").read_text())
args = sys.argv[1:]
with (state / "calls.log").open("a") as log:
    log.write(f"GH_HOST={os.environ.get('GH_HOST', '')} " + " ".join(args) + "\\n")
line = " ".join(args)
jq = args[args.index("--jq") + 1] if "--jq" in args else ""
if args[:2] == ["pr", "ready"] or "ready_for_review" in line:
    sys.exit(0)
if "/check-runs" in line:
    if world["checks"] is None:
        sys.exit(1)
    if "pages" in world:
        for page in world["pages"]:
            print(json.dumps(page))
    else:
        runs = []
        for run in world["checks"]:
            if isinstance(run, dict):
                runs.append(run)
            else:
                app = {"slug": run[1]}
                if len(run) > 5 and run[5] is not None:
                    app["id"] = run[5]
                elif run[1] == "cursor":
                    app["id"] = 1210556
                runs.append(
                    {
                        "name": run[0],
                        "app": app,
                        "status": run[2],
                        "conclusion": None if run[3] == "none" else run[3],
                        "output": {"title": run[4]},
                    }
                )
        total = world.get("total_count", len(runs))
        print(json.dumps({"total_count": total, "check_runs": runs}))
elif "/statuses" in line:
    print("success")
elif "/merge" in line:
    print("merged: true")
elif "/pulls/" in line:
    if jq == ".head.sha":
        print(world["sha"])
    elif ".draft" in jq:
        print("\\t".join([world["sha"], "true", "open", "main"]))
    else:
        print("\\t".join([world["sha_at_merge"], "main"]))
else:
    print("main")
"""

CHECK_WAIT = "interval=15 timeout=1800"
PROBE_STUB = (
    "#!/bin/sh\n"
    'while [ $# -gt 0 ]; do [ "$1" = --report ] && '
    'echo \'{"scope": "all", "total": 1, "caught": 1, "survived": 0, "stale": 0}\' > "$2"; '
    "shift; done\n"
)
PASSING_GATE_CHECKS = (
    "gate-checks:\n"
    '\t@echo \'<testsuite tests="1" skipped="0"/>\''
    ' > "$$(git rev-parse --git-path gate-junit.xml)"\n'
)
PASSED = ["build", "github-actions", "completed", "success", ""]
BUGBOT = ["Cursor Bugbot", "cursor", "completed", "success", ""]
SECURITY = ["Cursor Security Agent: Security Reviewer", "cursor", "completed", "success", ""]
REVIEWS = [BUGBOT, SECURITY]


def pin_gitleaks(script: Path, binary: Path, count: int = 4) -> None:
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    pattern = r'(\[ "\$sum" = |\) echo )[0-9a-f]{64}'
    text, found = re.subn(pattern, rf"\g<1>{digest}", script.read_text())
    assert found == count
    script.write_text(text)


class MergeRun:
    def __init__(self, root: Path, path: str) -> None:
        self.state = root / "state"
        self.bin = root / "bin"
        self.work = root / "work"
        origin = root / "origin.git"
        self.state.mkdir()
        for name, text in {
            "gh": GH_STUB,
            "gitleaks": "#!/bin/sh\nexit 0\n",
        }.items():
            write(self.bin, name, text)
            (self.bin / name).chmod(0o755)
        git(root, "init", "-q", "--bare", "-b", "main", str(origin))
        git(root, "clone", "-q", f"file://{origin}", str(self.work))
        git(self.work, "checkout", "-q", "-b", "main")
        for name in (
            "scripts/gate",
            "scripts/gate-protected",
            "scripts/kit-config",
            "scripts/merge-class",
            "scripts/verdict",
        ):
            write(self.work, name, (ROOT / name).read_text())
            (self.work / name).chmod(0o755)
        write(self.work, "scripts/probe", PROBE_STUB)
        (self.work / "scripts/probe").chmod(0o755)
        self.check_wait(0, 60)
        pin_gitleaks(self.work / "scripts" / "gate", self.bin / "gitleaks")
        write(self.work, ".szejo/merge-class.json", MERGE_CONFIG.read_text())
        write(self.work, "scripts/verify-bootstrap", '#!/bin/sh\nmkdir -p "$1/bin"\n')
        (self.work / "scripts/verify-bootstrap").chmod(0o755)
        write(self.work, "Makefile", PASSING_GATE_CHECKS)
        write(self.work, "src/szejo/__init__.py", "")
        commit(self.work, "base")
        git(self.work, "push", "-q", "origin", "main")
        git(self.work, "checkout", "-q", "-b", "pr")
        write(self.work, path, "changed\n")
        self.sha = commit(self.work, "change")
        git(self.work, "push", "-q", "origin", "HEAD:refs/pull/7/head")

    def check_wait(self, interval: int, timeout: int) -> None:
        gate = self.work / "scripts" / "gate"
        text, found = re.subn(
            r"interval=\d+ timeout=\d+", f"interval={interval} timeout={timeout}", gate.read_text()
        )
        assert found == 1 and CHECK_WAIT in (ROOT / "scripts" / "gate").read_text()
        gate.write_text(text)

    def merge(
        self,
        checks: list[object] | None,
        sha_at_merge: str | None = None,
        gate: str = "scripts/gate",
        extra_world: dict[str, object] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        world: dict[str, object] = {
            "sha": self.sha,
            "sha_at_merge": sha_at_merge or self.sha,
            "checks": checks,
        }
        if extra_world:
            world.update(extra_world)
        (self.state / "world.json").write_text(json.dumps(world))
        inherited = {
            k: v for k, v in os.environ.items() if not k.startswith(("MAKE", "MFLAGS", "GIT_"))
        }
        env = inherited | {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "GH_STUB_STATE": str(self.state),
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [gate, "merge", "7"],
            cwd=self.work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )

    def calls(self) -> list[str]:
        return (self.state / "calls.log").read_text().splitlines()

    def merge_calls(self) -> list[str]:
        return [call for call in self.calls() if "/pulls/7/merge" in call]


@pytest.fixture
def ordinary_pr(tmp_path: Path) -> MergeRun:
    return MergeRun(tmp_path, "src/szejo/builder.py")


def test_gate_merge_merges_a_clean_pr_at_the_verified_head(ordinary_pr: MergeRun) -> None:
    result = ordinary_pr.merge([PASSED, *REVIEWS])
    assert result.returncode == 0, result.stdout + result.stderr
    assert "verify: PASS" in result.stdout
    assert "AUTO-MERGE" in result.stdout
    assert "merged: true" in result.stdout
    assert "has not reported" not in result.stderr
    [call] = ordinary_pr.merge_calls()
    assert f"sha={ordinary_pr.sha}" in call
    calls = ordinary_pr.calls()
    first_check = next(i for i, call in enumerate(calls) if "/check-runs" in call)
    assert next(i for i, call in enumerate(calls) if "ready_for_review" in call) < first_check


@pytest.mark.parametrize(
    "conclusion",
    ["failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale"],
)
def test_gate_merge_refuses_a_failed_check_run(ordinary_pr: MergeRun, conclusion: str) -> None:
    failed = ["lint", "github-actions", "completed", conclusion, ""]
    result = ordinary_pr.merge([PASSED, failed, *REVIEWS])
    assert result.returncode == 1
    assert f"lint ended {conclusion}" in result.stderr
    assert ordinary_pr.merge_calls() == []


@pytest.mark.parametrize("status", ["queued", "in_progress"])
def test_gate_merge_refuses_a_check_run_that_never_finishes(
    ordinary_pr: MergeRun, status: str
) -> None:
    pending = ["slow", "github-actions", status, "none", ""]
    ordinary_pr.check_wait(1, 1)
    result = ordinary_pr.merge([PASSED, pending, *REVIEWS])
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert "pending: slow" in result.stderr
    assert ordinary_pr.merge_calls() == []


def test_gate_merge_refuses_when_check_runs_cannot_be_read(ordinary_pr: MergeRun) -> None:
    result = ordinary_pr.merge(None)
    assert result.returncode == 1
    assert "could not read the check runs" in result.stderr
    assert ordinary_pr.merge_calls() == []


@pytest.mark.parametrize("name", ["Cursor Bugbot", "Cursor Security Agent: Security Reviewer"])
def test_gate_merge_refuses_a_neutral_reviewer(ordinary_pr: MergeRun, name: str) -> None:
    other = SECURITY if name == "Cursor Bugbot" else BUGBOT
    neutral = [name, "cursor", "completed", "neutral", "found issues"]
    result = ordinary_pr.merge([PASSED, other, neutral])
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"{name} ended neutral" in result.stderr
    assert ordinary_pr.merge_calls() == []


def test_gate_merge_refuses_a_neutral_graphify(ordinary_pr: MergeRun) -> None:
    graphify = ["Graphify", "graphify-labs", "completed", "neutral", "quota used up"]
    result = ordinary_pr.merge([PASSED, *REVIEWS, graphify])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "Graphify ended neutral" in result.stderr
    assert ordinary_pr.merge_calls() == []


@pytest.mark.parametrize(
    "checks, missing",
    [
        ([PASSED, SECURITY], "Cursor Bugbot"),
        ([PASSED, BUGBOT], "Cursor Security Agent: Security Reviewer"),
        ([PASSED], "Cursor Bugbot"),
        (
            [PASSED, ["Cursor Approval Agent", "cursor", "completed", "success", ""]],
            "Cursor Bugbot",
        ),
        (
            [PASSED, ["Cursor Bugbot", "evil-app", "completed", "success", ""], SECURITY],
            "Cursor Bugbot",
        ),
    ],
)
def test_gate_merge_refuses_a_missing_required_review(
    ordinary_pr: MergeRun, checks: list[list[str]], missing: str
) -> None:
    ordinary_pr.check_wait(0, 1)
    result = ordinary_pr.merge(checks)
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"required review {missing} from app cursor has not reported" in result.stderr
    assert ordinary_pr.merge_calls() == []


@pytest.mark.parametrize("name", ["Cursor Bugbot", "Cursor Security Agent: Security Reviewer"])
@pytest.mark.parametrize("conclusion", ["neutral", "skipped", "failure"])
def test_gate_merge_refuses_a_required_review_that_did_not_succeed(
    ordinary_pr: MergeRun, name: str, conclusion: str
) -> None:
    other = SECURITY if name == "Cursor Bugbot" else BUGBOT
    failed = [name, "cursor", "completed", conclusion, "usage limit"]
    result = ordinary_pr.merge([PASSED, other, failed])
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"{name} ended {conclusion}" in result.stderr
    assert ordinary_pr.merge_calls() == []


@pytest.mark.parametrize("status", ["queued", "in_progress"])
def test_gate_merge_refuses_a_pending_required_review(ordinary_pr: MergeRun, status: str) -> None:
    ordinary_pr.check_wait(0, 1)
    pending = ["Cursor Bugbot", "cursor", status, "none", ""]
    result = ordinary_pr.merge([PASSED, pending, SECURITY])
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"required review Cursor Bugbot from app cursor is {status}" in result.stderr
    assert ordinary_pr.merge_calls() == []


def test_gate_merge_refuses_a_head_that_moved_after_verification(ordinary_pr: MergeRun) -> None:
    result = ordinary_pr.merge([PASSED, *REVIEWS], sha_at_merge="f" * 40)
    assert result.returncode == 1
    assert "moved after verification" in result.stderr
    assert ordinary_pr.merge_calls() == []


@pytest.mark.parametrize("path", ["src/szejo/auth.py", "uv.lock", "ui/console.css"])
def test_gate_merge_leaves_a_sy_only_pr_unmerged(tmp_path: Path, path: str) -> None:
    run = MergeRun(tmp_path, path)
    result = run.merge([PASSED, *REVIEWS])
    assert result.returncode == 3, result.stdout + result.stderr
    assert "WAITS-FOR-SY" in result.stdout
    assert path in result.stdout
    assert run.merge_calls() == []


def test_gate_merge_classifies_with_the_default_branch_s_path_list(tmp_path: Path) -> None:
    run = MergeRun(tmp_path, "src/szejo/auth.py")
    write(run.work, ".szejo/merge-class.json", '{"sy_only": {"none": ["nothing"]}}')
    result = run.merge([PASSED, *REVIEWS])
    assert result.returncode == 3, result.stdout + result.stderr
    assert "src/szejo/auth.py" in result.stdout
    assert run.merge_calls() == []


def test_every_gate_protected_file_is_also_sy_only_for_merge_class() -> None:
    protected = runpy.run_path(str(GATE_PROTECTED))["PROTECTED_FILES"]
    merge = runpy.run_path(str(MERGE_CLASS))
    categories = merge["load_categories"](MERGE_CONFIG)
    waiting = {path for _, path, _ in merge["classify"](sorted(protected), categories)}
    assert sorted(protected - waiting) == []


@pytest.mark.parametrize("bad_app_id", [999999, None])
def test_gate_merge_refuses_wrong_or_missing_cursor_app_id(
    ordinary_pr: MergeRun, bad_app_id: int | None
) -> None:
    ordinary_pr.check_wait(0, 1)
    spoofed = {
        "name": "Cursor Bugbot",
        "app": {"slug": "cursor"} | ({} if bad_app_id is None else {"id": bad_app_id}),
        "status": "completed",
        "conclusion": "success",
        "output": {"title": ""},
    }
    result = ordinary_pr.merge([PASSED, spoofed, SECURITY])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "required review Cursor Bugbot from app cursor has not reported" in result.stderr
    assert ordinary_pr.merge_calls() == []


def test_gate_merge_refuses_check_runs_total_count_mismatch(ordinary_pr: MergeRun) -> None:
    result = ordinary_pr.merge([PASSED, *REVIEWS], extra_world={"total_count": 99})
    assert result.returncode == 1, result.stdout + result.stderr
    assert "total_count mismatch" in result.stderr
    assert ordinary_pr.merge_calls() == []


def test_gate_merge_paginates_check_runs_and_pins_gh_host(ordinary_pr: MergeRun) -> None:
    page1 = {
        "total_count": 3,
        "check_runs": [
            {
                "name": "build",
                "app": {"slug": "github-actions", "id": 15368},
                "status": "completed",
                "conclusion": "success",
                "output": {"title": ""},
            },
            {
                "name": "Cursor Bugbot",
                "app": {"slug": "cursor", "id": 1210556},
                "status": "completed",
                "conclusion": "success",
                "output": {"title": ""},
            },
        ],
    }
    page2 = {
        "total_count": 3,
        "check_runs": [
            {
                "name": "Cursor Security Agent: Security Reviewer",
                "app": {"slug": "cursor", "id": 1210556},
                "status": "completed",
                "conclusion": "success",
                "output": {"title": ""},
            }
        ],
    }
    result = ordinary_pr.merge(
        [],
        extra_world={"pages": [page1, page2]},
        extra_env={"GH_HOST": "evil.example.com"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert ordinary_pr.calls()
    assert all(call.startswith("GH_HOST=github.com ") for call in ordinary_pr.calls())
    assert any("--paginate" in call and "/check-runs" in call for call in ordinary_pr.calls())


def test_gate_merge_refuses_tab_injected_check_run_name(ordinary_pr: MergeRun) -> None:
    ordinary_pr.check_wait(0, 1)
    spoofed_bugbot = {
        "name": "Cursor Bugbot\tcursor\t1210556\tcompleted\tsuccess",
        "app": {"slug": "evil-app", "id": 999999},
        "status": "completed",
        "conclusion": "success",
        "output": {"title": ""},
    }
    spoofed_security = {
        "name": "Cursor Security Agent: Security Reviewer\tcursor\t1210556\tcompleted\tsuccess",
        "app": {"slug": "evil-app", "id": 999999},
        "status": "completed",
        "conclusion": "success",
        "output": {"title": ""},
    }
    result = ordinary_pr.merge([PASSED, spoofed_bugbot, spoofed_security])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "required review Cursor Bugbot from app cursor has not reported" in result.stderr
    assert ordinary_pr.merge_calls() == []
