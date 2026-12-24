import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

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
            record += " allow=${SZEJO_ALLOW_SKIPS-unset} addopts=${PYTEST_ADDOPTS-unset}"
        stub.write_text(f'#!/bin/sh\necho "{record}" >> "{log}"\n')
        stub.chmod(0o755)
    shutil.copy(ROOT / "Makefile", tmp_path / "Makefile")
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
    assert [call for call in calls if call.startswith("live-bot")] == [
        "live-bot run pytest allow= addopts="
    ]


def test_gate_checks_drops_an_inherited_permission_to_skip(tmp_path):
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text("#!/bin/sh\nexit 0\n")
    docker.chmod(0o755)
    result, calls = gate_checks(tmp_path, SZEJO_ALLOW_SKIPS="1", PYTEST_ADDOPTS="-k nothing")
    assert result.returncode == 0, result.stderr
    assert "live-bot run pytest allow= addopts=" in calls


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
    inherited = {k: v for k, v in os.environ.items() if k != "SZEJO_ALLOW_SKIPS"}
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=scratch,
        env=inherited | env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("kind", sorted(PLANTED_SKIPS))
def test_a_planted_skip_fails_pytest(scratch, kind):
    result = pytest_with_the_gate_conftest(scratch, PLANTED_SKIPS[kind])
    assert result.returncode != 0
    assert "skipped instead of run" in result.stdout


def test_a_skip_passes_only_when_a_partial_run_is_asked_for(scratch):
    result = pytest_with_the_gate_conftest(scratch, PLANTED_SKIPS["call"], SZEJO_ALLOW_SKIPS="1")
    assert result.returncode == 0
    assert "1 skipped" in result.stdout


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
