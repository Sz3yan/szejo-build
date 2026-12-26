from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    path = str(ROOT / "scripts" / "hygiene")
    loader = importlib.machinery.SourceFileLoader("szejo_hygiene", path)
    spec = importlib.util.spec_from_loader("szejo_hygiene", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


HYGIENE = load()


def test_the_tree_passes():
    assert HYGIENE.scan(ROOT) == []


def test_make_check_and_the_gate_run_hygiene():
    text = (ROOT / "Makefile").read_text()
    check = text.split("check:\n", 1)[1].split("\ngate-checks:", 1)[0]
    gate = text.split("gate-checks:\n", 1)[1].split("\nverify-smoke:", 1)[0]
    assert "scripts/hygiene" in check
    assert "scripts/hygiene" in gate
    assert "scripts/hygiene" in (ROOT / "scripts" / "gate").read_text()


def test_a_comment_fails_and_a_tool_pragma_passes(tmp_path: Path):
    source = tmp_path / "src"
    source.mkdir()
    module = source / "a.py"
    module.write_text("x = 1  # why\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "remove the comment" in found[0]
    module.write_text(
        "#!/usr/bin/env python3\nx = 1  # noqa: E501\ny = 2  # type: ignore[attr-defined]\n"
    )
    assert HYGIENE.scan(tmp_path) == []


def test_a_file_wide_ruff_pragma_passes(tmp_path: Path):
    source = tmp_path / "tests"
    source.mkdir()
    (source / "test_a.py").write_text("# ruff: noqa: F811, F401\nx = 1\n")
    assert HYGIENE.scan(tmp_path) == []


def test_a_pragma_with_an_explanation_fails(tmp_path: Path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1  # noqa: E501 because it is long\n")
    found = HYGIENE.scan(tmp_path)
    assert any("remove the comment" in item for item in found)


def test_a_shell_comment_fails(tmp_path: Path):
    (tmp_path / "run").write_text("#!/usr/bin/env bash\n# why\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "remove the comment" in found[0]


def test_a_docstring_fails(tmp_path: Path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text('"""hello"""\nx = 1\n')
    found = HYGIENE.scan(tmp_path)
    assert any("docstring" in item for item in found)


def test_python_outside_src_fails_and_the_generator_is_allowlisted(tmp_path: Path):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "a.py").write_text("x = 1\n")
    found = HYGIENE.scan(tmp_path)
    assert any("Python lives under src/" in item for item in found)
    (tools / "a.py").unlink()
    allowed = (
        "src/a.py",
        "tests/test_a.py",
        "scripts/tool.py",
        "api/conformance/generate.py",
        "examples/hook.py",
        ".szejo/verify/drive.py",
        ".claude/skills/verify-x/drive.py",
    )
    for relative in allowed:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n")
    assert HYGIENE.scan(tmp_path) == []


def test_declared_python_roots_replace_the_default(tmp_path: Path):
    for relative in ("atlas/a.py", "validation/b.py", "atlasx/c.py", "src/d.py"):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n")
    (tmp_path / ".hygiene-roots").write_text("atlas/\n\nvalidation\n")
    found = HYGIENE.scan(tmp_path)
    assert sorted(item.split(":")[0] for item in found) == ["atlasx/c.py", "src/d.py"]
    assert all(".hygiene-roots: atlas/, validation/" in item for item in found)


def test_an_empty_roots_file_allows_no_python(tmp_path: Path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    (tmp_path / ".hygiene-roots").write_text("")
    assert [item.split(":")[0] for item in HYGIENE.scan(tmp_path)] == ["src/a.py"]


def test_this_repo_uses_the_default_python_roots():
    assert not (ROOT / ".hygiene-roots").exists()
    assert HYGIENE.python_roots(ROOT) == HYGIENE.PY_ROOTS


def test_a_tailnet_name_fails_and_the_example_name_passes(tmp_path: Path):
    bad = "box.tailnet." + "ts" + ".net"
    (tmp_path / "bad.json").write_text('{"address": "' + bad + '"}\n')
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "example.ts.net" in found[0]
    (tmp_path / "bad.json").unlink()
    (tmp_path / "ok.json").write_text('{"address": "public.example.ts.net"}\n')
    assert HYGIENE.scan(tmp_path) == []


def test_a_personal_url_fails(tmp_path: Path):
    host = "files." + "personal.dev"
    (tmp_path / "note.md").write_text("see https://" + host + "/\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "example.com" in found[0]


def test_a_private_address_fails_and_documentation_addresses_pass(tmp_path: Path):
    address = "192" + ".168.1.20"
    note = tmp_path / "note.md"
    note.write_text("see http://" + address + "/\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "personal address" in found[0]
    note.write_text("http://127.0.0.1:8470/ and http://192.0.2.1/\n")
    assert HYGIENE.scan(tmp_path) == []


def test_a_host_agent_marker_names_the_job_runner(tmp_path: Path):
    marker = "launch" + "ctl"
    (tmp_path / "note.md").write_text("run " + marker + " bootstrap\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "POST /v1/bot/jobs" in found[0]


def test_machine_wording_names_the_host(tmp_path: Path):
    phrase = "the " + "Mac"
    (tmp_path / "note.md").write_text("Needs " + phrase + "\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "the host" in found[0]


def test_a_property_list_and_a_credential_store_fail(tmp_path: Path):
    (tmp_path / ("nightly" + ".pl" + "ist")).write_text("<agent/>\n")
    found = HYGIENE.scan(tmp_path)
    assert found
    assert "property list" in found[0]
    (tmp_path / ("nightly" + ".pl" + "ist")).unlink()
    (tmp_path / "note.md").write_text("Secure " + "Enclave\n")
    assert HYGIENE.scan(tmp_path)
