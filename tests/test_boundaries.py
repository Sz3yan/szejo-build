from __future__ import annotations

from pathlib import Path

import boundaries as B

ROOT = Path(__file__).resolve().parents[1]
P = "szejo"
LEAF = (
    "this module is a leaf: everything may use it, so it uses nothing in szejo. "
    "Pass what it needs in as a value"
)
RULES = [
    B.Only(
        f"{P}.sandbox",
        (f"{P}.cli", f"{P}.server"),
        "a sandbox runs untrusted build code. Only the CLI and szejod start one; call them instead",
    ),
    B.Only(
        f"{P}.secrets",
        (f"{P}.cli", f"{P}.compose"),
        "sops secrets are opened only by the CLI and compose. Pass a vault reference instead",
    ),
    B.Only(
        f"{P}.auth",
        (f"{P}.daemon", f"{P}.server", f"{P}.gate", f"{P}.vault_ref"),
        "tokens are checked at the HTTP edge. Take verified claims as a value",
    ),
    B.Only(
        f"{P}.release_key",
        (f"{P}.server", f"{P}.gate", f"{P}.release", f"{P}.approve_cli"),
        "the release key signs releases. Ask sy before another module may reach it",
    ),
    B.Only(f"{P}.cli", (f"{P}.__main__",), "the CLI is an entry point; move the shared code out"),
    B.Only(f"{P}.daemon", (f"{P}.cli",), "the daemon is an entry point; move the shared code out"),
    *(B.Leaf(f"{P}.{name}", LEAF) for name in ("discovery", "scopes")),
]


def test_the_import_boundaries_hold():
    assert B.check(ROOT / "src" / P, RULES) == []


def test_a_module_that_opens_a_sandbox_fails(tmp_path: Path):
    package = tmp_path / P
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "sandbox.py").write_text("")
    (package / "promote.py").write_text("from . import sandbox\n")
    found = B.check(package, RULES)
    assert found == [f"{P}.promote imports {P}.sandbox. {RULES[0].reason}"]


def test_a_leaf_that_imports_fails(tmp_path: Path):
    package = tmp_path / P
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "apps.py").write_text("")
    (package / "discovery.py").write_text("from .apps import x\n")
    assert B.check(package, RULES) == [f"{P}.discovery imports {P}.apps. {LEAF}"]
