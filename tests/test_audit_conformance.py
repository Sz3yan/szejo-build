from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from szejo import audit

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "api" / "conformance" / "audit-chain.v1.json"
DIGEST = "4669a035fc913c56c3c66da8772ef7f4ef415c468ef396a3e2a18b7f5150ccd7"


def load() -> list[dict]:
    return json.loads(VECTORS.read_text())["vectors"]


def test_vector_file_digest_is_pinned_for_every_repo() -> None:
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == DIGEST


def test_vectors_are_what_the_generator_writes(tmp_path: Path) -> None:
    out = subprocess.run(
        [sys.executable, str(ROOT / "api" / "conformance" / "generate_audit_vectors.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": ""},
    )
    assert out.returncode == 0, out.stderr
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == DIGEST


@pytest.mark.parametrize("vector", load(), ids=lambda v: v["name"])
def test_build_verifies_every_vector(vector: dict, tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(vector["log"]))
    result = audit.verify(path)
    assert result.ok is vector["ok"], result
    if not vector["ok"]:
        assert result.first_break == vector["first_break"], result.reason
