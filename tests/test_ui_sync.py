from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYNCED = ROOT / "ui" / "szejo-ui"


def _blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def test_synced_szejo_ui_is_exactly_the_pinned_commit() -> None:
    pin = re.search(r"^SZEJO_UI_REF := (\S+)$", (ROOT / "Makefile").read_text(), re.M)
    assert pin, "Makefile has no SZEJO_UI_REF"
    head, *rows = (SYNCED / "MANIFEST").read_text().splitlines()
    name, ref, commit = head.split(" ")
    assert (name, ref) == ("szejo-ui", pin.group(1)), "pin moved: run make ui-sync"
    assert re.fullmatch(r"[0-9a-f]{40}", commit)
    listed = {path: blob for blob, path in (row.split(" ") for row in rows)}
    on_disk = {
        path.relative_to(SYNCED).as_posix(): _blob(path.read_bytes())
        for path in sorted(SYNCED.rglob("*"))
        if path.is_file() and path != SYNCED / "MANIFEST"
    }
    assert on_disk == listed, "ui/szejo-ui differs from its MANIFEST: run make ui-sync"
    assert {"tokens.css", "szejo.css", "fonts/inter-tight.css", "fonts/OFL.txt"} <= set(listed)
