"""The in-image wrapper's Go codec reads every golden frame vector, so a vector added on the Python side gets a Go row.

tests/fixtures/frames/ and its manifest.json are the frame format's one source (src/knight/frames.py). The Go
test in sandbox/wrapper/frames/frames_test.go reads each vector through that manifest, and names each one once in its
goldenRows table, as tests/test_frames.py names them in VECTORS. This test holds the table to the manifest and
the folder, so a vector added without a Go row fails here, in the Python suite, as well as in the Go steps of the repo-checks job.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "frames"
GO_TEST = REPO / "sandbox/wrapper" / "frames" / "frames_test.go"
TABLE = re.compile(r"^var goldenRows = \[\]string\{\n(.*?)^\}", re.MULTILINE | re.DOTALL)


def _go_rows() -> list[str]:
    text = GO_TEST.read_text(encoding="utf-8")
    found = TABLE.findall(text)
    assert len(found) == 1, f"{GO_TEST.relative_to(REPO)} needs exactly one `var goldenRows = []string{{` table, found {len(found)}"
    return re.findall(r'"([^"\n]+)"', found[0])


def test_every_vector_has_a_go_row() -> None:
    rows = _go_rows()
    listed = set(json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8")))
    on_disk = {p.name for p in FIXTURES.glob("*.bin")}
    assert listed == on_disk, f"manifest.json and the folder disagree: {sorted(listed ^ on_disk)}"
    twice = sorted({row for row in rows if rows.count(row) > 1})
    assert not twice, f"goldenRows names these more than once: {twice}"
    assert set(rows) == listed, f"vectors with no Go row: {sorted(listed - set(rows))}, Go rows with no vector: {sorted(set(rows) - listed)}"
