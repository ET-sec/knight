"""Write the list of the nuclei image's templates: containers/nuclei/templates.lock, and the copy Knight reads.

    go run ./screen list <release> templates > rows        in containers/nuclei/, with the folder of the makers' unpacked release
    python scripts/make_nuclei_list.py rows              writes both files from the rows
    python scripts/make_nuclei_list.py --check           says whether src/knight/nuclei_rows.py is the list's copy

A new release is a new list: a person reads the difference before it is committed, and the image's build holds each line to the
file it names (containers/nuclei/screen/lay.go).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "containers/nuclei/templates.lock"
ROWS = ROOT / "src/knight/nuclei_rows.py"
HEAD = """\
# The templates Knight's nuclei image holds, one a line, written by scripts/make_nuclei_list.py and never by hand.
# From https://github.com/projectdiscovery/nuclei-templates, release v10.5.0 at commit f8b8b8dcd70d93826c3767e1829ef8243af9f03b
# (MIT), and Knight's own under knight/. Between tabs: the set, the path, the SHA-256 of the file, the template's id, its
# severity, its CVE ids, its CWE ids, the most requests it sends, the most redirects one of them follows on its own host,
# the product it names and the names of its matchers. Two numbers of requests, as in 1-3, are the fewest and the most of one that may
# end early, and held- before the redirects marks one that the wrapper holds to the target's own host. A helper line is a wordlist a
# template reads, and its SHA-256.
"""


def module(rows: str) -> str:
    return ('"""The rows of containers/nuclei/templates.lock, line for line. Written by scripts/make_nuclei_list.py and never by hand."""\n\n'
            f'ROWS = """\\\n{rows}"""\n')


def rows_of(text: str) -> str:
    """The rows of a list without its comments, held to what a Python text can carry as it stands."""
    rows = "".join(line + "\n" for line in text.splitlines() if not line.startswith("#"))
    if not rows or not rows.isascii() or "\\" in rows or '"' in rows:
        raise ValueError("the rows are empty, or hold a character the copy cannot carry as it stands")
    return rows


def main(argv: list[str]) -> int:
    if argv == ["--check"]:
        same = ROWS.read_text(encoding="ascii") == module(rows_of(LOCK.read_text(encoding="ascii")))
        print("src/knight/nuclei_rows.py is the list's copy" if same else "src/knight/nuclei_rows.py is not the list's copy: run scripts/make_nuclei_list.py")
        return 0 if same else 1
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    rows = rows_of(Path(argv[0]).read_text(encoding="ascii"))
    LOCK.write_text(HEAD + rows, encoding="ascii")
    ROWS.write_text(module(rows), encoding="ascii")
    print(f"{len(rows.splitlines())} lines written to both files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
