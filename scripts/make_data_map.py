"""Prints docs/data-map.md from the data map, src/knight/datamap.py.

Edit the rows in src/knight/datamap.py, then run `python scripts/make_data_map.py`, which writes docs/data-map.md;
`--print` prints it instead. scripts/check_repo.py `check_data_map` fails when docs/data-map.md differs from what this
prints. The data map is loaded from its file by path, so neither the knight package nor any dependency is imported.
"""
import argparse
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent.parent
DATA_MAP = ROOT / "src/knight/datamap.py"
OUT = ROOT / "docs/data-map.md"

HEADER = """\
# Data map

Acronyms: open source intelligence (OSINT), module lattice digital signature algorithm (ML-DSA), application programming interface (API), Hypertext Transfer Protocol
Secure (HTTPS), JavaScript Object Notation (JSON), Open Policy Agent (OPA), process id (pid), Static Analysis Results
Interchange Format (SARIF), Uniform Resource Locator (URL).

Every kind of file Knight writes, one row each: its class, where it lives, what it holds, what bounds it, how it ends,
and the functions that write it. This page is printed from `src/knight/datamap.py` by `scripts/make_data_map.py`;
edit the table there and run the script, never this page. `scripts/check_repo.py` `check_data_map` fails when a
function in `src/knight` writes a file and no row lists it, when two rows list one function, when a row lists a
function that writes nothing, and when this page differs from what the script prints. The check proves that every
writer is listed. It does not prove that a row's class is right.

In a path, H is the Knight home (`$KNIGHT_HOME`, by default `.knight` in the user's home folder). `operator path` is a path the operator
names, and `temp` a folder in the system's temporary folder. A row whose place starts `not a file` or `not a write` is
a call the check counts as a write that keeps nothing on disk: a pipe, a request that leaves the machine, or a read
whose flags the check cannot read. It is listed so that nothing is skipped in silence.

A gap written `method N` is gap N in the data method's list of gaps, the planning note this map came from; a gap
written `LIMITATIONS:` names a row of [LIMITATIONS.md](../LIMITATIONS.md). A row of class A, C or D with no cap, or
one that is kept, names its gap.

Class F rows are the writes the check finds that send data off the machine. They are not the list of what leaves the
machine: the data handling form, [templates/data-handling.md](../templates/data-handling.md), names what goes where, and
the test traffic to the targets themselves is never a row.

## What the check does not cover

The check reads the Python modules under `src/knight` and nothing else:

- Tests, scripts and the advisor evaluations in `evals/` are not checked.
- The broker in `broker/`, the egress proxy in `egress/`, the in-image wrappers in `wrapper/` and the bundled lab in
  `lab/` are not checked.
- The guard, the crawler and the osint images write only inside their containers, which run with `--rm` and
  `--read-only`.
- The knight-re virtual machine's disk is the guest's own; close prints a manual step for it.
- A core dump is written by the operating system, never by Knight, and a collector may keep one.
- A write made by a program Knight starts, such as Docker, OPA, gpgv, ssh-keygen or tmutil, is that program's.
- A write made inside a C extension is not seen: the journal files SQLite keeps beside a database, and the socket files
  a bind makes, `run/knightd.sock` and `run/control.sock`.
- Files the operator writes by hand and Knight only reads are not rows: `knight.toml`, `alerts.toml`, image waivers in
  `H/waivers/` and passkey attestation roots in `H/attestation-roots/`.
"""


def load(path: Path = DATA_MAP) -> ModuleType:
    """The data map module, run from its file under a name of its own and taken off sys.modules again after."""
    spec = importlib.util.spec_from_file_location("knight_datamap_printed", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load the data map from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def render(module: ModuleType) -> str:
    """The page: the header, then each class with its rows in table order."""
    out = [HEADER]
    for cls, name in module.CLASSES.items():
        rows = [row for row in module.ROWS if row.cls == cls]
        out.append(f"## {cls}. {name}\n")
        if not rows:
            out.append("No row.\n")
        for row in rows:
            sites = ", ".join(f"`{module_path}` `{function}`" for module_path, function in row.sites)
            out.append(f"### {row.id}\n")
            out.append(f"- Where: `{row.where}`")
            out.append(f"- Holds: {row.holds}")
            out.append(f"- Cap: {row.cap}")
            out.append(f"- Lifetime: {row.lifetime}")
            if row.gap:
                out.append(f"- Gap: {row.gap}")
            out.append(f"- Written by: {sites}\n")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--print", action="store_true", help="print the page instead of writing docs/data-map.md")
    args = ap.parse_args(argv)
    page = render(load()).encode("utf-8")
    if args.print:
        sys.stdout.buffer.write(page)
    else:
        OUT.write_bytes(page)
    return 0


if __name__ == "__main__":
    sys.exit(main())
