"""Write Knight's seccomp profiles from Docker's default (seccomp/README.md).

Each `seccomp/<name>.remove` lists one system call name a line. This script
writes `seccomp/<name>.json`: the vendored `seccomp/docker-default.json` with
those names taken out of every rule whose action is SCMP_ACT_ALLOW, and a
rule left with no name dropped. Every other rule, and every key beside the
rules, is the default's own, in the default's order. The default's action
for a name no rule allows is an error, so a removed name is refused. Run:

    python scripts/make_seccomp.py

scripts/check_repo.py check_seccomp calls `cut` the same way and fails while
a committed profile differs from what it returns.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FOLDER = "seccomp"
DEFAULT = "docker-default.json"
ALLOW = "SCMP_ACT_ALLOW"


def names(text: str) -> list[str]:
    """The names a removal list holds, one a line, blank lines skipped, in the file's order."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def allowed(doc: dict[str, Any]) -> set[str]:
    """Every name some allow rule of a profile names, whatever that rule's conditions."""
    return {n for rule in doc["syscalls"] if rule.get("action") == ALLOW for n in rule.get("names", [])}


def cut(default: bytes, removed: list[str]) -> bytes:
    """The profile `default` with the names in `removed` taken out of its allow rules, as the bytes this script writes:
    JSON indented with tabs, as the default is, keys in the default's order, ending in a newline."""
    doc = json.loads(default)
    gone = set(removed)
    rules = []
    for rule in doc["syscalls"]:
        if rule.get("action") == ALLOW:
            kept = [n for n in rule.get("names", []) if n not in gone]
            if not kept:
                continue
            rule = {**rule, "names": kept}
        rules.append(rule)
    doc["syscalls"] = rules
    return (json.dumps(doc, indent="\t", ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    folder = ROOT / FOLDER
    default = (folder / DEFAULT).read_bytes()
    for remove in sorted(folder.glob("*.remove")):
        out = remove.with_suffix(".json")
        out.write_bytes(cut(default, names(remove.read_text(encoding="utf-8"))))
        print(f"wrote {out.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
