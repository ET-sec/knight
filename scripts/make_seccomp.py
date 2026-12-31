"""Write Knight's seccomp profiles from Docker's default (sandbox/seccomp/README.md).

Each `sandbox/seccomp/<name>.remove` lists one system call name a line. This script
writes `sandbox/seccomp/<name>.json`: the vendored `sandbox/seccomp/docker-default.json` with
those names taken out of every rule whose action is SCMP_ACT_ALLOW, and a
rule left with no name dropped. A line may hold numbers after the name, as
`socket 16 17` does: the name then stays only in the default's own rules that
allow it for one of those values of its first argument, and nowhere else. Every other rule, and every key beside the
rules, is the default's own, in the default's order. The default's action
for a name no rule allows is an error, so a removed name is refused.

Every profile it writes, cut or extended, runs the native 64-bit system calls
alone (native): each architecture keeps no sub-architecture, so a
32-bit program in the container is refused, and no rule allows socketcall, the
one call through which 32-bit code reaches the socket family filter's calls
with its arguments in memory where no filter can read them.

Each `sandbox/seccomp/<name>.add` lists, the same way, names from ADD_RULES: the
system calls Chromium's own sandbox makes to build its namespaces, which the
default allows only to a container that holds CAP_SYS_ADMIN or
CAP_SYS_CHROOT. `sandbox/seccomp/<name>.json` is then the default, every rule and
key kept as it is, with the rules ADD_RULES holds for those names appended
after the default's, each held to the arguments Chromium passes where a
filter can read them. No added rule names a capability, so each applies with
every capability dropped. A name has an add list or a removal list, never
both. Run:

    python scripts/make_seccomp.py

scripts/check_repo.py check_seccomp calls `cut` and `extend` the same way and
fails while a committed profile differs from what they return.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FOLDER = "sandbox/seccomp"  # knight.layout.place("seccomp"), which tests/test_layout.py holds it to
DEFAULT = "docker-default.json"
ALLOW = "SCMP_ACT_ALLOW"
# Namespace flags of clone(2) and unshare(2), from <linux/sched.h>.
CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET = 0x10000000, 0x20000000, 0x40000000
# The flags the default's own clone rule masks: every namespace flag (CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS,
# CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET). A rule matches when the masked flags equal its value, so
# any namespace beyond the ones it names is refused.
NAMESPACES = 0x7E020000
S390 = ["s390", "s390x"]
# Chromium's source at commit 8644f2d9196582149391741005eb4c2653c3c803; sandbox/seccomp/README.md names each line.
# The words stand in browser.json, whose bytes every approval of a browser call is bound to, so they keep the old path.
CHROMIUM = "Chromium's sandbox (seccomp/README.md)"
# The call every profile refuses whatever its list says (native): its arguments lie in memory, so the
# socket family filter cannot read them.
MULTIPLEXED = "socketcall"


def _clone(flags: int, why: str) -> list[dict[str, Any]]:
    """Allow clone(2) when its namespace flags are exactly `flags`. Its flags are the first argument, except on s390,
    where they are the second, as the default's own clone rules say."""
    rules = []
    for index, arches in ((0, {"excludes": {"arches": S390}}), (1, {"includes": {"arches": S390}})):
        rules.append({"names": ["clone"], "action": ALLOW,
                      "args": [{"index": index, "value": NAMESPACES, "valueTwo": flags, "op": "SCMP_CMP_MASKED_EQ"}],
                      "comment": f"{CHROMIUM}: {why}", **arches})
    return rules


# The only names an add list may hold, with the rules each adds. Docker's default allows clone with no namespace
# flag and unshare and chroot not at all, without CAP_SYS_ADMIN or CAP_SYS_CHROOT; Chromium's sandbox needs:
ADD_RULES: dict[str, list[dict[str, Any]]] = {
    "clone": (_clone(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET, "the sandboxed zygote starts in new user, PID and network namespaces")
              + _clone(CLONE_NEWUSER, "the check that a new user namespace can be made")
              + _clone(CLONE_NEWPID, "the zygote forks each renderer into a new PID namespace")),
    "unshare": [{"names": ["unshare"], "action": ALLOW, "args": [{"index": 0, "value": CLONE_NEWUSER, "op": "SCMP_CMP_EQ"}],
                 "comment": f"{CHROMIUM}: a process moves into a new user namespace and nothing else"}],
    # chroot's one argument is a path, which a filter cannot read; the kernel still asks for CAP_SYS_CHROOT in the
    # caller's own user namespace, which only a process in a new one holds.
    "chroot": [{"names": ["chroot"], "action": ALLOW,
                "comment": f"{CHROMIUM}: a sandboxed process drops its view of the file system"}],
}


def names(text: str) -> list[str]:
    """The names a removal list holds, one a line, blank lines skipped, in the file's order."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def held(line: str) -> tuple[str, tuple[int, ...]]:
    """One line of a removal list: the name, and the values of its first argument it is still allowed for, none for a
    name taken out whole. Raises ValueError for a value that is no whole number."""
    name, *values = line.split()
    return name, tuple(int(v) for v in values)


def first_value(rule: dict[str, Any]) -> int | None:
    """The one value of the first argument a rule asks for, or None for a rule that asks for anything else."""
    # Plain steps, since the Semgrep the policy job runs cannot read a mapping pattern that takes the rest of the keys.
    args = rule.get("args")
    if not isinstance(args, list) or len(args) != 1 or not isinstance(args[0], dict):
        return None
    value = args[0].get("value")
    return value if isinstance(value, int) and args[0] == {"index": 0, "value": value, "op": "SCMP_CMP_EQ"} else None


def not_allowed(doc: dict[str, Any], line: str) -> str | None:
    """The name of a removal line when the default allows no such name, `name value` when it allows the name and has no
    rule for that value of its first argument, or None."""
    name, values = held(line)
    if name not in allowed(doc):
        return name
    has = {first_value(rule) for rule in doc["syscalls"] if rule.get("action") == ALLOW and name in rule.get("names", [])}
    return next((f"{name} {value}" for value in values if value not in has), None)


def allowed(doc: dict[str, Any]) -> set[str]:
    """Every name some allow rule of a profile names, whatever that rule's conditions."""
    return {n for rule in doc["syscalls"] if rule.get("action") == ALLOW for n in rule.get("names", [])}


def native(doc: dict[str, Any]) -> dict[str, Any]:
    """`doc` as every written profile runs: each architecture with no sub-architecture, so only the native
    64-bit calls are allowed, and MULTIPLEXED taken out of every allow rule, a rule left with no name dropped."""
    doc["archMap"] = [{**arch, "subArchitectures": None} for arch in doc["archMap"]]
    rules = []
    for rule in doc["syscalls"]:
        if rule.get("action") == ALLOW and MULTIPLEXED in rule.get("names", []):
            kept = [n for n in rule["names"] if n != MULTIPLEXED]
            if not kept:
                continue
            rule = {**rule, "names": kept}
        rules.append(rule)
    doc["syscalls"] = rules
    return doc


def cut(default: bytes, removed: list[str]) -> bytes:
    """The profile `default` with the names in `removed` taken out of its allow rules, each but from those for a value the
    line keeps (held), as the bytes this script writes: JSON indented with tabs, as the default is, keys in the default's order, ending in a newline."""
    doc = json.loads(default)
    gone = dict(held(line) for line in removed)
    rules = []
    for rule in doc["syscalls"]:
        if rule.get("action") == ALLOW:
            kept = [n for n in rule.get("names", []) if n not in gone or first_value(rule) in gone[n]]
            if not kept:
                continue
            rule = {**rule, "names": kept}
        rules.append(rule)
    doc["syscalls"] = rules
    return (json.dumps(native(doc), indent="\t", ensure_ascii=False) + "\n").encode("utf-8")


def extend(default: bytes, added: list[str]) -> bytes:
    """The profile `default` with the rules ADD_RULES holds for each name in `added` appended after its own, in the
    order of `added`, as the bytes this script writes. Raises KeyError for a name ADD_RULES does not hold."""
    doc = json.loads(default)
    doc["syscalls"] = doc["syscalls"] + [rule for name in added for rule in ADD_RULES[name]]
    return (json.dumps(native(doc), indent="\t", ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    folder = ROOT / FOLDER
    default = (folder / DEFAULT).read_bytes()
    both = sorted({p.stem for p in folder.glob("*.remove")} & {p.stem for p in folder.glob("*.add")})
    if both:
        print(f"refused: {', '.join(both)} has both an add list and a removal list", file=sys.stderr)
        return 1
    for remove in sorted(folder.glob("*.remove")):
        out = remove.with_suffix(".json")
        out.write_bytes(cut(default, names(remove.read_text(encoding="utf-8"))))
        print(f"wrote {out.relative_to(ROOT).as_posix()}")
    for add in sorted(folder.glob("*.add")):
        listed = names(add.read_text(encoding="utf-8"))
        unknown = [n for n in listed if n not in ADD_RULES]
        if unknown:
            print(f"refused: {add.name} names {', '.join(unknown)}, not one of {', '.join(ADD_RULES)}", file=sys.stderr)
            return 1
        out = add.with_suffix(".json")
        out.write_bytes(extend(default, listed))
        print(f"wrote {out.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
