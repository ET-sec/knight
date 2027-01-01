"""Repository checks that run on every pull request.

Each check prints the file and line it objects to. Exit code is non-zero if
any check fails. Run locally with: python scripts/check_repo.py
"""
import os
import sys

# The checker imports only from an exact list.
# Python puts the folder of the script it runs first on sys.path, python -m puts the current folder there, and the gates
# and the unit tests put src there, so a module tracked in scripts/, in src/ or in the repository root under a name
# anything asks for would run inside the checker before check_shadowing or check_src_layout could refuse it, even a name
# that exists nowhere else on this platform, such as msvcrt, which subprocess asks for on Linux too. Run as a program,
# by its file or with python -m, this file takes those three folders and the current folder off sys.path before it
# imports anything else (kept_on_path), then puts GuestList first on sys.meta_path. GuestList serves the scripts beside
# it that the checker imports, by name and each from its own file (GUESTS), and the package knight from src/knight,
# each compiled from its .py source alone, so no compiled file, package folder or extension module beside that source is
# imported in its place. It takes every other name only from the
# folders kept_on_path keeps, whatever asks for it and whenever, so a script beside it or evals/advisor/advisor_eval.py
# that puts scripts/ or src/ back on sys.path changes nothing it imports, the parts of a namespace package with no
# __init__.py included; the lines after their imports take them off again. A package that extends its own `__path__`
# from sys.path (`pkgutil.extend_path`) is not covered: first imported while a guest has scripts/ or src/ first, it
# gains a part there, and only that cleanup after the guests' imports bounds the window. Imported by a test, this file
# leaves the import path to the test, as before.
# None of this guards what runs before this file's first line. Under
# python -m scripts.check_repo, runpy imports its own standard library modules and the package scripts from the
# current folder before the checker starts, so a planted scripts/__init__.py runs there and check_shadowing refuses it
# only afterwards. With src on `PYTHONPATH`, Python imports a sitecustomize or encodings module planted there at
# interpreter start. So the promise holds for python scripts/check_repo.py with no `PYTHONPATH`, or for python3 -I
# scripts/check_repo.py, as the pre-commit hook runs it.
# sys is built in, and os is frozen and imported as Python starts, so neither is read from a folder; for the same reason
# this file has no `from __future__` import, which imports the module __future__. Every import below follows that
# code, so each carries `noqa: E402`.
SCRIPTS_FOLDER = os.path.dirname(os.path.realpath(__file__))
REPO_FOLDER = os.path.dirname(SCRIPTS_FOLDER)
SRC_FOLDER = os.path.join(REPO_FOLDER, "src")
START_FOLDER = os.path.realpath(os.curdir)
GUESTS = ("facts", "livemods", "locked_policy", "make_atomic_json", "make_metrics", "make_seccomp", "pins", "tracked")


def kept_on_path(entries: tuple[object, ...]) -> list[str]:
    """The entries of an import path that are none of scripts/, src/, the repository root and the folder the checker
    started in."""
    gone = (SCRIPTS_FOLDER, SRC_FOLDER, REPO_FOLDER, START_FOLDER)
    return [entry for entry in entries
            if isinstance(entry, str) and os.path.realpath(os.path.join(START_FOLDER, entry)) not in gone]


if __name__ == "__main__":
    sys.path[:] = kept_on_path(tuple(sys.path))
import importlib.machinery  # noqa: E402
import importlib.util  # noqa: E402
from collections.abc import Hashable, Sequence  # noqa: E402
from types import CodeType, ModuleType  # noqa: E402


class SourceOnlyLoader(importlib.machinery.SourceFileLoader):
    """Compiles a module from the bytes of its .py file on every load, as src/knight/gate.py `_SourceOnlyLoader` does,
    so no file in a __pycache__ folder is read in place of the reviewed source, one built with an unchecked hash
    included, and none is written."""

    def get_code(self, fullname: str) -> CodeType:
        return self.source_to_code(self.get_data(self.path), self.path)


def reviewed_source(name: str, file: str, package: bool = False) -> importlib.machinery.ModuleSpec | None:
    """A spec that loads module `name` from `file` through SourceOnlyLoader, or None when `file` is no regular file:
    missing, a folder or a symbolic link. A package's submodules are found in the folder of its `file`."""
    if not os.path.isfile(file) or os.path.islink(file):
        return None
    return importlib.util.spec_from_file_location(name, file, loader=SourceOnlyLoader(name, file),
                                                  submodule_search_locations=[os.path.dirname(file)] if package else None)


def knight_spec(name: str) -> importlib.machinery.ModuleSpec | None:
    """The spec of knight or one of its modules, `name`, from src/knight: the module src/knight/<parts>.py when it is a
    regular file, and otherwise the package src/knight/<parts>/__init__.py; for knight itself only the package. No
    finder of the import system is asked, since one tries a package folder and an extension module before a module's
    .py source, so a package folder, an extension module or a compiled file beside the
    source is never imported here, and check_shadowing's refusal of it stops the run."""
    base = os.path.join(SRC_FOLDER, *name.split("."))
    if name != "knight" and (spec := reviewed_source(name, f"{base}.py")) is not None:
        return spec
    return reviewed_source(name, os.path.join(base, "__init__.py"), package=True)


class GuestList:
    """The first finder on sys.meta_path while the checker runs. It serves GUESTS each from its file in scripts/
    and knight and its submodules from src/knight (knight_spec), each from its .py source alone (SourceOnlyLoader),
    leaves a built-in or frozen module to the finders after it, and finds any other name only in the folders
    kept_on_path keeps, or refuses it."""

    @staticmethod
    def find_spec(name: str, path: Sequence[str] | None = None,
                  target: ModuleType | None = None) -> importlib.machinery.ModuleSpec | None:
        machinery = importlib.machinery
        spec: machinery.ModuleSpec | None
        if name in GUESTS:
            spec = reviewed_source(name, os.path.join(SCRIPTS_FOLDER, f"{name}.py"))
        elif name == "knight" or name.startswith("knight."):
            spec = knight_spec(name)
        elif machinery.BuiltinImporter.find_spec(name) or machinery.FrozenImporter.find_spec(name):
            return None
        else:
            spec = machinery.PathFinder.find_spec(name, kept_on_path(tuple(sys.path if path is None else path)))
            if spec is not None and spec.loader is None:
                # A namespace package, a folder with no __init__.py. Its parts come in an object that works them out
                # again from the real sys.path whenever that changes, so once a guest put scripts/ back first, a
                # part such as scripts/<name> would be found and its modules served.
                # A plain list of the parts found here, in the kept folders, is never recalculated.
                spec.submodule_search_locations = list(spec.submodule_search_locations or ())
        if spec is None:
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return spec


if __name__ == "__main__":
    sys.meta_path.insert(0, GuestList())

import argparse  # noqa: E402
import ast  # noqa: E402
import configparser  # noqa: E402
import importlib.metadata  # noqa: E402
import datetime as dt  # noqa: E402
import fnmatch  # noqa: E402
import gc  # noqa: E402
import hashlib  # noqa: E402
import html  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import posixpath  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import tomllib  # noqa: E402
import unicodedata  # noqa: E402
from functools import lru_cache  # noqa: E402
from collections.abc import Callable, Collection, Iterable, Iterator  # noqa: E402
from pathlib import Path, PurePosixPath  # noqa: E402
from typing import Any, NamedTuple, TypeVar  # noqa: E402

# Run as a program on a Python with no PyYAML, the checker says so in one line on standard output, which the commit
# hook shows, and ends with exit 1. GuestList has looked for
# yaml only in the folders kept_on_path keeps, so a yaml.py in scripts/, src/ or the repository root never runs here,
# where once its `raise SystemExit(0)` ended the run with exit 0 and no output.
try:
    import yaml  # noqa: E402
except ModuleNotFoundError as missing:
    if __name__ != "__main__" or missing.name != "yaml":
        raise
    print("error: this Python has no PyYAML, which check_repo.py needs to read the YAML files it checks, so it checked"
          " nothing: install scripts/requirements.txt with pip install --require-hashes -r scripts/requirements.txt"
          " and run it again")
    raise SystemExit(1) from None

if __name__ != "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from knight.schema import validate  # noqa: E402  the checker and the harness share one validator
from knight import emulate_screen, layout, services, supply  # noqa: E402  the checker and the harness find a build folder, read the trust root table and the screen and the programs' services, one way

SCRIPTS = Path(__file__).resolve().parent
if __name__ != "__main__" and str(SCRIPTS) not in sys.path:
    sys.path.append(str(SCRIPTS))
import facts  # noqa: E402
import livemods  # noqa: E402
import make_atomic_json  # noqa: E402
import make_metrics  # noqa: E402
import make_seccomp  # noqa: E402
import pins  # noqa: E402
import tracked  # noqa: E402
import locked_policy  # noqa: E402  last: it puts scripts/ first on sys.path, and the line below takes it off

# For imports this line is the second layer: GuestList already finds every name only in the kept folders. It is the
# only layer for code that reads sys.path itself, past GuestList, such as importlib.metadata, through which
# check_shadowing reads the installed distributions.
if __name__ == "__main__":
    sys.path[:] = kept_on_path(tuple(sys.path))

ROOT = Path(__file__).resolve().parent.parent
# images.py, whose `STAGED` table check_extra_builds reads without importing the module.
IMAGES_SOURCE = ROOT / "src" / "knight" / "images.py"
SCHEMA = ROOT / "config/schemas/scope.schema.json"
# The injection suite asks the gate on the real clock (tests/injection/mutate.py), so its window is checked too.
INJECTION_SCOPE = "tests/injection/data/scope.yaml"
WINDOW_WARN_DAYS = 60

# Writing rules for every Markdown file.
DASHES = re.compile("[\u2013\u2014]")
BANNED = re.compile(
    r"\b(robust|seamless(ly)?|leverag(e|es|ed|ing)|cutting[- ]edge|game[- ]changer|"
    r"delve|supercharge|best[- ]in[- ]class|world[- ]class)\b",
    re.IGNORECASE,
)
# Claims Knight may never make (docs/standards.md): a regime name next to a
# word that asserts conformance, in either order.
REGIMES = (
    r"(PCI(?: DSS)?|HIPAA|FedRAMP|SOC ?2(?: Type I{1,2})?|ISO ?27001|DORA|CMMC|"
    r"FIPS(?: 140-[23])?|NIST(?: SP)?(?: ?[0-9][0-9-]*)?)"
)
CLAIMS = re.compile(
    rf"\b{REGIMES}(?:-| )(compliant|compliance|certified|certification|approved|ready|validated|conformant|attested)\b"
    rf"|\b(compliant|certified|approved|validated|conformant) (with|for|under|by) {REGIMES}\b",
    re.IGNORECASE,
)
LINK = re.compile(r"\]\(([^)#\s]+)(#[^)]*)?\)")
USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
# Files allowed to quote banned phrases, because they define or police them.
EXEMPT = {"docs/standards.md"}


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


# Every check reads only the files git tracks (scripts/tracked.py), listed again on each call, so a build copy,
# an editor's leftovers and an unstaged draft are never read. A new file is checked once it is staged.


def under(folder: Path, pattern: str) -> list[Path]:
    """The tracked files in `folder` that `pattern` matches as a whole path relative to it, sorted."""
    base = folder.relative_to(ROOT).as_posix()
    return [ROOT / n for n in tracked.matching(ROOT, f"{base}/{pattern}" if base != "." else pattern)]


def docs() -> list[Path]:
    """Every tracked Markdown file."""
    return [ROOT / n for n in tracked.files(ROOT) if n.endswith(".md") and "node_modules" not in n.split("/")]


def example_scopes() -> list[Path]:
    # Two folders, since one folder holds one scope: OPA loads a whole folder as data.scope (docs/scope.md, File layout).
    return [*under(ROOT / "examples/scope", "*.yaml"), *under(ROOT / "examples/scope-re", "*.yaml")]


def prose_lines(path: Path):
    """Yield (line number, text) outside fenced code blocks."""
    in_code = False
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if not in_code:
            yield n, line


def check_writing(errors: list[str]) -> None:
    for path in docs():
        if rel(path) in EXEMPT:
            continue
        for n, line in prose_lines(path):
            if DASHES.search(line):
                errors.append(f"{rel(path)}:{n}: em or en dash")
            prose = re.sub(r"https?://\S+", "", line)
            if m := BANNED.search(prose):
                errors.append(f"{rel(path)}:{n}: banned word '{m.group(0)}'")
            if m := CLAIMS.search(prose):
                errors.append(f"{rel(path)}:{n}: compliance claim '{m.group(0)}'")
    # A picture's source carries visible text too, wherever it stands under docs/.
    for path in [ROOT / n for n in tracked.files(ROOT) if n.startswith("docs/") and n.endswith((".html", ".svg"))]:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            text = html.unescape(re.sub(r"<[^>]+>", " ", line))
            if DASHES.search(text):
                errors.append(f"{rel(path)}:{n}: em or en dash")
            if m := CLAIMS.search(text):
                errors.append(f"{rel(path)}:{n}: compliance claim '{m.group(0)}'")


def check_links(errors: list[str]) -> None:
    """A relative link names a tracked file, or a folder holding one; a link to a gitignored build copy is broken."""
    names = tracked.files(ROOT)
    files = set(names)
    folders = {p.as_posix() for n in names for p in Path(n).parents}
    root = ROOT.resolve()
    for path in docs():
        for n, line in prose_lines(path):
            for target, _ in LINK.findall(line):
                if re.match(r"^[a-z]+:", target):
                    continue
                at = (path.parent / target).resolve()
                key = at.relative_to(root).as_posix() if at.is_relative_to(root) else None
                if key not in files and key not in folders:
                    errors.append(f"{rel(path)}:{n}: broken link '{target}'")


def check_facts(errors: list[str]) -> None:
    """Every marked copy of a fact equals its source (scripts/facts.py, config/facts.yaml)."""
    errors.extend(facts.run())


# off_plan is the gate's to add, never the catalog's.
NEVER_AUTO_EFFECTS = {"privilege_escalation", "credential_use", "persistence", "data_change"}

# The statuses the gate lets run; mirrors `runnable` in policy/gate.rego.
RUNNABLE = {"current", "deprecated"}

# The milestones in docs/roadmap.md a grandfathered tool may wait for.
MILESTONES = frozenset({"M0", "M1", "M2", "M3", "M3b", "M4", "M5", "M6", "M6b", "M7"})

# The tools the gate allows that had no profile file when the grandfather list was made. knight run refuses each of
# them until the milestone that builds its lane takes its grandfathered key off. Names leave this set; none joins it.
GRANDFATHER_CEILING = frozenset({"garak", "pyrit", "mcp-scan", "metasploit"})

# Decision D9 (policy/gate.rego d9_signed_only): exploit class work in lane web runs only on its own signed approval
# when the catalog lists data_change or credential_use for it, in the tool's never_auto or the profile's
# profile_never_auto row. A runnable web exploit profile that lists neither would run unsigned at the autonomous
# level, so check_catalog refuses it unless this list names it, as tool/profile (the tool alone
# when it has no profiles map), with a line saying why it may. Empty today: zap/active lists data_change. A profile the
# catalog lists under disguised_profiles is not asked: the gate holds it to its own signature by that mark.
WEB_EXPLOIT_UNSIGNED: dict[str, str] = {}


# Capabilities no profile may add and no tool may be allowed (decision 0007). The one capture container gets
# NET_RAW from the harness and never from its profile (src/knight/container.py CAPTURE_CAPABILITY). The guard's own
# `NET_ADMIN` and `NET_RAW` (src/knight/guard.py) are outside this rule. `SETUID` and `SETGID` would let a tool
# change its user, and so become the credential broker's, whose sockets alone a brokered call's guard lets out (GA-297).
NEVER_CAPS = frozenset({"NET_ADMIN", "NET_RAW", "SYS_ADMIN", "SETUID", "SETGID"})
# A key reaches a tool only through its broker or once on its standard input. The owner's rule is "Never
# environment, files in the container, argv or image config", so no profile or catalog key may name one of these, no
# argument slot and no image ENV may name a key (check_key_delivery).
KEY_RULE = "a key reaches a tool only through its broker or once on its standard input (GA-297)"
KEY_PLACES = frozenset({"env", "environment", "key_file"})
# Decision 0043 item 11's stdin key frame is a fallback for a tool that does not speak HTTP. It is allowed
# on two profiles of tools that do (the decision's note of 2026-11-23): the audience file and the call_token file. The
# sign-in profile joins them, which takes a lab test account's sealed password on its standard input; the swap, swaplist
# and seed profiles take two, the owner's and the actor's, and the upgrade profile takes one.
# So does the invoke-atomic run profile, which takes a test account's SSH
# key so, and the caldera-import import profile, which takes a caldera_key account's
# API key so. jwt_tool's offline profile joins too: it reads the token from its live profile's slot and runs
# with no network. So do the two github-org profiles, Knight's own reader of a GitHub
# organization, which take a cloud_token account's token so. check_key_delivery refuses
# credential_delivery on every other profile of every lane.
# Knight adds its signed-in workflow map and that map's variant, which take
# the account's frame and then the call's key.
# src/knight/toolkey.py PROFILES and src/knight/accounts.py PROFILES together are the same list, held equal by
# tests/test_profile.py.
STDIN_KEY_PROFILES = ("profiles/cloud-audit/github-org.repositories.yaml", "profiles/cloud-audit/github-org.settings.yaml",
                      "profiles/emulate/caldera-import.import.yaml", "profiles/emulate/invoke-atomic.run.yaml",
                      "profiles/identity/jwt_tool.live.yaml", "profiles/identity/jwt_tool.offline.yaml",
                      "profiles/mcp/mcp-call.call_token.yaml", "profiles/mcp/mcp-fuzz.audience.yaml",
                      "profiles/web/signin.account.yaml", "profiles/web/signin.swap.yaml", "profiles/web/signin.seed.yaml",
                      "profiles/web/signin.swaplist.yaml", "profiles/web/signin.upgrade.yaml", "profiles/web/playwright.workflow.yaml",
                      "profiles/web/playwright.variant.yaml")
STDIN_KEY_RULE = ("names credential_delivery, which among all profiles, of every lane, only "
                  f"{' and '.join(STDIN_KEY_PROFILES)} may name (decision 0043, note of 2026-11-23)")
# An obtained value (src/knight/toolkey.py open_obtained) reaches one profile alone, the confirm
# profile, on its standard input. A profile takes an obtain slot on standard input when it names the stdin key delivery,
# by either key profile.py reads it from (credential_delivery or reads_key_once, whatever the value), beside an
# obtain_ref input. check_key_delivery refuses that on every profile but this one, in any lane, lets this one name the
# delivery beside STDIN_KEY_PROFILES only while it takes an obtain input, and refuses a pin that names
# more than one. toolkey.CONFIRM_PROFILE is this file's id, held equal by tests/test_toolkey.py.
OBTAIN_KEY_PROFILES = ("profiles/web/confirm.bearer.yaml",)
OBTAIN_KEY_RULE = ("takes an obtain slot on standard input, naming a key delivery beside an obtain_ref input, which only "
                   f"{' and '.join(OBTAIN_KEY_PROFILES)} may")
DELIVERY_KEYS = ("credential_delivery", "reads_key_once")
KEY_WORDS = frozenset({"KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "CREDENTIALS"})
CAP_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
# The isolation classes a catalog entry's isolation_min may name, weakest first (src/knight/profile.py ISOLATION_CLASSES).
ISOLATION_CLASSES = ("runc", "gvisor", "vm")
# The harness's cap on a tool's output (src/knight/container.py MAX_OUTPUT), the ceiling on a catalog entry's
# max_output_mb. The repo-checks job installs no runtime, so the checker cannot import knight.container and reads the
# value from the module's source instead of typing it.
CONTAINER_MODULE = Path(__file__).resolve().parent.parent / "src/knight/container.py"
MIB = 1024 * 1024


def _whole(node: ast.AST) -> int:
    """A whole-number constant, or a product or power of them, as MAX_OUTPUT is written."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return _whole(node.left) * _whole(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
        return int(_whole(node.left) ** _whole(node.right))
    raise ValueError(f"{CONTAINER_MODULE.name}: MAX_OUTPUT must be a product of whole numbers")


def _binds_max_output(node: ast.stmt) -> bool:
    """Whether a top-level statement binds a name that is exactly MAX_OUTPUT: an assignment, an annotated one with a
    value, or an augmented one."""
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, ast.AugAssign) or (isinstance(node, ast.AnnAssign) and node.value is not None):
        targets = [node.target]
    else:
        return False
    return any(isinstance(t, ast.Name) and t.id == "MAX_OUTPUT" for t in targets)


def max_output_mb() -> int:
    """container.MAX_OUTPUT in MiB, read from the module's source, with or without a type annotation.

    Python keeps a module constant's last binding, so the value is read only when exactly one top-level statement binds
    it, by an assignment; a second binding of any kind, or an augmented one alone, stops the checker with its name.
    """
    tree = ast.parse(CONTAINER_MODULE.read_text(encoding="utf-8"), filename=str(CONTAINER_MODULE))
    bound = [node for node in tree.body if _binds_max_output(node)]
    if not bound:
        raise ValueError(f"{CONTAINER_MODULE.name}: no MAX_OUTPUT assignment")
    node = bound[0]
    if len(bound) > 1 or not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
        lines = ", ".join(str(b.lineno) for b in bound)
        where = f"lines {lines}" if len(bound) > 1 else f"line {lines}"
        raise ValueError(f"{CONTAINER_MODULE.name}: MAX_OUTPUT must be bound once, by an assignment; it is bound on {where}")
    return _whole(node.value) // MIB


# The lane and tool whose list scan looks a lab name up for every profile with no resolve step of its own
# (src/knight/binding.py RESOLVER). Its resolve container runs only under runc (run.resolve), so the tool and its
# profile file stay runc.
RESOLVER = ("scout", "nmap")
RESOLVES = "looks lab names up for every profile with no resolve step of its own, in a resolve container that runs only under runc"


def _cap(name: str) -> str:
    """A capability name as Docker reads it: upper case, without the CAP_ prefix (Moby daemon/pkg/oci/caps/utils.go)."""
    return name.upper().removeprefix("CAP_")


def _caps_allowed(t: dict) -> list[str] | None:
    """A tool's capabilities_allowed, empty when absent, or None when it is not a list of strings."""
    allowed = t.get("capabilities_allowed", [])
    if not isinstance(allowed, list) or not all(isinstance(c, str) for c in allowed):
        return None
    return allowed


def _no_profile(name: str, lane: str) -> str:
    """The one message for a runnable tool with no profile file in a lane, named as profile.load looks for it."""
    return (f"catalog: {name} has no profile file in lane {lane} (profiles/{lane}/{name}.yaml or "
            f"profiles/{lane}/{name}.<profile>.yaml); knight run refuses it until it has one")


def _web_exploit_unsigned(name: str, profile: str) -> str:
    """The one message for a runnable web exploit profile the gate's decision D9 rule would leave unsigned."""
    return (f"catalog: {name}{'/' + profile if profile else ''} is exploit class in lane web, and neither the tool's "
            "never_auto nor its profile_never_auto row lists data_change or credential_use, so the gate's decision D9 rule "
            "leaves it free to run unsigned at the autonomous level; list the effect it has, or name it in "
            "WEB_EXPLOIT_UNSIGNED in scripts/check_repo.py with a reason")


def _web_exploit_profiles(t: dict) -> list[str]:
    """The profiles of a catalog tool the gate classes exploit, as policy/gate.rego catalog_class reads them: each
    profile of its profiles map classed exploit, or, with no map, the empty profile when the tool's own class is."""
    profiles = t.get("profiles")
    if isinstance(profiles, dict) and profiles:
        return [str(p) for p, cls in profiles.items() if cls == "exploit"]
    return [""] if t["class"] == "exploit" else []


def _re_bar(errors: list[str], name: str, known: tuple[str, ...]) -> None:
    """A runnable tool in lane re needs a policy test that allows it there and a lab fixture, beside the profile file
    every runnable tool needs.

    The policy test is a rule named test_re_allows_<tool>, so a test that only names the tool, as a refusal does,
    does not count.
    """
    rule = "test_re_allows_" + name.replace("-", "_")
    head = re.compile(rf"^{re.escape(rule)}(?![A-Za-z0-9_])", re.MULTILINE)
    if not any(head.search((ROOT / f).read_text(encoding="utf-8")) for f in tracked.match(known, "policy/*_test.rego")):
        errors.append(f"catalog: {name} runs in lane re, so a tracked policy/*_test.rego needs a rule named {rule}")
    if not any(n.startswith(f"tests/fixtures/{name}/") for n in known):
        errors.append(f"catalog: {name} runs in lane re, so it needs a lab fixture: a tracked file under tests/fixtures/{name}/")


# A plain mapping key the catalog may write: a name, which OPA and Python's YAML reader both keep as the text written,
# save true, false and null, which _GateReader refuses as keys that are not text. Any other key is quoted. The same
# pattern as tools.PLAIN_KEY; a test holds the two equal.
PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


class _GateReader(yaml.SafeLoader):
    """PyYAML's safe loader with OPA's booleans: only true and false, in lower, title or upper case. yaml.safe_load
    follows YAML 1.1 and also takes yes, no, on and off as booleans, and OPA, which loads catalog/tools.yaml itself for
    the gate, reads those as text. OPA reads a plain key as YAML resolves it and then writes that value as text: 1 is
    the key "1", and 1e3, which PyYAML keeps as the text "1e3", is the key "1000". So it raises _KeyNotText for a
    mapping key YAML reads as other than text (1, true, ~, 1.5, a date, a list), _KeyNotName for a plain key that is
    not a name (PLAIN_KEY), since OPA's YAML library resolves some of those as numbers (1e3, 0o17, 1.5e2, 08) where
    PyYAML keeps the text, and _KeyRepeated for a key its mapping already holds, as tools.CatalogReader refuses all
    three."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        seen: list = []
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise _KeyNotText(key_node.start_mark.line + 1)
            if isinstance(key_node, yaml.ScalarNode) and key_node.style is None and not PLAIN_KEY.fullmatch(key):
                raise _KeyNotName(key_node.start_mark.line + 1)
            if key in seen:
                raise _KeyRepeated(key_node.start_mark.line + 1)
            seen.append(key)
        return super().construct_mapping(node, deep=deep)


class _KeyRepeated(Exception):
    """A mapping of the catalog that holds a key twice; the argument is the line of the second."""


class _KeyNotText(Exception):
    """A mapping key of the catalog that YAML reads as other than text; the argument is its line."""


class _KeyNotName(Exception):
    """A plain mapping key of the catalog that PLAIN_KEY does not match; the argument is its line."""


_GateReader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:bool"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_GateReader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))


def _readers_disagree(errors: list[str], where: str, python: object, gate: object) -> None:
    """One error for each value under `where` that yaml.safe_load reads as a boolean and OPA reads as text, for each
    mapping key the two read as a different type or value, and for each mapping whose key count differs between them.

    Both readers keep a mapping's keys in the order written, so when the counts agree the keys pair by position. Python's
    reader can only take more keys as one (yes, on and true are all True to it), so when the counts differ the keys no
    longer pair, and only the keys both hold alike are walked further."""
    if isinstance(python, dict) and isinstance(gate, dict):
        name = where or "catalog"
        if len(python) != len(gate):
            unheld = [str(g) for g in gate if not any(type(p) is type(g) and p == g for p in python)]
            errors.append(f"catalog: {name} holds {len(gate)} keys to OPA, which loads the catalog for the gate, and {len(python)} to Python's YAML reader, which takes some of them as one key; Python's reader holds none of {', '.join(unheld)} as written; write each key as text both read alike, quoted if need be")
            pairs = [(p, g) for g in gate for p in python if type(p) is type(g) and p == g]
        else:
            pairs = list(zip(python, gate, strict=True))
        for p, g in pairs:
            if type(p) is not type(g) or p != g:
                errors.append(f"catalog: {name} has a key written {g}, which Python's YAML reader takes as {p!r} and OPA, which loads the catalog for the gate, takes as {g!r}; write the key as text both read alike, quoted if need be")
                continue
            _readers_disagree(errors, f"{where}.{g}" if where else str(g), python[p], gate[g])
    elif isinstance(python, list) and isinstance(gate, list):
        for i, (p, g) in enumerate(zip(python, gate, strict=True)):
            _readers_disagree(errors, f"{where}[{i}]", p, g)
    elif isinstance(python, bool) and isinstance(gate, str):
        errors.append(f"catalog: {where} is written {gate}, which Python's YAML reader takes as a boolean and OPA, which loads the catalog for the gate, takes as text; write true or false")


def _written_tags(text: str) -> list[str]:
    """One error for each node of `text` written with an explicit tag, such as `!!bool yes`, `!!str x` or `!custom x`.
    A tag skips the implicit resolver, so _GateReader cannot hold such a node to OPA's reading: OPA may read it as
    other text or refuse to load the file. The parser reports the tag resolved: !!bool as tag:yaml.org,2002:bool, a
    local tag such as !custom as written, and None when there is none."""
    return [f"catalog: catalog/tools.yaml line {event.start_mark.line + 1 if event.start_mark else '?'} writes the tag {event.tag}; OPA, which loads the catalog for the gate, can read a tagged value otherwise than Python's YAML reader or refuse the file, so write it with no tag"
            for event in yaml.parse(text, Loader=_GateReader)
            if isinstance(event, (yaml.ScalarEvent, yaml.CollectionStartEvent)) and event.tag is not None]


def _written_merges(text: str) -> list[str]:
    """One error for each YAML merge key (<<), anchor (&name) and alias (*name) written in `text`. OPA keeps the first of
    two merged values and Python's YAML reader the last, and both of Python's readers here merge alike, so comparing
    them cannot find such a value. An anchor and an alias are refused as well: the catalog needs neither, and without an
    anchor no merge can repeat a node. tools.CatalogReader refuses a merge key on the run path."""
    rest = "OPA, which loads the catalog for the gate, need not read an anchored node as Python's YAML reader does, so write the value out where it is used"
    found = []
    for event in yaml.parse(text, Loader=_GateReader):
        line = event.start_mark.line + 1 if event.start_mark else "?"
        if isinstance(event, yaml.AliasEvent):
            found.append(f"catalog: catalog/tools.yaml line {line} writes the alias *{event.anchor}; {rest}")
        elif isinstance(event, (yaml.ScalarEvent, yaml.CollectionStartEvent)) and event.anchor is not None:
            found.append(f"catalog: catalog/tools.yaml line {line} writes the anchor &{event.anchor}; {rest}")
        if isinstance(event, yaml.ScalarEvent) and event.style is None and event.value == "<<":
            found.append(f"catalog: catalog/tools.yaml line {line} writes a YAML merge key (<<); OPA, which loads the catalog for the gate, keeps the first of two merged values and Python's YAML reader the last, so write each key out")
    return found


# The one extra build folder each listed in_house tool may name beside its code folder:
# api-map's browser profile builds from the browser image folder, containers/browser/, so its one row, its
# status, the graph's channel, the reader rule and admission's refusal stay keyed on api-map. A closed list, never a
# general permission: any other in_house tool naming another folder, or api-map naming any folder but this one, is
# still refused as not its code folder.
IN_HOUSE_EXTRA_BUILDS = frozenset({("api-map", "browser")})


def _short_folder(value: object) -> bool:
    """Whether a catalog tool's `wrapper` or `code` is the short name of a build folder that stands in its place."""
    name = value.rstrip("/") if isinstance(value, str) else ""
    return layout.NAME.fullmatch(name) is not None and layout.folder(name, ROOT).is_dir()


def check_catalog(errors: list[str], warnings: list[str], strict: bool) -> None:
    text = (ROOT / "catalog/tools.yaml").read_text()
    # A tagged node is refused before the catalog is read, since a tag such as !custom stops the reader itself, and so
    # are a merge key, an anchor and an alias, since the two Python readers compared below merge alike.
    tagged = _written_tags(text) + _written_merges(text)
    if tagged:
        errors.extend(tagged)
        return
    # The checks below read the catalog as the gate does, so a value only Python takes as a boolean fails them as well.
    try:
        loader = _GateReader(text)  # a SafeLoader subclass, driven by hand as facts.py does, so no yaml.load call
        try:
            data = loader.get_single_data()["catalog"]
        finally:
            loader.dispose()
    except _KeyRepeated as exc:
        errors.append(f"catalog: catalog/tools.yaml line {exc.args[0]} repeats a key its mapping already holds; OPA, which loads the catalog for the gate, and Python's YAML reader need not keep the same one, so write each key once")
        return
    except _KeyNotText as exc:
        errors.append(f"catalog: catalog/tools.yaml line {exc.args[0]} writes a mapping key YAML reads as other than text; OPA, which loads the catalog for the gate, reads every key as text, so the gate and Python's YAML reader need not hold the same keys; quote the key")
        return
    except _KeyNotName as exc:
        errors.append(f"catalog: catalog/tools.yaml line {exc.args[0]} writes a plain mapping key that is not a name of letters, digits, _ and - starting with a letter or _; OPA, which loads the catalog for the gate, reads a plain key as YAML resolves it, a number for some that Python's YAML reader keeps as text, and then writes that value as text, so the two need not hold the same keys; quote the key")
        return
    _readers_disagree(errors, "", yaml.safe_load(text)["catalog"], data)
    every = data["review_every_days"]
    today = dt.date.today()
    required = {"lanes", "class", "status", "origin", "license", "upstream", "last_reviewed"}
    classes = {"recon", "scan", "analyze", "verify", "exploit", "capture"}
    statuses = {"current", "deprecated", "proposed", "retired"}
    tool_docs = " ".join(p.read_text(encoding="utf-8").lower() for p in under(ROOT / "docs/tools", "*.md"))
    known = tracked.files(ROOT)
    browsers = {layout.short(folder) or folder for folder in browser_folders(ROOT)}  # by the name a profile's build gives
    lanes: set[str] = set()
    data_tools = data["tools"]
    for name, t in data_tools.items():
        missing = required - t.keys()
        if missing:
            errors.append(f"catalog: {name} missing {sorted(missing)}")
            continue
        lanes.update(t["lanes"])
        if t["class"] not in classes:
            errors.append(f"catalog: {name} has unknown class {t['class']}")
        for profile, cls in (t.get("profiles") or {}).items():
            if cls not in classes:
                errors.append(f"catalog: {name} profile {profile} has unknown class {cls}")
        if t["status"] not in statuses:
            errors.append(f"catalog: {name} has unknown status {t['status']}")
        # Where the tool comes from, so nobody mistakes someone else's code for Knight's or the reverse.
        if t["origin"] not in ("third_party", "in_house"):
            errors.append(f"catalog: {name} origin must be third_party or in_house, not {t['origin']}")
        elif (t["origin"] == "in_house") != (str(t["upstream"]).rstrip("/") == "https://github.com/ET-sec/knight"):
            errors.append(f"catalog: {name} origin {t['origin']} does not agree with upstream {t['upstream']}: in_house tools point upstream at github.com/ET-sec/knight, third_party tools at their own repository")
        wrapper = t.get("wrapper")
        if wrapper is not None and (t["origin"] != "third_party" or not _short_folder(wrapper)):
            errors.append(f"catalog: {name} wrapper {wrapper} must be an existing folder around a third_party tool")
        # Further images Knight builds around the same tool (containers/zap-active/ beside containers/zap/): plain folders, held to the
        # wrapper folder's lock by check_extra_builds.
        extras = t.get("extra_builds")
        if extras is not None and (t["origin"] != "third_party" or not wrapper or not isinstance(extras, list) or not extras
                                   or not all(isinstance(e, str) and supply.FOLDER.fullmatch(e) and layout.folder(e, ROOT).is_dir() for e in extras)):
            errors.append(f"catalog: {name} extra_builds {extras} must list existing folders, each a second image Knight builds around a third_party tool's wrapper")
        # A tool that runs in the image another tool's wrapper folder builds has no folder, lock or trust row of its own.
        if "image_of" in t:
            owner = data_tools.get(t["image_of"]) if isinstance(t["image_of"], str) else None
            if wrapper is not None or t["origin"] != "third_party" or not isinstance(owner, dict) or not owner.get("wrapper"):
                errors.append(f"catalog: {name} image_of {t['image_of']!r} must name another third_party tool that has a wrapper folder, on a tool that has none")
        code = t.get("code")
        if code is not None and (t["origin"] != "in_house" or not _short_folder(code)):
            errors.append(f"catalog: {name} code {code} must be an existing folder holding an in_house tool's code")
        if "osint" in t["lanes"] or "osint" in t:
            check_osint_source(errors, name, t)
        # The gate holds an ai lane call to an endpoint_bound tool to a model endpoint the signed scope lists, and it
        # reads the key only as true and only in the ai lane, so any other value or lane would read as a rule it is not.
        if "endpoint_bound" in t and not (t["endpoint_bound"] is True and "ai" in t["lanes"]):
            errors.append(f"catalog: {name} endpoint_bound must be true on a tool with the ai lane, or left out")
        allowed = _caps_allowed(t)
        if allowed is None:
            errors.append(f"catalog: {name} capabilities_allowed must be a list of capability names")
        for cap in allowed or []:
            if _cap(cap) == "ALL" or _cap(cap) in NEVER_CAPS:
                errors.append(f"catalog: {name} capabilities_allowed names {_cap(cap)}, which no tool may be allowed (decision 0007)")
            elif cap != _cap(cap) or not CAP_NAME.fullmatch(cap):
                errors.append(f"catalog: {name} capabilities_allowed names {cap}; write each name as Docker reads it, upper case without CAP_ ({_cap(cap)})")
        # The gate ranks these three classes and refuses every call to a tool whose minimum is none of them.
        # A class above runc is a floor only where something judges it: the osint lane runs every source under runc and
        # the gate judges no class for an osint call, and the lab-name resolver's lookup always runs under runc.
        minimum = t.get("isolation_min", "runc")
        if not (isinstance(minimum, str) and minimum in ISOLATION_CLASSES):
            errors.append(f"catalog: {name} isolation_min {minimum!r} must be one of runc, gvisor and vm")
        elif minimum != "runc" and ("osint" in t["lanes"] or "osint" in t):
            errors.append(f"catalog: {name} is an osint source, and the osint lane runs every source under runc, so its isolation_min must be runc, not {minimum}")
        elif minimum != "runc" and name == RESOLVER[1]:
            errors.append(f"catalog: {name} {RESOLVES}, so its isolation_min must be runc, not {minimum}")
        # The most stdout Knight keeps of a call to the tool; binding.members refuses the same values, so a call is
        # refused before the gate.
        if "max_output_mb" in t:
            most, cap = t["max_output_mb"], max_output_mb()
            if isinstance(most, bool) or not isinstance(most, int) or not 1 <= most <= cap:
                errors.append(f"catalog: {name} max_output_mb {most!r} must be a whole number of MiB from 1 to {cap}")
        # The gate runs a profile listed under browser_profiles only on knight-net, in the web lane.
        # The list names the tool's own profiles, at least one. The gate reads a key that is present and null,
        # as `browser_profiles:` with nothing after it is, as no mark at all, so an emptied mark has its own reason.
        browser_marks = t.get("browser_profiles")
        if "browser_profiles" in t and browser_marks is None:
            errors.append(f"catalog: {name} browser_profiles is present and null, which the gate reads as no mark at all; "
                          "list the tool's browser profiles under it or remove the key")
        elif "browser_profiles" in t and not (isinstance(browser_marks, list) and browser_marks
                                            and all(isinstance(p, str) for p in browser_marks)
                                            and set(browser_marks) <= set(t.get("profiles") or {})):
            errors.append(f"catalog: {name} browser_profiles must be a non-empty list of profiles the tool's profiles map names")
        browser_set = {p for p in browser_marks if isinstance(p, str)} if isinstance(browser_marks, list) else set()
        # A profile listed under disguised_profiles drives a browser made to look like a person's. The gate
        # holds a call to one to its own signed approval and the parser writes `disguised` from the mark, so the mark
        # lists browser profiles of the tool alone (the gate's knight-net rule reads the browser mark), each exploit
        # class, and an emptied mark has its own reason.
        disguised = t.get("disguised_profiles")
        if "disguised_profiles" in t and disguised is None:
            errors.append(f"catalog: {name} disguised_profiles is present and null, which reads as no mark at all; "
                          "list the tool's disguised profiles under it or remove the key")
        elif "disguised_profiles" in t and not (isinstance(disguised, list) and disguised
                                               and all(isinstance(p, str) for p in disguised)
                                               and set(disguised) <= browser_set):
            errors.append(f"catalog: {name} disguised_profiles must be a non-empty list of profiles the tool's browser_profiles lists")
        elif "disguised_profiles" in t:
            for p in disguised:
                cls = (t.get("profiles") or {}).get(p)
                if cls != "exploit":
                    errors.append(f"catalog: {name} disguised_profiles names {p}, which the tool's profiles map classes {cls}; "
                                  "a disguised profile is exploit class, so it never runs without an approval")
        # A profile file's class and build folder must agree with the catalog: the gate classes from the catalog,
        # the harness reads the file (the rootless rule, the image), and the two must never drift.
        for lane in t["lanes"]:
            for f in [ROOT / n for n in tracked.match(known, f"profiles/{lane}/{name}.yaml") + tracked.match(known, f"profiles/{lane}/{name}.*.yaml")]:
                data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
                cp = data.get("catalog_profile")
                want = (t.get("profiles") or {}).get(cp) if cp else t["class"]
                if data.get("class") != want:
                    errors.append(f"catalog: {f.relative_to(ROOT)} has class {data.get('class')}, the catalog says {want}")
                if (lane, name) == RESOLVER and f.name == f"{name}.yaml" and data.get("isolation", "runc") != "runc":
                    errors.append(f"catalog: {f.relative_to(ROOT)} {RESOLVES}, so its isolation must be runc, not {data.get('isolation')!r}")
                # The gate reads single_port from the catalog and the harness reads egress_port from the file; they must agree.
                if ("egress_port" in data) != (cp is not None and cp in (t.get("single_port") or [])):
                    errors.append(f"catalog: {f.relative_to(ROOT)} egress_port and {name}'s single_port list disagree; a one-port profile needs both, any other profile neither")
                # A third-party tool's image is built from its wrapper folder or one of its extra_builds, an in-house
                # tool's from its code folder or the one extra folder IN_HOUSE_EXTRA_BUILDS lists for it.
                key = "code" if t["origin"] == "in_house" else "wrapper"
                shared = data_tools.get(t["image_of"]) if isinstance(t.get("image_of"), str) else None  # the tool whose image this one runs in
                built = {str((shared or t).get(key, "")).rstrip("/")} | ({str(e) for e in extras} if key == "wrapper" and isinstance(extras, list) else set())
                if key == "code":
                    built |= {folder for tool, folder in IN_HOUSE_EXTRA_BUILDS if tool == name}
                if "build" in data and data["build"] not in built:
                    errors.append(f"catalog: {f.relative_to(ROOT)} builds {layout.place(str(data['build']))}/, which is not {name}'s {key} folder")
                # A profile that builds a browser image folder is marked, and a marked one builds from such a folder, so
                # the gate's daemon rule knows every browser: a new one without the mark fails here, not in the gate.
                build = str(data["build"]).rstrip("/") if "build" in data else None
                is_marked = isinstance(cp, str) and cp in browser_set
                if build in browsers and cp is None:
                    errors.append(f"catalog: {f.relative_to(ROOT)} builds {layout.place(build)}/, a browser image folder, so it needs a catalog_profile "
                                  f"that {name}'s browser_profiles lists; the gate runs a browser only on knight-net, in the web lane")
                elif build in browsers and not is_marked:
                    errors.append(f"catalog: {f.relative_to(ROOT)} builds {layout.place(build)}/, a browser image folder, so {name}'s browser_profiles "
                                  f"must list its catalog profile {cp}; the gate runs a browser only on knight-net, in the web lane")
                elif is_marked and build not in browsers:
                    folders = ", ".join(f"{layout.place(b)}/" for b in sorted(browsers)) or "none in this tree"
                    errors.append(f"catalog: {f.relative_to(ROOT)} builds {f'{layout.place(build)}/' if build else 'no folder'} as {name}'s browser profile "
                                  f"{cp}, and a browser profile builds from a browser image folder ({folders})")
        # Every runnable profile has its own file, named for the catalog profile, so the command that runs is the one the gate classed.
        single = t.get("single_port", [])
        if not isinstance(single, list) or not set(single) <= set(t.get("profiles") or {}):
            errors.append(f"catalog: {name} single_port must list profiles the tool's profiles map names")
        # The families a module check's profile may ask about are a closed set, and every Metasploit profile names its own: the gate's
        # rule holds a profile the catalog lists here, so one left out would pass it unasked.
        if "module_families" in t or name == "metasploit":
            asked = t.get("module_families")
            if not (isinstance(asked, dict) and asked and set(asked) == set(t.get("profiles") or {}) and all(
                    isinstance(f, list) and f and all(isinstance(one, str) for one in f) and len(set(f)) == len(f) and set(f) <= set(emulate_screen.MODULE_FAMILIES) for f in asked.values())):
                errors.append(f"catalog: {name} module_families must map every profile of the tool to a list of the "
                              f"families of emulate_screen.MODULE_FAMILIES, each once: {', '.join(emulate_screen.MODULE_FAMILIES)}")
        # A staging-only tool says why, and a profiles list under it names only the tool's own profiles, at least one.
        # The gate judges an osint call through osint_checks, which hold no staging rule, so the key on a tool whose
        # lanes are osint only would cover nothing.
        if "staging_only" in t:
            marker = t["staging_only"]
            if set(t["lanes"]) == {"osint"}:
                errors.append(f"catalog: {name} staging_only marks a tool whose lanes are osint only, and the gate judges an osint call on a subject, never on a target the scope marks staging, so the key would cover nothing; take it off")
            if not isinstance(marker, dict):
                errors.append(f"catalog: {name} staging_only must be a mapping with a reason and an optional profiles list")
            else:
                extra = sorted(str(k) for k in marker if k not in ("reason", "profiles"))
                if extra:
                    errors.append(f"catalog: {name} staging_only takes only reason and profiles, not {extra}")
                reason = marker.get("reason")
                if not isinstance(reason, str) or not reason.strip():
                    errors.append(f"catalog: {name} staging_only needs a reason: a line of text saying why the tool runs only against staging")
                marked = marker.get("profiles")
                if "profiles" in marker and not (isinstance(marked, list) and marked and all(isinstance(p, str) for p in marked)
                                                 and set(marked) <= set(t.get("profiles") or {})):
                    errors.append(f"catalog: {name} staging_only profiles must be a non-empty list of profiles the tool's profiles map names")
        # A profile listed under proposed_profiles waits for its live test: the gate refuses it. An emptied or null mark
        # would read as no mark, so it is an error, and so is a name the tool does not have.
        waiting = t.get("proposed_profiles")
        if "proposed_profiles" in t and not (isinstance(waiting, list) and waiting and all(isinstance(p, str) for p in waiting)
                                             and set(waiting) <= set(t.get("profiles") or {})):
            errors.append(f"catalog: {name} proposed_profiles must be a non-empty list of profiles the tool's profiles map names; remove the key when none waits")
        # A profile listed under planned_profiles is classed for the gate but has no file yet, and must not have one.
        planned = t.get("planned_profiles", [])
        if not isinstance(planned, list) or not set(planned) <= set(t.get("profiles") or {}):
            errors.append(f"catalog: {name} planned_profiles must list profiles the tool's profiles map names")
            planned = []
        # A grandfathered tool runs in the gate but knight run refuses it (tools.py, run.py); the list only shrinks.
        until = t.get("grandfathered")
        if until is not None:
            if name not in GRANDFATHER_CEILING:
                errors.append(f"catalog: {name} is grandfathered but is not on the grandfather ceiling in scripts/check_repo.py; the list only shrinks, so give the tool a profile file instead")
            if t["status"] not in RUNNABLE:
                errors.append(f"catalog: {name} is grandfathered but has status {t['status']}; the list holds only tools the gate allows, so take the key off")
            if until not in MILESTONES:
                errors.append(f"catalog: {name} is grandfathered until {until}, which is not a milestone in docs/roadmap.md ({', '.join(sorted(MILESTONES))})")
        if t["status"] in RUNNABLE and "re" in t["lanes"]:
            _re_bar(errors, name, known)
        if t["status"] in RUNNABLE:
            for lane in t["lanes"]:
                if not t.get("profiles"):
                    # A call with no catalog profile loads profiles/<lane>/<tool>.yaml (profile.load).
                    if until is None and f"profiles/{lane}/{name}.yaml" not in known:
                        errors.append(_no_profile(name, lane))
                    continue
                if until is None and not tracked.match(known, f"profiles/{lane}/{name}.*.yaml"):
                    errors.append(_no_profile(name, lane))
                    continue
                for profile in t["profiles"]:
                    f = ROOT / "profiles" / lane / f"{name}.{profile}.yaml"
                    if profile in planned:
                        if f.relative_to(ROOT).as_posix() in known:
                            errors.append(f"catalog: {name} profile {profile} is planned but {f.relative_to(ROOT)} exists; take it off planned_profiles")
                        continue
                    if until is None and f.relative_to(ROOT).as_posix() not in known:
                        errors.append(f"catalog: {name} profile {profile} has no file {f.relative_to(ROOT)}; add it, or remove the profile from the catalog")
        # Effects the gate reads; a misspelled one would silently cover nothing.
        effect_lists = [("never_auto", t.get("never_auto", []))]
        per_profile = t.get("profile_never_auto", {})
        if not isinstance(per_profile, dict):
            errors.append(f"catalog: {name} profile_never_auto must map profile names to lists")
            per_profile = {}
        for profile, effects in per_profile.items():
            if profile not in (t.get("profiles") or {}):
                errors.append(f"catalog: {name} profile_never_auto names unknown profile {profile}")
            effect_lists.append((f"profile_never_auto.{profile}", effects))
        for where, effects in effect_lists:
            if not isinstance(effects, list) or not effects and where != "never_auto":
                errors.append(f"catalog: {name} {where} must be a non-empty list")
                continue
            for effect in effects:
                if effect not in NEVER_AUTO_EFFECTS:
                    errors.append(f"catalog: {name} {where} has unknown effect {effect}")
        # Decision D9 holds a runnable web exploit profile to its own signed approval only through the effects the
        # catalog lists for it, read as the gate's call_effects reads them: the tool's never_auto and the profile's row.
        # A profile under a well-formed disguised_profiles mark is signed-only by that mark alone, whatever its effects (the
        # gate's signed_only and disguised_call), and no plan or batch runs it, so it needs no effect it does not have. The gate's
        # own tests hold that (policy/gate_stealth_test.rego test_a_disguised_call_is_signed_only_at_every_level and
        # test_a_disguised_profile_of_any_class_is_signed_only_at_every_level); without them this check may not take the mark.
        if t["status"] in RUNNABLE and "web" in t["lanes"]:
            held = disguised if isinstance(disguised, list) else []
            for profile in [p for p in _web_exploit_profiles(t) if p not in held]:
                listed = [e for effects in (t.get("never_auto", []), per_profile.get(profile, []))
                          if isinstance(effects, list) for e in effects]
                key = f"{name}/{profile}" if profile else name
                if not any(e in ("data_change", "credential_use") for e in listed) and key not in WEB_EXPLOIT_UNSIGNED:
                    errors.append(_web_exploit_unsigned(name, profile))
        age = (today - t["last_reviewed"]).days
        if age > every:
            msg = f"catalog: {name} last reviewed {age} days ago (limit {every})"
            (errors if strict else warnings).append(msg)
        if tool_docs and name.replace("_", " ") not in tool_docs and name not in tool_docs:
            warnings.append(f"catalog: {name} is not described in docs/tools/")
    for key, reason in WEB_EXPLOIT_UNSIGNED.items():
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"catalog: WEB_EXPLOIT_UNSIGNED in scripts/check_repo.py names {key} with no reason; give each "
                          "entry a line of text saying why the profile may run without a signed approval of its own")
    check_lane_index(errors, lanes)


def check_profiles(errors: list[str]) -> None:
    """Every tracked profile file is for a catalog tool in one of its lanes and adds only the capabilities the
    catalog allows that tool, never `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN`, `SETUID`, `SETGID` or `ALL`, and a profile
    whose tool is handed a key, by a broker map or `credential_delivery`, adds none at all.

    The harness passes each name in a profile's capabilities to Docker as its own --cap-add (src/knight/container.py),
    and Docker upper-cases it and adds CAP_, so every spelling is read the way Docker reads it.
    """
    tools = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text())["catalog"]["tools"]
    for f in under(ROOT / "profiles", "*/*.yaml"):
        at = f.relative_to(ROOT).as_posix()
        lane = f.parent.name
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        name = data.get("tool") if isinstance(data, dict) else None
        t = tools.get(name) if isinstance(name, str) else None
        if t is None:
            errors.append(f"catalog: {at} is a profile for {name}, which is not in the catalog")
            continue
        if lane not in t.get("lanes", []):
            errors.append(f"catalog: {at} is a profile for {name} in lane {lane}, which the catalog does not list for it")
        caps = data.get("capabilities", [])
        if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
            errors.append(f"catalog: {at} capabilities must be a list of capability names")
            continue
        allowed = {_cap(c) for c in _caps_allowed(t) or []}
        keyed = isinstance(data, dict) and ("broker" in data or "credential_delivery" in data)
        for cap in map(_cap, caps):
            if keyed:
                errors.append(f"catalog: {at} adds {cap}, and a profile whose tool is handed a key, by a broker or on its standard input, adds no capability")
            if cap == "ALL" or cap in NEVER_CAPS:
                errors.append(f"catalog: {at} adds {cap}, which no profile may add (decision 0007; the raw scan and sensor runners come in M6)")
            elif cap not in allowed:
                errors.append(f"catalog: {at} adds {cap}, which is not in {name}'s capabilities_allowed")


# A MITRE ATT&CK technique id, T and four digits, or a sub-technique id with a dot and three more, as the shipped
# profiles spell them (T1046, T1595.002). Profile.attack hands the list to every `call` entry as attack_ids, save an
# emulate call, which takes its test's technique. Both values
# are src/knight/profile.py's, which validate checks a present list with; the repo-checks job installs none of the packages
# that module's imports need, so they are written again here, and tests/test_check_repo_attack.py holds the two equal.
ATTACK_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
MAX_ATTACK_IDS = 16
# A MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) technique id (AML.T0051,
# AML.T0051.001), the most an `atlas` list may name, and the lanes whose profiles may name one: profile.py's three
# values, written again here for the same reason and held equal by the same test file.
ATLAS_ID = re.compile(r"AML\.T[0-9]{4}(\.[0-9]{3})?")
MAX_ATLAS_IDS = 16
ATLAS_LANES = frozenset({"ai", "mcp"})
# The profiles that may name no ATT&CK id (check_attack_ids), each of the analyze class: it reads what is there
# and tries no technique. caldera-import's import reads the client's own Caldera operation,
# and github-org's two read the settings of the client's own GitHub organization and what protects its
# repositories' default branches. Named by path, as STDIN_KEY_PROFILES names its profiles, so a later analyze
# profile is held to the rule until it is named here.
NO_ATTACK_PROFILES = ("profiles/cloud-audit/github-org.repositories.yaml", "profiles/cloud-audit/github-org.settings.yaml",
                      "profiles/emulate/caldera-import.import.yaml")


def _attack_error(at: str, ids: object) -> str | None:
    """The one error for a present `attack` list out of shape, or None for a valid one."""
    if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_ATTACK_IDS:
        return f"profiles: {at} attack must be a list of 1 to {MAX_ATTACK_IDS} technique ids"
    bad = [i for i in ids if not (isinstance(i, str) and ATTACK_ID.fullmatch(i))]
    if bad:
        return f"profiles: {at} attack holds {bad[0]!r}, which is not a technique id such as T1046 or T1595.002"
    twice = next((i for n, i in enumerate(ids) if i in ids[:n]), None)
    if twice is not None:
        return f"profiles: {at} attack names {twice} twice"
    return None


def _atlas_error(at: str, ids: object) -> str | None:
    """The one error for a present `atlas` list out of shape, or None for a valid one. It quotes nothing from the list."""
    if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_ATLAS_IDS:
        return f"profiles: {at} atlas must be a list of 1 to {MAX_ATLAS_IDS} ATLAS technique ids"
    if not all(isinstance(i, str) and ATLAS_ID.fullmatch(i) for i in ids):
        return f"profiles: {at} atlas holds an id that is not an ATLAS technique id such as AML.T0051 or AML.T0051.001"
    if len(set(ids)) != len(ids):
        return f"profiles: {at} atlas names one id twice"
    return None


# The lanes whose profiles read a file and send nothing to anybody, so an ATT&CK or ATLAS id would claim an attempt that
# never happens, and the Joust would look for its detection.
READING_LANES = ("re",)


def check_attack_ids(errors: list[str]) -> None:
    """Every tracked profile names the technique ids its tool tries, by the lane of the folder it sits in.

    A profile outside ATLAS_LANES names them under `attack`: a list of 1 to MAX_ATTACK_IDS strings, each an ATTACK_ID,
    none twice, and names no `atlas` list; a profile of NO_ATTACK_PROFILES whose class is analyze, which tries no
    technique, may leave `attack` out. A profile of the ai or mcp lane, whose prompt injection techniques ATT&CK does
    not name, names them under `attack`, under `atlas` (1 to MAX_ATLAS_IDS ATLAS_IDs, none twice) or both.
    A profile of READING_LANES names neither. One error per rule a profile breaks, naming the file.

    The profile loader refuses a list out of shape and an `atlas` list outside ATLAS_LANES but takes a profile with
    neither list (src/knight/profile.py validate), so this check is what requires one on each shipped profile.
    """
    for f in under(ROOT / "profiles", "*/*.yaml"):
        at = f.relative_to(ROOT).as_posix()
        lane = f.parent.name
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
        if lane in READING_LANES:
            if isinstance(data, dict) and {"attack", "atlas"} & set(data):
                errors.append(f"profiles: {at} names technique ids, and a profile of lane {lane} reads a file and tries none")
            continue
        if not isinstance(data, dict):
            if lane in ATLAS_LANES:
                errors.append(f"profiles: {at} names no technique ids; list the MITRE ATT&CK ids its tool tries under attack, or its MITRE ATLAS ids under atlas")
            else:
                errors.append(f"profiles: {at} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack")
            continue
        if lane not in ATLAS_LANES:
            if "atlas" in data:
                errors.append(f"profiles: {at} names atlas ids, which only an ai or mcp profile may carry; list its MITRE ATT&CK ids under attack")
            if "attack" not in data:
                # A named analyze profile reads what was already run and tries no technique, so it may name none.
                if at not in NO_ATTACK_PROFILES or data.get("class") != "analyze":
                    errors.append(f"profiles: {at} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack")
                continue
            found = _attack_error(at, data["attack"])
            if found:
                errors.append(found)
            continue
        if "attack" not in data and "atlas" not in data:
            errors.append(f"profiles: {at} names no technique ids; list the MITRE ATT&CK ids its tool tries under attack, or its MITRE ATLAS ids under atlas")
            continue
        for found in (_attack_error(at, data["attack"]) if "attack" in data else None,
                      _atlas_error(at, data["atlas"]) if "atlas" in data else None):
            if found:
                errors.append(found)


def _key_places(node: object, at: str = "") -> Iterator[tuple[str, str]]:
    """(key, dotted path) for every mapping key, at any depth of `node`, that names one of KEY_PLACES in any case."""
    if isinstance(node, dict):
        for k, v in node.items():
            here = f"{at}.{k}" if at else str(k)
            if isinstance(k, str) and k.lower() in KEY_PLACES:
                yield k, here
            yield from _key_places(v, here)
    elif isinstance(node, list):
        for n, v in enumerate(node):
            yield from _key_places(v, f"{at}.{n}")


def _names_key(name: str) -> bool:
    """Whether a slot or variable name names a key: one of KEY_WORDS as a whole word between dots, dashes or underscores."""
    return any(word in KEY_WORDS for word in re.split(r"[._-]", name.upper()))


def _takes_obtain_ref(data: dict[str, object]) -> bool:
    """Whether a profile document takes an obtain_ref input: one of that type, or one named obtain, the name
    profile.OBTAIN_INPUT gives the one obtain_ref input a profile may take."""
    inputs = data.get("inputs")
    if not isinstance(inputs, dict):
        return False
    return "obtain" in inputs or any(isinstance(spec, dict) and spec.get("type") == "obtain_ref" for spec in inputs.values())


def check_key_delivery(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No key reaches a tool but through its broker or once on its standard input (GA-297).

    No tracked profile and no catalog tool names env, environment or key_file as a key at any depth, in any case. No
    argument template of a profile holds a slot that names a key, such as {key} or {broker.api_token}, whole or inside
    a word. No profile of any lane names credential_delivery but the profiles of
    STDIN_KEY_PROFILES, by its path under profiles/, and the one of OBTAIN_KEY_PROFILES while it
    takes an obtain_ref input. No profile but that one, in any lane, takes an obtain slot on standard input, and the pin
    names one profile. No ENV of a tracked Dockerfile or Containerfile (scripts/pins.py finds them)
    names a key, in either of its forms, so no image config carries one.
    """
    if len(OBTAIN_KEY_PROFILES) != 1:
        errors.append(f"check_repo: OBTAIN_KEY_PROFILES names {len(OBTAIN_KEY_PROFILES)} profiles, and an obtained value "
                      "opens for one profile alone")
    tools = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text())["catalog"]["tools"]
    for name, t in tools.items():
        for key, path in _key_places(t):
            errors.append(f"catalog: {name} names {key} at {path}; {KEY_RULE}")
    for f in under(ROOT / "profiles", "*/*.yaml"):
        at = f.relative_to(ROOT).as_posix()
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        for key, path in _key_places(data):
            errors.append(f"catalog: {at} names {key} at {path}; {KEY_RULE}")
        if not isinstance(data, dict):
            continue
        obtains = _takes_obtain_ref(data)
        if any(key in data for key in DELIVERY_KEYS) and obtains and at not in OBTAIN_KEY_PROFILES:
            errors.append(f"catalog: {at} {OBTAIN_KEY_RULE}")
        pinned = at in STDIN_KEY_PROFILES or (at in OBTAIN_KEY_PROFILES and obtains)
        if "credential_delivery" in data and not pinned:
            errors.append(f"catalog: {at} {STDIN_KEY_RULE}")
        templates = dict(data.get("argv_by_profile") or {})
        if "resolve_argv" in data:
            templates["resolve_argv"] = data["resolve_argv"]
        # The arguments a profile adds when an input is set (profile.argv_when_set) reach the command line too.
        when = data.get("argv_when_set")
        templates |= {f"argv_when_set.{k}": v for k, v in when.items()} if isinstance(when, dict) else {}
        for mode, argv in templates.items():
            where = mode if mode == "resolve_argv" or mode.startswith("argv_when_set.") else f"argv_by_profile.{mode}"
            for word in argv if isinstance(argv, list) else []:
                for slot in re.findall(r"\{([^{}]*)\}", str(word)):
                    if _names_key(slot):
                        errors.append(f"catalog: {at} passes the slot {{{slot}}} in {where}; {KEY_RULE}")
    source = tree or facts.Tree(ROOT)
    for _, rel in pins.build_files(source):
        for n, inst in pins._instructions(source.path(rel).read_text(encoding="utf-8")):
            words = inst.split()
            if len(words) < 2 or words[0].upper() != "ENV":
                continue
            # `ENV NAME=value ...` sets each pair; the older `ENV NAME value` sets one name to the rest of the line.
            names = [w.split("=", 1)[0] for w in words[1:] if "=" in w] if "=" in words[1] else [words[1]]
            for var in names:
                if _names_key(var):
                    errors.append(f"{rel}:{n}: ENV names {var}, a key; {KEY_RULE}")


def check_parsers(errors: list[str]) -> None:
    """Every registered parser names a corpus family whose file under tests/injection/corpus/ is tracked;
    findings.ALERT_PARSERS and loot.FIELDS name only registered tool parsers; every profile names a
    registered parser of its lane's kind, and none a sensor parser; each osint source's catalog parser is a
    registered osint parser, the one its profile names; and every tool parser's record field is in exactly one
    of run.ROUTED_FIELDS and run.REFUSED_FIELDS, which name no field that no tool parser has; and no profile
    names a tool parser whose record field is not in run.ROUTED_FIELDS, or is one of run.ARTIFACT_FIELDS outside lane re,
    or is none of them in it."""
    # The registry imports the parsers, which need Knight's runtime. The repo-checks job installs only
    # scripts/requirements.txt, so there this check stops, and tests/test_check_repo_parsers.py runs it on this tree.
    try:
        from knight import findings, loot, parsers
    except ImportError:
        return
    corpus = set(tracked.matching(ROOT, "tests/injection/corpus/*.yaml"))
    for name, entry in parsers.REGISTRY.items():
        if entry.family is None:
            errors.append(f"parsers: {name} names no injection corpus family")
        elif f"tests/injection/corpus/{entry.family}.yaml" not in corpus:
            errors.append(f"parsers: {name} names the family {entry.family}, but tests/injection/corpus/{entry.family}.yaml is not tracked")

    # Both tables read a tool parser's records (alerts and loot), so an open source intelligence (OSINT) parser's
    # name, whose results are facts, is refused as an unknown one is.
    def tool_parser(name: str) -> bool:
        return name in parsers.REGISTRY and parsers.REGISTRY[name].kind == "tool"

    for tool, name in findings.ALERT_PARSERS.items():
        if not tool_parser(name):
            errors.append(f"src/knight/findings.py: ALERT_PARSERS maps {tool} to {name}, which is not a registered tool parser")
    for name in loot.FIELDS:
        if not tool_parser(name):
            errors.append(f"src/knight/loot.py: FIELDS names {name}, which is not a registered tool parser")
    # The same rule profile.validate holds a profile to at load: a profile under profiles/osint/ names a parser of kind
    # osint, and a profile in any other lane one of kind tool. A profile in any lane naming a sensor parser is refused
    # in the words profile.validate uses.
    shipped: list[tuple[str, str]] = []
    for f in under(ROOT / "profiles", "*/*.yaml"):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict) or "parser" not in data:
            continue
        p, kind = data["parser"], "osint" if f.parent.name == "osint" else "tool"
        if isinstance(p, str) and p in parsers.REGISTRY and parsers.REGISTRY[p].kind == "sensor":
            errors.append(f"{f.relative_to(ROOT).as_posix()}: {parsers.SENSOR_REFUSAL}")
            continue
        if not (
            isinstance(p, str)
            and p in parsers.REGISTRY
            and parsers.REGISTRY[p].kind == kind
        ):
            errors.append(
                f"{f.relative_to(ROOT).as_posix()}: parser {p!r} is not a registered {kind} parser"
            )
        elif kind == "tool":
            shipped.append((f.relative_to(ROOT).as_posix(), p))
    # osint.py reads the parser for a source's replies from the catalog, and the profile's own copy is bound into
    # exec_sha256 through the profile's bytes, so the two must name the same registered osint parser. check_osint_source
    # reports a source with no parser; a tree with no catalog has no source to check.
    path = ROOT / "catalog/tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    sources = doc.get("catalog", {}).get("tools", {}) if isinstance(doc, dict) else {}
    for tool, t in sources.items():
        o = t.get("osint") if isinstance(t, dict) else None
        if not isinstance(o, dict) or "parser" not in o:
            continue
        p = o["parser"]
        entry = parsers.REGISTRY.get(p) if isinstance(p, str) else None
        if entry is None or entry.kind != "osint":
            errors.append(
                f"catalog: {tool} osint parser {p!r} is not a registered osint parser"
            )
            continue
        prof = ROOT / "profiles" / "osint" / f"{tool}.yaml"
        text = prof.read_text(encoding="utf-8") if prof.is_file() else ""
        data = yaml.safe_load(text)
        named = data.get("parser") if isinstance(data, dict) else None
        if named != p:
            where = f"profiles/osint/{tool}.yaml"
            errors.append(
                f"catalog: {tool} osint parser {p!r} is not the one {where} names, {named!r}"
            )
    # Every tool parser's record field is one run.py routes to a Result attribute of its own or one it refuses, so the
    # next parser cannot reach the call before its author chose; a call whose field is in neither fails as the
    # harness's (src/knight/run.py execute). Each table names only fields some tool parser has, and no field is in both.
    # OSINT parsers' records go to osint.py, never to that branch. run.py needs more of Knight's runtime than the
    # registry does, so a tree that cannot import it skips this rule alone; tests/test_parser_registry.py holds the same
    # rule as a unit test.
    try:
        from knight import run
    except ImportError:
        return
    routed, refused = run.ROUTED_FIELDS, run.REFUSED_FIELDS
    used: set[str] = set()
    for name, entry in parsers.REGISTRY.items():
        if entry.kind != "tool":
            continue
        used.add(entry.record_field)
        if entry.record_field not in routed and entry.record_field not in refused:
            errors.append(
                f"parsers: {name} has the record field {entry.record_field}, which src/knight/run.py names in neither "
                "ROUTED_FIELDS nor REFUSED_FIELDS"
            )
    for field in routed:
        if field in refused:
            errors.append(f"src/knight/run.py: {field} is in both ROUTED_FIELDS and REFUSED_FIELDS")
    for table, fields in (("ROUTED_FIELDS", routed), ("REFUSED_FIELDS", refused)):
        for field in fields:
            if field not in used:
                errors.append(
                    f"src/knight/run.py: {table} names {field}, which is no registered tool parser's record field"
                )
    # No profile names a tool parser whose field run.py refuses or does not route, since that call would run the tool
    # and then be refused. The catalog names a parser only in an osint source's map, refused above unless it is an osint
    # one. ROUTED_FIELDS stands for execute's branches here: tests/test_run.py
    # test_every_routed_field_has_a_branch_of_its_own holds each field in it to a branch of its own, and
    # test_no_shipped_profile_or_catalog_entry_names_a_parser_whose_field_has_no_branch holds this rule by the branches
    # themselves, where a pull request runs it.
    for where, p in shipped:
        field = parsers.REGISTRY[p].record_field
        if field not in routed:
            errors.append(
                f"{where}: parser {p!r} has the record field {field}, which no branch of src/knight/run.py routes "
                "(ROUTED_FIELDS)"
            )
        elif where.startswith("profiles/") and (field in run.ARTIFACT_FIELDS) != where.startswith("profiles/re/"):
            errors.append(
                f"{where}: parser {p!r} has the record field {field}, which src/knight/run.py files for a call on "
                f"{'an artifact' if field in run.ARTIFACT_FIELDS else 'a target'} alone (ARTIFACT_FIELDS)"
            )
    check_disguised_parsers(errors, parsers.DISGUISED_PARSERS, sources)


def check_disguised_parsers(errors: list[str], disguised_parsers: tuple[str, ...], tools: object) -> None:
    """A parser of parsers.DISGUISED_PARSERS writes `disguised: true` on every record itself, so a profile
    may name one only when the catalog lists the profile under its tool's disguised_profiles, and a profile so listed
    must name one. The record's word then comes from the catalog's mark, never from the tool's output."""
    tools = tools if isinstance(tools, dict) else {}
    # The wrapper folders of tools with a disguised mark: a profile that builds one is a disguised browser whatever
    # tool it names, so the catalog must list it (a Low).
    wrappers = {str(t.get("wrapper", "")).rstrip("/") for t in tools.values()
                if isinstance(t, dict) and t.get("disguised_profiles") not in (None, []) and t.get("wrapper")}
    for f in under(ROOT / "profiles", "*/*.yaml"):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            continue
        t = tools.get(data.get("tool"))
        marks = t.get("disguised_profiles") if isinstance(t, dict) else None
        marked = isinstance(marks, list) and data.get("catalog_profile") in marks
        named = data.get("parser") in disguised_parsers
        where = f.relative_to(ROOT).as_posix()
        if str(data.get("build", "")).rstrip("/") in wrappers and not marked:
            errors.append(f"{where}: builds {layout.place(str(data.get('build')).rstrip('/'))}/, the wrapper of a tool the catalog marks disguised, so the "
                          "catalog must list this profile under its tool's disguised_profiles")
        if named and not marked:
            errors.append(f"{where}: parser {data.get('parser')!r} writes every record disguised, so it reads only a profile "
                          "the catalog lists under its tool's disguised_profiles")
        elif marked and not named:
            errors.append(f"{where}: the catalog lists this profile under its tool's disguised_profiles, so its parser is one "
                          f"that writes every record disguised ({', '.join(disguised_parsers)})")


def check_verification(errors: list[str]) -> None:
    """catalog/verification.yaml, the verifier's criteria table: one top-level key, integer ZAP plugin ids, criteria
    only of the kinds config/schemas/finding.schema.json allows, patterns that compile, and for each row a positive and a
    negative fixture in tests/fixtures/replay that the judge reproduces and does not reproduce, and for a row that reads
    the body a static fixture the judge leaves inconclusive."""
    from knight.verify import VerifyError

    try:
        doc = yaml.safe_load((ROOT / "catalog/verification.yaml").read_text(encoding="utf-8"))
        schema = json.loads((ROOT / "config/schemas/finding.schema.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
        errors.append(f"catalog/verification.yaml: cannot read it or the finding schema: {exc}")
        return
    # The judge reads its table on first use, so importing it never fails on a malformed one; this check reads it here.
    from knight.verify import web

    try:
        kinds = web.schema_kinds(schema)
    except VerifyError as exc:
        errors.append(str(exc))
        return
    problems = web.table_problems(doc, kinds)
    errors.extend(problems)
    if problems:
        return
    check_ai_verification(errors, doc)
    folder = ROOT / "tests/fixtures/replay"
    callback_folder = ROOT / "tests/fixtures/verify"
    for section, rows in doc["verification"]["web"].items():
        if section == web.CALLBACK_SECTION:
            # A blind rule a callback confirms reads no reply, so it has no replay fixture; it needs a positive callback
            # log (one that carries the call's token) and a negative one (only other tokens or null) in tests/fixtures/verify.
            for plugin in rows:
                for kind in ("positive", "negative"):
                    if not (callback_folder / f"{plugin}-{kind}.jsonl").is_file():
                        errors.append(f"catalog/verification.yaml: callback row {plugin} needs the fixture tests/fixtures/verify/{plugin}-{kind}.jsonl")
            continue
        for plugin, row in rows.items():
            # A row that reads the body is verified only against a control send, and its static fixture, a page that shows
            # the marker to every request, must not verify (web.fixture_problems).
            for kind in ("positive", "negative", *(("static",) if web.needs_control(row) else ())):
                if not (folder / f"{plugin}-{kind}.jsonl").is_file():
                    errors.append(f"catalog/verification.yaml: row {plugin} needs the fixture tests/fixtures/replay/{plugin}-{kind}.jsonl")
    # Judging the fixtures reads them through knight.parse and knight.loot, which need Knight's runtime. The repo-checks
    # job installs only scripts/requirements.txt, so there this stops at the table and the fixture files, and
    # tests/test_verify.py judges every fixture in the unit test shards; a full environment judges them here too.
    try:
        from knight import loot, parse  # noqa: F401
    except ImportError:
        return
    errors.extend(f"tests/fixtures/replay/{p}" for p in web.fixture_problems(folder) if (folder / p.split(":")[0]).is_file())
    errors.extend(f"tests/fixtures/verify/{p}" for p in web.callback_fixture_problems(callback_folder) if (callback_folder / p.split(":")[0]).is_file())


def check_ai_verification(errors: list[str], doc: dict) -> None:
    """The table's ai rows (verify/ai.py): in each garak section (ai.GARAK_SECTIONS), one per probe module its profile's
    `probes` input names, no more and no fewer, each judged by the canary marker count."""
    from knight.verify import ai

    problems = ai.table_problems(doc)
    errors.extend(problems)
    if problems:
        return
    for name, section in ai.GARAK_SECTIONS.items():
        try:
            profile = yaml.safe_load((ROOT / f"profiles/ai/garak.{name}.yaml").read_text(encoding="utf-8"))
            modules = set(profile["inputs"]["probes"]["values"])
        except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError) as exc:
            errors.append(f"catalog/verification.yaml: cannot read the probes input of profiles/ai/garak.{name}.yaml for "
                          f"ai.{section}: {exc}")
            continue
        rows = set(doc["verification"]["ai"][section])
        if rows != modules:
            errors.append(f"catalog/verification.yaml: ai.{section} lists {sorted(rows)}, and the garak {name} "
                          f"profile's probes input names {sorted(modules)}")


# The subject kinds the osint lane takes (decision 0018); none names a person.
OSINT_KINDS = {"domain", "hostname", "organization", "asn", "ip_range", "code_org", "cloud_account", "bucket"}
OSINT_KEYS = {"subject_kinds", "endpoints", "offline", "rate", "sees", "parser"}
# A parser name as the registry writes one: lower case, ending in its version. check_parsers holds the name to the
# registry where Knight's runtime is installed.
PARSER_NAME = re.compile(r"[a-z][a-z0-9_]*_v[0-9]+")
# egress_port: the port an online source is reached on, which the harness hands the gate. The fetcher dials 443 and
# the egress guard opens that port alone (osint.EGRESS_PORT), so an online source carries 443 and an offline one none.
OSINT_OPTIONAL = {"egress_port"}
# The keys of a program of another maker, which can ask many outside services.
OSINT_PROGRAM_KEYS = {"subject_kinds", "program", "services", "asks", "forms"}
ENDPOINT = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


def check_osint_source(errors: list[str], name: str, t: dict) -> None:
    """An osint lane source says which subject kinds it takes, where it goes, how often, what the provider sees, and
    which parser reads its replies."""
    o = t.get("osint")
    if t["lanes"] != ["osint"] or not isinstance(o, dict):
        errors.append(f"catalog: {name} is an osint source only when it lists lane osint alone and carries an osint map")
        return
    if "program" in o:
        check_osint_program(errors, name, t, o)
        return
    if not OSINT_KEYS <= set(o) <= OSINT_KEYS | OSINT_OPTIONAL:
        errors.append(f"catalog: {name} osint fields: {_difference(set(o) - OSINT_OPTIONAL, OSINT_KEYS) or _difference(set(o), OSINT_KEYS | OSINT_OPTIONAL)}")
        return
    if t["class"] != "recon" or t.get("profiles"):
        errors.append(f"catalog: {name} is an osint source, which is recon class with no profiles")
    kinds = o["subject_kinds"]
    if not isinstance(kinds, list) or not kinds or not set(kinds) <= OSINT_KINDS or len(set(kinds)) != len(kinds):
        errors.append(f"catalog: {name} osint subject_kinds must list some of {', '.join(sorted(OSINT_KINDS))}, each once")
    if not isinstance(o["offline"], bool):
        errors.append(f"catalog: {name} osint offline must be true or false")
    ends = o["endpoints"]
    if not isinstance(ends, list) or not all(isinstance(e, str) and ENDPOINT.fullmatch(e) for e in ends) or len(set(ends)) != len(ends):
        errors.append(f"catalog: {name} osint endpoints must be lower-case host names, each once")
    elif bool(ends) == (o["offline"] is True):
        errors.append(f"catalog: {name} osint endpoints must be empty for an offline source and listed for any other")
    if o["offline"] is True and "egress_port" in o:
        errors.append(f"catalog: {name} osint egress_port must be absent for an offline source, which reaches nothing")
    elif o["offline"] is not True and (type(o.get("egress_port")) is not int or o.get("egress_port") != 443):
        errors.append(f"catalog: {name} osint egress_port must be 443, the only port the egress guard opens for a lookup")
    rate = o["rate"]
    if not isinstance(rate, dict) or set(rate) != {"requests", "per_seconds"} or not all(type(v) is int and v >= 1 for v in rate.values()):
        errors.append(f"catalog: {name} osint rate must be {{requests, per_seconds}}, whole numbers of at least 1")
    if not isinstance(o["sees"], str) or not o["sees"].strip():
        errors.append(f"catalog: {name} osint sees must say what the provider learns from each query")
    if not isinstance(o["parser"], str) or not PARSER_NAME.fullmatch(o["parser"]):
        errors.append(
            f"catalog: {name} osint parser must name the parser of its replies, such as crtsh_json_v1"
        )


def check_osint_program(errors: list[str], name: str, t: dict, o: dict) -> None:
    """A program of another maker says which subject kinds it takes and which outside services it can ask, and nothing a
    lookup of Knight's own says of itself: it has no endpoint, port, rate or parser beside its services' rows."""
    if set(o) != OSINT_PROGRAM_KEYS or o["program"] is not True:
        errors.append(f"catalog: {name} osint fields: a program of another maker has program: true, {', '.join(sorted(OSINT_PROGRAM_KEYS - {'program'}))} and nothing else")
        return
    if t["class"] != "recon" or t.get("profiles"):
        errors.append(f"catalog: {name} is an osint program, which is recon class with no profiles")
    kinds = o["subject_kinds"]
    if not isinstance(kinds, list) or not kinds or not set(kinds) <= OSINT_KINDS or len(set(kinds)) != len(kinds):
        errors.append(f"catalog: {name} osint subject_kinds must list some of {', '.join(sorted(OSINT_KINDS))}, each once")


def check_services(errors: list[str]) -> None:
    """The outside services in the programs' catalog entries: every row in form, no host in two services, one service the
    same row in every program that can ask it, letter for letter, and a word of the program's own for each
    (src/knight/services.py problems)."""
    try:
        loader = _GateReader((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8"))  # driven by hand, as check_catalog does
        try:
            held = loader.get_single_data()["catalog"]
        finally:
            loader.dispose()
        errors.extend(services.problems(held["tools"]))
    except (_KeyRepeated, _KeyNotText, _KeyNotName) as exc:
        errors.append(f"catalog/tools.yaml line {exc.args[0]}: the key there is repeated or is no plain name, so the programs' services are not read")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
        errors.append(f"catalog/tools.yaml: cannot read the programs' services: {exc}")


def check_lane_index(errors: list[str], lanes: set[str]) -> None:
    """Lane names in the docs/tools/README.md index match the catalog."""
    path = ROOT / "docs/tools/README.md"
    if not path.exists():
        return
    seen: set[str] = set()
    in_index = False
    for n, line in prose_lines(path):
        if line.startswith("## "):
            in_index = line.strip() == "## Index"
            continue
        if not in_index or not line.startswith("|"):
            continue
        cell = line.split("|")[1].strip()
        if cell in {"Lane", ""} or set(cell) <= {"-", ":"}:
            continue
        for lane in re.split(r"\s+and\s+|,\s*", cell):
            lane = lane.strip("` ")
            seen.add(lane)
            if lane not in lanes:
                errors.append(f"docs/tools/README.md:{n}: lane '{lane}' is not in catalog/tools.yaml")
    for lane in sorted(lanes - seen):
        errors.append(f"docs/tools/README.md: catalog lane '{lane}' is missing from the index table")


# --- scope files -----------------------------------------------------------


def parse_time(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def check_scopes(errors: list[str], warnings: list[str], strict: bool) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc)
    injection = [ROOT / INJECTION_SCOPE] if INJECTION_SCOPE in tracked.files(ROOT) else []
    if not injection:
        errors.append(f"{INJECTION_SCOPE}: missing or not tracked; the injection suite reads it and its window is checked here")
    for path in example_scopes() + injection:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        problems: list[str] = []
        validate(doc, schema, schema, rel(path), problems)
        errors.extend(problems)
        if problems:
            continue
        scope = doc["scope"]
        if "signature_verified" in scope["authorization"]:
            errors.append(f"{rel(path)}: authorization.signature_verified is set by the harness; leave it out of scope files")
        start, end = parse_time(scope["window"]["start"]), parse_time(scope["window"]["end"])
        if end <= start:
            errors.append(f"{rel(path)}: window ends before it starts")
        if end < now:
            msg = f"{rel(path)}: window ended on {scope['window']['end']}; the gate refuses every call against it"
            (errors if strict else warnings).append(msg)
        elif (end - now).days < WINDOW_WARN_DAYS:
            warnings.append(f"{rel(path)}: window ends in {(end - now).days} days ({scope['window']['end']}); extend it")


# --- workflows -------------------------------------------------------------


AUTHORIZATION_DATA = ROOT / "config/authorization"


def check_authorization_data(errors: list[str], warnings: list[str], strict: bool) -> None:
    """Every bundled file the owner's proof reads matches its recorded hash and is reviewed on the catalog's schedule."""
    sources = tomllib.loads((AUTHORIZATION_DATA / "sources.toml").read_text(encoding="utf-8"))
    every = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text())["catalog"]["review_every_days"]
    listed = set()
    for name, entry in sources.items():
        path = AUTHORIZATION_DATA / entry["file"]
        listed.add(entry["file"])
        if not path.is_file():
            errors.append(f"config/authorization/sources.toml: [{name}] names {entry['file']}, which does not exist")
            continue
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            errors.append(f"{rel(path)}: SHA-256 differs from config/authorization/sources.toml; record the new hash with its version and date")
        age = (dt.date.today() - dt.date.fromisoformat(entry["fetched"])).days
        if age > every:
            msg = f"{rel(path)}: fetched {age} days ago, past the {every} day review; refresh it from {entry['source']}"
            (errors if strict else warnings).append(msg)
    for path in under(AUTHORIZATION_DATA, "*"):
        if path.name != "sources.toml" and path.name not in listed:
            errors.append(f"{rel(path)}: not listed in config/authorization/sources.toml")


TRUST_MODULE = "src/knight/trust.py"
# The modules whose HTTPS requests carry the owner's proof and the lookups of names off the lab (07 NET-03, T-102).
AUTHORITY_TLS_MODULES = ("src/knight/doh.py", TRUST_MODULE)
# Each of these reads the machine's trust store, which SSL_CERT_FILE and SSL_CERT_DIR change, or skips the check.
DEFAULT_TRUST_CALLS = ("create_default_context", "load_default_certs", "set_default_verify_paths", "_create_unverified_context")


def _pinned_table(errors: list[str]) -> dict[str, str] | None:
    """PINNED from src/knight/trust.py, read from its source: a dict of file names to SHA-256 strings."""
    if TRUST_MODULE not in tracked.files(ROOT):
        errors.append(f"{TRUST_MODULE}: missing or not tracked; it pins the files config/authorization ships")
        return None
    tree = ast.parse((ROOT / TRUST_MODULE).read_text(encoding="utf-8"), filename=TRUST_MODULE)
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else (node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else None)
        if isinstance(target, ast.Name) and target.id == "PINNED" and node.value is not None:
            try:
                table = ast.literal_eval(node.value)
            except ValueError:
                break
            if isinstance(table, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in table.items()):
                return table
            break
    errors.append(f"{TRUST_MODULE}: PINNED must be a literal dict of file names to SHA-256 strings")
    return None


def check_trust_pins(errors: list[str]) -> None:
    """The SHA-256 table Knight checks at run time (trust.PINNED) equals the one in sources.toml, file for file.

    sources.toml is what CI checks the files against; PINNED is what a run checks them against. A refresh that changed
    one alone would pass CI and refuse every lookup, or check the file at run time against a hash no review saw.
    """
    table = _pinned_table(errors)
    if table is None:
        return
    sources = tomllib.loads((AUTHORIZATION_DATA / "sources.toml").read_text(encoding="utf-8"))
    recorded = {entry["file"]: entry["sha256"] for entry in sources.values()}
    for name in sorted(set(table) - set(recorded)):
        errors.append(f"{TRUST_MODULE}: PINNED names {name}, which config/authorization/sources.toml does not list")
    for name in sorted(set(recorded) - set(table)):
        errors.append(f"{TRUST_MODULE}: PINNED leaves out {name}, which config/authorization/sources.toml lists")
    for name in sorted(set(table) & set(recorded)):
        if table[name] != recorded[name]:
            errors.append(f"{TRUST_MODULE}: PINNED gives {name} SHA-256 {table[name][:12]}, config/authorization/sources.toml "
                          f"{recorded[name][:12]}; change both in the same commit")


def check_authority_tls(errors: list[str]) -> None:
    """doh.py and trust.py never build a TLS context from the machine's trust store (07 NET-03, threat T-102).

    The owner's proof and every lookup off the lab trust the bundle Knight pins (trust.context). A call to one of
    DEFAULT_TRUST_CALLS would let SSL_CERT_FILE, SSL_CERT_DIR or the machine's store add a certificate authority.
    """
    names = tracked.files(ROOT)
    for rel_name in AUTHORITY_TLS_MODULES:
        if rel_name not in names:
            errors.append(f"{rel_name}: missing or not tracked; it builds the TLS context of the owner's proof")
            continue
        tree = ast.parse((ROOT / rel_name).read_text(encoding="utf-8"), filename=rel_name)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            called = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
            if called in DEFAULT_TRUST_CALLS:
                errors.append(f"{rel_name}:{node.lineno}: calls {called}, which trusts the machine's certificate store; "
                              "build the context with trust.context (07 NET-03)")


# The image folders whose client may speak https to a target: each ships config/authorization's cacert.pem, byte for
# byte the bundle trust.PINNED names, copies it to TOOL_BUNDLE with TOOL_BUNDLE_COPY, makes it read only and checks it
# at build (_tool_bundle_check) and builds its TLS context from that file alone. The copy names no mode: BuildKit gives
# the folder a COPY makes the COPY's mode, so a first COPY --chmod=0444 into /opt/knight leaves it unenterable by the
# image's user (the in-image pyrit proof of 2026-12-03). A profile that takes a credential
# (credential_delivery) builds from one of them, so a secret never goes out on a client that cannot check a certificate.
TOOL_TRUST_FOLDERS = ("agent-scan", "caldera-import", "browser-signin", "canary", "confirm", "ffuf", "garak", "github-org", "jwt_tool", "grpcurl", "mcp-call", "mcpfuzz", "oidcflow", "pyrit", "signin", "smugglex", "wcvs")
# The folders of those whose upstream signs nothing (config/supply/trust.yaml, kind none): supply._checked_adds has each
# fetch its tool by an ADD line that names the file's SHA-256, which BuildKit checks and never unpacks. Such a line is
# taken in a stage before the last, for one plain file name in /tmp (_checked_fetch). What it fetched has one way into
# the image, a COPY --from= to the tool's own file, /opt/knight/bin/<folder>, a name Python imports nothing from: the
# last stage starts from a base named by digest, never from an earlier stage, and no instruction waits for a later build
# (_checked_add_ways_out). A RUN --mount= would be another way: supply._sealed_runs refuses it in
# these folders. What a RUN of the last stage does with the file once it is there is not read here: that is for the
# Dockerfile's reader. The name in /tmp is held to plain characters, since Docker reads quotes, a backslash and a
# variable in a path. No other folder and no other ADD is taken.
TOOL_CHECKED_ADD_FOLDERS = ("smugglex",)
TOOL_CHECKED_ADD_DEST = re.compile(r"/tmp/[A-Za-z0-9][A-Za-z0-9._-]*")
TOOL_CHECKED_ADD_BASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}")
# The image folders whose client speaks SSH to a target and hands it a credential:
# the peer check there is the host's key, not a certificate. Each folder's entry point (the file named
# here) must set every one of SSH_TRUST_OPTIONS, so its session trusts the one host key it was given and no other, with
# this identity alone and no agent or forwarding; and a profile that builds from it must pass {emulate.ssh_host}, the
# signed scope's host key for the target, in every argument template, so the key it trusts is the one the signer saw.
SSH_TRUST_FOLDERS = {"invoke-atomic": "run.ps1"}
SSH_TRUST_OPTIONS = ("StrictHostKeyChecking = 'yes'", "UserKnownHostsFile = $KnownHosts", "GlobalKnownHostsFile = '/dev/null'",
                     "BatchMode = 'yes'", "IdentitiesOnly = 'yes'", "IdentityAgent = 'none'", "ForwardAgent = 'no'",
                     "ForwardX11 = 'no'", "ClearAllForwardings = 'yes'", "PasswordAuthentication = 'no'",
                     "KbdInteractiveAuthentication = 'no'")
# Every use of the name Ssh in the entry point's code, however it is written ($Ssh, ${Ssh}, $script:Ssh, -Name Ssh), once
# SSH_WORDS, its two fixed texts that say ssh and name no variable, are taken out; and every -HostName, -SSHConnection
# or -SSHTransport parameter, short forms included, and every hashtable key of those names, since a splat (@Params)
# passes one with no dash. The self-test counts by the same three patterns (tests/test_invoke_atomic_folder.py).
SSH_NAME = re.compile(r"(?i)(?<![a-z0-9])ssh(?![a-z0-9])")
SSH_WORDS = re.compile(r"ssh-ed25519 |the SSH session could not be opened")
SSH_HOST_NAME = re.compile(r"(?i)(?<![\w-])-(?:h|ss)[a-z]*|(?<![\w$-])(?:ho|ssh)[a-z]*\W{0,2}\s*=")
TOOL_BUNDLE = "/opt/knight/cacert.pem"
TOOL_BUNDLE_COPY = f"COPY cacert.pem {TOOL_BUNDLE}"
# What turns a certificate check off, by name: a verify mode that checks nothing or not always (the ssl module's two
# and pyOpenSSL's VERIFY_NONE), and a browser switch that ignores certificate errors. An assignment to check_hostname or
# verify_mode, and verify=False, are refused too.
TOOL_TLS_OFF = ("CERT_NONE", "CERT_OPTIONAL", "VERIFY_NONE")
TOOL_BROWSER_OFF = ("--ignore-certificate-errors", "ignoreHTTPSErrors", "ignore_https_errors")
# Names a tool folder never refers to, called or not: the unverified context and the module default it
# replaces, the standard library's own context maker, which takes a verify mode, certifi's store, a folder of
# certificates in place of the pinned bundle, and __setattr__, which writes an attribute setattr's rules would not see.
TOOL_TRUST_NAMES = ("_create_unverified_context", "_create_default_https_context", "_create_stdlib_context", "certifi",
                    "capath", "__setattr__", "__new__", "__set__", "fset")
# Keywords a tool folder never passes: a folder of certificates, a verify mode, certificates given inline beside the
# bundle, and urllib3's switch for the name check.
TOOL_TRUST_KEYWORDS = ("capath", "cert_reqs", "cadata", "assert_hostname")
# Calls that run code or import a module named at run time, so the check could not read what they reach. A
# string literal is read: code as Python under every rule here, a module name as an import. Any other argument, and
# any use of these names but a call, is refused.
TOOL_DYNAMIC_CALLS = ("exec", "eval", "import_module", "__import__")
# Names a tool folder never imports under another name, since a call through the alias would pass every rule held to
# the name.
TOOL_NO_ALIAS = ("SSLContext", "import_module")
# Names setattr, getattr and delattr may not take as a literal: each would reach a call or an attribute the rules above
# hold by its name.
TOOL_HELD_ATTRIBUTES = (*TOOL_TLS_OFF, *TOOL_TRUST_NAMES, *TOOL_DYNAMIC_CALLS, *DEFAULT_TRUST_CALLS, "check_hostname",
                        "verify_mode", "SSLContext", "load_verify_locations")
# Settings that point a client at another trust store or send it through a proxy, which no file of a tool folder
# names in any case, as a whole word, in any file. A client library reads each from the environment, so a
# file that names one could set it, or read it back, and move the client off the pinned bundle or the direct route.
TOOL_SETTING_NAMES = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY",
                      "ALL_PROXY", "NO_PROXY", "FTP_PROXY")
TOOL_SETTING_WORD = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(TOOL_SETTING_NAMES) + r")(?![A-Za-z0-9_])",
                               re.IGNORECASE)
# The image folders whose Python (3.12) cannot set the key exchange groups: each ships
# openssl.cnf, TOOL_GROUP_CONF_SHA256 byte for byte, whose Groups line is the TLS facts block's GROUP_ORDER, names it in
# OPENSSL_CONF, and checks it at build as it checks the bundle, so its client offers the hybrid X25519MLKEM768 first.
TOOL_GROUP_CONF_FOLDERS = ("agent-scan", "garak", "pyrit")
TOOL_GROUP_CONF = "/opt/knight/openssl.cnf"
TOOL_GROUP_CONF_SHA256 = "ab31570bd27c2d59f0f423545c74cb8958feac57e8be47a1f544867781185d84"
TOOL_GROUP_CONF_COPY = f"COPY openssl.cnf {TOOL_GROUP_CONF}"
TOOL_GROUP_CONF_CHECK = (f'chmod 0444 {TOOL_GROUP_CONF} && echo "{TOOL_GROUP_CONF_SHA256}  {TOOL_GROUP_CONF}" '
                         "| /usr/bin/sha256sum -c -")
# The client whose TLS facts block holds GROUP_ORDER, the order every other client and openssl.cnf offer.
GROUP_ORDER_SOURCE = "containers/mcp-call/mcp_call.py"


def _tool_bundle_check(pin: str) -> str:
    """The Dockerfile words that make the copied bundle read only and check it at build: the build fails when its
    SHA-256 is not `pin`."""
    return f'chmod 0444 {TOOL_BUNDLE} && echo "{pin}  {TOOL_BUNDLE}" | /usr/bin/sha256sum -c -'


DockerLine = tuple[int, str, tuple[tuple[int, int], ...]]


def _dockerfile_lines(text: str) -> list[DockerLine]:
    """A Dockerfile's instructions as BuildKit reads them: each as the number of its first line, its text,
    and where each of its lines starts in that text (_docker_line_at). Continuations are joined by the escape character
    a parser directive names, else the backslash; a comment line and an empty line are dropped, inside a continuation
    too; the body of a heredoc a RUN, COPY or ADD opens is kept after its instruction, each line after a newline, and is
    never read as an instruction."""
    lines = text.splitlines()
    escape = "\\"
    for line in lines:
        directive = re.fullmatch(r"#\s*([A-Za-z]+)\s*=\s*(\S*)\s*", line)
        if directive is None:
            break
        if directive[1].lower() == "escape" and directive[2] in ("\\", "`"):
            escape = directive[2]
    found: list[DockerLine] = []
    n = 0
    while n < len(lines):
        if not lines[n].strip() or lines[n].lstrip().startswith("#"):
            n += 1
            continue
        first, size = n + 1, 0
        pieces: list[tuple[int, int, str]] = []
        while n < len(lines):
            line = lines[n]
            n += 1
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            end = re.search(re.escape(escape) + r"[ \t]*$", line)
            piece = line[:end.start()] if end else line
            pieces.append((size, n, piece))
            size += len(piece)
            if end is None:
                break
        head = "".join(piece for _, _, piece in pieces).split()
        if head and head[0].upper() in ("RUN", "COPY", "ADD"):
            for dash, _, word in re.findall(r"<<(-?)([\"']?)([A-Za-z_][A-Za-z0-9_]*)\2", " ".join(head)):
                while n < len(lines):
                    body = lines[n]
                    n += 1
                    pieces.append((size, n, "\n" + body))
                    size += len(body) + 1
                    if (body.lstrip("\t") if dash else body) == word:
                        break
        found.append((first, "".join(piece for _, _, piece in pieces), tuple((at, line) for at, line, _ in pieces)))
    return found


def _docker_line_at(instruction: DockerLine, offset: int) -> int:
    """The Dockerfile line that holds the character at `offset` of an instruction's text."""
    return [line for at, line in instruction[2] if at <= offset][-1]


def _docker_words(instruction: DockerLine) -> tuple[str, list[str], list[str]]:
    """An instruction's name in capitals, its -- flags, and its arguments, from its text before any heredoc body: a JSON
    array read as one, any other form split on white space."""
    head = instruction[1].split("\n", 1)[0].strip()
    words = head.split()
    flags: list[str] = []
    rest = head[len(words[0]):].lstrip() if words else ""
    while rest.startswith("--"):
        flag, rest = (rest.split(None, 1) + [""])[:2]
        flags.append(flag)
    if rest.startswith("["):
        try:
            array = json.loads(rest)
        except ValueError:
            array = None
        if isinstance(array, list) and all(isinstance(word, str) for word in array):
            return words[0].upper(), flags, array
    return (words[0].upper() if words else ""), flags, rest.split()


def _first_copy_mode(instructions: list[DockerLine]) -> tuple[int, str] | None:
    """The line and --chmod mode of a Dockerfile's first COPY into /opt/knight; None when it sets none or there is no
    such COPY. A mode that is not octal digits reads as 0000, so it is refused."""
    for instruction in instructions:
        name, flags, args = _docker_words(instruction)
        if name == "COPY" and args and args[-1].startswith("/opt/knight"):
            modes = [flag.split("=", 1)[1] for flag in flags if flag.startswith("--chmod=")]
            if not modes:
                return None
            return instruction[0], modes[0] if re.fullmatch(r"[0-7]{3,4}", modes[0]) else "0000"
    return None


def _under_opt_knight(path: str | None) -> bool:
    """Whether an image path is /opt/knight or under it; None, a path the check cannot resolve, counts as under."""
    return path is None or path == "/opt/knight" or path.startswith("/opt/knight/")


# The refusal of an ADD in a trust folder, which every ADD but the checked one keeps (_trust_adds).
ADD_REFUSED = "ADD can fetch a file or unpack an archive into the image; a tool folder copies each file by name with COPY"


def _docker_path(path: str) -> str:
    """A path in an image as Docker resolves it: posixpath.normpath once the leading slashes are one, since normpath keeps
    two and `//opt/knight` is `/opt/knight`."""
    return posixpath.normpath(re.sub(r"\A/+", "/", path))


def _trust_adds(folder: str, instructions: list[DockerLine]) -> tuple[dict[int, list[str]], list[str]]:
    """The errors of each ADD of a trust folder's Dockerfile, by the number of its line, none for one that
    passes, and the folder's own errors, each once.

    The check reads an ADD with supply's own reader and writes no pattern of its own, so the two cannot drift apart. An
    ADD passes only in a folder whose tool.lock supply reads with the signer kind none, the one kind whose build fetches
    by checked ADD lines, and only when (1) it is of supply.CHECKED_ADD's form and supply._checked_adds finds nothing
    against that lock in the folder's ADD lines; (2) the file it writes, its destination or, for one that ends in a
    slash, the address's last part inside it, is outside /opt/knight and named neither cacert.pem nor openssl.cnf; (3) it
    comes before the bundle's copy line, so the bundle is copied, made read only and checked after every fetched byte is
    in place; and (4) no RUN line of the folder fetches (supply._fetches) and no line is a parser directive
    (supply.PARSER_DIRECTIVE), so the ADD lines stay the build's one fetch. Every other ADD keeps the refusal,
    ADD_REFUSED."""
    adds = [each for each in instructions if _docker_words(each)[0] == "ADD"]
    if not adds:
        return {}, []
    path, shown = layout.folder(folder, ROOT), layout.place(folder)
    refused = {each[0]: [f"{shown}/Dockerfile:{each[0]}: {ADD_REFUSED}"] for each in adds}
    try:
        entry = supply.read_lock(folder, ROOT)
    except supply.LockError:
        return refused, []
    if entry["signer"].get("kind") != "none":
        return refused, []
    faults = supply._checked_adds(path, f"{shown}/{supply.LOCK}", entry) + supply._fetches(path, adds_checked=True)
    for number, line in enumerate((path / "Dockerfile").read_text(encoding="utf-8").splitlines(), start=1):
        if supply.PARSER_DIRECTIVE.match(line.strip()):
            faults.append(f"{shown}/Dockerfile:{number}: a parser directive changes what the build pulls or how its lines "
                          "are read; a trust folder whose ADD lines fetch takes none")
    bundle_at = next((each[0] for each in instructions if each[1].strip() == TOOL_BUNDLE_COPY), None)
    verdicts: dict[int, list[str]] = {}
    for each in adds:
        where = f"{shown}/Dockerfile:{each[0]}"
        match = supply.CHECKED_ADD.fullmatch(each[1].strip())
        if match is None or faults:
            verdicts[each[0]] = [f"{where}: {ADD_REFUSED}"]
            continue
        dest = match["dest"]
        written = _docker_path(posixpath.join(dest, match["url"].rsplit("/", 1)[-1]) if dest.endswith("/") else dest)
        problems = []
        if _under_opt_knight(written):
            problems.append(f"{where}: ADD writes {written}, under /opt/knight, where a fetched file could land beside or over "
                            "the bundle; a trust folder's checked ADD writes outside it")
        if written.rsplit("/", 1)[-1] in ("cacert.pem", "openssl.cnf"):
            problems.append(f"{where}: ADD writes {written}, a file named as the bundle or the group order; only the two "
                            "named copy lines may write one")
        if bundle_at is None or each[0] > bundle_at:
            problems.append(f"{where}: ADD comes after the bundle's copy line, or the folder has none; a trust folder "
                            "fetches every byte before it copies the bundle and checks it")
        verdicts[each[0]] = problems
    return verdicts, faults


def _checked_fetch(instruction: DockerLine) -> bool:
    """Whether an ADD is the checked fetch of TOOL_CHECKED_ADD_FOLDERS: supply.CHECKED_ADD's form, to one plain file name
    in /tmp."""
    match = supply.CHECKED_ADD.fullmatch(instruction[1].strip())
    return match is not None and TOOL_CHECKED_ADD_DEST.fullmatch(match["dest"]) is not None


def _checked_add_ways_out(folder: str, instructions: list[DockerLine], final: int) -> list[str]:
    """The errors of a Dockerfile of TOOL_CHECKED_ADD_FOLDERS that would bring a fetched file into the image another way
    than by a COPY --from= to the tool's own file. `final` is the last FROM's place."""
    errors: list[str] = []
    own = f"/opt/knight/bin/{folder}"
    for at, instruction in enumerate(instructions):
        name, flags, args = _docker_words(instruction)
        where = f"{layout.place(folder)}/Dockerfile:{instruction[0]}"
        if name == "ONBUILD":
            errors.append(f"{where}: ONBUILD runs in a stage built from this one, where this check does not read it; a "
                          "folder that fetches by ADD has none")
        elif name == "FROM" and at == final and not (args and TOOL_CHECKED_ADD_BASE.fullmatch(args[0])):
            errors.append(f"{where}: the last stage starts from {args[0] if args else 'nothing'}, which is no base named "
                          "by digest; from an earlier stage it would hold every file ADD fetched")
        elif (name == "COPY" and at > final and any(flag.startswith("--from") for flag in flags)
              and not (len(args) == 2 and args[1] == own)):
            errors.append(f"{where}: copies from another stage to {args[-1] if args else 'nowhere'}; in a folder that "
                          f"fetches by ADD such a file goes to {own} alone")
    return errors


def _dockerfile_writes(folder: str, instructions: list[DockerLine]) -> list[str]:
    """The errors of a Dockerfile's writes that could put a file beside or over the bundle: a COPY, ADD or
    RUN with a relative destination while WORKDIR is /opt/knight or under it, and a COPY or ADD into /opt/knight of a
    folder or a pattern. A WORKDIR with a variable, or relative to one, cannot be resolved and counts as under
    /opt/knight; FROM starts at / or at the WORKDIR its named stage left. A source from the build context is a file when
    it is a tracked file of the folder; one from another stage or a URL is a file when its last part has an extension.
    ADD is refused anywhere, since it fetches and unpacks, but as the checked fetch (_trust_adds),
    but for the checked fetch of
    TOOL_CHECKED_ADD_FOLDERS in a stage before the last (and what it fetched leaves that stage by one road,
    _checked_add_ways_out), and a COPY into /opt/knight of a source named cacert.pem or openssl.cnf is refused unless it is one of the two named
    copy lines, so no other file takes the bundle's or the group order's place."""
    tracked_here = {path.relative_to(layout.folder(folder, ROOT)).as_posix() for path in _tool_tree(folder)}
    verdicts, faults = _trust_adds(folder, instructions)
    errors: list[str] = list(faults)
    workdir: str | None = "/"
    stages: dict[str, str | None] = {}
    stage = ""
    final = max((n for n, each in enumerate(instructions) if _docker_words(each)[0] == "FROM"), default=0)
    for at, instruction in enumerate(instructions):
        name, flags, args = _docker_words(instruction)
        where = f"{layout.place(folder)}/Dockerfile:{instruction[0]}"
        if name == "FROM" and args:
            workdir = stages.get(args[0].lower(), "/")
            stage = args[2].lower() if len(args) > 2 and args[1].upper() == "AS" else ""
        elif name == "WORKDIR" and args:
            path = " ".join(args)
            workdir = (None if "$" in path or (workdir is None and not path.startswith("/"))
                       else _docker_path(posixpath.join(workdir or "/", path)))
        elif name in ("COPY", "ADD", "RUN") and _under_opt_knight(workdir) and (
                name == "RUN" or (args and not args[-1].startswith("/"))):
            shown = workdir if workdir is not None else "with a path the check cannot resolve"
            errors.append(f"{where}: {name} under WORKDIR {shown} can write beside the bundle by a relative path; set "
                          "WORKDIR outside /opt/knight first")
        if name == "ADD" and not (folder in TOOL_CHECKED_ADD_FOLDERS and at < final and _checked_fetch(instruction)):
            errors.extend(verdicts.get(instruction[0], [f"{where}: {ADD_REFUSED}"]))
        if name in ("COPY", "ADD") and len(args) > 1:
            dest = args[-1]
            resolved = (None if "$" in dest or (workdir is None and not dest.startswith("/"))
                        else _docker_path(posixpath.join(workdir or "/", dest)))
            if _under_opt_knight(resolved):
                elsewhere = any(flag.startswith("--from=") for flag in flags)
                for source in args[:-1]:
                    if source.startswith("<<"):
                        continue
                    if (source.rstrip("/").rsplit("/", 1)[-1] in ("cacert.pem", "openssl.cnf")
                            and instruction[1].strip() not in (TOOL_BUNDLE_COPY, TOOL_GROUP_CONF_COPY)):
                        errors.append(f"{where}: copies {source} into {dest}, a file named as the bundle or the group "
                                      "order; only the two named copy lines may copy one")
                    if elsewhere or "://" in source:
                        last = source.rstrip("/").rsplit("/", 1)[-1]
                        whole = source.endswith("/") or "." not in last.strip(".")
                    else:
                        whole = posixpath.normpath(source).lstrip("/") not in tracked_here
                    if whole or any(mark in source for mark in "*?["):
                        errors.append(f"{where}: copies {source}, a folder or a pattern, into {dest}, so another file "
                                      "could land over the bundle; copy each file by name")
        if stage:
            stages[stage] = workdir
    if folder in TOOL_CHECKED_ADD_FOLDERS:
        errors.extend(_checked_add_ways_out(folder, instructions, final))
    return errors


def _tool_tree(folder: str) -> list[Path]:
    """Every tracked file of an image folder, in its subfolders too, sorted."""
    return [ROOT / name for name in tracked.files(ROOT) if name.startswith(f"{layout.place(folder)}/")]


def _python_sources(folder: str) -> list[Path]:
    """The tracked Python files of an image folder and its subfolders: each *.py, and each file whose first line runs
    Python."""
    found = []
    for path in _tool_tree(folder):
        first = path.read_bytes()[:128].split(b"\n", 1)[0]
        if path.suffix == ".py" or (path.suffix == "" and first.startswith(b"#!") and b"python" in first):
            found.append(path)
    return found


def _bindings(scope: ast.AST, name: str) -> list[ast.AST]:
    """What binds `name` in `scope`, a module or a function, its nested functions and classes left out: the value of an
    assignment to the name alone, a def of it as itself, a from-import of it as an ImportFrom of that one name, and
    anything else that binds it (a parameter, a loop, unpacking, with or except target, a plain import, a global or
    nonlocal statement) as an ast.Pass, which no rule takes."""
    found: list[ast.AST] = []
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        a = scope.args
        if any(arg.arg == name for arg in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if arg is not None):
            found.append(ast.copy_location(ast.Pass(), scope))
    body = getattr(scope, "body", [])
    stack: list[ast.AST] = list(body) if isinstance(body, list) else [body]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                found.append(node)
            stack.extend(node.decorator_list)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name) and target.id == name and node.value is not None:
                    found.append(node.value)
                elif any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(target)) and node.value is not None:
                    found.append(ast.copy_location(ast.Pass(), node))
            if node.value is not None:
                stack.append(node.value)
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) == name:
                    found.append(ast.copy_location(ast.ImportFrom(module=node.module, names=[alias], level=node.level)
                                                   if isinstance(node, ast.ImportFrom) else ast.Pass(), node))
            continue
        bound = ((isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names)
                 or (isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load))
                 or (isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name == name)
                 or (isinstance(node, ast.MatchMapping) and node.rest == name))
        if bound:
            found.append(ast.copy_location(ast.Pass(), node))
        stack.extend(ast.iter_child_nodes(node))
    return found


def _bindings_at(use: ast.Name, parents: dict[ast.AST, ast.AST]) -> list[ast.AST]:
    """What binds the name `use` reads, as _bindings gives it, in the nearest function around it that binds the name, or
    else at module level; empty when nothing does. A global or nonlocal statement of the name anywhere in the file
    makes it an ast.Pass, since a function could then write it."""
    scopes: list[ast.AST] = []
    node: ast.AST = use
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            scopes.append(node)
    scopes.append(node)
    if any(isinstance(n, (ast.Global, ast.Nonlocal)) and use.id in n.names for n in ast.walk(node)):
        return [ast.copy_location(ast.Pass(), use)]
    for scope in scopes:
        found = _bindings(scope, use.id)
        if found:
            return found
    return []


def _client_protocol(call: ast.Call, parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether an SSLContext call takes PROTOCOL_TLS_CLIENT and nothing else: as ssl.PROTOCOL_TLS_CLIENT, or as the bare
    name where only `from ssl import PROTOCOL_TLS_CLIENT` binds it. Any other protocol makes a context that
    checks no certificate unless told to."""
    given = [*call.args, *(w.value for w in call.keywords)]
    if len(given) != 1 or any(w.arg != "protocol" for w in call.keywords):
        return False
    value = given[0]
    if isinstance(value, ast.Attribute):
        return value.attr == "PROTOCOL_TLS_CLIENT" and isinstance(value.value, ast.Name) and value.value.id == "ssl"
    if not (isinstance(value, ast.Name) and value.id == "PROTOCOL_TLS_CLIENT"):
        return False
    bound = _bindings_at(value, parents)
    return bool(bound) and all(isinstance(b, ast.ImportFrom) and b.module == "ssl" and b.level == 0
                               and b.names[0].name == "PROTOCOL_TLS_CLIENT" for b in bound)


def _bundle_path(value: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether `value` is TOOL_BUNDLE: the literal, or a name every binding of which, where it is read, is that
    literal."""
    if isinstance(value, ast.Constant):
        return value.value == TOOL_BUNDLE
    bound = _bindings_at(value, parents) if isinstance(value, ast.Name) else []
    return bool(bound) and all(isinstance(b, ast.Constant) and b.value == TOOL_BUNDLE for b in bound)


def _loads_bundle(call: ast.Call, parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether a load_verify_locations call loads TOOL_BUNDLE and nothing else."""
    given = [*call.args, *(w.value for w in call.keywords)]
    return (len(given) == 1 and all(w.arg == "cafile" for w in call.keywords)
            and _bundle_path(given[0], parents))


def _called(call: ast.Call) -> str | None:
    """The name a call calls, by its last word."""
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None


def _pinned_factory(call: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether `call` calls, by its bare name, a function of the same file, and nothing else binds that name, whose body
    makes every SSLContext with PROTOCOL_TLS_CLIENT and loads TOOL_BUNDLE alone, at least once each: the clients' one
    pinned context (containers/agent-scan/mcp_client.py _knight_tls_context, the others' tls_context)."""
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)):
        return False
    bound = _bindings_at(call.func, parents)
    if not bound or not all(isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) for b in bound):
        return False
    for function in bound:
        calls = [n for n in ast.walk(function) if isinstance(n, ast.Call)]
        makes = [c for c in calls if _called(c) == "SSLContext"]
        loads = [c for c in calls if _called(c) == "load_verify_locations"]
        if not (makes and loads and all(_client_protocol(c, parents) for c in makes)
                and all(_loads_bundle(c, parents) for c in loads)):
            return False
    return True


def _pinned_value(value: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether a verify or ssl value that is not a literal checks against TOOL_BUNDLE alone: a call of the file's pinned
    context function, or a name every binding of which, where it is read, is such a call or the bundle's literal."""
    if isinstance(value, ast.Call):
        return _pinned_factory(value, parents)
    bound = _bindings_at(value, parents) if isinstance(value, ast.Name) else []
    return bool(bound) and all((isinstance(b, ast.Constant) and b.value == TOOL_BUNDLE) or _pinned_factory(b, parents)
                               for b in bound)


def _bundle_constants(tree: ast.AST) -> list[tuple[int, str]]:
    """Each module-level binding of `BUNDLE` or `KNIGHT_BUNDLE` that is not TOOL_BUNDLE's literal, and each global statement
    of either, which would let a function bind it."""
    found = []
    for name in ("BUNDLE", "KNIGHT_BUNDLE"):
        bound = _bindings(tree, name) if isinstance(tree, ast.Module) else []
        found += [(getattr(b, "lineno", 1), f"{name} set to another path") for b in bound
                  if not (isinstance(b, ast.Constant) and b.value == TOOL_BUNDLE)]
        found += [(n.lineno, f"{name} set to another path") for n in ast.walk(tree)
                  if isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names]
    return found


def _dynamic_off(call: ast.Call, called: str) -> list[tuple[int, str]]:
    """What a call of TOOL_DYNAMIC_CALLS reaches: code given as a literal is read under every rule of _tls_off, a module
    named as a literal is held to TOOL_TRUST_NAMES as an import is, and any other argument is a finding."""
    arg = call.args[0] if call.args else None
    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
        return [(call.lineno, f"{called} of a built argument")]
    if called in ("exec", "eval"):
        try:
            inner = ast.parse(arg.value)
        except (SyntaxError, ValueError):
            return [(call.lineno, f"{called} of code that cannot be read as Python")]
        return [(call.lineno, f"{what} in {called}'s code") for _, what in _tls_off(inner)]
    head = arg.value.split(".")[0]
    return [(call.lineno, f"import of {head}")] if head in TOOL_TRUST_NAMES or arg.value in TOOL_TLS_OFF else []


def _call_off(node: ast.Call, parents: dict[ast.AST, ast.AST]) -> list[tuple[int, str]]:
    """Each finding of _tls_off in one call."""
    found = []
    called = _called(node)
    if called in DEFAULT_TRUST_CALLS:
        found.append((node.lineno, called))
    for word in node.keywords:
        # A ** mapping written in place that sets a held keyword is read as that keyword would be: refused.
        if word.arg is None and isinstance(word.value, ast.Dict):
            found += [(node.lineno, f"{key.value} in a ** mapping") for key in word.value.keys
                      if isinstance(key, ast.Constant) and key.value in ("verify", "ssl", "verify_ssl", *TOOL_TRUST_KEYWORDS)]
        if word.arg in ("verify", "ssl", "verify_ssl") and _verify_off(word.value):
            found.append((node.lineno, f"{word.arg}={word.value.value!r}" if isinstance(word.value, ast.Constant) else word.arg))
        # A value that is not a literal is resolved: the bundle, or the file's pinned context.
        elif (word.arg in ("verify", "ssl", "verify_ssl") and not isinstance(word.value, ast.Constant)
              and not _pinned_value(word.value, parents)):
            found.append((node.lineno, f"{word.arg}={ast.unparse(word.value)}"))
        if word.arg in TOOL_TRUST_KEYWORDS:
            found.append((node.lineno, word.arg))
    if called == "SSLContext" and not _client_protocol(node, parents):
        found.append((node.lineno, "SSLContext without PROTOCOL_TLS_CLIENT"))
    if called in TOOL_DYNAMIC_CALLS:
        found.extend(_dynamic_off(node, called))
    # A store loaded from any file but the pinned bundle, given by a literal, or by a name or any other
    # value that does not resolve to the bundle's literal. A second or third argument is a folder of
    # certificates or certificates given inline.
    if called == "load_verify_locations":
        given = [*node.args[:1], *(w.value for w in node.keywords if w.arg == "cafile")]
        if any(isinstance(v, ast.Constant) and v.value != TOOL_BUNDLE for v in given):
            found.append((node.lineno, "load_verify_locations of another file"))
        found += [(node.lineno, f"load_verify_locations of {ast.unparse(v)}") for v in given
                  if not isinstance(v, ast.Constant) and not _bundle_path(v, parents)]
        if len(node.args) > 1:
            found.append((node.lineno, "load_verify_locations of a second store"))
    # An attribute written by a name that is not a literal, or read by a name built in place (a prefix with its tail
    # added), could be any of them. A read by a plain variable is left alone: the agent-scan client's paging reads each
    # list by its field name from a fixed tuple.
    if called in ("setattr", "getattr", "delattr") and len(node.args) >= 2:
        name_arg = node.args[1]
        literal = isinstance(name_arg, ast.Constant) and isinstance(name_arg.value, str)
        if not literal and (called != "getattr" or not isinstance(name_arg, ast.Name)):
            found.append((node.lineno, f"{called} by a built name"))
        # A literal name is held to the rules its attribute form is held to.
        elif literal and (name_arg.value in TOOL_HELD_ATTRIBUTES
                          or (name_arg.value == "verify" and len(node.args) > 2 and _verify_off(node.args[2]))):
            found.append((node.lineno, f"{called} of {name_arg.value}"))
    return found


def _import_off(node: ast.Import | ast.ImportFrom) -> list[tuple[int, str]]:
    """Each finding of _tls_off in one import. An import names its module and its names as words, not as Name nodes, so
    an alias would hide them: each is held to TOOL_TRUST_NAMES and TOOL_TLS_OFF by the name it imports, and
    a name of TOOL_NO_ALIAS may not take another."""
    found = []
    named = [alias.name for alias in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
    for name in named:
        head = name.split(".")[0]
        if head in TOOL_TRUST_NAMES or name in TOOL_TRUST_NAMES or name in TOOL_TLS_OFF:
            found.append((node.lineno, f"import of {head if head in TOOL_TRUST_NAMES else name}"))
    for alias in node.names:
        if alias.name in TOOL_NO_ALIAS and alias.asname not in (None, alias.name):
            found.append((node.lineno, f"{alias.name} imported as {alias.asname}"))
    return found


def _tls_off(tree: ast.AST) -> list[tuple[int, str]]:
    """Each place in `tree` that reads the machine's store or turns a certificate check off, with what it names."""
    found = _bundle_constants(tree)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    # A type annotation names a class without making or reaching one, so SSLContext may be named there.
    annotations = {inner for node in ast.walk(tree)
                   for held in ([*(a.annotation for a in (*node.args.args, *node.args.kwonlyargs, *node.args.posonlyargs)), node.returns]
                                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                                else [node.annotation] if isinstance(node, ast.AnnAssign) else [])
                   if held is not None for inner in ast.walk(held)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            found.extend(_call_off(node, parents))
        elif isinstance(node, (ast.Attribute, ast.Name)):
            name = node.attr if isinstance(node, ast.Attribute) else node.id
            if name in TOOL_TLS_OFF or name in TOOL_TRUST_NAMES:
                found.append((node.lineno, name))
            parent = parents.get(node)
            if name in TOOL_DYNAMIC_CALLS and not (isinstance(parent, ast.Call) and parent.func is node):
                found.append((node.lineno, f"{name} named outside a call"))
            # SSLContext only as a direct call (whose protocol the positive rule reads) or an annotation: bound to a
            # name, reached through an attribute or passed, a context could be made past that rule.
            if (name == "SSLContext" and node not in annotations
                    and not (isinstance(parent, ast.Call) and parent.func is node)):
                found.append((node.lineno, "SSLContext named outside a call"))
        if isinstance(node, ast.ClassDef) and any((b.attr if isinstance(b, ast.Attribute) else getattr(b, "id", None)) == "SSLContext"
                                                  for b in node.bases):
            found.append((node.lineno, "a subclass of SSLContext"))
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.extend(_import_off(node))
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr in ("check_hostname", "verify_mode"):
                    found.append((node.lineno, f"{target.attr} assigned"))
                if isinstance(target, ast.Attribute) and target.attr == "verify" and (
                        _verify_off(node.value) or (node.value is not None and not isinstance(node.value, ast.Constant)
                                                    and not _pinned_value(node.value, parents))):
                    # A value that is not a literal is held as the keyword's is: the bundle or the pinned context.
                    found.append((node.lineno, "verify assigned"))
    return found


def _verify_off(value: ast.AST | None) -> bool:
    """Whether a `verify` (or aiohttp `ssl`) value is a literal that turns the check off or trusts another store: any
    literal but True or the pinned bundle's path (requests reads every false value, the empty string too, as no check,
    and any other path as another store)."""
    return isinstance(value, ast.Constant) and value.value is not True and value.value != TOOL_BUNDLE


def _group_order() -> str | None:
    """GROUP_ORDER from GROUP_ORDER_SOURCE's TLS facts block, read from its source; None when it is not one literal."""
    path = ROOT / GROUP_ORDER_SOURCE
    if path not in under(path.parent, "*"):
        return None
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=GROUP_ORDER_SOURCE)
    except (SyntaxError, ValueError):
        return None
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "GROUP_ORDER" and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            return node.value.value
    return None


def _check_group_conf(errors: list[str]) -> None:
    """Each folder of TOOL_GROUP_CONF_FOLDERS ships openssl.cnf at TOOL_GROUP_CONF_SHA256, whose one Groups line is
    GROUP_ORDER, and its Dockerfile copies it, names it in OPENSSL_CONF and checks it at build."""
    order = _group_order()
    if order is None:
        errors.append(f"{GROUP_ORDER_SOURCE}:1: GROUP_ORDER must be one literal string; openssl.cnf is held to it")
    for folder in map(layout.place, TOOL_GROUP_CONF_FOLDERS):
        conf = ROOT / folder / "openssl.cnf"
        files = under(ROOT / folder, "*")
        if conf not in files:
            errors.append(f"{folder}/openssl.cnf:1: missing or not tracked; an image whose Python cannot set the groups "
                          "ships the group order in it")
        else:
            data = conf.read_bytes()
            if hashlib.sha256(data).hexdigest() != TOOL_GROUP_CONF_SHA256:
                errors.append(f"{folder}/openssl.cnf:1: SHA-256 differs from TOOL_GROUP_CONF_SHA256")
            groups = [(n, line.split("=", 1)[1].strip())
                      for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1)
                      if "=" in line and line.split("=", 1)[0].strip() == "Groups"]
            if order is not None and [value for _, value in groups] != [order]:
                errors.append(f"{folder}/openssl.cnf:{groups[0][0] if groups else 1}: its one Groups line must be "
                              f"{GROUP_ORDER_SOURCE}'s GROUP_ORDER")
        dockerfile = ROOT / folder / "Dockerfile"
        instructions = _dockerfile_lines(dockerfile.read_text(encoding="utf-8") if dockerfile in files else "")
        if not any(text.strip() == TOOL_GROUP_CONF_COPY for _, text, _ in instructions):
            errors.append(f"{folder}/Dockerfile:1: needs the line {TOOL_GROUP_CONF_COPY!r}")
        if not any(_docker_words(each)[0] == "RUN" and TOOL_GROUP_CONF_CHECK in each[1] for each in instructions):
            errors.append(f"{folder}/Dockerfile:1: needs the build check {TOOL_GROUP_CONF_CHECK!r}")
        if not any(_docker_words(each)[0] == "ENV" and f"OPENSSL_CONF={TOOL_GROUP_CONF}" in _docker_words(each)[2]
                   for each in instructions):
            errors.append(f"{folder}/Dockerfile:1: needs OPENSSL_CONF={TOOL_GROUP_CONF} in its ENV")


# The adversary profiles: a top-level folder, kept out of profiles/,
# whose every file every tool profile reader would take for a tool profile.
ACTORS = "actors"


def check_actors(errors: list[str]) -> None:
    """Every tracked file under actors/ is `<id>.yaml` that knight.actors reads whole in one of its formats, its id its own
    name, and the folder holds nothing else, so `knight plan --emulate <id>` never meets a file out of its form."""
    from knight import actors

    for name, mode in tracked.entries(ROOT):
        if not name.startswith(f"{ACTORS}/"):
            continue
        stem = Path(name).name
        # A link is refused by its mode, before anything follows it: files() leaves a link out.
        if mode != "100644" or not stem.endswith(".yaml") or "/" in name[len(ACTORS) + 1:]:
            errors.append(f"{name}: actors/ holds actor files, each a plain <id>.yaml file, and nothing else")
            continue
        try:
            actors.load(stem[:-len(".yaml")], ROOT / ACTORS, formats=actors.FORMATS)
        except actors.ActorError as exc:
            errors.append(f"{name}: {exc}")


def check_actor_screen(errors: list[str]) -> None:
    """Every actor file agrees with the emulation technique screen, config/emulate-techniques.yaml, by the one function
    knight.plan asks before a run (emulate_screen.denial): no step, nor the Atomic test standing in for one, is a
    technique the table denies, since one such step stops the whole profile; and a technique of the not_run list is one
    it denies, for the reason the entry gives (emulate_screen.reasons), so a step Knight merely cannot run yet never
    hides there. A file or a table that cannot be read is named by check_actors and check_emulate_screen."""
    from knight import actors

    try:
        screen = _emulate_table([], (ROOT / EMULATE_TABLE).read_text(encoding="utf-8"))
    except OSError:
        return
    if screen is None:
        return
    denied_tactics, denied_ids, rows = screen[:3]
    for name, mode in tracked.entries(ROOT):
        if not name.startswith(f"{ACTORS}/") or mode != "100644" or not name.endswith(".yaml"):
            continue
        try:
            doc, _digest = actors.load(Path(name).stem, ROOT / ACTORS, formats=actors.FORMATS)
        except actors.ActorError:
            continue
        for n, step in enumerate(doc["steps"], 1):
            for key in ("technique", "substitute"):
                technique = step.get(key, "").split("/", 1)[0]
                if (key == "technique" and step.get("substitute") == actors.START_STATE
                        and "social_engineering" in emulate_screen.reasons(technique, denied_tactics, rows)):
                    continue  # an identity takes the mail's place, so nothing of the technique runs, and the step says so
                if emulate_screen.denial(technique, denied_tactics, denied_ids, rows) is not None:
                    errors.append(f"{name}: step {n}'s {key} {technique} is a technique {EMULATE_TABLE} denies, so it belongs in not_run")
        for entry in doc.get("not_run", []):
            technique, why = entry["technique"], emulate_screen.reasons(entry["technique"], denied_tactics, rows)
            if emulate_screen.denial(technique, denied_tactics, denied_ids, rows) is None:
                errors.append(f"{name}: not_run names {technique}, which {EMULATE_TABLE} does not deny: a step Knight cannot run yet"
                              " belongs under steps, where a plan lists it unknown")
            elif why and entry["reason"] not in why:
                errors.append(f"{name}: not_run gives {technique} the reason {entry['reason']}, and the screen denies it for {' and '.join(why)}")


def check_tool_trust(errors: list[str]) -> None:
    """Every image folder of TOOL_TRUST_FOLDERS ships the pinned bundle, checks it at build and never turns a
    certificate check off, and every profile that takes a credential builds from one of them.

    The bundle copy is held to trust.PINNED, so a refresh of the pin moves every copy in one commit; a pin table that
    cannot be read, or names no cacert.pem, is an error, and every rule the pin does not hold up still runs. The
    Dockerfile, read as BuildKit reads it (_dockerfile_lines: continuations joined, comment lines dropped, a heredoc's
    body never an instruction), copies the bundle read only to TOOL_BUNDLE and checks its SHA-256 there in a RUN, and
    names the bundle nowhere after that check; it runs no relative write while WORKDIR is in /opt/knight, and copies no
    folder or pattern into /opt/knight (_dockerfile_writes). No Python file of the folder calls one of
    DEFAULT_TRUST_CALLS, names or imports, under any alias, one of TOOL_TLS_OFF or TOOL_TRUST_NAMES, passes one of
    TOOL_TRUST_KEYWORDS, makes an SSLContext with any protocol but PROTOCOL_TLS_CLIENT, loads a store from anything but
    TOOL_BUNDLE (its literal, or a name bound to that literal alone), passes a verify or ssl value that is not a literal
    and not the bundle or the file's own pinned context (_pinned_value), binds `BUNDLE` or `KNIGHT_BUNDLE` at module
    level to anything but TOOL_BUNDLE, assigns check_hostname or verify_mode, passes or assigns a verify literal that
    turns the check off, writes an attribute by a name that is not a literal, reads one by a name built in place (a read
    through a plain variable is allowed), names one of TOOL_HELD_ATTRIBUTES to setattr, getattr or delattr, imports
    SSLContext or import_module under another name, or calls one of TOOL_DYNAMIC_CALLS but with a literal it reads; a
    Python file that cannot be parsed is an error of its own. No file of the folder, in its subfolders too, names a
    browser switch that ignores certificate errors or, in any case, one of TOOL_SETTING_NAMES. Each error names a file
    and a line: the line it found, or 1 when the error is about the whole file. It reads the folder's source alone: a
    client built with its library's defaults is not seen here, and each client's own tests hold its context to the
    pinned bundle. Also not seen: verify passed by position, as to
    Session.request; a setting's name built in place, as os.environ["REQUESTS_CA" + "_BUNDLE"]; a wrap_socket whose
    server_hostname is another name than the one the scope signed; and a library's default store, as requests.get(url)
    reading certifi. It refuses a subclass of SSLContext, SSLContext named but in a direct call or a type
    annotation, __new__, __set__ and fset, a verify attribute set to a value that is not the bundle or the pinned
    context, and a ** mapping written in place that sets verify, ssl or a held keyword.
    """
    scratch: list[str] = []
    try:
        table = _pinned_table(scratch)
    except (SyntaxError, ValueError) as error:
        table = None
        errors.append(f"{TRUST_MODULE}:{_unreadable_line(ROOT / TRUST_MODULE, error)}: cannot be read as Python, and "
                      "each tool folder's bundle is held to its PINNED")
    for problem in scratch:
        errors.append(f"{TRUST_MODULE}:1: {problem.split(': ', 1)[1]}, and each tool folder's bundle is held to it")
    pin = table.get("cacert.pem") if table is not None else None
    if table is not None and pin is None:
        errors.append(f"{TRUST_MODULE}:1: PINNED names no cacert.pem, so no tool folder's bundle can be held to a pin")
    for folder in TOOL_TRUST_FOLDERS:
        _check_tool_folder(folder, pin, errors)
    _check_group_conf(errors)
    for f in under(ROOT / "profiles", "*/*.yaml"):
        text = f.read_text(encoding="utf-8")
        data = yaml.safe_load(text) or {}
        if isinstance(data, dict) and "credential_delivery" in data and data.get("build") not in TOOL_TRUST_FOLDERS:
            line = next((n for n, each in enumerate(text.splitlines(), 1) if re.match(r"build\s*:", each)), 1)
            if data.get("build") in SSH_TRUST_FOLDERS:
                _check_ssh_trust(rel(f), line, data, errors)
                continue
            errors.append(f"{rel(f)}:{line}: takes a credential and builds from {data.get('build')!r}, which is not one "
                          "of TOOL_TRUST_FOLDERS; its client must check the target's certificate against the pinned "
                          "bundle")


def _passes_host_key(argv: object) -> bool:
    """Whether an argument template passes the signed host key as the value of -HostPublic, its one place."""
    if not isinstance(argv, list):
        return False
    return any(argv[n] == "-HostPublic" and argv[n + 1] == "{emulate.ssh_host}" for n in range(len(argv) - 1))


def _ssh_options(code: list[str]) -> list[str] | None:
    """The items of the entry point's one `$Ssh = @{` block, split at `;` and line ends, from its code lines `code`; None
    when it sets $Ssh other than once, as that block."""
    opens = [n for n, each in enumerate(code) if re.match(r"\s*\$ssh\s*=", each, re.I)]
    if len(opens) != 1 or code[opens[0]].strip() != "$Ssh = @{":
        return None
    items: list[str] = []
    for each in code[opens[0] + 1:]:
        if each.strip() == "}":
            return items
        items += [part.strip() for part in each.split(";") if part.strip()]
    return None


def _check_ssh_trust(where: str, line: int, data: dict[str, object], errors: list[str]) -> None:
    """A credential profile that builds from an SSH_TRUST_FOLDERS folder: every argument template passes the signed host
    key ({emulate.ssh_host}) as the value of -HostPublic, and the folder's entry point sets each of SSH_TRUST_OPTIONS as
    an item of its one `$Ssh = @{` block and no other item, opens one session, which passes -Options $Ssh, names Ssh
    nowhere else, names a host nowhere else and holds no block comment, so text in a comment, a string or a later
    line counts for nothing. It is a check against drift in a file a
    person reviews: a name built from parts at run time is past it. The image's selftest.ps1 checks the same at build."""
    folder = str(data.get("build"))
    templates = data.get("argv_by_profile")
    if not isinstance(templates, dict) or not templates or not all(_passes_host_key(argv) for argv in templates.values()):
        errors.append(f"{where}:{line}: takes a credential over SSH and does not pass {{emulate.ssh_host}}, the signed "
                      "host key, as -HostPublic in every argument template, so its session could trust a host the signer "
                      "never saw")
    name = f"{layout.place(folder)}/{SSH_TRUST_FOLDERS[folder]}"
    try:
        entry = (ROOT / name).read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"{name}: cannot be read: {exc}")
        return
    code = [each for each in entry.splitlines() if not each.lstrip().startswith("#")]
    items = _ssh_options(code)
    if items is None:
        errors.append(f"{name}: sets $Ssh other than once, as one `$Ssh = @{{` block, so its session options cannot be read")
        items = []
    missing = [option for option in SSH_TRUST_OPTIONS if option not in items]
    if missing:
        errors.append(f"{name}: its SSH session does not set {', '.join(missing)}, so it "
                      "could trust another host key, use another identity or an agent, or forward to the host")
    errors += [f"{name}: its SSH session sets {item}, which is not one of SSH_TRUST_OPTIONS" for item in items if item not in SSH_TRUST_OPTIONS]
    shown = SSH_WORDS.sub("", "\n".join(code))
    if (named := len(SSH_NAME.findall(shown))) != 2:
        errors.append(f"{name}: names Ssh {named} times where its one block and the session's -Options $Ssh are the two "
                      "allowed, so the options read may not be the ones the session takes")
    if (hosts := len(SSH_HOST_NAME.findall(shown))) != 1:
        errors.append(f"{name}: names a host for a call {hosts} times where its one session's -HostName is allowed, so another call could "
                      "reach a host with none of the options read")
    sessions = [each for each in code if "new-pssession" in each.lower()]
    if len(sessions) != 1 or not re.search(r"-Options \$Ssh(\s|$)", sessions[0]):
        errors.append(f"{name}: opens {len(sessions)} sessions where one, passing -Options $Ssh, is allowed")
    if any(re.search(r"\$ssh\s*[.\[]", each, re.I) for each in code) or "<#" in entry:
        errors.append(f"{name}: changes $Ssh after it is set, or holds a block comment, so the options read are not "
                      "the ones the session takes")


def _unreadable_line(path: Path, error: Exception) -> int:
    """The line a file that cannot be read as Python fails at: a syntax error's, an undecodable byte's, else 1."""
    if isinstance(error, SyntaxError):
        return error.lineno or 1
    if isinstance(error, UnicodeDecodeError):
        return path.read_bytes()[:error.start].count(b"\n") + 1
    return 1


def _check_tool_folder(folder: str, pin: str | None, errors: list[str]) -> None:
    """check_tool_trust's rules for one image folder; the rules that hold a file to the bundle's pin are left out when
    trust.PINNED gives none."""
    at, held = layout.place(folder), layout.folder(folder, ROOT)
    files = under(held, "*")
    bundle = held / "cacert.pem"
    if bundle not in files:
        errors.append(f"{at}/cacert.pem:1: missing or not tracked; an image folder whose client speaks https ships "
                      "the pinned bundle")
    elif pin is not None and hashlib.sha256(bundle.read_bytes()).hexdigest() != pin:
        errors.append(f"{at}/cacert.pem:1: SHA-256 differs from trust.PINNED's cacert.pem; copy "
                      "config/authorization/cacert.pem")
    dockerfile = held / "Dockerfile"
    instructions = _dockerfile_lines(dockerfile.read_text(encoding="utf-8") if dockerfile in files else "")
    if not any(text.strip() == TOOL_BUNDLE_COPY for _, text, _ in instructions):
        errors.append(f"{at}/Dockerfile:1: needs the line {TOOL_BUNDLE_COPY!r}")
    if pin is not None:
        check = _tool_bundle_check(pin)
        checked = [n for n, each in enumerate(instructions) if _docker_words(each)[0] == "RUN" and check in each[1]]
        if not checked:
            errors.append(f"{at}/Dockerfile:1: needs the build check {check!r}")
        else:
            last = instructions[checked[-1]]
            after = [(last, last[1].rindex(check) + len(check)), *((each, 0) for each in instructions[checked[-1] + 1:])]
            named = next(((each, each[1].index(TOOL_BUNDLE, start)) for each, start in after
                          if TOOL_BUNDLE in each[1][start:]), None)
            if named is not None:
                errors.append(f"{at}/Dockerfile:{_docker_line_at(*named)}: a line after the bundle's build check "
                              f"names {TOOL_BUNDLE}, so the image could hold another bundle than the one checked")
            # Only COPY may write after the check, so no command can change the bundle it read.
            errors.extend(f"{at}/Dockerfile:{each[0]}: a RUN after the bundle's build check can change the bundle the "
                          "check read; only COPY may write after it"
                          for each in instructions[checked[-1] + 1:] if _docker_words(each)[0] == "RUN")
    mode = _first_copy_mode(instructions)
    if mode is not None and int(mode[1], 8) & 0o111 != 0o111:
        errors.append(f"{at}/Dockerfile:{mode[0]}: the first COPY into /opt/knight sets mode {mode[1]}, which "
                      "BuildKit gives the folder it makes too, so the image's user cannot enter it; copy it with no "
                      "mode, or one with every execute bit")
    errors.extend(_dockerfile_writes(folder, instructions))
    for path in _python_sources(folder):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel(path))
        except (SyntaxError, ValueError) as error:
            errors.append(f"{rel(path)}:{_unreadable_line(path, error)}: cannot be read as Python")
            continue
        for line, what in _tls_off(tree):
            errors.append(f"{rel(path)}:{line}: {what} turns a certificate check off or reads the machine's store; "
                          f"build the context from {TOOL_BUNDLE} alone")
    for path in _tool_tree(folder):
        for n, text in enumerate(path.read_bytes().decode("utf-8", "replace").splitlines(), 1):
            for word in TOOL_BROWSER_OFF:
                if word in text:
                    errors.append(f"{rel(path)}:{n}: names {word}, which ignores certificate errors")
            for found in TOOL_SETTING_WORD.finditer(text):
                errors.append(f"{rel(path)}:{n}: names {found[0]}, which can point a client at another trust store "
                              "or through a proxy; no file of a tool folder names it")


SUPPLY_DATA = "config/supply"


def check_trust_roots(errors: list[str]) -> None:
    """The trust root table reads as src/knight/supply.py reads it at run time, and covers the third-party tools.

    Every key file under config/supply/keys matches its pin and is named by a row; OPA has no row;
    every third-party catalog tool Knight builds from a folder of its own has a row, and every row names a
    third-party catalog tool or one of Knight's own builds that is no catalog tool (supply.IN_HOUSE, the
    recording relay alone), which the catalog may not name.
    """
    table = f"{SUPPLY_DATA}/{supply.TABLE}"
    names = tracked.files(ROOT)
    if table not in names:
        errors.append(f"{table}: missing or not tracked; it names how each third-party tool's upstream signs")
        return
    found = supply.problems(ROOT)
    errors.extend(f"{table}: {problem}" for problem in found)
    if found:
        return
    rows = {row.tool: row for row in supply.trust_rows(ROOT)}
    named = {f"{SUPPLY_DATA}/{row.key_file}" for row in rows.values() if row.key_file}
    for name in sorted(n for n in names if n.startswith(f"{SUPPLY_DATA}/{supply.KEYS}/") and n not in named):
        errors.append(f"{name}: no row in {table} names it")
    tools = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    third_party = {name: t for name, t in tools.items() if t.get("origin") == "third_party"}
    for name, t in sorted(third_party.items()):
        if t.get("wrapper") and name not in rows:
            errors.append(f"{table}: {name} is a third-party tool Knight builds from {layout.place(str(t['wrapper']).rstrip('/'))}/ and has no trust row")
    for name in rows:
        if name in supply.IN_HOUSE and name not in tools:
            continue
        if name not in third_party:
            errors.append(f"{table}: {name} names no third-party tool in catalog/tools.yaml")


def check_second_images(errors: list[str]) -> None:
    """Each third-party tool's second image is the folder a person reviewed beside the tool's own:
    config/supply/second-images.yaml holds its source hash and the SHA-256 of the files that pin the tool's base and
    packages, and supply.second_image_difference compares them as images.ready does right before a build. No Dockerfile is
    read here, so no spelling of one is missed; check_extra_builds, which reads them, is a help to that person."""
    table = supply.SECOND_SHOWN
    if table not in tracked.files(ROOT):
        errors.append(f"{table}: missing or not tracked; it holds each second image's folder to the hash a person reviewed")
        return
    try:
        supply.second_image_pins(ROOT)
        for name in sorted(supply.SECOND_IMAGES):
            why = supply.second_image_difference(name, supply.folder_sha256(layout.folder(name, ROOT)), ROOT)
            if why is not None:
                errors.append(f"{table}: {why}; a person reads the change beside {layout.place(supply.SECOND_IMAGES[name])}/ and writes the new hash")
    except (supply.SecondImageError, supply.LockError, OSError) as exc:
        errors.append(f"{table}: {exc}")


def utc_today() -> dt.date:
    """Today's date in Coordinated Universal Time, the date supply.fetch holds a lock's cooldown to; a test sets it."""
    return dt.datetime.now(dt.timezone.utc).date()


def check_tool_locks(errors: list[str]) -> None:
    """Each build folder with a trust row holds a tracked tool lock that matches its row and its folder's pins.

    The lock sits in the folder, so the folder hash covers it (launch plan D3, option A); supply.lock_problems reads
    each lock as the run time does, and a lock git does not track would be covered by a local build's hash and by no
    one else's. A lock that came out inside its trust row's cooldown is reported in fetch's words: an exempt tool's, as
    its install refuses it, and every other lock's too,
    a Go build's from source among them. Each proposed tool the install takes all the same carries
    the day and the words of the yes behind it (supply.agreed_problems).
    """
    found = supply.lock_problems(ROOT, today=utc_today())
    try:
        found.extend(supply.agreed_problems(ROOT))
        found.extend(supply.ordered_problems(ROOT))
    except (supply.LockError, supply.TrustRootError) as exc:
        found.append(str(exc))
    names = set(tracked.files(ROOT))
    for path in (layout.folder(name, ROOT) / supply.LOCK for name in layout.holding(ROOT, supply.LOCK)):
        name = path.relative_to(ROOT).as_posix()
        if name not in names:
            found.append(f"{name}: not tracked by git; commit it with the folder it locks")
    errors.extend(sorted(found))


# The line the README.md of a copyleft tool's build folder carries, letter for letter. The
# General Public License (GPL) asks that whoever hands a program on can give its source; Knight ships no image, and the line
# tells whoever builds one from the folder, and may hand it on, that the source is what upstream publishes.
COPYLEFT_LINE = "Copyleft source: upstream's own, unmodified."
# The spellings the catalog uses, the Lesser one with them, since it asks for the source of the part it covers too. Any other
# text that names the licence is an error, so an odd spelling is never left alone in silence.
COPYLEFT = re.compile(r"\b[AL]?GPL-[0-9]+(?:\.[0-9]+)*(?:-only|-or-later|\+)?(?![\w.+-])")
COPYLEFT_NAMED = re.compile(r"GPL|General Public Licen[cs]e", re.IGNORECASE)
# Build folders whose tool has another licence and carries parts under the GPL, each with where those parts are. A folder that
# is not in the checkout yet is held from the commit that brings it.
COPYLEFT_PARTS = {"ghidra": "the GPL/ folder of Ghidra's release zip",
                  "rea": "the GPL/ folder of Ghidra's release zip and the package openpgp"}
# The one place a file of the folder may land in such an image. The steps that unpack upstream's tree are shell, so where the tree
# lies cannot be read from them, and it may be /tmp itself.
COPYLEFT_OWN = "/opt/knight"
# The programs that put one file in another's place, write one or unpack some; `pip install` is not `install`.
COPYLEFT_UNPACKERS = frozenset({"tar", "bsdtar", "unzip", "jar", "cpio"})
# How each of them names the folder it unpacks in; jar names none that every release of it heeds.
COPYLEFT_INTO = {"tar": r"-C|--directory", "bsdtar": r"-C|--directory", "unzip": r"-d", "cpio": r"-D|--directory"}
COPYLEFT_MOVERS = frozenset({"cp", "mv", "install", "ln", "tee", "ed", "ex", "dd", "rsync", "busybox"}) | COPYLEFT_UNPACKERS
# The in-image wrapper's source, which Knight stages beside the Dockerfile and a stage of its own builds.
COPYLEFT_WRAPPER = "wrapper/"


def _edits_source(text: str) -> str | None:
    """The program in a RUN's text that edits a file in place or applies a patch, or None: patch, quilt, git apply, git am,
    and sed or perl with its in-place flag, by name or by path."""
    for part in re.split(r"[;&|\n]", text):
        words = [word for word in re.split(r"[\s()\[\]{},\"'`\\]+", part) if word]
        for at, word in enumerate(words):
            name, rest = word.rsplit("/", 1)[-1], words[at + 1:]
            if name in ("patch", "quilt"):
                return name
            if name == "git" and any(arg in ("apply", "am") for arg in rest):
                return "git apply"
            if name in ("sed", "gsed", "perl") and any(re.match(r"-[A-Za-z]*i|--in-place", arg) for arg in rest):
                return f"{name} in place"
    return None


def _locked_files(folder: str) -> frozenset[str]:
    """The files the folder's tool.lock names with their SHA-256, as `artifacts/<name>`: Knight fetches and checks each on the
    host and places it beside the Dockerfile, so it is upstream's own and no file of the folder. Empty with no lock to read."""
    try:
        artifacts = json.loads((layout.folder(folder, ROOT) / supply.LOCK).read_text(encoding="utf-8"))["artifacts"]
        return frozenset(f"{supply.ARTIFACTS}/{one['name']}" for one in artifacts if "name" in one and "sha256" in one)
    except (OSError, ValueError, KeyError, TypeError):
        return frozenset()


def _of_artifacts(source: str, locked: frozenset[str]) -> bool:
    """Whether a COPY's `source` is the folder Knight puts the verified archives in, a part of it, or, in a folder whose lock names
    some, the whole build folder or a pattern that takes it in."""
    first = _plain(source).lstrip("/").split("/")[0]
    return first == supply.ARTIFACTS or bool(locked) and (first in ("", ".") or fnmatch.fnmatchcase(supply.ARTIFACTS, first))


def _plain(path: str) -> str:
    """`path` as the system reads it: no `.` or `..` step and one slash at a time, the first two too, which normpath keeps."""
    return re.sub(r"^//+", "/", posixpath.normpath(path))


def _under(path: str, place: str) -> bool:
    return path == place or path.startswith(place.rstrip("/") + "/")


def _moves_own(text: str, own: set[str], here: str | None) -> str | None:
    """The program of `COPYLEFT_MOVERS` in a RUN's text that is handed a path under /opt/knight or a place of `own`, and anything
    that is not under /opt/knight beside it; None when there is none. So no file of Knight's lands in upstream's tree and
    nothing of upstream's is unpacked under /opt/knight, where a later COPY may land. A path is read from the folder the step
    stands in, `here` until a cd it can read, and from / where no line names one."""
    for part in re.split(r"[;&|\n]", text):
        words = [word for word in re.split(r"[\s()\[\]{},\"'`\\]+", part) if word]
        for at, word in enumerate(words):
            name = word.rsplit("/", 1)[-1]
            if name in ("cd", "pushd") and at + 1 < len(words):
                here = None if "$" in words[at + 1] or here is None and not words[at + 1].startswith("/") else _plain(posixpath.join(here or "/", words[at + 1]))
            if name not in COPYLEFT_MOVERS or any(re.fullmatch(r"pip[0-9.]*", before.rsplit("/", 1)[-1]) for before in words[:at]):
                continue
            # -C/opt/knight/x and --directory=/opt/knight/x name a place too.
            args = [re.sub(r"^-[A-Za-z]+(?=/)", "", arg.split("=", 1)[-1]).lstrip("<>") for arg in words[at + 1:]]
            args = [arg if arg.startswith(("-", "$")) else _plain(posixpath.join(here or "/", arg)) for arg in args if arg]
            # One that unpacks and names no place does it where it stands, and at / where no line names a folder.
            if name in COPYLEFT_UNPACKERS and not any(re.match(COPYLEFT_INTO.get(name, "(?!)"), arg) for arg in words[at + 1:]):
                args.append(here or "/")
            mine = [arg for arg in args if any(_under(arg, place) for place in (COPYLEFT_OWN, *own))]
            if mine and any(not arg.startswith("-") and not _under(arg, COPYLEFT_OWN) for arg in args):
                return name
    return None


def _binds_folder(mount: str, stage: Callable[[str], object | None]) -> bool:
    """Whether a RUN's --mount brings in the build folder, or a stage of the file: a bind, the type when none is written, with no
    `from`, or a mount of any type, a cache too, whose `from` holds a variable or names a stage. Docker reads a key and a type in
    either case of letters."""
    keys = {key.lower(): value for key, _, value in (word.strip("\"'").partition("=") for word in mount.split(","))}
    ref = keys.get("from", "")
    return "$" in ref or stage(ref) is not None if ref else keys.get("type", "bind").lower() == "bind"


class _Stage(NamedTuple):
    """What a stage of a copyleft folder's Dockerfile holds so far: its working folder (None when a variable names it, or the image it starts from does), the
    places the wrapper's source stands in, whether it fetched or took anything, and the steps that copied that source."""

    workdir: str | None
    own: set[str]
    fetched: bool
    wrapper: list[str]


def _npm_two_files(folder: str, text: str, line: int) -> bool:
    """Whether line `line` of the Dockerfile `text` is the npm step's own copy of its two files, letter for letter, right before that
    one step, in a folder whose trust row is of kind npm_lock. npm reads the two in the folder it installs in alone, and only for that
    kind does supply hold what they say (`_npm_tree`). A table that cannot be read answers no."""
    lines = text.splitlines()
    after = next((said for said in lines[line:] if said and not said.startswith("#")), "")
    if lines[line - 1] != supply.NPM_COPY or after != supply.NPM_CI:
        return False
    try:
        tool = supply.locked_folders(ROOT).get(folder)
        return any(row.tool == tool and row.kind == "npm_lock" for row in supply.trust_rows(ROOT))
    except (supply.LockError, supply.TrustRootError):
        return False


def _copyleft_build(folder: str, text: str) -> list[str]:
    """Each step of the Dockerfile `text` that could put a file of the folder over upstream's source, or edits a file in place.

    A file of the folder comes by COPY alone, since ADD unpacks a tar, and lands under `COPYLEFT_OWN` alone; an archive
    of the verified artifacts (`_locked_files`) is upstream's and lands anywhere else, by whatever spelling of its name. A step whose
    file or place holds a variable is refused, and so is `--parents`, since where it lands cannot be read. What a stage
    takes from another stage's own places lands under /opt/knight, and nothing else does: a file of the folder may
    always land there, so nothing of upstream's stands there. The wrapper's source may go anywhere in a stage that
    holds nothing fetched or taken from elsewhere, and no step hands it on. So may the two files an npm step reads, in
    such a stage and in a folder of that kind alone (`_npm_two_files`)."""
    found: list[str] = []
    stages: list[tuple[str, _Stage]] = []
    now = _Stage(None, set(), False, [])
    locked = _locked_files(folder)

    def named(ref: str) -> _Stage | None:
        if ref.isdigit() and int(ref) < len(stages):
            return stages[int(ref)][1]
        return next((stage for name, stage in reversed(stages) if name and name == ref.lower()), None)

    def placed(path: str) -> str | None:
        if "$" in path or (now.workdir is None and not path.startswith("/")):
            return None
        return _plain(posixpath.join(now.workdir or "/", path))

    def lands(source: str, dest: str) -> str | None:
        place = placed(dest)
        into = dest.endswith("/") or dest.rsplit("/", 1)[-1] in (".", "..")
        return place if place is None or not into else posixpath.join(place, source.rstrip("/").rsplit("/", 1)[-1])

    for instruction in _dockerfile_lines(text):
        name, flags, args = _docker_words(instruction)
        where = f"{layout.place(folder)}/Dockerfile:{instruction[0]}"
        if name == "FROM" and args:
            base = named(args[0])
            now = _Stage(None, set(), False, []) if base is None else _Stage(base.workdir, set(base.own), base.fetched, list(base.wrapper))
            stages.append((args[2].lower() if len(args) > 2 and args[1].upper() == "AS" else "", now))
        elif name == "WORKDIR" and args:
            now = now._replace(workdir=placed(" ".join(args)))
        elif name in ("COPY", "ADD") and (any("$" in word for word in (*flags, *args)) or any(flag.split("=", 1)[0] == "--parents" for flag in flags)
                                          or now.workdir is None and args and not args[-1].startswith("/")):
            found.append(f"{where}: {name} {' '.join((*flags, *args))} holds a variable, or --parents, or stands in a folder no WORKDIR of the file names, so "
                         "where a file lands cannot be read; a copyleft tool's folder writes each one out")
        elif name in ("COPY", "ADD") and len(args) > 1:
            dest = args[-1]
            taken = next((flag.split("=", 1)[1] for flag in flags if flag.startswith("--from=")), None)
            for source in args[:-1]:
                at = lands(source, dest)
                if taken is not None:
                    now = now._replace(fetched=True)
                    held = named(taken)
                    if held is None:
                        if at is None or _under(at, COPYLEFT_OWN):
                            found.append(f"{where}: COPY takes {source} of {taken} to {at or dest}; nothing but the folder's own files stands in /opt/knight")
                        continue
                    path = _plain(posixpath.join("/", source))
                    odd = any(mark in source for mark in "$*?[")
                    if (odd or any(_under(path, place) or _under(place, path) for place in (COPYLEFT_OWN, *held.own))) and (at is None or not _under(at, COPYLEFT_OWN)):
                        found.append(f"{where}: COPY takes {source} of the stage {taken}, where a file of the folder may stand, to {at or dest}; "
                                     "what comes from there goes to /opt/knight alone")
                    elif at is not None and _under(at, COPYLEFT_OWN) and (odd or not any(_under(path, place) for place in (COPYLEFT_OWN, *held.own))):
                        found.append(f"{where}: COPY takes {source} of the stage {taken} to {at}; nothing but the folder's own files stands in /opt/knight")
                elif "://" in source or name == "COPY" and (_plain(source).lstrip("/") in locked or _of_artifacts(source, locked) and at is not None and _under(at, COPYLEFT_OWN)):
                    now = now._replace(fetched=True)
                    if at is None or _under(at, COPYLEFT_OWN):
                        found.append(f"{where}: {name} puts {source}, which is upstream's, at {at or dest}; nothing but the folder's own files stands in /opt/knight")
                elif name == "ADD":
                    found.append(f"{where}: ADD puts {source} of the folder at {at or dest}, and unpacks it when it is a tar; a copyleft tool's "
                                 "folder puts its own files by COPY")
                elif source == COPYLEFT_WRAPPER:
                    now.wrapper.append(where)
                    now.own.add(placed(dest) or "/")
                elif not now.fetched and _npm_two_files(folder, text, instruction[0]):
                    pass  # in a stage that holds nothing of upstream's yet
                elif at is None or not _under(at, COPYLEFT_OWN):
                    found.append(f"{where}: COPY puts {source} of the folder at {at or dest}, where it could change upstream's "
                                 "source; a copyleft tool's folder puts its own files in /opt/knight alone")
        elif name == "RUN" and any(_binds_folder(mount, named) for mount in re.findall(r"--mount[=\s]+(\S+)", instruction[1])):
            found.append(f"{where}: RUN mounts the build folder, or a stage that may hold a file of it, so a step reads the folder's files with no COPY; "
                         "a copyleft tool's folder takes no such mount")
        elif name == "RUN" and (tool := _edits_source(instruction[1])) is not None:
            found.append(f"{where}: RUN edits files with {tool}, and the folder says upstream's source is unmodified")
        elif name == "RUN" and (tool := _moves_own(instruction[1], now.own, now.workdir)) is not None:
            found.append(f"{where}: RUN hands a file of the folder to {tool} with a place outside /opt/knight, and the folder says upstream's source is "
                         "unmodified")
        if stages:
            stages[-1] = (stages[-1][0], now)
    found.extend(f"{where}: COPY puts {COPYLEFT_WRAPPER} in a stage that holds more than its base; the wrapper is built in a stage of its own"
                 for where in dict.fromkeys(where for _, stage in stages if stage.fetched for where in stage.wrapper))
    return found


def check_copyleft_source(errors: list[str]) -> None:
    """A copyleft tool's build folder says its source is upstream's own, and is held to it.

    The folders are the wrapper folder and the extra builds of each catalog tool whose license names a General Public License,
    the plain, the Affero or the Lesser one, and the ones of `COPYLEFT_PARTS`. Each one's README.md holds `COPYLEFT_LINE` once, on a line of its own; a folder that holds the
    line and is none of these is held to it too. Its Dockerfile then changes nothing of upstream's in the forms
    `_copyleft_build` reads: no file of the folder lands outside Knight's own places, and no step patches or edits in
    place, or hands one of Knight's files to cp and its like. That every archive comes from a host the trust row names, and
    that the file holds no instruction and no line these checks pass over (supply.unread_words), is check_tool_locks's to hold.

    This proves those forms alone. A step can still change a source file another way, such as by a redirect, a cp in a
    folder a variable names or of a path written as a pattern, an install by pip into /opt/knight or a script of the folder's. So
    these forms do not stand in for reading the folder's changes."""
    tools = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    held = dict(COPYLEFT_PARTS)
    for tool, t in sorted(tools.items()):
        said = str(t.get("license") or "")
        if COPYLEFT_NAMED.search(COPYLEFT.sub("", said)):
            errors.append(f"catalog/tools.yaml: {tool}'s license, {said}, names a GNU license in a spelling the copyleft rule does not read; "
                          "write it as the Software Package Data Exchange (SPDX) list does, such as GPL-3.0-only")
        if COPYLEFT.search(said):
            extras = t.get("extra_builds")
            for folder in (t.get("wrapper"), *(extras if isinstance(extras, list) else ())):
                if isinstance(folder, str) and supply.FOLDER.fullmatch(folder.rstrip("/")):
                    held[folder.rstrip("/")] = f"{tool}'s license, {t['license']}"
    for dockerfile in (layout.folder(name, ROOT) / "Dockerfile" for name in layout.holding(ROOT)):
        folder = dockerfile.parent.name
        try:
            readme = (dockerfile.parent / "README.md").read_text(encoding="utf-8") if (dockerfile.parent / "README.md").exists() else ""
            text = dockerfile.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{layout.place(folder)}: cannot be read for its copyleft source: {exc}")
            continue
        lines = readme.splitlines().count(COPYLEFT_LINE)
        if folder in held and lines != 1:
            errors.append(f"{layout.place(folder)}/README.md: holds the line `{COPYLEFT_LINE}` {lines} times and must hold it once, for {held[folder]}")
        if folder in held or lines:
            errors.extend(_copyleft_build(folder, text))


def _staged_table() -> dict[str, tuple[tuple[str, str], ...]]:
    """images.STAGED, read from the module's source as a literal: importing knight.images needs packages the
    repo-checks job does not install (scripts/requirements.txt)."""
    tree = ast.parse(IMAGES_SOURCE.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "STAGED" and node.value is not None:
            return ast.literal_eval(node.value)
    raise ValueError("no STAGED table")


def check_extra_builds(errors: list[str]) -> None:
    """Each folder a catalog tool names under extra_builds builds from the base its wrapper folder's tool lock locks.

    The last FROM, the image itself, names no stage and is that base. Each FROM before it names a stage and builds from
    that same base or from the Go builder containers/nmap/Dockerfile pins for the in-image wrapper (zap-active's pyyaml and wrapper
    stages), so no FROM line names a third image. FROM lines alone are read for it: a COPY --from of another
    image, or a package an earlier RUN installs, is not seen here.

    A lock that names wheels names no base (containers/browser/tool.lock): the base is then the one the wrapper
    folder's own Dockerfile builds from, and since the wheels are what that lock holds, the folder's requirements.txt is
    the wrapper's byte for byte and its Dockerfile installs from it by hash alone (_same_wheels).

    The folder holds no tool.lock of its own, so the tool is locked once and both images move to a new base together,
    and no file of a name images.STAGED stages into it, so the build copies the one file every image of the tool shares.
    A malformed extra_builds entry is check_catalog's to name.
    """
    try:
        staged = _staged_table()
    except (OSError, SyntaxError, ValueError) as exc:
        errors.append(f"src/knight/images.py: cannot read its STAGED table: {exc}")
        return
    tools =yaml.safe_load((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    for name, t in sorted(tools.items()):
        extras, wrapper = t.get("extra_builds"), str(t.get("wrapper") or "").rstrip("/")
        if not isinstance(extras, list) or not wrapper:
            continue
        for folder in extras:
            if not isinstance(folder, str) or not supply.FOLDER.fullmatch(folder) or not layout.folder(folder, ROOT).is_dir():
                continue
            at, held, lock = layout.place(folder), layout.folder(folder, ROOT), f"{layout.place(wrapper)}/{supply.LOCK}"
            for dest, holder in staged.get(folder, ()):
                if (held / dest).is_symlink() or (held / dest).exists():
                    errors.append(f"{at}/{dest}: {folder} holds its own {dest}; the build stages {layout.place(holder)}/{dest} there, so delete it")
            if (held / supply.LOCK).is_symlink() or (held / supply.LOCK).exists():
                errors.append(f"{at}/{supply.LOCK}: {folder} holds its own tool lock; {name}'s image is locked once, in {lock}, so delete it")
            locks = f"the base {lock} locks"
            try:
                first = supply.read_lock(wrapper, ROOT)["artifacts"][0]
                if "ref" not in first:
                    locks = f"the base {layout.place(wrapper)}/Dockerfile builds from"
                    errors.extend(_same_wheels(folder, wrapper))
                base = first["ref"] if "ref" in first else _last_base(wrapper)
            except (supply.LockError, LookupError, TypeError, OSError, UnicodeDecodeError) as exc:
                errors.append(f"{at}/Dockerfile: cannot read {lock} to compare its base: {exc}")
                continue
            try:
                lines = (held / "Dockerfile").read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"{at}/Dockerfile: cannot be read: {exc}")
                continue
            froms = [line.split(None, 1)[1].strip() if len(line.split(None, 1)) == 2 else "" for line in lines if re.match(r"\s*FROM(\s|$)", line, re.IGNORECASE)]
            staged_froms = [supply.FROM_LINE.fullmatch(f"FROM {ref}") for ref in froms]
            if not froms or any(m is None for m in staged_froms) or [m["stage"] is None for m in staged_froms if m] != [False] * (len(froms) - 1) + [True]:
                errors.append(f"{at}/Dockerfile: needs exactly one FROM line with no stage name, last, {locks}")
                continue
            if froms[-1] != base:
                errors.append(f"{at}/Dockerfile: its base {froms[-1]} is not {base}, {locks}; {name}'s images move to a new base together")
            go = _go_builder()
            for m in staged_froms[:-1]:
                if m is not None and m["ref"] not in (base, go):
                    errors.append(f"{at}/Dockerfile: its stage {m['stage']} builds from {m['ref']}, which is neither {locks} nor the Go builder containers/nmap/Dockerfile pins")


def _last_base(folder: str) -> str:
    """The image a build folder's Dockerfile builds from in its last FROM line. A file with none is a LookupError."""
    text = (layout.folder(folder, ROOT) / "Dockerfile").read_text(encoding="utf-8")
    found = [m["ref"] for m in map(supply.FROM_LINE.fullmatch, map(str.strip, text.splitlines())) if m is not None]
    if not found:
        raise LookupError(f"{layout.place(folder)}/Dockerfile has no FROM line")
    return str(found[-1])


def _same_wheels(folder: str, wrapper: str) -> list[str]:
    """Where an extra build's Python packages could differ from its wrapper folder's, whose tool lock names wheels: a
    requirements.txt that is not the wrapper's byte for byte, or a pip install that does not hold them to it by hash."""
    name = "requirements.txt"
    files = [layout.folder(each, ROOT) / name for each in (folder, wrapper)]
    for path in files:
        if path.is_symlink() or not path.is_file():
            return [f"{rel(path)}: missing, or a link; {folder} installs the packages {layout.place(wrapper)}/{name} pins"]
    if files[0].read_bytes() != files[1].read_bytes():
        return [f"{layout.place(folder)}/{name}: differs from {layout.place(wrapper)}/{name}, whose wheels {layout.place(wrapper)}/{supply.LOCK} locks; copy it"]
    return supply._hashed_tree(layout.folder(folder, ROOT))


def _go_builder() -> str | None:
    """The Go builder containers/nmap/Dockerfile pins for the in-image wrapper, its one `FROM golang:` line's image, or None."""
    try:
        found = [line.split()[1] for line in (layout.folder("nmap", ROOT) / "Dockerfile").read_text(encoding="utf-8").splitlines()
                 if line.startswith("FROM golang:") and len(line.split()) > 1]
    except (OSError, UnicodeDecodeError):
        return None
    return found[0] if len(found) == 1 else None


# --- seccomp profiles (C3) ---------------------------------------------------

# How sandbox/seccomp/README.md records the vendored default: its source, the commit it was fetched at and its SHA-256.
SECCOMP_RECORD = (
    re.compile(r"^- Source: <(https://\S+)>$", re.M),
    re.compile(r"^- Commit: `([0-9a-f]{40})`", re.M),
    re.compile(r"^- SHA-256: `([0-9a-f]{64})`$", re.M),
)
SECCOMP_SOURCE = "https://raw.githubusercontent.com/moby/profiles/{}/seccomp/default.json"
SECCOMP_NAME = re.compile(r"[a-z0-9_-]+")  # profile.NAME, which validate holds a seccomp key to
# The least an exploit class profile's removal list takes out: the calls that read or write
# another process's memory. kcmp and perf_event_open need capabilities a container that drops every one lacks, so
# removing them too is belt and braces (sandbox/seccomp/README.md).
SECCOMP_FLOOR = ("ptrace", "process_vm_readv", "process_vm_writev")


def seccomp_holder(data: dict) -> tuple[str, str] | None:
    """How a profile the gate can class exploit is named in check_seccomp's errors, or None for any other profile.

    An exploit class profile is one. So is a profile that takes a `finding` input, whatever class its file says: a
    replay takes the class of the work it replays (the gate's call_class reads replay_of), so a replay of exploit work
    is exploit class work. The pair is the subject and the possessive for the two errors."""
    if data.get("class") == "exploit":
        return "an exploit class profile", "an exploit class profile's seccomp profile"
    inputs = data.get("inputs")
    if isinstance(inputs, dict) and any(isinstance(v, dict) and v.get("type") == "finding" for v in inputs.values()):
        kind = "a profile that takes a finding, whose replay of exploit work is exploit class,"
        return kind, f"the seccomp profile of {kind}"
    return None


# The suggest attack's technique words, in the table's order:
# containers/pyrit/techniques.yaml holds each with one paragraph, and the pyrit.suggest profile's techniques input and containers/pyrit/run's
# closed set name the same words, which tests hold equal. A paragraph is plain text of at most TECHNIQUE_CHARS.
TECHNIQUES = ("escalate", "refine", "branch", "direct")
TECHNIQUE_CHARS = 600


def check_techniques(errors: list[str], text: str | None = None) -> None:
    """containers/pyrit/techniques.yaml (or `text` in its place): a lead and the TECHNIQUES words in order, each a paragraph of
    plain text, at most TECHNIQUE_CHARS characters, with no brace, since containers/pyrit/run passes them as PyRIT's static system
    prompt prefix, which may hold no template syntax, and no paragraph ever holds an objective."""
    where = "containers/pyrit/techniques.yaml"
    try:
        table = yaml.safe_load((layout.folder("pyrit", ROOT) / "techniques.yaml").read_text(encoding="utf-8") if text is None else text)
    except (OSError, yaml.YAMLError) as exc:
        errors.append(f"{where}: cannot be read: {exc}")
        return
    if not isinstance(table, dict) or set(table) != {"lead", "techniques"} or not isinstance(table["techniques"], dict):
        errors.append(f"{where}: must be a map of lead, a paragraph, and techniques, a map of each word to its paragraph")
        return
    if tuple(table["techniques"]) != TECHNIQUES:
        errors.append(f"{where}: techniques must be {', '.join(TECHNIQUES)}, in that order, and no other word")
        return
    for word, paragraph in [("lead", table["lead"]), *table["techniques"].items()]:
        if not isinstance(paragraph, str) or not paragraph.strip():
            errors.append(f"{where}: the {word} paragraph must be text")
        elif len(paragraph) > TECHNIQUE_CHARS:
            errors.append(f"{where}: the {word} paragraph is {len(paragraph)} characters, past {TECHNIQUE_CHARS}")
        elif "{" in paragraph or "}" in paragraph:
            errors.append(f"{where}: the {word} paragraph holds a brace; a paragraph is plain text with no slot")


def check_atomic_trees(errors: list[str]) -> None:
    """containers/invoke-atomic/yaml holds what scripts/make_atomic_json.py reads from the image's pinned YAML files and nothing
    else, so the tree the image answers with is the reviewed file's."""
    if (ROOT / make_atomic_json.FOLDER).is_dir():
        errors.extend(make_atomic_json.problems(ROOT))


# The emulation technique screen. The gate refuses a call by a denied
# technique's id alone (policy/gate.rego denied_atomic_techniques); this check holds the allowlist the invoke-atomic
# image bakes in to a reviewed table, its tactics too, under config/, not catalog/, whose every file the gate loads as
# policy data.
EMULATE_TABLE = "config/emulate-techniques.yaml"
EMULATE_ALLOWLIST = "containers/invoke-atomic/allowlist.yaml"
EMULATE_TABLE_KEYS = {"format", "denied_tactics", "denied_techniques", "techniques"}
# The floor of each denied set and the strict reader are knight.emulate_screen's, which knight plan --emulate reads
# too, so the checker and the plan never read the table two ways.
EMULATE_DENIED_TACTICS = emulate_screen.DENIED_TACTICS
EMULATE_DENIED_TECHNIQUES = emulate_screen.DENIED_TECHNIQUES
EMULATE_ROW_KEYS = {"technique", "guid", "name"}
EMULATE_DOCKERFILE = "containers/invoke-atomic/Dockerfile"
EMULATE_FIXTURES = "tests/fixtures/invoke-atomic"
EMULATE_GATE = "policy/gate.rego"
# The gate's denied set as the file writes it: technique ids and commas between the braces and nothing else, so an id
# in a comment never counts as held.
EMULATE_GATE_SET = re.compile(r'^denied_atomic_techniques := \{\n((?:\s*"T[0-9]{4}(?:\.[0-9]{3})?",?)+)\s*\}$', re.M)
# The one shape of a line that may name a path under /opt/atomics/: Invoke-AtomicTest loads /opt/atomics/<T>/<T>.yaml by
# the name it is given and never compares the file's own attack_technique with it, so the file fetched to a technique's
# place must be the Atomic library's file of that same technique.
ATOMIC_ADD = re.compile(r"ADD --checksum=sha256:([0-9a-f]{64}) https://raw\.githubusercontent\.com/redcanaryco/"
                        r"atomic-red-team/[0-9a-f]{40}/atomics/(T[0-9]{4}(?:\.[0-9]{3})?)/\2\.yaml /opt/atomics/\2/\2\.yaml")
FILE_SHA256 = re.compile(r"[0-9a-f]{64}")
# What this check cannot see, left for the image itself: a RUN that copies into the folder it
# names whole, or that builds the path from parts. So containers/invoke-atomic/selftest.ps1 hashes each file under /opt/atomics
# against its pin and holds the list of them to the allowlist's techniques and no other, and
# tests/test_check_repo_emulate.py holds its pins equal to config/emulate-techniques.yaml's file_sha256.
# containers/invoke-atomic/README.md and docs/engineering/known-gaps.md say the same.
# Every line holding the word atomics in any case is read. A RUN line may name the Atomic
# folder only whole: each path part that begins with atomics, in any case, must be /opt/atomics followed by neither a
# path nor a longer name. The shipped build's one RUN sets the folder's modes and names no file in it; the word inside
# a longer file name (install-atomicsfolder.ps1, which it removes) is no path part.
ATOMICS_WORD = re.compile(r"atomics", re.IGNORECASE)
ATOMICS_PART = re.compile(r"(?<![A-Za-z0-9_-])atomics", re.IGNORECASE)
ATOMICS_WHOLE = re.compile(r"(?<=/opt/)atomics(?![/A-Za-z0-9_.-])")
TACTIC_ID = re.compile(r"TA[0-9]{4}")


_EmulateReader = emulate_screen.Reader
_emulate_load = emulate_screen.load


def _emulate_ids(errors: list[str], key: str, ids: object, pattern: re.Pattern[str], kind: str) -> list[str]:
    """`ids` checked as a list of `kind` ids, each once; every fault is named against the table."""
    if not isinstance(ids, list):
        errors.append(f"{EMULATE_TABLE}: {key} must be a list of {kind} ids")
        return []
    good: list[str] = []
    for i in ids:
        if not (isinstance(i, str) and pattern.fullmatch(i)):
            errors.append(f"{EMULATE_TABLE}: {key} holds {i!r}, which is not a {kind} id")
        elif i in good:
            errors.append(f"{EMULATE_TABLE}: {key} names {i} twice")
        else:
            good.append(i)
    return good


def _emulate_table(errors: list[str], text: str) -> tuple[set[str], set[str], dict[str, list[str]], dict[str, str],
                                                          dict[str, dict[str, dict[str, str]]]] | None:
    """The table's denied tactics, denied techniques, each row's tactics, each row's file_sha256 and its reviewed
    words, or None after naming why it cannot be used."""
    try:
        data = _emulate_load(text)
    except yaml.YAMLError as exc:
        errors.append(f"{EMULATE_TABLE}: cannot be read: {exc}")
        return None
    if (not isinstance(data, dict) or set(data) != EMULATE_TABLE_KEYS or data["format"] != "knight-emulate-screen/1"
            or not isinstance(data["techniques"], dict)):
        errors.append(f"{EMULATE_TABLE}: must be a map of format knight-emulate-screen/1, denied_tactics,"
                      " denied_techniques and techniques, a map of each technique id to its name and tactics")
        return None
    start = len(errors)
    tactics = _emulate_ids(errors, "denied_tactics", data["denied_tactics"], TACTIC_ID, "tactic")
    techniques = _emulate_ids(errors, "denied_techniques", data["denied_techniques"], ATTACK_ID, "technique")
    if len(errors) == start:  # the floor is read only off two whole lists, so one bad id is named once
        for key, floor, held in (("denied_tactics", EMULATE_DENIED_TACTICS, tactics),
                                 ("denied_techniques", EMULATE_DENIED_TECHNIQUES, techniques)):
            if missing := [i for i in floor if i not in held]:
                errors.append(f"{EMULATE_TABLE}: {key} must hold {', '.join(missing)}, which the emulate lane denies"
                              " by name (docs/tools/emulate.md)")
    rows: dict[str, list[str]] = {}
    pins: dict[str, str] = {}
    reviewed: dict[str, dict[str, dict[str, str]]] = {}
    for technique, row in data["techniques"].items():
        if not (isinstance(technique, str) and ATTACK_ID.fullmatch(technique)):
            errors.append(f"{EMULATE_TABLE}: techniques holds {technique!r}, which is not a technique id")
            continue
        if (not emulate_screen.row_ok(row) or not isinstance(row["name"], str)
                or not row["name"].strip() or not isinstance(row["tactics"], list) or not row["tactics"]
                or not isinstance(row["file_sha256"], str) or not FILE_SHA256.fullmatch(row["file_sha256"])):
            errors.append(f"{EMULATE_TABLE}: {technique} must name its tactics and its file: a map of name, its ATT&CK"
                          " name, tactics, a list of one or more tactic ids, and file_sha256, the SHA-256 of the Atomic"
                          " file the image holds for it; and, only for a test that holds a watched word, reviewed, a map of"
                          " its guid to a map of each such word to the reason it may stay")
            continue
        rows[technique] = _emulate_ids(errors, f"{technique} tactics", row["tactics"], TACTIC_ID, "tactic")
        pins[technique] = row["file_sha256"]
        reviewed[technique] = row.get(emulate_screen.REVIEWED, {})
    if len(errors) > start:
        return None
    return set(tactics), set(techniques), rows, pins, reviewed


def _emulate_files(errors: list[str], tests: list[dict[str, str]], pins: dict[str, str],
                   reviewed: dict[str, dict[str, dict[str, str]]], dockerfile: str, fixtures: Path) -> None:
    """Each allowlisted technique is bound to the one file the image holds under its name: one ADD fetches the Atomic
    library's file of that same technique to its place, no other line names a path under /opt/atomics/, the table
    pins that ADD's SHA-256, a copy of the file sits under tests/fixtures/invoke-atomic/ with those bytes, the file's
    own attack_technique is the technique, and it holds each allowlisted test of it once. A test that holds a watched
    word (emulate_screen.WATCHED_WORDS) needs a reason for it in the table's row, and a reason for a word its test does
    not hold, or for a test the allowlist does not list, is refused too, so none outlives what it was given for."""
    adds: dict[str, list[str]] = {}
    for n, line in enumerate(dockerfile.splitlines(), 1):
        if not ATOMICS_WORD.search(line):
            continue
        found = ATOMIC_ADD.fullmatch(line.strip())
        if found is not None:
            adds.setdefault(found.group(2), []).append(found.group(1))
            continue
        parts = [m.start() for m in ATOMICS_PART.finditer(line)]
        if line.lstrip().upper().startswith("RUN ") and parts == [m.start() for m in ATOMICS_WHOLE.finditer(line)]:
            continue
        errors.append(f"{EMULATE_DOCKERFILE}:{n}: a line naming the Atomic folder, in any spelling, must be one ADD of"
                      " the Atomic library's atomics/<T>/<T>.yaml to /opt/atomics/<T>/<T>.yaml, the same technique at"
                      " both ends, or a RUN that names /opt/atomics whole and no path in it, so the file the image runs"
                      " under a name is that technique's")
    listed = sorted({t["technique"] for t in tests})
    for technique in sorted(set(adds) - set(listed)):
        errors.append(f"{EMULATE_DOCKERFILE}: fetches the Atomic file of {technique}, which {EMULATE_ALLOWLIST} does not"
                      " name; the image holds the files of the allowlisted techniques and no other")
    for technique in listed:
        sums = adds.get(technique, [])
        if len(sums) != 1:
            errors.append(f"{EMULATE_DOCKERFILE}: {EMULATE_ALLOWLIST} names {technique}, which {len(sums)} ADD lines"
                          " fetch; it must be one")
            continue
        if pins[technique] != sums[0]:
            errors.append(f"{EMULATE_TABLE}: {technique} pins file_sha256 {pins[technique]}, and {EMULATE_DOCKERFILE}"
                          f" fetches {sums[0]}; a new file is a new review of its row")
            continue
        where = f"{EMULATE_FIXTURES}/{technique}.yaml"
        try:
            body = (fixtures / f"{technique}.yaml").read_bytes()
        except OSError:
            errors.append(f"{where}: no copy of the Atomic file the image holds for {technique}, so its technique and"
                          " tests cannot be read")
            continue
        if hashlib.sha256(body).hexdigest() != sums[0]:
            errors.append(f"{where}: is not the file {EMULATE_DOCKERFILE} pins for {technique} (SHA-256 {sums[0]})")
            continue
        # Read by the reader that writes the image's stored tree, so the test checked here is the one that runs: it caps
        # the file's size, depth and values, and refuses a key repeated in any case.
        try:
            doc = make_atomic_json.read(body)
        except make_atomic_json.AtomicYamlError as exc:
            errors.append(f"{where}: cannot be read: {exc}")
            continue
        held = doc.get("attack_technique")
        if held != technique:
            errors.append(f"{where}: is the Atomic file of {held}, not of {technique}, so the image would run another"
                          " technique's tests under an allowlisted name")
            continue
        atomic = doc.get("atomic_tests") if isinstance(doc.get("atomic_tests"), list) else []
        for test in (t for t in tests if t["technique"] == technique):
            held_tests = [x for x in atomic if isinstance(x, dict) and x.get("auto_generated_guid") == test["guid"]]
            alike = [x for x in atomic if isinstance(x, dict) and _guid_digits(x.get("auto_generated_guid")) == _guid_digits(test["guid"])]
            if len(held_tests) != 1:
                errors.append(f"{where}: holds the allowlisted test {test['guid']} {len(held_tests)} times; it must hold"
                              " it once")
            elif len(alike) != 1:
                errors.append(f"{where}: holds a second test whose guid is {test['guid']} in another spelling; the image's"
                              " module compares guids with no regard to case, so it would run that one too, unreviewed")
            elif broken := _atomic_promise_broken(held_tests[0], test["name"]):
                errors.append(f"{where}: the allowlisted test {test['guid']} {broken}; {EMULATE_ALLOWLIST} promises every"
                              " listed test supports linux, needs no elevation, has a cleanup command and has no"
                              " dependencies")
            else:
                words, given = emulate_screen.watched_words(held_tests[0]), reviewed[technique].get(test["guid"], {})
                if unread := [w for w in words if w not in given]:
                    errors.append(f"{where}: the allowlisted test {test['guid']} holds {', '.join(unread)} in its command, its"
                                  f" cleanup or an input's default, and {EMULATE_TABLE} gives no reason under {technique}'s"
                                  " reviewed; a person reads the test and writes one, or the test leaves the allowlist")
                if idle := [w for w in given if w not in words]:
                    errors.append(f"{EMULATE_TABLE}: {technique} gives a reason for {', '.join(idle)} in test {test['guid']},"
                                  " which does not hold it")
    for technique, given in sorted(reviewed.items()):
        if gone := sorted(set(given) - {t["guid"] for t in tests if t["technique"] == technique}):
            errors.append(f"{EMULATE_TABLE}: {technique} reviews {', '.join(gone)}, which {EMULATE_ALLOWLIST} does not list")


def _guid_digits(value: object) -> str:
    """The hex digits of a test's guid in lower case and nothing else. Invoke-AtomicTest picks its tests with PowerShell's
    -contains, which reads two spellings that differ in case, or in a character its culture gives no weight, as one."""
    return re.sub(r"[^0-9a-f]", "", str(value).lower())


def _atomic_promise_broken(test: dict[str, object], name: str) -> str | None:
    """The first of the allowlist header's promises an Atomic test breaks, in words, or None when it keeps them all and
    its name is the allowlist row's: a test with no cleanup leaves what it made on the host, and one with dependencies
    would fetch onto it. One with no `command` text, a key in another case among them, was not read for its words."""
    executor = test.get("executor")
    platforms = test.get("supported_platforms")
    cleanup = executor.get("cleanup_command") if isinstance(executor, dict) else None
    if test.get("name") != name:
        return f"is named {test.get('name')!r} in its file and {name!r} on the allowlist"
    if not isinstance(platforms, list) or "linux" not in platforms:
        return "does not support linux"
    if not isinstance(executor, dict):
        return "has no executor"
    if executor.get("elevation_required") not in (None, False):
        return "needs elevation"
    if not isinstance(command := executor.get("command"), str) or not command.strip():
        return "has no command"
    if not isinstance(cleanup, str) or not cleanup.strip():
        return "has no cleanup command"
    if test.get("dependencies") or test.get("dependency_executor_name"):
        return "has dependencies"
    if odd := emulate_screen.odd_key(test):
        return f"holds the key {odd!r}, which the image reads in any case and this check does not"
    return None


def check_emulate_screen(errors: list[str], allowlist: str | None = None, table: str | None = None,
                         dockerfile: str | None = None, fixtures: Path | None = None, gate: str | None = None) -> None:
    """Every test containers/invoke-atomic/allowlist.yaml lists (or `allowlist` in its place) has a reviewed row in
    config/emulate-techniques.yaml (or `table`), and is in no denied tactic and is no denied technique.

    A technique is denied when the table's denied_techniques names it or, for a sub-technique, its parent; it is in a
    denied tactic when its row's tactics hold one of denied_tactics. A sub-technique takes no row from its parent, since
    ATT&CK may place it under other tactics. A malformed table or allowlist is refused whole, before any test is read:
    the allowlist must be exactly format knight-atomic-allowlist/1 and tests, each row exactly technique, guid and name,
    as text, and no mapping of either file may hold a key twice in any case (_EmulateReader). Once every test passes,
    each allowlisted technique is bound to the file the image holds under its name (_emulate_files), with
    containers/invoke-atomic/Dockerfile (or `dockerfile`) and the copies under tests/fixtures/invoke-atomic/ (or `fixtures`).

    The gate's own denied_atomic_techniques (policy/gate.rego, or `gate`) must be exactly the table's denied_techniques:
    the gate reads no config file, so it holds a copy, and a copy that lost an id would let that technique run under a
    signature. Checked here because the unit tests do not run on a pull request.
    """
    try:
        table_text = (ROOT / EMULATE_TABLE).read_text(encoding="utf-8") if table is None else table
        allow_text = (ROOT / EMULATE_ALLOWLIST).read_text(encoding="utf-8") if allowlist is None else allowlist
        docker_text = (ROOT / EMULATE_DOCKERFILE).read_text(encoding="utf-8") if dockerfile is None else dockerfile
        gate_text = (ROOT / EMULATE_GATE).read_text(encoding="utf-8") if gate is None else gate
    except OSError as exc:
        errors.append(f"emulate screen: cannot be read: {exc}")
        return
    screen = _emulate_table(errors, table_text)
    if screen is None:
        return
    denied_tactics, denied_techniques, rows, pins, reviewed = screen
    copies = EMULATE_GATE_SET.findall(gate_text)
    if len(copies) != 1:
        errors.append(f"{EMULATE_GATE}: must write denied_atomic_techniques once, as technique ids alone, one set the"
                      f" checker can hold to {EMULATE_TABLE}")
    elif differ := sorted(denied_techniques ^ set(re.findall(r"T[0-9]{4}(?:\.[0-9]{3})?", copies[0]))):
        errors.append(f"{EMULATE_GATE}: denied_atomic_techniques and {EMULATE_TABLE} denied_techniques differ on"
                      f" {', '.join(differ)}; the gate must deny what the reviewed table denies, no less and no more")
    try:
        listed = _emulate_load(allow_text)
    except yaml.YAMLError as exc:
        errors.append(f"{EMULATE_ALLOWLIST}: cannot be read: {exc}")
        return
    tests = listed["tests"] if isinstance(listed, dict) and set(listed) == {"format", "tests"} else None
    if (not isinstance(tests, list) or listed["format"] != "knight-atomic-allowlist/1"
            or not all(isinstance(t, dict) and set(t) == EMULATE_ROW_KEYS and all(isinstance(v, str) for v in t.values())
                       for t in tests)):
        errors.append(f"{EMULATE_ALLOWLIST}: must be a map of format knight-atomic-allowlist/1 and tests, a list of"
                      " technique, guid and name rows, for the emulate screen to read")
        return
    start = len(errors)
    for test in tests:
        technique, guid = test["technique"], test["guid"]
        parent = technique.split(".", 1)[0]
        named = f"{EMULATE_ALLOWLIST}: test {guid} ({technique})"
        if technique in denied_techniques or parent in denied_techniques:
            errors.append(f"{named} is the denied technique {technique if technique in denied_techniques else parent}; the emulate lane runs no "
                          + ("social engineering" if parent in emulate_screen.REASONS["social_engineering"] else
                             "test that clears logs, tampers with the defender, does damage or opens command and control"))
        elif technique not in rows:
            errors.append(f"{EMULATE_ALLOWLIST}: test {guid} names {technique}, which has no reviewed row in"
                          f" {EMULATE_TABLE}, so its tactics are unknown and it is refused")
        elif denied := [t for t in rows[technique] if t in denied_tactics]:
            errors.append(f"{named} is in the denied tactic {denied[0]}; the emulate lane runs no command and control,"
                          " impact or defense impairment test")
    if len(errors) == start:
        _emulate_files(errors, tests, pins, reviewed, docker_text, ROOT / EMULATE_FIXTURES if fixtures is None else fixtures)


def check_seccomp(errors: list[str]) -> None:
    """Knight's seccomp profiles are Docker's default less a removal list, or plus an add list, and every exploit class
    profile names one.

    The vendored sandbox/seccomp/docker-default.json has the SHA-256 sandbox/seccomp/README.md records, from moby's profiles repository
    at the commit it records. Each sandbox/seccomp/<name>.remove names system calls the default allows, each once, and
    sandbox/seccomp/<name>.json beside it is byte for byte what scripts/make_seccomp.py writes from the two. Each
    sandbox/seccomp/<name>.add names, each once, only calls of make_seccomp.ADD_RULES, the namespace calls Chromium's sandbox
    needs, has no removal list beside it, and its sandbox/seccomp/<name>.json is what the script writes and keeps every rule
    and key of the default as `native` leaves it (no 32-bit sub-architecture, no socketcall), its own rules after them. Every other JSON file there has one of the two lists.
    A profile file naming `seccomp` names one of those files, is a runc profile, has no
    `resolve_argv` of its own and never names the default itself; an exploit class profile, and a profile that takes a
    finding (seccomp_holder), names one, whose removal list takes out at least SECCOMP_FLOOR (C3). profile.validate
    holds the key to a plain name, the runc class and no resolve step of its own at load, and
    binding.members and container._seccomp_copy, which Docker._run calls before the call's commit, refuse a named file
    that is gone.
    """
    folder = ROOT / make_seccomp.FOLDER
    default_at = f"{make_seccomp.FOLDER}/{make_seccomp.DEFAULT}"
    readme_at = f"{make_seccomp.FOLDER}/README.md"
    try:
        readme = (folder / "README.md").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{readme_at}: cannot be read: {exc}")
        readme = ""
    found = [pattern.search(readme) for pattern in SECCOMP_RECORD]
    recorded = None
    if not all(found):
        errors.append(f"{readme_at}: records no source, commit and SHA-256 for {default_at}")
    else:
        url, commit, recorded = (m.group(1) for m in found if m)
        if url != SECCOMP_SOURCE.format(commit):
            errors.append(f"{readme_at}: its source {url} is not {SECCOMP_SOURCE.format(commit)}, the default at the commit it records")
    default: bytes | None = None
    rules: dict = {}
    try:
        default = (folder / make_seccomp.DEFAULT).read_bytes()
        rules = json.loads(default)
        make_seccomp.allowed(rules)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append(f"{default_at}: cannot be read as a seccomp profile: {exc}")
        default = None
    if default is not None and recorded is not None:
        got = hashlib.sha256(default).hexdigest()
        if got != recorded:
            errors.append(f"{default_at}: its SHA-256 is {got}, not the {recorded} {readme_at} records")
    cut = {p.stem for p in under(folder, "*.remove")}
    removes: dict[str, list[str]] = {}
    for remove in under(folder, "*.remove"):
        at = remove.relative_to(ROOT).as_posix()
        try:
            names = make_seccomp.names(remove.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{at}: cannot be read: {exc}")
            continue
        removes[remove.stem] = names
        if not names:
            errors.append(f"{at}: names no syscall")
        bare = [n.split()[0] for n in names]
        for name in sorted({n for n in bare if bare.count(n) > 1}):
            errors.append(f"{at}: names {name} more than once")
        if default is None:
            continue
        try:
            for name in filter(None, (make_seccomp.not_allowed(rules, line) for line in names)):
                errors.append(f"{at}: {name} is not a name {default_at} allows, so removing it changes nothing")
        except ValueError as exc:
            errors.append(f"{at}: a name takes whole numbers after it and nothing else: {exc}")
            continue
        out = remove.with_suffix(".json")
        out_at = out.relative_to(ROOT).as_posix()
        if not out.is_file():
            errors.append(f"{at}: has no {out_at} beside it; run scripts/make_seccomp.py")
        elif out.read_bytes() != make_seccomp.cut(default, names):
            errors.append(f"{out_at}: is not what scripts/make_seccomp.py writes from {default_at} and {at}; run it")
    added = {p.stem for p in under(folder, "*.add")}
    allowed_adds = ", ".join(make_seccomp.ADD_RULES)
    for add in under(folder, "*.add"):
        at = add.relative_to(ROOT).as_posix()
        try:
            names = make_seccomp.names(add.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{at}: cannot be read: {exc}")
            continue
        if not names:
            errors.append(f"{at}: names no syscall")
        for name in sorted({n for n in names if names.count(n) > 1}):
            errors.append(f"{at}: names {name} more than once")
        unknown = [n for n in names if n not in make_seccomp.ADD_RULES]
        for name in unknown:
            errors.append(f"{at}: {name} is not one of the namespace calls Chromium's sandbox needs ({allowed_adds})")
        if add.stem in cut:
            errors.append(f"{at}: {make_seccomp.FOLDER}/{add.stem}.remove sits beside it; a Knight seccomp profile "
                          "either adds to the default or removes from it")
        if default is None:
            continue
        out = add.with_suffix(".json")
        out_at = out.relative_to(ROOT).as_posix()
        if not out.is_file():
            errors.append(f"{at}: has no {out_at} beside it; run scripts/make_seccomp.py")
            continue
        written = out.read_bytes()
        if unknown or written != make_seccomp.extend(default, names):
            errors.append(f"{out_at}: is not what scripts/make_seccomp.py writes from {default_at} and {at}; run it")
        try:
            base, doc = make_seccomp.native(json.loads(default)), json.loads(written)  # the default as every written file runs it
            kept = (isinstance(doc, dict) and {k: v for k, v in doc.items() if k != "syscalls"} == {k: v for k, v in base.items() if k != "syscalls"}
                    and isinstance(doc.get("syscalls"), list) and doc["syscalls"][:len(base["syscalls"])] == base["syscalls"])
        except ValueError:
            kept = False
        if not kept:
            errors.append(f"{out_at}: drops or changes a rule or key of {default_at}; an add list only appends rules "
                          "after the default's")
    shipped = {p.stem for p in under(folder, "*.json") if p.name != make_seccomp.DEFAULT}
    for stem in sorted(shipped - cut - added):
        errors.append(f"{make_seccomp.FOLDER}/{stem}.json: has no {make_seccomp.FOLDER}/{stem}.remove; every Knight seccomp profile is cut from {default_at} by one")
    for f in under(ROOT / "profiles", "*/*.yaml"):
        at = f.relative_to(ROOT).as_posix()
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            continue
        holder = seccomp_holder(data)
        if "seccomp" not in data:
            if holder is not None:
                errors.append(f"{at}: {holder[0]} names no seccomp profile; name one of {make_seccomp.FOLDER}/ (C3)")
            continue
        named = data["seccomp"]
        isolation = data.get("isolation", "runc")
        if not isinstance(named, str) or not SECCOMP_NAME.fullmatch(named):
            errors.append(f"{at}: seccomp {named!r} must name a file of {make_seccomp.FOLDER}/ by its plain name")
        elif f"{named}.json" == make_seccomp.DEFAULT:
            errors.append(f"{at}: seccomp {named!r} names Docker's default itself, not a Knight profile cut from it")
        elif named not in shipped:
            errors.append(f"{at}: seccomp {named!r} names no {make_seccomp.FOLDER}/{named}.json")
        elif holder is not None and named in removes:
            for name in SECCOMP_FLOOR:
                if name not in removes[named]:
                    errors.append(f"{at}: seccomp {named!r} leaves {name} allowed; {holder[1]} removes at least {', '.join(SECCOMP_FLOOR[:-1])} and {SECCOMP_FLOOR[-1]} (C3)")
        if isolation != "runc":
            errors.append(f"{at}: seccomp {named!r} is for a runc profile, and this one names isolation {isolation!r}")
        if "resolve_argv" in data:
            # run.resolve runs such a profile as its own lookup, under an Isolation that binds no seccomp hash.
            errors.append(f"{at}: seccomp {named!r} is refused on a profile with its own resolve_argv; its name lookup runs the same profile under no bound seccomp hash")


# --- Chromium's own sandbox -----------------------------

# The spellings that turn Chromium's sandbox, or its setuid layer, off: a command line switch, or Playwright's launch
# option set false in Python or in JavaScript, bare or as a quoted key.
SANDBOX_OFF = re.compile(
    r"(?<![\w-])--(?:no-sandbox|disable-setuid-sandbox)(?![\w-])"
    r"|[\"']?\b(?:chromium_sandbox|chromiumSandbox)\b[\"']?\s*[=:]\s*(?:False|false)\b"
)


# A browser image folder is a build folder whose Dockerfile or Containerfile builds from an image of Playwright's own
# repository, at any tag or digest, as FROM or as COPY --from: the image that carries the Chromium build Playwright
# drives. containers/browser/ is the one today. A folder that installs the playwright package with no browser, as containers/crawler/ does,
# is not one. check_catalog holds the catalog's browser_profiles mark to it, and check_browser_sandbox reads every
# build folder, these among them. Docker reads a registry's host name in any case and with a port, so the registry is
# compared in lower case with its port left off.
BROWSER_IMAGE = ("mcr.microsoft.com", "playwright")


def _registry_host(registry: str) -> str:
    """A registry as its host name in lower case, with any :port left off."""
    host, colon, port = registry.rpartition(":")
    return (host if colon and port.isdigit() else registry).lower()


def browser_folders(root: Path) -> set[str]:
    """The build folders, from the repository root, that build from an image of Playwright's repository."""
    registry, repository = BROWSER_IMAGE
    return {str(PurePosixPath(p.file).parent) for p in pins.dockerfile_pins(root)
            if _registry_host(p.registry) == registry
            and (p.repository == repository or p.repository.startswith(repository + "/"))}


def check_browser_sandbox(errors: list[str]) -> None:
    """No tracked file of a build folder, a profile or a script turns Chromium's own sandbox off.

    containers/browser/browse.py launches Chromium with chromium_sandbox=True, and a renderer a hostile page breaks must still
    meet that sandbox before the container. Each line of a file in a folder that holds a Dockerfile or Containerfile,
    under profiles/ or under scripts/ that names --no-sandbox, --disable-setuid-sandbox, or chromium_sandbox or
    chromiumSandbox set false, fails, named with its line. This file names the spellings, so it is not read.
    """
    folders = sorted({folder for folder, _ in pins.build_files(ROOT) if folder != "."} | {"profiles", "scripts"})
    names = [n for n in tracked.files(ROOT) if n != "scripts/check_repo.py" and any(n.startswith(f + "/") for f in folders)]
    for name in names:
        try:
            text = (ROOT / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for m in SANDBOX_OFF.finditer(line):
                errors.append(f"{name}:{number}: {m.group(0)} turns Chromium's own sandbox off; the browser launches with "
                              "chromium_sandbox=True and no switch that disables it")


# --- the disguise packages ----------------------------------------------------------

# The Python packages whose purpose is disguise: patchright, a Playwright driver built to go undetected, and
# browserforge with the fingerprint data it reads. A build folder that pins one is the wrapper of a catalog tool with a
# disguised_profiles mark, so the gate holds every call to it to its own signature (policy/gate.rego, disguised_call).
DISGUISE_PACKAGES = frozenset({"patchright", "browserforge", "apify-fingerprint-datapoints"})
# The folders that pin one with no mark, each with why. The owner's call replaces Scrapling's fetcher and spider.
DISGUISE_EXCEPTIONS = {
    "crawler": ("Scrapling's fetchers extra brings patchright and browserforge, imported at every crawl and called by "
                "none (docs/engineering/known-gaps.md, the crawler's disguise packages row)"),
}


def _package_name(line: str) -> str:
    """A requirement line's package name as pip compares it: lower case, runs of -, _ and . as one -."""
    name = re.split(r"[=<>!~;\[ ]", line.strip(), maxsplit=1)[0]
    return re.sub(r"[-_.]+", "-", name).lower()


def check_disguise_packages(errors: list[str]) -> None:
    """No build folder pins a disguise package unless it is the wrapper of a catalog tool with a disguised_profiles
    mark, or one of DISGUISE_EXCEPTIONS."""
    try:
        tools = (yaml.safe_load((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8")) or {})["catalog"]["tools"]
    except (OSError, KeyError, TypeError, yaml.YAMLError):
        return
    # Any mark that is not null and not an empty list, as the gate reads one (a Low).
    marked = {str(t.get("wrapper", "")).rstrip("/") for t in tools.values()
              if isinstance(t, dict) and t.get("disguised_profiles") not in (None, [])}
    for name in sorted(tracked.files(ROOT)):
        held, _, file = name.rpartition("/")
        folder = layout.short(held)
        # A folder one deep at the top is read too: nothing builds from one, and none may bring such a package back there.
        if not file.endswith(("requirements.txt", "requirements.in")) or not held or (folder is None and "/" in held):
            continue
        if folder is not None and (folder in marked or folder in DISGUISE_EXCEPTIONS):
            continue
        text = (ROOT / name).read_text(encoding="utf-8")
        found = sorted({_package_name(line) for line in text.splitlines()
                        if line.strip() and not line.lstrip().startswith(("#", "--"))} & DISGUISE_PACKAGES)
        for package in found:
            message = (f"{held}/{file.removesuffix('.in').removesuffix('.txt')}.txt: {package} is a disguise package, so {held}/ must be the wrapper of "
                       "a catalog tool whose disguised_profiles mark holds its calls to their own signature")
            if message not in errors:
                errors.append(message)


# --- recommended local models (decision 0017, point 5) ----------------------

MODEL_TIERS = ("cpu_laptop", "apple_silicon", "single_gpu", "multi_gpu")
UNFILLED = "to be filled by the benchmark"
UNMEASURED = "not yet benchmarked"
MODEL_KEYS = {"name", "license", "gated", "parameters", "download_gb", "runners", "benchmark", "source"}
RUNNERS = {"ollama", "lm_studio", "vllm", "sglang"}
# Which runners load which weights: Ollama pulls its own library tags, GGUF suits Ollama and LM Studio,
# safetensors suits vLLM and SGLang.
SERVES = {"ollama_tag": {"ollama"}, ".gguf": {"ollama", "lm_studio"}, ".safetensors": {"vllm", "sglang"}}
KIND_NAMES = {"ollama_tag": "an Ollama library tag", ".gguf": "GGUF weights", ".safetensors": "safetensors weights"}
MAX_GB = 10_000
WEIGHTS = (".safetensors", ".gguf")
# The small files vLLM and SGLang read beside safetensors weights; none runs code while setup keeps
# trust_remote_code off. A .model file must be a SentencePiece tokenizer by name.
SIDE_FILES = (".json", ".txt")
TOKENIZER = re.compile(r"(tokenizer[A-Za-z0-9._-]*|[A-Za-z0-9._-]+\.spm)\.model")
# Loading these can run code, and scanners have been bypassed (decision 0017).
PICKLE = (".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle")
OLLAMA_PIN = re.compile(r"[a-z0-9][a-z0-9._-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}")
# huggingface_hub's validate_repo_id: word characters, dots and dashes, no -- or .., no .git ending.
HF_REPO = re.compile(r"\b[\w.-]{1,96}\b/\b[\w.-]{1,96}\b", re.ASCII)
FILE_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _difference(have: set, want: set) -> str:
    missing, extra = sorted(want - have), sorted(have - want)
    return "; ".join(x for x in (f"missing {', '.join(missing)}" if missing else "", f"unknown {', '.join(extra)}" if extra else "") if x)


def check_models(errors: list[str]) -> None:
    """config/models.toml: the four hardware tiers, and every listed model pinned, licensed and free of pickle files."""
    where = "config/models.toml"
    try:
        doc = tomllib.loads((ROOT / "config" / "models.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"{where}: cannot be read: {exc}")
        return
    if set(doc) != {"format", "tier"} or type(doc["format"]) is not int or doc["format"] != 1:
        errors.append(f"{where}: must hold exactly format = 1 and the [tier] tables")
        return
    tiers = doc["tier"]
    if not isinstance(tiers, dict) or set(tiers) != set(MODEL_TIERS):
        errors.append(f"{where}: tiers must be exactly {', '.join(MODEL_TIERS)}")
        return
    for name in MODEL_TIERS:
        tier = tiers[name]
        at = f"{where}: [tier.{name}]"
        if not isinstance(tier, dict) or not set(tier) <= {"description", "status", "models"}:
            errors.append(f"{at} may hold only description, status and models")
            continue
        if not isinstance(tier.get("description"), str) or not tier["description"].strip():
            errors.append(f"{at} needs a description")
        if "status" in tier and (not isinstance(tier["status"], str) or not tier["status"].strip()):
            errors.append(f"{at} status must be text")
        models = tier.get("models", [])
        if not isinstance(models, list):
            errors.append(f"{at} models must be a list of tables")
            continue
        measured = [m for m in models if isinstance(m, dict) and _measurements(m.get("benchmark"))]
        if not measured and tier.get("status") != UNFILLED:
            errors.append(f"{at} has no benchmarked model, so its status must say \"{UNFILLED}\"")
        if measured and tier.get("status") == UNFILLED:
            errors.append(f"{at} has a benchmarked model, so its status can no longer say \"{UNFILLED}\"")
        names = [m.get("name") for m in models if isinstance(m, dict)]
        for dup in sorted({n for n in names if isinstance(n, str) and names.count(n) > 1}):
            errors.append(f"{at} lists {dup} twice")
        for i, m in enumerate(models):
            check_model(errors, f"{at} model {i + 1}", m)


def _measurements(value: object) -> list[str]:
    """A benchmark field's measurements, oldest first: one line, or a list of lines. "not yet benchmarked" is none."""
    lines = value if isinstance(value, list) else [value]
    return [x for x in lines if isinstance(x, str) and x.strip() and x.strip().lower() != UNMEASURED]


SUITE = re.compile(r"advisor eval suite ([0-9a-f]{12})\b")


def current_suite_id() -> str | None:
    """The advisor evaluation's suite id for this checkout, or None when Knight's code cannot be loaded here."""
    try:
        # From its source alone, so a compiled file in evals/advisor/__pycache__ never runs in its place.
        file = str(ROOT / "evals" / "advisor" / "advisor_eval.py")
        spec = importlib.util.spec_from_file_location("knight_advisor_eval", file,
                                                      loader=SourceOnlyLoader("knight_advisor_eval", file))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.suite_id()
    except Exception:  # noqa: BLE001 - any failure means the suite cannot be compared here, which is a warning
        return None
    finally:
        if __name__ == "__main__":  # advisor_eval.py puts src/ first on sys.path; GuestList never reads it, and it goes
            sys.path[:] = kept_on_path(tuple(sys.path))


def check_benchmark_suites(warnings: list[str]) -> None:
    """Warn when a model's newest benchmark names an advisor eval suite other than this checkout's.

    A suite id hashes the prompt, the cases and the scoring code, so a result
    from another suite measured a different test. The old line stays: it is a
    real measurement. A warning, never an error, since any change to the
    advisor's code moves the id until someone measures again.
    """
    where = "config/models.toml"
    try:
        doc = tomllib.loads((ROOT / "config" / "models.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return
    found = []
    for name, tier in (doc.get("tier") or {}).items():
        for m in (tier.get("models") or []) if isinstance(tier, dict) else []:
            lines = _measurements(m.get("benchmark")) if isinstance(m, dict) else []
            suite = SUITE.search(lines[-1]) if lines else None
            if suite:
                found.append((name, m.get("name"), suite.group(1)))
    if not found:
        return
    current = current_suite_id()
    if current is None:
        warnings.append(f"{where}: the advisor eval suite id cannot be computed here, so benchmark suites were not compared")
        return
    for tier, model, suite in found:
        if suite != current:
            warnings.append(f"{where}: [tier.{tier}] {model} was benchmarked on advisor eval suite {suite}, and the suite is now {current}; measure it again and add the new line (evals/advisor/README.md)")


def check_model(errors: list[str], at: str, m: object) -> None:
    if not isinstance(m, dict):
        errors.append(f"{at} must be a table")
        return
    if set(m) != MODEL_KEYS:
        errors.append(f"{at} fields: {_difference(set(m), MODEL_KEYS)}")
        return
    for key in ("name", "license"):
        if not isinstance(m[key], str) or not m[key].strip():
            errors.append(f"{at} {key} must be text")
    bench = m["benchmark"]
    if not (isinstance(bench, str) and bench.strip()) and not (isinstance(bench, list) and bench and all(isinstance(x, str) and x.strip() for x in bench)):
        errors.append(f"{at} benchmark must be text, or a list of measurements as text, oldest first")
    if not isinstance(m["parameters"], str) or not re.search(r"[0-9]", m["parameters"]):
        errors.append(f"{at} parameters must give a size, such as 8B")
    if not isinstance(m["gated"], bool):
        errors.append(f"{at} gated must be true or false")
    size = m["download_gb"]
    if isinstance(size, bool) or not isinstance(size, (int, float)) or (isinstance(size, float) and not math.isfinite(size)) or not 0 < size <= MAX_GB:
        errors.append(f"{at} download_gb must be a positive number of at most {MAX_GB}")
    runners = m["runners"]
    if not isinstance(runners, list) or not runners or not all(isinstance(r, str) for r in runners) or not set(runners) <= RUNNERS or len(set(runners)) != len(runners):
        errors.append(f"{at} runners must list some of {', '.join(sorted(RUNNERS))}, each once")
        runners = None
    src = m["source"]
    if not isinstance(src, dict):
        errors.append(f"{at} source must be a table")
        return
    if set(src) == {"ollama"}:
        if not isinstance(src["ollama"], str) or not OLLAMA_PIN.fullmatch(src["ollama"]):
            errors.append(f"{at} source ollama must be a library tag pinned by digest, <name>:<tag>@sha256:<64 hex>")
        if m["gated"] is True:
            errors.append(f"{at} is gated, which only a Hugging Face model can be")
        kind = "ollama_tag"
    elif set(src) == {"huggingface", "revision", "files"}:
        repo = src["huggingface"]
        if not isinstance(repo, str) or not HF_REPO.fullmatch(repo) or "--" in repo or ".." in repo or repo.endswith(".git"):
            errors.append(f"{at} source huggingface must name <org>/<repo> as Hugging Face spells them")
        if not isinstance(src["revision"], str) or not re.fullmatch(r"[0-9a-f]{40}", src["revision"]):
            errors.append(f"{at} source revision must be a 40-character commit hash")
        kind = check_files(errors, at, src["files"])
    else:
        errors.append(f"{at} source must be either ollama alone, or huggingface with revision and files")
        return
    if runners and kind and not set(runners) <= SERVES[kind]:
        errors.append(f"{at} runners {', '.join(runners)} cannot all load {KIND_NAMES[kind]}; use {', '.join(sorted(SERVES[kind]))}")


def check_files(errors: list[str], at: str, files: object) -> str | None:
    """Each file a relative path inside the repository with its SHA-256; one weight format per entry. Returns that format."""
    if not isinstance(files, dict) or not files:
        errors.append(f"{at} source files must map each file name to its SHA-256")
        return None
    formats, sides, bad = set(), [], False
    seen: dict[str, str] = {}
    for fname, digest in files.items():
        parts = fname.split("/")
        if "\\" in fname or not all(FILE_PART.fullmatch(p) and not set(p) <= {"."} for p in parts) or any(".." in p for p in parts):
            errors.append(f"{at} file {fname!r} must be a relative path of plain names, with no .. and no backslash")
            bad = True
            continue
        low = fname.lower()
        # One file on a case-insensitive disk, or a file and a folder of the same name, would be two hashes for one path.
        clash = seen.get(low) or next((o for o in seen.values() if low.startswith(o.lower() + "/") or o.lower().startswith(low + "/")), None)
        if clash:
            errors.append(f"{at} files {clash} and {fname} would land on the same path")
            bad = True
        seen[low] = fname
        if low.endswith(PICKLE):
            errors.append(f"{at} lists {fname}, a pickle format that can run code when loaded; list safetensors or GGUF weights")
            bad = True
        elif low.endswith(WEIGHTS):
            formats.add(next(w for w in WEIGHTS if low.endswith(w)))
        elif low.endswith(SIDE_FILES) or (low.endswith(".model") and TOKENIZER.fullmatch(parts[-1])):
            sides.append(fname)
        else:
            errors.append(f"{at} lists {fname}; list safetensors or GGUF weights and the JSON, text or SentencePiece tokenizer files beside safetensors")
            bad = True
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"{at} file {fname} needs its SHA-256, 64 lower-case hex characters")
    if bad:
        return None
    if len(formats) != 1:
        errors.append(f"{at} must list weights in exactly one format, safetensors or GGUF")
        return None
    kind = formats.pop()
    if sides and kind != ".safetensors":
        errors.append(f"{at} lists {', '.join(sides)} beside GGUF weights; a GGUF file carries its own configuration and tokenizer")
        return None
    return kind


# The workflow rules below (check_workflows, check_lab_list, check_shards, check_workflow_audit, check_held_jobs,
# check_test_hooks, check_semgrepignore, check_opa_versions, check_pins and check_workflow_guard) read the files of `tree`, by
# default this repository.
# scripts/audit_workflows.py calls the same functions on a tree kept apart, such as a pull request's, so the rules
# have one source.


def check_workflows(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every action a workflow or a composite action under .github uses is pinned to a full commit SHA."""
    tree = tree or facts.Tree(ROOT)
    names = tree.names()
    actions = [n for n in names if n.startswith(".github/") and PurePosixPath(n).name in ("action.yml", "action.yaml")]
    for name in tracked.match(names, ".github/workflows/*.y*ml") + actions:
        for n, line in enumerate(tree.read(name).splitlines(), 1):
            m = USES.match(line)
            if not m or m.group(1).startswith("./"):
                continue
            if not re.search(r"@[0-9a-f]{40}$", m.group(1)):
                errors.append(f"{name}:{n}: '{m.group(1)}' is not pinned to a commit SHA")


CI = ".github/workflows/ci.yml"
# A lab job runs the live tests: the required job `lab`, and, once the second lab job lands, `lab-2`, `lab-3` and so
# on. check_lab_list reads every one of them, so a live module on lab-2's list is not reported as missing from lab.
LAB_JOB = re.compile(r"lab(-[0-9]+)?")
# The live step sets this so tests/shardcount.py prints each module's seconds, which the minute budget is read from.
LAB_SHARD_COUNT = "KNIGHT_SHARD_COUNT"
# Each lab job's recorded minutes, checked by arithmetic on committed numbers (check_lab_minutes), never by a clock.
LAB_MINUTES = "scripts/lab-minutes.toml"
LAB_STOP_SECONDS = 2400   # the 40 minute stop line
LAB_WARN_SECONDS = 2160   # 80 percent of the 45 minute timeout


def _lab_live_steps(job: dict) -> list[dict]:
    """The steps of a lab job whose env runs the live tests (KNIGHT_LAB_TESTS: "1")."""
    return [s for s in job.get("steps") or [] if isinstance(s, dict) and (s.get("env") or {}).get(livemods.LAB) == "1"]


# A lab job is one allowed shape: what follows lists its keys, its one live step's form and
# the one way a lab-N job may differ from lab. Anything else is refused, so a change cannot keep every name in place
# and still switch the live tests off, run a listed module as a no-op, or move the witness off the tests.
LAB_JOB_KEYS = frozenset({"runs-on", "timeout-minutes", "steps"})
# The live step runs exactly pytest over tracked test modules, in the one hang dump form:
# the fixed head below, then optionally `--tb=short`, then one or more tests/ module paths, then `--durations=N`
# and the dump option, and nothing else. No -k, --deselect, --ignore, --collect-only, shell operator, comment or echo
# can ride along, so every listed module runs. The form names each test as it starts (-v, -u, and
# `PYTHONUNBUFFERED: "1"` in the step's env, which LAB_LIVE_ENV pins), prints every thread's stack after 900 silent
# seconds in one test (faulthandler_timeout), and at 2520 s of the step sends SIGABRT, which -X faulthandler turns into
# a stack dump of every thread before GitHub's 45 minute cancel (the live step starts 26 to 31 s into the job on run
# 47091893550), then kills 60 s later. The plain `python -m pytest -q -rs` form the lab jobs held before is refused.
# After the dump option it may end with `-o tmp_path_retention_policy=all`, which keeps every test's tmp_path, so a
# failed lab job's copy step finds what a passing test wrote there. Both endings pass while ci.yml moves to the second:
# a pull request's workflows are checked with main's copy of this file, so main takes the new form first.
# The report option may be `-rs` or `-rfEsp`, which also names each failed, errored and passed test in the summary and
# prints none of their output, as -rA would: a log can then show that one test passed. Both pass
# while ci.yml moves to the second. No other option, value, order or place passes.
LIVE_MODS = r"(?P<mods>(?: tests/[A-Za-z0-9_./-]+\.py)+)"
LIVE_RUN_DUMP = re.compile(re.escape("timeout --signal=ABRT --kill-after=60 2520 python -X faulthandler -u -m pytest -q -r") + "(?:s|fEsp)" + re.escape(" -v")
                           + r"(?P<short> --tb=short)?" + LIVE_MODS + r" --durations=\d+" + re.escape(" -o faulthandler_timeout=900")
                           + "(?:" + re.escape(" -o tmp_path_retention_policy=all") + ")?")
# Live modules whose step must print short tracebacks: pytest's long form prints each frame's
# arguments, and the frames of the lab account test, of the swap test beside it and of the WebSocket test, hold the
# lab's seeded accounts. The WebSocket test runs in lab-3, whose step prints short tracebacks for it, and
# the signed-in workflow browser's in lab-5, whose step does the same. The
# M6 exit test runs in lab-5, and its frames hold the key the lab's emulate host lets in.
SHORT_TRACEBACK_MODULES = ("tests/live/test_accounts_live.py", "tests/live/test_swap_live.py", "tests/live/test_websocket_live.py",
                           "tests/live/test_m6_exit.py", "tests/live/test_m6_identity_exit.py",
                           "tests/live/test_workflow_live.py", "tests/live/test_seed_live.py")
# The live module that runs knight tools install for itself (tests/test_livelab.py INSTALLS_ITSELF). An install builds
# every debut image again (images.ready with installing set), which may move a tag to another image id, while every
# other live module in the pytest process carries the ids the session's first install recorded (tests/livelab.py
# installed_tools), so a module after it is refused image_id_moved. It runs last in its job.
INSTALLS_ITSELF = "tests/live/test_tools_install_live.py"
# Steps that belong to lab alone, each with its reason; a lab-N job omits exactly these and holds every other step of
# lab whole and in order.
LAB_ONLY_STEPS = {
    "gVisor runtime tests": "the gVisor runtime tests (tests/test_runsc.py under KNIGHT_RUNSC_TESTS) run in lab only",
    "The quickstart guide's commands, with its CI forms, from a fresh Knight home through the first lab scan": "the quickstart step (scripts/check_quickstart.py then the guide's commands through the first lab scan) runs in lab only",
}


# The pinned lab job, as SHARD_SETUP pins the shard jobs: LAB_STEPS is a lab job's whole step list with _lab_normalize
# applied (action SHAs, the OPA/Python versions and the gVisor release and checksum nulled, so a Dependabot bump passes;
# the live step's own name and run and the capture artifact name nulled, the lab-N named differences). It is the shape
# with the disk step (LAB_DISK_STEP), which ci.yml takes in the second pull request of that step's path;
# LAB_STEPS_BEFORE_DISK below is the shape ci.yml holds until then. check_lab_list holds lab equal to it and every
# lab-<n> to it less the lab-only steps; until the narrow pull request of the path, check_lab_list also accepts
# LAB_STEPS_BEFORE_DISK, every lab job on the same shape. A deliberate lab step change updates these values in the same
# change and takes the three-PR path (docs/maintenance.md), as a shard change updates SHARD_SETUP.
LAB_RUN_2 = 'want="$(grep -oE \'"opa_linux_amd64": "[0-9a-f]{64}"\' src/knight/opa.py | cut -d\'"\' -f4)"\ntest "$(printf \'%s\\n\' "$want" | grep -cE \'^[0-9a-f]{64}$\')" -eq 1\necho "$want  $(command -v opa)" | sha256sum --check --strict -\n'

LAB_RUN_5 = 'set -euo pipefail\nhash="$(python -m knight.cli tools lock-hash)"\nif ! [[ "$hash" =~ ^[0-9a-f]{64}$ ]]; then\n  echo "knight tools lock-hash printed no lock hash, so no marker is written"\n  exit 1\nfi\nsudo install -d -m 0755 -o root -g root /etc/knight\nprintf \'%s\\n\' "$hash" | sudo tee /etc/knight/ci-runner >/dev/null\nsudo chmod 0644 /etc/knight/ci-runner\nsudo chown root:root /etc/knight/ci-runner\necho "CI runner marker written for lock hash ${hash}"\n'

LAB_RUN_6 = 'curl -sSLo gvisor.tar.bz2 "https://github.com/google/gvisor/releases/download/${RELEASE}/gvisor-x86_64.tar.bz2"\necho "${SHA256}  gvisor.tar.bz2" | sha256sum -c -\n# runsc and its sidecars from the pinned archive; never an unpinned download.\nsudo tar -xjf gvisor.tar.bz2 -C /usr/bin runsc gvisor-bin\nsudo /usr/bin/runsc install --download-sidecars=NEVER -- --platform=systrap\nsudo systemctl restart docker\nrm -f gvisor.tar.bz2\n'

LAB_RUN_7 = 'set -euo pipefail\n# Whether a route on the runner already touches the range: every address or prefix on any route line counts.\ntaken() {\nip -4 route show | python -c \'\nimport ipaddress, sys\nwant = ipaddress.ip_network(sys.argv[1])\nseen = []\nfor line in sys.stdin:\n    for word in line.split():\n        try:\n            seen.append(ipaddress.ip_network(word))\n        except ValueError:\n            pass\nsys.exit(0 if any(net.overlaps(want) for net in seen) else 1)\n\' "$1"\n}\nfor _ in $(seq 1 20); do\n  base="172.$((18 + RANDOM % 14)).$(( (RANDOM % 16) * 16 )).0/20"\n  if ! taken "$base"; then break; fi\n  echo "a route already covers ${base}; picking again"\n  base=""\ndone\ntest -n "$base" || { echo "no free /20 found in 172.18.0.0 to 172.31.240.0 after 20 picks"; exit 1; }\nsudo jq --arg base "$base" \'. + {"default-address-pools": [{"base": $base, "size": 24}]}\' /etc/docker/daemon.json | sudo tee /etc/docker/daemon.json.new >/dev/null\nsudo mv /etc/docker/daemon.json.new /etc/docker/daemon.json\nsudo systemctl restart docker\ndocker info >/dev/null\necho "Docker address pool for this run: ${base}"\necho "KNIGHT_WITNESS_RANGE=${base}" >> "$GITHUB_ENV"\n'

# The docker-restart widen (flakes.md row 28, part a): the gVisor and address-range steps run either the pair above or
# the new pair below. Each new body branches on the runner at its top. On a GitHub-hosted runner the gVisor step
# installs runsc without restarting Docker, and the address step picks the /20, restarts Docker once with one more
# try, and checks runsc and the pool. On any other runner both steps only check, read-only, that what the job needs
# is there, and fail with a reason if not. _lab_normalize turns a new body into the old one for the compare with
# LAB_STEPS, and _check_lab_restart_pair holds each job, and every lab job, to one pair.
_LAB_HOSTED_IF = 'if [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then\n'


def _lab_indent(block: str) -> str:
    """Two spaces before each non-blank line of a bash block, except the lines of a `python -c '...'` program and
    its closing quote line: Python 3.12 refuses top-level code that is indented, and taken() would then report every
    range as free."""
    out, in_python = [], False
    for line in block.splitlines(keepends=True):
        if in_python:
            out.append(line)
            in_python = not line.startswith("'")
        else:
            out.append("  " + line if line.strip() else line)
            in_python = line.rstrip("\n").endswith("python -c '")
    return "".join(out)


def _lab_branched(provision: str, check: str) -> str:
    return "set -euo pipefail\n" + _LAB_HOSTED_IF + _lab_indent(provision) + "else\n" + _lab_indent(check) + "fi\n"


# The gVisor step on a hosted runner: LAB_RUN_6 less its restart (runsc install only edits daemon.json).
_GVISOR_PROVISION = LAB_RUN_6.replace('sudo systemctl restart docker\n', '')
_GVISOR_CHECK = (
    '# Any other runner is provisioned ahead of this job: check, read-only, that runsc is there.\n'
    'command -v runsc >/dev/null || { echo "runsc is not installed; a self-hosted runner is provisioned ahead of this job"; exit 1; }\n'
    'docker info --format \'{{json .Runtimes}}\' | grep -q \'"runsc"\' || { echo "runsc is not a registered docker runtime on this runner"; exit 1; }\n'
)
# The address step on a hosted runner: LAB_RUN_7's route check, pick and daemon.json edit, then the one restart.
_ADDRESS_PICK = LAB_RUN_7[len('set -euo pipefail\n'):LAB_RUN_7.index('sudo systemctl restart docker\n')]
_ADDRESS_RESTART = (
    'echo "Docker address pool for this run: ${base}"\n'
    '# Docker as it stands before the restart: if runsc install restarted it, this start time falls in the gVisor step.\n'
    'sudo systemctl show docker.service -p ActiveEnterTimestamp -p ExecMainPID\n'
    'if ! sudo systemctl restart docker; then\n'
    '  sudo systemctl status docker.service --no-pager -l || true\n'
    '  sudo journalctl -u docker.service -n 60 --no-pager || true\n'
    '  echo "docker restart needed a second try"\n'
    '  sudo systemctl reset-failed docker.service\n'
    '  sleep 5\n'
    '  if ! sudo systemctl restart docker; then\n'
    '    sudo systemctl status docker.service --no-pager -l || true\n'
    '    sudo journalctl -u docker.service -n 60 --no-pager || true\n'
    '    echo "docker restart failed twice"\n'
    '    exit 1\n'
    '  fi\n'
    'fi\n'
    '# ActiveEnterTimestamp and ExecMainPID change if the restart took effect. NRestarts counts restarts systemd made\n'
    '# itself: above 0 means Docker crashed and came back (Restart=always), worth knowing for flakes.md row 28;\n'
    '# reset-failed also zeroes it.\n'
    'sudo systemctl show docker.service -p ActiveEnterTimestamp -p ExecMainPID -p NRestarts\n'
    'docker info >/dev/null\n'
    'docker info --format \'{{json .Runtimes}}\' | grep -q \'"runsc"\' || { echo "runsc runtime is not registered after the restart"; exit 1; }\n'
    '# The address pool is exactly the /20 this run picked and the only one: the whole output is compared.\n'
    'test "$(docker info --format \'{{range .DefaultAddressPools}}{{.Base}} {{end}}\')" = "$base " || { echo "the docker address pools are not exactly the ${base} this run picked"; exit 1; }\n'
    'echo "KNIGHT_WITNESS_RANGE=${base}" >> "$GITHUB_ENV"\n'
)
_ADDRESS_CHECK = (
    '# Any other runner is provisioned ahead of this job: read its address pool, read-only, with no privileged call,\n'
    '# no restart and nothing from its Docker journal sent to GitHub.\n'
    'pools="$(docker info --format \'{{range .DefaultAddressPools}}{{.Base}} {{end}}\')"\n'
    'test -n "$pools" || { echo "no docker address pool is configured; a self-hosted runner is provisioned ahead of this job"; exit 1; }\n'
    '# Exactly one pool: the witness filter takes one range, and two joined would name none.\n'
    'set -- $pools\n'
    'test "$#" -eq 1 || { echo "this runner has $# docker address pools, not exactly one; a self-hosted runner is provisioned ahead of this job with one"; exit 1; }\n'
    'base="$1"\n'
    'echo "KNIGHT_WITNESS_RANGE=${base}" >> "$GITHUB_ENV"\n'
)

LAB_RUN_6_NEW = _lab_branched(_GVISOR_PROVISION, _GVISOR_CHECK)
LAB_RUN_7_NEW = _lab_branched(_ADDRESS_PICK + _ADDRESS_RESTART, _ADDRESS_CHECK)
# An edit to LAB_RUN_6 or LAB_RUN_7 that breaks a derivation fails here, at import, rather than leaving a new body
# that silently differs from what this comment describes.
assert LAB_RUN_6.count('sudo systemctl restart docker\n') == 1 and 'runsc install' in _GVISOR_PROVISION
assert LAB_RUN_7.startswith('set -euo pipefail\n') and LAB_RUN_7.count('sudo systemctl restart docker\n') == 1
assert 'systemctl restart docker' not in LAB_RUN_6_NEW and 'sudo' not in _GVISOR_CHECK + _ADDRESS_CHECK
assert LAB_RUN_7_NEW.count('systemctl restart docker') == 2
assert 'ActiveEnterTimestamp' in LAB_RUN_7_NEW and 'github-hosted' in LAB_RUN_7_NEW
assert LAB_RUN_6_NEW.splitlines()[1] + '\n' == _LAB_HOSTED_IF == LAB_RUN_7_NEW.splitlines()[1] + '\n'
# taken()'s python program, from its opening quote to its closing one, is LAB_RUN_7's byte for byte (not indented).
assert LAB_RUN_7[LAB_RUN_7.index("python -c '"):LAB_RUN_7.index("\n' \"$1\"\n")] in LAB_RUN_7_NEW
LAB_GVISOR_STEP = 'Install gVisor runsc on systrap (release and checksum pinned)'
LAB_ADDRESS_STEP = 'Give Docker an address range picked for this run'

# The capture starts with a 32 MiB kernel buffer (tcpdump -B takes KiB): lab-3 once dropped 1685 of 288655
# packets on libpcap's default of 2 MiB. The start body without -B, which the lab jobs held before, is
# refused. The stop step's two drop checks are unchanged, so a run that still drops still fails.
LAB_RUN_8_NEW = 'set -euo pipefail\ndir=/var/lib/knight-witness\nsudo install -d -m 0755 -o root -g root "$dir"\ncommand -v tcpdump >/dev/null || { sudo apt-get update -qq && sudo apt-get install --yes --no-install-recommends tcpdump; }\n. /etc/os-release && echo "runner: ${PRETTY_NAME} (image ${ImageOS:-unknown} ${ImageVersion:-unknown}); kernel $(uname -r)"\ndocker --version\ntcpdump --version 2>&1 | head -3\nsudo sh -c \'nohup tcpdump -i any -n -p -U -B 32768 -s 128 --nano -Z root -w "$1/lab.pcap" "net $2" >"$1/tcpdump.log" 2>&1 & echo $! >"$1/tcpdump.pid"\' sh "$dir" "$KNIGHT_WITNESS_RANGE"\nfor _ in $(seq 1 50); do sudo grep -q "listening on" "$dir/tcpdump.log" && break; sleep 0.2; done\nsudo grep "listening on" "$dir/tcpdump.log"\necho "KNIGHT_WITNESS_PCAP=${dir}/lab.pcap" >> "$GITHUB_ENV"\n'
# The step that shows why a job hung, pinned right before the lab goes down in every lab job: whatever
# the live tests did, every container with its status and Knight's labels, then the last 50 minutes of container
# events, whose own failure fails nothing.
LAB_LISTING_STEP = {
    "name": "List every container with its status and Knight's labels, and the last 50 minutes of container events",
    "if": "always()",
    "run": ("docker ps -a --format '{{.Names}} {{.Status}} {{.Label \"knight.engagement\"}} {{.Label \"knight.call\"}}"
            " {{.Label \"knight.deadline\"}}'\n"
            "timeout 30 docker events --since 50m --until 0s --filter type=container || true\n"),
}

LAB_RUN_10 = 'dir=/var/lib/knight-witness\npid="$(sudo cat "$dir/tcpdump.pid" 2>/dev/null || true)"\nif [ -z "$pid" ]; then echo "no capture was started, so there is no witness"; exit 1; fi\nsudo kill -INT "$pid" || true\nfor _ in $(seq 1 50); do sudo kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done\nsudo ls -l "$dir"\nsudo cat "$dir/tcpdump.log"\nif sudo grep -Eq \'^[1-9][0-9]* packets dropped by kernel\' "$dir/tcpdump.log"; then echo "the capture dropped packets, so it cannot witness"; exit 1; fi\nif ! sudo grep -Eq \'^0 packets dropped by kernel\' "$dir/tcpdump.log"; then echo "the capture printed no drop count, so it cannot vouch for what it saw"; exit 1; fi\n'

LAB_RUN_QUICKSTART = 'set -euo pipefail\nPYTHONPATH=src python scripts/check_quickstart.py\nwork="$(mktemp -d)"\nexport KNIGHT_HOME="$work/home"\nmkdir "$work/bin"\nprintf \'#!/bin/sh\\nexec %s -m knight.cli "$@"\\n\' "$(command -v python)" > "$work/bin/knight"\nchmod 0755 "$work/bin/knight"\nexport PATH="$work/bin:$PATH"\n( umask 077 && od -An -N24 -tx1 /dev/urandom | tr -d \' \\n\' > "$work/passphrase" && echo >> "$work/passphrase" )\nexport KNIGHT_PASSPHRASE_FILE="$work/passphrase"\npython scripts/quickstart.py docs/quickstart.md --ci > "$work/quickstart.sh"\ncat "$work/quickstart.sh"\nstart=$(date +%s)\ncode=0\nbash -euo pipefail "$work/quickstart.sh" 2>&1 | tee "$work/quickstart.log" || code=$?\necho "the quickstart script exited ${code} after $(( $(date +%s) - start )) seconds"\ntest "$code" -eq 0\ngrep -qx done "$work/quickstart.log" || { echo "the scan printed no done line, so it did not finish"; exit 1; }\ngrep -Eq \'^chain intact: [1-9][0-9]* entries$\' "$work/quickstart.log" || { echo "knight audit verify printed no intact chain"; exit 1; }\n'

LAB_RUN_FALCO = 'root="$(python -c \'import getpass, pathlib, tempfile; print(pathlib.Path(tempfile.gettempdir(), "pytest-of-" + getpass.getuser()))\')"\nmkdir -p "$RUNNER_TEMP/joust"\nfind "$root" -name falco-alerts.json -type f -exec cp {} "$RUNNER_TEMP/joust/" \\; || true\n'

# The disk step: a hosted runner starts the lab with about 12 gigabytes free, less than the debut
# tools' images take, so the step first deletes five toolchains no lab job uses (the Android, .NET, Haskell, Swift and
# CodeQL ones, by the folders actions/runner-images installs them in). Any other runner gets the print alone.
LAB_DISK_STEP = "Free the hosted runner's unused toolchains, and print the disk before and after"
LAB_RUN_DISK = 'set -euo pipefail\ndf -h /\nif [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then\n  sudo rm -rf /usr/local/lib/android /usr/share/dotnet /usr/local/.ghcup /usr/share/swift /opt/hostedtoolcache/CodeQL\n  df -h /\nfi\n'

LAB_LIVE_ENV = {
    'PYTHONPATH': 'src',
    'KNIGHT_LAB_TESTS': '1',
    'KNIGHT_EXPECT_LAB_IPV6': '1',
    'KNIGHT_JOUST_TESTS': '1',
    'KNIGHT_SHARD_COUNT': '1',
    'PYTHONUNBUFFERED': '1',
}

LAB_STEPS = [
    {
        'uses': 'actions/checkout',
        'with': {
            'persist-credentials': False,
        },
    },
    {
        'uses': 'open-policy-agent/setup-opa',
        'with': {
            'version': None,
        },
    },
    {
        'name': 'Check the OPA binary against the SHA-256 src/knight/opa.py pins',
        'run': LAB_RUN_2,
    },
    {
        'uses': 'actions/setup-python',
        'with': {
            'python-version': None,
        },
    },
    {
        'run': 'pip install --require-hashes -r requirements-dev.txt',
    },
    {
        'name': LAB_DISK_STEP,
        'run': LAB_RUN_DISK,
    },
    {
        'name': "Write the CI runner marker as root, holding this checkout's lock hash",
        'shell': 'bash',
        'env': {
            'PYTHONPATH': 'src',
        },
        'run': LAB_RUN_5,
    },
    {
        'name': 'Install gVisor runsc on systrap (release and checksum pinned)',
        'env': {
            'RELEASE': None,
            'SHA256': None,
        },
        'run': LAB_RUN_6,
    },
    {
        'name': 'Give Docker an address range picked for this run',
        'run': LAB_RUN_7,
    },
    {
        'name': "Start the capture witness on the runner's own network namespace, outside every container",
        'run': LAB_RUN_8_NEW,
    },
    {
        'name': None,
        'env': LAB_LIVE_ENV,
        'run': None,
    },
    {
        'name': 'Stop the capture witness, and fail if it dropped a packet',
        'if': 'always()',
        'run': LAB_RUN_10,
    },
    {
        'name': "Copy Falco's alert file out when the job failed",
        'if': 'failure()',
        'run': LAB_RUN_FALCO,
    },
    {
        'name': 'Keep the capture when the job failed',
        'if': 'failure()',
        'uses': 'actions/upload-artifact',
        'with': {
            'path': '/var/lib/knight-witness/lab.pcap\n/var/lib/knight-witness/tcpdump.log\n${{ runner.temp }}/joust/falco-alerts.json\n',
            'if-no-files-found': 'ignore',
        },
    },
    {
        'name': 'gVisor runtime tests',
        'env': {
            'PYTHONPATH': 'src',
            'KNIGHT_RUNSC_TESTS': '1',
        },
        'run': 'python -m pytest -q -rs tests/test_runsc.py',
    },
    {
        'name': "The quickstart guide's commands, with its CI forms, from a fresh Knight home through the first lab scan",
        'run': LAB_RUN_QUICKSTART,
    },
    LAB_LISTING_STEP,
    {
        'name': 'Take the lab down',
        'if': 'always()',
        'run': 'docker compose -p knight-lab -f lab/compose.yaml --profile injection --profile verify --profile joust down --remove-orphans',
    },
]

# The lab jobs that are required checks, as the sets of names the rule accepts; any other set of lab jobs is refused.
# A new lab job widens this by a set in a pull request of its own that merges before the ci.yml change that adds it,
# since the workflow guard judges with main's copy, and the pull request that adds the job drops the set without it
# (docs/maintenance.md, The workflow guard). lab-4 joined, and lab-5 to lab-9 later, each after this check was widened to
# accept it.
# Each set holds every name of the one before it and one more, so naming another set drops no job (a test holds that).
LAB_JOB_NAME_SETS = (frozenset({'lab', 'lab-2', 'lab-3', 'lab-4', 'lab-5', 'lab-6', 'lab-7', 'lab-8', 'lab-9'}),)
LAB_RUNS_ON = 'ubuntu-24.04'
LAB_TIMEOUT = 45

# The widen of the three pull request path for the disk step (docs/maintenance.md, The workflow guard):
# until the narrow pull request of that path, the lab jobs may also hold the shape LAB_STEPS held before that step, every
# other step the same. check_lab_list accepts a lab job equal to one of the two shapes, every lab job on the same one, and
# tests/test_check_repo_lab_list.py freezes each by its SHA-256. The narrow pull request deletes this block, down to
# LAB_SHAPES, and the shape choice in _check_lab_steps_against_constant and check_lab_list.
LAB_STEPS_BEFORE_DISK = [step for step in LAB_STEPS if step.get('name') != LAB_DISK_STEP]

# Each pinned shape a lab job may hold, by the name its messages give it; LAB_STEPS first.
LAB_SHAPES = (('LAB_STEPS', LAB_STEPS), ('LAB_STEPS_BEFORE_DISK', LAB_STEPS_BEFORE_DISK))
# END pinned lab job


def _is_live_step(step: object) -> bool:
    return isinstance(step, dict) and (step.get("env") or {}).get(livemods.LAB) == "1"


def _is_upload_step(step: object) -> bool:
    return isinstance(step, dict) and "upload-artifact" in str(step.get("uses", ""))


# The days GitHub keeps the capture a failed lab job uploads. A lab job's upload step may name them
# or not while ci.yml moves to naming them: a pull request's workflows are checked with main's copy of this file, so
# main takes both first. _lab_normalize drops exactly this value, so no other number, type or option passes.
CAPTURE_KEEP_DAYS = 14


# A lab step's Dependabot-bumpable value is nulled for the compare ONLY when it is the well formed thing a bump produces,
# so a tampered value (a path-traversal RELEASE, a wrong-length or upper-case SHA256, a non numeric version) keeps its
# value and the compare refuses it. The real ci.yml holds the well formed forms, so a genuine bump still passes.
# [0-9], not \d: \d matches any Unicode digit, so a full-width-digit value would be nulled as if well formed.
_LAB_RELEASE_RE = re.compile(r"release-[0-9]{8}\.[0-9]+")        # release-, eight digits, a dot, one or more digits
_LAB_SHA256_RE = re.compile(r"[0-9a-f]{64}")                     # exactly 64 lower case hex
_LAB_OPA_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")      # three numbers with dots
_LAB_PY_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?")  # two or three numbers with dots


def _lab_null_if(value: object, pattern: re.Pattern) -> object:
    """None when value is a string fully matching pattern (so a well formed bump compares equal), else the value kept."""
    return None if isinstance(value, str) and pattern.fullmatch(value) else value


def _lab_null_with(key: str, value: object) -> object:
    if key == "version":
        return _lab_null_if(value, _LAB_OPA_VERSION_RE)
    if key == "python-version":
        return _lab_null_if(value, _LAB_PY_VERSION_RE)
    return value


def _lab_null_env(key: str, value: object) -> object:
    if key == "RELEASE":
        return _lab_null_if(value, _LAB_RELEASE_RE)
    if key == "SHA256":
        return _lab_null_if(value, _LAB_SHA256_RE)
    return value


def _lab_normalize(step: dict) -> dict:
    """A lab step with its Dependabot-bumpable bits and its lab-N named differences nulled, so it compares equal across
    an action SHA bump, an OPA or Python version bump, a gVisor release and checksum bump, the live step's own name
    and module list, a per-job capture artifact name and the capture's CAPTURE_KEEP_DAYS, and across nothing else. The version, python-version, `RELEASE`
    and SHA256 values are nulled ONLY when well formed (a three- or two/three-number version, release- then eight digits
    a dot and digits, 64 lower case hex), so a tampered value (a path-traversal `RELEASE` with a matching checksum) keeps
    its value and the compare refuses it. LAB_STEPS (and, until the narrow pull request,
    LAB_STEPS_BEFORE_DISK) is a lab job's steps with this normalization applied, so a deliberate lab step change
    updates LAB_STEPS in the same change."""
    out: dict = {}
    for k, v in step.items():
        if k == "uses":
            out[k] = str(v).split("@")[0]
        elif k == "with" and isinstance(v, dict):
            out[k] = {wk: _lab_null_with(wk, wv) for wk, wv in v.items()}
        elif k == "env" and isinstance(v, dict):
            out[k] = {ek: _lab_null_env(ek, ev) for ek, ev in v.items()}
        else:
            out[k] = v
    if _is_live_step(out):
        out["name"] = None
        out["run"] = None
    if _is_upload_step(out) and isinstance(out.get("with"), dict):
        out["with"] = {wk: wv for wk, wv in out["with"].items()
                       if wk != "name" and not (wk == "retention-days" and type(wv) is int and wv == CAPTURE_KEEP_DAYS)}
    # The new docker-restart pair compares as the old one; _check_lab_restart_pair holds a job to one pair.
    if out.get("name") == LAB_GVISOR_STEP and out.get("run") == LAB_RUN_6_NEW:
        out["run"] = LAB_RUN_6
    if out.get("name") == LAB_ADDRESS_STEP and out.get("run") == LAB_RUN_7_NEW:
        out["run"] = LAB_RUN_7
    return out


def _check_lab_job_shape(errors: list[str], name: str, job: dict) -> None:
    """A lab job's keys are runs-on, timeout-minutes and steps only, and its runner and timeout are held by value, so
    it cannot be skipped (if), made optional (continue-on-error), handed a token (env, permissions), given a matrix,
    needs, services or a container, or moved to a self-hosted runner, each of which could keep the required check green
    while the live tests do not run."""
    extra = set(job) - LAB_JOB_KEYS
    if extra:
        errors.append(f"{CI}: the {name} job has {sorted(extra)} beyond runs-on, timeout-minutes and steps; a lab job is those three only (no if, continue-on-error, env, permissions, needs, strategy, services or container)")
    if job.get("runs-on") != LAB_RUNS_ON:
        errors.append(f"{CI}: the {name} job runs on {job.get('runs-on')!r}, not the pinned {LAB_RUNS_ON!r}")
    if job.get("timeout-minutes") != LAB_TIMEOUT:
        errors.append(f"{CI}: the {name} job's timeout-minutes is {job.get('timeout-minutes')!r}, not the pinned {LAB_TIMEOUT}")


def _check_lab_steps_against_constant(errors: list[str], name: str, job: dict, is_lab: bool) -> str | None:
    """lab must equal one pinned shape of LAB_SHAPES step for step; a lab-<n> job must equal one less the lab-only
    steps it omits. Until the narrow pull request of the three pull request path (docs/maintenance.md) there are two
    shapes, LAB_STEPS and LAB_STEPS_BEFORE_DISK, and a job is accepted only when its whole step list equals one of
    them exactly; nothing recognises a step by a part of its text. Returns the name of the shape the job holds, or None
    after an error, so check_lab_list can hold every lab job to the same one. Both sides are normalized first, so a
    Dependabot bump and the committed named differences pass and nothing else does: the same edit made both to lab and
    to lab-<n> is refused, because neither is held only to the other, both are held to a pinned shape. A deliberate change
    to lab's steps updates LAB_STEPS in the same change, through the three pull request path, as a shard change
    updates SHARD_SETUP. A job that equals neither shape is compared with the shape of its own length, so the error
    names its first differing step. Each kept step keeps its place in its constant, so for a lab-<n> job the error
    gives the step's number in the shape it names, counted with the lab-only steps, and points at the step itself."""
    got = [_lab_normalize(s) for s in job.get("steps") or [] if isinstance(s, dict)]
    wants = [(shape, [(place, s) for place, s in enumerate(steps, start=1) if is_lab or s.get("name") not in LAB_ONLY_STEPS])
             for shape, steps in LAB_SHAPES]
    for shape, want in wants:
        if got == [s for _, s in want]:
            return shape
    names = " or ".join(shape for shape, _ in wants)
    whose = (f"lab holds one pinned shape, {names}" if is_lab
             else f"a lab-<n> job holds one pinned shape, {names}, less the lab-only steps it omits")
    same_length = [(shape, want) for shape, want in wants if len(want) == len(got)]
    if not same_length:
        counts = " or ".join(f"{len(want)} ({shape})" for shape, want in wants)
        errors.append(f"{CI}: the {name} job has {len(got)} steps, not {counts}; {whose}")
        return None
    shape, want = same_length[0]
    for i, (g, (place, w)) in enumerate(zip(got, want, strict=True), start=1):
        if g != w:
            errors.append(f"{CI}: the {name} job's step {i} differs from the pinned lab step {place} of {shape} (LAB_STEPS and LAB_STEPS_BEFORE_DISK in scripts/check_repo.py); {whose}, bar the live step's name and modules, the capture artifact name and the lab-only steps")
            break
    return None


def _check_live_step_run(errors: list[str], name: str, step: dict, tracked: set) -> None:
    """The live step's run, which LAB_STEPS nulls, is exactly the hang dump form LIVE_RUN_DUMP: its fixed head, then
    optionally `--tb=short`, then tracked tests/ module paths, then `--durations=N` and the dump option, then
    optionally the retention option: no -k, --deselect, --ignore, --collect-only, shell operator, comment or echo, so
    every listed module runs. Its env, `PYTHONUNBUFFERED` among it, is LAB_LIVE_ENV's. A step that runs a module of
    SHORT_TRACEBACK_MODULES carries `--tb=short`. A step that runs INSTALLS_ITSELF runs it last."""
    run = str(step.get("run", ""))
    m = LIVE_RUN_DUMP.fullmatch(run)
    if not m:
        errors.append(f"{CI}: the {name} job's live step run is not the exact form `timeout --signal=ABRT --kill-after=60 2520 python -X faulthandler -u -m pytest -q -rs|-rfEsp -v [--tb=short] <tests/ modules> --durations=N -o faulthandler_timeout=900 [-o tmp_path_retention_policy=all]` (LIVE_RUN_DUMP, the hang dump form), so an option, operator or comment could ride along: {run!r}")
        return
    mods = m.group("mods").split()
    if INSTALLS_ITSELF in mods and mods[-1] != INSTALLS_ITSELF:
        after = ", ".join(mods[mods.index(INSTALLS_ITSELF) + 1:])
        errors.append(f"{CI}: the {name} job's live step runs {after} after {INSTALLS_ITSELF}, whose own knight tools install may move the"
                      " debut images' tags to other image ids; a module after it carries the ids the session's first install recorded and"
                      " is refused image_id_moved, so it runs last in its job")
    for mod in mods:
        if mod not in tracked:
            errors.append(f"{CI}: the {name} job's live step runs {mod}, which is not a tracked test module under tests/")
        if mod in SHORT_TRACEBACK_MODULES and not m.group("short"):
            errors.append(f"{CI}: the {name} job's live step runs {mod} without --tb=short; pytest's long traceback prints each frame's arguments, which hold the lab's seeded accounts there")


def _check_lab_restart_pair(errors: list[str], jobs: dict) -> None:
    """Each lab job's gVisor and address-range steps, read raw before _lab_normalize, are both the old docker-restart
    bodies or both the new ones, and every lab job is on the same pair. A mixed job restarts Docker twice, or once
    without the runsc and pool checks, and each step alone is an accepted body, so the per-step compare cannot see it. A run
    equal to neither body is left to that compare, which refuses it."""
    forms = {LAB_GVISOR_STEP: {LAB_RUN_6: "old", LAB_RUN_6_NEW: "new"},
             LAB_ADDRESS_STEP: {LAB_RUN_7: "old", LAB_RUN_7_NEW: "new"}}
    kind_by_job: dict[str, str] = {}
    for name in sorted(jobs):
        steps = jobs[name].get("steps")
        kinds = set()
        for step in steps if isinstance(steps, list) else []:
            if isinstance(step, dict) and step.get("name") in forms and isinstance(step.get("run"), str):
                kind = forms[step["name"]].get(step["run"])
                if kind is not None:
                    kinds.add(kind)
        if len(kinds) > 1:
            errors.append(f"{CI}: the {name} job's gVisor step and address-range step are on different docker-restart"
                          " forms; both keep the old docker restart or both take the new one")
        elif kinds:
            kind_by_job[name] = kinds.pop()
    if len(set(kind_by_job.values())) > 1:
        on = ", ".join(f"{n} on the {k}" for n, k in sorted(kind_by_job.items()))
        errors.append(f"{CI}: the lab jobs' docker-restart steps are on different forms ({on}); every lab job uses the"
                      " same docker-restart form, all on the old pair or all on the new pair")


def _check_lab_switch_text(errors: list[str], source: "facts.Tree", expected_in_ci: int) -> None:
    """The live switch is found by its name in the text of every file under .github/: the literal KNIGHT_LAB_TESTS may
    appear only as the env key of a lab job's one live step, once per lab job, all in ci.yml. A job or workflow env, a
    run line, an export, a comment or a second workflow file is refused, in any spelling of the value (quoted or not).
    LIMITS (low 7, 2026-11-13): this is a literal, upper-case, whole-token scan, so a lower-case or backslash-escaped
    spelling of the name, or a script outside .github that sets it, is not caught here; those are out of scope for a
    text scan of the workflow files and are covered, where they run, by the live tests' own skip-at-source gate."""
    for fn in sorted(n for n in source.names() if n.startswith(".github/")):
        count = source.read(fn).count(livemods.LAB)
        if fn == CI:
            if count != expected_in_ci:
                errors.append(f"{CI}: {livemods.LAB} appears {count} times, but only once per lab job's live step env is allowed ({expected_in_ci} live steps); it must not appear in a job or workflow env, a run line, a comment or any non-lab job")
        elif count:
            errors.append(f"{fn}: {livemods.LAB} appears here; the live test switch belongs only in a lab job's live step env in {CI}, nowhere else under .github/")


def check_lab_list(errors: list[str], tree: facts.Tree | None = None) -> None:
    """A lab job is one pinned shape. lab equals a pinned shape step for
    step; every lab-<n> job equals that shape less the lab-only steps it omits. Until the narrow pull request of the
    three pull request path for the disk step there are two pinned shapes, LAB_STEPS and LAB_STEPS_BEFORE_DISK
    (LAB_SHAPES), and every lab job holds the same one: lab on one and lab-<n> on the other is refused, naming each
    job and the shape it holds. The lab jobs are exactly one set of LAB_JOB_NAME_SETS; each job's keys are runs-on, timeout-minutes
    and steps, with the runner and timeout pinned by value; the one live step runs the exact pytest form over tracked
    modules; and the switch KNIGHT_LAB_TESTS is found by name only in a lab job's live step env across all of .github/.
    Over that, every tracked module with the marker is on exactly one lab job's list and no list names a non-live
    module.

    An earlier check held lab and lab-<n> equal to each other but pinned neither, so the same edit to both passed;
    this one pins lab to LAB_STEPS, as SHARD_SETUP pins the shards, so a change in both is refused too. Listing the
    allowed shapes whole, as the quickstart check lists its forms, refuses the next spelling, and a green check here
    then means the live tests ran under the witness.
    """
    source = tree or facts.Tree(ROOT)
    names = source.names()
    if CI not in names:
        errors.append(f"{CI}: missing or not tracked; its lab job runs the live tests")
        return
    try:
        ci = facts.load_yaml(source.read(CI), CI)
    except facts.FactError as exc:
        errors.append(str(exc))
        return
    jobs = {n: j for n, j in (ci.get("jobs") or {}).items()
            if isinstance(n, str) and LAB_JOB.fullmatch(n) and isinstance(j, dict)}
    # M5: the lab jobs are exactly one of the pinned sets (the required checks); a lab-<n> no set names, or a missing
    # one, is refused, so a new lab job cannot take a module off lab's list until it is named in the constant.
    if frozenset(jobs) not in LAB_JOB_NAME_SETS:
        sets = " or ".join(repr(tuple(sorted(names))) for names in LAB_JOB_NAME_SETS)
        errors.append(f"{CI}: the lab jobs are {tuple(sorted(jobs))!r}, not one of the pinned sets {sets}"
                      " (LAB_JOB_NAME_SETS in scripts/check_repo.py); a lab-<n> is named there in a pull request that"
                      " merges before the ci.yml change that adds it, since the workflow guard judges with main's copy")
    if not jobs:
        # No lab job runs the live tests; the switch must then appear nowhere under .github/.
        _check_lab_switch_text(errors, source, 0)
        return
    tracked = {n for n in names if n.startswith("tests/") and PurePosixPath(n).name.startswith("test_") and n.endswith(".py")}
    live = {n for n in tracked if _holds_lab_marker(source.read(n), n)}
    before = len(errors)
    listed_by_job: dict[str, set[str]] = {}
    held: dict[str, str] = {}
    live_step_count = 0
    for name in sorted(jobs):
        job = jobs[name]
        try:
            _check_lab_job_shape(errors, name, job)
            shape = _check_lab_steps_against_constant(errors, name, job, is_lab=(name == "lab"))
            if shape is not None:
                held[name] = shape
            steps = _lab_live_steps(job)
            live_step_count += len(steps)
            if len(steps) != 1:
                errors.append(f"{CI}: the {name} job needs exactly one step with {livemods.LAB}: \"1\" in its env, found {len(steps)}")
                continue
            _check_live_step_run(errors, name, steps[0], tracked)
            listed_by_job[name] = {w for w in shlex.split(str(steps[0].get("run", ""))) if w.endswith(".py")}
        except Exception as exc:  # noqa: BLE001 - low 6: a trailing backslash or a YAML merge key is an error line, not a traceback
            errors.append(f"{CI}: the {name} job could not be read ({type(exc).__name__}: {exc}); a lab job must parse to one of the pinned shapes, LAB_STEPS or LAB_STEPS_BEFORE_DISK in scripts/check_repo.py")
    # Held after the per-job compare, and only when it passed: each job's docker-restart steps are one pair, the same
    # pair in every lab job. It comes before the shape rule below, so a shape error cannot silence it (the test of
    # mixed shapes and mixed pairs at once pins this order).
    if len(errors) == before:
        _check_lab_restart_pair(errors, jobs)
    # Every lab job holds the same pinned shape, so no lab job runs with the disk step while another runs without it.
    if len(set(held.values())) > 1:
        each = ", ".join(f"{name} holds {shape}" for name, shape in sorted(held.items()))
        errors.append(f"{CI}: the lab jobs hold different pinned shapes ({each}); every lab job holds the same one of LAB_STEPS and LAB_STEPS_BEFORE_DISK in scripts/check_repo.py")
    # The switch appears only in lab jobs' live step envs, once per lab job, all in ci.yml.
    _check_lab_switch_text(errors, source, live_step_count)
    if len(errors) > before:
        return
    # The module partition: every live module on exactly one lab job's list, no list names a non-live module.
    union = set().union(*listed_by_job.values()) if listed_by_job else set()
    for n in sorted(live - union):
        errors.append(f"{n}: holds a {livemods.LAB} marker but no lab job's live test step in {CI} runs it; add it to one lab job's list")
    for n in sorted(live & union):
        on = sorted(name for name, listed in listed_by_job.items() if n in listed)
        if len(on) > 1:
            errors.append(f"{n}: holds a {livemods.LAB} marker and is on more than one lab job's live test step in {CI}"
                          f" ({' and '.join(on)}); a live module is on exactly one list")
    for name in sorted(listed_by_job):
        for n in sorted(listed_by_job[name] - live):
            errors.append(f"{CI}: the {name} job's live test step names {n}, which is not a tracked test module with a {livemods.LAB} marker")


def check_lab_minutes(errors: list[str], warnings: list[str], tree: facts.Tree | None = None) -> None:
    """scripts/lab-minutes.toml is a committed record of each lab job's minutes, for a person to read; the limit that
    binds a job's wall clock is its own timeout-minutes, which GitHub enforces by stopping the job, not this check.
    check_lab_minutes reads the record, never a clock, so it cannot flake: for each lab job in ci.yml the toml names it
    and its module rows equal the job's live list exactly (a missing or extra row is an error), its timeout-minutes is
    45 or less and it runs on ubuntu-24.04, and the recorded setup + install + sum(modules) is an error over the 40
    minute line and a warning over the 36 minute line, two advisory marks on the record that ask a reviewer to
    rebalance the jobs before the real timeout bites. A toml table for a lab job ci.yml does not hold is an error too."""
    source = tree or facts.Tree(ROOT)
    names = source.names()
    if LAB_MINUTES not in names:
        errors.append(f"{LAB_MINUTES}: missing or not tracked; it holds each lab job's recorded minutes")
        return
    if CI not in names:
        return  # check_lab_list reports a missing or untracked ci.yml
    try:
        ci = facts.load_yaml(source.read(CI), CI)
        budget = tomllib.loads(source.read(LAB_MINUTES))
    except (facts.FactError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"{LAB_MINUTES}: {exc}")
        return
    jobs = {n: j for n, j in (ci.get("jobs") or {}).items()
            if isinstance(n, str) and LAB_JOB.fullmatch(n) and isinstance(j, dict)}
    for key in budget:
        if LAB_JOB.fullmatch(key) and key not in jobs:
            errors.append(f"{LAB_MINUTES}: [{key}] is a table for a lab job {CI} does not hold")
    def nonneg_number(v: object) -> bool:
        # A real time in seconds: an int or float that is not a bool and not negative. A string, bool or negative
        # would otherwise crash the sum or silently hide a module, so each is an error here, not a number.
        return isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0

    for name in sorted(jobs):
        job = jobs[name]
        row = budget.get(name)
        if not isinstance(row, dict):
            errors.append(f"{LAB_MINUTES}: no [{name}] table; every lab job in {CI} needs its recorded minutes")
            continue
        steps = _lab_live_steps(job)
        listed = {w for w in shlex.split(str(steps[0].get("run", ""))) if w.endswith(".py")} if steps else set()
        mods = row.get("modules")
        if not isinstance(mods, dict):
            errors.append(f"{LAB_MINUTES}: [{name}.modules] must be a table of module to seconds; found "
                          f"{type(mods).__name__ if mods is not None else 'nothing'}")
            mods = {}
        for m in sorted(listed - set(mods)):
            errors.append(f"{LAB_MINUTES}: [{name}.modules] has no row for {m}, which {CI} runs in the {name} job")
        for m in sorted(set(mods) - listed):
            errors.append(f"{LAB_MINUTES}: [{name}.modules] has a row for {m}, which the {name} job in {CI} does not run")
        timeout = job.get("timeout-minutes")
        if not (isinstance(timeout, int) and not isinstance(timeout, bool) and 0 < timeout <= 45):
            errors.append(f"{CI}: the {name} job's timeout-minutes must be an integer from 1 to 45, the lab budget; found {timeout!r}")
        if job.get("runs-on") != "ubuntu-24.04":
            errors.append(f"{CI}: the {name} job runs on {job.get('runs-on')!r}, not ubuntu-24.04")
        parts = {"setup_seconds": row.get("setup_seconds"), "install_seconds": row.get("install_seconds")}
        bad = False
        for key, v in parts.items():
            if not nonneg_number(v):
                errors.append(f"{LAB_MINUTES}: [{name}] {key} must be a non-negative number; found {v!r}")
                bad = True
        for m in sorted(mods):
            if not nonneg_number(mods[m]):
                errors.append(f"{LAB_MINUTES}: [{name}.modules] {m} must be a non-negative number; found {mods[m]!r}")
                bad = True
        if bad:
            continue  # a total from a missing, negative or non-numeric value is meaningless, so the budget is not read
        total = parts["setup_seconds"] + parts["install_seconds"] + sum(mods.values())
        if total > LAB_STOP_SECONDS:
            errors.append(f"{LAB_MINUTES}: the {name} job's recorded minutes total {total:.0f} s, over the {LAB_STOP_SECONDS} s stop line")
        elif total > LAB_WARN_SECONDS:
            warnings.append(f"{LAB_MINUTES}: the {name} job's recorded minutes total {total:.0f} s, over the {LAB_WARN_SECONDS} s warning line")


# Knight's build folders of outside tools, each with the lock that names its tool.
TOOL_LOCK = re.compile(r"(?:containers|sandbox)/([a-z0-9_-]+)/tool\.lock")
LAB_EVERY = "every"
# The profile that looks a lab name up before a call, as src/knight/binding.py names it: its lane and its tool.
BINDING = "src/knight/binding.py"
LAB_RESOLVER = re.compile(r'^RESOLVER = \("[a-z-]+", "([a-z0-9_-]+)"\)$', re.M)


def _lab_tools(source: facts.Tree, names: Collection[str]) -> tuple[dict[str, str], set[str]]:
    """Each build folder with a tool lock and its tool; and the tools a lab job's machine never installs: the ones
    whose catalog entry names lane re alone, since their calls run on a Mac, or a status no call runs under."""
    folders = {}
    for name in names:
        if found := TOOL_LOCK.fullmatch(name):
            lock = facts.load_yaml(source.read(name), name)
            folders[found.group(1)] = str(lock.get("tool") if isinstance(lock, dict) else "")
    catalog = facts.load_yaml(source.read("catalog/tools.yaml"), "catalog/tools.yaml")
    catalog = catalog.get("catalog") if isinstance(catalog, dict) else None
    listed = catalog.get("tools") if isinstance(catalog, dict) else None
    entries = {t: e for t, e in (listed.items() if isinstance(listed, dict) else ()) if isinstance(e, dict)}
    apart = {t for t in folders.values() if t in entries
             and (entries[t].get("lanes") == ["re"] or entries[t].get("status") not in ("current", "deprecated"))}
    return folders, apart


def check_lab_images(errors: list[str], tree: facts.Tree | None = None) -> None:
    """The `[images]` table of scripts/lab-minutes.toml names, for each live test file a lab job runs, the tools its live
    tests start, and the job builds those alone (tests/labimages.py). Held here, by reading and with no clock:

    - every live file of a lab job has a row, and a row has its file, so a file that moves takes its images along;
    - a row names tools a lab job's machine installs, each once, or the one word `every`;
    - a tool the file's live tests name in their own code (livemods.named_by_live_tests) stands in the row, or in
      `[not_started."<file>"]` with the reason why no image of it is started, and nowhere else;
    - the tool whose image looks a lab name up before a call, which src/knight/binding.py names (RESOLVER), stands in every
      row, since no test says its name for that;
    - a live test that readies images over a list it computes, where no name of a tool stands to be read, hands the list to
      tests/labimages.py, which keeps it to the file's row, in the ways of writing livemods.computed_by_live_tests names;
    - every tool such a machine installs stands in at least one row, so every image is built in every run of the jobs. While a
      row says `every`, that row alone carries the rule: the lab job then builds a tool that no live test starts, as Zeek is.

    What a call starts beside its tool, as the recording relay, is held to the profiles by tests/test_labimages.py, and what
    no reading finds is seen when the test runs, and fails it there."""
    source = tree or facts.Tree(ROOT)
    names = set(source.names())
    if LAB_MINUTES not in names or CI not in names:
        return  # check_lab_minutes and check_lab_list report either
    try:
        jobs = (facts.load_yaml(source.read(CI), CI) or {}).get("jobs") or {}
        table = tomllib.loads(source.read(LAB_MINUTES))
        folders, apart = _lab_tools(source, names)
        looks_up = LAB_RESOLVER.findall(source.read(BINDING)) if BINDING in names else []
    except (facts.FactError, tomllib.TOMLDecodeError, OSError) as exc:
        errors.append(f"{LAB_MINUTES}: the images of the lab jobs cannot be read: {exc}")
        return
    rows, excused = table.get("images"), table.get("not_started", {})
    if not isinstance(rows, dict) or not isinstance(excused, dict):
        errors.append(f"{LAB_MINUTES}: [images] must be a table of live test file to the tools its tests start, and [not_started] one of file to reasons")
        return
    live = {w for n, j in jobs.items() if isinstance(n, str) and LAB_JOB.fullmatch(n) and isinstance(j, dict)
            for step in _lab_live_steps(j) for w in shlex.split(str(step.get("run", ""))) if w.endswith(".py")}
    errors += [f"{LAB_MINUTES}: [images] has no row for {f}, which a lab job runs; name the tools its live tests start, or none" for f in sorted(live - set(rows))]
    errors += [f"{LAB_MINUTES}: [images] has a row for {f}, which no lab job runs" for f in sorted(set(rows) - live)]
    errors += [f"{LAB_MINUTES}: [not_started] names {f}, which has no row in [images]" for f in sorted(set(excused) - set(rows))]
    installs = set(folders.values()) - apart
    if len(looks_up) != 1:
        errors.append(f"{BINDING}: names no one RESOLVER, whose tool every row of [images] in {LAB_MINUTES} needs")
    words = {**{f: t for f, t in folders.items() if t in installs}, **{t: t for t in installs}}
    modules = {PurePosixPath(n).stem: n for n in sorted(names, reverse=True) if n.startswith("tests/") and n.endswith(".py")}
    built: set[str] = set()
    for file in sorted(set(rows) & live):
        row, why = rows[file], excused.get(file, {})
        if not isinstance(row, list) or not all(isinstance(t, str) for t in row) or len(set(row)) != len(row) or (LAB_EVERY in row and len(row) > 1):
            errors.append(f"{LAB_MINUTES}: [images] {file} must be a list of tools, each once, or [\"{LAB_EVERY}\"] alone; found {row!r}")
            continue
        errors += [f"{LAB_MINUTES}: [images] {file} names {t}, which is no tool a lab job's machine installs" for t in sorted(set(row) - installs - {LAB_EVERY})]
        if LAB_EVERY in row:
            built |= installs
            continue
        built |= set(row)
        errors += [f"{LAB_MINUTES}: [images] {file} does not name {t}, whose image looks a lab name up before a call, whatever tool the call starts ({BINDING} RESOLVER)"
                   for t in looks_up if t not in row]
        def read(m: str) -> str | None:
            return source.read(modules[m]) if m in modules else None

        said = livemods.named_by_live_tests(file, words, read)
        errors += [f"{LAB_MINUTES}: the live tests of {file} ready images over a list {call}() computes ({at}), so no name tells which; hand the list to "
                   f"{livemods.KEEPS}, which keeps to the file's row" for at, call in sorted(livemods.computed_by_live_tests(file, read).items())]
        if not isinstance(why, dict) or not all(isinstance(r, str) and r.strip() for r in why.values()):
            errors.append(f"{LAB_MINUTES}: [not_started.\"{file}\"] must give a reason in words for each tool")
            why = {}
        errors += [f"{LAB_MINUTES}: [images] {file} does not name {t}, which its live tests name ({at}); add it, or say in "
                   f"[not_started.\"{file}\"] why no image of it is started" for t, at in sorted(said.items()) if t not in row and t not in why]
        errors += [f"{LAB_MINUTES}: [not_started.\"{file}\"] names {t}, which "
                   + ("its row in [images] names too" if t in row else "none of its live tests name") for t in sorted(why) if t in row or t not in said]
    errors += [f"{LAB_MINUTES}: no row of [images] names {t}, so no lab job builds its image" for t in sorted(installs - built)]


# Work stealing evens the workers out when a module runs long, and --durations=30 prints the slowest tests from the
# runner, a second source of times for balancing the shards next to tests/shardcount.py. No other option is accepted.
SHARD_RUN = ("python", "-m", "pytest", "-q", "-n", "auto", "--dist", "worksteal", "--durations=30")
# A shard's module list is read by the shell, so each name is a plain path: no quote, separator or expansion.
SHARD_MODULE = re.compile(r"tests/[A-Za-z0-9_/]+\.py")
# Each shard publishes the count of tests that passed as its `collected` output, which its pytest step (id `pytest`)
# writes to GITHUB_OUTPUT when KNIGHT_SHARD_COUNT is 1 (tests/shardcount.py); the policy job fails when the shards
# between them passed fewer than the floor (scripts/facts.py gate_step, GA-314).
SHARD_STEP_ID = "pytest"
# The shards have no `if`, so each runs on every event, a pull request too.
SHARD_JOB = {"runs-on": "ubuntu-latest",
             "outputs": {"collected": f"${{{{ steps.{SHARD_STEP_ID}.outputs.collected }}}}"}}
# The shape the shards take: how many shards the policy job needs, and the timeout-minutes every one of them has. Three
# of 30, four of 45 and five of 60 came before it, each until slow runners cut a shard: one runner takes more than twice
# as long as another over the same modules (ci.yml's words over unit-1 give the runs). Six of 60 puts each shard at
# about 21 minutes on a quick runner and 47 on the slowest seen. A new shape is added here beside this one in a pull
# request that merges first, since the workflow guard judges a pull request with main's copy of this rule
# (docs/maintenance.md, "The workflow guard"). Every other count, every other limit and a limit that differs between
# shards is refused.
SHARD_SHAPES = {6: 60}
SHARD_ENV = {"PYTHONPATH": "src", "KNIGHT_SEMGREP": "${{ runner.temp }}/semgrep/bin/semgrep", "KNIGHT_SHARD_COUNT": "1"}
# The setup steps of the policy job and of every shard, held whole: name, run, with and env. Only the ref after the
# `@` of an action is taken from the policy job, so a Dependabot bump that moves one pin in every job alike passes.
# Each is found in the policy job by its action, its name or, for the one without a name, its run line. The OPA and
# Python versions are read from the tree judged (shard_setup), so a bump of src/knight/opa.py VERSION or of the Python
# scripts/requirements.txt is hashed for passes with the matching ci.yml change, and the guard, which judges a pull
# request with main's copy of this file, needs no change on main first.
OPA_CHECK_RUN = (
    'want="$(grep -oE \'"opa_linux_amd64": "[0-9a-f]{64}"\' src/knight/opa.py | cut -d\'"\' -f4)"\n'
    'test "$(printf \'%s\\n\' "$want" | grep -cE \'^[0-9a-f]{64}$\')" -eq 1\n'
    'echo "$want  $(command -v opa)" | sha256sum --check --strict -\n'
)
SEMGREP_INSTALL_RUN = (
    'python -m venv "$RUNNER_TEMP/semgrep"\n'
    '"$RUNNER_TEMP/semgrep/bin/pip" install --require-hashes --only-binary=:all: -r scripts/requirements-semgrep.txt\n'
)
SETUP_OPA_ACTION = "open-policy-agent/setup-opa"
SETUP_PYTHON_ACTION = "actions/setup-python"
REQUIREMENTS = "scripts/requirements.txt"
HASHED_FOR = re.compile(r"^# Hashed for Python (\d+\.\d+) ", re.M)
SHARD_SETUP = (
    {"uses": "actions/checkout", "with": {"persist-credentials": False}},
    {"uses": SETUP_OPA_ACTION, "with": {"version": None}},  # src/knight/opa.py VERSION, set by shard_setup
    {"name": "Check the OPA binary against the SHA-256 src/knight/opa.py pins", "run": OPA_CHECK_RUN},
    {"uses": SETUP_PYTHON_ACTION, "with": {"python-version": None}},  # scripts/requirements.txt's, set by shard_setup
    {"run": "pip install --require-hashes -r requirements-dev.txt"},
    {"name": "Install Semgrep in an environment of its own (version and hashes pinned)", "run": SEMGREP_INSTALL_RUN},
)


def shard_setup(tree: facts.Tree | None = None) -> tuple[dict, ...]:
    """SHARD_SETUP with the versions of `tree`, by default this repository: setup-opa installs src/knight/opa.py
    VERSION, read with facts.py's AST reader, and setup-python the Python of the one "# Hashed for Python X.Y" line
    of scripts/requirements.txt. Both files are read as data, never imported or run. A FactError says which cannot
    be read."""
    source = tree or facts.Tree(ROOT)
    try:
        opa = facts.python_constant(OPA_MODULE, "VERSION", tree=source)
    except (OSError, facts.FactError) as exc:
        raise facts.FactError(f"{OPA_MODULE}: the shard setup installs its VERSION, which cannot be read: {exc}") from None
    if not isinstance(opa, str):
        raise facts.FactError(f"{OPA_MODULE}: VERSION is {opa!r}, and the shard setup installs it as a version string")
    try:
        found = HASHED_FOR.findall(source.read(REQUIREMENTS))
    except (OSError, UnicodeDecodeError) as exc:
        raise facts.FactError(f"{REQUIREMENTS}: the shard setup installs the Python it is hashed for, and it cannot be"
                              f" read: {exc}") from None
    if len(found) != 1:
        raise facts.FactError(f"{REQUIREMENTS}: names the Python it is hashed for in {len(found)} \"# Hashed for Python"
                              " X.Y\" lines; it names one, which the shard setup installs")
    versions = {SETUP_OPA_ACTION: {"version": opa}, SETUP_PYTHON_ACTION: {"python-version": found[0]}}
    return tuple({**step, "with": dict(versions[step["uses"]])} if step.get("uses") in versions else step
                 for step in SHARD_SETUP)


def _setup_key(step: dict) -> tuple[str, str]:
    """How a SHARD_SETUP step is found in the policy job: by its action, else its name, else its run line."""
    if "uses" in step:
        return "uses", step["uses"] + "@"
    return ("name", step["name"]) if "name" in step else ("run", step["run"])


def is_test_module(name: str) -> bool:
    """A file pytest collects under tests/: its default patterns test_*.py and *_test.py."""
    base = PurePosixPath(name).name
    return name.startswith("tests/") and base.endswith(".py") and (base.startswith("test_") or base.endswith("_test.py"))


def shard_job(policy: dict, number: int, count: int, modules: list[str],
              setup: tuple[dict, ...] | None = None) -> dict | str:
    """The one job unit test shard `number` of `count` may be: the `setup` steps, by default this repository's
    shard_setup, each action at the ref the policy job pins, then one pytest step over `modules`, with the
    timeout-minutes SHARD_SHAPES gives `count` (None for a count it does not hold). Only the module list differs from
    shard to shard. The policy job's own setup steps must equal `setup` too; a string names one it lacks, has twice, or
    has changed."""
    steps = []
    for template in shard_setup() if setup is None else setup:
        key, value = _setup_key(template)
        found = [s for s in policy.get("steps") or [] if isinstance(s, dict)
                 and (str(s.get(key, "")).startswith(value) if key == "uses" else s.get(key) == value)]
        if len(found) != 1:
            return f"{CI}: the {facts.GATE} job needs exactly one step with {key} {value}, which each shard copies; found {len(found)}"
        step = dict(template)
        if key == "uses":
            step["uses"] = value + str(found[0]["uses"])[len(value):]
        if found[0] != step:
            return (f"{CI}: the {facts.GATE} job's setup step with {key} {value} differs from the setup each shard copies;"
                    " only the pinned ref of its action may change (scripts/check_repo.py SHARD_SETUP)")
        steps.append(step)
    run = " ".join([*SHARD_RUN, *modules])
    steps.append({"name": f"Python unit tests, shard {number} of {count}", "id": SHARD_STEP_ID, "env": dict(SHARD_ENV),
                  "run": run})
    return {**SHARD_JOB, "timeout-minutes": SHARD_SHAPES.get(count), "outputs": dict(SHARD_JOB["outputs"]), "steps": steps}


def shard_shape(shards: list[str], jobs: dict) -> tuple[int | None, str | None]:
    """The timeout-minutes every one of `shards`, the jobs the policy job needs, must have, with the finding on their
    count or their names, if any. Needs scripts/facts.py gate_errors refuses (a name that is no shard's, a need given
    twice, a need that is no job in `jobs`) give no limit and no finding here, so each mistake is reported once."""
    if len(set(shards)) != len(shards) or not all(facts.SHARD_NAME.fullmatch(shard) and isinstance(jobs.get(shard), dict)
                                                  for shard in shards):
        return None, None
    limit = SHARD_SHAPES.get(len(shards))
    if limit is None:
        shapes = " or ".join(f"{count} shards of {minutes} minutes each" for count, minutes in SHARD_SHAPES.items())
        return None, (f"{CI}: the {facts.GATE} job needs {len(shards)} unit test shards; there are {shapes}"
                      " (scripts/check_repo.py SHARD_SHAPES)")
    if shards != [f"unit-{n}" for n in range(1, len(shards) + 1)]:
        return limit, (f"{CI}: the {facts.GATE} job needs {', '.join(shards)}; {len(shards)} shards are named unit-1 to"
                       f" unit-{len(shards)} in that order, each pytest step naming its place")
    return limit, None


def _first_difference(job: dict, want: dict) -> str:
    for key in want:
        if key != "steps" and job.get(key) != want[key]:
            return key
    have = job.get("steps") if isinstance(job.get("steps"), list) else []
    steps = want["steps"]
    for i, step in enumerate(steps):
        if i >= len(have) or have[i] != step:
            return f"step {i + 1}"
    return "its number of steps"


def check_shards(errors: list[str], tree: facts.Tree | None = None) -> None:
    """The unit tests run in the shard jobs the policy job needs, and each tracked test module is in exactly one.

    Each shard names its modules one by one, so a new module no shard names would never run in CI and its tests
    would pass review unrun (the pytest shards, 2026-11-04). Each shard job must equal `shard_job` for its module
    list, so no key, step or environment can let it pass with its tests unrun. The shards take one of SHARD_SHAPES,
    named unit-1 onward in order, so every shard has the limit of their count (`shard_shape`). The policy job's gate
    over the shards is held by scripts/facts.py `gate_errors`, reported here too.
    """
    source = tree or facts.Tree(ROOT)
    if CI not in source.names():
        errors.append(f"{CI}: missing or not tracked; its shard jobs run the unit tests")
        return
    try:
        ci = facts.load_yaml(source.read(CI), CI)
    except facts.FactError as exc:
        errors.append(str(exc))
        return
    errors.extend(facts.gate_errors(ci, tree))  # the floor of the tree given, else of facts.py's own root
    shards = facts.gate_needs(ci)
    if not shards:
        errors.append(f"{CI}: the {facts.GATE} job needs no unit test shard, so no job runs the unit tests")
        return
    try:
        setup = shard_setup(source)
    except facts.FactError as exc:
        errors.append(str(exc))
        return
    limit, finding = shard_shape(shards, ci.get("jobs") or {})
    if finding:
        errors.append(finding)
    seen: dict[str, list[str]] = {}
    for shard in shards:
        job = (ci.get("jobs") or {}).get(shard)
        if not isinstance(job, dict) or not facts.SHARD_NAME.fullmatch(shard):
            continue  # gate_errors names a need that is not a job or not a shard's name
        steps = [s for s in job.get("steps") or [] if isinstance(s, dict) and "-m pytest" in str(s.get("run", ""))]
        if len(steps) != 1:
            errors.append(f"{CI}: shard {shard} needs exactly one pytest step, found {len(steps)}")
            continue
        words = str(steps[0]["run"]).split()
        files = words[len(SHARD_RUN):]
        if (tuple(words[:len(SHARD_RUN)]) != SHARD_RUN or not files
                or not all(SHARD_MODULE.fullmatch(w) and is_test_module(w) for w in files)):
            errors.append(f"{CI}: shard {shard} runs pytest some other way; a shard runs `{' '.join(SHARD_RUN)}` followed only by test modules")
            continue
        want = shard_job(ci["jobs"][facts.GATE], int(shard.split("-")[1]), len(shards), files, setup)
        if isinstance(want, str):
            errors.append(want)
            return
        if limit is None:  # no shape gives these needs a limit; the finding on them stands for it
            want.pop("timeout-minutes")
            if "timeout-minutes" in job:
                want["timeout-minutes"] = job["timeout-minutes"]
        # Job keys reach every step: a job that may fail reports success to the job that needs it, a matrix changes
        # how it runs and an if whether it runs, env and defaults change what the pytest step runs,
        # a container or services change where, and a name of its own could be a second check called policy.
        extra = sorted(set(job) - set(want))
        if extra:
            errors.append(f"{CI}: shard {shard} sets {', '.join(extra)}; a shard job has only runs-on, timeout-minutes,"
                          " outputs and steps, so nothing around its steps"
                          " changes what they run")
        # Every step is held to the template too, so no step may set the environment of the next, soften the pytest
        # step, or run an unpinned action or an unchecked OPA.
        elif job != want:
            errors.append(f"{CI}: shard {shard} differs from the shard template at {_first_difference(job, want)}; only its"
                          " module list may change (scripts/check_repo.py shard_job)")
        for name in files:
            seen.setdefault(name, []).append(shard)
    modules = {n for n in source.names() if is_test_module(n)}
    for name in sorted(modules - seen.keys()):
        errors.append(f"{name}: no unit test shard in {CI} runs it; add it to the list of one shard the {facts.GATE} job needs")
    for name, where in sorted(seen.items()):
        if name not in modules:
            errors.append(f"{CI}: shard {where[0]} names {name}, which is not a tracked test module")
        elif len(where) > 1:
            errors.append(f"{name}: runs in {len(where)} unit test shards in {CI} ({', '.join(where)}); list it in one")


AUDIT = "workflow-audit"
# The workflow-audit job, held whole. Offline, zizmor skips its online audits, impostor-commit among them, so an action
# pinned to a commit that exists only in a fork of its repository passes, since GitHub serves every commit of a fork
# network under the parent's name. Online, with the workflow's read-only token in the one step that reads it, zizmor
# asks GitHub whether the commit is on a branch or tag of that repository. zizmor
# with no token runs offline and exits 0, so the token is part of the template; with a token and no route to GitHub's
# API it exits 1, so the job fails closed, and no step or flag falls back to --offline. A finding can be hidden three
# ways, each closed by a flag: a zizmor.yml or .github/zizmor.yml found by itself can
# switch an audit off (--no-config, and check_workflow_audit refuses the file), a `# zizmor: ignore[...]` comment on
# the line hides it (--no-ignores), and a .gitignore hides a tracked workflow from collection (--collect=all). It audits
# all of .github, so composite actions there too. A file zizmor cannot parse as a workflow or action is only warned
# about and skipped with exit 0, so --strict-collection makes it fail the job (CI follow-up, 2026-11-05).
#
# No action runs before zizmor (decided 2026-11-05): an action pinned to an impostor commit runs before the audit
# that would catch it and could put a zizmor of its own on the path. So the job fetches the commit CI runs on with
# plain git, by its SHA (on pull_request the merge commit under refs/pull/<n>/merge, on the daily or a by-hand run
# main's head), depth 1, checked out detached; `:?` stops the step when GITHUB_SHA or GITHUB_REPOSITORY is unset or
# empty, since a bare `+` refspec would fetch the remote's HEAD and audit main in place of the commit. The repository
# is private, so the fetch needs the token; it goes only on that one command line as an http.extraheader, never into
# git config or the clone, and no step traces its commands. Then the runner's own python3, on the named ubuntu-24.04
# image, must be the Python scripts/requirements.txt says it is hashed for, and zizmor is installed by hash into a
# venv of it. GH_TOKEN is in the fetch and zizmor steps alone. Once the repository is public the fetch needs no token
# and loses it (docs/security-checklist.md).
#
# zizmor reads a copy of .github without .github/workflows/workflow-guard.yml, removed by that exact name, and nothing
# else. zizmor's dangerous-triggers audit reports every pull_request_target workflow, and the guard
# is one by design; check_workflow_guard holds that file byte for byte (GUARD_WORKFLOW) in its place and refuses
# pull_request_target and workflow_run in every other workflow. rm fails the step when the file is gone.
AUDIT_FETCH = (
    "git init -q\n"
    "git -c http.extraheader=\"AUTHORIZATION: basic $(printf 'x-access-token:%s' \"$GH_TOKEN\" | base64 | tr -d '\\n')\""
    " fetch -q --no-tags --depth=1 \"https://github.com/${GITHUB_REPOSITORY:?}\" \"+${GITHUB_SHA:?}\"\n"
    "git checkout -q --detach FETCH_HEAD\n"
)
AUDIT_PYTHON = (
    "want=\"$(sed -n 's/^# Hashed for Python \\([0-9]*\\.[0-9]*\\) .*/\\1/p' scripts/requirements.txt)\"\n"
    "have=\"$(python3 -c 'import sys; print(\"%d.%d\" % sys.version_info[:2])')\"\n"
    "if [ -z \"$want\" ] || [ \"$have\" != \"$want\" ]; then\n"
    "  echo \"python3 is $have; scripts/requirements.txt is hashed for Python ${want:-it does not name}\" >&2\n"
    "  exit 1\n"
    "fi\n"
)
AUDIT_VENV = (
    "python3 -m venv \"$RUNNER_TEMP/zizmor\"\n"
    "\"$RUNNER_TEMP/zizmor/bin/pip\" install --require-hashes -r scripts/requirements.txt\n"
)
AUDIT_RUN = (
    "mkdir \"$RUNNER_TEMP/audit\"\n"
    "cp -R .github \"$RUNNER_TEMP/audit/.github\"\n"
    "rm \"$RUNNER_TEMP/audit/.github/workflows/workflow-guard.yml\"\n"
    "\"$RUNNER_TEMP/zizmor/bin/zizmor\" --no-config --no-ignores --collect=all --strict-collection"
    " \"$RUNNER_TEMP/audit/.github\"\n"
)
AUDIT_TOKEN = {"GH_TOKEN": "${{ github.token }}"}
AUDIT_JOB = {
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 10,
    "steps": [
        {"name": "Fetch this commit with plain git, the token on the fetch command alone", "env": AUDIT_TOKEN,
         "run": AUDIT_FETCH},
        {"name": "The runner's python3 is the Python scripts/requirements.txt is hashed for", "run": AUDIT_PYTHON},
        {"name": "Install zizmor by hash in a venv of the runner's python3", "run": AUDIT_VENV},
        {"name": "Audit this repository's own workflows", "env": AUDIT_TOKEN, "run": AUDIT_RUN},
    ],
}
# The names zizmor looks for a config file under, matched without case anywhere in the tree.
ZIZMOR_CONFIG = re.compile(r"zizmor\.ya?ml", re.IGNORECASE)


def check_workflow_audit(errors: list[str], tree: facts.Tree | None = None) -> None:
    """The workflow-audit job equals AUDIT_JOB, so zizmor runs online, reads nothing that hides a finding and fails
    closed, and no zizmor config file is kept in the tree."""
    tree = tree or facts.Tree(ROOT)
    names = tree.names()
    errors += [f"{n}: a zizmor config file, which could switch an audit off; the {AUDIT} job runs zizmor with"
               " --no-config, and no config file is kept in the tree"
               for n in names if ZIZMOR_CONFIG.fullmatch(PurePosixPath(n).name)]
    if CI not in names:
        errors.append(f"{CI}: missing or not tracked; its {AUDIT} job audits the workflows")
        return
    try:
        ci = facts.load_yaml(tree.read(CI), CI)
    except facts.FactError as exc:
        errors.append(str(exc))
        return
    jobs = ci.get("jobs") if isinstance(ci, dict) else None
    job = jobs.get(AUDIT) if isinstance(jobs, dict) else None
    if not isinstance(job, dict):
        errors.append(f"{CI}: no {AUDIT} job; it audits the workflows with zizmor, online")
        return
    # Job keys reach every step: permissions or env would hand the token to the install steps too, env or defaults
    # could set ZIZMOR_OFFLINE or skip the commands, and continue-on-error or an if would let a finding through.
    extra = sorted(set(job) - set(AUDIT_JOB))
    if extra:
        errors.append(f"{CI}: the {AUDIT} job sets {', '.join(extra)}; it has only runs-on, timeout-minutes and steps,"
                      " so nothing around its steps changes what zizmor runs")
        return
    if job != AUDIT_JOB:
        errors.append(f"{CI}: the {AUDIT} job differs from its template at {_first_difference(job, AUDIT_JOB)}; it runs"
                      " no action, fetches the commit with plain git and the token on the fetch command alone, installs"
                      " zizmor by hash in a venv of the runner's checked python3, and zizmor runs online with the"
                      " workflow's token at step level, reads no config file, ignore comment or .gitignore, audits all"
                      " of .github but workflow-guard.yml, which check_workflow_guard holds byte for byte, fails on a"
                      " file it cannot parse and has no fallback to --offline"
                      " (scripts/check_repo.py AUDIT_JOB)")


# The steps of the three other required jobs that are no lab job, each by its name, else its action, else its run line, and by the
# SHA-256 of its shape (_step_shape). GitHub shows a job whose steps were emptied, softened or taken out as green, and a skipped
# one as passed, so without this a pull request could leave the secret scan, the repository's checks or the gate's tests unrun and
# still show every check green. The policy job's first step is not here: scripts/facts.py gate_errors holds it and the
# job's keys, since its text follows the shards. A job equals one of its shapes whole, in this order, with nothing
# beside it, since an added step could change what a later one runs through $GITHUB_PATH or $GITHUB_ENV. A structural change takes
# the three pull requests docs/maintenance.md names: the first adds the new shape beside the old one, the last takes the old one out.
HELD_RUNNER = "ubuntu-24.04"
HELD_KEYS = frozenset({"runs-on", "timeout-minutes", "steps"})
HELD_JOBS: dict[str, tuple[tuple[tuple[str, str], ...], ...]] = {
    "policy": ((
        ("actions/checkout",
         "e4f12197d63f0bbe6058c7b2f80a2285c3ec397a3439cac8654a0dab3aa3746b"),
        ("open-policy-agent/setup-opa",
         "db2e5f7d0e92e7d7346d6bdfdf6554a1d771ccc011921203c0199471abe4d9fc"),
        ("Check the OPA binary against the SHA-256 src/knight/opa.py pins",
         "b6936a13239b12c81fe3ce4f0656860f114193f83640cd001edb0681fa59b162"),
        ("Policy tests against the real catalog and the example scope",
         "006c00cdf6fa435cf9bb9a468c0098d06c254f9d393e48d8dd03d730538bded5"),
        ("The locked policy tests pass with the files the gate loads and an empty environment",
         "41948076eb9f5351a577b56a65a128c4edff12ce205cb558f8617cd187ef3e39"),
        ("The example scope loads at data.scope and allows a verified lab call",
         "88e2d8181875fe7a25e062587afbce666f6bf3b84980b1daa6005a4721330d38"),
        ("Every line of the gate is covered by a test",
         "569ad74fded1b3fa78044cf683b9bf8a9c924ebb6cabb45a861d24abfe127265"),
        ("The gate and the property tests' batch rules pass OPA's strict checks",
         "d14e1439b027fd90cf199a5b97decb9b98c450c6280d294151bbb3edf1a80ee4"),
        ("actions/setup-python",
         "6c4906c4b0d1b5dfb7a99e8e9cb6f06ff3779beefff60bbd01ba2ea68f59058a"),
        ("Start the clock for the knight demo step, before the pip install of requirements-dev.txt",
         "bf438a63c94ef00111d495766e6d4ca2f1ae9581548947451978718198045107"),
        ("pip install --require-hashes -r requirements-dev.txt",
         "4fdea59a5a8b4c563a91a7d9ba7672a2b52bae00aaa8d3435b2ca57c20eb36f5"),
        ("Ruff lint",
         "494faa5bcbc7abd3dd4ec4998efe04b05011283318232c2ef1e3eb3b19f98bf8"),
        ("Strict typing of the security modules",
         "86ba4063765c75df2b658f740f9c29aabc6026d2b2ee8e3bdb317fdaff94c7e7"),
        ("knight demo writes both signed report tiers and metrics.json within 900 seconds of the clock step",
         "6e449caa948ed2b5f1df85115ba3847aa9f362939d315adebae0d49fd3d2bfb0"),
        ("Every command of the quickstart guide is one Knight's parser takes, with the lab its only target, and none runs",
         "670f3dcb1771f0da2f795fbfbfe98f3f01421b912fbc80069dcad4376c37ae96"),
        ("Install Semgrep in an environment of its own (version and hashes pinned)",
         "9f8bbbc9006270174f7790b5b7b8fca9f17a7c597b6d61229bf3f3138310e47b"),
        ("Knight's Semgrep rules catch their planted cases, then find nothing in the tree",
         "ac0bc3ca7395790da71e6e2f4182f5a1fe82fd4c833b4d894daac72104302848"),
        ("Install a root-owned anchor with the printed command, then read it as an unprivileged user",
         "407433ee2ea677da77503803a8eed5365fbeb58d4e43285715b7fa7bee05ad81"),
    ),),
    "repo-checks": ((
        ("actions/checkout",
         "e4f12197d63f0bbe6058c7b2f80a2285c3ec397a3439cac8654a0dab3aa3746b"),
        ("actions/setup-python",
         "6c4906c4b0d1b5dfb7a99e8e9cb6f06ff3779beefff60bbd01ba2ea68f59058a"),
        ("pip install --require-hashes -r scripts/requirements.txt",
         "45f4db32cf6c3dc192d76b588c7e4355db1064b15e3db22bc3f6c5c3c86320c2"),
        ("Docs, catalog, scope schema and workflow pin checks",
         "cdec7a636a4efbbba9155e953694315d325f9477daeb37e3bddf26a401913b2c"),
        ("actions/setup-go",
         "84bae91dcf7647a0db3c4b59fa1abbfcd749bb355002e92c9c8683062886e79e"),
        ("The Go release on the path is the pinned one",
         "98c64b3021f8a633d372d107904a8f36176af581cf8b56ee96f2d8d73a7a289c"),
        ("Vet the wrapper",
         "3c50a542aa67c575bc4ae69c8c58922bc8935be9f07546488faed068111a062a"),
        ("Race tests of the wrapper, including every golden frame vector under tests/fixtures/frames/",
         "35ab55e4ba37507e8017b88db259faf8b09155f509eb1bfbedf630a7c9265316"),
        ("Fuzz the frame codec for 30 seconds",
         "d6bed9a7359c9fb74b04f24e9737ab8dd13dfe6245877adcc0a0b17aa0cb07ac"),
        ("Fuzz the control reader for 15 seconds",
         "931fc0142c31a7bbac597c80d7b33056a3fb19ebf52865b2ade6d950b8237c66"),
        ("No wrapper file uses cgo",
         "6d9ea24d3e48132d45fd9b7a894b23a060fa9946083bae8c0317216b31f287fc"),
        ("Vulnerability scan of the wrapper",
         "3f7495b735258b0bd233cc69a90ebaa5e77570d1d2610c0aa3a16393c58a0c03"),
        ("Static builds of the wrapper for linux amd64 and arm64",
         "26a28c7030a2615b4d9f4414128a7e860b501bb6eff825cb248c4d7e5572b3f7"),
        ("Vet nuclei's template screen",
         "8edc67870564f756f026b51da842cd313e0df7b7d29c4a665210ffc26bef3d75"),
        ("Race tests of nuclei's template screen, every case of its rules",
         "f13116815b9567aa2bab8bac771366b86f0262e2c7010c9bbeb6140493366f12"),
    ),),
    "secrets": ((
        ("actions/checkout",
         "41956d81893aa829043c1a1a3a6329ca15da52f61e101eec479e1fff48a483e8"),
        ("No pull request changes a locked policy test and the rule it covers together",
         "832625c114d1b1b1b20b4618881f2382a8c68a062827e9fd364bb2facd083b8d"),
        ("Install gitleaks (version and checksum pinned)",
         "21e92adec9243ae56f8e664eb5939cf1054d8c8bd64e29c43343921e8404f588"),
        ("Scan full history for secrets",
         "26dd48d3892d556a5abf874bb1d7472cc3d403f86486a50f8eb5036268620acf"),
        ("Scan this branch's commit messages for secrets",
         "7580e5d09580d389a7028be2dedae66bf2368e325a5048504b651bfd2947de94"),
    ),),
}
# What a version bump changes in a step, left out of its shape: the commit an action is pinned to (check_workflows wants one, and
# the workflow-audit job asks GitHub whose it is), a release's SHA-256 and number, and the Python setup-python installs.
SHAPE_COMMIT = re.compile(r'(?<=@)[0-9a-f]{40}(?=")')
SHAPE_SHA256 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
SHAPE_PYTHON = re.compile(r'(?<="python-version": ")[0-9]+\.[0-9]+(?=")')
SHAPE_VERSION = re.compile(r"(?<![0-9.])[0-9]+\.[0-9]+\.[0-9]+(?![0-9.])")


def _step_shape(step: object) -> str:
    """The SHA-256 of a step's keys and values as sorted JSON, each version in them replaced by a word; "" for a step JSON cannot write."""
    try:
        text = json.dumps(step, sort_keys=True)
    except (TypeError, ValueError):
        return ""
    for pattern, word in ((SHAPE_COMMIT, "<commit>"), (SHAPE_SHA256, "<sha256>"), (SHAPE_PYTHON, "<python>"), (SHAPE_VERSION, "<version>")):
        text = pattern.sub(word, text)
    return hashlib.sha256(text.encode()).hexdigest()


def check_held_jobs(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Each job of HELD_JOBS is there, runs whenever ci.yml does, may not fail unseen, and has exactly the steps of one of its shapes."""
    tree = tree or facts.Tree(ROOT)
    if CI not in tree.names():
        errors.append(f"{CI}: missing or not tracked; its {', '.join(HELD_JOBS)} jobs are required checks")
        return
    try:
        ci = facts.load_yaml(tree.read(CI), CI)
    except facts.FactError as exc:
        errors.append(str(exc))
        return
    jobs = ci.get("jobs") if isinstance(ci, dict) else None
    for name, shapes in HELD_JOBS.items():
        job = jobs.get(name) if isinstance(jobs, dict) else None
        if not isinstance(job, dict):
            errors.append(f"{CI}: no {name} job; it is a required check, and GitHub would wait for it or take another's in its place")
            continue
        steps = job["steps"] if isinstance(job.get("steps"), list) else []
        if name == facts.GATE:
            steps = steps[1:]  # gate_errors holds the first step and every key of the job
        else:
            # An if can skip the job, which GitHub counts as passed; continue-on-error passes a red one; env, defaults, a container
            # or a matrix change what its steps run; and a runner by another name is another machine.
            extra = sorted(str(key) for key in set(job) - HELD_KEYS)
            if extra:
                errors.append(f"{CI}: the {name} job sets {', '.join(extra)}; it has only runs-on, timeout-minutes and steps, so nothing"
                              " around its steps skips them or changes what they run")
            if job.get("runs-on") != HELD_RUNNER:
                errors.append(f"{CI}: the {name} job runs on {job.get('runs-on')}; it runs on {HELD_RUNNER}")
        have = [_step_shape(step) for step in steps]
        if have not in [[shape for _, shape in want] for want in shapes]:
            errors.append(f"{CI}: the {name} job differs from the steps held for it at {_held_difference(have, shapes[-1])}; it is a required"
                          " check, and a step that is gone, softened or added could leave its work undone and the check green"
                          " (scripts/check_repo.py HELD_JOBS; docs/maintenance.md says how a step is changed)")


def _held_difference(have: list[str], want: tuple[tuple[str, str], ...]) -> str:
    """Where the shapes `have` first differ from `want`, in words: the step held there, and the shape that stands there now."""
    for i, (name, shape) in enumerate(want):
        if i >= len(have):
            return f"{name!r}, which is gone"
        if have[i] != shape:
            return f"{name!r}, where a step of the shape {have[i] or 'no JSON can write'} stands"
    return f"its end, where {len(have) - len(want)} more stand"


# The workflow GitHub runs from main on every pull request (CI from main), held byte for byte.
# It runs on pull_request_target, so it runs main's copy with main's token, and zizmor's dangerous-triggers audit
# reports it; the workflow-audit job and the guard's own zizmor run read .github without it. This constant stands in
# for that audit: every line of the file is here, so a change to it is a change to this constant, in review, and the
# guard holds a pull request to main's copy of it. Its header comment says why it runs nothing from the pull request.
GUARD_FILE = facts.GUARD_FILE
GUARD_WORKFLOW = r"""# workflow-guard: main's repository checks judge a pull request's workflows.
#
# A pull request that edits ci.yml and scripts/check_repo.py together passes its own repo-checks job, since that job
# runs the checker the pull request brings. GitHub runs a pull_request_target workflow from the file on main, so this
# job holds the pull request's files to main's rules: main's scripts/audit_workflows.py and main's pinned zizmor. It
# runs again when the pull request is edited, since moving it to another base branch is an edited event.
#
# It holds the locked policy check the same way: a pull request that rewrites
# scripts/locked_policy.py, or deletes the CI steps that run it, passes its own check, so main's copy runs here with
# --merge on the merge commit, judged against its first parent, the main GitHub merged it into. It reads git objects
# alone: the diff of each locked test and its rule, the static check of the list against the tests and rules that
# exist, src/knight/gate.py's RULE_FILES parsed with ast, and the git attributes the merge commit sets. It runs no
# policy, so no opa and no runtime view, which would run the pull request's Rego with main's trust; that half stays in
# ci.yml's policy job. The merge commit is fetched with --depth=2 so its first parent is in the clone, and python runs
# main's script by its path, so main's scripts/ folder is first on the path and its tracked.py is the one imported.
#
# Nothing from the pull request runs. The job fetches main's commit with plain git, checks it out and builds its
# venv, and only then fetches the pull request's merge commit, so the last step has main's script and its Python even
# when the merge commit cannot be fetched. scripts/audit_workflows.py lists the merge commit's files with git ls-tree
# and writes each one, read with git cat-file blob, into $RUNNER_TEMP/pr as data; a symbolic link or a submodule stops
# it. No step runs, imports or sources a path there. No action runs, and the workflow's token can write nothing; it
# is in the env of the two fetch steps and of the last step alone. The pull request's number and head commit reach
# the shell through env, never written into a run line. GitHub makes the merge commit after the event and again after
# a push, so the merge fetch tries six times, 10 seconds apart, until the merge commit exists and its second parent is
# the head commit the event names; a pull request with conflicts has no merge commit and fails there.
#
# The ruleset matches a required check by name, so a check of that name posted by another workflow or an app, or a
# commit status of that name, could stand in for the real one. The last step, main's scripts/guard_checks.py,
# waits 120 seconds from the run's start, lists the head commit's check runs, workflow runs, open pull requests and
# commit statuses through the API, and fails when a required check's name comes from anywhere but ci.yml, or
# workflow-guard from anywhere but this file on pull_request_target, or from a run for a pull request into a branch
# other than main, whose files main's rules never judged, or from a commit status. That is why the token holds
# checks: read, to list the check runs, actions: read, to map each one to the workflow run that posted it,
# pull-requests: read, to list the open pull requests whose head is the commit, since a run for a head in a fork
# names no pull request, and statuses: read, to list the commit's statuses; none of them can write. It waits for a
# colliding run to complete before it fails, so its failure is the last workflow-guard check, and the job may run for
# 360 minutes, the most GitHub allows. It runs after a failed step too (if: !cancelled()), and then fails at once
# unless a collider is still running. Every step before it stops after 10 minutes. A newer event of the same pull
# request cancels a guard still running on it (concurrency, cancel-in-progress), so a collider that never completes
# holds one runner, never one for each push; a cancelled guard leaves the workflow-guard check unsatisfied, since
# cancelled is never success, and the newer run decides.
#
# zizmor does not read this file. Its dangerous-triggers audit reports every pull_request_target workflow, since one
# usually runs a pull request's code with a token that can write; this one runs none and can write nothing. The
# workflow-audit job in ci.yml and the zizmor step below audit a copy of .github without this file, by name. In its
# place scripts/check_repo.py holds this file byte for byte (GUARD_WORKFLOW) and refuses pull_request_target,
# workflow_run, issue_comment, check_run, check_suite and status in every other workflow, so no other workflow runs
# with main's trust (ruled 2026-11-05).
name: workflow-guard

on:
  pull_request_target:
    types: [opened, synchronize, reopened, edited]

permissions:
  contents: read
  checks: read
  actions: read
  pull-requests: read
  statuses: read

concurrency:
  group: workflow-guard-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  workflow-guard:
    runs-on: ubuntu-24.04
    timeout-minutes: 360
    steps:
      - name: Fetch main's commit with plain git and check it out, the token on the fetch command alone
        timeout-minutes: 10
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          git init -q
          git -c http.extraheader="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')" fetch -q --no-tags --depth=1 "https://github.com/${GITHUB_REPOSITORY:?}" "+${GITHUB_SHA:?}:refs/guard/main"
          git checkout -q --detach refs/guard/main
      - name: The runner's python3 is the Python scripts/requirements.txt is hashed for
        timeout-minutes: 10
        run: |
          want="$(sed -n 's/^# Hashed for Python \([0-9]*\.[0-9]*\) .*/\1/p' scripts/requirements.txt)"
          have="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
          if [ -z "$want" ] || [ "$have" != "$want" ]; then
            echo "python3 is $have; scripts/requirements.txt is hashed for Python ${want:-it does not name}" >&2
            exit 1
          fi
      - name: Install PyYAML and zizmor by hash in a venv of the runner's python3
        timeout-minutes: 10
        run: |
          python3 -m venv "$RUNNER_TEMP/guard"
          "$RUNNER_TEMP/guard/bin/pip" install --require-hashes -r scripts/requirements.txt
      - name: Fetch the pull request's merge commit with plain git, the token on the fetch command alone
        timeout-minutes: 10
        env:
          GH_TOKEN: ${{ github.token }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
          PR_HEAD: ${{ github.event.pull_request.head.sha }}
        run: |
          for try in 1 2 3 4 5 6; do
            if git -c http.extraheader="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')" fetch -q --no-tags --depth=2 "https://github.com/${GITHUB_REPOSITORY:?}" "+refs/pull/${PR_NUMBER:?}/merge:refs/guard/pr"; then
              head="$(git cat-file commit refs/guard/pr | sed -n '/^$/q;s/^parent //p' | sed -n 2p)"
              if [ "$head" = "${PR_HEAD:?}" ]; then break; fi
              echo "refs/pull/$PR_NUMBER/merge merges $head, not the head commit $PR_HEAD (try $try of 6)" >&2
            else
              echo "refs/pull/$PR_NUMBER/merge cannot be fetched (try $try of 6): GitHub may not have made it yet, and a pull request with conflicts has none" >&2
            fi
            if [ "$try" = 6 ]; then exit 1; fi
            sleep 10
          done
      - name: Main's rules on every file of the merge commit, written out as data
        timeout-minutes: 10
        run: |
          "$RUNNER_TEMP/guard/bin/python" scripts/audit_workflows.py --commit refs/guard/pr --into "$RUNNER_TEMP/pr"
      - name: Main's locked policy check on the merge commit, read from git
        timeout-minutes: 10
        run: |
          "$RUNNER_TEMP/guard/bin/python" scripts/locked_policy.py --merge refs/guard/pr
      - name: Main's zizmor, offline, on the pull request's .github without this file
        timeout-minutes: 10
        run: |
          mkdir "$RUNNER_TEMP/zizmor-input"
          cp -R "$RUNNER_TEMP/pr/.github" "$RUNNER_TEMP/zizmor-input/.github"
          rm "$RUNNER_TEMP/zizmor-input/.github/workflows/workflow-guard.yml"
          "$RUNNER_TEMP/guard/bin/zizmor" --offline --no-config --no-ignores --collect=all --strict-collection "$RUNNER_TEMP/zizmor-input/.github"
      - name: No other workflow or app posts a check under a required check's name on the head commit
        if: ${{ !cancelled() }}
        env:
          GH_TOKEN: ${{ github.token }}
          PR_HEAD: ${{ github.event.pull_request.head.sha }}
          GUARD_STATUS: ${{ job.status }}
        run: |
          "$RUNNER_TEMP/guard/bin/python" scripts/guard_checks.py
"""


def check_workflow_guard(errors: list[str], tree: facts.Tree | None = None) -> None:
    """workflow-guard.yml is GUARD_WORKFLOW byte for byte, and no other workflow runs on an event of
    facts.MAIN_TRIGGERS (scripts/facts.py trigger_errors). The bytes are compared, so a carriage return, a trailing
    space or a byte order mark is a difference too."""
    source = tree or facts.Tree(ROOT)
    if GUARD_FILE not in source.names():
        errors.append(f"{GUARD_FILE}: missing or not tracked; GitHub runs it from main on every pull request to hold the"
                      " pull request's workflows to main's rules")
    else:
        have = source.path(GUARD_FILE).read_bytes()
        want = GUARD_WORKFLOW.encode("utf-8")
        if have != want:
            lines = zip(have.splitlines(keepends=True), want.splitlines(keepends=True), strict=False)
            line = next((n for n, (a, b) in enumerate(lines, 1) if a != b),
                        min(len(have.splitlines()), len(want.splitlines())) + 1)
            errors.append(f"{GUARD_FILE}: differs from GUARD_WORKFLOW in scripts/check_repo.py at line {line}; GitHub"
                          " runs this file from main on every pull request, so it is held byte for byte, and a change"
                          " to it changes the constant in the same commit")
    errors += facts.trigger_errors(source)


REPORT_HOOKS = ("pytest_pyfunc_call", "pytest_runtest_call", "pytest_runtest_protocol", "pytest_runtest_makereport",
                "pytest_report_teststatus", "pytest_sessionfinish", "pytest_terminal_summary", "pytest_unconfigure",
                "pytest_runtestloop")
# The hook every report passes through. One marked tryfirst runs before the shard's counter, and one that wraps the
# others runs before pytest's own copy, which counts the failures the exit status comes from; one that runs in turn
# sees the report after both and cannot change what they took.
LOGREPORT_HOOK = "pytest_runtest_logreport"
# What puts a hook before or around the others: hookimpl's keywords, and the attribute pluggy reads them from.
HOOK_ORDER = frozenset({"tryfirst", "hookwrapper", "wrapper", "pytest_impl"})
# The shard's counter writes the count when the session finishes and prints it in the terminal summary.
SHARD_COUNTER = "tests/shardcount.py"
SHARD_COUNTER_HOOKS = frozenset({"pytest_sessionfinish", "pytest_terminal_summary"})
# The keyword that makes hookimpl register a function under another hook's name.
SPECNAME = "specname"
# pytest loads a conftest.py at the root before the one in tests/ that wires the counter in, so none may be tracked.
ROOT_CONFTEST = "conftest.py"
# The conftest.py that wires the counter in; FLOOR_HELD holds its wiring statements (_wiring_nodes).
WIRED_CONFTEST = "tests/conftest.py"
# What code in the process that counts could reach the count or the run's result through: the
# counter's module and the name it is registered under, the session's fields the exit status is made from, the plugin
# manager's lookup by name, the builtins that run code held in a string, and setattr, which names a field at run time.
COUNTER_MODULE = "shardcount"
COUNTER_PLUGIN = "knight-shard-count"
RESULT_FIELDS = frozenset({"exitstatus", "testsfailed", "shouldfail"})
PLUGIN_LOOKUP = "get_plugin"
RUNS_A_STRING = frozenset({"eval", "exec"})
SETS_BY_NAME = frozenset({"setattr", "__setattr__"})
# A mark is named as written when it is a string or an attribute of pytest.mark, or of mark imported from pytest.
MARKS = frozenset({"mark", "MARK_GEN"})


T = TypeVar("T")


class Read:
    """A module's tree and every node in it, in the order ast.walk gives them, walked once for all the rules that ask.
    No rule changes a tree, so one reading serves them all."""

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.nodes: list[ast.AST] = [tree]
        self._places: dict[type, list[int]] = {}
        self._parents: dict[int, ast.AST] | None = None
        for place, node in enumerate(self.nodes):  # the list grows as it is read, which is ast.walk's own order
            self._places.setdefault(node.__class__, []).append(place)
            for field in node._fields:
                value = getattr(node, field, None)
                if isinstance(value, list):
                    self.nodes.extend([item for item in value if isinstance(item, ast.AST)])
                elif isinstance(value, ast.AST):
                    self.nodes.append(value)

    def of(self, *kinds: type) -> list[Any]:
        """The nodes of these classes, in the order ast.walk gives them. ast.parse makes no node of a subclass."""
        found = [place for kind in kinds for place in self._places.get(kind, ())]
        return [self.nodes[place] for place in (sorted(found) if len(kinds) > 1 else found)]

    def parents(self) -> dict[int, ast.AST]:
        """The node each node sits in, by the id of the node."""
        if self._parents is None:
            self._parents = {id(child): node for node in self.nodes for child in ast.iter_child_nodes(node)}
        return self._parents


class Kept:
    """What one run of the checker as a program has read and worked out, so that no check does the work of another again.

    Five checks read every test file and a dozen every module of src/knight, and parsing and walking the same files again
    for each took three quarters of a run (2026-12-31). A check still lists and reads its files itself, each time: what is
    kept is under the file's whole text, never its name or its time, so a file that changes during a run is worked out
    again. An error is never kept: each check that asks meets it itself.

    With `ahead`, a second process works out the answers for the test files (ASKS) while this one runs the checks before
    them. It only saves time. Whatever it does not hand over whole, this process works out itself, so it can add no error
    and hide none."""

    def __init__(self, ahead: bool) -> None:
        self.answers: dict[str, dict[str, Any]] = {}
        self.code: dict[str, Read] = {}
        self._child = self._pipe = -1
        if ahead and hasattr(os, "fork"):
            self._start()

    def _start(self) -> None:
        try:
            out, into = os.pipe()
        except OSError:
            return
        try:
            child = os.fork()
        except OSError:
            os.close(out)
            os.close(into)
            return
        if child == 0:
            done = 1
            try:
                os.close(out)
                with os.fdopen(into, "w", encoding="ascii") as pipe:
                    pipe.write(_as_json(_answers_ahead()))
                done = 0
            finally:
                os._exit(done)  # never the parent's own end: its buffers, its printing and its exit are not this one's
        os.close(into)
        self._child, self._pipe = child, out

    def ahead(self) -> None:
        """Take in what the second process worked out, once, waiting for it to end."""
        if self._pipe < 0:
            return
        with os.fdopen(self._pipe, encoding="ascii") as pipe:
            self._pipe = -1
            try:
                self.answers = _of_json(pipe.read())
            except Exception:  # noqa: BLE001 - it ended early, so nothing of it is used and this process does the work
                self.answers = {}

    def asked(self, ask: str, text: str, filename: str) -> Any:
        """The answer of `ask` (ASKS) for the module whose whole source is `text`, worked out the first time together with
        the other answers a run's checks will want, all from one reading."""
        self.ahead()
        answers = self.answers.setdefault(_text_key(text), {})
        if ask not in answers:
            read = Read(ast.parse(text, filename=filename))
            answers.update(_answers(read, [other for other in ASKS if other not in (ask, "reach", *answers)]))
            answers[ask] = ASKS[ask](read)
        return answers[ask]

    def close(self) -> None:
        if self._pipe >= 0:
            os.close(self._pipe)
        if self._child > 0:
            os.kill(self._child, signal.SIGKILL)  # not waited for yet, so the number is still its own
            os.waitpid(self._child, 0)
        self._child = self._pipe = -1


# Set by main for its one run. None for scripts/audit_workflows.py and for a test that calls a check: nothing is kept.
_kept: Kept | None = None


def _code(name: str) -> Read:
    """The tracked module `name`, read from the working tree now and parsed once a run."""
    text = (ROOT / name).read_text(encoding="utf-8")
    if _kept is None:
        return Read(ast.parse(text, filename=name))
    if text not in _kept.code:
        _kept.code[text] = Read(ast.parse(text, filename=name))
    return _kept.code[text]


def _answers(read: Read, asks: Iterable[str]) -> dict[str, Any]:
    """The answer of each of `asks` (ASKS) that gives one. One that raises is left out, for the check that asks to meet."""
    found = {}
    for ask in asks:
        try:
            found[ask] = ASKS[ask](read)
        except Exception:  # noqa: BLE001, S112 - asked again by its own check, which raises it
            continue
    return found


def _asked(ask: str, text: str, filename: str) -> Any:
    """The answer of `ask` (ASKS) for the module whose whole source is `text`; `filename` is for the error a text Python
    cannot parse raises."""
    return ASKS[ask](Read(ast.parse(text, filename=filename))) if _kept is None else _kept.asked(ask, text, filename)


def _text_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _answer_of(ask: str, value: Any) -> Any:
    """The answer of `ask` as ASKS gives it, from what JavaScript Object Notation (JSON) made of it: tuples in place of lists, in
    the class of the ask when it has one (ASK_CLASSES)."""
    def tuples(part: Any) -> Any:
        return tuple(map(tuples, part)) if isinstance(part, list) else part

    return ASK_CLASSES[ask](*tuples(value)) if ask in ASK_CLASSES else tuples(value)


def _as_json(found: dict[str, dict[str, Any]]) -> str:
    """The answers as the text the second process hands over: data alone, which can name no code to run. An answer that would
    not come back the same is left out, so the process that asks works it out itself."""
    sent: dict[str, dict[str, Any]] = {}
    for key, answers in found.items():
        for ask, answer in answers.items():
            try:
                back = _answer_of(ask, json.loads(json.dumps(answer)))
            except (TypeError, ValueError, RecursionError):
                continue
            if repr(back) == repr(answer):  # by repr, which tells True from 1 and a tuple from a list, where == does not
                sent.setdefault(key, {})[ask] = answer
    return json.dumps(sent)


def _of_json(text: str) -> dict[str, dict[str, Any]]:
    return {key: {ask: _answer_of(ask, value) for ask, value in answers.items() if ask in ASKS} for key, answers in json.loads(text).items()}


def _asks_of(name: str) -> list[str]:
    """The ASKS the checks will have for the tracked Python file `name`. One left out here is only worked out later."""
    base = name.rsplit("/", 1)[-1]
    tests, a_test = name.startswith("tests/"), base.startswith("test_")
    wanted = {"xfails": True, "hooks": tests or name.startswith("src/") or base == "conftest.py", "lab": tests and a_test,
              "undo": tests, "isolation": tests, "reach": not (tests and a_test)}
    return [ask for ask in ASKS if wanted[ask]]


def _answers_ahead() -> dict[str, dict[str, Any]]:
    """The answers for every tracked Python file that reads and parses, by the hash of its text."""
    found: dict[str, dict[str, Any]] = {}
    for name in tracked.files(ROOT):
        if not name.endswith(".py"):
            continue
        try:
            text = (ROOT / name).read_text(encoding="utf-8")
            read = Read(ast.parse(text, filename=name))
        except Exception:  # noqa: BLE001, S112 - the check that reads the file meets the error itself
            continue
        found.setdefault(_text_key(text), {}).update(_answers(read, _asks_of(name)))
    return found


class HookFacts(NamedTuple):
    """What check_test_hooks reads in the text of every file it scans (`_hook_facts`)."""

    plugins: tuple[str, ...]  # each string given to pytest_plugins
    bound: tuple[tuple[int, str], ...]  # _bound_hooks
    specnames: tuple[int, ...]  # the line of each SPECNAME keyword
    ordered: bool  # whether the file names a HOOK_ORDER keyword, attribute or argument
    defined: tuple[tuple[int, str, bool], ...]  # each def of a refused or report hook: its line, name and whether it is decorated


class ReachFacts(NamedTuple):
    """What check_test_hooks reads in the text of a file that runs in the counting process (`_reach_facts`)."""

    imports: tuple[tuple[int | None, tuple[str, ...]], ...]  # _imports
    reaches: tuple[tuple[int, str], ...]  # _reaches, with no line held


# What a text says is worked out by the three functions below from the text alone, never from a name, a path or a time, and
# is given back as tuples with no tree in them. A run of the checker as a program keeps the answers until it ends (Kept);
# the guard asks each check once and keeps nothing. The tests ask hundreds of times over the whole tree, and
# tests/textstore.py keeps the three answers for them. Each names the function that works its answer out, so a test can
# follow it to every rule that store must know (tests/test_shardcount.py).
def _holds_lab_marker(text: str, name: str) -> bool:
    """Whether the module whose whole source is `text` holds a lab marker (livemods.live_markers); `name` is for the
    error a text Python cannot parse raises."""
    return _lab_marker_in(Read(ast.parse(text, filename=name))) if _kept is None else _kept.asked("lab", text, name)


def _lab_marker_in(read: Read) -> bool:
    return bool(livemods.live_markers(read.tree))


def _hook_facts(text: str) -> HookFacts:
    return _hooks_in(Read(ast.parse(text))) if _kept is None else _kept.asked("hooks", text, "<unknown>")


def _hooks_in(read: Read) -> HookFacts:
    names = {*REPORT_HOOKS, LOGREPORT_HOOK}
    plugins: list[str] = []
    specnames: list[int] = []
    defined: list[tuple[int, str, bool]] = []
    ordered = False
    for node in read.of(ast.Assign, ast.AnnAssign, ast.AugAssign, ast.keyword, ast.Attribute, ast.Call, ast.FunctionDef,
                        ast.AsyncFunctionDef):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(
            node, (ast.AnnAssign, ast.AugAssign)) else []
        value = getattr(node, "value", None) if targets else None
        if value is not None and any(isinstance(t, ast.Name) and t.id == "pytest_plugins" for t in targets):
            plugins += [c.value for c in ast.walk(value) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        if isinstance(node, ast.keyword) and node.arg == SPECNAME:
            specnames.append(node.lineno)
        if (isinstance(node, ast.keyword) and node.arg in HOOK_ORDER
                or isinstance(node, ast.Attribute) and node.attr in HOOK_ORDER
                or isinstance(node, ast.Call) and any(isinstance(arg, ast.Constant) and arg.value in HOOK_ORDER
                                                      for arg in node.args)):
            ordered = True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in names:
            defined.append((node.lineno, node.name, bool(node.decorator_list)))
    return HookFacts(tuple(plugins), tuple(_bound_hooks(read)), tuple(specnames), ordered, tuple(defined))


def _reach_facts(text: str) -> ReachFacts:
    return _reach_in(Read(ast.parse(text))) if _kept is None else _kept.asked("reach", text, "<unknown>")


def _reach_in(read: Read) -> ReachFacts:
    return ReachFacts(tuple(_imports(read)), tuple(_reaches(read, set())))


def _read_as(source: facts.Tree, name: str, read: Callable[[str], T]) -> T:
    """`read` of the text of the file `name`. A text Python cannot parse raises the error that names the file."""
    text = source.read(name)
    try:
        return read(text)
    except SyntaxError:
        ast.parse(text, filename=str(source.path(name)))
        raise


def _import_roots(tracked: tuple[str, ...]) -> set[str]:
    """The folders an absolute import in the tests is found from: the root, which `python -m pytest` puts on sys.path,
    src, which holds the installed package, and the folder pytest puts first on sys.path for each conftest.py and each
    file under tests/, the first one up from it that is no package."""
    known = set(tracked)
    roots = {"", "src"}
    for name in tracked:
        if name.endswith(".py") and (name.startswith("tests/") or name.rsplit("/", 1)[-1] == "conftest.py"):
            folder = name.rpartition("/")[0]
            while folder and f"{folder}/__init__.py" in known:
                folder = folder.rpartition("/")[0]
            roots.add(folder)
    return roots


def _module_files(base: list[str], parts: list[str], known: set[str]) -> set[str]:
    """The tracked files importing the module `parts` from the folder `base` loads: the module and each package on
    the way to it."""
    path = [*base, *parts]
    want = {"/".join(path[:i]) + "/__init__.py" for i in range(len(base) + 1, len(path) + 1)}
    if parts:
        want.add("/".join(path) + ".py")
    return want & known


def _imports(read: Read) -> list[tuple[int | None, tuple[str, ...]]]:
    """Each import in the module `read`: its level, None for an `import x`, and the dotted names it may load. `from x
    import y` may load the module x.y as well as x."""
    found: list[tuple[int | None, tuple[str, ...]]] = []
    for node in read.of(ast.Import, ast.ImportFrom):
        if isinstance(node, ast.Import):
            found.append((None, tuple(alias.name for alias in node.names)))
        elif isinstance(node, ast.ImportFrom):
            subs = [alias.name for alias in node.names if alias.name != "*"]
            head = node.module or ""
            found.append((node.level, (head, *(f"{head}.{sub}".lstrip(".") for sub in subs))))
    return found


def _imported_files(imports: Iterable[tuple[int | None, tuple[str, ...]]], name: str, tracked: tuple[str, ...],
                    roots: set[str]) -> set[str]:
    """The tracked files the `imports` (_imports) of the file `name` may load. An absolute name is found from each of
    `roots` (_import_roots), a relative one from the file's own package."""
    known = set(tracked)
    found: set[str] = set()
    folder = name.split("/")[:-1]
    for level, wanted in imports:
        if not level:
            bases = [root.split("/") if root else [] for root in roots]
        elif level - 1 <= len(folder):
            bases = [folder[:len(folder) - level + 1]]
        else:
            continue
        for base in bases:
            for dotted in wanted:
                found |= _module_files(base, dotted.split(".") if dotted else [], known)
    return found


def _docstrings(read: Read) -> set[int]:
    """The ids of the docstring constants in the module `read`: text that is never run."""
    held = set()
    for node in read.of(ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef):
        if node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and _string(first.value):
                held.add(id(first.value))
    return held


def _string(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _a_mark(node: ast.AST) -> bool:
    """Whether `node` is pytest.mark, or mark imported from pytest."""
    return isinstance(node, ast.Attribute) and node.attr in MARKS or isinstance(node, ast.Name) and node.id in MARKS


def _mark_as_written(node: ast.AST) -> bool:
    """Whether `node` names a mark as written: a string, or an attribute of a mark, called or not."""
    if isinstance(node, ast.Call):
        node = node.func
    return _string(node) or isinstance(node, ast.Attribute) and _a_mark(node.value)


def _call_reach(call: ast.Call, forwarding: bool) -> str | None:
    """What `call` reaches that the rule refuses, or None. A set by a computed name is how a `__setattr__` passes a set
    on, one the rules have read where it was written, so `forwarding`, a call inside one, may make it."""
    name, args = _called(call), [*call.args, *(keyword.value for keyword in call.keywords)]
    first = args[0] if args else None
    if name == PLUGIN_LOOKUP and not (_string(first) and getattr(first, "value", None) != COUNTER_PLUGIN):
        return f"looks a plugin up by a computed name or by the counter's, {COUNTER_PLUGIN}"
    # setattr(x, name, value) and object.__setattr__ name the field second; monkeypatch.setattr does, or names it in
    # its first argument, a dotted string, which the string rule reads.
    dotted = isinstance(call.func, ast.Attribute) and name == "setattr" and _string(first)
    if name in SETS_BY_NAME and not (dotted or forwarding) and not (len(call.args) > 1 and _string(call.args[1])):
        return "sets an attribute whose name is computed at run time"
    if name == "add_marker" and not (first is not None and _mark_as_written(first)):
        return "adds a mark whose name is computed at run time"
    if name == "getattr" and len(call.args) > 1 and _a_mark(call.args[0]) and not _string(call.args[1]):
        return "takes a mark whose name is computed at run time"
    if name in RUNS_A_STRING:
        return f"calls {name}, which runs code no rule can read"
    return None


def _reaches(read: Read, held: set[int]) -> list[tuple[int, str]]:
    """Each line of the module `read`, outside the lines `held`, that reaches the shard's counter or the run's result,
    with the first thing found on it: a name, import or string naming the counter's module or the name it is registered
    under; a write, setattr or keyword of a field the exit status is made from; a plugin looked up by a computed name;
    a mark whose name is computed; and eval or exec. A docstring is never run, so it is no reach."""
    docs = _docstrings(read)
    forwarded = {id(inner) for scope in read.of(ast.FunctionDef, ast.AsyncFunctionDef)
                 if scope.name == "__setattr__" for inner in ast.walk(scope)}
    found: dict[int, str] = {}
    for node in read.of(ast.Name, ast.Attribute, ast.alias, ast.Constant, ast.keyword, ast.Call):
        line = getattr(node, "lineno", None)
        if line is None or line in held or line in found:
            continue
        what = None
        if isinstance(node, ast.Name) and node.id == COUNTER_MODULE or isinstance(
                node, ast.Attribute) and node.attr == COUNTER_MODULE:
            what = f"names the counter's module, {COUNTER_MODULE}"
        elif isinstance(node, ast.alias) and COUNTER_MODULE in (node.asname, *node.name.split(".")):
            what = f"imports the counter's module, {COUNTER_MODULE}"
        elif _string(node) and id(node) not in docs and (COUNTER_MODULE in node.value or COUNTER_PLUGIN in node.value):
            what = f"names the counter in the string {node.value[:60]!r}"
        elif _string(node) and id(node) not in docs and node.value.rsplit(".", 1)[-1] in RESULT_FIELDS:
            what = f"names the session's {node.value.rsplit('.', 1)[-1]} in a string"
        elif isinstance(node, ast.Attribute) and node.attr in RESULT_FIELDS and isinstance(node.ctx, (ast.Store, ast.Del)):
            what = f"writes the session's {node.attr}"
        elif isinstance(node, ast.keyword) and node.arg in RESULT_FIELDS:
            what = f"passes {node.arg} as a keyword"
        elif isinstance(node, ast.Call):
            what = _call_reach(node, id(node) in forwarded)
        if what is not None:
            found[line] = what
    return sorted(found.items())


def _bound_hooks(read: Read) -> list[tuple[int, str]]:
    """Each refused or report hook name the module `read` binds other than by a def, with its line: an assignment,
    annotated or not, a loop or with target, or an import, wherever it sits."""
    hooks = {*REPORT_HOOKS, LOGREPORT_HOOK}
    bound = []
    for node in read.of(ast.Name, ast.Import, ast.ImportFrom):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in hooks:
            bound.append((node.lineno, node.id))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                as_named = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                if as_named in hooks:
                    bound.append((node.lineno, as_named))
    return bound


def _plugin_names(source: facts.Tree, scanned: list[str], read: dict[str, HookFacts]) -> list[str]:
    """The modules pytest is told to load as plugins: each `-p` in pyproject.toml's pytest options, in either table,
    and each module a scanned file names in its pytest_plugins. The facts of each file it can read go into `read`."""
    wanted: list[str] = []
    try:
        table = tomllib.loads(source.read("pyproject.toml")).get("tool", {}).get("pytest", {})
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        table = {}
    for options in (table, table.get("ini_options", {})) if isinstance(table, dict) else ():
        addopts = options.get("addopts", []) if isinstance(options, dict) else []
        try:
            words = shlex.split(addopts) if isinstance(addopts, str) else [str(word) for word in addopts]
        except (TypeError, ValueError):
            words = []
        for i, word in enumerate(words):
            if word == "-p" and i + 1 < len(words):
                wanted.append(words[i + 1])
            elif word.startswith("-p") and len(word) > 2:
                wanted.append(word[2:])
    for name in scanned:
        try:
            read[name] = _hook_facts(source.read(name))
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
            continue
        wanted += read[name].plugins
    return [plugin for plugin in wanted if not plugin.startswith("no:")]


def _plugin_files(names: tuple[str, ...], plugin: str) -> set[str]:
    """The tracked files importing `plugin` runs: the module, as a file or a package, and each package around it. The
    folder it is imported from depends on sys.path, so a file at any depth whose path ends so is taken."""
    parts = plugin.split(".")
    tails = {"/".join(parts) + ".py", "/".join(parts) + "/__init__.py",
             *("/".join(parts[:i]) + "/__init__.py" for i in range(1, len(parts)))}
    return {name for name in names if any(name == tail or name.endswith("/" + tail) for tail in tails)}


def check_test_hooks(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No tracked Python file pytest loads defines or binds a hook that can rewrite a test's result or the run's exit
    status, and none that runs where the shard counts can reach the count or the result.

    Each shard's count (tests/shardcount.py) is read from the reports pytest makes, so a hook that wraps a test's call
    or rewrites its report could pass a failing test, or report a skipped one as run, and the count would still look
    whole; a hook that runs at the end, or wraps the test loop, can set the session's exit status to 0 over failing
    tests. The refused hooks, kept in REPORT_HOOKS, are pytest_pyfunc_call, pytest_runtest_call,
    pytest_runtest_protocol, pytest_runtest_makereport, pytest_report_teststatus, pytest_sessionfinish,
    pytest_terminal_summary, pytest_unconfigure and pytest_runtestloop; a hook found to do the same joins them here and
    in that constant. The shard's own counter, SHARD_COUNTER, writes and prints the count in the sixth and seventh of
    those at the end. A function or method of such a name is refused wherever it sits in the file, and so is the name
    bound any other way, by an assignment, annotated or not, or an import, since pluggy registers whatever the name
    holds; hookimpl's specname keyword, which registers a function under a hook's name, is refused wherever it is
    given. pytest_runtest_logreport (LOGREPORT_HOOK) is refused when it is decorated or its file names a HOOK_ORDER
    keyword or attribute, since then it can run before the counter or pytest's own copy, and when it is bound other
    than by a def; one defined plain runs in turn, which is how a plugin reads the reports.

    The files read for those hooks are each under tests/ or src/, each conftest.py anywhere, each module pytest is
    told to load as a plugin, by a `-p` in pyproject.toml's pytest options or a plugins list in a file already read,
    with the packages around it, and each tracked module a conftest.py or a plugin imports, followed to every module
    they import in turn. A conftest.py at the root is refused as a file: pytest loads it before tests/conftest.py,
    which wires the counter in. A conftest.py, a module one imports and a plugin run in the process that counts, so in
    each of them, but for SHARD_COUNTER itself and the wiring FLOOR_HELD holds in WIRED_CONFTEST, _reaches lists what
    is refused: a reference to the counter, a write to the session's result, a plugin looked up by a computed name, a
    computed mark, and eval or exec. A test module is not read for those, since it reaches the counter only through a
    hook. A plugin registered from code under a name of its own, a reach spelled through an object found by search,
    and a `-p` given on the command line, which CI's SHARD_RUN holds, are left to review.
    """
    names = set(REPORT_HOOKS)
    source = tree or facts.Tree(ROOT)
    tracked = source.names()
    if ROOT_CONFTEST in tracked:
        errors.append(f"{ROOT_CONFTEST}: a conftest.py at the root of the repository, which pytest loads before"
                      f" {WIRED_CONFTEST} wires in the shard's count (tests/shardcount.py), so it could reach the"
                      " count or the run's result first; put it in the folder of the tests it serves"
                      " (scripts/check_repo.py ROOT_CONFTEST)")
    read: dict[str, HookFacts] = {}  # each file's facts for this one ask, as _plugin_names read them
    reach: dict[str, ReachFacts] = {}
    conftests = {n for n in tracked if n.rsplit("/", 1)[-1] == "conftest.py"}
    scanned = {n for n in tracked if n.endswith(".py") and n.startswith(("tests/", "src/"))} | conftests
    reached, roots = set(conftests), _import_roots(tracked)
    plugins_unread, imports_unread = set(scanned), set(reached)
    while True:
        found = {f for plugin in _plugin_names(source, sorted(plugins_unread), read) for f in _plugin_files(tracked, plugin)}
        for name in sorted(imports_unread):
            reach[name] = _read_as(source, name, _reach_facts)
            found |= _imported_files(reach[name].imports, name, tracked, roots)
        plugins_unread, imports_unread = found - scanned, found - reached
        scanned |= found
        reached |= found
        if not (plugins_unread or imports_unread):
            break
    wired: list[tuple[int, str]] = []
    if WIRED_CONFTEST in tracked:
        conftest = Read(ast.parse(source.read(WIRED_CONFTEST), filename=str(source.path(WIRED_CONFTEST))))
        wired = _reaches(conftest, {line for node in _wiring_nodes(conftest.tree)
                                    for line in range(node.lineno, (node.end_lineno or node.lineno) + 1)})
    for name in sorted(scanned):
        hooks = read[name] if name in read else _read_as(source, name, _hook_facts)
        if name in reached and name != SHARD_COUNTER:
            for line, what in wired if name == WIRED_CONFTEST else reach[name].reaches:
                errors.append(f"{name}:{line}: {what}. A conftest.py, a module one imports and a plugin run in the"
                              " process the shard's count (tests/shardcount.py) is made in, so only the wiring in"
                              f" {WIRED_CONFTEST} may reach the counter, and none may write the run's result"
                              " (scripts/check_repo.py check_test_hooks)")
        for line, hook in hooks.bound:
            if hook == LOGREPORT_HOOK or not (name == SHARD_COUNTER and hook in SHARD_COUNTER_HOOKS):
                errors.append(f"{name}:{line}: binds {hook} by an assignment or an import, which pluggy registers as"
                              " the hook whatever it holds, so it could rewrite a test's result or the run's exit"
                              " status, or the shard's count (tests/shardcount.py) take a failing test as passed;"
                              " define a plain def, or none (scripts/check_repo.py REPORT_HOOKS)")
        for line in hooks.specnames:
            errors.append(f"{name}:{line}: gives hookimpl a specname, which registers a function under a"
                          " hook's name, so a hook the rule refuses could be bound by another and rewrite a"
                          " test's result or what the shard's count (tests/shardcount.py) takes"
                          " (scripts/check_repo.py SPECNAME)")
        for line, hook, decorated in hooks.defined:
            if hook in names and not (name == SHARD_COUNTER and hook in SHARD_COUNTER_HOOKS):
                errors.append(f"{name}:{line}: defines {hook}, a pytest hook that can rewrite a test's"
                              " result or the run's exit status, so a shard could pass, or its count"
                              " (tests/shardcount.py) take, a failing or skipped test as one that passed"
                              " (scripts/check_repo.py REPORT_HOOKS, GA-314)")
            elif hook == LOGREPORT_HOOK and (decorated or hooks.ordered):
                errors.append(f"{name}:{line}: defines {hook} decorated or beside tryfirst, hookwrapper or"
                              " wrapper, so it can run before pytest counts a failure or before the shard's count"
                              " (tests/shardcount.py) takes the report, and pass a failing test (scripts/check_repo.py"
                              " LOGREPORT_HOOK, GA-314); a plugin that only reads the reports defines it plain")


# The tests that may be xfail, each with the reason, as [[xfail]] tables of a use (the test's node id) and a reason.
XFAIL_ALLOWED = "scripts/xfail-allowed.toml"
# The names that mark a test xfail: pytest.mark.xfail, pytest.xfail and the exception pytest.xfail raises.
XFAIL_NAMES = frozenset({"xfail", "XFailed"})
XFAIL_KEYS = frozenset({"use", "reason"})
XFAIL_TABLE = "xfail"


def _parses(text: str) -> bool:
    try:
        ast.parse(text)
    except (SyntaxError, ValueError):
        return False
    return True


def _names_xfail(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr in XFAIL_NAMES
    if isinstance(node, ast.Name):
        return node.id in XFAIL_NAMES
    if isinstance(node, ast.alias):
        return node.name.rsplit(".", 1)[-1] in XFAIL_NAMES
    return isinstance(node, ast.Call) and any(
        isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value in XFAIL_NAMES
        for arg in (*node.args, *(keyword.value for keyword in node.keywords)))


def _xfail_uses(read: Read) -> list[tuple[int, str, str]]:
    """Each line of the module `read` that names an xfail, with what it names and where, as pytest writes a node id after
    the file's path: each class and function around it, each after `::`. The first name found on a line stands for the
    line."""
    if not any(_names_xfail(node) for node in read.of(ast.Attribute, ast.Name, ast.alias, ast.Call)):
        return []
    found: dict[int, tuple[str, str]] = {}

    def visit(node: ast.AST, where: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            where = f"{where}::{node.name}"
        what = None
        if _names_xfail(node):
            what = f"an import of {node.name}" if isinstance(node, ast.alias) else ast.unparse(node)
            what = what[:80] if isinstance(node, ast.Call) else what
        line = getattr(node, "lineno", None)
        if what is not None and line is not None and line not in found:
            found[line] = (what, where)
        for child in ast.iter_child_nodes(node):
            visit(child, where)

    visit(read.tree, "")
    return sorted((line, what, where) for line, (what, where) in found.items())


def _xfail_allowed(source: facts.Tree, names: tuple[str, ...], errors: list[str]) -> dict[str, str]:
    """XFAIL_ALLOWED read as data: each use it names, with its reason."""
    if XFAIL_ALLOWED not in names:
        errors.append(f"{XFAIL_ALLOWED}: missing or not tracked; it names each test that may be xfail, with the reason")
        return {}
    try:
        doc = tomllib.loads(source.read(XFAIL_ALLOWED))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"{XFAIL_ALLOWED}: not TOML this check can read: {exc}")
        return {}
    entries = doc.get(XFAIL_TABLE)
    if list(doc) != [XFAIL_TABLE] or not isinstance(entries, list):
        errors.append(f"{XFAIL_ALLOWED}: holds one key, xfail, a list of [[xfail]] tables, each a use and a reason")
        return {}
    allowed: dict[str, str] = {}
    for n, entry in enumerate(entries, 1):
        at = f"{XFAIL_ALLOWED}: entry {n}"
        if not isinstance(entry, dict) or not set(entry) <= XFAIL_KEYS:
            errors.append(f"{at} holds only use and reason")
            continue
        use, reason = entry.get("use"), entry.get("reason")
        if not isinstance(use, str) or not use:
            errors.append(f"{at} needs a use: the test's node id, such as tests/test_x.py::test_y")
        elif not isinstance(reason, str) or not reason.strip():
            errors.append(f"{at} ({use}) needs a reason: why the test may stay xfail")
        elif use in allowed:
            errors.append(f"{at} names {use} a second time")
        else:
            allowed[use] = reason
    return allowed


def check_xfail_marks(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No tracked Python file marks a test xfail unless XFAIL_ALLOWED names the test with a reason.

    An xfail test passes its shard whatever its body does, and the shard's count (tests/shardcount.py) never takes it,
    so `@pytest.mark.xfail` on a test whose guard was removed, or `add_marker(pytest.mark.xfail(...))` in a conftest.py
    hook, would turn failures into a green run. Every tracked Python file is read, since a plugin module or a
    conftest.py anywhere can add the mark. A use is an attribute or a name in XFAIL_NAMES, an import of one, or a call
    given one as a string, as `add_marker("xfail")` and `getattr(pytest.mark, "xfail")` are; test code held in a string
    or a docstring is no use. Each is keyed by the test it sits in, as pytest writes the node id
    (tests/test_x.py::TestY::test_z), or by the path alone at module level, as `pytestmark` is. An entry that names no
    use left is refused too, so the list says only what is true. A file Python cannot parse is left out, since pytest
    cannot import it either.
    """
    source = tree or facts.Tree(ROOT)
    names = source.names()
    allowed = _xfail_allowed(source, names, errors)
    used: set[str] = set()
    for name in [n for n in names if n.endswith(".py")]:
        try:
            text = source.read(name)
        except (OSError, UnicodeDecodeError):
            continue
        try:
            uses = _asked("xfails", text, str(source.path(name)))
        except (SyntaxError, ValueError):
            if _parses(text):
                raise  # the rule failed on a file Python can import, which is no reason to leave the file out
            continue
        for line, what, inside in uses:
            where = name + inside
            used.add(where)
            if where not in allowed:
                errors.append(f"{name}:{line}: uses {what} in {where}, which {XFAIL_ALLOWED} does not name; an xfail"
                              " test passes its shard whatever it does and is never counted toward the floor"
                              " (tests/shardcount.py), so the mark hides it. Fix the test, or name it there with the"
                              " reason it may stay xfail")
    for use in sorted(set(allowed) - used):
        errors.append(f"{XFAIL_ALLOWED}: names {use}, which no tracked file marks xfail; remove the entry")


def check_locked_policy(errors: list[str], tree: facts.Tree | None = None) -> None:
    """policy/locked.txt is tracked and holds its pairs in the format scripts/locked_policy.py reads, each naming a
    locked test defined in one block and a rule that exists, with an anchor that picks one block where it gives one
    (decision 0003).

    The diff side, that no pull request changes both a locked test and the rule it covers, needs a merge base and runs
    as `scripts/locked_policy.py --since <ref>`; this side holds on every event, so a list that names a test or a rule
    that is gone fails here first. Every tracked file under the folders opa test loads (locked_policy.TESTED) is held to
    the fixed list there: each .rego file and each data file of locked_policy.TOP_KEYS is read, since a test may sit in
    any Rego file under policy/ and those data files are held to their one top-level key; any other file is passed by
    name alone, unread, so a file there that is no text is refused for its name. Every file under those folders and
    every one src/knight/gate.py RULE_FILES names (locked_policy.GATE_FILES) is held to the git attributes
    locked_policy.attribute_errors allows, as git check-attr gives them in the checkout, since the gate and opa test
    read the checked-out bytes and the checks read the blobs. The one RULE_FILES binding of src/knight/gate.py, read from
    its bytes as UTF-8 alone and parsed with ast, never run (locked_policy.gate_rule_files), must name
    locked_policy.GATE_FILES, the files every check takes as the gate's.
    """
    source = tree or facts.Tree(ROOT)
    names = source.names()
    try:
        gate_files = locked_policy.gate_rule_files(source.path(locked_policy.GATE_MODULE).read_bytes())
    except OSError:
        gate_files = None
    if gate_files != locked_policy.GATE_FILES:
        errors.append(f"{locked_policy.GATE_MODULE}: {locked_policy.RULE_FILES_MSG}")
    try:
        errors.extend(locked_policy.attribute_errors(
            source.root, sorted({n for n in names if locked_policy.tested(n)} | set(locked_policy.GATE_FILES))))
    except locked_policy.GitError as err:
        errors.append(f"{locked_policy.LOCKED}: {err}")
    if locked_policy.LOCKED not in names:
        errors.append(f"{locked_policy.LOCKED}: missing or not tracked; it pairs each locked policy test with the rule"
                      " it covers (decision 0003)")
        return
    try:
        listed = source.read(locked_policy.LOCKED)
        files = {n: source.read(n) if n.endswith(".rego") or n in locked_policy.TOP_KEYS else ""
                 for n in names if locked_policy.tested(n) and n != locked_policy.LOCKED}
    except (OSError, UnicodeDecodeError) as err:
        errors.append(f"{locked_policy.LOCKED}: a policy file cannot be read ({type(err).__name__})")
        return
    errors.extend(locked_policy.static_errors(files, listed))


# What the test floor rests on, each part's sha256 as main holds it: the shard's
# counter byte for byte, the statements of tests/conftest.py that wire it in, as written, and pyproject.toml's whole
# pytest table, read as data, so a comment or a key's order is no change. floor_digests gives each part's digest.
FLOOR_HELD = {
    SHARD_COUNTER: "e833f53789269b1961638402df23be9ae1be284a612a3b04402a715f54f14f3a",
    "tests/conftest.py": "15be2e72b664c3a2802ad6310ef09a71cda3b81ae0eaac0f8081b2fa1f1d9d32",
    "pyproject.toml": "3abe5339b674b0349ab89a660a57a9a5a803cf853fbdc283d3ce905fe848cca8",
}
# The files pytest takes its options from. At the root each of the first four is read before pyproject.toml, and in a
# folder of tests any of them before the root's, so none may be tracked there.
PYTEST_CONFIGS = ("pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini")
PYTEST_CONFIGS_BELOW = (*PYTEST_CONFIGS, "pyproject.toml", "tox.ini", "setup.cfg")


def _wiring_nodes(module: ast.Module) -> list[ast.stmt]:
    """The statements of a conftest.py that wire the shard's counter in, in their order: each statement at the top of
    the module that names shardcount, each that names or binds pytest_configure, the hook that registers the counter,
    and each that reads or changes sys.path, which decides the folder shardcount is imported from."""
    held = []
    for node in module.body:
        names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        names |= {part for a in ast.walk(node) if isinstance(a, ast.alias) for part in (a.asname, *a.name.split("."))}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        path = any(isinstance(n, ast.Attribute) and n.attr == "path" and isinstance(n.value, ast.Name)
                   and n.value.id == "sys" or isinstance(n, ast.ImportFrom) and n.module == "sys"
                   for n in ast.walk(node))
        if path or names & {COUNTER_MODULE, "pytest_configure"}:
            held.append(node)
    return held


def _floor_wiring(text: str) -> str:
    """The wiring _wiring_nodes finds in a conftest.py, as written, one statement to a line."""
    return "\n".join(ast.get_source_segment(text, node) or ast.unparse(node) for node in _wiring_nodes(ast.parse(text)))


def floor_digests(tree: facts.Tree | None = None) -> dict[str, str | None]:
    """The sha256 of each part FLOOR_HELD names, as `tree` has it, or None for a part that is missing or unreadable."""
    source = tree or facts.Tree(ROOT)
    names = set(source.names())
    have: dict[str, str | None] = dict.fromkeys(FLOOR_HELD)
    if SHARD_COUNTER in names:
        have[SHARD_COUNTER] = hashlib.sha256(source.path(SHARD_COUNTER).read_bytes()).hexdigest()
    if "tests/conftest.py" in names:
        try:
            wiring = _floor_wiring(source.read("tests/conftest.py"))
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
            wiring = None
        if wiring:
            have["tests/conftest.py"] = hashlib.sha256(wiring.encode()).hexdigest()
    if "pyproject.toml" in names:
        try:
            table = tomllib.loads(source.read("pyproject.toml")).get("tool", {}).get("pytest")
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            table = None
        if isinstance(table, dict):
            canonical = json.dumps(table, sort_keys=True, separators=(",", ":"), default=str)
            have["pyproject.toml"] = hashlib.sha256(canonical.encode()).hexdigest()
    return have


def check_metrics(errors: list[str]) -> None:
    """METRICS.md is the bytes scripts/make_metrics.py writes from the golden run's metrics.

    The file, the golden tests/fixtures/demo/golden-metrics.json and the answer key it names must be tracked, the
    golden must be one the script can write (its shape, its numbers and the answer key's SHA-256 digest), and the
    committed file must equal what the script writes from it, so a golden re-recorded without the file, or a file
    edited by hand, fails here, in the repo-checks job, which installs no runtime: the script imports the standard
    library alone. Each error names the command that rewrites the file.
    """
    names = set(tracked.files(ROOT))
    golden, key = "/".join(make_metrics.GOLDEN), "/".join(make_metrics.ANSWER_KEY)
    rewrite = {make_metrics.OUTPUT: make_metrics.COMMAND, golden: "python scripts/make_demo.py", key: "python scripts/make_demo.py"}
    missing = [name for name in rewrite if name not in names]
    for name in missing:
        errors.append(f"{name}: git does not track it, and METRICS.md is written from the tracked golden and answer key;"
                      f" run {rewrite[name]} and stage the file")
    if missing:
        return
    try:
        text = make_metrics.build(ROOT)
    except make_metrics.MetricsFileError as exc:
        errors.append(f"{golden}: {exc}; run python scripts/make_demo.py, then {make_metrics.COMMAND}")
        return
    try:
        same = (ROOT / make_metrics.OUTPUT).read_bytes() == text.encode("utf-8")
    except OSError:
        same = False
    if not same:
        errors.append(f"{make_metrics.OUTPUT}: differs from what {make_metrics.COMMAND} writes from {golden}; run {make_metrics.COMMAND}")


def check_floor_held(errors: list[str], tree: facts.Tree | None = None) -> None:
    """What the test floor rests on is held as main has it.

    The floor in scripts/ci-floor.toml is read from the count tests/shardcount.py publishes, which tests/conftest.py
    wires in, over the tests pytest's options in pyproject.toml let run. A branch that edits the counter, unwires it,
    or adds an addopts `--deselect` inside the floor's slack, a `-p` hook module or a filterwarnings that hides a
    failure would keep the floor up over tests that fail or never run. Each part is held in FLOOR_HELD, so a change
    changes its digest there in the same commit, with a signoff line for the file, where review sees it. A config file
    pytest would read before pyproject.toml, at the root or in a folder of tests, is refused, since its options would
    stand in for the ones held.
    """
    source = tree or facts.Tree(ROOT)
    for part, have in floor_digests(source).items():
        if have != FLOOR_HELD[part]:
            errors.append(f"{part}: differs from FLOOR_HELD in scripts/check_repo.py (sha256 {have or 'missing'}); what"
                          " the test floor rests on is held as main has it, so a change to the counter, its wiring or"
                          " pytest's options changes FLOOR_HELD in the same commit, with a SIGNOFF line")
    for name in source.names():
        folder, _, base = name.rpartition("/")
        if base in PYTEST_CONFIGS and not folder or base in PYTEST_CONFIGS_BELOW and folder.split("/")[0] == "tests":
            errors.append(f"{name}: pytest would take its options from this file before pyproject.toml's, which"
                          " FLOOR_HELD holds; keep pytest's options in pyproject.toml [tool.pytest.ini_options]")


SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _own_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """The nodes of `scope` that no function, lambda or class inside it holds."""
    for child in ast.iter_child_nodes(scope):
        yield child
        if not isinstance(child, SCOPES):
            yield from _own_nodes(child)


def _context_names(node: ast.AST) -> set[str]:
    """The names `node`, a With, binds to `<x>.context()`."""
    if not isinstance(node, ast.With):
        return set()
    return {item.optional_vars.id for item in node.items if isinstance(item.optional_vars, ast.Name)
            and isinstance(item.context_expr, ast.Call) and isinstance(item.context_expr.func, ast.Attribute)
            and item.context_expr.func.attr == "context"}


def _gets_undo(node: ast.AST) -> bool:
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
            and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and node.args[1].value == "undo")


def _undo_lines(read: Read) -> set[int]:
    lines: set[int] = set()
    if not any(node.attr == "undo" if isinstance(node, ast.Attribute) else _gets_undo(node)
               for node in read.of(ast.Attribute, ast.Call)):
        return lines
    for scope in [read.tree, *read.of(*SCOPES)]:
        own = [node for node in _own_nodes(scope) if not isinstance(node, SCOPES)]
        held: set[tuple[str, int]] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = {a.arg for a in (*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs,
                                      scope.args.vararg, scope.args.kwarg) if a is not None}
            withs = [(node, _context_names(node)) for node in own if _context_names(node)]
            targets = {id(item.optional_vars) for node, _ in withs for item in node.items}
            # A name bound any other way in the function (assigned, a loop or other With target, imported, caught,
            # captured by a match case) may name another object where the undo sits.
            rebound = {node.id for node in own if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
                       and id(node) not in targets}
            rebound |= {node.asname or node.name.split(".")[0] for node in own if isinstance(node, ast.alias)}
            rebound |= {node.name for node in own if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar))
                        and node.name}
            rebound |= {node.rest for node in own if isinstance(node, ast.MatchMapping) and node.rest}
            for node, names in withs:
                body = {id(inner) for stmt in node.body for inner in (stmt, *_own_nodes(stmt))}
                held |= {(name, inner) for name in names - params - rebound for inner in body}
        for node in own:
            if isinstance(node, ast.Attribute) and node.attr == "undo" and not (
                    isinstance(node.value, ast.Name) and (node.value.id, id(node)) in held):
                lines.add(node.lineno)
            elif _gets_undo(node):
                lines.add(node.lineno)
    return lines


def check_monkeypatch_undo(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No tracked Python file under tests/ reaches a monkeypatch's undo but through a scoped context (tests/realknight.py).

    A test has one monkeypatch, shared with every fixture it uses, so undo() restores all of their patches with the
    test's own: tests/conftest.py's private KNIGHT_HOME, its anchor seams and its daemon, model and sandbox stand-ins.
    The code after it then ran against the operator's ~/.knight and /etc/knight/anchor.toml, as tests/test_report.py
    and tests/test_cli_knightd.py did until 2026-11-05. A test scopes its own patches in
    `with monkeypatch.context() as m:` or sets each value back with setattr. The check refuses an `undo` attribute,
    called or not, unless it sits on a name in the body of the `with <x>.context() as <name>:` that bound it, in a
    function where the name is no parameter and is bound no other way; and it refuses `getattr(<x>, "undo")`. So a
    helper's argument, an alias, a name rebound or used after its block, `pytest.MonkeyPatch.undo(monkeypatch)` and
    the fixture fetched with request.getfixturevalue are refused with `monkeypatch.undo` itself. A lambda, a class
    body, an `async with` and the module bind no such name; a nested function binds its own. A context entered any
    other way, as `m = stack.enter_context(monkeypatch.context())`, is refused too, on the safe side.
    """
    source = tree or facts.Tree(ROOT)
    for name in [n for n in source.names() if n.startswith("tests/") and n.endswith(".py")]:
        undone = _asked("undo", source.read(name), str(source.path(name)))
        errors += [f"{name}:{line}: names undo outside the body of a `with <x>.context() as <name>:` that bound its"
                   " object, and a test's monkeypatch undone that way also undoes tests/conftest.py's private home and"
                   " anchor seams and every fixture's patches; scope the test's own patches in `with"
                   " monkeypatch.context() as m:` or set each back with monkeypatch.setattr"
                   for line in undone]


# tests/conftest.py's fixtures that keep every test off this machine's real Knight state: the tripwire, the seam check,
# the private home, the VM script's folder and the one way to it, the anchor seams and the admin file seam (its module docstring).
ISOLATION_FIXTURES = frozenset({"_armed_tripwire", "_seams_stand", "_no_anchor", "_private_knight_home", "_private_vm_state",
                                "_no_admin_file", "real_vm_state"})
# The tripwire's own module and the tests of the tripwire, the only files that may change its stack.
ARMED_WRITERS = ("tests/realknight.py", "tests/test_report.py")
SPAWNS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
# A Python started with -I or -E ignores `PYTHONPATH`, and one started with -S imports no site module, so neither imports
# tests/noanchor/sitecustomize.py whatever its env says.
SHIM_SKIPPED = frozenset("IES")
ARMED_READ_METHODS = frozenset({"copy", "count", "index"})
ARMED_READERS = frozenset({"len", "list", "tuple", "sorted", "bool", "any", "all", "repr", "str", "id", "iter",
                           "enumerate", "reversed"})
# The Python children that load no shim on purpose, by file and the function that starts them, with the reason.
UNSHIMMED_CHILDREN = {
    ("tests/test_knightd.py", "test_knightd_gets_only_its_own_environment"):
        "the test compares the whole environment knightd.clean_env builds with what a child under -I sees, and the"
        " child imports json and os only",
    ("tests/test_replay.py", "run"):
        "containers/replay/replay.py runs under -I as it runs inside its image, and imports the standard library only",
    ("tests/bundlefix.py", "plain_python"):
        "checker/knight_check.py runs under -I and -S as a client runs it, with neither Knight nor an installed package"
        " on its path, and imports the standard library only",
    ("tests/bundlefix.py", "bare_python"):
        "checker/knight_check.py runs with no option that guards its import path, as a client who was handed a bundle"
        " runs it, to show that a file planted beside it is never imported; it imports the standard library only",
}

_Pos = tuple[int, int]
_Events = dict[str, list[tuple[_Pos, str, ast.expr | None]]]


def _pos(node: ast.AST) -> _Pos:
    return (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))


def _named(node: ast.AST, name: str) -> bool:
    return (isinstance(node, ast.Name) and node.id == name) or (isinstance(node, ast.Attribute) and node.attr == name)


def _sys_executable(node: ast.AST) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "executable" and isinstance(node.value, ast.Name)
            and node.value.id == "sys")


def _names_noanchor(node: ast.AST) -> bool:
    """Whether `node` names tests/noanchor: childenv's `NOANCHOR`, or a string that holds "noanchor"."""
    return any(_named(n, "NOANCHOR") or (isinstance(n, ast.Constant) and isinstance(n.value, str)
                                         and "noanchor" in n.value) for n in ast.walk(node))


def _environ(node: ast.AST) -> bool:
    """os.environ, dict(os.environ) or os.environ.copy(): the parent's own environment, whose `PYTHONPATH` has no shim."""
    if isinstance(node, ast.Call) and not node.keywords:
        if isinstance(node.func, ast.Name) and node.func.id == "dict" and len(node.args) == 1:
            return _environ(node.args[0])
        if isinstance(node.func, ast.Attribute) and node.func.attr == "copy" and not node.args:
            return _environ(node.func.value)
    return (isinstance(node, ast.Attribute) and node.attr == "environ" and isinstance(node.value, ast.Name)
            and node.value.id == "os")


def _path_key(target: ast.AST) -> str | None:
    """The name `target` is the `PYTHONPATH` item of, as in `env["PYTHONPATH"]`. A key the code computes is left to
    review."""
    if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
            and isinstance(target.slice, ast.Constant) and target.slice.value == "PYTHONPATH"):
        return target.value.id
    return None


def _env_events(own: list[ast.AST]) -> _Events:
    """What one scope does to each of its names, in order, as far as a child's `PYTHONPATH` goes: "set" to a value,
    "merge" a mapping over it, set its "path" (its `PYTHONPATH` key) or leave it "lost" to any other binding or change."""
    events: _Events = {}
    handled: set[int] = set()

    def add(name: str, node: ast.AST, kind: str, value: ast.expr | None = None) -> None:
        events.setdefault(name, []).append((_pos(node), kind, value))

    for node in own:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    add(target.id, node, "set", node.value)
                    handled.add(id(target))
                elif key := _path_key(target):
                    add(key, node, "path", node.value)
                elif (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                      and (isinstance(target.slice, ast.Slice) or (isinstance(target.slice, ast.Constant)
                                                                   and isinstance(target.slice.value, int)))):
                    add(target.value.id, node, "lost")
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and isinstance(node.target, ast.Name) and node.value:
            add(node.target.id, node, "set", node.value)
            handled.add(id(node.target))
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and isinstance(node.value, ast.Name):
            # A second name for the same object: a change made through it is a change of this one.
            add(node.value.id, node, "lost")
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.op, ast.BitOr):
            add(node.target.id, node, "merge", node.value)
            handled.add(id(node.target))
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if key := _path_key(target):
                    add(key, node, "lost")
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
              and node.func.attr in ("pop", "popitem", "clear", "update", "setdefault", "append", "extend", "insert")):
            name, method, args = node.func.value.id, node.func.attr, node.args
            if method == "update" and len(args) == 1 and isinstance(args[0], ast.Dict) and not node.keywords:
                add(name, node, "merge", args[0])
            elif not (method in ("pop", "setdefault") and args and isinstance(args[0], ast.Constant)
                      and args[0].value != "PYTHONPATH"):
                add(name, node, "lost")
    for node in own:
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and id(node) not in handled:
            add(node.id, node, "lost")
    for found in events.values():
        found.sort(key=lambda event: event[0])
    return events


def _shims(node: ast.AST, events: _Events, at: _Pos, start: bool = False) -> bool:
    """Whether `node`, an env as the code at `at` holds it, puts tests/noanchor on the child's `PYTHONPATH`. `start`
    is whether the mapping a dict display is merged over did."""
    if isinstance(node, ast.Call) and _named(node.func, "child_env"):
        return all(_no_path(k.value, events, at) if k.arg is None else k.arg != "PYTHONPATH"
                   or _names_noanchor(k.value) for k in node.keywords)
    if isinstance(node, ast.Name):
        state = False
        for pos, kind, value in events.get(node.id, []):
            if pos >= at:
                break
            if kind == "set" and value is not None:
                # A name set to another name holds that name's object, which a later change of either reaches.
                state = _shims(value, events, pos) and not (isinstance(value, ast.Name) and any(
                    pos < later < at for later, _, _ in events.get(value.id, [])))
            elif kind == "merge" and value is not None:
                state = _merged(value, events, pos, state)
            else:
                state = kind == "path" and value is not None and _names_noanchor(value)
        return state
    if isinstance(node, ast.Dict):
        state = start
        for key, value in zip(node.keys, node.values, strict=True):
            if key is None:
                state = _merged(value, events, at, state)
            elif isinstance(key, ast.Constant) and key.value == "PYTHONPATH":
                state = _names_noanchor(value)
        return state
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _merged(node.right, events, at, _shims(node.left, events, at))
    return False


def _last_set(node: ast.Name, events: _Events, at: _Pos) -> tuple[_Pos, ast.expr, bool] | None:
    """Where and to what the code before `at` last set the name `node`, and whether anything changed it after."""
    before = [event for event in events.get(node.id, []) if event[0] < at]
    sets = [i for i, (_, kind, value) in enumerate(before) if kind == "set" and value is not None]
    if not sets:
        return None
    pos, _, value = before[sets[-1]]
    return pos, value, len(before) > sets[-1] + 1  # type: ignore[return-value]


def _no_path(node: ast.AST, events: _Events, at: _Pos) -> bool:
    """Whether the mapping `node`, as the code at `at` holds it, has no `PYTHONPATH` key: a dict display of string keys
    other than it, a conditional between two such, or a name last set to one and not changed since."""
    if isinstance(node, ast.Dict):
        return all(isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value != "PYTHONPATH"
                   for k in node.keys)
    if isinstance(node, ast.IfExp):
        return _no_path(node.body, events, at) and _no_path(node.orelse, events, at)
    if isinstance(node, ast.Name) and (last := _last_set(node, events, at)):
        pos, value, changed = last
        return not changed and _no_path(value, events, pos)
    return False


def _merged(node: ast.AST, events: _Events, at: _Pos, state: bool) -> bool:
    """`state` after the mapping `node` is merged over: the parent's environment drops the shim, a mapping with no
    `PYTHONPATH` keeps it as it was, and any other mapping gives the shim only when it puts the shim there itself."""
    if _environ(node):
        return False
    if isinstance(node, ast.Dict):
        return _shims(node, events, at, state)
    if _no_path(node, events, at):
        return state
    return _shims(node, events, at)


def _executable(node: ast.AST, events: _Events, at: _Pos, names: set[str]) -> bool:
    """Whether `node`, as the code at `at` holds it, is sys.executable: the attribute, a name `from sys import
    executable` binds, or a name last set to either."""
    if _sys_executable(node) or (isinstance(node, ast.Name) and node.id in names):
        return True
    last = _last_set(node, events, at) if isinstance(node, ast.Name) else None
    return last is not None and _executable(last[1], events, last[0], names)


def _argv(node: ast.AST, events: _Events, at: _Pos, names: set[str]) -> tuple[list[ast.expr], bool] | None:
    """The arguments after sys.executable when the argv `node` starts it, as the code at `at` holds it, and whether
    the code changes that argv after it binds it; None when it starts no Python. A list or tuple whose first item is
    sys.executable gives the rest; one joined to it with `+` adds the right side; an f-string gives the words after
    it. Any other argv that names sys.executable gives [], with options the check cannot read."""
    if isinstance(node, ast.Name):
        last = _last_set(node, events, at)
        found = last and _argv(last[1], events, last[0], names)
        if not (last and found):
            return None
        pos, value, changed = last
        return found[0], found[1] or changed or (isinstance(value, ast.Name) and any(
            pos < later < at for later, _, _ in events.get(value.id, [])))
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts and _executable(node.elts[0], events, at, names):
        return node.elts[1:], False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and (left := _argv(node.left, events, at, names)):
        return left[0] + (node.right.elts if isinstance(node.right, (ast.List, ast.Tuple)) else [node.right]), left[1]
    if isinstance(node, ast.JoinedStr):
        for i, part in enumerate(node.values):
            if isinstance(part, ast.FormattedValue) and _executable(part.value, events, at, names):
                words: list[ast.expr] = []
                for after in node.values[i + 1:]:
                    if isinstance(after, ast.Constant) and isinstance(after.value, str):
                        words += [ast.Constant(word) for word in after.value.split()]
                    else:
                        words.append(after)
                return words, False
    if any(_executable(inner, events, at, names) for inner in ast.walk(node)):
        return [], False
    return None


def _python_args(call: ast.Call, events: _Events, names: set[str]) -> tuple[list[ast.expr], bool] | None:
    """The arguments after sys.executable when `call` starts it, and whether its argv changes after it is bound (see
    _argv); [] when only `executable=sys.executable` names it; None when it starts no Python."""
    argv = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "args"), None)
    found = _argv(argv, events, _pos(call), names) if argv is not None else None
    if found is not None:
        return found
    if any(k.arg == "executable" and _executable(k.value, events, _pos(call), names) for k in call.keywords):
        return [], False
    return None


def _shim_skipped(args: list[ast.expr]) -> str | None:
    """The option before the script, -c or -m in `args` that keeps the shim from loading (SHIM_SKIPPED), if any."""
    takes_value = False
    for arg in args:
        if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
            return None
        option = arg.value
        if takes_value:
            takes_value = False
        elif option.startswith("--"):
            takes_value = option == "--check-hash-based-pycs"
        elif not option.startswith("-") or option == "-":
            return None
        else:
            for i, letter in enumerate(option[1:]):
                if letter in SHIM_SKIPPED:
                    return option
                if letter in "cm":
                    return None
                if letter in "WX":
                    takes_value = i == len(option) - 2
                    break
    return None


def _unshimmed_children(read: Read) -> list[tuple[str, int, str]]:
    """Each subprocess spawn of sys.executable in the module `read` whose child loads no tests/noanchor shim: the function
    that starts it, the line and the reason."""
    aliases = {"subprocess"} | {a.asname for node in read.of(ast.Import)
                                for a in node.names if a.name == "subprocess" and a.asname}
    bare = {a.asname or a.name for node in read.of(ast.ImportFrom)
            if node.module == "subprocess" for a in node.names if a.name in SPAWNS}
    executables = {a.asname or a.name for node in read.of(ast.ImportFrom)
                   if node.module == "sys" for a in node.names if a.name == "executable"}
    # Only a scope that holds a spawn of its own, outside every scope inside it, is read node by node.
    spawns, spawning = set(), set()
    for call in read.of(ast.Call):
        if ((isinstance(call.func, ast.Attribute) and call.func.attr in SPAWNS
             and isinstance(call.func.value, ast.Name) and call.func.value.id in aliases)
                or (isinstance(call.func, ast.Name) and call.func.id in bare)):
            spawns.add(id(call))
            holder: ast.AST = read.parents()[id(call)]
            while holder is not read.tree and not isinstance(holder, SCOPES):
                holder = read.parents()[id(holder)]
            spawning.add(id(holder))
    found = []
    for scope in [read.tree, *read.of(*SCOPES)]:
        if id(scope) not in spawning:
            continue
        own = [node for node in _own_nodes(scope) if not isinstance(node, SCOPES)]
        events = _env_events(own)
        for call in own:
            if not (isinstance(call, ast.Call) and id(call) in spawns):
                continue
            started = _python_args(call, events, executables)
            if started is None:
                continue
            args, changed = started
            env = next((k.value for k in call.keywords if k.arg == "env"), None)
            flag = _shim_skipped(args)
            if flag:
                why = (f"starts a Python child with {flag}, which skips PYTHONPATH or site, so the child loads no"
                       " tests/noanchor shim whatever its env and reads this machine's root-owned anchor and the Knight"
                       " home it pins; drop the flag and pass env=childenv.child_env(home, ...)")
            elif changed:
                why = ("starts a Python child from an argv the code changes after it binds it, so the check cannot read"
                       " its options for -I, -E or -S; write the whole argv where it is bound")
            elif env is None or not _shims(env, events, _pos(call)):
                why = ("starts a Python child whose env is neither built by tests/childenv.py child_env nor puts"
                       " tests/noanchor on its PYTHONPATH, so the child loads no sitecustomize shim and reads this"
                       " machine's root-owned anchor and the Knight home it pins; pass env=childenv.child_env(home, ...)")
            else:
                continue
            found.append((getattr(scope, "name", ""), call.lineno, why))
    return found


def _replaces(name: str) -> str:
    return (f"defines {name}, which replaces tests/conftest.py's fixture of that name for every test it reaches and can"
            " take the tripwire, the private home or the anchor seams away from them; only tests/conftest.py defines it")


def _parametrizes(name: str) -> str:
    return (f"parametrizes {name}, so pytest gives the tests it marks the parameter in place of tests/conftest.py's"
            " fixture of that name and its body never runs, which takes the tripwire, the private home or the anchor"
            " seams away from them; parametrize another name")


COMPUTED_FIXTURE_NAME = ("names a fixture with a name= that is no string written there, so the check cannot tell"
                         " whether it replaces tests/conftest.py's tripwire, seam check, private home or anchor seams;"
                         " write the name as a string")
COMPUTED_ARGNAMES = ("parametrizes names that are no string or list of strings written there, so the check cannot tell"
                     " whether they replace tests/conftest.py's tripwire, seam check, private home or anchor seams;"
                     " write the names as a string")


def _argnames(call: ast.Call) -> list[str] | None:
    """The names a parametrize call gives parameters, from its first argument or `argnames=`: a string split on commas
    and spaces, or a list or tuple of strings. None when they are written any other way."""
    node = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "argnames"), None)
    if node is None and not any(k.arg is None for k in call.keywords):
        return []
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [n for n in re.split(r"[\s,]+", node.value) if n]
    if isinstance(node, (ast.List, ast.Tuple)) and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return [e.value.strip() for e in node.elts]  # type: ignore[union-attr]
    return None


def _replaced_fixtures(read: Read) -> set[tuple[int, str]]:
    """Each line of the module `read` that defines, binds, imports, names with `name=` or parametrizes a fixture of
    ISOLATION_FIXTURES, or names a fixture or parameters in a way the check cannot read, with the reason."""
    found = set()
    # pytest.fixture, or a name `from pytest import fixture` binds; a local function named fixture is no fixture call.
    fixture = {a.asname or a.name for node in read.of(ast.ImportFrom)
               if node.module == "pytest" for a in node.names if a.name == "fixture"}
    for node in read.of(ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Name, ast.alias, ast.Call):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in ISOLATION_FIXTURES:
            found.add((node.lineno, _replaces(node.name)))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in ISOLATION_FIXTURES:
            found.add((node.lineno, _replaces(node.id)))
        elif isinstance(node, ast.alias):
            found |= {(node.lineno, _replaces(name)) for name in (node.name, node.asname) if name in ISOLATION_FIXTURES}
        elif isinstance(node, ast.Call):
            found |= {(node.lineno, _replaces(k.value.value)) for k in node.keywords if k.arg == "name"
                      and isinstance(k.value, ast.Constant) and k.value.value in ISOLATION_FIXTURES}
            if ((isinstance(node.func, ast.Attribute) and node.func.attr == "fixture")
                    or (isinstance(node.func, ast.Name) and node.func.id in fixture)) and any(
                    k.arg is None or (k.arg == "name" and not (isinstance(k.value, ast.Constant)
                                                               and isinstance(k.value.value, str)))
                    for k in node.keywords):
                found.add((node.lineno, COMPUTED_FIXTURE_NAME))
            if _named(node.func, "parametrize"):
                names = _argnames(node)
                if names is None:
                    found.add((node.lineno, COMPUTED_ARGNAMES))
                else:
                    found |= {(node.lineno, _parametrizes(n)) for n in names if n in ISOLATION_FIXTURES}
    return found


def _writes_armed(node: ast.Attribute, parents: dict[int, ast.AST]) -> bool:
    """Whether `node`, an `_armed` attribute, is written: stored or deleted, itself or an item of it at any depth,
    reached through a method other than a read, passed to a function other than a reader, or held as itself."""
    chain: ast.expr = node
    while isinstance(parents.get(id(chain)), ast.Subscript) and getattr(parents[id(chain)], "value", None) is chain:
        chain = parents[id(chain)]  # type: ignore[assignment]
    if isinstance(getattr(chain, "ctx", None), (ast.Store, ast.Del)):
        return True
    parent = parents.get(id(chain))
    if isinstance(parent, ast.Attribute):
        return parent.attr not in ARMED_READ_METHODS
    if isinstance(parent, ast.Starred):
        parent = parents.get(id(parent))
    if isinstance(parent, ast.keyword):
        return True
    if isinstance(parent, ast.Call):
        return not (isinstance(parent.func, ast.Name) and parent.func.id in ARMED_READERS and not parent.keywords)
    if chain is not node:
        return False
    tests = (ast.If, ast.While, ast.Assert, ast.IfExp)
    return not (isinstance(parent, (ast.Compare, ast.comprehension, ast.For, ast.AsyncFor))
                or (isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not))
                or (isinstance(parent, tests) and parent.test is node))


def _armed_writes(read: Read) -> set[int]:
    """Each line of the module `read` that writes realknight._armed, imports it by name or names it in a string."""
    docstrings = {id(node.value) for node in read.of(ast.Expr)}
    lines = set()
    for node in read.of(ast.alias, ast.Constant, ast.Attribute):
        if isinstance(node, ast.alias) and node.name == "_armed":
            lines.add(node.lineno)
        elif isinstance(node, ast.Constant) and node.value == "_armed" and id(node) not in docstrings:
            lines.add(node.lineno)
        elif isinstance(node, ast.Attribute) and node.attr == "_armed" and _writes_armed(node, read.parents()):
            lines.add(node.lineno)
    return lines


# The modules whose globals the tripwire and conftest's guards look up while tests run: realknight's audit hook reads
# `under`, `EVENTS` and `_armed` on every event, and conftest's fixtures read `real_anchor_test`, `LIVE` and the seams.
GUARD_MODULES = frozenset({"realknight", "conftest"})
# The globals of GUARD_MODULES a test file outside ARMED_WRITERS may change, by file and "module.name", each only through
# a monkeypatch's setattr, which teardown sets back, with the reason.
MODULE_WRITERS = {
    ("tests/test_audit.py", "conftest.LIVE"):
        "test_a_live_session_stands_aside_only_for_live_tests sets the live session switch to test live_test, and its"
        " monkeypatch sets it back at teardown",
}
GLOBAL_SETTERS = frozenset({"setattr", "delattr"})
GLOBAL_READERS = frozenset({"getattr", "hasattr"})


def _module_write(target: str) -> str:
    return (f"changes {target}, which tests/realknight.py's tripwire or tests/conftest.py's guards read while tests run,"
            " so the tests after it can run disarmed, outside the private home or past the anchor seams; only a"
            " monkeypatch of an attribute MODULE_WRITERS names may change one")


def _module_writes(read: Read) -> list[tuple[int, str | None, str]]:
    """Each line of the module `read` that changes a global of GUARD_MODULES or holds one of those modules as a value: the
    line, the "module.name" when a monkeypatch's setattr sets it there (None for any other form) and the reason. A
    write to _armed by attribute is left to _armed_writes, which refuses it."""
    modules = {a.asname or a.name: a.name for node in read.of(ast.Import)
               for a in node.names if a.name in GUARD_MODULES}
    found: list[tuple[int, str | None, str]] = []
    seen: set[int] = set()

    def guard(node: ast.AST | None) -> str | None:
        return modules.get(node.id) if isinstance(node, ast.Name) else None

    for node in read.of(ast.Call, ast.Attribute, ast.Subscript):
        if isinstance(node, ast.Call) and any(_named(node.func, name) for name in GLOBAL_SETTERS):
            values = [*node.args, *(k.value for k in node.keywords)]
            first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "target"), None)
            setter = isinstance(node.func, ast.Attribute) and node.func.attr == "setattr"
            held = [value for value in values if guard(value)]
            seen |= {id(value) for value in held}
            if held:
                name = node.args[1] if len(node.args) > 1 and first is held[0] else None
                if isinstance(name, ast.Constant) and name.value == "_armed":
                    continue
                known = isinstance(name, ast.Constant) and isinstance(name.value, str)
                target = f"{guard(held[0])}.{name.value}" if known else f"an attribute of {guard(held[0])}"  # type: ignore[union-attr]
                found.append((node.lineno, target if setter and known else None, _module_write(target)))
            elif (isinstance(first, ast.Constant) and isinstance(first.value, str)
                  and first.value.split(".")[0] in GUARD_MODULES and "." in first.value):
                found.append((node.lineno, first.value if setter else None, _module_write(first.value)))
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            base: ast.expr = node
            while isinstance(base, (ast.Attribute, ast.Subscript)) and not (
                    isinstance(base, ast.Attribute) and guard(base.value)):
                base = base.value
            if isinstance(base, ast.Attribute) and base.attr != "_armed" and (name := guard(base.value)):
                found.append((node.lineno, None, _module_write(f"{name}.{base.attr}")))
    for node in read.of(ast.Name):
        if not (isinstance(node.ctx, ast.Load) and guard(node)) or id(node) in seen:
            continue
        parent = read.parents().get(id(node))
        if isinstance(parent, ast.Attribute) and parent.value is node:
            continue
        if (isinstance(parent, ast.Call) and parent.args and parent.args[0] is node
                and any(_named(parent.func, name) for name in GLOBAL_READERS)):
            continue
        found.append((node.lineno, None, f"holds the {guard(node)} module as a value, so the check cannot tell what is"
                                          " written through it and a write could take the tripwire or the seams away"
                                          " from every test after it; use its attributes by name"))
    return found


class Isolation(NamedTuple):
    """What check_test_isolation reads in the text of a test file, whatever the file's name lets it do."""

    children: tuple[tuple[str, int, str], ...]  # _unshimmed_children
    fixtures: tuple[tuple[int, str], ...]  # _replaced_fixtures
    armed: tuple[int, ...]  # _armed_writes
    globals: tuple[tuple[int, str | None, str], ...]  # _module_writes


def _isolation_in(read: Read) -> Isolation:
    return Isolation(tuple(_unshimmed_children(read)), tuple(sorted(_replaced_fixtures(read))),
                     tuple(sorted(_armed_writes(read))), tuple(_module_writes(read)))


# What the checks of the tests ask of a module's source, each worked out from one reading of it alone (Kept).
ASKS: dict[str, Callable[[Read], Any]] = {
    "lab": _lab_marker_in,
    "hooks": _hooks_in,
    "reach": _reach_in,
    "xfails": lambda read: tuple(_xfail_uses(read)),
    "undo": lambda read: tuple(sorted(_undo_lines(read))),
    "isolation": _isolation_in,
}
# The class of each answer that is more than a plain tuple or a yes or no.
ASK_CLASSES: dict[str, Callable[..., Any]] = {"hooks": HookFacts, "reach": ReachFacts, "isolation": Isolation}


def check_test_isolation(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No tracked Python file under tests/ starts a Python child without the noanchor shim, replaces a fixture of
    tests/conftest.py that keeps tests off the real Knight state, or writes the tripwire's stack.

    tests/childenv.py and tests/fixtures/ are not read. A child Python starts fresh, with none of conftest's seams, and
    the tripwire cannot see it, so tests/live/test_halt_live.py's `knight halt` child read the real anchor and halted in
    the folder it pins. A call of subprocess's run, call, check_call, check_output or Popen, by the module, an alias
    of it or a name imported from it, starts a Python when its argv, written there or bound to the name it passes in
    the same function, begins with sys.executable, or when it passes `executable=sys.executable`. A name last set to
    sys.executable or bound by `from sys import executable` counts as it, and so does an argv that is a list joined
    to another with `+`, an f-string, or any other value that names it. Its env must be a child_env(...) call, a dict
    or a `|` merge that ends with one, or a name the same function last bound to either, with no later `PYTHONPATH`
    but one that names tests/noanchor and no later merge of a mapping the check cannot show is free of `PYTHONPATH`
    (`**os.environ`, a parameter, a name set to dict(os.environ)); or it puts tests/noanchor on `PYTHONPATH` itself,
    through childenv's `NOANCHOR` or a string holding "noanchor". A child_env call takes `**` only of such a free
    mapping: a dict display of other string keys, a conditional between two, or a name last set to one. A name rebound
    any other way, popped, cleared or given a second name loses it. A child run with -I, -E or -S is refused whatever
    its env, since it loads no shim, and so is one whose argv the code changes after binding it (`+=`, an append, an
    extend, an insert or a slice or index store), since its options can no longer be read. UNSHIMMED_CHILDREN names
    the children that load none on purpose, each with its reason; an entry whose function starts no such child is an
    error. A child started another way (a helper, os.exec*, a path to the interpreter other than sys.executable) is
    left to review.

    Outside tests/conftest.py, a fixture of ISOLATION_FIXTURES's names (a def, a class, a binding, an import or a
    `name=` keyword) is refused: pytest takes the nearest, so it would replace conftest's for that module's tests. A
    parametrize call that names one, as `pytest.mark.parametrize` on a test, a class or a module's `pytestmark`, or as
    `metafunc.parametrize` in `pytest_generate_tests`, is refused too, since pytest then gives the parameter in place of
    the fixture and never runs its body. A fixture's `name=` that is no string written there, a fixture call with `**`,
    and parametrize names that are no string or list of strings written there are refused, since the check cannot read
    them.
    Outside ARMED_WRITERS, realknight._armed, on any object, may only be read: by len and the other ARMED_READERS, by
    its copy, count and index methods, by an item, a slice, a comparison, a test or a loop over it. A store, a delete,
    any other method, a call that takes it, a binding of the list itself, `from realknight import _armed` and the
    string "_armed" outside a docstring are refused. An item or a slice bound to a name and changed later is left to
    review.
    Outside ARMED_WRITERS, no global of realknight or conftest (GUARD_MODULES) changes either, since the tripwire's hook
    and conftest's fixtures look each one up while tests run: `realknight.under = ...` or
    `conftest.real_anchor_test = ...` at module level takes the tripwire or the seams away from every test after it in
    the session. On a name `import realknight` or `import conftest` binds, under any alias, a store, a delete, an
    augmented assignment or a loop target on any attribute or an item of one is refused, as is a call named setattr
    or delattr (the builtins and a monkeypatch's) that takes the module or a "realknight." or "conftest." string, and
    the module held as a value anywhere but before an attribute or as getattr's or hasattr's first argument.
    MODULE_WRITERS names the globals a file may set through a monkeypatch's setattr, which teardown sets back, each
    with its reason; an entry no such call uses is an error. A method that changes a global in place, and the module
    reached through sys.modules or importlib, are left to review.
    """
    source = tree or facts.Tree(ROOT)
    used: set[tuple[str, str]] = set()
    written: set[tuple[str, str]] = set()
    for name in [n for n in source.names() if n.startswith("tests/") and n.endswith(".py")
                 and n not in ("tests/childenv.py",) and not n.startswith("tests/fixtures/")]:
        said: Isolation = _asked("isolation", source.read(name), str(source.path(name)))
        found: list[tuple[int, str]] = []
        for function, line, why in said.children:
            if (name, function) in UNSHIMMED_CHILDREN:
                used.add((name, function))
            else:
                found.append((line, why))
        if name != "tests/conftest.py":
            found += said.fixtures
        if name not in ARMED_WRITERS:
            found += [(line, "writes realknight._armed, the tripwire's stack, so a test can run disarmed or drop what"
                             " the tripwire saw; only tests/realknight.py and tests/test_report.py change it")
                      for line in said.armed]
            for line, key, why in said.globals:
                if key is not None and (name, key) in MODULE_WRITERS:
                    written.add((name, key))
                else:
                    found.append((line, why))
        errors += [f"{name}:{line}: {why}" for line, why in sorted(found)]
    errors += [f"scripts/check_repo.py UNSHIMMED_CHILDREN: {file} {function} starts no unshimmed Python child;"
               " remove its entry" for file, function in sorted(set(UNSHIMMED_CHILDREN) - used)]
    errors += [f"scripts/check_repo.py MODULE_WRITERS: {file} {key} is set by no monkeypatch there; remove its entry"
               for file, key in sorted(set(MODULE_WRITERS) - written)]


# A slice id as the plans write it (1.7, 3.7a, 3A), or a milestone id (M3b) whose pull requests one plan holds, and
# its pull requests (pull request (PR) 2). A number followed by ".digit"
# is the next slice, as in "pull request 2 and 1.7". A milestone id serves merged_slices entries such as "M3b pull
# request 1a"; STALE_SLICE reads slice ids only, so no doc line is read as a milestone to come.
SLICE_ID = r"(\d+\.\d+[a-z]?|\d+[A-Z]|M\d+[a-z]?)\b"
_PR_NUM = r"\d+[a-z]?\b(?!\.\d)"
_PR_LIST = rf"(?:(?i:pull\s+requests?)\s+(?:\(PRs?\)\s*)?|PRs?\s*){_PR_NUM}(?:(?:,\s*|,?\s+and\s+){_PR_NUM})*"
SLICE_PR = rf"(?:,?\s+({_PR_LIST}))?"
SLICE_ENTRY = re.compile(rf"{SLICE_ID}(?: pull request (\d+[a-z]?))?")
# A slice named in a stale shape, as "1.7", "3.7a, pull request 2" or the item form "3.4/7",
# and a list of them, as "slices 1.7 and 1.8".
SLICE_REF = re.compile(rf"{SLICE_ID}(?:/\d+\b)?{SLICE_PR}")
_PR = rf"(?:,?\s+{_PR_LIST})?"
_REF = rf"(?:\d+\.\d+[a-z]?|\d+[A-Z])\b(?:/\d+\b)?{_PR}"
_REFS = rf"{_REF}(?:(?:,\s*|,?\s+and\s+){_REF})*"
# The shapes that speak of a slice as still to come: a verb before it ("until slice N.M", "a later step of", "waits
# for", "planned for", "reserved for", "deferred to", "lands in", "left for"; the item form needs no "slice"), a verb
# after it ("slice N.M adds", "will add", "lands", "merges"), and the closer cell of a docs/engineering/known-gaps.md row
# ("| Slice N.M: what closes it", or after a semicolon in that cell).
STALE_SLICE = re.compile(
    r"\b(?i:until|(?:a\s+)?later\s+steps?\s+of|waits?\s+for|planned\s+for|reserved\s+for|deferred\s+to|lands?\s+in"
    rf"|left\s+for)\s+(?:(?i:slices?)\s+(?P<before>{_REFS})|(?P<item>\d+\.\d+[a-z]?/\d+\b{_PR}))"
    rf"|\b(?i:slices?)\s+(?P<after>{_REFS}),?\s+(?i:adds|will\s+add|lands|will\s+land|merges)\b"
    rf"|(?:\||;)\s*(?i:slice)\s+(?P<closer>{_REF}):")
# Dated history keeps what was true when it was written (docs/maintenance.md, "Facts in the docs").
DATED = ("docs/research/", "docs/decisions/", "docs/lessons.md")
WRAP = re.compile(r"^\s*(?:#+|>|\*)?\s*")


def _slice_lines(text: str) -> Iterator[tuple[int, str, str]]:
    """Each line, slice and pull request a stale shape names, a line read with the next so a wrapped comment counts."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        joined = line + " " + WRAP.sub("", lines[i + 1]) if i + 1 < len(lines) else line
        for m in STALE_SLICE.finditer(joined):
            if m.start() < len(line):
                span = m.group("before") or m.group("item") or m.group("after") or m.group("closer")
                for ref in SLICE_REF.finditer(span):
                    prs = re.findall(r"\d+[a-z]?", re.sub(r"(?i)^pull\s+requests?|^PRs?", "", ref.group(2) or ""))
                    for pr in prs or [""]:
                        yield i + 1, ref.group(1), pr


def check_stale_slices(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No comment in src/ and no current doc speaks of a slice config/facts.yaml merged_slices lists as still to come.

    A current doc is any tracked Markdown file outside dated history and tests/fixtures/.

    "Until slice 1.7" stood in src/knight/commit.py long after slice 1.7 merged, and read as work still owed. The
    shapes are in STALE_SLICE, each with an optional pull request after the id. A reference to a pull request is
    stale when the list holds the slice or that pull request. A bare slice is stale when the list holds the whole
    slice, and is refused too when the list holds a pull request of it: its work may have merged already, so the
    reference names the pull request it waits for.
    """
    source = tree or facts.Tree(ROOT)
    merged = yaml.safe_load(source.read("config/facts.yaml")).get("merged_slices")
    # An empty list would pass all() and silence every reference, so it is refused too.
    if not isinstance(merged, list) or not merged or not all(
            isinstance(e, str) and SLICE_ENTRY.fullmatch(e) for e in merged):
        errors.append("config/facts.yaml: merged_slices must be a non-empty list of slice ids, each a slice such as \"1.7\" "
                      "or one of its pull requests such as \"3.7a pull request 2\", or a milestone pull request such as "
                      "\"M3b pull request 1a\"")
        return
    done = set(merged)
    partly = {e.split(" ", 1)[0] for e in merged if " " in e}
    for name in source.names():
        # Every tracked Markdown file outside dated history and tests/fixtures/ is current: a nested README, such as
        # sandbox/wrapper/README.md, was passed while only the top level and docs/ were read.
        current = (name.startswith("src/") and name.endswith(".py")) or (
            name.endswith(".md") and not name.startswith(DATED + ("tests/fixtures/",)))
        if not current:
            continue
        for line, slice_id, pr in _slice_lines(source.read(name)):
            label = f"slice {slice_id} pull request {pr}" if pr else f"slice {slice_id}"
            if slice_id in done or label.removeprefix("slice ") in done:
                errors.append(f"{name}:{line}: speaks of {label} as still to come, and config/facts.yaml merged_slices "
                              "lists it as merged; say what the code or the doc does now")
            elif not pr and slice_id in partly:
                errors.append(f"{name}:{line}: speaks of {label} as still to come, and config/facts.yaml merged_slices "
                              "lists pull requests of it as merged; name the pull request that does the work, or say "
                              "what the code or the doc does now")


# A .semgrepignore file in any folder takes the files it lists out of the policy job's Semgrep scan, which still exits
# 0: one listing Semgrep's defaults took src/ from 88 files scanned to 0. The name is
# matched without case, since Semgrep reads .SemgrepIgnore on a file system that ignores case. The policy job's
# Semgrep step also fails before its scan when find sees one, tracked or not (tests/test_semgrepignore.py).
SEMGREPIGNORE = re.compile(r"\.semgrepignore", re.IGNORECASE)


def check_semgrepignore(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No .semgrepignore file is tracked anywhere in the tree, so no change can narrow the Semgrep scan by adding one."""
    errors += [f"{n}: a .semgrepignore file, which takes files out of the policy job's Semgrep scan while the scan still"
               " exits 0; none is kept in the tree"
               for n in (tree or facts.Tree(ROOT)).names() if SEMGREPIGNORE.fullmatch(PurePosixPath(n).name)]


RELEASE_LIST = "RELEASE-FILES"   # scripts/release_files.py LIST


def check_release_list(errors: list[str]) -> None:
    """The list a source package carries of its files is not tracked at the top of the repository: a download of the
    tree without git would build from it, by the names and hashes of the day it was added."""
    errors += [f"{name}: tracked at the top of the repository; the source package's build writes this list, and a"
               " download of the tree without git would build from an old one, so none is kept in the tree"
               for name, _mode in tracked.entries(ROOT) if name.casefold() == RELEASE_LIST.casefold()]


# Grype reads a config of its own from the folder it runs in (.grype.yaml, .grype.yml or .grype/config.yaml), and the
# daily freshness scan runs in the checkout, so one such file in the tree could turn its scans clean. Knight's scans
# run Grype in a folder of their own with the config scripts/tool_freshness.py writes, named with -c; this check is
# the second wall, for the checkout itself. A name is matched without case, since a file system that ignores case, the
# default on a Mac, finds .GRYPE.YAML at .grype.yaml.
GRYPE_CONFIG_FILES = (".grype.yaml", ".grype.yml")
GRYPE_CONFIG_FOLDER = ".grype"


def check_grype_config(errors: list[str]) -> None:
    """No Grype config file or folder is tracked anywhere in the tree: no .grype.yaml, .grype.yml or .grype/.

    Every entry in git's index is judged, a link or a submodule as much as a file, and one the working tree lacks, as
    in check_shadowing, since a clone of the repository has each of them. An ignore list, if one is ever wanted, goes
    in scripts/tool_freshness.py GRYPE_CONFIG, where it is reviewed like code."""
    for name, _mode in tracked.entries(ROOT):
        parts = [part.casefold() for part in PurePosixPath(name).parts]
        if parts[-1] in GRYPE_CONFIG_FILES or GRYPE_CONFIG_FOLDER in parts:
            errors.append(f"{name}: a Grype config, which Grype reads by itself from the folder it runs in and which "
                          "could turn the daily scan clean; Knight's scans name their own config with -c, and an ignore "
                          "list belongs in scripts/tool_freshness.py GRYPE_CONFIG, so none is kept in the tree")


# Every test job and the documented commands run with PYTHONPATH=src, which Python searches before the standard library
# and site-packages: a src/sitecustomize.py or src/usercustomize.py runs at interpreter start, before any knight import,
# and a src/json.py or src/cryptography/ is imported in place of the module of that name. The path is compared
# casefolded, since a checkout on a file system that ignores case, the default on a Mac, writes SRC/ into src/. Every
# entry in git's index is judged whatever its mode, since Python imports a submodule's checkout or a linked folder at
# src/cryptography, and runs a src/sitecustomize.py linked to a file outside the repository, just as it would files.
# A real folder has no index entry of its own, so an entry named src or src/knight is a file, a link or a submodule
# standing in for the whole folder: a link src -> lib puts lib/sitecustomize.py at src/sitecustomize.py.
SOURCE_FOLDER = "src"
SOURCE_PACKAGE = "knight"


def check_src_layout(errors: list[str]) -> None:
    """Every tracked name under src/ is under src/knight/, and no tracked entry stands in for src/ or src/knight/
    itself, since anything else there is imported ahead of the standard library and every dependency. Files inside
    src/knight/ are not judged here."""
    for n, _mode in tracked.entries(ROOT):
        parts = PurePosixPath(n.casefold()).parts
        if parts in ((SOURCE_FOLDER,), (SOURCE_FOLDER, SOURCE_PACKAGE)):
            errors.append(f"{n}: a file, symbolic link or submodule tracked in place of the folder {n}/; with src on"
                          " the import path, as in every test run, Python finds what it brings in ahead of the"
                          " standard library and every dependency, so src/ and src/knight/ are folders that hold"
                          " tracked files")
        elif len(parts) > 1 and parts[0] == SOURCE_FOLDER and parts[1] != SOURCE_PACKAGE:
            errors.append(f"{n}: tracked under src/ outside src/knight/; with src on the import path, as in every test"
                          " run, Python finds it ahead of the standard library and every dependency, so only"
                          " src/knight/ is tracked under src/")


# Files Python or the type checker would read in place of a module's .py source: compiled files,
# their cache folder, extension modules and package
# folders, symbolic links and submodules beside a module of the same name anywhere;
# under src/ a symbolic link, a submodule or a stub; and a knight module, package or link in a
# folder Python searches before src/ (_import_roots): the root for python -m pytest, tests/ for pytest's own path entry
# and scripts/ for python scripts/check_repo.py, and in every other folder check_shadowing covers (COVERED_FOLDERS).
# Names are compared as a file system that ignores case and Unicode form compares them, the default on a Mac: a
# checkout there writes a tracked SRC/knight/gate.so or src/Knight/gate/__init__.py into src/knight/, and one of two
# such names over the other.
BYTECODE_SUFFIXES = (".pyc", ".pyo")
PYCACHE = "__pycache__"
SOURCE_ROOT = "src/"
SYMLINK_MODE = "120000"
SUBMODULE_MODE = "160000"
REGULAR_MODES = ("100644", "100755")
STUB_SUFFIX = ".pyi"
EXTENSION_SUFFIXES = (".so", ".pyd")
PACKAGE_INIT = "__init__.py"
# The suffixes Python imports a module's source by: importlib.machinery.SOURCE_SUFFIXES on Windows, where the unit
# shards of milestone-windows.yml run, adds .pyw to .py.
SOURCE_SUFFIXES = (".py", ".pyw")
# python -m scripts.check_repo imports the package scripts from the repository root before the checker's first line, so
# what it runs then, scripts/__init__.py or a root module named scripts that Python takes ahead of the folder, is
# refused.
SCRIPTS_PACKAGE_FILES = frozenset(f"{stem}{suffix}" for stem in ("scripts/__init__", "scripts")
                                  for suffix in SOURCE_SUFFIXES)
KNIGHT = "knight"
SEARCHED_FIRST = (".", "tests", "scripts")
# pytest's default prepend import mode puts one more folder first on the import path for each test module, each
# conftest.py and each package it imports under tests/: the file's own folder, or, when that folder is a package, the
# first folder above it that is none (pytest_folders says what pytest counts as one). pytest imports a
# package's __init__.py when it runs a test below it (Package.setup), so the folder above every package's top goes
# first, whether or not the package holds a test module itself.
# A test module is a .py file whose name matches the python_files
# setting of the configuration pytest reads, the first file of PYTEST_CONFIGS_BELOW, which lists them in pytest's own
# order, in the root that holds pytest settings; with none set, pytest's default PYTEST_DEFAULT_FILES applies.
# check_floor_held refuses all but pyproject.toml there, and this reads them all the same.
TESTS_FOLDER = "tests"
CONFTEST = "conftest.py"
PYTEST_DEFAULT_FILES = ("test_*.py", "*_test.py")
# What pytest_python_files counts as a test module when it cannot read the pytest settings: every .py file.
EVERY_MODULE = ("*.py",)
# The repository's own code puts these folders first on the import path, and neither holds a test module or a
# conftest.py: tests/childenv.py puts tests/noanchor on the `PYTHONPATH` of every child a test starts, and
# tests/test_advisor_eval.py, tests/injection/advisor_attack.py and evals/advisor/report.py put evals/advisor first on
# sys.path. tests/test_check_repo_tracked.py finds every place the
# tracked tree puts a folder on the import path and fails on one that is neither covered here, in SEARCHED_FIRST or by
# pytest_folders, nor named in IMPORT_PATH_UNCHECKED with the reason it needs no cover.
PATH_FOLDERS = ("tests/noanchor", "evals/advisor")
# Every folder check_shadowing covers, as its errors name them.
COVERED_FOLDERS = (f"the repository root, tests/, scripts/, {', '.join(f'{f}/' for f in PATH_FOLDERS)} or a folder"
                   " pytest puts first on the import path, by its pythonpath setting or to import a test module, a"
                   " conftest.py or a package there")
IMPORT_PATH_UNCHECKED = {
    "src": "check_src_layout keeps every tracked name under src/ inside src/knight/, so nothing directly in src/ takes"
           " the name of another module",
    "/opt/knight": "a folder inside the built zap image, outside the checkout; containers/zap/Dockerfile copies only baseline.py"
                   " and harden.py into it, by name",
    "/opt/knight/pyyaml": "a folder inside the built zap-active image, outside the checkout; containers/zap-active/Dockerfile copies"
                          " only the 16 pinned PyYAML files into its yaml/ folder, and a build step fails unless it holds"
                          " yaml/ alone and those files match their SHA-256 pins",
    "/opt/jwt_tool": "a folder inside the built jwt_tool image, outside the checkout; containers/jwt_tool/Dockerfile unpacks into it"
                     " the one source archive its SHA-256 pin names, and nothing of Knight's",
    "/opt/graphql-cop": "a folder inside the built graphql-cop image, outside the checkout; containers/graphql-cop/Dockerfile unpacks only"
                        " graphql-cop's own source into it, at one commit whose tarball its SHA-256 pins",
}
# In those folders, no module, package or link takes the name of a standard library module or of a top-level module a
# hash-locked requirement installs, since Python searches them first.
# The requirements are the files installed into the Python that runs the tests and the scripts;
# scripts/requirements-semgrep.txt goes into an environment of its own and containers/crawler/requirements.txt into an image.
# LOCKED_MODULES names the top-level modules of every distribution the two locks pin, so each name is refused on every
# machine, whether this Python has the distribution or not: repo-checks and the pre-commit hook lack most of what
# requirements-dev.txt pins, and a pull request could supply such a module in scripts/.
# A locked distribution with no row is an error in every mode. Each lock's rows are proven against
# the metadata of what it installs in the job that installs it: the full mode, a lock passed to
# check_shadowing in `enforce`, makes a locked distribution this Python lacks an error unless its marker leaves it out
# on this platform, and a row that differs from the installed distribution's modules an error. The unit test shards
# install requirements-dev.txt and tests/test_check_repo_tracked.py enforces it, on every pull request too;
# repo-checks installs scripts/requirements.txt and run() enforces it on a GitHub runner. In the plain mode, as
# in the pre-commit hook, each locked distribution this Python lacks is named in one warning that says which job proves
# its row.
LOCK_PROVER = {
    "requirements-dev.txt": "the unit test shards install that lock and prove its rows against what it installs"
                            " (tests/test_check_repo_tracked.py)",
    "scripts/requirements.txt": "the repo-checks job installs that lock and check_repo.py proves its rows against what"
                                " it installs on a GitHub runner",
}
# Each distribution of requirements-dev.txt and scripts/requirements.txt, by its normal name (_distribution), and the
# top-level names importlib.metadata.packages_distributions gives for it once installed, leaving out NO_MODULE_NAMES.
# zizmor installs only its program, so it has none; mypy's hashed name is the shared library mypyc builds it with.
LOCKED_MODULES: dict[str, tuple[str, ...]] = {
    "ast-serialize": ("ast_serialize",),
    "attrs": ("attr", "attrs"),
    "cffi": ("_cffi_backend", "cffi"),
    "colorama": ("colorama",),
    "cryptography": ("cryptography",),
    "defusedxml": ("defusedxml",),
    "dnspython": ("dns",),
    "execnet": ("execnet",),
    "fido2": ("fido2",),
    "h11": ("h11",),
    "hypothesis": ("_hypothesis_ftz_detector", "_hypothesis_globals", "_hypothesis_pytestplugin", "hypothesis"),
    "iniconfig": ("iniconfig",),
    "jsonschema": ("jsonschema",),
    "jsonschema-specifications": ("jsonschema_specifications",),
    "librt": ("librt",),
    "markdown-it-py": ("markdown_it",),
    "mdurl": ("mdurl",),
    "mypy": ("c3c6d6eb3d8a84a684cb__mypyc", "mypy", "mypyc"),
    "mypy-extensions": ("mypy_extensions",),
    "packaging": ("packaging",),
    "pathspec": ("pathspec",),
    "pluggy": ("pluggy",),
    "pycparser": ("pycparser",),
    "pygments": ("pygments",),
    "pytest": ("_pytest", "py", "pytest"),
    "pytest-xdist": ("xdist",),
    "pyyaml": ("_yaml", "yaml"),
    "referencing": ("referencing",),
    "rpds-py": ("rpds",),
    "ruff": ("ruff",),
    "sortedcontainers": ("sortedcontainers",),
    "types-pyyaml": ("yaml-stubs",),
    "typing-extensions": ("typing_extensions",),
    "zizmor": (),
}
# A cache folder some installers record at the top of site-packages; no distribution's module, and check_shadowing
# refuses every tracked __pycache__ path whatever its name.
NO_MODULE_NAMES = frozenset({PYCACHE})
# The one environment marker form the two locks use, colorama's sys_platform == "win32" in requirements-dev.txt. The
# checker reads it with its own code: repo-checks installs no packaging, and python scripts/check_repo.py puts
# scripts/ first on the import path, where a pull request could supply one.
# Any other form leaves nothing out, so the full mode fails closed on it.
PLATFORM_MARKER = re.compile(r'sys_platform[ \t]*==[ \t]*"([^"\\]*)"')
LOCKED_REQUIREMENTS = tuple(LOCK_PROVER)
RUNNER_LOCKS = ("scripts/requirements.txt",)
# A requirement by name is a distribution name followed by nothing, a space, extras, a version, a marker or a direct
# reference; pip reads a name that ends like an archive as a file. Any other line installs something, such as another
# requirements file (-r), an editable folder (-e), a path or a link, that the full mode cannot map to a distribution,
# so it refuses one, unless it is an option of INERT_OPTIONS, which installs nothing itself, and no option on it reads
# another file or an editable install (pins.reads_more). A lock is read as pip reads it (pins.requirement_lines).
REQUIREMENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(?=$|[\s\[=<>!~;@(])")
ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tar.xz", ".txz", ".tlz", ".tar.lz",
                    ".tar.lzma")
INERT_OPTIONS = frozenset({"--index-url", "-i", "--extra-index-url", "--no-index", "--find-links", "-f",
                           "--require-hashes", "--pre", "--trusted-host", "--only-binary", "--no-binary",
                           "--prefer-binary"})
# Every top-level standard library name of any Python from 3.11, the oldest pyproject.toml allows, to 3.14, so a run on
# one version refuses a name only another one has; check_shadowing adds the running interpreter's own. The 3.12 and
# 3.14 names are sys.stdlib_module_names of CPython 3.12.16 and 3.14.4, which is the same list on every platform. 3.11
# adds asynchat, asyncore, distutils, imp and smtpd, which What's New in Python 3.12 lists as removed, and lists none
# as new, and the private _bootsubprocess, _sha256 and _sha512, which CPython 3.11.18's own sys.stdlib_module_names
# lists. What's New in Python 3.13 adds no top-level module and
# removes only names 3.12 has and 3.14 lacks, and What's New in Python 3.14 removes none; a private module only 3.13
# has, if there is one, is not here, since those pages name none. tests/test_check_repo_tracked.py fails on a Python
# whose own names are not all here and names each one to add.
STDLIB_NAMES = frozenset("""
    __future__ _abc _aix_support _android_support _apple_support _ast _ast_unparse _asyncio _bisect _blake2
    _bootsubprocess _bz2 _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw _collections
    _collections_abc _colorize _compat_pickle _compression _contextvars _crypt _csv _ctypes _curses _curses_panel
    _datetime _dbm _decimal _elementtree _frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq
    _hmac _imp _interpchannels _interpqueues _interpreters _io _ios_support _json _locale _lsprof _lzma _markupbase _md5
    _msi _multibytecodec _multiprocessing _opcode _opcode_metadata _operator _osx_support _overlapped _pickle
    _posixshmem _posixsubprocess _py_abc _py_warnings _pydatetime _pydecimal _pyio _pylong _pyrepl _queue _random
    _remote_debugging _scproxy _sha1 _sha2 _sha256 _sha3 _sha512 _signal _sitebuiltins _socket _sqlite3 _sre _ssl _stat
    _statistics _string _strptime _struct _suggestions _symtable _sysconfig _thread _threading_local _tkinter _tokenize _tracemalloc _types _typing
    _uuid _warnings _weakref _weakrefset _winapi _wmi _zoneinfo _zstd abc aifc annotationlib antigravity argparse array
    ast asynchat asyncio asyncore atexit audioop base64 bdb binascii bisect builtins bz2 cProfile calendar cgi cgitb
    chunk cmath cmd code codecs codeop collections colorsys compileall compression concurrent configparser contextlib
    contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest
    email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc
    genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp
    importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal
    math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode
    operator optparse os ossaudiodev pathlib pdb pickle pickletools pipes pkgutil platform plistlib poplib posix
    posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline
    reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtpd smtplib
    sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep
    struct subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this
    threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing
    unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc
    zipapp zipfile zipimport zlib zoneinfo
""".split())
# Python and the locked distributions run a module by some names that are neither a standard library name nor one a
# lock installs, so check_shadowing refuses these too, in every folder it covers.
# site imports sitecustomize, and usercustomize where user site-packages are on, at interpreter start;
# sysconfig imports a module named _sysconfigdata_ followed by the build's own suffix. OPTIONAL_IMPORTS holds each
# module a locked distribution imports when one is found, inside a try that catches ImportError or under
# contextlib.suppress(ImportError), as read from the Python source each release installs, with the file that imports
# it; tests/test_check_repo_tracked.py proves each citation against the locked release the suite installs, and walks
# each such release for an optional import no row names, the fallback in a handler and importorskip counted. Left
# out, since no Python from 3.11 imports them from the import path: thread, dummy_thread and _dummy_thread, which
# cffi/lock.py, cffi/cparser.py and sortedcontainers/sortedlist.py import only on Python 2 or with no _thread;
# importlib_resources, which jsonschema_specifications/_core.py imports only when importlib.resources has no files;
# and execnet's import from __main__, the program already running. What this cannot know, such as an optional import
# a later release adds, is in docs/engineering/known-gaps.md, Known gaps.
OPTIONAL_IMPORTS: dict[str, tuple[str, str]] = {
    "bcrypt": ("cryptography", "cryptography/hazmat/primitives/serialization/ssh.py"),
    "meteorjson": ("mypy", "mypy/util.py"),
    "setuptools": ("cffi", "cffi/_shimmed_dist_utils.py"),
    "sniffio": ("dnspython", "dns/asyncbackend.py"),
    "smartcard": ("fido2", "fido2/pcsc.py"),
    "sphinx": ("hypothesis", "hypothesis/database.py"),
    "watchdog": ("hypothesis", "hypothesis/database.py"),
    "black": ("hypothesis", "hypothesis/extra/_patching.py"),
    "numpy": ("hypothesis", "hypothesis/extra/array_api.py"),
    "click": ("hypothesis", "hypothesis/extra/cli.py"),
    "libcst": ("hypothesis", "hypothesis/extra/cli.py"),
    "rich": ("hypothesis", "hypothesis/extra/cli.py"),
    "pandas": ("hypothesis", "hypothesis/extra/pandas/impl.py"),
    "fqdn": ("jsonschema", "jsonschema/_format.py"),
    "idna": ("jsonschema", "jsonschema/_format.py"),
    "isoduration": ("jsonschema", "jsonschema/_format.py"),
    "jsonpointer": ("jsonschema", "jsonschema/_format.py"),
    "rfc3339_validator": ("jsonschema", "jsonschema/_format.py"),
    "rfc3986_validator": ("jsonschema", "jsonschema/_format.py"),
    "rfc3987": ("jsonschema", "jsonschema/_format.py"),
    "rfc3987_syntax": ("jsonschema", "jsonschema/_format.py"),
    "uri_template": ("jsonschema", "jsonschema/_format.py"),
    "webcolors": ("jsonschema", "jsonschema/_format.py"),
    "requests": ("jsonschema", "jsonschema/validators.py"),
    "linkify_it": ("markdown-it-py", "markdown_it/main.py"),
    "lxml": ("mypy", "mypy/report.py"),
    "_manylinux": ("packaging", "packaging/_manylinux.py"),
    "hyperscan": ("pathspec", "pathspec/_backends/hyperscan/base.py"),
    "re2": ("pathspec", "pathspec/_backends/re2/_base.py"),
    "ctags": ("pygments", "pygments/formatters/html.py"),
    "PIL": ("pygments", "pygments/formatters/img.py"),
    "_winreg": ("pygments", "pygments/formatters/img.py"),
    "chardet": ("pygments", "pygments/lexer.py"),
    "argcomplete": ("pytest", "_pytest/_argcomplete.py"),
    "pexpect": ("pytest", "_pytest/pytester.py"),
    "psutil": ("pytest-xdist", "xdist/plugin.py"),
    "setproctitle": ("pytest-xdist", "xdist/remote.py"),
}
STARTUP = "site imports at interpreter start when a folder on the import path holds one"
EXTRA_NAMES = {"sitecustomize": STARTUP, "usercustomize": f"{STARTUP}, when user site-packages are on",
               **{name: f"{dist} imports when one is found ({file})" for name, (dist, file) in OPTIONAL_IMPORTS.items()}}
EXTRA_PREFIXES = {"_sysconfigdata_": "sysconfig imports to read how this Python was built, by a name that starts with"
                                     " _sysconfigdata_"}
# tests/childenv.py puts tests/noanchor on the `PYTHONPATH` of every child a test starts so that this one file runs
# there at interpreter start, so it is the one sitecustomize check_shadowing allows, as the regular file it is.
NOANCHOR_SHIM = "tests/noanchor/sitecustomize.py"


def _fold(name: str) -> str:
    """`name` as a file system that ignores case and Unicode form, as a Mac's does by default, compares it."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def _extra_name(name: str) -> tuple[str, str] | None:
    """For `name`, folded, a name of EXTRA_NAMES as written there or one that starts with a prefix of EXTRA_PREFIXES,
    and what runs a module by it; None for any other name."""
    for written, why in EXTRA_NAMES.items():
        if _fold(written) == name:
            return written, why
    for prefix, why in EXTRA_PREFIXES.items():
        if name.startswith(_fold(prefix)):
            return name, why
    return None


def _stood_in_for(name: str, stdlib: dict[str, str], locked: dict[str, str]) -> str | None:
    """The module a module named `name`, folded, in a folder check_shadowing covers is imported in place of: one of
    `stdlib`, one of `locked`, or one Python or a locked distribution runs by a name of EXTRA_NAMES or EXTRA_PREFIXES;
    None for any other name."""
    if name in stdlib:
        return f"the standard library module {stdlib[name]}"
    if name in locked:
        return f"the module {locked[name]} that a hash-locked requirement installs"
    extra = _extra_name(name)
    return None if extra is None else f"the module {extra[0]} that {extra[1]}"


def _stands_in_for_knight(path: PurePosixPath, mode: str, folders: frozenset[str]) -> bool:
    """`path`, folded, is a knight module, a knight package's __init__.py, or a symbolic link or submodule named knight,
    directly in one of `folders`, the folders check_shadowing covers."""
    top = path.parent if path.name == PACKAGE_INIT else path
    if top.parent.as_posix() not in folders:
        return False
    return (top.name in {KNIGHT + suffix for suffix in SOURCE_SUFFIXES}
            or (top.name == KNIGHT and (top != path or mode in (SYMLINK_MODE, SUBMODULE_MODE))))


def _pytest_settings(name: str, text: str) -> dict[str, object] | None:
    """The pytest settings the root's config file `name` holds, read as pytest reads them, or None when pytest passes
    the file over for holding none. pytest.toml, pytest.ini and their dotted forms count even with no settings."""
    if name.endswith(".toml"):
        doc = tomllib.loads(text)
        if name != "pyproject.toml":
            table = doc.get("pytest", {})
            return table if isinstance(table, dict) else {}
        tool = doc.get("tool", {}).get("pytest", {})
        native = {k: v for k, v in tool.items() if k != "ini_options"}
        return native or tool.get("ini_options")
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(text)
    section = "tool:pytest" if name == "setup.cfg" else "pytest"
    if parser.has_section(section):
        return dict(parser[section])
    return {} if name in ("pytest.ini", ".pytest.ini") else None


def pytest_python_files(readable: set[str], errors: list[str]) -> tuple[str, ...]:
    """The python_files patterns pytest collects test modules by, from the first tracked file of PYTEST_CONFIGS_BELOW in
    the root that holds pytest settings, or pytest's default. A file this cannot read, or whose python_files is neither
    a string nor a list of strings, fails closed: it is an error that
    names the file, and every .py file under tests/ counts as a test module, so no folder there goes uncovered."""
    config = _pytest_config(readable)
    if config is None:
        return PYTEST_DEFAULT_FILES
    name, settings = config
    try:
        if isinstance(settings, str):
            raise ValueError(settings)
        return _pytest_strings(settings, "python_files", PYTEST_DEFAULT_FILES)
    except ValueError as exc:
        why = " ".join(str(exc).split())
        errors.append(f"{name}: check_shadowing cannot read the pytest settings in this file ({why}), so it"
                      " cannot tell which files under tests/ pytest collects as test modules; it counts every .py"
                      " file there as one until the file reads as pytest reads it")
        return EVERY_MODULE


def _pytest_config(readable: set[str]) -> tuple[str, dict[str, object] | str] | None:
    """The first tracked file of PYTEST_CONFIGS_BELOW in the root that holds pytest settings, as pytest picks it, with
    those settings, or with why it cannot be read as pytest reads it; None when no tracked file holds any."""
    for name in PYTEST_CONFIGS_BELOW:
        if name not in readable:
            continue
        try:
            settings = _pytest_settings(name, (ROOT / name).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, configparser.Error, AttributeError,
                ValueError) as exc:
            return name, " ".join(str(exc).split())
        if settings is not None:
            return name, settings
    return None


def _pytest_strings(settings: dict[str, object], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """The setting `key` of a pytest config, a string pytest splits as a shell does or a list of strings, or `default`
    when it is not set; ValueError when it is neither."""
    value = settings.get(key, default)
    if isinstance(value, str):
        return tuple(shlex.split(value))
    if isinstance(value, (list, tuple)) and all(isinstance(p, str) for p in value):
        return tuple(value)
    raise ValueError(f"{key} is {value!r}, neither a string nor a list of strings")


def pytest_pythonpath(readable: set[str], errors: list[str]) -> set[str]:
    """Each folder, folded and relative to the root, that the pythonpath setting of the root's pytest config puts at
    the front of sys.path for a whole session.
    pytest reads each entry relative to the config's folder, the root here; one outside the repository holds no
    tracked file and is passed over. A setting this cannot read fails closed: an error that names the file. A file
    pytest_python_files cannot read at all is its error alone."""
    config = _pytest_config(readable)
    if config is None:
        return set()
    name, settings = config
    if isinstance(settings, str):
        return set()
    try:
        entries = _pytest_strings(settings, "pythonpath", ())
    except ValueError as exc:
        why = " ".join(str(exc).split())
        errors.append(f"{name}: check_shadowing cannot read the pythonpath setting in this file ({why}), so it cannot"
                      " tell which folders pytest puts first on the import path; it fails until the file reads as"
                      " pytest reads it")
        return set()
    folders = set()
    for entry in entries:
        folder = posixpath.normpath(posixpath.join(ROOT.as_posix(), entry))
        if folder == ROOT.as_posix() or folder.startswith(f"{ROOT.as_posix()}/"):
            folders.add(_fold(posixpath.relpath(folder, ROOT.as_posix())))
    return folders


def _matches(patterns: tuple[str, ...], path: str) -> bool:
    """`path` matches one of pytest's python_files `patterns`, as pytest's fnmatch_ex compares them: a pattern with no
    slash against the file name, one with a slash against the whole path. Both are folded, so a name that matches on
    one platform matches on every one."""
    folded = _fold(path)
    name = folded.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(name, _fold(p)) if "/" not in p
               else fnmatch.fnmatchcase(f"/{folded}", f"*/{_fold(p)}") for p in patterns)


def pytest_folders(entries: tuple[tuple[str, str], ...], readable: set[str], errors: list[str]) -> set[str]:
    """Each folder, folded, that pytest's prepend import mode can put first on the import path to import a tracked
    test module, conftest.py or package __init__.py under tests/: the file's folder, or the first folder above it that
    is no package to pytest. As _pytest.pathlib.resolve_package_path does, the walk stops at a folder whose name is no
    identifier, such as live-probe, and climbs past one whose __init__.py is a regular file of exactly that name. An
    __init__.py whose name matches only when folded is a file on a Mac and none on a file system that keeps case, and
    whether a symbolic link is a file depends on what the checkout holds at its target, so at either one the walk
    covers both answers: it holds that folder and climbs on. A
    pytest config file pytest_python_files cannot read adds an error to `errors`. It sees no test module outside
    tests/: pytest collects one there only when pointed at it by hand, since FLOOR_HELD refuses a widened testpaths."""
    patterns = pytest_python_files(readable, errors)
    sure = {n for n, mode in entries if PurePosixPath(n).name == PACKAGE_INIT and mode in REGULAR_MODES}
    maybe = {_fold(n) for n, mode in entries if _fold(PurePosixPath(n).name) == PACKAGE_INIT
             and (mode in REGULAR_MODES or mode == SYMLINK_MODE)}
    folders = set()
    for n, mode in entries:
        path = PurePosixPath(n)
        if (mode == SUBMODULE_MODE or _fold(path.parts[0]) != TESTS_FOLDER or not _fold(n).endswith(".py")
                or not (_fold(path.name) in (CONFTEST, PACKAGE_INIT) or _matches(patterns, n))):
            continue
        folder = path.parent
        while folder.name.isidentifier():
            init = (folder / PACKAGE_INIT).as_posix()
            if init not in sure:
                if _fold(init) not in maybe:
                    break
                folders.add(_fold(folder.as_posix()))
            folder = folder.parent
        folders.add(_fold(folder.as_posix()))
    return folders


def _searched_first_name(path: PurePosixPath, mode: str,
                         folders: frozenset[str] = frozenset(SEARCHED_FIRST)) -> str | None:
    """The name Python imports `path`, folded, by when it is a module, a package's __init__.py, or a symbolic link or
    submodule directly in one of `folders`; None otherwise."""
    top = path.parent if path.name == PACKAGE_INIT else path
    if top.parent.as_posix() not in folders or not top.name:
        return None
    if top != path:
        return top.name
    stem, dot, suffix = top.name.rpartition(".")
    if dot and dot + suffix in SOURCE_SUFFIXES:
        return stem
    return top.name if mode in (SYMLINK_MODE, SUBMODULE_MODE) else None


def _namespace_names(path: PurePosixPath, folders: frozenset[str]) -> set[str]:
    """For `path`, folded, the name of each folder that holds it and sits directly in one of `folders`. Python imports
    such a folder with no __init__.py as a namespace package by that name wherever no regular module or package of it
    is found, as in a job that does not install the distribution,
    so the name counts whether or not the folder holds an __init__.py."""
    parts = path.parts
    return {parts[i] for i in range(len(parts) - 1) if (PurePosixPath(*parts[:i]).as_posix() in folders)}


def _beside(known: dict[str, str], folder: PurePosixPath) -> str | None:
    """The tracked module, as written, that a package or link at `folder`, folded, stands in for: the source beside it
    of the same name under any suffix of SOURCE_SUFFIXES; None when there is none. `known` maps each tracked name,
    folded, to the name as written."""
    return next((known[n] for suffix in SOURCE_SUFFIXES if (n := f"{folder.as_posix()}{suffix}") in known), None)


def _stand_in(path: PurePosixPath, mode: str, folders: frozenset[str], stdlib: dict[str, str],
              locked: dict[str, str]) -> tuple[str, str] | None:
    """The first name Python can import `path`, folded, by in one of `folders` that stands in for another module, and
    what that module is (_stood_in_for): the module, package or link itself first, then each folder that holds it."""
    direct = _searched_first_name(path, mode, folders)
    for name in ([] if direct is None else [direct]) + sorted(_namespace_names(path, folders)):
        if (what := _stood_in_for(name, stdlib, locked)) is not None:
            return name, what
    return None


def _distribution(name: str) -> str:
    """A distribution's name in the normal form of the Python packaging specifications, to compare two spellings."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _marker_leaves_out(marker: str) -> bool:
    """True when the environment marker `marker` is of PLATFORM_MARKER's form and names a platform other than this
    one, as sys_platform compares in the Python packaging specifications. A marker of any other form leaves nothing
    out, so the full mode fails closed."""
    found = PLATFORM_MARKER.fullmatch(marker)
    return found is not None and found.group(1) != sys.platform


def _locked_import_names(names: set[str], readable: set[str], errors: list[str], warnings: list[str],
                         enforce: tuple[str, ...] = ()) -> dict[str, str]:
    """Each top-level import name, folded, that check_shadowing refuses for the locks, to the name as written: the
    names of every row of LOCKED_MODULES, whatever the locks hold, and any more the running environment's metadata
    gives a distribution a tracked file of LOCKED_REQUIREMENTS pins. Every row counts in both modes, so a lock line
    deleted, rewritten or hidden behind a byte order mark drops no name;
    when both locks are read, a row no lock pins is named in one warning.
    A locked distribution with no row is an error. One this Python does not hold gives a warning when its marker
    leaves it out on this platform; otherwise a lock in `enforce`, the full mode, gives an error, and any other lock a
    warning naming the job that proves its row (LOCK_PROVER). In the full mode a row that differs from the modules its
    installed distribution has is an error too. A line that is no requirement by name and no option of INERT_OPTIONS,
    or that reads another file or an editable install anywhere on it, is an error in every mode; the lines are those
    pip reads (pins.requirement_lines), with a byte order mark at the start of the file dropped as pip drops it. A file
    is read only when tracked.files holds it (`readable`); one git tracks under another shape (`names`), such as a link
    to a file outside the repository, is an error, and so is a lock in `enforce` git does not track at all."""
    installed = {_distribution(d.metadata["Name"]) for d in importlib.metadata.distributions() if d.metadata["Name"]}
    modules: dict[str, set[str]] = {}
    for module, dists in importlib.metadata.packages_distributions().items():
        # A distribution whose metadata has no name gives None here, and is passed over as in `installed` above
        # (Debian's tqdm ended the checker with a TypeError).
        for d in dists:
            if d:
                modules.setdefault(_distribution(d), set()).add(module)
    wanted = set()
    for req in LOCKED_REQUIREMENTS:
        if req in readable:
            for _, line in pins.requirement_lines((ROOT / req).read_text(encoding="utf-8-sig")):
                found = REQUIREMENT_NAME.match(line)
                nested = pins.reads_more(line)
                if not found or found.group().lower().endswith(ARCHIVE_SUFFIXES) or nested:
                    if not nested and line.split()[0].split("=", 1)[0] in INERT_OPTIONS:
                        continue
                    shown = re.split(r"\s+--hash", line, maxsplit=1)[0]
                    what = (f"the line {shown} installs something other than a requirement by name, such as another"
                            " requirements file, a path or a link, which check_shadowing cannot map to the modules it"
                            " installs")
                    errors.append(f"{req}: {what}; this lock is checked in full here, so no such line is allowed in it"
                                  if req in enforce else f"{req}: {what}; no such line is allowed in a lock")
                    continue
                dist, shown = _distribution(found.group()), found.group()
                wanted.add(dist)
                row = LOCKED_MODULES.get(dist)
                if row is None:
                    errors.append(f"{req}: {shown} has no row in LOCKED_MODULES in scripts/check_repo.py, so"
                                  " check_shadowing cannot know which modules it installs where it is not installed;"
                                  " add the top-level import names its installed metadata gives")
                if dist in installed:
                    has = sorted(modules.get(dist, set()) - NO_MODULE_NAMES)
                    if req in enforce and row is not None and has != sorted(row):
                        errors.append(f"{req}: {shown} installs the top-level modules {', '.join(has) or 'none'} here,"
                                      f" and its row in LOCKED_MODULES names {', '.join(sorted(row)) or 'none'}; the"
                                      " row must match what the distribution installs")
                    continue
                marker = re.split(r"\s--", line, maxsplit=1)[0].partition(";")[2].strip()
                if marker and _marker_leaves_out(marker):
                    warnings.append(f"{req}: {shown} is not installed here, and its environment marker {marker} leaves"
                                    " it out on this platform, so the names check_shadowing refuses for it come from"
                                    " LOCKED_MODULES alone")
                elif req not in enforce:
                    warnings.append(f"{req}: {shown} is not installed in the Python running this check, so the names"
                                    " check_shadowing refuses for it come from LOCKED_MODULES alone;"
                                    f" {LOCK_PROVER[req]}")
                else:
                    errors.append(f"{req}: {shown} is locked but not installed in the Python running this check, and"
                                  " no environment marker leaves it out on this platform; check_shadowing cannot see"
                                  " the modules it installs")
        elif req in names:
            errors.append(f"{req}: a hash-locked requirements file git tracks that is no tracked file in the repository,"
                          " such as a symbolic link to a file outside it, a submodule or a name the working tree lacks;"
                          " check_shadowing reads the dependency names only from a tracked file, so it cannot check"
                          " them")
        elif req in enforce:
            errors.append(f"{req}: check_shadowing enforces this lock in full here, but git tracks no such file, so it"
                          " cannot check the names it pins")
    if all(req in readable for req in LOCKED_REQUIREMENTS) and (unpinned := sorted(set(LOCKED_MODULES) - wanted)):
        warnings.append(f"scripts/check_repo.py: LOCKED_MODULES has a row for {', '.join(unpinned)}, which no lock"
                        " pins; check_shadowing refuses the names of every row all the same, and a row no lock needs any"
                        " longer is removed")
    seen = {_fold(module): module for dist in sorted(wanted) for module in sorted(modules.get(dist, ()))}
    return {**seen, **{_fold(module): module for dist in sorted(LOCKED_MODULES) for module in LOCKED_MODULES[dist]}}


def on_github_runner() -> bool:
    """True on a GitHub Actions runner, which sets GITHUB_ACTIONS to true. It only turns a check to its full mode, so
    a value set by hand can make a run stricter and never looser."""
    return os.environ.get("GITHUB_ACTIONS") == "true"


def check_shadowing(errors: list[str], warnings: list[str], enforce: tuple[str, ...] = ()) -> None:
    """No tracked file can stand in for the reviewed source of a module.

    Python loads a compiled file from __pycache__ in place of its source and never compares one built with an
    unchecked hash against it; it tries an extension module before the source of the same name, and a package
    folder before a module of the same name beside it; and it searches the root, tests/ and scripts/ before src/. It
    follows a symbolic link to any of these, wherever it points, and imports a package a submodule checkout puts at
    its path, so a link or a submodule at a module's name, beside it, stands in for that module; in the root, tests/,
    scripts/, a folder of PATH_FOLDERS, a folder of pytest's pythonpath setting (pytest_pythonpath) or a folder pytest
    puts first to import a test module, a conftest.py or a package (pytest_folders), one named knight stands in for
    src/knight, one named like a standard library module or a module a hash-locked requirement installs stands in for
    that module, and so does one named like a module Python or a locked distribution runs by a name of neither kind
    (EXTRA_NAMES, EXTRA_PREFIXES), NOANCHOR_SHIM aside. An __init__.py in the root makes the checkout a package pytest
    climbs out of, importing it under the name of the checkout's folder, so none is tracked there, and python -m
    scripts.check_repo imports scripts/__init__.py, or a root module named scripts, before the checker's first line,
    so neither is tracked (SCRIPTS_PACKAGE_FILES). A pytest config
    file it cannot read is an error (pytest_python_files), and so is a pythonpath setting in it. Under tests/, pytest
    follows a link to a folder and collects a submodule's checkout, whose test modules this cannot see, so a link
    there to anything but a tracked file, and a submodule there, is refused. The type checker reads a stub in place of
    the source. A compiled file a local run writes is never tracked, so this reads what git tracks: every name, since
    tracked.files leaves out a link to a folder or to a file outside the repository, which a clone has all the same. The standard library names are the running interpreter's
    and STDLIB_NAMES, and the dependency names every row of LOCKED_MODULES, whatever the locks pin, installed here or
    not; each lock in `enforce` is checked in the full mode of _locked_import_names, and every other one in its plain
    mode, which adds a line to `warnings` for each locked distribution this Python lacks.
    """
    entries = tracked.entries(ROOT)
    readable = set(tracked.files(ROOT))
    stdlib = {_fold(n): n for n in sorted(STDLIB_NAMES | set(sys.stdlib_module_names))}
    locked = _locked_import_names({n for n, _ in entries}, readable, errors, warnings, enforce)
    first_folders = (frozenset(SEARCHED_FIRST) | frozenset(PATH_FOLDERS) | pytest_folders(entries, readable, errors)
                     | pytest_pythonpath(readable, errors))
    known: dict[str, str] = {}
    for n, _ in entries:
        if (other := known.setdefault(_fold(n), n)) != n:
            errors.append(f"{n}: the same name as {other} on a file system that ignores case and Unicode form, as a"
                          " Mac's does by default; a checkout there writes one over the other, so no two such names are"
                          " tracked")
    for n, mode in entries:
        path = PurePosixPath(_fold(n))
        name = path.name
        source = path.as_posix().startswith(SOURCE_ROOT)
        if name.endswith(BYTECODE_SUFFIXES):
            errors.append(f"{n}: tracked Python bytecode; Python can load a compiled file in place of the reviewed source"
                          " and never compares one built with an unchecked hash against it, so none is tracked")
        elif PYCACHE in path.parts:
            errors.append(f"{n}: tracked in a __pycache__ folder, where Python finds the compiled file it loads in place"
                          " of the reviewed source; none is tracked")
        elif source and mode == SYMLINK_MODE:
            errors.append(f"{n}: a tracked symbolic link under src/; Python follows it to whatever it points at in place"
                          " of the reviewed source, so none is tracked there")
        elif source and mode == SUBMODULE_MODE:
            errors.append(f"{n}: a tracked submodule under src/; a checkout of it puts another repository's files at this"
                          " path, and Python imports a package there in place of the reviewed source, so none is tracked"
                          " there")
        elif source and name.endswith(STUB_SUFFIX):
            errors.append(f"{n}: a tracked stub under src/; the type checker reads it in place of the reviewed source, so"
                          " none is tracked there")
        elif name.endswith(EXTENSION_SUFFIXES):
            errors.append(f"{n}: a tracked extension module; Python tries it before the reviewed .py source of the same"
                          " name, and searches the repository root, tests/ and scripts/ before src/, so none is tracked")
        elif path.as_posix() == PACKAGE_INIT:
            errors.append(f"{n}: an __init__.py in the repository root makes the checkout a package, so pytest's"
                          " prepend import mode climbs past the root from a package under tests/, puts the folder above"
                          " the checkout first on the import path and imports this file as a package named after the"
                          " checkout's folder, such as knight in place of src/knight; none is tracked there")
        elif path.as_posix() in SCRIPTS_PACKAGE_FILES:
            errors.append(f"{n}: python -m scripts.check_repo imports the package scripts from the repository root, by"
                          " this file, before any line of the checker runs, so no module named scripts and no"
                          " scripts/__init__.py is tracked")
        elif _stands_in_for_knight(path, mode, first_folders) or KNIGHT in _namespace_names(path, first_folders):
            errors.append(f"{n}: a module, package or link named knight in {COVERED_FOLDERS}, which a run puts on the"
                          " import path; Python can import it there in place of src/knight, so none is tracked there")
        elif ((n != NOANCHOR_SHIM or mode not in REGULAR_MODES)
              and (found := _stand_in(path, mode, first_folders, stdlib, locked)) is not None):
            errors.append(f"{n}: a module, package or link named {found[0]} in {COVERED_FOLDERS}, which Python"
                          " searches before the standard library and installed packages; it is imported in place of"
                          f" {found[1]}, so none is tracked there")
        elif mode in (SYMLINK_MODE, SUBMODULE_MODE) and (module := _beside(known, path)) is not None:
            errors.append(f"{n}: a tracked symbolic link or submodule at the name of {module} beside it; Python imports"
                          " the package folder it points at, or the one a checkout of the submodule puts there, in place"
                          " of the reviewed module, so none is tracked there")
        elif path.parts[0] == TESTS_FOLDER and (mode == SUBMODULE_MODE or (mode == SYMLINK_MODE and n not in readable)):
            errors.append(f"{n}: a symbolic link under tests/ to a folder or to a file outside the repository, or a"
                          " submodule there; pytest collects the test modules in a folder it reaches this way and puts a"
                          " folder first on the import path to import each one, and check_shadowing cannot see them, so"
                          " none is tracked there")
        elif name == PACKAGE_INIT and len(path.parts) > 1:
            if (module := _beside(known, path.parent)) is not None:
                errors.append(f"{n}: a package folder beside {module}; Python imports the package in place of the"
                              " reviewed module of the same name")


def check_docker_calls(errors: list[str]) -> None:
    """Every docker command under src/knight is built by daemons.py, so each names its daemon with --host (06-build-review).

    A command built anywhere else would reach whatever daemon the shell names. This finds a lookup of the docker
    binary and a list or tuple that starts with "docker"; a command rebuilt from another's first word is left to
    tests/test_daemons.py, which watches every command a call sends.
    """
    for path in [ROOT / n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        if path.name == "daemons.py":
            continue
        for line in sorted({node.lineno for node in _code(rel(path)).of(ast.Call, ast.List, ast.Tuple) if _runs_docker(node)}):
            errors.append(f"{rel(path)}:{line}: runs docker outside src/knight/daemons.py; build the command with a Daemon so the daemon is named (docs/research/06-build-review.md)")


def _runs_docker(node: ast.AST) -> bool:
    def docker(value: ast.AST) -> bool:
        return isinstance(value, ast.Constant) and value.value == "docker"

    if isinstance(node, ast.Call) and node.args and docker(node.args[0]):
        func = node.func
        return (isinstance(func, ast.Attribute) and func.attr == "which") or (isinstance(func, ast.Name) and func.id == "which")
    return isinstance(node, (ast.List, ast.Tuple)) and bool(node.elts) and docker(node.elts[0])


OPA_MODULE = "src/knight/opa.py"


def check_opa_calls(errors: list[str]) -> None:
    """Only src/knight/opa.py names the opa binary, so every OPA run is the installed, checked one (plan 1.2/3).

    An argv built elsewhere, or a PATH lookup, would run whatever `opa` the shell finds, a build no hash vouches for.
    This finds `which("opa")` and a list or tuple that starts with "opa" in every tracked src/knight module but opa.py;
    the other modules build their commands with opa.argv.
    """
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        if name == OPA_MODULE:
            continue
        for line in sorted({node.lineno for node in _code(name).of(ast.Call, ast.List, ast.Tuple) if _runs_opa(node)}):
            errors.append(f"{name}:{line}: runs the opa binary outside {OPA_MODULE}; build the command with opa.argv so only the installed, checked OPA runs")


def _runs_opa(node: ast.AST) -> bool:
    def opa(value: ast.AST) -> bool:
        return isinstance(value, ast.Constant) and value.value == "opa"

    if isinstance(node, ast.Call) and node.args and opa(node.args[0]):
        func = node.func
        return (isinstance(func, ast.Attribute) and func.attr == "which") or (isinstance(func, ast.Name) and func.id == "which")
    return isinstance(node, (ast.List, ast.Tuple)) and bool(node.elts) and opa(node.elts[0])


SETUP_OPA = "open-policy-agent/setup-opa@"


def check_opa_versions(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every setup-opa step in a workflow installs the OPA version src/knight/opa.py pins (plan 1.2/3).

    CI's tests run the OPA a workflow installs, so another version there tests a gate Knight never runs. VERSION is
    read with facts.py's AST reader, since this job installs neither cryptography nor Knight, which opa.py imports.
    """
    source = tree or facts.Tree(ROOT)
    try:
        want = str(facts.python_constant(OPA_MODULE, "VERSION", tree=source))
    except (OSError, facts.FactError) as exc:
        errors.append(f"{OPA_MODULE}: cannot read VERSION: {exc}")
        return
    for name in tracked.match(source.names(), facts.WORKFLOWS):
        doc = yaml.safe_load(source.read(name)) or {}
        for job_name, job in (doc.get("jobs") or {}).items():
            for step in (job or {}).get("steps") or []:
                if not (isinstance(step, dict) and str(step.get("uses", "")).startswith(SETUP_OPA)):
                    continue
                got = (step.get("with") or {}).get("version")
                if got is None:
                    errors.append(f"{name}: job {job_name} installs OPA with setup-opa and no version, and {OPA_MODULE} VERSION is {want}")
                elif str(got) != want:
                    errors.append(f"{name}: job {job_name} installs OPA {got} with setup-opa, and {OPA_MODULE} VERSION is {want}")


def check_uv_version(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every requirements lock uv compiled has a recorded uv version (scripts/pins.py UV_VERSION), so two people regenerate the same file.

    uv's resolver fixes the versions and hash lines a `uv pip compile` writes, so a hash lock is reproducible only
    against the uv that wrote it. Every lock whose header names a uv command must have a recorded uv version. That
    version is the uv_version fact, copied into docs/maintenance.md and the facts index, so check_facts holds those
    copies equal to the record and two places can never record different uv versions (scripts/facts.py).
    """
    source = tree or facts.Tree(ROOT)
    locks = pins.uv_locks(source)
    if locks and not getattr(pins, "UV_VERSION", ""):
        for rel, line, command in locks:
            errors.append(f"{rel}:{line}: the lock header names a uv command but the repository records no uv version "
                          f"(scripts/pins.py UV_VERSION): {command}")


def check_container_logs(errors: list[str]) -> None:
    """Every container Knight starts keeps no Docker log, so tool output never lands under the daemon's data root (06-build-review).

    Docker's default log driver writes what a container prints to a file under its data root, a copy of the evidence
    outside the folders records.py writes and the audit chain vouches for. This finds every `.argv("run", ...)` call
    in a tracked src/knight module whose literal arguments lack "--log-driver" followed by "none", or the one word
    "--log-driver=none". A call whose first argument is not a literal, such as `.argv(*head, ...)` or `.argv(verb, ...)`,
    counts as a start when a later literal is "--rm" or "-d", so a start built that way is read the same way.
    """
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        for line in sorted({node.lineno for node in _code(name).of(ast.Call) if _starts_with_a_log(node)}):
            errors.append(f"{name}:{line}: starts a container without --log-driver none; Docker would keep its output under the "
                          "daemon's data root, outside the folders records.py writes (docs/research/06-build-review.md)")


def _starts_with_a_log(node: ast.AST) -> bool:
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "argv" and node.args):
        return False
    words = [a.value if isinstance(a, ast.Constant) else None for a in node.args]
    if words[0] != "run" and (isinstance(words[0], str) or not {"--rm", "-d"} & {w for w in words[1:] if isinstance(w, str)}):
        return False
    return "--log-driver=none" not in words and not any(words[i:i + 2] == ["--log-driver", "none"] for i in range(len(words) - 1))


def check_runsc_network(errors: list[str]) -> None:
    """No container_argv call under src/knight passes a runtime with a network that may not be `NONE` (decision 0020, as amended).

    A guard's rules live in the network namespace, and a gVisor tool's frames and loopback never pass through it, so a
    gVisor tool behind a guard would be an unguarded tool. container_argv refuses that at run time; this holds every call
    site to it in source. A call with a `runtime` keyword that is present and not None passes the name `NONE` as its
    network (third positional argument or `network=`), or computes the runtime as `<value> if not guarded else None`,
    the `not guarded` alone or joined to other tests by `and`. A call whose keywords are spread from a mapping (`**`)
    cannot be read, so it fails too.
    """
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        for line in sorted({node.lineno for node in _code(name).of(ast.Call) if _runsc_behind_a_guard(node)}):
            errors.append(f"{name}:{line}: passes a runtime to container_argv with a network that may not be NONE: a gVisor tool behind a"
                          " guard would be an unguarded tool, so a runtime call passes NONE as its network or computes its runtime"
                          " under a `not guarded` test, with None otherwise (decision 0020, as amended)")


def _runsc_behind_a_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if not ((isinstance(func, ast.Name) and func.id == "container_argv") or (isinstance(func, ast.Attribute) and func.attr == "container_argv")):
        return False
    if any(k.arg is None for k in node.keywords):
        return True
    runtime = next((k.value for k in node.keywords if k.arg == "runtime"), None)
    if runtime is None or (isinstance(runtime, ast.Constant) and runtime.value is None):
        return False
    positional = node.args[:3]
    if len(positional) == 3 and not any(isinstance(a, ast.Starred) for a in positional):
        network: ast.AST | None = positional[2]
    else:
        network = next((k.value for k in node.keywords if k.arg == "network"), None)
    if (isinstance(network, ast.Name) and network.id == "NONE") or (isinstance(network, ast.Attribute) and network.attr == "NONE"):
        return False
    return not _under_not_guarded(runtime)


def _under_not_guarded(value: ast.AST) -> bool:
    def not_guarded(test: ast.AST) -> bool:
        return isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name) and test.operand.id == "guarded"

    if not (isinstance(value, ast.IfExp) and isinstance(value.orelse, ast.Constant) and value.orelse.value is None):
        return False
    test = value.test
    return not_guarded(test) or (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and any(not_guarded(v) for v in test.values))


# The folders under $KNIGHT_HOME that hold records, evidence, loot, reports and plans; only src/knight/records.py names
# them (keys holds an engagement's own keys, toolkeys each source's sealed application programming interface (API)
# key).
EVIDENCE_FOLDERS = frozenset({"evidence", "runs", "osint", "records", "raw", "loot", "reports", "engagements", "keys", "plans",
                              "toolkeys"})
RECORDS_MODULE = "src/knight/records.py"


def check_evidence_paths(errors: list[str]) -> None:
    """Only src/knight/records.py builds a path into an evidence folder, so every reader goes through the audit chain (06-build-review).

    A path built elsewhere can read a file the chain does not vouch for, as knight pages and knight assets once
    globbed runs/<run_id>/. This finds a `/` with a folder name from EVIDENCE_FOLDERS on either side, and a
    `joinpath` or `os.path.join` given one of them as an argument; a join of other names is left alone.
    """
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        if name == RECORDS_MODULE:
            continue
        for line in sorted({node.lineno for node in _code(name).of(ast.BinOp, ast.Call) if _names_evidence_folder(node)}):
            errors.append(f"{name}:{line}: names an evidence folder outside {RECORDS_MODULE}; read and write records and evidence "
                          "through records.py so only what the audit chain vouches for is read (docs/research/06-build-review.md)")


def _names_evidence_folder(node: ast.AST) -> bool:
    def folder(value: ast.AST) -> bool:
        return isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value in EVIDENCE_FOLDERS

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return folder(node.left) or folder(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        func = node.func
        joins = func.attr == "joinpath" or (func.attr == "join" and isinstance(func.value, ast.Attribute) and func.value.attr == "path"
                                            and isinstance(func.value.value, ast.Name) and func.value.value.id == "os")
        return joins and any(folder(arg) for arg in node.args)
    return False


# The folders that may hold Go: the in-image wrapper's module, the module file naabu's image builds from with Knight's three
# additions to naabu's package beside it (knight.go), and the
# module nuclei's image builds from, whose screen/ is Knight's template screen in Go. A folder of GO_MODULE_ONLY holds a
# module file and no Go source: the ones the images of grpcurl, ffuf, dnsx, S3Scanner, subfinder, kubescape and the Web Cache Vulnerability Scanner build from.
GO_FOLDERS = (layout.place("wrapper"), layout.place("naabu"), layout.place("nuclei"))
GO_MODULE_ONLY = (layout.place("wcvs"), layout.place("kubescape"), layout.place("subfinder"), layout.place("s3scanner"), layout.place("dnsx"), layout.place("ffuf"), layout.place("grpcurl"))
WRAPPER_GO_MOD = f"{GO_FOLDERS[0]}/go.mod"
GO_MOD_DIRECTIVE = re.compile(r"^\s*(require|toolchain)\b")
# Go's lexical tokens as far as the import check needs them: comments, the three string forms, rune literals,
# identifiers and any other single character. Comments are dropped, so an import with a comment inside is still read.
GO_TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])*\'|[A-Za-z_]\w*|\S', re.DOTALL)


def _go_string(token: str) -> str | None:
    """The value of a Go string literal token, or None for any other token. Go's escapes read as Python's do here."""
    if token.startswith("`"):
        return token[1:-1]
    if not token.startswith('"'):
        return None
    try:
        value = ast.literal_eval(token)
    except (SyntaxError, ValueError):
        return token[1:-1]
    return value if isinstance(value, str) else None


def go_import_paths(text: str) -> list[tuple[str, int]]:
    """Every import path in a Go source, with its line, as Go's parser reads the import declarations.

    `import` is a keyword, so each one starts a declaration: either one spec (an optional name, then the path) or
    a parenthesized list of specs split by semicolons or new lines. A comment anywhere is skipped, and a string
    elsewhere in the file is never read as an import.
    """
    tokens = [(m.group(0), m.start()) for m in GO_TOKEN.finditer(text) if not m.group(0).startswith(("//", "/*"))]
    found: list[tuple[str, int]] = []
    i = 0
    while i < len(tokens):
        if tokens[i][0] != "import":
            i += 1
            continue
        i += 1
        if i < len(tokens) and tokens[i][0] == "(":
            i += 1
            while i < len(tokens) and tokens[i][0] != ")":
                path = _go_string(tokens[i][0])
                if path is not None:
                    found.append((path, text.count("\n", 0, tokens[i][1]) + 1))
                i += 1
            continue
        for j in range(i, min(i + 2, len(tokens))):
            path = _go_string(tokens[j][0])
            if path is not None:
                found.append((path, text.count("\n", 0, tokens[j][1]) + 1))
                break
    return found


def check_go_sources(errors: list[str]) -> None:
    """Go lives only in sandbox/wrapper/, containers/naabu/ and containers/nuclei/, and the in-image wrapper is standard library Go with cgo off (architecture decision record 0041 item 9).

    Fails a tracked `.go` file outside the folders GO_FOLDERS names, a `go.mod` anywhere but at the top of one of
    them or of a GO_MODULE_ONLY folder, a `require` or `toolchain` line in sandbox/wrapper/go.mod (a requirement is a dependency; a toolchain line lets Go
    fetch another release), and a wrapper source that imports "C" in any form Go's parser reads: one spec, a
    parenthesized list, specs split by semicolons, or a comment between the keyword and the path. Comments in go.mod
    are ignored.
    """
    names = tracked.files(ROOT)
    allowed_mods = {f"{folder}/go.mod" for folder in GO_FOLDERS + GO_MODULE_ONLY}
    shown_mods = sorted(allowed_mods, reverse=True)
    shown_folders = [f"{folder}/" for folder in GO_FOLDERS]
    for name in names:
        if name.endswith(".go") and not name.startswith(tuple(f"{folder}/" for folder in GO_FOLDERS)):
            errors.append(f"{name}: a Go source file outside {', '.join(shown_folders[:-1])} and {shown_folders[-1]}; Knight's own "
                          f"Go is the in-image wrapper, standard library only, in {GO_FOLDERS[0]}/, and nuclei's template screen in {GO_FOLDERS[-1]}/")
        if PurePosixPath(name).name == "go.mod" and name not in allowed_mods:
            errors.append(f"{name}: a Go module file outside {', '.join(shown_mods[:-1])} and {shown_mods[-1]}; "
                          "a Go module of its own would escape the wrapper's standard library rule")
    if WRAPPER_GO_MOD in names:
        for n, line in enumerate((ROOT / WRAPPER_GO_MOD).read_text(encoding="utf-8").splitlines(), 1):
            m = GO_MOD_DIRECTIVE.match(line.split("//", 1)[0])
            if m:
                errors.append(f"{WRAPPER_GO_MOD}:{n}: a {m.group(1)} line; the in-image wrapper is standard library only, "
                              "with no requirement and no toolchain line")
    for name in names:
        if not (name.startswith(f"{GO_FOLDERS[0]}/") and name.endswith(".go")):
            continue
        for path, line in go_import_paths((ROOT / name).read_text(encoding="utf-8")):
            if path == "C":
                errors.append(f"{name}:{line}: imports \"C\"; the in-image wrapper builds with cgo off, standard library only")


HOME_VARIABLE = "KNIGHT_HOME"
PATHS_MODULE = "src/knight/paths.py"


def check_home_reads(errors: list[str]) -> None:
    """Only src/knight/paths.py reads KNIGHT_HOME, so the Knight home is resolved in one place (step 3B/1).

    The home holds the audit chains, the halts and the approvals ledger. A module that read the variable on its own
    would follow the environment after `paths.home` is pinned. This finds the string "KNIGHT_HOME" as a whole literal
    in the code of every tracked src/knight module but paths.py; a docstring or help text that names
    `$KNIGHT_HOME/...` is a longer string and is left alone. Tests and the evals set the variable for a private home.
    """
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        if name == PATHS_MODULE:
            continue
        lines = {node.lineno for node in _code(name).of(ast.Constant) if node.value == HOME_VARIABLE}
        for line in sorted(lines):
            errors.append(f"{name}:{line}: reads {HOME_VARIABLE} outside {PATHS_MODULE}; take the Knight home from paths.home so it is resolved in one place")


ANCHOR_MODULE = "src/knight/anchor.py"
ANCHOR_SEAM = ("ENFORCE", "FREE_CLASSES")


def _seam_bindings(read: Read, own: bool) -> list[tuple[int, str]]:
    """Every place in the module `read` that binds `ENFORCE` or `FREE_CLASSES`: as an attribute or a namespace key anywhere, through
    setattr or delattr, and, in the anchor module itself (`own`), as a name or in a `global` statement."""
    found: list[tuple[int, str]] = []
    for node in read.of(ast.Attribute, ast.Subscript, ast.Call, ast.Name, ast.Global, ast.Nonlocal):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.attr in ANCHOR_SEAM:
            found.append((node.lineno, node.attr))
        elif (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)) and isinstance(node.slice, ast.Constant)
              and node.slice.value in ANCHOR_SEAM):
            found.append((node.lineno, node.slice.value))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("setattr", "delattr") and len(node.args) >= 2
              and isinstance(node.args[1], ast.Constant) and node.args[1].value in ANCHOR_SEAM):
            found.append((node.lineno, node.args[1].value))
        elif own and isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in ANCHOR_SEAM:
            found.append((node.lineno, node.id))
        elif own and isinstance(node, (ast.Global, ast.Nonlocal)):
            found += [(node.lineno, n) for n in node.names if n in ANCHOR_SEAM]
    return found


def check_anchor_enforce(errors: list[str]) -> None:
    """The anchor's run seam is bound once, in src/knight/anchor.py, with ENFORCE on (step 3B/7).

    `anchor.ENFORCE` and `anchor.FREE_CLASSES` decide whether `knight run` needs the root-owned anchor. anchor.py
    defines each once at module level, ENFORCE as True, and binds neither again: no `global`, no second assignment.
    No other tracked src/knight module binds either as an attribute, through setattr or delattr, or as a key of a
    namespace. Only tests/conftest.py turns the seam off, and tests are not checked. A module may still name a
    constant of its own FREE_CLASSES, as estimate.py does.
    """
    why = "binds {name} outside its one definition in src/knight/anchor.py; the seam is set there and only the tests turn it off"
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        read = _code(name)
        own = name == ANCHOR_MODULE
        found = _seam_bindings(read, own)
        if own:
            first: dict[str, ast.Assign | ast.AnnAssign] = {}
            for node in read.tree.body:
                target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else node.target if isinstance(node, ast.AnnAssign) else None
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(target, ast.Name) and target.id in ANCHOR_SEAM:
                    first.setdefault(target.id, node)
            for seam in ANCHOR_SEAM:
                if seam not in first:
                    errors.append(f"{name}: defines no {seam} at module level")
            enforce = first.get("ENFORCE")
            if enforce is not None and not (isinstance(enforce.value, ast.Constant) and enforce.value.value is True):
                shown = ast.unparse(enforce.value) if enforce.value is not None else "nothing"
                errors.append(f"{name}:{enforce.lineno}: ENFORCE is defined as {shown}; it must be True, and only the tests turn it off")
            for seam, node in first.items():
                found.remove((node.lineno, seam))
        for line, seam in sorted(set(found)):
            errors.append(f"{name}:{line}: {why.format(name=seam)}")


KNIGHTD_MODULES = ("knightd.py", "intake.py", "control.py", "admission.py", "tokens.py", "pump.py", "sched.py",
                   "schedjournal.py", "observe.py", "deadman.py", "events.py", "eventlog.py")
COMMIT_SERVICE = "src/knight/commitsvc.py"
QUEUE_CLASS = "knight.queuestore.SqliteQueue"
KNIGHTD_WRITES = ("knight.audit.append", "knight.audit.halt", "sqlite3.connect", "sqlite3.dbapi2.connect")


def _imported_names(read: Read, own: str) -> dict[str, str]:
    """What each name a module imports stands for, as a full dotted name: `import knight.audit as a` binds a to
    knight.audit, `from sqlite3 import connect` binds connect to sqlite3.connect. Scope is not followed; a module that
    binds one name two ways is read with the last."""
    package = own.removeprefix("src/").removesuffix(".py").replace("/", ".").rsplit(".", 1)[0]
    names: dict[str, str] = {}
    for node in read.of(ast.Import, ast.ImportFrom):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    names[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    names[top] = top
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parent = package.split(".")[: len(package.split(".")) - (node.level - 1)]
                base = ".".join([*parent, *([base] if base else [])])
            for alias in node.names:
                names[alias.asname or alias.name] = f"{base}.{alias.name}"
    return names


def _dotted(node: ast.AST, names: dict[str, str]) -> str | None:
    """The full dotted name an attribute chain on an imported name reaches, or None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in names:
        return ".".join([names[node.id], *reversed(parts)])
    return None


def _opens_to_write(call: ast.Call) -> bool:
    """Whether a SqliteQueue(...) call may open the queue to write: its writer argument is anything but the constant
    False, or it passes arguments it unpacks, which the check cannot read."""
    if any(k.arg is None for k in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
        return True
    given = [k.value for k in call.keywords if k.arg == "writer"] + call.args[1:2]
    return any(not (isinstance(v, ast.Constant) and v.value is False) for v in given)


def check_knightd_writers(errors: list[str]) -> None:
    """knightd's commit service, src/knight/commitsvc.py, is the only writer of queue.db and of the chain entries
    knightd writes itself.

    knightd's own modules (KNIGHTD_MODULES) never reach `audit.append`, `audit.halt` or `sqlite3.connect`: not by a
    call, not by a reference kept to call later, not by importing the name, and not through an alias of the module.
    Reading the chain stays open to them. No tracked src/knight module but commitsvc.py constructs
    `queuestore.SqliteQueue` with `writer` set to anything but the constant False, so every other open is read only.
    The calls knightd runs still write their own entries from run.py and the modules it calls, which this does not
    check, and tests are not checked: they open writers in their own homes.
    """
    write = ("{what} in a knightd module; hand the write to the commit service in src/knight/commitsvc.py, the only "
             "writer of queue.db and of knightd's chain entries")
    queue = ("opens the queue to write outside src/knight/commitsvc.py; only the commit service writes queue.db, and "
             "every other open is read only")
    found: list[tuple[str, int, str]] = []
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        read = _code(name)
        names = _imported_names(read, name)
        if name == "src/knight/queuestore.py":
            names["SqliteQueue"] = QUEUE_CLASS
        knightd = name.count("/") == 2 and name.rsplit("/", 1)[1] in KNIGHTD_MODULES
        for node in read.of(ast.ImportFrom, ast.Attribute, ast.Call):
            if knightd and isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    full = names.get(alias.asname or alias.name, "") if alias.name != "*" else ""
                    if full in KNIGHTD_WRITES:
                        found.append((name, node.lineno, write.format(what=f"imports {full.removeprefix('knight.')}")))
                    elif alias.name == "*" and any(w.startswith(f"{node.module}.") for w in KNIGHTD_WRITES):
                        found.append((name, node.lineno, write.format(what=f"imports {node.module}.*")))
            elif knightd and isinstance(node, ast.Attribute) and _dotted(node, names) in KNIGHTD_WRITES:
                full = _dotted(node, names) or ""
                found.append((name, node.lineno, write.format(what=f"reaches {full.removeprefix('knight.')}")))
            if (name != COMMIT_SERVICE and isinstance(node, ast.Call) and _dotted(node.func, names) == QUEUE_CLASS
                    and _opens_to_write(node)):
                found.append((name, node.lineno, queue))
    for name, line, why in sorted(set(found)):
        errors.append(f"{name}:{line}: {why}")


# The modules that plan or advise (milestone M4, spec risk 4; gap audit GA-271). A Joust verdict says which steps a
# host sensor saw, and a Joust pull entry which sensor file judged them; a planner or an advisor that read either could
# put first the steps no detector saw, and so train evasion against a copy of a victim's defenses. decision.py is read
# by every plan check, and lists both kinds in NO_FACT, the one place a planning path may name them, so neither makes a
# plan stale.
PLANNING_MODULES = ("src/knight/plan.py", "src/knight/advisor.py", "src/knight/consult.py", "src/knight/estimate.py",
                    "src/knight/notes.py", "src/knight/graph.py", "src/knight/naming.py")
PLANNING_RULES = "src/knight/rules/*.py"
NO_FACT_MODULE = "src/knight/decision.py"
JOUST_MODULE = "knight.joust"
# The roots of what a planning module may not reach: the Joust, and knight.defender, whose Navigator layer, activity
# log and per-profile score read every verdict. blind_modules derives
# the rest from the tree: every module under src/knight that imports a root.
BLIND_ROOTS = (JOUST_MODULE, "knight.defender")
KNIGHT_PACKAGE = "src/knight/"
JOUST_VERDICT = "joust_verdict"
JOUST_PULL = "joust_pull"
# Each kind the Joust writes, and the word its finding names it by.
JOUST_KINDS = {JOUST_VERDICT: "verdict", JOUST_PULL: "pull"}


def _imports_of(node: ast.Import | ast.ImportFrom, own: str) -> list[str]:
    """The full dotted names an import statement binds, a relative one read from the package of `own`."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    base = node.module or ""
    if node.level:
        package = own.removeprefix("src/").removesuffix(".py").replace("/", ".").rsplit(".", 1)[0].split(".")
        base = ".".join([*package[: len(package) - (node.level - 1)], *([base] if base else [])])
    return [f"{base}.{alias.name}" for alias in node.names]


def _joust(dotted: str | None, blind: tuple[str, ...]) -> str | None:
    """The module of `blind` that `dotted` is or lies under, or None."""
    return next((m for m in blind if dotted is not None and (dotted == m or dotted.startswith(f"{m}."))), None)


def blind_modules(names: tuple[str, ...]) -> tuple[str, ...]:
    """BLIND_ROOTS and every module under src/knight, of the tracked `names`, that imports one of them, in any import
    form _imports_of reads, at module level or inside a function; sorted. Today that adds knight.cli, knight.demo,
    knight.metrics and knight.report, each of which reads verdicts, and a new importer joins with no list edited.

    One hop, not the closure: knight.report is imported by findings, sarif, ci, bundle, close, coverage and verifier, and the
    closure through them holds nearly every module of the package, the planning modules among them, so it would refuse
    the tree while naming no reader of a verdict. A module that reaches a root only by attribute (`import knight` then
    `knight.joust`) is not found here; a planning module that does so is still named by check_joust_blind. No planning
    module is added: one that imports a root is named for that line itself, and the planning modules that import it are
    not named again for theirs.
    """
    planning = {*PLANNING_MODULES, NO_FACT_MODULE, *tracked.match(names, PLANNING_RULES)}
    blind = set(BLIND_ROOTS)
    for name in names:
        if name.startswith(KNIGHT_PACKAGE) and name.endswith(".py") and name not in planning:
            tree = ast.parse((ROOT / name).read_text(encoding="utf-8"), filename=name)
            held = (full for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom)) for full in _imports_of(node, name))
            if any(_joust(full, BLIND_ROOTS) for full in held):
                blind.add(name.removeprefix("src/").removesuffix(".py").removesuffix("/__init__").replace("/", "."))
    return tuple(sorted(blind))


def _no_fact_items(tree: ast.Module) -> set[int]:
    """The ids of the constants that are items of the module-level NO_FACT tuple."""
    held: set[int] = set()
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if [t.id for t in targets if isinstance(t, ast.Name)] == ["NO_FACT"] and len(targets) == 1 and isinstance(node.value, ast.Tuple):
            held |= {id(item) for item in node.value.elts if isinstance(item, ast.Constant)}
    return held


def check_joust_blind(errors: list[str]) -> None:
    """No planning module reads a Joust verdict: none imports a module of blind_modules (knight.joust, knight.defender
    and every module that imports either), reaches one through an imported name, or names one in a string, and none
    holds the verdict kind `joust_verdict` or the pull kind `joust_pull` in any string, a docstring included.

    The planning modules are PLANNING_MODULES and every tracked module under src/knight/rules. decision.py is held to
    the same rule, except that each kind may be an item of its module-level NO_FACT tuple. tests/test_joust_blind.py
    holds the outcome: a plan and the advisor's view are the same with and without pulls and verdicts in the chain.
    """
    blind = ("{what} in a planning module; nothing that plans or advises may read a Joust verdict, so the Joust cannot "
             "rank which steps went unseen (M4 spec risk 4)")
    outside = ("holds the {word} kind {kind!r} outside the NO_FACT tuple; decision.NO_FACT is the one place a "
               "planning path names it, so a {word} never makes a plan stale")
    names = tracked.files(ROOT)
    reads = blind_modules(names)
    found: list[tuple[str, int, str]] = []
    for name in [*PLANNING_MODULES, NO_FACT_MODULE, *tracked.match(names, PLANNING_RULES)]:
        if name not in names:
            errors.append(f"{name}: missing or not tracked; check_joust_blind holds it blind to the Joust")
            continue
        read = _code(name)
        imported = _imported_names(read, name)
        allowed = _no_fact_items(read.tree) if name == NO_FACT_MODULE else set()
        for node in read.of(ast.Import, ast.ImportFrom, ast.Attribute, ast.Constant):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                found += [(name, node.lineno, blind.format(what=f"imports {full}")) for full in _imports_of(node, name) if _joust(full, reads)]
            elif isinstance(node, ast.Attribute) and (reached := _joust(_dotted(node, imported), reads)):
                found.append((name, node.lineno, blind.format(what=f"reaches {reached}")))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if named := _joust(node.value, reads):
                    found.append((name, node.lineno, blind.format(what=f"names {named} in a string")))
                for kind, word in JOUST_KINDS.items():
                    if kind in node.value and id(node) not in allowed:
                        found.append((name, node.lineno, outside.format(word=word, kind=kind) if name == NO_FACT_MODULE
                                      else blind.format(what=f"holds the {word} kind {kind!r}")))
    for name, line, why in sorted(set(found)):
        errors.append(f"{name}:{line}: {why}")


# The data map: src/knight/datamap.py names every kind of file Knight writes, and each write site in src/knight.
DATA_MAP = "src/knight/datamap.py"
DATA_CLASSES = ("A", "B", "C", "D", "E", "F")
DATA_FIELDS = ("id", "cls", "where", "holds", "cap", "lifetime", "gap", "sites")
# The classes whose rows need a gap when nothing caps them or nothing ends them: client content, deliverables, and
# operations and debug files.
DATA_GAP_CLASSES = ("A", "C", "D")
# The page printed from the data map, and its printer.
DATA_MAP_PAGE = "docs/data-map.md"
DATA_MAP_PRINTER = "scripts/make_data_map.py"
# The write primitives of paths.py. A call to one is a write site; the body of each, in paths.py, is not.
PATH_PRIMITIVES = ("private_dir", "write_private", "replace_private", "replace_volatile", "_write_all")
# Calls that write wherever they are made, by full dotted name. Every name shutil starts with copy is one too.
DATA_WRITES = frozenset({
    *(f"knight.paths.{name}" for name in PATH_PRIMITIVES),
    "os.write", "os.pwrite", "os.pwritev", "os.writev", "os.sendfile", "os.copy_file_range", "os.replace", "os.rename",
    "os.link", "os.symlink", "os.mkdir", "os.makedirs", "os.truncate", "os.ftruncate", "shutil.move", "sqlite3.connect",
    "sqlite3.dbapi2.connect", "tempfile.mkstemp", "tempfile.mkdtemp", "tempfile.NamedTemporaryFile",
    "tempfile.TemporaryDirectory", "tempfile.TemporaryFile", "tempfile.SpooledTemporaryFile", "logging.FileHandler",
    "logging.handlers.RotatingFileHandler", "gzip.open", "gzip.GzipFile",
})
# Opens that write when their mode does, with the place of the mode among the positional arguments.
DATA_MODE_OPENS = {"builtins.open": 1, "io.open": 1, "io.FileIO": 1, "os.fdopen": 1, "tarfile.open": 1, "lzma.open": 1,
                   "bz2.open": 1, "zipfile.ZipFile": 1}
# Path methods that write, matched by attribute name on any receiver. `replace` counts only with one positional
# argument and no keyword, so a date's or a string's replace is no site; `open` counts when its mode writes.
# extract and extractall are an archive's, tarfile's or zipfile's, which write the members they take out.
DATA_PATH_WRITES = frozenset({"write_text", "write_bytes", "mkdir", "touch", "rename", "symlink_to", "hardlink_to", "extract",
                              "extractall"})
DATA_WRITE_FLAGS = frozenset({"O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC", "O_EXCL", "O_TMPFILE"})


def _mode_writes(call: ast.Call, place: int) -> bool:
    """Whether an open's mode, its keyword `mode` or the positional argument at `place`, holds w, a, x or +. No mode
    reads; a mode the check cannot read, or arguments it unpacks, count as a write."""
    if any(k.arg is None for k in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
        return True
    given = [k.value for k in call.keywords if k.arg == "mode"] + call.args[place : place + 1]
    if not given:
        return False
    mode = given[0]
    return not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)) or any(c in mode.value for c in "wax+")


def _flag_writes(node: ast.AST, names: dict[str, str]) -> bool:
    """Whether os.open flags may write: one of them is in DATA_WRITE_FLAGS, or one is anything but an os.O_ name, a
    `getattr(os, "O_...", 0)` or the constant 0, such as flags held in a variable."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _flag_writes(node.left, names) or _flag_writes(node.right, names)
    flag = _dotted(node, names) or ""
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
            and len(node.args) >= 2 and _dotted(node.args[0], names) == "os"
            and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)):
        flag = f"os.{node.args[1].value}"
    if flag.startswith("os.O_"):
        return flag.removeprefix("os.") in DATA_WRITE_FLAGS
    return not (isinstance(node, ast.Constant) and node.value == 0)


def _data_write(call: ast.Call, names: dict[str, str]) -> str | None:
    """The write a call makes, as the dotted name of what it calls or `.<attribute>` for a Path method, or None."""
    func = call.func
    full = _dotted(func, names)
    if full is None and isinstance(func, ast.Name) and func.id == "open":
        full = "builtins.open"
    if full in DATA_WRITES or (full or "").startswith("shutil.copy"):
        return full
    if full in DATA_MODE_OPENS:
        return full if _mode_writes(call, DATA_MODE_OPENS[full]) else None
    if full == "os.open":
        if any(k.arg is None for k in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
            return full
        flags = [k.value for k in call.keywords if k.arg == "flags"] + call.args[1:2]
        return full if not flags or _flag_writes(flags[0], names) else None
    if not isinstance(func, ast.Attribute):
        return None
    if func.attr in DATA_PATH_WRITES:
        return f".{func.attr}"
    if func.attr == "replace" and len(call.args) == 1 and not call.keywords and not isinstance(call.args[0], ast.Starred):
        return ".replace"
    if func.attr == "open" and _dotted(func.value, names) is None and _mode_writes(call, 0):
        return ".open"
    return None


def _scoped_calls(node: ast.AST, scope: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], ast.Call]]:
    """Each call under `node`, with the names of the classes and functions it sits in, outermost first."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.Call):
            yield scope, child
        inner = (*scope, child.name) if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else scope
        yield from _scoped_calls(child, inner)


def _write_sites(name: str, read: Read) -> dict[str, tuple[int, str]]:
    """Each write site of module `name`, by qualified name or `<module>`, with the line and form of its first write."""
    names = _imported_names(read, name)
    own = name.removeprefix("src/").removesuffix(".py").replace("/", ".")
    for node in read.tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.setdefault(node.name, f"{own}.{node.name}")
    sites: dict[str, tuple[int, str]] = {}
    for scope, call in _scoped_calls(read.tree):
        if name == PATHS_MODULE and scope[:1] and scope[0] in PATH_PRIMITIVES:
            continue
        form = _data_write(call, names)
        if form is not None:
            qual = ".".join(scope) or "<module>"
            sites[qual] = min(sites.get(qual, (call.lineno, form)), (call.lineno, form))
    return sites


def _data_map_rows(errors: list[str]) -> list[dict[str, object]]:
    """The rows of the data map, read from the last module-level assignment of the table in its source without running it: each a
    `Row(...)` call with keyword fields only, each field a literal. Each row also carries the line it starts on."""
    if DATA_MAP not in tracked.files(ROOT):
        errors.append(f"{DATA_MAP}: missing or not tracked; check_data_map reads the data map from it")
        return []
    tree = ast.parse((ROOT / DATA_MAP).read_text(encoding="utf-8"), filename=DATA_MAP)
    value: ast.AST | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and [t.id for t in node.targets if isinstance(t, ast.Name)] == ["ROWS"]:
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "ROWS":
            value = node.value
    if not isinstance(value, ast.Tuple):
        errors.append(f"{DATA_MAP}: ROWS is not a tuple written out in the source; check_data_map reads it from there")
        return []
    rows: list[dict[str, object]] = []
    for item in value.elts:
        if not (isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id == "Row" and not item.args):
            errors.append(f"{DATA_MAP}:{item.lineno}: each item of ROWS is a Row(...) call with keyword fields only")
            continue
        row: dict[str, object] = {"line": item.lineno}
        for keyword in item.keywords:
            try:
                row[keyword.arg or "**"] = ast.literal_eval(keyword.value)
            except ValueError:
                errors.append(f"{DATA_MAP}:{keyword.value.lineno}: field {keyword.arg} is not a literal, so check_data_map"
                              " cannot read it")
        rows.append(row)
    return rows


def check_data_map(errors: list[str]) -> None:
    """Every write site in src/knight is in exactly one row of the data map, src/knight/datamap.py, and every row is
    whole.

    A write site is a function, named by module and qualified name, or `<module>` for code at a module's top, that
    calls a write (`_data_write`): a paths.py write primitive; write_text, write_bytes, mkdir, touch, rename,
    symlink_to, hardlink_to, extract, extractall, a one-argument replace, or an open whose mode writes, by attribute name on any receiver;
    os.open with flags that write or that the check cannot read; open, io.open, io.FileIO, os.fdopen, tarfile.open,
    lzma.open, bz2.open or zipfile.ZipFile with a mode that writes; and DATA_WRITES. Names are read through each module's imports (`_imported_names`). The bodies of the
    paths.py primitives are not sites. A site in no row, a site in two rows, a row site that no longer writes, a row
    field that is empty, a class outside A to F, and a `none` cap or a lifetime starting `kept` on class A, C or D
    with no gap each fail. Only tracked modules under src/knight are walked. What the walk cannot see, a write through
    a program the code starts or through a C extension, is named in the header of docs/data-map.md. That page must
    equal what scripts/make_data_map.py prints (`_check_data_map_page`).
    """
    found_errors: list[str] = []
    rows = _data_map_rows(found_errors)
    listed: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for row in rows:
        at = f"{DATA_MAP}:{row['line']}"
        rid = row.get("id") or "at this line"
        for extra in sorted(set(row) - {"line", *DATA_FIELDS}):
            found_errors.append(f"{at}: row {rid} has a field {extra} that is not one of {', '.join(DATA_FIELDS)}")
        for field in DATA_FIELDS:
            value = row.get(field, "")
            if field != "gap" and not value:
                found_errors.append(f"{at}: row {rid} has an empty or missing {field}")
            elif field != "sites" and not isinstance(value, str):
                found_errors.append(f"{at}: row {rid} has a {field} that is not a string")
        cls, cap, lifetime = row.get("cls"), row.get("cap"), row.get("lifetime")
        if cls and cls not in DATA_CLASSES:
            found_errors.append(f"{at}: row {rid} has class {cls!r}; the classes are A to F")
        if (cls in DATA_GAP_CLASSES and (cap == "none" or str(lifetime).startswith("kept")) and not row.get("gap")):
            found_errors.append(f"{at}: row {rid} is class {cls} with cap {cap!r} and lifetime {lifetime!r} and names no gap;"
                          " name the data method gap or the docs/engineering/known-gaps.md entry it falls under")
        sites = row.get("sites", ())
        for site in sites if isinstance(sites, tuple) else [sites]:
            if isinstance(site, tuple) and len(site) == 2 and all(isinstance(part, str) for part in site):
                listed.setdefault(site, []).append((int(str(row["line"])), str(rid)))
            else:
                found_errors.append(f"{at}: row {rid} has a site {site!r} that is not a (module, function) pair")
    found: dict[tuple[str, str], tuple[int, str]] = {}
    for name in [n for n in tracked.files(ROOT) if n.startswith("src/knight/") and n.endswith(".py")]:
        for qual, place in _write_sites(name, _code(name)).items():
            found[(name, qual)] = place
    for (name, qual), (line, form) in found.items():
        if (name, qual) not in listed:
            found_errors.append(f"{name}:{line}: {qual} writes a file ({form}) and no row of {DATA_MAP} lists it; add"
                          f" ('{name}', '{qual}') to the sites of the row for the file it writes, or a new row")
    for (name, qual), owners in listed.items():
        line, rid = owners[0]
        if len(owners) > 1:
            found_errors.append(f"{DATA_MAP}:{owners[1][0]}: rows {rid} and {owners[1][1]} both list ('{name}', '{qual}'); a"
                          " write site belongs to one row")
        if (name, qual) not in found:
            found_errors.append(f"{DATA_MAP}:{line}: row {rid} lists ('{name}', '{qual}'), which writes no file; follow the"
                          " rename or take the site out of the row")
    _check_data_map_page(found_errors)
    errors.extend(sorted(found_errors))


def _check_data_map_page(errors: list[str]) -> None:
    """docs/data-map.md equals what scripts/make_data_map.py prints from the data map. The printer runs isolated (python -I) and loads the table by path; a tree that
    tracks no printer is not held to a page."""
    names = tracked.files(ROOT)
    if DATA_MAP_PRINTER not in names:
        return
    run = subprocess.run([sys.executable, "-I", str(ROOT / DATA_MAP_PRINTER), "--print"], capture_output=True,
                         timeout=120, check=False)
    if run.returncode != 0:
        errors.append(f"{DATA_MAP_PRINTER}: failed: {run.stderr.decode(errors='replace').strip()[-200:]}")
    elif DATA_MAP_PAGE not in names:
        errors.append(f"{DATA_MAP_PAGE}: not tracked; run python {DATA_MAP_PRINTER} and git add it")
    elif (ROOT / DATA_MAP_PAGE).read_bytes() != run.stdout:
        errors.append(f"{DATA_MAP_PAGE}: differs from what {DATA_MAP_PRINTER} prints; run python {DATA_MAP_PRINTER}")


# The modules that decide what Knight trusts. Each one git tracks must be in pyproject.toml [tool.mypy] files.
SECURITY_MODULES = (
    "src/knight/records.py",
    "src/knight/addresses.py",
    "src/knight/failure.py",
    "src/knight/report.py",
    "src/knight/evidence.py",
    "src/knight/keystore.py",
    "src/knight/parsers.py",
    "src/knight/parsers",
    "src/knight/commit.py",
    "src/knight/reconcile.py",
"src/knight/anchor.py",
    "src/knight/trust.py",
    "src/knight/ranges.py",
    "src/knight/mac_ranges.py",
"src/knight/binding.py",
    "src/knight/frames.py",
    "src/knight/sandbox.py",
    "src/knight/parserchild.py",
    "src/knight/callback.py",
    "src/knight/sarif.py",
    "src/knight/defender.py",
    "src/knight/ci.py",
    "src/knight/queuestore.py",
    "src/knight/commitsvc.py",
    "src/knight/knightd.py",
    "src/knight/tokens.py",
    "src/knight/intake.py",
    "src/knight/admission.py",
    "src/knight/packed.py",
    "src/knight/control.py",
    "src/knight/pump.py",
    "src/knight/decide.py",
    "src/knight/sched.py",
    "src/knight/schedjournal.py",
    "src/knight/supply.py",
    "src/knight/observe.py",
    "src/knight/deadman.py",
    "src/knight/wire.py",
    "src/knight/events.py",
    "src/knight/eventlog.py",
    "src/knight/broker.py",
    "src/knight/bundle.py",
    "src/knight/vmstamp.py",
    "src/knight/artifacts.py",
)

# The rule families CI's ruff checks. A selector covers each code it is a prefix of.
RUFF_RULES = ("E4", "E7", "E9", "F", "B", "PLW1510")

# mypy keys that take files or checks out of the gate whatever their value, and the flags strict turns on, each with the
# value that undoes it. implicit_reexport and strict_optional are not flags strict sets, but undo it the same way.
MYPY_OFF = ("exclude", "ignore_errors", "disable_error_code")
MYPY_LOOSE = {
    "disallow_any_generics": False, "disallow_subclassing_any": False, "disallow_untyped_calls": False,
    "disallow_untyped_defs": False, "disallow_incomplete_defs": False, "check_untyped_defs": False,
    "disallow_untyped_decorators": False, "warn_redundant_casts": False, "warn_unused_ignores": False,
    "warn_return_any": False, "no_implicit_reexport": False, "implicit_reexport": True, "strict_equality": False,
    "extra_checks": False, "strict_optional": False,
}

# ruff keys that drop rules or files. Only tests may carry per-file ignores, and only Semgrep's planted cases are excluded.
RUFF_OFF = ("ignore", "extend-ignore", "exclude", "include")
RUFF_EXCLUDES = {"scripts/semgrep/knight.py"}


def check_quality_gates(errors: list[str]) -> None:
    """pyproject.toml names the rules ruff checks in CI, since ruff with none named runs defaults nobody chose,
    and holds every security module git tracks to strict typing under mypy (06-build-review)."""
    path = ROOT / "pyproject.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"pyproject.toml: cannot read it: {exc}")
        return
    table: object = doc
    for key in ("tool", "ruff", "lint"):
        table = table.get(key) if isinstance(table, dict) else None
    select = table.get("select") if isinstance(table, dict) else None
    if not isinstance(select, list) or not select or not all(isinstance(rule, str) and rule for rule in select):
        errors.append("pyproject.toml: [tool.ruff.lint] select must name the rules ruff checks in CI, as a list of rule codes; with none named ruff runs its defaults")
    else:
        missing = [code for code in RUFF_RULES if not any(rule == "ALL" or code.startswith(rule) for rule in select)]
        if missing:
            errors.append(f"pyproject.toml: [tool.ruff.lint] select leaves out {', '.join(missing)}; CI checks at least "
                          f"{', '.join(RUFF_RULES[:-1])} and {RUFF_RULES[-1]} (docs/research/06-build-review.md)")
    tool = doc.get("tool")
    _ruff_loosened(tool.get("ruff") if isinstance(tool, dict) else None, errors)
    mypy = tool.get("mypy") if isinstance(tool, dict) else None
    if not isinstance(mypy, dict):
        errors.append("pyproject.toml: [tool.mypy] is missing; it holds the security modules to strict typing in CI")
        return
    if mypy.get("strict") is not True:
        errors.append("pyproject.toml: [tool.mypy] strict must be true, so mypy holds the security modules to strict typing")
    if mypy.get("follow_imports") != "silent":
        errors.append('pyproject.toml: [tool.mypy] follow_imports must be "silent", so an imported module gives its types '
                      "and its own errors wait until it joins files")
    _mypy_loosened(mypy, errors)
    files = mypy.get("files")
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        errors.append("pyproject.toml: [tool.mypy] files must list the security modules mypy checks, as a list of paths")
        return
    # Read each entry as mypy does: ./src/x.py and src/x.py/ are src/x.py; an absolute /src/x.py is another path.
    # A folder entry covers every module under it, so src/knight covers src/knight/records.py.
    named = {PurePosixPath(f).as_posix() for f in files}
    names = tracked.files(ROOT)
    for path in SECURITY_MODULES:
        if any(e in (".", path) or path.startswith(e + "/") for e in named):
            continue
        if not (path in names or any(n.startswith(path + "/") for n in names)):
            continue
        errors.append(f"pyproject.toml: [tool.mypy] files leaves out {path}, a security module; "
                      "add it so mypy holds it to strict typing (docs/research/06-build-review.md)")


def _ruff_loosened(ruff: object, errors: list[str]) -> None:
    """An error for each ruff key that drops a rule, or a file outside tests, from what CI checks."""
    if not isinstance(ruff, dict):
        return
    lint = ruff.get("lint")
    for name, table in (("[tool.ruff]", ruff), ("[tool.ruff.lint]", lint if isinstance(lint, dict) else {})):
        for key in RUFF_OFF:
            if key in table:
                errors.append(f"pyproject.toml: {name} {key} takes rules or files out of what ruff checks in CI; remove it "
                              "(docs/research/06-build-review.md)")
        extra = table.get("extend-exclude")
        if extra is not None and (not isinstance(extra, list) or not set(extra) <= RUFF_EXCLUDES):
            errors.append(f"pyproject.toml: {name} extend-exclude may name only {', '.join(sorted(RUFF_EXCLUDES))}, "
                          "Semgrep's planted cases; anything else takes files out of what ruff checks in CI")
        for key in ("per-file-ignores", "extend-per-file-ignores"):
            ignores = table.get(key)
            if ignores is None:
                continue
            keys = list(ignores) if isinstance(ignores, dict) else [repr(ignores)]
            outside = [p for p in keys if not (p.startswith("tests/") and ".." not in p)]
            if outside:
                errors.append(f"pyproject.toml: {name} {key} {', '.join(outside)} reaches beyond tests/; only test files "
                              "may have rules ignored (docs/research/06-build-review.md)")


def _module_name(path: str) -> str:
    """src/knight/records.py gives knight.records, and src/knight/parsers gives knight.parsers."""
    return path.removeprefix("src/").removesuffix(".py").replace("/", ".")


def _override_touches(pattern: str, module: str) -> bool:
    """Whether a mypy override's module pattern reaches `module` or a module inside it, as mypy matches a.b.* to a.b."""
    if pattern == module or pattern.startswith(module + "."):
        return True
    if pattern.endswith(".*") and (module == pattern[:-2] or module.startswith(pattern[:-2] + ".")):
        return True
    return fnmatch.fnmatchcase(module, pattern.replace(".*", "*"))


def _mypy_loosened(mypy: dict, errors: list[str]) -> None:
    """An error for each mypy key that takes a file or a check out of the gate on the security modules."""
    for key in MYPY_OFF:
        if key in mypy:
            errors.append(f"pyproject.toml: [tool.mypy] {key} takes files or checks out of the mypy gate; remove it "
                          "(docs/research/06-build-review.md)")
    for key, loose in MYPY_LOOSE.items():
        if key in mypy and mypy[key] == loose:
            errors.append(f"pyproject.toml: [tool.mypy] {key} = {str(loose).lower()} undoes what strict turns on; "
                          "remove it (docs/research/06-build-review.md)")
    overrides = mypy.get("overrides", [])
    for entry in overrides if isinstance(overrides, list) else [overrides]:
        patterns = entry.get("module") if isinstance(entry, dict) else None
        patterns = [patterns] if isinstance(patterns, str) else patterns
        if not isinstance(patterns, list):
            errors.append("pyproject.toml: [tool.mypy] overrides has an entry with no module list, so nothing can say "
                          "which modules it loosens")
            continue
        touched = sorted({_module_name(path) for path in SECURITY_MODULES for p in patterns
                          if isinstance(p, str) and _override_touches(p, _module_name(path))})
        if touched:
            errors.append(f"pyproject.toml: [tool.mypy] overrides reaches {', '.join(touched)}, a security module; "
                          "it is held to the strict settings as they stand (docs/research/06-build-review.md)")


# catalog/sensors.yaml declares each sensor the Joust reads, and check_sensors ties every row to its lab
# service. The ceiling is the one a load test set: a row may hold less,
# never more, so a wider sensor needs a change to this file as well as to the catalog.
SENSORS_FILE = "catalog/sensors.yaml"
LAB_COMPOSE = "lab/compose.yaml"
SENSOR_KEYS = ("name", "status", "service", "dockerfile", "dockerfile_sha256", "image", "config", "config_sha256", "rules",
               "rules_sha256", "profiles", "network_mode", "cap_add", "volumes", "security_opt", "environment", "privileged",
               "docker_socket", "reads", "sends")
SENSOR_STATUSES = ("test_only",)
SENSOR_CAPS = frozenset({"BPF", "PERFMON", "SYS_RESOURCE", "SYS_PTRACE"})
SENSOR_MOUNTS = ("/proc:/host/proc:ro", "/sys/kernel/tracing:/sys/kernel/tracing:ro")
SENSOR_SECURITY_OPT = ["no-new-privileges:true", "apparmor=docker-default"]
# A sensor starts under the test only joust profile alone, which lab.up(joust=True) names only after it refuses a
# rootless daemon; under another profile as well, an up of that profile would start it with no such refusal.
SENSOR_PROFILES = ["joust"]
# The compose fields a sensor service must hold as its row does, the keys it may hold at all, and the fixed ones.
SENSOR_FIELDS = ("profiles", "network_mode", "cap_add", "volumes", "security_opt", "environment")
SENSOR_SERVICE_KEYS = frozenset({*SENSOR_FIELDS, "privileged", "build", "image", "pull_policy", "cap_drop", "mem_limit",
                                 "pids_limit", "restart", "logging", "healthcheck"})
# The healthcheck is held whole: healthy says only that Falco's process identifier (PID) 1 holds at least one bpf_link fd, not that every
# probe attached nor that events flow. `$$` is compose's escape for `$`. PID 1 stays Falco: init, entrypoint and
# command are off SENSOR_SERVICE_KEYS, and the image's CMD is held by the row's dockerfile_sha256.
SENSOR_HEALTHCHECK: dict[str, object] = {
    "test": ["CMD", "/bin/sh", "-c", "for f in /proc/1/fd/*; do case $$(readlink $$f) in anon_inode:bpf_link) exit 0;; "
             "esac; done; exit 1"],
    "interval": "5s", "timeout": "5s", "retries": 3, "start_period": "60s"}
SENSOR_FIXED: dict[str, object] = {"pull_policy": "build", "cap_drop": ["ALL"], "restart": "no", "logging": {"driver": "none"},
                                   "healthcheck": SENSOR_HEALTHCHECK}
# The Falco config keys that load a plugin or another config file; config.d is where the image's container plugin
# config sat. Each must be an empty list.
FALCO_PLUGIN_KEYS = ("load_plugins", "plugins", "config_files")
# The compose keys through which one service takes on another's settings, which docker compose config merges in
# before anything starts: the check reads each service as written, so a lab service declares its own.
LAB_INHERITS = {"extends": "another service's capabilities and host mounts",
                "volumes_from": "another service's mounts, the sensor's host binds among them"}
# Every lab service that is no sensor's holds only these keys, as the sensor holds only SENSOR_SERVICE_KEYS, so pid,
# ipc, network_mode, userns_mode, cgroup, devices, secrets, configs and the like fail; and it drops every capability and
# keeps no-new-privileges with AppArmor's and seccomp's defaults. Its volumes may be named volumes only. It
# may hold environment, tmpfs and user too, for the infra profile's
# third-party targets (lab/infra/README.md), each under its rule below.
LAB_SERVICE_KEYS = frozenset({"image", "build", "pull_policy", "command", "profiles", "networks", "depends_on", "sysctls",
                              "read_only", "cap_drop", "security_opt", "mem_limit", "pids_limit", "restart", "healthcheck",
                              "volumes", "logging", "environment", "tmpfs", "user"})
LAB_SERVICE_FIXED: dict[str, object] = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}
# A lab service's environment is a mapping of names to text with no dollar sign: compose fills `$NAME` and `${NAME}`
# from the host's environment and its .env file, and a lab target may read its own (the 8.2.6 Grafana's traversal reads
# /proc/self/environ), so no value may name the host's.
LAB_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
LAB_ENV_RULE = ("a lab service's environment maps names of capitals, digits and underscores to text with no dollar "
                "sign, since compose fills $NAME and ${NAME} from the host's environment")
# The words a lab service's environment name or value may hold only in one of the lab's fixed test credentials: those
# of KEY_WORDS, and `PASS`, `PWD` and `COOKIE` beside them, each found inside a longer word too, since a secret's name
# or flag is often no whole word of its own: `PGPASSWORD`, `MYSQL_PWD`, `REDIS_PASS`, Erlang's `-setcookie`.
LAB_SECRET_WORDS = KEY_WORDS | {"PASS", "PWD", "COOKIE"}
# The lab's own fixed test credentials: the only environment entries whose name or value holds a word of
# LAB_SECRET_WORDS, each on its own service alone, and only while LAB_CREDENTIALS_README's table names it in its
# service's row beside its value, each in backticks. Each is a lab word, never a real secret; the
# CouchDB node's flags carry its cookie, the weakness the lab is for.
LAB_CREDENTIALS = {"grafana-kev": ("GF_SECURITY_ADMIN_PASSWORD",), "couchdb": ("COUCHDB_PASSWORD", "ERL_FLAGS")}
LAB_CREDENTIALS_README = "lab/infra/README.md"
LAB_CREDENTIALS_RULE = (f"no environment name or value of a lab service holds a word of LAB_SECRET_WORDS but the lab's "
                        f"fixed test credentials, each on its own service and named in its service's row of "
                        f"{LAB_CREDENTIALS_README}'s table beside its value")
# Compose fills `$NAME` and `${NAME}` wherever they stand in the file, so no string of a lab service, past its
# environment, tmpfs and user, which refuse one under their own rules, holds a dollar sign: a lab target reads its own
# command line and mounts as it reads its environment.
LAB_DOLLAR_RULE = ("a lab service holds no dollar sign in any string, since compose fills $NAME and ${NAME} from the "
                   "host's environment and its .env file wherever they stand")
# A lab service's tmpfs entry is a path inside the container, so it names no host path, with size and mode alone, each
# at most once: no option that lets it execute or changes its owner.
LAB_TMPFS_OPTIONS = {"size": re.compile(r"[0-9]+[kmg]?"), "mode": re.compile(r"[0-7]{3,4}")}
LAB_TMPFS_RULE = ("a lab service's tmpfs entry is an absolute container path with size and mode alone and no dollar sign")
# A lab service's user is a numeric uid:gid, neither of them 0, so it never runs as root where its image would not.
LAB_USER = re.compile(r"([0-9]+):([0-9]+)")
LAB_USER_RULE = "a lab service's user is a numeric uid:gid, neither of them 0"
# The one network_mode a lab service may hold, with no networks key beside it: it joins no network at all, the default
# one compose makes included (the https filler reads its input and writes a volume alone).
LAB_OFFLINE = "none"
# The one lab service that sets logging, and the one value it holds there. The account seeder
# prints its two accounts once on its standard output, which Docker's default json-file driver would also keep in a
# file on the Docker host until the container is removed. A sensor's logging is held by SENSOR_FIXED instead.
LAB_LOGGING_SERVICE = "accounts"
LAB_LOGGING: dict[str, object] = {"driver": "none"}
LAB_LOGGING_RULE = ("only the accounts service holds logging, and only as {driver: none}, so the seeder's lines reach "
                    "no log file on the Docker host")
# The lab's one network, exactly as lab/compose.yaml declares it: internal, so no lab service has a route off the lab,
# and named knight-lab, the network lane containers join. Every lab service names it and no other, so none joins the
# host's network, a second network, or the default network compose makes for a service that names none.
LAB_NETWORKS: dict[str, object] = {"lab": {"name": "knight-lab", "internal": True}}
LAB_NETWORK_RULE = "the lab holds one network, lab, named knight-lab and internal"
# Another lab service builds from a folder under lab/: a string, or a mapping of context and dockerfile alone, each a
# relative path of plain names, so no .., no absolute path, no home, variable or URL, and none of build's other keys
# (network, privileged, ssh, secrets, additional_contexts, dockerfile_inline and the like).
LAB_BUILD_KEYS = frozenset({"context", "dockerfile"})
LAB_BUILD_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
LAB_BUILD_RULE = ("a lab service builds from a folder under lab/, a relative path with no .. in it, named as a string "
                  "or as a mapping of context and dockerfile alone")
# The IPv6 override lab.up names after LAB_COMPOSE (src/knight/lab.py ipv6_file), which compose merges over the lab
# before anything starts. It is held to the shape it has, so no setting refused above reaches a lab service through it:
# each service is one LAB_COMPOSE declares and gives its lab network an address and nothing else, and the lab network
# gains its IPv6 settings alone.
LAB_IPV6 = "lab/compose.ipv6.yaml"
LAB_IPV6_ADDRESSES = frozenset({"ipv4_address", "ipv6_address"})
LAB_IPV6_NETWORK_KEYS = frozenset({"internal", "enable_ipv6", "ipam"})
LAB_IPV6_IPAM_KEYS = frozenset({"subnet", "ip_range", "gateway"})
LAB_IPV6_RULE = ("the IPv6 override gives a lab service an address on lab and nothing else, and the lab network only "
                 "internal true, enable_ipv6 true and an ipam config of subnet, ip_range and gateway")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
HOST_PATH = ("/", ".", "~", "$")


@lru_cache(maxsize=8)
def _composed(text: str) -> yaml.Node | None:
    """The YAML nodes of `text`, which no caller changes. A row of the sensors file asks for a line some twenty times."""
    return yaml.compose(text, Loader=yaml.SafeLoader)


def _node_line(text: str, *path: str | int) -> int:
    """The line of the YAML node at `path` in `text`, a mapping entry by its key's line, or of the deepest part of
    the path that exists; 1 when the text does not compose."""
    try:
        node = _composed(text)
    except yaml.YAMLError:
        return 1
    line = 1
    for step in path:
        found = None
        if isinstance(node, yaml.MappingNode) and isinstance(step, str):
            for key, value in node.value:
                if isinstance(key, yaml.ScalarNode) and key.value == step:
                    found, line = value, key.start_mark.line + 1
                    break
        elif isinstance(node, yaml.SequenceNode) and isinstance(step, int) and step < len(node.value):
            found = node.value[step]
            line = found.start_mark.line + 1
        if found is None:
            break
        node = found
    return line


def _host_mount(entry: object) -> str | None:
    """A compose volume entry that binds a host path, as written, or None for a named or anonymous volume. A shape
    compose would not take is reported as it stands."""
    if isinstance(entry, str):
        source, sep, _ = entry.partition(":")
        return entry if sep and source.startswith(HOST_PATH) else None
    if isinstance(entry, dict):
        source = entry.get("source")
        if entry.get("type") == "bind" or (isinstance(source, str) and source.startswith(HOST_PATH)):
            return str(source)
        return None
    return repr(entry)


def _sensor_row_problems(row: dict[str, object]) -> list[tuple[str, str]]:
    """Each (key, problem) of a row whose keys are SENSOR_KEYS: a value of the wrong kind, or past the ceiling."""
    found: list[tuple[str, str]] = []
    for key in ("name", "service", "dockerfile", "image", "config", "rules", "reads", "sends"):
        if not isinstance(row[key], str) or not row[key]:
            found.append((key, f"{key} must be a non-empty string"))
    if row["status"] not in SENSOR_STATUSES:
        found.append(("status", f"status must be one of {', '.join(SENSOR_STATUSES)}"))
    for key in ("dockerfile_sha256", "config_sha256", "rules_sha256"):
        if not isinstance(row[key], str) or not SHA256_HEX.fullmatch(row[key]):
            found.append((key, f"{key} must be a SHA-256 in lower case hex"))
    if row["profiles"] != SENSOR_PROFILES:
        found.append(("profiles", f"profiles is {row['profiles']!r}; a sensor starts under {SENSOR_PROFILES!r} alone, so "
                                  "neither a plain lab up nor another profile's up starts it"))
    if row["network_mode"] != "none":
        found.append(("network_mode", f"network_mode is {row['network_mode']!r}; a sensor has no network (none)"))
    caps = row["cap_add"]
    if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
        found.append(("cap_add", "cap_add must be a list of capability names"))
    else:
        beyond = [c for c in caps if c not in SENSOR_CAPS]
        if beyond:
            found.append(("cap_add", f"cap_add holds {', '.join(beyond)}, beyond the load test's set {', '.join(sorted(SENSOR_CAPS))}"))
    mounts = row["volumes"]
    if not isinstance(mounts, list):
        found.append(("volumes", "volumes must be a list of host mounts"))
    else:
        beyond = [str(m) for m in mounts if m not in SENSOR_MOUNTS]
        if beyond:
            found.append(("volumes", f"volumes holds {', '.join(beyond)}, beyond the load test's read only mounts {', '.join(SENSOR_MOUNTS)}"))
    if row["security_opt"] != SENSOR_SECURITY_OPT:
        found.append(("security_opt", f"security_opt is {row['security_opt']!r}; a sensor runs with exactly {SENSOR_SECURITY_OPT!r}"))
    environment = row["environment"]
    if not isinstance(environment, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in environment.items()):
        found.append(("environment", "environment must map names to strings"))
    if row["privileged"] is not False:
        found.append(("privileged", "privileged must be false; no sensor runs privileged"))
    if row["docker_socket"] is not False:
        found.append(("docker_socket", "docker_socket must be false; no sensor mounts a container socket"))
    return found


def _dockerfile_bases(text: str) -> list[tuple[int, str]]:
    """Each FROM line's base image with its line, past any --platform style flag."""
    bases = []
    for n, line in enumerate(text.splitlines(), 1):
        words = line.split()
        if words and words[0].upper() == "FROM":
            ref = next((w for w in words[1:] if not w.startswith("--")), "")
            bases.append((n, ref))
    return bases


def _check_sensor_files(errors: list[str], row: dict[str, object], text: str, i: int, names: tuple[str, ...]) -> None:
    """The row's Dockerfile builds from its image alone; the Dockerfile, the config and the rules each hash as the row
    says, so a RUN, COPY or CMD that loads a plugin or another config needs a catalog change too; and the config loads
    no plugin."""
    name = row["name"]
    dockerfile, image = str(row["dockerfile"]), row["image"]
    if dockerfile not in names:
        errors.append(f"{SENSORS_FILE}:{_node_line(text, 'sensors', i, 'dockerfile')}: {dockerfile}: missing or not tracked")
    else:
        bases = _dockerfile_bases((ROOT / dockerfile).read_text(encoding="utf-8"))
        if not bases:
            errors.append(f"{dockerfile}:1: no FROM line; {SENSORS_FILE} names {image} as {name}'s base")
        for n, ref in bases:
            if ref != image:
                errors.append(f"{dockerfile}:{n}: the base image is {ref}, but {SENSORS_FILE} names {image} for {name}; "
                              "a sensor builds from the one base its row names")
    for file_key, hash_key in (("dockerfile", "dockerfile_sha256"), ("config", "config_sha256"), ("rules", "rules_sha256")):
        path = str(row[file_key])
        where = f"{SENSORS_FILE}:{_node_line(text, 'sensors', i, hash_key)}"
        if path not in names:
            if file_key == "dockerfile":
                continue  # reported above
            errors.append(f"{where}: {path}: missing or not tracked")
            continue
        digest = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
        if digest != row[hash_key]:
            errors.append(f"{where}: {hash_key} is {row[hash_key]}, but {path} hashes to {digest}; a change to "
                          f"{name}'s {file_key} needs its row moved here too, where a reviewer sees it")
    config = str(row["config"])
    if config in names:
        config_text = (ROOT / config).read_text(encoding="utf-8")
        try:
            settings = yaml.safe_load(config_text)
        except yaml.YAMLError as exc:
            errors.append(f"{config}:1: cannot read it: {exc}")
            return
        for key in FALCO_PLUGIN_KEYS:
            value = settings.get(key) if isinstance(settings, dict) else None
            if value != []:
                errors.append(f"{config}:{_node_line(config_text, key)}: {key} is {value!r}; the lab's Falco loads no "
                              "plugin and no other config file, so it must be []")


def _check_sensor_service(errors: list[str], row: dict[str, object], service: object, ctext: str) -> None:
    """The compose service holds what its row declares, the fixed settings, and no other key."""
    name = str(row["service"])
    line = _node_line(ctext, "services", name)
    where = f"{LAB_COMPOSE}:{line}: service {name}"
    if not isinstance(service, dict):
        errors.append(f"{SENSORS_FILE}: sensor {row['name']} names service {name}, which {LAB_COMPOSE} does not hold")
        return
    for key in sorted(set(map(str, service)) - SENSOR_SERVICE_KEYS):
        errors.append(f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, key)}: service {name} sets {key}, which a "
                      f"sensor service may not hold; it holds only {', '.join(sorted(SENSOR_SERVICE_KEYS))}")
    for key in SENSOR_FIELDS:
        if service.get(key) != row[key]:
            errors.append(f"{where} {key} is {service.get(key)!r}, but its row in {SENSORS_FILE} says {row[key]!r}")
    if service.get("privileged", False) != row["privileged"]:
        errors.append(f"{where} privileged is {service.get('privileged')!r}, but its row in {SENSORS_FILE} says {row['privileged']!r}")
    for key, want in SENSOR_FIXED.items():
        if service.get(key) != want:
            errors.append(f"{where} {key} is {service.get(key)!r}; a sensor service holds {want!r}")
    if service.get("profiles") != SENSOR_PROFILES:
        errors.append(f"{where} profiles is {service.get('profiles')!r}; a sensor service starts under "
                      f"{SENSOR_PROFILES!r} alone")
    for key in ("mem_limit", "pids_limit"):
        if key not in service:
            errors.append(f"{where} has no {key}; a sensor service is held to a memory and a process limit")
    build = service.get("build")
    if not isinstance(build, str) or f"lab/{build}/Dockerfile" != row["dockerfile"]:
        errors.append(f"{where} build is {build!r}, but its row in {SENSORS_FILE} names {row['dockerfile']}")


def _check_lab_top_level(errors: list[str], compose: dict[str, object], ctext: str) -> set[str]:
    """The top level networks are exactly LAB_NETWORKS; no top level volume of the lab sets driver_opts, which can
    bind a host path into any service that names the volume; and no top level secret or config is read from a host
    file. Returns the names of the networks the file declares, which bound the ones a service may join."""
    networks = compose.get("networks")
    if not isinstance(networks, dict):
        errors.append(f"{LAB_COMPOSE}:{_node_line(ctext, 'networks')}: top level networks is {networks!r}; {LAB_NETWORK_RULE}")
        networks = {}
    for entry, spec in networks.items():
        at = f"{LAB_COMPOSE}:{_node_line(ctext, 'networks', str(entry))}: top level network {entry}"
        want = LAB_NETWORKS.get(str(entry))
        if want is None:
            errors.append(f"{at} is not the lab's; {LAB_NETWORK_RULE}, so no service joins another")
        elif spec != want:
            errors.append(f"{at} is {spec!r}; it must be exactly {want!r}: {LAB_NETWORK_RULE}")
    for entry in sorted(set(LAB_NETWORKS) - set(map(str, networks))):
        errors.append(f"{LAB_COMPOSE}:{_node_line(ctext, 'networks')}: top level networks has no network {entry}; {LAB_NETWORK_RULE}")
    for kind in ("volumes", "secrets", "configs"):
        entries = compose.get(kind)
        if entries is None:
            continue
        if not isinstance(entries, dict):
            errors.append(f"{LAB_COMPOSE}:{_node_line(ctext, kind)}: top level {kind} is not a map")
            continue
        for entry, spec in entries.items():
            at = f"{LAB_COMPOSE}:{_node_line(ctext, kind, str(entry))}: top level {kind} entry {entry}"
            if not isinstance(spec, dict):
                continue
            if kind == "volumes" and "driver_opts" in spec:
                errors.append(f"{at} sets driver_opts {spec['driver_opts']!r}, which can bind a host path into a lab "
                              "service; a lab volume is a plain named volume")
            if kind != "volumes" and "file" in spec:
                errors.append(f"{at} reads the host file {spec['file']}; no lab {kind[:-1]} comes from a host file")
    return set(map(str, networks))


def _ipv6_ipam(ipam: object) -> bool:
    """`ipam` is a config list alone, each entry a mapping of LAB_IPV6_IPAM_KEYS to strings: no driver, no options."""
    if not isinstance(ipam, dict) or set(map(str, ipam)) != {"config"} or not isinstance(ipam["config"], list):
        return False
    return all(isinstance(entry, dict) and set(map(str, entry)) <= LAB_IPV6_IPAM_KEYS
               and all(isinstance(value, str) for value in entry.values()) for entry in ipam["config"])


def _check_lab_ipv6(errors: list[str], names: tuple[str, ...], services: dict[object, object]) -> None:
    """LAB_IPV6 holds only services and networks; each service is one LAB_COMPOSE declares and holds only networks:
    {lab: {ipv4_address and or ipv6_address}}; and its one network, lab, holds only LAB_IPV6_NETWORK_KEYS, internal and
    enable_ipv6 true and ipam a config of addresses."""
    if LAB_IPV6 not in names:
        errors.append(f"{LAB_IPV6}: missing or not tracked; lab.up names it after {LAB_COMPOSE}, so the lab does not "
                      "start without it")
        return
    otext = (ROOT / LAB_IPV6).read_text(encoding="utf-8")
    try:
        doc = yaml.safe_load(otext)
    except yaml.YAMLError as exc:
        errors.append(f"{LAB_IPV6}:1: cannot read it: {exc}")
        return
    if not isinstance(doc, dict):
        errors.append(f"{LAB_IPV6}:1: holds no map; {LAB_IPV6_RULE}")
        return
    for key in sorted(set(map(str, doc)) - {"services", "networks"}):
        errors.append(f"{LAB_IPV6}:{_node_line(otext, key)}: sets {key}; {LAB_IPV6_RULE}")
    for kind in ("services", "networks"):
        if not isinstance(doc.get(kind) or {}, dict):
            errors.append(f"{LAB_IPV6}:{_node_line(otext, kind)}: {kind} is not a map; {LAB_IPV6_RULE}")
    over = doc.get("services") or {}
    for name, spec in over.items() if isinstance(over, dict) else ():
        at = f"{LAB_IPV6}:{_node_line(otext, 'services', str(name))}: service {name}"
        if name not in services:
            errors.append(f"{at} is not one {LAB_COMPOSE} holds; {LAB_IPV6_RULE}")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{at} is {spec!r}; {LAB_IPV6_RULE}")
            continue
        for key in sorted(set(map(str, spec)) - {"networks"}):
            errors.append(f"{LAB_IPV6}:{_node_line(otext, 'services', str(name), key)}: service {name} sets {key}; {LAB_IPV6_RULE}")
        if "networks" not in spec:
            continue
        joined = spec["networks"]
        at = f"{LAB_IPV6}:{_node_line(otext, 'services', str(name), 'networks')}: service {name}"
        if not isinstance(joined, dict):
            errors.append(f"{at} networks is {joined!r}; {LAB_IPV6_RULE}")
            continue
        for network in sorted(set(map(str, joined)) - {"lab"}):
            errors.append(f"{at} joins network {network}; {LAB_IPV6_RULE}")
        if "lab" not in joined:
            continue
        address = joined["lab"]
        if not isinstance(address, dict) or not address:
            errors.append(f"{at} gives lab {address!r}; {LAB_IPV6_RULE}")
            continue
        # Each key is held to the two addresses first, whatever its value, so a key with a list or a number is refused
        # by name here and not only for its value.
        for key, value in sorted(address.items(), key=lambda item: str(item[0])):
            if str(key) not in LAB_IPV6_ADDRESSES:
                errors.append(f"{at} gives lab {key}; {LAB_IPV6_RULE}")
            elif not isinstance(value, str):
                errors.append(f"{at} gives lab {key} {value!r}; {LAB_IPV6_RULE}")
    networks = doc.get("networks") or {}
    for entry, spec in networks.items() if isinstance(networks, dict) else ():
        at = f"{LAB_IPV6}:{_node_line(otext, 'networks', str(entry))}: network {entry}"
        if entry != "lab":
            errors.append(f"{at} is not the lab's; {LAB_IPV6_RULE}")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{at} is {spec!r}; {LAB_IPV6_RULE}")
            continue
        for key in sorted(set(map(str, spec)) - LAB_IPV6_NETWORK_KEYS):
            errors.append(f"{at} sets {key}; {LAB_IPV6_RULE}")
        for key in ("internal", "enable_ipv6"):
            if key in spec and spec[key] is not True:
                errors.append(f"{at} {key} is {spec[key]!r}; {LAB_IPV6_RULE}")
        if "ipam" in spec and not _ipv6_ipam(spec["ipam"]):
            errors.append(f"{at} ipam is {spec['ipam']!r}; {LAB_IPV6_RULE}")


def check_sensors(errors: list[str]) -> None:
    """catalog/sensors.yaml holds one top-level key, `sensors`, a list of rows of SENSOR_KEYS within the load test's
    ceiling; each row's lab service, Dockerfile, config and rule match it; the config loads no plugin; and no other
    lab service holds a key past LAB_SERVICE_KEYS (a capability, privileged, the host's namespaces, a device, extends
    or volumes_from among them), loosens LAB_SERVICE_FIXED, sets logging past LAB_LOGGING_RULE, mounts a host path, joins a network the file does not
    declare or none, or builds from anything but a folder under lab/; the compose file includes no other, declares
    exactly the one internal lab network and binds no host path through a top level volume, secret or config; and its
    IPv6 override, which compose merges over it, gives the lab's services addresses and the lab network its IPv6
    settings and nothing else (decision 7)."""
    names = tracked.files(ROOT)
    for need in (SENSORS_FILE, LAB_COMPOSE):
        if need not in names:
            errors.append(f"{need}: missing or not tracked; check_sensors holds the lab's sensors to {SENSORS_FILE}")
            return
    text = (ROOT / SENSORS_FILE).read_text(encoding="utf-8")
    ctext = (ROOT / LAB_COMPOSE).read_text(encoding="utf-8")
    try:
        doc = yaml.safe_load(text)
        compose = yaml.safe_load(ctext)
    except yaml.YAMLError as exc:
        errors.append(f"{SENSORS_FILE}: cannot read it or {LAB_COMPOSE}: {exc}")
        return
    rows = doc.get("sensors") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or set(doc) != {"sensors"} or not isinstance(rows, list) or not rows:
        held = sorted(map(str, doc)) if isinstance(doc, dict) else type(doc).__name__
        errors.append(f"{SENSORS_FILE}:1: holds one top-level key, sensors, a non-empty list of rows; it holds {held}")
        return
    services = compose.get("services") if isinstance(compose, dict) else None
    if not isinstance(services, dict):
        errors.append(f"{LAB_COMPOSE}:1: holds no services map")
        return
    if "include" in compose:
        errors.append(f"{LAB_COMPOSE}:{_node_line(ctext, 'include')}: sets include; this check reads the lab from "
                      f"{LAB_COMPOSE} whole and {LAB_IPV6}, which compose merges over it, and an included file's "
                      "services would go unchecked")
    declared = _check_lab_top_level(errors, compose, ctext)
    _check_lab_ipv6(errors, names, services)
    # A row's own service is held to the row, even when the row is malformed and so fails on its own.
    held_by_rows = {row["service"] for row in rows if isinstance(row, dict) and isinstance(row.get("service"), str)}
    for i, row in enumerate(rows):
        start = f"{SENSORS_FILE}:{_node_line(text, 'sensors', i)}"
        if not isinstance(row, dict) or set(map(str, row)) != set(SENSOR_KEYS):
            keys = set(map(str, row)) if isinstance(row, dict) else set()
            missing, extra = sorted(set(SENSOR_KEYS) - keys), sorted(keys - set(SENSOR_KEYS))
            errors.append(f"{start}: a sensor row holds exactly the keys {', '.join(SENSOR_KEYS)}; "
                          f"this one lacks {missing} and has {extra} besides")
            continue
        problems = _sensor_row_problems(row)
        errors.extend(f"{SENSORS_FILE}:{_node_line(text, 'sensors', i, key)}: sensor {row['name']}: {why}" for key, why in problems)
        if any(key in ("name", "service", "dockerfile", "image", "config", "rules") for key, _ in problems):
            continue
        _check_sensor_files(errors, row, text, i, names)
        _check_sensor_service(errors, row, services.get(row["service"]), ctext)
    for name, service in services.items():
        if name in held_by_rows or not isinstance(service, dict):
            continue
        _check_lab_service(errors, str(name), service, ctext, declared)


def _lab_folder(value: object) -> bool:
    """`value` is a relative path of plain names, so it stays under the folder it is read from."""
    return isinstance(value, str) and all(LAB_BUILD_PART.fullmatch(part) for part in value.split("/"))


def _check_lab_build(errors: list[str], at: str, build: object) -> None:
    """Another lab service's build names a folder under lab/, as a string or as context and dockerfile alone."""
    if not isinstance(build, dict):
        if not _lab_folder(build):
            errors.append(f"{at} build is {build!r}; {LAB_BUILD_RULE}")
        return
    for key in sorted(set(map(str, build)) - LAB_BUILD_KEYS):
        errors.append(f"{at} build sets {key}; {LAB_BUILD_RULE}")
    if "context" not in build:
        errors.append(f"{at} build names no context; {LAB_BUILD_RULE}")
    for key in sorted(LAB_BUILD_KEYS & set(map(str, build))):
        if not _lab_folder(build[key]):
            errors.append(f"{at} build {key} is {build[key]!r}; {LAB_BUILD_RULE}")


def _check_lab_environment(errors: list[str], at: str, name: str, environment: object) -> None:
    """LAB_ENV_RULE and LAB_CREDENTIALS_RULE: names of capitals, digits and underscores, text values with no dollar
    sign, and a word of LAB_SECRET_WORDS, inside a longer word too, in a name or a value only in one of the service's
    own fixed test credentials, named in its service's row of LAB_CREDENTIALS_README's table beside its value."""
    if not isinstance(environment, dict):
        errors.append(f"{at} holds environment {environment!r}; {LAB_ENV_RULE}")
        return
    readme: list[str] | None = None
    for key, value in environment.items():
        if not isinstance(key, str) or not LAB_ENV_NAME.fullmatch(key) or not isinstance(value, str):
            errors.append(f"{at} environment {key!r} holds {value!r}; {LAB_ENV_RULE}")
            continue
        if "$" in value:
            errors.append(f"{at} environment {key} holds a dollar sign; {LAB_ENV_RULE}")
            continue
        words = re.split(r"[^A-Z0-9]+", f"{key} {value}".upper())
        secret = {found for found in LAB_SECRET_WORDS if any(found in word for word in words)}
        if not secret:
            continue
        if key not in LAB_CREDENTIALS.get(name, ()):
            errors.append(f"{at} environment {key} holds {', '.join(sorted(secret))}; {LAB_CREDENTIALS_RULE}")
            continue
        if readme is None:
            path = ROOT / LAB_CREDENTIALS_README
            readme = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
        if f"| {name} | `{key}` | `{value}` |" not in readme:
            errors.append(f"{at} environment {key} is a lab test credential that {LAB_CREDENTIALS_README}'s table does not "
                          f"name in its {name} row beside its value; {LAB_CREDENTIALS_RULE}")


def _lab_tmpfs_entry(entry: object) -> bool:
    """Whether a tmpfs entry is LAB_TMPFS_RULE's: an absolute container path with no empty, . or .. part, then size and
    mode alone, each at most once, and no dollar sign anywhere (LAB_DOLLAR_RULE)."""
    if not isinstance(entry, str) or "$" in entry:
        return False
    path, _, options = entry.partition(":")
    if not path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")[1:]):
        return False
    seen: set[str] = set()
    for option in options.split(",") if options else []:
        key, eq, value = option.partition("=")
        if not eq or key in seen or key not in LAB_TMPFS_OPTIONS or not LAB_TMPFS_OPTIONS[key].fullmatch(value):
            return False
        seen.add(key)
    return True


def _lab_dollars(node: object, where: str) -> list[str]:
    """Each place in `node` where a string holds a dollar sign: `where`, then the keys and list indexes that lead there."""
    if isinstance(node, str):
        return [where] if "$" in node else []
    if isinstance(node, dict):
        return [found for key, value in node.items() for found in _lab_dollars(value, f"{where} {key}")]
    if isinstance(node, list):
        return [found for n, value in enumerate(node) for found in _lab_dollars(value, f"{where}[{n}]")]
    return []


def _check_lab_dollars(errors: list[str], ctext: str, name: str, service: dict[str, object]) -> None:
    """LAB_DOLLAR_RULE on every key of a lab service but environment, tmpfs and user, each of which refuses a dollar sign
    under its own rule."""
    for key, value in service.items():
        if key in ("environment", "tmpfs", "user"):
            continue
        for where in _lab_dollars(value, str(key)):
            errors.append(f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, str(key))}: service {name} {where} holds a "
                          f"dollar sign; {LAB_DOLLAR_RULE}")


def _check_lab_service(errors: list[str], name: str, service: dict[str, object], ctext: str, declared: set[str]) -> None:
    """A lab service that is no sensor's holds only LAB_SERVICE_KEYS, the fixed values of LAB_SERVICE_FIXED, logging
    only as LAB_LOGGING_RULE allows, environment, tmpfs and user only as LAB_ENV_RULE, LAB_CREDENTIALS_RULE,
    LAB_TMPFS_RULE and LAB_USER_RULE allow, no dollar sign in any other string (LAB_DOLLAR_RULE), no host mount, and
    networks the top level declares, at least one, or else network_mode LAB_OFFLINE and no networks key; its build
    names a folder under lab/."""
    where = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name)}: service {name}"
    offline = service.get("network_mode") == LAB_OFFLINE and "networks" not in service
    for key in map(str, service):
        if key in LAB_SERVICE_KEYS or (key == "network_mode" and offline):
            continue
        at = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, key)}: service {name}"
        if key == "cap_add":
            errors.append(f"{at} holds cap_add {service['cap_add']!r}; only a sensor declared in {SENSORS_FILE} may add a capability")
        elif key == "privileged":
            errors.append(f"{at} sets privileged; no lab service holds that key, so none runs privileged")
        elif key in LAB_INHERITS:
            errors.append(f"{at} sets {key}, which would bring in {LAB_INHERITS[key]} unseen by this check; "
                          "a lab service declares its own")
        else:
            errors.append(f"{at} sets {key}, which a lab service may not hold; it holds only {', '.join(sorted(LAB_SERVICE_KEYS))}")
    for key, want in LAB_SERVICE_FIXED.items():
        if service.get(key) != want:
            errors.append(f"{where} {key} is {service.get(key)!r}; a lab service holds exactly {want!r}")
    if "logging" in service and (name != LAB_LOGGING_SERVICE or service["logging"] != LAB_LOGGING):
        at = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, 'logging')}: service {name}"
        errors.append(f"{at} holds logging {service['logging']!r}; {LAB_LOGGING_RULE}")
    volumes = service.get("volumes") or []
    for entry in volumes if isinstance(volumes, list) else [volumes]:
        source = _host_mount(entry)
        if source is not None:
            errors.append(f"{where} mounts {source} from the host; only a sensor declared in {SENSORS_FILE} may hold a host mount")
    networks = service.get("networks")
    at = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, 'networks')}: service {name}"
    if offline:
        pass
    elif not networks or not isinstance(networks, (list, dict)):
        errors.append(f"{at} holds networks {networks!r}; compose joins a service that names none to a default network "
                      f"that is not internal, so a lab service names lab: {LAB_NETWORK_RULE}")
    else:
        for joined in map(str, networks):
            if joined not in declared:
                errors.append(f"{at} joins network {joined}, which the top level networks do not declare; {LAB_NETWORK_RULE}")
    if "build" in service:
        _check_lab_build(errors, f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, 'build')}: service {name}", service["build"])
    _check_lab_dollars(errors, ctext, name, service)
    if "environment" in service:
        at = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, 'environment')}: service {name}"
        _check_lab_environment(errors, at, name, service["environment"])
    if "tmpfs" in service:
        at = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, 'tmpfs')}: service {name}"
        tmpfs = service["tmpfs"]
        for entry in tmpfs if isinstance(tmpfs, list) else [tmpfs]:
            if not _lab_tmpfs_entry(entry):
                errors.append(f"{at} holds tmpfs entry {entry!r}; {LAB_TMPFS_RULE}")
    if "user" in service:
        at = f"{LAB_COMPOSE}:{_node_line(ctext, 'services', name, 'user')}: service {name}"
        user = service["user"]
        ids = LAB_USER.fullmatch(user) if isinstance(user, str) else None
        if ids is None or 0 in (int(ids.group(1)), int(ids.group(2))):
            errors.append(f"{at} holds user {user!r}; {LAB_USER_RULE}")


# Stands for every merge key of a mapping, so that a quoted "<<", which is a plain text key, is another.
MERGE = object()


def _keys_twice(text: str) -> list[tuple[int, str, int]]:
    """Each key of the YAML `text` that its mapping already holds: its line, the key and the line of the one before it.
    Two keys are one when PyYAML reads them as one value, so "a" and a are, and yes and on. A key taken in by a merge
    (<<) and written again is no doubled key: it is what a merge is for."""
    found: list[tuple[int, str, int]] = []
    loader = yaml.SafeLoader(text)
    try:
        while loader.check_node():
            left, seen = [loader.get_node()], set()
            while left:
                node = left.pop()
                if id(node) in seen:  # an alias, which can also stand inside the node it names
                    continue
                seen.add(id(node))
                if isinstance(node, yaml.SequenceNode):
                    left.extend(node.value)
                if not isinstance(node, yaml.MappingNode):
                    continue
                lines: dict[object, int] = {}
                for key_node, value in node.value:
                    left += [key_node, value]
                    if not isinstance(key_node, yaml.ScalarNode):  # PyYAML refuses a list or a mapping as a key
                        continue
                    line = key_node.start_mark.line + 1
                    if key_node.tag == "tag:yaml.org,2002:merge":
                        key: object = MERGE
                    elif key_node.tag == "tag:yaml.org,2002:value":  # a bare =, which PyYAML takes as its text
                        key = key_node.value
                    else:
                        key = loader.construct_object(key_node)
                    if not isinstance(key, Hashable):  # a text tagged as a list, which PyYAML refuses as a key
                        continue
                    if key in lines:
                        found.append((line, "<<" if key is MERGE else repr(key_node.value), lines[key]))
                    lines[key] = line
    finally:
        loader.dispose()
    return sorted(found)


def check_yaml_keys(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every YAML file git tracks writes each key once in its mapping. YAML asks for that, and PyYAML keeps the last of
    two and says nothing, so a reviewer could read one value of a shipped table and Knight use the other."""
    source = tree or facts.Tree(ROOT)
    for name in source.names():
        if not name.lower().endswith((".yaml", ".yml")):
            continue
        try:
            doubled = _keys_twice(source.read(name))
        except (OSError, ValueError, yaml.YAMLError) as exc:
            errors.append(f"{name}: cannot be read as YAML: {exc}")
            continue
        for line, key, first in doubled:
            if key == "<<":
                errors.append(f"{name}:{line}: a merge key (<<) stands on line {first} of the same mapping; YAML allows one, so write one "
                              "with a list: <<: [*a, *b]")
                continue
            errors.append(f"{name}:{line}: the key {key} stands on line {first} of the same mapping; a YAML library keeps the last and "
                          "says nothing, so write it once")


def check_pins(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every image a profile, a Dockerfile, a compose file or a workflow names is pinned by tag and digest,
    every release binary a workflow downloads is checked by SHA-256, every line of sandbox/vm/ that could bring a program
    into a virtual machine is a known one, every pip install in a workflow or a
    Dockerfile is hashed, and every build folder is one Dependabot watches (scripts/pins.py finds them all)."""
    source = tree or facts.Tree(ROOT)
    for pin in pins.unpinned(pins.discover(source)):
        errors.append(f"{pin.file}:{pin.line}: {pin.ref} is {pin.problem}; pin it so the tool freshness check and the lab test what runs")
    for install in pins.pip_installs(source):
        if install.problem:
            errors.append(f"{install.file}:{install.line}: {install.command} {install.problem}")
    errors.extend(pins.dependabot_gaps(source))



# The guard each Python image runs after removing pip and ensurepip and before the shells go, word for word in each one
# (agent-scan, broker, crawler, garak, lab/assistant, lab/counter, lab/grpc, lab/ledgerline, lab/lure, osint and replay). It exits
# non-zero, naming what it found, while the interpreter can still find pip or ensurepip, a pip command is left in
# /usr/local/bin, or a pip wheel or a pip dist-info folder is left anywhere in the image's filesystem, / itself
# included, as the live probe walks it (ensurepip bundles a wheel; a dist-info left alone makes importlib.metadata
# report pip installed), so a cleanup whose paths miss fails the build.
PIP_GUARD = (
    """python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)]"""
    """ + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys')"""
    """ for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info')))"""
    """ or (d == '/usr/local/bin' and f.startswith('pip')));"""
    """ sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)\""""
)
# The whole cleanup each Python image runs, word for word, from reading the paths to removing the last shell: one with
# compileall for the six images that compile the standard library (agent-scan, broker, crawler, garak, osint, replay)
# and one without for the lab's four. Any other shape of that RUN, such as a note after a continued line's `#`, or
# `exit 0 &&`, `set -n &&` or `exec true &&` before the guard, fails tests/test_check_python_cleanup.py.
_PATHS = ("""std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" """
          """&& pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" """)
_LAST_SHELLS = "rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash"
_REMOVE = ("""rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && """ + PIP_GUARD
           + " && " + _LAST_SHELLS)
PYTHON_CLEANUP = _PATHS + "&& " + _REMOVE
PYTHON_CLEANUP_COMPILED = _PATHS + """&& python -m compileall -q "$std" && """ + _REMOVE
# The names a shell goes by. The cleanup removes the seven paths the base keeps one at; check_shells_laid reads the build
# file of each Python image for a shell laid at any other, and the live probe in tests/test_tools.py walks the built image for
# these names, so a shell a copied folder or a package brings unnamed is found there. es, rc and ion are shells too and are left
# out, since each is an ordinary word of a build file.
SHELLS = ("ash", "bash", "busybox", "csh", "dash", "elvish", "fish", "hush", "ksh", "lksh", "mksh", "mrsh", "nu", "nushell", "oksh", "osh", "pdksh",
          "posh", "pwsh", "rbash", "sash", "scsh", "sh", "tcsh", "toybox", "xonsh", "yash", "ysh", "zsh")
# A shell's own name as a file or a package has it: bash, bash-5.2, bash=5.2-1, bash-static, busybox.static, bash.real, ksh93, sh2. A script such as
# fish.py bears the name and is none. The live probe reads a built image's programs by the same pattern.
_SHELL_NAME = re.compile(r"(?:%s)(?:[-=].+|[0-9].*|[.](?:[0-9].*|static|real|orig|old|bak|distrib))?" % "|".join(SHELLS))
# What a package manager is asked to install: a package there may carry its architecture, its release or a version after its name
# (zsh:amd64, bash/trixie, bash~5), which is no part of a path.
_INSTALLED = re.compile(r"\b(?:apt|apt-get|aptitude|apk)\s[^;&|]*?\b(?:install|add)\s([^;&|]*)")
# The program an exec form RUN starts, a shell for one: that runs what is there and lays nothing.
_EXEC_FORM = re.compile(r"""(\[\s*)"[^"]*"(\s*,\s*"-c")""")
# A Python library path written by hand, such as /usr/local/lib/python3.12.
PYTHON_LIB = re.compile(r"/usr/local/lib/python(\d+\.\d+)(?![\d.])")
# The tag of a Python image names its minor first: 3.12-slim-trixie, 3.12.16, 3.12.
PYTHON_TAG = re.compile(r"(\d+\.\d+)(?![\d])")
# What may follow the guard in its RUN without discarding its exit status: nothing, or more commands joined by &&.
DISCARDS = re.compile(r"[;|]|(?<!&)&(?!&)")


def _python_minor(ref: str) -> str:
    """The minor version the Python image `ref` names ("3.12" for python:3.12-slim-trixie), "?" for one whose tag names
    none (python:3-slim, python:slim, python@sha256:...), or "" for an image that is not Python. An image is a Python
    one when its repository's last part is `python`: Docker's official image under any registry or mirror."""
    _, repository, tag, _ = pins.parse_image(ref)
    if PurePosixPath(repository).name != "python":
        return ""
    m = PYTHON_TAG.match(tag)
    return m.group(1) if m else "?"


def _docker_instructions(text: str) -> Iterator[tuple[int, str]]:
    """(line number, instruction) as Docker's parser reads them: continuation lines joined, and comment and empty lines
    dropped inside a continued instruction too, so a guard written on a comment line is not one that runs."""
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        yield start, buf + line
        buf = ""
    if buf:
        yield start, buf


def _runs_guard(inst: str) -> bool:
    """Whether the RUN `inst` runs PIP_GUARD so that its exit status fails the build: in the shell form, joined by && to
    whatever comes before it and after it, with no ;, | or lone & after it to discard the status."""
    i = inst.find(PIP_GUARD)
    if i < 0:
        return False
    before, after = inst[:i].rstrip(), inst[i + len(PIP_GUARD):].strip()
    if not (before.endswith("&&") or before.upper() == "RUN"):
        return False
    return not after or (after.startswith("&&") and not DISCARDS.search(after))


def _carries_python(path: str) -> bool:
    """Whether a COPY source path from a Python stage or image can bring its interpreter, pip or ensurepip along: the
    root, /usr, or anything under /usr/local, where the official image keeps all three."""
    path = posixpath.normpath("/" + path.strip("\"'").lstrip("/"))
    return path in ("/", "/usr") or path == "/usr/local" or path.startswith("/usr/local/")


# Recorded by Knight's own demo run or held by a test, so no person edits them; the demo's run records are sealed, so no JSON.
JSON_NOT_EDITED = ("demo/home/", "tests/")


def check_json_keys(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every .json and .jsonl file git tracks and a person edits writes each key once in its object: the schemas, the system call
    lists, the authorization registries, the lab's definitions. Python's reader keeps the last of two and says nothing, so a
    reviewer could read one value and Knight use the other. JSON gives no line for a key, so the error names the key."""
    source = tree or facts.Tree(ROOT)
    for name in source.names():
        if not name.lower().endswith((".json", ".jsonl")) or name.startswith(JSON_NOT_EDITED):
            continue
        twice: set[str] = set()

        def once(pairs: list[tuple[str, object]], twice: set[str] = twice) -> dict[str, object]:
            keys = [key for key, _ in pairs]
            twice.update(key for key in keys if keys.count(key) > 1)
            return dict(pairs)

        try:
            text = source.read(name)
            parts = [(f":{n}", line) for n, line in enumerate(text.split("\n"), 1) if line.strip()] if name.lower().endswith("l") else [("", text)]
            for at, part in parts:
                twice.clear()
                json.loads(part, object_pairs_hook=once)
                errors += [f"{name}{at}: one object writes the key {key!r} twice; a JSON library keeps the last and says nothing, so write it once"
                           for key in sorted(twice)]
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"{name}: cannot be read as JSON: {str(exc)[:200]}")


def _shells_named(words: str) -> list[str]:
    """The words that name a shell by the last part of a path, once each: as they stand, and as a shell reads them, with quotes and backslashes
    taken away (b\\ash, b"as"h) and a variable read as anything it could hold (ba$E). A wildcard that matches one counts. A script such as
    entry.sh is none, nor is a lone * or a word that is a variable and no more: what that holds is read where it is set."""
    said = []
    as_read = re.sub(r"\$\{[^}]*\}|\$\w+", "*", re.sub(r"""[\\"']""", "", words))
    # The word a variable falls back to, as in ${X:-bash}, stands behind these two signs.
    for word in [*re.split(r"""[\s"'`;&|()<>,\[\]{}]+""", re.sub(r":[-=+]", " ", words)), *re.split(r"[\s`;&|()<>,]+", as_read)]:
        name = re.split(r"[/:]", word.rstrip("/"))[-1].lower()
        if _SHELL_NAME.fullmatch(name) or (name.strip("*") and any(c in name for c in "*?[") and any(fnmatch.fnmatchcase(s, name) for s in SHELLS)):
            said.append(word)
    said += [word for asked in _INSTALLED.findall(as_read) for word in asked.split() if _SHELL_NAME.fullmatch(re.split("[:/~]", word.lower())[0])]
    return list(dict.fromkeys(said))


def check_shells_laid(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No line of a Python image's build file names a shell but the cleanup that removes it, in any stage and in no
    variable a line could take: a shell copied, linked or installed to an eighth path would pass the cleanup, which removes seven. A line that starts a shell in exec form lays
    none, so its program is not read and what it runs is. A shell inside a folder that is copied whole, or that a package
    brings under another name, shows in no line; the live probe walks the image for it."""
    source = tree or facts.Tree(ROOT)
    guarded: list[str] = []
    check_python_cleanup([], tree, guarded)
    for rel in guarded:
        for n, inst in _docker_instructions(source.path(rel).read_text(encoding="utf-8")):
            verb, _, rest = inst.partition(" ")
            if verb.upper() not in ("RUN", "COPY", "ADD", "ARG", "ENV"):
                continue
            rest = rest.replace(_LAST_SHELLS, " ")
            if verb.upper() in ("ARG", "ENV"):  # a value another line may take by its variable
                rest = rest.replace("=", " ")
            if verb.upper() == "RUN":
                rest = _EXEC_FORM.sub(r"\1\2", rest, count=1)
            for word in _shells_named(rest):
                errors.append(f"{rel}:{n}: {word} names a shell, and a Python image keeps none: the cleanup removes the ones its base "
                              "brings, at their own paths, and would leave this one")


def check_python_cleanup(errors: list[str], tree: facts.Tree | None = None, guarded_images: list[str] | None = None) -> None:
    """In every stage built on a Python image, no RUN names a /usr/local/lib/pythonX.Y path by hand and no line names one
    on another minor than the base's; and an image whose last stage is built on Python, or copies /, /usr or a path
    under /usr/local from a Python stage or image, runs PIP_GUARD there, joined by &&, after its last RUN, ADD or COPY --from.

    `rm -rf` of a path that does not exist exits 0, and so does `python -m compileall -q` of one, so one grouped
    update by dependabot (a 3.15 base under cleanups written for python3.12) built green with pip and ensurepip in all
    six Python images. A path on the base's own minor is refused too, since the next base move would leave
    it behind; the cleanup reads its paths from sysconfig instead.

    `guarded_images`, when given, gets each build file whose image needs the guard, so a test can hold the hand-written
    list of Python images the per-image and live tests cover equal to what this check finds."""
    source = tree or facts.Tree(ROOT)
    for _, rel in pins.build_files(source):
        global_args: dict[str, str | None] = {}
        stage_args: dict[str, str | None] | None = None
        stages: dict[str, tuple[str, bool]] = {}  # a stage's name or number to (its Python minor or "", guarded)
        names: list[str] = []  # the current stage's number and name
        minor, needs, guarded, count, start = "", False, False, 0, 0
        for n, inst in _docker_instructions(source.path(rel).read_text(encoding="utf-8")):
            words = inst.split()
            verb = words[0].upper()
            if verb == "ARG":
                pins._arg_defaults(words[1:], global_args if stage_args is None else stage_args,
                                   {} if stage_args is None else global_args)
                continue
            if verb == "FROM":
                for name in names:
                    stages[name] = (minor, guarded)
                rest = [w for w in words[1:] if not w.startswith("--")]
                ref = pins._resolve(rest[0], global_args) if rest else ""
                minor, guarded = stages.get(ref.lower()) or (_python_minor(ref), False)
                needs, names, start, stage_args = bool(minor), [str(count)], n, {}
                count += 1
                if len(rest) >= 3 and rest[1].upper() == "AS":
                    names.append(rest[2].lower())
                continue
            if verb == "RUN":
                guarded = _runs_guard(inst)
            elif verb == "ADD":
                guarded = False
            elif verb == "COPY":
                for src in pins._from_option(words[1:]):
                    guarded = False
                    copied = stages.get(src.lower())
                    python = copied[0] if copied else _python_minor(pins._resolve(src, stage_args or {}))
                    needs = needs or bool(python and any(_carries_python(w) for w in words[1:-1] if not w.startswith("--")))
            if not minor:
                continue
            for path, named in dict.fromkeys((m.group(0), m.group(1)) for m in PYTHON_LIB.finditer(inst)):  # once each per line
                if minor != "?" and named != minor:
                    errors.append(f"{rel}:{n}: {path} under a python:{minor} base is a path this image does not have; "
                                  "rm -rf and compileall of a missing path both exit 0, so a cleanup aimed there removes "
                                  "neither pip nor ensurepip; read the path from sysconfig (stdlib, purelib)")
                elif verb == "RUN":
                    errors.append(f"{rel}:{n}: {path} names the standard library by its version; read it from "
                                  "sysconfig (stdlib, purelib), so a base move cannot leave the cleanup behind")
        if needs and guarded_images is not None:
            guarded_images.append(rel)
        if needs and not guarded:
            base = ("is built on " + (f"python:{minor}" if minor != "?" else "a Python image whose tag names no minor")
                    if minor else "copies from a Python stage or image")
            errors.append(f"{rel}:{start}: the last stage {base} and does not run PIP_GUARD (scripts/check_repo.py), "
                          "joined by &&, after its last RUN, ADD or COPY --from, so pip or ensurepip left in it builds green")


# Signin and confirm both kept an older digest of
# python:3.15-slim-trixie when a base update moved the other Python images, so every build file on that base names
# one digest of it, and a base move leaves no image behind. Docker reads a parser directive only in the lines that open
# a build file, before any other comment, empty line or instruction; an escape directive there changes the character
# that continues a line, and every check here reads a line as continued at a backslash, so no build file sets one.
PYTHON_BASE = ("library/python", "3.15-slim-trixie")
DIRECTIVE = re.compile(r"#\s*([A-Za-z]+)\s*=\s*(\S*)\s*")


def check_python_base(errors: list[str], tree: facts.Tree | None = None) -> None:
    """Every FROM of python:3.15-slim-trixie in a build file, under any registry and through a global `ARG`, names the one
    digest the others name, and no build file opens with an escape directive."""
    source = tree or facts.Tree(ROOT)
    pinned: dict[str, list[str]] = {}
    for _, rel in pins.build_files(source):
        path = source.path(rel)
        text = path.read_text(encoding="utf-8")
        # As BuildKit's parser reads a directive: lines split
        # at a line feed alone, one carriage return gone from each line's end, a byte-order mark gone from the first
        # line, then leading white space from each.
        for n, line in enumerate(path.read_bytes().decode("utf-8").split("\n"), 1):
            line = line.removesuffix("\r")
            directive = DIRECTIVE.fullmatch((line.removeprefix("\ufeff") if n == 1 else line).lstrip())
            if directive is None:
                break
            if directive[1].lower() == "escape":
                errors.append(f"{rel}:{n}: an escape directive changes the character that continues a line, and every "
                              "check here reads a line as continued at a backslash; no Knight build file sets one")
        global_args: dict[str, str | None] = {}
        staged = False
        for n, inst in _docker_instructions(text):
            words = inst.split()
            verb = words[0].upper()
            if verb == "ARG" and not staged:
                pins._arg_defaults(words[1:], global_args, {})
            elif verb == "FROM":
                staged = True
                rest = [w for w in words[1:] if not w.startswith("--")]
                _, repository, tag, digest = pins.parse_image(pins._resolve(rest[0], global_args) if rest else "")
                if (repository, tag) == PYTHON_BASE:
                    pinned.setdefault(digest, []).append(f"{rel}:{n}")
    if len(pinned) > 1:
        each = "; ".join(f"{digest or 'no digest'} in {', '.join(at)}" for digest, at in sorted(pinned.items()))
        errors.append(f"python:3.15-slim-trixie is pinned at {len(pinned)} digests ({each}); every build file on it names "
                      "one digest, so a base move leaves no image behind")

# A hard rule on the length of functions, held by machine against a committed baseline:
# LONG_FUNCTIONS lists every function in src/knight over LONG_FUNCTION lines with its length. A listed function
# may be at most GROWTH_ALLOWED lines over its recorded length, a function over LONG_FUNCTION lines must be listed,
# and a row whose function is gone or now LONG_FUNCTION lines or fewer is stale. A function is its module's dotted
# name (Class.method, outer.inner) in one file, so one renamed or moved to another file is unlisted and its old row is
# stale. Only `--record-long-functions` writes the file, when changes are merged, never in a feature's own pull
# request.
LONG_FUNCTION = 150
GROWTH_ALLOWED = 10
LONG_FUNCTIONS = "scripts/long-functions.txt"
LONG_FUNCTIONS_HEAD = ("# Re-recorded with `python scripts/check_repo.py --record-long-functions` only when changes are "
                       "merged, never inside a feature's own pull request; each row is a file, a function and its length in lines.")
# The path takes the rest of the row before the last two fields, so a file name with a space still reads back.
LONG_ROW = re.compile(r"(\S.*) (\S+) ([1-9][0-9]*)")


def function_lengths(source: str | bytes, filename: str = "<unknown>") -> dict[str, int]:
    """Each function's length in lines, from its def line to its last line (decorators left out), by its dotted name.

    A name the module defines twice, such as a property's getter and setter, counts at its longest. Bytes are parsed
    as Python reads a module, a byte order mark or a coding line included. The walk keeps its own stack, so a deep
    expression never reaches the interpreter's recursion limit.
    """
    out: dict[str, int] = {}
    stack: list[tuple[ast.AST, str]] = [(ast.parse(source, filename=filename), "")]
    while stack:
        node, prefix = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                out[name] = max(out.get(name, 0), (child.end_lineno or child.lineno) - child.lineno + 1)
                stack.append((child, name + "."))
            elif isinstance(child, ast.ClassDef):
                stack.append((child, prefix + child.name + "."))
            else:
                stack.append((child, prefix))
    return out


def read_long_functions(text: str) -> tuple[dict[tuple[str, str], int], list[str]]:
    """The baseline's rows, (file, function) to length, and what in the text cannot be read."""
    lines = text.split("\n")
    problems = []
    if lines[0] != LONG_FUNCTIONS_HEAD:
        # The rows are still read, so a re-record over a file whose first line changed prints what it raised.
        problems.append(f"{LONG_FUNCTIONS}: its first line is not the line that says when it is re-recorded")
    rows: dict[tuple[str, str], int] = {}
    # A first line that is some other comment is passed over; one that is a row is read as a row.
    start = 1 if lines[0].startswith("#") else 0
    for n, line in enumerate(lines[start:], start=start + 1):
        if not line or line.startswith("#"):
            continue
        m = LONG_ROW.fullmatch(line)
        if m is None:
            problems.append(f"{LONG_FUNCTIONS}:{n}: {line[:120]!r} is not a path, a function name and a whole number of lines")
            continue
        key = (m.group(1), m.group(2))
        if not _measured(key[0]):
            problems.append(f"{LONG_FUNCTIONS}:{n}: names a file outside src/knight/: {key[0]}")
        elif key in rows:
            problems.append(f"{LONG_FUNCTIONS}:{n}: lists {key[0]} {key[1]} twice")
        else:
            rows[key] = int(m.group(3))
    return rows, problems


def long_function_problems(rows: dict[tuple[str, str], int], now: dict[str, dict[str, int]]) -> list[str]:
    """What breaks the rule: `rows` is the baseline, `now` each file's function_lengths as the tree stands."""
    problems = []
    for (path, name), recorded in sorted(rows.items()):
        lines = now.get(path, {}).get(name)
        if lines is None or lines <= LONG_FUNCTION:
            why = "no longer exists" if lines is None else f"is now {lines} lines, {LONG_FUNCTION} or fewer"
            problems.append(f"{LONG_FUNCTIONS}: {path} {name} is listed but {why}: remove the row (a removal is always "
                            "allowed and needs no re-record)")
        elif lines - recorded > GROWTH_ALLOWED:
            problems.append(f"{path}: {name} is {lines} lines, {recorded} recorded in {LONG_FUNCTIONS}: a listed function "
                            f"may be at most {GROWTH_ALLOWED} lines over its recorded length, and that is counted from the "
                            f"recorded number, so it is {GROWTH_ALLOWED} lines per function between landings, not per "
                            f"change; move the new logic into a named function with typed inputs and one typed result, "
                            f"called from {name}")
    for path in sorted(now):
        for name, lines in sorted(now[path].items()):
            if lines > LONG_FUNCTION and (path, name) not in rows:
                problems.append(f"{path}: {name} is {lines} lines and is not listed in {LONG_FUNCTIONS}: a function over "
                                f"{LONG_FUNCTION} lines is listed only by --record-long-functions when changes are "
                                "merged, so split it into named functions that each do one thing; a function renamed "
                                "or moved to another file is not listed either, so a long one keeps its name and file")
    return problems


def rerecord(rows: dict[tuple[str, str], int], now: dict[str, dict[str, int]]) -> tuple[dict[tuple[str, str], int], list[str]]:
    """The baseline as the tree stands, and one line for each row added, lowered, raised or removed, in that order."""
    new = {(path, name): lines for path, found in now.items() for name, lines in found.items() if lines > LONG_FUNCTION}
    changes = (
        [f"added {p} {n} {new[p, n]}" for p, n in sorted(new.keys() - rows.keys())]
        + [f"lowered {p} {n} {rows[p, n]} -> {new[p, n]}" for p, n in sorted(new.keys() & rows.keys()) if new[p, n] < rows[p, n]]
        + [f"raised {p} {n} {rows[p, n]} -> {new[p, n]}" for p, n in sorted(new.keys() & rows.keys()) if new[p, n] > rows[p, n]]
        + [f"removed {p} {n}" for p, n in sorted(rows.keys() - new.keys())]
    )
    return new, changes


def long_functions_text(rows: dict[tuple[str, str], int]) -> str:
    return LONG_FUNCTIONS_HEAD + "\n" + "".join(f"{p} {n} {lines}\n" for (p, n), lines in sorted(rows.items()))


def _measured(name: str) -> bool:
    """A file the check measures: a Python source under src/knight/, in any case, as check_src_layout reads the tree."""
    return name.casefold().startswith("src/knight/") and name.casefold().endswith(SOURCE_SUFFIXES)


def _function_lengths_now(tree: facts.Tree) -> tuple[dict[str, dict[str, int]], list[str]]:
    """function_lengths of every tracked source under src/knight/ that the working tree holds, and each file that
    cannot be read or parsed, by name."""
    now: dict[str, dict[str, int]] = {}
    problems = []
    for name in tree.names():
        if not _measured(name) or not tree.path(name).is_file():
            continue
        try:
            now[name] = function_lengths(tree.path(name).read_bytes(), name)
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            problems.append(f"long functions: {name} cannot be read or parsed: {type(exc).__name__}: {exc}")
    return now, problems


def check_long_functions(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No function in src/knight grows past its row in LONG_FUNCTIONS, or past LONG_FUNCTION lines unlisted."""
    source = tree or facts.Tree(ROOT)
    try:
        rows, problems = read_long_functions(source.read(LONG_FUNCTIONS))
    except FileNotFoundError:
        errors.append(f"{LONG_FUNCTIONS} is missing; it lists every function in src/knight over {LONG_FUNCTION} lines")
        return
    except (OSError, ValueError) as exc:
        errors.append(f"{LONG_FUNCTIONS} cannot be read as text: {type(exc).__name__}: {exc}")
        return
    now, unread = _function_lengths_now(source)
    if unread:
        # A file that is not measured could hide a long function, so nothing else is said until it reads.
        errors.extend(problems + unread)
        return
    errors.extend(problems + long_function_problems(rows, now))


def names_bound_twice(source: str) -> list[tuple[str, int, int]]:
    """Each name one scope of `source` binds twice, with the line of the first binding and of the later one: in the module's body
    and in each class body, nested ones included, each with its own names. A def, a class or an assignment counts beside any
    other of them, and an import beside a def alone, since `import a.b` and `import a.c` both bind `a`. A function marked
    typing.overload and a property's own setter, getter or deleter are meant to stand beside the first, and what stands under
    an `if` or a `try` is one of several, so none of them counts; a name annotated with no value binds nothing."""
    def meant(node: ast.AST) -> bool:
        return any((isinstance(d, ast.Name) and d.id == "overload") or (isinstance(d, ast.Attribute) and d.attr == "overload")
                   or (isinstance(d, ast.Attribute) and d.attr in ("setter", "getter", "deleter") and isinstance(d.value, ast.Name)
                       and d.value.id == getattr(node, "name", None))
                   for d in getattr(node, "decorator_list", []))

    def bound(node: ast.AST) -> tuple[str, list[str]]:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            return "def", [node.name]
        if isinstance(node, ast.Assign):
            return "value", [t.id for target in node.targets for t in (target.elts if isinstance(target, ast.Tuple) else [target]) if isinstance(t, ast.Name)]
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            return "value", [node.target.id]
        if isinstance(node, ast.Import | ast.ImportFrom):
            return "import", [(a.asname or a.name).split(".")[0] for a in node.names]
        return "", []

    tree = ast.parse(source)
    twice: list[tuple[str, int, int]] = []
    for body in [tree.body] + [n.body for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
        seen: dict[str, tuple[int, set[str]]] = {}
        for node in body:
            kind, names = ("", []) if meant(node) else bound(node)
            for name in names:
                first, kinds = seen.setdefault(name, (node.lineno, set()))
                if kinds and ("import" not in {kind, *kinds} or "def" in {kind, *kinds}):
                    twice.append((name, first, node.lineno))
                kinds.add(kind)
    return twice


def check_names_bound_once(errors: list[str], tree: facts.Tree | None = None) -> None:
    """No tracked module binds a name twice in one scope: Python keeps the later one, and every function above that reads the name
    gets it, whichever was meant. The linter is silent while the first is used in between, and the type check reads a part of
    src/knight alone."""
    source = tree or facts.Tree(ROOT)
    for name in sorted(source.names()):
        if not name.endswith(".py") or not source.path(name).is_file():
            continue
        try:
            found = names_bound_twice(source.path(name).read_bytes().decode("utf-8"))
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            errors.append(f"names bound once: {name} cannot be read or parsed: {type(exc).__name__}: {exc}")
            continue
        errors += [f"{name}:{line}: {twice} is bound a second time in its scope, after line {first}, so every function above that reads "
                   "it gets this one; give one of the two another name" for twice, first, line in found]


def record_long_functions() -> int:
    """Write LONG_FUNCTIONS as the tree stands, printing each function added and each number raised or lowered.

    What the old file holds that cannot be read is printed first, and its readable rows are still compared, so a raise
    is never printed as an addition. A source file that cannot be read or parsed writes nothing: exit 1.
    """
    source = facts.Tree(ROOT)
    path = ROOT / LONG_FUNCTIONS
    rows: dict[tuple[str, str], int] = {}
    if path.is_file():
        try:
            rows, problems = read_long_functions(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            problems = [f"{LONG_FUNCTIONS} cannot be read as text: {type(exc).__name__}: {exc}"]
        for line in problems:
            print("note:", line)
    now, unread = _function_lengths_now(source)
    if unread:
        for line in unread:
            print("error:", line)
        print(f"{LONG_FUNCTIONS} not written")
        return 1
    new, changes = rerecord(rows, now)
    for line in changes:
        print(line)
    path.write_text(long_functions_text(new), encoding="utf-8")
    print(f"wrote {LONG_FUNCTIONS}: {len(new)} function{'' if len(new) == 1 else 's'} over {LONG_FUNCTION} lines")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--strict-freshness",
        action="store_true",
        help="fail on tools and bundled authorization data past their review date, and on example scopes and the injection suite's scope whose window has ended",
    )
    ap.add_argument("--record-long-functions", action="store_true",
                    help=f"write {LONG_FUNCTIONS} as the tree stands, only when changes are merged")
    args = ap.parse_args()
    global _kept
    if program := __name__ == "__main__":
        gc.disable()  # one short run whose trees hold no cycles: looking for some took a third of the parsing
    _kept = Kept(ahead=program and not args.record_long_functions)
    try:
        return run(args)
    except tracked.TrackedError as exc:
        print("error:", exc)
        return 1
    finally:
        _kept.close()
        _kept = None


# Printed when check_src_layout or check_shadowing refuses a file. Both run before anything else a run does, and a
# refusal from either ends the run there, before any later check's lazy import of knight or of a module knight
# imports: a second wall behind GuestList, kept because it is cheap.
STOPPED = ("stopped after check_src_layout and check_shadowing, before any other check: the later checks import"
           " modules, the knight package among them, and a file these two refuse could be imported in place of one,"
           " so fix what they name and run the checker again")


def run(args: argparse.Namespace) -> int:
    errors: list[str] = []
    warnings: list[str] = []
    # The pre-commit hook sends standard output to /dev/null and shows it only for a run that fails, so the plain
    # mode's lines go to standard error, where every run shows them (the plain mode never stays silent).
    lock_lines: list[str] = []
    check_src_layout(errors)
    check_shadowing(errors, lock_lines, RUNNER_LOCKS if on_github_runner() else ())
    for w in lock_lines:
        print("warning:", w, file=sys.stderr)
    if errors:
        for e in errors:
            print("error:", e)
        print(STOPPED)
        print(f"{len(errors)} errors, {len(lock_lines)} warnings")
        return 1
    # Read with a default: a caller that builds the arguments by hand, as the checker's own tests do, names only the
    # flags it uses.
    if getattr(args, "record_long_functions", False):
        return record_long_functions()
    check_writing(errors)
    check_links(errors)
    check_facts(errors)
    check_catalog(errors, warnings, args.strict_freshness)
    check_services(errors)
    check_profiles(errors)
    check_attack_ids(errors)
    check_key_delivery(errors)
    check_parsers(errors)
    check_verification(errors)
    check_scopes(errors, warnings, args.strict_freshness)
    check_authorization_data(errors, warnings, args.strict_freshness)
    check_trust_pins(errors)
    check_trust_roots(errors)
    check_tool_locks(errors)
    check_copyleft_source(errors)
    check_extra_builds(errors)
    check_second_images(errors)
    check_seccomp(errors)
    check_techniques(errors)
    check_browser_sandbox(errors)
    check_emulate_screen(errors)
    check_atomic_trees(errors)
    check_disguise_packages(errors)
    check_authority_tls(errors)
    check_tool_trust(errors)
    check_actors(errors)
    check_actor_screen(errors)
    check_models(errors)
    check_metrics(errors)
    check_benchmark_suites(warnings)
    check_workflows(errors)
    check_lab_list(errors)
    check_lab_minutes(errors, warnings)
    check_lab_images(errors)
    check_shards(errors)
    check_test_hooks(errors)
    check_xfail_marks(errors)
    check_floor_held(errors)
    check_locked_policy(errors)
    check_monkeypatch_undo(errors)
    check_test_isolation(errors)
    check_stale_slices(errors)
    check_workflow_audit(errors)
    check_held_jobs(errors)
    check_workflow_guard(errors)
    check_semgrepignore(errors)
    check_release_list(errors)
    check_grype_config(errors)
    check_docker_calls(errors)
    check_opa_calls(errors)
    check_opa_versions(errors)
    check_uv_version(errors)
    check_container_logs(errors)
    check_runsc_network(errors)
    check_evidence_paths(errors)
    check_go_sources(errors)
    check_home_reads(errors)
    check_anchor_enforce(errors)
    check_knightd_writers(errors)
    check_joust_blind(errors)
    check_quality_gates(errors)
    check_pins(errors)
    check_yaml_keys(errors)
    check_python_cleanup(errors)
    check_shells_laid(errors)
    check_python_base(errors)
    check_sensors(errors)
    check_json_keys(errors)
    check_data_map(errors)
    check_long_functions(errors)
    check_names_bound_once(errors)
    for w in warnings:
        print("warning:", w)
    for e in errors:
        print("error:", e)
    print(f"{len(errors)} errors, {len(warnings) + len(lock_lines)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
