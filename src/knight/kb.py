"""The knowledge base (KB) of milestone M7: weakness classes as typed data, and the strict reader that is its only door.

config/kb/ holds one entry per Common Weakness Enumeration (CWE) class, config/kb/cwe-<number>.yaml, in the form `FORMAT` names
and config/schemas/kb.schema.json describes. An entry names the class's sink import names and four fixed ids: an oracle, a
policy, a harness template and a build recipe. The ids are names only, and no M7 code runs them. An entry holds no
code and no prose beyond its title. Later commits rank sink candidates by exact KB ids through `by_sink`.

`load` reads the folder from the checkout (`folder`) and nowhere else, and refuses the whole of it on the first
problem it meets, raising `KbError` with the file's name and a fixed reason that echoes nothing the file holds:

- a symlink, a folder or any other file that is not a regular file;
- a file that is not a .yaml file, except config/kb/README.md;
- a file over `MAX_BYTES`, or one that is not UTF-8;
- YAML that does not parse, or holds one key twice (read with a loader that refuses it, as `knight.supply` does);
- YAML that is not a mapping: a list, a string, a number or null;
- an unknown key or a missing one;
- a value off its pattern, or a cwe that is not the number its id ends in;
- an id another file holds, or an id other than kb- and the file's stem.

It never evaluates anything and never imports a module named in the data: PyYAML's safe loader builds plain values
only, and every value is held to a fixed pattern before an `Entry` is made from it.

This module imports only the standard library and PyYAML, as `knight.supply` does, so a reader without Knight's
other dependencies can load it.

Acronyms: YAML Ain't Markup Language (YAML), Unicode Transformation Format 8-bit (UTF-8).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Hashable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

FORMAT = "knight-kb/1"
ID = re.compile(r"kb-cwe-[0-9]{1,5}")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
MAX_BYTES = 16384

# Every pattern below is used with fullmatch, so a trailing newline never passes as `$` would let it.
TITLE = re.compile(r"[A-Za-z0-9 ,()-]{1,64}")
CLASS = re.compile(r"[a-z_]{1,48}")
REF = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
MAX_SINKS = 32
README = "README.md"
KEYS = frozenset({"format", "id", "cwe", "title", "class", "sink_imports", "oracle_id", "policy_id",
                  "harness_template_id", "build_recipe_id"})
REFS = ("oracle_id", "policy_id", "harness_template_id", "build_recipe_id")
SHOWN = re.compile(r"[ -~]{1,255}")


class KbError(Exception):
    """The knowledge base is refused whole: the message names the file and a fixed reason."""


@dataclass(frozen=True)
class Entry:
    """One weakness class: its id, number and title, its class word, the import names of its sinks, and its ids."""

    id: str
    cwe: int
    title: str
    klass: str
    sink_imports: tuple[str, ...]
    oracle_id: str
    policy_id: str
    harness_template_id: str
    build_recipe_id: str


class _DuplicateKey(yaml.constructor.ConstructorError):
    """A mapping that holds one key twice."""


class _Loader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping that holds one key twice; a plain load keeps the last silently."""


def _mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[Hashable, Any]:
    seen: set[Hashable] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node)
        if isinstance(key, Hashable):
            if key in seen:
                raise _DuplicateKey(None, None, "duplicate key", key_node.start_mark)
            seen.add(key)
    return loader.construct_mapping(node)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def folder(root: Path | None = None) -> Path:
    """config/kb/ in the checkout (`root`, by default the gate's root), where the entries live."""
    if root is None:
        # Imported here, as knight.supply does: this module loads without the package's other dependencies.
        from knight.gate import repo_root

        root = repo_root()
    return root / "config/kb"


def _shown(name: str) -> str:
    """A file name as a message shows it: as it is when it is printable ASCII, escaped otherwise."""
    return name if SHOWN.fullmatch(name) else ascii(name)


def _read(path: Path) -> bytes:
    """The bytes of one regular file, never following a symlink, refusing one over MAX_BYTES."""
    shown = f"config/kb/{_shown(path.name)}"
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise KbError(f"{shown}: a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise KbError(f"{shown}: not a regular file")
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise KbError(f"{shown}: not readable") from exc
    try:
        data = os.read(handle, MAX_BYTES + 1)
    finally:
        os.close(handle)
    if len(data) > MAX_BYTES:
        raise KbError(f"{shown}: over {MAX_BYTES} bytes")
    return data


def _is_ref(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _entry(shown: str, data: bytes) -> Entry:
    """One file's entry, held to every key and pattern; the id is held to its file and the others by `load`."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KbError(f"{shown}: not UTF-8") from exc
    try:
        # _Loader is a SafeLoader subclass driven directly, as knight.supply drives its own, so no general
        # yaml.load call (which Knight's Semgrep rule unsafe-load refuses) appears in the tree.
        loader = _Loader(text)
        try:
            raw = loader.get_single_data()
        finally:
            loader.dispose()
    except _DuplicateKey as exc:
        raise KbError(f"{shown}: a key held twice") from exc
    except yaml.YAMLError as exc:
        raise KbError(f"{shown}: not well formed YAML") from exc
    if not isinstance(raw, dict):
        raise KbError(f"{shown}: not a mapping")
    keys = set(raw)
    if keys - KEYS:
        raise KbError(f"{shown}: an unknown key")
    if KEYS - keys:
        raise KbError(f"{shown}: a missing key")
    sinks = raw["sink_imports"]
    cwe = raw["cwe"]
    if not (raw["format"] == FORMAT and isinstance(raw["format"], str)
            and _is_ref(raw["id"], ID)
            and type(cwe) is int and 0 <= cwe <= 99999
            and _is_ref(raw["title"], TITLE)
            and _is_ref(raw["class"], CLASS)
            and isinstance(sinks, list) and 1 <= len(sinks) <= MAX_SINKS
            and all(_is_ref(name, NAME) for name in sinks) and len(set(sinks)) == len(sinks)
            and all(_is_ref(raw[key], REF) for key in REFS)):
        raise KbError(f"{shown}: a value off its pattern")
    if raw["id"] != f"kb-cwe-{cwe}":
        raise KbError(f"{shown}: a cwe other than its id's number")
    return Entry(id=raw["id"], cwe=cwe, title=raw["title"], klass=raw["class"], sink_imports=tuple(sinks),
                 oracle_id=raw["oracle_id"], policy_id=raw["policy_id"],
                 harness_template_id=raw["harness_template_id"], build_recipe_id=raw["build_recipe_id"])


def load(root: Path | None = None) -> dict[str, Entry]:
    """Every entry in config/kb/, keyed and ordered by id; raises KbError on the first problem, so none is used then."""
    return read(root)[0]


def read(root: Path | None = None) -> tuple[dict[str, Entry], dict[str, str]]:
    """load's entries, and the SHA-256 of each file they came from by its name, from one read of each file, so a plan can
    record what it was made from and a check can name the file that moved. The README is no entry and is left out."""
    where = folder(root)
    try:
        info = where.lstat()
    except OSError as exc:
        raise KbError("kb: missing") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise KbError("kb: not a folder")
    entries: dict[str, Entry] = {}
    files: dict[str, str] = {}
    for path in sorted(where.iterdir(), key=lambda each: each.name):
        shown = f"config/kb/{_shown(path.name)}"
        data = _read(path)
        if path.name == README:
            continue
        if path.suffix != ".yaml":
            raise KbError(f"{shown}: not a .yaml file")
        entry = _entry(shown, data)
        if entry.id in entries:
            raise KbError(f"{shown}: an id another file holds")
        if entry.id != f"kb-{path.stem}":
            raise KbError(f"{shown}: an id other than kb- and the file name")
        entries[entry.id] = entry
        files[path.name] = hashlib.sha256(data).hexdigest()
    return dict(sorted(entries.items())), files


def by_sink(entries: Mapping[str, Entry]) -> dict[str, tuple[str, ...]]:
    """Each sink import name, in name order, mapped to the sorted ids of the entries that list it."""
    found: dict[str, set[str]] = {}
    for entry in entries.values():
        for name in entry.sink_imports:
            found.setdefault(name, set()).add(entry.id)
    return {name: tuple(sorted(found[name])) for name in sorted(found)}
