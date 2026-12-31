"""Knight's own reader of the YAML files the invoke-atomic image needs.

Invoke-AtomicRedTeam reads each Atomic file through powershell-yaml, whose bundled YamlDotNet holds a known flaw with no
fixed release. So the image holds no YAML parser: this script reads each file once, where a person reviews the result,
and writes what powershell-yaml 0.4.12 would have given as one JSON file, `containers/invoke-atomic/yaml/<sha256>.json`, named by
the SHA-256 of the YAML file's bytes. In the image `Knight-YamlTable.psm1` looks a text up by its hash and refuses any
other text.

    python scripts/make_atomic_json.py           write the trees
    python scripts/make_atomic_json.py --check   fail on a missing, extra or differing one (scripts/check_repo.py too)

The files are a closed set: `containers/invoke-atomic/allowlist.yaml`, and each file the Dockerfile adds under /opt/atomics, read
from its copy in tests/fixtures/invoke-atomic/, whose SHA-256 must be the one the ADD line pins.

The reader takes only what those files use and refuses the rest in fixed words that name a line and quote nothing, so a
form two YAML readers could take two ways never passes. It takes printable ASCII with line feeds; block mappings and
sequences; plain and quoted scalars on one line, with no escape; and literal block scalars. A plain scalar is what powershell-yaml's
Convert-ValueToProperType makes of it: `true` or `false` a boolean, a whole number an integer, nothing at all null and
any other text a string. A plain scalar .NET or YAML 1.1 would read as another type (`yes`, `~`, `1.5`, a date, `0x1f`,
`TRUE`, `Infinity`) is refused: quote it or change this reader, with a test.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
FOLDER = Path("containers/invoke-atomic")
TREES = FOLDER / "yaml"
COPIES = Path("tests/fixtures/invoke-atomic")
FORMAT = "knight-yaml-tree/1"
# Measured on 2026-12-22 over the files of the set: 27,412 bytes, 5 levels, 879 nodes and 823 bytes in one scalar.
MAX_BYTES = 64 * 1024
MAX_DEPTH = 8
MAX_NODES = 4096
MAX_SCALAR = 16 * 1024
ATOMIC_ADD = re.compile(r"ADD --checksum=sha256:([0-9a-f]{64}) \S+ /opt/atomics/((T[0-9]{4}(?:\.[0-9]{3})?)/\3\.yaml)")
# A whole number as every reader writes one, inside .NET's 32-bit integer whatever its digits.
WHOLE = re.compile(r"0|-?[1-9][0-9]{0,8}")
# What .NET's number parsing takes under NumberStyles.Float, and its names for no number and no bound.
DOTNET_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?|[+-]?(?:nan|infinity)", re.I)
# A number in YAML 1.2's octal form, which PyYAML's 1.1 resolver reads as text.
OCTAL = re.compile(r"[+-]?0o[0-7]+", re.I)
# The words YAML 1.1, YAML 1.2 or .NET read as a boolean or null, in any case. PyYAML's resolver leaves y and n out.
WORDS = frozenset({"y", "n", "yes", "no", "on", "off", "true", "false", "null", "~"})
STR = "tag:yaml.org,2002:str"
_RESOLVER = yaml.resolver.Resolver()


class AtomicYamlError(Exception):
    """A YAML file outside what the reader takes, or a set of files that is not the pinned one."""


def _scalar(event: yaml.ScalarEvent) -> str | bool | int | None:
    """One value as powershell-yaml types it, or AtomicYamlError."""
    line, text = event.start_mark.line + 1, event.value
    if len(text) > MAX_SCALAR:
        raise AtomicYamlError(f"line {line} holds a value over {MAX_SCALAR} bytes")
    if event.style == "|":
        return text
    if event.style == ">":
        raise AtomicYamlError(f"line {line} writes a folded block; write it as a literal block, |")
    if event.start_mark.line != event.end_mark.line:
        raise AtomicYamlError(f"line {line} writes a plain or quoted value over more than one line")
    if event.style is not None or not text:
        return text if event.style is not None else None
    if text in ("true", "false"):
        return text == "true"
    if WHOLE.fullmatch(text):
        return int(text)
    if text.lower() in WORDS or DOTNET_NUMBER.fullmatch(text) or OCTAL.fullmatch(text) \
            or _RESOLVER.resolve(yaml.ScalarNode, text, (True, False)) != STR:
        raise AtomicYamlError(f"line {line} writes a plain value another YAML reader could take for another type; quote it")
    return text


def _key(event: yaml.Event, seen: set[str]) -> str:
    """One mapping key, plain or quoted text on one line, held apart from its mapping's others as a PowerShell
    hashtable tells keys apart: with no regard to case."""
    line = event.start_mark.line + 1
    if not isinstance(event, yaml.ScalarEvent) or event.style in ("|", ">") or event.start_mark.line != event.end_mark.line \
            or not event.value or event.value == "<<":
        raise AtomicYamlError(f"line {line} writes a mapping key that is not one line of text, or a merge key")
    if event.value.lower() in seen:
        raise AtomicYamlError(f"line {line} repeats a key its mapping already holds, in the same case or another")
    seen.add(event.value.lower())
    return str(event.value)


class _Reader:
    """Builds one tree from the parser's events, counting its nodes and its depth."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.events: Iterator[yaml.Event] = iter(yaml.parse(text, Loader=yaml.SafeLoader))
        self.nodes = 0

    def next(self) -> yaml.Event:
        event = next(self.events)
        line = event.start_mark.line + 1
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise AtomicYamlError(f"line {line} writes a YAML anchor or alias")
        if getattr(event, "tag", None) is not None:
            raise AtomicYamlError(f"line {line} writes a YAML tag")
        if getattr(event, "flow_style", None):
            raise AtomicYamlError(f"line {line} writes a list or mapping in brackets")
        if getattr(event, "style", None) == '"' and "\\" in self.text[event.start_mark.index:event.end_mark.index]:
            raise AtomicYamlError(f"line {line} writes an escape in a double-quoted value")
        return event

    def node(self, event: yaml.Event, depth: int) -> Any:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise AtomicYamlError(f"the file holds over {MAX_NODES} values")
        if isinstance(event, yaml.ScalarEvent):
            return _scalar(event)
        if depth > MAX_DEPTH:
            raise AtomicYamlError(f"line {event.start_mark.line + 1} nests deeper than {MAX_DEPTH} levels")
        if isinstance(event, yaml.SequenceStartEvent):
            items: list[Any] = []
            while not isinstance(event := self.next(), yaml.SequenceEndEvent):
                items.append(self.node(event, depth + 1))
            return items
        seen: set[str] = set()
        mapping: dict[str, Any] = {}
        while not isinstance(event := self.next(), yaml.MappingEndEvent):
            self.nodes += 1
            key = _key(event, seen)
            mapping[key] = self.node(self.next(), depth + 1)
        return mapping


def read(raw: bytes) -> dict[str, Any]:
    """The tree in `raw`, a YAML file whose top level is a mapping, as powershell-yaml 0.4.12 gives it, or
    AtomicYamlError. The one line feed its ConvertFrom-Yaml adds to a text before it parses is added here too."""
    if len(raw) > MAX_BYTES:
        raise AtomicYamlError(f"the file is over {MAX_BYTES} bytes")
    for n, line in enumerate(raw.split(b"\n"), 1):
        if any(c < 0x20 or c > 0x7E for c in line):
            raise AtomicYamlError(f"line {n} holds a byte that is not printable ASCII")
    reader = _Reader(raw.decode("ascii") + "\n")
    try:
        reader.next()
        start = reader.next()
        if not isinstance(start, yaml.DocumentStartEvent):
            raise AtomicYamlError("the file holds no document")
        if start.explicit or start.version or start.tags:
            raise AtomicYamlError("the file writes a YAML document marker or directive")
        top = reader.next()
        if not isinstance(top, yaml.MappingStartEvent):
            raise AtomicYamlError("the file's top level is not a mapping")
        tree = reader.node(top, 1)
        end = reader.next()
        if end.explicit or not isinstance(reader.next(), yaml.StreamEndEvent):
            raise AtomicYamlError("the file holds a second document or a document end marker")
    except (yaml.YAMLError, ValueError, OverflowError) as exc:
        # An escape past Unicode's last code point raises one of the last two inside PyYAML.
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}" if mark else "the file"
        raise AtomicYamlError(f"{where} is not YAML this reader can follow") from None
    return dict(tree)


def _stored(value: Any) -> Any:
    """`value` as the JSON file writes it. Each string is written after `s:`, since PowerShell's ConvertFrom-Json turns
    a string that reads as a date into a date; Knight-YamlTable.psm1 takes the two characters off again."""
    if isinstance(value, dict):
        return {key: _stored(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_stored(item) for item in value]
    return f"s:{value}" if isinstance(value, str) else value


def sources(root: Path) -> dict[str, bytes]:
    """The bytes of each file of the closed set by its path in the image, under /opt/knight or /opt/atomics."""
    found = {"allowlist.yaml": (root / FOLDER / "allowlist.yaml").read_bytes()}
    for line in (root / FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines():
        if "/opt/atomics/" not in line or not line.startswith("ADD "):
            continue
        added = ATOMIC_ADD.fullmatch(line)
        if added is None:
            raise AtomicYamlError("the Dockerfile adds a file under /opt/atomics that is no <technique>/<technique>.yaml with its SHA-256")
        sha, place, technique = added.groups()
        copy = root / COPIES / f"{technique}.yaml"
        raw = copy.read_bytes() if copy.is_file() and not copy.is_symlink() else b""
        if hashlib.sha256(raw).hexdigest() != sha:
            raise AtomicYamlError(f"{COPIES.as_posix()}/{technique}.yaml is not the file the Dockerfile pins for {place}")
        found[place] = raw
    return found


def trees(root: Path) -> dict[str, bytes]:
    """Each file the trees folder must hold, by name."""
    out = {}
    for place, raw in sources(root).items():
        sha = hashlib.sha256(raw).hexdigest()
        try:
            tree = read(raw)
        except AtomicYamlError as exc:
            raise AtomicYamlError(f"{place}: {exc}") from None
        doc = {"format": FORMAT, "sha256": sha, "source": place, "tree": _stored(tree)}
        out[f"{sha}.json"] = (json.dumps(doc, indent=1, ensure_ascii=True) + "\n").encode("ascii")
    return out


def problems(root: Path = ROOT) -> list[str]:
    """Why the trees folder is not what the set gives; empty when it is."""
    try:
        want = trees(root)
    except (AtomicYamlError, OSError) as exc:
        return [f"{TREES.as_posix()}: {exc}"]
    folder = root / TREES
    have = {p.name for p in folder.iterdir()} if folder.is_dir() else set()
    said = [f"{TREES.as_posix()}/{name}: no file of the set has this hash; delete it" for name in sorted(have - set(want))]
    for name, body in sorted(want.items()):
        path = folder / name
        if name not in have:
            said.append(f"{TREES.as_posix()}/{name}: missing; run scripts/make_atomic_json.py")
        elif path.is_symlink() or not path.is_file() or path.read_bytes() != body:
            said.append(f"{TREES.as_posix()}/{name}: differs from what scripts/make_atomic_json.py writes; run it")
    return said


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write or check the parsed trees of the invoke-atomic image's YAML files.")
    parser.add_argument("--check", action="store_true", help="write nothing; fail when the folder is not what the files give")
    if parser.parse_args(argv).check:
        said = problems()
        print("\n".join(said) or "the Atomic trees are what the pinned files give")
        return 1 if said else 0
    try:
        want = trees(ROOT)
    except (AtomicYamlError, OSError) as exc:
        print(f"make_atomic_json: {exc}", file=sys.stderr)
        return 1
    folder = ROOT / TREES
    folder.mkdir(exist_ok=True)
    for name, body in want.items():
        (folder / name).write_bytes(body)
    # A file the set no longer gives is named, never deleted here.
    left = problems()
    print("\n".join(left) or f"wrote {len(want)} trees")
    return 1 if left else 0


if __name__ == "__main__":
    raise SystemExit(main())
