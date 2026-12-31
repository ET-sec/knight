"""Which tools' images a live lab job builds, and which live test asks for which.

A tool's image is built only by `knight tools install`, and building every one takes a GitHub runner a quarter of an
hour or more. So scripts/lab-minutes.toml's `[images]` table names, for each live test file, the tools its live tests
start, and a session builds what the files it runs name and nothing else (`wanted`). The install itself stays the
real command, with its screen, its consent and its checks: tests/livelab.py `installed_tools` hands back, for a tool no
file of the session names, a result in words where the build would begin (`left_out`), and every tool that is built goes
the way a person's install takes.

A row that lacks a tool must never let a test pass, or skip, over an image that is not there. A call finds its image
through the manifest, and in no other way: the refusal `tool_not_installed`, the recording relay's own refusal, which
reads like any other policy refusal, a second image's, and the doctor all read supply.manifest. So that function is the
one place watched (`watch`); a test that opens the manifest's file itself finds its own file's rows there
(`own_manifest`). For a live test it hands out the rows of the tools the test's own file names, and behind them one
stand-in for each other tool (`Rows`). Whoever looks for such a tool's image is told it is not installed, as Knight
tells it, and the question is written down with the test's name; the test then fails when it ends (`judge`), whatever it
made of the answer. A tool another file of the job had built is held back the same way, so a file that moves to another
job takes its images along.

The questions are written to a file, so one a forked child asks is kept too. No live test starts Knight as a program of
its own.
"""

from __future__ import annotations

import functools
import json
import os
import threading
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

MINUTES = Path(__file__).resolve().parents[1] / "scripts" / "lab-minutes.toml"
# A file whose tests ask for the whole install names this one word in place of the tools.
EVERY = "every"

# The session's live lab tests: node id to file (`collected`).
LIVE: dict[str, str] = {}
# What the watch works with once the install is done: the rows, each tool's build folder, and the file of questions.
_WATCH: dict[str, Any] = {}
# Set in a thread while it runs a function that reads the manifest for another reason than to find an image: "whole" for
# knight tools install, which reads and writes it as it is, and "own" for supply.tool_set, which writes down before each
# call what is installed of every tool there is and is handed the rows of the test's own file.
_READING = threading.local()


def rows(path: Path | None = None) -> dict[str, tuple[str, ...]]:
    """The `[images]` table: each live test file's tools."""
    table = tomllib.loads((path or MINUTES).read_text(encoding="utf-8")).get("images", {})
    return {file: tuple(tools) for file, tools in table.items()}


def collected(items: Iterable[Any], is_live: Callable[[Any], bool]) -> None:
    """Remember which of the collected tests are live lab tests, each with its file."""
    LIVE.update({item.nodeid: item.nodeid.partition("::")[0] for item in items if is_live(item)})


def wanted(files: Iterable[str], takes: set[str], named: Mapping[str, tuple[str, ...]] | None = None) -> tuple[set[str], list[str]]:
    """The tools the live tests of `files` name, out of `takes`, all the install takes here; and what is wrong with the
    rows: a file with none, or a tool the install does not take. No file at all asks for every tool."""
    named = rows() if named is None else named
    wrong = [f"{file} has no row in [images] of scripts/lab-minutes.toml, so nobody knows which tools its live tests start"
             for file in sorted(set(files)) if file not in named]
    asked = {tool for file in files for tool in named.get(file, ())}
    wrong += [f"[images] of scripts/lab-minutes.toml names {tool}, which knight tools install does not take on this machine"
              for tool in sorted(asked - takes - {EVERY})]
    return (set(takes) if EVERY in asked or not files else asked & takes), wrong


def left_out(tool: Mapping[str, str]) -> dict[str, Any]:
    """The install's result for a tool no live test file of this session names: nothing fetched, built or recorded."""
    return {"tool": tool["tool"], "version": tool["version"], "status": "failed", "stage": "fetch", "not_installable": True,
            "reason": "no live test file of this session names it in [images] of scripts/lab-minutes.toml, so the test "
                      "helper left it out and nothing was fetched for it"}


# The variable pytest keeps the running test's name and phase in. It writes it anew at each phase, so a test of this module
# names another one here: a value a fixture put in pytest's own is gone when its test begins.
CURRENT = "PYTEST_CURRENT_TEST"


def asking() -> str | None:
    """The live lab test that runs now, a fixture of its set up or torn down included; None for any other.

    A fixture of a whole module asks in the name of the test it is first set up for. In a file with unit tests beside its live
    ones that could be a unit test, which asks for nobody, so none of them may take such a fixture (tests/test_labimages.py
    test_no_unit_test_of_a_live_file_takes_a_fixture_of_the_whole_module)."""
    node = os.environ.get(CURRENT, "").rpartition(" (")[0]
    return node if node in LIVE else None


def _note(node: str, tool: str) -> None:
    line = f"{json.dumps([node, tool])}\n".encode()
    fd = os.open(_WATCH["notes"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


class _Own(str):
    """The tag of a tool the test's file names: equal as text is, and a match is noted as a question for the tool."""

    note: Callable[[], None]

    def __eq__(self, other: object) -> bool:
        same = str.__eq__(self, other) is True
        if same:
            self.note()
        return same

    def __ne__(self, other: object) -> bool:
        return not self == other

    __hash__ = str.__hash__


class _AnyContext(str):
    """A stand-in's context hash: equal to every hash, so that the look for an image goes on to the tag."""

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    __hash__ = str.__hash__


class _Missing(str):
    """A stand-in's tag, `knight-<folder>:`: equal to nothing, and a look for any tag of that folder is noted."""

    note: Callable[[], None]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str) and str.startswith(other, str(self)):
            self.note()
        return False

    def __ne__(self, other: object) -> bool:
        return not self == other

    __hash__ = str.__hash__


class Rows(dict[str, Any]):
    """The manifest as one live test may read it: the rows of the tools its file names, and, for a look by image alone, a
    stand-in for each other tool behind them (`values`). Asked for such a tool by name it notes the question as well."""

    def __init__(self, held: Mapping[str, Any], apart: Mapping[str, Any], note: Callable[[str], None]) -> None:
        super().__init__(held)
        self.apart, self.note = apart, note

    def _named(self, tool: object) -> None:
        if tool in self.apart or dict.__contains__(self, tool):
            self.note(str(tool))

    def values(self) -> Any:
        return [*super().values(), *self.apart.values()]

    def get(self, tool: Any, default: Any = None) -> Any:
        self._named(tool)
        return super().get(tool, default)

    def __getitem__(self, tool: str) -> Any:
        self._named(tool)
        return super().__getitem__(tool)

    def __contains__(self, tool: object) -> bool:
        self._named(tool)
        return super().__contains__(tool)


def _marked(kind: type[Any], text: str, note: Callable[[], None]) -> Any:
    made = kind(text)
    made.note = note
    return made


def shown(held: Mapping[str, Any], node: str) -> Mapping[str, Any]:
    """`held`, the manifest's rows, as the live test `node` may read them."""
    from knight import supply

    names = _WATCH["rows"][LIVE[node]]
    note = functools.partial(_note, node)
    folders: Mapping[str, str] = _WATCH["folders"]
    apart = {} if EVERY in names else {
        tool: supply.ManifestRow(tool=tool, version="0", lock_entry_sha256="", context_sha256=_AnyContext(""),
                                 tag=_marked(_Missing, f"knight-{folder}:", functools.partial(note, tool)), image_id="", docker={}, built="")
        for tool, folder in folders.items() if tool not in names}
    own = {tool: replace(row, tag=_marked(_Own, row.tag, functools.partial(note, tool)))
           for tool, row in held.items() if tool not in apart}
    return Rows(own, apart, note)


def watch(folders: Mapping[str, str], notes: Path) -> None:
    """From here to the session's end, hand each live lab test the manifest as `shown` has it and note what it asks
    for. `folders` is each tool's build folder. Any other test reads the manifest as it is, and so does the install; the
    list of the tools in force that Knight writes before each call looks for no image and asks nothing (_READING)."""
    from knight import supply

    notes.touch(mode=0o600)
    _WATCH.update(rows=rows(), folders=dict(folders), notes=notes, read=0)
    real_manifest = supply.manifest

    @functools.wraps(real_manifest)
    def manifest() -> Any:
        held, node, reading = real_manifest(), asking(), getattr(_READING, "as_", None)
        if node is None or reading == "whole":
            return held
        if reading == "own":
            names = _WATCH["rows"][LIVE[node]]
            return {tool: row for tool, row in held.items() if tool in names or EVERY in names}
        return shown(held, node)

    def reads(real: Callable[..., Any], as_: str) -> Callable[..., Any]:
        @functools.wraps(real)
        def run(*args: Any, **kwargs: Any) -> Any:
            before, _READING.as_ = getattr(_READING, "as_", None), as_
            try:
                return real(*args, **kwargs)
            finally:
                _READING.as_ = before

        return run

    supply.manifest = manifest  # type: ignore[assignment]
    supply.install, supply.tool_set = reads(supply.install, "whole"), reads(supply.tool_set, "own")  # type: ignore[assignment]


def own_manifest(data: bytes) -> bytes:
    """The manifest file's bytes with the rows of the running live test's file alone, for the home it is written to."""
    node = asking()
    if not _WATCH or node is None or EVERY in (names := _WATCH["rows"][LIVE[node]]):
        return data
    return json.dumps({tool: row for tool, row in json.loads(data).items() if tool in names}, indent=2, sort_keys=True).encode() + b"\n"


def may_start(folders: Iterable[str]) -> tuple[str, ...]:
    """Of the build folders a fixture makes ready ahead of its tests, those the running live test's file may start: each of
    Knight's own images, and a tool's when the file names the tool. A call to one left out here is refused and told as any other
    (`shown`), so a fixture that readies every image there is asks for no more than its file does. All, outside the watch."""
    from knight import supply

    node = asking()
    if not _WATCH or node is None or EVERY in (names := _WATCH["rows"][LIVE[node]]):
        return tuple(folders)
    tool = {folder: name for name, folder in _WATCH["folders"].items()}
    tool |= {second: tool[first] for second, first in supply.SECOND_IMAGES.items() if first in tool}
    return tuple(folder for folder in folders if folder not in tool or tool[folder] in names)


def questions() -> Iterator[tuple[str, str]]:
    """Each question asked so far: the live test and the tool."""
    if _WATCH:
        for line in _WATCH["notes"].read_text(encoding="utf-8").splitlines():
            node, tool = json.loads(line)
            yield node, tool


def _said(node: str, tool: str) -> str:
    return (f"{node} asks for {tool}, and [images] of scripts/lab-minutes.toml does not name it for {LIVE[node]}: the image is not "
            f"built for this file, so whatever the test made of that says nothing. Add {tool} to the file's row")


def judge() -> list[str]:
    """What was asked since the last call for a tool the asking test's file does not name, one line each."""
    if not _WATCH:
        return []
    asked = list(questions())
    new, _WATCH["read"] = asked[_WATCH["read"]:], len(asked)
    return [_said(node, tool) for node, tool in dict.fromkeys(new) if not {tool, EVERY} & set(_WATCH["rows"][LIVE[node]])]


def summary() -> list[str]:
    """For the session's end: each live file with the tools it names, the ones its tests asked for, and the difference."""
    if not _WATCH:
        return []
    asked: dict[str, set[str]] = {file: set() for file in LIVE.values()}
    for node, tool in questions():
        asked[LIVE[node]].add(tool)
    out = []
    for file, found in sorted(asked.items()):
        names = set(_WATCH["rows"][file]) - {EVERY}
        idle = f"; named and not asked for: {', '.join(sorted(names - found))}" if names - found else ""
        out.append(f"knight-images {file} asked for {', '.join(sorted(found)) or 'none'}{idle}")
    return out
