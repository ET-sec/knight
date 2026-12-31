"""Adversary profiles (format 2): one YAML file per
actor, read strictly.

An actor file says what a known adversary does, in the order it does it, so `knight plan --emulate <id>` can plan the
steps the signed scope and the emulate image allow and list the rest as unknown. It holds `format`
(knight-actor/1), `id` (its file's name), `name`, `sources` (each a `title`, an https `url` and a `date`), and
`steps`, each a `technique` (an ATT&CK id), the `lane` and `tool` that would run it, a `prediction` (what the
defender would see: alerted, logged_silent or invisible), and optionally a `test` (an atomic_ref of the same
technique, the one
Atomic test that runs it) or a `substitute` (an atomic_ref of another technique, run in its place where no test of
its own is held), never both. A step with neither is unknown: it is listed, never
planned, and one whose technique the emulation screen denies is listed as never run (knight.plan). Nothing picks a test by
technique alone. Nothing in the file is a call's argument but the technique
and test ids, each held to its pattern; it names no host, no account and no credential, and every value is shaped:
the name and the source titles a plain ASCII sentence, so no key, marker or link rides in them, the url an https
address, the date a date, the lane and tool the catalog's name pattern. A plan records the actor's
id, its file's SHA-256 and its steps alone, never its name or sources.

Format knight-actor/2 is format 1 with two more values a `substitute` may hold, for a step Knight never runs as a call:
`start_state`, when the signed scope's assumed-breach identities stand in for it, and `process_check:<id>`, when a person
fills in the written check templates/process-check-<id>.md. It may also hold `not_run`, a list of the actor's techniques
Knight refuses by rule, each with a `reason` of NOT_RUN and a `prediction` and no lane, tool or test, so none can become a
call: a refused technique is said in every listing of the profile (`not_run_lines`), and stops none of its steps.
A plan records that list beside the steps. A format 1 file reads as it always did. `load` takes the
formats its caller reads and reads format 1 alone when the caller names none, so a format 2 actor never reaches a rule
set frozen before the format existed: emulate-1 hashes its own modules and does not hash this one. actor-1 reads both.

The file is ASCII, at most MAX_BYTES, read with PyYAML's base loader, so every scalar is text and no YAML type, tag,
anchor, alias or merge key is resolved; a repeated key is refused. Every refusal is ActorError in fixed words that
quote nothing of the file.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

FORMAT = "knight-actor/1"
FORMAT_2 = "knight-actor/2"
FORMATS = (FORMAT, FORMAT_2)
ID = re.compile(r"[a-z][a-z0-9-]{0,47}")
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
# profile.ATOMIC_REF, held equal by a test: this module imports nothing of Knight's, so scripts/check_repo.py, which
# runs with no runtime package, can read actor files with it.
ATOMIC_REF = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The two format 2 substitutes that are no call: the scope's assumed-breach start, and a written process check by the id
# in its template's file name.
START_STATE = "start_state"
PROCESS_CHECK = re.compile(r"process_check:[a-z][a-z0-9-]{0,31}")
# Why Knight never runs a technique of a format 2 file's not_run list, by its reason: the tactics the emulate lane refuses
# (Impact, Defense Impairment, Command and Control), T1070, Indicator Removal, and social engineering, which the ground
# rules put out of scope (docs/tools/emulate.md). A step Knight merely cannot run yet has no reason here, so it stays under
# steps, where a plan lists it unknown.
NOT_RUN = {
    "impact": "it would harm the host, its data, its service or its owner",
    "defense_impairment": "it would weaken or blind the defender's own controls",
    "command_and_control": "it would open a remote control channel",
    "indicator_removal": "it would remove the traces a defender reads",
    "social_engineering": "it would deceive a person, which the ground rules put out of scope",
}
NOT_RUN_KEYS = frozenset({"technique", "reason", "prediction"})
# The catalog's name pattern for a lane and a tool (scripts/check_repo.py holds catalog names to it).
NAME_WORD = re.compile(r"[a-z][a-z0-9_-]{0,31}")
PREDICTIONS = ("alerted", "logged_silent", "invisible")
# A plain sentence: letters, digits, spaces and light punctuation, up to 120 characters, and no run of 20 or more
# characters without a space, which is how a key, a token or a marker is written; and no `://`, so no link rides in it.
TEXT = re.compile(r"[A-Za-z0-9 ,.;:()'&/-]{1,120}")
LONG_RUN = re.compile(r"\S{20,}")
URL = re.compile(r"https://[a-z0-9.-]+(?:/[A-Za-z0-9._~/-]*)?")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
TOP_KEYS = frozenset({"format", "id", "name", "sources", "steps"})
SOURCE_KEYS = frozenset({"title", "url", "date"})
STEP_KEYS = frozenset({"technique", "lane", "tool", "prediction"})
STEP_OPTIONAL = frozenset({"test", "substitute"})
MAX_SOURCES = 16
MAX_STEPS = 64
MAX_BYTES = 64 * 1024
# The deepest nesting an actor file needs: the top mapping, the steps or sources list, and one mapping in it.
MAX_DEPTH = 3


class ActorError(Exception):
    """An actor file that cannot be read, or that is out of its form."""


class _Reader(yaml.BaseLoader):
    """The base loader, every scalar text, refusing a repeated key and a merge key (parse refuses a tag, an anchor and
    an alias from the parser's events first)."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:  # type: ignore[override]
        seen = set()
        for key_node, _value in node.value:
            if not isinstance(key_node, yaml.ScalarNode):
                raise ActorError(f"line {key_node.start_mark.line + 1} writes a mapping key that is not plain text")
            if key_node.value == "<<":
                raise ActorError(f"line {key_node.start_mark.line + 1} writes a YAML merge key")
            if key_node.value in seen:
                raise ActorError(f"line {key_node.start_mark.line + 1} repeats a key its mapping already holds")
            seen.add(key_node.value)
        return super().construct_mapping(node, deep=deep)


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not TEXT.fullmatch(value) or LONG_RUN.search(value) or "://" in value:
        raise ActorError(f"{what} is not a plain sentence of up to 120 characters with no run of 20 without a space")
    return value


def _keys(doc: Any, required: frozenset[str], optional: frozenset[str], what: str) -> dict[str, Any]:
    if not isinstance(doc, dict) or not required <= set(doc) <= required | optional:
        raise ActorError(f"{what} holds other keys than {', '.join(sorted(required | optional))}")
    return doc


def _source(doc: Any, n: int) -> dict[str, str]:
    doc = _keys(doc, SOURCE_KEYS, frozenset(), f"source {n}")
    url, date = doc["url"], doc["date"]
    if not isinstance(url, str) or not URL.fullmatch(url) or len(url) > 200:
        raise ActorError(f"source {n}'s url is not an https address of up to 200 characters")
    if not isinstance(date, str) or not DATE.fullmatch(date):
        raise ActorError(f"source {n}'s date is not a date written YYYY-MM-DD")
    return {"title": _text(doc["title"], f"source {n}'s title"), "url": url, "date": date}


def _substitute(value: Any, technique: str, fmt: str, n: int) -> str:
    """A step's substitute, held to the forms its file's format gives one."""
    if isinstance(value, str):
        if ATOMIC_REF.fullmatch(value) and value.split("/", 1)[0] != technique:
            return value
        if fmt == FORMAT_2 and (value == START_STATE or PROCESS_CHECK.fullmatch(value)):
            return value
    if fmt == FORMAT_2:
        raise ActorError(f"step {n}'s substitute is not an Atomic test of another technique (its technique id, a slash and its guid), "
                         "start_state or process_check: and a template's id")
    raise ActorError(f"step {n}'s substitute is not an Atomic test of another technique: its technique id, a slash and its guid")


def _not_run(listed: Any, named: set[str]) -> list[dict[str, str]]:
    """A format 2 file's not_run list, each technique one no step and no earlier entry names; `named` holds the steps'."""
    if not isinstance(listed, list) or not 1 <= len(listed) <= MAX_STEPS:
        raise ActorError(f"the actor file's not_run is not a list of 1 to {MAX_STEPS}")
    out, seen = [], set(named)
    for n, entry in enumerate(listed, 1):
        what = f"not_run entry {n}"
        entry = _keys(entry, NOT_RUN_KEYS, frozenset(), what)
        technique = entry["technique"]
        if not isinstance(technique, str) or not TECHNIQUE.fullmatch(technique):
            raise ActorError(f"{what}'s technique is not an ATT&CK technique id such as T1082 or T1003.001")
        if technique in seen:
            raise ActorError(f"{what}'s technique is a step's or an earlier entry's")
        seen.add(technique)
        if not isinstance(entry["reason"], str) or entry["reason"] not in NOT_RUN:
            raise ActorError(f"{what}'s reason is not one of {', '.join(sorted(NOT_RUN))}")
        if entry["prediction"] not in PREDICTIONS:
            raise ActorError(f"{what}'s prediction is not one of {', '.join(PREDICTIONS)}")
        out.append({"technique": technique, "reason": entry["reason"], "prediction": entry["prediction"]})
    return out


def _step(doc: Any, n: int, fmt: str) -> dict[str, str]:
    doc = _keys(doc, STEP_KEYS, STEP_OPTIONAL, f"step {n}")
    technique = doc["technique"]
    if not isinstance(technique, str) or not TECHNIQUE.fullmatch(technique):
        raise ActorError(f"step {n}'s technique is not an ATT&CK technique id such as T1082 or T1003.001")
    for key in ("lane", "tool"):
        if not isinstance(doc[key], str) or not NAME_WORD.fullmatch(doc[key]):
            raise ActorError(f"step {n}'s {key} is not a lower-case name")
    if doc["prediction"] not in PREDICTIONS:
        raise ActorError(f"step {n}'s prediction is not one of {', '.join(PREDICTIONS)}")
    step = {"technique": technique, "lane": doc["lane"], "tool": doc["tool"], "prediction": doc["prediction"]}
    if "test" in doc and "substitute" in doc:
        raise ActorError(f"step {n} names both a test and a substitute; a step runs its own test or stands in with another")
    if "test" in doc:
        test = doc["test"]
        if not isinstance(test, str) or not ATOMIC_REF.fullmatch(test) or test.split("/", 1)[0] != technique:
            raise ActorError(f"step {n}'s test is not an Atomic test of its own technique: the technique id, a slash and the test's guid")
        step["test"] = test
    if "substitute" in doc:
        step["substitute"] = _substitute(doc["substitute"], technique, fmt, n)
    return step


def parse(raw: bytes, actor_id: str, formats: tuple[str, ...] = (FORMAT,)) -> dict[str, Any]:
    """The actor document in `raw`, the file named for `actor_id`, held to its form; ActorError otherwise. `formats` are
    the ones of FORMATS the caller reads; a file in another is refused, one Knight knows by its name."""
    if len(raw) > MAX_BYTES:
        raise ActorError(f"the actor file is over {MAX_BYTES} bytes")
    try:
        text = raw.decode("ascii")
        depth = 0
        for event in yaml.parse(text, Loader=_Reader):
            if getattr(event, "tag", None) is not None or getattr(event, "anchor", None) is not None or isinstance(event, yaml.AliasEvent):
                raise ActorError(f"line {event.start_mark.line + 1} writes a YAML tag, anchor or alias; an actor file holds plain text")
            depth += isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent))
            depth -= isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent))
            if depth > MAX_DEPTH:
                raise ActorError(f"line {event.start_mark.line + 1} nests deeper than {MAX_DEPTH}; an actor file is a mapping of lists of mappings")
        # Driven by hand, as knight.scope's loader is, and never through yaml.load, which the policy job's Semgrep scan
        # refuses whatever loader it is handed; the base loader builds text, lists and mappings alone.
        loader = _Reader(text)
        try:
            doc = loader.get_single_data()
        finally:
            loader.dispose()  # type: ignore[no-untyped-call]
    except UnicodeDecodeError:
        raise ActorError("the actor file is not ASCII") from None
    except (yaml.YAMLError, RecursionError, TypeError):
        raise ActorError("the actor file is not YAML") from None
    optional = frozenset({"not_run"}) if isinstance(doc, dict) and doc.get("format") == FORMAT_2 else frozenset()
    doc = _keys(doc, TOP_KEYS, optional, "the actor file")
    fmt = doc["format"]
    if fmt not in formats:
        if fmt in FORMATS:
            raise ActorError(f"the actor file's format is {fmt}, and only {' or '.join(formats)} is read here")
        raise ActorError(f"the actor file's format is not {' or '.join(formats)}")
    if doc["id"] != actor_id:
        raise ActorError("the actor file names id other than its own file name")
    sources, steps = doc["sources"], doc["steps"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_SOURCES:
        raise ActorError(f"the actor file's sources are not a list of 1 to {MAX_SOURCES}")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ActorError(f"the actor file's steps are not a list of 1 to {MAX_STEPS}")
    return {"format": fmt, "id": actor_id, "name": _text(doc["name"], "the actor's name"),
            "sources": [_source(s, n) for n, s in enumerate(sources, 1)],
            "steps": (read := [_step(s, n, fmt) for n, s in enumerate(steps, 1)]),
            **({"not_run": _not_run(doc["not_run"], {step["technique"] for step in read})} if "not_run" in doc else {})}


def recorded(doc: dict[str, Any], digest: str) -> dict[str, Any]:
    """What a plan records of an actor: its id, its file's SHA-256, its steps and, when its file holds one, its not_run
    list, never its name or sources."""
    return {"id": doc["id"], "sha256": digest, "steps": [dict(step) for step in doc["steps"]],
            **({"not_run": [dict(entry) for entry in doc["not_run"]]} if "not_run" in doc else {})}


def not_run_lines(entries: list[dict[str, str]]) -> list[str]:
    """One line for each technique of a not_run list, in its order: its id and why Knight never runs it."""
    return [f"{entry['technique']:<10} {'not_run':<13} {NOT_RUN[entry['reason']]}" for entry in entries]


def load(actor_id: str, folder: Path, formats: tuple[str, ...] = (FORMAT,)) -> tuple[dict[str, Any], str]:
    """The actor `actor_id` from `folder`/<actor_id>.yaml, held to its form in one of `formats` (parse), and the SHA-256 of
    the file's bytes."""
    if not isinstance(actor_id, str) or not ID.fullmatch(actor_id):
        raise ActorError("an actor id is a lower-case letter, then up to 47 lower-case letters, digits or dashes")
    path = folder / f"{actor_id}.yaml"
    try:
        raw = path.read_bytes()
    except OSError:
        raise ActorError(f"no actor file for {actor_id} can be read") from None
    return parse(raw, actor_id, formats), hashlib.sha256(raw).hexdigest()
