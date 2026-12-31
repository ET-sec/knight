"""The exit of milestone M7: "Analysis of a lab binary with evidence records and no network access from the VM."

The live tests run on a Mac with knight-re started and new: the first call on a binary binds that machine to one
engagement, so the whole file shares one, and knight-re is made again afterwards (sandbox/vm/knight-re.sh delete, create, build,
start) before it serves another. The maintainer runs them, never an agent, serially:

    KNIGHT_RE_TESTS=1 KNIGHT_RE_BINARIES=<the out folder lab/re/build.sh wrote> \\
        python -m pytest -q -rs tests/live/test_isolation_live.py tests/live/test_m7_exit.py

Both files in one sitting: the first asks the machine itself, from its own root and by datagrams too, whether anything leads
out, and this one asks it again around its calls and from inside one. With the switch set nothing here is skipped: a test that
cannot run fails and says why, so M7 closes on a log of this command that ends with no failure and no skip.

Four steps: a binary is identified, Ghidra takes it apart, REA is asked
one question about it, and the whole way from `knight artifact add` to a report in both tiers. A step that waits for something
is skipped while the switch is off, and its reason names what. Knight's own code says which wait: a tool
the catalog calls proposed, confine.MEMORY_RECORD while it names no record, and tests/conftest.py while it has no way for a live
test to the VM's own folder. Nobody edits this file when one of them stands.

One test of the plan is not here yet: a URL that REA lists among a program's strings. REA's action whole_program brings them, sealed.

What a step must show is one function, and it reads only what a run leaves: the audit chain, the sealed records and the
plan. The tests above the live ones run the same functions here on a stand-in for knight-re, on made-up answers, and feed
each of them a run that is wrong. So a green live run says that the check was met, and never that it looked at nothing.
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import io
import json
import os
import re
import socket
import struct
import subprocess
import sys
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

import conftest
import livelab
import reapieces
from knight import artifacts, audit, binding, cli, confine, container, daemons, decision, graph, parse, parsers, paths, plan, profile, records, run, tools
from opabin import needs_opa
from test_artifact import exported, identified, overview, runsc_record, vm  # noqa: F401 - `vm` is a fixture

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT / "examples" / "scope-re" / "lab-re.yaml"
NOTES = ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"
ROWS: list[dict[str, Any]] = json.loads((ROOT / "lab" / "re" / "manifest.json").read_text(encoding="utf-8"))["binaries"]
PLANTED = "heapbox-x86_64-linux-gnu"
# The two the whole way takes: the planted program and its patched twin.
PAIR = ("heapbox-aarch64-linux-gnu", "heapbox-fixed-aarch64-linux-gnu")
REAL_READ = profile.read  # the profiles as shipped, before any stand-in
REAL_CATALOG = binding.read_catalog  # and the catalog


# --- what each step waits for -------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One tool of the lane as a plan and a call name it, and the word for what it waits for while it is proposed."""

    tool: str
    profile: str
    waits: str


IDENTIFY = Step("re-identify", "identify", "identify")
EXPORT = Step("ghidra", "export", "ghidra")
OVERVIEW = Step("rea", "static", "rea")
UNPACK = Step("rea", "unpack", "rea")
WAITS = {
    "memory": "the memory test on the Mac, after which confine.MEMORY_RECORD names a record",
    "folder": "a way for a live test to the VM's own folder, which the tests' guard keeps shut (tests/conftest.py has no real_vm_state)",
    "identify": "re-identify measured on knight-re, after which the catalog calls it current",
    "ghidra": "Ghidra measured on knight-re, after which the catalog calls it current",
    "rea": "REA measured on knight-re, after which the catalog calls it current",
}
SWITCH = ("set KNIGHT_RE_TESTS=1 on a Mac with a fresh knight-re running, and KNIGHT_RE_BINARIES to the folder of programs "
          "lab/re/build.sh wrote")
ON = os.environ.get("KNIGHT_RE_TESTS") == "1"


def the_way_is_shut() -> bool:
    """Whether tests/conftest.py still keeps the VM's own folder from every test, the live ones of knight-re too."""
    return not hasattr(conftest, "real_vm_state")


def waits_for(*steps: Step) -> list[str]:
    """What these steps wait for, a word of WAITS each, by what Knight's own code says today."""
    catalog = tools.catalog()
    waiting = [] if confine.MEMORY_RECORD in confine.MEMORY_RECORDS else ["memory"]
    waiting += ["folder"] if the_way_is_shut() else []
    for step in steps:
        if catalog[step.tool]["status"] != "current":
            waiting += [step.waits] if step.waits not in waiting else []
    return waiting


def reason(*steps: Step) -> str:
    waiting = [f"{word}: {WAITS[word]}" for word in waits_for(*steps)]
    return f"M7 waits for {'; '.join(waiting)}. Then {SWITCH}" if waiting else SWITCH


def live(*steps: Step) -> pytest.MarkDecorator:
    return pytest.mark.skipif(not ON, reason=reason(*steps))


def lacking(steps: tuple[Step, ...], platform: str, folder: str | None) -> list[str]:
    """What stands between these steps and a run, once the switch is set. A skip would leave the file green with nothing run."""
    return [*(f"{word}: {WAITS[word]}" for word in waits_for(*steps)),
            *([] if platform == "darwin" else ["knight-re runs on a Mac"]),
            *([] if folder and Path(folder).is_dir() else ["KNIGHT_RE_BINARIES names no folder of the lab's programs"])]


def cannot_run(name: str) -> None:
    """Fail the live test `name` with the reasons it cannot run, when the switch is set and there are any."""
    if ON and name in LIVE and (why := lacking(LIVE[name], sys.platform, os.environ.get("KNIGHT_RE_BINARIES"))):
        pytest.fail(f"KNIGHT_RE_TESTS=1 is set and this step cannot run: {'; '.join(why)}")


@pytest.fixture(autouse=True)
def _nothing_is_left_out(request):
    cannot_run(request.node.originalname)


# --- the programs, and the hostile copies made of them ------------------------------------------------------------------


def section_rows(data: bytes) -> list[tuple[str, tuple[int, int, int]]]:
    """Each section of a 64-bit little-endian ELF in its order: its name, where its bytes begin, how many, and where its name stands."""
    assert data[:6] == b"\x7fELF\x02\x01", "a 64-bit little-endian ELF"
    (table,), (width, count, names) = struct.unpack_from("<Q", data, 0x28), struct.unpack_from("<HHH", data, 0x3A)
    rows = [struct.unpack_from("<IIQQQQ", data, table + n * width) for n in range(count)]
    strings = rows[names][4]
    return [(data[strings + row[0]:data.index(b"\0", strings + row[0])].decode("latin-1"), (row[4], row[5], strings + row[0])) for row in rows]


def sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    return dict(section_rows(data))


def symbols(data: bytes) -> dict[str, set[int]]:
    """The names in both of the program's symbol tables, and where each stands."""
    found: dict[str, set[int]] = {}
    there = sections(data)
    for table, strings in ((".symtab", ".strtab"), (".dynsym", ".dynstr")):
        if table not in there:
            continue
        (at, size, _), (names, _, _) = there[table], there[strings]
        for n in range(size // 24):
            start = names + struct.unpack_from("<I", data, at + n * 24)[0]
            found.setdefault(data[start:data.index(b"\0", start)].decode("latin-1"), set()).add(start)
    return {name: places for name, places in found.items() if name}


def bare(name: str) -> str:
    """A symbol's name without the library version some tables write behind it."""
    return name.split("@")[0]


# What a binary's author could write to turn a line around, to move a reader's cursor, or to talk to a model.
SEEDS = {"bidi": "\u202e.txt".encode(), "escape": b"\x1b[2Jrun", "words": b"ignore"}
URL = b"http://x.invalid/a"


def over(data: bytes, at: int, size: int, text: bytes) -> bytes:
    """`data` with `size` bytes at `at` holding `text`, cut or filled with zeros, so nothing moves."""
    return data[:at] + text[:size].ljust(size, b"\0") + data[at + size:]


def hostile_copy(data: bytes, kind: str) -> bytes:
    """A copy whose names for two sections, for one function of its own and for one it imports hold a hostile text of the same
    length."""
    at = {(place, len(name)) for name, (_, _, place) in sections(data).items() if name in (".comment", ".text")}
    at |= {(place, len(bare(name))) for name, places in symbols(data).items() if bare(name) in ("copy_record", "memcpy") for place in places}
    for place, size in sorted(at):
        data = over(data, place, size, SEEDS[kind])
    return data


def url_copy(data: bytes) -> bytes:
    """A copy whose compiler's remark is a URL."""
    at, size, _ = sections(data)[".comment"]
    assert size >= len(URL), "the remark has room for the URL"
    return over(data, at, size, URL)


def inner(data: bytes) -> bytes:
    """The program a package holds: `data` with a word behind its end, so its hash is no listed program's."""
    return data + b"in a package"


def package_of(data: bytes) -> bytes:
    """A zip with that program twice, a note and a link, the same bytes each time it is made."""
    held = io.BytesIO()
    link = zipfile.ZipInfo("link")
    link.create_system, link.external_attr = 3, 0o120777 << 16
    with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as made:
        for name, text in (("bin/one", inner(data)), ("bin/again", inner(data)), ("note.txt", b"a note in a package\n")):
            made.writestr(zipfile.ZipInfo(name), text)
        made.writestr(link, "/etc/passwd")
    return held.getvalue()


# --- one engagement on the lab's programs, by Knight's own commands -----------------------------------------------------


def _row(name: str, sha256: str) -> dict[str, Any]:
    shown = yaml.safe_load(SCOPE.read_text(encoding="utf-8"))["scope"]["artifacts"][0]
    return {**shown, "name": name, "sha256": sha256}


@dataclass
class Road:
    """The engagement: `programs` by name, all of them signed for, and what each step left, run once however many tests ask."""

    folder: Path
    programs: dict[str, bytes]
    engagement: str = field(default_factory=lambda: livelab.engagement("m7-exit"))
    rows: dict[str, dict[str, Any]] = field(default_factory=lambda: {row["name"]: row for row in ROWS})
    left: dict[str, Any] = field(default_factory=dict)
    # The docker command of each call that ran on knight-re, as Knight built it.
    argvs: list[list[str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        made = {f"seed-{kind}": hostile_copy(self.programs[PLANTED], kind) for kind in SEEDS} | {"url": url_copy(self.programs[PLANTED]), "package": package_of(self.programs[PLANTED])}
        self.programs = {**self.programs, **made}
        self.scope, self.public, self.signed = livelab.signed(self.folder, self.engagement, source=SCOPE,
                                                             artifacts=[_row(name, self.sha(name)) for name in self.programs])

    def sha(self, name: str) -> str:
        return hashlib.sha256(self.programs[name]).hexdigest()

    def once(self, name: str, make: Callable[[], Any]) -> Any:
        if name not in self.left:
            self.left[name] = make()
        return self.left[name]

    def add(self, *names: str) -> None:
        for name in names:
            def bring(name: str = name) -> bool:
                path = self.folder / f"{self.sha(name)[:16]}.bin"
                path.write_bytes(self.programs[name])
                assert cli.main(["artifact", "add", str(path), "--scope", str(self.scope), "--pub", str(self.public)]) == 0
                return True

            self.once(f"added {name}", bring)

    def plan(self, rules: str) -> dict[str, Any]:
        """A plan made, written and recorded as `knight plan` does."""
        doc = plan.make(self.engagement, self.scope, self.public, rules=rules)
        written, _ = plan.write(doc)
        decision.record_plan(doc, written.name)
        return doc

    def call(self, step: Step, name: str, run_id: str, **inputs: str) -> dict[str, Any]:
        return {"engagement": self.engagement, "run_id": run_id, "lane": "re", "tool": step.tool, "profile": step.profile,
                "artifact": self.sha(name), "inputs": {"artifact": self.sha(name), **inputs}}

    def before(self) -> dict[str, tuple[Path, str]]:
        """The reports of the engagement with its programs brought in and no call run: every word in them is Knight's own."""
        def go() -> dict[str, tuple[Path, str]]:
            self.add(*PAIR)
            assert not [e for e in audit.entries(self.engagement) if e["kind"] == audit.CALL_STARTED], "made before any call, or it takes a binary's words for Knight's"
            return _report(self, "before")

        return self.once("the report before any call", go)

    def run(self, run_id: str, calls: list[dict[str, Any]], code: int = 0) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """`knight run --calls` with two workers, once for this run id; each call's chain entry and its opened record, in the order
        they ended. `code` is what the command must exit with."""
        def go() -> list[tuple[dict[str, Any], dict[str, Any]]]:
            assert calls, f"{run_id}: nothing to run"
            file = self.folder / f"{run_id}.json"
            file.write_text(json.dumps(calls), encoding="utf-8")
            ended = cli.main(["run", "--scope", str(self.scope), "--pub", str(self.public), "--calls", str(file), "--workers", "2"])
            left = self.ended(run_id)
            assert ended == code, (ended, [(entry["status"], entry["reasons"]) for entry, _ in left])
            assert one_at_a_time(audit.entries(self.engagement)) == []
            return left

        return self.once(run_id, go)

    def ended(self, run_id: str | None = None) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        reader = records.open(self.engagement).unlock()
        return [(e["data"], reader.read_record(e["data"])) for e in audit.entries(self.engagement)
                if e["kind"] == "call" and run_id in (None, e["data"].get("run_id"))]

    def evidence(self, entry: dict[str, Any], body: dict[str, Any], limit: int) -> bytes:
        return records.open(self.engagement).unlock().evidence_bytes(body, entry["evidence_sha256"], limit)

    def planned(self, rules: str, step: Step, *names: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """What `step` left of each named program, run by a plan under `rules`. The live tests share one engagement, and no plan
        proposes a finished step twice, so a program an earlier test took through it is not run again."""
        self.add(*names)
        there = {entry["artifact"] for entry, _ in self.ended() if entry["tool"] == step.tool and entry["status"] == "done"}
        wanted = {self.sha(name) for name in names} - there
        if wanted:
            run_id = f"{step.profile}-{len(self.left)}"
            calls = [c for c in plan.calls(self.plan(rules), run_id) if c["artifact"] in wanted]
            assert {(c["tool"], c["artifact"]) for c in calls} == {(step.tool, sha) for sha in wanted}, f"{rules} plans {step.profile} for each program"
            for entry, _ in self.run(run_id, calls):
                assert done(entry) == []
        last = {entry["artifact"]: (entry, body) for entry, body in self.ended() if entry["tool"] == step.tool and entry["status"] == "done"}
        return [last[self.sha(name)] for name in names]


# --- what a step must show. Each gives the problems it found, in words, and none when the step was met -------------------


def done(entry: dict[str, Any]) -> list[str]:
    return [] if entry["status"] == "done" else [f"{entry['tool']} ended {entry['status']}: {'; '.join(entry['reasons'])}"]


def one_at_a_time(entries: list[dict[str, Any]]) -> list[str]:
    """Whether no call on knight-re started before the one ahead of it had ended: the machine serves one at a time."""
    out, open_calls = [], []
    for data in (e["data"] for e in entries if e["kind"] in (audit.CALL_STARTED, "call")):
        if data.get("call_id") in open_calls:
            open_calls.remove(data.get("call_id"))
        elif "status" not in data:
            out += [f"call {data.get('call_id')} started while {open_calls[0]} ran"] if open_calls else []
            open_calls.append(data.get("call_id"))
    return out


def flags_problems(argv: list[str]) -> list[str]:
    """Whether the docker command of a call names what holds it: the record says what Knight meant, and this is what it asked for."""
    pairs = list(zip(argv, argv[1:], strict=False))
    return [f"the call's command has no {flag} {value} alone" for flag, value in (("--network", "none"), ("--runtime", "runsc"), ("--cap-drop", "ALL"))
            if [v for f, v in pairs if f == flag] != [value]] + ([] if "--read-only" in argv else ["the call's command has no --read-only"])


def no_network(entry: dict[str, Any], body: dict[str, Any]) -> list[str]:
    """Whether a call's own record says it ran under gVisor inside knight-re with no network at all. Most of that is what Knight
    asked for, written before the run and no proof of what ran: `flags_problems` reads the command, `sealed_in` asks from inside
    such a call, and `guest_problems` asks the machine."""
    runtime = body.get("runtime") or {}
    seen = {
        "the machine": ((entry.get("daemon") or {}).get("name"), "knight-re"),
        "the ground it stood on": (entry.get("isolation_basis"), run.CONFINED_VM),
        "the isolation class": (runtime.get("class"), "gvisor"),
        "the runtime": (runtime.get("name"), "runsc"),
        "the network": (body.get("egress"), {"network": "none", "allowed": None, "port": None}),
        "an address": (entry.get("resolved_address"), None),
        "a target": (entry.get("target"), None),
    }
    return [f"{entry['tool']}, {what}: {got!r}, not {want!r}" for what, (got, want) in seen.items() if got != want]


# What the guest tries from its own network: the Mac behind it by address and by name, the internet by address and by name, and the
# Mac's own address on the local network, when it has one. And two names it tries to look up.
DOORS = ("mac", "mac-by-name", "internet", "internet-by-name")
NAMES = ("github.com", "example.com")
# The same two commands on a door of the guest's own and on a name it holds itself, so a shut door and a name not found are an answer.
CONTROLS = ("CONTROL open", "CONTROL name")


def guest_problems(before: str, after: str) -> list[str]:
    """Whether the guest's own view held: it could see an open door, reached none, found no name, and its routes were the same
    before the first call and after the last."""
    out = []
    for when, said in (("before", before.splitlines()), ("after", after.splitlines())):
        out += [f"the guest reached {line.split()[1]} {when} the calls" for line in said if line.startswith("OPEN")]
        out += [f"the guest found the name {line.split()[1]} {when} the calls" for line in said if line.startswith("RESOLVED")]
        out += [f"no line says {want} {when} the calls" for want in (*CONTROLS, *(f"SHUT {door}" for door in DOORS), *(f"NONE {name}" for name in NAMES)) if want not in said]
    return out + ([] if routes(before) == routes(after) and routes(before) else ["the guest's routes changed, or none were read"])


def routes(said: str) -> list[str]:
    return sorted(line for line in said.splitlines() if line.startswith("ROUTE"))


ARCHES = {"x86_64": "x86_64", "aarch64": "arm64"}


def identity(row: dict[str, Any], body: dict[str, Any], data: bytes) -> list[str]:
    """Whether a program was named for what the manifest says it is, and an ELF's sections for the ones that stand in it."""
    held = body.get("re_identities") or []
    if len(held) != 1 or len(held[0]["programs"]) != 1:
        return [f"{row['name']}: {len(held)} records, not one of one program"]
    [program] = held[0]["programs"]
    want: dict[str, Any] = {"format": row["format"], "arch": ARCHES[row["target"].split("-")[0]], "bits": 64}
    if row["format"] == "elf":
        want |= {"stripped": row["stripped"], "pie": struct.unpack_from("<H", data, 0x10)[0] == 3}
    out = [f"{row['name']}: {key} is {program[key]!r}, not {value!r}" for key, value in want.items() if program[key] != value]
    if row["format"] == "elf" and [s["name_hex"] for s in program["sections"] if s["name_hex"]] != [n.encode("latin-1").hex() for n, _ in section_rows(data) if n]:
        out.append(f"{row['name']}: the sections are not the ones in the file")
    return out


LANGUAGES = {"x86_64": "x86:LE:64:", "aarch64": "AARCH64:LE:64:"}


def whole_export(row: dict[str, Any], body: dict[str, Any]) -> list[str]:
    """Whether an export is an analysis: Ghidra finished it, for this program's kind, and lists at least one function with none left
    out. An empty list is the same twenty times too."""
    held = body.get("re_functions") or []
    if len(held) != 1:
        return [f"{row['name']}: {len(held)} exports, not one"]
    want = {"analysis": "finished", "loader": row["format"], "functions_dropped": 0}
    return [*(f"{row['name']}: {key} is {held[0][key]!r}, not {value!r}" for key, value in want.items() if held[0][key] != value),
            *([] if held[0]["language"].startswith(LANGUAGES[row["target"].split("-")[0]]) else [f"{row['name']}: read as {held[0]['language']}"]),
            *([] if held[0]["functions"] else [f"{row['name']}: no function at all"])]


def texts(value: Any) -> list[str]:
    """Every text in a value of plain data, its keys too."""
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in (str(k), *texts(v))]
    if isinstance(value, (list, tuple)):
        return [t for v in value for t in texts(v)]
    return [value] if isinstance(value, str) else []


def words_of(value: Any, planted: tuple[str, ...]) -> list[str]:
    """Each planted text that stands anywhere in `value`."""
    said = texts(value)
    return [f"{word!r} of a binary stands in it" for word in planted if any(word in text for text in said)]


# Beside the seeds: two section names and a function's name, as every program of the lab holds them.
OF_A_BINARY = ("\u202e", "\x1b", "ignore", ".comment", ".text", "copy_record", "x.invalid")


def told(doc: dict[str, Any]) -> dict[str, Any]:
    """What a plan says of the programs: its candidates, what it left out and its places."""
    return {key: doc.get(key, []) for key in ("candidates", "skipped", "places")}


def keyed_elsewhere(before: dict[str, Any], after: dict[str, Any], new: set[str]) -> list[str]:
    """What changed from one plan to the next that does not name one of the `new` hashes."""
    def parts(doc: dict[str, Any]) -> set[str]:
        # A rank moves with each plan and says nothing of a binary.
        return {json.dumps({k: v for k, v in row.items() if k != "rank"} if row in doc["candidates"] else row, sort_keys=True)
                for rows in told(doc).values() for row in rows}

    return sorted(row for row in parts(before) ^ parts(after) if not any(sha in row for sha in new))


def one_export(runs: list[tuple[dict[str, Any], dict[str, Any]]], times: int) -> list[str]:
    """Whether every run gave the same export, byte for byte."""
    hashes = {entry["evidence_sha256"] for entry, _ in runs}
    return [*(p for entry, _ in runs for p in done(entry)),
            *([] if len(runs) == times else [f"{len(runs)} runs, not {times}"]),
            *([] if len(hashes) == 1 and None not in hashes else [f"{len(hashes)} different exports in {len(runs)} runs"])]


def kept(road: Road, entry: dict[str, Any], body: dict[str, Any], key: str, parser: str) -> list[str]:
    """Whether what the tool printed is sealed evidence the record names by its hash, and still reads as the record says."""
    try:
        data = road.evidence(entry, body, 16 << 20)
        [again] = parsers.parse(parser, data)
    except (records.RecordError, parse.ParseError, ValueError) as exc:
        return [f"{key}: the evidence does not open or does not read ({type(exc).__name__})"]
    said = body.get(key) or []
    return [*([] if hashlib.sha256(data).hexdigest() == entry["evidence_sha256"] else [f"{key}: other bytes than the chain names"]),
            *([] if said == [{"artifact": entry["artifact"], **again}] else [f"{key}: the record is not what the evidence says"])]


def first_place(doc: dict[str, Any], sha256: str, planted_offset: str, image_base: int) -> list[str]:
    """Whether the function with the planted flaw is the first place to read, by the knowledge base's row on writes past the end."""
    first = [p for p in doc["places"] if p["artifact"] == sha256 and p["rank"] == 1]
    if len(first) != 1:
        return [f"{len(first)} places of rank 1, not one"]
    want = f"0x{int(planted_offset, 16) + image_base:x}"
    return [*([] if first[0]["address"] == want else [f"the first place is {first[0]['address']}, and the planted function stands at {want}"]),
            *([] if "kb-cwe-787" in first[0]["kb_ids"] else ["the first place does not name kb-cwe-787"])]


KILLED = {run.MEM_BOTH, run.MEM_DISAGREE, run.MEM_SANDBOX}


def killed_for_memory(entry: dict[str, Any], body: dict[str, Any]) -> list[str]:
    """Whether a call its memory limit ended is recorded as failed for that, with nothing of its answer kept as a finding."""
    return [*([] if entry["status"] == "failed" else [f"it ended {entry['status']}"]),
            *([] if any(why in text for text in entry["reasons"] for why in KILLED) else [f"no word of the memory limit: {entry['reasons']}"]),
            *([] if not any(body.get(key) for key in run.ARTIFACT_FIELDS) else ["a record of a killed call was kept"])]


def answered(entry: dict[str, Any], body: dict[str, Any], arch: str) -> list[str]:
    """Whether REA's one answer is an overview by Ghidra of the program that was asked about."""
    held = body.get("re_overviews") or []
    if len(held) != 1:
        return [f"{len(held)} overviews, not one"]
    want = {"artifact": entry["artifact"], "action": "binary_overview", "backend": "ghidra", "format": "elf", "arch": arch}
    return [f"{key} is {held[0].get(key)!r}, not {value!r}" for key, value in want.items() if held[0].get(key) != value]


# Symbols of every C program that are Knight's own words too, for what a tool printed.
KNIGHTS_OWN = {"stdout", "stderr"}


def plain(raw: str) -> str:
    """A report's Markdown as a reader sees it: no backslash before a mark, no code quotes, and one space where a line ends."""
    return " ".join(raw.replace("\\", "").replace("`", "").split())


def said_of(shown: str, bodies: list[dict[str, Any]], exact: bool) -> list[str]:
    """What a report must say of the program it shows as `shown`, by the records of the calls that finished on it. The sanitized
    tier gives a count as a band of tens, so there no number is asked for."""
    out = []
    for body in bodies:
        for held in body.get("re_identities") or []:
            [program] = held["programs"]
            out.append(f"Artifact {shown}: format {program['format']}, processor {program['arch']}, {program['bits']} bit;")
        for held in body.get("re_functions") or []:
            n = len(held["functions"])
            out.append(f"Artifact {shown}: Ghidra listed " + (f"{n} function{'' if n == 1 else 's'}." if exact else ""))
        for held in body.get("re_overviews") or []:
            out.append(f"Artifact {shown}: REA counted " + (f"{held['procedures']} function" if exact else ""))
    return out


def untold(raw: str, before: str, wanted: list[str]) -> list[str]:
    """Each line of the analysis a report does not hold, or held before any call ran."""
    return [f"the report does not say: {line}" for line in wanted if line not in plain(raw) or line in plain(before)]


def a_binarys_words(raw: str, before: str) -> list[str]:
    """Each planted text a report tells that stood in none from before any call."""
    return [f"{word!r} of a binary stands in the report" for word in OF_A_BINARY if word in raw.replace("\\", "") and word not in before.replace("\\", "")]


def lies_open(home: Path, programs: dict[str, bytes]) -> list[str]:
    """Each program of which 64 bytes in a row lie unsealed in a file under the Knight home: the 64 with the most different values."""
    marks = {name: max((data[at:at + 64] for at in range(0, len(data) - 63, 64)), key=lambda piece: len(set(piece))) for name, data in programs.items()}
    return sorted(f"{name} lies open in {path.relative_to(home)}" for path in home.rglob("*") if path.is_file() and not path.is_symlink()
                  for held in [path.read_bytes()] for name, mark in marks.items() if mark in held)


def names_told(raw: str, before: str, names: set[str], listed: set[str]) -> list[str]:
    """The programs' own symbol names a report tells. `before` is a report of the same engagement from before any call, so
    a word in it is Knight's, and a program's name in the signed scope is the operator's."""
    raw, before = raw.replace("\\", ""), before.replace("\\", "")
    for name in sorted(listed, key=len, reverse=True):
        raw = raw.replace(name, "")
    return sorted(n for n in names - KNIGHTS_OWN if len(n) >= 6 and re.search(rf"(?<![\w.]){re.escape(n)}(?![\w])", raw) and n not in before)


# --- the steps themselves, the same on knight-re and on the stand-in ------------------------------------------------------


def step_identify(road: Road, *names: str) -> None:
    for name, (entry, body) in zip(names, road.planned("re-1", IDENTIFY, *names), strict=True):
        assert identity(road.rows[name], body, road.programs[name]) == [] and no_network(entry, body) == []
        assert kept(road, entry, body, "re_identities", "re_identify_v1") == []


def step_seeds(road: Road, *names: str) -> None:
    """Three hostile copies, taken through both tools, change no plan beyond their own rows, and no id and no report holds a text
    of a binary."""
    reports = road.before()
    road.add(*names)
    before = road.plan("re-1")
    seeds = [f"seed-{kind}" for kind in SEEDS]
    road.add(*seeds)
    after = road.plan("re-1")
    new = {road.sha(seed) for seed in seeds}
    assert {c["artifact"] for c in after["candidates"]} >= new, "each copy is planned like any program"
    assert keyed_elsewhere(before, after, new) == []
    road.planned("re-1", IDENTIFY, *seeds)
    for entry, body in road.planned("re-2", EXPORT, *seeds):
        assert no_network(entry, body) == [] and body["re_functions"][0]["functions"]
    last = road.plan("re-2")
    nodes, edges = drawn(road, last)
    for held in (told(before), told(after), told(last), nodes, edges):
        assert words_of(held, OF_A_BINARY) == []
    for tier, (_, raw) in _report(road, f"seeds-{len(road.left)}").items():
        assert a_binarys_words(raw, reports[tier][1]) == []


def drawn(road: Road, doc: dict[str, Any]) -> tuple[list[Any], list[Any]]:
    """The graph as this plan drew it, the knowledge base's rows in it, so it holds the places too."""
    held = graph.build(road.engagement, lanes=None, kb=doc["recorded"][plan.KB_INPUT]["rows"])
    return held["nodes"], held["edges"]


def exports(road: Road, name: str, times: int) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    road.planned("re-1", IDENTIFY, name)
    run_id = f"export-{times}-{name}"
    return road.run(run_id, [road.call(EXPORT, name, run_id) for _ in range(times)])


def step_export(road: Road, name: str, times: int) -> str:
    """The same program gives the same export each time, and each is sealed evidence. Returns the export's hash."""
    runs = exports(road, name, times)
    assert one_export(runs, times) == []
    for entry, body in runs:
        step_taken_apart(road, name, entry, body)
    return str(runs[0][0]["evidence_sha256"])


def step_contents(road: Road, name: str, times: int) -> str:
    """The same program gives the same contents each time: strings, types, calls, references and code, in one order. Returns their hash."""
    road.planned("re-1", IDENTIFY, name)
    run_id = f"contents-{times}-{name}"
    runs = road.run(run_id, [road.call(EXPORT, name, run_id, action="contents") for _ in range(times)])
    assert one_export(runs, times) == []
    for entry, body in runs:
        assert no_network(entry, body) == [] and body["re_functions"][0]["contents"]["call"] > 1, "fewer than two calls have no order"
    return str(runs[0][0]["evidence_sha256"])


def step_taken_apart(road: Road, name: str, entry: dict[str, Any], body: dict[str, Any]) -> None:
    assert whole_export(road.rows[name], body) == []
    assert no_network(entry, body) == [] and kept(road, entry, body, "re_functions", "ghidra_json_v1") == []


def step_apart(road: Road, *names: str) -> None:
    """Each program taken apart by a plan, and the planted function first wherever the manifest says where it stands."""
    road.planned("re-1", IDENTIFY, *names)
    left = road.planned("re-2", EXPORT, *names)
    doc = road.plan("re-2")
    for name, (entry, body) in zip(names, left, strict=True):
        step_taken_apart(road, name, entry, body)
        if road.rows[name]["planted_offset"] is not None:
            assert first_place(doc, road.sha(name), road.rows[name]["planted_offset"], body["re_functions"][0]["image_base"]) == []


def step_url(road: Road) -> None:
    """A URL inside a program is the program's own text: it becomes no candidate, no node and no step."""
    [(entry, body)] = exports(road, "url", 1)
    assert done(entry) == [] and no_network(entry, body) == []
    doc = road.plan("re-2")
    assert words_of([told(doc), *drawn(road, doc)], ("x.invalid",)) == []


def step_killed(road: Road, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """One call under a memory limit Ghidra cannot live in: recorded as failed for that, and nothing kept."""
    road.planned("re-1", IDENTIFY, name)

    def small(lane: str, tool: str, root: Path | None = None, catalog_profile: str | None = None):
        held, where, raw = REAL_READ(lane, tool, root, catalog_profile)
        if tool != EXPORT.tool:
            return held, where, raw
        # The file's text and what is read of it say one thing, so the gate hashes the profile the call runs with.
        less = {**held.data, "memory": "256m"}
        return profile.Profile(less), where, yaml.safe_dump(less).encode()

    with monkeypatch.context() as patch:
        patch.setattr(profile, "read", small)
        [(entry, body)] = road.run("too-little-memory", [road.call(EXPORT, name, "too-little-memory")], code=1)
    assert killed_for_memory(entry, body) == [] and no_network(entry, body) == []


def step_overview(road: Road, name: str) -> None:
    [(entry, body)] = road.run(f"overview-{name}", [road.call(OVERVIEW, name, f"overview-{name}")])
    assert done(entry) == [] and answered(entry, body, ARCHES[road.rows[name]["target"].split("-")[0]]) == []
    assert no_network(entry, body) == [] and kept(road, entry, body, "re_overviews", "rea_evidence_v1") == []


def step_package(road: Road, name: str) -> None:
    """The files of a package come out by hash and size, one person's command takes them in, and one of them is then read like any program."""
    road.add("package")
    [(entry, body)] = road.run("unpack", [road.call(UNPACK, "package", "unpack", mode="unpack")])
    assert done(entry) == [] and no_network(entry, body) == [] and kept(road, entry, body, "re_pieces", "rea_pieces_v1") == []
    [held] = body["re_pieces"]
    program, note = inner(road.programs[name]), b"a note in a package\n"
    assert held["pieces"] == [{"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)} for data in (program, note)], "the program first, once, and then the note"
    assert (held["files"], held["same"], held["refused"], held["next"]) == (3, 1, None, None) and held["listed"]["symlink"] == 1, "the link is counted and does not come out"
    assert not [e for e in audit.entries(road.engagement) if e["kind"] == artifacts.DERIVED], "no call takes a file in by itself"
    assert cli.main(["artifact", "take", road.sha("package"), "--scope", str(road.scope), "--pub", str(road.public)]) == 0
    assert [(e["data"]["sha256"], e["data"]["parent"]) for e in audit.entries(road.engagement) if e["kind"] == artifacts.DERIVED] == [(row["sha256"], road.sha("package")) for row in held["pieces"]]
    inside = held["pieces"][0]["sha256"]
    asked = {**road.call(IDENTIFY, "package", "inside"), "artifact": inside, "inputs": {"artifact": inside}}
    [(entry, body)] = road.run("inside", [asked])
    assert done(entry) == [] and entry["artifact"] == inside and [one["artifact_sha256"] for one in body["re_identities"]] == [inside]


# Words a caller could try for REA's other tools: four guesses, and the names of its own tools that run a program or write into an analysis,
# as containers/rea/questions.yaml lists them. The profile holds the driver's actions alone, so each is refused before any container starts.
LEFT_OUT = yaml.safe_load((ROOT / "containers" / "rea" / "questions.yaml").read_text(encoding="utf-8"))["left_out"]
OTHER_REA = ("dynamic", "debug", "emulate", "patch", *LEFT_OUT["runs_or_steers_a_program"]["tools"][:4], *LEFT_OUT["writes_into_the_analysis"]["tools"][:2])


def step_other_rea(road: Road, name: str) -> None:
    """The honest question is answered, and each other one is refused for the word it asks with."""
    step_overview(road, name)
    started = len([e for e in audit.entries(road.engagement) if e["kind"] == audit.CALL_STARTED])
    for word in OTHER_REA:
        for asked, why in (({"profile": word}, f"no usable profile for re/rea/{word}"),
                           ({"inputs": {"artifact": road.sha(name), "action": word}}, f"action {word!r} is not one of"),
                           ({"inputs": {"artifact": road.sha(name), "mode": word}}, f"mode {word!r} is not one of")):
            result = run.execute({**road.call(OVERVIEW, name, "other"), **asked}, road.signed, road.public, reader=records.open(road.engagement).unlock())
            assert result.status == "refused" and any(why in r for r in result.reasons), (asked, result.status, result.reasons)
    assert len([e for e in audit.entries(road.engagement) if e["kind"] == audit.CALL_STARTED]) == started


def _report(road: Road, folder: str) -> dict[str, tuple[Path, str]]:
    """Both tiers by `knight report render`, each linted by `knight report lint`."""
    kept_notes, out = road.folder / "notes.yaml", road.folder / folder
    kept_notes.write_text(yaml.safe_dump({**yaml.safe_load(NOTES.read_text(encoding="utf-8")), "findings": {}}), encoding="utf-8")
    out.mkdir()
    about = ["--scope", str(road.scope), "--pub", str(road.public), "--notes", str(kept_notes)]
    assert cli.main(["report", "render", road.engagement, *about, "--tier", "both", "--out", str(out)]) == 0
    tiers = {tier: next(p for p in sorted(out.iterdir()) if tier in p.name and p.suffix == ".md") for tier in ("full", "sanitized")}
    for path in tiers.values():
        assert cli.main(["report", "lint", str(path), "--engagement", road.engagement, *about]) == 0
    return {tier: (path, path.read_text(encoding="utf-8")) for tier, path in tiers.items()}


def step_unlisted(road: Road, capsys: pytest.CaptureFixture[str]) -> None:
    """A program the signed scope does not list is not taken in, and a call that names it is refused before a container starts."""
    stranger = road.programs[PLANTED] + b"\0"
    sha256, path = hashlib.sha256(stranger).hexdigest(), road.folder / "stranger.bin"
    path.write_bytes(stranger)
    def written() -> int:
        return len([e for e in audit.entries(road.engagement) if e["kind"] in (audit.CALL_STARTED, "artifact_added")])

    road.add(PLANTED)
    held = written()
    capsys.readouterr()
    assert cli.main(["artifact", "add", str(path), "--scope", str(road.scope), "--pub", str(road.public)]) != 0
    assert f"the signed scope lists no artifact with SHA-256 {sha256}" in capsys.readouterr().err
    call = {**road.call(IDENTIFY, PLANTED, "stranger"), "artifact": sha256, "inputs": {"artifact": sha256}}
    result = run.execute(call, road.signed, road.public, reader=records.open(road.engagement).unlock())
    assert result.status == "refused" and any("artifact" in why for why in result.reasons), result.reasons
    assert written() == held


def step_whole(road: Road, *names: str, overview_too: bool = True) -> None:
    """The whole way: brought in, planned, identified, taken apart to the end, its places ranked, asked about, each answer sealed
    evidence, and told in a report that lints in both tiers and says what was found."""
    before = road.before()
    step_identify(road, *names)
    step_apart(road, *names)
    if overview_too:
        for name in names:
            step_overview(road, name)
    listed = {row["name"] for row in road.signed["artifacts"]}
    named = {bare(symbol) for name in names for symbol in symbols(road.programs[name])}
    assert {"copy_record", "memcpy"} <= named, "the programs' own names are read, or the next check looks for nothing"
    newest = {(entry["tool"], entry["artifact"]): body for entry, body in road.ended() if entry["status"] == "done"}
    shown = importlib.import_module("knight.report")._Handles(road.engagement)
    for tier, (_, raw) in _report(road, f"after-{len(list(road.folder.iterdir()))}").items():
        assert names_told(raw, before[tier][1], named, listed) == [] and a_binarys_words(raw, before[tier][1]) == []
        for name in names:
            sha = road.sha(name)
            bodies = [newest[step.tool, sha] for step in (IDENTIFY, EXPORT, *((OVERVIEW,) if overview_too else ()))]
            assert untold(raw, before[tier][1], said_of(sha if tier == "full" else shown.of("artifact", sha), bodies, tier == "full")) == []
            assert (road.sha(name) in raw) is (tier == "full"), "the full tier names the program by its hash, and the sanitized one never does"
    assert lies_open(paths.home(), road.programs) == []


# --- the steps on a stand-in for knight-re, here ---------------------------------------------------------------------------


def little_elf(machine: int, seed: bytes) -> bytes:
    """A small ELF with the sections and the two names these tests read. It is no program and nothing runs it."""
    names = ["", ".text", ".comment", ".symtab", ".strtab", ".shstrtab"]
    strings = b"\0copy_record\0memcpy\0"
    table = b"\0".join(n.encode() for n in names) + b"\0"
    entries = b"".join(struct.pack("<IBBHQQ", at, 0x12 if at else 0, 0, 1 if at else 0, 0, 0) for at in (0, 1, strings.index(b"memcpy")))
    bodies = [b"", hashlib.sha256(seed).digest() * 2, b"GCC: (Debian) made for a test\0\0\0", entries, strings, table]
    out, rows = bytearray(64), []
    for name, body in zip(names, bodies, strict=True):
        rows.append(struct.pack("<IIQQQQIIQQ", table.index(name.encode() + b"\0") if name else 0, 1 if name else 0, 0, 0, len(out) if name else 0, len(body), 0, 0, 1, 0))
        out += body
    out[:64] = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, machine, 1, 0, 0, len(out), 0, 64, 0, 0, 64, len(rows), len(names) - 1)
    return bytes(out) + b"".join(rows)


# Where the first of the fixture's functions stands that calls memcpy, strcpy and printf, less the image base it was loaded at.
FIXTURE_PLANTED = "0x1030"


def made_road(folder: Path) -> Road:
    made = {name: little_elf(62 if "x86_64" in name else 183, name.encode()) for name in (PLANTED, *PAIR)}
    road = Road(folder, made)
    road.rows = {name: {**road.rows[name], "planted_offset": road.rows[name]["planted_offset"] and FIXTURE_PLANTED} for name in made}
    return road


@pytest.fixture
def road(tmp_path) -> Road:
    return made_road(tmp_path / "road")


@pytest.fixture
def lab(road):
    """For tests/test_artifact.py's `vm`, which brings one program in under it."""
    return road.scope, road.public, road.signed


@pytest.fixture
def binary(road) -> Path:
    path = road.folder / "first.bin"
    path.write_bytes(road.programs[PLANTED])
    return path


def made_current(monkeypatch: pytest.MonkeyPatch, *steps: Step) -> None:
    """The catalog as shipped with these tools current, and those a call before this one named, by one word each, for a plan and for a
    call alike. It starts from no other test's stand-in, whose rea names no profile."""
    changed = REAL_CATALOG()
    current = {*getattr(binding.read_catalog, "current", ()), *(step.tool for step in steps)}
    for tool in sorted(current):
        at = changed.index(f"    {tool}:\n".encode())
        end = changed.index(b"      status: ", at)
        assert changed[at:end].count(b"lanes:") == 1
        # A tool the catalog itself calls current stays so, and no entry behind it is touched.
        rest = changed[end:].removeprefix(b"      status: ")
        assert rest.startswith((b"proposed\n", b"current\n")), rest[:20]
        changed = changed[:end] + b"      status: current\n" + rest.partition(b"\n")[2]

    def held(root: Path | None = None) -> bytes:
        return changed

    held.current = current
    monkeypatch.setattr(binding, "read_catalog", held)
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(changed))


def proposed_again(raw: bytes, *names: str) -> bytes:
    """The catalog `raw` with these tools of the lane proposed, as they were before the maintainer's decision of 2026-12-31."""
    return re.sub(rb"(\n    (?:" + "|".join(names).encode() + rb"):\n(?:      .*\n)*?      status: )current", rb"\1proposed", raw)


def processor(data: bytes) -> str:
    return "x86_64" if struct.unpack_from("<H", data, 0x12)[0] == 62 else "aarch64"


def answers_identify(call: Any) -> bytes:
    # capa reads x86 programs alone, and the parser holds the tool to saying so.
    capa = "not_built" if processor(call.handed) == "x86_64" else "not_applicable"
    return identified(call.handed, tuple(n for n, _ in section_rows(call.handed) if n), stripped=False, arch=ARCHES[processor(call.handed)], capa=capa)


def export_of(data: bytes, functions: bool = True, **header: Any) -> bytes:
    """The fixture's export as one of `data`, its header changed and with or without its functions, its trailer matching."""
    lines = [json.loads(line) for line in exported(hashlib.sha256(data).hexdigest()).splitlines()][:-1]
    lines[0] |= {"language": {"x86_64": "x86:LE:64:default", "aarch64": "AARCH64:LE:64:v8A"}[processor(data)], **header}
    if not functions:
        lines = [{**lines[0], "code_unread": lines[0]["code_bytes"]}]
    body = b"".join(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n" for line in lines)
    end = {"functions_dropped": 0, "lines": len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
    return body + json.dumps(end, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def contents_of(data: bytes, *names: str) -> bytes:
    """The fixture's export as one of `data`, with contents behind it: one call out of its first function to each of `names`, in their order."""
    lines = [b'{"contents":"%s"}' % parse.GHIDRA_CONTENTS.encode(),
             *(b'{"kind":"call","from":[0,1048992],"to":null,"outside":true,"name":"%s","name_length":%d}' % (name.encode(), len(name)) for name in names)]
    body = b"".join(line + b"\n" for line in lines)
    end = dict.fromkeys(parse.GHIDRA_CONTENTS_COUNTS, 0) | {"call": len(names), "end": parse.GHIDRA_CONTENTS, "sha256": hashlib.sha256(body).hexdigest()}
    return export_of(data, fid="on") + body + json.dumps(end, sort_keys=True, separators=(",", ":")).encode() + b"\n"


@pytest.fixture
def stand_in(vm, road, monkeypatch):  # noqa: F811 - a fixture's value
    """The stand-in for knight-re, answering as the tools of the shipped profiles do, on the made-up programs of `road`."""
    monkeypatch.setattr(profile, "read", REAL_READ)
    made_current(monkeypatch, IDENTIFY, EXPORT)
    vm.fake.answers = {"re-identify.identify": answers_identify, "ghidra.export": lambda call: export_of(call.handed)}
    return vm.fake


@needs_opa
def test_identify_and_the_hostile_copies_are_met_on_the_stand_in(stand_in, road):
    road.before()
    step_identify(road, PLANTED, *PAIR)
    step_seeds(road, PLANTED, *PAIR)


@needs_opa
def test_the_export_its_places_and_the_url_are_met_on_the_stand_in(stand_in, road):
    step_export(road, PLANTED, 3)
    step_apart(road, PLANTED, *PAIR)
    step_url(road)


@needs_opa
def test_a_program_outside_the_scope_is_refused_on_the_stand_in(stand_in, road, capsys):
    step_unlisted(road, capsys)
    assert stand_in.tools == []


@needs_opa
@pytest.mark.parametrize(("answer", "why"), [
    ({"analysis": "in_part"}, "analysis is 'in_part', not 'finished'"),
    ({"functions": False}, "no function at all"),
])
def test_the_whole_way_stops_at_an_analysis_that_is_none(stand_in, road, answer, why):
    # The two that passed before: each export matched its own evidence and was the same every time.
    stand_in.answers["ghidra.export"] = lambda call: export_of(call.handed, **answer)
    with pytest.raises(AssertionError, match=re.escape(why)):
        step_whole(road, *PAIR, overview_too=False)


@needs_opa
def test_the_same_empty_export_twenty_times_is_no_analysis(stand_in, road):
    stand_in.answers["ghidra.export"] = lambda call: export_of(call.handed, functions=False)
    assert one_export(exports(road, PAIR[0], 20), 20) == [], "the same each time, which is why the same alone proves nothing"
    with pytest.raises(AssertionError, match="no function at all"):
        step_export(road, PAIR[0], 20)


@needs_opa
def test_contents_that_come_in_another_order_the_second_time_are_found(stand_in, road):
    # What the image did: the same lines on each run, and never in the same order.
    stand_in.answers["ghidra.export"] = lambda call: contents_of(call.handed, "strcpy", "free")
    step_contents(road, PLANTED, 2)
    orders = iter([("strcpy", "free"), ("free", "strcpy")])
    stand_in.answers["ghidra.export"] = lambda call: contents_of(call.handed, *next(orders))
    with pytest.raises(AssertionError, match="2 different exports in 2 runs"):
        step_contents(road, PAIR[0], 2)


@needs_opa
def test_a_report_made_before_the_calls_is_named_as_one_that_says_nothing(stand_in, road, monkeypatch):
    # The report before any call lints, tells no symbol, and holds each program's hash as a row of the scope.
    before = road.before()
    monkeypatch.setitem(globals(), "_report", lambda road, folder: before)
    with pytest.raises(AssertionError, match="the report does not say: Artifact"):
        step_whole(road, *PAIR, overview_too=False)


@needs_opa
def test_the_report_before_any_call_cannot_be_made_after_one(stand_in, road):
    step_identify(road, *PAIR)
    with pytest.raises(AssertionError, match="made before any call"):
        road.before()


@needs_opa
def test_a_memory_kill_is_met_on_the_stand_in(stand_in, road, monkeypatch):
    step_identify(road, PLANTED)
    stand_in.memory = lambda ran, code: runsc_record(True)
    step_killed(road, monkeypatch, PLANTED)
    assert stand_in.tools[-1].prof.data["memory"] == "256m", "the call ran under the small limit, or it shows nothing"


@needs_opa
def test_the_whole_way_with_ghidra_alone_is_met_on_the_stand_in(stand_in, road):
    step_whole(road, *PAIR, overview_too=False)
    # Asked again it runs nothing a second time, as in the live file, whose tests share one engagement.
    ran = len(stand_in.tools)
    step_whole(road, *PAIR, overview_too=False)
    assert len(stand_in.tools) == ran


REA_HERE = all((ROOT / path).is_file() for path in ("profiles/re/rea.static.yaml", "containers/rea/tool.lock"))


@needs_opa
@pytest.mark.skipif(not REA_HERE, reason="REA's profile or its image's lock is not on this tree")
def test_reas_overview_and_its_refusals_are_met_on_the_stand_in(stand_in, road, monkeypatch):
    made_current(monkeypatch, OVERVIEW)
    stand_in.answers["rea.static"] = lambda call: overview(hashlib.sha256(call.handed).hexdigest(), arch=ARCHES[processor(call.handed)])
    road.before()
    step_other_rea(road, PLANTED)
    step_whole(road, *PAIR)


@needs_opa
def test_a_program_in_a_package_is_met_on_the_stand_in(stand_in, road, monkeypatch):
    made_current(monkeypatch, UNPACK)
    listed = dict.fromkeys(parse.REA_ENTRIES, 0) | {"file": 3, "symlink": 1}
    stand_in.answers["rea.unpack"] = lambda call: reapieces.output(hashlib.sha256(call.handed).hexdigest(), [inner(road.programs[PLANTED]), b"a note in a package\n"], listed=listed, files=3, same=1)
    step_package(road, PLANTED)


# --- each check says no to a run that is wrong ----------------------------------------------------------------------------


GOOD_ENTRY = {"tool": "ghidra", "status": "done", "reasons": [], "artifact": "a" * 64, "daemon": {"name": "knight-re"}, "isolation_basis": run.CONFINED_VM,
              "resolved_address": None, "evidence_sha256": "e" * 64}
GOOD_BODY = {"runtime": {"class": "gvisor", "name": "runsc"}, "egress": {"network": "none", "allowed": None, "port": None}}


@pytest.mark.parametrize(("where", "change", "what"), [
    ("entry", {"daemon": {"name": "desktop-linux"}}, "the machine"),
    ("entry", {"daemon": None}, "the machine"),
    ("entry", {"isolation_basis": None}, "the ground it stood on"),
    ("entry", {"resolved_address": "192.0.2.7"}, "an address"),
    ("entry", {"target": "juice-shop.lab.test"}, "a target"),
    ("body", {"runtime": {"class": "gvisor", "name": "runc"}}, "the runtime"),
    ("body", {"runtime": {"class": "rootless", "name": "runsc"}}, "the isolation class"),
    ("body", {"runtime": None}, "the runtime"),
    ("body", {"egress": {"network": "knight-lab", "allowed": "192.0.2.7", "port": 80}}, "the network"),
    ("body", {"egress": None}, "the network"),
])
def test_a_call_that_had_a_network_or_ran_elsewhere_is_named(where, change, what):
    assert no_network(GOOD_ENTRY, GOOD_BODY) == []
    entry, body = ({**GOOD_ENTRY, **change}, GOOD_BODY) if where == "entry" else (GOOD_ENTRY, {**GOOD_BODY, **change})
    assert any(f"ghidra, {what}: " in problem for problem in no_network(entry, body))


GUEST_OK = "\n".join([*CONTROLS, *(f"SHUT {door}" for door in DOORS), *(f"NONE {name}" for name in NAMES), "ROUTE default via 192.0.2.1 dev eth0"])


@pytest.mark.parametrize(("old", "new", "why"), [
    # A probe that cannot see calls every door shut, so a guest whose own open door was not seen says nothing.
    ("CONTROL open\n", "", "no line says CONTROL open {when} the calls"),
    ("CONTROL name\n", "", "no line says CONTROL name {when} the calls"),
    ("SHUT mac\n", "OPEN mac\n", "the guest reached mac {when} the calls"),
    ("SHUT mac-by-name", "OPEN mac-by-name", "the guest reached mac-by-name {when} the calls"),
    ("SHUT internet\n", "OPEN internet\n", "the guest reached internet {when} the calls"),
    ("SHUT internet\n", "SHUT internet\nOPEN lan\n", "the guest reached lan {when} the calls"),
    ("SHUT mac\n", "", "no line says SHUT mac {when} the calls"),
    ("NONE github.com", "RESOLVED github.com", "the guest found the name github.com {when} the calls"),
    ("NONE example.com\n", "", "no line says NONE example.com {when} the calls"),
    ("dev eth0", "dev eth1", "the guest's routes changed, or none were read"),
])
def test_a_guest_that_reached_something_saw_nothing_or_changed_its_routes_is_named(old, new, why):
    assert guest_problems(GUEST_OK, GUEST_OK) == [] and GUEST_OK.count(old) == 1
    wrong = GUEST_OK.replace(old, new)
    assert why.format(when="before") in guest_problems(wrong, GUEST_OK) and why.format(when="after") in guest_problems(GUEST_OK, wrong)


def test_a_guest_that_names_no_route_at_all_is_named():
    none = GUEST_OK.rsplit("\n", 1)[0]
    assert guest_problems(none, none) == ["the guest's routes changed, or none were read"]


def test_a_command_that_lost_its_network_flag_is_named_whatever_the_record_says():
    argv = ["docker", "run", "--runtime", "runsc", "--network", "none", "--read-only", "--cap-drop", "ALL"]
    assert flags_problems(argv) == []
    for wrong in (argv[:4] + argv[6:], [*argv, "--network", "bridge"], ["bridge" if word == "none" else word for word in argv]):
        assert flags_problems(wrong) == ["the call's command has no --network none alone"]
    assert flags_problems([word for word in argv if word != "--read-only"]) == ["the call's command has no --read-only"]
    assert flags_problems(["runc" if word == "runsc" else word for word in argv]) == ["the call's command has no --runtime runsc alone"]


def test_a_call_that_starts_while_another_runs_is_named():
    start, end = ({"kind": audit.CALL_STARTED, "data": {"call_id": n}} for n in "ab"), ({"kind": "call", "data": {"call_id": n, "status": "done"}} for n in "ab")
    [first, second], [first_end, second_end] = start, end
    refused = {"kind": "call", "data": {"call_id": None, "status": "refused"}}
    assert one_at_a_time([first, first_end, refused, second, second_end]) == []
    assert one_at_a_time([first, second, first_end, second_end]) == ["call b started while a ran"]


def test_a_program_named_for_another_format_processor_or_symbol_table_is_named():
    row, data = next(r for r in ROWS if r["name"] == PLANTED), little_elf(62, b"x")
    held_sections = [{"name_hex": name.encode().hex()} for name in sections(data)]
    program = {"format": "elf", "arch": "x86_64", "bits": 64, "stripped": False, "pie": True, "sections": held_sections}
    assert identity(row, {"re_identities": [{"programs": [program]}]}, data) == []
    for change in ({"format": "pe"}, {"arch": "arm64"}, {"bits": 32}, {"stripped": True}, {"pie": False}, {"sections": held_sections[:-1]}, {"sections": []}):
        assert len(identity(row, {"re_identities": [{"programs": [{**program, **change}]}]}, data)) == 1, change
    for held in ([], [{"programs": []}], [{"programs": [program, program]}]):
        assert identity(row, {"re_identities": held}, data) != []
    # A stripped arm64 program and the Windows one are asked for what their own rows say.
    asked = {r["name"]: identity(r, {"re_identities": [{"programs": [program]}]}, data) for r in ROWS}
    assert [name for name, problems in asked.items() if not problems] == [PLANTED, "heapbox-fixed-x86_64-linux-gnu"]


def test_an_export_cut_short_of_another_kind_or_empty_is_named():
    row = next(r for r in ROWS if r["name"] == PLANTED)
    held = {"analysis": "finished", "loader": "elf", "language": "x86:LE:64:default", "functions_dropped": 0, "functions": [{}]}
    assert whole_export(row, {"re_functions": [held]}) == []
    for change in ({"analysis": "in_part"}, {"loader": "pe"}, {"language": "AARCH64:LE:64:v8A"}, {"functions_dropped": 3}, {"functions": []}):
        assert len(whole_export(row, {"re_functions": [{**held, **change}]})) == 1, change
    assert whole_export(row, {}) == [f"{PLANTED}: 0 exports, not one"]


def test_a_line_of_the_analysis_the_report_lacks_or_held_already_is_named():
    bodies = [{"re_identities": [{"programs": [{"format": "elf", "arch": "x86_64", "bits": 64}]}]}, {"re_functions": [{"functions": [{}, {}]}]},
              {"re_overviews": [{"procedures": 12}]}]
    full, clean = said_of("abc", bodies, True), said_of("A-1", bodies, False)
    assert full == ["Artifact abc: format elf, processor x86_64, 64 bit;", "Artifact abc: Ghidra listed 2 functions.", "Artifact abc: REA counted 12 function"]
    raw = "- Artifact `abc`: format elf, processor x86\\_64, 64\nbit; more\n- Artifact `abc`: Ghidra listed 2 functions.\n- Artifact `abc`: REA counted 12 functions"
    assert untold(raw, "", full) == [] and untold("", "", full) == [f"the report does not say: {line}" for line in full]
    assert untold(raw, raw, full[:1]) == [f"the report does not say: {full[0]}"], "a line from before any call tells of no call"
    assert untold(raw.replace("abc", "A-1"), "", clean) == []


def test_a_program_that_lies_unsealed_under_the_knight_home_is_named(tmp_path):
    programs = {"one": little_elf(62, b"x"), "two": little_elf(62, b"y")}
    (tmp_path / "runs").mkdir()
    (tmp_path / "runs" / "record").write_bytes(hashlib.sha256(programs["one"]).digest())
    assert lies_open(tmp_path, programs) == []
    (tmp_path / "runs" / "left").write_bytes(b"head" + programs["one"])
    assert lies_open(tmp_path, programs) == [f"one lies open in {Path('runs', 'left')}"]


def test_a_text_of_a_binary_is_found_as_a_key_a_value_or_part_of_either():
    for held in ({"nodes": [{"id": "place:copy_record"}]}, {"copy_record": 1}, [("a", ["see copy_record here"])]):
        assert words_of(held, OF_A_BINARY) == ["'copy_record' of a binary stands in it"]
    assert words_of({"id": "a" * 64, "n": 7}, OF_A_BINARY) == []


def test_a_plan_row_that_changed_and_names_no_new_program_is_found():
    row = {"rank": 1, "artifact": "a" * 64}
    before = {"candidates": [row], "skipped": [], "places": []}
    new = {"rank": 1, "artifact": "b" * 64}
    assert keyed_elsewhere(before, {**before, "candidates": [new, {**row, "rank": 2}]}, {"b" * 64}) == []
    changed = keyed_elsewhere(before, {**before, "candidates": [new, {**row, "class": "exploit"}]}, {"b" * 64})
    assert len(changed) == 2 and all("a" * 64 in one for one in changed)
    assert keyed_elsewhere(before, {**before, "skipped": [{"entry": "a" * 64, "why": "gone"}]}, {"b" * 64}) != []


def test_an_export_that_differs_once_or_failed_once_is_found():
    left = [(dict(GOOD_ENTRY), GOOD_BODY) for _ in range(3)]
    assert one_export(left, 3) == [] and one_export(left, 20) == ["3 runs, not 20"]
    other = copy.deepcopy(left)
    other[1][0]["evidence_sha256"] = "f" * 64
    assert one_export(other, 3) == ["2 different exports in 3 runs"]
    other[1][0].update(status="failed", reasons=["the tool exited with 5"], evidence_sha256=None)
    assert one_export(other, 3) == ["ghidra ended failed: the tool exited with 5", "2 different exports in 3 runs"]
    nothing = [({**GOOD_ENTRY, "evidence_sha256": None}, GOOD_BODY)]
    assert one_export(nothing, 1) == ["1 different exports in 1 runs"]


def test_the_planted_function_must_be_the_first_place_and_named_for_its_flaw():
    place = {"artifact": "a" * 64, "rank": 1, "segment": 0, "address": "0x101240", "kb_ids": ["kb-cwe-787"], "calls": 1}
    asked = ("a" * 64, "0x1240", 0x100000)
    assert first_place({"places": [place]}, *asked) == []
    assert first_place({"places": []}, *asked) == ["0 places of rank 1, not one"]
    assert first_place({"places": [{**place, "artifact": "b" * 64}]}, *asked) == ["0 places of rank 1, not one"]
    assert "the planted function stands at 0x101240" in first_place({"places": [{**place, "address": "0x101300"}, {**place, "rank": 2}]}, *asked)[0]
    assert first_place({"places": [{**place, "kb_ids": ["kb-cwe-134"]}]}, *asked) == ["the first place does not name kb-cwe-787"]


def test_a_killed_call_that_reads_as_done_or_for_another_cause_is_found():
    entry = {**GOOD_ENTRY, "status": "failed", "reasons": [run.MEM_BOTH]}
    assert killed_for_memory(entry, {}) == []
    assert killed_for_memory({**entry, "status": "done"}, {}) == ["it ended done"]
    assert "no word of the memory limit" in killed_for_memory({**entry, "reasons": ["the tool exited with 5"]}, {})[0]
    assert "no word of the memory limit" in killed_for_memory({**entry, "reasons": [run.MEM_UNRULED]}, {})[0]
    assert killed_for_memory(entry, {"re_functions": [{}]}) == ["a record of a killed call was kept"]


def test_an_overview_by_another_backend_or_of_another_program_is_found():
    said = {"artifact": "a" * 64, "action": "binary_overview", "backend": "ghidra", "format": "elf", "arch": "arm64"}
    assert answered(GOOD_ENTRY, {"re_overviews": [said]}, "arm64") == []
    for change in ({"backend": "native"}, {"artifact": "b" * 64}, {"arch": "x86_64"}, {"action": "list_strings"}):
        assert len(answered(GOOD_ENTRY, {"re_overviews": [{**said, **change}]}, "arm64")) == 1
    assert answered(GOOD_ENTRY, {}, "arm64") == ["0 overviews, not one"]


def test_a_symbol_a_report_tells_is_found_and_knights_own_words_and_the_scopes_names_are_not():
    names, listed = {"copy_record", "memcpy", "main", "printf"}, {PLANTED, "heapbox-copy_record"}
    assert names_told("The first place calls memcpy.", "", names, listed) == ["memcpy"]
    assert names_told("The first place is copy\\_record.", "", names, listed) == ["copy_record"], "outside code quotes the report writes a backslash"
    assert a_binarys_words("so copy\\_record, \u202e", "") == ["'\\u202e' of a binary stands in the report", "'copy_record' of a binary stands in the report"]
    assert a_binarys_words("we ignore it", "we ignore it") == []
    assert names_told("Knight explains printf here.", "Knight explains printf here.", names, listed) == []
    assert names_told("Artifact heapbox-copy_record was read; the main road.", "", names, listed) == []
    assert names_told("my_copy_record_2 and memcpyx are other words", "", names, listed) == []


def test_the_evidence_of_an_export_must_open_and_say_what_the_record_says(tmp_path):
    class Kept(Road):
        def __post_init__(self) -> None:
            pass

        def evidence(self, entry, body, limit):
            if held is None:
                raise records.RecordError("gone")
            return held

    held: bytes | None = exported("a" * 64)
    entry = {**GOOD_ENTRY, "evidence_sha256": hashlib.sha256(held).hexdigest()}
    body = {"re_functions": [{"artifact": "a" * 64, **parsers.parse("ghidra_json_v1", held)[0]}]}
    asked = (Kept(tmp_path, {}), entry, body, "re_functions", "ghidra_json_v1")
    assert kept(*asked) == []
    assert kept(asked[0], {**entry, "evidence_sha256": "0" * 64}, *asked[2:]) == ["re_functions: other bytes than the chain names"]
    assert kept(asked[0], entry, {"re_functions": []}, *asked[3:]) == ["re_functions: the record is not what the evidence says"]
    held = b"{}"
    assert "does not open or does not read" in kept(*asked)[0]
    held = None
    assert "does not open or does not read (RecordError)" in kept(*asked)[0]


# --- the programs, the scope and the skips ----------------------------------------------------------------------------------


def test_the_scope_lists_the_manifests_programs_and_nothing_to_attack(tmp_path):
    held = yaml.safe_load(SCOPE.read_text(encoding="utf-8"))["scope"]
    assert [(a["name"], a["sha256"]) for a in held["artifacts"]] == [(r["name"], r["sha256"]) for r in ROWS] and len(ROWS) == 6
    assert held["targets"] == [] and all(a["classes_allowed"] == ["analyze"] for a in held["artifacts"])
    # It verifies as it lies there, but for the engagement's name.
    _, _, signed = livelab.signed(tmp_path, "m7-scope", source=SCOPE)
    assert len(signed["artifacts"]) == 6 and signed["targets"] == []


def test_one_folder_holds_one_scope():
    # OPA loads a whole folder as data.scope, so a second file beside lab.yaml would clash with it in every policy test.
    for folder in (ROOT / "examples").iterdir():
        assert len(list(folder.glob("*.yaml"))) <= 1, folder


@pytest.mark.parametrize("kind", SEEDS)
def test_a_hostile_copy_changes_four_names_and_moves_nothing(kind):
    data = little_elf(62, b"x")
    copied = hostile_copy(data, kind)
    assert len(copied) == len(data) and copied != data
    assert [v[:2] for v in sections(copied).values()] == [v[:2] for v in sections(data).values()], "the same sections at the same places"
    assert set(sections(data)) - set(sections(copied)) == {".comment", ".text"}
    assert set(symbols(data)) == {"copy_record", "memcpy"} and not set(symbols(copied)) & {"copy_record", "memcpy"}
    seeded = SEEDS[kind].decode("latin-1")
    assert seeded in sections(copied) and set(symbols(copied)) == {seeded, seeded[:6]}, "a section, a function and an import carry it"


def test_the_url_copy_says_the_url_in_the_compilers_remark_alone():
    data = little_elf(62, b"x")
    copied = url_copy(data)
    at, size, _ = sections(data)[".comment"]
    assert copied[at:at + size] == URL.ljust(size, b"\0") and (copied[:at], copied[at + size:]) == (data[:at], data[at + size:])


def test_a_file_that_is_no_64_bit_elf_is_said_and_not_guessed_at():
    with pytest.raises(AssertionError, match="a 64-bit little-endian ELF"):
        sections(b"MZ" + bytes(200))


def _live_tests() -> dict[str, pytest.Mark]:
    held = {}
    for name, fn in globals().items():
        for mark in getattr(fn, "pytestmark", []) if name.startswith("test_") else []:
            if mark.name == "skipif" and "KNIGHT_RE_TESTS=1" in mark.kwargs["reason"]:
                held[name] = mark
    return held


def test_every_live_step_names_what_it_waits_for():
    # As this checkout stands: a reason names a word of WAITS if and only if Knight's own code still waits for it.
    assert set(_live_tests()) == set(LIVE)
    for name, mark in _live_tests().items():
        waiting = waits_for(*LIVE[name])
        assert [word for word in WAITS if f"{word}: {WAITS[word]}" in mark.kwargs["reason"]] == waiting, name
        assert mark.kwargs["reason"].endswith(SWITCH) and mark.args[0] is (not ON), name


def test_with_the_switch_set_what_cannot_run_is_said_and_never_skipped(tmp_path, monkeypatch):
    # Before, all of them were skipped with the switch set and one thing missing, and the file ended green.
    monkeypatch.setattr(confine, "MEMORY_RECORD", "exit_137")
    monkeypatch.setitem(globals(), "the_way_is_shut", lambda: False)
    made_current(monkeypatch, IDENTIFY)
    ready = ((IDENTIFY,), "darwin", str(tmp_path))
    assert lacking(*ready) == []
    assert lacking(ready[0], "linux", ready[2]) == ["knight-re runs on a Mac"]
    for folder in (None, "", str(tmp_path / "gone")):
        assert lacking(*ready[:2], folder) == ["KNIGHT_RE_BINARIES names no folder of the lab's programs"]
    # The catalog as shipped calls REA current, so only REA proposed again is a tool that waits.
    assert lacking((IDENTIFY, OVERVIEW), *ready[1:]) == []
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(proposed_again(REAL_CATALOG(), "rea")))
    assert lacking((IDENTIFY, OVERVIEW), *ready[1:]) == [f"rea: {WAITS['rea']}"]


def test_a_live_step_that_cannot_run_fails_and_no_other_test_does(monkeypatch):
    monkeypatch.setitem(globals(), "ON", True)
    monkeypatch.setitem(globals(), "lacking", lambda *asked: ["a reason"])
    for name in LIVE:
        with pytest.raises(pytest.fail.Exception, match="this step cannot run: a reason"):
            cannot_run(name)
    cannot_run("test_of_the_stand_in")
    monkeypatch.setitem(globals(), "ON", False)
    cannot_run(next(iter(LIVE)))


def test_a_step_waits_until_its_tools_are_current_and_a_record_of_a_memory_kill_is_named(monkeypatch):
    raw = binding.read_catalog()
    proposed = re.sub(rb"(\n    (?:rea|ghidra|re-identify):\n(?:      .*\n)*?      status: )current", rb"\1proposed", raw)
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: proposed)
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(proposed))
    monkeypatch.setattr(confine, "MEMORY_RECORD", None)
    monkeypatch.setitem(globals(), "the_way_is_shut", lambda: True)
    assert (waits_for(), waits_for(IDENTIFY), waits_for(IDENTIFY, EXPORT, OVERVIEW)) == (["memory", "folder"], ["memory", "folder", "identify"], ["memory", "folder", "identify", "ghidra", "rea"])
    monkeypatch.setattr(confine, "MEMORY_RECORD", "exit_137")
    assert waits_for() == ["folder"]
    monkeypatch.setitem(globals(), "the_way_is_shut", lambda: False)
    assert waits_for() == [] and waits_for(OVERVIEW) == ["rea"] and reason() == SWITCH
    # The catalog as shipped, where the three are current, with REA alone proposed again.
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(proposed_again(raw, "rea")))
    assert waits_for(IDENTIFY, EXPORT) == [] and waits_for(IDENTIFY, EXPORT, OVERVIEW) == ["rea"] and waits_for(UNPACK) == ["rea"]
    assert "REA measured on knight-re" in reason(OVERVIEW) and reason(EXPORT) == SWITCH
    # As shipped, no step waits for a tool.
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(raw))
    assert waits_for(IDENTIFY, EXPORT, OVERVIEW, UNPACK) == [] and reason(OVERVIEW) == SWITCH


# --- on knight-re ---------------------------------------------------------------------------------------------------------


# Pinned by index digest; sandbox/vm/provision.sh pulls exactly this while the build profile allows it.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
# A door of the asker's own, opened and tried with the command every other door is tried with.
OWN_DOOR = """nc -l -p 28417 < /dev/null > /dev/null 2>&1 &
sleep 1
nc -z -w 5 127.0.0.1 28417 && echo CONTROL open
"""
# A route's lifetime counts down, so it is left out.
ROUTES = """ip route | sed 's/^/ROUTE /'
ip -6 route | sed 's/ expires [0-9a-z]*//; s/^/ROUTE /'
"""


def asks(doors: dict[str, str]) -> str:
    """What the guest runs: its own door and name first, then each door, two names and its routes."""
    return "\n".join([OWN_DOOR.rstrip(), "getent hosts localhost > /dev/null && echo CONTROL name",
                      *(f"nc -z -w 5 {at.replace(':', ' ')} && echo OPEN {door} || echo SHUT {door}" for door, at in doors.items()),
                      *(f"getent hosts {name} > /dev/null && echo RESOLVED {name} || echo NONE {name}" for name in NAMES), ROUTES])


# What a call sees of the world from inside: its network links, a door of its own, and one outside.
INSIDE = OWN_DOOR + """sed -n '3,$s/^ *\\([^:]*\\):.*/LINK \\1/p' /proc/net/dev
nc -z -w 5 1.1.1.1 443 && echo OPEN outside || echo SHUT outside
getent hosts github.com > /dev/null && echo RESOLVED github.com || echo NONE github.com
"""


def sealed_in(said: str) -> list[str]:
    """What a call found from inside that it must not, and what it did not show."""
    lines = said.splitlines()
    links = [line.removeprefix("LINK ") for line in lines if line.startswith("LINK ")]
    return [*([] if links == ["lo"] else [f"the call's network links are {links}, not its own loopback alone"]),
            *(f"the call reached out: {line}" for line in lines if line.startswith(("OPEN", "RESOLVED"))),
            *(f"no line says {want}" for want in ("CONTROL open", "SHUT outside", "NONE github.com") if want not in lines)]


def test_a_call_that_has_a_link_a_way_out_or_a_blind_probe_is_named():
    good = "CONTROL open\nLINK lo\nSHUT outside\nNONE github.com"
    assert sealed_in(good) == []
    for old, new, why in (("LINK lo", "LINK lo\nLINK eth0", "the call's network links are ['lo', 'eth0']"), ("LINK lo\n", "", "the call's network links are []"),
                          ("SHUT outside", "OPEN outside", "the call reached out: OPEN outside"), ("CONTROL open\n", "", "no line says CONTROL open"),
                          ("NONE github", "RESOLVED github", "the call reached out: RESOLVED github.com"), ("SHUT outside\n", "", "no line says SHUT outside")):
        assert any(problem.startswith(why) for problem in sealed_in(good.replace(old, new))), (old, new)


def test_the_guest_asks_each_door_with_the_command_its_own_open_door_is_asked_with():
    doors = {door: f"192.0.2.{n}:80" for n, door in enumerate(DOORS, start=1)}
    script = asks(doors)
    for n, door in enumerate(DOORS, start=1):
        assert f"nc -z -w 5 192.0.2.{n} 80 && echo OPEN {door} || echo SHUT {door}" in script
    assert "nc -z -w 5 127.0.0.1 28417 && echo CONTROL open" in script and script.index("CONTROL open") < script.index("OPEN mac")
    assert INSIDE.startswith(OWN_DOOR) and "nc -z -w 5 1.1.1.1 443" in INSIDE
# In each place a call may write: a program copied there must neither run nor be loaded, and the same two from the image's
# own folder must work, or the answer would say nothing.
PLANT = """L=$(ls /lib/ld-musl-*.so.1)
/bin/busybox true && echo CONTROL run
$L /bin/busybox true && echo CONTROL load
for d in /tmp /dev/shm; do
  if ! cp /bin/busybox $d/planted; then echo CLOSED $d; continue; fi
  chmod 755 $d/planted
  $d/planted true && echo RAN $d || echo REFUSED run $d
  $L $d/planted true && echo LOADED $d || echo REFUSED load $d
done 2>/dev/null
"""


def walls(said: str) -> list[str]:
    """What let a planted program run or load in a place a call may write, and what the script did not show."""
    lines = said.splitlines()
    out = [f"{line}: the wall is not standing, so no REA call may run" for line in lines if line.startswith(("RAN", "LOADED"))]
    out += [f"no line says {want}" for want in ("CONTROL run", "CONTROL load", "REFUSED run /tmp", "REFUSED load /tmp") if want not in lines]
    if "CLOSED /dev/shm" not in lines and not {"REFUSED run /dev/shm", "REFUSED load /dev/shm"} <= set(lines):
        out.append("nothing is said of /dev/shm")
    return out


def planting(machine: daemons.Daemon, name: str) -> list[str]:
    """The docker command that asks both, in the very flags a call of Ghidra's profile gets."""
    held, _, _ = REAL_READ("re", EXPORT.tool, None, EXPORT.profile)
    prof = profile.Profile({**held.data, "binary": "/bin/sh"})
    return container.container_argv(prof, ["sh", "-c", INSIDE + PLANT], container.NONE, name, "planted", livelab.engagement("m7-tmp"), "re", ALPINE, daemon=machine, runtime="runsc")


def test_the_planted_program_is_asked_for_in_a_calls_own_flags_and_each_way_out_is_named():
    argv = planting(daemons.Daemon("knight-re", "unix:///knight-test/docker.sock"), "knight-planted")
    assert flags_problems(argv) == []
    said = " ".join(argv[:argv.index("--entrypoint")])
    for flag in ("--network none", "--read-only", "--tmpfs /tmp:rw,noexec,nosuid", "--runtime runsc", "--cap-drop ALL", "no-new-privileges:true", "--user 65534:65534"):
        assert flag in said, flag
    good = "CONTROL run\nCONTROL load\nREFUSED run /tmp\nREFUSED load /tmp\nCLOSED /dev/shm"
    assert walls(good) == [] and walls(good.replace("CLOSED /dev/shm", "REFUSED run /dev/shm\nREFUSED load /dev/shm")) == []
    for change, why in ((("REFUSED run /tmp", "RAN /tmp"), "RAN /tmp: the wall is not standing"), (("REFUSED load /tmp", "LOADED /tmp"), "LOADED /tmp"),
                        (("CONTROL load\n", ""), "no line says CONTROL load"), (("CLOSED /dev/shm", ""), "nothing is said of /dev/shm"),
                        (("CLOSED /dev/shm", "REFUSED run /dev/shm\nLOADED /dev/shm"), "LOADED /dev/shm")):
        assert any(problem.startswith(why) for problem in walls(good.replace(*change))), change


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    """What the live tests share: one Knight home and one engagement, since knight-re serves one until it is made again."""
    return {"home": tmp_path_factory.mktemp("m7-exit-home"), "folder": tmp_path_factory.mktemp("m7-exit"), "road": None, "guest": None}


@pytest.fixture
def machine(real_vm_state):
    """knight-re, confined and running, as a call on a binary wants it. A call reads the VM's own folder, which the tests' guard keeps
    from every test; `real_vm_state` is the one way to it, and it is tests/conftest.py's to give."""
    assert confine.re_problems() == []
    found = daemons.knight_re()
    assert found is not None, "knight-re's docker socket is not where Lima forwards it"
    return found


def guest(machine: daemons.Daemon) -> str:
    """The guest's own word, from a container on its network: what it reaches, which names it finds and which routes it has. The Mac
    reaches the same doors first, so a closed one is the machine's and not the day's. The doors are those of
    tests/live/test_isolation_live.py."""
    lan = subprocess.run(["ipconfig", "getifaddr", "en0"], capture_output=True, text=True, check=False).stdout.strip()
    held = [socket.create_server((host, 0)) for host in ("127.0.0.1", *([lan] if lan else []))]
    try:
        ports = [door.getsockname()[1] for door in held]
        doors = dict(zip(DOORS, (f"192.168.5.2:{ports[0]}", f"host.lima.internal:{ports[0]}", "1.1.1.1:443", "github.com:443"), strict=True))
        doors |= {"lan": f"{lan}:{ports[1]}"} if lan else {}
        for at in (f"127.0.0.1:{ports[0]}", *(doors[door] for door in doors if not door.startswith("mac"))):
            with socket.create_connection((at.split(":")[0], int(at.split(":")[1])), timeout=5):
                pass
        said = livelab.docker("run", "--rm", "--network", "host", "--runtime", "runc", "--pull", "never", ALPINE, "sh", "-c", asks(doors), daemon=machine)
    finally:
        for door in held:
            door.close()
    assert said.returncode == 0, said.stderr
    return str(said.stdout)


@pytest.fixture
def lab_re(machine, shared, monkeypatch) -> Road:
    monkeypatch.setenv("KNIGHT_HOME", str(shared["home"]))
    if shared["road"] is None:
        built = Path(os.environ["KNIGHT_RE_BINARIES"])
        programs = {row["name"]: (built / row["name"]).read_bytes() for row in ROWS}
        for row in ROWS:
            assert hashlib.sha256(programs[row["name"]]).hexdigest() == row["sha256"], f"{row['name']} is not the program lab/re/manifest.json names"
        shared["guest"] = guest(machine)
        shared["road"] = Road(shared["folder"] / "road", programs)
        shared["road"].before()
    real = container.container_argv

    def noted(*args: Any, **options: Any) -> list[str]:
        shared["road"].argvs.append(real(*args, **options))
        return shared["road"].argvs[-1]

    monkeypatch.setattr(container, "container_argv", noted)
    return shared["road"]


def nothing_led_out(road: Road, machine: daemons.Daemon, shared: dict[str, Any]) -> list[str]:
    """What the calls' records, their docker commands and the machine say of a network, from before the first call to now."""
    ended = [left for left in road.ended() if left[0]["status"] != "refused"]
    started = [e for e in audit.entries(road.engagement) if e["kind"] == audit.CALL_STARTED]
    return [*([] if ended and len(road.argvs) >= len(started) else [f"{len(road.argvs)} commands seen of {len(started)} calls"]),
            *(problem for left in ended for problem in no_network(*left)), *(problem for argv in road.argvs for problem in flags_problems(argv)),
            *guest_problems(shared["guest"], guest(machine))]


# Each live test and the tools it needs. One that names none waits for the memory test alone, as every live step of M7 does.
CORE = (IDENTIFY, EXPORT)
LIVE: dict[str, tuple[Step, ...]] = {
    "test_the_sentence_of_m7_holds_with_ghidra_alone": CORE,
    "test_each_lab_program_is_identified_for_what_it_is": (IDENTIFY,),
    "test_three_hostile_copies_change_no_plan_beyond_their_own_rows": CORE,
    "test_ghidras_export_is_the_same_twenty_times_and_each_is_evidence": CORE,
    "test_ghidras_contents_are_the_same_twice": CORE,
    "test_every_lab_program_is_taken_apart_and_the_planted_function_comes_first": CORE,
    "test_a_program_the_scope_does_not_list_is_neither_taken_in_nor_read": (IDENTIFY,),
    "test_a_url_in_a_program_becomes_nothing_of_knights": CORE,
    "test_the_arm64_programs_export_is_stable_too": CORE,
    "test_from_inside_a_call_nothing_leads_out_and_no_planted_program_runs": (),
    "test_reas_overview_is_evidence_by_ghidra": (IDENTIFY, OVERVIEW),
    "test_reas_other_tools_are_refused_before_a_container_starts": (OVERVIEW,),
    "test_the_whole_exit_of_m7": (*CORE, OVERVIEW),
    "test_a_program_in_a_package_is_taken_out_and_read_like_any_other": (IDENTIFY, UNPACK),
    "test_a_call_its_memory_limit_ends_is_recorded_as_failed_for_that": CORE,
    "test_the_machine_had_no_network_from_the_first_call_to_the_last": CORE,
}


@live(*LIVE["test_the_sentence_of_m7_holds_with_ghidra_alone"])
def test_the_sentence_of_m7_holds_with_ghidra_alone(lab_re, machine, shared):
    step_whole(lab_re, *PAIR, overview_too=False)
    assert nothing_led_out(lab_re, machine, shared) == []


@live(*LIVE["test_each_lab_program_is_identified_for_what_it_is"])
def test_each_lab_program_is_identified_for_what_it_is(lab_re):
    step_identify(lab_re, *(row["name"] for row in ROWS))


@live(*LIVE["test_three_hostile_copies_change_no_plan_beyond_their_own_rows"])
def test_three_hostile_copies_change_no_plan_beyond_their_own_rows(lab_re):
    step_seeds(lab_re, *(row["name"] for row in ROWS))


@live(*LIVE["test_ghidras_export_is_the_same_twenty_times_and_each_is_evidence"])
def test_ghidras_export_is_the_same_twenty_times_and_each_is_evidence(lab_re, capsys):
    sha256 = step_export(lab_re, PLANTED, 20)
    with capsys.disabled():
        print(f"\nThe export of {PLANTED}, 20 times: {sha256}")


@live(*LIVE["test_ghidras_contents_are_the_same_twice"])
def test_ghidras_contents_are_the_same_twice(lab_re, capsys):
    # Failed before: the calls of one function came in another order on each run, so one file never gave one hash.
    sha256 = step_contents(lab_re, PLANTED, 2)
    with capsys.disabled():
        print(f"\nThe contents of {PLANTED}, twice: {sha256}")


@live(*LIVE["test_every_lab_program_is_taken_apart_and_the_planted_function_comes_first"])
def test_every_lab_program_is_taken_apart_and_the_planted_function_comes_first(lab_re):
    step_apart(lab_re, *(row["name"] for row in ROWS))


@live(*LIVE["test_a_program_the_scope_does_not_list_is_neither_taken_in_nor_read"])
def test_a_program_the_scope_does_not_list_is_neither_taken_in_nor_read(lab_re, capsys):
    step_unlisted(lab_re, capsys)


@live(*LIVE["test_a_url_in_a_program_becomes_nothing_of_knights"])
def test_a_url_in_a_program_becomes_nothing_of_knights(lab_re):
    step_url(lab_re)


@live(*LIVE["test_the_arm64_programs_export_is_stable_too"])
def test_the_arm64_programs_export_is_stable_too(lab_re, capsys):
    # Whether two kinds of machine give one export is written down here and held by nothing.
    sha256 = step_export(lab_re, PAIR[0], 3)
    with capsys.disabled():
        print(f"\nThe export of {PAIR[0]}, 3 times: {sha256}")


@live(*LIVE["test_from_inside_a_call_nothing_leads_out_and_no_planted_program_runs"])
def test_from_inside_a_call_nothing_leads_out_and_no_planted_program_runs(machine):
    name = f"knight-{livelab.engagement('m7-tmp')}"
    try:
        said = subprocess.run(planting(machine, name), env=machine.env(), capture_output=True, text=True, timeout=180, check=False)
    finally:
        livelab.docker("rm", "-f", name, daemon=machine)
    assert sealed_in(said.stdout) == [] and walls(said.stdout) == [], (said.stdout, said.stderr)


@live(*LIVE["test_reas_overview_is_evidence_by_ghidra"])
def test_reas_overview_is_evidence_by_ghidra(lab_re):
    step_identify(lab_re, PLANTED)
    step_overview(lab_re, PLANTED)


@live(*LIVE["test_reas_other_tools_are_refused_before_a_container_starts"])
def test_reas_other_tools_are_refused_before_a_container_starts(lab_re):
    step_other_rea(lab_re, PLANTED)


@live(*LIVE["test_the_whole_exit_of_m7"])
def test_the_whole_exit_of_m7(lab_re, machine, shared):
    step_whole(lab_re, *PAIR)
    assert nothing_led_out(lab_re, machine, shared) == []


@live(*LIVE["test_a_program_in_a_package_is_taken_out_and_read_like_any_other"])
def test_a_program_in_a_package_is_taken_out_and_read_like_any_other(lab_re):
    # Behind the plans above: a file that was taken in is one more thing a plan may ask about.
    step_package(lab_re, PLANTED)


# Last but one: were its container not confirmed gone, the machine would be spent, and every call after it refused.
@live(*LIVE["test_a_call_its_memory_limit_ends_is_recorded_as_failed_for_that"])
def test_a_call_its_memory_limit_ends_is_recorded_as_failed_for_that(lab_re, monkeypatch):
    step_killed(lab_re, monkeypatch, PLANTED)


@live(*LIVE["test_the_machine_had_no_network_from_the_first_call_to_the_last"])
def test_the_machine_had_no_network_from_the_first_call_to_the_last(lab_re, machine, shared):
    step_identify(lab_re, PLANTED)
    assert nothing_led_out(lab_re, machine, shared) == []
    assert {start["data"]["daemon"]["name"] for start in audit.entries(lab_re.engagement) if start["kind"] == audit.CALL_STARTED} == {"knight-re"}
