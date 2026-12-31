"""What one call of a tool of the lane costs on knight-re, Ghidra's export, REA's overview or re-identify's record: memory, /tmp,
processes and time, read from Docker while the call runs.

Docker is asked about every two seconds, so a peak between two answers is missed, and under gVisor its number is the
machine's word. The proof is therefore no gauge: a second run of the same file that finishes with four fifths of each
limit, and does the same work as it did with all of them, shows a fifth to spare (`falls_short`). The numbers here say where the
memory goes, and which of a tool's questions costs the most (`dearest`).

tests/live/test_ghidra_memory_live.py uses it on knight-re; tests/test_ghidra_folder.py tests it with a stand-in.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import bigelf
import yaml

from knight import container, layout, parse, profile, run

# The one line that may stand where a profile's mark for not measured stood: the day, the image, the fingerprint of the build folder
# and the profile (`folder`), the runsc release as the maintainer typed it, the questions that cost the most, and what a made program
# of 64 MiB finished with, each beside the profile's own limit. A real program of that size can cost more: one that does not fit ends
# as a memory kill, recorded as failed.
MEASURED = re.compile(r"^# MEASURED: \d{4}-\d\d-\d\d on knight-re, image sha256:[0-9a-f]{64}, folder ([0-9a-f]{16}), runsc release-\d{8}\.\d+ as typed, a (plain program|program full of symbols) of 64 MiB(?:, asked ([a-z_]+(?: and [a-z_]+)*),)? finished (?:in part )?"
                      r"with (\d+) of (\d+) MiB of memory, (\d+) of (\d+) MiB in /tmp, (\d+) of (\d+) processes, in (\d+) of (\d+) seconds$", re.M)
MIB = 1024 * 1024
HEAP = 2048  # GHIDRA_HEADLESS_MAXMEM in the Dockerfiles of ghidra and rea, in MiB; a test holds them equal.
UNSEEN = 10  # Seconds a run may take with no answer from Docker: a look takes about two.
UNITS = {"B": 1, "KiB": 1024, "MiB": MIB, "GiB": 1024 * MIB}
Ask = Callable[..., Any]
# The one word that opens the measuring run, which fills a box on knight-re until the kernel ends it: whoever types it says that
# the maintainer agreed to that.
WORD = "the-maintainer-said-yes"


@dataclass(frozen=True)
class Gauged:
    """One tool as it is measured: its catalog profile, the word for a run that ended well, the reader of the one file it writes,
    the words for its own endings, what its record counts, the least of that for a made program of a size, Java's heap, what else
    the record says was done, and the program made for it. `least` tells a run that followed the program from one that gave up
    early and cost nothing. A tool that is `clocked` ends by its own clock or a full answer with a part done: `left` counts that part, and
    `idle` names each question of its own that got no answer and none too long to keep. `lost` counts what the tool itself says it failed
    at, as Ghidra does when its decompiler, a program of its own, was killed and Ghidra went on."""

    catalog_profile: str
    done: str
    read: Callable[[bytes], list[dict[str, Any]]]
    ending: Callable[[Any], str | None]
    count: Callable[[dict[str, Any]], int]
    least: Callable[[int], int]
    heap: int = 0
    work: Callable[[dict[str, Any]], int] = lambda record: 0
    left: Callable[[dict[str, Any]], int] = lambda record: 0
    idle: Callable[[dict[str, Any]], tuple[str, ...]] = lambda record: ()
    clocked: bool = False
    lost: Callable[[dict[str, Any]], int] = lambda record: 0
    build: Callable[[int], bytes] = bigelf.build
    program: str = "plain program"


GAUGED = {
    "ghidra": Gauged("export", "export", parse.ghidra_json_v1, parse.ghidra_ending, lambda r: len(r["functions"]), lambda size: bigelf.functions(size) * 9 // 10, HEAP,
                     work=lambda r: sum(r["contents"][kind] for kind in parse.GHIDRA_CONTENTS_KINDS) if r["contents"] else 0,
                     left=lambda r: sum(r["contents"][f"{kind}_left"] for kind in parse.GHIDRA_CONTENTS_KINDS) if r["contents"] else 0, clocked=True,
                     lost=lambda r: (r["contents"]["code_failed"] if r["contents"] else 0) + (r["analysis"] != "finished")),
    # REA counts procedures by a rule of its own, so half of them is enough to say that Ghidra ran behind it.
    "rea": Gauged("static", "overview", parse.rea_evidence_v1, parse.rea_ending, lambda r: r["procedures"] or 0, lambda size: bigelf.functions(size) // 2, HEAP,
                  work=lambda r: sum(row["answered"] for row in r["asked"]), left=lambda r: sum(row["unasked"] for row in r["asked"]),
                  idle=lambda r: tuple(row["question"] for row in r["asked"] if not row["answered"] + row["over"]), clocked=True),
    # Its record counts programs, and the made file is one. The reader refuses a program LIEF gave back only a part of.
    "re-identify": Gauged("identify", "record", parse.re_identify_v1, parse.re_identify_ending, lambda r: len(r["programs"]), lambda size: 1,
                          build=bigelf.symbols, program="program full of symbols"),
}


def actions(prof: profile.Profile) -> list[str]:
    """Every question a call may ask of the tool by name; none for a tool that is asked nothing by name."""
    return list(prof.data["inputs"].get("action", {}).get("values", []))


def inputs(asked: str | None, sha256: str) -> dict[str, Any]:
    """The inputs of the measured call: the made program, the question, and for the one that is about a single address the made
    program's first function, since the driver refuses that question with none."""
    return {"artifact": sha256, **({"action": asked} if asked else {}), **({"address": bigelf.BASE + bigelf.CODE} if asked == "one_address" else {})}


def opens(environ: Mapping[str, str], platform: str) -> bool:
    """Whether the measuring run may start: on a Mac, with the live switch on, and with KNIGHT_RE_MEMORY set to WORD, letter for
    letter. The maintainer sets it before a run that fills the machine's memory; no other word, and no image's name, opens it."""
    return platform == "darwin" and environ.get("KNIGHT_RE_TESTS") == "1" and environ.get("KNIGHT_RE_MEMORY") == WORD


def image_key(tool: str) -> str:
    """The variable that names `tool`'s image: KNIGHT_GHIDRA_IMAGE, KNIGHT_REA_IMAGE or KNIGHT_RE_IDENTIFY_IMAGE."""
    return f"KNIGHT_{tool.upper().replace('-', '_')}_IMAGE"


def names_an_image(environ: Mapping[str, str], tool: str = "ghidra") -> bool:
    """Whether `tool`'s variable holds the full id of an image."""
    return re.fullmatch(r"sha256:[0-9a-f]{64}", environ.get(image_key(tool), "")) is not None


def folder(root: Path, name: str = "ghidra") -> str:
    """The fingerprint of what a measuring run stands on: every file of the tool's build folder, the wrapper's program, and the
    profile as Knight reads it, so another argument, limit or question is another fingerprint and a comment is none.
    A page and a Go test are left out, so a word there costs no new measuring run. What was measured under one fingerprint says
    nothing of the next."""
    own = [p for p in (root / layout.place(name)).rglob("*") if p.is_file()]
    assert own, f"{root / layout.place(name)} holds no file, so its fingerprint would name nothing"
    held = hashlib.sha256()
    for path in sorted(p for p in (*own, *(root / "sandbox/wrapper").rglob("*")) if p.is_file() and p.suffix != ".md" and not p.name.endswith("_test.go")):
        held.update(f"{path.relative_to(root).as_posix()}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    shipped = yaml.safe_load((root / "profiles" / "re" / f"{name}.{GAUGED[name].catalog_profile}.yaml").read_text(encoding="utf-8"))
    held.update(json.dumps(shipped, sort_keys=True).encode())
    return held.hexdigest()[:16]


def unmeasured(text: str, now: str) -> str | None:
    """Why a profile's own text does not show its limits measured under the fingerprint `now` (`folder`), or None when it does.

    It takes the numbers the gauge prints and no others: exactly four fifths of memory, /tmp and processes, and a time over
    nothing. What it cannot see: a person types the line in, nothing here ties it to a run, and the image's id in it is held
    against no image. Whoever reads the commit asks for the run's own output."""
    if "NOT MEASURED" in text:
        return "the mark stands"
    lines, held = MEASURED.findall(text), yaml.safe_load(text)
    if len(lines) != 1:
        return "one line in the form of MEASURED"
    fingerprint, program, asked, *numbers = lines[0]
    if fingerprint != now:
        return "measured on another folder or profile"
    if program != GAUGED[held["tool"]].program:
        return "measured with another tool's program"
    named, offered = asked.split(" and ") if asked else [], actions(profile.Profile(held))
    if (len(offered) > 1) != bool(named) or len(set(named)) != len(named) or not set(named) <= set(offered):
        return "it does not name the questions that cost the most"
    memory, of_memory, tmp, of_tmp, pids, of_pids, seconds, of_seconds = map(int, numbers)
    if [f"{of_memory}m", of_tmp, of_pids, of_seconds] != [held["memory"], held.get("tmp_mb", profile.DEFAULT_TMP_MB), held["pids"], held["timeout_seconds"]]:
        return "the limits are not the profile's"
    if (memory, tmp, pids) != tuple(limit * 4 // 5 for limit in (of_memory, of_tmp, of_pids)):
        return "not run with four fifths of each limit"
    if not 0 < 5 * seconds <= 4 * of_seconds:
        return "no time at all, or less than a fifth of it to spare"
    return None


def limits(prof: profile.Profile) -> tuple[int, int, int]:
    """A profile's memory and /tmp, in MiB, and its processes."""
    return int(prof.data["memory"].removesuffix("m")), prof.tmp_mb, prof.data["pids"]


def four_fifths(prof: profile.Profile) -> profile.Profile:
    memory, tmp, pids = (limit * 4 // 5 for limit in limits(prof))
    return profile.Profile({**prof.data, "memory": f"{memory}m", "tmp_mb": tmp, "pids": pids})


def in_mib(said: str) -> float:
    """Docker's own way to write a size, `1.945GiB`, in MiB."""
    number, unit = re.fullmatch(r"([0-9.]+)([KMG]iB|B)", said.strip()).groups()
    return float(number) * UNITS[unit] / MIB


@dataclass(frozen=True)
class Sample:
    memory: float
    tmp: float
    pids: int


@dataclass(frozen=True)
class Reading:
    """One run: what it was given, the highest of each sample, and how it ended. `ended` is the tool's
    `Gauged.done`, or why there is no record; `counted` is what the record counts, `work` what else it says was done,
    `asked` the question, for a tool that is asked one by name, and `left`, `idle` and `lost` what `Gauged` says of them."""

    size: int
    limits: tuple[int, int, int]
    samples: tuple[Sample, ...]
    seconds: float | None
    ended: str
    counted: int = 0
    work: int = 0
    asked: str | None = None
    left: int = 0
    idle: tuple[str, ...] = ()
    lost: int = 0

    def peak(self, name: str) -> float:
        return max((getattr(s, name) for s in self.samples), default=0)

    @property
    def beside_tmp(self) -> float:
        """The most memory seen at one moment that /tmp does not explain, where a file in /tmp counts as memory."""
        return max((s.memory - s.tmp for s in self.samples), default=0)


def sample(ask: Ask, name: str) -> Sample | None:
    """One look at a running container, or None while it is not there or does not answer both questions."""
    said = ask("stats", "--no-stream", "--format", "{{json .}}", name)
    if said.returncode:
        return None
    tmp = ask("exec", name, "df", "-Pk", "/tmp")
    if tmp.returncode:
        return None
    row = json.loads(said.stdout)
    return Sample(in_mib(row["MemUsage"].split("/")[0]), int(tmp.stdout.splitlines()[-1].split()[2]) / 1024, int(row["PIDs"]))


def measure(box: Any, ask: Ask, prof: profile.Profile, image: str, size: int, engagement: str, pause: float = 1.0, tool: str = "ghidra", asked: str | None = None) -> Reading:
    """Run `tool` once on its made program of `size` bytes through Knight's own container call, asking `asked` or what a call asks
    that names nothing, and look at it until it ends. It takes a size and no bytes, so nobody can hand it a file and pass the gate."""
    held = GAUGED[tool]
    data = held.build(size)
    sha256, name = hashlib.sha256(data).hexdigest(), f"knight-{engagement}-{len(data)}-{prof.data['pids']}"
    isolation = container.Isolation(network=container.NONE, run_id=engagement, engagement=engagement, lane="re", mode=container.NONE, isolation="gvisor")
    samples: list[Sample] = []
    done = threading.Event()

    def look() -> None:
        while not done.wait(pause):
            seen = sample(ask, name)
            if seen is not None:
                samples.append(seen)

    watcher = threading.Thread(target=look, daemon=True)
    watcher.start()
    seconds, counted, work, left, idle, lost = None, 0, 0, 0, (), 0
    try:
        outcome = box.run(prof, prof.argv(inputs(asked, sha256), {}), image, isolation, name=name, timeout=prof.timeout_seconds, inputs=[("artifact", sha256, data)])
        seconds, code = outcome.seconds, outcome.proc.returncode
        if outcome.memory is not None and outcome.memory.oom_killed:
            ended = f"killed for memory, as Docker says, exit {code}"
        elif code:
            ended = f"exit {code}: {held.ending(code) or 'no word of the entry'}"
        else:
            [member] = run.read_members(prof, outcome.proc, container.MAX_OUTPUT)
            [record] = held.read(member.data)
            ended = held.done if record["artifact_sha256"] == sha256 else f"an {held.done} of another file"
            counted, work, left, idle, lost = held.count(record), held.work(record), held.left(record), held.idle(record), held.lost(record)
    except container.RunError as exc:
        ended = f"no end of its own: {exc}"
    finally:
        done.set()
        watcher.join(timeout=60)
    return Reading(len(data), limits(prof), tuple(samples), seconds, ended, counted, work, asked, left, idle, lost)


def gave_up(tool: str, reading: Reading) -> str | None:
    """Why a run says nothing of what `tool` costs, or None when it does: it did not end well, it followed less of the made
    program than any honest run does, or nobody saw it though it ran long enough to be seen."""
    held = GAUGED[tool]
    if reading.ended != held.done:
        return reading.ended
    # Two of REA's questions read the file with no Ghidra behind them, and their record counts no function.
    if reading.asked not in parse.REA_WITHOUT_GHIDRA and reading.counted < held.least(reading.size):
        return f"it counted {reading.counted}, and the program holds more"
    if not reading.samples and (reading.seconds is None or reading.seconds >= UNSEEN):
        return "Docker answered no question while it ran, so nothing was seen"
    return None


def dearest(readings: list[Reading]) -> list[Reading]:
    """Of runs that each asked another question of one program, those that cost the most: for memory, /tmp, processes and time
    in this order, the highest, unless one taken already comes within a tenth of it. So there is one, seldom two.

    The weak place: they are compared on a program of 8 MiB, so a question that grows faster than the others up to 64 MiB is
    missed, and the line does not say how many were compared. The run's own table does: it goes with the commit."""
    taken: list[Reading] = []
    for cost in (lambda r: r.peak("memory"), lambda r: r.peak("tmp"), lambda r: r.peak("pids"), lambda r: r.seconds or 0):
        top = max(readings, key=cost)
        if not any(10 * cost(r) >= 9 * cost(top) for r in taken):
            taken.append(top)
    return taken


def falls_short(tool: str, full: Reading, less: Reading) -> str | None:
    """Why `less`, a run with four fifths of each limit, does not show that the limits hold, or None when it does.

    A tool with too little memory can give up early and still end well, so its exit alone says nothing: the run has to
    count what `full`, the same question about the same program with every limit whole, counted. A run that its tool's own clock
    ended, with something left, may come a tenth short of the answers, no more. With Ghidra behind it, REA puts each question of its own at least once in both runs: an
    analysis that ate the time leaves them all unasked and still ends well. Without, the same ones find nothing to answer."""
    if (less.size, less.asked) != (full.size, full.asked) or less.limits != tuple(limit * 4 // 5 for limit in full.limits):
        return "not the same question about the same program with four fifths of each limit"
    if why := gave_up(tool, full) or gave_up(tool, less):
        return why
    for reading, when in ((full, "with the limits whole"), (less, "with four fifths of them")):
        if reading.idle and reading.asked not in parse.REA_WITHOUT_GHIDRA:
            return f"{', '.join(reading.idle)} got no answer {when}"
    if less.idle != full.idle:
        return "other questions got no answer than with the limits whole"
    if not (full.counted or full.work):
        return "neither run counted anything"
    if less.counted != full.counted:
        return f"it counted {less.counted}, and {full.counted} with the limits whole"
    if less.lost > full.lost:
        return f"it says itself that it failed at {less.lost} of its work, and at {full.lost} with the limits whole"
    if less.work != full.work and not (GAUGED[tool].clocked and less.left and 10 * less.work >= 9 * full.work):
        return f"it did {less.work} of the work, and {full.work} with the limits whole"
    return None


def table(readings: list[Reading]) -> str:
    rows = ["file         limits: memory, /tmp, processes   peak memory   peak /tmp   beside /tmp   processes   seconds   samples     counted      work      left   end"]
    for r in readings:
        rows.append(f"{r.size / MIB:8.2f} MiB {r.limits[0]:>14} MiB {r.limits[1]:>5} MiB {r.limits[2]:>4} {r.peak('memory'):>13.0f} {r.peak('tmp'):>11.0f} {r.beside_tmp:>13.0f} "
                    f"{r.peak('pids'):>11.0f} {'none' if r.seconds is None else format(r.seconds, '.0f'):>9} {len(r.samples):>9} {r.counted:>11} {r.work:>9} {r.left:>9}   {r.ended}{', in part' if r.left else ''}{f', asked {r.asked}' if r.asked else ''}")
    return "\n".join(rows)


def adds_up(reading: Reading, tmp_counts: bool) -> bool:
    """Whether what was seen fits together with a full /tmp. With nothing seen it does not: silence is no measurement."""
    memory, tmp, _pids = reading.limits
    return bool(reading.samples) and (reading.beside_tmp + tmp if tmp_counts else reading.peak("memory")) <= memory


def budget(reading: Reading, tmp_counts: bool, heap: int = HEAP) -> str:
    """The first question: do Java's heap, a full /tmp and all the rest fit in the call's memory at once?"""
    memory, tmp, _pids = reading.limits
    held = reading.size / MIB
    rest = memory - heap - 2 * held - (tmp if tmp_counts else 0)
    # Where /tmp is no memory, all that was seen is beside it.
    beside = reading.beside_tmp if tmp_counts else reading.peak("memory")
    full = beside + (tmp if tmp_counts else 0)
    return (f"On paper: {memory} MiB, less {f'a heap of {heap}, ' if heap else ''}the wrapper's two copies of {held:.0f}"
            f"{f' and a full /tmp of {tmp}' if tmp_counts else ' (/tmp does not count)'}, leaves {rest:.0f} for {'Java beside its heap, the decompiler' if heap else 'the reader'} and gVisor.\n"
            f"Seen: {beside:.0f} MiB beside /tmp at the most; {'with a full /tmp' if tmp_counts else 'that'} comes to {full:.0f} of {memory}: "
            f"{f'{memory - full:.0f} MiB to spare' if full <= memory else f'IT DOES NOT ADD UP, {full - memory:.0f} MiB too many'}.")


def line(tool: str, prof: profile.Profile, pairs: list[tuple[Reading, Reading]], day: str, image_id: str, now: str, release: str) -> str:
    """The MEASURED line `prof` earns by its dearest questions, each a run with every limit whole and one with four fifths of them.
    It raises ValueError, and gives no line, when one of them falls short."""
    if not pairs or any(full.limits != limits(prof) or full.size != 64 * MIB for full, _ in pairs):
        raise ValueError("no line: a pair of runs of 64 MiB under the profile's own limits, for each question")
    for full, less in pairs:
        if why := falls_short(tool, full, less):
            raise ValueError(f"no line: {f'{full.asked}: ' if full.asked else ''}{why}")
        if 5 * math.ceil(less.seconds or 0) > 4 * prof.timeout_seconds:
            raise ValueError(f"no line: {f'{full.asked}: ' if full.asked else ''}{math.ceil(less.seconds or 0)} of {prof.timeout_seconds} seconds, more than four fifths"
                             f"{f', and it ended in part, {less.left} left, so by its own clock or a full answer' if less.left else ''}")
    memory, tmp, pids = limits(prof)
    less = pairs[0][1]
    seconds = max(math.ceil(short.seconds or 0) for _, short in pairs)
    part = "in part " if any(short.left for _, short in pairs) else ""
    asked = f", asked {' and '.join(str(full.asked) for full, _ in pairs)}," if len(actions(prof)) > 1 else ""
    return (f"# MEASURED: {day} on knight-re, image {image_id}, folder {now}, runsc {release} as typed, a {GAUGED[tool].program} of 64 MiB{asked} finished {part}with {less.limits[0]} of {memory} MiB of memory, "
            f"{less.limits[1]} of {tmp} MiB in /tmp, {less.limits[2]} of {pids} processes, in {seconds} of {prof.timeout_seconds} seconds")
