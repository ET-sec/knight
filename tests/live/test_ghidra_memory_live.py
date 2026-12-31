"""What Ghidra's export, REA's overview and re-identify's record cost on knight-re, before the catalog may call a tool of them current.

Never run outside the tool's own image on knight-re. It opens at one word, KNIGHT_RE_MEMORY=the-maintainer-said-yes, which says
that the maintainer agreed to a test that fills the machine's memory, and at no other (ghidragauge.opens). KNIGHT_GHIDRA_IMAGE,
KNIGHT_REA_IMAGE and KNIGHT_RE_IDENTIFY_IMAGE each name an image by its id, as the maintainer agreed to it, and only a tool so named is
measured. A machine that holds another under the folder's tag ends the test before anything starts. The maintainer runs it, never an agent.

It answers two questions, in this order, and prints both:

1. Do the limits add up? The heap, a full /tmp and the wrapper's copies of the file leave about 380 MiB of the call's
   memory for all the rest. The first test asks whether a file in /tmp counts as memory under gVisor at all, with a shell
   and no Ghidra. The second says what the rest took.
2. Do they hold? A small program of Knight's own (tests/bigelf.py), then one of 8 MiB for every question a call may ask the tool.
   Those that cost the most are asked about a program of 64 MiB, with every limit whole and once more with four fifths of
   memory, /tmp and processes. When that run does the same work, the test prints the line the profile takes.

And one thing that needs no full machine: Ghidra's decompiler, a program of its own, is killed while Ghidra and the wrapper live on.
An export that then lacks something must say so.

The call is Knight's own, `container.Docker.run`, with the profile's flags and the in-image wrapper. The gate is not asked
and nothing here says that a tool is current: no artifact, no scope and no engagement of anybody's is touched. knight-re is
recreated afterwards all the same (sandbox/vm/knight-re.sh delete, create, build, start), before it serves an engagement.

Four runs for re-identify, of 12 minutes at most each. Seven for Ghidra and ten for REA, of 20 minutes at most each, and two more for
each further question that costs the most of something. Run it alone, with `-s` or without: the numbers are printed past pytest's capture.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

import ghidragauge as gauge
import livelab
from knight import artifacts, confine, container, daemons, images, profile

pytestmark = pytest.mark.skipif(
    not gauge.opens(os.environ, sys.platform),
    reason="set KNIGHT_RE_TESTS=1 on a Mac with knight-re running, and KNIGHT_RE_MEMORY=the-maintainer-said-yes "
           "once the maintainer agrees that the test fills the machine's memory",
)

ROOT = Path(__file__).resolve().parents[2]
# Pinned by index digest; sandbox/vm/provision.sh pulls exactly this while the build profile allows it.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
SMALL, MIDDLE, LARGE = 64 * 1024, 8 * gauge.MIB, artifacts.MAX_BYTES


@pytest.fixture
def machine():
    """knight-re, confined and running, as an artifact call wants it."""
    assert confine.re_problems() == []
    found = daemons.knight_re()
    assert found is not None, "knight-re's docker socket is not where Lima forwards it"
    return found


def fills_tmp(machine: daemons.Daemon, mib: int) -> tuple[int, str]:
    """A shell under a 256 MiB memory limit writes `mib` MiB into a /tmp of 1,024: its exit and what it said."""
    eng = livelab.engagement("re-tmp")
    ran = livelab.docker("run", "--rm", "--name", f"knight-{eng}", "--label", f"knight.engagement={eng}", "--runtime", "runsc", "--network", "none", "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=1024m", "--user", "65534:65534",
                         "--memory", "256m", "--memory-swap", "256m", "--pull", "never", ALPINE, "sh", "-c", f"head -c {mib * gauge.MIB} /dev/zero > /tmp/fill && echo WROTE",
                         daemon=machine, timeout=180)
    return ran.returncode, ran.stdout.strip()


def tmp_counts(machine: daemons.Daemon) -> bool:
    """Whether a file in /tmp counts against a call's memory: twice the limit, written there, is a kill or it is not."""
    assert fills_tmp(machine, 64) == (0, "WROTE"), "a file far under the limit was not written, so the next answer would say nothing"
    code, said = fills_tmp(machine, 512)
    assert (code, said) in ((0, "WROTE"), (137, "")), (code, said)
    return code == 137


def test_whether_a_file_in_tmp_counts_against_a_calls_memory_on_knight_re(machine, capsys):
    counts = tmp_counts(machine)
    with capsys.disabled():
        print(f"\nA file in /tmp {'COUNTS' if counts else 'does NOT count'} as the call's memory under gVisor.")


@pytest.mark.parametrize("tool", [pytest.param(name, marks=pytest.mark.skipif(not gauge.names_an_image(os.environ, name), reason=f"set KNIGHT_RE_TESTS=1 on a Mac, and "
                                  f"{gauge.image_key(name)} to the full id of the {name} image the maintainer agreed to")) for name in ("re-identify", "ghidra", "rea")])
def test_a_tools_limits_hold_for_a_small_a_middle_and_a_64_mib_program(machine, capsys, tool):
    held = gauge.GAUGED[tool]
    tag = f"knight-{tool}:{images.source_sha256(tool, ROOT)[:16]}"
    image_id = images.image_id(tag, daemon=machine)
    assert image_id == os.environ[gauge.image_key(tool)], f"knight-re holds {image_id} under {tag}, which is not the image the maintainer agreed to"
    prof, _where, raw = profile.read("re", tool, ROOT, held.catalog_profile)
    # Asked now and not hours later: a line with no release in it counts for nothing, nor one for files that changed meanwhile.
    release, now = os.environ.get("KNIGHT_RUNSC_RELEASE", ""), gauge.folder(ROOT, tool)
    assert re.fullmatch(r"release-\d{8}\.\d+", release), "set KNIGHT_RUNSC_RELEASE to what sandbox/vm/provision.sh printed for runsc --version"
    engagement, box = livelab.engagement("re-gauge"), container.backend(machine)
    readings: list[gauge.Reading] = []

    def ask(*args: str):
        return livelab.docker(*args, daemon=machine, timeout=30)

    def go(limited: profile.Profile, size: int, asked: str | None) -> gauge.Reading:
        readings.append(gauge.measure(box, ask, limited, tag, size, engagement, tool=tool, asked=asked))
        with capsys.disabled():
            print("\n" + gauge.table(readings))
        # A program the tool did not follow would cost it nothing, and its numbers would say nothing.
        assert gauge.gave_up(tool, readings[-1]) is None, gauge.gave_up(tool, readings[-1])
        return readings[-1]

    counts, questions = tmp_counts(machine), gauge.actions(prof) or [None]
    go(prof, SMALL, questions[0])
    dearest = [reading.asked for reading in gauge.dearest([go(prof, MIDDLE, asked) for asked in questions])]
    pairs = []
    for asked in dearest:
        full = go(prof, LARGE, asked)
        with capsys.disabled():
            print(gauge.budget(full, counts, held.heap))
        # Every run may end well and the limits still not fit at once. That is settled first, and no line is printed.
        assert gauge.adds_up(full, counts), "the limits do not add up"
        pairs.append((full, go(gauge.four_fifths(prof), LARGE, asked)))
    # The runs went by the tag, over an hour and more: it must still be the same image.
    assert images.image_id(tag, daemon=machine) == image_id, "the image under the tag changed while it was measured"
    assert gauge.folder(ROOT, tool) == now, "the build folder, the wrapper or the profile changed while it was measured"
    said = gauge.line(tool, prof, pairs, datetime.now(UTC).date().isoformat(), image_id, now, release)
    body = "\n".join(kept for kept in raw.decode().splitlines() if "NOT MEASURED" not in kept)
    assert gauge.unmeasured(f"{said}\n{body}", now) is None, gauge.unmeasured(f"{said}\n{body}", now)
    with capsys.disabled():
        print(f"\nFor profiles/re/{tool}.{held.catalog_profile}.yaml, in place of NOT MEASURED:\n{said}")


# Kills the first program named decompile it finds in the box, as the kernel would for want of memory, and says so. The image has
# no ps; bash and its own kill are there, and the box runs as the one user both belong to.
KILL_ONE = ('for i in {1..200}; do for p in /proc/[0-9]*; do read -r name < "$p/comm" 2>/dev/null || continue; '
            '[ "$name" = decompile ] && kill -9 "${p#/proc/}" && echo KILLED && exit 0; done; sleep 0.05; done; exit 1')


@pytest.mark.skipif(not gauge.names_an_image(os.environ, "ghidra"), reason="set KNIGHT_RE_TESTS=1 on a Mac, and KNIGHT_GHIDRA_IMAGE to the full id of the ghidra image")
def test_an_export_whose_decompiler_was_killed_never_reads_as_whole(machine, capsys):
    tag = f"knight-ghidra:{images.source_sha256('ghidra', ROOT)[:16]}"
    assert images.image_id(tag, daemon=machine) == os.environ[gauge.image_key("ghidra")]
    prof, _where, _raw = profile.read("re", "ghidra", ROOT, "export")
    box, engagement, killed, done = container.backend(machine), livelab.engagement("re-child"), [], threading.Event()

    def ask(*args: str):
        return livelab.docker(*args, daemon=machine, timeout=30)

    whole = gauge.measure(box, ask, prof, tag, MIDDLE, livelab.engagement("re-whole"), tool="ghidra", asked="contents")
    assert whole.ended == gauge.GAUGED["ghidra"].done, whole.ended

    def killer() -> None:
        # The box's name is the gauge's own. Before it stands, and before the decompiler does, the exec fails and is asked again.
        while not done.is_set() and len(killed) < 3:
            try:
                said = ask("exec", f"knight-{engagement}-{whole.size}-{prof.data['pids']}", "bash", "-c", KILL_ONE).stdout
            except subprocess.TimeoutExpired:
                said = ""  # a box too busy to answer in time is asked again
            if "KILLED" in said:
                killed.append(1)
            else:
                done.wait(0.5)

    hand = threading.Thread(target=killer, daemon=True)
    hand.start()
    try:
        hurt = gauge.measure(box, ask, prof, tag, MIDDLE, engagement, tool="ghidra", asked="contents")
    finally:
        done.set()
        hand.join(timeout=60)
    with capsys.disabled():
        print("\n" + gauge.table([whole, hurt]) + f"\nThe decompiler was killed {len(killed)} times; Ghidra says it failed at {hurt.lost} of its work, and at {whole.lost} untouched.")
    assert killed, "no decompiler was ever seen, so this shows nothing"
    # It ended with a failure, or it did all the same work with a decompiler started anew, or it says that something is missing.
    if hurt.ended == whole.ended and (hurt.counted, hurt.work) != (whole.counted, whole.work):
        assert hurt.lost > whole.lost or hurt.left > whole.left, "an export that lacks something was filed as whole"
