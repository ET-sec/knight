"""holder.sh, the reader for the out-of-memory (OOM) holder, driven against a fake cgroup tree.

The holder runs in a container and reads the per-call parent cgroup from inside it; the
builder validates that integration with real containers. These unit tests drive the script directly, with its three
read paths pointed at a fake tree through the KNIGHT_HOLDER_* environment, so the text handling (the memory.events
sed, the child-scope count, the memory_localevents detection, the own-parent check) is pinned without Docker, and the
output is fed back through container.holder_answer so the two agree end to end.
"""

import os
import subprocess
import tempfile
import time
from pathlib import Path

from knight import container

HOLDER = Path(__file__).resolve().parent.parent / "sandbox/holder" / "holder.sh"
LEAF = "docker-holder.scope"
PARENT_NAME = "knight-abc123def456.slice"
OWN = f"0::/knight.slice/{PARENT_NAME}/{LEAF}"


def _tree(tmp_path, *, events, scopes=(LEAF,), localevents=False, own=OWN):
    root = Path(tempfile.mkdtemp(dir=tmp_path))
    cgroot = root / "cgroot"
    parent = cgroot / "knight.slice" / PARENT_NAME
    parent.mkdir(parents=True)
    (parent / "memory.events").write_text(events)
    for scope in scopes:
        (parent / scope).mkdir()
    selfcg = root / "self_cgroup"
    selfcg.write_text(own + "\n")
    mounts = root / "mounts"
    opts = "rw,nosuid,nodev,noexec,relatime" + (",memory_localevents" if localevents else "")
    mounts.write_text(f"cgroup2 /sys/fs/cgroup cgroup2 {opts} 0 0\n")
    return {
        "KNIGHT_HOLDER_CGROOT": str(cgroot),
        "KNIGHT_HOLDER_SELF_CGROUP": str(selfcg),
        "KNIGHT_HOLDER_MOUNTS": str(mounts),
        "PATH": "/usr/bin:/bin",
    }


def _read(env, parent=PARENT_NAME):
    return subprocess.run(["sh", str(HOLDER), "read", parent], capture_output=True, env=env, check=False)


def test_read_prints_the_grammar_and_the_parser_accepts_it(tmp_path):
    env = _tree(tmp_path, events="low 0\nhigh 0\nmax 0\noom 2\noom_kill 3\noom_group_kill 0\nsock_throttled 0\n")
    out = _read(env)
    assert out.returncode == 0
    assert out.stdout == b"oom_kill 3\noom 2\nprocs 1\nlocalevents 0\n"
    assert container.holder_answer(out.stdout) == container.HolderAnswer(3, 2, 1, 0)


def test_procs_counts_every_child_scope_under_the_parent(tmp_path):
    env = _tree(tmp_path, events="oom 0\noom_kill 0\n", scopes=(LEAF, "docker-tool.scope"))
    assert _read(env).stdout == b"oom_kill 0\noom 0\nprocs 2\nlocalevents 0\n"


def test_sed_does_not_confuse_oom_with_oom_kill_or_oom_group_kill(tmp_path):
    env = _tree(tmp_path, events="oom 7\noom_kill 5\noom_group_kill 9\n")
    assert _read(env).stdout.startswith(b"oom_kill 5\noom 7\n")


def test_localevents_is_one_only_when_the_mount_carries_memory_localevents(tmp_path):
    on = _tree(tmp_path, events="oom 0\noom_kill 0\n", localevents=True)
    assert _read(on).stdout == b"oom_kill 0\noom 0\nprocs 1\nlocalevents 1\n"
    off = _tree(tmp_path, events="oom 0\noom_kill 0\n", localevents=False)
    assert _read(off).stdout.endswith(b"localevents 0\n")


def test_a_missing_events_line_prints_a_blank_count_the_parser_rejects(tmp_path):
    # memory.events without an oom_kill line: the holder prints an empty count, which holder_answer reads as
    # unreadable (the grammar's [0-9]+ needs a digit), never as zero.
    env = _tree(tmp_path, events="oom 0\n")
    out = _read(env).stdout
    assert out == b"oom_kill \noom 0\nprocs 1\nlocalevents 0\n"
    assert container.holder_answer(out) == container.HolderAnswer(why="the holder's answer did not match the fixed grammar")


def test_read_refuses_a_parent_name_that_is_not_its_own(tmp_path):
    env = _tree(tmp_path, events="oom 0\noom_kill 0\n")
    out = _read(env, parent="knight-deadbeefdead0.slice")
    assert out.returncode == 3 and out.stdout == b""


def test_read_refuses_when_the_parent_has_no_readable_memory_events(tmp_path):
    env = _tree(tmp_path, events="oom 0\noom_kill 0\n")
    os.remove(Path(env["KNIGHT_HOLDER_CGROOT"]) / "knight.slice" / PARENT_NAME / "memory.events")
    out = _read(env)
    assert out.returncode == 3 and out.stdout == b""


def test_a_root_or_one_level_own_path_is_refused(tmp_path):
    # A holder that is not nested under a per-call parent (own cgroup is "/") has an empty parent basename: refused.
    env = _tree(tmp_path, events="oom 0\noom_kill 0\n", own="0::/")
    out = _read(env)
    assert out.returncode == 3 and out.stdout == b""


def test_hold_gives_up_at_its_until_and_exits_clean(tmp_path):
    # `hold --until EPOCH` verifies its parent and waits only until that time, then
    # exits 0, so a holder whose Knight died ends itself instead of holding the parent with no end; reconcile stays the
    # backstop. An until already past returns at once, writing nothing. Before the fix hold ignored the extra arguments
    # and waited forever, so this timed out.
    env = _tree(tmp_path, events="oom_kill 0\noom 0\n")
    past = str(int(time.time()) - 5)
    started = time.monotonic()
    out = subprocess.run(["sh", str(HOLDER), "hold", PARENT_NAME, "--until", past], capture_output=True, env=env, timeout=15, check=False)
    assert out.returncode == 0 and out.stdout == b"" and out.stderr == b""
    # A past until returns at once, so bound the time under the loop's coarse sleep tick. A
    # holder that waited one tick before exiting regardless of its until (the early-exit hazard B4's margin covers) would
    # take about that tick and fail here, where the future-until test's lower bound alone could not tell it from the real.
    assert time.monotonic() - started < 4


def test_hold_refuses_an_until_that_is_not_a_whole_number(tmp_path):
    # The until comes from Knight as an epoch second; a value that is not a whole number is refused (exit 2), never read
    # as a time, as the guard refuses a bad --until.
    env = _tree(tmp_path, events="oom_kill 0\noom 0\n")
    out = subprocess.run(["sh", str(HOLDER), "hold", PARENT_NAME, "--until", "soon"], capture_output=True, env=env, timeout=15, check=False)
    assert out.returncode == 2 and out.stdout == b""


def test_hold_stays_up_until_its_until_then_exits_clean(tmp_path):
    # Hold --until waits until the time, then exits 0, not on sight of --until. The
    # old test polled microseconds after Popen, before sh even parsed its args, so a holder that exited at once still
    # read alive. Instead measure how long it actually ran. `ahead` is set past one
    # `sleep 5` loop tick, so the lower bound `ahead - 1` is above a single tick; a holder that waited just one tick and
    # exited early (well before its until) runs about five seconds and fails here, where an ahead under the tick could
    # not tell it from the real one, which re-checks on the coarse sleep and so runs at least `ahead` seconds.
    env = _tree(tmp_path, events="oom_kill 0\noom 0\n")
    ahead = 8
    started = time.monotonic()
    end = str(int(time.time()) + ahead)
    proc = subprocess.Popen(["sh", str(HOLDER), "hold", PARENT_NAME, "--until", end], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        assert proc.wait(timeout=20) == 0  # it exits 0 once its until has passed
        assert time.monotonic() - started >= ahead - 1  # it waited for the until, not exited on sight of the flag
        assert proc.stdout.read() == b"" and proc.stderr.read() == b""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
