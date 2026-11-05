"""observe.py: the command a call has in flight, named in a small file under run/inflight for as long as it runs.

The file holds the call id, the engagement id, a label from a fixed vocabulary, the start time and knightd's pid and
start time, and nothing else: never an argument, a target or a call document. A thread with no call bound writes
nothing, and a write that fails never fails the call it observes.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from childenv import child_env

from knight import anchor, observe, paths

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

REPO = Path(__file__).resolve().parents[1]
CALL = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"
CANARY = "canary.lab.test"
KEYS = {"v", "call_id", "engagement", "stage", "label", "since", "pid", "started"}
LABEL = "docker image inspect"


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    """Each test starts unbound with no warning printed yet, and leaves the main thread unbound."""
    monkeypatch.setattr(observe, "_warned", False)
    monkeypatch.setattr(observe, "clock", lambda: 1000.5)
    observe.unbind()
    yield
    observe.unbind()


def _files():
    folder = paths.home() / "run" / "inflight"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def _record(call=CALL):
    return json.loads((paths.home() / "run" / "inflight" / f"{call}.json").read_bytes())


def test_a_bound_thread_writes_its_label_and_since_and_removes_the_file_when_the_command_ends(monkeypatch):
    monkeypatch.setattr(observe, "STARTED", 1234.25)
    observe.bind(CALL, "eng-1")
    with observe.in_flight(LABEL):
        assert _files() == [f"{CALL}.json"]
        assert _record() == {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": None, "label": LABEL,
                             "since": 1000.5, "pid": os.getpid(), "started": 1234.25}
        assert observe.read().records == [_record()]
    assert _files() == []
    assert observe.read() == observe.Found([], 0)


def test_an_unbound_thread_writes_nothing(monkeypatch):
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("an unbound thread wrote an in-flight file"))
    ran = []
    with observe.in_flight(LABEL):
        ran.append(1)
    observe.bind(CALL, "eng-1")
    observe.unbind()
    with observe.in_flight(LABEL):
        ran.append(2)
    assert ran == [1, 2]
    assert not (paths.home() / "run").exists()


@pytest.mark.parametrize("bound", [True, False])
def test_a_label_outside_the_vocabulary_is_refused_before_a_write(monkeypatch, bound):
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("a label outside the vocabulary was written"))
    if bound:
        observe.bind(CALL, "eng-1")
    for label in (f"nmap -sV {CANARY}", CANARY, f"{LABEL} {CANARY}", LABEL.upper(), ""):
        with pytest.raises(observe.ObserveError) as caught:
            with observe.in_flight(label):
                pytest.fail("the body ran under a label outside the vocabulary")
        assert CANARY not in str(caught.value)
    assert _files() == []


def test_bind_takes_only_a_call_id_of_32_lowercase_hex_and_a_safe_engagement_id():
    for call, engagement in ((CANARY, "eng-1"), (CALL.upper(), "eng-1"), (CALL[:31], "eng-1"), (CALL + "0", "eng-1"),
                             (CALL, f"{CANARY}/x"), (CALL, ".."), (CALL, ""), (CALL, f"eng {CANARY}"), (7, "eng-1"),
                             (CALL, None)):
        with pytest.raises(observe.ObserveError) as caught:
            observe.bind(call, engagement)
        assert CANARY not in str(caught.value)
    with observe.in_flight(LABEL):
        pass
    assert _files() == []


def test_two_threads_bound_to_two_calls_write_two_files_and_never_share_a_binding(monkeypatch):
    inside = threading.Barrier(3)
    leave = threading.Event()
    errors = []
    writes = []
    real = paths.replace_volatile

    def counted(path, data):
        writes.append((threading.current_thread().name, path.name))
        real(path, data)

    monkeypatch.setattr(paths, "replace_volatile", counted)

    def worker(call, engagement):
        try:
            observe.bind(call, engagement)
            with observe.in_flight(LABEL):
                inside.wait(10)
                leave.wait(10)
            observe.unbind()
        except BaseException as exc:  # reported on the main thread
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(CALL, "eng-1"), name="observe-a"),
               threading.Thread(target=worker, args=(OTHER, "eng-2"), name="observe-b")]
    for thread in threads:
        thread.start()
    try:
        inside.wait(10)
        assert _files() == sorted([f"{CALL}.json", f"{OTHER}.json"])
        assert (_record(CALL)["engagement"], _record(OTHER)["engagement"]) == ("eng-1", "eng-2")
        # The main thread was never bound: its command writes nothing beside the two.
        with observe.in_flight(LABEL):
            assert len(_files()) == 2
    finally:
        leave.set()
        for thread in threads:
            thread.join(10)
    assert errors == []
    assert _files() == []
    # Each worker wrote its own call's file once, and the main thread wrote none.
    assert sorted(writes) == [("observe-a", f"{CALL}.json"), ("observe-b", f"{OTHER}.json")]


def test_nested_commands_restore_the_outer_label(monkeypatch):
    times = iter([10.0, 20.0])
    monkeypatch.setattr(observe, "clock", lambda: next(times))
    observe.bind(CALL, "eng-1")
    with observe.in_flight(LABEL):
        assert _record()["since"] == 10.0
        with observe.in_flight(LABEL):
            assert _record()["since"] == 20.0
        # The outer command is in flight again, with its own start time.
        assert _record()["since"] == 10.0
        assert _record()["label"] == LABEL
    assert _files() == []


def test_the_file_holds_only_the_eight_keys_and_no_target_argument_or_call_document():
    document = {"tool": "nmap", "target": CANARY, "args": ["-sV", CANARY], "engagement": "eng-1"}
    observe.bind(CALL, document["engagement"])
    with observe.in_flight(LABEL):
        raw = (paths.home() / "run" / "inflight" / f"{CALL}.json").read_bytes()
    record = json.loads(raw)
    assert set(record) == KEYS
    assert record["label"] in observe.LABELS
    for word in (CANARY, "nmap", "-sV", "target", "args", "tool"):
        assert word.encode() not in raw
    # The build and the DNS over HTTPS lookup a call waits on joined with their sites, and later the tool's docker run,
    # the gate's opa eval, a guard's start and drop and the chain lock wait joined theirs.
    assert observe.LABELS == (LABEL, "waiting on the install lock", "docker build", "doh lookup", "docker run",
                              "opa eval", "guard start", "guard drop", "chain lock wait")


def _write(name, body, folder):
    (folder / name).write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())


def test_a_file_over_4_kib_a_link_a_wrong_key_or_a_label_outside_the_vocabulary_is_skipped_and_counted(tmp_path):
    elsewhere = tmp_path / "elsewhere.json"
    folder = observe.folder()
    good = {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": None, "label": LABEL, "since": 5.0, "pid": 42,
            "started": None}
    _write(f"{CALL}.json", good, folder)
    bad = {
        "a" * 32: dict(good, call_id="a" * 32, engagement="x" * 128) | {"pad": " " * 4096},
        "b" * 32: dict(good, call_id="b" * 32, extra=1),
        "c" * 32: {k: v for k, v in dict(good, call_id="c" * 32).items() if k != "pid"},
        "d" * 32: dict(good, call_id="d" * 32, label=f"nmap {CANARY}"),
        "e" * 32: dict(good, call_id="e" * 32, pid="42"),
        "f" * 32: dict(good, call_id="f" * 32, since=True),
        "1" * 32: dict(good, call_id="2" * 32),
        "3" * 32: dict(good, call_id="3" * 32, engagement=f"{CANARY}/x"),
        "4" * 32: dict(good, call_id="4" * 32, v=1),
        "5" * 32: dict(good, call_id="5" * 32, started="soon"),
    }
    for name, body in bad.items():
        _write(f"{name}.json", body, folder)
    # Exactly 4 KiB is read; one byte more is skipped.
    big = json.dumps(dict(good, call_id="6" * 32)).encode()
    _write(f"{'6' * 32}.json", big + b" " * (4096 - len(big) + 1), folder)
    exact = json.dumps(dict(good, call_id="7" * 32)).encode()
    _write(f"{'7' * 32}.json", exact + b" " * (4096 - len(exact)), folder)
    _write(f"{'8' * 32}.json", b"\xff not json", folder)
    _write(f"{'9' * 32}.json", b"[1, 2]", folder)
    _write(f"{CANARY}.json", dict(good), folder)
    # A link to a record that would pass on its own, kept outside the folder.
    elsewhere.write_bytes(json.dumps(dict(good, call_id="0" * 32)).encode())
    (folder / f"{'0' * 32}.json").symlink_to(elsewhere)
    # A first-in, first-out pipe that a writer holds open with a record that would pass waiting in it.
    os.mkfifo(folder / f"{'ab' * 16}.json")
    pipe = os.open(folder / f"{'ab' * 16}.json", os.O_RDWR | os.O_NONBLOCK)
    os.write(pipe, json.dumps(dict(good, call_id="ab" * 16)).encode())
    # One that no writer holds, which a read that waited would wait on forever.
    os.mkfifo(folder / f"{'ef' * 16}.json")
    (folder / f"{'cd' * 16}.json").mkdir()
    # A temp file a write leaves for an instant is neither read nor counted.
    _write(f".{CALL}.json.xyz.tmp", good, folder)
    try:
        found = observe.read()
    finally:
        os.close(pipe)
    assert sorted(r["call_id"] for r in found.records) == [CALL, "7" * 32]
    # Ten bad records, the oversized one, two that are not records, the canary name, the link, two pipes, the folder.
    assert found.skipped == len(bad) + 1 + 2 + 1 + 1 + 2 + 1
    assert all(set(r) == KEYS and r["label"] in observe.LABELS for r in found.records)


def test_a_record_of_another_user_is_skipped(monkeypatch):
    good = {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": None, "label": LABEL, "since": 5.0, "pid": 42,
            "started": None}
    _write(f"{CALL}.json", good, observe.folder())
    assert observe.read() == observe.Found([good], 0)
    other = os.geteuid() + 1
    monkeypatch.setattr(observe.os, "geteuid", lambda: other)
    assert observe.read() == observe.Found([], 1)


NESTED = b"[" * 2000 + b"]" * 2000


def nested_fails(monkeypatch):
    """Make json.loads raise RecursionError on an in-flight file nested 2000 deep, as Python 3.11's scanner does at
    the recursion limit (3.12 and later read it as a list, a file read() already passes over); any other text is
    read as before."""
    real = json.loads

    def loads(text, *args, **kwargs):
        if text == NESTED.decode("ascii"):
            raise RecursionError("maximum recursion depth exceeded while decoding a JSON array from a unicode string")
        return real(text, *args, **kwargs)

    monkeypatch.setattr(observe.json, "loads", loads)


def test_a_record_nested_past_the_recursion_limit_is_skipped_and_counted(monkeypatch):
    """A file of 2000 open and 2000 close brackets, 4000 bytes and under MAX_BYTES,
    stops 3.11's JSON scanner with RecursionError; read() counts it skipped and still returns the good record."""
    good = {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": None, "label": LABEL, "since": 5.0, "pid": 42,
            "started": None}
    _write(f"{CALL}.json", good, observe.folder())
    _write(f"{OTHER}.json", NESTED, observe.folder())
    assert len(NESTED) <= observe.MAX_BYTES
    nested_fails(monkeypatch)
    assert observe.read() == observe.Found([good], 1)


def test_a_missing_folder_reads_as_nothing_and_is_not_made():
    assert observe.read() == observe.Found([], 0)
    assert not (paths.home() / "run").exists()


def test_a_write_that_fails_warns_once_and_never_raises_into_the_caller(monkeypatch, capsys):
    def full(*_args):
        raise OSError(28, "No space left on device", f"/x/{CANARY}")

    monkeypatch.setattr(paths, "replace_volatile", full)
    observe.bind(CALL, "eng-1")
    ran = []
    for n in range(3):
        with observe.in_flight(LABEL):
            ran.append(n)
    assert ran == [0, 1, 2]
    err = capsys.readouterr().err
    assert [line for line in err.splitlines() if line.startswith("knightd: warning: ")] == err.splitlines()
    assert len(err.splitlines()) == 1
    assert "No space left on device" in err
    assert CANARY not in err


def test_a_remove_that_fails_never_raises_into_the_caller(monkeypatch, capsys):
    observe.bind(CALL, "eng-1")
    real = os.unlink

    def stuck(path, *args, **kwargs):
        if str(path).endswith(f"{CALL}.json"):
            raise PermissionError(13, "Permission denied")
        return real(path, *args, **kwargs)

    with observe.in_flight(LABEL):
        monkeypatch.setattr(os, "unlink", stuck)
        monkeypatch.setattr(Path, "unlink", lambda self, missing_ok=False: stuck(self))
    assert capsys.readouterr().err.startswith("knightd: warning: ")


def test_clear_and_sweep_remove_files():
    good = {"v": 1, "engagement": "eng-1", "label": LABEL, "since": 5.0, "pid": 42, "started": None}
    for call in (CALL, OTHER):
        _write(f"{call}.json", dict(good, call_id=call), observe.folder())
    assert _files() == sorted([f"{CALL}.json", f"{OTHER}.json"])
    observe.clear([CALL, "f" * 32, CANARY])
    assert _files() == [f"{OTHER}.json"]
    (observe.folder() / "stray").write_bytes(b"x")
    (observe.folder() / f".{CALL}.json.abc.tmp").write_bytes(b"x")
    observe.sweep()
    assert _files() == []
    # Neither raises on a folder that is not there.
    (paths.home() / "run" / "inflight").rmdir()
    observe.clear([CALL])
    observe.sweep()


def test_the_folder_is_owner_only():
    folder = observe.folder()
    assert folder == paths.home() / "run" / "inflight"
    assert folder.stat().st_mode & 0o777 == 0o700


FORBIDDEN = {"knight.knightd", "knight.run", "knight.audit", "sqlite3", "knight.dispatch", "knight.images", "subprocess",
             "socket", "ssl", "urllib", "http", "asyncio", "importlib", "knight.commitsvc", "knight.queuestore"}


def test_observe_imports_nothing_that_writes_the_chain_or_runs_a_command():
    tree = ast.parse((REPO / "src" / "knight" / "observe.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            imported.add(base)
            imported |= {f"{base}.{alias.name}" for alias in node.names}
    reached = {name for name in imported if any(name == f or name.startswith(f + ".") for f in FORBIDDEN)}
    assert reached == set()
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    attrs = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not {"__import__", "exec", "eval"} & names
    assert not {"replace_private", "write_private", "system", "popen", "spawn", "execv", "execve"} & attrs


# --- The record a pump that stopped leaves for knight status ------------------------------------


PUMP_KEYS = {"v", "reason", "pid", "started"}


def _pump_path():
    return paths.home() / "run" / "pump.json"


def test_a_stopped_pump_record_is_owner_only_holds_four_keys_and_goes_on_clear(monkeypatch):
    """Failed before its change: observe kept no record of a pump that stopped, so knight status read a knightd whose
    pump thread had died as running. The record is run/pump.json, mode 0600, with exactly the version, a reason from
    the fixed vocabulary, and the pid and start time of the knightd that wrote it; `clear_pump` removes it."""
    monkeypatch.setattr(observe, "STARTED", 1234.25)
    assert observe.PUMP_FILE == "pump.json"
    assert observe.read_pump() is None
    for reason in observe.PUMP_REASONS:
        observe.pump_stopped(reason)
        assert _pump_path().stat().st_mode & 0o777 == 0o600
        record = json.loads(_pump_path().read_bytes())
        assert record == {"v": 1, "reason": reason, "pid": os.getpid(), "started": 1234.25}
        assert observe.read_pump() == record
    assert sorted(p.name for p in _pump_path().parent.iterdir()) == ["pump.json"]
    observe.clear_pump()
    assert not _pump_path().exists() and observe.read_pump() is None
    # Neither raises when there is nothing to remove, or no run folder at all.
    observe.clear_pump()
    _pump_path().parent.rmdir()
    observe.clear_pump()


def test_a_pump_reason_outside_the_vocabulary_is_refused_before_a_write(monkeypatch):
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("a reason outside the vocabulary was written"))
    for reason in (f"queue unreadable: {CANARY}", CANARY, "RuntimeError", "", None):
        with pytest.raises(observe.ObserveError) as caught:
            observe.pump_stopped(reason)  # type: ignore[arg-type]
        assert CANARY not in str(caught.value)
    assert not _pump_path().exists()


def test_a_pump_record_that_fails_a_check_reads_as_none(tmp_path, monkeypatch):
    """status takes the record only as read_pump passes it: a regular file of this user of at most 4 KiB, opened with
    no link followed and no wait on a first-in, first-out pipe, holding exactly its four keys, each of its type."""
    good = {"v": 1, "reason": observe.PUMP_REASONS[0], "pid": 42, "started": 5.0}
    folder = paths.private_dir(paths.home() / "run")
    path = folder / "pump.json"

    def put(body):
        path.unlink(missing_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())
        return observe.read_pump()

    assert put(good) == good
    assert put(dict(good, started=None)) == dict(good, started=None)
    exact = json.dumps(good).encode()
    assert put(exact + b" " * (observe.MAX_BYTES - len(exact))) == good
    for bad in (exact + b" " * (observe.MAX_BYTES - len(exact) + 1), dict(good, extra=1),
                {k: v for k, v in good.items() if k != "pid"}, dict(good, v=2), dict(good, v=True),
                dict(good, reason=f"stopped near {CANARY}"), dict(good, reason=observe.PUMP_REASONS[0] + "\x1b[2J"),
                dict(good, pid="42"), dict(good, pid=0), dict(good, pid=True), dict(good, started="soon"),
                dict(good, started=float("nan")), b"\xff not json", b"[1, 2]", NESTED):
        if bad is NESTED:
            nested_fails(monkeypatch)
        assert put(bad) is None, bad
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_bytes(json.dumps(good).encode())
    path.unlink()
    path.symlink_to(elsewhere)
    assert observe.read_pump() is None
    path.unlink()
    path.mkdir()
    assert observe.read_pump() is None
    path.rmdir()
    os.mkfifo(path, 0o600)
    read: list[object] = []
    reader = threading.Thread(target=lambda: read.append(observe.read_pump()), daemon=True)
    reader.start()
    reader.join(5)
    waited = reader.is_alive()
    if waited:
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(5)
    assert not waited, "a pipe in place of the record must be refused at once, with no wait for a writer"
    assert read == [None]
    path.unlink()
    assert put(good) == good
    other = os.geteuid() + 1
    monkeypatch.setattr(observe.os, "geteuid", lambda: other)
    assert observe.read_pump() is None


def test_a_record_whose_time_is_an_integer_too_large_for_a_float_reads_as_none_and_raises_nothing():
    """json.loads reads an integer of hundreds of digits, and math.isfinite raised
    OverflowError on one past the largest float, so read_pump, which says it never raises, raised, and so did
    read() on an in-flight record of that shape. Each now reads it as a record that fails its checks. An integer
    time is taken only up to 2**53, past which a float no longer holds every integer."""
    huge = 10**400
    good = {"v": 1, "reason": observe.PUMP_REASONS[0], "pid": 42, "started": 5}
    run = paths.private_dir(paths.home() / "run")
    for started in (huge, -huge, 2**53 + 1):
        body = json.dumps(dict(good, started=started)).encode()
        assert len(body) <= observe.MAX_BYTES
        (run / "pump.json").write_bytes(body)
        assert observe.read_pump() is None, started
    (run / "pump.json").write_bytes(json.dumps(dict(good, started=2**53)).encode())
    assert observe.read_pump() == dict(good, started=2**53)
    record = {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": None, "label": LABEL, "since": 5.0, "pid": 42,
              "started": None}
    _write(f"{CALL}.json", record, observe.folder())
    _write(f"{OTHER}.json", dict(record, call_id=OTHER, started=huge), observe.folder())
    _write(f"{'a' * 32}.json", dict(record, call_id="a" * 32, since=huge), observe.folder())
    assert observe.read() == observe.Found([record], 2)


HEARTBEAT_KEYS = {"v", "pid", "started", "time"}


def _heartbeat_path():
    return paths.home() / "run" / "heartbeat.json"


def test_the_heartbeat_holds_four_keys_owner_only_and_a_failed_write_warns_once(monkeypatch, capsys):
    """knightd's heartbeat is run/heartbeat.json, mode 0600, holding exactly the version,
    the pid and start time of the knightd that wrote it and the time by observe.clock; each write replaces the last,
    `clear_heartbeat` removes it, and a write that fails warns once and never raises."""
    monkeypatch.setattr(observe, "_heartbeat_warned", False)
    monkeypatch.setattr(observe, "STARTED", 1234.25)
    assert observe.HEARTBEAT_FILE == "heartbeat.json" and set(observe.HEARTBEAT_KEYS) == HEARTBEAT_KEYS
    assert observe.read_heartbeat() is None
    observe.heartbeat()
    assert _heartbeat_path().stat().st_mode & 0o777 == 0o600
    record = json.loads(_heartbeat_path().read_bytes())
    assert record == {"v": 1, "pid": os.getpid(), "started": 1234.25, "time": 1000.5}
    assert observe.read_heartbeat() == record
    monkeypatch.setattr(observe, "clock", lambda: 1005.5)
    observe.heartbeat()
    assert observe.read_heartbeat() == dict(record, time=1005.5)
    assert sorted(p.name for p in _heartbeat_path().parent.iterdir()) == ["heartbeat.json"]
    observe.clear_heartbeat()
    assert not _heartbeat_path().exists() and observe.read_heartbeat() is None
    observe.clear_heartbeat()
    _heartbeat_path().parent.rmdir()
    observe.clear_heartbeat()
    capsys.readouterr()

    def refused(path, data):
        raise PermissionError(13, "Permission denied", f"/{CANARY}/heartbeat.json")

    monkeypatch.setattr(paths, "replace_volatile", refused)
    observe.heartbeat()
    observe.heartbeat()
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and "Permission denied" in err and "heartbeat" in err
    assert CANARY not in err


def test_a_forged_oversized_or_wrong_key_heartbeat_is_not_read(tmp_path, monkeypatch):
    """status takes the heartbeat only as read_heartbeat passes it, by the recipe read_pump uses: a regular file of
    this user of at most 4 KiB, opened with no link followed and no wait on a pipe, holding exactly its four keys,
    each of its type."""
    good = {"v": 1, "pid": 42, "started": 5.0, "time": 1000.5}
    folder = paths.private_dir(paths.home() / "run")
    path = folder / "heartbeat.json"

    def put(body):
        path.unlink(missing_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())
        return observe.read_heartbeat()

    assert put(good) == good
    assert put(dict(good, started=None)) == dict(good, started=None)
    assert put(dict(good, time=1000)) == dict(good, time=1000)
    exact = json.dumps(good).encode()
    assert put(exact + b" " * (observe.MAX_BYTES - len(exact))) == good
    for bad in (exact + b" " * (observe.MAX_BYTES - len(exact) + 1), dict(good, extra=1),
                {k: v for k, v in good.items() if k != "time"}, dict(good, v=2), dict(good, v=True),
                dict(good, pid="42"), dict(good, pid=0), dict(good, pid=True), dict(good, started="soon"),
                dict(good, started=float("nan")), dict(good, time=None), dict(good, time="now"),
                dict(good, time=float("inf")), dict(good, time=10**400), dict(good, time=True), b"\xff not json",
                b"[1, 2]", b"", NESTED):
        if bad is NESTED:
            nested_fails(monkeypatch)
        assert put(bad) is None, bad
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_bytes(json.dumps(good).encode())
    path.unlink()
    path.symlink_to(elsewhere)
    assert observe.read_heartbeat() is None
    path.unlink()
    path.mkdir()
    assert observe.read_heartbeat() is None
    path.rmdir()
    os.mkfifo(path, 0o600)
    read: list[object] = []
    reader = threading.Thread(target=lambda: read.append(observe.read_heartbeat()), daemon=True)
    reader.start()
    reader.join(5)
    waited = reader.is_alive()
    if waited:
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(5)
    assert not waited, "a pipe in place of the heartbeat must be refused at once, with no wait for a writer"
    assert read == [None]
    path.unlink()
    assert put(good) == good
    other = os.geteuid() + 1
    monkeypatch.setattr(observe.os, "geteuid", lambda: other)
    assert observe.read_heartbeat() is None


# A fresh process: every test above sets the warned flags first, so only a child that imports observe anew shows
# what they start as.
FRESH = """import sys
from knight import observe, paths


def refused(path, data):
    raise PermissionError(13, "Permission denied")


paths.replace_volatile = refused
observe.bind(sys.argv[1], "eng-1")
with observe.in_flight(observe.LABELS[0]):
    pass
observe.heartbeat()
observe.heartbeat()
"""


def test_a_fresh_process_warns_once_on_its_first_failed_in_flight_and_heartbeat_write(tmp_path):
    """A knightd that has written nothing yet says the first failed in-flight write and the first failed heartbeat
    write, one line each: both warned-once flags start unset in a process that has just imported observe."""
    done = subprocess.run([sys.executable, "-c", FRESH, CALL], env=child_env(paths.home()), cwd=tmp_path,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
    err = done.stderr.decode()
    assert done.returncode == 0, err
    lines = [line for line in err.splitlines() if line.startswith("knightd: warning:")]
    assert len(lines) == 2, err
    assert "an in-flight file could not be written (Permission denied)" in lines[0]
    assert "the heartbeat could not be written (Permission denied)" in lines[1]


@pytest.mark.parametrize("fault", [anchor.AnchorError(f"{CANARY} is not trusted"), OSError(), OSError(f"{CANARY}")])
def test_a_failed_write_with_no_system_words_is_warned_by_its_class_and_never_raises(monkeypatch, capsys, fault):
    """An in-flight write, the pump's record and the heartbeat each warn with the system's words for the error when
    an OSError has them, and otherwise with the exception's class: an anchor fault, and an OSError with no strerror,
    name only their class and never the text they carry."""
    monkeypatch.setattr(observe, "_heartbeat_warned", False)

    def refused(path, data):
        raise fault

    monkeypatch.setattr(paths, "replace_volatile", refused)
    observe.bind(CALL, "eng-1")
    with observe.in_flight(LABEL):
        pass
    observe.unbind()
    observe.pump_stopped(observe.PUMP_REASONS[0])
    observe.heartbeat()
    err = capsys.readouterr().err
    name = type(fault).__name__
    assert f"an in-flight file could not be written ({name})" in err
    assert f"the record that the pump stopped could not be written ({name})" in err
    assert f"the heartbeat could not be written ({name})" in err
    assert err.count("knightd: warning:") == 3 and CANARY not in err and "None" not in err


def test_a_label_outside_the_vocabulary_is_still_refused(monkeypatch):
    """Slice 2.5, PR2a, commits 7 and 9: the vocabulary is the nine labels whose sites name them, and a near miss of any
    of them, or a label padded with an argument or a target, is refused before a write as before."""
    assert observe.LABELS == ("docker image inspect", "waiting on the install lock", "docker build", "doh lookup",
                              "docker run", "opa eval", "guard start", "guard drop", "chain lock wait")
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("a label outside the vocabulary was written"))
    observe.bind(CALL, "eng-1")
    for label in ("docker build -q", f"docker build {CANARY}", "docker", "build", "Docker Build", "docker  build",
                  "doh", f"doh lookup {CANARY}", "doh lookup ", "dns lookup", f"docker run {CANARY}", "docker run --rm",
                  "opa", "opa eval -d", "guard", "guard stop", "chain lock", "chain lock wait "):
        with pytest.raises(observe.ObserveError) as caught:
            with observe.in_flight(label):
                pytest.fail("the body ran under a label outside the vocabulary")
        assert CANARY not in str(caught.value)
    assert _files() == []


# --- The record names one of five stages ------------------------------------------------


def test_a_bound_thread_writes_its_stage_and_the_file_holds_only_the_eight_keys(monkeypatch):
    """Failed before its change: observe had no stage. A bound thread inside a stage writes a version 2 file of the
    eight keys, with the stage, no label and the stage's start as `since`, and nothing of the call; the file is gone
    once the stage ends, and the stages are the five, in order."""
    assert observe.STAGES == ("qualify", "prepare", "commit", "start", "collect")
    assert observe.INFLIGHT_VERSION == 2 and observe.KEYS == ("v", "call_id", "engagement", "stage", "label", "since",
                                                              "pid", "started")
    # The pump's record and the heartbeat keep their own version, 1.
    assert observe.VERSION == 1
    monkeypatch.setattr(observe, "STARTED", 1234.25)
    observe.bind(CALL, "eng-1")
    for name in observe.STAGES:
        with observe.stage(name):
            raw = (paths.home() / "run" / "inflight" / f"{CALL}.json").read_bytes()
            assert json.loads(raw) == {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": name, "label": None,
                                       "since": 1000.5, "pid": os.getpid(), "started": 1234.25}
            assert observe.read().records == [json.loads(raw)]
            for word in (CANARY, "nmap", "-sV", "target", "args"):
                assert word.encode() not in raw
        assert _files() == []
    assert observe.read() == observe.Found([], 0)


@pytest.mark.parametrize("bound", [True, False])
def test_a_stage_outside_the_five_is_refused_before_a_write(monkeypatch, bound):
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("a stage outside the five was written"))
    if bound:
        observe.bind(CALL, "eng-1")
    for name in ("check", "Qualify", "qualify ", f"start {CANARY}", CANARY, LABEL, "", None, 1):
        with pytest.raises(observe.ObserveError) as caught:
            with observe.stage(name):
                pytest.fail("the body ran under a stage outside the five")
        assert CANARY not in str(caught.value)
    assert _files() == []


def test_a_label_inside_a_stage_shows_the_label_and_restores_the_stage(monkeypatch):
    """A command in flight inside a stage is named beside it, `since` the command's start; once it returns the file
    names the stage alone again, `since` the stage's start; a stage inside a stage puts the outer one back; a command
    with no stage around it names no stage."""
    times = iter([10.0, 20.0, 30.0, 40.0])
    monkeypatch.setattr(observe, "clock", lambda: next(times))
    observe.bind(CALL, "eng-1")
    with observe.stage("prepare"):
        assert (_record()["stage"], _record()["label"], _record()["since"]) == ("prepare", None, 10.0)
        with observe.in_flight(LABEL):
            assert (_record()["stage"], _record()["label"], _record()["since"]) == ("prepare", LABEL, 20.0)
        assert (_record()["stage"], _record()["label"], _record()["since"]) == ("prepare", None, 10.0)
        with observe.stage("commit"):
            assert (_record()["stage"], _record()["label"], _record()["since"]) == ("commit", None, 30.0)
        assert (_record()["stage"], _record()["label"], _record()["since"]) == ("prepare", None, 10.0)
    assert _files() == []
    with observe.in_flight(LABEL):
        assert (_record()["stage"], _record()["label"], _record()["since"]) == (None, LABEL, 40.0)
    assert _files() == []


def test_a_stage_whose_call_is_rebound_inside_it_removes_the_old_file(monkeypatch):
    """A thread rebound to another call inside a stage leaves no file of the first call, and the second's binding
    starts with no stage."""
    observe.bind(CALL, "eng-1")
    with observe.stage("start"):
        observe.bind(OTHER, "eng-2")
        assert _files() == [f"{CALL}.json"]
    assert _files() == []
    with observe.in_flight(LABEL):
        assert (_record(OTHER)["stage"], _record(OTHER)["label"]) == (None, LABEL)
    assert _files() == []


def test_a_version_1_file_is_skipped_and_counted():
    """A file a knightd before this one left in version 1, with the seven keys, is passed over and counted, as is a
    version 2 file with neither a stage nor a label, a stage outside the five or a stage of the wrong type."""
    folder = observe.folder()
    good = {"v": 2, "call_id": CALL, "engagement": "eng-1", "stage": "collect", "label": None, "since": 5.0, "pid": 42,
            "started": None}
    _write(f"{CALL}.json", good, folder)
    old = {"v": 1, "call_id": "a" * 32, "engagement": "eng-1", "label": LABEL, "since": 5.0, "pid": 42, "started": None}
    _write(f"{'a' * 32}.json", old, folder)
    _write(f"{'b' * 32}.json", dict(good, call_id="b" * 32, v=1), folder)
    _write(f"{'c' * 32}.json", dict(good, call_id="c" * 32, stage=None), folder)
    _write(f"{'d' * 32}.json", dict(good, call_id="d" * 32, stage="check"), folder)
    _write(f"{'e' * 32}.json", dict(good, call_id="e" * 32, stage=["collect"]), folder)
    _write(f"{'f' * 32}.json", dict(good, call_id="f" * 32, label=1), folder)
    assert observe.read() == observe.Found([good], 6)


def test_an_unbound_thread_writes_no_stage_file(monkeypatch):
    monkeypatch.setattr(paths, "replace_volatile", lambda *a: pytest.fail("an unbound thread wrote a stage file"))
    ran = []
    for name in observe.STAGES:
        with observe.stage(name):
            ran.append(name)
    observe.bind(CALL, "eng-1")
    observe.unbind()
    with observe.stage("start"):
        ran.append("after unbind")
    assert ran == [*observe.STAGES, "after unbind"]
    assert not (paths.home() / "run").exists()


def inflight_writes(monkeypatch):
    """Each in-flight file written from here on, as its (stage, label), in the order written: the spy the stage and
    in-flight sites of run.py, container.py, guard.py and osint.py are tested with."""
    writes = []
    real = paths.replace_volatile

    def spy(path, data):
        if Path(path).parent.name == "inflight":
            record = json.loads(data)
            writes.append((record["stage"], record["label"]))
        real(path, data)

    monkeypatch.setattr(paths, "replace_volatile", spy)
    return writes


def test_the_same_call_bound_again_inside_two_stages_leaves_no_file_of_the_outer_stage():
    """With two stages open and the same call bound again inside the inner one, the new binding has no stage: no file
    is left once the inner stage ends, nor once the outer one does."""
    observe.bind(CALL, "eng-1")
    with observe.stage("prepare"):
        with observe.stage("commit"):
            observe.bind(CALL, "eng-1")
        assert observe.read() == observe.Found([], 0)
        with observe.in_flight(LABEL):
            assert [(r["stage"], r["label"]) for r in observe.read().records] == [(None, LABEL)]
    assert observe.read() == observe.Found([], 0)
