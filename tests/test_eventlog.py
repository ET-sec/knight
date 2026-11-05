"""eventlog.py: the log writer, and the event kinds of events.py it writes.

`eventlog.emit` writes one event of a registered kind (events.KINDS) as one line to `$KNIGHT_HOME/events/knightd.jsonl`
or to its engagement's `events/engagements/<id>/events.jsonl`, owner-only, never through a link below the Knight home.
A file over the cap is renamed to one `.1` copy. An event that does not fit and a write that fails never reach the
caller: emit returns False and says so once per cause on standard error.
"""

from __future__ import annotations

import ast
import collections
import importlib.util
import json
import os
import re
import stat
import sys
import threading
import tomllib
from pathlib import Path

import pytest

from knight import anchor, eventlog, events, paths

REPO = Path(__file__).resolve().parents[1]
CALL = "0123456789abcdef0123456789abcdef"
# Strings a caller could hold that no event may carry: a receiver address, a target, a tool argument, a payload and
# a secret. None of them is an engagement id, a call id or a lowercase name, so every field and every spec refuses it.
CANARIES = ("https://canary.lab.test/hook", "-sV canary.lab.test", '{"target": "canary.lab.test"}',
            "sk-canary+secret/0123456789abcdef", "canary.lab.test:443")


def _probe() -> events.Kind:
    return events.Kind("probe_notice", "notice", (events.INFORMATIONAL, events.WARNING),
                       {"count": int, "ready": bool, "ratio": float, "state": events.Enum(("on", "off")),
                        "call": events.CALL_ID_PATTERN})


@pytest.fixture
def probe(monkeypatch):
    """A registered probe kind, in a copy of events.KINDS this test alone sees, and no warning given yet."""
    monkeypatch.setattr(events, "KINDS", dict(events.KINDS))
    monkeypatch.setattr(eventlog, "_warned", set())
    return events.register(_probe())


def _emit(**changes):
    args = {"count": 3, "ready": True, "ratio": 0.5, "state": "on", "call": CALL}
    args.update(changes)
    return eventlog.emit("probe_notice", **args)


def _events_dir() -> Path:
    return paths.home() / "events"


def _daemon_file() -> Path:
    return _events_dir() / "knightd.jsonl"


def _engagement_file(engagement: str) -> Path:
    return _events_dir() / "engagements" / engagement / "events.jsonl"


def _lines(path: Path) -> list[dict]:
    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    return [json.loads(line) for line in raw.split(b"\n")[:-1]]


def _all_bytes(root: Path) -> bytes:
    found = b""
    for path in sorted(root.rglob("*")):
        found += path.name.encode()
        if path.is_file() and not path.is_symlink():
            found += path.read_bytes()
    return found


def test_the_writer_emits_only_events_that_validate(probe):
    assert _emit() is True
    assert eventlog.emit("probe_notice", severity=events.WARNING, engagement="eng-1", call_id=CALL, count=None,
                         ready=False, ratio=1.5, state="off", call=None) is True
    written = _lines(_daemon_file()) + _lines(_engagement_file("eng-1"))
    assert len(written) == 2
    for event in written:
        events.validate(event)
        assert list(event) == sorted(events.FIELDS)
        assert event["category"] == "notice"
    assert written[0]["severity"] == events.INFORMATIONAL, "a kind's first severity is its default"
    assert written[1]["severity"] == events.WARNING
    assert written[1]["data"] == {"count": None, "ready": False, "ratio": 1.5, "state": "off", "call": None}
    before = _all_bytes(_events_dir())
    # A kind no row names, a severity the kind does not allow, a missing or an extra key, and a value of the wrong
    # type are each refused, and nothing is written for them.
    assert eventlog.emit("unregistered_kind", count=1) is False
    assert _emit(severity=events.CRITICAL) is False
    assert eventlog.emit("probe_notice", count=3, ready=True, ratio=0.5, state="on") is False
    assert _emit(extra=1) is False
    assert _emit(count="3") is False
    assert _emit(ready=1) is False
    assert _emit(ratio=1) is False
    assert _emit(count=True) is False
    assert _emit(state="maybe") is False
    assert _emit(call=CALL.upper()) is False
    assert _emit(engagement="../eng") is False
    assert _emit(call_id="not-a-call-id") is False
    assert _all_bytes(_events_dir()) == before


def test_a_registered_kind_holds_validate_to_its_category_severities_and_data():
    kind = events.KINDS.get("probe_notice") or _probe()
    table = {kind.name: kind}
    good = {**events.make("probe_notice", "notice", events.INFORMATIONAL, None, None, {}),
            "data": {"count": 1, "ready": None, "ratio": 2.0, "state": "off", "call": CALL}}
    events.validate(good, kinds=table)
    for changes in ({"category": "health"}, {"severity": events.DEBUG}, {"data": {"count": 1}},
                    {"data": {**good["data"], "state": "canary.lab.test"}}):
        with pytest.raises(events.EventError) as caught:
            events.validate({**good, **changes}, kinds=table)
        assert "canary" not in str(caught.value)
    # Shape alone for a kind no row names: no string value at all.
    with pytest.raises(events.EventError):
        events.validate({**good, "kind": "other_kind"}, kinds=table)
    events.validate({**good, "kind": "other_kind", "data": {"count": 1}}, kinds=table)


def test_each_event_kind_names_exactly_one_category():
    names = [kind.name for kind in events.TABLE]
    assert len(names) == len(set(names)), "a kind is in the one table once"
    assert set(events.KINDS) == set(names)
    assert all(events.KINDS[kind.name].category == kind.category for kind in events.TABLE)
    for kind in events.KINDS.values():
        assert kind.category in events.CATEGORIES
        assert kind.severities and set(kind.severities) <= set(events.CATEGORY_SEVERITIES[kind.category])
    # The table is one literal in events.py: each row a Kind call whose name and category are string constants.
    tree = ast.parse((REPO / "src/knight/events.py").read_text())
    tables = [node.value for node in ast.walk(tree) if isinstance(node, ast.AnnAssign | ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == "TABLE"
                      for t in (node.targets if isinstance(node, ast.Assign) else [node.target]))]
    assert len(tables) == 1 and isinstance(tables[0], ast.Tuple)
    for row in tables[0].elts:
        assert isinstance(row, ast.Call) and isinstance(row.func, ast.Name) and row.func.id == "Kind"
        assert all(isinstance(arg, ast.Constant) and type(arg.value) is str for arg in row.args[:2])
    # A name under a second category, or under the same one with other data, is refused.
    table: dict[str, events.Kind] = {}
    events.register(events.Kind("once", "notice", (events.INFORMATIONAL,), {}), into=table)
    events.register(events.Kind("once", "notice", (events.INFORMATIONAL,), {}), into=table)
    with pytest.raises(events.EventError, match="category"):
        events.register(events.Kind("once", "health", (events.INFORMATIONAL,), {}), into=table)
    with pytest.raises(events.EventError):
        events.register(events.Kind("once", "notice", (events.INFORMATIONAL,), {"count": int}), into=table)
    assert table == {"once": events.Kind("once", "notice", (events.INFORMATIONAL,), {})}


def test_a_new_event_kind_without_a_category_fails():
    table: dict[str, events.Kind] = {}
    for category in (None, "", "alerts", "Notice", 3):
        with pytest.raises(events.EventError, match="category"):
            events.register(events.Kind("no_category", category, (events.INFORMATIONAL,), {}), into=table)  # type: ignore[arg-type]
    bad = (
        events.Kind("Bad-Name", "notice", (events.INFORMATIONAL,), {}),
        events.Kind("too_urgent", "alert", (events.INFORMATIONAL,), {}),
        events.Kind("no_severity", "notice", (), {}),
        events.Kind("odd_severity", "notice", (True,), {}),
        events.Kind("free_text", "notice", (events.INFORMATIONAL,), {"why": str}),
        events.Kind("bad_key", "notice", (events.INFORMATIONAL,), {"Why": int}),
        events.Kind("bad_enum", "notice", (events.INFORMATIONAL,), {"state": events.Enum(("on", "off: no receiver"))}),
        events.Kind("empty_enum", "notice", (events.INFORMATIONAL,), {"state": events.Enum(())}),
        events.Kind("many_keys", "notice", (events.INFORMATIONAL,), {f"k{i}": int for i in range(9)}),
    )
    for kind in bad:
        with pytest.raises(events.EventError):
            events.register(kind, into=table)
    assert table == {}
    # An alert kind that names no severity takes the category's default.
    assert events.register(events.Kind("probe_alert", "alert", (), {}), into=table).severities == (events.IMMEDIATE,)


def _emit_kinds(source: str) -> list[str | None]:
    """The kind each `eventlog.emit(...)` call in `source` names: its first argument when a string constant, else None."""
    found: list[str | None] = []
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "emit"
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "eventlog"):
            first = node.args[0] if node.args else None
            found.append(first.value if isinstance(first, ast.Constant) and type(first.value) is str else None)
    return found


def test_every_emit_call_in_src_names_a_registered_kind():
    sources = [path for path in sorted((REPO / "src/knight").rglob("*.py")) if path.name != "eventlog.py"]
    for path in sources:
        for kind in _emit_kinds(path.read_text()):
            assert kind in events.KINDS, f"{path.relative_to(REPO)} emits a kind events.KINDS does not name: {kind!r}"
    # The scan finds an unregistered kind and a kind it cannot read.
    assert _emit_kinds("eventlog.emit('not_a_registered_kind', n=1)\neventlog.emit(name)\n") == [
        "not_a_registered_kind", None]
    assert "not_a_registered_kind" not in events.KINDS


def test_no_event_carries_a_payload_a_target_argument_a_receiver_address_or_a_secret(probe, capsys):
    rows = list(events.KINDS.values())
    for canary in CANARIES:
        for kind in rows:
            base = {key: None for key in kind.data}
            assert eventlog.emit(kind.name, engagement=canary, **base) is False
            assert eventlog.emit(kind.name, call_id=canary, **base) is False
            assert eventlog.emit(kind.name, severity=canary, **base) is False  # type: ignore[arg-type]
            assert eventlog.emit(kind.name, target=canary, **base) is False
            for key in kind.data:
                assert eventlog.emit(kind.name, **{**base, key: canary}) is False
        assert eventlog.emit(canary) is False
    written = _all_bytes(paths.home())
    err = capsys.readouterr().err
    for canary in CANARIES:
        assert canary.encode() not in written
        assert "canary" not in err.lower()
    assert err.count("knightd: warning:") == 1


def test_one_event_is_one_line_and_files_are_owner_only(probe):
    for count in range(3):
        assert _emit(count=count) is True
        assert eventlog.emit("probe_notice", engagement="eng-1", count=count, ready=None, ratio=None, state=None,
                             call=None) is True
    for path in (_daemon_file(), _engagement_file("eng-1")):
        raw = path.read_bytes()
        assert raw.count(b"\n") == 3 and raw.endswith(b"\n")
        assert [event["data"]["count"] for event in _lines(path)] == [0, 1, 2]
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for folder in (_events_dir(), _events_dir() / "engagements", _events_dir() / "engagements" / "eng-1"):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_an_engagement_event_goes_to_its_own_folder_and_a_daemon_event_to_the_daemon_file(probe):
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "run").mkdir(mode=0o700)
    before = {p.relative_to(home) for p in home.rglob("*")}
    assert _emit(count=1) is True
    assert _emit(count=2, engagement="eng-a") is True
    assert _emit(count=3, engagement="eng-b") is True
    assert [e["data"]["count"] for e in _lines(_daemon_file())] == [1]
    assert [e["engagement"] for e in _lines(_daemon_file())] == [None]
    assert [(e["engagement"], e["data"]["count"]) for e in _lines(_engagement_file("eng-a"))] == [("eng-a", 2)]
    assert [(e["engagement"], e["data"]["count"]) for e in _lines(_engagement_file("eng-b"))] == [("eng-b", 3)]
    # Nothing outside the events folder is written: no chain, queue or run record.
    added = {p.relative_to(home) for p in home.rglob("*")} - before
    assert added and all(p.parts[0] == "events" for p in added)


@pytest.mark.parametrize("planted", ["events", "events/engagements", "events/engagements/eng-1",
                                     "events/knightd.jsonl", "events/engagements/eng-1/events.jsonl"])
def test_a_link_planted_at_the_folder_or_file_is_never_followed(probe, tmp_path, planted, capsys):
    home = paths.home()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    link = home / planted
    link.parent.mkdir(parents=True, exist_ok=True)
    target = elsewhere / "file" if planted.endswith(".jsonl") else elsewhere
    if planted.endswith(".jsonl"):
        target.write_bytes(b"")
    link.symlink_to(target)
    engagement = "eng-1" if "engagements" in planted else None
    assert _emit(engagement=engagement) is False
    assert _emit(engagement=engagement) is False
    assert _all_bytes(elsewhere) == (b"file" if planted.endswith(".jsonl") else b"")
    assert link.is_symlink()
    assert capsys.readouterr().err.count("knightd: warning:") == 1


def test_a_fifo_planted_at_the_file_is_refused_without_waiting(probe):
    home = paths.home()
    (home / "events").mkdir(parents=True, mode=0o700)
    os.mkfifo(home / "events" / "knightd.jsonl", 0o600)
    assert _emit() is False
    # With a reader on it the FIFO opens, and is refused as no regular file.
    reader = os.open(home / "events" / "knightd.jsonl", os.O_RDONLY | os.O_NONBLOCK)
    try:
        assert _emit() is False
        assert os.read(reader, 4096) == b""
    finally:
        os.close(reader)
    assert _emit(engagement="eng-1") is True


def test_a_file_over_the_cap_rotates_to_one_copy(probe, monkeypatch):
    line = len(events.encode(events.make("probe_notice", "notice", events.INFORMATIONAL, None, None,
                                         {"count": 10, "ready": True, "ratio": 0.5, "state": "on", "call": CALL})))
    monkeypatch.setattr(eventlog, "MAX_FILE_BYTES", line * 3)
    for count in range(10, 17):
        assert _emit(count=count) is True
    folder = _events_dir()
    assert sorted(p.name for p in folder.iterdir()) == ["knightd.jsonl", "knightd.jsonl.1"]
    assert [e["data"]["count"] for e in _lines(folder / "knightd.jsonl.1")] == [13, 14, 15]
    assert [e["data"]["count"] for e in _lines(folder / "knightd.jsonl")] == [16]
    assert stat.S_IMODE((folder / "knightd.jsonl.1").stat().st_mode) == 0o600
    # A file exactly at the cap takes no more; under it, it does.
    for count in (17, 18):
        assert _emit(count=count) is True
    assert [e["data"]["count"] for e in _lines(folder / "knightd.jsonl")] == [16, 17, 18]
    assert _emit(count=19) is True
    assert [e["data"]["count"] for e in _lines(folder / "knightd.jsonl.1")] == [16, 17, 18]
    assert [e["data"]["count"] for e in _lines(folder / "knightd.jsonl")] == [19]


def test_a_failed_write_warns_once_and_never_raises(probe, capsys):
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "events").write_bytes(b"not a folder")
    assert _emit() is False
    assert _emit(engagement="eng-1") is False
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and err.endswith("\n") and err.count("\n") == 1
    assert str(home) not in err
    # A refused event is a cause of its own, said once too.
    assert eventlog.emit("unregistered_kind") is False
    assert eventlog.emit("unregistered_kind") is False
    assert _emit(count="text") is False
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and "unregistered_kind" not in err
    (home / "events").unlink()
    assert _emit() is True
    assert capsys.readouterr().err == ""


def test_an_unusable_knight_home_warns_and_never_raises(probe, monkeypatch, capsys):
    def refuse(strict=True):
        raise anchor.AnchorError("the anchor names another folder")

    monkeypatch.setattr(eventlog.paths, "home", refuse)
    assert _emit() is False
    assert capsys.readouterr().err.count("knightd: warning:") == 1


def test_two_threads_write_whole_lines(probe):
    def write(engagement):
        for count in range(150):
            assert _emit(count=count, engagement=engagement) is True

    threads = [threading.Thread(target=write, args=(engagement,)) for engagement in (None, None, "eng-1", "eng-1")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for path in (_daemon_file(), _engagement_file("eng-1")):
        found = _lines(path)
        assert len(found) == 300
        assert sorted(e["data"]["count"] for e in found) == sorted(list(range(150)) * 2)


def test_eventlog_py_imports_only_the_standard_library_and_knights_own_modules():
    tree = ast.parse((REPO / "src/knight/eventlog.py").read_text())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            found |= {f"{node.module}.{alias.name}" for alias in node.names}
    assert found <= {"__future__.annotations", "os", "stat", "sys", "threading", "typing.Any", "knight.anchor",
                     "knight.events", "knight.paths", "knight.output.terminal"}, found


def test_check_repo_holds_eventlog_py_as_a_knightd_module_and_a_security_module():
    spec = importlib.util.spec_from_file_location("check_repo_eventlog", REPO / "scripts/check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = check_repo
    try:
        spec.loader.exec_module(check_repo)
    finally:
        sys.modules.pop(spec.name, None)
    assert "eventlog.py" in check_repo.KNIGHTD_MODULES
    assert "src/knight/eventlog.py" in check_repo.SECURITY_MODULES
    mypy = tomllib.loads((REPO / "pyproject.toml").read_text())["tool"]["mypy"]["files"]
    assert "src/knight/eventlog.py" in mypy


def test_a_folder_of_another_user_is_refused_and_every_descriptor_is_closed(probe, monkeypatch, capsys):
    """A folder of the log that is another user's is refused before anything is written in it, the warning says why
    without a path, and every descriptor the writer opened is closed again, the refused folder's included."""
    assert _emit()
    real_fstat, real_open, real_close = os.fstat, os.open, os.close
    other = os.geteuid() + 1

    def fstat(fd):
        found = real_fstat(fd)
        if stat.S_ISDIR(found.st_mode):
            fields = list(found)
            fields[stat.ST_UID] = other
            return os.stat_result(fields)
        return found

    opened: set[int] = set()

    def track_open(*args, **kwargs):
        fd = real_open(*args, **kwargs)
        opened.add(fd)
        return fd

    def track_close(fd):
        opened.discard(fd)
        real_close(fd)

    monkeypatch.setattr(eventlog.os, "fstat", fstat)
    monkeypatch.setattr(eventlog.os, "open", track_open)
    monkeypatch.setattr(eventlog.os, "close", track_close)
    before = _daemon_file().read_bytes()
    assert not _emit()
    assert opened == set()
    assert _daemon_file().read_bytes() == before
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and "not this user's own" in err and str(paths.home()) not in err


def test_a_link_at_the_file_to_a_file_over_the_cap_is_neither_rotated_nor_followed(probe, tmp_path, monkeypatch):
    """The size the rotation reads is the link's own, so a link planted at the file is never renamed for its
    target's size: the write is refused on the link and the target is left as it was."""
    assert _emit()
    target = tmp_path / "elsewhere.jsonl"
    target.write_bytes(b"x" * 64)
    monkeypatch.setattr(eventlog, "MAX_FILE_BYTES", 64)
    _daemon_file().unlink()
    _daemon_file().symlink_to(target)
    assert not _emit()
    assert _daemon_file().is_symlink() and not (_events_dir() / "knightd.jsonl.1").exists()
    assert target.read_bytes() == b"x" * 64


def test_a_line_written_in_part_is_a_failed_write(probe, monkeypatch, capsys):
    real = os.write
    monkeypatch.setattr(eventlog.os, "write", lambda fd, data: real(fd, data[:5]))
    assert not _emit()
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and "could not be written" in err


def test_an_unregistered_kind_a_pattern_of_its_own_or_data_that_is_no_plain_object_is_refused(probe, capsys):
    """emit names why a kind no row names is refused; a Pattern outside events.PATTERNS takes no row, so a kind
    cannot bring a free-text form of its own; and a registered kind's data must be a plain object."""
    assert not eventlog.emit("no_such_kind")
    assert "not one of events.KINDS" in capsys.readouterr().err
    free = events.Pattern("lowercase name", re.compile(r".*"))
    with pytest.raises(events.EventError):
        events.register(events.Kind("own_form", "notice", (events.INFORMATIONAL,), {"why": free}), into={})
    plain = {"count": 3, "ready": True, "ratio": 0.5, "state": "on", "call": CALL}
    made = events.make("probe_notice", "notice", events.INFORMATIONAL, None, None, plain)
    events.validate(made)
    for data in (collections.OrderedDict(plain),
                 ["count", "ready", "ratio", "state", "call"]):
        with pytest.raises(events.EventError, match="data is not an object"):
            events.validate(dict(made, data=data))
