"""eventlog.py: the log writer, and the event kinds of events.py it writes.

`eventlog.emit` writes one event of a registered kind (events.KINDS) as one line to `$KNIGHT_HOME/events/knightd.jsonl`
or to its engagement's `events/engagements/<id>/events.jsonl`, owner-only, never through a link below the Knight home.
A file over the cap is renamed to one `.1` copy. An event that does not fit and a write that fails never reach the
caller: emit returns False and says so once per cause on standard error.
"""

from __future__ import annotations

import ast
import collections
import errno
import fcntl
import importlib.util
import json
import os
import re
import resource
import stat
import sys
import threading
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from knight import anchor, audit, eventlog, events, paths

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


@pytest.fixture(autouse=True)
def settled(monkeypatch):
    """The audit export's newest entry waits for nothing here, so a pass right after an append exports it; the tests
    of that wait set eventlog.SETTLE_SECONDS themselves."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)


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


def test_no_event_carries_a_payload_a_target_argument_a_receiver_address_or_a_secret(probe, monkeypatch, capsys):
    """Every field and data key of every kind refuses each canary, and its warning names none. The
    warnings given are forgotten before each emit and read after it, so each refusal's own warning is checked,
    and an error kind's other keys hold good values, so each key is the one refused."""
    rows = list(events.KINDS.values())

    def refused(kind: str, severity: object = None, **fields: object) -> None:
        monkeypatch.setattr(eventlog, "_warned", set())
        assert eventlog.emit(kind, severity, **fields) is False  # type: ignore[arg-type]
        err = capsys.readouterr().err
        assert err.count("knightd: warning:") == 1 and "canary" not in err.lower(), err

    for canary in CANARIES:
        for kind in rows:
            base = ({key: spec.values[0] for key, spec in kind.data.items()} if kind.category == "error"
                    else {key: None for key in kind.data})
            refused(kind.name, engagement=canary, **base)
            refused(kind.name, call_id=canary, **base)
            refused(kind.name, severity=canary, **base)
            refused(kind.name, target=canary, **base)
            for key in kind.data:
                refused(kind.name, **{**base, key: canary})
        refused(canary)
    written = _all_bytes(paths.home())
    for canary in CANARIES:
        assert canary.encode() not in written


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


def test_the_daemon_file_is_said_to_have_two_writers_knightd_and_knight_tools_install():
    """`knight tools install` logs `tool_installed` to knightd.jsonl from the command's
    own process, so docs/events.md and this module's docstring say the file has two writers and which kind the command
    writes there. The file keeps its name."""
    assert eventlog.DAEMON_FILE == "knightd.jsonl"
    # The command's one emit carries no engagement, so it lands in the daemon file.
    tree = ast.parse((REPO / "src" / "knight" / "cli.py").read_text())
    emits = [node for node in ast.walk(tree)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "emit"
             and isinstance(node.func.value, ast.Name) and node.func.value.id == "eventlog"]
    assert [(n.args[0].value, [k.arg for k in n.keywords]) for n in emits] == [("tool_installed", ["tool"])]
    doc = (REPO / "docs" / "events.md").read_text()
    for phrase in ("The file has two writers despite its name", "`knightd` logs its own events there",
                   "`knight tools install` logs each `tool_installed` event there from its own process"):
        assert phrase in doc, phrase
    module = " ".join((eventlog.__doc__ or "").split())
    for phrase in ("knightd.jsonl has two writers", "knightd logs its own events there",
                   "`knight tools install` logs each `tool_installed` event there from the command's own process"):
        assert phrase in module, phrase
    assert "knightd's own (no engagement)" not in module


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
    """A home the anchor refuses, and one that cannot be opened, each warn once and never raise. An
    error that names the home's path, as an OSError of the open does, is named by its system words alone, so the
    warning never holds the path."""
    home = str(paths.home())
    real = os.open

    def unopenable(file, *args, **kwargs):
        if os.fsdecode(file) == home:
            raise OSError(errno.EACCES, os.strerror(errno.EACCES), home)
        return real(file, *args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(eventlog.os, "open", unopenable)
        assert _emit() is False
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and os.strerror(errno.EACCES) in err
    assert home not in err

    def refuse(strict=True):
        raise anchor.AnchorError("the anchor names another folder")

    monkeypatch.setattr(eventlog, "_warned", set())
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
    # The audit export reads the chain through knight.audit, which it only reads. hashlib,
    # for the hash of the last line the cursor names.
    assert found <= {"__future__.annotations", "contextlib", "hashlib", "json", "os", "re", "stat", "sys", "threading",
                     "datetime.UTC", "datetime.datetime", "typing.Any", "typing.NamedTuple", "knight.anchor",
                     "knight.audit", "knight.events", "knight.paths", "knight.output.terminal"}, found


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


# --- The audit category exports chain entries, read only -----------------------------------

ENG = "eng-1"
EXPORTED = ("audit", events.INFORMATIONAL, "chain_entry", ENG, None)


def _exported(engagement: str = ENG) -> list[dict]:
    """The chain_entry events in `engagement`'s mirror of its chain, each checked against the schema and its kind's
    row."""
    path = _engagement_file(engagement).parent / "audit.jsonl"
    found = _lines(path) if path.exists() else []
    for event in found:
        events.validate(event)
    return [event for event in found if event["kind"] == "chain_entry"]


def _cursor_file(engagement: str = ENG) -> Path:
    return _events_dir() / "engagements" / engagement / "audit.cursor"


def _chain_file(engagement: str = ENG) -> Path:
    return audit.chain_path(engagement)


def _raw_chain(*lines: bytes, engagement: str = ENG) -> None:
    """Write `lines` as the chain's bytes, as written: a forged or torn chain no append would make."""
    path = _chain_file(engagement)
    paths.private_dir(path.parent)
    path.write_bytes(b"".join(lines))
    path.chmod(0o600)


def _line(seq: int = 0, digest: str = "a" * 64, kind: str = "scope_approved",
          when: str = "2026-11-05T12:00:00.123456Z", **more) -> bytes:
    return (json.dumps({"seq": seq, "hash": digest, "kind": kind, "time": when, **more}, sort_keys=True)
            + "\n").encode()


def _summary(event: dict) -> tuple:
    return (event["category"], event["severity"], event["kind"], event["engagement"], event["call_id"])


def test_a_chain_entry_is_exported_with_seq_hash_kind_and_time_only():
    """Failed before its change: no chain entry reached the event log. Each entry of an engagement's chain is one
    `chain_entry` audit event in that engagement's log, at severity 6, whose time is the entry's own and whose data
    is its seq, its hash and its kind, and nothing else; the next pass exports only the entries written since."""
    first = audit.append(ENG, "scope_approved", {"scope": "lab"})
    second = audit.append(ENG, "call_committed", {"n": 1})
    assert eventlog.export_chain(ENG)[:3] == (2, 0, False)
    found = _exported()
    assert [_summary(event) for event in found] == [EXPORTED] * 2
    assert [(event["time"], event["data"]) for event in found] == [
        (first["time"], {"seq": 0, "hash": first["hash"], "entry_kind": "scope_approved"}),
        (second["time"], {"seq": 1, "hash": second["hash"], "entry_kind": "call_committed"})]
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)
    third = audit.append(ENG, "engagement_closed", {})
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert [event["data"]["seq"] for event in _exported()] == [0, 1, 2]
    assert _exported()[-1]["data"]["hash"] == third["hash"]
    assert _cursor_file().read_bytes().split()[0] == str(_chain_file().stat().st_size).encode()
    assert _cursor_file().stat().st_mode & 0o777 == 0o600
    # An engagement with no chain exports nothing and writes nothing.
    assert eventlog.export_chain("eng-2")[:3] == (0, 0, False)
    assert not (_events_dir() / "engagements" / "eng-2").exists()


def test_the_export_never_opens_the_chain_for_writing_and_takes_no_lock(monkeypatch):
    """The export reads the chain's bytes as they are: no lock of the chain's, no append, no halt and no open that
    could write, so the chain and its time stamps are left exactly as they were."""
    audit.append(ENG, "scope_approved", {"scope": "lab"})
    audit.append(ENG, "call_committed", {"n": 1})
    path = _chain_file()
    before = (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode)
    reached: list[str] = []
    for name in ("wait_lock", "append", "halt", "read_text", "entries", "verified_entries"):
        monkeypatch.setattr(audit, name, lambda *a, _name=name, **k: reached.append(_name))
    for name in ("flock", "lockf"):
        monkeypatch.setattr(fcntl, name, lambda *a, _name=name, **k: reached.append(_name))
    opened: list[int] = []
    real_open = os.open

    def spy(file, flags, *args, **kwargs):
        if Path(os.fsdecode(file)) == path:
            opened.append(flags)
        return real_open(file, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    assert eventlog.export_chain(ENG)[:3] == (2, 0, False)
    assert reached == []
    writes = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC
    assert opened and all(flags & writes == 0 and flags & os.O_NOFOLLOW for flags in opened)
    assert (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode) == before


def test_a_torn_last_line_is_not_exported():
    """A last line with no newline yet, a write still under way or one cut short, is left for a later pass: the
    cursor stops before it, and once the line is whole it is exported once."""
    whole = _line(0)
    torn = _line(1, "b" * 64, "call_committed")
    _raw_chain(whole, torn[:20])
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert _cursor_file().read_bytes().split()[0] == str(len(whole)).encode()
    _raw_chain(whole, torn)
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert [event["data"]["seq"] for event in _exported()] == [0, 1]
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)


@pytest.mark.parametrize("cursor", [None, b"999999999", b"999999999 0 " + b"a" * 64, b"9 9 " + b"a" * 64,
                                    b"5 9 " + b"a" * 64, b"abc", b"", b"-1", b"1" * 40])
def test_a_cursor_past_the_file_restarts_and_a_lost_cursor_reexports(cursor):
    """The cursor is the byte offset the next pass reads from, with where its last line starts and that line's hash.
    One past the chain's size, as a repair that cut the chain leaves, restarts at the first byte; one that is gone or
    holds anything but a cursor's form re-exports from the start. The events then repeat, so a reader keeps the last
    one exported per (engagement, seq)."""
    audit.append(ENG, "scope_approved", {"scope": "lab"})
    audit.append(ENG, "call_committed", {"n": 1})
    assert eventlog.export_chain(ENG)[:3] == (2, 0, False)
    if cursor is None:
        _cursor_file().unlink()
    else:
        _cursor_file().write_bytes(cursor)
    assert eventlog.export_chain(ENG)[:3] == (2, 0, False)
    found = _exported()
    assert len(found) == 4
    assert len({(e["engagement"], e["data"]["seq"], e["data"]["hash"]) for e in found}) == 2
    assert _cursor_file().read_bytes().split()[0] == str(_chain_file().stat().st_size).encode()


def test_a_forged_chain_line_with_a_bad_hash_or_kind_is_skipped_and_counted():
    """A line that does not parse as an entry, or whose seq is no whole number, whose hash is not 64 lowercase hex,
    whose kind is not a lowercase name or whose time is not in the chain's form, is skipped and counted, and the
    lines around it are exported. The export verifies nothing: a well formed line is mirrored as it is."""
    forged = [
        _line(1, "B" * 64), _line(2, "a" * 63), _line(3, kind="Scope Approved"), _line(4, kind="x" * 65),
        _line(5, when="2026-11-05 12:00:00"), _line(6, when="2026-13-05T12:00:00.123456Z"),
        _line("7"), _line(True), _line(-1), _line(2**53 + 1), _line(8, digest=None), _line(9, kind=None),
        b"not json\n", b"[1, 2]\n", b"\n", b"{\"seq\": 10}\n", ("\u2028" + "x" * 10 + "\n").encode(),
    ]
    _raw_chain(_line(0), *forged, _line(11, "c" * 64, "call_committed"))
    assert eventlog.export_chain(ENG)[:3] == (2, len(forged), False)
    assert [(e["data"]["seq"], e["data"]["entry_kind"]) for e in _exported()] == [(0, "scope_approved"),
                                                                                  (11, "call_committed")]
    assert _cursor_file().read_bytes().split()[0] == str(_chain_file().stat().st_size).encode()


def test_the_exported_event_holds_no_entry_data():
    """A canary through an entry's data, as a target, an argument list and a nested object, reaches no event and no
    file of the event log."""
    for canary in CANARIES:
        audit.append(ENG, "scope_approved", {"target": canary, "argv": [canary], "note": {"deep": canary}})
    assert eventlog.export_chain(ENG)[:3] == (len(CANARIES), 0, False)
    written = _all_bytes(_events_dir())
    for canary in CANARIES:
        assert canary.encode() not in written
    assert b"scope_approved" in written


def test_no_export_record_carries_an_entry_body_a_target_an_argument_or_a_key_id():
    """An exported event holds the nine fields of the schema, and its data exactly the entry's seq, hash
    and kind; nothing of an entry's body, `prev`, `sync`, signer, statement, target, argument or key id, even on a
    line that holds them beside a well formed seq, hash, kind and time."""
    body = {"data": {"target": "canary.lab.test", "argv": ["-sV", "canary.lab.test"]},
            "prev": "d" * 64, "sync": "full", "engagement": "canary-engagement", "signer": "canary-signer",
            "statement": "canary statement", "key_id": "canary-key-0123", "target": "canary.lab.test",
            "argv": ["canary-argument"], "call_id": CALL}
    _raw_chain(_line(0, **body))
    audit.append("eng-2", "scope_approved", {"key_id": "canary-key-4567", "target": "canary.lab.test"})
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert eventlog.export_chain("eng-2")[:3] == (1, 0, False)
    for engagement in (ENG, "eng-2"):
        # Each engagement's one entry is there, so the checks below are never of no event.
        assert len(_exported(engagement)) == 1
        for event in _exported(engagement):
            assert sorted(event) == sorted(events.FIELDS)
            assert set(event["data"]) == {"seq", "hash", "entry_kind"}
            assert event["call_id"] is None and event["engagement"] == engagement
    written = _all_bytes(_events_dir())
    assert b"canary" not in written
    assert b"d" * 64 not in written and b"full" not in written


def test_a_chain_the_export_cannot_read_warns_once_and_never_raises(capsys, monkeypatch):
    """A first-in, first-out pipe or a link planted at the chain is refused without a wait, and an engagement id
    that names no file is refused before anything is read: each exports nothing, raises nothing and warns once."""
    monkeypatch.setattr(eventlog, "_warned", set())
    path = _chain_file()
    paths.private_dir(path.parent)
    os.mkfifo(path, 0o600)
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)
    path.unlink()
    target = path.parent / "elsewhere.jsonl"
    target.write_bytes(_line(0))
    path.symlink_to(target)
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)
    assert eventlog.export_chain("../escape")[:3] == (0, 0, False)
    assert eventlog.export_chain(None)[:3] == (0, 0, False)  # type: ignore[arg-type]
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and "audit chain" in err
    assert _exported() == []


# --- the audit export's refusals, its cursor's temp file and its descriptors ------------------


def _fd_path(fd: int) -> str:
    """The path open descriptor `fd` names, by the kernel's own word."""
    if hasattr(fcntl, "F_GETPATH"):
        return fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).rstrip(b"\0").decode()
    return os.readlink(f"/proc/self/fd/{fd}")


def _open_fds() -> set[int]:
    """The descriptors open in this process, found by asking the kernel about each number it allows in turn."""
    found = set()
    for fd in range(min(resource.getrlimit(resource.RLIMIT_NOFILE)[0], 1 << 16)):
        try:
            os.fstat(fd)
        except OSError:
            continue
        found.add(fd)
    return found


def _of_another_user(monkeypatch, ending: str) -> None:
    """Make fstat say that a descriptor whose path ends in `ending` is another user's, as a planted file would be."""
    real = os.fstat

    def fstat(fd):
        found = real(fd)
        if _fd_path(fd).endswith(ending):
            fields = list(found)
            fields[4] = found.st_uid + 1
            return os.stat_result(fields)
        return found

    monkeypatch.setattr(eventlog.os, "fstat", fstat)


@pytest.mark.parametrize(("planted", "what"), [(f"/{ENG}.jsonl", "the audit chain"),
                                               ("/audit.cursor", "the audit export's cursor"),
                                               (".tmp", "the audit export's cursor")])
def test_a_chain_cursor_or_cursor_temp_of_another_user_is_refused_and_warned_by_name(planted, what, monkeypatch,
                                                                                      capsys):
    """The chain, the cursor and the temp file the cursor is written through are each held to be a regular file of
    this user. Another user's chain exports nothing and makes no folder of the log; another user's cursor moves
    nothing; another user's temp file is never renamed over the cursor and is removed. Each warns once, by name."""
    monkeypatch.setattr(eventlog, "_warned", set())
    audit.append(ENG, "scope_approved", {"scope": "lab"})
    if planted == "/audit.cursor":
        assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
        audit.append(ENG, "call_committed", {"n": 1})
    cursor = _cursor_file().read_bytes() if _cursor_file().exists() else None
    before = _exported()
    with monkeypatch.context() as patched:
        _of_another_user(patched, planted)
        found = eventlog.export_chain(ENG)
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and f"({what} is not this user's own)" in err
    assert (_cursor_file().read_bytes() if _cursor_file().exists() else None) == cursor
    if planted == f"/{ENG}.jsonl":
        assert found[:3] == (0, 0, False) and not _events_dir().exists()
    elif planted == "/audit.cursor":
        assert found[:3] == (0, 0, False) and _exported() == before
    else:
        assert found[:3] == (1, 0, True)
        assert sorted(p.name for p in _cursor_file().parent.iterdir()) == ["audit.jsonl"]


def test_a_cursor_written_in_part_is_never_renamed_and_its_temp_is_removed(monkeypatch, capsys):
    """A write of the cursor's temp file that takes only part of the offset is an error: the temp file is removed,
    the cursor is left as it was, and the export warns once, by the error's class, and returns what it logged."""
    monkeypatch.setattr(eventlog, "_warned", set())
    audit.append(ENG, "scope_approved", {"scope": "lab"})
    real = os.write

    def write(fd, data):
        if _fd_path(fd).endswith(".tmp"):
            return real(fd, data[:1])
        return real(fd, data)

    with monkeypatch.context() as patched:
        patched.setattr(eventlog.os, "write", write)
        assert eventlog.export_chain(ENG)[:3] == (1, 0, True)
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1
    assert "an audit chain could not be exported to the event log (OSError)" in err
    assert sorted(p.name for p in _cursor_file().parent.iterdir()) == ["audit.jsonl"]


def test_an_export_that_fails_on_no_os_error_warns_by_class_and_never_raises(monkeypatch, capsys):
    """A failure that is no OSError is named by its class alone, never its words, and never reaches the caller; the
    cursor does not move past the line that failed."""
    monkeypatch.setattr(eventlog, "_warned", set())
    audit.append(ENG, "scope_approved", {"scope": "lab"})

    def broken(*args):
        raise RuntimeError("canary.lab.test")

    monkeypatch.setattr(eventlog, "_append", broken)
    assert eventlog.export_chain(ENG)[:3] == (0, 0, True)
    err = capsys.readouterr().err
    assert err.count("knightd: warning:") == 1 and "(RuntimeError)" in err and "canary" not in err
    assert not _cursor_file().exists()


def test_the_export_and_the_writer_close_every_descriptor_they_open(probe, capsys):
    """Each event written and each pass closes every descriptor it opened: a daemon event, an engagement event, an
    export, a pass with nothing new, one with no chain, one whose chain is a first-in, first-out pipe and one whose
    folder of the log is a file."""
    before = _open_fds()
    assert _emit() is True
    assert _emit(engagement=ENG) is True
    assert _open_fds() == before
    audit.append(ENG, "scope_approved", {"scope": "lab"})
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)
    assert eventlog.export_chain("eng-none")[:3] == (0, 0, False)
    fifo = _chain_file("eng-fifo")
    os.mkfifo(fifo, 0o600)
    assert eventlog.export_chain("eng-fifo")[:3] == (0, 0, False)
    audit.append("eng-file", "scope_approved", {"scope": "lab"})
    (_events_dir() / "engagements" / "eng-file").write_bytes(b"")
    assert eventlog.export_chain("eng-file")[:3] == (0, 0, False)
    assert _open_fds() == before
    capsys.readouterr()


def test_an_unsafe_id_or_an_engagement_with_no_chain_exports_and_warns_nothing(monkeypatch, capsys):
    """An id that is no safe engagement id is passed over before anything is opened, and an engagement with no chain
    yet has nothing to export: neither warns, and neither makes a folder of the log."""
    monkeypatch.setattr(eventlog, "_warned", set())
    for engagement in ("../escape", "", "a/b", None, 7, "eng-none"):
        assert eventlog.export_chain(engagement)[:3] == (0, 0, False)  # type: ignore[arg-type]
    assert capsys.readouterr().err == ""
    assert not _events_dir().exists()


def test_a_line_whose_time_is_no_string_is_skipped_and_counted(capsys):
    """A line whose time is a number, null or missing is skipped and counted beside the lines around it, and nothing
    warns."""
    forged = [_line(1, when=5), _line(2, when=None), _line(3, when=1.5),
              (json.dumps({"seq": 4, "hash": "a" * 64, "kind": "scope_approved"}) + "\n").encode()]
    _raw_chain(_line(0), *forged, _line(5))
    assert eventlog.export_chain(ENG)[:3] == (2, len(forged), False)
    assert [e["data"]["seq"] for e in _exported()] == [0, 5]
    assert capsys.readouterr().err == ""




def _chain_reads(monkeypatch) -> list[int]:
    """The size of each read of the chain's bytes, by os.read or os.pread on a descriptor of the chain's file."""
    sizes: list[int] = []
    real_read, real_pread = os.read, os.pread

    def ours(fd: int) -> bool:
        found, chain = os.fstat(fd), _chain_file().stat()
        return (found.st_dev, found.st_ino) == (chain.st_dev, chain.st_ino)

    def read(fd, n):
        got = real_read(fd, n)
        if ours(fd):
            sizes.append(len(got))
        return got

    def pread(fd, n, at):
        got = real_pread(fd, n, at)
        if ours(fd):
            sizes.append(len(got))
        return got

    monkeypatch.setattr(os, "read", read)
    monkeypatch.setattr(os, "pread", pread)
    return sizes


def test_a_chain_longer_than_one_pass_is_exported_over_several_passes(monkeypatch):
    """Failed before its change: one pass exported the whole chain past the cursor, 2500 entries
    here, on knightd's loop thread. A pass now exports at most EXPORT_LINES (1000) entries, says the chain has more,
    and the next pass goes on from where it stopped, so the 2500 take three passes and each is exported once."""
    _raw_chain(*(_line(seq, f"{seq:064x}") for seq in range(2500)))
    assert eventlog.export_chain(ENG)[:3] == (1000, 0, True)
    assert eventlog.export_chain(ENG)[:3] == (1000, 0, True)
    assert eventlog.export_chain(ENG)[:3] == (500, 0, False)
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)
    assert [e["data"]["seq"] for e in _exported()] == list(range(2500))


def test_a_pass_reads_a_bounded_part_of_the_chain(monkeypatch):
    """Failed before its change: a pass read every byte past the cursor into memory, 3 MiB here.
    It now reads READ_BYTES at a time and stops once EXPORT_BYTES (1 MiB) are read with a newline among them, so a
    pass over a chain of 3 MiB lines of entries reads about 1 MiB and exports the whole lines in it; one line longer
    than the bound is still read whole, so it never stalls the export."""
    assert (eventlog.EXPORT_BYTES, eventlog.EXPORT_LINES) == (1024 * 1024, 1000)
    pad = "x" * (600 * 1024)
    _raw_chain(*(_line(seq, f"{seq:064x}", pad=pad) for seq in range(5)))
    sizes = _chain_reads(monkeypatch)
    assert eventlog.export_chain(ENG)[:3] == (1, 0, True)
    assert sum(sizes) <= eventlog.EXPORT_BYTES + eventlog.READ_BYTES
    long = _line(5, "f" * 64, pad="y" * (3 * 1024 * 1024))
    _raw_chain(*(_line(seq, f"{seq:064x}", pad=pad) for seq in range(5)), long)
    passes = [eventlog.export_chain(ENG) for _ in range(6)]
    assert passes[-1][:3] == (0, 0, False)
    assert [e["data"]["seq"] for e in _exported()] == [0, 1, 2, 3, 4, 5]


@pytest.mark.parametrize("longer", [True, False], ids=["longer", "same-length"])
def test_an_entry_the_chain_rolled_back_is_exported_again_from_the_start_with_the_real_one(longer):
    """Failed before its change: an entry the export read in audit._write_entry's window between
    its write and its flush, which the chain then cut back, stayed the mirror's last entry at that seq. The real entry
    the next append wrote there was never exported: a longer one left the cursor inside it, where its tail was
    skipped as a broken line, and one of the same length was passed over. The cursor now holds where the last line it
    read starts and that line's SHA-256, and a pass whose chain no longer holds that line there exports the chain
    again from its start, so the real entry is exported after the phantom and a reader keeps the last one per seq."""
    first, phantom = _line(0), _line(1, "a" * 64, "call_committed")
    _raw_chain(first, phantom)
    assert eventlog.export_chain(ENG)[:3] == (2, 0, False)
    real = _line(1, "b" * 64, "call_committed", n=12) if longer else _line(1, "b" * 64, "scope_approved")
    assert (len(real) > len(phantom)) is longer and (len(real) == len(phantom)) is not longer
    _raw_chain(first, real)
    assert eventlog.export_chain(ENG)[:3] == (2, 0, False)
    found = [(e["data"]["seq"], e["data"]["hash"]) for e in _exported()]
    assert found == [(0, "a" * 64), (1, "a" * 64), (0, "a" * 64), (1, "b" * 64)]
    assert {seq: digest for seq, digest in found} == {0: "a" * 64, 1: "b" * 64}
    assert eventlog.export_chain(ENG)[:3] == (0, 0, False)


def test_the_newest_entry_waits_until_its_time_is_settle_seconds_old(monkeypatch):
    """Failed before its change: a pass exported the chain's last whole line at once, which can be
    an entry still inside audit._write_entry's window between its write and its flush. The last whole line of the
    chain now waits while its time is within SETTLE_SECONDS (2) of the present, and the pass says the chain has more;
    an older line, or one with a line after it, is exported. The held steps use a wait of an hour,
    so a stall of the machine between an append and the next pass never lets the newest entry through."""
    assert eventlog.SETTLE_SECONDS == 0
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 3600)
    old = audit.append(ENG, "scope_approved", {"scope": "lab"})
    new = audit.append(ENG, "call_committed", {"n": 1})
    assert eventlog.export_chain(ENG)[:3] == (1, 0, True)
    assert [e["data"]["hash"] for e in _exported()] == [old["hash"]]
    assert eventlog.export_chain(ENG)[:3] == (0, 0, True)
    newest = audit.append(ENG, "call_finished", {"n": 1})
    assert eventlog.export_chain(ENG)[:3] == (1, 0, True)
    assert [e["data"]["hash"] for e in _exported()] == [old["hash"], new["hash"]]
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert [e["data"]["hash"] for e in _exported()] == [old["hash"], new["hash"], newest["hash"]]


def test_a_torn_last_line_of_a_log_is_ended_before_the_next_event(probe):
    """Failed before its change: a log whose last line was torn, by a write cut short or a crash,
    took the next event on the end of that line, so a reader lost both. The write now ends a torn last line with a
    newline in the same write as the event, and a file that ends whole, or is empty, gets no blank line."""
    _daemon_file().parent.mkdir(parents=True)
    _daemon_file().write_bytes(b"")
    assert _emit(count=1) is True
    with _daemon_file().open("ab") as log:
        log.write(b'{"torn')
    assert _emit(count=2) is True
    assert _emit(count=3) is True
    raw = _daemon_file().read_bytes()
    assert b"\n\n" not in raw and not raw.startswith(b"\n")
    lines = raw.split(b"\n")
    assert lines[1] == b'{"torn' and lines[-1] == b""
    assert [json.loads(line)["data"]["count"] for line in (lines[0], lines[2], lines[3])] == [1, 2, 3]


def test_a_log_another_process_rotated_first_is_written_and_spends_no_warning(probe, monkeypatch, capsys):
    """Failed before its change: when two processes found one log at its cap, the second one's
    rename raised FileNotFoundError, as the first had moved the file already, and its event was lost with the one
    warning of a failed write spent. A rename that finds no file now counts as the rotation done, and the event is
    written to the new file."""
    line = len(events.encode(events.make("probe_notice", "notice", events.INFORMATIONAL, None, None,
                                         {"count": 10, "ready": True, "ratio": 0.5, "state": "on", "call": CALL})))
    monkeypatch.setattr(eventlog, "MAX_FILE_BYTES", line)
    assert _emit(count=10) is True
    real = os.rename

    def rotated_first(src, dst, **kwargs):
        real(src, dst, **kwargs)
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(eventlog.os, "rename", rotated_first)
    assert _emit(count=11) is True
    assert [e["data"]["count"] for e in _lines(_events_dir() / "knightd.jsonl.1")] == [10]
    assert [e["data"]["count"] for e in _lines(_daemon_file())] == [11]
    assert capsys.readouterr().err == ""
    assert eventlog._warned == set()



OLD = "2026-01-01T00:00:00.000000Z"


def _now_stamp(seconds: float = 0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).strftime(events.TIME_FORMAT)


@pytest.mark.parametrize("shape", ["longer-than-the-bound", "exactly-the-bound"])
def test_the_newest_entry_waits_when_a_pass_reads_to_the_bound_and_the_chains_end_together(monkeypatch, shape):
    """Failed before its change: a pass whose read reached EXPORT_BYTES with a newline among the
    bytes said the chain had not ended, even when those bytes were the chain's last, so its newest entry was exported
    at once, inside audit._write_entry's window. A pass now takes the chain's end from its size, so the newest entry
    waits here too: after an entry 10 bytes longer than the bound, and when two entries fill the bound exactly."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 3600)
    newest = _line(1, "b" * 64, "call_committed", when=_now_stamp())
    if shape == "longer-than-the-bound":
        first = _line(0, when=OLD, pad="")
        first = _line(0, when=OLD, pad="x" * (eventlog.EXPORT_BYTES + 10 - len(first)))
        assert len(first) == eventlog.EXPORT_BYTES + 10
    else:
        first = _line(0, when=OLD, pad="")
        first = _line(0, when=OLD, pad="x" * (eventlog.EXPORT_BYTES - len(newest) - len(first)))
        assert len(first) + len(newest) == eventlog.EXPORT_BYTES
    _raw_chain(first, newest)
    assert eventlog.export_chain(ENG)[:3] == (1, 0, True)
    assert [e["data"]["seq"] for e in _exported()] == [0]
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    assert eventlog.export_chain(ENG)[:3] == (1, 0, False)
    assert [e["data"]["seq"] for e in _exported()] == [0, 1]


def test_an_export_from_the_chains_start_never_rotates_the_engagements_other_events_out(monkeypatch):
    """Failed before its change: the mirror of the chain went to the engagement's events.jsonl,
    beside its error and notice events, so an export from the chain's start, after a lost cursor or a cut-back entry,
    wrote every entry again there, rotated both files and left no engagement_held event of the hold logged before it.
    The mirror now has a file of its own, audit.jsonl in the engagement's folder, with its own cap and `.1` copy."""
    monkeypatch.setattr(eventlog, "MAX_FILE_BYTES", 64 * 1024)
    assert eventlog.emit("engagement_held", engagement=ENG, reason_code="sched_unwritten",
                         failure_class="infra_transient")
    _raw_chain(*(_line(seq, f"{seq:064x}") for seq in range(600)))
    for _ in range(2):
        while eventlog.export_chain(ENG).more:
            pass
        _cursor_file().unlink()
    folder = _engagement_file(ENG).parent
    logged = [event for name in ("events.jsonl.1", "events.jsonl") if (folder / name).exists()
              for event in _lines(folder / name)]
    assert [event["kind"] for event in logged] == ["engagement_held"]
    assert sorted(p.name for p in folder.iterdir()) == ["audit.jsonl", "audit.jsonl.1", "events.jsonl"]
    assert all(event["kind"] == "chain_entry" for event in _lines(folder / "audit.jsonl"))


def test_the_newest_entry_waits_either_way_of_the_present_and_no_longer(monkeypatch):
    """The wait is for a newest entry whose time is within SETTLE_SECONDS of the present either
    way: one dated 1 second ahead, by a clock set back, waits as one 1 second old does, and one dated an hour ahead is
    exported at once rather than held until that hour comes."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 60)
    for engagement, ahead, found in (("eng-near", 1, (0, 0, True)), ("eng-far", 3600, (1, 0, False))):
        _raw_chain(_line(0, when=_now_stamp(ahead)), engagement=engagement)
        assert eventlog.export_chain(engagement)[:3] == found, engagement
