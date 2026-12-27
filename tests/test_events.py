"""events.py: the one versioned event schema for everything Knight emits outside the audit chain's own entries.

Every event is one JSON object with the nine fields of `events.FIELDS`, a `schema` version, a UTC time, exactly one
category from a closed set, and a severity on the RFC 5424 scale in a field of its own. Each category maps to one
Open Cybersecurity Schema Framework (OCSF) class in the one table, `events.OCSF_CLASS`, which adapters read. No event
field holds free text: a string in `data` is refused until a kind allows it.
"""

from __future__ import annotations

import ast
import collections
import importlib.util
import json
import sys
import tomllib
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path

import pytest

import knight
from knight import events

REPO = Path(__file__).resolve().parents[1]
CANARY = "canary.lab.test"
CALL = "0123456789abcdef0123456789abcdef"
WHEN = datetime(2026, 11, 5, 12, 0, 0, 123456, tzinfo=UTC)
# The severity constants by name, as events.py names them.
SEVERITY_NAMES = ("EMERGENCY", "IMMEDIATE", "CRITICAL", "FAILURE", "WARNING", "SIGNIFICANT", "INFORMATIONAL", "DEBUG")


def _event(**changes):
    event = events.make("probe_kind", "notice", events.INFORMATIONAL, "eng-1", CALL, {"count": 3}, now=WHEN)
    event.update(changes)
    return event


def _refused(event, field):
    with pytest.raises(events.EventError) as caught:
        events.validate(event)
    assert field in str(caught.value)
    return str(caught.value)


def _python_files():
    for folder in ("src/knight", "scripts"):
        assert (REPO / folder).is_dir(), folder
        yield from sorted((REPO / folder).rglob("*.py"))


def _docstrings(tree):
    """The string constants that are docstrings: the first statement of a module, class or function body."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                found.add(id(first.value))
    return found


def test_every_emitted_event_validates_against_the_schema():
    made = []
    for category in events.CATEGORIES:
        for severity in events.CATEGORY_SEVERITIES[category]:
            made.append(events.make("probe_kind", category, severity, None, None, {}))
            made.append(events.make("probe_kind", category, severity, "eng-1", CALL,
                                    {"count": 2**53, "ratio": 0.5, "ok": True, "none": None}, now=WHEN))
    assert made
    for event in made:
        assert tuple(event) == events.FIELDS
        assert event["schema"] == events.SCHEMA
        assert event["knight_version"] == knight.__version__
        events.validate(event)
        # One whole line of ASCII JSON, inside the cap, holds it.
        assert len(events.encode(event)) <= events.MAX_BYTES
        assert events.encode(event).endswith(b"\n") and events.encode(event).count(b"\n") == 1
    assert made[1]["time"] == "2026-11-05T12:00:00.123456Z"
    assert made[1]["engagement"] == "eng-1" and made[1]["call_id"] == CALL


def test_severity_is_a_separate_field_and_no_category_name_holds_one():
    assert "severity" in events.FIELDS and "category" in events.FIELDS
    assert events.SEVERITIES == tuple(range(8))
    assert tuple(getattr(events, name) for name in SEVERITY_NAMES) == events.SEVERITIES
    words = {name.lower() for name in SEVERITY_NAMES}
    for category in events.CATEGORIES:
        assert category.isalpha() and category.islower()
        assert not any(word in category for word in words)
        assert not any(category in word for word in words)
    # A severity carried in the category, or as a string, is refused.
    _refused(_event(category="notice6"), "category")
    _refused(_event(category="notice:informational"), "category")
    _refused(_event(severity="6"), "severity")
    _refused(_event(severity=True), "severity")
    _refused(_event(severity=6.0), "severity")
    _refused(_event(severity=8), "severity")
    _refused(_event(severity=-1), "severity")
    # The alert category takes only the three most urgent severities, and its default is IMMEDIATE.
    assert events.CATEGORY_SEVERITIES["alert"] == (events.EMERGENCY, events.IMMEDIATE, events.CRITICAL)
    assert events.CATEGORY_DEFAULT == {"alert": events.IMMEDIATE}
    events.validate(_event(category="alert", severity=events.CRITICAL))
    _refused(_event(category="alert", severity=events.FAILURE), "severity")
    with pytest.raises(events.EventError):
        events.make("probe_kind", "alert", events.INFORMATIONAL, None, None, {})
    assert set(events.CATEGORY_SEVERITIES) == set(events.CATEGORIES)
    for category in events.CATEGORIES:
        if category != "alert":
            assert events.CATEGORY_SEVERITIES[category] == events.SEVERITIES


def test_each_category_maps_to_one_ocsf_class_in_the_one_table():
    assert events.CATEGORIES == ("audit", "finding", "error", "alert", "health", "notice")
    assert set(events.OCSF_CLASS) == set(events.CATEGORIES)
    # Checked against the OCSF schema at its release 1.9.0: class_uid is the category's uid times 1000 plus the
    # class's own uid, and Base Event is 0.
    assert events.OCSF_VERSION == "1.9.0"
    assert {c: (k.uid, k.name) for c, k in events.OCSF_CLASS.items()} == {
        "audit": (6003, "API Activity"),
        "finding": (2002, "Vulnerability Finding"),
        "error": (6008, "Application Error"),
        "alert": (2004, "Detection Finding"),
        "health": (6002, "Application Lifecycle"),
        "notice": (0, "Base Event"),
    }
    assert len({k.uid for k in events.OCSF_CLASS.values()}) == len(events.CATEGORIES)


def test_every_severity_maps_to_one_ocsf_severity_id():
    assert tuple(events.OCSF_SEVERITY) == events.SEVERITIES
    # OCSF severity_id: 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal.
    assert events.OCSF_SEVERITY == {0: 6, 1: 5, 2: 5, 3: 4, 4: 3, 5: 2, 6: 1, 7: 1}
    ids = [events.OCSF_SEVERITY[s] for s in events.SEVERITIES]
    assert ids == sorted(ids, reverse=True)
    assert all(type(i) is int and 1 <= i <= 6 for i in ids)


def test_the_timestamp_is_utc():
    events.validate(_event(time="2026-11-05T12:00:00.123456Z"))
    _refused(_event(time="2026-11-05T13:00:00.123456+01:00"), "time")
    _refused(_event(time="2026-11-05T12:00:00.123456"), "time")
    _refused(_event(time="2026-11-05T12:00:00Z"), "time")
    _refused(_event(time="2026-11-05 12:00:00.123456Z"), "time")
    _refused(_event(time="2026-13-05T12:00:00.123456Z"), "time")
    _refused(_event(time="2026-11-05T12:00:00.123456z"), "time")
    _refused(_event(time=1762344000.5), "time")
    # make takes only an aware time and writes it as UTC.
    with pytest.raises(events.EventError):
        events.make("probe_kind", "notice", 6, None, None, {}, now=datetime(2026, 11, 5, 12, 0))
    # A time zone that gives no offset is as naive as none.
    with pytest.raises(events.EventError):
        events.make("probe_kind", "notice", 6, None, None, {}, now=datetime(2026, 11, 5, 12, 0, tzinfo=_NoOffset()))
    local = WHEN.astimezone(timezone(timedelta(hours=-5)))
    assert events.make("probe_kind", "notice", 6, None, None, {}, now=local)["time"] == "2026-11-05T12:00:00.123456Z"
    now = events.make("probe_kind", "notice", 6, None, None, {})["time"]
    assert now.endswith("Z") and abs(datetime.strptime(now, events.TIME_FORMAT).replace(tzinfo=UTC)
                                     - datetime.now(UTC)) < timedelta(minutes=1)


class _NoOffset(tzinfo):
    def utcoffset(self, dt):
        return None

    def dst(self, dt):
        return None

    def tzname(self, dt):
        return None


def test_an_event_longer_than_the_cap_is_refused(monkeypatch):
    event = _event()
    line = events.encode(event)
    monkeypatch.setattr(events, "MAX_BYTES", len(line))
    assert events.encode(event) == line
    monkeypatch.setattr(events, "MAX_BYTES", len(line) - 1)
    _refused(event, "bytes")


def test_a_data_value_that_is_a_string_is_refused_until_a_kind_allows_it():
    with pytest.raises(events.EventError) as caught:
        events.make("probe_kind", "notice", 6, None, None, {"host": CANARY})
    assert CANARY not in str(caught.value) and "data" in str(caught.value)
    for value in (CANARY, [CANARY], {"inner": CANARY}, b"canary.lab.test", float("nan"), float("inf"), 2**53 + 1):
        message = _refused(_event(data={"host": value}), "data")
        assert CANARY not in message
    # A string key outside the fixed pattern, a key that is not a string and too many keys are refused too.
    assert CANARY not in _refused(_event(data={CANARY: 1}), "data")
    _refused(_event(data={1: 1}), "data")
    _refused(_event(data={f"k{i}": i for i in range(events.MAX_DATA_KEYS + 1)}), "data")
    events.validate(_event(data={f"k{i}": i for i in range(events.MAX_DATA_KEYS)}))
    _refused(_event(data=[1]), "data")
    _refused(_event(data=None), "data")


def test_an_unknown_field_a_missing_field_or_a_wrong_type_fails():
    events.validate(_event())
    for field in events.FIELDS:
        event = _event()
        del event[field]
        _refused(event, field)
    extra = _event()
    extra[CANARY] = 1
    assert CANARY not in _refused(extra, "field")
    assert "JSON object" in _refused([_event()], "JSON object")
    # A mapping that is not a dict is refused too, though it holds every field.
    _refused(collections.OrderedDict(_event()), "JSON object")
    _refused(_event(schema="knight.event/2"), "schema")
    _refused(_event(schema=1), "schema")
    _refused(_event(category="Notice"), "category")
    _refused(_event(category=None), "category")
    _refused(_event(kind="Probe"), "kind")
    _refused(_event(kind=None), "kind")
    _refused(_event(kind="k" * 65), "kind")
    assert CANARY not in _refused(_event(engagement=CANARY + "/.."), "engagement")
    _refused(_event(engagement=".."), "engagement")
    _refused(_event(engagement=7), "engagement")
    _refused(_event(call_id=CALL.upper()), "call_id")
    _refused(_event(call_id=CALL[:-1]), "call_id")
    _refused(_event(call_id=7), "call_id")
    _refused(_event(knight_version="9.9.9"), "knight_version")
    events.validate(_event(engagement=None, call_id=None))
    # No refusal names the value it refused.
    for field in ("schema", "time", "category", "severity", "kind", "call_id", "knight_version"):
        assert CANARY not in _refused(_event(**{field: CANARY}), field), field


def test_the_word_alert_is_only_the_category_in_events_py():
    path = REPO / "src" / "knight" / "events.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = _docstrings(tree)
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
    assert set(SEVERITY_NAMES) <= names
    assert not [n for n in names if "alert" in n.lower()]
    literals = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docstrings and "alert" in node.value.lower()]
    assert literals and set(literals) == {"alert"}


def test_the_schema_version_is_read_from_one_constant(monkeypatch):
    assert events.SCHEMA == "knight.event/1"
    holders = [p.relative_to(REPO).as_posix() for p in _python_files() if "knight.event/" in p.read_text(encoding="utf-8")]
    assert holders == ["src/knight/events.py"]
    assert (REPO / "src/knight/events.py").read_text(encoding="utf-8").count('"knight.event/') == 1
    monkeypatch.setattr(events, "SCHEMA", "knight.event/9")
    event = events.make("probe_kind", "notice", 6, None, None, {})
    assert event["schema"] == "knight.event/9"
    events.validate(event)
    with pytest.raises(events.EventError):
        events.validate(_event(schema="knight.event/1"))


# The OCSF class uids of events.OCSF_CLASS but Base Event's 0, which any literal may hold.
OCSF_UIDS = frozenset({6003, 2002, 6008, 2004, 6002})


def test_the_ocsf_table_is_in_events_py_only():
    assert {k.uid for k in events.OCSF_CLASS.values()} - {0} == OCSF_UIDS
    holders = []
    for path in _python_files():
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        for node in ast.walk(tree):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
            for target in targets:
                if isinstance(target, ast.Name) and target.id.startswith("OCSF"):
                    holders.append((path.relative_to(REPO).as_posix(), target.id))
        for caption in ("API Activity", "Vulnerability Finding", "Application Error", "Detection Finding",
                        "Application Lifecycle"):
            if caption in text and path.name != "events.py":
                holders.append((path.relative_to(REPO).as_posix(), caption))
        # A copy of the table under another name, a literal that holds two or more of its class
        # uids, is a holder too.
        if path.name != "events.py":
            for node in ast.walk(tree):
                if isinstance(node, (ast.Dict, ast.Tuple, ast.List, ast.Set)):
                    uids = {inner.value for inner in ast.walk(node) if isinstance(inner, ast.Constant)
                            and type(inner.value) is int and inner.value in OCSF_UIDS}
                    if len(uids) >= 2:
                        holders.append((path.relative_to(REPO).as_posix(), f"line {node.lineno}"))
    assert sorted(holders) == [("src/knight/events.py", "OCSF_CLASS"), ("src/knight/events.py", "OCSF_SEVERITY"),
                               ("src/knight/events.py", "OCSF_VERSION")]


def _imports(name: str) -> set[str]:
    tree = ast.parse((REPO / "src" / "knight" / name).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.update(f"{node.module}.{alias.name}" if node.module == "knight" else str(node.module)
                            for alias in node.names)
    return imported


def test_events_py_imports_only_the_standard_library_knight_paths_and_failure():
    imported = _imports("events.py")
    outside = {n for n in imported if n.split(".")[0] not in sys.stdlib_module_names
               and n not in ("knight", "knight.paths", "knight.failure")}
    assert outside == set()
    # failure.py, which gives the failure classes, imports the standard library alone.
    assert {n for n in _imports("failure.py") if n.split(".")[0] not in sys.stdlib_module_names} == set()
    assert not imported & {"sqlite3", "subprocess", "socket", "knight.audit"}
    assert not [n for n in imported if n.startswith(("sqlite3", "subprocess", "socket", "urllib", "http", "ssl"))]


def test_check_repo_holds_events_py_as_a_knightd_module_and_a_security_module():
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("check_repo_events_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "events.py" in mod.KNIGHTD_MODULES
    assert "src/knight/events.py" in mod.SECURITY_MODULES
    files = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mypy"]["files"]
    assert "src/knight/events.py" in files


def test_an_event_is_one_line_of_json_that_reads_back_the_same():
    event = _event(data={"count": 1, "ratio": 0.25, "ok": False, "none": None})
    line = events.encode(event)
    assert line.decode("ascii").endswith("\n")
    assert json.loads(line) == event
    # encode validates first, so a refused event never becomes a line.
    with pytest.raises(events.EventError):
        events.encode(_event(data={"host": CANARY}))


def test_an_error_kind_refuses_a_null_reason_code_or_failure_class():
    """Failed before its change: a registered kind's data key took null whatever the key, so an
    error event could carry no reason code or no failure class and still validate. An error kind's data now holds
    every key it names with a value; a null is refused for each key of each error kind, and a notice still takes
    one."""
    kinds = [row for row in events.KINDS.values() if row.category == "error"]
    assert sorted(row.name for row in kinds) == ["engagement_held", "pump_stopped"]
    for row in kinds:
        assert set(row.data) == {"reason_code", "failure_class"}
        good = {"reason_code": "sched_unwritten" if row.name == "engagement_held" else "os_error",
                "failure_class": "infra_fatal"}
        events.make(row.name, "error", row.severities[0], None, None, good)
        for key in row.data:
            with pytest.raises(events.EventError, match=key):
                events.make(row.name, "error", row.severities[0], None, None, {**good, key: None})
    events.make("run_started", "notice", events.INFORMATIONAL, "eng-1", None, {"calls": None})


# GA-297: a brokered lookup's events. Each is a notice an operator reads beside the chain's own query entry: a key
# opened for a lookup, a broker's refusals by code, a broker report that was lost, and a key whose budget refused a
# lookup. None names a product outside the source's own name, and none holds the key or anything derived from it.
BROKER_KINDS = ("key_opened", "broker_refused", "broker_report_lost", "key_budget_spent")
KEY_ID = "0123456789abcdef"


def test_the_broker_kinds_are_notices_that_name_a_source_and_never_a_product():
    for name in BROKER_KINDS:
        row = events.KINDS[name]
        assert row.category == "notice" and row.data["source"] is events.TOOL_PATTERN
    # A key opened is the normal course of a lookup; the other three each say something went wrong.
    assert [events.KINDS[name].severities for name in BROKER_KINDS] == [(events.INFORMATIONAL,), *[(events.WARNING,)] * 3]
    assert set(events.KINDS["key_opened"].data) == set(events.KINDS["key_budget_spent"].data) == {"source", "key_id"}
    assert set(events.KINDS["broker_refused"].data) == {"source", "code", "path_class", "count"}
    assert set(events.KINDS["broker_report_lost"].data) == {"source"}
    catalog = (REPO / "catalog" / "tools.yaml").read_text(encoding="utf-8")
    products = {"censys", "shodan", "crtsh", "rdap"}
    assert all(f"{p}:" in catalog for p in products)
    for name in BROKER_KINDS:
        row = events.KINDS[name]
        words = [name, *row.data]
        for spec in row.data.values():
            if isinstance(spec, events.Enum):
                words.extend(spec.values)
        assert not [w for w in words if any(p in w for p in products)], name


def test_a_broker_event_takes_a_key_id_a_refusal_code_and_a_path_class_and_nothing_else():
    events.make("key_opened", "notice", events.INFORMATIONAL, "eng-1", CALL, {"source": "censys", "key_id": KEY_ID})
    events.make("broker_refused", "notice", events.WARNING, "eng-1", CALL,
                {"source": "censys", "code": "path", "path_class": "off_list", "count": 2})
    events.make("broker_report_lost", "notice", events.WARNING, "eng-1", CALL, {"source": "censys"})
    events.make("key_budget_spent", "notice", events.WARNING, "eng-1", CALL, {"source": "censys", "key_id": KEY_ID})
    for key_id in ("KNIGHTOSINTCANARY+7c1e/b93d=40aa", KEY_ID.upper(), KEY_ID + "0", KEY_ID[:-1], CANARY):
        with pytest.raises(events.EventError, match="key_id"):
            events.make("key_opened", "notice", events.INFORMATIONAL, "eng-1", CALL, {"source": "censys", "key_id": key_id})
    with pytest.raises(events.EventError, match="code"):
        events.make("broker_refused", "notice", events.WARNING, "eng-1", CALL,
                    {"source": "censys", "code": "/v2/hosts", "path_class": "off_list", "count": 1})
    with pytest.raises(events.EventError, match="path_class"):
        events.make("broker_refused", "notice", events.WARNING, "eng-1", CALL,
                    {"source": "censys", "code": "path", "path_class": "/v2/hosts", "count": 1})


def test_the_broker_lists_in_events_py_are_held_equal_to_the_broker_osint_and_records():
    # events.py imports none of broker.py, osint.py or records.py, so these tests hold its copies equal.
    from knight import broker, osint, records

    assert events.BROKER_REFUSALS == broker.REFUSAL_CODES
    assert set(osint.PATH_CLASS) == set(broker.REFUSAL_CODES)
    assert set(osint.PATH_CLASS.values()) == set(events.PATH_CLASSES)
    assert events.KEY_ID.pattern == records.KEY_ID.pattern
    assert events.KEY_ID_PATTERN in events.PATTERNS
