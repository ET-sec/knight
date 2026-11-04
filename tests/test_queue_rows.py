"""A test hands a store, the commit service or the pump a queued call document only
through tests/queue_rows.py `document`, so a test never holds a document in a form Knight does not write, and the
form changes in one place.

The check reads every Python file under tests/ and finds each `Row(...)`, and each `replace(...)` that sets
`payload`. A payload must be None or `queue_rows.document(...)` itself, written in the call. A `Row` whose fields come
by position or from a mapping is flagged too, since the check cannot see its payload. Rows handed straight to the
scheduler keep their plaintext, since the pump hands the scheduler plaintext in memory: every row the files in
SCHEDULER_FILES build, and the rows of the tests in SCHEDULER_TESTS.
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

TESTS = Path(__file__).resolve().parent

# Their rows go to `sched.Scheduler` and `schedjournal` alone, never to a store.
SCHEDULER_FILES = frozenset({"sched_sim.py", "test_sched.py", "test_sched_scenarios.py", "test_schedjournal.py"})

# Tests in other files whose rows go straight to the scheduler's `add`, never to a store or the pump's queue; and
# queue_rows.py `in_memory`, which opens stored rows as the pump does before it hands them to the scheduler.
SCHEDULER_TESTS = {
    "queue_rows.py": frozenset({"in_memory"}),
    "test_pump.py": frozenset({
        "test_a_hold_the_scheduler_places_while_the_holds_are_read_is_not_undone_by_that_read",
        "test_the_pump_shows_the_scheduler_the_admission_order_of_the_queued_submissions",
    }),
}


def _name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _helper(value: ast.expr) -> bool:
    """None, or a call of `queue_rows.document`."""
    if isinstance(value, ast.Constant) and value.value is None:
        return True
    return (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "document"
            and isinstance(value.func.value, ast.Name) and value.func.value.id == "queue_rows")


def _by_hand(call: ast.Call) -> bool:
    payload = [k.value for k in call.keywords if k.arg == "payload"]
    if _name(call.func) == "Row":
        return len(payload) != 1 or not _helper(payload[0])
    if _name(call.func) == "replace":
        return bool(payload) and not _helper(payload[0])
    return False


def hand_built(source: str, exempt: frozenset[str] = frozenset()) -> list[int]:
    """The line of each queued document `source` builds by hand, outside the top level functions `exempt` names."""
    found: list[int] = []
    for node in ast.parse(source).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in exempt:
            continue
        found += [n.lineno for n in ast.walk(node) if isinstance(n, ast.Call) and _by_hand(n)]
    return sorted(found)


def test_queued_documents_are_built_through_the_one_helper() -> None:
    found: list[str] = []
    for path in sorted(TESTS.rglob("*.py")):
        name = path.relative_to(TESTS).as_posix()
        if name in SCHEDULER_FILES:
            continue
        lines = hand_built(path.read_text(encoding="utf-8"), SCHEDULER_TESTS.get(name, frozenset()))
        found += [f"tests/{name}:{n}" for n in lines]
    assert found == [], "build each queued call document with queue_rows.document: " + ", ".join(found)
    # Each exemption still names a file there, and each exempt test still builds a row, so none outlives its reason.
    assert all((TESTS / name).is_file() for name in SCHEDULER_FILES)
    for name, tests in SCHEDULER_TESTS.items():
        source = (TESTS / name).read_text(encoding="utf-8")
        every = hand_built(source)
        defined = {n.name: n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)}
        for test in tests:
            assert test in defined, f"tests/{name} has no {test}"
            body = range(defined[test].lineno, (defined[test].end_lineno or 0) + 1)
            assert any(n in body for n in every), f"tests/{name} {test} builds no row for the scheduler"


def test_the_check_flags_a_document_built_by_hand() -> None:
    source = textwrap.dedent("""\
        import dataclasses, json, queue_rows
        from knight import queuestore
        a = queuestore.Row(call_id="0", payload=json.dumps({}).encode())
        b = dataclasses.replace(a, payload=b"{}")
        c = queuestore.Row(call_id="0", payload=queue_rows.document("e", "0", {}))
        d = dataclasses.replace(a, payload=None, state="done")
        e = queuestore.Row(*fields)
        f = queuestore.Row(**fields)
        g = dataclasses.replace(a, state="done")
        h = queuestore.Row(call_id="0", payload=document("e", "0", {}))
        def test_scheduler():
            return queuestore.Row(call_id="0", payload=b"{}")
        """)
    assert hand_built(source) == [3, 4, 7, 8, 10, 12]
    assert hand_built(source, frozenset({"test_scheduler"})) == [3, 4, 7, 8, 10]
