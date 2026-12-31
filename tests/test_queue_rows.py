"""A test hands a store, the commit service or the pump a queued call document only
through tests/queue_rows.py `document`, so a test never holds a document in a form Knight does not write, and the
form changes in one place.

The check reads every Python file under tests/ and finds each queue row it builds (a bare `Row` or `queuestore.Row`,
not another module's row named Row, such as the token table's `toolkey.Row`), and each `replace(...)` that sets
`payload`. A payload must be None or `queue_rows.document(...)` itself, written in the call. A `Row` whose fields come
by position or from a mapping is flagged too, since the check cannot see its payload, and so is a `replace` given any
`**` mapping. Rows handed straight to the scheduler keep their plaintext, since the pump hands the scheduler plaintext
in memory: every row the files in SCHEDULER_FILES build, and the rows of the tests in SCHEDULER_TESTS. A test in
DELIBERATE builds such a row on purpose, for the reason it names, and is passed over by name. A test in NOT_ROWS
copies another dataclass with `replace` and a `**` mapping, and is passed over by name for what it copies.
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

TESTS = Path(__file__).resolve().parent

# Their rows go to `sched.Scheduler` alone, never to a store. tests/test_schedjournal.py is checked: its rows go
# through the commit service first.
SCHEDULER_FILES = frozenset({"sched_sim.py", "test_sched.py", "test_sched_scenarios.py"})

# Tests in other files whose rows go straight to the scheduler's `add`, never to a store or the pump's queue; and
# queue_rows.py `in_memory`, which opens stored rows as the pump does before it hands them to the scheduler.
SCHEDULER_TESTS = {
    "queue_rows.py": frozenset({"in_memory"}),
    "test_pump.py": frozenset({
        "test_a_hold_the_scheduler_places_while_the_holds_are_read_is_not_undone_by_that_read",
        "test_the_pump_shows_the_scheduler_the_admission_order_of_the_queued_submissions",
        "_scheduled",
    }),
}

# Tests that build a row by hand on purpose, by file and name, each with its reason. Each must still build one.
DELIBERATE = {
    "queue_contract.py": {
        "test_a_row_whose_call_document_is_not_sealed_is_refused":
            "it hands a store each unsealed document the store must refuse",
        "test_a_malformed_alias_dedup_key_or_expiry_is_refused":
            "it sets a malformed alias, dedup key or expiry by field name through a mapping, never the payload",
    },
    "memqueue.py": {
        "transition": "the in-memory store moves a row through a mapping queuestore.check_move checked, which takes no "
                      "payload, and drops the document of a final row to None, as SqliteQueue does",
    },
}


# Tests whose `replace(...)` with a `**` mapping copies a dataclass that is not a queue row, by file and name, each with
# what it copies. Each must still make such a call.
NOT_ROWS = {
    "test_container_relay.py": {
        "a_relay": "it copies the recording relay's launch spec, a relaycall.Spec",
    },
    "test_ghidra_folder.py": {
        "_pair": "it copies a gauge reading, a ghidragauge.Reading, with four fifths of each limit",
    },
    "test_rules_hashing.py": {
        "test_register_refuses_code_from_a_module_the_set_does_not_declare": "it copies the web-1 rule set from rules.get",
        "test_register_refuses_a_set_that_differs_from_its_own_modules_entry":
            "it copies the web-1 rule set from rules.get",
    },
    "test_rules_rank_hook.py": {
        "stand_in": "it copies the web-1 rule set from rules.get",
    },
    "test_findings.py": {
        "test_collect_problems_and_the_verdict_reader_each_go_through_the_findings_lane_row":
            "it copies the web row of the findings lane table, a findings.Lane, with counting parts",
        "stand_in": "it copies the web row of the findings lane table, a findings.Lane, as a second row, lane zz",
    },
    "test_report_canary.py": {
        "test_who_halted_in_either_tier_fails": "it copies what the canary's run left, a canary.Made, with a name added to one tier",
    },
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


def _queue_row(func: ast.expr) -> bool:
    """A call of the queue row: a bare `Row` (imported from queuestore) or `queuestore.Row`. A `Row` of another
    module, such as the token table's `toolkey.Row`, is not a queue row and is not matched."""
    if isinstance(func, ast.Name):
        return func.id == "Row"
    return (isinstance(func, ast.Attribute) and func.attr == "Row"
            and isinstance(func.value, ast.Name) and func.value.id == "queuestore")


def _by_hand(call: ast.Call) -> bool:
    payload = [k.value for k in call.keywords if k.arg == "payload"]
    if _queue_row(call.func):
        return len(payload) != 1 or not _helper(payload[0])
    if _name(call.func) == "replace":
        # A `**` mapping may set the payload where the check cannot see it.
        return any(k.arg is None for k in call.keywords) or (bool(payload) and not _helper(payload[0]))
    return False


def _units(source: str) -> list[ast.stmt]:
    """The top level statements of `source`, with each top level class opened into its own, so a test method is a
    unit as a test function is."""
    out: list[ast.stmt] = []
    for node in ast.parse(source).body:
        out += node.body if isinstance(node, ast.ClassDef) else [node]
    return out


def hand_built(source: str, exempt: frozenset[str] = frozenset()) -> list[int]:
    """The line of each queued document `source` builds by hand, outside the functions and methods `exempt` names."""
    found: list[int] = []
    for node in _units(source):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in exempt:
            continue
        found += [n.lineno for n in ast.walk(node) if isinstance(n, ast.Call) and _by_hand(n)]
    return sorted(found)


def exempt(name: str) -> frozenset[str]:
    """The tests of file `name` the check passes over: those whose rows go to the scheduler, the deliberate ones, and
    those that copy another dataclass."""
    return (SCHEDULER_TESTS.get(name, frozenset()) | frozenset(DELIBERATE.get(name, {}))
            | frozenset(NOT_ROWS.get(name, {})))


def test_queued_documents_are_built_through_the_one_helper() -> None:
    found: list[str] = []
    for path in sorted(TESTS.rglob("*.py")):
        name = path.relative_to(TESTS).as_posix()
        if name in SCHEDULER_FILES:
            continue
        lines = hand_built(path.read_text(encoding="utf-8"), exempt(name))
        found += [f"tests/{name}:{n}" for n in lines]
    assert found == [], "build each queued call document with queue_rows.document: " + ", ".join(found)
    # Each exemption still names a file there, and each exempt test still builds a row, so none outlives its reason.
    assert all((TESTS / name).is_file() for name in SCHEDULER_FILES)
    for name in sorted({*SCHEDULER_TESTS, *DELIBERATE, *NOT_ROWS}):
        source = (TESTS / name).read_text(encoding="utf-8")
        every = hand_built(source)
        defined = {n.name: n for n in _units(source) if isinstance(n, ast.FunctionDef)}
        for test in sorted(exempt(name)):
            assert test in defined, f"tests/{name} has no {test}"
            body = range(defined[test].lineno, (defined[test].end_lineno or 0) + 1)
            assert any(n in body for n in every), f"tests/{name} {test} builds no row by hand"
    assert all(why for table in (DELIBERATE, NOT_ROWS) for reasons in table.values() for why in reasons.values())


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
        i = dataclasses.replace(a, **{"payload": b"{}"})
        def test_scheduler():
            return queuestore.Row(call_id="0", payload=b"{}")
        """)
    assert hand_built(source) == [3, 4, 7, 8, 10, 11, 13]
    assert hand_built(source, frozenset({"test_scheduler"})) == [3, 4, 7, 8, 10, 11]


def test_the_check_matches_a_queue_row_in_either_spelling_and_not_another_rows_named_row() -> None:
    # The check is about the queue row alone. A hand-built queuestore.Row and a hand-built bare Row (imported from
    # queuestore) are both flagged; a Row of another module, such as the token table's toolkey.Row, is not a queue row
    # and is passed over.
    source = textwrap.dedent("""\
        from knight.queuestore import Row
        from knight import queuestore, toolkey
        a = queuestore.Row(call_id="0", payload=b"{}")
        b = Row(call_id="0", payload=b"{}")
        c = toolkey.Row("mcp", "mcp-fuzz", "audience")
        """)
    assert hand_built(source) == [3, 4]
