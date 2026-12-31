"""Planning is blind to the Joust (milestone M4, spec risk 4; gap audit GA-271).

A Joust verdict says which steps a host sensor saw. A plan, or the advisor's view of one, that read verdicts could put
the steps no detector saw first and so train evasion against a copy of a victim's defenses. decision.NO_FACT lists the
verdict kind, so a verdict never makes a plan stale, and scripts/check_repo.py `check_joust_blind` holds that no
planning module imports knight.joust or names the kind. These tests hold the outcome: a plan made with verdicts in the
chain is the plan made without them, the advisor is shown the same facts, and a plan made before them still checks
and still records.

Steps are written by the real run path on the fake Docker (tests/test_run.py) with the chain's clock held, and
verdicts only by `joust.write`, from alerts `parse.falco_json_v1` gives (tests/test_joust_match.py).
"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import re
import shutil
from pathlib import Path

import pytest
from opabin import needs_opa

import gitrepo
from test_joust_match import alerts, clock, committed, inside, line, pulled  # noqa: F401 - the clock fixture
from test_run import SCAN, docker, home, verified  # noqa: F401 - fixtures
from knight import advisor, audit, cli, decision, joust, plan

REPO = Path(__file__).resolve().parents[1]
ENGAGEMENT = "lab-001"
THRESHOLD = "Warning"
CANARY = "CANARY-blind-5c2d"
# Words a verdict entry and its pull entry hold, which nothing the planner records or the advisor is shown may hold,
# and the canary planted in every alert field, which no verdict holds either.
WORDS = (joust.VERDICT, joust.PULL, "logged_silent", "fidelity", "known_source_alerts", CANARY)


def serial(value) -> bytes:
    """The value as JSON bytes, in its own key order, so two values compare byte for byte."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


def planted(step, priority: str) -> dict:
    """A Falco line inside the step's window, for its addresses, with the canary in every alert field."""
    one = line(inside(step), priority, rule=f"rule {CANARY}", output=f"output {CANARY}", tags=[f"tag {CANARY}", CANARY, "network"],
               hostname=f"{CANARY}.lab.test", source=CANARY)
    one["output_fields"].update({"proc.name": CANARY, "proc.cmdline": f"nmap {CANARY}", CANARY: CANARY})
    return one


def write_verdicts() -> list[dict]:
    """A pull entry, then one `alerted` and one `logged_silent` verdict, one per step, through joust.record_pull and
    joust.write; the words reach the chain."""
    first, second = joust.steps(audit.entries(ENGAGEMENT))[0]
    seen = alerts(planted(first, "Error"), planted(second, "Notice"))
    pull = pulled(threshold=THRESHOLD, seen=seen)
    written, _ = joust.write(ENGAGEMENT, [joust.judge(first, alerts(planted(first, "Error")), THRESHOLD),
                                       joust.judge(second, alerts(planted(second, "Notice")), THRESHOLD)], pull)
    assert pull["kind"] == joust.PULL and written[0]["seq"] == pull["seq"] + 1
    assert [e["data"]["status"] for e in written] == ["alerted", "logged_silent"]
    text = audit.read_text(ENGAGEMENT)
    # The chain holds every word the planner must never see; the canary never reaches even the chain.
    assert all(word in text for word in WORDS[:-1]) and CANARY not in text
    return written


@pytest.fixture
def planned(verified, home, docker, clock):  # noqa: F811 - fixtures
    """Two committed steps on the fake Docker, then a plan made from that chain, before any verdict."""
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    before = plan.make(ENGAGEMENT, verified[3], verified[2])
    # The plan has facts to be moved by: a graph and jobs done.
    assert before["recorded"]["graph"]["nodes"] and before["recorded"]["done"]
    return verified, before


def without_head(doc: dict) -> dict:
    return {**doc, "recorded": {k: v for k, v in doc["recorded"].items() if k != "chain_head"}}


# --- the plan ---------------------------------------------------------------------------------------------------


@needs_opa
def test_a_plan_has_the_same_hashed_body_and_planning_inputs_with_and_without_verdicts(planned):
    """A plan made after verdicts is, byte for byte, the plan made before them, but for `recorded.chain_head`.

    `chain_head` is left out of the comparison because it names the newest chain entry the plan was made at, whatever
    its kind (graph.build), so after a verdict it names that verdict; the assertion below holds that. It is outside the
    plan hash (plan.py `_body`), and a check reads it only to count the entries written since the plan was made,
    where `decision.moved` counts no verdict. Every input a plan decision reads is compared: the hashed body, the
    recorded graph, the jobs done and failed, and the advisor's proposals.
    """
    verified, before = planned
    written = write_verdicts()
    after = plan.make(ENGAGEMENT, verified[3], verified[2])
    assert serial(plan._body(after)) == serial(plan._body(before))
    assert after["sha256"] == before["sha256"] == plan._hash(plan._body(after))
    for key in ("graph", "done", "failed", "advisor_proposals"):
        assert serial(after["recorded"][key]) == serial(before["recorded"][key]), key
    assert after["recorded"]["chain_head"]["seq"] == written[-1]["seq"] != before["recorded"]["chain_head"]["seq"]
    # Everything else the plan records, the gate's preflight included, is the same as well.
    assert serial(without_head(after)) == serial(without_head(before))
    for word in WORDS:
        assert word not in serial(after).decode("utf-8"), word


@needs_opa
def test_the_advisor_view_and_prompt_hashes_are_the_same_with_and_without_verdicts_and_hold_none_of_their_words(planned):
    verified, before = planned
    # The view without verdicts is taken before any is written, so a view that reads the chain shows the difference.
    views = [plan.advisor_view(before["recorded"])]
    write_verdicts()
    after = plan.make(ENGAGEMENT, verified[3], verified[2])
    views.append(plan.advisor_view(after["recorded"]))
    assert serial(views[1]) == serial(views[0])
    prompts = [advisor.messages(v) for v in views]
    assert serial(prompts[1]) == serial(prompts[0])
    assert advisor.prompt_hashes(views[1]) == advisor.prompt_hashes(views[0])
    # Neither what the model is shown nor what the checks keep holds a verdict's words or the alerts' text.
    shown = (serial(views[1]) + serial(prompts[1])).decode("utf-8")
    for word in WORDS:
        assert word not in shown, word


@needs_opa
def test_a_plan_made_before_verdicts_still_checks_and_is_not_stale_after_them(planned):
    verified, before = planned
    written = write_verdicts()
    assert plan.check(before, verified[2]) == []
    chained = plan.against_chain(before)
    assert chained["problems"] == [] and chained["behind"] == 0
    assert all(row.endswith("(changes no fact)") for row in chained["newer"][-len(written) - 1:])
    assert decision.moved(audit.entries(ENGAGEMENT), before["recorded"]["chain_head"]) == []
    # The plan still records: record_plan refuses a plan whose chain moved since it was made.
    path, _ = plan.write(before)
    entry = decision.record_plan(before, path.name)
    assert entry["kind"] == decision.PLAN and entry["data"]["chain_head"] == before["recorded"]["chain_head"]
    assert entry["seq"] == written[-1]["seq"] + 1


# The per-profile Joust score reads every verdict of the chain, so it must be as far from
# planning as the Joust itself. Failed before: there was no `knight joust score`.
@needs_opa
def test_the_advisor_and_planner_read_no_pull_or_verdict_and_the_profile_score_moves_no_plan(planned, capsys):
    verified, before = planned
    write_verdicts()
    after = plan.make(ENGAGEMENT, verified[3], verified[2])
    capsys.readouterr()
    assert cli.main(["joust", "score", ENGAGEMENT, "--technique", "T1046", "--technique", "T1595.001", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    # The score did read the verdicts: both techniques have one.
    assert shown["with_verdict"] == 2 and shown["counts"] == {"alerted": 1, "logged_silent": 1, "invisible": 0}
    # And it moved nothing a plan or the advisor reads: the plan made after it is the plan made before it, at the same
    # chain head, since the score appends nothing, and the advisor's view is the view of the plan made before any verdict.
    again = plan.make(ENGAGEMENT, verified[3], verified[2])
    assert serial(again) == serial(after)
    assert serial(plan.advisor_view(again["recorded"])) == serial(plan.advisor_view(before["recorded"]))
    # No planning module imports the module that holds the score, or the Joust, in any form: each import is read with
    # check_repo's own reader, which resolves a relative import from the module's package, and the
    # checker itself, which holds both modules, names none.
    mod = load()
    names = [*mod.PLANNING_MODULES, *sorted(p.relative_to(REPO).as_posix() for p in (REPO / "src" / "knight" / "rules").glob("*.py"))]
    held = ("knight.defender", "knight.joust")
    for name in names:
        imported = [full for node in ast.walk(ast.parse((REPO / name).read_text(encoding="utf-8")))
                    if isinstance(node, (ast.Import, ast.ImportFrom)) for full in mod._imports_of(node, name)]
        assert not [full for full in imported if any(full == m or full.startswith(f"{m}.") for m in held)], name
    assert errors_of(mod) == []


# --- the repository check ---------------------------------------------------------------------------------------


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def errors_of(mod) -> list[str]:
    errors: list[str] = []
    mod.check_joust_blind(errors)
    return errors


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A tracked copy of every module under src/knight; `plant(name, text)` appends text to one, or makes it, and checks.
    The whole package is copied: the checker reads every module's imports to find the blind ones."""
    mod = load()
    names = [n for n in mod.tracked.files(REPO) if n.startswith("src/knight/") and n.endswith(".py")]
    for name in names:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / name, tmp_path / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def plant(name: str, text: str) -> tuple[list[str], int]:
        path = tmp_path / name
        held = path.read_text(encoding="utf-8") if path.exists() else ""
        path.write_text(held + text, encoding="utf-8")
        gitrepo.stage(tmp_path, name)
        return errors_of(mod), len(held.splitlines())

    plant.mod = mod
    return plant


BLIND = "nothing that plans or advises may read a Joust verdict, so the Joust cannot rank which steps went unseen (M4 spec risk 4)"


@pytest.mark.parametrize(("name", "text", "at", "what"), [
    ("src/knight/plan.py", "from knight import joust\n", 1, "imports knight.joust"),
    ("src/knight/advisor.py", "import knight.joust\n", 1, "imports knight.joust"),
    ("src/knight/graph.py", "from knight.joust import VERDICT\n", 1, "imports knight.joust.VERDICT"),
    ("src/knight/rules/common.py", "from ..joust import steps\n", 1, "imports knight.joust.steps"),
    ("src/knight/naming.py", "from . import joust as j\n", 1, "imports knight.joust"),
    ("src/knight/consult.py", "def blind():\n    from knight import joust\n    return joust\n", 2, "imports knight.joust"),
    ("src/knight/estimate.py", "import knight\nKIND = knight.joust.VERDICT\n", 2, "reaches knight.joust"),
    ("src/knight/notes.py", "import importlib\nJOUST = importlib.import_module('knight.joust')\n", 2, "names knight.joust in a string"),
    ("src/knight/decision.py", "from knight import joust\n", 1, "imports knight.joust"),
], ids=["from_knight", "import_dotted", "from_module", "relative_up", "relative_alias", "in_a_function", "attribute", "by_name", "decision"])
def test_the_checker_names_a_planning_module_that_imports_the_joust(tree, name, text, at, what):
    assert errors_of(tree.mod) == []
    errors, held = tree(name, text)
    assert errors == [f"{name}:{held + at}: {what} in a planning module; {BLIND}"]


# The per-profile score lives in knight.defender and reads
# every verdict, so the checker holds that module as it holds knight.joust. Failed before: an import of
# knight.defender in a planning module passed check_repo.
@pytest.mark.parametrize(("name", "text", "at", "what"), [
    ("src/knight/plan.py", "from knight import defender\n", 1, "imports knight.defender"),
    ("src/knight/estimate.py", "from .defender import score\n", 1, "imports knight.defender.score"),
    ("src/knight/naming.py", "from . import defender\n", 1, "imports knight.defender"),
    ("src/knight/consult.py", "import knight\nS = knight.defender.score\n", 2, "reaches knight.defender"),
    ("src/knight/notes.py", "import importlib\nD = importlib.import_module('knight.defender')\n", 2, "names knight.defender in a string"),
    ("src/knight/rules/common.py", "from ..defender import ATTACK_ID\n", 1, "imports knight.defender.ATTACK_ID"),
], ids=["from_knight", "relative_from_module", "relative", "attribute", "by_name", "relative_up"])
def test_the_checker_names_a_planning_module_that_imports_the_module_that_holds_the_profile_score(tree, name, text, at, what):
    assert errors_of(tree.mod) == []
    errors, held = tree(name, text)
    assert errors == [f"{name}:{held + at}: {what} in a planning module; {BLIND}"]


# The blind modules are derived, not listed: the Joust, the module
# that holds the profile score, and every module under src/knight that imports one of them. Today that holds
# knight.metrics, knight.demo and knight.report, which read verdicts. Failed before: an import of any of the
# three in a planning module passed check_repo.
@pytest.mark.parametrize(("name", "text", "at", "what"), [
    ("src/knight/plan.py", "from knight import metrics\n", 1, "imports knight.metrics"),
    ("src/knight/advisor.py", "from .demo import run\n", 1, "imports knight.demo.run"),
    ("src/knight/rules/common.py", "from .. import report\n", 1, "imports knight.report"),
    ("src/knight/consult.py", "import knight\nR = knight.report.build\n", 2, "reaches knight.report"),
], ids=["metrics", "demo", "report", "attribute"])
def test_the_checker_names_a_planning_module_that_imports_a_module_that_reads_verdicts(tree, name, text, at, what):
    assert errors_of(tree.mod) == []
    errors, held = tree(name, text)
    assert errors == [f"{name}:{held + at}: {what} in a planning module; {BLIND}"]


@pytest.mark.parametrize("reader", [
    "from knight import joust\n",
    "import knight.joust as j\n",
    "def later():\n    from .defender import score\n    return score\n",
    "from knight.defender import layer\n",
], ids=["from_knight", "import_dotted", "defender_in_a_function", "from_module"])
def test_a_new_module_that_imports_the_joust_or_the_score_is_caught_with_no_list_edited(tree, reader):
    # A new module that imports a root is blind, so a planning module that imports it is named, though no line of
    # check_repo.py names the new module. One hop only (blind_modules says why): a module that imports the new one is
    # not blind.
    tree("src/knight/fresh_reader.py", reader)
    tree("src/knight/fresh_hop.py", "from knight import fresh_reader\n")
    derived = set(tree.mod.blind_modules(tree.mod.tracked.files(tree.mod.ROOT)))
    assert "knight.fresh_reader" in derived and "knight.fresh_hop" not in derived
    assert "fresh_reader" not in (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    errors, held = tree("src/knight/graph.py", "from knight import fresh_reader\n")
    assert errors == [f"src/knight/graph.py:{held + 1}: imports knight.fresh_reader in a planning module; {BLIND}"]


def test_the_derived_blind_modules_hold_every_verdict_reader_and_no_planning_module():
    mod = load()
    blind = set(mod.blind_modules(mod.tracked.files(mod.ROOT)))
    assert {"knight.joust", "knight.defender", "knight.metrics", "knight.demo", "knight.report", "knight.cli"} <= blind
    planning = {n.removeprefix("src/").removesuffix(".py").removesuffix("/__init__").replace("/", ".")
                for n in [*mod.PLANNING_MODULES, mod.NO_FACT_MODULE, *mod.tracked.matching(mod.ROOT, mod.PLANNING_RULES)]}
    assert blind.isdisjoint(planning), blind & planning


@pytest.mark.parametrize(("name", "text", "at", "outside"), [
    ("src/knight/graph.py", 'SKIP = "joust_verdict"\n', 1, False),
    ("src/knight/advisor.py", 'KINDS = ("call", "joust_verdict")\n', 1, False),
    ("src/knight/plan.py", 'def kind(k):\n    return f"{k}joust_verdict"\n', 2, False),
    ("src/knight/rules/web_1.py", 'def verdict(e):\n    return e.get("kind") == "joust_verdict"\n', 2, False),
    ("src/knight/decision.py", 'VERDICT = "joust_verdict"\n', 1, True),
    ("src/knight/decision.py", 'NO_FACT_TOO = ("plan", "joust_verdict")\n', 1, True),
    ("src/knight/decision.py", 'def again():\n    NO_FACT = ("joust_verdict",)\n    return NO_FACT\n', 2, True),
], ids=["constant", "tuple", "f_string", "rule_module", "decision_constant", "decision_other_tuple", "decision_in_a_function"])
def test_the_checker_names_a_planning_module_that_holds_the_verdict_kind(tree, name, text, at, outside):
    assert errors_of(tree.mod) == []
    errors, held = tree(name, text)
    if outside:
        why = ("holds the verdict kind 'joust_verdict' outside the NO_FACT tuple; decision.NO_FACT is the one place a "
               "planning path names it, so a verdict never makes a plan stale")
    else:
        why = f"holds the verdict kind 'joust_verdict' in a planning module; {BLIND}"
    assert errors == [f"{name}:{held + at}: {why}"]


@pytest.mark.parametrize(("name", "text", "at", "outside"), [
    ("src/knight/graph.py", 'SKIP = "joust_pull"\n', 1, False),
    ("src/knight/rules/web_1.py", 'def pulled(e):\n    return e.get("kind") in ("call", "joust_pull")\n', 2, False),
    ("src/knight/advisor.py", 'def kind(k):\n    return f"joust_pull{k}"\n', 2, False),
    ("src/knight/decision.py", 'PULL = "joust_pull"\n', 1, True),
    ("src/knight/decision.py", 'NO_FACT_TOO = ("plan", "joust_pull")\n', 1, True),
], ids=["constant", "rule_module", "f_string", "decision_constant", "decision_other_tuple"])
def test_the_checker_names_a_planning_module_that_holds_the_pull_kind(tree, name, text, at, outside):
    # A pull has an entry of its own, which planning is as blind to as a verdict.
    assert errors_of(tree.mod) == []
    errors, held = tree(name, text)
    if outside:
        why = ("holds the pull kind 'joust_pull' outside the NO_FACT tuple; decision.NO_FACT is the one place a planning "
               "path names it, so a pull never makes a plan stale")
    else:
        why = f"holds the pull kind 'joust_pull' in a planning module; {BLIND}"
    assert errors == [f"{name}:{held + at}: {why}"]


def test_the_shipped_tree_passes():
    mod = load()
    assert errors_of(mod) == []
    # The check runs with the others, and reads every planning module the tree holds: none is missing from its list.
    assert "check_joust_blind(errors)" in inspect.getsource(mod.run)
    rules = mod.tracked.matching(mod.ROOT, mod.PLANNING_RULES)
    assert {"src/knight/rules/common.py", "src/knight/rules/web_1.py", "src/knight/rules/__init__.py"} <= set(rules)
    for name in (*mod.PLANNING_MODULES, mod.NO_FACT_MODULE):
        assert (mod.ROOT / name).is_file(), name
    # decision.NO_FACT is where the one allowed copy of the kind sits, so the exemption is in use.
    assert joust.VERDICT in decision.NO_FACT and joust.PULL in decision.NO_FACT


# --- the docs ---------------------------------------------------------------------------------------------------


def top_level_tests(name: str) -> set[str]:
    """The test functions a module under tests/ defines at its top level, read from its syntax tree."""
    tree = ast.parse((REPO / "tests" / name).read_text(encoding="utf-8"))
    return {node.name for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")}


def test_the_threat_model_names_the_evasion_trainer_row_and_every_test_it_cites_exists():
    """docs/threat-model.md, section 5: the Joust as an evasion trainer is a misuse row of the telemetry table.

    The row says verdicts are recorded and nothing that plans reads them, that a repo check and tests hold it, that the
    operator can still read the verdicts and tune by hand, and the source address and translation limit. Every test it
    cites is a real test of one of two modules, and it cites at least one of each.
    """
    text = (REPO / "docs" / "threat-model.md").read_text(encoding="utf-8")
    table = text.split("### Tampering with the defender's telemetry", 1)[1].split("\n## ", 1)[0]
    rows = [r for r in table.splitlines() if r.startswith("| Use the Joust to train evasion")]
    assert len(rows) == 1, rows
    row = rows[0]
    misuse, answer, status = (cell.strip() for cell in row.strip("|").split(" | "))
    assert misuse == "Use the Joust to train evasion: rank which steps no detector saw, from a copy of a victim's defenses"
    for part in ("`joust_verdict`", "audit chain", "nothing that plans", "`check_joust_blind`", "`knight joust show`",
                 "by hand", "cannot prevent", "source address", "NAT", "`invisible`"):
        assert part in answer, part
    assert status.startswith("Built and tested on fixtures; the lab's Falco is the live sensor, test only")
    cited = set(re.findall(r"`(test_[a-z0-9_]+)`", row))
    match, blind = top_level_tests("test_joust_match.py"), top_level_tests("test_joust_blind.py")
    assert cited and cited <= match | blind, sorted(cited - match - blind)
    assert cited & match and cited & blind
    # The translation the row names is spelled out where the page first names it.
    assert text.index("network address translation (NAT)") + len("network address translation (") == re.search(r"\bNAT\b", text).start()


def test_how_knight_decides_names_the_chain_entry_not_a_joust_file():
    """docs/how-knight-decides.md: verdicts are `joust_verdict` audit chain entries; no `joust.json` file exists."""
    text = (REPO / "docs" / "how-knight-decides.md").read_text(encoding="utf-8")
    rows = [r for r in text.splitlines() if r.startswith("| Joust verdict per step |")]
    assert len(rows) == 1, rows
    assert f"`{joust.VERDICT}`" in rows[0] and "audit chain" in rows[0]
    assert "joust.json" not in text


def test_how_knight_decides_names_the_pull_entry_each_verdict_names():
    """docs/how-knight-decides.md: each pull is a `joust_pull` entry, and each verdict names it."""
    text = (REPO / "docs" / "how-knight-decides.md").read_text(encoding="utf-8")
    (row,) = [r for r in text.splitlines() if r.startswith("| Joust verdict per step |")]
    assert f"`{joust.PULL}`" in row and "already" in row


def test_how_knight_decides_names_the_match_count_among_the_parts_an_older_verdict_must_hold_readable():
    """`write` refuses to write over an older verdict whose `matched` count this Knight
    cannot read, and the row's list of such parts names it."""
    text = (REPO / "docs" / "how-knight-decides.md").read_text(encoding="utf-8")
    (row,) = [r for r in text.splitlines() if r.startswith("| Joust verdict per step |")]
    assert ("writes none over an older verdict whose status, highest priority, `matched` count, or `unattributed` or `one_address` count or"
            " priority this Knight cannot read") in row


def test_how_knight_decides_says_a_step_keeps_its_counts_only_at_an_unchanged_status():
    """A verdict of a higher status is written whatever its counts, so the row's promise
    that a step is never shown with a smaller count holds only at an unchanged status."""
    text = (REPO / "docs" / "how-knight-decides.md").read_text(encoding="utf-8")
    (row,) = [r for r in text.splitlines() if r.startswith("| Joust verdict per step |")]
    assert "so at an unchanged status a step is never shown with" in row
    assert ("a verdict of a higher status is written whatever its counts, and the older verdict with its counts stays in the chain") in row
