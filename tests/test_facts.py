"""scripts/facts.py: marked copies, unmarked copies, code copies and the index."""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import textwrap
from pathlib import Path

import gitrepo
import pytest

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("facts", REPO / "scripts/facts.py")
facts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(facts)

REGISTRY = """
facts:
  ttl:
    source: {python: src/a.py, name: TTL}
    untagged: ['expires after (\\d+) minutes']
  cap_mb:
    source: {python: src/a.py, name: CAP, divide_by: 1048576}
    copies:
      - {python: src/b.py, name: CAP_MB}
  life:
    source: {python: src/a.py, name: LIFE}
  jobs:
    format: word
    source: {count: required_ci_jobs}
    untagged: ['\\b(\\w+) required checks']
  ver:
    format: version
    source: {toml: pyproject.toml, path: project.version}
  pages:
    source: {yaml: p.yaml, path: inputs.max_pages.max}
  rate:
    source: {file: src/a.py, regex: 'rate <= (\\d+)'}
"""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    gitrepo.init(tmp_path)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.py").write_text(
        "from datetime import timedelta\nTTL = 10\nCAP = 64 * 1024 * 1024\n"
        "LIFE = timedelta(minutes=15)\nok = rate <= 10000\n"
    )
    (tmp_path / "src/b.py").write_text("CAP_MB = 64\n")
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/ci.yml").write_text("jobs:\n  a: {}\n  b: {}\n  c: {}\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.0.1"\n')
    (tmp_path / "p.yaml").write_text("inputs:\n  max_pages: {max: 500}\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config/facts.yaml").write_text(REGISTRY)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/ci-floor.toml").write_text("collected = 10\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/maintenance.md").write_text(
        f"# M\n\n{facts.INDEX_START}\n{facts.INDEX_END}\n"
    )
    monkeypatch.setattr(facts, "ROOT", tmp_path)
    monkeypatch.setattr(facts, "REGISTRY", tmp_path / "config/facts.yaml")
    monkeypatch.setattr(facts, "INDEX_FILE", tmp_path / "docs/maintenance.md")
    gitrepo.stage(tmp_path, ".")
    facts.run(fix=True)  # fill the index
    return tmp_path


def write(repo: Path, text: str) -> Path:
    p = repo / "README.md"
    p.write_text(textwrap.dedent(text))
    gitrepo.stage(repo, "README.md")
    return p


def test_sources_of_every_kind_resolve(repo):
    errors = []
    got = {n: f["value"] for n, f in facts.load(errors).items()}
    assert errors == []
    assert got == {"ttl": 10, "cap_mb": 64, "life": 15, "jobs": 3, "ver": "0.0.1", "pages": 500, "rate": 10000}


def test_a_marked_copy_that_agrees_passes(repo):
    write(repo, "Expires after 10<!--fact:ttl--> minutes, 64<!--fact:cap_mb--> MB, "
                "Three<!--fact:jobs--> required checks, v0.0.1<!--fact:ver-->, 1,000<!--fact:pages-->x.\n")
    errors = facts.run()
    assert [e for e in errors if "pages" not in e] == []
    assert any("says 1,000 for pages" in e for e in errors)


def test_a_marked_copy_that_disagrees_fails_and_names_the_source(repo):
    write(repo, "It expires after 12<!--fact:ttl--> minutes.\n")
    errors = facts.run()
    assert errors == ["README.md:1: says 12 for ttl, `src/a.py` `TTL` holds 10"]


def test_a_markdown_file_git_does_not_track_is_not_read_for_facts(repo):
    # Failed before its fix: prose_files listed untracked files too, so a draft nobody had added failed the check.
    (repo / "draft.md").write_text("It expires after 12<!--fact:ttl--> minutes.\n")
    assert facts.run() == []


def test_the_check_says_why_in_one_line_where_git_cannot_list_files(repo, monkeypatch, capsys):
    # Failed before its fix: tracked.TrackedError escaped main as a traceback, with no facts line.
    shutil.rmtree(repo / ".git")
    monkeypatch.setattr(sys, "argv", ["facts.py", "--check"])
    assert facts.main() == 1
    out = capsys.readouterr().out
    assert out.startswith("error: git ") and "the repo checks read only files git tracks" in out
    assert out.count("\n") == 1


def test_write_rewrites_every_marked_copy_keeping_case_and_commas(repo):
    p = write(repo, "Expires after 12<!--fact:ttl--> minutes. Four<!--fact:jobs--> required checks; "
                    "four<!--fact:jobs--> jobs; 2,000<!--fact:pages--> pages; 0.0.0<!--fact:ver-->.\n")
    assert facts.run(fix=True) == []
    assert p.read_text() == ("Expires after 10<!--fact:ttl--> minutes. Three<!--fact:jobs--> required checks; "
                             "three<!--fact:jobs--> jobs; 500<!--fact:pages--> pages; 0.0.1<!--fact:ver-->.\n")
    assert facts.run() == []


def test_an_unmarked_copy_fails_and_tag_marks_it_without_changing_the_value(repo):
    p = write(repo, "It expires after 12 minutes and needs three required checks.\n")
    errors = facts.run()
    assert len(errors) == 2 and all("unmarked copy" in e for e in errors)
    assert facts.run(tag=True) == ["README.md:1: says 12 for ttl, `src/a.py` `TTL` holds 10"]
    assert p.read_text() == ("It expires after 12<!--fact:ttl--> minutes and needs "
                             "three<!--fact:jobs--> required checks.\n")
    assert facts.run(fix=True) == []
    assert "after 10<!--fact:ttl--> minutes" in p.read_text()


def test_fenced_code_is_left_alone(repo):
    write(repo, "```\nexpires after 12 minutes\n```\n")
    assert facts.run() == []


def test_inline_code_takes_no_marker_and_is_not_scanned(repo):
    write(repo, "Run `x --ttl 10<!--fact:ttl-->` and `expires after 12 minutes`.\n")
    assert facts.run() == ["README.md:1: marker ttl sits inside inline code or an HTML tag, where it shows"]


# A rendered report golden holds the renderer's copies of facts with no marker,
# since the renderer writes none and the golden test holds its bytes. Each copy a fact's pattern finds there is checked
# by value against the fact instead. Failed before: every such copy was refused as an unmarked copy.
GOLDEN = "tests/fixtures/report/golden-lab-full.md"


def put(repo: Path, rel: str, text: str) -> Path:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    gitrepo.stage(repo, rel)
    return p


def test_a_rendered_golden_whose_copies_hold_the_facts_values_passes_and_is_never_rewritten(repo):
    text = "It expires after 10 minutes and needs Three required checks.\n"
    p = put(repo, GOLDEN, text)
    assert facts.run() == []
    assert facts.run(fix=True) == [] and facts.run(tag=True) == []
    assert p.read_text() == text


def test_a_rendered_golden_whose_copy_differs_from_the_fact_fails_naming_the_file_line_and_fact(repo):
    p = put(repo, GOLDEN, "# Report\n\nIt expires after 12 minutes.\n")
    want = [f"{GOLDEN}:3: says 12 for ttl, `src/a.py` `TTL` holds 10"]
    assert facts.run() == want
    # --write and --tag never put a value or a marker into the golden: the renderer's bytes are the golden test's.
    assert facts.run(fix=True) == want and facts.run(tag=True) == want
    assert p.read_text() == "# Report\n\nIt expires after 12 minutes.\n"


def test_a_rendered_golden_goes_stale_when_its_facts_value_moves(repo):
    put(repo, GOLDEN, "It expires after 10 minutes.\n")
    assert facts.run() == []
    (repo / "src/a.py").write_text((repo / "src/a.py").read_text().replace("TTL = 10", "TTL = 11"))
    gitrepo.stage(repo, "src/a.py")
    assert facts.run(fix=True) == [f"{GOLDEN}:1: says 10 for ttl, `src/a.py` `TTL` holds 11"]


@pytest.mark.parametrize("rel", ["README.md", "docs/report.md", "tests/fixtures/report/notes-lab.md",
                                 "tests/fixtures/report/old/golden-lab-full.md", "tests/fixtures/golden-lab-full.md",
                                 "tests/fixtures/report/golden.md", "tests/fixtures/report/Golden-lab-full.md",
                                 "x/tests/fixtures/report/golden-lab-full.md"])
def test_a_file_outside_the_rendered_glob_is_judged_as_before(repo, rel):
    put(repo, rel, "It expires after 10 minutes.\n")
    want = [] if not rel.endswith(".md") else [f"{rel}:1: unmarked copy of ttl ('expires after 10 minutes'); add <!--fact:ttl--> after the value"]
    assert facts.run() == want
    put(repo, rel, "It expires after 10<!--fact:ttl--> minutes.\n")
    assert facts.run() == []


def test_the_rendered_glob_is_one_constant_naming_the_report_goldens():
    assert facts.RENDERED == "tests/fixtures/report/golden-*.md"
    assert [facts.rendered(n) for n in ("tests/fixtures/report/golden-m5-lab-full.md", "tests/fixtures/report/golden-.md",
                                        "tests/fixtures/report/notes-m5-lab.yaml", "tests/fixtures/report/a/golden-x.md",
                                        "golden-x.md")] == [True, True, False, False, False]
    # Every real golden it names is one a report test renders, none hand written: the lab pairs of knight.report/3 and /5
    # (test_report's golden lab test), the M5 pair (test_report's M5_PAIR), the joust pair (test_report_joust's
    # JOUST_GOLDEN) and the M3b pair (test_report's M3B_PAIR, rendered by
    # test_the_golden_m3b_lab_reports_match_from_a_hand_built_chain) the M6 pair (test_report_m6_lab) and the M7 pair (test_report_m7_lab's PAIR). A new file of the pattern fails
    # here until a test renders it and joins the list.
    real = sorted(n for n in facts.tracked.files(REPO) if facts.rendered(n))
    assert real == [f"tests/fixtures/report/golden-{n}.md" for n in (
        "lab-5-full", "lab-5-sanitized", "lab-full", "lab-joust-full", "lab-joust-sanitized", "lab-sanitized",
        "m3b-lab-full", "m3b-lab-sanitized", "m5-lab-full", "m5-lab-sanitized", "m6-lab-full", "m6-lab-sanitized", "m7-lab-full", "m7-lab-sanitized")]


# The error states the fact's value in the form the copy wrote it, a word with its case or digits.
# Failed before (under render without the copy): both said "holds three".
def test_a_rendered_golden_word_copy_is_reported_in_the_copys_own_form(repo):
    put(repo, GOLDEN, "Needs Four required checks and 4 required checks.\n")
    held = facts.describe({"count": "required_ci_jobs"})
    assert facts.run() == [f"{GOLDEN}:1: says Four for jobs, {held} holds Three", f"{GOLDEN}:1: says 4 for jobs, {held} holds 3"]


# The renderer writes no marker, so a marker in a rendered golden is refused, and --write never
# rewrites a value in one. Failed before: --write turned the marked 12 into 10 in the golden's bytes.
def test_a_marker_in_a_rendered_golden_is_refused_and_never_rewritten(repo):
    text = "It expires after 12<!--fact:ttl--> minutes.\n"
    p = put(repo, GOLDEN, text)
    want = f"{GOLDEN}:1: marker ttl sits in a rendered report golden, which the renderer writes with no marker"
    assert want in facts.run()
    assert want in facts.run(fix=True)
    assert p.read_text() == text


def test_markers_where_they_would_show_are_refused(repo):
    write(repo, "```\nx 10<!--fact:ttl--> y\n```\n~~~\nexpires after 12 minutes\n~~~\n<a title=\"10<!--fact:ttl-->\">x</a>\n")
    assert facts.run() == ["README.md:2: marker ttl sits inside a fenced code block, where it shows",
                           "README.md:7: marker ttl sits inside inline code or an HTML tag, where it shows"]


def test_a_marker_naming_the_wrong_fact_fails(repo):
    write(repo, "It expires after 10<!--fact:pages--> minutes.\n")
    errors = facts.run()
    assert "README.md:1: marked pages, but this is a copy of ttl ('expires after 10 minutes')" in errors


def test_a_malformed_marker_fails(repo):
    write(repo, "x 10<!-- fact:ttl --> and 10<!--fact:Ttl-->\n")
    errors = facts.run()
    assert sum("malformed marker" in e for e in errors) == 2


def test_tag_refuses_a_spot_two_facts_claim(repo):
    reg = (repo / "config/facts.yaml").read_text().replace(
        "    source: {python: src/a.py, name: LIFE}\n",
        "    source: {python: src/a.py, name: LIFE}\n    untagged: ['expires after (\\d+) minutes']\n")
    (repo / "config/facts.yaml").write_text(reg)
    p = write(repo, "It expires after 10 minutes.\n")
    errors = facts.run(tag=True)
    assert errors[0] == "README.md:1: patterns of life, ttl all match here; narrow them"
    assert p.read_text() == "It expires after 10 minutes.\n"


def test_value_regexes_take_only_the_value(repo):
    """A value that is not cleanly the number or version is refused, never half rewritten."""
    text = "Sizes 16,32,999<!--fact:pages--> and 0.0.0.<!--fact:ver--> end.\n"
    p = write(repo, text)
    assert facts.run(fix=True) == ["README.md:1: marker pages has no number right before it",
                                   "README.md:1: marker ver has no version right before it"]
    assert p.read_text() == text
    p = write(repo, "Pages 1,000<!--fact:pages-->, python v0.0.2<!--fact:ver-->.\n")
    assert facts.run(fix=True) == []
    assert p.read_text() == "Pages 500<!--fact:pages-->, python v0.0.1<!--fact:ver-->.\n"


def test_a_marker_naming_no_fact_or_with_no_value_fails(repo):
    write(repo, "x 3<!--fact:nope--> and minutes<!--fact:ttl-->\n")
    errors = facts.run()
    assert "README.md:1: marker names no fact: nope" in errors
    assert "README.md:1: marker ttl has no number right before it" in errors


def test_a_code_copy_that_disagrees_fails(repo):
    (repo / "src/b.py").write_text("CAP_MB = 32\n")
    assert facts.run() == ["cap_mb: `src/b.py` `CAP_MB` holds 32, `src/a.py` `CAP` holds 64"]


def test_the_index_must_be_current(repo):
    (repo / "src/a.py").write_text((repo / "src/a.py").read_text().replace("TTL = 10", "TTL = 20"))
    assert facts.run() == ["docs/maintenance.md: the facts index is out of date; run python scripts/facts.py --write"]
    facts.run(fix=True)
    assert "| `ttl` | 20 | `src/a.py` `TTL` |" in (repo / "docs/maintenance.md").read_text()


def test_a_regex_source_with_two_values_is_refused(repo):
    (repo / "src/a.py").write_text((repo / "src/a.py").read_text() + "also = rate <= 5\n")
    assert facts.run() == ["src/a.py: pattern 'rate <= (\\\\d+)' finds different values ['10000', '5']"]


def test_a_word_fact_past_twenty_is_written_in_digits(repo):
    (repo / ".github/workflows/ci.yml").write_text("jobs:\n" + "".join(f"  j{i}: {{}}\n" for i in range(21)))
    p = write(repo, "Needs three<!--fact:jobs--> checks.\n")
    facts.run(fix=True)
    assert p.read_text() == "Needs 21<!--fact:jobs--> checks.\n"
    assert facts.run() == []


def test_timedelta_units_and_a_reassigned_constant(repo):
    a = repo / "src/a.py"
    for expr, minutes in (("timedelta(hours=1)", 60), ("timedelta(seconds=90)", 1.5), ("timedelta(minutes=2) + timedelta(hours=1)", 62)):
        a.write_text(a.read_text().split("LIFE =")[0] + f"LIFE = {expr}\nok = rate <= 10000\n")
        assert facts.load([])["life"]["value"] == minutes
    a.write_text(a.read_text() + "TTL = 11\n")
    assert facts.run() == ["src/a.py: TTL is assigned more than once"]


def test_missing_index_markers_fail(repo):
    (repo / "docs/maintenance.md").write_text("# M\n")
    assert facts.run() == ["docs/maintenance.md: the facts index markers are missing"]


def _gh_answers(monkeypatch, stdout: str) -> None:
    """gh api answers with `stdout`; git, which scripts/tracked.py runs through the same subprocess module, still runs."""
    real = facts.subprocess.run

    def run(args, *a, **k):
        if args[0] != "gh":
            return real(args, *a, **k)
        return type("R", (), {"returncode": 0, "stdout": stdout, "stderr": ""})()

    monkeypatch.setattr(facts.subprocess, "run", run)


def test_the_ruleset_compares_check_names(repo, monkeypatch):
    (repo / ".github/workflows/ci.yml").write_text("jobs:\n  a: {}\n  b: {name: Bee}\n")
    rules = '[{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "a"}, {"context": "c"}]}}]'
    _gh_answers(monkeypatch, rules)
    assert facts.check_ruleset() == [
        "ci.yml job Bee is neither a required check on main nor in the policy job's needs",
        "required check c is not a ci.yml job",
    ]


def test_the_ruleset_may_require_the_workflow_guard_check(repo, monkeypatch):
    # workflow-guard is the check .github/workflows/workflow-guard.yml reports, from main, so it is no ci.yml job.
    (repo / ".github/workflows/ci.yml").write_text("jobs:\n  a: {}\n")
    _ruleset(monkeypatch, "a", "workflow-guard")
    assert facts.check_ruleset() == []
    _ruleset(monkeypatch, "a", "workflow-guard-2")
    assert facts.check_ruleset() == ["required check workflow-guard-2 is not a ci.yml job"]


GATED = """\
permissions: {contents: read}
jobs:
  unit-1: {}
  unit-2: {}
  policy:
    needs: [unit-1, unit-2]
    if: always()
    runs-on: ubuntu-latest
    steps:
      - name: Every unit test shard this job needs passed, and between them they ran at least the floor of tests
        env:
          RESULT_UNIT_1: ${{ needs.unit-1.result }}
          RESULT_UNIT_2: ${{ needs.unit-2.result }}
          COLLECTED_UNIT_1: ${{ needs.unit-1.outputs.collected }}
          COLLECTED_UNIT_2: ${{ needs.unit-2.outputs.collected }}
        run: |
          test "$RESULT_UNIT_1" = success || { echo "unit-1 ended $RESULT_UNIT_1, not success"; exit 1; }
          test "$RESULT_UNIT_2" = success || { echo "unit-2 ended $RESULT_UNIT_2, not success"; exit 1; }
          [[ "$COLLECTED_UNIT_1" =~ ^(0|[1-9][0-9]{0,8})$ ]] || { echo "unit-1 published no count of the tests it ran"; exit 1; }
          [[ "$COLLECTED_UNIT_2" =~ ^(0|[1-9][0-9]{0,8})$ ]] || { echo "unit-2 published no count of the tests it ran"; exit 1; }
          total=$((COLLECTED_UNIT_1 + COLLECTED_UNIT_2))
          test "$total" -ge 10 || { echo "the shards ran $total tests between them, fewer than the floor of 10 in scripts/ci-floor.toml"; exit 1; }
      - run: true
  lab: {}
"""


def _ruleset(monkeypatch, *contexts):
    rules = [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": c} for c in contexts]}}]
    _gh_answers(monkeypatch, json.dumps(rules))


def test_the_ruleset_leaves_out_the_jobs_policy_needs(repo, monkeypatch):
    """A job the policy job needs, whose result its first step checks, need not be a required check; any other job must."""
    ci = repo / ".github/workflows/ci.yml"
    ci.write_text(GATED)
    _ruleset(monkeypatch, "policy", "lab")
    assert facts.check_ruleset() == []
    assert facts.count("required_ci_jobs") == 2
    _ruleset(monkeypatch, "policy")
    assert facts.check_ruleset() == ["ci.yml job lab is neither a required check on main nor in the policy job's needs"]
    # A shard the ruleset requires anyway would make the required_checks count wrong.
    _ruleset(monkeypatch, "policy", "lab", "unit-1")
    assert facts.check_ruleset() == ["required check unit-1 is a job the policy job needs, which the required_checks fact leaves out"]
    # Dropped from needs, a shard is a job that is neither, and the gate step still reads its result.
    ci.write_text(GATED.replace("needs: [unit-1, unit-2]", "needs: [unit-1]"))
    _ruleset(monkeypatch, "policy", "lab")
    errors = facts.check_ruleset()
    assert "ci.yml job unit-2 is neither a required check on main nor in the policy job's needs" in errors
    assert any("first step" in e for e in errors)
    # Without if: always(), a failed shard would skip policy, and a skipped required check counts as passed.
    ci.write_text(GATED.replace("    if: always()\n", ""))
    errors = facts.check_ruleset()
    assert len(errors) == 1 and "if: always()" in errors[0]


def test_the_gate_check_runs_with_the_facts_check(repo):
    """check_repo runs facts.run on every pull request, so the gate is held there, without gh."""
    ci = repo / ".github/workflows/ci.yml"
    ci.write_text(GATED)
    facts.run(fix=True)  # the index now counts two required jobs
    assert facts.run() == []
    ci.write_text(GATED.replace("    if: always()\n", ""))
    errors = facts.run()
    assert len(errors) == 1 and "if: always()" in errors[0]


def test_a_gate_step_with_a_way_out_for_a_pull_request_is_refused(repo):
    """The step once passed a pull request when every shard was skipped. It reads no event now, and a branch that does is refused."""
    ci = repo / ".github/workflows/ci.yml"
    ci.write_text(GATED)
    facts.run(fix=True)
    assert facts.run() == []
    first = '          test "$RESULT_UNIT_1" = success ||'
    assert GATED.count(first) == 1
    for way in ("exit 0", 'test "$RESULT_UNIT_1" = skipped && exit 0'):
        ci.write_text(GATED.replace(first, f'          if [ "$GITHUB_EVENT_NAME" = pull_request ]; then {way}; fi\n' + first))
        errors = facts.run()
        assert len(errors) == 1 and "first step" in errors[0] and "on every event" in errors[0], way


def test_the_gate_steps_floor_comes_from_scripts_ci_floor_toml(repo):
    """The floor lives in its own file, so raising it is one edit there, and the check then asks for the step that
    reads the new value; config/facts.yaml names sources only, and the floor is no fact the docs repeat."""
    ci = repo / ".github/workflows/ci.yml"
    ci.write_text(GATED)
    facts.run(fix=True)
    assert facts.collected_floor() == 10
    (repo / "scripts/ci-floor.toml").write_text("# a comment\ncollected = 11\n")
    assert facts.collected_floor() == 11
    errors = facts.run()
    assert len(errors) == 1 and "first step" in errors[0] and "-ge 11 ||" in errors[0]
    ci.write_text(GATED.replace("-ge 10 ||", "-ge 11 ||").replace("floor of 10 in", "floor of 11 in"))
    assert facts.run() == []


FLOOR_REFUSED = ("scripts/ci-floor.toml: holds one key, collected, a whole number above 0: the fewest unit tests the"
                 " shards the policy job needs may run between them")


@pytest.mark.parametrize("text", ['collected = "7970"\n', "collected = 0\n", "collected = -1\n", "collected = true\n",
                                  "collected = 79.7\n", "floor = 7970\n", "collected = 7970\nmargin = 80\n", ""],
                         ids=["string", "zero", "negative", "bool", "float", "other-key", "extra-key", "empty"])
def test_a_floor_file_that_holds_no_floor_is_refused(repo, text):
    (repo / ".github/workflows/ci.yml").write_text(GATED)
    facts.run(fix=True)
    (repo / "scripts/ci-floor.toml").write_text(text)
    assert facts.run() == [FLOOR_REFUSED]


def test_a_missing_or_unreadable_floor_file_is_refused(repo):
    (repo / ".github/workflows/ci.yml").write_text(GATED)
    facts.run(fix=True)
    (repo / "scripts/ci-floor.toml").write_text("collected = = 1\n")
    (error,) = facts.run()
    assert error.startswith("scripts/ci-floor.toml: not TOML these checks can read: ")
    (repo / "scripts/ci-floor.toml").unlink()
    (error,) = facts.run()
    assert error.startswith("scripts/ci-floor.toml: missing or unreadable: ")
    # A directory where the file belongs cannot be read either, and the check names the file rather than raising.
    (repo / "scripts/ci-floor.toml").mkdir()
    (error,) = facts.run()
    assert error.startswith("scripts/ci-floor.toml: missing or unreadable: ")


def test_a_floor_of_one_is_the_lowest_accepted(repo):
    ci = repo / ".github/workflows/ci.yml"
    ci.write_text(GATED.replace("-ge 10 ||", "-ge 1 ||").replace("floor of 10 in", "floor of 1 in"))
    facts.run(fix=True)
    (repo / "scripts/ci-floor.toml").write_text("collected = 1\n")
    assert facts.run() == []


def test_a_floor_file_that_holds_no_floor_leaves_the_other_gate_errors_reported(repo):
    ci = repo / ".github/workflows/ci.yml"
    ci.write_text(GATED)
    facts.run(fix=True)
    ci.write_text(GATED.replace("    if: always()\n", ""))
    (repo / "scripts/ci-floor.toml").write_text("collected = 0\n")
    errors = facts.gate_errors(facts.load_ci())
    assert len(errors) == 2 and "if: always()" in errors[0] and errors[1] == FLOOR_REFUSED, errors


def test_check_repo_runs_the_facts_check():
    spec2 = importlib.util.spec_from_file_location("check_repo", REPO / "scripts/check_repo.py")
    check_repo = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(check_repo)
    errors = []
    check_repo.facts.run = lambda: ["sentinel"]
    check_repo.check_facts(errors)
    assert errors == ["sentinel"]


def test_a_constant_facts_cannot_read_is_refused(repo):
    (repo / "src/a.py").write_text((repo / "src/a.py").read_text().replace("TTL = 10", "TTL = compute()"))
    assert facts.run() == ["src/a.py: TTL is not a constant facts.py can read"]


def test_the_real_registry_holds(monkeypatch):
    """The repository itself: every fact resolves and every copy agrees."""
    assert facts.run() == []


def add_fact(repo: Path, text: str) -> None:
    (repo / "config/facts.yaml").write_text((repo / "config/facts.yaml").read_text() + textwrap.indent(textwrap.dedent(text), "  "))


DEPENDABOT = "updates:\n  - {{cooldown: {{default-days: {a}}}}}\n  - {{cooldown: {{default-days: {b}}}}}\n"


def test_a_wildcard_path_needs_every_entry_to_agree(repo):
    (repo / "d.yml").write_text(DEPENDABOT.format(a=7, b=7))
    add_fact(repo, "cool:\n  source: {yaml: d.yml, path: updates.*.cooldown.default-days}\n")
    assert facts.load([])["cool"]["value"] == 7
    (repo / "d.yml").write_text(DEPENDABOT.format(a=7, b=3))
    errors = []
    facts.load(errors)
    assert errors == ["d.yml: updates.*.cooldown.default-days finds different values [3, 7]"]
    (repo / "d.yml").write_text("updates:\n  - {cooldown: {default-days: 7}}\n  - {schedule: weekly}\n")
    errors = []
    facts.load(errors)
    assert errors == ["d.yml: no key updates.*.cooldown.default-days"]


def test_the_length_of_a_constant(repo):
    (repo / "src/c.py").write_text("ADDONS = {\n" + "".join(f'    "a{i}.zap": "{i}",\n' for i in range(11)) + "}\n")
    add_fact(repo, "addons:\n  format: word\n  source: {python: src/c.py, name: ADDONS, len: true}\n"
                   "  copies:\n    - {file: src/c.py, regex: 'holds (\\w+) add-ons'}\n")
    (repo / "src/c.py").write_text((repo / "src/c.py").read_text() + "# holds eleven add-ons\n")
    facts.run(fix=True)
    assert facts.load([])["addons"]["value"] == 11
    assert facts.run() == []
    # A code copy of a word fact is compared as a word.
    (repo / "src/c.py").write_text((repo / "src/c.py").read_text().replace("holds eleven", "holds ten"))
    assert facts.run() == ["addons: `src/c.py` holds ten, `src/c.py` `ADDONS` holds 11"]


@pytest.mark.parametrize("name, phrase, value", [
    ("dependabot_cooldown_days", "| Dependabot | Weekly, 9 day cooldown |", "9"),
    ("dependabot_cooldown_days", "opens a pull request after the 9 day cooldown", "9"),
    ("dependabot_cooldown_days", "each after a 9 day cooldown and never merged", "9"),
    ("dependabot_cooldown_days", "Every Dependabot update waits 9 days after release.", "9"),
    ("zap_addons", "keeps an allow list of ten ZAP add-on files", "ten"),
    ("zap_addons", "For each of the ten add-on ids already in ADDONS", "ten"),
    ("zap_addons", "The first is ten add-on files, each pinned", "ten"),
    ("zap_addons", "everything else: ten add-on files pinned by SHA-256", "ten"),
])
def test_a_stale_cooldown_or_add_on_count_is_found_unmarked(name, phrase, value):
    import re

    import yaml
    patterns = yaml.safe_load((REPO / "config/facts.yaml").read_text())["facts"][name]["untagged"]
    assert any((m := re.search(p, phrase, re.IGNORECASE)) and m.group(1) == value for p in patterns)


def test_copies_of_mixed_types_are_refused_not_a_crash(repo):
    (repo / "d.yml").write_text("updates:\n  - {cooldown: {default-days: 7}}\n  - {cooldown: {default-days: '7'}}\n")
    add_fact(repo, "cool:\n  source: {yaml: d.yml, path: updates.*.cooldown.default-days}\n")
    errors = []
    facts.load(errors)
    assert errors == ['d.yml: updates.*.cooldown.default-days finds different values ["7", 7]']


def test_the_length_of_a_number_is_refused_not_a_crash(repo):
    add_fact(repo, "n:\n  source: {python: src/a.py, name: TTL, len: true}\n")
    errors = []
    facts.load(errors)
    assert errors == ["src/a.py: TTL has no length"]
    assert "config/facts.yaml" not in str(facts.run())  # run() reports, it does not raise


# --- The limits of a lookup of a target name off the lab are facts ------------------------------
# Each test below failed before its fix.

LOOKUP_FACTS = ("target_lookup_seconds", "cname_hop_limit", "doh_request_deadline_seconds")


def test_the_limits_of_a_target_lookup_are_facts_read_from_the_code():
    # docs/engineering/known-gaps.md tells the operator how long a lookup of a target name off the lab may send requests, how many
    # CNAME hops it follows and how long one request may take. Each number lives in code, so a change there must fail
    # the docs that repeat it.
    from knight import authorize, doh

    errors: list[str] = []
    found = facts.load(errors)
    assert errors == []
    assert {name: found.get(name, {}).get("value") for name in LOOKUP_FACTS} == {
        "target_lookup_seconds": authorize.RESOLVE_SECONDS,
        "cname_hop_limit": doh.MAX_ALIASES,
        "doh_request_deadline_seconds": doh.DEADLINE_SECONDS,
    }


@pytest.mark.parametrize("name, phrase, value", [
    ("target_lookup_seconds", "Knight sends no request after 90 seconds", "90"),
    ("cname_hop_limit", "Knight follows up to 12 CNAME hops", "12"),
    ("doh_request_deadline_seconds", "and each request has a request deadline of 30 seconds", "30"),
])
def test_a_stale_target_lookup_limit_is_found_unmarked(name, phrase, value):
    # A copy written without its marker must still be caught, or a changed limit leaves the old number in the docs.
    import re

    import yaml
    patterns = yaml.safe_load((REPO / "config/facts.yaml").read_text())["facts"].get(name, {}).get("untagged", [])
    assert any((m := re.search(p, phrase, re.IGNORECASE)) and m.group(1) == value for p in patterns)


# Each test below pins behavior 10b must keep.


def test_a_new_copy_of_the_resolver_floor_is_found_unmarked():
    # The docs 10b adds say every target name off the lab goes through the same resolvers as the owner's proof; each
    # copy of their floor must carry the proof's marker.
    import re

    import yaml
    patterns = yaml.safe_load((REPO / "config/facts.yaml").read_text())["facts"]["proof_min_resolvers"]["untagged"]
    assert any((m := re.search(p, "through at least 2 DNS over HTTPS resolvers", re.IGNORECASE)) and m.group(1) == "2" for p in patterns)


def test_a_key_given_twice_in_ci_yml_is_refused(repo, monkeypatch):
    """yaml.safe_load keeps the last of two equal keys, so the count and the gate check could read another job."""
    (repo / ".github/workflows/ci.yml").write_text(GATED + "  lab: {}\n")
    message = (f".github/workflows/ci.yml: line {len(GATED.splitlines()) + 1}: the key lab is given twice in one"
               " mapping; GitHub and these checks could read different values, so each key appears once")
    with pytest.raises(facts.FactError) as raised:
        facts.count("required_ci_jobs")
    assert str(raised.value) == message
    assert set(facts.run()) == {message}
    _ruleset(monkeypatch, "policy", "lab")
    assert facts.check_ruleset() == [message]


OTHER = ".github/workflows/other.yml"
FAKE = ("{file}: the {jid} job could report its check as {name}, the name of a"
        " required check in .github/workflows/ci.yml; outside ci.yml a job's id and name are written out and name no"
        " required check")


def _other(repo: Path, jobs: str, file: str = OTHER, head: str = "permissions: {}\n") -> None:
    """A second tracked workflow with `jobs` under `head`, beside the GATED ci.yml, whose required checks are policy and
    lab."""
    (repo / ".github/workflows/ci.yml").write_text(GATED)
    (repo / file).write_text(head + "on: [workflow_dispatch]\njobs:\n" + textwrap.indent(textwrap.dedent(jobs), "  "))
    gitrepo.stage(repo, ".")
    facts.run(fix=True)  # the index counts the GATED ci.yml's two required jobs


@pytest.mark.parametrize("jobs, jid, name", [
    ("policy: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", "policy", "policy"),
    ("fake: {name: lab, runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", "fake", "lab"),
    ("fake: {name: Policy, runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", "fake", "Policy"),
    ("LAB: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", "LAB", "LAB"),
    ("fake: {name: \"${{ 'policy' }}\", runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", "fake", "${{ 'policy' }}"),
    ("fake: {name: \"po${{ 'licy' }}\", runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", "fake", "po${{ 'licy' }}"),
], ids=["id", "name", "name-case", "id-case", "expression", "expression-inside"])
def test_a_job_in_another_workflow_named_like_a_required_check_is_refused(repo, monkeypatch, jobs, jid, name):
    """A required check is matched by name across every workflow a pull request starts, so a job elsewhere called
    policy could post the check that stands for the unit test shards."""
    _other(repo, jobs)
    message = FAKE.format(jid=jid, file=OTHER, name=name)
    assert facts.run() == [message]
    _ruleset(monkeypatch, "policy", "lab")
    assert facts.check_ruleset() == [message]


def test_a_job_named_like_a_required_check_by_both_id_and_name_is_reported_once_per_name(repo):
    _other(repo, "policy: {name: lab, runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n")
    assert facts.run() == [FAKE.format(jid="policy", file=OTHER, name="policy"),
                           FAKE.format(jid="policy", file=OTHER, name="lab")]


def test_every_workflow_file_is_read_whatever_its_extension(repo):
    _other(repo, "policy: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", file=".github/workflows/other.yaml")
    assert facts.run() == [FAKE.format(jid="policy", file=".github/workflows/other.yaml", name="policy")]


def test_other_workflows_with_names_of_their_own_pass(repo):
    _other(repo, "check: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\nissue: {name: lab issue, steps: []}\n"
                 "unit-1: {steps: []}\n")
    assert facts.run() == []


def test_a_key_given_twice_in_another_workflow_is_refused(repo):
    _other(repo, "check: {steps: []}\ncheck: {name: policy, steps: []}\n")
    assert facts.run() == [f"{OTHER}: line 5: the key check is given twice in one mapping; GitHub and these checks"
                           " could read different values, so each key appears once"]


def test_the_real_workflows_name_no_required_check_outside_ci_yml():
    ci = facts.load_ci()
    assert facts.other_workflow_errors(ci) == []
    assert facts.ci_check_names(ci) == {"policy", "lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "repo-checks", "secrets", "workflow-audit"}


def test_another_workflow_these_checks_cannot_read_is_refused(repo):
    _other(repo, "check: {steps: []}\n")
    (repo / OTHER).write_text("on: [workflow_dispatch]\njobs: [\n")
    errors = facts.run()
    assert len(errors) == 1 and errors[0].startswith(f"{OTHER}: not a workflow these checks can read: ")


def test_a_required_name_written_with_capitals_in_ci_yml_is_matched_without_case(repo):
    # The required name is compared casefolded too, so `name: Lab` in ci.yml still keeps a job called lab out.
    _other(repo, "lab: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n")
    (repo / ".github/workflows/ci.yml").write_text(GATED.replace("  lab: {}\n", "  lab: {name: Lab}\n"))
    gitrepo.stage(repo, ".")
    assert facts.run() == [FAKE.format(jid="lab", file=OTHER, name="lab")]


def test_a_workflow_whose_name_ends_like_ci_yml_is_read(repo):
    # Only ci.yml itself is skipped, not any file whose name ends in ci.yml.
    _other(repo, "policy: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n", file=".github/workflows/other-ci.yml")
    assert facts.run() == [FAKE.format(jid="policy", file=".github/workflows/other-ci.yml", name="policy")]


@pytest.mark.parametrize("text", ["", "[]\n", "permissions: {}\non: push\n", "permissions: {}\non: push\njobs: [a]\n"])
def test_another_workflow_with_no_jobs_mapping_passes(repo, text):
    _other(repo, "check: {steps: []}\n")
    (repo / OTHER).write_text(text)
    assert facts.run() == []


def test_a_job_that_is_not_a_mapping_is_named_by_its_id(repo):
    _other(repo, "policy: x\ncheck: [y]\n")
    assert facts.run() == [FAKE.format(jid="policy", file=OTHER, name="policy")]


WRITES = ("{file}: {where} grants {what}; outside ci.yml no workflow or job may write checks or statuses, since a"
          " token that can could post a check under a required check's name")


@pytest.mark.parametrize("head, jobs, where, what", [
    ("permissions: write-all\n", "check: {steps: []}\n", "the workflow", "write-all"),
    ("permissions: {checks: write}\n", "check: {steps: []}\n", "the workflow", "checks: write"),
    ("permissions: {statuses: write}\n", "check: {steps: []}\n", "the workflow", "statuses: write"),
    ("", "check: {permissions: write-all, steps: []}\n", "the check job", "write-all"),
    ("", "check: {permissions: {contents: read, checks: write}, steps: []}\n", "the check job", "checks: write"),
    ("", "check: {permissions: {statuses: write}, steps: []}\n", "the check job", "statuses: write"),
    ("", "check: {permissions: {checks: Write}, steps: []}\n", "the check job", "checks: Write"),
    ("", "check: {permissions: odd, steps: []}\n", "the check job", "odd"),
    ("permissions: {Checks: write}\n", "check: {steps: []}\n", "the workflow", "Checks: write"),
    ("", "check: {permissions: {STATUSES: write}, steps: []}\n", "the check job", "STATUSES: write"),
], ids=["workflow-write-all", "workflow-checks", "workflow-statuses", "job-write-all", "job-checks", "job-statuses",
        "job-checks-capital", "job-unknown-string", "workflow-checks-key-case",
        "job-statuses-key-case"])
def test_another_workflow_that_can_write_checks_or_statuses_is_refused(repo, monkeypatch, head, jobs, where, what):
    # A token with checks: write posts a check run under any name, policy too, and statuses: write a commit status.
    _other(repo, jobs, head=head or "permissions: {}\n")
    message = WRITES.format(file=OTHER, where=where, what=what)
    assert facts.run() == [message]
    _ruleset(monkeypatch, "policy", "lab")
    assert facts.check_ruleset() == [message]


@pytest.mark.parametrize("head, jobs", [
    ("permissions: {}\n", "check: {steps: []}\n"),
    ("permissions: read-all\n", "check: {steps: []}\n"),
    ("permissions: {checks: read, statuses: none, contents: write, issues: write}\n", "check: {steps: []}\n"),
    ("", "check: {permissions: {checks: read, statuses: read, pull-requests: write}, steps: []}\n"),
    ("", "check: {permissions: {}, steps: []}\n"),
])
def test_another_workflow_that_only_reads_checks_and_statuses_passes(repo, head, jobs):
    _other(repo, jobs, head=head or "permissions: {}\n")
    assert facts.run() == []


NO_PERMISSIONS = ("{file}: the workflow sets no permissions, so a job that sets none of its own runs with the"
                  " repository's default token; every workflow sets permissions at its top, as ci.yml sets contents: read")


@pytest.mark.parametrize("head, jobs", [
    ("", "check: {steps: []}\n"),
    ("name: other\n", "check: {runs-on: ubuntu-latest, steps: [{run: 'true'}]}\n"),
    ("", "check: {permissions: {contents: read}, steps: []}\n"),
    ("permissions:\n", "check: {steps: []}\n"),
], ids=["no-key", "named-no-key", "only-the-job-sets-it", "empty-key"])
def test_another_workflow_with_no_permissions_is_refused(repo, monkeypatch, head, jobs):
    # Failed before its fix: a workflow with no permissions key passed, and its jobs took the
    # repository's default token, which these checks cannot see. A job that sets its own leaves the next job added
    # without them, so the key at the top is what counts.
    _other(repo, jobs, head=head)
    message = NO_PERMISSIONS.format(file=OTHER)
    assert facts.run() == [message]
    _ruleset(monkeypatch, "policy", "lab")
    assert facts.check_ruleset() == [message]


def test_ci_yml_with_no_permissions_is_refused(repo):
    # ci.yml is held by gate_errors to exactly contents: read, so a ci.yml with no key fails there.
    (repo / ".github/workflows/ci.yml").write_text(GATED.replace("permissions: {contents: read}\n", ""))
    gitrepo.stage(repo, ".")
    assert "ci.yml: the workflow's permissions are None; they are exactly contents: read" in facts.run()


def test_every_real_workflow_sets_permissions_at_its_top():
    files = sorted(facts.tracked.matching(REPO, facts.WORKFLOWS))
    assert ".github/workflows/tool-freshness.yml" in files and facts.CI_FILE in files
    for file in files:
        assert facts.yaml.safe_load((REPO / file).read_text(encoding="utf-8")).get("permissions") is not None, file


def test_a_pattern_is_passed_over_only_on_a_page_that_lacks_what_every_match_holds():
    held = facts._always_holds
    assert held(r"\b(two|three|\d+) fresh Sessions") == " fresh sessions"
    assert held(r"(?:with|has) the same (\w+) fields") == " the same "
    assert held(r"\b(\d+)[ -]day cooldown") == "day cooldown"
    # A part that may be absent, or that has another form, is never relied on.
    assert held(r"(\d+)(?: days)?") == held(r"(?:one|two) (?:cats|dogs)").strip() == held(r"(\d+)x*") == ""
    assert held(r"caf\u00e9 (\d+)") == "caf"
    # A pattern re refuses is left for the scan to run, and to refuse as before.
    assert held("(") == ""
    for pattern, page in ((r"(\d+) KiB", "12 kib"), (r"(\d+) sinks", "3 \u017fin\u212as"), (r"(\d+) IN", "4 \u0131n")):
        assert facts.re.search(pattern, page, facts.re.IGNORECASE)
        assert facts.FOLDS_TO_ASCII.search(page) or held(pattern) in page.lower()


def test_every_pattern_of_the_registry_finds_what_it_found_on_every_page():
    errors: list[str] = []
    patterns = [p for fact in facts.load(errors).values() for p in fact.get("untagged", [])]
    assert errors == [] and patterns
    for path in facts.prose_files():
        text = path.read_text(encoding="utf-8")
        plain = facts.strip_markers(text)[0]
        if not facts.FOLDS_TO_ASCII.search(plain):
            for pattern in patterns:
                if facts._always_holds(pattern) not in plain.lower():
                    assert not facts.re.search(pattern, plain, facts.re.IGNORECASE | facts.re.MULTILINE), (path, pattern)


@pytest.mark.parametrize("text", ["after 10", "after 1,200.5", "after 10\n", "x10", "v1.2.3-rc1", "(10", "ten", "10 ", "", "\n",
                                  "a\u0663", "\u00e910", "1\n2\n", "10\n\n", "-3", "..4", "a.b.c1"])
def test_the_value_before_a_marker_is_found_from_where_it_can_begin(text):
    for before in ("", "one 1 ", "9.", "9\n"):
        page = before + text + "<!--fact:ttl-->"
        end = page.index("<!--")
        for pattern in facts.VALUE_BEFORE.values():
            whole, near = pattern.search(page, 0, end), pattern.search(page, facts._value_from(page, end), end)
            assert (whole and whole.span()) == (near and near.span())
