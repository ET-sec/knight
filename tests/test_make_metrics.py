"""scripts/make_metrics.py writes METRICS.md from the golden run's metrics, and only from it.

METRICS.md is a projection of tests/fixtures/demo/golden-metrics.json: every number in it is a number the golden holds,
the prose is a fixed template, and the script imports the standard library alone and reads no clock, environment or
network, so one golden gives one set of bytes and the repo-checks job, which installs no runtime, can run it. These
tests hold the committed METRICS.md to the committed golden, each refusal of a golden the script cannot write, the
writing rules scripts/check_repo.py holds every Markdown file to, and the copies of names the script cannot import to
their sources.
"""

import ast
import hashlib
import importlib.util
import json
import re
import shutil
from pathlib import Path

import pytest

from knight import consult, demo, joust, metrics, parse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "make_metrics.py"


def load(name: str, path: Path):  # noqa: ANN201 - a module
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mm():  # noqa: ANN201 - the module under test
    return load("make_metrics_under_test", SCRIPT)


def tree(tmp_path: Path, mm, change=None) -> Path:  # noqa: ANN001 - the module and a change to the golden
    """A copy of the two files the script reads under `tmp_path`, the golden changed by `change` when given."""
    doc = json.loads(ROOT.joinpath(*mm.GOLDEN).read_bytes())
    if change is not None:
        change(doc)
    golden = tmp_path.joinpath(*mm.GOLDEN)
    golden.parent.mkdir(parents=True)
    golden.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
    key = tmp_path.joinpath(*mm.ANSWER_KEY)
    key.parent.mkdir(parents=True)
    shutil.copyfile(ROOT.joinpath(*mm.ANSWER_KEY), key)
    (tmp_path / mm.OUTPUT).parent.mkdir()
    return tmp_path


def numbers(text: str) -> list[str]:
    """The whole numbers in `text` outside its backquoted spans, which hold names and digests."""
    return re.findall(r"\b\d+\b", re.sub(r"`[^`]*`", "", text))


def test_build_writes_the_bytes_of_the_committed_metrics_md_from_the_committed_golden(mm):
    assert mm.build(ROOT).encode("utf-8") == (ROOT / mm.OUTPUT).read_bytes()
    assert mm.main(["--check"]) == 0


def test_every_number_in_the_output_comes_from_the_golden_and_changing_one_golden_number_changes_only_its_own_line(mm, tmp_path):
    base = mm.build(tree(tmp_path / "a", mm))
    doc = json.loads(ROOT.joinpath(*mm.GOLDEN).read_bytes())
    held = {str(v) for v in _leaves(doc) if type(v) is int}
    # The numbers in the prose are the golden's, the version and the SHA-256 name aside, which the template spells.
    assert set(numbers(base)) - held <= {"256"}, set(numbers(base)) - held

    def one_more(d: dict) -> None:
        d["findings"]["candidate"] += 1

    moved = mm.build(tree(tmp_path / "b", mm, one_more)).splitlines()
    differ = [(a, b) for a, b in zip(base.splitlines(), moved, strict=True) if a != b]
    assert differ == [(f"| Candidates | {doc['findings']['candidate']} |", f"| Candidates | {doc['findings']['candidate'] + 1} |")]


def _leaves(value):  # noqa: ANN001, ANN202 - any JSON value
    if isinstance(value, dict):
        return [leaf for v in value.values() for leaf in _leaves(v)]
    if isinstance(value, list):
        return [leaf for v in value for leaf in _leaves(v)]
    return [value]


def _schema(d: dict) -> None:
    d["schema"] = "knight.metrics/1"


def _unknown(d: dict) -> None:
    d["findings"]["CANARY"] = 1


def _float(d: dict) -> None:
    d["coverage"]["zap_rules"]["found"] = 2.5


def _negative(d: dict) -> None:
    d["findings"]["verified"] = -1


def _missing(d: dict) -> None:
    del d["joust"]


def _boolean(d: dict) -> None:
    d["findings"]["dropped"] = True


def _sum(d: dict) -> None:
    d["joust"]["steps"] += 1


def _calls(d: dict) -> None:
    d["model_use"]["advisor_calls"] += 1


def _relay_sum(d: dict) -> None:
    d["model_use"]["model_pipe"] = {"calls": 2, "models": [{"provider": "ollama", "model": "gemma4:e4b", "digest": "a" * 64, "calls": 1}]}


def _relay_key(d: dict) -> None:
    d["model_use"]["model_pipe"]["CANARY"] = 1


def _relay_row_key(d: dict) -> None:
    d["model_use"]["model_pipe"] = {"calls": 1, "models": [{"provider": "ollama", "model": "gemma4:e4b", "calls": 1}]}


def _relay_digest(d: dict) -> None:
    d["model_use"]["model_pipe"] = {"calls": 1, "models": [{"provider": "ollama", "model": "gemma4:e4b", "digest": "CANARY" + "a" * 58,
                                                            "calls": 1}]}


def _relay_float(d: dict) -> None:
    d["model_use"]["model_pipe"] = {"calls": 2.5, "models": []}


def _relay_list(d: dict) -> None:
    # Mutation of 5c7829f4 (make_metrics.py:165): with the list check gone, a relay block whose models is no list
    # stopped in a TypeError, not in the file's own fixed words.
    d["model_use"]["model_pipe"] = {"calls": 0, "models": None}


def _three_without_relay(d: dict) -> None:
    del d["model_use"]["model_pipe"]


def _two_with_relay(d: dict) -> None:
    d["schema"] = "knight.metrics/2"


def _hidden_name(d: dict) -> None:
    d["joust"]["hidden"]["tool_signature"]["unattributed"] = {"count": 1, "highest_priority": "Loud-CANARY"}


def _hidden_none(d: dict) -> None:
    d["joust"]["hidden"]["emulated"]["one_address"] = {"count": 2, "highest_priority": None}


def _hidden_zero(d: dict) -> None:
    d["joust"]["hidden"]["behavior"]["unattributed"] = {"count": 0, "highest_priority": "Critical"}


@pytest.mark.parametrize("change, said", [
    (_schema, "is not a knight.metrics/2 or knight.metrics/3 document"),
    (_unknown, "does not hold exactly the keys"),
    (_float, "is not a whole number"),
    (_negative, "is not a whole number"),
    (_missing, "does not hold exactly the keys"),
    (_boolean, "is not a whole number"),
    (_sum, "is not the sum of its counts"),
    (_calls, "is not the sum of its model rows"),
    (_relay_sum, "the golden's model relay call count is not the sum of its model rows"),
    (_relay_key, "does not hold exactly the keys"),
    (_relay_row_key, "does not hold exactly the keys"),
    (_relay_digest, "the golden's relay digest is not a SHA-256 digest"),
    (_relay_float, "is not a whole number"),
    (_relay_list, "the golden's model relay list is not a list"),
    (_three_without_relay, "does not hold exactly the keys"),
    (_two_with_relay, "does not hold exactly the keys"),
    (_hidden_name, "is not a Falco priority name, or none for a count of 0"),
    (_hidden_none, "is not a Falco priority name, or none for a count of 0"),
    (_hidden_zero, "is not a Falco priority name, or none for a count of 0"),
])
def test_a_golden_with_another_schema_an_unknown_key_a_float_a_negative_number_or_a_missing_key_is_refused_in_fixed_words(mm, tmp_path, change, said):
    with pytest.raises(mm.MetricsFileError, match=re.escape(said)) as caught:
        mm.build(tree(tmp_path, mm, change))
    assert "CANARY" not in str(caught.value) and "2.5" not in str(caught.value)


def test_a_golden_whose_answer_key_hash_differs_from_the_key_file_is_refused(mm, tmp_path):
    root = tree(tmp_path, mm)
    root.joinpath(*mm.ANSWER_KEY).write_bytes(root.joinpath(*mm.ANSWER_KEY).read_bytes() + b"# edited\n")
    with pytest.raises(mm.MetricsFileError, match="names an answer key other than lab/answer-key.yaml"):
        mm.build(root)


def test_the_generated_text_has_no_dash_banned_word_or_compliance_claim_by_the_repo_checkers_own_patterns(mm):
    check = load("check_repo_for_metrics", ROOT / "scripts" / "check_repo.py")
    text = mm.build(ROOT)
    for line in text.splitlines():
        assert not check.DASHES.search(line), line
        assert not check.BANNED.search(line), line
        assert not check.CLAIMS.search(line), line


def test_the_generated_text_names_no_port_address_finding_id_or_path(mm):
    text = mm.build(ROOT)
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)
    assert not re.search(r"\bF-[0-9a-f]{6,}", text) and "port 3000" not in text and ":3000" not in text
    assert "/home/" not in text and "/Users/" not in text and "juice-shop" not in text


def test_the_joust_section_says_the_alerts_come_from_the_bundled_hand_written_file(mm):
    text = mm.build(ROOT)
    assert f"`demo/{demo.ALERTS}`, a hand-written file in the shape of Falco's output" in text and "no live sensor" in text
    assert (ROOT / "demo" / demo.ALERTS).is_file()


def test_the_model_use_section_states_zero_advisor_calls_and_no_cost_for_the_golden_run(mm, tmp_path):
    text = mm.build(ROOT)
    assert "The run made no advisor call, so this file names no model." in text
    assert "no cost, no token count and no advisor evaluation result" in text
    assert not re.search(r"\$\s*\d|\busd\b|\btokens?: \d", text, re.IGNORECASE)

    def used(d: dict) -> None:
        d["model_use"] = {"advisor_calls": 3, "models": [{"provider": "ollama", "model": "gemma4:e4b", "calls": 3}],
                          "model_pipe": {"calls": 0, "models": []}}

    assert "| `ollama` | `gemma4:e4b` | 3 |" in mm.build(tree(tmp_path, mm, used))


def test_a_metrics_3_golden_states_its_model_relay_count_and_a_metrics_2_golden_still_writes(mm, tmp_path):
    # knight.metrics/3 adds the model relay's calls for a tool to the model use block, and the file states
    # their count under the advisor's. A knight.metrics/2 golden, with no relay block, still writes, and says nothing of
    # a relay it did not count.
    assert mm.read(ROOT)["schema"] == "knight.metrics/3"
    assert "The run made no model relay call for a tool." in mm.build(ROOT).splitlines()

    def two(d: dict) -> None:
        d["schema"] = "knight.metrics/2"
        del d["model_use"]["model_pipe"]

    old = mm.build(tree(tmp_path / "two", mm, two))
    assert "relay" not in old and "The run made no advisor call, so this file names no model." in old

    def relayed(d: dict) -> None:
        d["model_use"]["model_pipe"] = {"calls": 3, "models": [{"provider": "ollama", "model": "gemma4:e4b", "digest": "a" * 64, "calls": 3}]}

    lines = mm.build(tree(tmp_path / "three", mm, relayed)).splitlines()
    assert "The run made 3 model relay calls for a tool." in lines
    assert "| Provider | Model | Digest | Calls |" in lines and f"| `ollama` | `gemma4:e4b` | `{'a' * 64}` | 3 |" in lines
    # The closing sentence once said "the golden run calls no model" under a table of the calls it
    # made. It says so only when neither count holds a call. Failed before: the sentence stood under the relay table.
    text = "\n".join(lines)
    assert "calls no model" not in text and "Knight ships no model price" in text
    assert "the golden run calls no model" in mm.build(ROOT) and "the golden run calls no model" in old

    def advised(d: dict) -> None:
        d["model_use"]["advisor_calls"] = 1
        d["model_use"]["models"] = [{"provider": "ollama", "model": "gemma4:e4b", "calls": 1}]

    assert "calls no model" not in mm.build(tree(tmp_path / "advised", mm, advised))
    # A key check once named knight.metrics/3 for a knight.metrics/2 golden; it names no one version now.
    def short(d: dict) -> None:
        d["schema"] = "knight.metrics/2"

    with pytest.raises(mm.MetricsFileError) as refused:
        mm.read(tree(tmp_path / "short", mm, short))
    assert "knight.metrics/3" not in str(refused.value) and "the keys a document of its schema gives it" in str(refused.value)


def test_the_labels_for_statuses_and_fidelities_have_exactly_the_keys_of_joust(mm):
    assert tuple(mm.STATUS_LABELS) == joust.STATUSES
    assert tuple(mm.FIDELITY_LABELS) == joust.FIDELITIES
    assert tuple(mm.HIDDEN_LABELS) == ("shared", *metrics.HIDDEN)


def test_the_script_imports_only_the_standard_library_and_reads_no_clock_or_environment(mm):
    module = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(module) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(module) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported == {"__future__", "argparse", "hashlib", "json", "pathlib", "re", "sys"}
    names = {node.attr for node in ast.walk(module) if isinstance(node, ast.Attribute)} | {
        node.id for node in ast.walk(module) if isinstance(node, ast.Name)}
    assert not names & {"environ", "getenv", "time", "datetime", "now", "today", "urlopen", "socket"}


def test_main_writes_only_metrics_md_and_check_mode_writes_nothing_and_exits_1_on_a_difference(mm, tmp_path, capsys):
    root = tree(tmp_path, mm)
    before = sorted(p.relative_to(root) for p in root.rglob("*"))
    assert mm.main(["--check"], root=root) == 1
    assert "differs from what the golden gives; run python scripts/make_metrics.py" in capsys.readouterr().err
    assert sorted(p.relative_to(root) for p in root.rglob("*")) == before
    assert mm.main([], root=root) == 0
    assert sorted(p.relative_to(root) for p in root.rglob("*")) == sorted([*before, Path(mm.OUTPUT)])
    assert (root / mm.OUTPUT).read_bytes() == mm.build(root).encode("utf-8")
    assert (root / mm.OUTPUT).read_bytes().endswith(b"\n") and b"\r" not in (root / mm.OUTPUT).read_bytes()
    assert mm.main(["--check"], root=root) == 0
    (root / mm.OUTPUT).write_text(mm.build(root).replace("| Verified | 10 |", "| Verified | 11 |"))
    assert mm.main(["--check"], root=root) == 1


def test_the_script_constants_equal_metrics_schema_and_the_demo_answer_key_path(mm):
    assert mm.SCHEMA == metrics.SCHEMA
    assert mm.ANSWER_KEY == demo.ANSWER_KEY
    assert mm.ALERTS == demo.ALERTS
    assert mm.PRIORITIES == parse.FALCO_PRIORITIES
    assert mm.GOLDEN[-1] == "golden-metrics.json" and ROOT.joinpath(*mm.GOLDEN).is_file()
    assert hashlib.sha256(ROOT.joinpath(*mm.ANSWER_KEY).read_bytes()).hexdigest() == mm.read(ROOT)["answer_key"]["sha256"]


def test_a_golden_count_that_is_not_its_list_is_refused(mm, tmp_path):
    def off(d: dict) -> None:
        d["false_positives"]["ports"]["count"] = 1

    with pytest.raises(mm.MetricsFileError, match="does not count its list"):
        mm.build(tree(tmp_path, mm, off))


def _distinct(d: dict) -> None:
    """Every whole number of the golden a value of its own, the sums kept: so each line or cell that prints one shows
    which. The false positive lists hold canary ids, which the file must never print."""
    d["chain_head"]["seq"] = 1001
    d["answer_key"]["version"] = 77
    d["findings"] = {"verified": 101, "dropped": 102, "candidate": 103}
    d["false_positives"] = {"findings": {"count": 4, "ids": ["F-CANARY01", "F-CANARY02", "F-CANARY03", "F-CANARY04"]},
                            "ports": {"count": 5, "ids": [f"service:CANARY:{n}/tcp" for n in range(9, 14)]}}
    d["coverage"] = {"open_services": {"found": 106, "expected": 107}, "zap_rules": {"found": 108, "expected": 109}}
    d["joust"]["by_fidelity"] = {fidelity: dict(zip(joust.STATUSES, range(121 + 10 * i, 124 + 10 * i), strict=True))
                                 for i, fidelity in enumerate(joust.FIDELITIES)}
    d["joust"]["steps"] = sum(sum(counts.values()) for counts in d["joust"]["by_fidelity"].values())
    d["joust"]["hidden"] = {fidelity: {"shared": 151 + 10 * i, "unattributed": {"count": 152 + 10 * i, "highest_priority": highest},
                                       "one_address": {"count": 153 + 10 * i, "highest_priority": other}}
                            for i, (fidelity, highest, other) in enumerate(zip(joust.FIDELITIES, ("Critical", "Error", "Alert"),
                                                                               ("Notice", "Debug", "Emergency"), strict=True))}
    d["model_use"] = {"advisor_calls": 33, "models": [{"provider": "anthropic", "model": "claude-opus-5-5", "calls": 11},
                                                      {"provider": "ollama", "model": "gemma4:e4b", "calls": 22}],
                      "model_pipe": {"calls": 99, "models": [{"provider": "ollama", "model": "gemma4:e4b", "digest": "d" * 64, "calls": 44},
                                                             {"provider": "ollama", "model": "qwen3:8b", "digest": "e" * 64, "calls": 55}]}}


def test_each_golden_number_prints_on_its_own_labelled_line_or_cell_and_no_listed_id_is_printed(mm, tmp_path):
    # Each number's place under its label was held only by the committed METRICS.md, which the script
    # writes itself, so reversed status columns or a row printing another row's count passed once the file was rewritten.
    text = mm.build(tree(tmp_path, mm, _distinct))
    lines = text.splitlines()
    for line in ("| Verified | 101 |", "| Dropped | 102 |", "| Candidates | 103 |",
                 "| Findings whose rule or origin the answer key does not list | 4 |",
                 "| Open services on a host, port or protocol the answer key does not list | 5 |",
                 "| Open services | 106 | 107 |", "| Zed Attack Proxy (ZAP) baseline rules | 108 | 109 |",
                 "| `tool_signature`, the real tool's own traffic | 121 | 122 | 123 |",
                 "| `behavior`, a behavior made to look like the tool's | 131 | 132 | 133 |",
                 "| `emulated`, an emulation of the technique | 141 | 142 | 143 |",
                 "| `anthropic` | `claude-opus-5-5` | 11 |", "| `ollama` | `gemma4:e4b` | 22 |",
                 f"| `ollama` | `gemma4:e4b` | `{'d' * 64}` | 44 |", f"| `ollama` | `qwen3:8b` | `{'e' * 64}` | 55 |",
                 "| `tool_signature`, the real tool's own traffic | 151 | 152 | Critical | 153 | Notice |",
                 "| `behavior`, a behavior made to look like the tool's | 161 | 162 | Error | 163 | Debug |",
                 "| `emulated`, an emulation of the technique | 171 | 172 | Alert | 173 | Emergency |"):
        assert line in lines, line
    assert "| Fidelity | `alerted` | `logged_silent` | `invisible` |" in lines
    assert "| Fidelity | `shared` | `unattributed` | highest | `one_address` | highest |" in lines
    assert "up to entry 1001," in text and "version 77," in text
    assert f"The Joust judged {121 + 122 + 123 + 131 + 132 + 133 + 141 + 142 + 143} steps of the run." in text
    assert "The run made 33 advisor calls." in text and "The run made 99 model relay calls for a tool." in text
    # Counts only: the golden's id lists never reach the file.
    assert "CANARY" not in text


def _one_each(d: dict) -> None:
    """One step and one advisor call: the file's singular wording."""
    d["joust"]["by_fidelity"] = {fidelity: dict.fromkeys(joust.STATUSES, 0) for fidelity in joust.FIDELITIES}
    d["joust"]["by_fidelity"]["tool_signature"]["invisible"] = 1
    d["joust"]["steps"] = 1
    d["joust"]["hidden"] = {fidelity: {"shared": 0, "unattributed": {"count": 0, "highest_priority": None},
                                       "one_address": {"count": 0, "highest_priority": None}} for fidelity in joust.FIDELITIES}
    d["joust"]["hidden"]["tool_signature"]["unattributed"] = {"count": 1, "highest_priority": "Warning"}
    d["model_use"] = {"advisor_calls": 1, "models": [{"provider": "ollama", "model": "gemma4:e4b", "calls": 1}],
                      "model_pipe": {"calls": 1, "models": [{"provider": "ollama", "model": "gemma4:e4b", "digest": "a" * 64, "calls": 1}]}}


@pytest.mark.parametrize("change", [None, _distinct, _one_each])
def test_every_wording_the_script_can_write_has_no_dash_banned_word_or_compliance_claim(mm, tmp_path, change):
    # The writing rules ran only over the committed golden's text, the one with no advisor call and
    # many steps, so the wording for advisor calls and for one step went unchecked until a golden held them.
    check = load("check_repo_for_metrics_wording", ROOT / "scripts" / "check_repo.py")
    text = mm.build(tree(tmp_path, mm, change))
    if change is _one_each:
        assert "The Joust judged 1 step of the run." in text and "The run made 1 advisor call." in text
        assert "The run made 1 model relay call for a tool." in text
        assert "| `tool_signature`, the real tool's own traffic | 0 | 1 | Warning | 0 | none |" in text.splitlines()
    for line in text.splitlines():
        assert not check.DASHES.search(line), line
        assert not check.BANNED.search(line), line
        assert not check.CLAIMS.search(line), line


@pytest.mark.parametrize("where, value", [("engagement", "lab|CANARY"), ("provider", "o`CANARY"), ("model", "m\nCANARY"),
                                          ("model", "C" * 129), ("provider", ""), ("relay provider", "o|CANARY"),
                                          ("relay model", "m`CANARY")])
def test_an_engagement_provider_or_model_name_outside_the_name_pattern_is_refused_in_fixed_words(mm, tmp_path, where, value):
    # These names print into the file's backquotes and table cells and were held only to be text.
    def bent(d: dict) -> None:
        _distinct(d)
        if where == "engagement":
            d["engagement"] = value
        elif where.startswith("relay "):
            d["model_use"]["model_pipe"]["models"][0][where.removeprefix("relay ")] = value
        else:
            d["model_use"]["models"][0][where] = value

    with pytest.raises(mm.MetricsFileError, match=re.escape(f"the golden's {where} is not a short name")) as caught:
        mm.build(tree(tmp_path, mm, bent))
    assert "CANARY" not in str(caught.value)


def test_the_script_name_pattern_is_metrics_name_and_takes_every_model_and_provider_consult_takes(mm):
    assert mm.NAME.pattern == metrics.NAME.pattern and mm.NAME.flags == metrics.NAME.flags
    # consult.MODEL_ID is a first character from one class, then up to 127 from another; NAME is one class of 1 to 128.
    # So NAME takes every model id consult takes exactly when each character either class of MODEL_ID takes is one NAME
    # takes, which every code point below U+3000 checks at the first place and at a later one.
    assert consult.MODEL_ID.pattern == r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}"
    for code in range(0x3000):
        c = chr(code)
        if consult.MODEL_ID.fullmatch(c):
            assert metrics.NAME.fullmatch(c), repr(c)
        if consult.MODEL_ID.fullmatch("a" + c):
            assert metrics.NAME.fullmatch("a" + c), repr(c)
    assert metrics.NAME.fullmatch("a" * 128) and consult.MODEL_ID.fullmatch("a" * 128)
    assert not consult.MODEL_ID.fullmatch("a" * 129)
    assert all(metrics.NAME.fullmatch(provider) for provider in consult.PROVIDERS)
