"""scripts/locked_policy.py and scripts/check_repo.py check_locked_policy: a locked policy test and the rule it covers
never change in the same pull request (decision 0003).

policy/locked.txt pairs each locked test with the rule it covers, both named by package and name, with an anchor when
one block of a rule with many is meant. The static check in check_repo.py holds the list to its format and to the
tests and rules that exist. The diff check, scripts/locked_policy.py --since <ref>, compares the merge base of that
reference and HEAD with HEAD: it fails when both units of a pair changed, when a pair is removed or changed while
another file under policy/ changes, and when the list is deleted. Adding a pair is free, and a merge base with no
list passes.

The tests below run the pure functions over {path: text} maps, and the git reader and the command line in temporary
repositories with real commits, each made with a documentation identity and no hooks. Only the tests that say so read
the real tree.
"""

import argparse
import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import gitrepo
from lockedsteps import RUNTIME_STEP, SINCE_STEP
from opabin import needs_opa

REPO = Path(__file__).resolve().parents[1]


def _load(name: str, file: str):
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def locked():
    return _load("locked_policy_under_test", "locked_policy.py")


# The module as collection loads it, for the parameters that come from its own lists.
LOCKED = _load("locked_policy_for_parameters", "locked_policy.py")


GATE = """\
# The gate, cut short for these tests.
package knight.gate

import rego.v1

default allow := false

allow if {
\tnot halted
}

# The kill switch trips on anything but false.
halted if not scope_running

scope_running if data.scope.halted == false

deny contains "engagement halted by kill switch" if halted

deny contains msg if {
\tnot scope_running
\tmsg := sprintf("scope %v is not running", [1])
}
"""

TESTS = """\
package knight.gate_test

import data.knight.gate
import rego.v1

test_halted_denies if {
\tnot gate.allow with data.scope as {"halted": true}
}

test_reason_halted if "engagement halted by kill switch" in gate.deny with data.scope as {"halted": true}

scope := {"halted": false}
"""

HEADER = "# Locked policy tests, for these tests.\n\n"
PAIR_RULE = "knight.gate_test.test_halted_denies | knight.gate.halted"
PAIR_DENY = "knight.gate_test.test_reason_halted | knight.gate.deny | engagement halted by kill switch"
LIST = f"{HEADER}{PAIR_RULE}\n{PAIR_DENY}\n"
# The line of src/knight/gate.py that names the files the gate loads, which every check reads as text.
GATE_MODULE = {"src/knight/gate.py": 'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\n'}


def files(**changes: str | None) -> dict[str, str]:
    """The two policy files, with each change keyed by its path's base name without .rego: a text, or None to drop."""
    have = {"policy/gate.rego": GATE, "policy/gate_test.rego": TESTS}
    for key, text in changes.items():
        path = f"policy/{key}.rego"
        if text is None:
            have.pop(path, None)
        else:
            have[path] = text
    return have


def snap(locked, rego: dict[str, str] | None = None, listed: str | None = LIST):
    return locked.Snapshot(dict(files() if rego is None else rego), listed)


RULE_CHANGED = GATE.replace("halted if not scope_running", "halted if not scope_running == true")
TEST_CHANGED = TESTS.replace("not gate.allow with", "not gate.allow with input as {} with")
REASON_TEST_CHANGED = TESTS.replace('"halted": true}\n\nscope', '"halted": "yes"}\n\nscope')


# --- the block scanner -------------------------------------------------------------------------------------------

SHAPES = """\
package knight.shapes

import rego.v1

# A comment before the default.
default allow := false

A(i, s) := r if {
\tr := i
} else := s

names := [
\t"one",
\t"two",
]

# Between rules.

f(x) := 1 if {
\tx == 1
} else := 2 if {
\tx == 2
} else := 3

test_shapes if A(1, 2) == 1
"""


def test_a_rego_file_is_cut_into_blocks_at_its_column_zero_heads(locked):
    package, blocks = locked.rego_blocks("policy/shapes.rego", SHAPES)
    assert package == "knight.shapes"
    assert [(b.name, b.line) for b in blocks] == [("allow", 6), ("A", 8), ("names", 12), ("f", 19), ("test_shapes", 25)]
    by_name = {b.name: b for b in blocks}
    assert by_name["allow"].text == "default allow := false"
    assert by_name["A"].text == "A(i, s) := r if {\n\tr := i\n} else := s"
    assert by_name["names"].text == 'names := [\n\t"one",\n\t"two",\n]'
    assert by_name["f"].text == "f(x) := 1 if {\n\tx == 1\n} else := 2 if {\n\tx == 2\n} else := 3"
    assert all(b.path == "policy/shapes.rego" for b in blocks)
    _, gate = locked.rego_blocks("policy/gate.rego", GATE)
    assert [b.name for b in gate] == ["allow", "allow", "halted", "scope_running", "deny", "deny"]
    assert [b.many for b in gate] == [False, False, False, False, True, True]


@pytest.mark.parametrize("line", ['"deny" := 1', "foo-bar := 1", "+x := 1", "else := 2", "1 := x", "some x in y"])
def test_a_column_zero_line_no_block_can_own_is_refused(locked, line):
    text = f"package knight.gate\n\nallow if {{\n\ttrue\n}}\n{line}\n"
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", text)
    assert str(err.value).startswith("policy/gate.rego:6: ")


# Rego reads spaces and line ends as one, so a rule may start anywhere at the top level. Each shape adds a body of
# halted, a locked rule, or takes its only body away, where a cut at column zero would file the text under the block
# before it: an indented head, a head after a closer, a second rule on one line, and a line that ends inside an
# expression, which makes the next head part of it. OPA 1.22 loads each of the first four with halted true at all times.
HIDDEN = {
    "an indented head after a block": (
        GATE.replace("default allow := false\n", "default allow := false\n\thalted if true\n"), 7),
    "a head after the closer of a block": (GATE.replace("\tnot halted\n}\n", "\tnot halted\n} halted if true\n"), 10),
    "a second rule on one line": (
        GATE.replace("scope_running if data.scope.halted == false\n",
                     "scope_running if data.scope.halted == false halted if true\n"), 15),
    "a rule after a one-line body": (
        GATE.replace("default allow := false\n", "default allow := false\n\nextra if { true } halted if true\n"), 8),
    "a line that ends inside an expression": (
        GATE.replace("halted if not scope_running\n", "extra := 1 ==\nhalted if not scope_running\n"), 13),
}


@pytest.mark.parametrize("shape", list(HIDDEN))
def test_an_indented_head_a_head_after_a_closer_and_a_second_rule_on_a_line_are_refused(locked, shape):
    gate, line = HIDDEN[shape]
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", gate)
    assert str(err.value).startswith(f"policy/gate.rego:{line}: ")
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=gate, gate_test=TEST_CHANGED)))
    assert found and found[0].startswith(f"policy/gate.rego:{line}: "), found


@pytest.mark.parametrize(("text", "line"), [
    pytest.param("package knight.gate\n\nallow if true\n}\n", 4, id="a closer no line opened"),
    pytest.param("package knight.gate\n\nx := [1)\n", 3, id="a closer of the wrong kind"),
    pytest.param("package knight.gate\n\nallow if {\n\ttrue\n}}\n", 5, id="one closer too many"),
    pytest.param("package knight.gate\n\nallow if {\n\ttrue\n", 3, id="a bracket never closed"),
    pytest.param("package knight.gate\n\nallow if {\nhalted\n}\n", 4, id="a column-zero line inside a bracket"),
    pytest.param("package knight.gate\n\nf(x) := 1 if {\n\tx\n} else := 2 halted if true\n", 5,
                 id="a rule after an else"),
    pytest.param("package knight.gate\n\nx := [\n\t1,\n] halted := 2\n", 5, id="a rule after the closer of a block"),
    pytest.param("package knight.gate\n\nx := 1 y := 2\n", 3, id="two values on one line"),
    pytest.param("package knight.gate\n\nx := 1 default y := 2\n", 3, id="a default after a value"),
    pytest.param("package knight.gate\n\nx := 1 if\n\ttrue\n", 3, id="a head that ends on if"),
    pytest.param("package knight.gate\n\nx := y with input as\nhalted if true\n", 3, id="a head that ends on as"),
])
def test_a_bracket_or_statement_the_cut_cannot_follow_is_refused(locked, text, line):
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", text)
    assert str(err.value).startswith(f"policy/gate.rego:{line}: ")


def test_brackets_strings_calls_and_else_chains_keep_one_rule_a_line(locked):
    text = ('package knight.shapes\n\np[x] := 1 if {\n\tsome x in ["a"]\n}\n\nf(x) := y if y := x\n\n'
            "g(x) := 1 if { x == 1 } else := 2\n\nh := {\"a\": [1, 2]}[\"a\"]\n\n"
            "xs := [x |\n\tsome x in [1, 2]\n\tx > 1\n]\n\n"
            'deny contains msg if {\n\tmsg := "}"\n\tcontains(msg, "{")\n}\n\n'
            'ok if input.x in {"a", "b"} with input as {"x": "a"}\n\n'
            "k(x) := 1 if {\n\tx == 1\n} else := 2 if {\n\tx == 2\n} else := -3\n\n"
            "counted := count({1 |\n\ttrue\n}) == 1\n")
    _, blocks = locked.rego_blocks("policy/shapes.rego", text)
    assert [b.name for b in blocks] == ["p", "f", "g", "h", "xs", "deny", "ok", "k", "counted"]


@pytest.mark.parametrize(("line", "ok"), [
    ("import rego.v1", True),
    ("import data.knight.gate", True),
    ("import data.knight.gate_test as g", True),
    ('import data.knight["gate"].scope', True),
    ("import input.scope # a note", True),
    ("import future.keywords.in", True),
    ("import rego.v1 halted if true", False),
    ("import data.knight.gate as g halted := 1", False),
    ("import data.knight.gate as", False),
    ("import knight.gate", False),
    ("import data.knight.gate.", False),
])
def test_an_import_line_is_held_to_the_whole_import_grammar(locked, line, ok):
    text = f"package knight.gate\n\n{line}\n\nallow if true\n"
    if ok:
        assert [b.name for b in locked.rego_blocks("policy/gate.rego", text)[1]] == ["allow"]
        return
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", text)
    assert str(err.value).startswith("policy/gate.rego:3: ")


def test_a_rule_after_the_import_path_is_a_finding(locked):
    # OPA 1.22 reads the line as the import and a second body of halted, which is then true at all times.
    gate = GATE.replace("import rego.v1\n", "import rego.v1 halted if true\n")
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=gate, gate_test=TEST_CHANGED)))
    assert found and found[0].startswith("policy/gate.rego:4: "), found


@pytest.mark.parametrize(("text", "line"), [
    ("package knight.gate\n\nallow if true\n\npackage knight.other\n", 5),
    ("allow if true\n\npackage knight.gate\n", 1),
    ("# a comment\n\tx := 1\npackage knight.gate\n", 2),
    ("package knight.gate\n\nallow if regex.match(`^a$`, input.x)\n\nok if regex.match(`^a\n", 5),
    ("package knight.gate\n\nimport rego.v1\n\tx := 1\n", 4),
])
def test_a_second_package_line_a_block_before_the_package_and_an_odd_backtick_line_are_refused(locked, text, line):
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", text)
    assert str(err.value).startswith(f"policy/gate.rego:{line}: ")


# A raw string opened on one line runs on until a backtick closes it, so every line between is text to OPA. Each
# shape below hides a deny block inside one: a backtick in a double-quoted string evens the count on the opening line,
# and the closing backtick sits on a comment line or beside one inside a string.
RAW_NOTE = GATE.replace('deny contains "engagement halted by kill switch" if halted\n',
                        'note := ["`", `\ndeny contains "engagement halted by kill switch" if halted\n# `]\n')
RAW_COPY = GATE.replace('deny contains "engagement halted by kill switch" if halted\n',
                        'zz := ["`", `\ndeny contains "engagement halted by kill switch" if halted\na := 1`, "`"]\n')


@pytest.mark.parametrize(("text", "line"), [
    pytest.param(RAW_NOTE, 17, id="a raw string closed on a comment line"),
    pytest.param(RAW_COPY, 17, id="a raw string closed beside a backtick in a string"),
    pytest.param('package knight.gate\n\nx := "abc\n', 3, id="an open double-quoted string"),
    pytest.param('package knight.gate\n\nx := "abc\\"\n', 3, id="an escaped quote at the end"),
    pytest.param('package knight.gate\n\nallow if {\n\tx := "a\n}\n', 4, id="an open string in a body"),
    pytest.param("package knight.gate\n\nallow if {\n\tregex.match(`^a\n}\n", 4, id="an open raw string in a body"),
])
def test_a_line_that_ends_inside_a_raw_or_double_quoted_string_is_refused(locked, text, line):
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", text)
    assert str(err.value).startswith(f"policy/gate.rego:{line}: ")
    assert "string" in str(err.value)


@pytest.mark.parametrize("gate", [pytest.param(RAW_NOTE, id="closed on a comment line"),
                                  pytest.param(RAW_COPY, id="closed beside a backtick in a string")])
def test_a_raw_string_that_swallows_a_locked_block_is_a_finding(locked, gate):
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=gate, gate_test=REASON_TEST_CHANGED)))
    assert found and found[0].startswith("policy/gate.rego:17: ends inside a raw string"), found


# A rule file the cut refuses, with an open raw string on the line after the last of GATE, and no locked test changed.
UNCUT = GATE + "\nbad if regex.match(`^a, input.x)\n"
UNCUT_LINE = GATE.count("\n") + 2


def test_a_head_file_the_cut_refuses_is_the_one_finding_when_no_locked_test_changed(locked):
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=UNCUT)))
    assert len(found) == 1, found
    assert found[0].startswith(f"policy/gate.rego:{UNCUT_LINE}: ends inside a raw string"), found
    assert not found[0].endswith("(at the merge base)"), found


def test_a_merge_base_file_the_cut_refuses_is_a_finding_marked_at_the_merge_base(locked):
    found = locked.diff_errors(snap(locked, files(gate=UNCUT)), snap(locked))
    assert len(found) == 1, found
    assert found[0].startswith(f"policy/gate.rego:{UNCUT_LINE}: ends inside a raw string"), found
    assert found[0].endswith(" (at the merge base)"), found


def test_a_backtick_or_hash_inside_a_string_or_a_trailing_comment_is_text(locked):
    text = ('package knight.gate\n\nx := "`"\n\ny := "a\\"`#b"\n\nz := `a"#b`\n\nw := 1 # see `y\n\n'
            'allow if {\n\tregex.match(`^"`, input.x) # `\n\t# a comment ` with a backtick\n}\n')
    _, blocks = locked.rego_blocks("policy/gate.rego", text)
    assert [(b.name, b.line) for b in blocks] == [("x", 3), ("y", 5), ("z", 7), ("w", 9), ("allow", 11)]
    assert blocks[4].text == 'allow if {\n\tregex.match(`^"`, input.x) # `\n}'


def test_comment_blank_and_trailing_space_changes_do_not_change_a_block(locked):
    _, before = locked.rego_blocks("policy/gate.rego", GATE)
    quiet = (GATE.replace("allow if {\n", "allow if {\n\t# a new comment\n\n")
             .replace("halted if not scope_running\n", "halted if not scope_running   \n\n\n")
             .replace("# The kill switch trips on anything but false.", "# Reworded."))
    _, after = locked.rego_blocks("policy/gate.rego", quiet)
    assert [b.text for b in after] == [b.text for b in before]


@pytest.mark.parametrize(("old", "new"), [
    ("\tnot halted\n", "    not halted\n"),
    ("halted if not scope_running", "halted if  not scope_running"),
    ('"engagement halted by kill switch"', '"engagement halted"'),
    ("\tnot scope_running\n\tmsg", "\tmsg"),
    ("scope %v is not", "scope %v isn't"),
    ("[1])\n}", "[1]) # a trailing comment\n}"),
])
def test_every_other_text_change_does_(locked, old, new):
    assert old in GATE
    _, before = locked.rego_blocks("policy/gate.rego", GATE)
    _, after = locked.rego_blocks("policy/gate.rego", GATE.replace(old, new, 1))
    assert [b.text for b in after] != [b.text for b in before]


def test_the_real_policy_files_all_cut_into_blocks_and_the_test_blocks_equal_the_policy_tests_fact(locked):
    # Reads the real tree.
    facts = _load("facts_for_locked_policy", "facts.py")
    tests = 0
    for path in sorted((REPO / "policy").rglob("*.rego")):
        name = path.relative_to(REPO).as_posix()
        package, blocks = locked.rego_blocks(name, path.read_text(encoding="utf-8"))
        assert package.startswith("knight."), name
        if path.name.endswith("_test.rego") and path.parent == REPO / "policy":
            tests += sum(1 for b in blocks if b.name.startswith("test_"))
    assert tests == facts.count("policy_tests") > 0


# --- the list ------------------------------------------------------------------------------------------------------

def test_the_committed_list_names_only_tests_and_rules_that_exist(locked):
    # Reads the real tree.
    rego = {p.relative_to(REPO).as_posix(): p.read_text(encoding="utf-8") for p in (REPO / "policy").rglob("*.rego")}
    text = (REPO / "policy/locked.txt").read_text(encoding="ascii")
    pairs, findings = locked.read_pairs(text)
    assert findings == []
    assert len(pairs) == sum(1 for line in text.splitlines() if line.strip() and not line.startswith("#")) > 0
    assert locked.static_errors(rego, text) == []


THROUGH = ("knight.gate.checks_but_approval", "knight.gate.allow")


def test_each_test_locked_with_a_rule_checks_but_approval_reads_is_locked_with_checks_but_approval_and_allow(locked):
    # Reads the real tree. A pair on a rule such as halted holds only that rule, so a pull request could drop the line
    # `not halted` from checks_but_approval, or checks_but_approval from allow, and rewrite the locked test with it.
    _, blocks = locked.rego_blocks("policy/gate.rego", (REPO / "policy/gate.rego").read_text(encoding="utf-8"))
    body = "\n".join(b.text.partition(" if ")[2] for b in blocks if b.name == "checks_but_approval")
    reads = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body))
    pairs, findings = locked.read_pairs((REPO / "policy/locked.txt").read_text(encoding="ascii"))
    assert findings == []
    held = {(p.test, p.rule) for p in pairs}
    tests = sorted({p.test for p in pairs
                    if p.rule not in THROUGH and p.rule.startswith("knight.gate.")
                    and p.rule.removeprefix("knight.gate.") in reads})
    assert tests
    assert [(t, r) for t in tests for r in THROUGH if (t, r) not in held] == []


def test_each_test_locked_with_a_rule_universal_checks_reads_is_locked_with_universal_checks_too(locked):
    # Reads the real tree. checks_but_approval and osint_checks read the ten checks every allow path needs through
    # universal_checks (milestone M6), so `not halted` sits there and no longer in checks_but_approval's own text. A
    # pair on halted alone would let a pull request drop `not halted` from universal_checks and rewrite the locked
    # test with it, as the test above guards for checks_but_approval: each such test is locked with universal_checks.
    _, blocks = locked.rego_blocks("policy/gate.rego", (REPO / "policy/gate.rego").read_text(encoding="utf-8"))
    body = "\n".join(b.text.partition(" if ")[2] for b in blocks if b.name == "universal_checks")
    reads = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body))
    pairs, findings = locked.read_pairs((REPO / "policy/locked.txt").read_text(encoding="ascii"))
    assert findings == []
    held = {(p.test, p.rule) for p in pairs}
    tests = sorted({p.test for p in pairs if p.rule.startswith("knight.gate.") and p.rule.removeprefix("knight.gate.") in reads})
    assert tests
    assert [t for t in tests if (t, "knight.gate.universal_checks") not in held] == []


def _many_pairs(n: int) -> str:
    return "".join(f"knight.gate_test.test_{i:03d} | knight.gate.halted\n" for i in range(n))


NO_PAIR = "policy/locked.txt: holds no pair; it lists each locked policy test with the rule it covers"
# Each fault: the list's text, the exact findings, with {FORMAT} for the format the messages give, and the lines of
# the pairs read_pairs keeps, or None for a fault that only the policy files show, which static_errors finds.
MALFORMED = {
    "empty file": ("", [NO_PAIR], []),
    "header only": (HEADER, [NO_PAIR], []),
    "one field": (f"{HEADER}knight.gate_test.test_halted_denies\n",
                  ["policy/locked.txt:3: holds 1 fields, where a pair has two or three fields; {FORMAT}", NO_PAIR], []),
    "four fields": (f"{HEADER}{PAIR_DENY} | x\n",
                    ["policy/locked.txt:3: holds 4 fields, where a pair has two or three fields; {FORMAT}", NO_PAIR], []),
    "a space missing around the bar": (f"{HEADER}knight.gate_test.test_halted_denies |knight.gate.halted\n",
                                       ["policy/locked.txt:3: write one space on each side of each bar; {FORMAT}",
                                        NO_PAIR], []),
    "non-ASCII": (f"{HEADER}{PAIR_RULE}\n{PAIR_DENY.replace('kill switch', 'kill swïtch')}\n",
                  ["policy/locked.txt:4: holds a character outside ASCII; the list is ASCII only"], [3]),
    "a line over 200 characters": (f"{HEADER}{PAIR_RULE}\n{PAIR_DENY} {'x' * 200}\n",
                                   ["policy/locked.txt:4: is over 200 characters"], [3]),
    "101 pairs": (_many_pairs(101), ["policy/locked.txt:101: the list holds more than 100 pairs"],
                  list(range(1, 101))),
    "unsorted": (f"{HEADER}{PAIR_DENY}\n{PAIR_RULE}\n", ["policy/locked.txt:4: is not in byte order; sort the pair lines"],
                 [3, 4]),
    "duplicate": (f"{HEADER}{PAIR_RULE}\n{PAIR_RULE}\n", ["policy/locked.txt:4: repeats line 3"], [3]),
    "a bad id": (f"{HEADER}knight.gate_test.test_halted_denies | gate\n",
                 ["policy/locked.txt:3: the rule field is not a package and a name, as knight.gate.halted", NO_PAIR],
                 []),
    "a test name without test_": (f"{HEADER}knight.gate_test.scope | knight.gate.halted\n",
                                  ["policy/locked.txt:3: the test field must name a rule whose name starts test_, the"
                                   " rules opa test runs", NO_PAIR], []),
    "todo_test_": (f"{HEADER}knight.gate_test.todo_test_halted_denies | knight.gate.halted\n",
                   ["policy/locked.txt:3: names a todo_test_ rule, which opa test skips, so the pair would lock nothing",
                    NO_PAIR], []),
    "the same id on both sides": (f"{HEADER}knight.gate_test.test_halted_denies | knight.gate_test.test_halted_denies\n",
                                  ["policy/locked.txt:3: names the same unit on both sides", NO_PAIR], []),
    "a missing test": (f"{HEADER}knight.gate_test.test_nowhere | knight.gate.halted\n",
                       ["policy/locked.txt:3: no policy file defines the test knight.gate_test.test_nowhere"], None),
    "a missing rule": (f"{HEADER}knight.gate_test.test_halted_denies | knight.gate.nowhere\n",
                       ["policy/locked.txt:3: policy/gate.rego defines no rule knight.gate.nowhere; the rule side of a"
                        " pair is read from the policy files the gate loads alone"], None),
    "a test defined twice": (f"{HEADER}{PAIR_RULE}\n",
                             ["policy/locked.txt:3: the test knight.gate_test.test_halted_denies is defined in 2 blocks"
                              " (policy/gate_more_test.rego:3, policy/gate_test.rego:6); a locked test is one block in"
                              " one file"], None),
    "an anchor matching no block": (f"{HEADER}knight.gate_test.test_reason_halted | knight.gate.deny | no such words\n",
                                    ["policy/locked.txt:3: the anchor on this line matches 0 blocks of knight.gate.deny;"
                                     " it must match the text of exactly one, read with blank and comment-only lines"
                                     " left out and trailing comments kept"], None),
    "an anchor matching two": (f"{HEADER}knight.gate_test.test_reason_halted | knight.gate.deny | deny contains\n",
                               ["policy/locked.txt:3: the anchor on this line matches 2 blocks of knight.gate.deny; it"
                                " must match the text of exactly one, read with blank and comment-only lines left out"
                                " and trailing comments kept"], None),
    "an empty anchor on a set rule with several blocks": (
        f"{HEADER}knight.gate_test.test_reason_halted | knight.gate.deny\n",
        ["policy/locked.txt:3: knight.gate.deny is a set rule with 2 blocks, so the pair needs an anchor that picks one;"
         " a pair on every block would lock every refusal the rule gives"], None),
    "over 16 KiB of header comments": (f"{('#' + 'x' * 198 + chr(10)) * 90}{PAIR_RULE}\n{PAIR_DENY}\n",
                                       ["policy/locked.txt: is over 16 KiB; the list holds at most 100 pairs"], []),
    "a comment line after the first pair": (f"{HEADER}{PAIR_RULE}\n# a note\n{PAIR_DENY}\n",
                                            ["policy/locked.txt:4: is a blank or comment line after the first pair; the"
                                             " comments go in the header at the top"], [3, 5]),
    "two spaces after the bar before an anchor": (
        f"{HEADER}{PAIR_RULE}\n{PAIR_DENY.replace('| engagement', '|  engagement')}\n",
        ["policy/locked.txt:4: an anchor is a text with no space at either end; leave the third field out to mean every"
         " block of the rule"], [3]),
}


@pytest.mark.parametrize("fault", list(MALFORMED))
def test_a_malformed_list_is_refused_for_each_of_its_faults(locked, fault):
    # Exact findings and kept pairs, so a check that stops skipping a faulty line, or stops at the first fault, shows.
    text, expected, kept = MALFORMED[fault]
    expected = [e.replace("{FORMAT}", locked.FORMAT) for e in expected]
    rego = files()
    if fault == "a test defined twice":
        rego["policy/gate_more_test.rego"] = "package knight.gate_test\n\ntest_halted_denies if true\n"
    assert locked.static_errors(files(), LIST) == []
    pairs, findings = locked.read_pairs(text)
    if kept is None:
        assert (len(pairs), findings) == (1, [])
        assert locked.static_errors(rego, text) == expected
    else:
        assert ([p.line for p in pairs], findings) == (kept, expected)


@pytest.mark.parametrize(("cap", "shown"), [(2048, "2 KiB"), (1000, "1000 bytes")])
def test_a_list_over_its_size_cap_is_refused_with_the_cap_in_the_message(locked, monkeypatch, cap, shown):
    monkeypatch.setattr(locked, "MAX_LIST_BYTES", cap)
    monkeypatch.setattr(locked, "MAX_PAIRS", 7)
    lines, rest = divmod(cap - len(LIST), 100)
    text = f"{('#' * 99 + chr(10)) * lines}{'#' * (rest - 1)}\n{LIST}"
    assert locked.read_pairs(text)[1] == []
    assert locked.read_pairs(f"#{text}") == (
        [], [f"policy/locked.txt: is over {shown}; the list holds at most 7 pairs"])


def test_a_pair_may_name_a_helper_of_gate_rego_and_no_rule_of_another_file_as_its_covered_unit(locked):
    # The rule side is read from policy/gate.rego alone, the one policy file the gate loads, so a fixture of a test
    # package is no rule a pair can lock.
    helper = f"{HEADER}knight.gate_test.test_halted_denies | knight.gate.scope_running\n"
    assert locked.static_errors(files(), helper) == []
    fixture = f"{HEADER}knight.gate_test.test_halted_denies | knight.gate_test.scope\n"
    assert locked.static_errors(files(), fixture) == [
        "policy/locked.txt:3: policy/gate.rego defines no rule knight.gate_test.scope; the rule side of a pair is read"
        " from the policy files the gate loads alone"]


# --- the diff, over {path: text} maps ------------------------------------------------------------------------------

def test_changing_a_locked_test_alone_passes(locked):
    assert locked.diff_errors(snap(locked), snap(locked, files(gate_test=TEST_CHANGED))) == []


def test_changing_the_covered_rule_alone_passes(locked):
    assert locked.diff_errors(snap(locked), snap(locked, files(gate=RULE_CHANGED))) == []


def test_changing_both_of_a_pair_fails_and_names_both_units_and_files(locked):
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=RULE_CHANGED, gate_test=TEST_CHANGED)))
    assert len(found) == 1, found
    assert found[0].startswith("policy/locked.txt:3: ")
    for part in ("knight.gate_test.test_halted_denies", "knight.gate.halted", "policy/gate_test.rego",
                 "policy/gate.rego", "unlock"):
        assert part in found[0], found[0]


def test_moving_a_locked_test_to_another_file_of_its_package_is_no_change_until_it_is_edited(locked):
    block = "test_halted_denies if {\n\tnot gate.allow with data.scope as {\"halted\": true}\n}\n"
    moved = files(gate=RULE_CHANGED, gate_test=TESTS.replace(block, ""))
    moved["policy/gate_moved_test.rego"] = f"package knight.gate_test\n\nimport rego.v1\nimport data.knight.gate\n\n{block}"
    assert locked.diff_errors(snap(locked), snap(locked, moved)) == []
    moved["policy/gate_moved_test.rego"] = moved["policy/gate_moved_test.rego"].replace("not gate.allow", "not gate.allow with input as {}")
    assert len(locked.diff_errors(snap(locked), snap(locked, moved))) == 1


@pytest.mark.parametrize("test_text", [
    TESTS.replace("test_halted_denies if", "test_halted_denies_renamed if"),
    TESTS.replace("package knight.gate_test", "package knight.gate_other_test"),
])
def test_renaming_a_locked_test_or_moving_it_to_another_package_counts_as_a_change(locked, test_text):
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=RULE_CHANGED, gate_test=test_text)))
    assert any("knight.gate_test.test_halted_denies" in f for f in found), found


def test_deleting_the_rules_file_while_the_test_changes_fails(locked):
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=None, gate_test=REASON_TEST_CHANGED)))
    assert len(found) == 1 and "knight.gate_test.test_reason_halted" in found[0], found


@pytest.mark.parametrize("extra", [
    "\nhalted if data.scope.stop\n",
    '\ndeny contains "engagement halted by kill switch" if data.scope.stop\n',
])
def test_a_second_definition_of_a_covered_rule_counts_as_a_change(locked, extra):
    tests = TEST_CHANGED.replace('"halted": true}\n\nscope', '"halted": "yes"}\n\nscope')
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=GATE + extra, gate_test=tests)))
    assert len(found) == 1 and "both change" in found[0], found
    # In another file of the gate's package, the gate never loads it: the file is refused.
    rego = {**files(gate_test=tests), "policy/gate_extra.rego": f"package knight.gate\n{extra}"}
    found = locked.diff_errors(snap(locked), snap(locked, rego))
    assert found == [f"policy/gate_extra.rego:1: {GATE_ONLY_MSG}"], found


def test_two_pairs_sharing_a_rule_each_fail_on_their_own(locked):
    shared = f"{HEADER}{PAIR_RULE}\nknight.gate_test.test_reason_halted | knight.gate.halted\n"
    base = snap(locked, listed=shared)
    one = locked.diff_errors(base, snap(locked, files(gate=RULE_CHANGED, gate_test=TEST_CHANGED), shared))
    assert len(one) == 1 and "test_halted_denies" in one[0], one
    both = TEST_CHANGED.replace('"halted": true}\n\nscope', '"halted": "yes"}\n\nscope')
    two = locked.diff_errors(base, snap(locked, files(gate=RULE_CHANGED, gate_test=both), shared))
    assert len(two) == 2, two
    assert [f.split(":")[1] for f in two] == ["3", "4"]


def test_removing_a_pair_while_another_policy_file_changes_fails(locked):
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=GATE + "\nextra if true\n"), f"{HEADER}{PAIR_DENY}\n"))
    assert len(found) == 1, found
    assert found[0].startswith("policy/locked.txt:3: ") and "knight.gate.halted" in found[0]
    assert "policy/gate.rego" in found[0]


def test_removing_a_pair_in_a_pull_request_that_touches_the_list_alone_passes(locked):
    assert locked.diff_errors(snap(locked), snap(locked, listed=f"{HEADER}{PAIR_DENY}\n")) == []
    assert locked.diff_errors(snap(locked), snap(locked, listed=HEADER)) == []


def test_changing_a_pairs_anchor_counts_as_removing_it(locked):
    moved = LIST.replace("| engagement halted by kill switch", "| halted by kill switch")
    assert locked.diff_errors(snap(locked), snap(locked, listed=moved)) == []
    found = locked.diff_errors(snap(locked), snap(locked, files(gate_test=REASON_TEST_CHANGED), moved))
    assert len(found) == 1 and found[0].startswith("policy/locked.txt:4: "), found
    longer = LIST.replace(PAIR_RULE, f"{PAIR_RULE} | halted if")
    assert len(locked.diff_errors(snap(locked), snap(locked, files(gate=RULE_CHANGED), longer))) == 1


def test_deleting_the_list_fails(locked):
    found = locked.diff_errors(snap(locked), snap(locked, listed=None))
    assert len(found) == 2, found
    assert all("policy/locked.txt" in f and "delete" in f for f in found)


def test_adding_a_pair_beside_a_changed_rule_and_test_passes(locked):
    base = snap(locked, listed=f"{HEADER}{PAIR_DENY}\n")
    assert locked.diff_errors(base, snap(locked, files(gate=RULE_CHANGED, gate_test=TEST_CHANGED))) == []


def test_a_merge_base_with_no_list_passes(locked):
    head = snap(locked, files(gate=RULE_CHANGED, gate_test=TEST_CHANGED.replace("halted\": true", "halted\": 1")))
    assert locked.diff_errors(snap(locked, listed=None), head) == []


def test_a_change_outside_policy_is_ignored(locked):
    base = files()
    base["docs/notes.md"] = "one\n"
    head = dict(base, **{"docs/notes.md": "two\n"})
    assert locked.diff_errors(locked.Snapshot(base, LIST), locked.Snapshot(head, f"{HEADER}{PAIR_DENY}\n")) == []


# --- the git reader and the command line, in temporary repositories --------------------------------------------------

def _git(root: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if k not in gitrepo.CLEARED}
    return subprocess.run(["git", "-C", str(root), "-c", "user.name=Example Tester", "-c",
                           "user.email=tester@example.test", "-c", "core.hooksPath=/dev/null", "-c",
                           "commit.gpgsign=false", *args], env=env, capture_output=True, text=True, timeout=60,
                          check=True).stdout


def _write(root: Path, texts: dict[str, str]) -> None:
    for name, text in texts.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def _commit(root: Path, texts: dict[str, str], message: str) -> None:
    _write(root, texts)
    gitrepo.stage(root, *texts)
    _git(root, "commit", "-qm", message)


def _repo(root: Path) -> Path:
    gitrepo.init(root)
    _commit(root, {**files(), "policy/locked.txt": LIST, "README.md": "A test repository.\n", **GATE_MODULE}, "start")
    _git(root, "branch", "trunk")
    _git(root, "checkout", "-q", "-b", "feature")
    return root


def _main(locked, capsys, *argv: str) -> tuple[int, str]:
    code = locked.main(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


def test_main_compares_the_merge_base_with_head_so_a_rule_changed_on_main_since_the_branch_started_is_not_this_pull_requests_change(
        locked, tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    _commit(root, {"policy/gate_test.rego": TEST_CHANGED}, "the test moves on the branch")
    _git(root, "checkout", "-q", "trunk")
    _commit(root, {"policy/gate.rego": RULE_CHANGED}, "the rule moves on main")
    _git(root, "checkout", "-q", "feature")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0, out
    base = _git(root, "merge-base", "trunk", "HEAD").strip()
    assert base in out
    _commit(root, {"policy/gate.rego": RULE_CHANGED}, "the branch moves the rule too")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 1, out
    assert "knight.gate_test.test_halted_denies" in out and "knight.gate.halted" in out


def test_a_ref_that_starts_with_a_dash_an_unknown_ref_and_a_shallow_clone_with_no_merge_base_exit_2(
        locked, tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    _commit(root, {"policy/gate_test.rego": TEST_CHANGED}, "the branch moves on")
    _git(root, "checkout", "-q", "trunk")
    _commit(root, {"README.md": "Main moves on.\n"}, "main moves on")
    _git(root, "checkout", "-q", "feature")
    for ref in ("--output=/dev/null", "-trunk"):
        code, out = _main(locked, capsys, f"--since={ref}", "--root", str(root))
        assert code == 2, (ref, out)
        assert "starts with '-'" in out and "resolving the reference" not in out, (ref, out)
    code, out = _main(locked, capsys, "--since=no-such-ref", "--root", str(root))
    assert code == 2 and "resolving the reference" in out, out
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", "--no-single-branch", "--branch", "feature", root.as_uri(), str(shallow))
    code, out = _main(locked, capsys, "--since", "origin/trunk", "--root", str(shallow))
    assert code == 2, out
    assert "merge base" in out


def test_a_dash_ref_never_reaches_git_and_a_ref_comes_after_end_of_options(locked, tmp_path, monkeypatch):
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        calls.append(list(argv))
        out = b"refs/heads/trunk\n" if "--symbolic-full-name" in argv else b"a" * 40 + b"\n"
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")

    monkeypatch.setattr(locked.subprocess, "run", run)
    for ref in ("--output=/dev/null", "-trunk"):
        with pytest.raises(locked.GitError, match="starts with '-'"):
            locked.merge_base(tmp_path, ref)
    assert calls == []
    locked.merge_base(tmp_path, "trunk")
    named = ["git", "-C", str(tmp_path), "-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--quiet",
             "--symbolic-full-name", "--end-of-options"]
    assert calls[0] == [*named, "trunk"]
    assert calls[1] == [*named, "refs/heads/trunk"]
    assert [c[3] for c in calls[2:]] == ["rev-parse", "rev-parse", "merge-base"]
    assert calls[2][:3] == ["git", "-C", str(tmp_path)]
    assert calls[2][-2:] == ["--end-of-options", "refs/heads/trunk^{commit}"]
    assert calls[3][-2:] == ["--end-of-options", "HEAD^{commit}"]


@pytest.mark.parametrize("kind", ["link", "submodule", "link folder", "link under catalog", "link under the scope"])
def test_a_symbolic_link_or_submodule_under_policy_is_refused(locked, tmp_path, capsys, kind):
    root = _repo(tmp_path / "repo")
    if kind == "link":
        (root / "policy/linked.rego").symlink_to("gate.rego")
        gitrepo.stage(root, "policy/linked.rego")
        name = "policy/linked.rego"
    elif kind.startswith("link under"):
        # opa test loads the other two folders too, and would follow a link there.
        name = "catalog/tools.yaml" if kind == "link under catalog" else "examples/scope/lab.yaml"
        (root / name).parent.mkdir(parents=True)
        (root / name).symlink_to("../" * name.count("/") + "README.md")
        gitrepo.stage(root, name)
    elif kind == "link folder":
        (root / "policy/more").symlink_to("../docs")
        gitrepo.stage(root, "policy/more")
        name = "policy/more"
    else:
        head = _git(root, "rev-parse", "HEAD").strip()
        _git(root, "update-index", "--add", "--cacheinfo", f"160000,{head},policy/sub")
        name = "policy/sub"
    _git(root, "commit", "-qm", f"a {kind} under policy")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 2, out
    assert name in out


def _stage_blob(root: Path, path: str, data: bytes) -> None:
    """Stage `data` at `path` with no file on disk, so a path the file system would refuse can still be committed."""
    blob = root / "blob.bin"
    blob.write_bytes(data)
    oid = _git(root, "hash-object", "-w", str(blob)).strip()
    blob.unlink()
    # git on macOS turns a decomposed path on its command line into its composed form unless told not to.
    _git(root, "-c", "core.precomposeunicode=false", "update-index", "--add", "--cacheinfo", f"100644,{oid},{path}")


@pytest.mark.parametrize("fault, code, expected", [
    ("oversize", 2, "policy/big.txt is over 4 KiB"),
    ("too many", 2, "policy/, catalog/ and examples/scope/ hold 4 files, more than the 3 this check reads"),
    ("blob", 2, "policy/bad.rego is not UTF-8"),
    ("path", 2, "a path under policy/, catalog/ and examples/scope/ is not UTF-8"),
    ("path in capitals", 2, "a path under policy/, catalog/ and examples/scope/ is not UTF-8"),
    ("path outside policy", 0, "0 errors"),
], ids=["oversize", "too-many", "blob-not-utf-8", "path-not-utf-8", "path-not-utf-8-in-capitals",
        "path-outside-policy"])
def test_git_snapshot_refuses_an_oversize_file_too_many_files_and_a_blob_or_path_that_is_not_utf_8(
        locked, tmp_path, capsys, monkeypatch, fault, code, expected):
    root = _repo(tmp_path / "repo")
    if fault == "oversize":
        monkeypatch.setattr(locked, "MAX_FILE_BYTES", 4096)
        _commit(root, {"policy/big.txt": "x" * 4097}, "a file over the cap")
    elif fault == "too many":
        monkeypatch.setattr(locked, "MAX_FILES", 3)
        _commit(root, {"catalog/notes.txt": "A fourth file, under another folder opa test loads.\n"}, "a fourth file")
    elif fault == "blob":
        _stage_blob(root, "policy/bad.rego", b"\xff")
        _git(root, "commit", "-qm", "a blob that is not UTF-8")
    else:
        where = {"path": "policy", "path in capitals": "POLICY"}.get(fault, "docs")
        _stage_blob(root, f"{where}/\udcff.rego", b"package knight.odd\n")
        _git(root, "commit", "-qm", "a path that is not UTF-8")
    real, reads = locked._git, []

    def recorded(where: Path, what: str, *args: str) -> bytes:
        reads.extend(args[2:] if args[:2] == ("cat-file", "blob") else ())
        return real(where, what, *args)

    monkeypatch.setattr(locked, "_git", recorded)
    got, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert got == code, out
    assert expected in out, out
    if fault == "oversize":
        assert reads and _git(root, "rev-parse", "HEAD:policy/big.txt").strip() not in reads, reads


def test_git_snapshot_of_a_commit_with_no_list_gives_none_for_it_and_main_passes(locked, tmp_path, capsys):
    root = gitrepo.init(tmp_path / "repo")
    _commit(root, files(), "policy with no list")
    _git(root, "branch", "trunk")
    head = _git(root, "rev-parse", "HEAD").strip()
    assert locked.git_snapshot(root, head) == locked.Snapshot(files(), None)
    _git(root, "checkout", "-q", "-b", "feature")
    _commit(root, {"policy/locked.txt": LIST, "policy/gate.rego": RULE_CHANGED, "policy/gate_test.rego": TEST_CHANGED},
            "the list arrives with both units changed")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0 and "0 errors" in out, out


def test_git_snapshot_reads_only_the_files_under_policy(locked, tmp_path, capsys):
    # A symbolic link and files outside the folders opa test loads, some whose names start with policy, are no part of
    # the snapshot.
    root = _repo(tmp_path / "repo")
    _commit(root, {"docs/notes.md": "Notes.\n", "policy.txt": "Not the folder.\n",
                   "policyx/gate.rego": "package knight.gate\n\nhalted if true\n"}, "files outside policy/")
    (root / "docs/link").symlink_to("../README.md")
    gitrepo.stage(root, "docs/link")
    _git(root, "commit", "-qm", "a symbolic link outside policy/")
    assert _git(root, "ls-tree", "HEAD", "docs/link").startswith("120000 ")
    head = _git(root, "rev-parse", "HEAD").strip()
    assert locked.git_snapshot(root, head) == locked.Snapshot(files(), LIST)
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0 and "0 errors" in out, out


def test_a_blob_longer_than_its_listed_size_is_refused(locked, tmp_path, capsys, monkeypatch):
    root = _repo(tmp_path / "repo")
    real = locked._git

    def padded(where: Path, what: str, *args: str) -> bytes:
        out = real(where, what, *args)
        return out + b"#" * locked.MAX_FILE_BYTES if args[:2] == ("cat-file", "blob") else out

    monkeypatch.setattr(locked, "MAX_FILE_BYTES", 4096)
    monkeypatch.setattr(locked, "_git", padded)
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 2, out
    assert "is over 4 KiB" in out, out


def test_an_empty_since_prints_that_no_pull_request_is_in_play_and_exits_0(locked, capsys):
    code, out = _main(locked, capsys, "--since", "")
    assert code == 0
    assert len(out.splitlines()) == 1 and "no pull request is in play" in out


def test_main_reads_the_head_commit_and_ignores_the_working_tree(locked, tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    _write(root, {"policy/gate.rego": RULE_CHANGED, "policy/gate_test.rego": TEST_CHANGED})
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0, out
    gitrepo.stage(root, "policy/gate.rego", "policy/gate_test.rego")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0, out
    _git(root, "commit", "-qm", "both move")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 1, out


def test_no_message_quotes_rego_text_or_the_ref(locked, tmp_path, capsys):
    marker = "zqx7marker"
    root = gitrepo.init(tmp_path / "repo")
    planted = TESTS.replace("not gate.allow with", f'not gate.allow with input as {{"{marker}": 1}} with')
    _commit(root, {**files(gate_test=planted), "policy/locked.txt": LIST}, "start")
    _git(root, "branch", f"{marker}-trunk")
    _git(root, "checkout", "-q", "-b", "feature")
    odd = RULE_CHANGED + f"\nbad if regex.match(`{marker}, input.x)\n"
    _commit(root, {"policy/gate.rego": odd, "policy/gate_test.rego": TEST_CHANGED.replace(
        "with input as {}", f'with input as {{"{marker}": 2}}')}, "both move")
    code, out = _main(locked, capsys, "--since", f"{marker}-trunk", "--root", str(root))
    assert code == 1, out
    assert marker not in out, out
    code, out = _main(locked, capsys, f"--since={marker}-missing", "--root", str(root))
    assert code == 2 and marker not in out, out
    findings = locked.static_errors(files(gate=odd, gate_test=planted), LIST.replace("kill switch", f"kill {marker}"))
    assert findings and not any(marker in f for f in findings), findings


# --- attacks that change what a locked rule does and leave its block text alone, in temporary repositories --------

def _attack(locked, capsys, tmp_path: Path, texts: dict[str, str]) -> tuple[int, str]:
    """Commit `texts` on the feature branch of a fresh repository and run the diff check against its trunk."""
    root = _repo(tmp_path / "repo")
    _commit(root, texts, "the attack")
    return _main(locked, capsys, "--since", "trunk", "--root", str(root))


@pytest.mark.parametrize("line", ["import input.zz_unset as halted", "import input.halted"])
def test_an_import_that_shadows_a_locked_rule_is_a_finding(locked, tmp_path, capsys, line):
    # OPA 1.22 reads each bare halted in a body of gate.rego as the import, an input nobody sets, so allow and the
    # kill switch's deny stop seeing the kill switch while the block of halted stays as it was.
    gate = GATE.replace("import rego.v1\n", f"import rego.v1\n{line}\n")
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": gate, "policy/gate_test.rego": TEST_CHANGED})
    assert code == 1, out
    assert "error: policy/gate.rego:5: is an import whose name is also the name of a rule of its package" in out, out
    assert "the locked test knight.gate_test.test_halted_denies" in out, out


def test_a_files_sorted_imports_are_part_of_each_of_its_blocks(locked):
    gate = GATE.replace("import rego.v1\n", "import rego.v1\nimport data.scope.zz_other\n")
    found = locked.diff_errors(snap(locked), snap(locked, files(gate=gate, gate_test=TEST_CHANGED)))
    assert len(found) == 1 and "the locked test knight.gate_test.test_halted_denies" in found[0], found
    tests = TESTS.replace("import data.knight.gate\nimport rego.v1\n", "import rego.v1\nimport data.knight.gate\n")
    assert locked.diff_errors(snap(locked), snap(locked, files(gate=RULE_CHANGED, gate_test=tests))) == []
    retold = TESTS.replace("import data.knight.gate\n", "import data.knight.gate as gate\n")
    assert len(locked.diff_errors(snap(locked), snap(locked, files(gate=RULE_CHANGED, gate_test=retold)))) == 1


@pytest.mark.parametrize(("line", "ok"), [
    ("import rego.v1", True),
    ("import future.keywords", True),
    ("import future.keywords.if", True),
    ("import data.knight.other", True),
    ("import data.knight.other as scope", False),
    ("import data.knight.scope", False),
    ('import data.knight["scope"]', False),
    ("import rego.v1 as scope", False),
    ("import future.keywords.in as scope", False),
])
def test_an_import_named_as_a_rule_of_its_package_is_refused_in_any_file_of_the_package(locked, line, ok):
    # scope is a rule of knight.gate_test in policy/gate_test.rego; the import sits in another file of that package,
    # beside rules named as the exempt imports' last parts.
    other = f"package knight.gate_test\n\n{line}\n\nv1 := 1\n\nkeywords := 2\n"
    assert locked.static_errors({**files(), "policy/gate_more_test.rego": other}, LIST) == ([] if ok else [
        "policy/gate_more_test.rego:3: is an import whose name is also the name of a rule of its package, so it hides"
        " that rule in the bodies of its file; import it under another name"])


# OPA 1.22 reads $"..{expr}.." and $`..{expr}..` as template strings, whose braces hold code that may itself hold a
# string, so a cut that knows only plain strings and OPA disagree on which text is code. The first two shapes give
# halted a body that is true at all times and that the cut files under another rule; the third keeps a locked deny
# block in the cut's view that OPA reads as the text of a string, so the gate no longer has it.
TEMPLATES = {
    "a hidden rule after a template string on one line": (
        GATE.replace("default allow := false\n", 'default allow := false\n\nzz_note := $`{"`+"}` halted if true # "\n'),
        TEST_CHANGED, 8),
    "a bracket only the cut sees": (
        GATE.replace("default allow := false\n",
                     'default allow := false\n\nzz_open := $"{"("}"\n\thalted if true\n\tzz_close := $"{")+"}"\n'),
        TEST_CHANGED, 8),
    "a block only the cut sees": (
        GATE.replace('deny contains "engagement halted by kill switch" if halted\n',
                     'zz_text := $`{"`+"}"\ndeny contains "engagement halted by kill switch" if halted\n# `\n'),
        REASON_TEST_CHANGED, 17),
}


@pytest.mark.parametrize("shape", list(TEMPLATES))
def test_a_template_string_is_refused_so_the_cut_and_opa_never_disagree_on_what_is_code(locked, tmp_path, capsys, shape):
    gate, tests, line = TEMPLATES[shape]
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": gate, "policy/gate_test.rego": tests})
    assert code == 1, out
    assert f"error: policy/gate.rego:{line}: holds a character that Rego uses nowhere outside a string or a comment" \
        in out, out


def test_every_character_rego_uses_outside_strings_and_comments_still_cuts(locked):
    text = ("package knight.shapes\n\nf(x) := y if {\n"
            "\ty := [a | some a in x; a != 1; a <= 2; a >= 0; a < 3; a > -1; a == a]\n"
            "\tz := {1} & {1} | {2}\n\tw := ((4 * 2) / 1) % 3 + 0 - 1\n\tv := {\"k\": [z, w]}.k\n}\n\n"
            "g := regex.match(`^a$`, \"$\") # a $ in a comment\n")
    _, blocks = locked.rego_blocks("policy/shapes.rego", text)
    assert [b.name for b in blocks] == ["f", "g"]


def test_a_carriage_return_inside_a_line_is_a_finding(locked, tmp_path, capsys):
    # OPA 1.22 reads a carriage return as a space, so the line is a value and a body of halted that is true at all
    # times, where a cut that splits lines at line feeds alone sees one value.
    gate = GATE.replace("default allow := false\n", "default allow := false\n\nzz_note := 1\rhalted if true\n")
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": gate, "policy/gate_test.rego": TEST_CHANGED})
    assert code == 1, out
    assert "error: policy/gate.rego:8: holds a carriage return before its end" in out, out


@pytest.mark.parametrize("line", ["x := 1 # a note\rhalted if true", 'x := "a\rb"', "x := `a\rb`", "#\r#", "\r\r"])
def test_a_carriage_return_anywhere_but_at_the_end_of_a_line_is_refused(locked, line):
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", f"package knight.gate\n\nallow if true\n{line}\n")
    assert str(err.value) == ("policy/gate.rego:4: holds a carriage return before its end, which OPA reads as a"
                              " space and this cut cannot follow; end each line with a line feed alone or a carriage"
                              " return and a line feed")


def test_a_carriage_return_at_the_end_of_each_line_is_a_line_end(locked):
    _, blocks = locked.rego_blocks("policy/gate.rego", GATE.replace("\n", "\r\n"))
    assert [b.text for b in blocks] == [b.text for b in locked.rego_blocks("policy/gate.rego", GATE)[1]]


# src/knight/gate.py loads policy/gate.rego and the catalog alone, while opa test loads every file under policy/. A
# rule of the gate's package in another file passes the tests and never reaches the gate, and so does a rule that a
# parent package defines through a ref head, a head with a dot or a bracket after its name.
GATE_SHIM = "package knight.gate\n\nimport rego.v1\n\nhalted if not scope_running\n"
REASON_BLOCK = 'deny contains "engagement halted by kill switch" if halted\n'
GATE_ONLY_MSG = ("holds the package of policy/gate.rego, which the gate loads from that file alone"
                 " (src/knight/gate.py RULE_FILES), so a rule here would pass opa test and never reach the gate;"
                 " define every rule of that package in policy/gate.rego")
PREFIX_MSG = ("holds a package that is a proper prefix of the package of {other}, so a rule head here with a dot or a"
              " bracket after its name could define a rule of that package; give each policy file a package that"
              " starts no other")
REF_HEAD_MSG = ("is a rule head whose name a dot follows, which defines a rule under a longer name than the one the"
                " cut files it by; name each rule with one word")


def test_a_shim_in_the_gates_package_beside_a_weakened_gate_is_a_finding(locked, tmp_path, capsys):
    # The weakened halted is the only one the gate loads; opa test also loads the shim, so the locked test stays green.
    gate = GATE.replace("halted if not scope_running\n", "halted if false\n")
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": gate, "policy/gate_shim.rego": GATE_SHIM})
    assert code == 1, out
    assert f"error: policy/gate_shim.rego:1: {GATE_ONLY_MSG}" in out, out


def test_moving_a_locked_rule_out_of_gate_rego_counts_as_a_change(locked, tmp_path, capsys):
    moved = f"package knight.gate\n\nimport rego.v1\n\n{REASON_BLOCK}"
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": GATE.replace(REASON_BLOCK, ""),
                                                   "policy/gate_reasons.rego": moved,
                                                   "policy/gate_test.rego": REASON_TEST_CHANGED})
    assert code == 1, out
    assert f"error: policy/gate_reasons.rego:1: {GATE_ONLY_MSG}" in out, out
    assert "the locked test knight.gate_test.test_reason_halted (policy/gate_test.rego) and the rule it covers," \
           " knight.gate.deny (the block the anchor on that line picks) (policy/gate.rego), both change" in out, out


@pytest.mark.parametrize(("head", "message"), [
    ("gate.halted if true", f"policy/knight.rego:3: {REF_HEAD_MSG}"),
    ("gate .halted if true", f"policy/knight.rego:3: {REF_HEAD_MSG}"),
    ('gate["halted"] if true', f"policy/knight.rego:1: {PREFIX_MSG.format(other='policy/gate.rego and 1 more')}"),
])
def test_a_rule_a_parent_package_gives_the_gate_through_a_ref_head_is_a_finding(locked, tmp_path, capsys, head,
                                                                                 message):
    # OPA 1.22 reads each of these heads in package knight as data.knight.gate.halted, a body that is true at all times.
    code, out = _attack(locked, capsys, tmp_path, {"policy/knight.rego": f"package knight\n\n{head}\n"})
    assert code == 1, out
    assert f"error: {message}" in out, out


@pytest.mark.parametrize("head", ["halted.extra if true", "default halted.extra := true", "deny.more contains 1",
                                  "halted\t.extra if true"])
def test_a_rule_head_whose_name_a_dot_follows_is_refused(locked, head):
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", f"package knight.gate\n\nallow if true\n\n{head}\n")
    assert str(err.value) == f"policy/gate.rego:5: {REF_HEAD_MSG}"


@pytest.mark.parametrize(("path", "text", "expected"), [
    ("policy/knight.rego", "package knight\n\nzz := 1\n",
     f"policy/knight.rego:1: {PREFIX_MSG.format(other='policy/gate.rego and 1 more')}"),
    ("policy/gate_sub.rego", "# The sub package.\npackage knight.gate.sub\n\nzz := 1\n",
     f"policy/gate.rego:2: {PREFIX_MSG.format(other='policy/gate_sub.rego')}"),
])
def test_a_package_that_is_a_proper_prefix_of_another_is_refused(locked, path, text, expected):
    # knight.gate is no proper prefix of knight.gate_test, whose next character is no dot.
    assert locked.static_errors(files(), LIST) == []
    assert locked.static_errors({**files(), path: text}, LIST) == [expected]


def test_a_rule_of_the_gates_package_in_another_file_is_refused_and_its_blocks_are_no_part_of_a_pair(locked):
    rego = {**files(gate=GATE.replace(REASON_BLOCK, "")), "policy/gate_reasons.rego": GATE_SHIM + REASON_BLOCK}
    assert locked.static_errors(rego, LIST) == [
        f"policy/gate_reasons.rego:1: {GATE_ONLY_MSG}",
        "policy/locked.txt:4: the anchor on this line matches 0 blocks of knight.gate.deny; it must match the text of"
        " exactly one, read with blank and comment-only lines left out and trailing comments kept"]


def test_the_rule_files_are_the_policy_files_the_gate_loads(locked):
    # One source: src/knight/gate.py RULE_FILES names every file the gate loads.
    from knight import gate
    assert locked.RULE_FILES == tuple(f for f in gate.RULE_FILES if f.startswith("policy/")) == ("policy/gate.rego",)


@pytest.mark.parametrize("char", ["$", "@", "^", "~", "?", "'", "\\", "\f", "\v", "\x00", "\u00e9", "\u2028"])
def test_a_character_rego_uses_nowhere_outside_strings_and_comments_is_refused(locked, char):
    text = f"package knight.gate\n\nallow if {{\n\ttrue\n}}\n\nx := 1 {char} 2\n"
    with pytest.raises(locked.RegoError) as err:
        locked.rego_blocks("policy/gate.rego", text)
    assert str(err.value) == ("policy/gate.rego:7: holds a character that Rego uses nowhere outside a string or a"
                              " comment, such as the $ of a template string, which this cut cannot follow; write the"
                              " rule with plain strings")


# CI's policy job and the pre-commit hook run `opa test policy catalog examples/scope`, which loads every Rego and data
# file under the three folders, while the gate loads src/knight/gate.py RULE_FILES and the signed scope alone. A file
# the tests load and the gate does not lets the two views disagree, so the check refuses it.
OUTSIDE_MSG = ("is a Rego file outside policy/; opa test loads every Rego file under policy/, catalog/ and"
               " examples/scope/, while the gate loads policy/gate.rego alone, so a rule here would pass the tests and"
               " never reach the gate; keep every Rego file under policy/")


@pytest.mark.parametrize("folder", ["catalog", "examples/scope"])
def test_a_rego_file_under_catalog_or_the_example_scope_is_a_finding(locked, tmp_path, capsys, folder):
    # The halted refusal moves out of gate.rego into the gate's package one folder over: opa test still loads it, so
    # test_reason_halted stays green, and the gate never sees it.
    shim = f"package knight.gate\n\nimport rego.v1\n\n{REASON_BLOCK}"
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": GATE.replace(REASON_BLOCK, ""),
                                                   f"{folder}/zz.rego": shim})
    assert code == 1, out
    assert f"error: {folder}/zz.rego: {OUTSIDE_MSG}" in out, out


def test_the_static_check_refuses_a_rego_file_outside_policy(locked, tmp_path):
    rego = {**files(), "catalog/zz.rego": "package knight.zz\n\nzz := 1\n"}
    assert locked.static_errors(rego, LIST) == [f"catalog/zz.rego: {OUTSIDE_MSG}"]
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    root = gitrepo.init(tmp_path / "repo")
    _write(root, {**rego, "policy/locked.txt": LIST, "tests/zz.rego": "package knight.zz\n", **GATE_MODULE})
    gitrepo.stage(root, "policy", "catalog", "tests", "src")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    assert errors == [f"catalog/zz.rego: {OUTSIDE_MSG}"]


# The gate loads two data roots, the signed scope at data.scope and catalog/tools.yaml at data.catalog.tools, while opa
# test loads the test packages and every data file under the three folders as well. A gate body that reads any other
# root is true under the tests and undefined in the gate.
READS_MSG = ("reads data outside data.scope and data.catalog.tools, the two roots the gate loads; opa test loads more"
             " under data, so a body that reads it passes the tests and reads nothing in the gate; read only those"
             " two roots in policy/gate.rego")
IMPORT_ROOT_MSG = ("is an import other than rego.v1 and an import from data.scope or data.catalog.tools, the two roots"
                   " the gate loads, so a name it binds could read what only opa test loads; import only those in"
                   " policy/gate.rego")
HALTED_BODY = "halted if {\n\tnot scope_running\n\t%s\n}\n"


@pytest.mark.parametrize("read", ["data.knight.gate_test.noon > 0", "data.verification.tools", 'data["scope"].halted',
                                  "count(data) > 0", "data.scopes.halted", "data.catalog.other",
                                  "x := data\n\tx.scope.halted"])
def test_a_gate_body_that_reads_a_data_root_the_gate_never_loads_is_a_finding(locked, tmp_path, capsys, read):
    # halted gains a condition that opa test can meet, with a fixture the test package adds, and the gate never can,
    # so at run time the kill switch never trips. The locked test is unchanged.
    gate = GATE.replace("halted if not scope_running\n", HALTED_BODY % read)
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": gate, "policy/gate_test.rego": TESTS + "\nnoon := 1\n"})
    assert code == 1, out
    line = 1 + gate.split("\n").index("\t" + read.split("\n")[0])
    assert f"error: policy/gate.rego:{line}: {READS_MSG}" in out, out


def test_a_gate_body_may_read_the_scope_and_the_catalog_and_a_test_may_read_any_root(locked):
    gate = GATE.replace("halted if not scope_running\n", HALTED_BODY % "data.scope.x == data.catalog.tools[_].y")
    gate += "\nz := data . scope [\"a\"] with data.scope as {\"a\": 1}\n\nw := data.catalog.tools\n"
    tests = TESTS + "\nnoon := data.knight.gate.halted with data.verification as {}\n"
    assert locked.static_errors(files(gate=gate, gate_test=tests), LIST) == []


@pytest.mark.parametrize(("line", "ok"), [
    ("import data.scope", True),
    ("import data.scope.targets as targets", True),
    ('import data.catalog.tools["nmap"] as nmap', True),
    ("import data.knight.gate_test", False),
    ("import data.knight.gate_test.noon as noon", False),
    ("import data.verification as v", False),
    ('import data["scope"] as s', False),
    ("import data.scopes as s", False),
    ("import data.catalog as c", False),
    ("import data", False),
    ("import input.zz as zz", False),
    ("import future.keywords.in", False),
])
def test_an_import_in_gate_rego_is_rego_v1_or_from_the_scope_or_the_catalog(locked, line, ok):
    gate = GATE.replace("import rego.v1\n", f"import rego.v1\n{line}\n")
    assert locked.static_errors(files(gate=gate), LIST) == ([] if ok else [f"policy/gate.rego:5: {IMPORT_ROOT_MSG}"])
    if not ok:
        # A test file may import what it needs.
        tests = TESTS.replace("import rego.v1\n", f"import rego.v1\n{line}\n")
        assert locked.static_errors(files(gate_test=tests), LIST) == []


def test_an_import_from_another_data_root_in_gate_rego_is_a_finding(locked, tmp_path, capsys):
    gate = GATE.replace("import rego.v1\n", "import rego.v1\nimport data.knight.gate_test.noon as zz_noon\n").replace(
        "halted if not scope_running\n", HALTED_BODY % "zz_noon > 0")
    code, out = _attack(locked, capsys, tmp_path, {"policy/gate.rego": gate, "policy/gate_test.rego": TESTS + "\nnoon := 1\n"})
    assert code == 1, out
    assert f"error: policy/gate.rego:5: {IMPORT_ROOT_MSG}" in out, out


# opa test loads every data file under the three folders at the data root, hidden ones and .tar.gz bundles too, so a
# data file the gate never loads can add to what the tests see, even at data.catalog.tools, which gate.rego may read.
OTHER_FILE_MSG = ("is a file under policy/, catalog/ and examples/scope/ other than the Rego files under policy/,"
                  " policy/locked.txt and the data files catalog/sensors.yaml, catalog/tools.yaml,"
                  " catalog/verification.yaml and examples/scope/lab.yaml; opa test loads every data file and bundle there, so another one could"
                  " change what the tests see and the gate never loads; to keep it there, add its path to DATA_FILES"
                  " in scripts/locked_policy.py, and to TOP_KEYS with its one top-level key")
TOP_KEY_MSG = ("is a column-zero line other than the one top-level key {key}: of this data file, which opa test loads at"
               " the data root, so another top-level key would add data the tests see, or the gate reads; keep every"
               " entry of the file under {key}:")
# YAML also breaks a line at a carriage return, at U+0085 and at U+2028 and U+2029, so a key after one sits at column
# zero to OPA while the line still starts with a space to a cut at line feeds.
BREAK_MSG = ("holds a line break other than a line feed, or a carriage return before one, which YAML reads as the end"
             " of a line; end each line of this data file with a line feed")
VERIFICATION = "# Verification records, cut short for these tests.\nverification:\n  nmap:\n    checked: true\n"
LAB = "# The lab scope, cut short.\nscope:\n  engagement: lab\n  halted: false\n"


@pytest.mark.parametrize(("path", "text"), [
    ("policy/zz.json", '{"zz": 1}\n'),
    ("catalog/zz.json", '{"catalog":{"tools":{"zz_shim":true}}}\n'),
    ("examples/scope/zz.yml", "catalog:\n  tools:\n    zz_shim: true\n"),
    ("catalog/.zz.yaml", "catalog:\n  tools:\n    zz_shim: true\n"),
    ("policy/README.md", "Notes on the policy.\n"),
], ids=["policy-json", "catalog-json-under-catalog-tools", "scope-yml", "catalog-hidden-yaml", "policy-readme"])
def test_a_file_under_the_three_folders_beside_the_fixed_list_is_a_finding(locked, tmp_path, capsys, path, text):
    code, out = _attack(locked, capsys, tmp_path, {path: text})
    assert code == 1, out
    assert f"error: {path}: {OTHER_FILE_MSG}" in out, out


@pytest.mark.parametrize(("path", "text", "line"), [
    ("catalog/verification.yaml", VERIFICATION + "catalog:\n  tools:\n    zz_shim:\n      status: current\n", 5),
    ("examples/scope/lab.yaml", LAB + "knight:\n  gate_test:\n    noon: 1\n", 5),
    ("examples/scope/lab.yaml", LAB + "---\ncatalog: {tools: {zz_shim: true}}\n", 5),
    ("examples/scope/lab.yaml", LAB.replace("scope:\n", "scope: {catalog: 1}\n"), 2),
    ("catalog/verification.yaml", chr(0xfeff) + VERIFICATION.replace("# Verification", "\n# Verification"), 1),
    ("catalog/verification.yaml", VERIFICATION.replace("verification:\n", "verification:\n\tnmap: 1\n"), 3),
    ("examples/scope/lab.yaml", LAB.replace("  halted: false\n", "  halted: false\rcatalog: {}\n"), 4),
    ("examples/scope/lab.yaml", LAB.replace("  halted: false\n", f"  halted: false{chr(0x2028)}catalog: {{}}\n"), 4),
    ("examples/scope/lab.yaml", LAB.replace("  halted: false\n", f"  halted: false{chr(0x85)}catalog: {{}}\n"), 4),
], ids=["verification-catalog-key", "lab-knight-key", "lab-second-document", "lab-inline-value", "byte-order-mark",
        "tab-indent", "carriage-return", "line-separator", "next-line"])
def test_a_second_top_level_key_in_a_data_file_only_the_tests_load_is_a_finding(locked, tmp_path, capsys, path, text,
                                                                                    line):
    # OPA 1.22 merges catalog/verification.yaml's own catalog key into data.catalog.tools under opa test.
    good = {"catalog/verification.yaml": VERIFICATION, "examples/scope/lab.yaml": LAB}
    assert locked.static_errors({**files(), **good}, LIST) == []
    code, out = _attack(locked, capsys, tmp_path, {**good, path: text})
    assert code == 1, out
    key = "verification" if path.startswith("catalog") else "scope"
    expected = BREAK_MSG if any(chr(c) in text for c in (0x0D, 0x85, 0x2028)) else TOP_KEY_MSG.format(key=key)
    assert f"error: {path}:{line}: {expected}" in out, out


def test_the_static_check_refuses_a_file_beside_the_fixed_list_unread(locked, tmp_path):
    rego = {**files(), "catalog/tools.yaml": "catalog:\n  tools: {}\n", "policy/zz.json": "{}\n"}
    assert locked.static_errors(rego, LIST) == [f"policy/zz.json: {OTHER_FILE_MSG}"]
    # check_repo passes a file of no fixed kind by name alone, so one that is not UTF-8 is refused, never read.
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    root = gitrepo.init(tmp_path / "repo")
    _write(root, {**files(), "policy/locked.txt": LIST, "examples/scope/lab.yaml": LAB, **GATE_MODULE})
    (root / "catalog").mkdir()
    (root / "catalog/zz.json").write_bytes(b"\xff\n")
    gitrepo.stage(root, "policy", "catalog", "examples", "src")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    assert errors == [f"catalog/zz.json: {OTHER_FILE_MSG}"]


def test_the_fixed_data_files_are_the_tracked_files_under_the_three_folders(locked):
    # Reads the real tree. The fixed list is held equal to what git tracks there, Rego files under policy/ and the
    # list apart.
    facts = _load("facts_for_locked_policy", "facts.py")
    names = [n for n in facts.Tree(REPO).names() if locked.tested(n)]
    others = tuple(n for n in names if not (n.startswith("policy/") and n.endswith(".rego")) and n != locked.LOCKED)
    assert others == locked.DATA_FILES
    # Every data file the tests load holds one top-level key, catalog/tools.yaml among them.
    assert set(locked.TOP_KEYS) == set(locked.DATA_FILES)


# OPA 1.22 reads a call to a bare built-in's name, in the package of a rule of that name, as a call to the rule, so a
# test package or the gate's own could give sprintf or count another meaning the other side never sees.
BUILTIN_MSG = ("the name of an OPA built-in, in a package a locked pair names; OPA reads that name in its package as"
               " this rule, so a call to it there no longer reaches the built-in; give the rule a name no built-in has")


@pytest.mark.parametrize(("key", "head"), [
    ("gate_test", 'sprintf(_, _) := "x"'),
    ("gate", "count := 3"),
    ("gate", "default trim := 1"),
], ids=["test-package-function", "gate-package-value", "gate-package-default"])
def test_a_rule_named_after_a_bare_built_in_in_a_pairs_package_is_a_finding(locked, tmp_path, capsys, key, head):
    name = head.removeprefix("default ").split("(")[0].split(" ")[0]
    text = (TESTS if key == "gate_test" else GATE) + f"\n{head}\n"
    code, out = _attack(locked, capsys, tmp_path, {f"policy/{key}.rego": text})
    assert code == 1, out
    assert f"error: policy/{key}.rego:{text.count(chr(10))}: is a rule named {name}, {BUILTIN_MSG}" in out, out


def test_a_rule_named_after_a_built_in_is_a_finding_only_in_a_pairs_package(locked):
    other = "package knight.other\n\nimport rego.v1\n\ncount := 3\n"
    assert locked.static_errors({**files(), "policy/other.rego": other}, LIST) == []
    tests = TESTS + '\nsprintf(_, _) := "x"\n'
    assert locked.static_errors(files(gate_test=tests), LIST) == [
        f"policy/gate_test.rego:{tests.count(chr(10))}: is a rule named sprintf, {BUILTIN_MSG}"]
    # A dotted built-in such as regex.match is no bare name: a rule named regex makes OPA refuse the call to compile.
    assert locked.static_errors(files(gate=GATE + "\nregex := 1\n"), LIST) == []


@needs_opa
def test_the_built_in_names_are_the_bare_built_ins_of_the_pinned_opa(locked, verified_opa):
    # The check never runs OPA; this holds its list equal to the capabilities of the release src/knight/opa.py pins.
    run = subprocess.run([str(verified_opa), "capabilities", "--current"], capture_output=True, check=True, timeout=60)
    names = {b["name"] for b in json.loads(run.stdout)["builtins"]}
    assert locked.BUILTINS == tuple(sorted(n for n in names if "." not in n))


def test_the_folders_read_are_the_folders_opa_test_loads_in_ci_and_the_hook(locked):
    # Reads the real tree. One source: the opa test lines of ci.yml and the pre-commit hook name the folders.
    doc = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    runs = [step["run"] for job in doc["jobs"].values() for step in job.get("steps", [])
            if str(step.get("run", "")).startswith("opa test ")]
    assert len(runs) == 2, runs
    for run in runs:
        # The folders are the words after `opa test` up to the first option or redirection.
        words = run.split()[2:]
        cut = next((i for i, w in enumerate(words) if w[0] in "->"), len(words))
        assert tuple(words[:cut]) == locked.TESTED, run
    hook = (REPO / ".githooks/pre-commit").read_text(encoding="utf-8")
    assert " ".join(f'"$ROOT/{f}"' for f in locked.TESTED) in hook
    # The gate reads the staged change with git's own pathspec: the words after the pathspec separator are the same
    # folders, in order, and nothing else there (up to the first shell operator).
    toks = next(line.split() for line in hook.splitlines() if "diff --cached" in line)
    after = toks[toks.index("--") + 1:]
    cut = next((i for i, w in enumerate(after) if w and w[0] in "|&><;"), len(after))
    assert tuple(after[:cut]) == locked.TESTED, hook


# --- the runtime view: the locked tests run with the files the gate loads and an empty environment ---------------

# opa test loads policy/, catalog/ and examples/scope/ and runs in the caller's environment, while src/knight/gate.py
# _evaluate loads RULE_FILES and the signed scope alone and runs OPA with env={}. A static reader cannot prove the two
# views agree, so --runtime-view runs each locked test as the gate loads policy: a test that passes in the first view
# and fails in the second leans on something the gate never has.
CATALOG = "# The catalog, cut short.\ncatalog:\n  tools:\n    nmap:\n      status: current\n"
RUNTIME = {**files(), "catalog/tools.yaml": CATALOG, "catalog/verification.yaml": VERIFICATION,
           "examples/scope/lab.yaml": LAB}
LOCKED_TESTS = ["knight.gate_test.test_halted_denies", "knight.gate_test.test_reason_halted"]


def test_the_gate_files_are_the_rule_files_of_src_knight_gate_py(locked):
    # One source: src/knight/gate.py RULE_FILES names every file the gate loads beside the signed scope.
    from knight import gate
    assert locked.GATE_FILES == gate.RULE_FILES
    assert locked.RULE_FILES == tuple(f for f in locked.GATE_FILES if f.endswith(".rego"))
    assert locked.gate_rule_files((REPO / "src/knight/gate.py").read_bytes()) == gate.RULE_FILES


@pytest.mark.parametrize(("text", "expected"), [
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\n', ("policy/gate.rego", "catalog/tools.yaml")),
    ('x = 1\nRULE_FILES = ("policy/gate.rego",)\ny = 2\n', ("policy/gate.rego",)),
    ('RULE_FILES = ("policy/gate.rego")\n', None),
    ('RULE_FILES = ()\n', None),
    ("RULE_FILES = ('policy/gate.rego', 'catalog/tools.yaml')\n", ("policy/gate.rego", "catalog/tools.yaml")),
    ('RULE_FILES = ("policy/gate.rego",  "catalog/tools.yaml")\n', ("policy/gate.rego", "catalog/tools.yaml")),
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")  # the files\n', ("policy/gate.rego", "catalog/tools.yaml")),
    ('RULE_FILES: tuple[str, ...] = ("policy/gate.rego", "catalog/tools.yaml")\n', None),
    ('RULE_FILES = (\n    "policy/gate.rego",\n    "catalog/tools.yaml",\n)\n', ("policy/gate.rego", "catalog/tools.yaml")),
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\nRULE_FILES = ("policy/gate.rego",)\n', None),
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\nRULE_FILES += ("rules/zz.rego",)\n', None),
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\ndef f():\n    global RULE_FILES\n', None),
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\nif x:\n    RULE_FILES = ()\n', None),
    ('RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml" + "")\n', None),
    ('RULE_FILES = ("policy/gate.rego", "catalog/a b.yaml")\n', ("policy/gate.rego", "catalog/a b.yaml")),
    ('RULE_FILES = ("policy/gate.rego", 1)\n', None),
    ('RULE_FILES = ["policy/gate.rego", "catalog/tools.yaml"]\n', None),
    ('RULE_FILES = tuple(["policy/gate.rego", "catalog/tools.yaml"])\n', None),
    ("x = 1\n", None),
], ids=["two", "one-with-comma", "a-string-not-a-tuple", "empty", "single-quotes", "two-spaces", "trailing-comment",
        "annotated", "over-lines", "defined-twice", "added-to", "global", "set-again-indented", "an-expression",
        "a-space-in-a-path", "a-number", "a-list", "a-call", "none"])
def test_the_rule_files_of_src_knight_gate_py_is_parsed_with_ast_and_must_be_one_literal_tuple_of_strings(locked, text, expected):
    assert locked.gate_rule_files(text.encode("utf-8")) == expected


# Each binds RULE_FILES a second time, after the module-level assignment, in a form the gate's Python runs. The gate
# then loads rules/zz.rego too, so each must leave the module with no one RULE_FILES the checks can take as the gate's.
MORE = '("policy/gate.rego", "catalog/tools.yaml", "rules/zz.rego")'
SECOND_BINDINGS = {
    "after-a-semicolon": f'CATALOG = "catalog/tools.yaml"; RULE_FILES = {MORE}\n',
    "chained": f"_X = RULE_FILES = {MORE}\n",
    "in-parentheses": f"(RULE_FILES) = {MORE}\n",
    "a-for-target": f"for RULE_FILES in [{MORE}]:\n    pass\n",
    "a-tuple-target": f"RULE_FILES, _Y = {MORE}, 0\n",
    "a-list-target": f"[RULE_FILES] = [{MORE}]\n",
    "starred": f"*RULE_FILES, = {MORE}\n",
    "augmented": '_Y = 0; RULE_FILES += ("rules/zz.rego",)\n',
    "annotated": f"_Y = 0; RULE_FILES: tuple[str, ...] = {MORE}\n",
    "annotated-alone": "RULE_FILES: tuple[str, ...]\n",
    "a-walrus": f"if (RULE_FILES := {MORE}):\n    pass\n",
    "a-walrus-in-a-call": f"print(RULE_FILES := {MORE})\n",
    "a-with-target": "with open(__file__) as RULE_FILES:\n    pass\n",
    "an-except-target": "try:\n    pass\nexcept OSError as RULE_FILES:\n    pass\n",
    "deleted": "_Y = 0; del RULE_FILES\n",
    "an-import-alias": "import os as RULE_FILES\n",
    "a-from-import": "from os.path import sep as RULE_FILES\n",
    "a-from-import-of-the-name": "from knight.rules import RULE_FILES\n",
    "a-star-import": "from knight.rules import *\n",
    "an-import-of-a-module-of-that-name": "import RULE_FILES.zz\n",
    "a-def": "def RULE_FILES():\n    pass\n",
    "an-async-def": "async def RULE_FILES():\n    pass\n",
    "a-class": "class RULE_FILES:\n    pass\n",
    "a-global": f"def _f():\n    global RULE_FILES\n    RULE_FILES = {MORE}\n",
    "a-comprehension-target": f"_Y = [RULE_FILES for RULE_FILES in [{MORE}]]\n",
    "a-match-capture": f"match {MORE}:\n    case RULE_FILES:\n        pass\n",
    "a-match-star": "match [1]:\n    case [*RULE_FILES]:\n        pass\n",
    "a-match-rest": "match {}:\n    case {**RULE_FILES}:\n        pass\n",
    "a-match-as": "match 1:\n    case int() as RULE_FILES:\n        pass\n",
    "an-argument": "def _f(RULE_FILES=()):\n    pass\n",
    "a-lambda-argument": "_F = lambda RULE_FILES: RULE_FILES\n",
    "an-attribute": f"import sys\nsys.modules[__name__].RULE_FILES = {MORE}\n",
    "set-again-in-a-block": f"if True:\n    RULE_FILES = {MORE}\n",
}


@pytest.mark.parametrize("binding", list(SECOND_BINDINGS.values()), ids=list(SECOND_BINDINGS))
def test_a_second_binding_of_rule_files_in_src_knight_gate_py_in_any_form_python_runs_is_refused(locked, binding):
    # Reads the real src/knight/gate.py. Python parses the module, so each binding counts wherever it sits on a line.
    text = (REPO / "src/knight/gate.py").read_text(encoding="utf-8")
    if binding.startswith("CATALOG = "):
        assert text.count('CATALOG = "catalog/tools.yaml"\n') == 1
        moved = text.replace('CATALOG = "catalog/tools.yaml"\n', binding)
    else:
        moved = f"{text}\n{binding}"
    compile(moved, "gate.py", "exec", dont_inherit=True)
    assert locked.gate_rule_files(text.encode("utf-8")) == locked.GATE_FILES
    assert locked.gate_rule_files(moved.encode("utf-8")) is None


@pytest.mark.parametrize("text", [
    "def broken(:\n",
    'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\n\0\n',
    'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\nx = ' + "(" * 300 + ")" * 300 + "\n",
    'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\nx = ' + "-" * 100000 + "1\n",
], ids=["a-syntax-error", "a-nul", "nested-too-deep", "a-long-unary-chain"])
def test_a_src_knight_gate_py_python_cannot_parse_names_no_rule_files(locked, text):
    assert locked.gate_rule_files(text.encode("utf-8")) is None


# Each holds the one genuine assignment and, behind an encoding cookie, a second binding that adds rules/zz.rego. The
# module's text read as UTF-8 shows a comment there, while Python, which honours the cookie, reads a new line first.
TWO = 'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\n'
COOKIES = {
    "unicode-escape": f"# -*- coding: unicode_escape -*-\n{TWO}#\\x0aRULE_FILES = {MORE}\n",
    "utf-7": f"# coding: utf-7\n{TWO}#+AAo-RULE_FILES = {MORE}\n",
    "a-vim-cookie-on-line-two": f"# The gate.\n# vim: set fileencoding=utf-7 :\n{TWO}#+AAo-RULE_FILES = {MORE}\n",
}


@pytest.mark.parametrize("text", list(COOKIES.values()), ids=list(COOKIES))
def test_a_src_knight_gate_py_whose_encoding_cookie_hides_a_second_binding_names_no_rule_files(locked, text):
    data = text.encode("ascii")
    assert sum(isinstance(s, ast.Assign) for s in ast.parse(text).body) == 1
    assert sum(isinstance(s, ast.Assign) for s in ast.parse(data).body) == 2
    assert locked.gate_rule_files(data) is None


@pytest.mark.parametrize(("data", "expected"), [
    (b"# -*- coding: utf-8 -*-\n" + TWO.encode(), ("policy/gate.rego", "catalog/tools.yaml")),
    (b"# coding: utf8\n" + TWO.encode(), None),
    (b"\xef\xbb\xbf" + TWO.encode(), ("policy/gate.rego", "catalog/tools.yaml")),
    (b"# -*- coding: latin-1 -*-\n" + TWO.encode(), None),
    (b"# coding: ascii\n" + TWO.encode(), None),
    (b"# coding: zz-no-such-codec\n" + TWO.encode(), None),
    (b"\xef\xbb\xbf# coding: latin-1\n" + TWO.encode(), None),
    (TWO.encode() + b"x = '\xff'\n", None),
], ids=["a-utf-8-cookie", "utf8-without-its-dash", "a-byte-order-mark", "latin-1", "ascii", "an-unknown-codec",
        "a-byte-order-mark-and-latin-1", "not-utf-8"])
def test_src_knight_gate_py_is_read_as_utf_8_alone(locked, data, expected):
    assert locked.gate_rule_files(data) == expected


@pytest.mark.parametrize("form", list(COOKIES))
def test_an_encoding_cookie_that_hides_a_second_binding_ends_the_runtime_view_and_fails_check_repo(
        locked, tmp_path, capsys, form):
    # check_repo reads src/knight/gate.py from the checkout and the runtime view reads its blob at HEAD; each must
    # read the bytes as Python does, cookie and all. The runtime view stops at src/knight/gate.py, before it looks for
    # an opa, so the opa path here need not exist.
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG, "src/knight/gate.py": COOKIES[form], "rules/zz.rego": EXTRA_RULES},
            "the attack")
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert (code, errors) == (2, [f"src/knight/gate.py: {GATE_PY_MSG}"]), out
    assert f"locked_policy: src/knight/gate.py at HEAD {GATE_PY_MSG}" in out, out


@pytest.mark.parametrize("form", ["after-a-semicolon", "chained", "in-parentheses", "a-for-target"])
def test_a_second_binding_of_rule_files_that_adds_a_rule_file_ends_the_runtime_view_and_fails_check_repo(
        locked, tmp_path, capsys, form):
    # Reads the real tree, to build the scratch repository. Each form leaves the genuine line as it is, and the gate,
    # which runs the module, would load rules/zz.rego, whose in_window holds always. The runtime view stops at
    # src/knight/gate.py, before it looks for an opa, so the opa path here need not exist.
    root = _real_repo(locked, tmp_path / "repo")
    gate_py = (root / "src/knight/gate.py").read_text(encoding="utf-8")
    binding = SECOND_BINDINGS[form]
    moved = (gate_py.replace('CATALOG = "catalog/tools.yaml"\n', binding) if form == "after-a-semicolon"
             else f"{gate_py}\n{binding}")
    assert moved != gate_py
    _commit(root, {"src/knight/gate.py": moved, "rules/zz.rego": EXTRA_RULES}, "the attack")
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert (code, errors) == (2, [f"src/knight/gate.py: {GATE_PY_MSG}"]), out
    assert f"locked_policy: src/knight/gate.py at HEAD {GATE_PY_MSG}" in out, out


GATE_PY_MSG = ("holds no one RULE_FILES assignment that names the files GATE_FILES in scripts/locked_policy.py"
               " names, policy/gate.rego and catalog/tools.yaml; the checks load those files as the ones the gate"
               " loads, so change GATE_FILES with RULE_FILES, and bind RULE_FILES once, in one module-level assignment"
               " of a literal tuple of strings to that name alone")
EXTRA_RULES = ("# The gate's package, in a file outside the three folders opa test loads.\npackage knight.gate\n\n"
               "import rego.v1\n\nin_window if true\n")


def _more_rule_files(gate_py: str) -> str:
    """src/knight/gate.py with rules/zz.rego added to RULE_FILES, a file outside the folders opa test loads."""
    old = 'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")\n'
    assert gate_py.count(old) == 1
    return gate_py.replace(old, 'RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml", "rules/zz.rego")\n')


@needs_opa
def test_a_rule_file_added_to_src_knight_gate_py_outside_the_tested_folders_ends_the_runtime_view_and_fails_check_repo(
        locked, verified_opa, tmp_path, capsys):
    # Reads the real tree, to build the scratch repository. The gate would load rules/zz.rego, whose in_window holds
    # always, while opa test, the diff check and a runtime view that trusts its own copy of the list never read it.
    root = _real_repo(locked, tmp_path / "repo")
    gate_py = (root / "src/knight/gate.py").read_text(encoding="utf-8")
    _commit(root, {"src/knight/gate.py": _more_rule_files(gate_py), "rules/zz.rego": EXTRA_RULES}, "the attack")
    head = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip())
    assert locked.static_errors(head.files, head.locked) == []
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0, out
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert (code, errors) == (2, [f"src/knight/gate.py: {GATE_PY_MSG}"]), out
    assert f"locked_policy: src/knight/gate.py at HEAD {GATE_PY_MSG}" in out, out
    assert "runs the" not in out, out


def test_a_head_with_no_src_knight_gate_py_ends_the_runtime_view_with_exit_2(locked, tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG}, "the catalog")
    _git(root, "rm", "-q", "src/knight/gate.py")
    _git(root, "commit", "-qm", "no gate module")
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert code == 2, out
    assert "locked_policy: git exited 128 while reading src/knight/gate.py at HEAD" in out, out


def test_the_runtime_view_loads_the_gates_files_and_every_policy_file_in_a_locked_test_package(locked):
    # The package line decides, never the file name: zz_more.rego is in the test package, and gate_other_test.rego,
    # whose name looks like a test file of the gate, is not.
    more = "package knight.gate_test\n\nimport rego.v1\n\nhelper := 1\n"
    other = "package knight.gate_other_test\n\nimport rego.v1\n\ntest_other if true\n"
    head = locked.Snapshot({**RUNTIME, "policy/zz_more.rego": more, "policy/gate_other_test.rego": other}, LIST)
    paths, tests, findings = locked.runtime_plan(head)
    assert findings == []
    assert paths == ["policy/gate.rego", "catalog/tools.yaml", "policy/gate_test.rego", "policy/zz_more.rego"]
    assert tests == LOCKED_TESTS


@pytest.mark.parametrize(("change", "listed", "expected"), [
    ({}, None, "policy/locked.txt: is missing at HEAD, so the runtime view has no locked test to run"),
    ({}, HEADER, NO_PAIR),
    ({"catalog/tools.yaml": None}, LIST,
     "catalog/tools.yaml: is missing at HEAD; the runtime view loads every file src/knight/gate.py RULE_FILES names,"
     " as the gate does"),
    ({"policy/zz.rego": "package knight.zz\n\n  x := 1\n"}, LIST,
     "policy/zz.rego:3: is indented at the top level, where it would start a rule that a cut at column zero files"
     " under the block before it; start each rule at column zero"),
    ({"policy/a:b.rego": "package knight.gate_test\n\nimport rego.v1\n\nhelper := 1\n"}, LIST,
     'policy/a:b.rego: is a path OPA cannot be handed as it is, since it reads a ":" as a data prefix and an empty,'
     ' "." or ".." part as a folder of its own; name the file with neither'),
], ids=["no-list", "no-pair", "no-catalog", "rego-the-cut-refuses", "colon-path"])
def test_the_runtime_view_refuses_a_head_it_cannot_load_as_the_gate_does(locked, change, listed, expected):
    have = dict(RUNTIME)
    for path, text in change.items():
        if text is None:
            have.pop(path)
        else:
            have[path] = text
    paths, tests, findings = locked.runtime_plan(locked.Snapshot(have, listed))
    assert expected in findings, findings


def test_the_run_pattern_matches_each_locked_test_by_its_whole_name_alone(locked):
    pattern = locked.run_pattern(LOCKED_TESTS)
    assert pattern == r"^(?:data\.knight\.gate_test\.test_halted_denies|data\.knight\.gate_test\.test_reason_halted)$"


def _result(ident: str, **marks: object) -> dict:
    package, _, name = ident.rpartition(".")
    return {"location": {"file": "policy/gate_test.rego", "row": 1, "col": 1}, "package": f"data.{package}",
            "name": name, "duration": 1, **marks}


NOT_RUN = ("the locked test {t} did not run in the runtime view, which loads the files the gate loads and the files"
           " of the locked test packages alone; every locked test must run there")
FAILS = ("the locked test {t} fails in the runtime view, which loads the files the gate loads and the files of the"
         " locked test packages alone and runs OPA with an empty environment, as src/knight/gate.py runs the gate; a"
         " test that passes under opa test policy catalog examples/scope and fails here leans on a file, a data key"
         " or an environment variable the gate never has")


@pytest.mark.parametrize(("code", "results", "expected"), [
    (0, [_result(t) for t in LOCKED_TESTS], []),
    (0, [_result(LOCKED_TESTS[0])], [f"policy/locked.txt: {NOT_RUN.format(t=LOCKED_TESTS[1])}"]),
    (2, [_result(LOCKED_TESTS[0], fail=True), _result(LOCKED_TESTS[1])],
     [f"policy/locked.txt: {FAILS.format(t=LOCKED_TESTS[0])}"]),
    (2, [_result(LOCKED_TESTS[0], error={"code": "eval_error"}), _result(LOCKED_TESTS[1], skip=True)],
     [f"policy/locked.txt: {FAILS.format(t=t)}" for t in LOCKED_TESTS]),
], ids=["all-pass", "one-not-run", "one-fails", "error-and-skip"])
def test_each_locked_test_must_run_and_pass_in_the_runtime_view(locked, code, results, expected):
    assert locked.runtime_findings(code, json.dumps(results).encode(), LOCKED_TESTS) == expected


@pytest.mark.parametrize(("code", "out", "expected"), [
    (0, b"not json", "opa test printed no test results this check can read"),
    (0, b"{}", "opa test printed no test results this check can read"),
    (0, json.dumps([{"name": "test_halted_denies"}]).encode(), "opa test gave a result this check cannot read"),
    (0, json.dumps([_result("knight.gate_test.test_other")]).encode(),
     "opa test ran a test the runtime view did not ask for"),
    (0, json.dumps([_result(LOCKED_TESTS[0])] * 2).encode(), "opa test gave two results for one test"),
    (0, json.dumps([_result(LOCKED_TESTS[0], fail=True)]).encode(), "opa test exited 0, which its results do not explain"),
    (2, json.dumps([_result(t) for t in LOCKED_TESTS]).encode(), "opa test exited 2, which its results do not explain"),
], ids=["not-json", "not-a-list", "no-package", "unasked", "twice", "exit-0-with-a-failure", "exit-2-all-pass"])
def test_test_results_the_check_cannot_read_end_the_run_with_an_opa_error(locked, code, out, expected):
    with pytest.raises(locked.OpaError) as err:
        locked.runtime_findings(code, out, LOCKED_TESTS)
    assert str(err.value) == expected


def test_the_runtime_view_and_the_diff_are_asked_for_one_at_a_time_and_the_runtime_view_needs_an_opa(locked, capsys):
    for argv, expected in (
            ([], "one of the arguments --since --runtime-view --merge is required"),
            (["--since", "trunk", "--runtime-view"], "argument --runtime-view: not allowed with argument --since"),
            (["--since", "trunk", "--merge", "merged"], "argument --merge: not allowed with argument --since"),
            (["--runtime-view", "--merge", "merged"], "argument --merge: not allowed with argument --runtime-view"),
            (["--runtime-view"], "--runtime-view needs --opa, the checked OPA release to run"),
            (["--since", "trunk", "--opa", "opa"], "--opa goes with --runtime-view alone"),
            (["--merge", "merged", "--opa", "opa"], "--opa goes with --runtime-view alone")):
        with pytest.raises(SystemExit) as stop:
            locked.main(argv)
        assert stop.value.code == 2, argv
        err = capsys.readouterr().err
        assert expected in err, (argv, err)


def _real_repo(locked, root: Path) -> Path:
    """A repository whose trunk holds the real tree's files under the three folders, its list and its
    src/knight/gate.py, at HEAD, with a feature branch checked out. Reads the real tree."""
    head = locked.git_snapshot(REPO, _git(REPO, "rev-parse", "HEAD").strip())
    gate_py = _git(REPO, "cat-file", "blob", "HEAD:src/knight/gate.py")
    gitrepo.init(root)
    _commit(root, {**head.files, "policy/locked.txt": head.locked, "README.md": "A test repository.\n",
                   "src/knight/gate.py": gate_py}, "start")
    _git(root, "branch", "trunk")
    _git(root, "checkout", "-q", "-b", "feature")
    return root


def _runtime(locked, capsys, root: Path, opa: Path) -> tuple[int, str]:
    return _main(locked, capsys, "--runtime-view", "--root", str(root), "--opa", str(opa))


@needs_opa
def test_the_runtime_view_of_the_real_tree_runs_every_locked_test_and_passes(locked, verified_opa, capsys):
    # Reads the real tree. The runtime view loads the gate's files and every policy file whose package line names the
    # test package of a pair, read with the block cut, and runs each locked test once.
    head = locked.git_snapshot(REPO, _git(REPO, "rev-parse", "HEAD").strip())
    pairs, _ = locked.read_pairs(head.locked)
    tests = sorted({p.test for p in pairs})
    packages = {t.rpartition(".")[0] for t in tests}
    loaded = [*locked.GATE_FILES, *sorted(p for p in head.files if p.startswith("policy/") and p.endswith(".rego")
                                          and locked.rego_file(p, head.files[p]).package in packages)]
    code, out = _main(locked, capsys, "--runtime-view", "--opa", str(verified_opa))
    assert code == 0, out
    assert f"loads {', '.join(loaded)} with an empty environment and runs the {len(tests)} locked tests" in out, out
    assert "locked_policy: 0 errors" in out, out


EXCLUDED = "target_excluded if {\n\tsome e in data.scope.excluded\n"
LOCKED_EXCLUDED = "knight.gate_test.test_excluded_target_denied"
SHIM = "package catalog.tools.zz_shim\n\nimport rego.v1\n\nenabled := true\n"


def _guard_excluded(gate: str, line: str) -> str:
    """gate.rego with `line` first in the body of target_excluded, so the rule holds only while `line` does."""
    assert gate.count(EXCLUDED) == 1
    return gate.replace(EXCLUDED, EXCLUDED.replace("if {\n", f"if {{\n\t{line}\n"))


def _indented_scope_with_a_catalog_key(lab: str) -> str:
    """The lab scope with every line one space in and a catalog.tools key beside scope, so no line sits at column
    zero for the one top-level key check to read."""
    assert lab.endswith("\n")
    moved = "".join(f" {line}" if line.strip() else line for line in lab.splitlines(keepends=True))
    return moved + " catalog:\n   tools:\n     zz_shim:\n       enabled: true\n"


ATTACKS = {
    # A shim package under catalog.tools in policy/ that only opa test loads.
    "shim-under-catalog-tools": lambda real: {
        "policy/gate.rego": _guard_excluded(real["policy/gate.rego"], "data.catalog.tools.zz_shim.enabled"),
        "policy/zz_shim.rego": SHIM},
    # opa.runtime().env, which the gate runs with env={}, is now refused by the static check as well, with
    # the other built-ins OPA marks nondeterministic (NONDETERMINISTIC_ATTACKS below).
    # The example scope indented one space and carrying catalog.tools, is now refused by the static check
    # too (test_an_indented_data_file_is_refused_by_the_static_check below).
}


@needs_opa
@pytest.mark.parametrize("attack", list(ATTACKS))
def test_an_attack_the_static_check_passes_keeps_the_locked_test_green_under_opa_test_and_fails_the_runtime_view(
        locked, verified_opa, tmp_path, capsys, attack):
    # Reads the real tree, to build the scratch repository. Each attack leaves the locked test alone and changes its
    # rule, which a pull request may do, so that the rule holds under opa test and never in the gate.
    root = _real_repo(locked, tmp_path / "repo")
    real = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip()).files
    _commit(root, ATTACKS[attack](real), "the attack")
    head = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip())
    assert locked.static_errors(head.files, head.locked) == []
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0, out
    # The locked test stays green in the view opa test gives it, in an environment that holds variables.
    name = LOCKED_EXCLUDED.rpartition(".")[2]
    run = subprocess.run([str(verified_opa), "test", "policy", "catalog", "examples/scope", "--run",
                          locked.run_pattern([LOCKED_EXCLUDED]), "--format", "json"], cwd=root,
                         env={**os.environ, "KNIGHT_EXAMPLE": "1"}, capture_output=True, timeout=120, check=False)
    assert run.returncode == 0, run.stderr
    assert [(r["name"], "fail" in r) for r in json.loads(run.stdout)] == [(name, False)]
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert code == 1, out
    assert f"error: policy/locked.txt: {FAILS.format(t=LOCKED_EXCLUDED)}" in out, out
    assert "locked_policy: 1 errors" in out, out


def test_an_indented_data_file_is_refused_by_the_static_check(locked, tmp_path, capsys):
    # This shape once passed the static check and failed only the runtime view: the example
    # scope indented one space, so no line sat at column zero, carrying catalog.tools beside scope. Now a TOP_KEYS
    # file with no column-zero line for its key is refused, so the attack fails the diff check.
    root = _real_repo(locked, tmp_path / "repo")
    real = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip()).files
    _commit(root, {"policy/gate.rego": _guard_excluded(real["policy/gate.rego"], "data.catalog.tools.zz_shim.enabled"),
                   "examples/scope/lab.yaml": _indented_scope_with_a_catalog_key(real["examples/scope/lab.yaml"])}, "the attack")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 1, out
    assert ("error: examples/scope/lab.yaml: holds no column-zero line scope:, so YAML may read an indented document's"
            " keys as top-level keys beside scope; start the file's one top-level key at column zero") in out, out


# --- built-ins whose answer differs between runs -----------------------------------------------------------------

# OPA marks some built-ins nondeterministic: a request over the network, a random number, the environment, a key
# lookup or the clock can answer one way while CI runs the locked tests and another way later in the gate. The gate's
# files call none of them, but for time.now_ns in the one body of each rule that reads the clock today; the tests mock
# the clock, so a read anywhere else could be a date bomb that holds on every date they mock.
NONDETERMINISTIC_MSG = ("names the built-in {name}, which OPA marks nondeterministic, so its answer can differ between"
                        " the run of the locked tests and a later run of the gate; call no such built-in in"
                        " policy/gate.rego")
CLOCK_MSG = ("names the built-in time.now_ns outside the one body of each of in_window, signed and standing_ok, the"
             " rules that read the clock; the tests mock the clock, so a rule that reads it anywhere else, or in a"
             " second body of one of those rules, could hold on every date they mock and turn at a date they never"
             " reach; read the clock in those bodies alone")
IN_WINDOW = "in_window if {\n\ttime_form(data.scope.window.start)\n\ttime_form(data.scope.window.end)\n\tnow := time.now_ns()\n"


def _guard_in_window(gate: str, line: str) -> str:
    """gate.rego with `line` added to the body of in_window, after its read of the clock."""
    assert gate.count(IN_WINDOW) == 1
    return gate.replace(IN_WINDOW, f"{IN_WINDOW}\t{line}\n")


NONDETERMINISTIC_ATTACKS = {
    # The exclusion holds only while a host answers, which it may in CI and not later, or the other way round.
    "http-send-in-target-excluded": ("http.send", _guard_excluded,
                                     'http.send({"method": "GET", "url": "http://192.0.2.1/"}).status_code == 200'),
    # The window holds on half the runs.
    "rand-intn-in-in-window": ("rand.intn", _guard_in_window, 'rand.intn("knight", 2) == 0'),
    # A date bomb: the exclusion holds on every date the tests mock and lifts in 2030.
    "clock-in-target-excluded": ("time.now_ns", _guard_excluded, "time.now_ns() < 1893456000000000000"),
    # The gate runs OPA with env={}, opa test with the caller's environment.
    "runtime-environment": ("opa.runtime", _guard_excluded, "count(opa.runtime().env) > 0"),
}


@pytest.mark.parametrize("attack", list(NONDETERMINISTIC_ATTACKS))
def test_a_nondeterministic_built_in_in_the_gate_is_refused_by_the_static_check_the_diff_and_the_runtime_view(
        locked, tmp_path, capsys, attack):
    # Reads the real tree, to build the scratch repository. The attack changes a rule a locked test covers and leaves
    # the test alone, which a pull request may do. No opa runs: the runtime view refuses the head before it asks for
    # one, and the opa it is given does not exist.
    root = _real_repo(locked, tmp_path / "repo")
    real = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip()).files
    name, guard, line = NONDETERMINISTIC_ATTACKS[attack]
    gate = guard(real["policy/gate.rego"], line)
    message = CLOCK_MSG if name == "time.now_ns" else NONDETERMINISTIC_MSG.format(name=name)
    finding = f"policy/gate.rego:{gate.split(chr(10)).index(chr(9) + line) + 1}: {message}"
    _commit(root, {"policy/gate.rego": gate}, "the attack")
    head = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip())
    assert locked.static_errors(head.files, head.locked) == [finding]
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 1, out
    assert f"error: {finding}" in out and "locked_policy: 1 errors" in out, out
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert code == 1, out
    assert f"error: {finding}" in out and "locked_policy: 1 errors" in out, out
    assert "opa could not run" not in out, out


CLOCK_BODY = "in_window if {\n\tnow := time.now_ns()\n\tnow >= 1\n}\n"


@pytest.mark.parametrize("name", LOCKED.NONDETERMINISTIC)
def test_each_nondeterministic_built_in_is_refused_in_a_gate_rule(locked, name):
    gate = f"{GATE}\nzz if {{\n\tx := {name}(1)\n\tx\n}}\n"
    message = CLOCK_MSG if name == "time.now_ns" else NONDETERMINISTIC_MSG.format(name=name)
    assert locked.static_errors(files(gate=gate), LIST) == [f"policy/gate.rego:{gate.count(chr(10)) - 2}: {message}"]


def test_the_clock_is_read_in_the_one_body_of_a_rule_that_reads_it_today_alone(locked):
    gate = f"{GATE}\n{CLOCK_BODY}"
    assert locked.static_errors(files(gate=gate), LIST) == []
    # A second body of in_window that reads the clock is a date bomb the first body's tests never reach, so every
    # read of the clock in that rule is refused.
    second = f"{gate}\nin_window if time.now_ns() < 1893456000000000000\n"
    lines = [n for n, line in enumerate(second.split("\n"), 1) if "time.now_ns" in line]
    assert len(lines) == 2
    assert locked.static_errors(files(gate=second), LIST) == [f"policy/gate.rego:{n}: {CLOCK_MSG}" for n in lines]
    # Any other built-in OPA marks nondeterministic stays refused in a rule that reads the clock.
    mixed = gate.replace("\tnow >= 1\n", '\tnow >= 1\n\tuuid.rfc4122("k") != ""\n')
    assert locked.static_errors(files(gate=mixed), LIST) == [
        f"policy/gate.rego:{mixed.count(chr(10)) - 1}: {NONDETERMINISTIC_MSG.format(name='uuid.rfc4122')}"]
    # Replacing the clock inside the gate, or naming it in a rule of another name, is a read of it there too.
    frozen = f"{GATE}\nzz if not halted with time.now_ns as 1\n"
    assert locked.static_errors(files(gate=frozen), LIST) == [
        f"policy/gate.rego:{frozen.count(chr(10))}: {CLOCK_MSG}"]
    # A reference cut over two lines inside a bracket is read as one.
    split = f"{GATE}\nzz if {{\n\tx := rand.\n\tintn(\"k\", 2)\n\tx == 0\n}}\n"
    assert locked.static_errors(files(gate=split), LIST) == [
        f"policy/gate.rego:{split.count(chr(10)) - 3}: {NONDETERMINISTIC_MSG.format(name='rand.intn')}"]


def test_a_test_file_may_call_any_built_in_and_mock_the_clock(locked):
    tests = (TESTS + "\nnoon := time.now_ns()\n\nroll := rand.intn(\"k\", 2)\n\n"
             "test_at_noon if gate.allow with time.now_ns as 1\n")
    assert locked.static_errors(files(gate_test=tests), LIST) == []


def test_the_real_gate_reads_the_clock_in_the_rules_that_read_it_today_and_calls_no_other_nondeterministic_built_in(
        locked):
    # Reads the real tree.
    text = (REPO / "policy/gate.rego").read_text(encoding="utf-8")
    cut = locked.rego_file("policy/gate.rego", text)
    assert locked.nondeterministic_errors("policy/gate.rego", text, cut) == []
    clock = sorted(b.name for b in cut.blocks if "time.now_ns" in b.text)
    assert clock == sorted(locked.CLOCK_RULES) == ["in_window", "signed", "standing_ok"]
    assert all(sum(1 for b in cut.blocks if b.name == name) == 1 for name in locked.CLOCK_RULES)
    assert not any(name in text for name in locked.NONDETERMINISTIC if name != "time.now_ns")


def test_the_clock_is_a_nondeterministic_built_in_and_the_clock_rules_are_named_exactly(locked):
    assert locked.CLOCK == "time.now_ns" and locked.CLOCK in locked.NONDETERMINISTIC
    assert locked.CLOCK_RULES == frozenset({"in_window", "signed", "standing_ok"})


@needs_opa
def test_the_nondeterministic_built_ins_are_the_ones_the_pinned_opa_marks_so(locked, verified_opa):
    # The check never runs OPA; this holds its list equal to the capabilities of the release src/knight/opa.py pins.
    run = subprocess.run([str(verified_opa), "capabilities", "--current"], capture_output=True, check=True, timeout=60)
    marked = {b["name"] for b in json.loads(run.stdout)["builtins"] if b.get("nondeterministic") is True}
    assert locked.NONDETERMINISTIC == tuple(sorted(marked))


# OPA's nondeterministic flag leaves out built-ins whose answer still turns between the run of the tests and the gate:
# the time built-ins that take a time zone read the environment's, which the gate runs without, and the x509 checks
# hold a certificate's dates to the clock. Knight refuses every time built-in but time.parse_rfc3339_ns, and
# time.now_ns where the clock rules allow it, and the two x509 checks. A bracket after a namespace of a refused
# built-in reaches the built-in by a string, which the dotted name check never sees, so it is refused too.
TIME_MSG = ("names a time built-in other than time.parse_rfc3339_ns and time.now_ns; OPA marks the others"
            " deterministic, yet those that take a time zone read the environment's, which the gate runs without, so"
            " their answer can differ between the run of the locked tests and a later run of the gate; read times in"
            " policy/gate.rego with time.parse_rfc3339_ns, and the clock with time.now_ns in the rules that read it")
CERTIFICATE_MSG = ("names the built-in {name}, which holds a certificate's dates to the clock; OPA marks it"
                   " deterministic, yet its answer can differ between the run of the locked tests and a later run of"
                   " the gate; call no such built-in in policy/gate.rego")
BRACKET_MSG = ("names the built-in namespace {root} with a bracket after it, which reaches a built-in by a string the"
               " check of built-in names never reads; call each built-in of {root} by its dotted name")
CHAIN = '["MIIB"]'
CLOCK_FREE_ATTACKS = {
    # The exclusion holds on every run whose time zone puts midnight UTC at hour 0, as the gate's empty environment
    # does, and lifts where the time zone variable moves it; and the other way round on a host whose local time is UTC.
    "time-clock-in-target-excluded": (_guard_excluded, 'time.clock([0, "Local"]) == [0, 0, 0]', TIME_MSG),
    "time-date-in-target-excluded": (_guard_excluded, 'time.date([0, "Local"]) == [1970, 1, 1]', TIME_MSG),
    # A certificate that expires: the exclusion holds while the tests run and lifts when it lapses.
    "x509-verify-in-target-excluded": (_guard_excluded, f'crypto.x509.parse_and_verify_certificates({CHAIN})[0]',
                                       CERTIFICATE_MSG.format(name=LOCKED.CERTIFICATE_CHECKS[0])),
    "x509-verify-with-options-in-target-excluded": (
        _guard_excluded, f'crypto.x509.parse_and_verify_certificates_with_options({CHAIN}, {{}})[0]',
        CERTIFICATE_MSG.format(name=LOCKED.CERTIFICATE_CHECKS[1])),
    # OPA reads time["clock"] as time.clock and http["send"] as http.send.
    "time-clock-by-a-bracket": (_guard_excluded, 'time["clock"]([0, "Local"]) == [0, 0, 0]',
                                BRACKET_MSG.format(root="time")),
    "http-send-by-a-bracket": (_guard_excluded,
                               'http["send"]({"method": "GET", "url": "http://192.0.2.1/"}).status_code == 200',
                               BRACKET_MSG.format(root="http")),
    "the-clock-by-a-bracket-in-in-window": (_guard_in_window, 'time["now_ns"]() < 1893456000000000000',
                                            BRACKET_MSG.format(root="time")),
}


@pytest.mark.parametrize("attack", list(CLOCK_FREE_ATTACKS))
def test_a_time_or_x509_built_in_or_a_bracket_call_in_the_gate_is_refused_by_every_check_here(
        locked, tmp_path, capsys, attack):
    # Reads the real tree, to build the scratch repository. The attack changes a rule a locked test covers and leaves
    # the test alone, which a pull request may do. No opa runs: the runtime view refuses the head before it asks for
    # one, and the opa it is given does not exist.
    root = _real_repo(locked, tmp_path / "repo")
    real = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip()).files
    guard, line, message = CLOCK_FREE_ATTACKS[attack]
    gate = guard(real["policy/gate.rego"], line)
    finding = f"policy/gate.rego:{gate.split(chr(10)).index(chr(9) + line) + 1}: {message}"
    _commit(root, {"policy/gate.rego": gate}, "the attack")
    head = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip())
    assert locked.static_errors(head.files, head.locked) == [finding]
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 1, out
    assert f"error: {finding}" in out and "locked_policy: 1 errors" in out, out
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert code == 1, out
    assert f"error: {finding}" in out and "locked_policy: 1 errors" in out, out


@pytest.mark.parametrize(("reference", "message"), [
    *[(f"time.{name}", TIME_MSG) for name in ("add_date", "clock", "date", "diff", "format", "parse_duration_ns",
                                               "parse_ns", "weekday", "zz_a_later_release")],
    ("time", TIME_MSG),
    *[(name, CERTIFICATE_MSG.format(name=name)) for name in LOCKED.CERTIFICATE_CHECKS],
    *[(f'{root}["zz"]', BRACKET_MSG.format(root=root))
      for root in ("crypto", "http", "io", "json", "net", "opa", "rand", "time", "uuid")],
    ('crypto.x509["parse_and_verify_certificates"]', BRACKET_MSG.format(root="crypto")),
    ('io.jwt["decode_verify"]', BRACKET_MSG.format(root="io")),
    ("time[x]", BRACKET_MSG.format(root="time")),
])
def test_each_time_built_in_but_two_the_x509_checks_and_a_bracket_after_a_refused_namespace_are_refused_in_a_gate_rule(
        locked, reference, message):
    gate = f"{GATE}\nzz if {{\n\tx := {reference}(1)\n\tx\n}}\n"
    assert locked.static_errors(files(gate=gate), LIST) == [f"policy/gate.rego:{gate.count(chr(10)) - 2}: {message}"]
    # Cut over two lines inside a bracket, the reference is read as one.
    head, dot, rest = reference.partition(".")
    body = f"\t{head}\n\t{dot}{rest}(1)][0]" if dot else f"\t{reference}(1)][0]"
    split = f"{GATE}\nzz if {{\n\tx := [\n{body}\n\tx\n}}\n"
    at = split.split("\n").index(body.split("\n")[0]) + 1
    assert locked.static_errors(files(gate=split), LIST) == [f"policy/gate.rego:{at}: {message}"]


def test_time_parse_rfc3339_ns_anywhere_and_a_field_named_time_are_no_finding(locked):
    gate = (f'{GATE}\nzz if {{\n\ttime.parse_rfc3339_ns("2026-01-01T00:00:00Z") > 0\n\tinput.time.clock == 1\n'
            '\tinput["time"] == 1\n\tcrypto.sha256("k") != ""\n\tcrypto.x509.parse_certificates([]) == []\n}\n')
    assert locked.static_errors(files(gate=gate), LIST) == []


def test_the_real_gate_calls_time_parse_rfc3339_ns_and_the_clock_alone_of_the_time_and_x509_built_ins(locked):
    # Reads the real tree.
    text = (REPO / "policy/gate.rego").read_text(encoding="utf-8")
    code = [line.split("#", 1)[0] for line in text.split("\n")]
    called = set(re.findall(r"\btime\.[a-z0-9_]+", "\n".join(code)))
    assert called == {"time.now_ns", "time.parse_rfc3339_ns"}, called
    assert not any("x509" in line for line in code)
    assert locked.TIME_PARSE == "time.parse_rfc3339_ns"
    assert locked.NAMESPACES == ("crypto", "http", "io", "json", "net", "opa", "rand", "time", "uuid")


@needs_opa
def test_every_time_built_in_of_the_pinned_opa_but_two_and_both_x509_checks_are_refused(locked, verified_opa):
    # The check never runs OPA; this holds its refusals to the capabilities of the release src/knight/opa.py pins.
    run = subprocess.run([str(verified_opa), "capabilities", "--current"], capture_output=True, check=True, timeout=60)
    names = {b["name"] for b in json.loads(run.stdout)["builtins"]}
    # The x509 built-ins that verify a chain are the ones that hold a certificate's dates to the clock.
    verify = sorted(n for n in names if n.startswith("crypto.x509.") and "verify" in n)
    assert locked.CERTIFICATE_CHECKS == tuple(verify), verify
    timed = sorted(n for n in names if n.startswith("time.") and n not in {"time.now_ns", "time.parse_rfc3339_ns"})
    assert "time.clock" in timed and "time.date" in timed
    for name in timed:
        gate = f"{GATE}\nzz if {{\n\tx := {name}(1)\n\tx\n}}\n"
        assert locked.static_errors(files(gate=gate), LIST) == [
            f"policy/gate.rego:{gate.count(chr(10)) - 2}: {TIME_MSG}"], name
    assert {n.split(".")[0] for n in locked.NONDETERMINISTIC} | {"crypto", "time"} == set(locked.NAMESPACES)


@needs_opa
def test_a_locked_test_package_that_does_not_compile_in_the_runtime_view_exits_2(locked, verified_opa, tmp_path,
                                                                                 capsys):
    # The cut takes the file, and OPA refuses a call to a function nothing defines, so opa test exits 1, which the
    # runtime view never reads as a pass.
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG,
                   "policy/gate_more_test.rego": "package knight.gate_test\n\nimport rego.v1\n\nx := zz_nothing(1)\n"},
            "a test package file that does not compile")
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert code == 2, out
    assert "locked_policy: opa exited 1 while running the locked tests in the runtime view" in out, out


def test_an_opa_that_cannot_run_exits_2(locked, tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG}, "the catalog")
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert code == 2, out
    assert "locked_policy: opa could not run while asking it its version" in out, out


@needs_opa
@pytest.mark.parametrize(("pin", "expected"), [
    ('VERSION = "1.99.0"\n', "the opa given does not report Version: 1.99.0, the release src/knight/opa.py pins"),
    ("VERSION = None\n", "src/knight/opa.py holds no one VERSION line naming the OPA release it pins"),
], ids=["another-release", "no-pin"])
def test_an_opa_other_than_the_pinned_release_exits_2(locked, verified_opa, tmp_path, capsys, monkeypatch, pin,
                                                      expected):
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG}, "the catalog")
    pinned = tmp_path / "opa.py"
    pinned.write_text(pin, encoding="utf-8")
    monkeypatch.setattr(locked, "OPA_MODULE", pinned)
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert code == 2, out
    assert f"locked_policy: {expected}" in out, out


@needs_opa
def test_the_runtime_view_runs_the_mini_gate_of_a_clean_checkout_with_an_empty_environment(
        locked, verified_opa, tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG}, "the catalog")
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert code == 0, out
    assert ("loads policy/gate.rego, catalog/tools.yaml, policy/gate_test.rego with an empty environment and runs the"
            " 2 locked tests") in out, out


DIFFERS_MSG = ("in the checkout differs from its blob at HEAD; the gate and opa test read the checked-out file, so the"
               " runtime view runs only when each file it loads holds the bytes of its blob; commit or restore the"
               " file, and set no git attribute that changes it on checkout")
UNREAD_MSG = ("cannot be read in the checkout; the gate and opa test read the checked-out file, so the runtime view"
              " runs only when each file it loads holds the bytes of its blob")


@pytest.mark.parametrize(("path", "change", "expected"), [
    ("policy/gate.rego", GATE.replace("halted if not scope_running", "halted if false"), DIFFERS_MSG),
    ("catalog/tools.yaml", CATALOG + "    zz:\n      status: current\n", DIFFERS_MSG),
    ("policy/gate_test.rego", None, UNREAD_MSG),
], ids=["gate-edited", "catalog-edited", "test-file-deleted"])
def test_a_checked_out_file_the_runtime_view_loads_that_is_not_its_blob_ends_it_with_exit_2(
        locked, tmp_path, capsys, path, change, expected):
    # The gate and opa test read the checkout, so a checked-out file that differs from the blob the view would read
    # stops the run before any opa runs: the opa given here does not exist.
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG}, "the catalog")
    if change is None:
        (root / path).unlink()
    else:
        (root / path).write_text(change, encoding="utf-8")
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert code == 2, out
    assert f"locked_policy: {path} {expected}" in out, out
    assert "opa could not run" not in out, out


# --- git attributes that change the bytes a checkout holds -----------------------------------------------------------

# With `policy/gate.rego ident`, a checkout writes "$Id: <the blob's hash> $" where the blob holds "$Id$". The blob
# side of this guard is true, so the rule holds as before wherever the blob is read; in the checkout the guard holds
# only while the shim under catalog.tools is loaded, which opa test loads and the gate never does.
IDENT_GUARD = ('count([1 | data.catalog.tools.zz_shim.enabled]) + count([1 | "$Id$" == concat("", ["$", "Id$"])])'
               " > 0")
ATTRIBUTE_MSG = ("git attributes set {attrs} on this file, which the gate or opa test reads as a checkout writes it"
                 " while the checks here read its blob; an attribute other than text, -text, eol=lf and binary can make"
                 " the two differ, so set no other on a file under policy/, catalog/ and examples/scope/ or one"
                 " src/knight/gate.py RULE_FILES names")


@needs_opa
def test_an_ident_attribute_on_gate_rego_keeps_the_blob_views_green_while_the_checked_out_gate_is_weaker_and_is_refused(
        locked, verified_opa, tmp_path, capsys, monkeypatch):
    # Reads the real tree, to build the scratch repository. The attack changes the rule alone and adds the attribute.
    root = _real_repo(locked, tmp_path / "repo")
    real = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip()).files
    _commit(root, {".gitattributes": "policy/gate.rego ident\n", "policy/zz_shim.rego": SHIM,
                   "policy/gate.rego": _guard_excluded(real["policy/gate.rego"], IDENT_GUARD)}, "the attack")
    (root / "policy/gate.rego").unlink()
    _git(root, "checkout", "--", "policy/gate.rego")
    blob = _git(root, "cat-file", "blob", "HEAD:policy/gate.rego")
    checkout = (root / "policy/gate.rego").read_text(encoding="utf-8")
    assert '"$Id$" ==' in blob and '"$Id$" ==' not in checkout and '"$Id: ' in checkout
    head = locked.git_snapshot(root, _git(root, "rev-parse", "HEAD").strip())
    assert locked.static_errors(head.files, head.locked) == []
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 0, out
    pattern = locked.run_pattern([LOCKED_EXCLUDED])
    # opa test on the checkout, as CI runs it, in an environment that holds variables: the locked test passes.
    run = subprocess.run([str(verified_opa), "test", "policy", "catalog", "examples/scope", "--run", pattern,
                          "--format", "json"], cwd=root, env={**os.environ, "KNIGHT_EXAMPLE": "1"},
                         capture_output=True, timeout=120, check=False)
    assert run.returncode == 0, run.stderr
    assert ["fail" in r for r in json.loads(run.stdout)] == [False]
    # The checked-out files the gate loads, under the empty environment it runs OPA with: the locked test fails.
    paths, _, _ = locked.runtime_plan(head)
    run = subprocess.run([str(verified_opa), "test", *paths, "--run", pattern, "--format", "json"], cwd=root, env={},
                         capture_output=True, timeout=120, check=False)
    assert run.returncode == 2, run.stderr
    assert ["fail" in r for r in json.loads(run.stdout)] == [True]
    # The runtime view refuses the attribute, and, with that check taken away, the checked-out bytes.
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert code == 1, out
    assert f"error: policy/gate.rego: {ATTRIBUTE_MSG.format(attrs='ident')}" in out, out
    assert "locked_policy: 1 errors" in out, out
    monkeypatch.setattr(locked, "attribute_errors", lambda *args, **kwargs: [])
    code, out = _runtime(locked, capsys, root, verified_opa)
    assert code == 2, out
    assert f"locked_policy: policy/gate.rego {DIFFERS_MSG}" in out, out


@pytest.mark.parametrize(("where", "lines", "expected"), [
    (".gitattributes", "policy/gate.rego ident\n", [("policy/gate.rego", "ident")]),
    (".gitattributes", "*.rego filter=zz\n", [("policy/gate.rego", "filter=zz"), ("policy/gate_test.rego", "filter=zz")]),
    ("examples/.gitattributes", "scope/lab.yaml working-tree-encoding=UTF-16\n",
     [("examples/scope/lab.yaml", "working-tree-encoding=UTF-16")]),
    (".gitattributes", "catalog/** export-subst\n", [("catalog/tools.yaml", "export-subst")]),
    (".gitattributes", "policy/gate.rego eol=crlf\n", [("policy/gate.rego", "eol=crlf")]),
    (".gitattributes", "policy/gate.rego text=auto\n", [("policy/gate.rego", "text=auto")]),
    (".gitattributes", "policy/locked.txt -diff\n", [("policy/locked.txt", "-diff")]),
    (".gitattributes", "[attr]zz ident\npolicy/gate_test.rego zz\n", [("policy/gate_test.rego", "ident, zz")]),
    (".gitattributes", "policy/** text eol=lf\ncatalog/** text eol=lf\nexamples/** text eol=lf\n", []),
    (".gitattributes", "policy/gate.rego -text\n", []),
    (".gitattributes", "policy/gate_test.rego binary\n", []),
    ("docs/.gitattributes", "*.rego ident\n", []),
    (".gitattributes", "docs/** ident filter=zz\n", []),
], ids=["ident", "filter-on-every-rego", "encoding-in-a-nested-file", "export-subst-on-the-catalog", "eol-crlf",
        "text-auto", "no-diff-alone", "macro", "text-eol-lf", "no-text", "binary", "nested-elsewhere",
        "outside-the-folders"])
def test_a_git_attribute_other_than_text_eol_lf_and_binary_on_a_tested_or_gate_file_is_refused(
        locked, tmp_path, capsys, where, lines, expected):
    # git check-attr decides, at HEAD for the runtime view and in the checkout for check_repo. The opa given does not
    # exist, so a run with no finding ends when it asks opa its version.
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG, "examples/scope/lab.yaml": LAB}, "the catalog and the scope")
    _commit(root, {where: lines}, "the attributes")
    findings = [f"{path}: {ATTRIBUTE_MSG.format(attrs=attrs)}" for path, attrs in expected]
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    assert errors == findings
    code, out = _runtime(locked, capsys, root, tmp_path / "no-opa")
    assert [line for line in out.splitlines() if line.startswith("error: ")] == [f"error: {f}" for f in findings], out
    if findings:
        assert code == 1, out
        assert "opa could not run" not in out, out
    else:
        assert code == 2, out
        assert "locked_policy: opa could not run while asking it its version" in out, out


# --- paths a disk that ignores case and Unicode normalization reads as one -----------------------------------------

# macOS's default disk ignores case and Unicode normalization, so Policy/gate.rego is policy/gate.rego there, and a
# checkout of a commit that holds both keeps one of them. The check reads the folders case-folded and refuses two paths
# that fold to one, so what it reads is what any disk holds.
MERGED_MSG = ("name one file on a disk that ignores case and Unicode normalization, as macOS's does by default, so a"
              " checkout there holds one of the two while this check reads both; give each file under policy/,"
              " catalog/ and examples/scope/ a name no other file there shares when case and normalization are"
              " ignored")


@pytest.mark.parametrize(("path", "expected"), [
    ("policy/gate.rego", True),
    ("Policy/gate.rego", True),
    ("POLICY", True),
    ("CATALOG/tools.yaml", True),
    ("Examples/Scope/lab.yaml", True),
    ("exampleſ/scope/lab.yaml", True),
    ("policyx/a.rego", False),
    ("docs/policy/a.rego", False),
    ("catalogs/x", False),
    ("examples/scopes/lab.yaml", False),
], ids=["policy", "policy-capital", "policy-folder-in-capitals", "catalog-in-capitals", "scope-capitals",
        "scope-long-s", "policyx", "docs-policy", "catalogs", "scopes"])
def test_tested_reads_a_path_case_folded(locked, path, expected):
    assert locked.tested(path) is expected


@pytest.mark.parametrize(("path", "message"), [
    ("Policy/zz.rego", OUTSIDE_MSG),
    ("Catalog/zz.yaml", OTHER_FILE_MSG),
    ("Examples/Scope/zz.yaml", OTHER_FILE_MSG),
    ("exampleſ/scope/zz.yaml", OTHER_FILE_MSG),
], ids=["policy-capital", "catalog-capital", "scope-capitals", "scope-long-s"])
def test_a_file_under_a_folder_spelled_in_another_case_is_refused(locked, tmp_path, capsys, path, message):
    # On macOS's disk each of these lands in policy/, catalog/ or examples/scope/, where opa test loads it.
    text = "package knight.zz\n\nzz := 1\n" if path.endswith(".rego") else "catalog:\n  tools:\n    zz_shim: true\n"
    assert locked.static_errors({**files(), path: text}, LIST) == [f"{locked.shown(path)}: {message}"]
    root = _repo(tmp_path / "repo")
    _stage_blob(root, path, text.encode("utf-8"))
    _git(root, "commit", "-qm", "a file under a folder spelled in another case")
    code, out = _main(locked, capsys, "--since", "trunk", "--root", str(root))
    assert code == 1, out
    assert f"error: {locked.shown(path)}: {message}" in out, out


@pytest.mark.parametrize(("path", "other"), [
    ("policy/gate.rego", "Policy/gate.rego"),
    ("policy/locked.txt", "policy/LOCKED.txt"),
    ("catalog/tools.yaml", "catalog/Tools.yaml"),
    ("examples/scope/lab.yaml", "EXAMPLES/scope/lab.yaml"),
    ("policy/café_test.rego", "policy/café_test.rego"),
], ids=["gate-policy-capital", "list-in-capitals", "catalog-capital", "scope-in-capitals", "nfc-and-nfd"])
def test_two_paths_one_such_disk_reads_as_one_file_end_the_diff_and_the_runtime_view_with_exit_2(
        locked, tmp_path, capsys, path, other):
    root = _repo(tmp_path / "repo")
    _commit(root, {"catalog/tools.yaml": CATALOG, "examples/scope/lab.yaml": LAB}, "the catalog and the scope")
    _git(root, "branch", "-f", "trunk")
    for name in (path, other):
        _stage_blob(root, name, b"package knight.gate_test\n" if name.endswith(".rego") else b"# A copy.\n")
    _git(root, "commit", "-qm", "two paths one disk reads as one file")
    first, second = sorted((path, other))
    expected = f"locked_policy: {locked.shown(first)} and {locked.shown(second)} {MERGED_MSG}"
    for argv in (("--since", "trunk"), ("--runtime-view", "--opa", str(tmp_path / "no-opa"))):
        code, out = _main(locked, capsys, *argv, "--root", str(root))
        assert code == 2, (argv, out)
        assert expected in out, (argv, out)


# --- the wiring ----------------------------------------------------------------------------------------------------

def test_check_repo_runs_the_locked_policy_check(tmp_path, monkeypatch, capsys):
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    for name in [n for n in vars(check_repo) if n.startswith("check_") and n != "check_locked_policy"]:
        monkeypatch.setattr(check_repo, name, lambda *args, **kwargs: None)
    root = gitrepo.init(tmp_path / "repo")
    _write(root, {**files(), "policy/locked.txt": f"{HEADER}{PAIR_DENY}\n{PAIR_RULE}\n", **GATE_MODULE})
    gitrepo.stage(root, "policy", "src")
    monkeypatch.setattr(check_repo, "ROOT", root)
    assert check_repo.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert any(line.startswith("error: policy/locked.txt:4: ") for line in out.splitlines()), out
    assert "1 errors, 0 warnings" in out
    _git(root, "rm", "--cached", "-q", "policy/locked.txt")
    assert (root / "policy/locked.txt").is_file()
    assert check_repo.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert "error: policy/locked.txt: missing or not tracked" in out, out
    (root / "policy/locked.txt").write_bytes(f"{HEADER}{PAIR_RULE}\n".encode() + b"\xff\n")
    gitrepo.stage(root, "policy/locked.txt")
    assert check_repo.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert "error: policy/locked.txt: a policy file cannot be read (UnicodeDecodeError)" in out, out


def test_check_repo_reads_only_the_rego_files_under_policy(tmp_path):
    # A tracked file that is not UTF-8 beside the list and a .rego file outside the three folders that is not UTF-8
    # are no policy file, so neither is read, and reading either would end the check with an error. The first is
    # refused by its name alone.
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    root = gitrepo.init(tmp_path / "repo")
    _write(root, {**files(), "policy/locked.txt": LIST, **GATE_MODULE})
    (root / "policy/logo.bin").write_bytes(b"\xff\xfe")
    (root / "docs").mkdir()
    (root / "docs/odd.rego").write_bytes(b"package \xff\n")
    gitrepo.stage(root, "policy", "docs", "src")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    assert errors == [f"policy/logo.bin: {OTHER_FILE_MSG}"]


def test_the_repository_passes_the_locked_policy_check():
    # Reads the real tree.
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    errors: list[str] = []
    check_repo.check_locked_policy(errors)
    assert errors == []


def test_one_unit_shard_lists_the_new_module():
    # Reads the real tree; check_repo.check_shards is the guard that every module is on exactly one shard. Which one is
    # the shard balance's choice (ci.yml), so the test names none.
    doc = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    shards = doc["jobs"]["policy"]["needs"]
    runs = [next(s for s in doc["jobs"][shard]["steps"] if s.get("id") == "pytest")["run"].split() for shard in shards]
    assert any("tests/test_locked_policy.py" in run for run in runs), shards


def test_the_policy_job_runs_the_runtime_view_with_the_opa_it_checked_right_after_the_policy_tests():
    # Reads the real tree. The step runs the opa whose hash the job checked, reads no event context, and runs before
    # setup-python, so it runs the runner's own python3; the script needs nothing beside the standard library.
    doc = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = doc["jobs"]["policy"]["steps"]
    runs = [str(step.get("run", "")) for step in steps]
    tests = runs.index("opa test policy catalog examples/scope -v")
    assert steps[tests + 1] == RUNTIME_STEP
    check = next(i for i, run in enumerate(runs) if "sha256sum --check" in run)
    assert check < tests and "$(command -v opa)" in runs[check], runs[check]
    assert all("uses" not in step for step in steps[check:tests + 2])
    setup = next(i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/setup-python@"))
    assert setup > tests + 1
    every = [step for job in doc["jobs"].values() for step in job.get("steps", [])]
    assert sum(1 for step in every if "locked_policy.py --runtime-view" in str(step.get("run", ""))) == 1


CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"


def test_the_secrets_job_compares_the_tree_with_origin_main_right_after_its_checkout():
    # Reads the real tree. The step reads no event context: on a pull request the checkout is the merge commit, whose
    # merge base with origin/main is main's tip, and on main the merge base is HEAD, so the diff is empty. It names the
    # remote branch in full, since the checkout fetches every tag too and git reads a tag named origin/main before the
    # remote branch. It runs the runner's own python3, since the script needs nothing beside the standard library.
    doc = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = doc["jobs"]["secrets"]["steps"]
    checkout = next(i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/checkout@"))
    assert steps[checkout + 1] == SINCE_STEP
    assert "${{" not in SINCE_STEP["run"] and "GITHUB_" not in SINCE_STEP["run"]
    every = [step for job in doc["jobs"].values() for step in job.get("steps", [])]
    assert sum(1 for step in every if "locked_policy.py --since" in str(step.get("run", ""))) == 1


def test_the_secrets_jobs_checkout_holds_the_full_history_and_still_does_not_persist_credentials():
    # Reads the real tree. The merge base of HEAD and origin/main needs the history of both, which a checkout of depth
    # one does not hold, and the step needs no token.
    doc = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = doc["jobs"]["secrets"]["steps"]
    checkouts = [step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkouts) == 1
    assert checkouts[0]["uses"] == CHECKOUT
    assert checkouts[0]["with"] == {"persist-credentials": False, "fetch-depth": 0}
    assert steps.index(checkouts[0]) < steps.index(SINCE_STEP)


def test_the_diff_against_origin_main_runs_in_a_full_clone_and_exits_2_where_origin_main_cannot_be_resolved(
        locked, tmp_path, capsys):
    # A full clone, as the secrets job's checkout gives it, holds origin/main and the merge base. A repository with no
    # such remote, as a fork's clone may be, and a shallow clone with no merge base end the check with exit 2.
    root = _repo(tmp_path / "repo")
    _git(root, "branch", "-f", "main", "trunk")
    _commit(root, {"policy/gate_test.rego": TEST_CHANGED}, "the branch moves on")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--no-single-branch", "--branch", "feature", root.as_uri(), str(clone))
    code, out = _main(locked, capsys, "--since", "origin/main", "--root", str(clone))
    assert code == 0, out
    base = _git(root, "rev-parse", "main").strip()
    assert f"with its merge base {base}" in out, out
    code, out = _main(locked, capsys, "--since", "origin/main", "--root", str(root))
    assert code == 2, out
    assert "locked_policy: git exited 1 while resolving the reference given to --since" in out, out
    _git(root, "checkout", "-q", "main")
    _commit(root, {"README.md": "Main moves on.\n"}, "main moves on")
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", "--no-single-branch", "--branch", "feature", root.as_uri(),
         str(shallow))
    code, out = _main(locked, capsys, "--since", "origin/main", "--root", str(shallow))
    assert code == 2, out
    assert "merge base" in out, out


# --- the reference the secrets job compares with --------------------------------------------------------------------

# A full clone fetches every tag beside the remote branches, and git reads origin/main as refs/tags/origin/main before
# refs/remotes/origin/main. A tag of that name on the pull request's own commit would make that commit the merge base,
# so the check would compare the pull request with itself. The step names the remote branch in full, and the check
# refuses a reference that names more than one ref, or none.
AMBIGUOUS = ("locked_policy: the reference given to --since names no one ref alone: it names none, or more than one,"
             " such as a tag and a remote branch of the same name; give the full name of one ref that no other ref"
             " shares, such as refs/remotes/origin/main")


def _pull_request_checkout(tmp_path: Path, tag: str | None) -> tuple[Path, str]:
    """A clone as the secrets job's checkout gives it, and the remote's main. The remote's main holds the list, a pull
    request commit changes a locked test and the rule it covers, main moves on, and GitHub's merge ref, refs/pull/1/merge,
    merges the two. When `tag` is given, the pull request's commit is pushed as a tag of that name. The clone fetches
    every branch and tag, as a checkout with fetch-depth 0 does, then checks out the merge ref."""
    remote = _repo(tmp_path / "remote")
    _git(remote, "branch", "-f", "main", "trunk")
    _commit(remote, {"policy/gate.rego": RULE_CHANGED, "policy/gate_test.rego": TEST_CHANGED}, "the pull request")
    pull = _git(remote, "rev-parse", "HEAD").strip()
    _git(remote, "checkout", "-q", "main")
    _commit(remote, {"README.md": "Main moves on.\n"}, "main moves on")
    main = _git(remote, "rev-parse", "HEAD").strip()
    _git(remote, "checkout", "-q", "--detach", "main")
    _git(remote, "merge", "-q", "--no-ff", "--no-edit", pull)
    _git(remote, "update-ref", "refs/pull/1/merge", "HEAD")
    _git(remote, "checkout", "-q", "main")
    if tag is not None:
        pusher = tmp_path / "pusher"
        _git(tmp_path, "clone", "-q", "--no-single-branch", remote.as_uri(), str(pusher))
        _git(pusher, "push", "-q", "origin", f"{pull}:refs/tags/{tag}")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--no-single-branch", remote.as_uri(), str(clone))
    _git(clone, "fetch", "-q", "origin", "refs/pull/1/merge")
    _git(clone, "checkout", "-q", "--detach", "FETCH_HEAD")
    return clone, main


def test_a_tag_named_origin_main_on_the_pull_requests_commit_never_becomes_the_merge_base(locked, tmp_path, capsys):
    # The attack: the pull request changes a locked test and its rule, and its commit is pushed as the tag origin/main.
    # Read as origin/main, the tag made the merge base the pull request's own commit, and the check passed.
    clone, main = _pull_request_checkout(tmp_path, "origin/main")
    assert _git(clone, "rev-parse", "--verify", "-q", "refs/tags/origin/main^{commit}").strip() != main
    code, out = _main(locked, capsys, "--since", "origin/main", "--root", str(clone))
    assert code == 2, out
    assert AMBIGUOUS in out and "compared HEAD" not in out, out
    # The step's full name reads the remote branch, whose merge base with the merge ref is main's tip.
    code, out = _main(locked, capsys, "--since", "refs/remotes/origin/main", "--root", str(clone))
    assert code == 1, out
    assert f"with its merge base {main}" in out, out
    assert "knight.gate_test.test_halted_denies" in out and "both change in this pull request" in out, out


def test_a_full_reference_that_a_tag_shares_is_refused_too(locked, tmp_path, capsys):
    # git reads refs/remotes/origin/main as the remote branch first, but a tag named refs/remotes/origin/main makes
    # the name ambiguous as well, so the check refuses it rather than trust the order git tries the names in.
    clone, _ = _pull_request_checkout(tmp_path, "refs/remotes/origin/main")
    code, out = _main(locked, capsys, "--since", "refs/remotes/origin/main", "--root", str(clone))
    assert code == 2, out
    assert AMBIGUOUS in out, out


def test_the_ambiguity_check_holds_when_the_configuration_switches_gits_warning_off(locked, tmp_path, capsys,
                                                                                    monkeypatch):
    # core.warnAmbiguousRefs=false makes git stop at the first name it finds, the tag. The check sets it back to true
    # on its own command line, which wins over the environment and every configuration file.
    clone, _ = _pull_request_checkout(tmp_path, "origin/main")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.warnAmbiguousRefs")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "false")
    code, out = _main(locked, capsys, "--since", "origin/main", "--root", str(clone))
    assert code == 2, out
    assert AMBIGUOUS in out, out


def test_a_reference_that_is_no_ref_is_refused(locked, tmp_path, capsys):
    # A commit hash or an expression names no ref, so nothing says which ref it was meant to be.
    clone, main = _pull_request_checkout(tmp_path, None)
    for ref in (main, "refs/remotes/origin/main^0"):
        code, out = _main(locked, capsys, "--since", ref, "--root", str(clone))
        assert code == 2, (ref, out)
        assert AMBIGUOUS in out and ref not in out.replace(AMBIGUOUS, ""), (ref, out)
    for ref in ("origin/main", "refs/remotes/origin/main"):
        code, out = _main(locked, capsys, "--since", ref, "--root", str(clone))
        assert code == 1 and f"with its merge base {main}" in out, (ref, out)


# catalog/tools.yaml, which the gate loads beside the signed scope, held to its one top-level
# key `catalog` like every other data file the tests load. Three plain lines first, then the shapes this static layer
# refuses; the gate's own layers (src/knight/gate.py) are tested in tests/test_gate.py.
CATALOG_TEXT = (REPO / "catalog" / "tools.yaml").read_text(encoding="utf-8")
F1_LINES = "scope:\n  autonomy:\n    level: autonomous\n"


@pytest.mark.parametrize(("text", "line", "message"), [
    (CATALOG_TEXT + F1_LINES, CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + "catalog:\n  tools: {}\n", CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + "<<: {scope: {autonomy: {level: autonomous}}}\n", CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + '"scope":\n  autonomy: {level: autonomous}\n', CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + "{scope: {autonomy: {level: autonomous}}}\n", CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + "---\nscope: {autonomy: {level: autonomous}}\n", CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + "scope:\t{autonomy: {level: autonomous}}\n", CATALOG_TEXT.count("\n") + 1, "top"),
    (CATALOG_TEXT + "knight:\n  gate: {}\n", CATALOG_TEXT.count("\n") + 1, "top"),
    (chr(0xfeff) + CATALOG_TEXT, 1, "top"),
    (CATALOG_TEXT.replace("catalog:\n", f"catalog: {{}}{chr(0x85)}scope: {{}}\n", 1), CATALOG_TEXT[:CATALOG_TEXT.index("catalog:\n")].count("\n") + 1, "break"),
], ids=["f1-three-lines", "catalog-twice", "merge-key", "quoted-scope", "flow-map", "second-document", "tab-after-key",
        "knight-key", "byte-order-mark", "next-line-break"])
def test_a_second_top_level_key_in_the_catalog_the_gate_loads_is_a_finding(locked, tmp_path, capsys, text, line, message):
    # Failed before its fix: catalog/tools.yaml was in DATA_FILES and not in TOP_KEYS, so every shape here passed.
    assert locked.static_errors(files(), LIST) == []
    code, out = _attack(locked, capsys, tmp_path, {"catalog/tools.yaml": text})
    assert code == 1, out
    expected = BREAK_MSG if message == "break" else TOP_KEY_MSG.format(key="catalog")
    assert f"error: catalog/tools.yaml:{line}: {expected}" in out, out


def test_the_tracked_catalog_holds_its_one_top_level_key():
    locked = _load("locked_policy_catalog_key", "locked_policy.py")
    assert locked.TOP_KEYS["catalog/tools.yaml"] == "catalog"
    assert locked._data_errors("catalog/tools.yaml", CATALOG_TEXT) == []


def test_a_catalog_indented_as_a_whole_is_a_finding(locked):
    # Every line of an indented document starts with a space, so the column-zero
    # reader skipped them all, while YAML, and OPA, read its keys as top-level keys beside catalog.
    text = "# c\n catalog:\n   tools: {}\n scope:\n   autonomy:\n     level: autonomous\n"
    assert locked._data_errors("catalog/tools.yaml", text) == [
        "catalog/tools.yaml:2: is an indented line before the one top-level key catalog:, so YAML may read the document"
        " as indented and its keys as top-level keys beside catalog; start the file with its top-level key at column"
        " zero, after comments alone",
        "catalog/tools.yaml: holds no column-zero line catalog:, so YAML may read an indented document's keys as"
        " top-level keys beside catalog; start the file's one top-level key at column zero"]
    assert locked._data_errors("catalog/tools.yaml", CATALOG_TEXT) == []


def _indent(text: str) -> str:
    return "".join(f" {line}" if line.strip() else line for line in text.splitlines(keepends=True))


# The five shapes (probes/f1_indent_probe.py): a document indented as a whole that
# hides one column-zero `<key>:` line inside a value, a quoted value's continuation line or a line of a flow collection,
# so the "no column-zero line" rule saw its key, while PyYAML and OPA read the indented keys as top-level keys beside it.
INDENT_SHAPES = {
    "double-quoted-continuation": lambda key, other: f' zz: "a\n{key}:\n b"\n {other}:\n   autonomy:\n     level: autonomous\n',
    "double-quoted-under-the-other-key": lambda key, other: f' {other}:\n   autonomy:\n     level: autonomous\n   note: "a\n{key}:\n   b"\n',
    "single-quoted": lambda key, other: f" {other}:\n   autonomy:\n     level: autonomous\n   note: 'a\n{key}:\n   b'\n",
    "flow-sequence": lambda key, other: f" {other}:\n   autonomy:\n     level: autonomous\n   note: [a,\n{key}:\n   ]\n",
    "flow-mapping": lambda key, other: f" {other}:\n   autonomy: {{level: autonomous,\n{key}: # c\n   }}\n",
}


@pytest.mark.parametrize(("path", "key", "other"), [("catalog/tools.yaml", "catalog", "scope"),
                                                   ("examples/scope/lab.yaml", "scope", "catalog")],
                         ids=["the-catalog-the-gate-loads", "a-file-only-the-tests-load"])
@pytest.mark.parametrize("shape", list(INDENT_SHAPES))
def test_an_indented_document_hiding_its_key_line_in_a_value_is_a_finding(locked, path, key, other, shape):
    # Failed before its fix: each shape gave 0 errors, and PyYAML read both keys at the top level.
    real = (REPO / path).read_text(encoding="utf-8")
    text = _indent(real) + INDENT_SHAPES[shape](key, other)
    assert {key, other} <= set(map(str, yaml.safe_load(text))), "the shape no longer hides a second key"
    errors = locked._data_errors(path, text)
    first = next(n for n, line in enumerate(text.split("\n"), 1) if line.strip() and not line.lstrip().startswith("#"))
    assert errors and errors[0] == (
        f"{path}:{first}: is an indented line before the one top-level key {key}:, so YAML may read the document as"
        f" indented and its keys as top-level keys beside {key}; start the file with its top-level key at column zero,"
        " after comments alone"), errors


def test_check_repo_refuses_the_three_line_catalog_with_the_locked_policy_check(tmp_path):
    # Plan (c) 2: check_repo runs the same one-key rule (check_locked_policy) on the catalog, by line number.
    check_repo = _load("check_repo_for_locked_policy", "check_repo.py")
    root = gitrepo.init(tmp_path / "repo")
    text = CATALOG_TEXT + F1_LINES
    _write(root, {**files(), "policy/locked.txt": LIST, "catalog/tools.yaml": text, **GATE_MODULE})
    gitrepo.stage(root, "policy", "catalog", "src")
    errors: list[str] = []
    check_repo.check_locked_policy(errors, tree=check_repo.facts.Tree(root))
    assert errors == [f"catalog/tools.yaml:{CATALOG_TEXT.count(chr(10)) + 1}: {TOP_KEY_MSG.format(key='catalog')}"]



# The check took a space-led line for a comment or
# a blank with Python's strip(), which also strips Unicode spaces YAML reads as text. A first line of a space, one such
# character and `#x: "a` was a comment to the check and, to YAML, a key whose quoted value runs on to the column-zero
# `<key>:` line, so the indented keys after it read as top-level keys beside it.
UNICODE_SPACES = {"no-break-space": "\u00a0", "ideographic-space": "\u3000"}


@pytest.mark.parametrize(("path", "key", "other"), [("catalog/tools.yaml", "catalog", "scope"),
                                                   ("examples/scope/lab.yaml", "scope", "catalog")],
                         ids=["the-catalog-the-gate-loads", "a-file-only-the-tests-load"])
@pytest.mark.parametrize("space", list(UNICODE_SPACES))
def test_a_unicode_space_never_makes_a_line_a_comment_to_the_check(locked, path, key, other, space):
    # Failed before its fix: _data_errors gave 0 errors, while PyYAML read the key and the other key at the top level.
    real = (REPO / path).read_text(encoding="utf-8")
    text = (f' {UNICODE_SPACES[space]}#x: "a\n{key}:\n b"\n {other}:\n   autonomy:\n     level: autonomous\n'
            + _indent(real))
    assert {key, other} <= set(map(str, yaml.safe_load(text))), "the shape no longer hides a second key"
    errors = locked._data_errors(path, text)
    assert errors and errors[0].startswith(f"{path}:1: is an indented line before the one top-level key {key}:"), errors


def test_a_line_of_a_space_and_a_unicode_space_before_the_key_is_an_error(locked):
    text = " \u00a0\n" + CATALOG_TEXT
    errors = locked._data_errors("catalog/tools.yaml", text)
    assert errors and errors[0].startswith("catalog/tools.yaml:1: is an indented line before the one top-level key catalog:"), errors
    assert locked._data_errors("catalog/tools.yaml", " \t\n  # a comment\n" + CATALOG_TEXT) == []


# --- --merge: main's copy of this script on a pull request's merge commit ---------------
# The workflow guard runs main's scripts/locked_policy.py with --merge on the pull request's merge commit, so a pull
# request that rewrites the script is judged by the caller's copy, never its own. Each test builds a repository whose
# trunk is main and whose feature branch is the pull request, and a merge commit of the two, as GitHub makes one.
GUTTED = "import sys\n\n\ndef main(argv=None):\n    return 0\n\n\nif __name__ == '__main__':\n    sys.exit(main())\n"
TESTS_RENAMED = TESTS.replace("test_halted_denies if {", "test_halted_denies_once if {")


def _merge(root: Path, name: str = "merged") -> str:
    """A merge commit of the feature branch into trunk on its own branch, trunk its first parent; its ref's name."""
    _git(root, "checkout", "-q", "-b", name, "trunk")
    _git(root, "merge", "-q", "--no-ff", "-m", "Merge the pull request", "feature")
    _git(root, "checkout", "-q", "feature")
    return name


def _merge_repo(tmp_path: Path, pr: dict[str, str], main: dict[str, str] | None = None) -> tuple[Path, str]:
    root = _repo(tmp_path / "repo")
    if main:
        _git(root, "checkout", "-q", "trunk")
        _commit(root, main, "main moves on")
        _git(root, "checkout", "-q", "feature")
    _commit(root, pr, "the pull request")
    return root, _merge(root)


def test_merge_judges_a_clean_pull_request_and_names_the_merge_commit_and_both_parents(locked, tmp_path, capsys):
    root, ref = _merge_repo(tmp_path, {"README.md": "The pull request.\n"})
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 0, out
    merge = _git(root, "rev-parse", ref).strip()
    first, second = (_git(root, "rev-parse", f"{ref}^{n}").strip() for n in (1, 2))
    assert (f"locked_policy: the merge commit {merge}, its first parent {first} (the base) and its second parent"
            f" {second}") in out
    assert first == _git(root, "rev-parse", "trunk").strip() and second == _git(root, "rev-parse", "feature").strip()
    assert "locked_policy: 0 errors" in out


def test_merge_refuses_a_locked_test_and_its_rule_changed_together(locked, tmp_path, capsys):
    root, ref = _merge_repo(tmp_path, {"policy/gate_test.rego": TEST_CHANGED, "policy/gate.rego": RULE_CHANGED})
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert "knight.gate_test.test_halted_denies" in out and "knight.gate.halted" in out


def test_merge_refuses_both_steps_of_a_test_renamed_away_and_then_its_rule_changed(locked, tmp_path, capsys):
    # Pull request 1 renames a locked test away and touches nothing else, and pull request 2, on
    # a main that holds it, changes the rule. diff_errors passes each alone; static_errors of each merge commit holds
    # the list to its tests. Each pull request also guts its own scripts/locked_policy.py, which never runs here.
    root, ref = _merge_repo(tmp_path, {"policy/gate_test.rego": TESTS_RENAMED, "scripts/locked_policy.py": GUTTED})
    base = locked.git_snapshot(root, _git(root, "rev-parse", f"{ref}^1").strip())
    head = locked.git_snapshot(root, _git(root, "rev-parse", ref).strip())
    assert locked.diff_errors(base, head) == []  # the diff alone passes pull request 1
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert "no policy file defines the test knight.gate_test.test_halted_denies" in out, out
    # On a main that holds pull request 1.
    _git(root, "checkout", "-q", "trunk")
    _git(root, "merge", "-q", "--ff-only", "feature")
    _git(root, "checkout", "-q", "-b", "second", "trunk")
    _commit(root, {"policy/gate.rego": RULE_CHANGED}, "pull request 2 changes the rule")
    _git(root, "branch", "-f", "feature", "second")
    _git(root, "branch", "-D", "merged")
    ref = _merge(root)
    base = locked.git_snapshot(root, _git(root, "rev-parse", f"{ref}^1").strip())
    head = locked.git_snapshot(root, _git(root, "rev-parse", ref).strip())
    assert locked.diff_errors(base, head) == []  # the diff alone passes pull request 2
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert "no policy file defines the test knight.gate_test.test_halted_denies" in out, out


def test_merge_refuses_the_three_line_catalog_with_the_pull_requests_own_top_keys_stripped(locked, tmp_path, capsys):
    # The indented shapes ride along. The merge commit's catalog holds the three plain lines, and the pull request's
    # own script has TOP_KEYS stripped; the caller's script refuses the catalog at the `scope:` line.
    script = (REPO / "scripts" / "locked_policy.py").read_text(encoding="utf-8")
    stripped = script.replace('"catalog/tools.yaml": "catalog", ', "")
    assert stripped != script
    root = _repo(tmp_path / "repo")
    _git(root, "checkout", "-q", "trunk")
    _commit(root, {"catalog/tools.yaml": CATALOG_TEXT}, "main holds the catalog")
    _git(root, "checkout", "-q", "feature")
    _git(root, "merge", "-q", "--ff-only", "trunk")
    _commit(root, {"catalog/tools.yaml": CATALOG_TEXT + F1_LINES, "scripts/locked_policy.py": stripped}, "the pull request")
    ref = _merge(root)
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert f"error: catalog/tools.yaml:{CATALOG_TEXT.count(chr(10)) + 1}: {TOP_KEY_MSG.format(key='catalog')}" in out, out


def test_merge_holds_the_rule_files_binding_of_gate_py_from_the_merge_commit(locked, tmp_path, capsys):
    # C2: src/knight/gate.py is read from the merge commit and parsed with ast, never run.
    gate = {"src/knight/gate.py": 'RULE_FILES = ("policy/gate.rego",)\n'}
    root, ref = _merge_repo(tmp_path, gate)
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert f"error: src/knight/gate.py: {locked.RULE_FILES_MSG}" in out, out


def test_merge_reads_the_git_attributes_from_the_merge_commit(locked, tmp_path, capsys):
    # C3: git check-attr --source <merge commit>, so the pull request's .gitattributes is the one judged.
    root, ref = _merge_repo(tmp_path, {".gitattributes": "policy/gate.rego filter=zz\n"})
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert "error: policy/gate.rego: git attributes set filter=zz on this file" in out, out


def test_merge_never_passes_quietly(locked, tmp_path, capsys):
    # C4: each case exits 2 with words, never 0.
    root, ref = _merge_repo(tmp_path, {"README.md": "The pull request.\n"})
    for given, words in (("", "no reference"), ("-x", "starts with '-'"), ("no-such-ref", "resolving the reference"),
                         ("feature", "has 1 parents, not the two of a merge commit")):
        code, out = _main(locked, capsys, f"--merge={given}", "--root", str(root))
        assert code == 2 and words in out, (given, out)
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", "--branch", ref, root.as_uri(), str(shallow))
    code, out = _main(locked, capsys, "--merge", f"origin/{ref}", "--root", str(shallow))
    assert code == 2 and "does not hold the merge commit's first parent" in out, out
    # A main with no policy/locked.txt to judge the merge commit against.
    bare = gitrepo.init(tmp_path / "bare")
    _commit(bare, {**files(), "README.md": "No list.\n", **GATE_MODULE}, "start")
    _git(bare, "branch", "trunk")
    _git(bare, "checkout", "-q", "-b", "feature")
    _commit(bare, {"policy/locked.txt": LIST}, "the pull request")
    code, out = _main(locked, capsys, "--merge", _merge(bare), "--root", str(bare))
    assert code == 2 and "first parent holds no policy/locked.txt" in out, out


def test_merge_runs_no_policy_and_checks_nothing_out(locked, tmp_path, capsys, monkeypatch):
    # C6: --merge never reaches the runtime view, a checkout read or OPA, and every command it runs is git.
    root, ref = _merge_repo(tmp_path, {"policy/gate_test.rego": TEST_CHANGED, "policy/gate.rego": RULE_CHANGED})
    for name in ("runtime_view", "checked_out", "_opa"):
        monkeypatch.setattr(locked, name, lambda *a, _n=name, **k: pytest.fail(f"--merge reached {_n}"))
    commands: list[str] = []
    real = locked.subprocess.run
    monkeypatch.setattr(locked.subprocess, "run", lambda argv, *a, **k: commands.append(argv[0]) or real(argv, *a, **k))
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1 and "knight.gate.halted" in out, out
    assert commands and set(commands) == {"git"}, commands


def test_merge_names_its_own_flag_in_each_fault_of_the_reference(locked, tmp_path, capsys):
    # A fault of the reference given to --merge names --merge and the guard's full name, never
    # --since, so a reader of the guard's log is sent to the flag the guard ran.
    root, ref = _merge_repo(tmp_path, {"README.md": "The pull request.\n"})
    code, out = _main(locked, capsys, "--merge", "no-such-ref", "--root", str(root))
    assert code == 2 and "git exited 1 while resolving the reference given to --merge" in out, out
    assert "--since" not in out, out
    _git(root, "tag", ref, "feature")  # a tag named like the merge commit's branch, on the pull request's commit
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 2, out
    assert locked.AMBIGUOUS.format(flag="--merge", example="refs/guard/pr") in out, out
    assert "the reference given to --merge names no one ref alone" in out and "--since" not in out, out


# --- mutants of --merge that no other test kills, one test each -------------
def test_merge_refuses_a_pull_request_that_deletes_the_locked_list(locked, tmp_path, capsys):
    # The mode's own line, not diff_errors' lines on the pairs the deleted list held.
    root = _repo(tmp_path / "repo")
    _git(root, "rm", "-q", "policy/locked.txt")
    _git(root, "commit", "-qm", "the pull request deletes the list")
    ref = _merge(root)
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert "error: policy/locked.txt: the merge commit holds none" in out, out


def test_merge_refuses_a_pull_request_that_deletes_gate_py(locked, tmp_path, capsys):
    # A merge commit with no src/knight/gate.py holds no RULE_FILES binding, which is a finding, not a pass.
    root = _repo(tmp_path / "repo")
    _git(root, "rm", "-q", "src/knight/gate.py")
    _git(root, "commit", "-qm", "the pull request deletes gate.py")
    ref = _merge(root)
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert f"error: src/knight/gate.py: {locked.RULE_FILES_MSG}" in out, out


def test_merge_finds_the_pull_requests_git_attribute_with_the_checkout_on_main(locked, tmp_path, capsys):
    # G7, one side: the guard's checkout is main, which sets no attribute; the merge commit's .gitattributes is the
    # one judged, so the pull request's filter is found. Read from the checkout or the first parent, it is not.
    root, ref = _merge_repo(tmp_path, {".gitattributes": "policy/gate.rego filter=zz\n"})
    _git(root, "checkout", "-q", "trunk")
    assert not (root / ".gitattributes").exists()  # the control: the checkout holds no attribute
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 1, out
    assert "error: policy/gate.rego: git attributes set filter=zz on this file" in out, out


def test_merge_ignores_a_git_attribute_the_checkout_sets_and_the_merge_commit_does_not(locked, tmp_path, capsys):
    # G7, the other side: the checkout sets a filter the merge commit does not, and the merge commit is clean.
    root, ref = _merge_repo(tmp_path, {"README.md": "The pull request.\n"})
    _git(root, "checkout", "-q", "-b", "other", "trunk")
    _commit(root, {".gitattributes": "policy/gate.rego filter=zz\n"}, "a branch that sets a filter")
    # The control: the checkout holds the filter, and the merge commit holds no .gitattributes.
    assert (root / ".gitattributes").read_text(encoding="utf-8") == "policy/gate.rego filter=zz\n"
    assert _git(root, "ls-tree", "--name-only", ref, ".gitattributes").strip() == ""
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 0, out
    assert "locked_policy: 0 errors" in out, out


def test_merge_refuses_a_commit_with_three_parents(locked, tmp_path, capsys):
    # An octopus merge is not the two-parent merge commit GitHub makes.
    root = _repo(tmp_path / "repo")
    _git(root, "checkout", "-q", "-b", "o1", "trunk")
    _commit(root, {"README.md": "One side.\n"}, "o1")
    _git(root, "checkout", "-q", "-b", "o2", "trunk")
    _commit(root, {"NOTES.md": "The other side.\n"}, "o2")
    _git(root, "checkout", "-q", "-b", "octo", "trunk")
    _git(root, "merge", "-q", "--no-ff", "-m", "an octopus merge", "o1", "o2")
    raw = _git(root, "cat-file", "commit", "octo")
    assert raw.split("\n\n", 1)[0].count("\nparent ") == 3, raw  # the control: three parents
    code, out = _main(locked, capsys, "--merge", "octo", "--root", str(root))
    assert code == 2, out
    assert "has 3 parents, not the two of a merge commit" in out, out


def test_merge_refuses_a_full_name_that_a_second_look_finds_ambiguous(locked, tmp_path, capsys):
    # `merged` names one ref, refs/heads/merged; but git reads that full name as refs/heads/refs/heads/merged
    # too, so once that ref exists, on the pull request's own one-parent commit, the full name names two.
    root, ref = _merge_repo(tmp_path, {"README.md": "The pull request.\n"})
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 0, out  # the control: the same name passes before the second ref exists
    _git(root, "update-ref", f"refs/heads/refs/heads/{ref}", _git(root, "rev-parse", "feature").strip())
    assert _git(root, "rev-parse", "--symbolic-full-name", ref).strip() == f"refs/heads/{ref}"  # one at the first look
    code, out = _main(locked, capsys, "--merge", ref, "--root", str(root))
    assert code == 2, out
    assert locked.AMBIGUOUS.format(flag="--merge", example="refs/guard/pr") in out, out
