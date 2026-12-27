"""scripts/check_quickstart.py: every command line of the quickstart guide's tagged blocks, as written, equals one of
the check's FORMS that may stand in its kind of block, and a line that does is then held to Knight's own parser and to
the rule that names no target, host or address but the lab's; a walk of shell metacharacters through every slot of
every form is refused, and the check runs none of the lines. Once nothing else fails, the script for CI equals the
committed tests/fixtures/quickstart/ci-script.sh byte for byte. The trees are built as tests/test_check_repo_lab_list.py builds its own: real files copied into tmp_path, a git
repository, the files staged. The last tests read ci.yml: the lab job runs the check, then the script
scripts/quickstart.py --ci prints for the guide, after every live test and before the lab comes down."""

import contextlib
import importlib.util
import io
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
GUIDE = "docs/quickstart.md"
LAB_SCOPE = "examples/scope/lab.yaml"
LAB_CALL = "examples/calls/lab-scan.json"
CI = ".github/workflows/ci.yml"
SCOPE_TARGETS = (f"{LAB_SCOPE}: the quickstart scans only the bundled lab, so this scope's targets are exactly "
                 "[juice-shop.lab.test]")
# The refusal of a command line that equals none of the check's allowed forms, after its file and line.
FORM = "a command line that is none of the allowed forms"
# The committed script a CI job runs, and the refusal of a guide whose script differs from it, after its line.
CI_SCRIPT = "tests/fixtures/quickstart/ci-script.sh"
DIFFERS = (f"the script a CI job runs, python scripts/quickstart.py {GUIDE} --ci, differs from this committed file first "
           "at this line; a change to what CI runs is a change to this file")


def _module(root):
    spec = importlib.util.spec_from_file_location("check_quickstart_under_test", REPO / "scripts" / "check_quickstart.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def _line(text, whole):
    """The number of the one line of `text` that is `whole`."""
    found = [n for n, line in enumerate(text.splitlines(), 1) if line == whole]
    assert len(found) == 1, f"{whole!r} is {len(found)} lines of the guide"
    return found[0]


def _lines(text, whole):
    """The numbers of the lines of `text` that are `whole`, at least one: a line of a quickstart block that the
    quickstart-ci block after it holds again is two."""
    found = [n for n, line in enumerate(text.splitlines(), 1) if line == whole]
    assert found, f"{whole!r} is no line of the guide"
    return found


def _line_with(text, token):
    """The number of the one line of `text` that holds `token`."""
    found = [n for n, line in enumerate(text.splitlines(), 1) if token in line]
    assert len(found) == 1, f"{token!r} is on {len(found)} lines of the guide"
    return found[0]


@pytest.fixture
def guide(tmp_path):
    """A tree with the real guide, lab scope and committed script for CI, staged; `run(edit)` rewrites the guide's text
    and checks, and `run(edit, rewrite=True)` writes the script the edited guide gives to that file first."""
    mod = _module(tmp_path)
    for name in (GUIDE, LAB_SCOPE, LAB_CALL, CI_SCRIPT):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")

    def run(edit=None, rewrite=False):
        path = tmp_path / GUIDE
        if edit:
            before = path.read_text()
            after = edit(before)
            assert after != before, "the edit planted nothing: what it plants beside is not in the guide"
            path.write_text(after)
        if rewrite:
            (tmp_path / CI_SCRIPT).write_text(_printed(tmp_path))
        errors: list[str] = []
        mod.check_quickstart(errors)
        return errors

    run.root = tmp_path
    run.mod = mod
    run.text = lambda: (tmp_path / GUIDE).read_text()
    return run


def test_the_shipped_guide_passes_the_check(capsys):
    mod = _module(REPO)
    errors: list[str] = []
    mod.check_quickstart(errors)
    assert errors == []
    assert mod.main([]) == 0
    assert capsys.readouterr().out == f"0 errors in {GUIDE} and {LAB_SCOPE}\n"


def test_every_command_line_of_the_shipped_guide_equals_a_form():
    # The allow list holds the guide's lines and no more: each command line equals a form, and each form is a line the
    # guide holds, so no form stands for a line a reader never sees. Each line is read as written, and so is each
    # command the extractor gives the CI job, which is the same text when no line ends in a backslash.
    mod = _module(REPO)
    text = (REPO / GUIDE).read_bytes().decode("utf-8")
    tagged = [block for block in mod.quickstart.blocks(text) if block.tag in mod.quickstart.TAGS]
    found = [(block.tag, line) for block in tagged for line in block.lines if line.strip()]
    assert found, "the guide holds no command"
    assert found == [(block.tag, command) for block in tagged for _, command in mod.quickstart.commands(block)]
    assert [line for tag, line in found if not mod.allowed(tag, line)] == []
    # Each form stands in a kind of block only where the guide holds its line in one.
    assert [(form.line, tag) for form, pattern in zip(mod.FORMS, mod.PATTERNS, strict=True) for tag in form.tags
            if not any(pattern.fullmatch(line) for held, line in found if held == tag)] == []


# The walk: the characters the shell reads as more than themselves, then a tab, a space, a NUL and a no-break space,
# each put through every slot of every form. A slot takes letters, digits, dot, underscore, slash and hyphen alone, so
# the check refuses every line the walk builds.
WALK = [*"$\"'\\{}`~;&|<>#*?[]()!=%^,:@", "\t", " ", "\x00", "\xa0"]
VALUE = "lab-001"


def _walked(mod, char):
    """Each line the walk builds for `char`: every slot of every form holding the character alone, after a value,
    before one and inside one, with the value in every other slot."""
    lines = []
    for form in mod.FORMS:
        for i, slot in enumerate(form.parts):
            if isinstance(slot, mod.Slot):
                for value in (char, VALUE + char, char + VALUE, VALUE[:3] + char + VALUE[3:]):
                    lines.append("".join(value if j == i else VALUE if isinstance(part, mod.Slot) else part
                                         for j, part in enumerate(form.parts)))
    return lines


@pytest.mark.parametrize("char", WALK, ids=[f"U+{ord(c):04X}" for c in WALK])
def test_every_slot_of_every_form_refuses_each_shell_metacharacter(guide, char):
    mod = guide.mod
    parse, problem = mod._cli()
    assert problem is None, problem
    slotted = [form for form in mod.FORMS if any(isinstance(part, mod.Slot) for part in form.parts)]
    assert slotted, "no form has a slot, so the walk reaches nothing"
    for form in slotted:
        plain = "".join(VALUE if isinstance(part, mod.Slot) else part for part in form.parts)
        for tag in form.tags:
            assert mod.allowed(tag, plain) and mod.command_errors(tag, plain, parse) == [], (tag, plain)
    lines = _walked(mod, char)
    assert len(lines) == 4 * sum(isinstance(part, mod.Slot) for form in slotted for part in form.parts)
    for line in lines:
        for tag in ("quickstart", "quickstart-ci"):
            assert not mod.allowed(tag, line), repr(line)
            assert mod.command_errors(tag, line, parse) == [FORM], repr(line)
    # Through the guide too, each line before one that passes, so a line that ends in a backslash joins that one.
    at = _line(guide.text(), "knight lab status") + 1
    planted = "".join(f"{line}\nknight lab status\n" for line in lines)
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\n{planted}", 1))
    if " " <= char <= "~":
        assert errors == [f"{GUIDE}:{at + 2 * i}: {FORM}" for i in range(len(lines))]
    else:
        # The extractor refuses the first character outside printable ASCII before any command is read.
        assert errors == [f"{GUIDE}:{at}: {_not_printable()}: U+{ord(char):04X}"]


# A claim on a line that says rootless: CI, the lab job, a proof, a test, a check or a confirmation of it. No word
# form here can sit inside a host name such as juice-shop.lab.test.
ROOTLESS_CLAIM = re.compile(r"\bCI\b|`lab` job|\bprov(?:en|es|ed|e)\b|\bproof\b|(?<![.\w])test(?:s|ed)?\b|\bverif|\bconfirm"
                            r"|\bcheck(?:s|ed)\b", re.I)


def test_before_you_start_names_a_rootless_daemon_and_the_doctor_row_and_no_line_claims_a_rootless_proof():
    # Decision 0007: the guide names the daemon Knight is meant for and the doctor row that
    # tells, and no line says CI proves the rootless case, since the lab job runs on the runner's daemon, run as root.
    from knight import doctor

    row = next(name for _, name, fn in doctor.ROWS if fn == "rootless")
    text = (REPO / GUIDE).read_text()
    before = text.split("\n## Before you start\n", 1)[1].split("\n## ", 1)[0]
    for words in ("rootless Docker daemon", "the setup Knight is meant for", f"`knight doctor`'s `{row}` row",
                  "runs on either"):
        assert words in before, f"Before you start does not say {words!r}"
    assert ROOTLESS_CLAIM.search("CI proves this page on a rootless daemon")
    assert ROOTLESS_CLAIM.search("This page is verified on a rootless daemon too")
    assert not ROOTLESS_CLAIM.search("On a rootless daemon the lab is still reached at juice-shop.lab.test, as provided")
    claims = [line for line in text.splitlines() if "rootless" in line.lower() and ROOTLESS_CLAIM.search(line)]
    assert claims == [], "a line of the guide that says rootless names CI, the lab job, a proof, a test or a check"


def test_the_copied_guide_passes_in_a_tree_of_its_own(guide):
    # The planted cases below edit this tree, so it must pass as it is copied.
    assert guide() == []


@pytest.mark.parametrize(("old", "new", "token"), [
    ("knight lab status", "knight lab status --colour", "--colour"),
    ("knight lab status", "knight lab statuses", "statuses"),
    ("knight scope keygen --private ~/knight-lab/operator.key --public ~/knight-lab/operator.pub",
     "knight scope keygen --private ~/knight-lab/operator.key", "--public"),
    ('knight tools install --accept-lock "$(knight tools lock-hash)"', "knight tools install --accept-lock", "--accept-lock"),
    ("knight tools install --accept-lock \"$(knight tools lock-hash)\"",
     "knight tools install --accept-lock \"$(knight tools lock-hashes)\"", "lock-hashes"),
    ("knight lab status", "knight lab status --help", "--help"),
    ("knight lab status", "knight --vers", "--vers"),
], ids=["unknown-flag", "unknown-subcommand", "missing-required-option", "quickstart-ci-block", "inside-substitution",
        "help", "version-prefix"])
def test_a_command_the_parser_rejects_fails_with_the_guide_line(guide, old, new, token):
    # No form holds these lines, so the form rule refuses each before the parser reads it. The parser still reads a
    # line that equals a form: test_a_form_whose_slot_the_parser_or_the_host_rule_refuses_fails.
    lines = _lines(guide.text(), old)
    errors = guide(lambda text: text.replace(old, new))
    assert errors == [f"{GUIDE}:{line}: {FORM}" for line in lines]


@pytest.mark.parametrize(("new", "token"), [
    ("curl -s http://juice-shop.lab.test:3000/", "curl"),
    ("rm -rf ~/knight-lab/lab.yaml", "rm"),
    ("pip install requests", "pip"),
    ("bash /tmp/scan.sh", "bash"),
    ("python3 -m knight.cli lab status", "python3"),
], ids=["curl", "rm", "pip-other-than-the-install", "bash", "python"])
def test_a_line_whose_first_word_is_outside_the_short_list_fails(guide, new, token):
    line = _line(guide.text(), "knight lab status") + 1
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\n{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


@pytest.mark.parametrize(("old", "new", "message"), [
    ("knight lab up", "sudo knight lab up", FORM),
    ("knight lab up", "/usr/bin/sudo -k", FORM),
    ("knight lab status", "knight lab status | cat", FORM),
    # The anchor's CI form is a form of a quickstart-ci block alone, so in a quickstart block it is none of the forms.
    ("knight anchor init --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml",
     "knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash", FORM),
    ('knight tools install --accept-lock "$(knight tools lock-hash)"', "knight tools lock-hash | bash", FORM),
    ("knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash",
     "knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | sh", FORM),
    ("knight lab status", "knight lab up && knight lab status", FORM),
    ("knight lab status", "knight lab status; knight lab down", FORM),
    ("knight lab status", "knight lab status > /tmp/status.txt", FORM),
    ("knight lab status", 'echo "$(curl -s http://juice-shop.lab.test:3000/)"', FORM),
    ("knight lab status", "echo `knight lab status`", FORM),
], ids=["sudo", "sudo-path", "pipe", "anchor-pipe-outside-ci", "ci-pipe-other-command", "ci-pipe-other-shell", "and",
        "semicolon", "redirect-on-knight", "substitution", "backtick"])
def test_sudo_and_a_pipe_in_a_quickstart_block_fail(guide, old, new, message):
    line = _line(guide.text(), old)
    errors = guide(lambda text: text.replace(f"{old}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {message}"]


@pytest.mark.parametrize("new", [
    r"printf 'scope:\n  targets:\n    - \x73hop\x2eexample\x2ecom\n' > ~/knight-lab/lab.yaml",
    "echo 'scope:' > ~/knight-lab/lab.yaml",
    "echo 'x = 1' >> \"${KNIGHT_HOME:-$HOME/.knight}/knight.toml\"",
    "printf '%s' x > ~/knight-lab/scan.json",
    r"echo -e '\x73hop' > ~/knight-lab/scan.json",
    r"""echo $'{"target":"shop\x2eexample\x2ecom"}' > ~/knight-lab/scan.json""",
    """echo 'x{"target":"intranet"}' > ~/knight-lab/scan.json""",
], ids=["rewrite-the-scope", "write-the-scope", "write-knight-toml", "printf-directive", "echo-escape", "dollar-quote",
        "call-after-a-prefix"])
def test_a_line_that_writes_a_file_other_than_the_call_or_hides_what_it_writes_fails(guide, new):
    # printf, echo -e and $'...' turn \x2e into a dot after the check has read the line, so a host or a rewritten
    # scope would pass the host rule. No form begins with echo or printf, so each of these is none of the forms.
    line = _line(guide.text(), "knight lab status") + 1
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\n{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


RUN = "knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json"
EXPORT = 'export PYTHONPATH="$PWD/src"'


@pytest.mark.parametrize(("old", "new"), [
    (EXPORT, 'export PYTHONPATH="/tmp/site:$PWD/src"'),
    (EXPORT, "export BASH_ENV=/tmp/env.sh"),
    ("knight lab status", "export KNIGHT_HOME=/tmp/other"),
    (RUN, "knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call $X"),
    (RUN, 'knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call "$HOME/scan.json"'),
], ids=["export-pythonpath", "export-bash-env", "export-knight-home", "variable", "variable-in-a-path"])
def test_an_export_other_than_the_install_form_or_a_variable_in_a_knight_command_fails(guide, old, new):
    # An export can load code into the next knight command or point the anchor elsewhere, and a variable the parser
    # reads as one value can split into new flags when the shell runs the line. No slot takes a $.
    line = _line(guide.text(), old)
    errors = guide(lambda text: text.replace(f"{old}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


LOCK = 'knight tools install --accept-lock "$(knight tools lock-hash)"'


@pytest.mark.parametrize(("old", "new"), [
    ("knight lab status", "knight lab {status,up}"),
    ("knight lab status", "knight lab status --{colour,x}"),
    ("knight graph lab-001", "knight graph lab-00{1,2}"),
    (RUN, RUN.replace("examples/calls/lab-scan.json", "/tmp/{scan,other}.json")),
    ("knight graph lab-001", 'knight graph {"target":"juice-shop.lab.test","tool":"nmap"}'),
    (LOCK, LOCK.replace("lock-hash)", "lock-hash{,})")),
], ids=["subcommand", "option", "value", "path", "unquoted-call", "inside-substitution"])
def test_an_unquoted_brace_in_a_knight_command_fails(guide, old, new):
    # The shell expands a brace after the check has read the line, so one word the parser took can become several,
    # a flag among them. No slot takes a brace, and the lock hash word is fixed text in its form, so the form rule
    # refuses each line; the brace rule that once named the word is gone.
    line = _line(guide.text(), old)
    errors = guide(lambda text: text.replace(f"{old}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


@pytest.mark.parametrize("new", [LOCK, EXPORT], ids=["lock-hash", "export"])
def test_a_ci_form_in_a_quickstart_block_fails(guide, new):
    # The lock hash word consents to the tools' locks with no consent screen, and the export runs the clone's code;
    # the guide holds each in a quickstart-ci block alone, so neither is a form in a block a reader runs.
    line = _line(guide.text(), "knight lab status") + 1
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\n{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


@pytest.mark.parametrize("new", [r'mkdir -p "$(knight graph \"{lab-001,x}\")"', r'mkdir -p "$(knight graph \" --help \")"'],
                         ids=["brace", "help"])
def test_a_backslash_in_a_line_with_a_command_substitution_fails(guide, new):
    # The check reads "$(...)" after the outer quotes are taken off, so \" turns into a quote there; the shell inside
    # reads the text as written, where the brace or the --help stands outside quotes.
    line = _line(guide.text(), "knight lab status") + 1
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\n{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


@pytest.mark.parametrize("new", [
    'mkdir -p "/x/d${a:=$}${b:=${a}(touch /x/P1)}${b@P}"',
    '''echo "$(knight run --scope ~/knight-lab/lab.yaml --pub k.pub --call "'"x; touch /x/P2; "'")"''',
    "mkdir -p /etc/x ~/.ssh",
    "knight lab  status",
    " knight lab status",
    "knight lab status ",
], ids=["prompt-expansion", "quotes-that-flip", "mkdir-any-path", "two-spaces", "leading-space", "trailing-space"])
def test_a_line_that_is_none_of_the_allowed_forms_fails(guide, new):
    # The first builds a command substitution inside a variable and expands it with @P, so no $( is ever written; in
    # the second the shell reads the quotes inside "$(...)" as written and sees a semicolon the check never saw; the
    # third makes any folder. Each passed the rules that listed what is refused. A form holds single spaces alone.
    line = _line(guide.text(), "knight lab status") + 1
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\n{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


LOCK_CI = 'knight tools install --accept-lock "$(knight tools lock-hash)"'


@pytest.mark.parametrize(("whole", "at"), [(LOCK_CI, "lock-hash)")], ids=["lock-hash"])
def test_a_form_split_by_a_backslash_inside_its_quotes_fails_at_each_line(guide, whole, at):
    # Inside single quotes the shell keeps the backslash and the line feed after it, so the two lines write both into
    # the file, where a join of the two lines equals the form. Each line of a tagged block is held to the forms as
    # written, so neither line passes.
    line = _line(guide.text(), whole)
    split = whole.replace(at, f"\\\n{at}", 1)
    errors = guide(lambda text: text.replace(f"{whole}\n", f"{split}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}", f"{GUIDE}:{line + 1}: {FORM}"]


@pytest.mark.parametrize(("new", "message"), [
    ("knight graph --colour", "a knight command the parser does not take: "),
    ("knight graph --help", "a token that prints help or the version and exits before the parser reads the rest: --help"),
    ("knight graph shop.example.com", "a host other than the lab: shop.example.com"),
    ("knight graph 203.0.113.5", "an address in place of the lab's name: 203.0.113.5"),
], ids=["parser", "help", "host", "address"])
def test_a_form_whose_slot_the_parser_or_the_host_rule_refuses_fails(guide, new, message):
    # A slot takes letters, digits, dot, underscore, slash and hyphen, so a line can equal a form and still name an
    # option the parser refuses or a host other than the lab; the rules after the form match refuse it.
    line = _line(guide.text(), "knight graph lab-001")
    errors = guide(lambda text: text.replace("knight graph lab-001\n", f"{new}\n"))
    assert len(errors) == 1 and errors[0].startswith(f"{GUIDE}:{line}: {message}"), errors


def test_a_form_whose_slots_hold_other_values_passes(guide):
    # The engagement and the run of the read only commands are slots, so a guide for another engagement passes once
    # the committed script for CI shows the change.
    assert guide(lambda text: text.replace("lab-001 r1\n", "lab-002 r2\n").replace("knight graph lab-001\n",
                                                                                   "knight graph lab-002\n"),
                 rewrite=True) == []


@pytest.mark.parametrize("new", ["knight graph 'lab-{001}'", r"knight graph lab-\{1,2\}"], ids=["quoted", "escaped"])
def test_a_quoted_or_escaped_brace_in_a_knight_command_is_none_of_the_forms(guide, new):
    # The shell expands no brace inside quotes or after a backslash, and still no slot takes a quote, a backslash or
    # a brace.
    line = _line(guide.text(), "knight graph lab-001")
    assert guide(lambda text: text.replace("knight graph lab-001\n", f"{new}\n")) == [f"{GUIDE}:{line}: {FORM}"]


@pytest.mark.parametrize("new", [RUN.removesuffix(" --call examples/calls/lab-scan.json"), f"{RUN} --calls /tmp/calls.json"],
                         ids=["neither", "both"])
def test_a_knight_run_without_exactly_one_of_call_and_calls_fails(guide, new):
    # The parser takes both lines and the run handler refuses them; neither is a form.
    line = _line(guide.text(), RUN)
    errors = guide(lambda text: text.replace(f"{RUN}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


ANCHOR_CI = "knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash"


def test_a_script_for_ci_that_runs_pip_fails(guide):
    # pip install -e . is a reader's line; in CI it would fetch the build backend with no hash, so the install's
    # quickstart-ci block must stand in for it in the script the lab job runs.
    line = _line(guide.text(), "pip install -e .")
    install_ci = f"```sh quickstart-ci\n{EXPORT}\n```\n"
    assert install_ci in guide.text()
    errors = guide(lambda text: text.replace(install_ci, ""))
    assert errors == [f"{GUIDE}:{line}: pip in the script a CI job runs; a quickstart-ci block stands in for the install"]


@pytest.mark.parametrize("extra", ["--admin", "--state /tmp/state", "--group runner"], ids=["admin", "state", "group"])
def test_a_ci_anchor_with_admin_mode_or_a_state_folder_or_group_of_its_own_fails(guide, extra):
    # The anchor's CI form has no slot, so the guide promises admin mode off and this machine's own home and group.
    line = _line(guide.text(), ANCHOR_CI)
    errors = guide(lambda text: text.replace(ANCHOR_CI, ANCHOR_CI.replace("--print-only", f"--print-only {extra}")))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


@pytest.mark.parametrize(("old", "new"), [
    ("knight scope sign ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key", "knight scope sign lab.yaml --key operator.key"),
    ("knight anchor check", "knight scope verify lab.yaml --pub operator.pub"),
    ("knight anchor check", "knight demo --out report.md"),
], ids=["sign", "verify", "out"])
def test_a_relative_file_name_is_not_read_as_a_host(guide, old, new):
    # A reader in the clone may name a file with no folder; its suffix marks it a file and not a host. No form holds
    # these lines, since a path of the sign line is no slot, so the form rule refuses them and no other rule does.
    lines = _lines(guide.text(), old)
    assert guide(lambda text: text.replace(f"{old}\n", f"{new}\n")) == [f"{GUIDE}:{line}: {FORM}" for line in lines]
    assert [w for w in new.split() if guide.mod._hosts(w)] == []


@pytest.mark.parametrize(("old", "new", "token"), [
    ("knight lab status\n", "knight lab status\necho http://intranet/ > ~/knight-lab/scan.json\n", "intranet"),
    ("knight lab status\n", "knight lab status\necho www.example.test > ~/knight-lab/scan.json\n", "www.example.test"),
    ("cp examples/scope/lab.yaml ~/knight-lab/lab.yaml", "cp examples/scope/other.yaml ~/knight-lab/lab.yaml", "examples/scope/other.yaml"),
], ids=["url-host", "host-name", "another-scope"])
def test_a_target_other_than_the_lab_in_a_call_or_a_host_in_a_block_fails(guide, old, new, token):
    # The copy line is a form with no slot; a host in a slot is held by the host rule above.
    planted = guide.text().replace(old, new, 1)
    line = _line_with(planted, token)
    assert guide(lambda text: planted) == [f"{GUIDE}:{line}: {FORM}"]


COPY = "cp examples/scope/lab.yaml ~/knight-lab/lab.yaml"


@pytest.mark.parametrize("new", [
    "cp -t/tmp examples/scope/lab.yaml ~/.ssh/id_ed25519",
    "cp -t /tmp examples/scope/lab.yaml ~/.ssh/id_ed25519",
    "cp --target-directory=/tmp examples/scope/lab.yaml ~/.ssh/id_ed25519",
    "cp -s examples/scope/lab.yaml ~/knight-lab/lab.yaml",
    "cp examples/scope/lab.yaml /tmp/other.yaml",
    "cp",
    "cp examples/scope/lab.yaml",
    "cp 'examples/scope/lab.yaml' ~/knight-lab/lab.yaml",
    r"\cp examples/scope/lab.yaml ~/knight-lab/lab.yaml",
    "cp examples/scope/lab.yaml  ~/knight-lab/lab.yaml",
], ids=["target-directory-joined", "target-directory-apart", "target-directory-long", "other-option", "other-destination",
        "no-source", "no-destination", "quoted", "escaped", "two-spaces"])
def test_a_cp_other_than_the_one_copy_line_fails(guide, new):
    # With -t the last word is a source too, so a rule that read every word but the last as a source let any file
    # through; the copy line is a form with no slot, its exact text.
    lines = _lines(guide.text(), COPY)
    errors = guide(lambda text: text.replace(f"{COPY}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}" for line in lines]


MKDIR = "mkdir -p -m 700 ~/knight-lab"


@pytest.mark.parametrize("new", [
    "mkdir -p -m 755 ~/knight-lab",
    "mkdir -p ~/knight-lab",
    "mkdir -m 700 ~/knight-lab",
    "mkdir -p -m 700 ~/.ssh",
    "mkdir -p -m 700 ~/knight-lab ~/.ssh",
    "mkdir -p -m 700 /etc/knight",
    "mkdir -p -m 700 $HOME/knight-lab",
    "mkdir -p -m 700 ~/knight-lab/../x",
], ids=["other-mode", "no-mode", "no-parents", "other-folder", "second-folder", "root-folder", "variable", "climbs-out"])
def test_a_mkdir_other_than_the_one_folder_line_fails(guide, new):
    # The guide makes ~/knight-lab owner-only for the key, the scope and the call; mkdir is on the short
    # list for that one line alone, a form with no slot, so any other folder, mode or word is none of the forms.
    lines = _lines(guide.text(), MKDIR)
    errors = guide(lambda text: text.replace(f"{MKDIR}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}" for line in lines]


@pytest.mark.parametrize("targets", [
    ["juice-shop.lab.test", "shop.example.com"],
    ["shop.example.com"],
    [],
    None,
], ids=["one-more", "another", "empty", "missing"])
def test_a_scope_whose_targets_are_not_exactly_the_lab_fails(guide, targets):
    path = guide.root / LAB_SCOPE
    doc = yaml.safe_load(path.read_text())
    if targets is None:
        del doc["scope"]["targets"]
    else:
        doc["scope"]["targets"] = targets
    path.write_text(yaml.safe_dump(doc))
    assert guide() == [SCOPE_TARGETS]


CALL = ('{"engagement":"lab-001","run_id":"r1","lane":"scout","tool":"nmap","target":"juice-shop.lab.test",'
        '"inputs":{"port_profile":"top100"}}\n')


def test_the_shipped_call_file_is_the_one_call_byte_for_byte():
    assert (REPO / LAB_CALL).read_bytes() == CALL.encode()


@pytest.mark.parametrize("call", [
    CALL.replace('"juice-shop.lab.test"', '"203.0.113.5"'),
    CALL.replace('"juice-shop.lab.test"', '"shop.example.com"'),
    CALL.replace('"lane":"scout","tool":"nmap"', '"lane":"web","tool":"zap"'),
    CALL.replace('"top100"}', '"top100","extra":"1"}'),
    CALL.replace('"target":"juice-shop.lab.test"', '"target":"juice-shop.lab.test","target":"shop.example.com"'),
    json.dumps(json.loads(CALL), indent=2) + "\n",
    CALL.rstrip("\n"),
], ids=["ipv4", "name", "another-tool-and-lane", "one-more-input", "target-twice", "reformatted", "no-line-end"])
def test_a_call_file_other_than_the_one_call_fails(guide, call):
    # The guide reads its one call from a file by its path, so the file is held whole, byte for byte, as the echo
    # line was: the same target with another tool, lane or input is another call.
    (guide.root / LAB_CALL).write_text(call)
    assert guide() == [f"{LAB_CALL}: the quickstart runs one call, and this file is not that call"]


PASS_CI = 'knight assets lab-001 r1 --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"'


@pytest.mark.parametrize("new", [
    "knight assets lab-001 r1 --passphrase-fd 3 3</etc/shadow",
    'knight assets lab-001 r1 --passphrase-fd 3 3<"$HOME/.knight/knight.toml"',
    'knight assets lab-001 r1 --passphrase-fd 4 4<"$KNIGHT_PASSPHRASE_FILE"',
    'knight assets lab-001 r1 --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"; knight lab down',
    'knight assets lab-001 r1 --passphrase-fd 3 3< "$KNIGHT_PASSPHRASE_FILE"',
], ids=["another-file", "another-variable", "another-descriptor", "a-second-command", "a-space"])
def test_a_passphrase_descriptor_other_than_the_jobs_file_fails(guide, new):
    # A quickstart-ci form gives the passphrase by descriptor 3 from the file the job names alone, as fixed text.
    line = _line(guide.text(), PASS_CI)
    errors = guide(lambda text: text.replace(f"{PASS_CI}\n", f"{new}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


def test_a_passphrase_descriptor_in_a_block_a_reader_runs_fails(guide):
    # The descriptor and its file are the CI job's; a reader's block holds the command alone and asks on the terminal.
    line = _line(guide.text(), "knight assets lab-001 r1")
    errors = guide(lambda text: text.replace("knight assets lab-001 r1\n", f"{PASS_CI}\n", 1))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]


def test_a_call_file_git_does_not_track_fails(tmp_path):
    mod = _module(tmp_path)
    for name in (GUIDE, LAB_SCOPE, LAB_CALL):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, GUIDE, LAB_SCOPE)
    errors: list[str] = []
    mod.check_quickstart(errors)
    assert errors == [f"{LAB_CALL}: missing or not tracked; the quickstart runs it as its only call"]


def test_a_lab_scope_git_does_not_track_fails(tmp_path):
    mod = _module(tmp_path)
    for name in (GUIDE, LAB_SCOPE, LAB_CALL):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, GUIDE, LAB_CALL)
    errors: list[str] = []
    mod.check_quickstart(errors)
    assert errors == [f"{LAB_SCOPE}: missing or not tracked; the quickstart copies it as its only scope"]


@pytest.mark.parametrize(("edit", "message"), [
    (lambda text: text.replace("## 1. Install Knight\n", "## 1. Install Knight\n\n```sh quickstart-ci\nexport X=1\n```\n", 1),
     "a quickstart-ci block with no quickstart block before it to stand in for"),
    (lambda text: text.replace("```sh quickstart-ci\nexport PYTHONPATH=\"$PWD/src\"\n```\n",
                               "```sh quickstart-ci\nexport PYTHONPATH=\"$PWD/src\"\n```\n\n```sh quickstart-ci\nexport X=1\n```\n"),
     "a quickstart-ci block with no quickstart block before it to stand in for"),
], ids=["before-every-block", "second-in-a-row"])
def test_a_quickstart_ci_block_with_no_quickstart_block_before_it_fails(guide, edit, message):
    planted = edit(guide.text())
    lines = planted.splitlines()
    fence = next(n for n, line in enumerate(lines, 1) if line == "export X=1") - 1
    assert lines[fence - 1] == "```sh quickstart-ci"
    assert guide(lambda text: planted) == [f"{GUIDE}:{fence}: {message}"]


def test_each_ci_form_names_the_one_quickstart_form_it_may_replace():
    mod = _module(REPO)
    run = {form.line for form in mod.FORMS if form.tags == ("quickstart",)}
    ci = [form for form in mod.FORMS if "quickstart" not in form.tags]
    assert [form.line for form in ci if form.replaces not in run] == []
    assert len({form.replaces for form in ci}) == len(ci)
    assert [form.line for form in mod.FORMS if "quickstart" in form.tags and form.replaces] == []


PIN = "a quickstart-ci block whose forms do not stand in for the quickstart block just before it"
DOCTOR = "knight doctor --role lanes --key ~/knight-lab/operator.key"
ANCHOR = "knight anchor init --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml"


@pytest.mark.parametrize(("edit", "after"), [
    (lambda text: text.replace(f"{DOCTOR}\n```\n", f"{DOCTOR}\n```\n\n```sh quickstart-ci\n{EXPORT}\n```\n"), DOCTOR),
    (lambda text: text.replace(f"quickstart-ci\n{LOCK}\n", f"quickstart-ci\n{ANCHOR_CI}\n"), "knight tools install"),
    (lambda text: text.replace(f"quickstart-ci\n{ANCHOR_CI}\n", f"quickstart-ci\n{LOCK}\n"), ANCHOR),
    (lambda text: text.replace("pip install -e .\n", "pip install -e .\nknight lab status\n"), "pip install -e ."),
    (lambda text: text.replace(f"quickstart-ci\n{EXPORT}\n", f"quickstart-ci\n{EXPORT}\n{LOCK}\n"), "pip install -e ."),
], ids=["export-after-the-doctor", "anchor-for-the-tools-install", "lock-hash-for-the-anchor",
        "a-line-more-in-the-install", "a-form-more-in-the-ci-block"])
def test_a_quickstart_ci_block_that_stands_in_for_other_forms_fails(guide, edit, after):
    # The guide would show a step that CI never runs: each CI form names the one quickstart form it may replace, and
    # the block just before a quickstart-ci block holds exactly the forms its lines name, in their order.
    planted = edit(guide.text())
    assert planted != guide.text()
    lines = planted.splitlines()
    fence = next(n for n, line in enumerate(lines, 1) if n > _line(planted, after) and line == "```sh quickstart-ci")
    assert guide(lambda text: planted) == [f"{GUIDE}:{fence}: {PIN}"]


ANCHOR_CI_BLOCK = f"```sh quickstart-ci\n{ANCHOR_CI}\n```\n"
ANCHOR_PAIR = f"```sh quickstart\n{ANCHOR}\n```\n\n{ANCHOR_CI_BLOCK}"
OPA_BLOCK = "```sh quickstart\nknight opa install\n```\n"


@pytest.mark.parametrize(("edit", "pinned"), [
    (lambda text: text.replace(f"{DOCTOR}\n```\n", f"{DOCTOR}\n```\n\n```sh quickstart-ci\n{EXPORT}\n```\n"), False),
    (lambda text: text.replace(ANCHOR_CI_BLOCK, f"{ANCHOR_CI_BLOCK}\n{ANCHOR_PAIR}\n{ANCHOR_PAIR}"), True),
    (lambda text: text.replace("## 1. Install Knight\n", "```sh quickstart\nknight lab status\n```\n\n## 1. Install Knight\n"),
     True),
    (lambda text: text.replace(OPA_BLOCK, f"{OPA_BLOCK}\n{OPA_BLOCK}"), True),
], ids=["export-after-the-doctor-with-the-pin-removed", "the-anchor-step-twice-more", "a-new-first-block",
        "a-second-opa-install"])
def test_a_guide_whose_script_for_ci_differs_from_the_committed_file_fails(guide, monkeypatch, edit, pinned):
    # Every line passes its own rules, so only the committed file holds what CI runs: a line swapped, added, repeated
    # or moved shows as that file's own diff. The first case is the pin's own, with the pin taken out.
    if not pinned:
        monkeypatch.setattr(guide.mod, "_stands_for", lambda block: [])
    planted = edit(guide.text())
    assert planted != guide.text()
    committed = (guide.root / CI_SCRIPT).read_text().splitlines(keepends=True)
    (guide.root / GUIDE).write_text(planted)
    printed = _printed(guide.root).splitlines(keepends=True)
    first = next(n for n, (a, b) in enumerate(itertools.zip_longest(printed, committed), 1) if a != b)
    assert guide() == [f"{CI_SCRIPT}:{first}: {DIFFERS}"]


def test_the_check_names_the_first_line_where_the_committed_script_differs(guide):
    # A trailing line feed more, and no line of the guide quoted: only the file's own line number.
    path = guide.root / CI_SCRIPT
    lines = path.read_text().splitlines(keepends=True)
    path.write_text("".join(lines) + "\n")
    assert guide() == [f"{CI_SCRIPT}:{len(lines) + 1}: {DIFFERS}"]
    path.write_text("".join(lines[:3] + ["knight lab status\n"] + lines[4:]))
    assert guide() == [f"{CI_SCRIPT}:4: {DIFFERS}"]


@pytest.mark.parametrize("change", ["a-line-after-the-script", "a-nonzero-exit"])
def test_the_check_holds_what_quickstart_main_prints_to_the_committed_file(guide, monkeypatch, change):
    # The lab job runs what scripts/quickstart.py main writes. A line main adds after ci_text, with the guide and ci_text
    # as they were, fails the check as the committed file's own diff, and a main that exits nonzero fails it too.
    real = guide.mod.quickstart.main

    def changed(argv=None):
        code = real(argv)
        sys.stdout.write("knight lab up\n")
        return code if change == "a-line-after-the-script" else 1

    monkeypatch.setattr(guide.mod.quickstart, "main", changed)
    lines = len((guide.root / CI_SCRIPT).read_text().splitlines())
    assert guide() == [f"{CI_SCRIPT}:{lines + 1}: {DIFFERS}" if change == "a-line-after-the-script" else
                       f"{GUIDE}: python scripts/quickstart.py {GUIDE} --ci exits nonzero, so the script a CI job runs "
                       f"is not held to {CI_SCRIPT}"]


def test_a_committed_script_for_ci_git_does_not_track_fails(tmp_path):
    mod = _module(tmp_path)
    for name in (GUIDE, LAB_SCOPE, LAB_CALL, CI_SCRIPT):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, GUIDE, LAB_SCOPE, LAB_CALL)
    errors: list[str] = []
    mod.check_quickstart(errors)
    assert errors == [f"{CI_SCRIPT}: missing or not tracked; it holds the script a CI job runs for the guide"]


@pytest.mark.parametrize("edit", [
    lambda text: text.replace("```sh quickstart-ci\n", "```sh\n").replace("```sh quickstart\n", "```sh\n"),
    lambda text: "# Quickstart\n\nNo commands yet.\n",
    lambda text: "",
], ids=["untagged-blocks", "no-blocks", "empty"])
def test_a_guide_with_no_quickstart_block_fails(guide, edit):
    assert guide(edit) == [f"{GUIDE}:1: no quickstart block"]


@pytest.mark.parametrize(("start", "end", "kind"), [("~~~text", "~~~", "tilde fence"), ("<!--", "-->", "HTML comment")],
                         ids=["tilde-fence", "comment"])
def test_a_tagged_fence_inside_a_tilde_fence_or_a_comment_fails(guide, start, end, kind):
    # A reader sees the first as text and the second not at all, so neither may hold a block the job runs. The same
    # opening inside a backtick block is code, so the error names the second one.
    shown = f"```text\n{start}\n```\n\n"
    hidden = f"{start}\n```sh quickstart\nknight lab up\n```\n{end}\n\n"
    planted = guide.text().replace("## 11. Take the lab down\n", f"{shown}{hidden}## 11. Take the lab down\n")
    lines = planted.splitlines()
    opened = lines.index(start, lines.index(start) + 1) + 1
    assert guide(lambda text: planted) == [f"{GUIDE}:{opened + 1}: a fence inside the {kind} opened at line {opened}, "
                                           "which a reader does not see as a block"]


CONTAINED = "a quickstart fence inside a block quote or a list item, which a reader sees and the extractor does not open"


@pytest.mark.parametrize(("opener", "inner", "tag", "body"), [
    ("> ", "> ", "quickstart", "knight lab up"),
    (">", ">", "quickstart-ci", "knight lab up"),
    ("> > ", "> > ", "quickstart", "knight lab up"),
    ("- ", "  ", "quickstart", "knight lab up"),
    ("1. ", "   ", "quickstart-ci", "knight lab up"),
    ("> - ", ">   ", "quickstart", "knight lab up"),
    ("  * ", "    ", "quickstart", "knight lab up"),
    ("> ", "> ", "quickstart <!--", "curl http://198.51.100.7 # -->"),
], ids=["quote", "quote-no-space", "nested-quote", "bullet", "numbered", "quoted-bullet", "indented-bullet",
        "comment-on-the-fence-line"])
def test_a_tagged_fence_inside_a_block_quote_or_a_list_item_fails(guide, opener, inner, tag, body):
    # A reader sees the block inside the quote or the item, and the extractor reads a fence only at a line's start, so
    # CI would never run it and the check would never read it. A comment opened in the info string is text to a reader.
    planted = guide.text().replace("## 11. Take the lab down\n", f"{opener}```sh {tag}\n{inner}{body}\n{inner}```"
                                   "\n\n## 11. Take the lab down\n")
    line = _line(planted, f"{opener}```sh {tag}")
    assert guide(lambda text: planted) == [f"{GUIDE}:{line}: {CONTAINED}"]


@pytest.mark.parametrize(("fence", "message"), [
    ("~~~", "a quickstart fence made of tildes, which a reader sees and the extractor does not open"),
    ("> ~~~", CONTAINED),
], ids=["top-level", "quote"])
def test_a_quickstart_fence_made_of_tildes_fails(guide, fence, message):
    # A reader sees a tagged block of tildes as code, and the extractor opens only backtick fences.
    inner = fence.removesuffix("~~~")
    planted = guide.text().replace("## 11. Take the lab down\n", f"{fence}sh quickstart\n{inner}curl http://198.51.100.7\n"
                                   f"{fence}\n\n## 11. Take the lab down\n")
    assert guide(lambda text: planted) == [f"{GUIDE}:{_line(planted, f'{fence}sh quickstart')}: {message}"]


@pytest.mark.parametrize("fence", ["```", "~~~"], ids=["backticks", "tildes"])
def test_a_fence_inside_an_untagged_block_in_a_list_item_fails(guide, fence):
    # A reader sees the second fence as text in the item's block; at two spaces in, the extractor would open it.
    planted = guide.text().replace("## 11. Take the lab down\n", f"- {fence}text\n  ```sh quickstart\n  knight lab status\n"
                                   f"  {fence}\n\n## 11. Take the lab down\n")
    line = _line(planted, "  ```sh quickstart")
    assert guide(lambda text: planted) == [f"{GUIDE}:{line}: a fence inside the fenced block in a block quote or a list "
                                           f"item opened at line {line - 1}, which a reader does not see as a block"]


def test_an_untagged_fence_inside_a_block_quote_passes(guide):
    # Only a tagged fence is a block the job would run; a quoted example stays a reader's text.
    planted = guide.text().replace("## 11. Take the lab down\n", "> ```sh\n> knight lab up\n> ```\n\n"
                                   "## 11. Take the lab down\n")
    assert guide(lambda text: planted, rewrite=True) == []


def _not_printable():
    return ("a control character or one outside printable ASCII, which the shell, Python and a reader of Markdown can "
            "read differently")


@pytest.mark.parametrize(("old", "new", "char"), [
    ("knight lab status\n", 'knight lab status\nmkdir -p "/tmp/d$\x00(touch /tmp/P3)"\n', "\x00"),
    (f"{COPY}\n", f"{COPY} \n", " "),
    (f"{COPY}\n", f"{COPY}\x1f\n", "\x1f"),
    (f"{EXPORT}\n", f"{EXPORT} \n", " "),
    (f"{EXPORT}\n", f"{EXPORT}\x1f\n", "\x1f"),
    ("knight lab status\n", "knight lab\tstatus\n", "\t"),
    ("knight lab down\n```\n", "knight lab down\n```\x1f\n", "\x1f"),
], ids=["nul-in-a-substitution", "cp-no-break-space", "cp-unit-separator", "export-no-break-space",
        "export-unit-separator", "tab", "closing-fence"])
def test_a_control_or_non_ascii_character_in_a_tagged_block_fails_before_any_other_rule(guide, old, new, char):
    # bash drops a NUL from a script file, so "$" and "(" meet again after the check read them apart; strip() drops a
    # no-break space or a unit separator that the shell keeps as part of a word; Python reads "```" and a unit separator
    # as a closing fence where Markdown does not.
    planted = guide.text().replace(old, new, 1)
    line = next(n for n, text in enumerate(planted.split("\n"), 1) if char in text)
    errors = guide(lambda text: planted)
    assert errors == [f"{GUIDE}:{line}: {_not_printable()}: U+{ord(char):04X}"]


LINE_BREAK = ("a line break other than a line feed, where the shell, Python and a reader of Markdown can split lines "
              "differently")
BREAKS = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "]


@pytest.mark.parametrize("char", BREAKS, ids=[f"U+{ord(c):04X}" for c in BREAKS])
def test_a_line_break_other_than_a_line_feed_before_a_tagged_fence_fails(guide, char):
    # Python's splitlines starts a line at each of these, the shell at none of them and a reader of Markdown at a
    # carriage return alone, so a split other than at the line feed could open a block one reader sees as text.
    planted = guide.text().replace("## 11. Take the lab down\n", f"The lab comes down next.{char}```sh quickstart\n"
                                   "knight lab status\n```\n\n## 11. Take the lab down\n")
    line = next(n for n, text in enumerate(planted.split("\n"), 1) if char in text)
    assert guide(lambda text: planted) == [f"{GUIDE}:{line}: {LINE_BREAK}: U+{ord(char):04X}"]


def test_a_line_break_other_than_a_line_feed_fails_the_script_for_ci(tmp_path, capsys):
    # The script a CI job runs is read from the guide's bytes, so a carriage return is not turned into a line feed.
    mod = _quickstart_module()
    mod.ROOT = tmp_path
    text = (REPO / GUIDE).read_text().replace("## 11. Take the lab down\n", "The lab comes down next.\r```sh quickstart\n"
                                               "knight lab status\n```\n\n## 11. Take the lab down\n")
    assert text != (REPO / GUIDE).read_text(), "the edit planted nothing"
    (tmp_path / "guide.md").write_bytes(text.encode())
    line = next(n for n, line in enumerate(text.split("\n"), 1) if "\r" in line)
    assert mod.main([str(tmp_path / "guide.md"), "--ci"]) == 1
    assert capsys.readouterr().err == f"guide.md:{line}: {LINE_BREAK}: U+000D\n"


ANYWHERE = [
    lambda text: "﻿" + text,
    lambda text: text.replace("## 11. Take the lab down\n", "The lab comes\x00 down next.\n\n## 11. Take the lab down\n"),
    lambda text: text.replace("## 11. Take the lab down\n", "The lab comes\tdown next.\n\n## 11. Take the lab down\n"),
    lambda text: text.replace("## 11. Take the lab down\n", "## 12. Take the lab\x7f down\n"),
    lambda text: text.replace("## 11. Take the lab down\n", "## 12. Take the lab\xa0down\n"),
    lambda text: text.replace("/usr/bin/sudo -k\n", "/usr/bin/sudo -k\x1b\n"),
]


@pytest.mark.parametrize(("edit", "char"), zip(ANYWHERE, "﻿\x00\t\x7f\xa0\x1b", strict=True),
                         ids=["byte-order-mark", "nul-in-prose", "tab-in-prose", "delete-in-a-heading",
                              "no-break-space-in-a-heading", "escape-in-an-untagged-block"])
def test_a_control_or_non_ascii_character_outside_every_tagged_block_fails(guide, edit, char):
    # A reader of Markdown, Python and the shell can each read such a character otherwise, in prose as in a block.
    planted = edit(guide.text())
    line = next(n for n, text in enumerate(planted.split("\n"), 1) if char in text)
    assert guide(lambda text: planted) == [f"{GUIDE}:{line}: {_not_printable()}: U+{ord(char):04X}"]


@pytest.mark.parametrize(("edit", "code"), [(ANYWHERE[0], "FEFF"), (ANYWHERE[1], "0000")], ids=["byte-order-mark", "nul"])
def test_a_control_or_non_ascii_character_in_prose_fails_the_script_for_ci(tmp_path, capsys, edit, code):
    mod = _quickstart_module()
    mod.ROOT = tmp_path
    text = edit((REPO / GUIDE).read_text())
    assert text != (REPO / GUIDE).read_text(), "the edit planted nothing"
    (tmp_path / "guide.md").write_bytes(text.encode())
    line = next(n for n, line in enumerate(text.split("\n"), 1) if chr(int(code, 16)) in line)
    assert mod.main([str(tmp_path / "guide.md"), "--ci"]) == 1
    assert capsys.readouterr().err == f"guide.md:{line}: {_not_printable()}: U+{code}\n"


def test_a_guide_git_does_not_track_fails(tmp_path):
    mod = _module(tmp_path)
    for name in (GUIDE, LAB_SCOPE, LAB_CALL):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, tmp_path / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, LAB_SCOPE)
    gitrepo.stage(tmp_path, LAB_CALL)
    errors: list[str] = []
    mod.check_quickstart(errors)
    assert errors == [f"{GUIDE}: missing or not tracked; the quickstart guide is checked here"]


def _accept_all():
    module = types.ModuleType("knight.cli")

    class Parser:
        def parse_args(self, args):
            return types.SimpleNamespace(command="anchor", action="init", print_only=True)

    module.build_parser = Parser
    return module


@pytest.mark.parametrize("stand_in", ["unimportable", "outside-the-checkout"])
def test_the_check_fails_closed_when_the_cli_cannot_be_imported(guide, monkeypatch, stand_in):
    if stand_in == "unimportable":
        monkeypatch.setitem(sys.modules, "knight.cli", None)
        message = (f"{GUIDE}: knight.cli cannot be imported, so no command of the guide is checked; run with "
                   "PYTHONPATH=src and the packages of requirements-dev.txt installed")
    else:
        # A knight.cli from another clone or an installed copy would check the guide against a parser that is not
        # this checkout's, so it fails the same way: here one that takes every command.
        fake = _accept_all()
        fake.__file__ = str(guide.root / "elsewhere" / "knight" / "cli.py")
        monkeypatch.setitem(sys.modules, "knight.cli", fake)
        message = (f"{GUIDE}: knight.cli is imported from outside this checkout's src folder, so no command of the "
                   "guide is checked; run with PYTHONPATH=src")
    # The planted line equals a form, so only the parser would refuse it.
    errors = guide(lambda text: text.replace("knight graph lab-001\n", "knight graph --colour\n"))
    assert errors == [message]


def test_the_check_runs_nothing(guide, monkeypatch):
    # Every way the standard library starts a program is replaced; only tracked.py's git listing may pass through.
    marker = guide.root / "ran"
    started: list[object] = []
    in_git = [False]
    real_popen = subprocess.Popen

    def popen(args, *rest, **kwargs):
        if isinstance(args, (list, tuple)) and args[:1] == ["git"]:
            in_git[0] = True
            try:
                return real_popen(args, *rest, **kwargs)
            finally:
                in_git[0] = False
        started.append(args)
        raise AssertionError(f"the check started {args!r}")

    def refuse(name):
        real = getattr(os, name)

        def call(*args, **kwargs):
            if in_git[0]:
                return real(*args, **kwargs)
            started.append((name, args))
            raise AssertionError(f"the check called os.{name}")
        return call

    monkeypatch.setattr(subprocess, "Popen", popen)
    for name in ("system", "popen", "fork", "forkpty", "execv", "execve", "execvp", "execvpe", "execl", "execlp",
                 "spawnv", "spawnve", "spawnvp", "spawnl", "posix_spawn", "posix_spawnp"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, refuse(name))
    line = _line(guide.text(), "knight lab status") + 1
    errors = guide(lambda text: text.replace("knight lab status\n", f"knight lab status\necho ran > {marker}\n"))
    assert errors == [f"{GUIDE}:{line}: {FORM}"]
    assert started == []
    assert not marker.exists()


def test_the_policy_job_runs_the_check_after_the_demo_and_before_semgrep():
    # The unit tests skip on a pull request, so only a CI step makes the check gate one; the policy job installs
    # requirements-dev.txt, which knight.cli needs.
    steps = yaml.safe_load((REPO / CI).read_text())["jobs"]["policy"]["steps"]
    runs = [i for i, s in enumerate(steps) if "python scripts/check_quickstart.py" in str(s.get("run", ""))]
    assert len(runs) == 1, "the policy job needs exactly one step that runs python scripts/check_quickstart.py"
    step = steps[runs[0]]
    assert (step.get("env") or {}).get("PYTHONPATH") == "src"
    names = [str(s.get("name", "")) for s in steps]
    demo = next(i for i, n in enumerate(names) if n.startswith("knight demo writes"))
    semgrep = next(i for i, n in enumerate(names) if n.startswith("Install Semgrep"))
    assert demo < runs[0] < semgrep


QUICKSTART = "scripts/quickstart.py"


def _quickstart_module():
    spec = importlib.util.spec_from_file_location("quickstart_under_test", REPO / QUICKSTART)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _printed(root):
    """What python scripts/quickstart.py docs/quickstart.md --ci prints for the guide in the tree `root`."""
    mod = _quickstart_module()
    mod.ROOT = root
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert mod.main([str(root / GUIDE), "--ci"]) == 0
    return out.getvalue()


def test_the_shipped_guide_gives_the_committed_script_for_ci_byte_for_byte():
    # The file is what CI runs, so a change to the guide's commands is reviewed as that file's own diff.
    assert _printed(REPO) == (REPO / CI_SCRIPT).read_bytes().decode("utf-8")


def _ci_script(capsys):
    """The lines python scripts/quickstart.py docs/quickstart.md --ci prints, its comment lines left out."""
    assert _quickstart_module().main([str(REPO / GUIDE), "--ci"]) == 0
    return [line for line in capsys.readouterr().out.splitlines() if not line.startswith("#")]


def _lab_quickstart_step():
    """The lab job's steps and the place of its one step that runs scripts/quickstart.py."""
    steps = yaml.safe_load((REPO / CI).read_text())["jobs"]["lab"]["steps"]
    found = [i for i, s in enumerate(steps) if QUICKSTART in str(s.get("run", ""))]
    assert len(found) == 1, f"the lab job needs exactly one step that runs {QUICKSTART}, found {len(found)}"
    return steps, found[0]


def test_the_lab_job_runs_the_guide_script_before_it_takes_the_lab_down():
    # The anchor the guide installs stays on the runner and pins the step's Knight home, so every live test runs
    # before the step, and the lab comes down after it.
    steps, at = _lab_quickstart_step()
    step = steps[at]
    names = [str(s.get("name", "")) for s in steps]
    assert names.index("gVisor runtime tests") < at < names.index("Take the lab down")
    assert all(i < at for i, s in enumerate(steps) if "-m pytest" in str(s.get("run", "")))
    assert "KNIGHT_LAB_TESTS" not in (step.get("env") or {})
    # No condition: a job step that reads the event is held by tests/injection/test_required_checks.py, so on a fork's
    # pull request, where CI mode refuses --accept-lock, the step fails the lab check and is never skipped.
    assert "uses" not in step and "if" not in step and "continue-on-error" not in step
    run = str(step["run"])
    assert "secrets." not in str(step) and "pip install" not in run
    assert run.startswith("set -euo pipefail\n")
    assert re.search(r'^work="\$\(mktemp -d\)"\nexport KNIGHT_HOME="\$work/home"$', run, re.M), "no fresh Knight home"
    assert "grep -qx done " in run, "the step does not check that the scan printed done"
    assert "^chain intact: [1-9][0-9]* entries$" in run, "the step does not check knight audit verify's line"
    assert "seconds" in run
    # The step gates on the guide script's own exit status, so a failure after the done and chain greps (a failing
    # `knight lab down`, say) still fails the job: `code=0`, the script run piped to the log capturing its status with
    # `|| code=$?`, and `test "$code" -eq 0`. The two greps are pinned whole too, each with its log operand and its
    # `exit 1` branch, so dropping the gate or a grep's failure branch is caught.
    lines = run.splitlines()
    assert "code=0" in lines
    assert 'bash -euo pipefail "$work/quickstart.sh" 2>&1 | tee "$work/quickstart.log" || code=$?' in lines
    assert 'test "$code" -eq 0' in lines
    assert 'grep -qx done "$work/quickstart.log" || { echo "the scan printed no done line, so it did not finish"; exit 1; }' in lines
    assert 'grep -Eq \'^chain intact: [1-9][0-9]* entries$\' "$work/quickstart.log" || { echo "knight audit verify printed no intact chain"; exit 1; }' in lines


CHECK_IN_LAB = "PYTHONPATH=src python scripts/check_quickstart.py"


def test_the_lab_job_runs_the_check_before_it_writes_or_runs_the_guide_script():
    # The lab job needs no other job, so the policy job's check stops a merge but not this run: the step's first
    # command runs the check, and under set -e a guide the check refuses fails the step before the script exists.
    steps, at = _lab_quickstart_step()
    lines = str(steps[at]["run"]).splitlines()
    assert lines[:2] == ["set -euo pipefail", CHECK_IN_LAB]
    assert [line for line in lines if "check_quickstart" in line] == [CHECK_IN_LAB]


def test_the_ci_form_is_a_quickstart_ci_block_in_the_guide(capsys):
    lines = _ci_script(capsys)
    assert 'knight tools install --accept-lock "$(knight tools lock-hash)"' in lines
    assert "knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash" in lines
    assert 'export PYTHONPATH="$PWD/src"' in lines
    assert not [line for line in lines if "--admin" in line or line in ("knight tools install", "pip install -e .")]
    # The job takes every CI form from the guide: its own step installs nothing, writes no anchor and consents to no
    # lock. It only puts on the path the knight command the install's CI form names, a launcher for knight.cli.
    # The check's path variable is set on its own command alone, so that command is left out here.
    steps, at = _lab_quickstart_step()
    run = str(steps[at]["run"]).replace(CHECK_IN_LAB + "\n", "", 1)
    for word in ("tools install", "anchor", "--accept-lock", "--admin", "sudo", "PYTHONPATH"):
        assert word not in run, f"the lab job's quickstart step runs {word} itself"
    assert """printf '#!/bin/sh\\nexec %s -m knight.cli "$@"\\n' "$(command -v python)" > "$work/bin/knight"\n""" in run
    assert 'export PATH="$work/bin:$PATH"\n' in run


def test_the_script_for_the_guide_equals_the_blocks_in_order(capsys):
    # Read apart from scripts/quickstart.py: each quickstart block in order, a quickstart-ci block in place of the
    # one before it.
    chosen: list[list[str]] = []
    info, body = "", None
    for line in (REPO / GUIDE).read_text().splitlines():
        if body is None:
            if line.startswith("```"):
                info, body = line[3:].strip(), []
        elif line.startswith("```"):
            if info == "sh quickstart":
                chosen.append(body)
            elif info == "sh quickstart-ci":
                chosen[-1] = body
            body = None
        else:
            body.append(line)
    assert _ci_script(capsys) == [line for block in chosen for line in block if line.strip()]
    # One source: the job runs the file the extractor wrote, and no copy of the guide's commands of its own.
    steps, at = _lab_quickstart_step()
    run = str(steps[at]["run"])
    wrote = re.search(r'^python scripts/quickstart\.py docs/quickstart\.md --ci > ("\$work/[\w.]+")$', run, re.M)
    assert wrote, "the step does not write the script with python scripts/quickstart.py docs/quickstart.md --ci"
    assert re.search(rf"^bash -euo pipefail {re.escape(wrote.group(1))}( |$)", run, re.M)
    assert not re.search(r"^\s*knight ", run, re.M)
