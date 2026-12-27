"""Every command of the quickstart guide, docs/quickstart.md, is one Knight takes, and none of them runs here.

python scripts/check_quickstart.py

scripts/quickstart.py reads the guide's tagged blocks, the same way the continuous integration (CI) job that runs
them does. The check holds every command line of every quickstart and quickstart-ci block to a committed list of
forms, FORMS, the lines the guide may hold, each in the kind of block the guide holds it in: a line that equals none
of the forms of its block fails in fixed words. A form is fixed text with named slots, and a slot takes one value of
letters, digits, dot, underscore, slash and hyphen alone, [A-Za-z0-9._/-]+, so no quote, dollar, brace, backslash or
other character the shell reads differently can stand in one. A form holds single spaces, and no line is stripped to
match one. Each non-blank line of a block is held to the forms as written, so a line that ends in a backslash, which
the shell joins to the next, equals none. The mkdir line, the cp line, the export, the passphrase file a quickstart-ci form reads and the one word with a
$ a knight command holds, "$(knight tools lock-hash)", are fixed text in their forms.
A line that equals a form is then read by the rules below, Knight's own parser among them, as a second layer. The
check fails on:

- a knight command that Knight's own parser, build_parser in src/knight/cli.py, does not take, and a --help or
  --version token, since each prints and exits before the parser reads the rest, and a knight run without exactly
  one of --call and --calls, which its handler refuses after the parser has taken it;
- a first word other than knight, mkdir, cp and export, with one exception, the install line
  `pip install -e .`, and an export other than the install's CI form, export PYTHONPATH="$PWD/src";
- sudo, a backtick, and every shell operator, with two exceptions, both in quickstart-ci blocks alone: a block may
  pipe what knight anchor init --print-only prints into bash, with no --admin, --state or --group, and a knight
  command may end in --passphrase-fd 3 with descriptor 3 read from the file KNIGHT_PASSPHRASE_FILE names, the job's
  throwaway passphrase, so a CI job keeps the evidence key under passphrase custody with no terminal;
- pip anywhere in the script a CI job runs, scripts/quickstart.py --ci, so the install has its quickstart-ci form;
- a quickstart-ci block whose lines' forms do not name, in order, the forms of the quickstart block just before it,
  which it replaces in that script: each form of quickstart-ci blocks alone names the one quickstart form it may
  replace, so a CI form cannot stand in for a step the guide shows and CI would then never run;
- a $' quote, since it can stand for a character the check never read;
- a command substitution other than "$(knight ...)" around one command the parser takes;
- a host name (a dotted name whose last label is no file suffix such as yaml or json), an address or the host of a
  link other than juice-shop.lab.test and localhost, a call written as
  JavaScript Object Notation (JSON) whose target is not the lab;
- a lab scope, examples/scope/lab.yaml, whose targets are not exactly juice-shop.lab.test;
- a call file, examples/calls/lab-scan.json, the one call the guide runs, other than CALL byte for byte, its line
  end included, so its tool, lane and inputs are held as its target is;
- once nothing else fails, a script other than the committed file tests/fixtures/quickstart/ci-script.sh, byte for
  byte, as scripts/quickstart.py --ci prints it for the guide, its main run in process with the lab job's arguments,
  and a main that exits nonzero. That file is the script a CI job runs, so a change to it is a change to what CI runs:
  a line swapped, added, repeated or moved, by the guide or by main, shows in review as that file's own diff. The
  check names the file's first line that differs and quotes neither line.

The shell's own reading of a line is not the whole of what it does: a variable can split into more words, a brace
can expand one word into several and a glob can match more files. No slot takes a $, a brace or a glob character,
and each $ and brace a form holds is fixed text the guide shows, so the form rule refuses any other in its fixed
words.

It imports knight.cli as it runs, and only from this checkout's src folder (PYTHONPATH=src), and it fails, never
skips, when it cannot. parse_args only reads the words it is given. Nothing of the guide runs: the only program the
check starts is git, through scripts/tracked.py, which lists the files it may read. CI's policy job runs it, since
that job installs the packages knight.cli imports. Exit 0 when the guide passes and 1 when it does not.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib
import io
import ipaddress
import json
import re
import shlex
import sys
from collections.abc import Callable
from itertools import pairwise, zip_longest
from pathlib import Path
from typing import Any, NamedTuple

import yaml

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import quickstart  # noqa: E402
import tracked  # noqa: E402

ROOT = HERE.parent
# The parser the guide is held to is this checkout's, whichever tree ROOT names.
CLI_SRC = HERE.parent / "src"
GUIDE = quickstart.GUIDE
LAB_SCOPE = "examples/scope/lab.yaml"
# The one call the guide runs, a file the guide reads by its path and never writes.
LAB_CALL = "examples/calls/lab-scan.json"
# The script a CI job runs for the guide, as scripts/quickstart.py --ci prints it, committed so that a change to it
# is reviewed as its own diff.
CI_SCRIPT = "tests/fixtures/quickstart/ci-script.sh"
LAB_TARGET = "juice-shop.lab.test"
HOSTS = frozenset({LAB_TARGET, "localhost"})
FIRST_WORDS = ("knight", "mkdir", "cp", "export")
INSTALL = ["pip", "install", "-e", "."]
# The one call the guide runs, the whole of examples/calls/lab-scan.json, held byte for byte with its line end.
CALL = '{"engagement":"lab-001","run_id":"r1","lane":"scout","tool":"nmap","target":"juice-shop.lab.test","inputs":{"port_profile":"top100"}}\n'
# How a quickstart-ci form gives a command the passphrase: descriptor 3, read from the file the CI job names.
PASSPHRASE_FD = '--passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"'
FROM_FILE = ["--passphrase-fd", "3", "3", "<", "$KNIGHT_PASSPHRASE_FILE"]
# The one cp line, a form with no slot, so no option, other source or other destination passes.
COPY = f"cp {LAB_SCOPE} ~/knight-lab/lab.yaml"
# The one export, the install's CI form, and the one word with a $ a knight command holds, fixed text in its form.
EXPORT = 'export PYTHONPATH="$PWD/src"'
LOCK_HASH = "$(knight tools lock-hash)"
INTO_BASH = ["|", "bash"]
OPERATOR_CHARS = frozenset("();<>|&")
EXITS = ("--help", "--version")
SUBSTITUTION = re.compile(r"\$\(([^()]*)\)")
# A dotted name that does not follow a word character, a dot, a slash or a hyphen, so a file name in a path is left
# out; a name whose last label has no letter is a number or an address, which ADDRESS_V4 reads.
NAME = re.compile(r"(?<![\w./-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# A name whose last label is one of these is a file the guide names with no folder, such as lab.yaml. Two are also
# top level domains, md and pub; a host so named is still refused as a call's target or a link's host.
FILE_SUFFIXES = frozenset({"yaml", "yml", "json", "key", "pub", "toml", "md", "sig"})
ADDRESS_V4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
ADDRESS_V6 = re.compile(r"[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
LINK = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://([^/\s?#'\"]*)")
CHOICES = re.compile(r"\s*\(choose from .*$")
REASON_CHARS = 200

NO_CLI = (f"{GUIDE}: knight.cli cannot be imported, so no command of the guide is checked; run with PYTHONPATH=src "
          "and the packages of requirements-dev.txt installed")
OTHER_CLI = (f"{GUIDE}: knight.cli is imported from outside this checkout's src folder, so no command of the guide "
             "is checked; run with PYTHONPATH=src")
CI_PIPE = f"a pipe in a {quickstart.CI} block other than knight anchor init --print-only into bash"
CI_PIN = f"a {quickstart.CI} block whose forms do not stand in for the {quickstart.RUN} block just before it"
CI_DIFFERS = (f"the script a CI job runs, python scripts/quickstart.py {GUIDE} --ci, differs from this committed file "
              "first at this line; a change to what CI runs is a change to this file")
CI_EXIT = f"python scripts/quickstart.py {GUIDE} --ci exits nonzero, so the script a CI job runs is not held to {CI_SCRIPT}"
CI_ANCHOR = ("an anchor piped into bash with --admin, --state or --group; the guide promises admin mode off and this "
             "machine's own Knight home and group")
PIP = re.compile(r"pip[0-9.]*")
# What a handler refuses and the parser takes, for the commands the guide runs (src/knight/cli.py _run): the options
# of which a command needs exactly one.
ONE_OF = {"run": ("call", "calls")}

Parse = Callable[[list[str]], Any]

# A slot takes one value of these characters and no other; the shell reads none of them as more than itself.
SLOT = "[A-Za-z0-9._/-]+"
FORM = "a command line that is none of the allowed forms"
SCAN = "knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json"
EVIDENCE = "knight evidence migrate lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub"


class Slot(NamedTuple):
    """A place in a form that one value of SLOT's characters fills, named for what the guide puts there."""

    name: str


class Form(NamedTuple):
    """One command line the guide may hold: the guide line it is for, its fixed text and its slots in order, the
    tags of the blocks it may stand in, those the guide holds it in: a quickstart block unless it names others, and for
    a form of quickstart-ci blocks alone, the guide line of the one quickstart form it may replace."""

    line: str
    parts: tuple[str | Slot, ...]
    tags: tuple[str, ...] = (quickstart.RUN,)
    replaces: str = ""


ENGAGEMENT, RUN_ID = Slot("engagement"), Slot("run_id")
# The allow list. A slot stands only where the guide has a value a reader may change and any value of SLOT's
# characters is safe from the shell there: the engagement and the run the read only commands of step 10 name. Such a
# value can still be an option, a help token, a host or an address, which the parser, exits and host rules after the
# match refuse. Every other line is fixed text, its paths included, since another path could sign, copy or run another
# scope or key.
FORMS = (
    Form("step 1, the install", ("pip install -e .",)),
    Form("step 1, the install's CI form", (EXPORT,), (quickstart.CI,), "step 1, the install"),
    Form("step 2, the OPA release", ("knight opa install",)),
    Form("step 3, the folder of your own", ("mkdir -p -m 700 ~/knight-lab",), (quickstart.RUN, quickstart.CI)),
    Form("step 3, the copy of the lab scope", (COPY,), (quickstart.RUN, quickstart.CI)),
    Form("step 3, the operator key pair", ("knight scope keygen --private ~/knight-lab/operator.key --public ~/knight-lab/operator.pub",),
         (quickstart.RUN, quickstart.CI)),
    Form("step 3, the signature of the copy", ("knight scope sign ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key",), (quickstart.RUN, quickstart.CI)),
    Form("step 3, the evidence key", (EVIDENCE,)),
    Form("step 3, the evidence key's CI form", (f"{EVIDENCE} {PASSPHRASE_FD}",), (quickstart.CI,), "step 3, the evidence key"),
    Form("step 4, the check of the machine", ("knight doctor --role lanes --key ~/knight-lab/operator.key",)),
    Form("step 5, the anchor", ("knight anchor init --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml",)),
    Form("step 5, the anchor's CI form",
         ("knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash",), (quickstart.CI,),
         "step 5, the anchor"),
    Form("step 5, the check of the anchor", ("knight anchor check",)),
    Form("step 6, the tools install", ("knight tools install",)),
    Form("step 6, the tools install's CI form", (f'knight tools install --accept-lock "{LOCK_HASH}"',), (quickstart.CI,),
         "step 6, the tools install"),
    Form("step 7, the lab's start", ("knight lab up",)),
    Form("step 7, the lab's status", ("knight lab status",)),
    Form("step 8, the dry run", (f"{SCAN} --dry-run",)),
    Form("step 9, the scan", (SCAN,)),
    Form("step 10, the assets", ("knight assets ", ENGAGEMENT, " ", RUN_ID)),
    Form("step 10, the assets' CI form", ("knight assets ", ENGAGEMENT, " ", RUN_ID, f" {PASSPHRASE_FD}"), (quickstart.CI,),
         "step 10, the assets"),
    Form("step 10, the graph", ("knight graph ", ENGAGEMENT)),
    Form("step 10, the graph's CI form", ("knight graph ", ENGAGEMENT, f" {PASSPHRASE_FD}"), (quickstart.CI,), "step 10, the graph"),
    Form("step 10, the check of the audit chain", ("knight audit verify ", ENGAGEMENT), (quickstart.RUN, quickstart.CI)),
    Form("step 11, the lab's end", ("knight lab down",)),
)
PATTERNS = tuple(re.compile("".join(SLOT if isinstance(part, Slot) else re.escape(part) for part in form.parts))
                 for form in FORMS)


def form_of(tag: str, line: str) -> Form | None:
    """The one of the FORMS that may stand in a `tag` block and that `line`, as written, equals, each slot filled by one
    value of SLOT's characters, or None. Nothing is stripped first, so a line with a tab, two spaces in a row or a
    space at either end equals no form."""
    return next((form for form, pattern in zip(FORMS, PATTERNS, strict=True)
                 if tag in form.tags and pattern.fullmatch(line)), None)


def allowed(tag: str, line: str) -> bool:
    """Whether `line` of a `tag` block, as written, equals one of the FORMS that may stand in such a block."""
    return form_of(tag, line) is not None


def _stands_for(block: quickstart.Block) -> list[str]:
    """For each command line of `block`, the quickstart form it is: its own, or the one its quickstart-ci form names."""
    forms = [form_of(block.tag, line) for line in block.lines if line.strip()]
    return [(form.replaces or form.line) if form else "" for form in forms]


def check_quickstart(errors: list[str]) -> None:
    """Append a `file:line: message` for each command line of the guide's tagged blocks that fails, and one for the lab
    scope when its targets are not exactly the lab's. Once nothing else fails, append one when the script a CI job
    runs, what scripts/quickstart.py main prints with --ci, differs from the committed CI_SCRIPT."""
    start = len(errors)
    try:
        names = set(tracked.files(ROOT))
    except tracked.TrackedError as exc:
        errors.append(str(exc))
        return
    _check_scope(errors, names)
    _check_call(errors, names)
    if GUIDE not in names:
        errors.append(f"{GUIDE}: missing or not tracked; the quickstart guide is checked here")
        return
    try:
        # Read from the bytes, as scripts/quickstart.py reads the guide, so a carriage return reaches its line rule.
        text = (ROOT / GUIDE).read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        errors.append(f"{GUIDE}: not UTF-8, so its commands cannot be read")
        return
    try:
        chosen = quickstart.script(text)
        # Each line as written, never two joined at a backslash: inside quotes the shell keeps the backslash and the
        # line feed, so a join that equals a form is not what the shell runs.
        tagged = [block for block in quickstart.blocks(text) if block.tag in quickstart.TAGS]
        found = [(block.tag, block.line + i, line) for block in tagged for i, line in enumerate(block.lines) if line.strip()]
    except quickstart.QuickstartError as exc:
        errors.append(f"{GUIDE}:{exc}")
        return
    parse, problem = _cli()
    if problem:
        errors.append(problem)
    failed = set()
    for tag, n, command in found:
        messages = command_errors(tag, command, parse)
        failed |= {n} if messages else set()
        errors.extend(f"{GUIDE}:{n}: {message}" for message in messages)
    # script() replaces the tagged block just before each quickstart-ci block, a quickstart block, by it. Its forms must
    # name that block's, in order. A pair with a line another rule refused is left to that refusal; from the first line
    # of the one to the last of the other, no line of another tagged block stands.
    for before, block in pairwise(tagged):
        if (block.tag == quickstart.CI and not failed & set(range(before.line, block.line + len(block.lines)))
                and _stands_for(block) != _stands_for(before)):
            errors.append(f"{GUIDE}:{block.line - 1}: {CI_PIN}")
    # The install line passes alone, so the script a CI job runs is read as a whole too: it holds no pip.
    for n, command in [line for block in chosen for line in quickstart.commands(block)]:
        with contextlib.suppress(ValueError):
            if n not in failed and any(PIP.fullmatch(w.rsplit("/", 1)[-1]) for w in _split(command)):
                errors.append(f"{GUIDE}:{n}: pip in the script a CI job runs; a {quickstart.CI} block stands in for "
                              "the install")
    # Every line has passed its own rules; what CI runs, their order and count included, is held to the committed file.
    if len(errors) == start:
        code, printed = _printed()
        if code:
            errors.append(f"{GUIDE}: {CI_EXIT}")
            return
        _check_ci_script(errors, names, printed)


def _printed() -> tuple[int, str]:
    """The exit and the output of scripts/quickstart.py main with the lab job's arguments, for the guide under ROOT, run
    in process, so what the check compares is what the job writes and runs. quickstart.ROOT is ROOT for the call alone,
    since main reads no guide outside its own root."""
    out, kept = io.StringIO(), quickstart.ROOT
    quickstart.ROOT = ROOT.resolve()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = quickstart.main([str(ROOT / GUIDE), "--ci"])
    finally:
        quickstart.ROOT = kept
    return code, out.getvalue()


def _check_ci_script(errors: list[str], names: set[str], printed: str) -> None:
    """Append one error, naming the committed file's first line that differs and no line of either, unless `printed`
    equals CI_SCRIPT byte for byte."""
    if CI_SCRIPT not in names:
        errors.append(f"{CI_SCRIPT}: missing or not tracked; it holds the script a CI job runs for the guide")
        return
    committed = (ROOT / CI_SCRIPT).read_bytes()
    if committed == printed.encode("utf-8"):
        return
    pairs = zip_longest(printed.encode("utf-8").splitlines(keepends=True), committed.splitlines(keepends=True))
    first = next(n for n, (a, b) in enumerate(pairs, 1) if a != b)
    errors.append(f"{CI_SCRIPT}:{first}: {CI_DIFFERS}")


def _check_scope(errors: list[str], names: set[str]) -> None:
    if LAB_SCOPE not in names:
        errors.append(f"{LAB_SCOPE}: missing or not tracked; the quickstart copies it as its only scope")
        return
    try:
        doc = yaml.safe_load((ROOT / LAB_SCOPE).read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError):
        doc = None
    scope = doc.get("scope") if isinstance(doc, dict) else None
    targets = scope.get("targets") if isinstance(scope, dict) else None
    if targets != [LAB_TARGET]:
        errors.append(f"{LAB_SCOPE}: the quickstart scans only the bundled lab, so this scope's targets are exactly "
                      f"[{LAB_TARGET}]")


def _check_call(errors: list[str], names: set[str]) -> None:
    if LAB_CALL not in names:
        errors.append(f"{LAB_CALL}: missing or not tracked; the quickstart runs it as its only call")
        return
    if (ROOT / LAB_CALL).read_bytes() != CALL.encode("utf-8"):
        errors.append(f"{LAB_CALL}: the quickstart runs one call, and this file is not that call")


def _cli() -> tuple[Parse | None, str | None]:
    """This checkout's parse_args, or None and the reason it cannot be had. Any failure to import or build the parser
    fails the check, so a missing package never lets the guide through unchecked."""
    try:
        cli = importlib.import_module("knight.cli")
        where = getattr(cli, "__file__", None)
        if not where or not Path(where).resolve().is_relative_to(CLI_SRC.resolve()):
            return None, OTHER_CLI
        parse: Parse = cli.build_parser().parse_args
    except Exception:
        return None, NO_CLI
    return parse, None


def _split(line: str) -> list[str]:
    """The words of `line` as the shell splits them, each run of operator characters a word of its own. A # is kept
    as a character, so nothing after it is left out of the check."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def _operator(word: str) -> bool:
    return bool(word) and all(c in OPERATOR_CHARS for c in word)


def command_errors(tag: str, line: str, parse: Parse | None) -> list[str]:
    """The messages for one command of a `tag` block; none when it passes. A line that equals none of FORMS fails
    before any other rule reads it. With no parser, knight commands are read for everything but their arguments."""
    if not allowed(tag, line):
        return [FORM]
    if "`" in line:
        return [f"a backtick in a {tag} block"]
    if "$'" in line:
        return [f"a $' quote in a {tag} block, which the shell reads as escapes"]
    try:
        words = _split(line)
    except ValueError:
        return [f"a command the shell cannot split in a {tag} block"]
    if not words:
        return []
    if any(w.rsplit("/", 1)[-1] == "sudo" for w in words):
        return [f"sudo in a {tag} block; the guide shows the sudo command in prose"]
    every = list(words)
    into_bash = tag == quickstart.CI and words[-2:] == INTO_BASH
    if into_bash:
        words = words[:-2]
    # A quickstart-ci form's passphrase: descriptor 3 opened on the job's throwaway file, the redirect fixed text.
    if tag == quickstart.CI and words[-len(FROM_FILE):] == FROM_FILE:
        words = words[:-3]
    for w in words:
        if w == "|":
            return [CI_PIPE if tag == quickstart.CI else f"a pipe in a {tag} block"]
        if _operator(w):
            return [f"a shell operator in a {tag} block: {w}"]
    for w in words:
        inner = SUBSTITUTION.findall(w)
        if "$(" in SUBSTITUTION.sub("", w):
            return [f"a command substitution in a {tag} block that is nested or not closed"]
        for command in inner:
            problem = _substitution(tag, command, parse)
            if problem:
                return [problem]
    if words != INSTALL and words[0] not in FIRST_WORDS:
        return [f"a first word outside the short list ({', '.join(FIRST_WORDS)}): {words[0]}"]
    if words[0] == "export" and line.strip() != EXPORT:
        return [f"an export other than {EXPORT}: {words[1] if len(words) > 1 else words[0]}"]
    if words[0] == "knight":
        reason, namespace = _parse(parse, words[1:]) if parse is not None else (None, None)
        if reason:
            return [reason]
        options = ONE_OF.get(getattr(namespace, "command", None), ()) if parse is not None else ()
        if options and sum(bool(getattr(namespace, o, None)) for o in options) != 1:
            return [f"a knight {namespace.command} with neither --{options[0]} nor --{options[1]}, or with both"]
        if into_bash and parse is not None and not _prints_the_anchor(namespace):
            return [CI_PIPE]
        if into_bash and parse is not None and (getattr(namespace, "admin", None) is not False
                                                or getattr(namespace, "state", None) is not None
                                                or getattr(namespace, "group", None) is not None):
            return [CI_ANCHOR]
    elif into_bash:
        return [CI_PIPE]
    found = []
    for w in every:
        found += _hosts(w) + _calls(w)
    return list(dict.fromkeys(found))


def _substitution(tag: str, command: str, parse: Parse | None) -> str | None:
    """The message for the command inside "$(...)", which must be one knight command the parser takes."""
    try:
        words = _split(command)
    except ValueError:
        return f"a command the shell cannot split in a {tag} block"
    if not words or words[0] != "knight":
        return f"a first word outside the short list (knight): {words[0] if words else '$()'}"
    operators = [w for w in words if _operator(w)]
    if operators:
        return f"a shell operator in a {tag} block: {operators[0]}"
    if parse is None:
        return None
    return _parse(parse, words[1:])[0]


def _parse(parse: Parse, args: list[str]) -> tuple[str | None, Any]:
    """The reason the parser refuses `args`, or None and what it parsed. Its usage text and error go to a buffer, and
    only the error's own words, which name the offending token, go in the reason."""
    for token in args:
        if token == "--":
            break
        if token == "-h" or (len(token) > 2 and any(e.startswith(token) for e in EXITS)):
            return f"a token that prints help or the version and exits before the parser reads the rest: {token}", None
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            namespace = parse(args)
    except SystemExit:
        said = [line.split("error: ", 1)[1] for line in out.getvalue().splitlines() if "error: " in line]
        reason = CHOICES.sub("", said[-1])[:REASON_CHARS] if said else "the parser exits before it returns"
        return f"a knight command the parser does not take: {reason}", None
    except Exception:
        return "a knight command the parser fails on", None
    return None, namespace


def _prints_the_anchor(namespace: Any) -> bool:
    return (getattr(namespace, "command", None) == "anchor" and getattr(namespace, "action", None) == "init"
            and getattr(namespace, "print_only", False) is True)


def _hosts(word: str) -> list[str]:
    """A message for each host name, address and link host in `word` other than the lab's name and localhost."""
    found = []
    for link in LINK.finditer(word):
        host = link.group(1).rsplit("@", 1)[-1]
        host = host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]
        if host.lower() not in HOSTS:
            found.append(f"a host other than the lab: {host}")
    for match in NAME.finditer(word):
        name = match.group(0)
        last = name.rsplit(".", 1)[-1]
        if re.search("[A-Za-z]", last) and last.lower() not in FILE_SUFFIXES and name.lower() not in HOSTS:
            found.append(f"a host other than the lab: {name}")
    for match in [*ADDRESS_V4.finditer(word), *ADDRESS_V6.finditer(word)]:
        try:
            ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        found.append(f"an address in place of the lab's name: {match.group(0)}")
    return found


def _calls(word: str) -> list[str]:
    """A message for each call in `word`, read as JSON, whose target is not the lab."""
    text = word.strip()
    braced = text.startswith("{")
    if not braced and not text.startswith("["):
        return []
    try:
        doc = json.loads(text)
    except ValueError:
        return ["a call that does not read as JSON"] if braced else []
    calls = doc if isinstance(doc, list) else [doc]
    return [f"a call whose target is not the lab: {call.get('target')}" for call in calls
            if isinstance(call, dict) and ("target" in call or "tool" in call) and call.get("target") != LAB_TARGET]


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description="Check the quickstart guide's commands against Knight's own parser, running"
                            " none of them.").parse_args(argv)
    errors: list[str] = []
    try:
        check_quickstart(errors)
    except tracked.TrackedError as exc:
        errors.append(str(exc))
    for e in errors:
        print("error:", e)
    print(f"{len(errors)} errors in {GUIDE} and {LAB_SCOPE}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
