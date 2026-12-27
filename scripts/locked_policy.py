"""Locked policy tests: a locked test and the rule it covers never change in the same pull request (decision 0003).

python scripts/locked_policy.py --since refs/remotes/origin/main [--root <folder>]
python scripts/locked_policy.py --runtime-view --opa <the checked OPA release> [--root <folder>]
python scripts/locked_policy.py --merge <the ref of a merge commit> [--root <folder>]

--merge is how the workflow guard runs main's copy of this script on a pull request (.github/workflows/
workflow-guard.yml): it judges the merge commit against its first parent, the main GitHub merged it into, from git
objects alone. It prints the merge commit and both parents, then the findings of diff_errors (a locked test and its
rule changed together) and of static_errors of the merge commit (a list that names a test or a rule that is gone,
which the diff alone passes when one pull request renames a test away and a later one changes its rule), the RULE_FILES
binding of src/knight/gate.py at the merge commit, parsed with ast, and the git attributes the merge commit sets. It
checks nothing out and runs no policy: no opa and no runtime view, since that would run the pull request's Rego with
main's trust. A reference that names no one ref, a commit that is not a merge of two, a first parent the clone does
not hold and a first parent with no policy/locked.txt exit 2.

policy/locked.txt pairs each locked policy test with the rule it covers, one pair a line, as
`<test package>.<test name> | <rule package>.<rule name>`, or with ` | <anchor>` after it when the rule has many
blocks and one is meant: the one block whose text holds the anchor. A unit is every top-level block of that name in
that package, or the one block the anchor picks, and it changes when the sorted texts of its blocks differ, each text
read from its head line to the line before the next head with blank lines, comment-only lines and trailing spaces
left out. A trailing comment after code is part of its line, so changing it changes the block. Each block's text
also holds the sorted import lines of its file, since an import decides what a bare name in a body reads, and an
import whose name is also the name of a rule of its package is refused. Moving a test block between files of its
package is no change while the two files import the same; a rename, a move to another package or out of
policy/gate.rego, a deleted block or file and a second definition are.

The rule side of a pair is read from policy/gate.rego alone, the policy file the gate loads (RULE_FILES). opa test,
in CI and in the pre-commit hook, loads every Rego and data file under policy/, catalog/ and examples/scope/
(TESTED), while the gate loads RULE_FILES, catalog/tools.yaml and the signed scope alone. Each of these is refused,
since each lets the tests see a rule or data the gate never loads, or adds data the gate reads beside the signed
scope:

- a Rego file under TESTED outside policy/;
- any file under TESTED other than the Rego files under policy/, policy/locked.txt and the data files DATA_FILES,
  refused by its name, since opa test also loads hidden files and .tar.gz bundles there;
- in each data file the tests load (TOP_KEYS: catalog/sensors.yaml, catalog/tools.yaml, catalog/verification.yaml and
  examples/scope/lab.yaml), a column-zero line other than a blank line, a comment and the one line of the file's
  top-level key, and a line break other than a line feed or a carriage return before one. OPA merges every data file
  at one root, so a second key in one could add to another file's data: in catalog/tools.yaml, which the gate loads
  beside the signed scope, a `scope:` key added to the signed scope itself;
- in RULE_FILES, a line that names data without .scope or .catalog.tools right after it, the two roots the gate
  loads (ROOTS), and an import other than rego.v1 or one from those two roots;
- another file in the package of policy/gate.rego, a rule head whose name a dot follows, and a package that is a
  proper prefix of another;
- a rule named after a bare built-in of the pinned OPA release (BUILTINS) in a package a pair names, since OPA reads
  a call to that name in its package as a call to the rule;
- in RULE_FILES, a reference to a built-in the pinned OPA release marks nondeterministic (NONDETERMINISTIC), whose
  answer can differ between the run of the tests and a later run of the gate, but for the clock, CLOCK, in the one
  block of each rule CLOCK_RULES names, the rules that read it today;
- in RULE_FILES, a time built-in other than TIME_PARSE and CLOCK, one of CERTIFICATE_CHECKS, which OPA marks
  deterministic though their answer can still turn on the environment's time zone or the clock, and a bracket after
  a namespace of these built-ins (NAMESPACES), which reaches a built-in by a string. The runtime view refuses these
  too.

The folders are read case-folded, as a disk that ignores case and Unicode normalization reads them, as macOS's does by
default: there a file under Policy/ is a file under policy/, and of two paths that fold to one a checkout holds one,
so a path under a folder spelled in another case is held to the rules above and two paths that fold to one are
refused.

This compares the merge base of HEAD and the reference given to --since with HEAD, each read from its commit with
git, never from the working tree, and fails when

- both units of a pair in the merge base's list changed;
- a pair of the merge base's list is gone from HEAD's, or changed in it, while any other file under policy/ changed,
  so an unlock is a pull request of its own that changes policy/locked.txt alone inside policy/;
- policy/locked.txt is deleted.

A pair added is free, and a merge base with no list has nothing to compare. scripts/check_repo.py check_locked_policy
holds the list itself to its format and to the tests and rules that exist, on every event. An empty --since, as on a
run that no pull request started, prints that no pull request is in play and exits 0. The reference must name one ref
and no other, as git rev-parse --symbolic-full-name finds them with core.warnAmbiguousRefs on: a checkout with full
history fetches every tag, and git reads origin/main as a tag of that name before the remote branch, so a tag on a
pull request's own commit would make it the merge base. CI names the remote branch in full, refs/remotes/origin/main.

Rego is cut into blocks line by line at column zero, and a line the cut cannot place is refused: a column-zero line
that is no rule head, comment, closer, package or import line, a second package line, an import line that holds
anything after its path and alias but a comment, a block before the package line, a line that ends inside a
double-quoted string or a raw string, since a string that runs on past its line would make the lines after it text,
and a character outside a string or a comment that is no operator, bracket or separator of Rego, name or number, such
as the `$` that opens a template string, whose braces hold code that may hold strings of its own. A carriage return
anywhere but at the end of a line is refused, in a string or a comment too, since OPA reads one as a space.
Each line, comment-only lines included, is read token by token, so a backtick or a `#` inside a double-quoted
string, and a backtick in a trailing comment, open nothing. Brackets are followed from line to line, so a line inside
one belongs to its block. Since Rego reads spaces and line ends alike, the top level also refuses an indented line, a
name, number or string after a complete term, as in a second rule after a one-line body or a closer, and a line that
ends on an operator or a joining word, which would make the next head part of it. Each of those could start a rule,
or end one, where the cut would not see it. Messages name the list's lines, Knight's ids and paths, never Rego text
or the reference given.

A static reader of the diff cannot prove that the view opa test gives the locked tests and the view the gate runs in
agree, so --runtime-view runs the locked tests in the second one. It reads HEAD from its commit and picks the files of
GATE_FILES (src/knight/gate.py RULE_FILES) and every Rego file under policy/ whose package line names the test package
of a pair, and runs only when the one RULE_FILES binding of src/knight/gate.py at HEAD, parsed with ast and never
run, names GATE_FILES, so a file added to the gate's list is never left out. The gate and opa test read those files
as the checkout holds them, while every check here reads their blobs, so it refuses a git attribute other than text, -text, eol=lf and
binary on any file under TESTED or in GATE_FILES, as git check-attr gives them at HEAD, and loads each file from the
checkout only when its bytes equal its blob. It writes those bytes to a private folder and runs `opa test <those
files> --run <the locked tests>` there with an empty environment, as src/knight/gate.py _evaluate runs the gate. It
runs only the opa --opa names, and only when that opa reports the version src/knight/opa.py pins. Every locked test must run and pass: a test that passes under opa test and
fails here leans on a file, a data key or an environment variable the gate never has. Its messages name the files it
loads, the list's tests and the exit codes, never OPA's own output.

Exit 0 when nothing is found, 1 on a finding, 2 when the reference given to --since names no one ref alone, git cannot
give the merge base or HEAD, a file under TESTED cannot be read, two paths there fold to one, or, for
--runtime-view, the RULE_FILES of src/knight/gate.py at HEAD, parsed with ast, is bound more than once or names other
files than GATE_FILES, a checked-out file it loads is not its blob at HEAD, or opa cannot run or its results cannot be
read.
"""
from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tokenize
import unicodedata
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tracked  # noqa: E402  one source for the git variables a repository check clears

ROOT = Path(__file__).resolve().parent.parent
POLICY = "policy"
# The folders `opa test` loads in CI's policy job and in the pre-commit hook, which a test holds equal to the opa test
# lines of .github/workflows/ci.yml and .githooks/pre-commit. opa test loads every Rego and data file under them, while
# the gate loads RULE_FILES and the signed scope alone, so every file under them is read and held to what the gate
# loads.
TESTED = (POLICY, "catalog", "examples/scope")
LOCKED = "policy/locked.txt"
GIT_SECONDS = tracked.GIT_SECONDS
MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 200
MAX_LIST_BYTES = 16 * 1024
MAX_LINE = 200
MAX_PAIRS = 100
MODES = (b"100644", b"100755")
# The files RULE_FILES names in src/knight/gate.py, which the gate loads beside the signed scope for as long as the
# rest of gate.py builds OPA's file list from them alone; the checks never read that code (docs/engineering/known-gaps.md). The
# runtime view loads these and the files of the locked test packages alone, and runs only when the RULE_FILES of GATE_MODULE at HEAD, parsed with
# gate_rule_files, names these; scripts/check_repo.py check_locked_policy holds the checkout's RULE_FILES to them on
# every event.
GATE_FILES = ("policy/gate.rego", "catalog/tools.yaml")
GATE_MODULE = "src/knight/gate.py"
# The name in GATE_MODULE that holds the files the gate loads. gate_rule_files parses the module with ast and never
# imports or runs it: the name must be bound once in the whole module, by one module-level assignment to it alone of a
# literal tuple of strings.
GATE_NAME = "RULE_FILES"
RULE_FILES_MSG = ("holds no one RULE_FILES assignment that names the files GATE_FILES in scripts/locked_policy.py"
                  " names,"
                  f" {' and '.join(GATE_FILES)}; the checks load those files as the ones the gate loads, so change"
                  " GATE_FILES with RULE_FILES, and bind RULE_FILES once, in one module-level assignment of a literal"
                  " tuple of strings to that name alone")
# The policy files the gate loads, the .rego entries of GATE_FILES. opa test loads every Rego and data file under
# TESTED, so a rule the gate's package defines in any other file would pass the tests and never reach the gate: the
# rule side of each pair is read from these files alone, any other file in their packages is refused, and in them a
# read of data outside ROOTS and an import other than RULE_IMPORT allows are refused.
RULE_FILES = tuple(path for path in GATE_FILES if path.endswith(".rego"))
# The data the gate loads beside RULE_FILES: the signed scope at data.scope and catalog/tools.yaml, whose one key the
# gate reads is data.catalog.tools. In RULE_FILES the name data must be followed by one of these, as tokens, on its
# line; opa test loads the test packages and every data file under TESTED as well, so a body that reads any other root
# would pass the tests and read nothing in the gate.
ROOTS = ((".", "scope"), (".", "catalog", ".", "tools"))
# The imports RULE_FILES may hold: rego.v1 alone, or an import from one of ROOTS, with or without an alias.
RULE_IMPORT = re.compile(r"import[ \t]+(?:rego\.v1|data\.(?:scope|catalog\.tools)(?:[.\[][^ \t#]*)?(?:[ \t]+as[ \t]+"
                         r"[A-Za-z_][A-Za-z0-9_]*)?)(?:[ \t]*#.*)?")
# The data files under TESTED, which a test holds equal to what git tracks there beside the Rego files under policy/
# and LOCKED. opa test loads every data file under TESTED at the data root, hidden ones and .tar.gz bundles too, so
# any other file there is refused by its name, unread.
DATA_FILES = ("catalog/sensors.yaml", "catalog/tools.yaml", "catalog/verification.yaml", "examples/scope/lab.yaml")
# Every data file opa test loads, each with the one top-level key it may hold. Every line at column zero but that key's
# line, a blank line and a comment is refused, so the file adds nothing under data beside its key. catalog/tools.yaml
# is the one the gate loads too, beside the signed scope: a `scope:` key there merged into the signed scope, and
# src/knight/gate.py holds the bytes it hands OPA to the same one key at run time.
TOP_KEYS = {"catalog/sensors.yaml": "sensors", "catalog/tools.yaml": "catalog", "catalog/verification.yaml": "verification",
            "examples/scope/lab.yaml": "scope"}
# YAML ends a line at a carriage return, at U+0085 and at U+2028 and U+2029 as well as at a line feed.
BREAKS = ("\r", "\x85", "\u2028", "\u2029")
# The bare names of the built-ins of OPA 1.23.0, the release src/knight/opa.py pins, the names in the output of
# `opa capabilities --current` without a dot, which a test marked needs_opa holds this equal to. OPA reads a call to
# one of these names, in the package of a rule of that name, as a call to the rule, so a rule so named in a package a
# pair names is refused. A rule named after the first part of a dotted built-in, regex for regex.match, makes OPA refuse
# the call to compile, which fails closed. The check never runs OPA.
BUILTINS = (
    "abs", "all", "and", "any", "assign", "cast_array", "cast_boolean", "cast_null", "cast_object", "cast_set",
    "cast_string", "ceil", "concat", "contains", "count", "div", "endswith", "eq", "equal", "floor", "format_int",
    "gt", "gte", "indexof", "indexof_n", "intersection", "is_array", "is_boolean", "is_null", "is_number",
    "is_object", "is_set", "is_string", "lower", "lt", "lte", "max", "min", "minus", "mul", "neq", "or", "plus",
    "print", "product", "re_match", "rem", "replace", "round", "set_diff", "sort", "split", "sprintf",
    "startswith", "substring", "sum", "to_number", "trace", "trim", "trim_left", "trim_prefix", "trim_right",
    "trim_space", "trim_suffix", "type_name", "union", "upper", "walk",
)
# The built-ins OPA 1.23.0 marks nondeterministic in the output of `opa capabilities --current`, which a test marked
# needs_opa holds this equal to, a request over the network, a name lookup, a random number, the environment and the
# clock among them. Each can answer one way while CI runs the locked tests and another way later in the gate, or under
# the empty environment the gate runs OPA with. RULE_FILES name none of them, CLOCK aside. A name is
# read from the tokens of a block, the lines of the block joined, so a call and any other reference, such as a `with`
# that replaces the built-in, are alike. The check never runs OPA.
NONDETERMINISTIC = (
    "http.send", "io.jwt.decode_verify", "io.jwt.encode_sign", "io.jwt.encode_sign_raw", "json.match_schema",
    "json.verify_schema", "net.lookup_ip_addr", "opa.runtime", "rand.intn", "time.now_ns", "uuid.rfc4122",
)
# The clock. The tests mock it, so a rule that reads it could hold on every date they mock and turn at a date they never
# reach. RULE_FILES read it only in the rules CLOCK_RULES names, the rules that read it today: the window, a per-call
# approval's expiry and a standing approval's expiry, and only while each of them has one block in its file, so a second
# body of one of them, which could be such a date bomb, is refused together with the first.
CLOCK = "time.now_ns"
CLOCK_RULES = frozenset({"in_window", "signed", "standing_ok"})
# OPA's nondeterministic flag leaves out built-ins whose answer can still differ between the run of the tests and the
# gate: the time built-ins that take a time zone read the environment's, which the gate runs without, and the x509
# checks hold a certificate's dates to the clock. This list is Knight's own, so a built-in a later OPA release adds can
# be missing from it. RULE_FILES may call TIME_PARSE anywhere and CLOCK as CLOCK_RULES allow, and no other time
# built-in, nor one of CERTIFICATE_CHECKS.
TIME_PARSE = "time.parse_rfc3339_ns"
CERTIFICATE_CHECKS = ("crypto.x509.parse_and_verify_certificates",
                      "crypto.x509.parse_and_verify_certificates_with_options")
# The namespaces of the built-ins refused above. OPA reads time["clock"] as time.clock, a reference the name check never
# reads, so in RULE_FILES a bracket after one of these, or after a dotted name under one, is refused.
NAMESPACES = tuple(sorted({name.split(".")[0] for name in (*NONDETERMINISTIC, TIME_PARSE, *CERTIFICATE_CHECKS)}))

NAME = r"[A-Za-z_][A-Za-z0-9_]*"
ID = re.compile(rf"{NAME}(?:\.{NAME})+")
PACKAGE = re.compile(rf"package[ \t]+({NAME}(?:\.{NAME})*)")
# A line that starts as an import is held to the whole import grammar, a root, a path and an optional alias, with
# nothing after it but a comment: OPA reads text after the path as a rule of its own.
IMPORT_START = re.compile(r"import[ \t]")
IMPORT = re.compile(rf'import[ \t]+((?:data|input|future|rego)(?:\.{NAME}|\["[^"\\]*"\])*)'
                    rf"(?:[ \t]+as[ \t]+({NAME}))?(?:[ \t]*#.*)?")
# The last part of an import's path, the name it binds when it has no alias: a name after a dot, a quoted key, or
# the root alone.
LAST = re.compile(rf'(?:\.({NAME})|\["([^"\\]*)"\]|({NAME}))$')
# Imports that switch on Rego keywords and bind no name a rule body reads, when they carry no alias.
KEYWORD_IMPORT = re.compile(r'rego\.v1|future\.keywords(?:\..*|\[.*)?')
HEAD = re.compile(rf"(?:default[ \t]+)?({NAME})")
# What may follow a head's name: a space, the arguments of a function, a key, or an assignment. A dot, after spaces
# or none, is a ref head, which defines a rule under a longer name than the cut would file it by, and is refused.
HEAD_NEXT = frozenset(" \t([.:=")
# A head that adds to a set or an object, so the rule can hold many blocks that each give one refusal or entry.
MANY = re.compile(rf"(?:default[ \t]+)?{NAME}[ \t]*(?:\[|contains(?![A-Za-z0-9_]))")
CLOSERS = frozenset("}])")
OPENERS = {"{": "}", "[": "]", "(": ")"}
# Words of Rego that join two parts of one statement, so one may follow a complete term at the top level.
JOINS = frozenset({"as", "contains", "else", "if", "in", "with"})
# Words of Rego that are values, so each is a complete term.
LITERALS = frozenset({"false", "null", "true"})
# Words of Rego that are no rule name: a column-zero head whose name, after an optional `default`, is one of them is
# refused. At the top level, the ones in JOINS join two parts of a statement, the ones in LITERALS are terms, and the
# others are neither a term nor a join.
KEYWORDS = JOINS | LITERALS | frozenset({"default", "every", "import", "not", "package", "some"})
# One token of a Rego line: a run of spaces, a comment to the end of the line, a double-quoted string with its
# backslash escapes, a raw string, a name, a number, or one other character. A quote or a backtick left alone is a
# string the line does not close.
TOKEN = re.compile(r'[ \t]+|#.*|"(?:[^"\\]|\\.)*"|`[^`]*`|[A-Za-z_][A-Za-z0-9_]*|[0-9][0-9A-Za-z_.]*|(?P<one>.)')
# The single characters Rego uses outside strings and comments: its operators, its brackets and its separators. Any
# other one, such as the `$` that opens a template string, whose braces hold code with strings of its own, is
# refused, so that the cut never reads as code what OPA reads as text, or the other way round.
PUNCTUATION = frozenset("=:!<>+-*/%&|,.;[](){}")
# The module that pins the OPA release Knight runs. The runtime view reads the release from its version line as text,
# never importing it, and runs only an opa that reports it, as the policy job checks the opa it runs against the module.
OPA_MODULE = ROOT / "src" / "knight" / "opa.py"
PINNED = re.compile(r'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"$', re.MULTILINE)
# The git attributes a file under TESTED or in GATE_FILES may carry, each as git check-attr -a reports it: text set
# or unset, eol=lf and binary. The gate and opa test read each file as a checkout writes it, while every check here
# reads its blob, and another attribute can make the two differ, as ident, filter, working-tree-encoding and eol=crlf
# do, so any other is refused, export-subst too. binary is a macro that also unsets diff and merge, which change no
# checked-out byte, so those two are allowed beside it alone.
ATTRIBUTES = frozenset({("text", "set"), ("text", "unset"), ("eol", "lf"), ("binary", "set")})
BINARY = frozenset({("diff", "unset"), ("merge", "unset")})
# How long one opa run of the runtime view gets. The locked tests take well under a second.
OPA_SECONDS = 120
# The keys of an opa test result that mark a test that did not pass: a failure, an error and a skip.
NOT_PASSED = ("fail", "error", "skip")
ENTRY = re.compile(rb"(\d{6}) (blob|tree|commit) ([0-9a-f]{40,64}) +(-|\d+)\t(.+)", re.DOTALL)
HEX = re.compile(r"[0-9a-f]{40,64}")
# The full name of one ref, as git rev-parse --symbolic-full-name gives it: refs/, then no space and no line break.
FULL_REF = re.compile(r"refs/[!-~]+")
# The words for a reference that names no one ref alone, filled with the mode's flag and the full name the workflows
# give it, so a reader of a --merge fault is never sent to --since.
AMBIGUOUS = ("the reference given to {flag} names no one ref alone: it names none, or more than one, such as a tag"
             " and a remote branch of the same name; give the full name of one ref that no other ref shares, such as"
             " {example}")
EXAMPLE = {"--since": "refs/remotes/origin/main", "--merge": "refs/guard/pr"}
UNLOCK = ("To change both, unlock first: a pull request that removes the pair from policy/locked.txt and changes no"
          " other file under policy/, then the change in a second pull request, then a third that adds the pair back")
FORMAT = ("each pair line is `<test package>.<test name> | <rule package>.<rule name>`, with ` | <anchor>` after it"
          " when one block of the rule is meant")


class RegoError(Exception):
    """A line of a policy file that the block cut cannot place, so no unit of that file can be trusted."""

    def __init__(self, path: str, line: int, reason: str) -> None:
        super().__init__(f"{shown(path)}:{line}: {reason}")


class GitError(Exception):
    """git could not give the merge base or the attributes of a file, a policy file at a commit could not be read, or
    a checked-out file the runtime view loads is not its blob."""


class OpaError(Exception):
    """The runtime view could not run opa, or could not read what it gave, so no locked test is known to pass."""


class Block(NamedTuple):
    path: str
    line: int
    name: str
    text: str
    many: bool
    # The sorted import lines of the block's file, which decide what each bare name in the block reads.
    imports: str = ""


class Import(NamedTuple):
    line: int
    text: str
    # The name the import binds in its file's rule bodies, or None for an import that only switches on keywords.
    bound: str | None


class Cut(NamedTuple):
    """One Rego file cut into blocks: its package, the line of its package line, its blocks and its imports, and the
    lines of its blocks that name data with no root of ROOTS after it."""

    package: str
    line: int
    blocks: list[Block]
    imports: list[Import]
    reads: list[int]


class Pair(NamedTuple):
    line: int
    test: str
    rule: str
    anchor: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.test, self.rule, self.anchor)


class Snapshot(NamedTuple):
    """The files under the TESTED folders at one commit, policy/locked.txt apart, as its text or None when there is
    none."""

    files: dict[str, str]
    locked: str | None


def folded(path: str) -> str:
    """`path` as a disk that ignores case and Unicode normalization reads it, as macOS's does by default: decomposed,
    case-folded and decomposed again, so two paths such a disk holds as one file fold to one string."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", path).casefold())


def tested(path: str) -> bool:
    """Whether `path` is one of the TESTED folders or lies under one, read case-folded, so that opa test loads it on
    any disk: on macOS's, Policy/gate.rego is a file under policy/."""
    key = folded(path)
    return any(key == folder or key.startswith(folder + "/") for folder in TESTED)


def _folders() -> str:
    """The TESTED folders in words, as a message gives them: policy/, catalog/ and examples/scope/."""
    names = [f"{folder}/" for folder in TESTED]
    return f"{', '.join(names[:-1])} and {names[-1]}" if len(names) > 1 else names[0]


def in_units(count: int) -> str:
    """A byte count as a message gives it: in MiB or KiB when it is a whole number of them, else in bytes."""
    for unit, name in ((1024 * 1024, "MiB"), (1024, "KiB")):
        if count % unit == 0:
            return f"{count // unit} {name}"
    return f"{count} bytes"


def shown(path: str) -> str:
    """A path as a message may print it: a character that is not printable ASCII is written as its escape."""
    return path if path.isascii() and path.isprintable() else path.encode("unicode_escape").decode("ascii")


def _tokens(path: str, n: int, line: str) -> list[str]:
    """The tokens of line `n` of the Rego file `path`, spaces and a trailing comment left out. RegoError when the line
    ends inside a double-quoted string or a raw string, where OPA would read the lines after it as the string's text,
    and when it holds, outside a string or a comment, a character that is no part of PUNCTUATION, a name or a number."""
    tokens: list[str] = []
    for m in TOKEN.finditer(line):
        token = m.group()
        if token in ('"', "`"):
            kind = "a raw string" if token == "`" else "a double-quoted string"
            raise RegoError(path, n, f"ends inside {kind}, which would run on past the line and make the lines after"
                                     " it text; keep each string on one line")
        if m.group("one") is not None and token not in PUNCTUATION:
            raise RegoError(path, n, "holds a character that Rego uses nowhere outside a string or a comment, such as"
                                     " the $ of a template string, which this cut cannot follow; write the rule with"
                                     " plain strings")
        if token[0] in " \t":
            continue
        if token[0] == "#":
            break
        tokens.append(token)
    return tokens


def _reads_other_data(tokens: list[str]) -> bool:
    """Whether the tokens of a line name data anywhere without one of ROOTS right after it on the line: bare data,
    data[...], data at the end of the line and any other root of data alike."""
    return any(token == "data" and not any(tuple(tokens[i + 1:i + 1 + len(root)]) == root for root in ROOTS)
               for i, token in enumerate(tokens))


def _walk(path: str, n: int, tokens: list[str], stack: list[tuple[str, int]]) -> None:
    """Follow the tokens of line `n` through the brackets `stack` holds open, each as its closer and the line that
    opened it, so that the cut knows where each top-level rule ends. Rego reads spaces and line ends alike, so a rule
    may start anywhere at the top level, after a closer or after a complete one-line body as well as at column zero;
    this refuses each place but column zero. RegoError when a closer matches no open bracket, when a name, a number or
    a string follows a complete term at the top level, which starts a second rule or value there, and when a line that
    ends at the top level ends on an operator or a joining word, which would make the next line part of it."""
    term = False
    for token in tokens:
        if token in OPENERS:
            stack.append((OPENERS[token], n))
            continue
        if token in CLOSERS:
            if not stack or stack[-1][0] != token:
                raise RegoError(path, n, "holds a closer that matches no bracket an earlier line or token opened")
            stack.pop()
            term = not stack
            continue
        if stack:
            continue
        if token[0].isalpha() or token[0] == "_":
            kind = "join" if token in JOINS else "word" if token in KEYWORDS and token not in LITERALS else "term"
        else:
            kind = "term" if token[0].isdigit() or token[0] in '"`' else "join"
        if kind != "join" and term:
            raise RegoError(path, n, "starts a second rule or value after a complete one at the top level; start"
                                     " each rule on a line of its own")
        term = kind == "term"
    if not stack and not term:
        raise RegoError(path, n, "ends at the top level on an operator or a joining word, which would make the next"
                                 " line part of it; end each line of a rule on a complete term or an open bracket")


def rego_blocks(path: str, text: str) -> tuple[str, list[Block]]:
    """The package of the Rego file `path` and its top-level blocks in order, as `rego_file` cuts them."""
    cut = rego_file(path, text)
    return cut.package, cut.blocks


def _bound(root: str, alias: str | None) -> str | None:
    """The name an import of `root` with `alias` binds in its file, or None for one that only switches on keywords."""
    if alias:
        return alias
    if KEYWORD_IMPORT.fullmatch(root):
        return None
    m = LAST.search(root)
    return next(part for part in m.groups() if part is not None) if m else root


def rego_file(path: str, text: str) -> Cut:
    """The Rego file `path` cut into its package and its top-level blocks in order, each with its name, its first line
    and its text from the head line to the line before the next head, package or import line, with blank lines,
    comment-only lines and trailing spaces left out and trailing comments kept, and its import lines. Each block also
    carries the file's import lines, sorted, since an import decides what a bare name in a body reads. RegoError names
    the first line the cut cannot place."""
    package: str | None = None
    package_line = 0
    blocks: list[Block] = []
    imports: list[Import] = []
    reads: list[int] = []
    current: list[str] = []
    start = 0
    name = ""
    many = False

    def close() -> None:
        if current:
            blocks.append(Block(path, start, name, "\n".join(current), many))

    stack: list[tuple[str, int]] = []
    for n, raw in enumerate(text.split("\n"), 1):
        if "\r" in raw[:-1]:
            raise RegoError(path, n, "holds a carriage return before its end, which OPA reads as a space and this cut"
                                     " cannot follow; end each line with a line feed alone or a carriage return and a"
                                     " line feed")
        line = raw.rstrip(" \t\r")
        tokens = _tokens(path, n, line)
        if not tokens:
            continue
        if stack:
            if line[0] not in " \t" and line[0] not in CLOSERS:
                raise RegoError(path, n, "is a column-zero line inside a bracket an earlier line opened; indent it as"
                                         " a line of its block")
            _walk(path, n, tokens, stack)
            if _reads_other_data(tokens):
                reads.append(n)
            current.append(line)
            continue
        if line[0] in " \t":
            raise RegoError(path, n, "is indented at the top level, where it would start a rule that a cut at column"
                                     " zero files under the block before it; start each rule at column zero")
        if line[0] in CLOSERS:
            raise RegoError(path, n, "holds a closer that matches no bracket an earlier line or token opened")
        if m := PACKAGE.fullmatch(line):
            if package is not None:
                raise RegoError(path, n, "is a second package line; a policy file holds one package")
            package, package_line = m.group(1), n
            continue
        if IMPORT_START.match(line):
            if package is None:
                raise RegoError(path, n, "is an import before the package line")
            if not (m := IMPORT.fullmatch(line)):
                raise RegoError(path, n, "is an import line that is not a root, a path and an optional alias alone;"
                                         " OPA would read any text after the path as a rule of its own")
            imports.append(Import(n, line, _bound(m.group(1), m.group(2))))
            close()
            current = []
            continue
        m = HEAD.match(line)
        if m and m.group(1) not in KEYWORDS and (m.end() == len(line) or line[m.end()] in HEAD_NEXT):
            if package is None:
                raise RegoError(path, n, "is a rule before the package line")
            if line[m.end():].lstrip(" \t").startswith("."):
                raise RegoError(path, n, "is a rule head whose name a dot follows, which defines a rule under a longer"
                                         " name than the one the cut files it by; name each rule with one word")
            _walk(path, n, tokens, stack)
            if _reads_other_data(tokens):
                reads.append(n)
            close()
            current, start, name, many = [line], n, m.group(1), bool(MANY.match(line))
            continue
        raise RegoError(path, n, "is a column-zero line that is no rule head, comment, closer, package or import"
                                 " line, so no block can own it")
    if stack:
        raise RegoError(path, stack[0][1], "opens a bracket that the file never closes")
    close()
    lines = "\n".join(sorted(i.text for i in imports))
    return Cut(package or "", package_line, [b._replace(imports=lines) for b in blocks], imports, reads)


def read_pairs(text: str) -> tuple[list[Pair], list[str]]:
    """The pairs of a policy/locked.txt text, and a finding for each fault, each naming its line."""
    if len(text.encode("utf-8")) > MAX_LIST_BYTES:
        return [], [f"{LOCKED}: is over {in_units(MAX_LIST_BYTES)}; the list holds at most {MAX_PAIRS} pairs"]
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    pairs: list[Pair] = []
    findings: list[str] = []
    seen: dict[str, int] = {}
    previous = ""
    header = True
    for n, line in enumerate(lines, 1):
        at = f"{LOCKED}:{n}"
        if not line.isascii():
            findings.append(f"{at}: holds a character outside ASCII; the list is ASCII only")
            continue
        if len(line) > MAX_LINE:
            findings.append(f"{at}: is over {MAX_LINE} characters")
            continue
        if not line.strip() or line.startswith("#"):
            if not header:
                findings.append(f"{at}: is a blank or comment line after the first pair; the comments go in the"
                                " header at the top")
            continue
        header = False
        if len(pairs) == MAX_PAIRS:
            findings.append(f"{at}: the list holds more than {MAX_PAIRS} pairs")
            break
        fields = line.split(" | ")
        if line.count("|") != len(fields) - 1:
            findings.append(f"{at}: write one space on each side of each bar; {FORMAT}")
            continue
        if len(fields) not in (2, 3):
            findings.append(f"{at}: holds {len(fields)} fields, where a pair has two or three fields; {FORMAT}")
            continue
        test, rule = fields[0], fields[1]
        anchor = fields[2] if len(fields) == 3 else ""
        bad = [side for side, ident in (("test", test), ("rule", rule)) if not ID.fullmatch(ident)]
        if bad:
            findings.append(f"{at}: the {' and '.join(bad)} field is not a package and a name, as knight.gate.halted")
            continue
        last = test.rpartition(".")[2]
        if last.startswith("todo_test_"):
            findings.append(f"{at}: names a todo_test_ rule, which opa test skips, so the pair would lock nothing")
            continue
        if not last.startswith("test_"):
            findings.append(f"{at}: the test field must name a rule whose name starts test_, the rules opa test runs")
            continue
        if test == rule:
            findings.append(f"{at}: names the same unit on both sides")
            continue
        if len(fields) == 3 and (not anchor.strip(" \t") or anchor != anchor.strip(" \t")):
            findings.append(f"{at}: an anchor is a text with no space at either end; leave the third field out to"
                            " mean every block of the rule")
            continue
        if line in seen:
            findings.append(f"{at}: repeats line {seen[line]}")
            continue
        if line < previous:
            findings.append(f"{at}: is not in byte order; sort the pair lines")
        seen[line] = n
        previous = line
        pairs.append(Pair(n, test, rule, anchor))
    if not pairs:
        findings.append(f"{LOCKED}: holds no pair; it lists each locked policy test with the rule it covers")
    return pairs, findings


def _data_errors(path: str, text: str) -> list[str]:
    """The errors of a file under TESTED that is no Rego file and not LOCKED: one that is not in DATA_FILES, and each
    line of a TOP_KEYS file that would add data beside its one top-level key, or that holds a line break YAML reads
    that a cut at line feeds does not."""
    if path not in DATA_FILES:
        return [f"{shown(path)}: is a file under {_folders()} other than the Rego files under policy/, {LOCKED} and the"
                f" data files {', '.join(DATA_FILES[:-1])} and {DATA_FILES[-1]}; opa test loads every data file and"
                " bundle there, so another one could change what the tests see and the gate never loads; to keep it"
                " there, add its path to DATA_FILES in scripts/locked_policy.py, and to TOP_KEYS with its one"
                " top-level key"]
    key = TOP_KEYS.get(path)
    if key is None:
        return []
    errors: list[str] = []
    seen = indented = False
    for n, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if any(mark in line for mark in BREAKS):
            errors.append(f"{shown(path)}:{n}: holds a line break other than a line feed, or a carriage return before"
                          " one, which YAML reads as the end of a line; end each line of this data file with a line"
                          " feed")
        # Blank or a comment as YAML reads it: only the space and the tab are stripped, never a Unicode space, which YAML
        # reads as text (for example, " <U+00A0>#x: \"a" is a key whose quoted value runs on to a column-zero line).
        elif not line or line[0] == "#" or (line[0] == " " and (seen or indented or not line.strip(" \t") or line.lstrip(" \t").startswith("#"))):
            continue
        elif line[0] == " ":
            indented = True
            # Before the key's own line, only blanks and comments: an indented line there makes YAML read the document
            # as indented, and a column-zero `{key}:` hidden later inside a quoted value or a flow collection would then
            # satisfy the check below while YAML reads the indented keys as top-level keys beside it.
            errors.append(f"{shown(path)}:{n}: is an indented line before the one top-level key {key}:, so YAML may read"
                          f" the document as indented and its keys as top-level keys beside {key}; start the file with"
                          f" its top-level key at column zero, after comments alone")
        elif not seen and re.fullmatch(rf"{key}:[ \t]*(?:#.*)?", line):
            seen = True
        else:
            errors.append(f"{shown(path)}:{n}: is a column-zero line other than the one top-level key {key}: of this"
                          " data file, which opa test loads at the data root, so another top-level key would add data"
                          f" the tests see, or the gate reads; keep every entry of the file under {key}:")
    if not seen:
        # A document indented as a whole has no column-zero line at all, and YAML still reads its keys as top-level
        # keys, so the one key's own line must be there.
        errors.append(f"{shown(path)}: holds no column-zero line {key}:, so YAML may read an indented document's keys"
                      f" as top-level keys beside {key}; start the file's one top-level key at column zero")
    return errors


def _index(
files: dict[str, str]) -> tuple[dict[tuple[str, str], list[Block]], list[str]]:
    """Every block of the Rego files under policy/ in `files`, by package and name, and the errors: each Rego file
    under another TESTED folder, which opa test loads and the gate never does; each other file _data_errors refuses;
    each file's cut error; each import whose name is also the name of a rule of its package, in any file of it, since
    in its own file the import hides that rule from every body; each import of a RULE_FILES file that RULE_IMPORT does
    not allow and each of its lines that reads data outside ROOTS; each file other than RULE_FILES in the package of
    one of them, which the gate never loads; and each package that is a proper prefix of another, whose ref heads
    could define rules of the longer one."""
    index: dict[tuple[str, str], list[Block]] = {}
    errors: list[str] = []
    cuts: dict[str, Cut] = {}
    for path in sorted(files):
        if not tested(path) or path == LOCKED:
            continue
        if not path.endswith(".rego"):
            errors += _data_errors(path, files[path])
            continue
        if not path.startswith(POLICY + "/"):
            errors.append(f"{shown(path)}: is a Rego file outside policy/; opa test loads every Rego file under"
                          f" {_folders()}, while the gate loads {' and '.join(RULE_FILES)} alone, so a rule here would"
                          " pass the tests and never reach the gate; keep every Rego file under policy/")
            continue
        try:
            cuts[path] = rego_file(path, files[path])
        except RegoError as err:
            errors.append(str(err))
            continue
        for block in cuts[path].blocks:
            index.setdefault((cuts[path].package, block.name), []).append(block)
    for path, cut in cuts.items():
        for imp in cut.imports:
            if imp.bound is not None and (cut.package, imp.bound) in index:
                errors.append(f"{shown(path)}:{imp.line}: is an import whose name is also the name of a rule of its"
                              " package, so it hides that rule in the bodies of its file; import it under another name")
    for path in RULE_FILES:
        if path not in cuts:
            continue
        for imp in cuts[path].imports:
            if not RULE_IMPORT.fullmatch(imp.text):
                errors.append(f"{shown(path)}:{imp.line}: is an import other than rego.v1 and an import from data.scope"
                              " or data.catalog.tools, the two roots the gate loads, so a name it binds could read what"
                              f" only opa test loads; import only those in {path}")
        for line in cuts[path].reads:
            errors.append(f"{shown(path)}:{line}: reads data outside data.scope and data.catalog.tools, the two roots"
                          " the gate loads; opa test loads more under data, so a body that reads it passes the tests"
                          f" and reads nothing in the gate; read only those two roots in {path}")
        errors += nondeterministic_errors(path, files[path], cuts[path])
    loaded = {cuts[p].package: p for p in RULE_FILES if p in cuts and cuts[p].package}
    for path, cut in cuts.items():
        if path not in RULE_FILES and cut.package in loaded:
            errors.append(f"{shown(path)}:{cut.line}: holds the package of {loaded[cut.package]}, which the gate loads"
                          " from that file alone (src/knight/gate.py RULE_FILES), so a rule here would pass opa test"
                          f" and never reach the gate; define every rule of that package in {loaded[cut.package]}")
    for path, cut in cuts.items():
        longer = sorted(p for p, c in cuts.items() if cut.package and c.package.startswith(cut.package + "."))
        if longer:
            more = f" and {len(longer) - 1} more" if len(longer) > 1 else ""
            errors.append(f"{shown(path)}:{cut.line}: holds a package that is a proper prefix of the package of"
                          f" {shown(longer[0])}{more}, so a rule head here with a dot or a bracket after its name could"
                          " define a rule of that package; give each policy file a package that starts no other")
    return index, errors


def _unit(index: dict[tuple[str, str], list[Block]], ident: str, anchor: str, rule: bool = False) -> list[Block]:
    """The blocks of the unit `ident`, the one `anchor` picks when it is given. A rule side, `rule`, is read from
    RULE_FILES alone, the policy files the gate loads."""
    package, _, name = ident.rpartition(".")
    blocks = [b for b in index.get((package, name), []) if not rule or b.path in RULE_FILES]
    return [b for b in blocks if anchor in b.text] if anchor else blocks


def _texts(blocks: list[Block]) -> list[str]:
    """What a unit's change is read from: the sorted texts of its blocks, each after its file's import lines."""
    return sorted(f"{b.imports}\n{b.text}" for b in blocks)


def _where(*units: list[Block]) -> str:
    paths = sorted({shown(b.path) for blocks in units for b in blocks})
    return ", ".join(paths) if paths else "in no policy file"


def _builtin_errors(index: dict[tuple[str, str], list[Block]], pairs: list[Pair]) -> list[str]:
    """Each block of a rule named after one of BUILTINS in a package that a test or a rule of `pairs` sits in."""
    packages = {ident.rpartition(".")[0] for pair in pairs for ident in (pair.test, pair.rule)}
    blocks = sorted((b for (package, name), found in index.items() if package in packages and name in BUILTINS
                     for b in found), key=lambda b: (b.path, b.line))
    return [f"{shown(b.path)}:{b.line}: is a rule named {b.name}, the name of an OPA built-in, in a package a locked"
            " pair names; OPA reads that name in its package as this rule, so a call to it there no longer reaches"
            " the built-in; give the rule a name no built-in has" for b in blocks]


def _namespace_errors(path: str, stream: list[tuple[str, int]]) -> list[tuple[int, str]]:
    """The line and message of each reference in the token stream `stream` of one block of the RULE_FILES file `path`
    to a name of NAMESPACES that no "." comes before, so a field such as input.time is left alone: one with a bracket
    after it or after a dotted name under it, a time built-in other than TIME_PARSE and CLOCK, which
    nondeterministic_errors holds to CLOCK_RULES, and one of CERTIFICATE_CHECKS. The messages name the namespace or the
    built-in from the constants here, never the Rego text."""
    words = [token for token, _ in stream]
    found: list[tuple[int, str]] = []
    for i, word in enumerate(words):
        if word not in NAMESPACES or (i and words[i - 1] == "."):
            continue
        j = i + 1
        while j + 1 < len(words) and words[j] == "." and re.fullmatch(NAME, words[j + 1]):
            j += 2
        name = "".join(words[i:j])
        if j < len(words) and words[j] == "[":
            found.append((stream[i][1], f"names the built-in namespace {word} with a bracket after it, which reaches a"
                                        " built-in by a string the check of built-in names never reads; call each"
                                        f" built-in of {word} by its dotted name"))
        elif word == "time" and name not in (TIME_PARSE, CLOCK):
            found.append((stream[i][1], f"names a time built-in other than {TIME_PARSE} and {CLOCK}; OPA marks the"
                                        " others deterministic, yet those that take a time zone read the"
                                        " environment's, which the gate runs without, so their answer can differ"
                                        " between the run of the locked tests and a later run of the gate; read times"
                                        f" in {path} with {TIME_PARSE}, and the clock with {CLOCK} in the rules that"
                                        " read it"))
        elif name in CERTIFICATE_CHECKS:
            found.append((stream[i][1], f"names the built-in {name}, which holds a certificate's dates to the clock;"
                                        " OPA marks it deterministic, yet its answer can differ between the run of the"
                                        f" locked tests and a later run of the gate; call no such built-in in {path}"))
    return found


def nondeterministic_errors(path: str, text: str, cut: Cut) -> list[str]:
    """A finding for each reference to one of NONDETERMINISTIC in the blocks of the RULE_FILES file `path`, whose text
    `text` rego_file cut as `cut`. Each block is read as the tokens of its lines joined, comments left out, so a name
    cut over two lines inside a bracket is one name. CLOCK is allowed in a block of a rule CLOCK_RULES names while that
    rule has one block in the file. Each time built-in but TIME_PARSE and CLOCK, each of CERTIFICATE_CHECKS, and a
    bracket after a name of NAMESPACES or a dotted name under one are refused as well (_namespace_errors)."""
    heads = {b.line: b for b in cut.blocks}
    blocks_of: dict[str, int] = {}
    for block in cut.blocks:
        blocks_of[block.name] = blocks_of.get(block.name, 0) + 1
    streams: dict[int, list[tuple[str, int]]] = {}
    owner: Block | None = None
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip(" \t\r")
        tokens = _tokens(path, n, line)
        if not tokens:
            continue
        if n in heads:
            owner = heads[n]
        elif line[0] not in " \t" and line[0] not in CLOSERS:
            # A column-zero line that is no head and no closer is the package line or an import line, which the cut
            # files under no block.
            owner = None
        if owner is not None:
            streams.setdefault(owner.line, []).extend((token, n) for token in tokens)
    found: list[tuple[int, str]] = []
    for start, stream in streams.items():
        block = heads[start]
        words = [token for token, _ in stream]
        for name in NONDETERMINISTIC:
            parts = name.split(".")
            pattern = parts[:1] + [token for part in parts[1:] for token in (".", part)]
            if name == CLOCK and block.name in CLOCK_RULES and blocks_of[block.name] == 1:
                continue
            found += [(stream[i][1], name) for i in range(len(words) - len(pattern) + 1)
                      if words[i:i + len(pattern)] == pattern]
    messages = [m for stream in streams.values() for m in _namespace_errors(path, stream)]
    rules = sorted(CLOCK_RULES)
    for line, name in found:
        if name == CLOCK:
            messages.append((line, f"names the built-in {CLOCK} outside the one body of each of"
                                   f" {', '.join(rules[:-1])} and {rules[-1]}, the rules that read the clock; the tests"
                                   " mock the clock, so a rule that reads it anywhere else, or in a second body of one"
                                   " of those rules, could hold on every date they mock and turn at a date they never"
                                   " reach; read the clock in those bodies alone"))
        else:
            messages.append((line, f"names the built-in {name}, which OPA marks nondeterministic, so its answer can"
                                   " differ between the run of the locked tests and a later run of the gate; call no"
                                   f" such built-in in {path}"))
    return [f"{shown(path)}:{line}: {message}" for line, message in sorted(messages)]


def static_errors(files: dict[str, str], locked_text: str) -> list[str]:
    """The faults of the list `locked_text` against the policy files `files`, {path: text}: its format, and every test,
    rule and anchor it names, which must exist, with a test in one block and an anchor that picks one block."""
    index, findings = _index(files)
    pairs, listed = read_pairs(locked_text)
    findings += listed
    findings += _builtin_errors(index, pairs)
    for pair in pairs:
        at = f"{LOCKED}:{pair.line}"
        tests = _unit(index, pair.test, "")
        if not tests:
            findings.append(f"{at}: no policy file defines the test {pair.test}")
        elif len(tests) > 1:
            findings.append(f"{at}: the test {pair.test} is defined in {len(tests)} blocks"
                            f" ({', '.join(sorted(f'{shown(b.path)}:{b.line}' for b in tests))}); a locked test is one"
                            " block in one file")
        rules = _unit(index, pair.rule, "", rule=True)
        if not rules:
            findings.append(f"{at}: {' and '.join(RULE_FILES)} defines no rule {pair.rule}; the rule side of a pair is"
                            " read from the policy files the gate loads alone")
        elif pair.anchor:
            hits = sum(1 for b in rules if pair.anchor in b.text)
            if hits != 1:
                findings.append(f"{at}: the anchor on this line matches {hits} blocks of {pair.rule}; it must match"
                                " the text of exactly one, read with blank and comment-only lines left out and"
                                " trailing comments kept")
        elif sum(1 for b in rules if b.many) > 1:
            findings.append(f"{at}: {pair.rule} is a set rule with {len(rules)} blocks, so the pair needs an anchor"
                            " that picks one; a pair on every block would lock every refusal the rule gives")
    return findings


def diff_errors(base: Snapshot, head: Snapshot) -> list[str]:
    """The findings of the merge base `base` against `head`: a pair of the base's list whose two units both changed,
    a pair removed or changed in the list while another file under policy/ changed, and a deleted list."""
    if base.locked is None:
        return []
    pairs, _ = read_pairs(base.locked)
    base_index, base_errors = _index(base.files)
    head_index, findings = _index(head.files)
    findings += [f"{e} (at the merge base)" for e in base_errors]
    head_pairs = read_pairs(head.locked)[0] if head.locked is not None else []
    findings += _builtin_errors(head_index, pairs + head_pairs)
    kept = {p.key for p in head_pairs}
    paths = set(base.files) | set(head.files)
    changed = sorted(p for p in paths if p.startswith(POLICY + "/") and p != LOCKED
                     and base.files.get(p) != head.files.get(p))
    for pair in pairs:
        at = f"{LOCKED}:{pair.line}"
        rule = f"{pair.rule} (the block the anchor on that line picks)" if pair.anchor else pair.rule
        test_base, test_head = _unit(base_index, pair.test, ""), _unit(head_index, pair.test, "")
        rule_base = _unit(base_index, pair.rule, pair.anchor, rule=True)
        rule_head = _unit(head_index, pair.rule, pair.anchor, rule=True)
        if _texts(test_base) != _texts(test_head) and _texts(rule_base) != _texts(rule_head):
            findings.append(f"{at}: the locked test {pair.test} ({_where(test_base, test_head)}) and the rule it covers,"
                            f" {rule} ({_where(rule_base, rule_head)}), both change in this pull request. {UNLOCK}")
        if head.locked is None:
            findings.append(f"{at}: this pull request deletes {LOCKED}, which removes the pair of {pair.test} and"
                            f" {rule}; keep the list. {UNLOCK}")
        elif pair.key not in kept and changed:
            more = f" and {len(changed) - 3} more" if len(changed) > 3 else ""
            findings.append(f"{at}: the pair of {pair.test} and {rule} is removed or changed in {LOCKED} while this"
                            f" pull request also changes {', '.join(shown(c) for c in changed[:3])}{more}. {UNLOCK}")
    return findings


def _git(root: Path, what: str, *args: str) -> bytes:
    """git's output for `args` in `root`, or GitError naming `what` it was doing. Neither git's own message nor the
    command is passed on, since either can hold the reference given."""
    env = {k: v for k, v in os.environ.items() if k not in tracked.CLEARED}
    try:
        run = subprocess.run(["git", "-C", str(root), *args], env=env, capture_output=True, timeout=GIT_SECONDS,
                             check=False)
    except (OSError, subprocess.SubprocessError):
        raise GitError(f"git could not run while {what}") from None
    if run.returncode != 0:
        raise GitError(f"git exited {run.returncode} while {what}")
    return run.stdout


def _commit(root: Path, what: str, *args: str) -> str:
    out = _git(root, what, *args).decode("ascii", "replace").strip()
    if not HEX.fullmatch(out):
        raise GitError(f"git gave no commit while {what}")
    return out


def _full_name(root: Path, ref: str, flag: str) -> str:
    """The full name of the one ref `ref` names, from git rev-parse --symbolic-full-name, which gives a name only when
    exactly one of the names git tries for `ref` exists: `ref` itself, then refs/, refs/tags/, refs/heads/ and
    refs/remotes/ before it, and refs/remotes/<ref>/HEAD. git counts the rest only while core.warnAmbiguousRefs is
    true, so the command line sets it, which wins over the environment and every configuration file. GitError when it
    names none or more than one; `flag`, --since or --merge, is the mode whose reference it is, named in each fault."""
    out = _git(root, f"resolving the reference given to {flag}", "-c", "core.warnAmbiguousRefs=true", "rev-parse",
               "--verify", "--quiet", "--symbolic-full-name", "--end-of-options", ref)
    full = out.decode("ascii", "replace").strip()
    if not FULL_REF.fullmatch(full):
        raise GitError(AMBIGUOUS.format(flag=flag, example=EXAMPLE[flag]))
    return full


def merge_base(root: Path, ref: str) -> tuple[str, str]:
    """The merge base of `ref` and HEAD, and HEAD, as commits. A reference that starts with "-" is refused before
    git sees it, since git would read it as an option. `ref` must name one ref and nothing else, and its full name
    must name that ref alone too (_full_name): a checkout with full history fetches every tag beside the remote
    branches, and git reads origin/main as the tag refs/tags/origin/main before refs/remotes/origin/main, so a tag of
    that name on a pull request's own commit would make that commit the merge base and the pull request would be
    compared with itself. A commit hash or an expression names no ref and is refused as well."""
    if ref.startswith("-"):
        raise GitError("the reference given to --since starts with '-', which git would read as an option")
    full = _full_name(root, ref, "--since")
    if _full_name(root, full, "--since") != full:
        raise GitError(AMBIGUOUS.format(flag="--since", example=EXAMPLE["--since"]))
    since = _commit(root, "resolving the reference given to --since", "rev-parse", "--verify", "--quiet",
                    "--end-of-options", f"{full}^{{commit}}")
    head = _commit(root, "resolving HEAD", "rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}")
    base = _commit(root, "finding the merge base of HEAD and the reference given to --since; a shallow clone may"
                         " not hold it", "merge-base", since, head)
    return base, head


def git_snapshot(root: Path, rev: str) -> Snapshot:
    """Every file under the TESTED folders at the commit `rev`, read with git ls-tree and git cat-file blob. A symbolic
    link, a submodule, more than MAX_FILES files, a file over MAX_FILE_BYTES, a file that is not UTF-8 and two paths
    that fold to one (folded) raise GitError."""
    if not HEX.fullmatch(rev):
        raise GitError("the commit to read is no object name")
    listing = _git(root, "listing the files of a commit", "ls-tree", "-r", "-z", "-l", "--full-tree", rev)
    entries: list[tuple[str, str, int]] = []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        m = ENTRY.fullmatch(entry)
        if not m:
            raise GitError("git ls-tree gave an entry this check cannot read")
        mode, _, oid, size, raw = m.groups()
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError:
            if tested(raw.decode("utf-8", "replace")):
                raise GitError(f"a path under {_folders()} is not UTF-8") from None
            continue
        if not tested(path):
            continue
        if mode not in MODES:
            raise GitError(f"{shown(path)} is a symbolic link, a submodule or another entry that is no regular file"
                           f" (mode {mode.decode()}); the check reads only regular files under {_folders()}")
        entries.append((path, oid.decode("ascii"), int(size)))
    if len(entries) > MAX_FILES:
        raise GitError(f"{_folders()} hold {len(entries)} files, more than the {MAX_FILES} this check reads")
    seen: dict[str, str] = {}
    for path, _, _ in sorted(entries):
        if folded(path) in seen:
            raise GitError(f"{shown(seen[folded(path)])} and {shown(path)} name one file on a disk that ignores case and"
                           " Unicode normalization, as macOS's does by default, so a checkout there holds one of the two"
                           f" while this check reads both; give each file under {_folders()} a name no other file there"
                           " shares when case and normalization are ignored")
        seen[folded(path)] = path
    files: dict[str, str] = {}
    locked: str | None = None
    for path, oid, size in entries:
        if size > MAX_FILE_BYTES:
            raise GitError(f"{shown(path)} is over {in_units(MAX_FILE_BYTES)}")
        data = _git(root, f"reading {shown(path)}", "cat-file", "blob", oid)
        if len(data) > MAX_FILE_BYTES:
            raise GitError(f"{shown(path)} is over {in_units(MAX_FILE_BYTES)}")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise GitError(f"{shown(path)} is not UTF-8") from None
        if path == LOCKED:
            locked = text
        else:
            files[path] = text
    return Snapshot(files, locked)


def _attribute(name: str, value: str) -> str:
    """One git attribute as a .gitattributes line writes it: its name when set, -name when unset, else name=value."""
    shown_name = shown(name)
    return shown_name if value == "set" else f"-{shown_name}" if value == "unset" else f"{shown_name}={shown(value)}"


def attribute_errors(root: Path, paths: list[str], source: str | None = None) -> list[str]:
    """A finding for each of `paths` that git check-attr -a gives an attribute ATTRIBUTES does not allow, with the
    ones BINARY names allowed beside binary alone. git decides, from the .gitattributes files at every depth of the
    commit `source`, or of the checkout when `source` is None, and from the repository's own attribute files, so this
    never reads a .gitattributes file itself."""
    if not paths:
        return []
    at = ["--source", source] if source is not None else []
    out = _git(root, "reading the git attributes of the files the checks read", "check-attr", "-a", "-z", *at, "--",
               *paths)
    fields = out.split(b"\0")
    if fields[-1] == b"":
        fields.pop()
    if len(fields) % 3:
        raise GitError("git check-attr gave output this check cannot read")
    found: dict[str, set[tuple[str, str]]] = {}
    for i in range(0, len(fields), 3):
        path, name, value = (field.decode("utf-8", "replace") for field in fields[i:i + 3])
        found.setdefault(path, set()).add((name, value))
    findings = []
    for path in sorted(found):
        given = found[path]
        allowed = ATTRIBUTES | (BINARY if ("binary", "set") in given else frozenset())
        refused = sorted(given - allowed)
        if refused:
            findings.append(f"{shown(path)}: git attributes set {', '.join(_attribute(*a) for a in refused)} on this"
                            " file, which the gate or opa test reads as a checkout writes it while the checks here read"
                            " its blob; an attribute other than text, -text, eol=lf and binary can make the two differ,"
                            f" so set no other on a file under {_folders()} or one src/knight/gate.py RULE_FILES names")
    return findings


def checked_out(root: Path, snapshot: Snapshot, paths: list[str]) -> dict[str, bytes]:
    """The bytes the checkout in `root` holds at each of `paths`, which the gate and opa test read. GitError names the
    first that cannot be read or differs from its blob in `snapshot`."""
    loaded: dict[str, bytes] = {}
    for path in paths:
        try:
            with open(root / path, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError:
            raise GitError(f"{shown(path)} cannot be read in the checkout; the gate and opa test read the checked-out"
                           " file, so the runtime view runs only when each file it loads holds the bytes of its blob"
                           ) from None
        if data != snapshot.files[path].encode("utf-8"):
            raise GitError(f"{shown(path)} in the checkout differs from its blob at HEAD; the gate and opa test read"
                           " the checked-out file, so the runtime view runs only when each file it loads holds the"
                           " bytes of its blob; commit or restore the file, and set no git attribute that changes it"
                           " on checkout")
        loaded[path] = data
    return loaded


def runtime_plan(head: Snapshot) -> tuple[list[str], list[str], list[str]]:
    """What the runtime view loads from the commit `head` and runs, and what keeps it from running: the files of
    GATE_FILES, then every Rego file under policy/ whose package line, read with rego_file, names the test package of a
    pair; the locked tests, sorted; and the findings. A Rego file under policy/ that the cut refuses is a finding,
    since its package cannot be read, and so is each reference in RULE_FILES that nondeterministic_errors refuses,
    since a locked test that passes in one run says nothing of a later one."""
    if head.locked is None:
        return [], [], [f"{LOCKED}: is missing at HEAD, so the runtime view has no locked test to run"]
    pairs, findings = read_pairs(head.locked)
    tests = sorted({pair.test for pair in pairs})
    packages = {test.rpartition(".")[0] for test in tests}
    paths: list[str] = []
    for path in GATE_FILES:
        if path in head.files:
            paths.append(path)
        else:
            findings.append(f"{path}: is missing at HEAD; the runtime view loads every file src/knight/gate.py"
                            " RULE_FILES names, as the gate does")
    for path in RULE_FILES:
        if path not in head.files:
            continue
        try:
            cut = rego_file(path, head.files[path])
        except RegoError as err:
            findings.append(str(err))
            continue
        findings += nondeterministic_errors(path, head.files[path], cut)
    for path in sorted(head.files):
        if not path.startswith(POLICY + "/") or not path.endswith(".rego") or path in GATE_FILES:
            continue
        try:
            package = rego_file(path, head.files[path]).package
        except RegoError as err:
            findings.append(str(err))
            continue
        if package in packages:
            paths.append(path)
    for path in paths:
        if ":" in path or any(part in ("", ".", "..") for part in path.split("/")):
            findings.append(f'{shown(path)}: is a path OPA cannot be handed as it is, since it reads a ":" as a data'
                            ' prefix and an empty, "." or ".." part as a folder of its own; name the file with neither')
    return paths, tests, findings


def run_pattern(tests: list[str]) -> str:
    """The --run pattern of opa test that matches each of `tests` by its whole name under data and nothing else. Each
    test is an id read_pairs held to ID, letters, digits, underscores and dots, and each dot is escaped."""
    return "^(?:" + "|".join(re.escape(f"data.{test}") for test in tests) + ")$"


def runtime_findings(code: int, out: bytes, tests: list[str]) -> list[str]:
    """A finding for each of `tests` that did not run or did not pass, read from the JSON results of opa test `out`
    and its exit `code`. OpaError when the results cannot be read, name a test the run did not ask for or one twice,
    or disagree with the exit code, since then no result can be trusted."""
    try:
        results = json.loads(out)
    except ValueError:
        raise OpaError("opa test printed no test results this check can read") from None
    if not isinstance(results, list):
        raise OpaError("opa test printed no test results this check can read")
    passed: dict[str, bool] = {}
    for result in results:
        if not (isinstance(result, dict) and isinstance(result.get("package"), str)
                and isinstance(result.get("name"), str) and result["package"].startswith("data.")):
            raise OpaError("opa test gave a result this check cannot read")
        ident = f"{result['package'].removeprefix('data.')}.{result['name']}"
        if ident not in tests:
            raise OpaError("opa test ran a test the runtime view did not ask for")
        if ident in passed:
            raise OpaError("opa test gave two results for one test")
        passed[ident] = all(result.get(key) is None or result.get(key) is False for key in NOT_PASSED)
    if code != (0 if all(passed.values()) else 2):
        raise OpaError(f"opa test exited {code}, which its results do not explain")
    findings = []
    for test in tests:
        if test not in passed:
            findings.append(f"{LOCKED}: the locked test {test} did not run in the runtime view, which loads the files"
                            " the gate loads and the files of the locked test packages alone; every locked test must"
                            " run there")
        elif not passed[test]:
            findings.append(f"{LOCKED}: the locked test {test} fails in the runtime view, which loads the files the"
                            " gate loads and the files of the locked test packages alone and runs OPA with an empty"
                            " environment, as src/knight/gate.py runs the gate; a test that passes under opa test"
                            f" {' '.join(TESTED)} and fails here leans on a file, a data key or an environment"
                            " variable the gate never has")
    return findings


def _opa(binary: str, folder: str, what: str, *args: str) -> tuple[int, bytes]:
    """The exit code and output of `binary` run with `args` in `folder` and an empty environment, as
    src/knight/gate.py runs the gate. OpaError names `what` it was doing when opa cannot run or exits other than 0
    or 2, the codes of opa test for a pass and a failed test. Neither its error output nor its command is passed on,
    since either can hold Rego text."""
    try:
        run = subprocess.run([binary, *args], env={}, cwd=folder, capture_output=True, timeout=OPA_SECONDS,
                             check=False)
    except (OSError, subprocess.SubprocessError):
        raise OpaError(f"opa could not run while {what}") from None
    if run.returncode not in (0, 2):
        raise OpaError(f"opa exited {run.returncode} while {what}")
    return run.returncode, run.stdout


def _pinned() -> str:
    """The OPA release OPA_MODULE pins, read as text from its one version line."""
    try:
        found = PINNED.findall(OPA_MODULE.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        found = []
    if len(found) != 1:
        raise OpaError("src/knight/opa.py holds no one VERSION line naming the OPA release it pins")
    return str(found[0])


def _binds(node: ast.AST, name: str) -> bool:
    """Whether the ast node `node` binds or deletes `name` in some scope of the module: a name stored or deleted, as
    an assignment, augmented or annotated assignment, walrus, for, with, comprehension or del target; a global or
    nonlocal; an import of or as it, or a star import, which may bind any name; a def, class, except, match capture or
    type parameter of that name; an argument; or an attribute of that name stored or deleted on any object."""
    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.Attribute):
        return node.attr == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    if isinstance(node, ast.alias):
        return node.name == "*" or (node.asname or node.name.partition(".")[0]) == name
    if isinstance(node, ast.arg):
        return node.arg == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    if isinstance(node, ast.keyword):
        return False
    return bool(getattr(node, "name", None) == name)


def gate_rule_files(data: bytes) -> tuple[str, ...] | None:
    """The files RULE_FILES (GATE_NAME) names in the GATE_MODULE bytes `data`, parsed with ast, never imported or run,
    or None unless the module's encoding, as tokenize.detect_encoding reads its cookie and byte order mark, is UTF-8,
    Python parses it, the name is bound exactly once in it (_binds), and that one binding is a module-level assignment
    whose single target is the name and whose value ast.literal_eval reads as a tuple of one or more strings: a single
    path needs its comma, since without one Python reads a string. Python decodes the module by its cookie, so a cookie
    such as unicode_escape or utf-7 can turn what UTF-8 reads as a comment into a line. A change made from another
    module, or through setattr, globals() or exec in this one, binds no name ast can see, nor does any other change to
    how the rest of the module builds OPA's file list."""
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    except SyntaxError:
        return None
    if encoding not in ("utf-8", "utf-8-sig"):
        return None
    try:
        module = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    try:
        bindings = sum(1 for node in ast.walk(module) if _binds(node, GATE_NAME))
    except RecursionError:
        return None
    found = [s for s in module.body if isinstance(s, ast.Assign) and len(s.targets) == 1
             and isinstance(s.targets[0], ast.Name) and s.targets[0].id == GATE_NAME]
    if bindings != 1 or len(found) != 1:
        return None
    try:
        value = ast.literal_eval(found[0].value)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    if not isinstance(value, tuple) or not value or not all(isinstance(path, str) for path in value):
        return None
    return value


def runtime_view(root: Path, opa: str) -> int:
    """Run the locked tests of HEAD in `root` as the gate loads policy, with the opa `opa`: the files runtime_plan
    names, read from the checkout once each equals its blob at HEAD and written to a private folder, under an empty
    environment. 0 when every locked test runs and passes, 1 on a finding, a git attribute attribute_errors refuses
    among them, 2 when git cannot give HEAD, the RULE_FILES of GATE_MODULE at HEAD, as gate_rule_files parses it,
    names other files than GATE_FILES, a checked-out file is not its blob, or opa cannot run or be read."""
    try:
        head = _commit(root, "resolving HEAD", "rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}")
        snapshot = git_snapshot(root, head)
        module = _git(root, f"reading {GATE_MODULE} at HEAD", "cat-file", "blob", f"{head}:{GATE_MODULE}")
        named = {*snapshot.files, *GATE_FILES, *([LOCKED] if snapshot.locked is not None else [])}
        attributes = attribute_errors(root, sorted(named), head)
    except GitError as err:
        print(f"locked_policy: {err}", file=sys.stderr)
        return 2
    if gate_rule_files(module) != GATE_FILES:
        print(f"locked_policy: {GATE_MODULE} at HEAD {RULE_FILES_MSG}", file=sys.stderr)
        return 2
    paths, tests, findings = runtime_plan(snapshot)
    findings = attributes + findings
    if not findings:
        try:
            loaded = checked_out(root, snapshot, paths)
        except GitError as err:
            print(f"locked_policy: {err}", file=sys.stderr)
            return 2
        binary = os.path.abspath(opa)
        print(f"locked_policy: the runtime view of HEAD {head} loads {', '.join(paths)} with an empty environment and"
              f" runs the {len(tests)} locked tests")
        try:
            pinned = _pinned()
            with tempfile.TemporaryDirectory() as folder:
                code, out = _opa(binary, folder, "asking it its version", "version")
                if code != 0 or out.decode("utf-8", "replace").split("\n")[0].rstrip("\r") != f"Version: {pinned}":
                    raise OpaError(f"the opa given does not report Version: {pinned}, the release src/knight/opa.py"
                                   " pins")
                for path in paths:
                    (Path(folder) / path).parent.mkdir(parents=True, exist_ok=True)
                    (Path(folder) / path).write_bytes(loaded[path])
                code, out = _opa(binary, folder, "running the locked tests in the runtime view", "test", *paths,
                                 "--run", run_pattern(tests), "--format", "json")
            findings = runtime_findings(code, out, tests)
        except OpaError as err:
            print(f"locked_policy: {err}", file=sys.stderr)
            return 2
    for finding in findings:
        print("error:", finding)
    print(f"locked_policy: {len(findings)} errors")
    return 1 if findings else 0


def merge_commits(root: Path, ref: str) -> tuple[str, str, str]:
    """The merge commit `ref` names, its first parent and its second parent. `ref` must name one ref alone, as
    --since holds it (_full_name), and that commit must have exactly two parents, and the clone must hold the first:
    the workflow guard fetches a pull request's merge commit with --depth=2 for it. Each fault is a GitError, never a
    quiet pass. The first parent is the main GitHub merged the pull request into, which its author cannot choose."""
    if not ref:
        raise GitError("--merge was given no reference, so there is no merge commit to judge")
    if ref.startswith("-"):
        raise GitError("the reference given to --merge starts with '-', which git would read as an option")
    full = _full_name(root, ref, "--merge")
    if _full_name(root, full, "--merge") != full:
        raise GitError(AMBIGUOUS.format(flag="--merge", example=EXAMPLE["--merge"]))
    merge = _commit(root, "resolving the reference given to --merge", "rev-parse", "--verify", "--quiet",
                    "--end-of-options", f"{full}^{{commit}}")
    raw = _git(root, "reading the merge commit", "cat-file", "commit", merge).decode("utf-8", "replace")
    parents = []
    for line in raw.split("\n"):
        if not line:
            break
        if line.startswith("parent "):
            parents.append(line.removeprefix("parent "))
    if len(parents) != 2 or not all(HEX.fullmatch(p) for p in parents):
        raise GitError(f"the commit given to --merge has {len(parents)} parents, not the two of a merge commit")
    try:
        _git(root, "finding the merge commit's first parent", "cat-file", "-e", f"{parents[0]}^{{commit}}")
    except GitError:
        raise GitError("the clone does not hold the merge commit's first parent; fetch the merge commit with"
                       " --depth=2") from None
    return merge, parents[0], parents[1]


def merge_errors(root: Path, merge: str, base_rev: str) -> list[str]:
    """Every finding of the merge commit `merge` against its first parent `base_rev`, read from git objects alone and
    judged by this script, so a pull request that rewrites scripts/locked_policy.py is still judged by the caller's
    copy: diff_errors (a locked test and its rule changed together), static_errors of the merge commit (a list that
    names a test or a rule that is gone, which diff_errors alone passes when one pull request renames a test away and
    a later one changes its rule), the one RULE_FILES binding of GATE_MODULE (gate_rule_files, parsed with ast and
    never run) and the git attributes of every file the checks read, from the merge commit. Raises GitError for a base
    with no LOCKED, which diff_errors would otherwise pass in silence. Never checks anything out and runs no policy:
    no opa, no runtime view."""
    base = git_snapshot(root, base_rev)
    if base.locked is None:
        raise GitError(f"the merge commit's first parent holds no {LOCKED}, so there is no list to judge it against")
    head = git_snapshot(root, merge)
    findings = diff_errors(base, head)
    if head.locked is None:
        findings.append(f"{LOCKED}: the merge commit holds none; it pairs each locked policy test with the rule it"
                        " covers (decision 0003)")
    else:
        findings += static_errors(head.files, head.locked)
    try:
        module = _git(root, f"reading {GATE_MODULE} at the merge commit", "cat-file", "blob", f"{merge}:{GATE_MODULE}")
    except GitError:
        module = None
    if module is None or gate_rule_files(module) != GATE_FILES:
        findings.append(f"{GATE_MODULE}: {RULE_FILES_MSG}")
    named = {*head.files, *GATE_FILES, *([LOCKED] if head.locked is not None else [])}
    findings += attribute_errors(root, sorted(named), merge)
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--since", metavar="REF", help=("compare HEAD with its merge base with REF, which names one ref"
                                                         " alone, such as refs/remotes/origin/main"))
    mode.add_argument("--runtime-view", action="store_true",
                      help="run the locked tests of HEAD with the files the gate loads and an empty environment")
    mode.add_argument("--merge", metavar="REF", help=("judge the merge commit REF names against its first parent, from"
                                                       " git objects alone: how the workflow guard runs main's copy of"
                                                       " this script on a pull request"))
    ap.add_argument("--opa", metavar="PATH", help="the checked OPA release --runtime-view runs")
    ap.add_argument("--root", type=Path, default=ROOT, help="the repository, by default this script's")
    a = ap.parse_args(argv)
    if a.runtime_view and a.opa is None:
        ap.error("--runtime-view needs --opa, the checked OPA release to run")
    if not a.runtime_view and a.opa is not None:
        ap.error("--opa goes with --runtime-view alone")
    if a.runtime_view:
        return runtime_view(a.root, a.opa)
    if a.merge is not None:
        try:
            merge, first, second = merge_commits(a.root, a.merge)
            print(f"locked_policy: the merge commit {merge}, its first parent {first} (the base) and its second parent"
                  f" {second}")
            findings = merge_errors(a.root, merge, first)
        except GitError as err:
            print(f"locked_policy: {err}", file=sys.stderr)
            return 2
        for finding in findings:
            print("error:", finding)
        print(f"locked_policy: {len(findings)} errors")
        return 1 if findings else 0
    if not a.since:
        print("locked_policy: no pull request is in play (--since is empty), so there is no merge base to compare")
        return 0
    try:
        base_rev, head_rev = merge_base(a.root, a.since)
        base = git_snapshot(a.root, base_rev)
        head = git_snapshot(a.root, head_rev)
    except GitError as err:
        print(f"locked_policy: {err}", file=sys.stderr)
        return 2
    print(f"locked_policy: compared HEAD {head_rev} with its merge base {base_rev}")
    findings = diff_errors(base, head)
    for finding in findings:
        print("error:", finding)
    print(f"locked_policy: {len(findings)} errors")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
