"""The quickstart guide's commands, read from its fenced blocks (docs/quickstart.md).

python scripts/quickstart.py [docs/quickstart.md] [--ci]

The guide tags each block a reader runs as ```sh quickstart, and the block a continuous integration (CI) job runs in
place of the quickstart block just before it as ```sh quickstart-ci. Every other fenced block is left alone. This
module is the one place those blocks are read, so the check of the guide's commands and a CI job that runs them both
take them from here.

blocks(text) yields every fenced block with its language, its tag and the number of its first line. commands(block)
yields each command of a block with the number of its first line, a line that ends in an unescaped backslash joined
to the next as the shell joins it. script(text) gives the blocks a CI job runs, in order: every quickstart block,
each one that a quickstart-ci block follows replaced by that block. A fence is a line whose text after its leading
spaces starts with three backticks, as scripts/check_repo.py prose_lines reads one; a fence line that would close
a block for one reader of Markdown and not for another is refused, and so is a fence inside a tilde fence or an
HTML comment, which a reader sees as text or not at all. A quickstart or quickstart-ci fence made of tildes, or after
a block quote or list marker, is refused too: a reader sees that block, and only a backtick fence at a line's start
opens one here. So is a fence inside an untagged block after such a marker, which a reader sees as that block's text.

The guide is split into lines at the line feed alone, as the shell splits a script, and read from its bytes, so no
carriage return is turned into a line feed first. Before any other rule, a carriage return, form feed or other
character Python's splitlines starts a line at anywhere in the guide is refused, since the shell, Python and a reader
of Markdown can split lines differently there. Next, any other character of the guide outside printable ASCII and the
line feed is refused, in prose as in any block: a byte order mark, a NUL, a tab, or any other control or non ASCII
character. The shell, Python and a reader of Markdown can each read such a character otherwise, or not see it.

Without --ci it lists the command of every tagged block with its file and line. With --ci it prints the script a CI
job runs: each command of script(text) on one line, under a comment naming the block it came from. ci_text gives that
text, and scripts/check_quickstart.py holds it equal to the committed file tests/fixtures/quickstart/ci-script.sh.

It runs nothing, writes no file, opens no connection and starts no program: it reads one file inside this
repository and prints. Standard library only. Exit 0 when it printed, 1 when the guide's blocks cannot give a
script, and 2 for a path it does not read.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
GUIDE = "docs/quickstart.md"
LANGUAGE = "sh"
RUN = "quickstart"
CI = "quickstart-ci"
TAGS = (RUN, CI)
# Leading spaces, the backticks, then the info string.
FENCE = re.compile(r"^( *)(`{3,})(.*)$")
# Markdown reads a fence indented four spaces or more as code inside a block.
MAX_INDENT = 3
# A tilde fence opens a block too; a reader sees what it holds as text.
TILDES = re.compile(r"^ {0,3}(~{3,})")
# One or more block quote or list markers, then a fence of backticks or tildes and its info string: a block a reader
# sees inside a quote or an item.
CONTAINED = re.compile(r"^[ \t]*(?:>[ \t]*|(?:[-*+]|\d{1,9}[.)])[ \t]+)+(`{3,}|~{3,})(.*)$")
# An untagged fence after a marker opens a block a reader sees as code: inside it, any fence line after markers or none
# is refused, and a bare fence of the same kind, at least as long, closes it.
NESTED = "fenced block in a block quote or a list item"
NESTED_FENCE = re.compile(r"^[ \t]*(?:>[ \t]*|(?:[-*+]|\d{1,9}[.)])[ \t]+)*(`{3,}|~{3,})")
NESTED_CLOSE = re.compile(r"^[ \t>]*(`{3,}|~{3,})[ \t]*$")
# Every character Python's splitlines starts a line at but the line feed. The shell starts a line at none of them and
# keeps each inside a word, and a reader of Markdown starts one at a carriage return alone.
LINE_BREAK = re.compile("[\r\x0b\x0c\x1c\x1d\x1e\x85  ]")
BREAK = ("a line break other than a line feed, where the shell, Python and a reader of Markdown can split lines "
         "differently")
# Any character outside printable ASCII, the space included in it, other than the line feed.
NOT_PRINTABLE = re.compile("[^\x20-\x7e\n]")
NOT_ASCII = ("a control character or one outside printable ASCII, which the shell, Python and a reader of Markdown can "
             "read differently")


class QuickstartError(ValueError):
    """The guide's blocks cannot be read the one way every reader reads them; the message starts with a line number."""


class Block(NamedTuple):
    """One fenced block: the first word of its info string, the second, the number of the line after its opening
    fence, and its lines. A block with no info string has an empty language and tag."""

    language: str
    tag: str
    line: int
    lines: tuple[str, ...]


def blocks(text: str) -> Iterator[Block]:
    """Every fenced block of `text`, in order. Raise QuickstartError for a fence that is indented, carries more than
    a language and a tag, or sits inside a block without closing it, or inside a tilde fence or an HTML comment, for a
    quickstart or quickstart-ci fence made of tildes or inside a block quote or a list item, for a fence inside an
    untagged block in one, and for a block that is never closed. Before any of these, raise it for a line break other
    than a line feed anywhere in `text`, and then for any other character of `text` outside printable ASCII."""
    for rule, reason in ((LINE_BREAK, BREAK), (NOT_PRINTABLE, NOT_ASCII)):
        if found := rule.search(text):
            raise QuickstartError(f"{text.count(chr(10), 0, found.start()) + 1}: {reason}: U+{ord(found.group()):04X}")
    opened: tuple[int, int, str, str] | None = None
    hidden: tuple[int, str] | None = None
    body: list[str] = []
    closer = ""
    for n, line in enumerate(text.split("\n"), 1):
        # A comment that opens on the line itself, in a fence's info string, is text and hides no fence on it.
        was_hidden = hidden
        if opened is None and hidden is not None and hidden[1] == NESTED:
            end = NESTED_CLOSE.match(line)
            if end and end.group(1)[0] == closer[0] and len(end.group(1)) >= len(closer):
                hidden = None
            elif NESTED_FENCE.match(line):
                raise QuickstartError(f"{n}: a fence inside the {NESTED} opened at line {hidden[0]}, which a reader "
                                      "does not see as a block")
            continue
        if opened is None:
            if hidden is not None and line.lstrip().startswith("```"):
                raise QuickstartError(f"{n}: a fence inside the {hidden[1]} opened at line {hidden[0]}, which a reader "
                                      "does not see as a block")
            tildes = TILDES.match(line)
            if hidden is None and tildes:
                words = line[tildes.end():].split()
                if len(words) > 1 and words[1] in TAGS:
                    raise QuickstartError(f"{n}: a quickstart fence made of tildes, which a reader sees and the "
                                          "extractor does not open")
                hidden, closer = (n, "tilde fence"), tildes.group(1)
            elif hidden is not None and hidden[1] == "tilde fence":
                if tildes and len(tildes.group(1)) >= len(closer) and not line.strip().strip("~"):
                    hidden = None
            else:
                hidden = (hidden or (n, "HTML comment")) if _in_comment(line, hidden is not None) else None
        if opened is None and was_hidden is None and _contained(line):
            raise QuickstartError(f"{n}: a quickstart fence inside a block quote or a list item, which a reader sees and "
                                  "the extractor does not open")
        nested = CONTAINED.match(line) if opened is None and was_hidden is None else None
        if nested:
            hidden, closer = (n, NESTED), nested.group(1)
            continue
        if not line.lstrip().startswith("```"):
            if opened is not None:
                body.append(line)
            continue
        fence = FENCE.match(line)
        if fence is None or len(fence.group(1)) > MAX_INDENT:
            raise QuickstartError(f"{n}: a fence indented by a tab or by more than {MAX_INDENT} spaces")
        ticks, info = len(fence.group(2)), fence.group(3)
        if opened is None:
            words = info.split()
            if len(words) > 2 or "`" in info:
                raise QuickstartError(f"{n}: a fence whose info string holds more than a language and a tag")
            language, tag = (words + ["", ""])[:2]
            opened, body = (n, ticks, language, tag), []
        elif info.strip() or ticks < opened[1]:
            raise QuickstartError(f"{n}: a fence inside the block opened at line {opened[0]} that does not close it")
        else:
            yield Block(opened[2], opened[3], opened[0] + 1, tuple(body))
            opened = None
    if opened is not None:
        raise QuickstartError(f"{opened[0]}: a block that is never closed")


def _contained(line: str) -> bool:
    """Whether `line` is a quickstart or quickstart-ci fence after a block quote or list marker."""
    found = CONTAINED.match(line)
    words = found.group(2).split() if found else []
    return len(words) > 1 and words[1] in TAGS


def _in_comment(line: str, inside: bool) -> bool:
    """Whether an HTML comment is open after `line`, given whether one was open before it."""
    at = 0
    while (found := line.find("-->" if inside else "<!--", at)) >= 0:
        at, inside = found + (3 if inside else 4), not inside
    return inside


def commands(block: Block) -> Iterator[tuple[int, str]]:
    """Each command of `block` with the number of its first line: blank lines left out, and a line that ends in an
    odd number of backslashes joined to the next with that last backslash taken out, as the shell joins it. Raise
    QuickstartError when the block's last line would join the command to nothing."""
    start, parts = 0, list[str]()
    for i, line in enumerate(block.lines):
        if not parts:
            if not line.strip():
                continue
            start = block.line + i
        trailing = len(line) - len(line.rstrip("\\"))
        if trailing % 2:
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield start, "".join(parts)
        parts = []
    if parts:
        raise QuickstartError(f"{start}: a command whose last line ends in a backslash, which joins it to nothing")


def script(text: str) -> list[Block]:
    """The blocks a CI job runs, in order: each quickstart block, or the quickstart-ci block that follows it.

    Raise QuickstartError for a tag that starts with quickstart and is neither tag, for a tagged block in a language
    other than sh or that holds no command, for a quickstart-ci block with no quickstart block before it to stand in
    for, and for a guide with no quickstart block."""
    chosen: list[Block] = []
    open_for_ci = False
    for block in blocks(text):
        fence = block.line - 1
        if block.tag.startswith(RUN) and block.tag not in TAGS:
            raise QuickstartError(f"{fence}: a fence tag that is neither {RUN} nor {CI}")
        if block.tag not in TAGS:
            continue
        if block.language != LANGUAGE:
            raise QuickstartError(f"{fence}: a {block.tag} block in a language other than {LANGUAGE}")
        if not any(True for _ in commands(block)):
            raise QuickstartError(f"{fence}: a {block.tag} block that holds no command")
        if block.tag == RUN:
            chosen.append(block)
            open_for_ci = True
        elif open_for_ci:
            chosen[-1] = block
            open_for_ci = False
        else:
            raise QuickstartError(f"{fence}: a {CI} block with no {RUN} block before it to stand in for")
    if not chosen:
        raise QuickstartError(f"1: no {RUN} block")
    return chosen


def ci_text(name: str, chosen: list[Block]) -> str:
    """The script --ci prints for the guide `name`, from the blocks script(text) chose: each command on one line,
    under a comment naming the block it came from. Raise QuickstartError as commands does."""
    lines = [f"# The commands of {name} for a CI job, in order, each {CI} block in place of the {RUN} block before it."]
    for block in chosen:
        lines.append(f"# {name}:{block.line - 1} {block.tag}")
        lines.extend(command for _, command in commands(block))
    return "".join(f"{line}\n" for line in lines)


def read_guide(name: str) -> tuple[str, str]:
    """The guide's path relative to the repository and its text. Raise OSError for a path outside the repository,
    one that is not a regular file, and a file that cannot be read as UTF-8."""
    path = Path(name)
    real = (path if path.is_absolute() else Path.cwd() / path).resolve()
    if not real.is_relative_to(ROOT):
        raise OSError(f"{name} is outside the repository, and only a guide inside it is read")
    if not real.is_file():
        raise OSError(f"{name} is not a regular file")
    try:
        text = real.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OSError(f"{name} is not UTF-8: {exc}") from None
    return real.relative_to(ROOT).as_posix(), text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print the quickstart guide's commands, or with --ci the script a CI job runs.")
    parser.add_argument("guide", nargs="?", default=str(ROOT / GUIDE), help=f"the guide (default {GUIDE})")
    parser.add_argument("--ci", action="store_true", help=f"print the script: each {CI} block in place of the {RUN} block before it")
    args = parser.parse_args(argv)
    try:
        name, text = read_guide(args.guide)
    except OSError as exc:
        print(f"quickstart: {exc}", file=sys.stderr)
        return 2
    try:
        chosen = script(text)
        if not args.ci:
            for block in blocks(text):
                if block.tag in TAGS:
                    for n, command in commands(block):
                        print(f"{name}:{n}: {block.tag}: {command}")
            return 0
        sys.stdout.write(ci_text(name, chosen))
    except QuickstartError as exc:
        print(f"{name}:{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
