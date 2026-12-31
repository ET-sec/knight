"""The acronyms a branch adds to the docs and comments, each spelled out on first use (AGENTS.md, writing rules).

Run before a pull request opens: python scripts/acronyms.py --since origin/main

It reads only the lines the branch adds, from the merge base with the ref to
HEAD: Markdown prose, outside fenced code, inline code, HTML comments, tags
and link targets, and Python comments and docstrings. A word of capitals with
at least two letters, an `s` plural taken off, fails unless the same file at
HEAD spells it out on or before its line, as `Words (TOKEN)` or
`TOKEN (Words`, with words that can stand for it (explained() says which),
docs/glossary.md spells it out or lists it in its first column, or ALLOWED
holds it. A word with a digit, one written as part of a
path, an attribute or an id such as GA-305, one right after inline code or a
Python file name, and in a Python file a name its code uses, are code and
pass. The tool warns, and still exits 0, on a "not X, Y" or "Not X. Y." shape
in an added Markdown line.

It never reads the whole tree, and neither CI nor scripts/check_repo.py runs it:
old pages would fail on words nobody is changing. Exit 0 when no added line
fails, 1 when one does, 2 when git cannot give the diff.
"""
from __future__ import annotations

import argparse
import ast
import io
import os
import re
import subprocess
import sys
import tokenize
from collections.abc import Iterator

GIT_SECONDS = 60
CLEARED = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
GLOSSARY = "docs/glossary.md"
# Widely known acronyms, and capitalized words the docs use that are no acronym: file names, environment variables,
# signal names, a shell's EXIT trap and the HERE of sandbox/vm/'s scripts, the errno names listed, and the keywords of HTTP, SQL and Dockerfiles. Each is a word tokens() reads
# whole.
ALLOWED = frozenset({
    "API", "ASCII", "CI", "CLI", "CPU", "CSS", "CSV", "DNS", "GPU", "HTML", "HTTP", "HTTPS", "ID", "IP",
    "JSON", "OK", "OPA", "OS", "PDF", "PNG", "PR", "RAM", "SHA", "SQL", "SSH", "TCP", "TLS", "UDP", "UI",
    "URL", "USB", "UTC", "UTF", "VM", "XML", "YAML", "AES", "GNU", "HMAC", "NUL", "POSIX", "URI", "UUID",
    "AGENTS", "CONTRIBUTING", "DISCLAIMER", "GOVERNANCE", "LICENSE", "LIMITATIONS", "MANIFEST", "NOTICE", "README",
    "SECURITY", "STATE", "TODO", "CODEOWNERS", "UNVERIFIED", "HOME", "PATH",
    "AG",  # a company's legal form, in a copyright line that stays as its owner wrote it
    "SIGHUP", "SIGINT", "SIGKILL", "SIGQUIT", "SIGTERM", "SIGABRT", "SIGILL", "SIGTRAP", "SIGBUS", "SIGFPE", "SIGSEGV",
    "SIGSTKFLT", "SIGSYS", "SIGPIPE", "EXIT", "HERE",
    "EACCES", "EAGAIN", "EBADF", "EEXIST", "EINTR", "EINVAL", "EISDIR", "ELOOP", "ENAMETOOLONG", "ENOENT", "ENOSPC",
    "ENOTDIR", "ENOTEMPTY", "EPERM", "EPIPE", "EROFS", "ESRCH", "ETIMEDOUT", "EXDEV", "ECONNREFUSED",
    "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE", "SELECT", "INSERT", "UPDATE", "FROM",
    "ADD", "CMD", "COPY", "ENTRYPOINT", "ENV", "RUN", "WORKDIR",
    "ARMO", "BRICKSTORM", "IDA", "INCOMPLETE", "JEB", "NVIDIA", "SAP", "SCYTHE",  # names, and a word knight halt prints
    "BSD", "CNRI", "GPL", "ISC", "LGPL", "MIT", "MPL", "NPSL", "OFL", "PSF", "SIL",  # licenses, each written out in docs/credits.md
    "EU", "GB", "SVG", "TOML", "US",  # a union, a country, a unit and two file formats every reader knows
    "ESTABLISHED", "RELATED", "SERVFAIL", "DEL", "XDG", "EMSGSIZE",  # fixed words of iptables, DNS, ASCII and Linux
    "INFORMATIONAL",  # a level of Knight's own event log (events.py)
    "KN",  # opens the ids of the editions design, such as KN-DATA-05
})
WORD = re.compile(r"\w+")
CAPS = re.compile(r"[A-Z][A-Z0-9]*s?")
# A token written as part of a path, a file name, a variable, an attribute or an id such as GA-305 is code, and a
# word with a digit in it (SHA256, ES9) is an id too.
CODE_BEFORE = frozenset("./$`@#-")
CODE_AFTER = re.compile(r"\.\w|-\d|[/=(\[]")
# Inline code is kept as this mark, so a name right after it or after a Python file, as `opa.py` VERSION, is code:
# the text before the name ends with one of NAMED_AFTER. A line break after the space counts too, as it did when this
# was a search for `(?:\.py|\x00) $`, whose `$` also matches before a final line break. The check reads only the end
# of the text, where that search read the whole text before every word.
CODE_MARK = "\x00"
NAMED_AFTER = (".py ", f"{CODE_MARK} ", ".py \n", f"{CODE_MARK} \n")
PAREN = re.compile(r"\(([^()]*)\)")
ABBREVIATION = re.compile(r"[A-Z][\w&-]*")
# A word of capitals and digits that starts with a capital and holds a second one. The second capital is the first
# one after the leading digits, and every repeat is possessive, so a long run of capitals is read once; the form
# `[A-Z][A-Z0-9]*[A-Z][A-Z0-9]*` tried every split of the run, which took time in the square of its length.
TOKEN_FIRST = re.compile(r"\b([A-Z][0-9]*+[A-Z][A-Z0-9]*+)s?\s+\(\s*([A-Za-z])")
# Words before "(" that can spell its acronym out stop at the end of a sentence, a clause, a table cell or a paragraph.
CLAUSE_END = re.compile(r"[.!?;|](?:\s|$)|\(|\n\s*\n")
FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"`[^`]*`")
COMMENT_OPEN, COMMENT_CLOSE = "<!--", "-->"
# A link target or a tag stops at the next "(" or "<", so a long run of them is read once: `\]\([^)]*\)` and
# `<[^>\s]+>` read from each one to the end of the line, which took time in the square of its length.
LINK_TARGET = re.compile(r"\]\([^()]*\)|\bhttps?://\S+|<[^<>\s]+>")
NOT_COMMA = re.compile(r"(?<!or )\bnot (?:just |only |merely )?(?:a|an|the)\b[^,.;:]{1,60}, (?:but |it is |it's )?(?:a|an|the)\b",
                       re.IGNORECASE)
NOT_SENTENCE = re.compile(r"(?:^|[.!?]\s+)Not [^.!?]{1,60}\.\s+[A-Z]")


def _base(word: str) -> str:
    """The acronym a capitalized word stands for, an `s` plural taken off."""
    return word[:-1] if word.endswith("s") else word


def tokens(text: str) -> Iterator[tuple[int, str]]:
    """Each acronym in `text`, as its offset and its base form."""
    for m in WORD.finditer(text):
        word = m.group(0)
        base = _base(word)
        if not CAPS.fullmatch(word) or len(base) < 2 or any(c.isdigit() for c in word):
            continue
        if m.start() and text[m.start() - 1] in CODE_BEFORE or CODE_AFTER.match(text, m.end()) or text.endswith(
                NAMED_AFTER, 0, m.start()):
            continue
        yield m.start(), base


def _initial(words: list[str], base: str) -> bool:
    """Whether one of `words` starts with the first letter of the acronym `base`."""
    return any(w[0].lower() == base[0].lower() for w in words)


def explained(text: str) -> dict[str, int]:
    """Each acronym `text` spells out, and the offset of its first spelling out.

    `Words (TOKEN)` counts when the words before the token, in the same clause and inside the parentheses, are as
    many as its letters or one starts with its first letter, and `TOKEN (Words` when the first word in the
    parentheses starts with that letter.
    """
    first: dict[str, int] = {}
    for m in PAREN.finditer(text):
        parts = re.split(r"[\s/,]+", m.group(1).strip())
        if not parts or not all(ABBREVIATION.fullmatch(p) for p in parts):
            continue
        before = WORD.findall(CLAUSE_END.split(text[max(0, m.start() - 200):m.start()])[-1])
        # The words before each acronym in the parentheses, read once as the acronyms come: they can spell it out
        # when they are as many as its letters or one starts with its first letter. Reading the text before each one
        # again took time in the square of its length.
        inside = WORD.finditer(m.group(1))
        count, initials = len(before), {w[0].lower() for w in before}
        word = next(inside, None)
        for offset, base in tokens(m.group(1)):
            while word is not None and word.start() < offset:
                count += 1
                initials.add(word.group(0)[0].lower())
                word = next(inside, None)
            if count >= len(base) or base[0].lower() in initials:
                first.setdefault(base, m.start(1) + offset)
    for m in TOKEN_FIRST.finditer(text):
        base = _base(m.group(1))
        if _initial([m.group(2)], base):
            first.setdefault(base, m.start(1))
    return first


def _lines(text: str) -> list[str]:
    """The lines of `text` as git numbers them: split on "\n" only, where str.splitlines() also splits on U+2028,
    U+0085, a form feed and more. The empty item after a final newline is never an added line, so it is kept."""
    return text.split("\n")


def glossary_terms(text: str) -> set[str]:
    """The acronyms docs/glossary.md spells out, and the ones in its first column."""
    terms = set(explained(text))
    for line in _lines(text):
        cells = line.split("|")
        if line.startswith("|") and len(cells) > 2:
            terms |= {base for _, base in tokens(cells[1])}
    return terms


def _markdown_prose(lines: list[str]) -> dict[int, str]:
    """Each line number of a Markdown file with its prose, fenced blocks and HTML comments left out."""
    prose: dict[int, str] = {}
    fenced = commented = False
    for number, line in enumerate(lines, 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        if commented:
            if COMMENT_CLOSE not in line:
                continue
            line, commented = line.split(COMMENT_CLOSE, 1)[1], False
        line, commented = _uncommented(line)
        prose[number] = LINK_TARGET.sub(" ", INLINE_CODE.sub(CODE_MARK, line))
    return prose


def _uncommented(line: str) -> tuple[str, bool]:
    """`line` with each HTML comment in it made a space, and whether a comment it opens runs past its end. Each search
    starts where the last one ended, so a long run of "<!--" is read once, where `<!--.*?-->` read from each to the end
    of the line."""
    kept: list[str] = []
    at = 0
    while (start := line.find(COMMENT_OPEN, at)) >= 0:
        end = line.find(COMMENT_CLOSE, start + len(COMMENT_OPEN))
        kept.append(line[at:start])
        if end < 0:
            return "".join(kept), True
        kept.append(" ")
        at = end + len(COMMENT_CLOSE)
    kept.append(line[at:])
    return "".join(kept), False


def _python_prose(text: str) -> tuple[dict[int, str], set[str]]:
    """Each line number of a Python file with its comment or docstring text, and the names its code uses."""
    prose: dict[int, str] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return prose, set()
    names: set[str] = set()
    lines = _lines(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.alias):
            names.add((node.asname or node.name).split(".")[0])
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            doc = node.body[0]
            if isinstance(doc, ast.Expr) and isinstance(doc.value, ast.Constant) and isinstance(doc.value.value, str):
                for number in range(doc.lineno, (doc.end_lineno or doc.lineno) + 1):
                    prose[number] = INLINE_CODE.sub(CODE_MARK, lines[number - 1])
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            prose[tok.start[0]] = INLINE_CODE.sub(CODE_MARK, tok.string)
    return prose, names


def scan(name: str, text: str, added: set[int], known: set[str]) -> tuple[list[str], list[str]]:
    """The errors and warnings for the lines `added` to the file `name`, whose text at HEAD is `text`."""
    lines = _lines(text)
    if name.endswith(".py"):
        prose, names = _python_prose(text)
    else:
        prose, names = _markdown_prose(lines), set()
    first = explained(text)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    errors: list[str] = []
    warnings: list[str] = []
    for number in sorted(added & set(prose)):
        body = prose[number]
        for _, base in tokens(body):
            if base in known or base in names or first.get(base, len(text)) < starts[number]:
                continue
            errors.append(f"{name}:{number}: {base} is not spelled out at or before this line, in {GLOSSARY} or in "
                          "scripts/acronyms.py ALLOWED; write the words first with the acronym after them in "
                          "parentheses, as Open Policy Agent (OPA)")
        if not name.endswith(".py") and (NOT_COMMA.search(body) or NOT_SENTENCE.search(body)):
            warnings.append(f"{name}:{number}: reads as a \"not X, Y\" contrast; say what the thing is in a plain "
                            "sentence")
    return errors, warnings


def _git(*args: str) -> str:
    env = {k: v for k, v in os.environ.items() if k not in CLEARED}
    # The output is read as bytes, since text mode turns a lone "\r" into a line break git does not count. A file that
    # is not UTF-8 is read with its bad bytes replaced, so it is still checked.
    out = subprocess.run(["git", *args], env=env, capture_output=True, timeout=GIT_SECONDS, check=True).stdout
    return out.decode("utf-8", "replace")


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _new_path(header: str) -> str | None:
    """The path a `+++ ` header names, or None for /dev/null. git ends a name that holds a space with a tab, and
    quotes one that holds a tab, a quote, a backslash or a control character, with C escapes."""
    header = header.removesuffix("\t")
    if len(header) > 1 and header.startswith('"') and header.endswith('"'):
        header = header[1:-1].encode("utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
    return header[2:] if header.startswith("b/") else None


def added_lines(diff: str) -> dict[str, set[int]]:
    """Each file a `git diff -U0` adds lines to, with the numbers of those lines at the new side.

    A header is read only between hunks: the added lines a hunk header counts are skipped, so an added line that
    reads as `+++ b/x` is a line, not a file. A removed line starts with "-" and can be read as neither.
    """
    added: dict[str, set[int]] = {}
    name = None
    new = 0
    for line in diff.split("\n"):
        if line.startswith("+") and new:
            new -= 1
        elif line.startswith("+++ "):
            name = _new_path(line[4:])
        elif name is not None and (m := HUNK.match(line)):
            start, new = int(m.group(1)), int(m.group(2) or 1)
            if new:
                added.setdefault(name, set()).update(range(start, start + new))
    return added


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--since", required=True, metavar="REF", help="compare HEAD with its merge base with REF")
    a = ap.parse_args(argv)
    try:
        base = _git("merge-base", a.since, "HEAD").strip()
        diff = _git("-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff", "-U0", "-M",
                    "--diff-filter=AMR", "--src-prefix=a/", "--dst-prefix=b/", base, "HEAD", "--", "*.md", "*.py")
        glossary = _git("show", f"HEAD:{GLOSSARY}") if _git("ls-tree", "HEAD", "--", GLOSSARY).strip() else ""
        texts = {name: (_git("show", f"HEAD:{name}"), lines) for name, lines in sorted(added_lines(diff).items())}
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as err:
        print(f"acronyms: git could not give the diff against {a.since}: {err}", file=sys.stderr)
        return 2
    known = set(ALLOWED) | glossary_terms(glossary)
    errors: list[str] = []
    warnings: list[str] = []
    for name, (text, lines) in texts.items():
        found = scan(name, text, lines, known)
        errors += found[0]
        warnings += found[1]
    for w in warnings:
        print("warning:", w)
    for e in errors:
        print("error:", e)
    print(f"acronyms: {len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
