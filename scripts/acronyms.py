"""The acronyms a branch adds to the docs and comments, each spelled out on first use (AGENTS.md, writing rules).

Run before a pull request opens: python scripts/acronyms.py --since origin/main

It reads only the lines the branch adds, from the merge base with the ref to
HEAD: Markdown prose, outside fenced code, inline code, HTML comments, tags
and link targets, and Python comments and docstrings. A word of capitals with
at least two letters, an `s` plural taken off, fails unless the same file at
HEAD spells it out on or before its line, as `Words (TOKEN)` or
`TOKEN (Words`, docs/glossary.md spells it out or lists it in its first
column, or ALLOWED holds it. A word with a digit, one written as part of a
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
# signal names, and the keywords of HTTP, SQL and Dockerfiles.
ALLOWED = frozenset({
    "API", "ASCII", "CI", "CLI", "CPU", "CSS", "CSV", "DNS", "GPU", "HTML", "HTTP", "HTTPS", "ID", "IP", "IPv4",
    "IPv6", "JSON", "OK", "OPA", "OS", "PDF", "PNG", "PR", "RAM", "SHA", "SQL", "SSH", "TCP", "TLS", "UDP", "UI",
    "URL", "USB", "UTC", "UTF", "VM", "XML", "YAML", "AES", "GNU", "HMAC", "NUL", "POSIX", "URI", "UUID",
    "AGENTS", "CONTRIBUTING", "DISCLAIMER", "GOVERNANCE", "LICENSE", "LIMITATIONS", "MANIFEST", "NOTICE", "README",
    "SECURITY", "STATE", "TODO", "CODEOWNERS", "HOME", "PATH", "SIGHUP", "SIGINT", "SIGKILL", "SIGQUIT", "SIGTERM",
    "GET", "HEAD", "POST", "PUT", "DELETE", "SELECT", "INSERT", "UPDATE", "FROM", "COPY", "RUN",
})
WORD = re.compile(r"\w+")
CAPS = re.compile(r"[A-Z][A-Z0-9]*s?")
# A token written as part of a path, a file name, a variable, an attribute or an id such as GA-305 is code, and a
# word with a digit in it (SHA256, ES9) is an id too.
CODE_BEFORE = frozenset("./$`@#-")
CODE_AFTER = re.compile(r"\.\w|-\d|[/=(\[]")
# Inline code is kept as this mark, so a name right after it or after a Python file, as `opa.py` VERSION, is code.
CODE_MARK = "\x00"
NAMED_IN = re.compile(rf"(?:\.py|{CODE_MARK}) $")
PAREN = re.compile(r"\(([^()]*)\)")
ABBREVIATION = re.compile(r"[A-Z][\w&-]*")
TOKEN_FIRST = re.compile(r"\b([A-Z][A-Z0-9]*[A-Z][A-Z0-9]*)s?\s+\(\s*[A-Za-z]")
FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"`[^`]*`")
COMMENT = re.compile(r"<!--.*?-->")
LINK_TARGET = re.compile(r"\]\([^)]*\)|\bhttps?://\S+|<[^>\s]+>")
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
        if m.start() and text[m.start() - 1] in CODE_BEFORE or CODE_AFTER.match(text, m.end()) or NAMED_IN.search(
                text, 0, m.start()):
            continue
        yield m.start(), base


def explained(text: str) -> dict[str, int]:
    """Each acronym `text` spells out, and the offset of its first spelling out."""
    first: dict[str, int] = {}
    for m in PAREN.finditer(text):
        parts = re.split(r"[\s/,]+", m.group(1).strip())
        if not parts or not all(ABBREVIATION.fullmatch(p) for p in parts):
            continue
        for offset, base in tokens(m.group(1)):
            first.setdefault(base, m.start(1) + offset)
    for m in TOKEN_FIRST.finditer(text):
        first.setdefault(_base(m.group(1)), m.start(1))
    return first


def glossary_terms(text: str) -> set[str]:
    """The acronyms docs/glossary.md spells out, and the ones in its first column."""
    terms = set(explained(text))
    for line in text.splitlines():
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
            if "-->" not in line:
                continue
            line, commented = line.split("-->", 1)[1], False
        line = COMMENT.sub(" ", line)
        if "<!--" in line:
            line, commented = line.split("<!--", 1)[0], True
        prose[number] = LINK_TARGET.sub(" ", INLINE_CODE.sub(CODE_MARK, line))
    return prose


def _python_prose(text: str) -> tuple[dict[int, str], set[str]]:
    """Each line number of a Python file with its comment or docstring text, and the names its code uses."""
    prose: dict[int, str] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return prose, set()
    names: set[str] = set()
    lines = text.splitlines()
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
    lines = text.splitlines()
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
    return subprocess.run(["git", *args], env=env, capture_output=True, text=True, timeout=GIT_SECONDS,
                          check=True).stdout


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_lines(diff: str) -> dict[str, set[int]]:
    """Each file a `git diff -U0` adds lines to, with the numbers of those lines at the new side."""
    added: dict[str, set[int]] = {}
    name = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[6:] if line.startswith("+++ b/") else None
        elif name is not None and (m := HUNK.match(line)):
            start, count = int(m.group(1)), int(m.group(2) or 1)
            added.setdefault(name, set()).update(range(start, start + count))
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
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as err:
        print(f"acronyms: git could not give the diff against {a.since}: {err}", file=sys.stderr)
        return 2
    known = set(ALLOWED) | glossary_terms(glossary)
    errors: list[str] = []
    warnings: list[str] = []
    for name, lines in sorted(added_lines(diff).items()):
        found = scan(name, _git("show", f"HEAD:{name}"), lines, known)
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
