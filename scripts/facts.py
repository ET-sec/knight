"""Keep every repeated fact in the docs equal to the one place it lives.

config/facts.yaml names each fact and where its value really lives: a constant in
code, a key in a YAML or TOML file, a pattern in a file, or a count taken from
the repository. A copy of the value in the docs carries an invisible marker
right after it:

    Approvals expire after 10<!--fact:approval_ttl_default--> minutes.

python scripts/facts.py --check   fail on a marked copy that disagrees with its
                                  source, a marker naming no fact, a code copy
                                  that disagrees, or an unmarked copy that a
                                  fact's `untagged` pattern finds
python scripts/facts.py --write   rewrite every marked copy and the index in
                                  docs/maintenance.md from the sources
python scripts/facts.py --tag     add a marker after every unmarked copy the
                                  `untagged` patterns find; it changes no value
python scripts/facts.py --list    print each fact, its value and its source
python scripts/facts.py --ruleset compare the ci.yml jobs with the required
                                  checks of the protect-main ruleset on GitHub
                                  (needs gh; the ruleset lives outside the repo);
                                  the jobs the policy job needs are not required
                                  checks, since policy fails unless each passed,
                                  or on a pull request, where each skips until
                                  the debut, unless every one was skipped

scripts/check_repo.py runs the check on every pull request and commit.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import tracked  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "config/facts.yaml"
INDEX_FILE = ROOT / "docs/maintenance.md"
INDEX_START = "<!-- facts:index:start -->"
INDEX_END = "<!-- facts:index:end -->"
MARKER = re.compile(r"<!--fact:([a-z0-9_]+)-->")
# Anything that looks like a marker. One not written exactly as MARKER is refused.
LOOSE = re.compile(r"<!--\s*fact\s*:.*?-->", re.IGNORECASE | re.DOTALL)
FENCE = re.compile(r"[ ]{0,3}(```|~~~)")
# Prose that may carry markers: every Markdown file and picture source git
# tracks. Dated history keeps the values that were true at the time: the
# research reports, the lessons log and the decision records.
SKIP_PARTS = {"research", "decisions", "node_modules"}
SKIP_FILES = {"docs/lessons.md"}
# The rendered report goldens: the report renderer writes them and the golden tests hold their bytes, so they carry no
# markers. They are scanned like every other file, but a copy a fact's `untagged` pattern finds in one is checked by
# value against the fact instead of refused for lacking a marker, a marker in one is refused, and --write and --tag
# change nothing in it (owner, option G).
RENDERED = "tests/fixtures/report/golden-*.md"

WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
         "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen",
         "nineteen", "twenty"]
# The text right before a marker that holds the value, by format.
VALUE_BEFORE = {
    "number": re.compile(r"(?<![\d,.])((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)$"),
    "word": re.compile(r"(?<![A-Za-z0-9])([A-Za-z]+|\d+)$"),
    "version": re.compile(r"(?<![0-9.+-])(\d(?:[0-9A-Za-z.+-]*[0-9A-Za-z])?)$"),
}


class FactError(Exception):
    pass


class _OneKeyLoader(yaml.SafeLoader):
    """yaml.SafeLoader that refuses a key given twice in one mapping, where SafeLoader keeps the last value."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                twice = key in seen
            except TypeError:  # an unhashable key; SafeLoader refuses it below
                continue
            if twice:
                raise FactError(f"{self.name}: line {key_node.start_mark.line + 1}: the key {key} is given twice in one"
                                " mapping; GitHub and these checks could read different values, so each key appears once")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_yaml(text: str, name: str):
    """yaml.safe_load, refusing a key given twice: a workflow read by the last value of a repeated key could hold
    another job than the one GitHub runs. FactError names the file and line."""
    loader = _OneKeyLoader(text)
    loader.name = name
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


CI_FILE = ".github/workflows/ci.yml"
GITHUB = ".github/"
# The workflow GitHub runs from main on every pull request, and the check it reports (scripts/audit_workflows.py, CI
# from main, F1b). scripts/check_repo.py GUARD_WORKFLOW holds the file byte for byte.
GUARD = "workflow-guard"
GUARD_FILE = ".github/workflows/workflow-guard.yml"


class Tree:
    """The files the workflow rules read: the names they take as tracked, and where each one lies.

    Tree(ROOT) is the repository: every name git tracks, listed again on each call (scripts/tracked.py). With
    `github`, a .github folder kept apart from `root`, such as a pull request's, its files stand in for the tracked
    .github ones and every other name is read from `root` as git tracks it there (scripts/audit_workflows.py).
    """

    def __init__(self, root: Path, github: Path | None = None) -> None:
        self.root = Path(root)
        apart = github is not None and Path(github).resolve() != (self.root / GITHUB).resolve()
        self.github = Path(github) if github is not None and apart else None

    def names(self) -> tuple[str, ...]:
        names = tracked.files(self.root)
        if self.github is None:
            return names
        return tuple(sorted([n for n in names if not n.startswith(GITHUB)] + github_files(self.github)))

    def path(self, name: str) -> Path:
        if self.github is not None and name.startswith(GITHUB):
            return self.github / name.removeprefix(GITHUB)
        return self.root / name

    def read(self, name: str) -> str:
        return self.path(name).read_text(encoding="utf-8")


class Folder(Tree):
    """A folder of plain files that stands for a whole tree, such as the files of a pull request's merge commit that
    scripts/audit_workflows.py wrote out: every file in it is a name, and a symbolic link stops the listing."""

    def names(self) -> tuple[str, ...]:
        return tuple(github_files(self.root, ""))


def github_files(folder: Path, prefix: str = GITHUB) -> list[str]:
    """Every file under `folder`, named as it would be under `prefix`, by default .github/, sorted.

    A symbolic link is refused, to a file or a folder alike: the audit would read what it points at, which may lie
    outside the folder, and tracked.files counts a link only when it points at another tracked file."""
    found = []
    for top, dirs, files in os.walk(folder, followlinks=False):
        for name in sorted(dirs) + sorted(files):
            path = Path(top, name)
            at = prefix + path.relative_to(folder).as_posix()
            if path.is_symlink():
                raise FactError(f"{at}: a symbolic link; the workflow audit reads only regular files")
            if name in files:
                found.append(at)
    return sorted(found)


def load_ci() -> dict:
    return load_yaml((ROOT / CI_FILE).read_text(encoding="utf-8"), CI_FILE)


def prose_files() -> list[Path]:
    """Markdown files and picture sources under docs/ that git tracks; a new one is read once it is staged."""
    files = []
    for n in tracked.files(ROOT):
        if SKIP_PARTS & set(Path(n).parts) or n in SKIP_FILES or not (ROOT / n).is_file():
            continue
        if n.endswith(".md") or (n.startswith("docs/") and n.endswith(".html")):
            files.append(ROOT / n)
    return files


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


def rendered(where: str) -> bool:
    """True for a rendered report golden: a file directly in RENDERED's folder whose name RENDERED's pattern matches."""
    folder, _, name = where.rpartition("/")
    want_folder, _, want_name = RENDERED.rpartition("/")
    return folder == want_folder and fnmatch.fnmatchcase(name, want_name)


# ---------------------------------------------------------------- sources

def _literal(node: ast.AST, file: str, name: str):
    """Evaluate the small set of expressions constants are written in."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str)):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Add, ast.Sub)):
        a, b = _literal(node.left, file, name), _literal(node.right, file, name)
        return a * b if isinstance(node.op, ast.Mult) else a + b if isinstance(node.op, ast.Add) else a - b
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id == "Decimal" and len(node.args) == 1:
            return _literal(node.args[0], file, name)
        if node.func.id == "timedelta" and not node.args and len(node.keywords) == 1:
            kw = node.keywords[0]
            per = {"seconds": 1 / 60, "minutes": 1, "hours": 60}
            if kw.arg in per:
                return _literal(kw.value, file, name) * per[kw.arg]  # minutes
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_literal(e, file, name) for e in node.elts]
    if isinstance(node, ast.Dict) and None not in node.keys:
        return {_literal(k, file, name): _literal(v, file, name) for k, v in zip(node.keys, node.values, strict=True)}
    raise FactError(f"{file}: {name} is not a constant facts.py can read")


def python_constant(file: str, name: str, root: Path | None = None, tree: Tree | None = None):
    """The module-level constant `name` in `file`, read without importing it from `tree`, else relative to `root`
    (default this repository)."""
    text = tree.read(file) if tree is not None else ((root or ROOT) / file).read_text(encoding="utf-8")
    found = []
    for node in ast.parse(text).body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        found += [node.value for t in targets if isinstance(t, ast.Name) and t.id == name and node.value is not None]
    if not found:
        raise FactError(f"{file}: no module-level constant {name}")
    if len(found) > 1:
        raise FactError(f"{file}: {name} is assigned more than once")
    return _literal(found[0], file, name)


def walk(data, path: str, file: str):
    """The value at a dotted path. A `*` part takes every entry of a list or mapping, each of which must
    hold the rest of the path, and all of which must agree."""
    parts = path.split(".")
    for i, part in enumerate(parts):
        if part == "*":
            entries = data if isinstance(data, list) else list(data.values()) if isinstance(data, dict) else []
            rest = ".".join(parts[i + 1:])
            if not entries:
                raise FactError(f"{file}: no key {path}")
            try:
                values = [walk(e, rest, file) if rest else e for e in entries]
            except FactError:
                raise FactError(f"{file}: no key {path}") from None
            distinct = {json.dumps(v, sort_keys=True) for v in values}
            if len(distinct) > 1:
                # Sorted as JSON text, so values of different types (7 and "7") are listed, not compared.
                raise FactError(f"{file}: {path} finds different values [{', '.join(sorted(distinct))}]")
            return values[0]
        if isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        elif isinstance(data, dict) and part in data:
            data = data[part]
        else:
            raise FactError(f"{file}: no key {path}")
    return data


def count(what: str):
    if what == "policy_tests":
        return sum(len(re.findall(r"^test_", p.read_text(encoding="utf-8"), re.MULTILINE))
                   for p in (ROOT / n for n in tracked.matching(ROOT, "policy/*_test.rego")))
    if what == "required_ci_jobs":
        return len(required_jobs(load_ci()))
    if what == "profiles":
        return len(tracked.matching(ROOT, "profiles/*/*.yaml"))
    if what == "trust_root_tools":
        return len(yaml.safe_load((ROOT / "config/supply/trust.yaml").read_text(encoding="utf-8"))["rows"])
    catalog = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8"))["catalog"]
    tools = catalog["tools"]
    if what == "catalog_tools":
        return len(tools)
    if what == "catalog_grandfathered":
        return sum(1 for t in tools.values() if t.get("grandfathered") is not None)
    if what == "catalog_lanes":
        return len({lane for t in tools.values() for lane in t["lanes"]})
    if what.startswith("catalog_status:"):
        return sum(1 for t in tools.values() if t["status"] == what.split(":", 1)[1])
    if what.startswith("catalog_origin:"):
        return sum(1 for t in tools.values() if t.get("origin") == what.split(":", 1)[1])
    raise FactError(f"unknown count {what}")


def read_source(src: dict):
    if "python" in src:
        value = python_constant(src["python"], src["name"])
        if src.get("len"):
            if not isinstance(value, (list, dict, str)):
                raise FactError(f"{src['python']}: {src['name']} has no length")
            value = len(value)
    elif "yaml" in src:
        value = walk(yaml.safe_load((ROOT / src["yaml"]).read_text(encoding="utf-8")), src["path"], src["yaml"])
    elif "toml" in src:
        value = walk(tomllib.loads((ROOT / src["toml"]).read_text(encoding="utf-8")), src["path"], src["toml"])
    elif "regex" in src:
        text = (ROOT / src["file"]).read_text(encoding="utf-8")
        found = re.findall(src["regex"], text, re.MULTILINE)
        if not found:
            raise FactError(f"{src['file']}: pattern {src['regex']!r} matches nothing")
        if len(set(found)) > 1:
            raise FactError(f"{src['file']}: pattern {src['regex']!r} finds different values {sorted(set(found))}")
        value = int(found[0]) if found[0].isdigit() else found[0]
    elif "count" in src:
        value = count(src["count"])
    else:
        raise FactError(f"source {src} names no kind")
    scale = src.get("divide_by")
    if scale:
        try:
            value = value / scale
        except TypeError as exc:
            raise FactError(f"{describe(src)} holds {value!r}, which cannot be divided by {scale}") from exc
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return value


def describe(src: dict) -> str:
    if "python" in src:
        return f"`{src['python']}` `{src['name']}`"
    if "yaml" in src or "toml" in src:
        return f"`{src.get('yaml') or src.get('toml')}` `{src['path']}`"
    if "regex" in src:
        return f"`{src['file']}`"
    return f"count of {src['count']}"


# ---------------------------------------------------------------- facts

def load(errors: list[str]) -> dict[str, dict]:
    """Every fact whose source reads cleanly; a fact that does not is an error."""
    facts = {}
    for name, f in yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))["facts"].items():
        if not re.fullmatch(r"[a-z0-9_]+", name):
            errors.append(f"config/facts.yaml: bad fact name {name!r}")
            continue
        f.setdefault("format", "number")
        if f["format"] not in VALUE_BEFORE:
            errors.append(f"config/facts.yaml: {name}: unknown format {f['format']}")
            continue
        try:
            f["value"] = read_source(f["source"])
        except FactError as e:
            errors.append(str(e))
            continue
        except TypeError as e:  # a source of a shape the registry did not expect is a finding, never a crash
            errors.append(f"config/facts.yaml: {name}: {e}")
            continue
        facts[name] = f
    return facts


def render(fact: dict, current: str | None = None) -> str:
    v = fact["value"]
    if fact["format"] == "word" and isinstance(v, int) and 0 <= v < len(WORDS) and not (current or "a")[:1].isdigit():
        return WORDS[v].capitalize() if current and current[:1].isupper() else WORDS[v]
    if fact["format"] == "number" and isinstance(v, int) and current and "," in current:
        return f"{v:,}"
    return str(v)  # past twenty a word fact is written in digits


def same(fact: dict, written: str) -> bool:
    if fact["format"] == "word":
        return written.lower() == render(fact, written).lower()
    if fact["format"] == "number":
        return written.replace(",", "") == str(fact["value"])
    return written == str(fact["value"])


def prose_mask(text: str) -> list[bool]:
    """True for every character outside fenced code blocks (``` or ~~~)."""
    mask: list[bool] = []
    fence = None
    for line in text.splitlines(keepends=True):
        m = FENCE.match(line)
        if m and (fence is None or m.group(1) == fence):
            fence = None if fence else m.group(1)
            mask += [False] * len(line)
            continue
        mask += [fence is None] * len(line)
    return mask


def in_inline_code(text: str, i: int) -> bool:
    return text.count("`", text.rfind("\n", 0, i) + 1, i) % 2 == 1


def in_html_tag(text: str, i: int) -> bool:
    return text.rfind("<", 0, i) > text.rfind(">", 0, i)


def strip_markers(text: str) -> tuple[str, list[int]]:
    """The text without markers, and for each kept character its index in text."""
    kept, where, last = [], [], 0
    for m in MARKER.finditer(text):
        kept.append(text[last:m.start()])
        where += range(last, m.start())
        last = m.end()
    kept.append(text[last:])
    where += range(last, len(text))
    return "".join(kept), where


def scan(facts: dict, path: Path, errors: list[str], fix: bool, tag: bool) -> str:
    text = path.read_text(encoding="utf-8")
    where = rel(path)
    line_of = lambda i: text.count("\n", 0, i) + 1  # noqa: E731
    mask = prose_mask(text)
    edits: list[tuple[int, int, str]] = []
    golden = rendered(where)
    for m in LOOSE.finditer(text):
        if not MARKER.fullmatch(m.group(0)):
            errors.append(f"{where}:{line_of(m.start())}: malformed marker {m.group(0)!r}; write <!--fact:name-->")
    for m in MARKER.finditer(text):
        name, at = m.group(1), f"{where}:{line_of(m.start())}"
        if golden:  # the renderer writes no marker, so one here was put in by hand; --write never rewrites past it
            errors.append(f"{at}: marker {name} sits in a rendered report golden, which the renderer writes with no marker")
            continue
        if name not in facts:
            errors.append(f"{at}: marker names no fact: {name}")
            continue
        if not mask[m.start()]:
            errors.append(f"{at}: marker {name} sits inside a fenced code block, where it shows")
            continue
        if in_inline_code(text, m.start()) or in_html_tag(text, m.start()):
            errors.append(f"{at}: marker {name} sits inside inline code or an HTML tag, where it shows")
            continue
        fact = facts[name]
        before = VALUE_BEFORE[fact["format"]].search(text, 0, m.start())
        if not before:
            errors.append(f"{at}: marker {name} has no {fact['format']} right before it")
            continue
        written = before.group(1)
        if not same(fact, written):
            if fix and not tag:
                edits.append((before.start(), before.end(), render(fact, written)))
            else:
                errors.append(f"{at}: says {written} for {name}, {describe(fact['source'])} holds {render(fact, written)}")
    # Unmarked copies: patterns run on the text with markers taken out, so a
    # marker can neither hide a copy nor stop a pattern from matching.
    plain, index = strip_markers(text)
    found: dict[int, set[str]] = {}
    for name, fact in facts.items():
        for pattern in fact.get("untagged", []):
            for m in re.finditer(pattern, plain, re.IGNORECASE | re.MULTILINE):
                if m.start(1) < 0 or m.end(1) == m.start(1):
                    continue
                vend = index[m.end(1) - 1] + 1
                if not mask[vend - 1] or in_inline_code(text, vend):
                    continue
                if golden:  # a rendered golden's copy is checked by value; nothing marks or rewrites it
                    if not same(fact, m.group(1)):
                        errors.append(f"{where}:{line_of(vend)}: says {m.group(1)} for {name}, "
                                      f"{describe(fact['source'])} holds {render(fact, m.group(1))}")
                    continue
                found.setdefault(vend, set()).add(name)
                after = MARKER.match(text, vend)
                if after and after.group(1) != name:
                    errors.append(f"{where}:{line_of(vend)}: marked {after.group(1)}, but this is a copy of {name} ('{m.group(0)}')")
                elif not after and not tag:
                    errors.append(f"{where}:{line_of(vend)}: unmarked copy of {name} ('{m.group(0)}'); "
                                  f"add <!--fact:{name}--> after the value")
    if tag:
        for vend, names in found.items():
            if MARKER.match(text, vend):
                continue
            if len(names) > 1:
                errors.append(f"{where}:{line_of(vend)}: patterns of {', '.join(sorted(names))} all match here; narrow them")
                continue
            edits.append((vend, vend, f"<!--fact:{names.pop()}-->"))
    if not edits:
        return text
    out, last = [], 0
    for s, e, new in sorted(set(edits)):
        out += [text[last:s], new]
        last = e
    out.append(text[last:])
    return "".join(out)


def check_copies(facts: dict, errors: list[str]) -> None:
    """Code and config that must hold the same value as the source."""
    for name, fact in facts.items():
        for src in fact.get("copies", []):
            try:
                v = read_source(src)
            except (FactError, TypeError) as e:
                errors.append(f"{name}: {e}")
                continue
            if not same(fact, str(v)):
                errors.append(f"{name}: {describe(src)} holds {v}, {describe(fact['source'])} holds {fact['value']}")


def index_table(facts: dict) -> str:
    rows = ["| Fact | Value | Lives in |", "|---|---|---|"]
    rows += [f"| `{name}` | {render(fact)} | {describe(fact['source'])} |" for name, fact in facts.items()]
    return "\n".join(rows)


def check_index(facts: dict, errors: list[str], fix: bool) -> None:
    text = INDEX_FILE.read_text(encoding="utf-8")
    if INDEX_START not in text or INDEX_END not in text:
        errors.append(f"{rel(INDEX_FILE)}: the facts index markers are missing")
        return
    head, rest = text.split(INDEX_START, 1)
    body, tail = rest.split(INDEX_END, 1)
    want = "\n" + index_table(facts) + "\n"
    if body != want:
        if fix:
            INDEX_FILE.write_text(head + INDEX_START + want + INDEX_END + tail, encoding="utf-8")
        else:
            errors.append(f"{rel(INDEX_FILE)}: the facts index is out of date; run python scripts/facts.py --write")


def run(fix: bool = False, tag: bool = False) -> list[str]:
    """--check (default), --write (fix) or --tag. --tag only adds markers; a
    marked copy that then disagrees is reported for a person to look at."""
    errors: list[str] = []
    facts = load(errors)
    for path in prose_files():
        new = scan(facts, path, errors, fix, tag)
        if new != path.read_text(encoding="utf-8"):
            path.write_text(new, encoding="utf-8")
    if tag:  # report what the new markers point at, with the spots tag refused
        return [e for e in errors if "all match here" in e] + run()
    check_copies(facts, errors)
    ci = ROOT / ".github/workflows/ci.yml"
    if ci.is_file():  # the required_checks count holds only while the policy job stands for the jobs it needs
        try:
            ci_doc = load_ci()
            errors += gate_errors(ci_doc)
            errors += other_workflow_errors(ci_doc)
        except FactError as exc:
            errors.append(str(exc))
    if not errors or len(facts) == len(yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))["facts"]):
        check_index(facts, errors, fix)  # an index without the facts that failed to load would be wrong
    return errors


# The required job that stands for the unit test shards: it needs them, runs whatever they ended in, and its first
# step fails unless each ended in success and between them they ran at least the floor of tests in FLOOR_FILE. The
# jobs it needs are not required checks of their own (owner, 2026-11-04: "a final check still called policy, so your
# GitHub merge protection doesn't change"). Until the debut the shards skip on a pull request (owner, 2026-11-05, the
# Actions minutes trim), and there the first step passes only when every shard was skipped.
GATE = "policy"
GATE_STEP_NAME = "Every unit test shard this job needs passed, and between them they ran at least the floor of tests"
GATE_STEP_NAME_SKIPS = GATE_STEP_NAME + ", or on a pull request every shard was skipped"
# Two forms of the shards and this step are accepted while the shards come to run on every pull request: the one above, and the
# one where no shard has an `if` and the step wants each of them passed on every event (`shards_skip`). The workflow guard
# judges with main's copy, so this widening merges first, and the change to ci.yml narrows it to the second form.
# The one place the gate step reads the event that started the run, through its own env, since a job or workflow env
# is refused. Each shard skips on that event through scripts/check_repo.py SHARD_JOB's one `if`.
GATE_EVENT_VARIABLE = "EVENT_NAME"
GATE_PULL_REQUEST = "pull_request"
GATE_PULL_REQUEST_NOTE = ("On a pull request every unit test shard is skipped: the unit tests run in the daily run on"
                          " main and on the developer's machine")
# The floor lives in its own file, read by name, and the gate step's floor line must carry the same number; the last
# commit of a merge changes both together from the whole suite's count (a single pull request leaves them alone), and
# the check prints the step it expects as the reference.
FLOOR_FILE = "scripts/ci-floor.toml"
# The names the jobs policy needs may take. result_variable maps unit-1, unit_1 and Unit-1 to one variable, so only
# these names keep one variable per shard, and the gate step reads each shard's result.
SHARD_NAME = re.compile(r"unit-[1-9][0-9]*")
# The keys the policy job may set. A container's env reaches every step, so BASH_ENV there could make the exact gate
# step exit 0; a container image, services or a matrix change where and how it runs. env, defaults and
# continue-on-error have errors of their own, and permissions are refused on every job.
GATE_KEYS = ("needs", "if", "runs-on", "timeout-minutes", "steps")
GATE_RUNNER = "ubuntu-latest"
# The workflow's token: read the repository, nothing more. A job's own permissions could widen it; checks: write
# would let a step post a passing check under any name.
WORKFLOW_PERMISSIONS = {"contents": "read"}


def gate_needs(ci: dict) -> list[str]:
    """The ids of the jobs the policy job needs, in order; none when it needs none."""
    job = (ci.get("jobs") or {}).get(GATE)
    needs = job.get("needs", []) if isinstance(job, dict) else []
    return [needs] if isinstance(needs, str) else [str(n) for n in needs]


def required_jobs(ci: dict) -> dict:
    """The ci.yml jobs that are required checks on main: every job but those the policy job needs."""
    needed = set(gate_needs(ci))
    return {jid: job for jid, job in ci["jobs"].items() if jid not in needed}


def result_variable(job_id: str) -> str:
    """The environment variable the gate step reads one needed job's result from."""
    return "RESULT_" + re.sub(r"[^A-Z0-9]", "_", job_id.upper())


def collected_variable(job_id: str) -> str:
    """The environment variable the gate step reads one needed job's count of the tests it ran from."""
    return "COLLECTED_" + result_variable(job_id).removeprefix("RESULT_")


def collected_floor(tree: Tree | None = None) -> int:
    """The fewest unit tests the shards the policy job needs may run between them, from FLOOR_FILE in `tree`, by
    default this repository.

    The file holds one key, `collected`, a whole number above 0, so a typo cannot turn the floor off."""
    try:
        text = (tree or Tree(ROOT)).read(FLOOR_FILE)
    except OSError as exc:
        raise FactError(f"{FLOOR_FILE}: missing or unreadable: {exc}") from None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise FactError(f"{FLOOR_FILE}: not TOML these checks can read: {exc}") from None
    value = data.get("collected")
    if list(data) != ["collected"] or not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise FactError(f"{FLOOR_FILE}: holds one key, collected, a whole number above 0: the fewest unit tests the"
                        f" shards the {GATE} job needs may run between them")
    return value


def shards_skip(ci: dict) -> bool:
    """Whether the shards the policy job needs are of the form that skips on a pull request: one of them has an `if`. Then every
    one must have that `if`, and the gate step its pull request branch; with no `if` on any, the step has no such branch.
    So the two forms never mix, and one shard that skips alone is refused in either."""
    jobs = ci.get("jobs") or {}
    return any(isinstance(jobs.get(j), dict) and "if" in jobs[j] for j in gate_needs(ci))


def gate_step(needs: list[str], floor: int | None = None, skips: bool = True) -> dict:
    """The one first step the policy job may have when it needs other jobs, with the floor from FLOOR_FILE unless
    one is given. Without `skips`, for shards that run on every event (`shards_skip`), it reads no event and has only the
    lines that want each shard passed and the floor met.

    With it, on a pull request, where each shard skips, the step reads only the results: each line fails it unless that job's
    result is exactly skipped, so a shard that ran and failed, was cancelled or even passed fails it, and only when
    every one was skipped does it print GATE_PULL_REQUEST_NOTE and pass. On every other event each result line fails
    the step unless that job's result is exactly success, so failure, cancelled and skipped all fail it. Each count line
    fails it unless the job published a whole number of at most nine digits with no leading zero, so an empty, signed
    or padded output, or one bash arithmetic would read as an expression, fails before the sum. The last line fails it
    when the shards ran fewer tests than the floor between them, so a module dropped from every shard, a filter in
    pytest's options or a conftest.py that deselects tests cannot pass unseen."""
    if floor is None:
        floor = collected_floor()
    run = ""
    if skips:
        run += f'if [ "${GATE_EVENT_VARIABLE}" = {GATE_PULL_REQUEST} ]; then\n'
        run += "".join(f'  test "${result_variable(j)}" = skipped || {{ echo "{j} ended ${result_variable(j)} on a pull'
                       ' request, where every unit test shard is skipped"; exit 1; }\n' for j in needs)
        run += f'  echo "{GATE_PULL_REQUEST_NOTE}"\n  exit 0\nfi\n'
    run += "".join(f'test "${result_variable(j)}" = success || {{ echo "{j} ended ${result_variable(j)}, not success"; exit 1; }}\n'
                   for j in needs)
    run += "".join(f'[[ "${collected_variable(j)}" =~ ^(0|[1-9][0-9]{{0,8}})$ ]] || {{ echo "{j} published no count of'
                   ' the tests it ran"; exit 1; }\n' for j in needs)
    run += f"total=$(({' + '.join(collected_variable(j) for j in needs)}))\n"
    run += (f'test "$total" -ge {floor} || {{ echo "the shards ran $total tests between them, fewer than the floor of'
            f' {floor} in {FLOOR_FILE}"; exit 1; }}\n')
    env = {GATE_EVENT_VARIABLE: "${{ github.event_name }}"} if skips else {}
    env.update({result_variable(j): f"${{{{ needs.{j}.result }}}}" for j in needs})
    env.update({collected_variable(j): f"${{{{ needs.{j}.outputs.collected }}}}" for j in needs})
    return {"name": GATE_STEP_NAME_SKIPS if skips else GATE_STEP_NAME, "env": env, "run": run}


def gate_errors(ci: dict, tree: Tree | None = None) -> list[str]:
    """When the policy job needs other jobs, it must run whatever they ended in and fail unless each passed.

    A job skipped because a job it needs failed reports a skipped check, and GitHub counts a skipped required check
    as passed, so without `if: always()` a failed shard would let a pull request through. The first step is held to
    `gate_step` exactly, in the form the shards have (`shards_skip`), with the floor FLOOR_FILE holds, so no line can be
    dropped, softened or skipped and the floor in ci.yml cannot drift from the file; its pull request branch, which passes only when every shard was skipped, is
    held with the rest, so a shard that ran and failed on a pull request still fails it. The policy job sets only
    GATE_KEYS and runs on
    ubuntu-latest, so no container, service or matrix runs the gate step another way, and the workflow's token stays
    contents: read, with no job setting permissions of its own. The floor is read from `tree`, by default this
    repository.
    """
    jobs = ci.get("jobs") or {}
    errors = check_name_errors(jobs)
    needs = gate_needs(ci)
    if not needs:
        return errors
    job = jobs[GATE]
    if ci.get("permissions") != WORKFLOW_PERMISSIONS:
        errors.append(f"ci.yml: the workflow's permissions are {ci.get('permissions')}; they are exactly contents: read")
    errors += [f"ci.yml: the {jid} job sets permissions; no job does, so each keeps the workflow's contents: read"
               for jid, j in jobs.items() if isinstance(j, dict) and "permissions" in j]
    errors += [f"ci.yml: the {GATE} job needs {j}; the jobs it needs are the unit test shards, named unit-1, unit-2"
              " and so on, one result variable each" for j in needs if not SHARD_NAME.fullmatch(j)]
    twice = sorted({j for j in needs if needs.count(j) > 1})
    if twice:
        errors.append(f"ci.yml: the {GATE} job needs {', '.join(twice)} more than once")
    else:
        by_variable: dict[str, list[str]] = {}
        for j in needs:
            by_variable.setdefault(result_variable(j), []).append(j)
        errors += [f"ci.yml: the {GATE} job needs {', '.join(js)}, which share the result variable {v}"
                   for v, js in by_variable.items() if len(js) > 1]
    errors += [f"ci.yml: the {GATE} job needs {j}, which is not a job in ci.yml" for j in needs
               if not isinstance(jobs.get(j), dict)]
    # Workflow and job env reach the gate step and, at the workflow level, every shard: PYTEST_ADDOPTS=--collect-only
    # runs no test, and BASH_ENV runs a file before each step. A default shell of `true {0}` runs no line at all.
    errors += [f"ci.yml: the workflow sets {key}, which reaches the {GATE} job and every shard it needs; it sets none"
               for key in ("env", "defaults") if key in ci]
    errors += [f"ci.yml: the {GATE} job sets {key}, which reaches its gate step; it sets none"
               for key in ("env", "defaults") if key in job]
    if str(job.get("if", "")).strip() not in ("always()", "${{ always() }}"):
        errors.append(f"ci.yml: the {GATE} job needs {', '.join(needs)}, so it runs with `if: always()`: without it a"
                      f" failed one skips {GATE}, and GitHub counts a skipped required check as passed")
    if "continue-on-error" in job:
        errors.append(f"ci.yml: the {GATE} job is a required check, so it has no continue-on-error")
    errors += [f"ci.yml: the {GATE} job sets {key}; it has only {', '.join(GATE_KEYS[:-1])} and {GATE_KEYS[-1]}, so"
               " nothing around its gate step changes what it runs" for key in job
               if key not in (*GATE_KEYS, "env", "defaults", "continue-on-error", "permissions")]
    if job.get("runs-on") != GATE_RUNNER:
        errors.append(f"ci.yml: the {GATE} job runs on {job.get('runs-on')}; it runs on {GATE_RUNNER}, as the shards do")
    steps = job.get("steps") or []
    try:
        skips = shards_skip(ci)
        want = gate_step(needs, collected_floor(tree), skips)
    except FactError as exc:
        return [*errors, str(exc)]
    if not steps or steps[0] != want:
        errors.append(f"ci.yml: the first step of the {GATE} job must be exactly this, so it fails unless every job it"
                      f" needs ended in success and between them they ran at least the floor of tests in {FLOOR_FILE},"
                      f"{' or on a pull request every one was skipped' if skips else ' on every event'}:"
                      f"\n{yaml.safe_dump([want], sort_keys=False, width=200)}")
    return errors


def check_name_errors(jobs: dict) -> list[str]:
    """Each ci.yml job's check has a name no other job's check has, written out with no expression.

    A required check is matched by its name, so a second job named `policy` could pass for the job that gates the
    shards. Names are compared without case, and an expression could evaluate to any name, so neither is allowed.
    other_workflow_errors holds the jobs of every other workflow to the same rule against the required names.
    """
    names = {jid: str(job.get("name", jid)) if isinstance(job, dict) else str(jid) for jid, job in jobs.items()}
    errors = [f"ci.yml: the {jid} job reports its check as {name}; each job's check takes a name of its own, written"
              " out, so no second check can answer for a required one" for jid, name in names.items()
              if isinstance(jobs[jid], dict) and "name" in jobs[jid]
              and ("${{" in name or any(other != jid and o.casefold() == name.casefold() for other, o in names.items()))]
    # The guard's check is matched by name too, and only the guard's own job, from main, reports it.
    errors += [f"ci.yml: the {jid} job reports its check as {name}, the name of the {GUARD} check, which only the"
               f" {GUARD} job of {GUARD_FILE} reports" for jid, name in names.items()
               if GUARD in (str(jid).casefold(), name.casefold())]
    return errors


def ci_check_names(ci: dict) -> set[str]:
    """The name GitHub gives each required job's check: its `name:`, else its id."""
    return {job.get("name", jid) if isinstance(job, dict) else jid for jid, job in required_jobs(ci).items()}


WORKFLOWS = ".github/workflows/*.y*ml"


# The scopes whose write access lets a token post a check run (checks) or a commit status (statuses) under any name.
CHECK_SCOPES = ("checks", "statuses")


def _write_grants(perms: object) -> list[str]:
    """What a `permissions:` value grants that could post a check: write-all, or checks or statuses at any level
    but read or none. A string other than read-all is refused too, since only read-all and write-all are valid. A key
    is matched without case, so `Checks: write` is refused like `checks: write`."""
    if isinstance(perms, dict):
        return [f"{scope}: {level}" for scope, level in perms.items()
                if str(scope).casefold() in CHECK_SCOPES and str(level) not in ("read", "none")]
    return [] if perms is None or perms == "read-all" else [str(perms)]


def other_workflow_errors(ci: dict, tree: Tree | None = None) -> list[str]:
    """No job in a workflow other than ci.yml has a required check's name as its id or its name, compared without
    case, none writes its name as an expression, no such workflow or job can write checks or statuses, and each such
    workflow sets permissions at its top.

    A required check is matched by name across every workflow a pull request starts, so a job elsewhere called policy
    could post the check that stands for the unit test shards.
    Both the id and the name count, since the id is the check's name when the name is dropped. A
    token with checks: write, statuses: write or write-all can post a check run or status under any name through the
    API, whatever its jobs are called. A workflow with no permissions key, or an
    empty one, gives each job that sets none of its own the repository's default token, which no file here shows, so
    it is refused even when every job sets its own: the next job added would not.
    ci.yml's own permissions are held by gate_errors, to exactly contents: read. In the workflows judged here the GUARD
    name is taken only by the GUARD job of GUARD_FILE. That holds for these files alone: a workflow on the head commit
    that main never judged, or an app, can still post a check under the guard's name or a required one at run time,
    and the guard's last step, scripts/guard_checks.py, fails on it. The workflows are
    those of `tree`, by default this repository.
    """
    required = {str(n).casefold() for n in ci_check_names(ci)}
    errors: list[str] = []
    tree = tree or Tree(ROOT)
    for file in tracked.match(tree.names(), WORKFLOWS):
        if file == CI_FILE:
            continue
        try:
            doc = load_yaml(tree.read(file), file)
        except FactError as exc:
            errors.append(str(exc))
            continue
        except yaml.YAMLError as exc:
            errors.append(f"{file}: not a workflow these checks can read: {exc}")
            continue
        if not isinstance(doc, dict):
            continue
        if doc.get("permissions") is None:
            errors.append(f"{file}: the workflow sets no permissions, so a job that sets none of its own runs with the"
                          " repository's default token; every workflow sets permissions at its top, as ci.yml sets"
                          " contents: read")
        writes = [("the workflow", what) for what in _write_grants(doc.get("permissions"))]
        jobs = doc.get("jobs")
        for jid, job in jobs.items() if isinstance(jobs, dict) else ():
            names = [str(jid)] + ([str(job["name"])] if isinstance(job, dict) and "name" in job else [])
            errors += [f"{file}: the {jid} job could report its check as {name}, the name of a required check in"
                       f" {CI_FILE}; outside ci.yml a job's id and name are written out and name no required check"
                       for name in names if "${{" in name or name.casefold() in required]
            if (file, str(jid)) != (GUARD_FILE, GUARD):
                errors += [f"{file}: the {jid} job could report its check as {name}, the name of the {GUARD} check,"
                           f" which only the {GUARD} job of {GUARD_FILE} reports" for name in names
                           if name.casefold() == GUARD]
            if isinstance(job, dict):
                writes += [(f"the {jid} job", what) for what in _write_grants(job.get("permissions"))]
        errors += [f"{file}: {where} grants {what}; outside ci.yml no workflow or job may write checks or statuses,"
                   " since a token that can could post a check under a required check's name" for where, what in writes]
    return errors


# The triggers that run a workflow from the default branch's copy with that branch's token, whatever the pull
# request, comment, check or status that started it brings. Only GUARD_FILE, held byte for byte, may use one, and it
# uses pull_request_target alone (ruled 2026-11-05).
MAIN_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment", "check_run", "check_suite", "status")


def triggers(doc: object) -> list[str]:
    """The events a loaded workflow runs on, as written: `on` may be one name, a list or a mapping, and an unquoted
    `on` key loads as True."""
    found: list[str] = []
    for key in (True, "on"):
        on = doc.get(key) if isinstance(doc, dict) else None
        if isinstance(on, str):
            found.append(on)
        elif isinstance(on, (list, dict)):
            found += [str(event) for event in on]
    return found


def trigger_errors(tree: Tree | None = None) -> list[str]:
    """No workflow but GUARD_FILE runs on a MAIN_TRIGGERS event (pull_request_target, workflow_run, issue_comment,
    check_run, check_suite or status), ci.yml included, matched without case.

    Each runs the workflow file of the default branch with its token, so a second one would take main's trust with
    nothing holding it byte for byte as scripts/check_repo.py holds the guard. A file these checks cannot read is
    reported by the rules that read it. The workflows are those of `tree`, by default this repository."""
    tree = tree or Tree(ROOT)
    errors: list[str] = []
    for file in tracked.match(tree.names(), WORKFLOWS):
        if file == GUARD_FILE:
            continue
        try:
            doc = load_yaml(tree.read(file), file)
        except (FactError, yaml.YAMLError, OSError, UnicodeDecodeError):
            continue
        errors += [f"{file}: runs on {event}, which runs the workflow from main with main's token; only {GUARD_FILE},"
                   " which scripts/check_repo.py holds byte for byte, runs on it" for event in triggers(doc)
                   if event.casefold() in MAIN_TRIGGERS]
    return errors


def check_ruleset() -> list[str]:
    """The required_checks fact assumes every ci.yml job is either required on main or needed by the policy job,
    which passes only when each job it needs passed. The ruleset may also require the GUARD check, which GUARD_FILE
    reports from main and no ci.yml job may."""
    try:
        ci = load_ci()
    except FactError as exc:
        return [str(exc)]
    jobs = ci_check_names(ci)
    needed = {job.get("name", jid) if isinstance(job, dict) else jid for jid, job in ci["jobs"].items()} - jobs
    out = subprocess.run(["gh", "api", "repos/{owner}/{repo}/rules/branches/main"],
                         capture_output=True, text=True, timeout=60, cwd=ROOT, check=False)
    if out.returncode:
        return [f"gh api failed: {out.stderr.strip()}"]
    required = {c["context"] for r in json.loads(out.stdout) if r["type"] == "required_status_checks"
                for c in r["parameters"]["required_status_checks"]}
    errors = gate_errors(ci) + other_workflow_errors(ci)
    errors += [f"ci.yml job {j} is neither a required check on main nor in the {GATE} job's needs" for j in sorted(jobs - required)]
    errors += [f"required check {c} is a job the {GATE} job needs, which the required_checks fact leaves out"
               for c in sorted(required & needed)]
    errors += [f"required check {c} is not a ci.yml job" for c in sorted(required - jobs - needed - {GUARD})]
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--check", "--write", "--tag", "--list", "--ruleset"):
        mode.add_argument(flag, action="store_true")
    args = ap.parse_args()
    try:
        if args.list:
            errors: list[str] = []
            for name, fact in load(errors).items():
                print(f"{name} = {render(fact)}  ({describe(fact['source'])})")
        elif args.ruleset:
            errors = check_ruleset()
        else:
            errors = run(fix=args.write, tag=args.tag)
    except tracked.TrackedError as exc:
        print(f"error: {exc}")
        return 1
    for e in errors:
        print("error:", e)
    print(f"facts: {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
