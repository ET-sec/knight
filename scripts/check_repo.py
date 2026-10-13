"""Repository checks that run on every pull request.

Each check prints the file and line it objects to. Exit code is non-zero if
any check fails. Run locally with: python scripts/check_repo.py

After `npm run diagrams`, record what was rendered with:
python scripts/check_repo.py --record-renders
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCS = [p for p in ROOT.rglob("*.md") if "node_modules" not in p.parts]
DIAGRAMS = ROOT / "docs/diagrams"
RENDERED = DIAGRAMS / ".rendered.json"
SCHEMA = ROOT / "schemas/scope.schema.json"
EXAMPLE_SCOPES = sorted((ROOT / "examples/scope").glob("*.yaml"))
WINDOW_WARN_DAYS = 60

# Writing rules for every Markdown file.
DASHES = re.compile("[\u2013\u2014]")
BANNED = re.compile(
    r"\b(robust|seamless(ly)?|leverag(e|es|ed|ing)|cutting[- ]edge|game[- ]changer|"
    r"delve|supercharge|best[- ]in[- ]class|world[- ]class)\b",
    re.IGNORECASE,
)
# Claims Knight may never make (docs/standards.md): a regime name next to a
# word that asserts conformance, in either order.
REGIMES = (
    r"(PCI(?: DSS)?|HIPAA|FedRAMP|SOC ?2(?: Type I{1,2})?|ISO ?27001|DORA|CMMC|"
    r"FIPS(?: 140-[23])?|NIST(?: SP)?(?: ?[0-9][0-9-]*)?)"
)
CLAIMS = re.compile(
    rf"\b{REGIMES}(?:-| )(compliant|compliance|certified|certification|approved|ready|validated|conformant|attested)\b"
    rf"|\b(compliant|certified|approved|validated|conformant) (with|for|under|by) {REGIMES}\b",
    re.IGNORECASE,
)
LINK = re.compile(r"\]\(([^)#\s]+)(#[^)]*)?\)")
TEST_COUNT = re.compile(r"\b(\d+) (?:policy )?tests\b")
USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
# Files allowed to quote banned phrases, because they define or police them.
EXEMPT = {"docs/standards.md"}


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


def prose_lines(path: Path):
    """Yield (line number, text) outside fenced code blocks."""
    in_code = False
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if not in_code:
            yield n, line


def check_writing(errors: list[str]) -> None:
    for path in DOCS:
        if rel(path) in EXEMPT:
            continue
        for n, line in prose_lines(path):
            if DASHES.search(line):
                errors.append(f"{rel(path)}:{n}: em or en dash")
            prose = re.sub(r"https?://\S+", "", line)
            if m := BANNED.search(prose):
                errors.append(f"{rel(path)}:{n}: banned word '{m.group(0)}'")
            if m := CLAIMS.search(prose):
                errors.append(f"{rel(path)}:{n}: compliance claim '{m.group(0)}'")
    # Diagram sources carry visible text too.
    for path in sorted((DIAGRAMS / "src").glob("*.html")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            text = html.unescape(re.sub(r"<[^>]+>", " ", line))
            if DASHES.search(text):
                errors.append(f"{rel(path)}:{n}: em or en dash")
            if m := CLAIMS.search(text):
                errors.append(f"{rel(path)}:{n}: compliance claim '{m.group(0)}'")


def check_links(errors: list[str]) -> None:
    for path in DOCS:
        for n, line in prose_lines(path):
            for target, _ in LINK.findall(line):
                if re.match(r"^[a-z]+:", target):
                    continue
                if not (path.parent / target).resolve().exists():
                    errors.append(f"{rel(path)}:{n}: broken link '{target}'")


def check_test_counts(errors: list[str]) -> None:
    """A test count written in the README or roadmap must match the tests."""
    actual = sum(
        len(re.findall(r"^test_", p.read_text(encoding="utf-8"), re.MULTILINE))
        for p in (ROOT / "policy").glob("*_test.rego")
    )
    for name in ("README.md", "docs/roadmap.md"):
        path = ROOT / name
        if not path.exists():
            continue
        for n, line in prose_lines(path):
            for m in TEST_COUNT.finditer(line):
                if int(m.group(1)) != actual:
                    errors.append(f"{name}:{n}: says {m.group(1)} tests, policy/ has {actual}")


def check_catalog(errors: list[str], warnings: list[str], strict: bool) -> None:
    data = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text())["catalog"]
    every = data["review_every_days"]
    today = dt.date.today()
    required = {"lanes", "class", "status", "license", "upstream", "last_reviewed"}
    classes = {"recon", "scan", "analyze", "verify", "exploit", "capture"}
    statuses = {"current", "deprecated", "proposed", "retired"}
    tool_docs = " ".join(p.read_text(encoding="utf-8").lower() for p in (ROOT / "docs/tools").glob("*.md"))
    lanes: set[str] = set()
    for name, t in data["tools"].items():
        missing = required - t.keys()
        if missing:
            errors.append(f"catalog: {name} missing {sorted(missing)}")
            continue
        lanes.update(t["lanes"])
        if t["class"] not in classes:
            errors.append(f"catalog: {name} has unknown class {t['class']}")
        for profile, cls in (t.get("profiles") or {}).items():
            if cls not in classes:
                errors.append(f"catalog: {name} profile {profile} has unknown class {cls}")
        if t["status"] not in statuses:
            errors.append(f"catalog: {name} has unknown status {t['status']}")
        age = (today - t["last_reviewed"]).days
        if age > every:
            msg = f"catalog: {name} last reviewed {age} days ago (limit {every})"
            (errors if strict else warnings).append(msg)
        if tool_docs and name.replace("_", " ") not in tool_docs and name not in tool_docs:
            warnings.append(f"catalog: {name} is not described in docs/tools/")
    check_lane_index(errors, lanes)


def check_lane_index(errors: list[str], lanes: set[str]) -> None:
    """Lane names in the docs/tools/README.md index match the catalog."""
    path = ROOT / "docs/tools/README.md"
    if not path.exists():
        return
    seen: set[str] = set()
    in_index = False
    for n, line in prose_lines(path):
        if line.startswith("## "):
            in_index = line.strip() == "## Index"
            continue
        if not in_index or not line.startswith("|"):
            continue
        cell = line.split("|")[1].strip()
        if cell in {"Lane", ""} or set(cell) <= {"-", ":"}:
            continue
        for lane in re.split(r"\s+and\s+|,\s*", cell):
            lane = lane.strip("` ")
            seen.add(lane)
            if lane not in lanes:
                errors.append(f"docs/tools/README.md:{n}: lane '{lane}' is not in catalog/tools.yaml")
    for lane in sorted(lanes - seen):
        errors.append(f"docs/tools/README.md: catalog lane '{lane}' is missing from the index table")


# --- diagrams --------------------------------------------------------------


def diagram_sources() -> dict[str, str]:
    src = DIAGRAMS / "src"
    files = sorted(src.glob("*.html")) + sorted(src.glob("*.css"))
    return {rel(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def record_renders() -> None:
    sources = diagram_sources()
    RENDERED.write_text(json.dumps({"sources": sources}, indent=2) + "\n", encoding="utf-8")
    print(f"recorded {len(sources)} diagram sources in {rel(RENDERED)}")


def check_diagrams(errors: list[str], warnings: list[str]) -> None:
    current = diagram_sources()
    if not RENDERED.exists():
        warnings.append(
            f"diagrams: {rel(RENDERED)} does not exist yet, so renders cannot be compared with their sources; "
            "run npm run diagrams, then python scripts/check_repo.py --record-renders"
        )
    else:
        recorded = json.loads(RENDERED.read_text(encoding="utf-8")).get("sources", {})
        for path, digest in current.items():
            if recorded.get(path) != digest:
                errors.append(f"diagrams: {path} changed since the last render (npm run diagrams, then --record-renders)")
        for path in sorted(set(recorded) - set(current)):
            errors.append(f"diagrams: {path} was rendered but no longer exists; re-render")
    check_lane_views(errors)


def check_lane_views(errors: list[str]) -> None:
    """The lane view sources equal what scripts/make_lane_views.py writes."""
    generator = ROOT / "scripts/make_lane_views.py"
    if not generator.exists():
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scripts").mkdir()
        (root / "docs/diagrams/src").mkdir(parents=True)
        copy = root / "scripts" / generator.name
        copy.write_bytes(generator.read_bytes())
        run = subprocess.run([sys.executable, str(copy)], capture_output=True, text=True)
        if run.returncode != 0:
            errors.append(f"diagrams: scripts/make_lane_views.py failed: {run.stderr.strip()[-200:]}")
            return
        for out in sorted((root / "docs/diagrams/src").glob("*.html")):
            mine = DIAGRAMS / "src" / out.name
            if not mine.exists() or mine.read_bytes() != out.read_bytes():
                errors.append(f"diagrams: src/{out.name} differs from scripts/make_lane_views.py output; run it")


# --- scope files -----------------------------------------------------------


def validate(value, schema: dict, root: dict, where: str, errors: list[str]) -> None:
    """Checks the subset of JSON Schema used by schemas/scope.schema.json."""
    if "$ref" in schema:
        target = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            target = target[part]
        validate(value, target, root, where, errors)
    for sub in schema.get("allOf", []):
        validate(value, sub, root, where, errors)
    if "if" in schema:
        probe: list[str] = []
        validate(value, schema["if"], root, where, probe)
        if not probe and "then" in schema:
            validate(value, schema["then"], root, where, errors)
    kinds = {
        "object": dict,
        "array": list,
        "string": str,
        "boolean": bool,
        "integer": int,
        "number": (int, float),
    }
    if "type" in schema:
        want = schema["type"]
        ok = isinstance(value, kinds[want]) and not (want in {"integer", "number"} and isinstance(value, bool))
        if not ok:
            errors.append(f"{where}: expected {want}, found {type(value).__name__}")
            return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{where}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{where}: must not be empty")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{where}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{where}: above {schema['maximum']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{where}: needs at least {schema['minItems']} item(s)")
        if "items" in schema:
            for i, item in enumerate(value):
                validate(item, schema["items"], root, f"{where}[{i}]", errors)
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{where}: missing required field '{key}'")
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                validate(item, props[key], root, f"{where}.{key}", errors)
            elif extra is False:
                errors.append(f"{where}: unknown field '{key}'")
            elif isinstance(extra, dict):
                validate(item, extra, root, f"{where}.{key}", errors)


def parse_time(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def check_scopes(errors: list[str], warnings: list[str], strict: bool) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc)
    for path in EXAMPLE_SCOPES:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        problems: list[str] = []
        validate(doc, schema, schema, rel(path), problems)
        errors.extend(problems)
        if problems:
            continue
        scope = doc["scope"]
        if "signature_verified" in scope["authorization"]:
            errors.append(f"{rel(path)}: authorization.signature_verified is set by the harness; leave it out of scope files")
        start, end = parse_time(scope["window"]["start"]), parse_time(scope["window"]["end"])
        if end <= start:
            errors.append(f"{rel(path)}: window ends before it starts")
        if end < now:
            msg = f"{rel(path)}: window ended on {scope['window']['end']}; the gate refuses every call against it"
            (errors if strict else warnings).append(msg)
        elif (end - now).days < WINDOW_WARN_DAYS:
            warnings.append(f"{rel(path)}: window ends in {(end - now).days} days ({scope['window']['end']}); extend it")


# --- workflows -------------------------------------------------------------


def check_workflows(errors: list[str]) -> None:
    """Every action a workflow uses is pinned to a full commit SHA."""
    for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = USES.match(line)
            if not m or m.group(1).startswith("./"):
                continue
            if not re.search(r"@[0-9a-f]{40}$", m.group(1)):
                errors.append(f"{rel(path)}:{n}: '{m.group(1)}' is not pinned to a commit SHA")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--strict-freshness",
        action="store_true",
        help="fail on tools past their review date and on example scopes whose window has ended",
    )
    ap.add_argument("--record-renders", action="store_true", help="record diagram source hashes after npm run diagrams")
    args = ap.parse_args()
    if args.record_renders:
        record_renders()
        return 0
    errors: list[str] = []
    warnings: list[str] = []
    check_writing(errors)
    check_links(errors)
    check_test_counts(errors)
    check_catalog(errors, warnings, args.strict_freshness)
    check_diagrams(errors, warnings)
    check_scopes(errors, warnings, args.strict_freshness)
    check_workflows(errors)
    for w in warnings:
        print("warning:", w)
    for e in errors:
        print("error:", e)
    print(f"{len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
