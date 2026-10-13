"""Repository checks that run on every pull request.

Each check prints the file and line it objects to. Exit code is non-zero if
any check fails. Run locally with: python scripts/check_repo.py
"""
from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCS = [p for p in ROOT.rglob("*.md") if "node_modules" not in p.parts]

# Writing rules for every Markdown file.
DASHES = re.compile("[–—]")
BANNED = re.compile(
    r"\b(robust|seamless(ly)?|leverag(e|es|ed|ing)|cutting[- ]edge|game[- ]changer|"
    r"delve|supercharge|best[- ]in[- ]class|world[- ]class)\b",
    re.IGNORECASE,
)
# Claims Knight may never make (docs/standards.md).
CLAIMS = re.compile(
    r"\b(PCI|HIPAA|FedRAMP|SOC ?2|ISO ?27001|DORA)[- ](compliant|certified|approved|ready)\b",
    re.IGNORECASE,
)
LINK = re.compile(r"\]\(([^)#\s]+)(#[^)]*)?\)")
# Files allowed to quote banned phrases, because they define or police them.
EXEMPT = {"docs/standards.md"}


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


def check_writing(errors: list[str]) -> None:
    for path in DOCS:
        if rel(path) in EXEMPT:
            continue
        in_code = False
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("```"):
                in_code = not in_code
            if in_code:
                continue
            if DASHES.search(line):
                errors.append(f"{rel(path)}:{n}: em or en dash")
            prose = re.sub(r"https?://\S+", "", line)
            if m := BANNED.search(prose):
                errors.append(f"{rel(path)}:{n}: banned word '{m.group(0)}'")
            if m := CLAIMS.search(prose):
                errors.append(f"{rel(path)}:{n}: compliance claim '{m.group(0)}'")


def check_links(errors: list[str]) -> None:
    for path in DOCS:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for target, _ in LINK.findall(line):
                if re.match(r"^[a-z]+:", target):
                    continue
                if not (path.parent / target).resolve().exists():
                    errors.append(f"{rel(path)}:{n}: broken link '{target}'")


def check_catalog(errors: list[str], warnings: list[str], strict: bool) -> None:
    data = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text())["catalog"]
    every = data["review_every_days"]
    today = dt.date.today()
    required = {"lanes", "class", "status", "license", "upstream", "last_reviewed"}
    classes = {"recon", "scan", "analyze", "verify", "exploit", "capture"}
    statuses = {"current", "deprecated", "proposed", "retired"}
    tool_docs = " ".join(p.read_text(encoding="utf-8").lower() for p in (ROOT / "docs/tools").glob("*.md"))
    for name, t in data["tools"].items():
        missing = required - t.keys()
        if missing:
            errors.append(f"catalog: {name} missing {sorted(missing)}")
            continue
        if t["class"] not in classes:
            errors.append(f"catalog: {name} has unknown class {t['class']}")
        if t["status"] not in statuses:
            errors.append(f"catalog: {name} has unknown status {t['status']}")
        age = (today - t["last_reviewed"]).days
        if age > every:
            msg = f"catalog: {name} last reviewed {age} days ago (limit {every})"
            (errors if strict else warnings).append(msg)
        if tool_docs and name.replace("_", " ") not in tool_docs and name not in tool_docs:
            warnings.append(f"catalog: {name} is not described in docs/tools/")


def check_diagrams(errors: list[str]) -> None:
    src = ROOT / "docs/diagrams/src"
    for html in src.glob("*.html"):
        png = ROOT / "docs/diagrams" / (html.stem + ".png")
        if not png.exists() or png.stat().st_mtime < html.stat().st_mtime - 1:
            errors.append(f"diagrams: {html.name} changed without re-rendering (npm run diagrams)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict-freshness", action="store_true", help="fail on tools past their review date")
    args = ap.parse_args()
    errors: list[str] = []
    warnings: list[str] = []
    check_writing(errors)
    check_links(errors)
    check_catalog(errors, warnings, args.strict_freshness)
    check_diagrams(errors)
    for w in warnings:
        print("warning:", w)
    for e in errors:
        print("error:", e)
    print(f"{len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
