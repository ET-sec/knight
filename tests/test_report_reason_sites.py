"""Every raise in authorize.py and doh.py that quotes a value is listed, so a new one is decided before it lands.

A proof's reason is the message of one of these raises. The sanitized tier never prints
it (report.REASON: the method and REASON_WITHHELD); the full tier prints it whole, and
a value from outside Knight that a field names, such as the registry's names in
AuthorizationError.outside, is learned, so free text elsewhere that quotes it becomes
a handle. A new raise that quotes a value is therefore safe in the sanitized tier by
default; this test keeps the sites visible, so a new value is decided (a field the
report learns, or none) before it lands: it walks both modules and fails on any raise
site with a value that
tests/fixtures/report/reason-sites.json does not list as it stands, and on a listed
site that is gone. Regenerate the listing with `python tests/test_report_reason_sites.py`
after deciding, and say the decision in the commit.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("src/knight/authorize.py", "src/knight/doh.py")
LISTING = ROOT / "tests" / "fixtures" / "report" / "reason-sites.json"


class _Raises(ast.NodeVisitor):
    """Each raise whose exception is built from a formatted string, under its innermost enclosing function."""

    def __init__(self, module: str, src: str) -> None:
        self.module, self.src, self.where, self.rows = module, src, ["<module>"], []

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.where.append(node.name)
        self.generic_visit(node)
        self.where.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Raise(self, node: ast.Raise) -> None:
        if isinstance(node.exc, ast.Call):
            values = [ast.get_source_segment(self.src, sub.value) or "" for arg in node.exc.args for sub in ast.walk(arg)
                      if isinstance(sub, ast.FormattedValue)]
            if values:
                self.rows.append({"module": self.module, "function": self.where[-1],
                                  "exception": ast.get_source_segment(self.src, node.exc.func), "values": values})
        self.generic_visit(node)


def sites(root: Path = ROOT) -> list[dict[str, object]]:
    """Every raise site in MODULES under `root` that formats a value into its message: module, innermost function,
    exception and the source of each value, in order; sorted, one row per site (two equal sites are two rows)."""
    rows: list[dict[str, object]] = []
    for name in MODULES:
        src = (root / name).read_text(encoding="utf-8")
        walker = _Raises(name, src)
        walker.visit(ast.parse(src))
        rows += walker.rows
    return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True))


def test_every_raise_that_quotes_a_value_is_listed():
    listed = json.loads(LISTING.read_text(encoding="utf-8"))
    found = sites()
    new = [row for row in found if row not in listed]
    gone = [row for row in listed if row not in found]
    assert not new and not gone, (
        "a raise in authorize.py or doh.py that quotes a value changed. Decide what the sanitized tier does with its "
        f"reason (report.REASON), then regenerate {LISTING.relative_to(ROOT)}. New: {new}. Gone: {gone}")


def test_a_new_raise_that_quotes_a_value_is_caught(tmp_path):
    # The guard's own planted case: the two modules copied, one raise added that quotes a value; the walk finds it as
    # a site the listing does not hold, and a raise with no value is not a site.
    for name in MODULES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text((ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")
    with (tmp_path / MODULES[1]).open("a", encoding="utf-8") as f:
        f.write("\n\ndef zz_planted(answer):\n    raise DnsError(f\"the resolver said {answer}\")\n"
                "\n\ndef zz_plain():\n    raise DnsError(\"no value here\")\n")
    listed = json.loads(LISTING.read_text(encoding="utf-8"))
    new = [row for row in sites(tmp_path) if row not in listed]
    assert new == [{"module": MODULES[1], "function": "zz_planted", "exception": "DnsError", "values": ["answer"]}]


def test_the_listing_covers_the_count_the_fix_round_found():
    # At the fix round's count (2026-11-16): 94 raises quoting 188 values across the two modules. A listing that
    # shrank to nothing would pass the test above with no site in either module; this pins that it did not.
    listed = json.loads(LISTING.read_text(encoding="utf-8"))
    assert len(listed) >= 80 and sum(len(r["values"]) for r in listed) >= 160, (len(listed), sum(len(r["values"]) for r in listed))


if __name__ == "__main__":
    LISTING.write_text(json.dumps(sites(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {len(sites())} sites to {LISTING}", file=sys.stderr)
