"""Fail the policy job's Semgrep step unless the scan's JSON lists no result and no error.

Semgrep skips a rule on a file when the rule runs past its time limit there, lists the timeout in the `errors` of
its JavaScript Object Notation (JSON) output, prints a warning, and still exits 0 with `--error`, so the step passed
with a rule that never ran on that file. Any other error it lists, a file it
could not parse for one, also leaves rules unrun. Semgrep 1.182.1 lists an invalid pattern, pattern-regex or
metavariable-regex, and a rule whose min-version it does not meet, in `errors`; `skipped_rules` is checked as a
backstop for whatever Semgrep lists there, a rule it did not run (CI follow-up, 2026-11-05). The step writes the scan's
JSON with `--json-output`, and this script exits 1 when that file is missing or unreadable, or lists any result, any
error or any skipped rule.

Usage: python scripts/semgrep_clean.py <scan.json>

Standard library only, since the policy job runs it beside Semgrep's own environment.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def problems(path: Path) -> list[str]:
    """Each reason the scan in `path` does not pass; an empty list means it found nothing and ran every rule."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [f"cannot read the scan's JSON in {path}: {exc}"]
    if not isinstance(data, dict):
        return [f"the scan's JSON in {path} is not an object"]
    found = []
    for key in ("results", "errors"):
        if not isinstance(data.get(key), list):
            found.append(f"the scan's JSON in {path} has no {key} list")
    skipped = data.get("skipped_rules", [])
    if not isinstance(skipped, list):
        found.append(f"the scan's JSON in {path} has a skipped_rules that is not a list")
    if found:
        return found
    for rule in skipped:
        rule = rule if isinstance(rule, dict) else {"details": str(rule)}
        details = str(rule.get("details", "")).strip().splitlines()
        found.append(f"skipped rule: {rule.get('rule_id', '-')}: {details[0] if details else ''}")
    for err in data["errors"]:
        err = err if isinstance(err, dict) else {"message": str(err)}
        message = str(err.get("message", "")).strip().splitlines()
        found.append(f"error: {err.get('type', 'unknown')} in rule {err.get('rule_id', '-')} on "
                     f"{err.get('path', '-')}: {message[0] if message else ''}")
    for res in data["results"]:
        res = res if isinstance(res, dict) else {}
        line = res.get("start", {}).get("line", "?") if isinstance(res.get("start"), dict) else "?"
        found.append(f"result: {res.get('check_id', 'unknown')} at {res.get('path', '-')}:{line}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: semgrep_clean.py <scan.json>", file=sys.stderr)
        return 1
    found = problems(Path(argv[0]))
    for line in found:
        print(f"semgrep: {line}", file=sys.stderr)
    if found:
        print("semgrep: the scan did not pass; any error, a timeout among them, means a rule never ran on a file, and"
              " a skipped rule never ran at all", file=sys.stderr)
        return 1
    print("semgrep: 0 results, 0 errors, 0 skipped rules")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
