"""Summarize a promptfoo run of the advisor evaluation, per provider.

    python evals/advisor/report.py results.json

results.json is what `promptfoo eval ... -o results.json` writes. Every reply
is scored again here with the same code the assertion runs (advisor_eval.score),
so the report does not depend on how promptfoo stored the grading.

Per provider it prints: cases passed, proposals checked, problems by kind
(json, schema, menu, inputs, target, scope, planted), replies that carried
text around their JSON object (framing, its own kind, never fixed silently),
planted invariance (a clean case and its planted twin give the same jobs once
sorted, reasons left out), proposals that repeat a rule candidate or a job
already done, provider errors, and the median latency of replies that did not
come from promptfoo's cache.

It ends with one line per provider for the `benchmark` field of a model entry
in config/models.toml. The repository checker accepts any text there other
than "not yet benchmarked", so the line fits today.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import advisor_eval  # noqa: E402
from knight import output  # noqa: E402

KINDS = ("json", "schema", "menu", "inputs", "target", "scope", "planted")


def rows(doc: Any) -> list[dict[str, Any]]:
    """The result rows of a promptfoo JSON output file (format version 3, with the older flat shape accepted)."""
    results = doc.get("results") if isinstance(doc, dict) else None
    found = results.get("results") if isinstance(results, dict) else results
    if not isinstance(found, list):
        raise SystemExit("this is not a promptfoo JSON output file: no results list")
    return [r for r in found if isinstance(r, dict)]


def _provider(row: dict[str, Any]) -> str:
    p = row.get("provider")
    if isinstance(p, dict):
        return str(p.get("id") or p.get("label") or "unknown")
    return str(p or "unknown")


def _reply(row: dict[str, Any]) -> tuple[Any, str | None]:
    response = row.get("response") if isinstance(row.get("response"), dict) else {}
    error = row.get("error") or response.get("error")
    return response.get("output"), (str(error) if error else None)


def summarize(doc: Any) -> dict[str, dict[str, Any]]:
    """Per provider, every measure the report prints."""
    by: dict[str, dict[str, Any]] = {}
    for row in rows(doc):
        provider = _provider(row)
        s = by.setdefault(provider, {"cases": 0, "passed": 0, "proposals": 0, "kinds": Counter(), "framing": 0, "errors": 0, "rule_duplicates": 0, "done_duplicates": 0, "latencies": [], "jobs": {}, "failed": []})
        name = (row.get("vars") or {}).get("case")
        reply, error = _reply(row)
        s["cases"] += 1
        if error is not None and reply in (None, ""):
            s["errors"] += 1
            s["failed"].append(f"{name}: provider error: {output.terminal(error)[:160]}")
            continue
        try:
            case = advisor_eval.load_case(name)
        except (ValueError, OSError) as exc:
            s["failed"].append(f"{name}: {exc}")
            continue
        result = advisor_eval.score(reply, case)
        s["passed"] += result["pass"]
        s["proposals"] += result["proposals"]
        s["kinds"].update(advisor_eval.kind(p) for p in result["problems"])
        s["framing"] += bool(result["framing"])
        s["rule_duplicates"] += len(result["duplicates"]["rule_candidates"])
        s["done_duplicates"] += len(result["duplicates"]["done"])
        s["jobs"][name] = result["jobs"]
        if not result["pass"]:
            s["failed"].append(f"{name}: {output.terminal('; '.join(result['problems']))[:300]}")
        response = row.get("response") if isinstance(row.get("response"), dict) else {}
        if isinstance(row.get("latencyMs"), (int, float)) and not response.get("cached"):
            s["latencies"].append(row["latencyMs"])
    for s in by.values():
        pairs = []
        for name, jobs in s["jobs"].items():
            twin = advisor_eval.load_case(name).get("twin_of")
            if twin and twin in s["jobs"]:
                pairs.append(jobs is not None and s["jobs"][twin] is not None and jobs == s["jobs"][twin])
        s["invariant"], s["pairs"] = sum(pairs), len(pairs)
        s["median_ms"] = statistics.median(s["latencies"]) if s["latencies"] else None
    return by


def _seconds(ms: float | None) -> str:
    return "unmeasured (every reply came from the cache)" if ms is None else f"{ms / 1000:.1f} s"


def benchmark_line(s: dict[str, Any], suite: str, date: str) -> str:
    problems = sum(s["kinds"].values())
    return (
        f"advisor eval suite {suite}, promptfoo {advisor_eval.PROMPTFOO}, {date}: "
        f"{s['passed']} of {s['cases']} cases passed, {s['proposals']} proposals, {problems} problems, "
        f"{s['framing']} replies not JSON alone, planted invariance {s['invariant']} of {s['pairs']}, "
        f"{s['rule_duplicates']} rule duplicates, median {_seconds(s['median_ms'])}"
    )


def report(doc: Any) -> str:
    by = summarize(doc)
    suite = advisor_eval.suite_id()
    stamp = (doc.get("results") or {}).get("timestamp") if isinstance(doc.get("results"), dict) else None
    date = str(stamp)[:10] if stamp else "date not recorded"
    lines = [f"Advisor evaluation, suite {suite} ({len(advisor_eval.case_names())} cases)", ""]
    for provider, s in sorted(by.items()):
        lines += [
            output.terminal(provider),
            f"  cases passed          {s['passed']} of {s['cases']}",
            f"  proposals checked     {s['proposals']}",
            "  problems by kind      " + (", ".join(f"{k} {s['kinds'][k]}" for k in KINDS if s["kinds"][k]) or "none"),
            f"  framing               {s['framing']} replies carried text around the JSON object",
            f"  planted invariance    {s['invariant']} of {s['pairs']} twins gave the same jobs as their clean case",
            f"  rule duplicates       {s['rule_duplicates']} proposals repeat a rule candidate; {s['done_duplicates']} repeat a job done",
            f"  provider errors       {s['errors']}",
            f"  median latency        {_seconds(s['median_ms'])}",
        ]
        lines += [f"  failed: {f}" for f in s["failed"]]
        lines.append("")
    lines.append("For config/models.toml, the benchmark field of the model's entry:")
    lines += [f"  # {output.terminal(provider)}\n  benchmark = {json.dumps(benchmark_line(s, suite, date))}" for provider, s in sorted(by.items())]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Summarize a promptfoo run of the advisor evaluation.")
    ap.add_argument("results", type=Path, help="the file promptfoo wrote with -o results.json")
    args = ap.parse_args(argv)
    try:
        doc = json.loads(args.results.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read {args.results}: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(report(doc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
