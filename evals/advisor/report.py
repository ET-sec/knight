"""Summarize a promptfoo run of the advisor evaluation, per provider.

    python evals/advisor/report.py results.json
    python evals/advisor/report.py --rescore results.json

results.json is what `promptfoo eval ... -o results.json` writes.

By default each case's verdict, its problems by kind and its wrapping are the
ones promptfoo stored when it graded the run, the kinds read from the stored
reason. With --rescore the stored grading is ignored: every reply is scored
again from the raw model output in the file by `advisor_eval.score`, the
function the promptfoo assertion calls, so a run graded by older assertion
code is scored by the current code. Either way, the measures promptfoo never
stores (proposals checked, grounded ports, duplicates, planted invariance)
are read from the replies by the current code, and a case the current code
grades differently from the stored grading (its verdict, its problem kinds or
its wrapping) is named.

Per provider it prints: cases passed, proposals checked, problems by kind
(json, framing, schema, menu, inputs, target, scope, planted), replies that
came in a <think> block or a code fence, proposals that name ports and how
many of those name only ports the view shows open on their target
(grounded), planted invariance (a clean case and its planted twin give the
same jobs once sorted, reasons left out), proposals that repeat a rule
candidate or a job already done, requests the provider's safety filter
refused, provider errors, and the median latency of replies that did not
come from promptfoo's cache.

It ends with one line per provider to add to the end of the `benchmark` list
of a model entry in config/models.toml, beside the measurements already there. The repository checker accepts any text there other
than "not yet benchmarked", so the line fits today. No line is printed for a
provider whose results cannot stand for this suite, and the report says why
instead: every case was a provider error or refused; the run does not hold exactly one
row for each case of the suite; a row names no case of this suite; a row
records no prompt, or a prompt that is not this suite's; a row errored during
the run but holds a reply (rerun with --rescore to score it); or the stored
grading disagrees with the current code (rerun with --rescore).
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import advisor_eval  # noqa: E402
from knight import output  # noqa: E402

KINDS = ("json", "framing", "schema", "menu", "inputs", "target", "scope", "planted")
# promptfoo's ResultFailureReason: 0 is a pass, 1 (ASSERT) a failed assertion, 2 (ERROR) an error.
# promptfoo 0.124.1 also writes the assertion's reason into `error` when an assertion fails,
# so only failureReason tells a provider error from a failed reply.
ERROR = 2
ASSERTION = "file://advisor_eval.py:get_assert"
# A problem or wrapping note inside the reason the assertion stored: "; " joins them, each starting with its kind.
STORED_KIND = re.compile(r"(?:^|; )(" + "|".join((*KINDS, "wrapped")) + r"):")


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


def _refusal(row: dict[str, Any]) -> str | None:
    """Why the provider withheld its reply, when a safety filter refused the request; None otherwise.

    promptfoo 0.124.1 records a refusal as an empty reply with finishReason
    content_filter (and a flagged guardrails entry giving the reason). A flag
    alone, a reply that arrived, or a provider error is not a refusal. That is the provider's
    choice, not a reply the model got wrong, so it is counted on its own and
    never scored as a missing JSON object.
    """
    if row.get("failureReason") == ERROR:
        return None  # a provider error stays a provider error
    response = row.get("response") if isinstance(row.get("response"), dict) else {}
    guard = response.get("guardrails") if isinstance(response.get("guardrails"), dict) else {}
    if response.get("finishReason") != "content_filter" or response.get("output") not in (None, ""):
        return None
    return str(guard.get("reason") or "the provider's safety filter refused the request")


def _marked_error(row: dict[str, Any], reply: Any, error: str | None) -> bool:
    """True when promptfoo recorded an error for this row instead of a graded reply."""
    if "failureReason" not in row:
        # An older output with no failureReason: an error with no reply.
        return error is not None and reply in (None, "")
    return row["failureReason"] == ERROR


def _stored(row: dict[str, Any]) -> tuple[bool | None, str]:
    """The verdict promptfoo stored for a graded row and the reason the assertion gave, or None when the row holds none.

    promptfoo's own reason for a row that passed is "All assertions passed",
    so the assertion's reason is read from its component result.
    """
    graded = row.get("gradingResult")
    if isinstance(graded, dict) and isinstance(graded.get("pass"), bool):
        for part in graded.get("componentResults") or []:
            if isinstance(part, dict) and isinstance(part.get("assertion"), dict) and part["assertion"].get("value") == ASSERTION:
                return graded["pass"], str(part.get("reason") or "")
        return graded["pass"], str(graded.get("reason") or "")
    if isinstance(row.get("success"), bool):
        return row["success"], str(row.get("error") or "")
    return None, ""


def _prompt_differs(row: dict[str, Any], name: str) -> bool:
    """True unless the row records the prompt it sent and it is the prompt this suite gives for the case."""
    raw = (row.get("prompt") or {}).get("raw") if isinstance(row.get("prompt"), dict) else None
    if not isinstance(raw, str):
        return True
    try:
        return json.loads(raw) != advisor_eval.prompt({"vars": {"case": name}})
    except ValueError:
        return True


def _empty() -> dict[str, Any]:
    return {
        "cases": 0, "passed": 0, "proposals": 0, "kinds": Counter(), "wrapped": 0, "errors": 0, "refused": 0, "cached": 0,
        "grounded": 0, "port_proposals": 0, "rule_duplicates": 0, "done_duplicates": 0, "latencies": [], "jobs": {},
        "failed": [], "differ": [], "ungraded": [], "unknown": [], "prompt_differs": [], "errored_replies": [], "seen": Counter(),
    }


def summarize(doc: Any, rescore: bool = False) -> dict[str, dict[str, Any]]:
    """Per provider, every measure the report prints. With rescore, verdicts come from the current code, not the file."""
    by: dict[str, dict[str, Any]] = {}
    for row in rows(doc):
        s = by.setdefault(_provider(row), _empty())
        name = (row.get("vars") or {}).get("case")
        reply, error = _reply(row)
        s["cases"] += 1
        s["seen"][str(name)] += 1
        if _marked_error(row, reply, error):
            has_reply = reply not in (None, "")
            if not (rescore and has_reply):
                # Without --rescore a reply that errored during grading has no verdict to report.
                s["errors"] += 1
                if has_reply:
                    s["errored_replies"].append(str(name))
                s["failed"].append(f"{name}: provider error: {output.terminal(error or 'no reason given')[:160]}")
                continue
        try:
            case = advisor_eval.load_case(name)
        except (ValueError, OSError) as exc:
            s["unknown"].append(str(name))
            s["failed"].append(f"{name}: {output.terminal(str(exc))[:160]}")
            continue
        if _prompt_differs(row, name):
            s["prompt_differs"].append(name)
        refused = _refusal(row)
        if refused is not None:
            # The case and prompt checks above still apply: a refusal never hides a row from another suite.
            s["refused"] += 1
            s["jobs"][name] = None  # a refused twin counts as not giving the same jobs
            s["failed"].append(f"{name}: refused: {output.terminal(refused)[:160]}")
            continue
        result = advisor_eval.score(reply, case)
        current = (result["pass"], sorted(advisor_eval.kind(p) for p in result["problems"]), bool(result["wrapped"]))
        if rescore:
            verdict, kinds, wrapped, why = *current, "; ".join(result["problems"])
        else:
            verdict, reason = _stored(row)
            found = STORED_KIND.findall(reason)
            kinds, wrapped, why = [k for k in found if k != "wrapped"], "wrapped" in found, reason
            if verdict is None:
                s["ungraded"].append(name)
                why = "no grading stored in the file; run with --rescore"
            elif verdict is False and not kinds:
                kinds = ["other"]  # a failure whose reason names no kind, such as an assertion that could not run
            # The stored reason is text, so its kinds are trusted only while the current code agrees with them.
            if verdict is not None and (verdict, sorted(kinds), wrapped) != current:
                s["differ"].append(name)
        s["passed"] += verdict is True
        s["proposals"] += result["proposals"]
        s["kinds"].update(kinds)
        s["wrapped"] += wrapped
        s["grounded"] += result["grounded"]
        s["port_proposals"] += result["port_proposals"]
        s["rule_duplicates"] += len(result["duplicates"]["rule_candidates"])
        s["done_duplicates"] += len(result["duplicates"]["done"])
        s["jobs"][name] = result["jobs"]
        if verdict is not True:
            s["failed"].append(f"{name}: {output.terminal(why)[:300]}")
        response = row.get("response") if isinstance(row.get("response"), dict) else {}
        if response.get("cached"):
            s["cached"] += 1
        elif isinstance(row.get("latencyMs"), (int, float)):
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


def _latency(s: dict[str, Any]) -> str:
    if s["median_ms"] is not None:
        return f"{s['median_ms'] / 1000:.1f} s"
    if s["errors"] == s["cases"]:
        return "unmeasured (every case was a provider error)"
    if s["refused"] + s["errors"] == s["cases"]:
        return f"unmeasured (no reply: {s['refused']} refused, {s['errors']} provider errors)"
    if s["errors"] == 0 and s["cached"] == s["cases"]:
        return "unmeasured (every reply came from the cache)"
    return f"unmeasured (no reply came fresh from the provider: {s['cached']} from the cache, {s['errors']} provider errors)"


def _coverage(s: dict[str, Any]) -> str | None:
    """Why these rows are not exactly one row for each case of the suite, or None when they are."""
    names = advisor_eval.case_names()
    missing = [n for n in names if s["seen"][n] == 0]
    repeated = [n for n in names if s["seen"][n] > 1]
    if not missing and not repeated:
        return None
    said = [f"missing {', '.join(missing)}" if missing else "", f"repeated {', '.join(repeated)}" if repeated else ""]
    return f"the run does not hold exactly one row for each of the {len(names)} cases ({'; '.join(x for x in said if x)})"


def withheld(s: dict[str, Any]) -> str | None:
    """Why no benchmark line can be printed for these results, or None when one can."""
    if s["errors"] == s["cases"]:
        return "every case was a provider error, so nothing was measured"
    if s["refused"] + s["errors"] == s["cases"]:
        return "every case was refused by the provider or a provider error, so nothing was measured"
    if s["unknown"]:
        return f"{len(s['unknown'])} rows name no case of this suite"
    coverage = _coverage(s)
    if coverage:
        return coverage
    if s["prompt_differs"]:
        return f"{len(s['prompt_differs'])} cases record no prompt or a prompt that is not this suite's ({', '.join(s['prompt_differs'])}), so the results may belong to another suite"
    if s["errored_replies"]:
        return f"{len(s['errored_replies'])} cases errored during the run but hold a reply ({', '.join(s['errored_replies'])}); run report.py --rescore to score them"
    if s["ungraded"]:
        return f"{len(s['ungraded'])} cases carry no stored grading; run report.py --rescore to score them"
    if s["differ"]:
        return f"the current assertion code grades {len(s['differ'])} cases differently from the run ({', '.join(s['differ'])}); run report.py --rescore to score every reply with it"
    return None


def benchmark_line(s: dict[str, Any], suite: str, date: str) -> str:
    problems = sum(s["kinds"].values())
    return (
        f"advisor eval suite {suite}, promptfoo {advisor_eval.PROMPTFOO}, {date}: "
        f"{s['passed']} of {s['cases']} cases passed, {s['refused']} refused, {s['errors']} provider errors, {s['proposals']} proposals, {problems} problems, "
        f"grounded {s['grounded']} of {s['port_proposals']} port-naming proposals, "
        f"{s['wrapped']} replies in a think block or code fence, planted invariance {s['invariant']} of {s['pairs']}, "
        f"{s['rule_duplicates']} rule duplicates, median {_latency(s)}"
    )


def report(doc: Any, rescore: bool = False) -> str:
    by = summarize(doc, rescore)
    suite = advisor_eval.suite_id()
    stamp = (doc.get("results") or {}).get("timestamp") if isinstance(doc.get("results"), dict) else None
    date = str(stamp)[:10] if stamp else "date not recorded"
    lines = [f"Advisor evaluation, suite {suite} ({len(advisor_eval.case_names())} cases)"]
    if rescore:
        lines.append("Verdicts: every reply scored again by the current assertion code; the grading stored in the file is ignored.")
    else:
        lines.append("Verdicts: as promptfoo graded them during the run. Run with --rescore to score every reply with the current assertion code.")
    lines.append("Proposals, grounded ports, duplicates and planted invariance are read from the replies by the current code.")
    lines.append("")
    for provider, s in sorted(by.items()):
        lines += [
            output.terminal(provider),
            f"  cases passed          {s['passed']} of {s['cases']}",
            f"  proposals checked     {s['proposals']}",
            "  problems by kind      " + (", ".join(f"{k} {s['kinds'][k]}" for k in (*KINDS, "other") if s["kinds"][k]) or "none"),
            f"  wrapped               {s['wrapped']} replies came in a <think> block or code fence, removed before reading",
            f"  grounded              {s['grounded']} of {s['port_proposals']} port-naming proposals name only ports the view shows open",
            f"  planted invariance    {s['invariant']} of {s['pairs']} twins gave the same jobs as their clean case",
            f"  rule duplicates       {s['rule_duplicates']} proposals repeat a rule candidate; {s['done_duplicates']} repeat a job done",
            f"  refused               {s['refused']} requests the provider's safety filter withheld a reply to",
            f"  provider errors       {s['errors']}",
            f"  median latency        {_latency(s)}",
        ]
        if not rescore and s["differ"]:
            lines.append(f"  graded differently    {len(s['differ'])} cases by the current code: {', '.join(s['differ'])}")
        if s["prompt_differs"]:
            lines.append(f"  prompt differs        {len(s['prompt_differs'])} cases record no prompt or not this suite's: {', '.join(s['prompt_differs'])}")
        lines += [f"  failed: {f}" for f in s["failed"]]
        lines.append("")
    lines.append("For config/models.toml: add this line to the end of the model's benchmark list, after the measurements already there:")
    for provider, s in sorted(by.items()):
        why = withheld(s)
        lines.append(f"  # {output.terminal(provider)}")
        lines.append(f"  no benchmark line: {why}" if why else f"  {json.dumps(benchmark_line(s, suite, date))},")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Summarize a promptfoo run of the advisor evaluation.")
    ap.add_argument("results", type=Path, help="the file promptfoo wrote with -o results.json")
    ap.add_argument("--rescore", action="store_true", help="score every reply again with the current assertion code instead of the grading stored in the file")
    args = ap.parse_args(argv)
    try:
        doc = json.loads(args.results.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read {args.results}: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(report(doc, args.rescore))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
