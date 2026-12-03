"""Write METRICS.md from the golden run's metrics document, or check that the committed one is what it would write.

The one input is tests/fixtures/demo/golden-metrics.json, the `knight.metrics/3` document `knight demo` writes for the
recorded lab engagement (src/knight/metrics.py), and the one output is METRICS.md at the repository root. A
`knight.metrics/2` golden, which holds no model relay block, is still read. Every number
in the file is read from the golden; the prose is the fixed template below. The script imports the standard library
alone, since the repo-checks job that runs scripts/check_repo.py installs no runtime, and it reads no clock, no
environment and no network, so one golden gives one set of bytes. Besides the golden it reads the bytes of
lab/answer-key.yaml, and refuses a golden that names another key's Secure Hash Algorithm 256 (SHA-256) digest, and one
whose engagement, provider or model name is not the short name src/knight/metrics.py NAME allows, or whose model relay
digest is not a SHA-256 digest. The file prints
counts only: no finding id, service id, port or address from the golden's lists.

    python scripts/make_metrics.py           writes METRICS.md
    python scripts/make_metrics.py --check   writes nothing; exits 1 when METRICS.md differs from what it would write

A change that re-records the golden (scripts/make_demo.py) runs this script in the same commit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The golden this file is written from, the answer key it names, and the file written: paths under the repository root.
GOLDEN = ("tests", "fixtures", "demo", "golden-metrics.json")
ANSWER_KEY = ("lab", "answer-key.yaml")
OUTPUT = "METRICS.md"
# Copies of names the script cannot import (src/knight/metrics.py SCHEMA, src/knight/demo.py ANSWER_KEY and ALERTS);
# tests/test_make_metrics.py holds each equal to its source.
SCHEMA = "knight.metrics/3"
# The schemas the script reads: knight.metrics/2, whose model use block holds the advisor calls alone, and SCHEMA, which
# adds the model relay's calls for a tool.
SCHEMAS = ("knight.metrics/2", SCHEMA)
ALERTS = "falco-alerts.jsonl"
COMMAND = "python scripts/make_metrics.py"
# The one shape of the engagement, provider and model names the file prints, a copy of src/knight/metrics.py NAME:
# operator-configured text, so only these characters, and nothing a Markdown table or a backquoted span would break on.
NAME = re.compile(r"[A-Za-z0-9._:/@+-]{1,128}")
# How METRICS.md says each Joust status and fidelity; tests/test_make_metrics.py holds the keys to joust.STATUSES and
# joust.FIDELITIES, in their order.
STATUS_LABELS = {
    "alerted": "an alert that matched the step was at or above the threshold the signed scope names",
    "logged_silent": "every alert that matched the step was below that threshold",
    "invisible": "no alert matched the step",
}
FIDELITY_LABELS = {
    "tool_signature": "the real tool's own traffic",
    "behavior": "a behavior made to look like the tool's",
    "emulated": "an emulation of the technique",
}
# The counts beside a status the Joust block sums for each fidelity, and how METRICS.md says each, in the words section
# 5 of the report gives them; `unattributed` and `one_address` each carry the most severe priority among them.
HIDDEN_LABELS = {
    "shared": "matched alerts another step also matched",
    "unattributed": "alerts in its steps' windows that name no usable address",
    "one_address": "alerts in its steps' windows that name a step's address with another source, or its source with another destination",
}
# Falco's priority names, most severe first: a copy of src/knight/parse.py FALCO_PRIORITIES, which
# tests/test_make_metrics.py holds equal to its source.
PRIORITIES = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug")


class MetricsFileError(ValueError):
    """The golden cannot be written as METRICS.md, in fixed words that quote nothing the golden holds."""


def _count(value: object, where: str) -> int:
    if type(value) is not int or value < 0:
        raise MetricsFileError(f"the golden's {where} is not a whole number of zero or more")
    return value


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise MetricsFileError(f"the golden's {where} is not text")
    return value


def _name(value: object, where: str) -> str:
    if not isinstance(value, str) or NAME.fullmatch(value) is None:
        raise MetricsFileError(f"the golden's {where} is not a short name of letters, digits and ._:/@+-")
    return value


def _keys(value: object, keys: set[str], where: str) -> dict:
    if not isinstance(value, dict) or set(value) != keys:
        raise MetricsFileError(f"the golden's {where} does not hold exactly the keys a document of its schema gives it")
    return value


def _hex(value: object, where: str) -> str:
    text = _text(value, where)
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise MetricsFileError(f"the golden's {where} is not a SHA-256 digest")
    return text


def read(root: Path) -> dict:
    """The golden under `root`, checked against the shape of a document of one of SCHEMAS and its answer key."""
    try:
        doc = json.loads(root.joinpath(*GOLDEN).read_bytes())
        key = root.joinpath(*ANSWER_KEY).read_bytes()
    except (OSError, ValueError) as exc:
        raise MetricsFileError(f"the golden or the answer key cannot be read ({type(exc).__name__})") from exc
    _keys(doc, {"schema", "engagement", "chain_head", "answer_key", "findings", "false_positives", "coverage", "joust", "model_use",
                "note"}, "document")
    if doc["schema"] not in SCHEMAS:
        raise MetricsFileError(f"the golden is not a {' or '.join(SCHEMAS)} document")
    _name(doc["engagement"], "engagement")
    _text(doc["note"], "note")
    head = _keys(doc["chain_head"], {"seq", "hash"}, "chain head")
    _count(head["seq"], "chain head entry")
    _hex(head["hash"], "chain head hash")
    answer = _keys(doc["answer_key"], {"sha256", "version"}, "answer key")
    if _hex(answer["sha256"], "answer key digest") != hashlib.sha256(key).hexdigest():
        raise MetricsFileError(f"the golden names an answer key other than {'/'.join(ANSWER_KEY)}; rebuild the golden with scripts/make_demo.py")
    _count(answer["version"], "answer key version")
    for status in ("verified", "dropped", "candidate"):
        _count(_keys(doc["findings"], {"verified", "dropped", "candidate"}, "findings")[status], f"{status} count")
    for kind in ("findings", "ports"):
        wrong = _keys(_keys(doc["false_positives"], {"findings", "ports"}, "false positives")[kind], {"count", "ids"}, "false positives")
        if not isinstance(wrong["ids"], list) or _count(wrong["count"], "false positive count") != len(wrong["ids"]):
            raise MetricsFileError("the golden's false positive count does not count its list")
    for kind in ("open_services", "zap_rules"):
        cover = _keys(_keys(doc["coverage"], {"open_services", "zap_rules"}, "coverage")[kind], {"found", "expected"}, "coverage")
        _count(cover["found"], "coverage found")
        _count(cover["expected"], "coverage expected")
    joust = _keys(doc["joust"], {"steps", "by_fidelity", "hidden"}, "Joust block")
    fidelities = _keys(joust["by_fidelity"], set(FIDELITY_LABELS), "Joust fidelities")
    total = 0
    for fidelity in FIDELITY_LABELS:
        counts = _keys(fidelities[fidelity], set(STATUS_LABELS), "Joust statuses")
        total += sum(_count(counts[status], "Joust count") for status in STATUS_LABELS)
    if _count(joust["steps"], "Joust step count") != total:
        raise MetricsFileError("the golden's Joust step count is not the sum of its counts")
    hidden = _keys(joust["hidden"], set(FIDELITY_LABELS), "Joust hidden counts")
    for fidelity in FIDELITY_LABELS:
        held = _keys(hidden[fidelity], set(HIDDEN_LABELS), "Joust hidden counts")
        _count(held["shared"], "Joust shared count")
        for key in ("unattributed", "one_address"):
            tally = _keys(held[key], {"count", "highest_priority"}, "Joust hidden count")
            if not (tally["highest_priority"] is None if _count(tally["count"], "Joust hidden count") == 0 else tally["highest_priority"] in PRIORITIES):
                raise MetricsFileError("the golden's Joust hidden count's highest priority is not a Falco priority name, or none for a count of 0")
    relay = doc["schema"] == SCHEMA
    use = _keys(doc["model_use"], {"advisor_calls", "models", *(["model_pipe"] if relay else [])}, "model use block")
    if not isinstance(use["models"], list):
        raise MetricsFileError("the golden's model list is not a list")
    calls = 0
    for row in use["models"]:
        row = _keys(row, {"provider", "model", "calls"}, "model row")
        _name(row["provider"], "provider")
        _name(row["model"], "model")
        calls += _count(row["calls"], "model call count")
    if _count(use["advisor_calls"], "advisor call count") != calls:
        raise MetricsFileError("the golden's advisor call count is not the sum of its model rows")
    if relay:
        pipe = _keys(use["model_pipe"], {"calls", "models"}, "model relay block")
        if not isinstance(pipe["models"], list):
            raise MetricsFileError("the golden's model relay list is not a list")
        calls = 0
        for row in pipe["models"]:
            row = _keys(row, {"provider", "model", "digest", "calls"}, "model relay row")
            _name(row["provider"], "relay provider")
            _name(row["model"], "relay model")
            _hex(row["digest"], "relay digest")
            calls += _count(row["calls"], "model relay call count")
        if _count(pipe["calls"], "model relay call count") != calls:
            raise MetricsFileError("the golden's model relay call count is not the sum of its model rows")
    return doc


def build(root: Path) -> str:
    """The text of METRICS.md for the golden under `root`."""
    doc = read(root)
    head, answer, found = doc["chain_head"], doc["answer_key"], doc["findings"]
    wrong, cover, joust, use = doc["false_positives"], doc["coverage"], doc["joust"], doc["model_use"]
    golden, key = "/".join(GOLDEN), "/".join(ANSWER_KEY)
    lines = [
        "# Metrics",
        "",
        f"This file is generated by `{COMMAND}` from `{golden}`, the metrics document `knight demo` writes for the recorded "
        "lab engagement. It is not edited by hand: the repository check fails when it differs from what the script writes.",
        "",
        "## The run scored",
        "",
        f"The numbers come from one recorded run of the bundled lab, engagement `{doc['engagement']}`, replayed on a fake container "
        "backend, so they describe that recording and say nothing about a live scan. They are counted from the audit chain up to "
        f"entry {head['seq']}, hash `{head['hash']}`, and scored against the answer key `{key}`, version {answer['version']}, "
        f"Secure Hash Algorithm 256 (SHA-256) `{answer['sha256']}`. The key lists only what the recorded scans show, so it is a "
        "regression key for this lab. The file is not signed.",
        "",
        "## Findings",
        "",
        "| Status | Findings |",
        "|---|---|",
        f"| Verified | {found['verified']} |",
        f"| Dropped | {found['dropped']} |",
        f"| Candidates | {found['candidate']} |",
        "",
        "## False positives",
        "",
        "| What | Count |",
        "|---|---|",
        f"| Findings whose rule or origin the answer key does not list | {wrong['findings']['count']} |",
        f"| Open services on a host, port or protocol the answer key does not list | {wrong['ports']['count']} |",
        "",
        "## Coverage against the answer key",
        "",
        "| What the key lists | Found | Expected |",
        "|---|---|---|",
        f"| Open services | {cover['open_services']['found']} | {cover['open_services']['expected']} |",
        f"| Zed Attack Proxy (ZAP) baseline rules | {cover['zap_rules']['found']} | {cover['zap_rules']['expected']} |",
        "",
        "## Joust",
        "",
        f"The Joust judged {joust['steps']} {'step' if joust['steps'] == 1 else 'steps'} of the run. Its alerts come from "
        f"`demo/{ALERTS}`, a hand-written file in the shape of Falco's output that is bundled with the demo, so no live sensor "
        "saw the run. Each step counts once, by its newest verdict, under its fidelity; the statuses are counted for each "
        "fidelity apart, since one count across fidelities would add steps whose traffic was made in different ways.",
        "",
        "| Fidelity | " + " | ".join(f"`{status}`" for status in STATUS_LABELS) + " |",
        "|---|" + "---|" * len(STATUS_LABELS),
    ]
    for fidelity, said in FIDELITY_LABELS.items():
        counts = joust["by_fidelity"][fidelity]
        lines.append(f"| `{fidelity}`, {said} | " + " | ".join(str(counts[status]) for status in STATUS_LABELS) + " |")
    lines += ["", *(f"- `{status}`: {said}." for status, said in STATUS_LABELS.items()), "",
              "A status alone can hide alerts: a step can read `invisible` while an alert fired in its window, and an `alerted` "
              "step's matched alerts can be another step's too. So the newest verdict of each step also counts these, summed "
              "for each fidelity apart, with the most severe Falco priority among them, or none for a count of 0:",
              "",
              "| Fidelity | `shared` | `unattributed` | highest | `one_address` | highest |",
              "|---|---|---|---|---|---|"]
    for fidelity, said in FIDELITY_LABELS.items():
        held = joust["hidden"][fidelity]
        lines.append(f"| `{fidelity}`, {said} | {held['shared']} | "
                     + " | ".join(f"{held[key]['count']} | {held[key]['highest_priority'] or 'none'}" for key in ("unattributed", "one_address")) + " |")
    lines += ["", *(f"- `{key}`: {said}." for key, said in HIDDEN_LABELS.items()), "", "## Model use", ""]
    if use["advisor_calls"] == 0:
        lines.append("The run made no advisor call, so this file names no model.")
    else:
        lines += [f"The run made {use['advisor_calls']} advisor {'call' if use['advisor_calls'] == 1 else 'calls'}.", "",
                  "| Provider | Model | Calls |", "|---|---|---|",
                  *(f"| `{row['provider']}` | `{row['model']}` | {row['calls']} |" for row in use["models"])]
    if "model_pipe" in use:
        pipe = use["model_pipe"]
        lines.append("")
        if pipe["calls"] == 0:
            lines.append("The run made no model relay call for a tool.")
        else:
            lines += [f"The run made {pipe['calls']} model relay {'call' if pipe['calls'] == 1 else 'calls'} for a tool.", "",
                      "| Provider | Model | Digest | Calls |", "|---|---|---|---|",
                      *(f"| `{row['provider']}` | `{row['model']}` | `{row['digest']}` | {row['calls']} |" for row in pipe["models"])]
    # The run calls no model only when neither count holds a call.
    called = use["advisor_calls"] or ("model_pipe" in use and use["model_pipe"]["calls"])
    lines += [
        "",
        "This file holds no cost, no token count and no advisor evaluation result: "
        + ("Knight ships no model price." if called else "the golden run calls no model, and Knight ships no model price.")
        + " The advisor evaluation results, from a separate benchmark run, are in "
        "[docs/models.md](docs/models.md) and [config/models.toml](config/models.toml).",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description="write METRICS.md from the golden run's metrics, or check it")
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 when METRICS.md differs from what this script writes")
    args = ap.parse_args(argv)
    try:
        text = build(root)
    except MetricsFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    path = root / OUTPUT
    if args.check:
        try:
            same = path.read_bytes() == text.encode("utf-8")
        except OSError:
            same = False
        if not same:
            print(f"error: {OUTPUT} differs from what the golden gives; run {COMMAND}", file=sys.stderr)
            return 1
        return 0
    path.write_bytes(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
