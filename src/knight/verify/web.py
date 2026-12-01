"""The web judge: whether three replay replies reproduce a ZAP baseline finding.

The criteria live in catalog/verification.yaml, one row per ZAP plugin id,
loaded and checked on first use (`table()`), never when this module is
imported, so a broken table stops only what judges or parses a replay and
never the kill switch. A table that is missing or malformed raises
VerifyError, so no replay is judged by a rule that was not written down.
`table().sha256` is the SHA-256 of the canonical JSON of the table's web part (its
version and web rows; verify/ai.py reads the ai rows), and every verdict carries it.

`replayable(finding)` says why a finding cannot be judged (no row for its
rule, a variant or scheme the row does not judge, another source or method,
a path the parser cut, a path the replay tool would refuse, a loot
placeholder) or returns None. `judge(finding,
responses)` reads the records parse.replay_v1 made of one replay call's
three sends and returns a Verdict:

- `reproduced` when all three replies arrived and each meets every
  criterion of the row;
- `not_reproduced` when all three arrived and none meets them;
- `inconclusive` otherwise: fewer than three replies, a send that failed or
  got no status, replies that disagree, a truncated body a criterion needs, a
  header value the record does not keep, or a finding that is not replayable.

So a drop needs three replies that all arrived and all missed, and anything
the replay could not show leaves the finding a candidate.
`judge_replays(finding, calls)` judges the replies of one call of three sends,
or of three one-send calls joined in chain order, with `judge`, and gives
`inconclusive` for any other shape, so three one-send calls and one call of
three give the same verdict. The judge is pure:
no I/O, no clock, no model. Header names match without case; a
`header_matches` value is the table's fixed pattern, matched in full against
the value as the record holds it. A verdict's reason names only the table's
own words and the reply's send number and status, never text the target
wrote.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight.verify import VerifyError

TABLE_PATH = "catalog/verification.yaml"
FINDING_SCHEMA = "schemas/finding.schema.json"
SENDS = 3  # replies one replay call gets back, and the number a verdict needs
CRITERIA_MAX = 8  # schemas/finding.schema.json reproduce.criteria maxItems
VALUE_MAX = 256  # schemas/finding.schema.json criteria value maxLength
REASON_MAX = 512  # schemas/finding.schema.json verification.reason maxLength
SOURCE = ("zap", "baseline")  # the work whose findings the table judges in M3
METHODS = ("GET", "HEAD")
SCHEMES = ("http", "https")
ROW_KEYS = {"alert_refs", "criteria", "markers"}
ROW_OPTIONAL = {"schemes", "only_without_evidence"}
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9a-z-]{1,256}$")  # an HTTP token (RFC 9110), lowercase
STATUS = re.compile(r"^[1-5][0-9x][0-9x]$")
# Copies of replay/replay.py PATH and MAX_PATH: the tool is standard library only and runs in its own image, so it is
# never imported here, and tests/test_verify.py holds the two to the same answers.
ORIGIN_FORM = re.compile(r"/(?!/)[\x21\x22\x24-\x5b\x5d-\x7e]*")
MAX_PATH = 1024


class Table(NamedTuple):
    """The criteria table as loaded and checked."""

    doc: dict[str, Any]
    kinds: tuple[str, ...]  # the finding schema's criteria kinds it was checked against
    sha256: str  # of its web part's canonical JSON, carried by every verdict
    version: int
    rows: dict[int, dict[str, Any]]  # by ZAP plugin id
    headers: frozenset[str]  # the header names whose values a replay record keeps (parse.replay_v1)
    markers: tuple[str, ...]  # the fixed body strings a replay record looks for


class Verdict(NamedTuple):
    """What a replay showed: the result, the row's criteria, whether each send met them (None: it cannot say), and why."""

    result: str
    criteria: list[dict[str, Any]]
    met: list[bool | None]
    reason: str


def table_sha256(doc: Mapping[str, Any]) -> str:
    """The SHA-256 of the table's canonical JSON: sorted keys, no spaces, plugin ids as JSON writes them."""
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def schema_kinds(schema: Mapping[str, Any]) -> tuple[str, ...]:
    """The criteria kinds the finding schema allows, from its reproduce block."""
    try:
        kinds = schema["$defs"]["reproduce"]["properties"]["criteria"]["items"]["properties"]["kind"]["enum"]
    except (KeyError, TypeError) as exc:
        raise VerifyError(f"{FINDING_SCHEMA} does not list the criteria kinds") from exc
    return tuple(kinds)


def _criterion_problems(at: str, c: Any, kinds: Sequence[str], markers: Sequence[str]) -> list[str]:
    if not isinstance(c, dict) or set(c) != {"kind", "name", "value"}:
        return [f"{at}: a criterion is a mapping of exactly kind, name and value"]
    kind, name, value = c["kind"], c["name"], c["value"]
    if kind not in kinds or kind not in CHECKS:
        return [f"{at}: kind {kind!r} is not one of {', '.join(kinds)} in {FINDING_SCHEMA}"]
    if not isinstance(name, str) or not isinstance(value, (str, type(None))) or (isinstance(value, str) and len(value) > VALUE_MAX):
        return [f"{at}: {kind} needs a name and a value of at most {VALUE_MAX} characters"]
    if kind == "status_is":
        return [] if name == "status" and isinstance(value, str) and STATUS.fullmatch(value) else [f"{at}: status_is needs name status and a value such as 2xx or 200"]
    if kind == "body_contains":
        return [] if name == "body" and isinstance(value, str) and value in markers else [f"{at}: body_contains needs name body and a value listed in the row's markers"]
    if not HEADER_NAME.fullmatch(name):
        return [f"{at}: {kind} needs a lowercase header name"]
    if kind in ("header_absent", "header_present"):
        return [] if value is None else [f"{at}: {kind} takes no value"]
    if not isinstance(value, str) or not value:
        return [f"{at}: header_matches needs a pattern"]
    try:
        re.compile(value)
    except re.error as exc:
        return [f"{at}: the header_matches pattern {value!r} does not compile: {exc}"]
    return []


def _row_problems(plugin: Any, row: Any, kinds: Sequence[str]) -> list[str]:
    at = f"{TABLE_PATH}: web.zap_baseline.{plugin}"
    if type(plugin) is not int or plugin <= 0:
        return [f"{at}: a ZAP plugin id is a positive integer"]
    if not isinstance(row, dict) or not ROW_KEYS <= set(row) <= ROW_KEYS | ROW_OPTIONAL:
        return [f"{at}: a row has {', '.join(sorted(ROW_KEYS))} and may have {', '.join(sorted(ROW_OPTIONAL))}"]
    problems = []
    refs = row["alert_refs"]
    ref = re.compile(rf"^{plugin}(-[0-9]+)?$")
    if not isinstance(refs, list) or not refs or not all(isinstance(r, str) and ref.fullmatch(r) for r in refs):
        problems.append(f"{at}: alert_refs lists the rule's alert references, each {plugin} or {plugin}-<n>")
    markers = row["markers"]
    if not isinstance(markers, list) or not all(isinstance(m, str) and 0 < len(m) <= VALUE_MAX for m in markers):
        problems.append(f"{at}: markers is a list of fixed strings of 1 to {VALUE_MAX} characters")
        markers = []
    criteria = row["criteria"]
    if not isinstance(criteria, list) or not 1 <= len(criteria) <= CRITERIA_MAX:
        problems.append(f"{at}: criteria lists 1 to {CRITERIA_MAX} checks")
        criteria = []
    wrong = [p for n, c in enumerate(criteria, 1) for p in _criterion_problems(f"{at} criterion {n}", c, kinds, markers)]
    problems += wrong
    if criteria and not wrong:
        # The longest drop reason the row can give: every criterion missed on every send, with a three digit status.
        worst = _dropped([", ".join(MISSES[c["kind"]].format(status="000", **c) for c in criteria)] * SENDS)
        if len(worst) > REASON_MAX:
            problems.append(f"{at}: a reply that misses every criterion on all {SENDS} sends gives a reason of {len(worst)} characters, "
                            f"and a verdict's reason holds at most {REASON_MAX} characters")
    schemes = row.get("schemes", list(SCHEMES))
    if not isinstance(schemes, list) or not schemes or not set(schemes) <= set(SCHEMES):
        problems.append(f"{at}: schemes lists http, https or both")
    if row.get("only_without_evidence", True) is not True:
        problems.append(f"{at}: only_without_evidence is true when present")
    return problems


def table_problems(doc: Any, kinds: Sequence[str]) -> list[str]:
    """What is wrong with a parsed table, as one line each; empty when it may be used."""
    if not isinstance(doc, dict) or list(doc) != ["verification"]:
        return [f"{TABLE_PATH}: the file holds one top-level key, verification"]
    body = doc["verification"]
    if not isinstance(body, dict) or not {"version", "web"} <= set(body) <= {"version", "web", "ai", "mcp", "scout"} or type(body["version"]) is not int or body["version"] < 1:
        return [f"{TABLE_PATH}: verification holds version, a positive integer, and web, and may hold ai, mcp and scout (verify/ai.py, verify/mcp.py and verify/scout.py check them)"]
    web = body["web"]
    if not isinstance(web, dict) or set(web) != {"zap_baseline"} or not isinstance(web["zap_baseline"], dict) or not web["zap_baseline"]:
        return [f"{TABLE_PATH}: verification.web holds zap_baseline, the rows for ZAP's baseline"]
    problems = []
    for plugin, row in web["zap_baseline"].items():
        problems += _row_problems(plugin, row, kinds)
    return problems


def load(root: Path) -> tuple[dict[str, Any], tuple[str, ...]]:
    """The web part of the table under `root`, its version and web rows, and the finding schema's criteria kinds it was
    checked against; VerifyError says what is wrong. The ai, mcp and scout rows (verify/ai.py, verify/mcp.py and
    verify/scout.py) are left out, so the web part's hash is the one every web verdict carried before they came."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
        schema = json.loads((root / FINDING_SCHEMA).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH} or {FINDING_SCHEMA}: {exc}") from exc
    kinds = schema_kinds(schema)
    problems = table_problems(doc, kinds)
    if problems:
        raise VerifyError("; ".join(problems))
    body = doc["verification"]
    table: dict[str, Any] = {"verification": {"version": body["version"], "web": body["web"]}}
    return table, kinds


def _status(c: Mapping[str, Any], reply: Mapping[str, Any]) -> bool | None:
    return all(want in ("x", got) for want, got in zip(c["value"], str(reply["status"]), strict=True))


def _values(c: Mapping[str, Any], reply: Mapping[str, Any]) -> list[str | None]:
    return [h[1] for h in reply["headers"] if h[0].lower() == c["name"]]


def _absent(c: Mapping[str, Any], reply: Mapping[str, Any]) -> bool | None:
    return not _values(c, reply)


def _present(c: Mapping[str, Any], reply: Mapping[str, Any]) -> bool | None:
    return bool(_values(c, reply))


def _matches(c: Mapping[str, Any], reply: Mapping[str, Any]) -> bool | None:
    values = _values(c, reply)
    if any(v is not None and re.fullmatch(c["value"], v) for v in values):
        return True
    # A value the record did not keep could have matched, so the reply cannot say.
    return None if None in values else False


def _body(c: Mapping[str, Any], reply: Mapping[str, Any]) -> bool | None:
    if c["value"] in reply["markers"]:
        return True
    # A marker past the cap would not have been seen.
    return None if reply["body_truncated"] else False


CHECKS: dict[str, Callable[[Mapping[str, Any], Mapping[str, Any]], bool | None]] = {
    "status_is": _status, "header_absent": _absent, "header_present": _present, "header_matches": _matches, "body_contains": _body,
}

# What a reply that misses a criterion showed, in the table's words.
MISSES = {
    "status_is": "status {status}, not {value}",
    "header_absent": "a {name} header",
    "header_present": "no {name} header",
    "header_matches": "no {name} header matching {value}",
    "body_contains": "a body without the marker {value}",
}



def _root() -> Path:
    """Where catalog/verification.yaml lives: the gate's root, or this checkout when Knight's runtime is not installed.

    scripts/check_repo.py imports this module on a runner that has only the scripts' own requirements, and knight.gate
    pulls in the OPA and key modules behind it; there the table is the checkout's own, three folders above this file.
    """
    try:
        from knight.gate import repo_root
    except ImportError:
        return Path(__file__).resolve().parents[3]
    return repo_root()


@functools.cache
def table() -> Table:
    """The table under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not cached."""
    doc, kinds = load(_root())
    rows: dict[int, dict[str, Any]] = doc["verification"]["web"]["zap_baseline"]
    headers = frozenset(c["name"] for row in rows.values() for c in row["criteria"] if c["kind"] in ("header_absent", "header_present", "header_matches"))
    markers = tuple(sorted({m for row in rows.values() for m in row["markers"]}))
    return Table(doc, kinds, table_sha256(doc), doc["verification"]["version"], rows, headers, markers)


def replayable(finding: Mapping[str, Any]) -> str | None:
    """Why a replay cannot judge this finding, or None when it can."""
    # Imported here: loot reads parse, and parse reads this module's header names.
    from knight import loot

    by, loc, std = finding["found_by"], finding["location"], finding["standards"]
    if (by.get("tool"), by.get("profile")) != SOURCE:
        return f"found by {by.get('tool')}/{by.get('profile')}, and {TABLE_PATH} judges only alerts from ZAP's baseline"
    plugin, ref = std.get("zap_plugin_id"), std.get("zap_alert_ref")
    t = table()
    row = t.rows.get(plugin) if type(plugin) is int else None
    if row is None:
        return f"ZAP rule {plugin} has no row in {TABLE_PATH} version {t.version}, so no replay can judge it"
    if ref not in row["alert_refs"]:
        return f"alert {ref} is a variant of ZAP rule {plugin} that {TABLE_PATH} does not judge"
    if loc["scheme"] not in row.get("schemes", SCHEMES):
        return f"ZAP rule {plugin} is judged only on {' and '.join(row['schemes'])}, and this finding was seen on {loc['scheme']}"
    if row.get("only_without_evidence") and finding.get("evidence_excerpt") is not None:
        return f"ZAP raised rule {plugin} here on a header value, and {TABLE_PATH} judges only the alert for a missing header"
    if loc["method"] not in METHODS:
        return f"it was seen with method {loc['method']}, and only GET and HEAD are replayed"
    if loc.get("path_truncated"):
        return "its path was cut short by the parser, so the request ZAP sent is not known whole"
    path = loc["path"]
    if not isinstance(path, str) or len(path) > MAX_PATH or not ORIGIN_FORM.fullmatch(path):
        return "its path is not in origin form, so the replay tool would refuse it"
    if any(isinstance(v, str) and loot.HANDLE_TEXT.search(v) for v in (loc["path"], loc.get("param"))):
        return "its path or parameter holds a secret, and Knight will not resend a secret"
    return None


def _arrived(reply: Any) -> bool:
    """A reply that came back whole: a status, no send error, and the fields parse.replay_v1 writes."""
    return (isinstance(reply, Mapping) and type(reply.get("status")) is int and reply.get("error") is None
            and isinstance(reply.get("headers"), list) and all(isinstance(h, list) and len(h) == 2 and isinstance(h[0], str) for h in reply["headers"])
            and isinstance(reply.get("markers"), list) and type(reply.get("body_truncated")) is bool)


def _meets(criteria: Sequence[Mapping[str, Any]], reply: Any) -> bool | None:
    """Whether one reply meets every criterion: None when it did not arrive or a criterion cannot be judged on it."""
    if not _arrived(reply):
        return None
    results = [CHECKS[c["kind"]](c, reply) for c in criteria]
    if False in results:
        return False
    return None if None in results else True


def _dropped(seen: Sequence[str]) -> str:
    """The reason of a not_reproduced verdict, from what each send showed in the table's words."""
    return f"all {SENDS} replies arrived and none met the criteria ({'; '.join(f'send {n}: {m}' for n, m in enumerate(seen, 1))})"


def _misses(criteria: Sequence[Mapping[str, Any]], reply: Mapping[str, Any]) -> str:
    return ", ".join(MISSES[c["kind"]].format(status=reply["status"], **c) for c in criteria if CHECKS[c["kind"]](c, reply) is False)


def judge(finding: Mapping[str, Any], responses: Sequence[Any]) -> Verdict:
    """The verdict three replay replies give on a finding, by its row of the table."""
    why = replayable(finding)
    row = table().rows.get(finding["standards"].get("zap_plugin_id")) if why is None else None
    if row is None:
        return Verdict("inconclusive", [], [], why or "no row")
    criteria = [dict(c) for c in row["criteria"]]
    met = [_meets(criteria, r) for r in responses]
    if len(responses) != SENDS or [r.get("send") if isinstance(r, Mapping) else None for r in responses] != list(range(1, SENDS + 1)):
        return Verdict("inconclusive", criteria, met, f"the replay gave {len(responses)} replies in place of sends 1 to {SENDS}, and a verdict needs all {SENDS}")
    for n, (reply, m) in enumerate(zip(responses, met, strict=True), 1):
        if m is None:
            if not _arrived(reply):
                return Verdict("inconclusive", criteria, met, f"send {n} did not arrive whole, and a verdict needs all {SENDS} replies")
            return Verdict("inconclusive", criteria, met, f"send {n} cannot be judged: a value or body part the criteria read was not kept")
    hits = met.count(True)
    if hits == SENDS:
        return Verdict("reproduced", criteria, met, f"all {SENDS} replies met every criterion")
    if hits == 0:
        return Verdict("not_reproduced", criteria, met, _dropped([_misses(criteria, r) for r in responses]))
    return Verdict("inconclusive", criteria, met, f"the replies disagree: {hits} of {SENDS} met the criteria")


def _calls(n: int) -> str:
    return f"{n} call{'' if n == 1 else 's'}"


def judge_replays(finding: Mapping[str, Any], calls: Sequence[Sequence[Any]]) -> Verdict:
    """The verdict the replies of one replay call of three sends, or of three one-send calls, give on a finding.

    `calls` holds each call's replies, in chain order. One call of three is
    judged exactly as `judge` judges it. Three calls of one are joined, and
    each reply is copied with its send set to its position from 1, so the
    unchanged judge reads them as one replay and a reason that names a send
    names the call. Any other shape, a call with no reply included, is
    inconclusive: a verdict needs all three replies, and no call counts for
    another.
    """
    counts = [len(c) for c in calls]
    if counts == [SENDS]:
        return judge(finding, calls[0])
    joined = [{**r, "send": n} if isinstance(r, Mapping) else r for n, r in enumerate((r for c in calls for r in c), 1)]
    verdict = judge(finding, joined)
    if counts == [1] * SENDS or replayable(finding) is not None:
        return verdict
    if 0 in counts:
        reason = f"replay call {counts.index(0) + 1} of {len(counts)} gave no reply, and a verdict needs all {SENDS} replies"
    else:
        reason = (f"the replay gave {sum(counts)} replies from {_calls(len(counts))} in place of one call of {SENDS} or {SENDS} calls of one, "
                  f"and a verdict needs all {SENDS} replies")
    return Verdict("inconclusive", verdict.criteria, verdict.met, reason)


def fixture_problems(folder: Path) -> list[str]:
    """Each row judged on its fixtures in `folder`: <plugin id>-positive.jsonl must reproduce and -negative.jsonl must not.

    The repository checker runs this, so a judge that confirms everything, or
    one that drops everything, fails the build. Each fixture is judged through
    `judge_replays` as one call of three and as three calls of one, and both
    must give the wanted result. The fixtures are replay tool
    output, read through the registry's replay_v1 entry and its field check,
    as the run loop reads it.
    """
    from knight import parse

    problems = []
    for plugin, row in sorted(table().rows.items()):
        finding = {
            "found_by": {"lane": "web", "tool": SOURCE[0], "profile": SOURCE[1]},
            "standards": {"zap_plugin_id": plugin, "zap_alert_ref": row["alert_refs"][0]},
            "location": {"scheme": row.get("schemes", SCHEMES)[0], "method": "GET", "path": "/", "path_truncated": False, "param": None},
            "evidence_excerpt": None,
        }
        for kind, want in (("positive", "reproduced"), ("negative", "not_reproduced")):
            name = f"{plugin}-{kind}.jsonl"
            try:
                responses = parse.parse("replay_v1", (folder / name).read_bytes())
            except (OSError, parse.ParseError) as exc:
                problems.append(f"{name}: cannot read the fixture for row {plugin}: {exc}")
                continue
            # Judged both ways a replay is made: as one call of three sends, and as three one-send calls, each of
            # which prints its one reply as send 1. One line per fixture, for the first way that gets it wrong.
            for way, calls in (("as one call", [responses]), (f"as {SENDS} calls of one send", [[{**r, "send": 1}] for r in responses])):
                got = judge_replays(finding, calls)
                if got.result != want:
                    problems.append(f"{name}: row {plugin} judged it {got.result} {way}, not {want} ({got.reason})")
                    break
    return problems
