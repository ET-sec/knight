"""The web judge: whether three replay replies reproduce a finding from ZAP's baseline or ZAP's active scan.

The criteria live in catalog/verification.yaml, one section per source
(SOURCES) and one row per ZAP plugin id in it; a finding is judged only by
the section of the work that found it. The table is
loaded and checked on first use (`table()`), never when this module is
imported, so a broken table stops only what judges or parses a replay and
never the kill switch. A table that is missing or malformed raises
VerifyError, so no replay is judged by a rule that was not written down.
`table().sha256` is the SHA-256 of the canonical JSON of the table's web part (its
version and web rows; verify/ai.py reads the ai rows), and every verdict carries it.

`replayable(finding)` says why a finding cannot be judged (no row for its
rule in its source's section, a variant or scheme the row does not judge,
evidence the row does not judge, another source or method,
a path the parser cut, a path the replay tool would refuse, a loot
placeholder) or returns None. `judge(finding,
responses)` reads the records parse.replay_v1 made of one replay call's
three sends and returns a Verdict:

- `reproduced` when all three replies arrived and each meets every
  criterion of the row;
- `not_reproduced` when all three arrived and none meets them, except for
  a row that judges an alert on its status line alone
  (only_with_status_evidence) while a payload reply still got that status
  (`_inconclusive_if_status_kept`), which is inconclusive;
- `inconclusive` otherwise: fewer than three replies, a send that failed or
  got no status, replies that disagree, a truncated body a criterion needs, a
  header value the record does not keep, or a finding that is not replayable.

So a drop needs three replies that all arrived and all missed, and anything
the replay could not show leaves the finding a candidate.

A row that reads the reply's body (a body_contains criterion, `needs_control`)
is verified on a marker word, and a page that shows the word to every request
would meet it. Such a replay therefore ends with one control send: the same
request with the attacked parameter left empty (`control_path`), and the
record of that send is marked `control`. `reproduced` then also needs the
control reply to have arrived whole, with the normal answer the row's
`control` names in the table (a 2xx status and a body that is not empty), and
without any marker the row reads; a control reply that got another answer
(a redirect, an error or an empty body), holds a marker, was cut before it
could be ruled out, did not arrive, or is missing leaves the finding a
candidate. The payload replies' status is never compared with the control's,
so an error page that holds the marker against a normal page without it
verifies. A drop needs no control.
A row that reads no body takes no control send, and a replay that holds one
for it is inconclusive. The three replies a verdict counts are the payload
replies alone.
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

from urllib.parse import unquote_plus

import yaml

from knight.verify import VerifyError

TABLE_PATH = "catalog/verification.yaml"
FINDING_SCHEMA = "schemas/finding.schema.json"
SENDS = 3  # replies one replay call gets back, and the number a verdict needs
CONTROLS = 1  # control sends a replay of a row that reads the body adds, after the sends (needs_control)
CRITERIA_MAX = 8  # schemas/finding.schema.json reproduce.criteria maxItems
VALUE_MAX = 256  # schemas/finding.schema.json criteria value maxLength
REASON_MAX = 512  # schemas/finding.schema.json verification.reason maxLength
BASELINE = ("zap", "baseline")
ACTIVE = ("zap", "active")
# The work whose findings the table judges, each by its own section of verification.web. The baseline section is
# required; the active one may be absent, as it was before ZAP's active scan.
SOURCES = {BASELINE: "zap_baseline", ACTIVE: "zap_active"}
METHODS = ("GET", "HEAD")
SCHEMES = ("http", "https")
ROW_KEYS = {"alert_refs", "criteria", "markers"}
ROW_OPTIONAL = {"schemes", "only_without_evidence", "only_with_marker_evidence", "only_with_status_evidence", "control"}
# The keys that narrow a row to the alerts whose evidence it judges; a row has at most one of them.
EVIDENCE_KEYS = ("only_with_marker_evidence", "only_with_status_evidence", "only_without_evidence")
# The answer a control send must get to count, as a row that reads the body states it: a status in the 2xx class, the
# whole class or a narrower one, and a body that is not empty.
CONTROL_KEYS = {"status_is", "body"}
CONTROL_STATUS = re.compile(r"^2[0-9x][0-9x]$")
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9a-z-]{1,256}$")  # an HTTP token (RFC 9110), lowercase
STATUS = re.compile(r"^[1-5][0-9x][0-9x]$")
# An HTTP status line as ZAP writes a reply's in an alert's evidence: a version, a three digit status and an optional reason
# phrase of letters. Knight's fixed pattern, matched in full against the evidence, which is text a target shaped and is
# never compiled, copied or printed; the row's only_with_status_evidence names the status (`_status_line_is`).
STATUS_LINE = re.compile(r"HTTP/(?:1\.[01]|2) ([1-5][0-9]{2})(?: [A-Za-z][A-Za-z' -]{0,62})?")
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
    rows: dict[tuple[str, str], dict[int, dict[str, Any]]]  # by source (SOURCES), then by ZAP plugin id
    headers: frozenset[str]  # the header names whose values a replay record keeps (parse.replay_v1), from every section
    markers: tuple[str, ...]  # the fixed body strings a replay record looks for, from every section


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


def _row_problems(section: str, plugin: Any, row: Any, kinds: Sequence[str]) -> list[str]:
    at = f"{TABLE_PATH}: web.{section}.{plugin}"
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
    if row.get("only_with_marker_evidence", True) is not True:
        problems.append(f"{at}: only_with_marker_evidence is true when present")
    elif "only_with_marker_evidence" in row and not markers:
        problems.append(f"{at}: only_with_marker_evidence needs the row's markers")
    if "only_with_status_evidence" in row and not (isinstance(row["only_with_status_evidence"], str) and STATUS.fullmatch(row["only_with_status_evidence"])):
        problems.append(f"{at}: only_with_status_evidence names a status, three characters, a digit or x each, such as 500 or 5xx")
    if sum(k in row for k in EVIDENCE_KEYS) > 1:
        problems.append(f"{at}: a row has at most one of {', '.join(EVIDENCE_KEYS[:-1])} and {EVIDENCE_KEYS[-1]}")
    if criteria and not wrong:
        problems += _control_problems(at, row)
    return problems


def _control_problems(at: str, row: Mapping[str, Any]) -> list[str]:
    """A row that reads the body states the answer its control send must get to count; no other row holds one."""
    if not needs_control(row):
        return [f"{at}: control is only for a row that reads the body"] if "control" in row else []
    if "control" not in row:
        return [f"{at}: a row that reads the body holds control, the answer its control send must get to count"]
    control = row["control"]
    if (not isinstance(control, dict) or set(control) != CONTROL_KEYS or not isinstance(control["status_is"], str)
            or not CONTROL_STATUS.fullmatch(control["status_is"]) or control["body"] != "not_empty"):
        return [f"{at}: control is a mapping of status_is, a 2xx status such as 2xx or 200, and body, not_empty"]
    return []


def table_problems(doc: Any, kinds: Sequence[str]) -> list[str]:
    """What is wrong with a parsed table, as one line each; empty when it may be used."""
    if not isinstance(doc, dict) or list(doc) != ["verification"]:
        return [f"{TABLE_PATH}: the file holds one top-level key, verification"]
    body = doc["verification"]
    if not isinstance(body, dict) or not {"version", "web"} <= set(body) <= {"version", "web", "ai", "mcp", "scout"} or type(body["version"]) is not int or body["version"] < 1:
        return [f"{TABLE_PATH}: verification holds version, a positive integer, and web, and may hold ai, mcp and scout (verify/ai.py, verify/mcp.py and verify/scout.py check them)"]
    web = body["web"]
    sections = set(SOURCES.values())
    if (not isinstance(web, dict) or SOURCES[BASELINE] not in web or not set(web) <= sections
            or not all(isinstance(rows, dict) and rows for rows in web.values())):
        return [f"{TABLE_PATH}: verification.web holds zap_baseline, the rows for ZAP's baseline, and may hold zap_active, "
                "the rows for ZAP's active scan"]
    problems = []
    for section, rows in web.items():
        for plugin, row in rows.items():
            problems += _row_problems(section, plugin, row, kinds)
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
    web = doc["verification"]["web"]
    rows: dict[tuple[str, str], dict[int, dict[str, Any]]] = {source: web.get(section) or {} for source, section in SOURCES.items()}
    every = [row for section in rows.values() for row in section.values()]
    headers = frozenset(c["name"] for row in every for c in row["criteria"] if c["kind"] in ("header_absent", "header_present", "header_matches"))
    markers = tuple(sorted({m for row in every for m in row["markers"]}))
    return Table(doc, kinds, table_sha256(doc), doc["verification"]["version"], rows, headers, markers)


def _row(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """The row of the finding's own source section for its rule, or None."""
    by, plugin = finding["found_by"], finding["standards"].get("zap_plugin_id")
    section = table().rows.get((by.get("tool"), by.get("profile")))
    return section.get(plugin) if section is not None and type(plugin) is int else None


def has_row(finding: Mapping[str, Any]) -> bool:
    """Whether the section of the finding's own source has a row for its rule; findings._read moves found_by on it."""
    return _row(finding) is not None


def needs_control(row: Mapping[str, Any]) -> bool:
    """Whether a replay of this row's findings needs a control send: the row reads a marker in the reply's body."""
    return any(c["kind"] == "body_contains" for c in row["criteria"])


def control_path(path: Any, param: Any) -> str | None:
    """The finding's path with the attacked parameter's value left empty, or None when that request cannot be built.

    The query must hold the parameter ZAP named exactly once, with a value; its name is matched as the path writes it
    with `+` read as a space and each percent escape decoded, and is kept as written. Everything else stays as it was.
    """
    if not isinstance(path, str) or not isinstance(param, str) or not param:
        return None
    base, mark, query = path.partition("?")
    if not mark:
        return None
    parts = query.split("&")
    hits = [n for n, part in enumerate(parts) if unquote_plus(part.partition("=")[0]) == param]
    if len(hits) != 1:
        return None
    name, equals, value = parts[hits[0]].partition("=")
    if not equals or not value:
        return None
    parts[hits[0]] = name + "="
    return f"{base}?{'&'.join(parts)}"


def control_for(finding: Mapping[str, Any]) -> str | None:
    """The control path a replay of this finding sends, or None when its row takes no control send or it has no row."""
    row = _row(finding)
    if row is None or not needs_control(row):
        return None
    loc = finding["location"]
    return control_path(loc.get("path"), loc.get("param"))


def _is_control(reply: Any) -> bool:
    return isinstance(reply, Mapping) and reply.get("control") is True


def _control_status(row: Mapping[str, Any]) -> str | None:
    """The status a control reply must get by the row's control, or None when the row states no control (_control_problems)."""
    control = row.get("control")
    if not isinstance(control, Mapping) or control.get("body") != "not_empty":
        return None
    status = control.get("status_is")
    return status if isinstance(status, str) and CONTROL_STATUS.fullmatch(status) else None


def _healthy(status: str, reply: Mapping[str, Any]) -> bool:
    """Whether a control reply that arrived whole got a normal answer: that status, and a body that is not empty."""
    return _status({"value": status}, reply) is True and type(reply.get("body_bytes")) is int and reply["body_bytes"] > 0


def _status_line_is(status: str, evidence: Any) -> bool:
    """Whether an alert's evidence is, in full, an HTTP status line whose status is the table's `status` (x: any digit)."""
    line = STATUS_LINE.fullmatch(evidence) if isinstance(evidence, str) else None
    return line is not None and all(want in ("x", got) for want, got in zip(status, line[1], strict=True))


def replayable(finding: Mapping[str, Any]) -> str | None:
    """Why a replay cannot judge this finding, or None when it can."""
    # Imported here: loot reads parse, and parse reads this module's header names.
    from knight import loot

    by, loc, std = finding["found_by"], finding["location"], finding["standards"]
    if (by.get("tool"), by.get("profile")) not in SOURCES:
        return f"found by {by.get('tool')}/{by.get('profile')}, and {TABLE_PATH} judges only alerts from ZAP's baseline and ZAP's active scan"
    plugin, ref = std.get("zap_plugin_id"), std.get("zap_alert_ref")
    t = table()
    row = _row(finding)
    if row is None:
        return f"ZAP rule {plugin} has no row in {TABLE_PATH} version {t.version}, so no replay can judge it"
    if ref not in row["alert_refs"]:
        return f"alert {ref} is a variant of ZAP rule {plugin} that {TABLE_PATH} does not judge"
    if loc["scheme"] not in row.get("schemes", SCHEMES):
        return f"ZAP rule {plugin} is judged only on {' and '.join(row['schemes'])}, and this finding was seen on {loc['scheme']}"
    if row.get("only_without_evidence") and finding.get("evidence_excerpt") is not None:
        return f"ZAP raised rule {plugin} here on a header value, and {TABLE_PATH} judges only the alert for a missing header"
    evidence = finding.get("evidence_excerpt")
    if row.get("only_with_marker_evidence") and not (isinstance(evidence, str) and any(m in evidence for m in row["markers"])):
        return f"ZAP raised rule {plugin} here on evidence without a marker of its row, and {TABLE_PATH} judges only the alert whose evidence holds one"
    if "only_with_status_evidence" in row and not _status_line_is(row["only_with_status_evidence"], evidence):
        return (f"ZAP raised rule {plugin} here on evidence that is not the status line of a reply with status {row['only_with_status_evidence']}, "
                f"and {TABLE_PATH} judges only the alert whose evidence is one")
    if loc["method"] not in METHODS:
        return f"it was seen with method {loc['method']}, and only GET and HEAD are replayed"
    if loc.get("path_truncated"):
        return "its path was cut short by the parser, so the request ZAP sent is not known whole"
    path = loc["path"]
    if not isinstance(path, str) or len(path) > MAX_PATH or not ORIGIN_FORM.fullmatch(path):
        return "its path is not in origin form, so the replay tool would refuse it"
    if any(isinstance(v, str) and loot.HANDLE_TEXT.search(v) for v in (loc["path"], loc.get("param"))):
        return "its path or parameter holds a secret, and Knight will not resend a secret"
    if needs_control(row) and control_path(path, loc.get("param")) is None:
        return (f"ZAP rule {plugin} is verified on a marker in the reply, which needs a control send with the attacked parameter "
                "left empty, and this request has no one parameter ZAP named with a value to empty")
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
    """The verdict three replay replies, and for a row that reads the body one control reply, give on a finding."""
    why = replayable(finding)
    row = _row(finding) if why is None else None
    if row is None:
        return Verdict("inconclusive", [], [], why or "no row")
    controls = [r for r in responses if _is_control(r)]
    payload = [r for r in responses if not _is_control(r)]
    verdict = _inconclusive_if_status_kept(row, _judge_payload(row, payload), payload)
    if not controls and not (needs_control(row) and verdict.result == "reproduced"):
        return verdict
    criteria, met = verdict.criteria, verdict.met
    plugin = finding["standards"].get("zap_plugin_id")
    if not needs_control(row):
        return Verdict("inconclusive", criteria, met, f"the replay holds a control send, and ZAP rule {plugin} reads no body and takes none")
    if len(controls) > CONTROLS or (controls and (responses[-1] is not controls[0] or controls[0].get("send") != SENDS + 1)):
        return Verdict("inconclusive", criteria, met, f"the replay holds {len(controls)} control sends, and a verdict takes exactly one, last, as send {SENDS + 1}")
    if verdict.result != "reproduced":
        return verdict
    if not controls:
        return Verdict("inconclusive", criteria, met, f"all {SENDS} replies met every criterion, and no control send without the attack value came back "
                                                      "to show the marker is not on every page")
    if not _arrived(controls[0]):
        return Verdict("inconclusive", criteria, met, f"all {SENDS} replies met every criterion, and the control send without the attack value "
                                                      "did not arrive whole")
    # A redirect, an error or an empty page lacks the marker for reasons that have nothing to do with the parameter, so
    # only a normal answer shows anything. The payload replies' status is never compared with the control's.
    status = _control_status(row)
    if status is None or not _healthy(status, controls[0]):
        return Verdict("inconclusive", criteria, met, f"all {SENDS} replies met every criterion, and the control send without the attack value "
                                                      f"did not get a normal answer (status {status or '2xx'} with a body that is not empty), "
                                                      "so the marker missing from it shows nothing")
    seen = [_body(c, controls[0]) for c in criteria if c["kind"] == "body_contains"]
    if True in seen:
        return Verdict("inconclusive", criteria, met, f"all {SENDS} replies met every criterion, and the control send without the attack value "
                                                      "held the marker too, so the marker does not show the attack")
    if None in seen:
        return Verdict("inconclusive", criteria, met, f"all {SENDS} replies met every criterion, and the control send without the attack value "
                                                      "was cut before the marker could be ruled out")
    return Verdict("reproduced", criteria, met, f"all {SENDS} replies met every criterion, and the control send without the attack value held no marker of the row")


def _inconclusive_if_status_kept(row: Mapping[str, Any], verdict: Verdict, payload: Sequence[Any]) -> Verdict:
    """A drop of an alert a row judges on its status line alone, turned inconclusive while a payload reply still got that
    status: the replay repeated what the alert rested on, and only the marker, which the alert never showed, is missing
    (a target with another database, or an error page that does not echo the error). reproduced is never touched."""
    status = row.get("only_with_status_evidence")
    if verdict.result != "not_reproduced" or not isinstance(status, str):
        return verdict
    if not any(_arrived(r) and _status({"value": status}, r) is True for r in payload):
        return verdict
    return Verdict("inconclusive", verdict.criteria, verdict.met,
                   f"no payload reply held the marker, and a payload reply still got status {status}, the status the alert's evidence "
                   "showed, so the replay repeated what the alert rested on and cannot drop it")


def _judge_payload(row: Mapping[str, Any], responses: Sequence[Any]) -> Verdict:
    """The verdict the three payload replies give by the row's criteria, before any control send is read."""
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
    names the call. A control reply, which the first call of a row that reads
    the body carries after its payload send, is set after the three, as send
    4. Only payload replies count toward the shape. Any other shape, a call with no reply included, is
    inconclusive: a verdict needs all three replies, and no call counts for
    another.
    """
    # Only payload replies count toward the shape; a control reply is set after them, as one call of three prints it.
    counts = [sum(1 for r in c if not _is_control(r)) for c in calls]
    if counts == [SENDS]:
        return judge(finding, calls[0])
    payload = [{**r, "send": n} if isinstance(r, Mapping) else r for n, r in enumerate((r for c in calls for r in c if not _is_control(r)), 1)]
    controls = [{**r, "send": n} for n, r in enumerate((r for c in calls for r in c if _is_control(r)), len(payload) + 1)]
    verdict = judge(finding, payload + controls)
    if counts == [1] * SENDS or replayable(finding) is not None:
        return verdict
    if 0 in counts:
        reason = f"replay call {counts.index(0) + 1} of {len(counts)} gave no reply, and a verdict needs all {SENDS} replies"
    else:
        reason = (f"the replay gave {sum(counts)} replies from {_calls(len(counts))} in place of one call of {SENDS} or {SENDS} calls of one, "
                  f"and a verdict needs all {SENDS} replies")
    return Verdict("inconclusive", verdict.criteria, verdict.met, reason)


def fixture_problems(folder: Path) -> list[str]:
    """Each row judged on its fixtures in `folder`: <plugin id>-positive.jsonl must reproduce and -negative.jsonl must not,
    and for a row that reads the body (`needs_control`), -static.jsonl, a page that shows the marker to every request
    and to the control send too, must be inconclusive.

    The repository checker runs this, so a judge that confirms everything, or
    one that drops everything, fails the build. Each fixture is judged through
    `judge_replays` as one call of three and as three calls of one, and both
    must give the wanted result. The fixtures are replay tool
    output, read through the registry's replay_v1 entry and its field check,
    as the run loop reads it.
    """
    from knight import parse

    problems = []
    for (tool, prof), plugin, row in sorted(((source, plugin, row) for source, rows in table().rows.items() for plugin, row in rows.items()), key=lambda r: (r[0], r[1])):
        # A row that reads the body is replayed with a control send, so its finding names an attacked parameter.
        control = needs_control(row)
        finding = {
            "found_by": {"lane": "web", "tool": tool, "profile": prof},
            "standards": {"zap_plugin_id": plugin, "zap_alert_ref": row["alert_refs"][0]},
            "location": {"scheme": row.get("schemes", SCHEMES)[0], "method": "GET", "path": "/?q=%27%28" if control else "/", "path_truncated": False,
                         "param": "q" if control else None},
            # The evidence a row that reads it judges: one of its markers, or a status line of its status.
            "evidence_excerpt": (row["markers"][0] if row.get("only_with_marker_evidence")
                                 else f"HTTP/1.1 {row['only_with_status_evidence'].replace('x', '0')}" if "only_with_status_evidence" in row else None),
        }
        # Such a row also has a fixture of a page that shows the marker to every request, the control send included,
        # which must not verify.
        fixtures = [("positive", "reproduced"), ("negative", "not_reproduced")] + ([("static", "inconclusive")] if control else [])
        for kind, want in fixtures:
            name = f"{plugin}-{kind}.jsonl"
            try:
                responses = parse.parse("replay_v1", (folder / name).read_bytes())
            except (OSError, parse.ParseError) as exc:
                problems.append(f"{name}: cannot read the fixture for row {plugin}: {exc}")
                continue
            # Judged both ways a replay is made: as one call of three sends, and as three one-send calls, each of
            # which prints its one reply as send 1, the first of them followed by the control send as send 2. One line
            # per fixture, for the first way that gets it wrong.
            split = [[{**r, "send": 1}] for r in responses if not _is_control(r)]
            if split:
                split[0] += [{**r, "send": 2} for r in responses if _is_control(r)]
            for way, calls in (("as one call", [responses]), (f"as {SENDS} calls of one send", split)):
                got = judge_replays(finding, calls)
                if got.result != want:
                    problems.append(f"{name}: row {plugin} judged it {got.result} {way}, not {want} ({got.reason})")
                    break
    return problems
