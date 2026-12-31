"""The web judge: whether three replay replies reproduce a finding from ZAP's baseline or ZAP's active scan.

The criteria live in catalog/verification.yaml, one section per source
(SOURCES) and one row per ZAP plugin id in it; a finding is judged only by
the section of the work that found it. The table is
loaded and checked on first use (`table()`), never when this module is
imported, so a broken table stops only what judges or parses a replay and
never the kill switch. A table that is missing or malformed raises
VerifyError, so no replay is judged by a rule that was not written down.
`table().sha256` is the SHA-256 of the canonical JSON of the table's web part (its
version and web rows; verify/ai.py reads the ai rows), and every web verdict carries it;
every other verdict carries the hash of the part or row that judged it.

`replayable(finding)` says why a finding cannot be judged (no row for its
rule in its source's section, a variant or scheme the row does not judge,
evidence the row does not judge, another source or method,
a path the parser cut, a path the replay tool would refuse, a loot
placeholder) or returns None. `judge(finding,
responses)` reads the records parse.replay_v1 made of one replay call's
three sends and returns a Verdict:

- `reproduced` when all three replies arrived and each meets every
  criterion of the row, except for a row that looks for a missing header while
  a payload reply is no page of the application's (ABSENT_ON), and for any row
  while a payload reply got a status a gateway or a proxy sends in the
  application's place (IN_PLACE), which are inconclusive
  (`_inconclusive_if_unsettled`), and except while a payload reply holds the
  header or the marker on an error page that may be a filter's own, which is
  inconclusive too (`_inconclusive_if_a_filters`);
- `not_reproduced` when all three arrived and none meets them, except for
  a row that judges an alert on its status line alone
  (only_with_status_evidence) while a payload reply still got that status
  (`_inconclusive_if_status_kept`), and except while a payload reply got a
  status that cannot say the finding is gone (`_inconclusive_if_unsettled`),
  which are inconclusive;
- `inconclusive` otherwise: fewer than three replies, a send that failed or
  got no status, replies that disagree, a truncated body a criterion needs, a
  header value the record does not keep, or a finding that is not replayable.

So a drop needs three replies that all arrived, all missed and each have a
2xx, a 404 or a 410, or the status the row asks for,
and anything the replay could not show leaves the finding a candidate.
A missing header is confirmed on a 2xx alone, a header
that is seen on a 2xx or a 3xx, and a marker on a 2xx or on the status the
row's own evidence names; nothing a 407, 429, 502, 503 or
504 reply holds confirms a finding. A
block page sent with status 200 still reads as a page without the finding.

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
so a page with the status 500 the alert showed that holds the marker against
a normal page without it verifies. A drop needs the same normal answer, and one that is another page than
the payload replies: a target that does not answer
the harmless request, or answers every request with one page, shows nothing by a
marker it lacks.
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

`judge_race(finding, records, copies=, limit=, request_sha256=)` judges a
race call's copies (parse.replay_burst_v1) by the table's race part, one row
per single-use action: `reproduced` when every copy's reply arrived and more
than `limit` took a use, `not_reproduced` when every reply arrived, at least
one and at most `limit` took one and the rest got a refusal the row names,
and `inconclusive` otherwise. A row that names a read of the action's own
count of its uses (`uses`) also needs that count to back the replies, read
before and after the burst, or the burst is `inconclusive`; a row without one
is judged on the replies alone. Its verdict carries the race part's own hash
(`race_table().sha256`), which `table().sha256` does not cover. `knight verify`
hands it each finished burst of a race condition finding (findings.race_tally).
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
FINDING_SCHEMA_PATH = "config/schemas/finding.schema.json"
SENDS = 3  # replies one replay call gets back, and the number a verdict needs
CONTROLS = 1  # control sends a replay of a row that reads the body adds, after the sends (needs_control)
CRITERIA_MAX = 8  # config/schemas/finding.schema.json reproduce.criteria maxItems
VALUE_MAX = 256  # config/schemas/finding.schema.json criteria value maxLength
REASON_MAX = 512  # config/schemas/finding.schema.json verification.reason maxLength
BASELINE = ("zap", "baseline")
ACTIVE = ("zap", "active")
API = ("zap", "api")
# The work whose findings the table judges, each by its own section of verification.web. The baseline section is
# required; the active one may be absent, as it was before ZAP's active scan. ZAP's API scan runs the active scan's
# policy, so its findings are judged by the active section.
SOURCES = {BASELINE: "zap_baseline", ACTIVE: "zap_active", API: "zap_active"}
# A source judged by another's rows: the table keeps one set of rows per section, under the source that owns it, so
# the fixture check judges each row once.
JUDGED_AS = {API: ACTIVE}
METHODS = ("GET", "HEAD")
# The methods that change state on the target. The judge never replays one (replayable); only the signed send profile
# of the replay tool resends one, once (containers/replay/replay.py STATE_METHODS, which tests/test_replay.py holds equal).
STATE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
SCHEMES = ("http", "https")
ROW_KEYS = {"alert_refs", "criteria", "markers"}
ROW_OPTIONAL = {"schemes", "only_without_evidence", "only_with_marker_evidence", "only_with_status_evidence", "control"}
# The keys that narrow a row to the alerts whose evidence it judges; a row has at most one of them.
EVIDENCE_KEYS = ("only_with_marker_evidence", "only_with_status_evidence", "only_without_evidence")
# The out-of-band application security testing (OAST) callback section of verification.web: the blind active-scan rules a
# callback confirms (judge_callback), keyed by ZAP plugin id, each row holding alert_refs alone. A blind alert carries no
# reply a replay reads, so it is confirmed only by an interaction the listener recorded carrying the call's own token.
CALLBACK_SECTION = "callback"
CALLBACK_SOURCE = ACTIVE  # the work whose findings a callback confirms: ZAP's active scan, which plants the callback URL
CALLBACK_ROW_KEYS = {"alert_refs"}
# The call token's shape, a mirror of parse.CALLBACK_TOKEN, held here so the judge never imports the listener's parser to
# match a token; tests/test_verify.py holds the two to the same pattern. A canonical UUID, 8-4-4-4-12 lowercase
# hexadecimal characters joined by four hyphens, the one shape ZAP's callback service plants.
CALLBACK_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The fixed stand-in call token the callback fixtures carry, so callback_fixture_problems judges each row's positive and
# negative fixture without a live call; a UUID of lowercase hexadecimal characters that opens nothing.
FIXTURE_TOKEN = "cafecafe-cafe-cafe-cafe-cafecafecafe"  # gitleaks:allow
# The answer a control send must get to count, as a row that reads the body states it: a status in the 2xx class, the
# whole class or a narrower one, and a body that is not empty.
CONTROL_KEYS = {"status_is", "body"}
CONTROL_STATUS = re.compile(r"^2[0-9x][0-9x]$")
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9a-z-]{1,256}$")  # an HTTP token (RFC 9110), lowercase
STATUS = re.compile(r"^[1-5][0-9x][0-9x]$")
# The statuses that can drop a finding: any 2xx, a page that was read, and 404 and 410, a page that is not there.
# Any other status, a redirect to a sign-in page or a filter's 400 among them, settles nothing (_settles).
GONE = frozenset({404, 410})
# The first digits of the statuses that show what the application itself sends, by the header a row finds missing: a 2xx,
# and for Strict-Transport-Security a redirect too, since a redirect over https is to carry it. A web
# filter's page, a sign-in redirect or a fault lacks every header, whether or not the application sends it.
ABSENT_ON = {"strict-transport-security": (2, 3)}
ABSENT_ON_ANY = (2,)
# The statuses a gateway in front of the application sends in its place, the four the quiet target's count takes for no
# answer, and with them a proxy's own 407. What such a reply holds may be the gateway's, so
# it confirms nothing.
GATEWAY = frozenset({429, 502, 503, 504})
IN_PLACE = GATEWAY | {407}
# The first digits of the statuses on which a header a row finds is taken for the application's: a page and a redirect. A web
# filter answers with an error page of its own, and its Server header names the filter's version.
SEEN_ON = (2, 3)
# An HTTP status line as ZAP writes a reply's in an alert's evidence: a version, a three digit status and an optional reason
# phrase of letters. Knight's fixed pattern, matched in full against the evidence, which is text a target shaped and is
# never compiled, copied or printed; the row's only_with_status_evidence names the status (`_status_line_is`).
STATUS_LINE = re.compile(r"HTTP/(?:1\.[01]|2) ([1-5][0-9]{2})(?: [A-Za-z][A-Za-z' -]{0,62})?")
# Copies of containers/replay/replay.py PATH and MAX_PATH: the tool is standard library only and runs in its own image, so it is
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
    callbacks: dict[int, dict[str, Any]]  # the blind rules a callback confirms (CALLBACK_SECTION), by ZAP plugin id


class Verdict(NamedTuple):
    """What a replay showed: the result, the row's criteria, whether each send met them (None: it cannot say), and why."""

    result: str
    criteria: list[dict[str, Any]]
    met: list[bool | None]
    reason: str


class CallbackVerdict(NamedTuple):
    """What the listener's interactions showed on a blind finding: the result, the audit chain entry of the interaction
    that confirmed it (`chain_seq`), that interaction's index in its record and the SHA-256 of its raw bytes, the
    criteria rows' hash, and why. `chain_seq`, `interaction_index` and `interaction_sha256` are None when nothing
    confirmed it."""

    result: str
    chain_seq: int | None
    interaction_index: int | None
    interaction_sha256: str | None
    criteria_sha256: str
    reason: str


def table_sha256(doc: Mapping[str, Any]) -> str:
    """The SHA-256 of the table's canonical JSON: sorted keys, no spaces, plugin ids as JSON writes them."""
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def schema_kinds(schema: Mapping[str, Any]) -> tuple[str, ...]:
    """The criteria kinds the finding schema allows, from its reproduce block."""
    try:
        kinds = schema["$defs"]["reproduce"]["properties"]["criteria"]["items"]["properties"]["kind"]["enum"]
    except (KeyError, TypeError) as exc:
        raise VerifyError(f"{FINDING_SCHEMA_PATH} does not list the criteria kinds") from exc
    return tuple(kinds)


def _criterion_problems(at: str, c: Any, kinds: Sequence[str], markers: Sequence[str]) -> list[str]:
    if not isinstance(c, dict) or set(c) != {"kind", "name", "value"}:
        return [f"{at}: a criterion is a mapping of exactly kind, name and value"]
    kind, name, value = c["kind"], c["name"], c["value"]
    if kind not in kinds or kind not in CHECKS:
        return [f"{at}: kind {kind!r} is not one of {', '.join(kinds)} in {FINDING_SCHEMA_PATH}"]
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
        # The longest drop reason the row can give: every criterion missed on every send, with a three digit status, the
        # statuses of pages that are not there (_rests_on) and, for a row that reads the page, HIDES.
        worst = _dropped([", ".join(MISSES[c["kind"]].format(status="000", **c) for c in criteria)] * SENDS) + RESTS_ON.format("404 and 410") + (HIDES if needs_control(row) else "")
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


def _callback_row_problems(plugin: Any, row: Any) -> list[str]:
    """A callback row names the blind rule a callback confirms and holds alert_refs alone; it keeps no replay criteria."""
    at = f"{TABLE_PATH}: web.{CALLBACK_SECTION}.{plugin}"
    if type(plugin) is not int or plugin <= 0:
        return [f"{at}: a ZAP plugin id is a positive integer"]
    if not isinstance(row, dict) or set(row) != CALLBACK_ROW_KEYS:
        return [f"{at}: a callback row holds alert_refs alone"]
    refs = row["alert_refs"]
    ref = re.compile(rf"^{plugin}(-[0-9]+)?$")
    if not isinstance(refs, list) or not refs or not all(isinstance(r, str) and ref.fullmatch(r) for r in refs):
        return [f"{at}: alert_refs lists the rule's alert references, each {plugin} or {plugin}-<n>"]
    return []


def table_problems(doc: Any, kinds: Sequence[str]) -> list[str]:
    """What is wrong with a parsed table, as one line each; empty when it may be used."""
    if not isinstance(doc, dict) or list(doc) != ["verification"]:
        return [f"{TABLE_PATH}: the file holds one top-level key, verification"]
    body = doc["verification"]
    if (not isinstance(body, dict) or not {"version", "web"} <= set(body) <= {"version", "web", "ai", "mcp", "mcp_fuzz", "scout", "infra", "identity", "capture", "cloud", "web_checks", RACE_PART}
            or type(body["version"]) is not int or body["version"] < 1):
        return [f"{TABLE_PATH}: verification holds version, a positive integer, and web, and may hold ai, mcp, mcp_fuzz, scout, web_checks, infra, identity, capture, cloud and race "
                "(verify/ai.py, verify/mcp.py, verify/mcp_fuzz.py, verify/scout.py, verify/web_checks.py, verify/infra.py, verify/identity.py, verify/capture.py and verify/cloud.py check the first nine, race_problems below the last)"]
    if RACE_PART in body:
        return race_problems(body[RACE_PART]) + table_problems({"verification": {k: v for k, v in body.items() if k != RACE_PART}}, kinds)
    web = body["web"]
    sections = set(SOURCES.values()) | {CALLBACK_SECTION}
    if (not isinstance(web, dict) or SOURCES[BASELINE] not in web or not set(web) <= sections
            or not all(isinstance(rows, dict) and rows for rows in web.values())):
        return [f"{TABLE_PATH}: verification.web holds zap_baseline, the rows for ZAP's baseline, and may hold zap_active, "
                "the rows for ZAP's active scan, and callback, the blind rules an OAST callback confirms"]
    problems = []
    for section, rows in web.items():
        for plugin, row in rows.items():
            problems += _callback_row_problems(plugin, row) if section == CALLBACK_SECTION else _row_problems(section, plugin, row, kinds)
    return problems


def _checked(root: Path) -> tuple[dict[str, Any], tuple[str, ...]]:
    """The whole table under `root` as read once and checked (table_problems), and the finding schema's criteria kinds
    it was checked against; VerifyError says what is wrong. load and race_table each take their part of this one read,
    so neither uses bytes the check did not see."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
        schema = json.loads((root / FINDING_SCHEMA_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH} or {FINDING_SCHEMA_PATH}: {exc}") from exc
    kinds = schema_kinds(schema)
    problems = table_problems(doc, kinds)
    if problems:
        raise VerifyError("; ".join(problems))
    return doc, kinds


def load(root: Path) -> tuple[dict[str, Any], tuple[str, ...]]:
    """The web part of the table under `root`, its version and web rows, and the finding schema's criteria kinds it was
    checked against; VerifyError says what is wrong. Every other lane's part of the table
    and the race rows (race_table) are left out, so the web part's hash is the
    one every web verdict carried before they came."""
    doc, kinds = _checked(root)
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
    rows: dict[tuple[str, str], dict[int, dict[str, Any]]] = {source: web.get(section) or {} for source, section in SOURCES.items()
                                                               if source not in JUDGED_AS}
    every = [row for section in rows.values() for row in section.values()]
    headers = frozenset(c["name"] for row in every for c in row["criteria"] if c["kind"] in ("header_absent", "header_present", "header_matches"))
    # The race rows' success markers too, so a burst copy's record says whether its body held one (race_table).
    markers = tuple(sorted({m for row in every for m in row["markers"]} | set(race_table().markers)))
    callbacks = dict(web.get(CALLBACK_SECTION) or {})
    return Table(doc, kinds, table_sha256(doc), doc["verification"]["version"], rows, headers, markers, callbacks)


def _row(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """The row of the finding's own source section for its rule, or None."""
    by, plugin = finding["found_by"], finding["standards"].get("zap_plugin_id")
    source = (by.get("tool"), by.get("profile"))
    section = table().rows.get(JUDGED_AS.get(source, source))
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
        return f"found by {by.get('tool')}/{by.get('profile')}, and {TABLE_PATH} judges only alerts from ZAP's baseline, its active scan and its API scan"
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
        from knight import findings

        if {"id", "engagement", "target"} <= finding.keys() and findings.place_withheld(finding):
            return f"{findings.WITHHELD}, and Knight will not resend a secret"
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


# What a drop's reason adds when a reply was a page that is not there: the miss alone names no status for most rows.
RESTS_ON = "; it rests on status {}"
# What the drop of a row that reads the page says of its own limit: there is no first page to compare
# with, and a sign-in page that repeats the address it was asked for in a spelling parse.sent_spellings does not know
# differs from the one without the attack value. The chain reader holds a verdict to these very words
# (findings._web_judged_again), so they stay as they are.
HIDES = "; a page that repeats the request can hide the finding"


def _rests_on(payload: Sequence[Mapping[str, Any]]) -> str:
    gone = sorted({r["status"] for r in payload if r["status"] in GONE})
    return RESTS_ON.format(" and ".join(map(str, gone))) if gone else ""


def _misses(criteria: Sequence[Mapping[str, Any]], reply: Mapping[str, Any]) -> str:
    return ", ".join(MISSES[c["kind"]].format(status=reply["status"], **c) for c in criteria if CHECKS[c["kind"]](c, reply) is False)


def judge(finding: Mapping[str, Any], responses: Sequence[Any], *, settled_only: bool = True) -> Verdict:
    """The verdict three replay replies, and for a row that reads the body one control reply, give on a finding.

    `settled_only` False is the older rule, which judged a finding on replies of any status. Only the
    chain reader asks for it, to read a verdict written then (findings._web_judged_again); no new verdict is judged so."""
    why = replayable(finding)
    row = _row(finding) if why is None else None
    if row is None:
        return Verdict("inconclusive", [], [], why or "no row")
    controls = [r for r in responses if _is_control(r)]
    payload = [r for r in responses if not _is_control(r)]
    verdict = _payload_verdict(row, payload, settled_only)
    turning = ("reproduced", "not_reproduced") if settled_only else ("reproduced",)
    if verdict.result == "not_reproduced" and settled_only:
        verdict = verdict._replace(reason=verdict.reason + _rests_on(payload))
    if not controls and not (needs_control(row) and verdict.result in turning):
        return verdict
    criteria, met = verdict.criteria, verdict.met
    plugin = finding["standards"].get("zap_plugin_id")
    if not needs_control(row):
        return Verdict("inconclusive", criteria, met, f"the replay holds a control send, and ZAP rule {plugin} reads no body and takes none")
    if len(controls) > CONTROLS or (controls and (responses[-1] is not controls[0] or controls[0].get("send") != SENDS + 1)):
        return Verdict("inconclusive", criteria, met, f"the replay holds {len(controls)} control sends, and a verdict takes exactly one, last, as send {SENDS + 1}")
    if verdict.result == "not_reproduced" and settled_only:
        # A row that reads no body took its leave above, so this drop rests on a marker no reply held.
        why = _no_normal_answer(row, controls) or _says_nothing(controls[0], payload)
        return verdict._replace(reason=verdict.reason + HIDES) if why is None else Verdict("inconclusive", criteria, met, f"{verdict.reason}, and {why}")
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


def _asked(criteria: Sequence[Mapping[str, Any]], reply: Mapping[str, Any]) -> bool:
    """Whether a reply that arrived got a status the row asks for itself."""
    return any(c["kind"] == "status_is" and _status(c, reply) is True for c in criteria)


def _settles(criteria: Sequence[Mapping[str, Any]], reply: Mapping[str, Any]) -> bool:
    """Whether a reply that misses its row can say the finding is gone: a 2xx, a 404 or a 410, or a status the row asks for."""
    status = reply["status"]
    return 200 <= status <= 299 or status in GONE or _asked(criteria, reply)


def _no_normal_answer(row: Mapping[str, Any], controls: Sequence[Any]) -> str | None:
    """Why the control reply of a replay whose payload replies all missed shows no normal answer; None when it does."""
    if not controls:
        return "no control send without the attack value came back to show the target answered normally"
    if not _arrived(controls[0]) or controls[0]["body_truncated"]:
        return "the control send without the attack value did not arrive whole"
    status = _control_status(row)
    if status is None or not _healthy(status, controls[0]):
        return (f"the control send without the attack value did not get a normal answer (status {status or '2xx'} with a body that "
                "is not empty), so the missing marker may be an error page or a redirect, not a fix")
    return None


def _alike(one: Mapping[str, Any], other: Mapping[str, Any]) -> bool:
    """Whether two replies are one page: the same body, or the same once numbers and long tokens are left out
    (parse.page_sha256, which the records of a call with a control send hold)."""
    if one["body_sha256"] == other.get("body_sha256"):
        return True
    digest = one.get("page_sha256")
    return isinstance(digest, str) and digest == other.get("page_sha256")


def _says_nothing(control: Mapping[str, Any], payload: Sequence[Mapping[str, Any]]) -> str | None:
    """Why payload replies without the marker say nothing of the finding, or None: one is empty, or every request got one
    page, the control's too, as a sign-in page put in front answers. Of three one-send calls only the first holds the
    second digest, so a later reply that cannot be compared does not make the pages differ. In a call that holds the
    digest on a later reply, a reply with none is a page that has none, such as JSON, and so another page. Two replies are
    one here by their words too (parse.words_sha256), which only ever makes more of them one, and so keeps a finding open."""
    for n, reply in enumerate(payload, 1):
        if reply["body_bytes"] == 0:
            return f"send {n} got an empty page, which says nothing of the finding"
    words = control.get("words_sha256")
    like = [_alike(r, control) or (isinstance(words, str) and r.get("words_sha256") == words) for r in payload]
    told = any("page_sha256" in r for r in payload[1:])
    if any(like) and all(same or not (told or "page_sha256" in r) for same, r in zip(like, payload, strict=True)):
        return ("every request got one page, the one without the attack value too, as a sign-in page or another page in front of the "
                "application answers, so the missing marker says nothing of the finding")
    return None


def _inconclusive_if_unsettled(verdict: Verdict, payload: Sequence[Any]) -> Verdict:
    """A verdict turned inconclusive when one of the three payload replies settles nothing; the first such reply is the reason.

    A web filter's page, a sign-in redirect, a rate limit or a fault lacks a header or a marker whether or not the finding
    is there. So a drop needs three replies that each settle it (_settles), and a header is
    found missing only on a page of the application's (ABSENT_ON). A reply with a status a gateway or a
    proxy sends (IN_PLACE) confirms no row at all, since what it holds may be the gateway's own. What
    any other reply holds is _inconclusive_if_a_filters'. A status the row asks for is its answer."""
    absent = [c["name"] for c in verdict.criteria if c["kind"] == "header_absent"]
    for n, reply in enumerate(payload, 1):
        if verdict.result == "not_reproduced" and not _settles(verdict.criteria, reply):
            return Verdict("inconclusive", verdict.criteria, verdict.met,
                           f"send {n} got status {reply['status']}, and only a 2xx, a 404 or a 410 can say the finding is gone, so the "
                           "replies cannot drop it")
        if verdict.result != "reproduced" or _asked(verdict.criteria, reply):
            continue
        shows = next((on for on in (ABSENT_ON.get(name, ABSENT_ON_ANY) for name in absent) if reply["status"] // 100 not in on), None)
        if shows is not None:
            return Verdict("inconclusive", verdict.criteria, verdict.met,
                           f"send {n} got status {reply['status']}, and only {' or '.join(f'a {d}xx' for d in shows)} shows what the application "
                           "sends, so a header the reply lacks cannot confirm the finding")
        if reply["status"] in IN_PLACE:
            return Verdict("inconclusive", verdict.criteria, verdict.met,
                           f"send {n} got status {reply['status']}, which a gateway or a proxy in front of the application sends in its place, "
                           "so what the reply holds may not be the application's and cannot confirm the finding")
    return verdict


def _inconclusive_if_a_filters(row: Mapping[str, Any], verdict: Verdict, payload: Sequence[Any]) -> Verdict:
    """A reproduced verdict turned inconclusive when a payload reply holds what its row looks for on a page that may be a web
    filter's own; the first such reply is the reason.

    A header a row finds counts on a 2xx or a 3xx (SEEN_ON), and a marker on a 2xx or on the status the row's own evidence
    names (only_with_status_evidence), the page the alert rested on. A status the row asks for is its answer. A drop is
    never touched, so the finding stays a candidate, and a retest cannot confirm."""
    if verdict.result != "reproduced":
        return verdict
    kinds = {c["kind"] for c in verdict.criteria}
    named = row.get("only_with_status_evidence")
    for n, reply in enumerate(payload, 1):
        if _asked(verdict.criteria, reply):
            continue
        said = f"send {n} got status {reply['status']}, and only a 2xx"
        if kinds & {"header_present", "header_matches"} and reply["status"] // 100 not in SEEN_ON:
            return Verdict("inconclusive", verdict.criteria, verdict.met,
                           f"{said} or a 3xx shows a header the application sends, so the header the reply holds may be a filter's own and "
                           "cannot confirm the finding")
        if "body_contains" in kinds and not (200 <= reply["status"] <= 299 or (isinstance(named, str) and _status({"value": named}, reply))):
            evidence = f" or the status {named} the alert's evidence names" if isinstance(named, str) else ""
            return Verdict("inconclusive", verdict.criteria, verdict.met,
                           f"{said}{evidence} shows a page the application sends, so the marker the reply holds may be a filter's own and "
                           "cannot confirm the finding")
    return verdict


def _payload_verdict(row: Mapping[str, Any], payload: Sequence[Any], settled_only: bool) -> Verdict:
    """The verdict the payload replies give, each rule that keeps a finding applied to a drop; judge and judge_retest share it."""
    verdict = _inconclusive_if_status_kept(row, _judge_payload(row, payload), payload)
    return _inconclusive_if_a_filters(row, _inconclusive_if_unsettled(verdict, payload), payload) if settled_only else verdict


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


def judge_replays(finding: Mapping[str, Any], calls: Sequence[Sequence[Any]], *, settled_only: bool = True) -> Verdict:
    """The verdict the replies of one replay call of three sends, or of three one-send calls, give on a finding.

    `calls` holds each call's replies, in chain order. One call of three is
    judged exactly as `judge` judges it. Three calls of one are joined, and
    each reply is copied with its send set to its position from 1, so the
    unchanged judge reads them as one replay and a reason that names a send
    names the call. A control reply, which the first call of a row that reads
    the body carries after its payload send, is set after the three, as send
    4. Only payload replies count toward the shape. Any other shape, a call with no reply included, is
    inconclusive: a verdict needs all three replies, and no call counts for
    another. `settled_only` is judge's.
    """
    counts, joined = _joined(calls)
    if counts == [SENDS]:
        return judge(finding, calls[0], settled_only=settled_only)
    verdict = judge(finding, joined, settled_only=settled_only)
    if counts == [1] * SENDS or replayable(finding) is not None:
        return verdict
    return Verdict("inconclusive", verdict.criteria, verdict.met, _shape_reason(counts))


def _joined(calls: Sequence[Sequence[Any]]) -> tuple[list[int], list[Any]]:
    """How many payload replies each call gave, and every call's replies as one replay: each payload reply's send set to
    its position from 1, then each control reply after them. Only payload replies count toward the shape; a control
    reply is set after them, as one call of three prints it."""
    counts = [sum(1 for r in c if not _is_control(r)) for c in calls]
    payload = [{**r, "send": n} if isinstance(r, Mapping) else r for n, r in enumerate((r for c in calls for r in c if not _is_control(r)), 1)]
    controls = [{**r, "send": n} for n, r in enumerate((r for c in calls for r in c if _is_control(r)), len(payload) + 1)]
    return counts, payload + controls


def _shape_reason(counts: Sequence[int]) -> str:
    """Why replies of calls that are neither one call of three nor three calls of one give no verdict."""
    if 0 in counts:
        return f"replay call {counts.index(0) + 1} of {len(counts)} gave no reply, and a verdict needs all {SENDS} replies"
    return (f"the replay gave {sum(counts)} replies from {_calls(len(counts))} in place of one call of {SENDS} or {SENDS} calls of one, "
            f"and a verdict needs all {SENDS} replies")


# The retest flow: a verified finding replayed after the client says it is fixed, with the sends and the
# control send a verify takes, gives one of these three results, all by code and none by a model.
RETEST_RESULTS = ("reproduced", "fixed", "cannot_confirm")
# What a fixed result says of its own limit: the control carries no attack, so a filter lets it pass.
FIXED_LIMIT = "; a filter that answers the attack alone with a page of its own and status 200 would read the same"


def proof_page(calls: Sequence[Sequence[Any]]) -> Mapping[str, Any] | None:
    """The one control reply of the calls a finding was proved on, the page the target gave the request without the attack
    value while the weakness was there; None when they hold none, more than one, or one that did not arrive."""
    controls = [r for call in calls for r in call if _is_control(r)]
    return controls[0] if len(controls) == CONTROLS and _arrived(controls[0]) else None


def _other_page(first: Mapping[str, Any] | None, control: Mapping[str, Any]) -> str | None:
    """Why a retest's control reply is not the page the first proof saw (`first`, proof_page), or None when it is.

    A sign-in page, or any page put in front of the application, answers every request, the one without the attack value
    too, with a 2xx, and holds no marker: that is no fix. The body is never kept, so the page is told by
    its SHA-256 and by its second digest (_alike); a proof written before that digest is held to its SHA-256 alone."""
    if first is None or not _arrived(first):
        return "the page the first proof got without the attack value is not known, so nothing shows the application answered"
    if _alike(control, first):
        return None
    return ("the control send without the attack value did not get the page the first proof got: a sign-in page, another page in front "
            "or a changed application may have answered, so look at the page and decide by hand")


def judge_retest(finding: Mapping[str, Any], responses: Sequence[Any], *, settled_only: bool = True,
                 first: Mapping[str, Any] | None = None) -> Verdict:
    """The result a retest's three replay replies and its one control reply give on a verified finding. A client told
    `fixed` wrongly is worse than a tester asked to look.

    reproduced when all three payload replies meet every criterion of the row on a page that is taken for the application's
    (_inconclusive_if_a_filters), whatever the control says: the attack
    showed the finding again. fixed when all three arrived with a 2xx and a body, none met the criteria, and the control send, the one
    control, last, as send 4, arrived whole and got a normal answer (the row's control status and a body that is not
    empty) that is the page `first` holds, the one the first proof got for the same request (proof_page, _other_page).
    cannot_confirm for anything else: the replies disagree, one did not arrive or cannot be judged, the payload
    still got the status line its alert rested on (_inconclusive_if_status_kept), or a reply is empty or no 2xx, which the
    application and a filter in front of it send alike (`settled_only` as judge's; without it neither that nor `first` is
    read), `first` is not given, the control is missing, not last,
    doubled, failed, cut short, a redirect, an error or an empty page, or the row takes no control send at all (decision
    R2: nothing then shows the target answered normally). One failed request never means fixed. `judge` is not used
    for the control: it reads one only on a reproduced payload, and a fix is a payload that did not reproduce.

    From knight.report/14 on a report asks this again at each render, to say whether an old fix is shown. So a change in
    what settles a retest takes a new report version, and the older versions must keep the judge they were signed under, or a
    signed report lints as changed (docs/report.md).
    """
    why = replayable(finding)
    row = _row(finding) if why is None else None
    if row is None:
        return Verdict("cannot_confirm", [], [], why or "no row")
    controls = [r for r in responses if _is_control(r)]
    payload = [r for r in responses if not _is_control(r)]
    verdict = _payload_verdict(row, payload, False)
    criteria, met = verdict.criteria, verdict.met
    if settled_only and verdict.result == "not_reproduced":
        for n, reply in enumerate(payload, 1):
            if not 200 <= reply["status"] <= 299 or reply["body_bytes"] == 0:
                got = f"{'an empty reply with ' if reply['body_bytes'] == 0 else ''}status {reply['status']}"
                return Verdict("cannot_confirm", criteria, met,
                               f"send {n} got {got}, which the application or something in front of it may have sent, so this shows no "
                               "fix; ask the client which of the two said no")
    elif settled_only:
        verdict = _inconclusive_if_a_filters(row, _inconclusive_if_unsettled(verdict, payload), payload)
    if verdict.result == "reproduced":
        return Verdict("reproduced", criteria, met, verdict.reason)
    if verdict.result != "not_reproduced":
        return Verdict("cannot_confirm", criteria, met, verdict.reason)
    if not needs_control(row):
        return Verdict("cannot_confirm", criteria, met, f"{verdict.reason}, and ZAP rule {finding['standards'].get('zap_plugin_id')} reads no body "
                                                        "and takes no control send, so a retest never shows it fixed")
    if controls and (len(controls) > CONTROLS or responses[-1] is not controls[0] or controls[0].get("send") != SENDS + 1):
        return Verdict("cannot_confirm", criteria, met, f"{verdict.reason}, and the replay holds {len(controls)} control sends, and a retest "
                                                        f"takes exactly one, last, as send {SENDS + 1}")
    why = _no_normal_answer(row, controls)
    if why is None and settled_only:
        why = _other_page(first, controls[0])
    if why is not None:
        return Verdict("cannot_confirm", criteria, met, f"{verdict.reason}, and {why}")
    return Verdict("fixed", criteria, met, f"{verdict.reason}, and the control send without the attack value got a normal answer "
                                           f"(status {_control_status(row)} with a body that is not empty)" + (FIXED_LIMIT if settled_only else ""))


# Why a verdict on replies from a machine no scan saw the finding on is none: the name led to another address.
# In fixed words: the addresses stand in the chain's call entries, and never in a reason.
ELSEWHERE = ("a replay call reached an address none of the scans that reported the finding reached, so another machine may have answered: "
             "run the scan again, then knight verify")
RETEST_ELSEWHERE = ("a replay call reached an address none of the scans that reported the finding reached, so another machine may have answered, "
                    "which shows nothing of the one the finding was seen on: look at that machine and decide by hand")


def held_to_place(verdict: Verdict, *, retest: bool = False) -> Verdict:
    """What `verdict` is worth when a reply behind it came from an address no scan saw the finding at: inconclusive, and
    for a retest cannot_confirm in place of fixed. A retest that shows the finding again keeps its result, since the name
    leads to a machine that has it, and no finding stays fixed on that. One that settles nothing already keeps its reason."""
    nothing = "cannot_confirm" if retest else "inconclusive"
    if verdict.result == nothing or (retest and verdict.result == "reproduced"):
        return verdict
    return verdict._replace(result=nothing, reason=RETEST_ELSEWHERE if retest else ELSEWHERE)


def judge_retest_replays(finding: Mapping[str, Any], calls: Sequence[Sequence[Any]], *, settled_only: bool = True,
                         first: Mapping[str, Any] | None = None) -> Verdict:
    """The retest result the replies of one replay call of three sends, or of three one-send calls, give on a finding,
    joined as judge_replays joins them; any other shape cannot confirm. `first` is judge_retest's."""
    counts, joined = _joined(calls)
    if counts == [SENDS]:
        return judge_retest(finding, calls[0], settled_only=settled_only, first=first)
    verdict = judge_retest(finding, joined, settled_only=settled_only, first=first)
    if counts == [1] * SENDS or replayable(finding) is not None:
        return verdict
    return Verdict("cannot_confirm", verdict.criteria, verdict.met, _shape_reason(counts))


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


# --- The race judge (verification.race rows and parse.replay_burst_v1) -------------------------------------
# A race call resends one recorded state-changing request as a burst of copies released together (containers/replay/replay.py
# --burst), and the action it reaches allows `limit` uses. The race part of the table holds one row per single-use action
# the judge knows, keyed by a name: its method and path, what a success shows (a 2xx status and, when the row names one, a
# body marker) and the statuses a refused copy gets (owner decision D-R2: the row alone, so every verdict is judged by a
# rule written down; a new action needs a row). The part is hashed on its own with the table's version, so the web part's
# hash, which every web verdict in a chain states, does not move with it. The judge reads a copy's request hash, status,
# whether it arrived whole, and whether its body held the row's marker; never more of the body.
RACE_PART = "race"
RACE_ROW_KEYS = {"method", "path", "success", "refused"}
RACE_SUCCESS_KEYS = {"status_is", "marker"}  # status_is required, marker optional
# A race row may also name a read of the action's recorded uses: `uses`,
# the origin form path the race tool sends a GET of one second before the burst and one second after it, and the member
# of its JSON reply that holds the count (containers/replay/replay.py USES_FLAG and USES_MEMBER). The harness fills it into the
# race call's command line (race_uses), so the argument hash binds both GETs, and the judge then reads both counts.
RACE_USES = "uses"
RACE_USES_KEYS = {"path", "member"}
USES_MEMBER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# What the race call's --uses names for a finding whose row names no read (containers/replay/replay.py USES_NONE).
USES_NONE = "none"
# The largest count a read gives (containers/replay/replay.py USES_MAX, parse.REPLAY_USES_MAX).
USES_MAX = 2**31 - 1
# The copies a race call sends and the uses its action may allow, as run.burst_refusal and profiles/web/replay.race.yaml
# hold them: 2 to 10 copies, a limit from 1 to below its copies.
BURST_MIN, BURST_MAX = 2, 10
REQUEST_HASH = re.compile(r"[0-9a-f]{64}")


class RaceTable(NamedTuple):
    """The race part as loaded and checked."""

    sha256: str  # of the part's canonical JSON with the table's version, carried by every race verdict
    rows: dict[str, dict[str, Any]]  # by the action's name
    markers: tuple[str, ...]  # the success markers its rows name, which the replay parser also looks for


class RaceVerdict(NamedTuple):
    """What a race call's copies showed: the result, how many copies succeeded (None when the copies could not be
    counted), the race part's hash, and why."""

    result: str
    successes: int | None
    criteria_sha256: str
    reason: str


def race_problems(part: Any) -> list[str]:
    """What is wrong with the race part of a parsed table, one line each; empty when it may be used."""
    if not isinstance(part, dict) or not part or not all(isinstance(key, str) and key for key in part):
        return [f"{TABLE_PATH}: verification.race maps each action's name to its row"]
    problems, seen = [], set()
    for key, row in part.items():
        at = f"{TABLE_PATH}: race.{key}"
        if not isinstance(row, dict) or set(row) - {RACE_USES} != RACE_ROW_KEYS:
            problems.append(f"{at}: a race row holds method, path, success and refused, and may hold uses")
            continue
        uses = row.get(RACE_USES, {"path": "/", "member": "uses"})
        if (not isinstance(uses, dict) or set(uses) != RACE_USES_KEYS
                or not isinstance(uses["path"], str) or len(uses["path"]) > MAX_PATH or not ORIGIN_FORM.fullmatch(uses["path"])
                or not isinstance(uses["member"], str) or not USES_MEMBER.fullmatch(uses["member"])):
            problems.append(f"{at}: uses holds path, an origin form path of at most {MAX_PATH} characters, and member, the name of a JSON "
                            "member of 1 to 64 letters, digits and _ that does not start with a digit")
        if row["method"] not in STATE_METHODS:
            problems.append(f"{at}: method is one of {', '.join(STATE_METHODS[:-1])} and {STATE_METHODS[-1]}")
        path = row["path"]
        if not isinstance(path, str) or len(path) > MAX_PATH or not ORIGIN_FORM.fullmatch(path):
            problems.append(f"{at}: path is an origin form path of at most {MAX_PATH} characters")
        success = row["success"]
        if (not isinstance(success, dict) or not {"status_is"} <= set(success) <= RACE_SUCCESS_KEYS
                or not isinstance(success["status_is"], str) or not CONTROL_STATUS.fullmatch(success["status_is"])
                or ("marker" in success and not (isinstance(success["marker"], str) and 0 < len(success["marker"]) <= VALUE_MAX))):
            problems.append(f"{at}: success holds status_is, a 2xx status such as 2xx or 200, and may hold marker, a fixed string of 1 to {VALUE_MAX} characters")
        refused = row["refused"]
        if (not isinstance(refused, list) or not refused
                or not all(isinstance(s, str) and STATUS.fullmatch(s) and not s.startswith("2") for s in refused)):
            problems.append(f"{at}: refused lists one or more statuses outside 2xx, such as 409 or 4xx")
        if row["method"] in STATE_METHODS and isinstance(path, str):
            if (row["method"], path) in seen:
                problems.append(f"{at}: a second row for {row['method']} {path}")
            seen.add((row["method"], path))
    return problems


@functools.cache
def race_table() -> RaceTable:
    """The race part under the repository root, loaded and checked with the whole table on first use; VerifyError says
    what is wrong, and is not cached. A table without the part judges no race."""
    # One read, checked whole, the race part included (table_problems).
    body = _checked(_root())[0]["verification"]
    rows: dict[str, dict[str, Any]] = body.get(RACE_PART) or {}
    sha256 = table_sha256({"verification": {"version": body["version"], RACE_PART: rows}})
    markers = tuple(sorted({row["success"]["marker"] for row in rows.values() if "marker" in row["success"]}))
    return RaceTable(sha256, rows, markers)


def race_row(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """The race row for the finding's method and path, or None."""
    loc = finding["location"]
    for row in race_table().rows.values():
        if (row["method"], row["path"]) == (loc.get("method"), loc.get("path")):
            return row
    return None


def race_uses(finding: Mapping[str, Any]) -> str:
    """The word a race call passes as --uses for this finding (containers/replay/replay.py USES_FLAG): its row's read of the action's
    uses as one compact JSON object with its keys sorted, the one spelling the tool takes, or USES_NONE when no row
    judges the finding or its row names no read. The harness fills it before the argument hash is taken."""
    row = race_row(finding)
    uses = None if row is None else row.get(RACE_USES)
    return USES_NONE if uses is None else json.dumps({"member": uses["member"], "path": uses["path"]}, separators=(",", ":"), sort_keys=True)


def _uses(n: int) -> str:
    return f"{n} use{'' if n == 1 else 's'}"


def _race_copy(row: Mapping[str, Any], n: int, reply: Mapping[str, Any]) -> bool | str:
    """True for a success, False for a refusal the row names, or the reason the copy leaves the burst inconclusive."""
    success, status = row["success"], reply["status"]
    if _status({"value": success["status_is"]}, reply) is True:
        if "marker" not in success or success["marker"] in reply["markers"]:
            return True
        if reply["body_truncated"]:
            return f"copy {n} got status {status} and its body was cut before the row's marker could be seen"
    if any(_status({"value": s}, reply) is True for s in row["refused"]):
        return False
    return f"copy {n} got status {status}, which the row names neither as a success nor as a refusal"


def _uses_pair(record: Any) -> tuple[int | None, int | None] | None:
    """A copy's (uses_before, uses_after) when it carries both, each null or a whole number from 0 to USES_MAX, as the
    tool prints them and the parser holds them; None for a record that does not. The judge is handed records and not the
    parser, so it holds them again: a boolean, a negative or oversized number, or a value of another type is no count."""
    if not isinstance(record, Mapping) or not {"uses_before", "uses_after"} <= set(record):
        return None
    pair = (record["uses_before"], record["uses_after"])
    return pair if all(v is None or (type(v) is int and 0 <= v <= USES_MAX) for v in pair) else None


def judge_race(finding: Mapping[str, Any], records: Sequence[Any], *, copies: Any, limit: Any, request_sha256: Any) -> RaceVerdict:
    """The verdict a race call's copies give on a finding: `reproduced` (a race) when every copy's reply arrived and more
    than `limit` succeeded; `not_reproduced` when every reply arrived, at least one and at most `limit` succeeded and
    every other got a refusal the row names; `inconclusive` otherwise: no row, a copy missing, cut, not of the signed
    request or with a status the row does not name, or no copy succeeding, which shows the action was not open to use.

    A row that names a read of the action's uses (RACE_USES) needs that count to back the replies: `reproduced` only
    when the count grew by more than `limit` too, `not_reproduced` only when it grew by at least one and at most
    `limit`, and `inconclusive`, naming both counts, when either is null or the two disagree. A row with no read is
    judged on the replies alone, and its reason says so.

    `copies` and `limit` are the call's signed inputs, and `request_sha256` the hash of the request the approval signed.
    The judge is pure: no I/O, no clock, no model. A reason names only the table's words, copy numbers, statuses and
    counts, never text the target wrote.
    """
    sha256 = race_table().sha256

    def inconclusive(reason: str, successes: int | None = None) -> RaceVerdict:
        return RaceVerdict("inconclusive", successes, sha256, reason)

    if finding["location"].get("scheme") != "http":
        return inconclusive("a race call goes over plain http only, and this finding was not seen on http")
    row = race_row(finding)
    if row is None:
        return inconclusive(f"no row of {TABLE_PATH} race judges this finding's method and path, so no burst can judge it")
    if type(copies) is not int or type(limit) is not int or not (BURST_MIN <= copies <= BURST_MAX and 1 <= limit < copies):
        return inconclusive(f"a race call sends {BURST_MIN} to {BURST_MAX} copies and allows fewer uses than it sends, "
                            "and this call's copies and limit are not of that shape")
    if not isinstance(request_sha256, str) or not REQUEST_HASH.fullmatch(request_sha256):
        return inconclusive("the approval's request hash is not a SHA-256, so no copy can be shown to be the signed request")
    if len(records) != copies or [r.get("send") if isinstance(r, Mapping) else None for r in records] != list(range(1, copies + 1)):
        return inconclusive(f"the burst gave {len(records)} copies in place of copies 1 to {copies}, and a verdict needs every copy's reply")
    for n, reply in enumerate(records, 1):
        if reply.get("request_sha256") != request_sha256:
            return inconclusive(f"copy {n} does not carry the request hash the approval signed, so it is not a copy of that request")
        if not _arrived(reply):
            return inconclusive(f"copy {n} did not arrive whole, and a verdict needs every copy's reply")
    judged = [_race_copy(row, n, reply) for n, reply in enumerate(records, 1)]
    for why in judged:
        if isinstance(why, str):
            return inconclusive(why)
    successes = judged.count(True)
    if successes == 0:
        return inconclusive(f"all {copies} copies arrived and none succeeded, so the action was not open to use and the burst shows nothing", 0)
    uses = row.get(RACE_USES)
    if uses is None:
        alone = "; the row names no read of the action's uses, so this rests on the copies' replies alone"
        if successes > limit:
            return RaceVerdict("reproduced", successes, sha256,
                               f"all {copies} copies arrived and {successes} succeeded, more than the {_uses(limit)} the action allows{alone}")
        return RaceVerdict("not_reproduced", successes, sha256,
                           f"all {copies} copies arrived, {successes} succeeded, no more than the {_uses(limit)} the action allows, "
                           f"and the other {copies - successes} got a refusal the row names{alone}")
    # The row names a read: the action's own count must back the replies, both ways (item 1b, D4 A). The parser holds
    # every copy's line to one pair, and the judge reads it again, since it is handed records and not the parser.
    pairs = {_uses_pair(r) for r in records}
    if len(pairs) != 1 or None in pairs:
        return inconclusive("the row names a read of the action's uses, and the burst's copies do not carry one pair of counts from it", successes)
    ((before, after),) = pairs
    if before is None or after is None:
        return inconclusive(f"all {copies} copies arrived and {successes} succeeded, but the action's uses read "
                            f"{'nothing' if before is None else before} before the burst and "
                            f"{'nothing' if after is None else after} after it, so no count backs the replies", successes)
    grew, said = after - before, f"the action's uses went from {before} to {after}"
    if successes > limit and grew > limit:
        return RaceVerdict("reproduced", successes, sha256,
                           f"all {copies} copies arrived and {successes} succeeded, and {said}, both more than the {_uses(limit)} the action allows")
    if successes <= limit and 1 <= grew <= limit:
        return RaceVerdict("not_reproduced", successes, sha256,
                           f"all {copies} copies arrived, {successes} succeeded and {said}, no more than the {_uses(limit)} the action allows, "
                           f"and the other {copies - successes} got a refusal the row names")
    return inconclusive(f"all {copies} copies arrived and {successes} succeeded, but {said}, so the replies and the count disagree", successes)


# --- The callback confirmation path (web.callback rows and parse.callback_v1) ---------------------------------------------
# A blind active-scan alert carries no reply a replay could read; the active image plants a URL pointing at Knight's own
# callback listener (containers/oast/listener.py), and the lab application reaching that listener is the only proof. The listener
# records each interaction with the call's token (parse.callback_v1), and this path confirms a finding only by an
# interaction whose token equals the call's own token, citing the audit chain entry the interaction was recorded in. An
# interaction whose token matches no live call is recorded and never confirms (Architecture Decision Record (ADR) 0023,
# hazard C). The judge is pure: no network, no clock, no model; the finding's call token and the listener's interactions
# are its inputs.


def callback_rule(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """The callback row for the finding's rule, or None when it is not a blind rule a callback confirms."""
    by, plugin = finding["found_by"], finding["standards"].get("zap_plugin_id")
    if (by.get("tool"), by.get("profile")) != CALLBACK_SOURCE:
        return None
    return table().callbacks.get(plugin) if type(plugin) is int else None


def callback_confirmable(finding: Mapping[str, Any]) -> str | None:
    """Why a callback cannot confirm this finding, or None when it can."""
    by, std = finding["found_by"], finding["standards"]
    if (by.get("tool"), by.get("profile")) != CALLBACK_SOURCE:
        return f"found by {by.get('tool')}/{by.get('profile')}, and {TABLE_PATH} confirms a callback only for a blind alert from ZAP's active scan"
    plugin, ref = std.get("zap_plugin_id"), std.get("zap_alert_ref")
    row = callback_rule(finding)
    if row is None:
        return f"ZAP rule {plugin} has no blind callback row in {TABLE_PATH} version {table().version}, so no callback can confirm it"
    if ref not in row["alert_refs"]:
        return f"alert {ref} is a variant of ZAP rule {plugin} that {TABLE_PATH} does not confirm by a callback"
    return None


def judge_callback(finding: Mapping[str, Any], token: Any, interactions: Any, *, observed: bool, scan_tokens: Sequence[str] = (),
                   silence_drops: bool = False) -> CallbackVerdict:
    """The verdict the listener's interactions give on a blind finding, matched against the call's own token.

    `token` is the call's token, or every token the call's own record holds at the finding's place (callback_tokens):
    a scan can send more than one request at one place, each with a token of its own, and every one of them is this
    scan's own, so a callback carrying any of them confirms the finding and none of them is foreign.
    `interactions` are the listener's records (parse.callback_v1) inside the call's window, each carrying the audit
    chain entry the read of the listener's log was recorded in as `chain_seq`. A `reproduced` verdict cites that entry
    and the first interaction, in the log's own order, whose token equals one of the call's. The verdict
    says only what is known, that a request carrying this call's token reached Knight's listener after the call began,
    and names no sender: the listener records no source address, so any host that can reach it and holds the token
    could have sent the request. The caller hands in only the interactions above the
    listener's last index as the harness read it just before the call began (callback_window), so "after the call
    began" is the caller's window, never a clock.

    `observed` says the log read is the log of the one start of the listener the call opened, and never went backwards
    (callback_window). It has no default, so no caller judges without saying it. Not observed, the verdict is
    `inconclusive` whatever the interactions hold: a listener that was made again or started again, or
    whose log lost lines, gives neither a true negative nor a window a callback can be placed in. Observed, no match is
    `not_reproduced`, a true negative, only when the window holds a token of `scan_tokens`, every token the same scan
    sent (callback_scan_tokens): the scan has one target, so that callback shows it could reach the listener. Without
    one the verdict is `inconclusive` (CALLBACK_SILENT). It is `inconclusive` too when no callback can
    confirm the finding, the call carries no token, any token it carries is not well formed, or the interactions are not
    a list of records. `silence_drops` True is the older rule; only the chain reader asks for it, to know a
    verdict written then (findings._callback_judged_again).
    """
    criteria = table().sha256

    def cannot(reason: str) -> CallbackVerdict:
        return CallbackVerdict("inconclusive", None, None, None, criteria, reason)

    why = callback_confirmable(finding)
    if why is not None:
        return cannot(why)
    tokens = [token] if isinstance(token, str) else list(token) if isinstance(token, (tuple, list, set, frozenset)) else []
    if not tokens or not all(isinstance(t, str) and CALLBACK_TOKEN.fullmatch(t) for t in tokens):
        return cannot("the call carries no token of a UUID of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens, so no callback can be matched to it")
    if isinstance(interactions, (str, bytes, Mapping)) or not isinstance(interactions, Sequence) or not all(isinstance(r, Mapping) for r in interactions):
        return cannot("the listener's interactions are not a list of records")
    if observed is not True:
        return cannot("Knight's callback listener was not read as the one start of the listener this call opened, with a log that never went "
                      "backwards, so a missing callback is not a true negative and a callback in another log is not judged")
    hit = next((r for r in interactions if r.get("token") in tokens), None)
    if hit is not None:
        seq = hit.get("chain_seq")
        if type(seq) is not int or seq < 0:
            return cannot("a callback carried this call's token, but its audit chain entry is not recorded, so the finding cannot be confirmed from it")
        return CallbackVerdict("reproduced", seq, hit.get("index"), hit.get("interaction_sha256"), criteria,
                               f"a request carrying this call's token reached Knight's listener after the call began, recorded at audit chain entry {seq}")
    kept = len(interactions)
    said = f"the listener recorded {kept} interaction{'' if kept == 1 else 's'} after the call began and none carried this call's token, "
    if silence_drops:
        return CallbackVerdict("not_reproduced", None, None, None, criteria, said + "so no callback confirms the finding")
    if not any(r.get("token") in scan_tokens for r in interactions if r.get("token") is not None):
        return cannot(CALLBACK_SILENT)
    return CallbackVerdict("not_reproduced", None, None, None, criteria, said + CALLBACK_SIBLING)


# The keys of the block an OAST call's run record keeps of its listener (run.py, extra["oast_listener"]) that name the one
# start of the listener and the last index of its log just before the call began: the snapshot a callback is placed by.
SNAPSHOT_CONTAINER = re.compile(r"[0-9a-f]{64}")
# The fields of a finding's place a probe record must share with it to be a probe of that finding: the fields of the
# finding's id but the target, which the record's own call vouches for. The host is one of them, so this compare and
# the parser's ZAP_PROBE_PLACE (parse.py) count the same records as one place; the wrapper
# only ever writes the call's own origin, so in practice every record shares the host.
PROBE_PLACE = ("scheme", "host", "port", "method", "path", "param")


def callback_snapshot(block: Any) -> tuple[str, str, int] | None:
    """The container id, the start time and the last index a scan's run record kept of its listener, or None when
    `block` is not that record: a scan that was no OAST call keeps none, and one written before the snapshot keeps no
    index. -1 is the index of a listener that held nothing yet."""
    if not isinstance(block, Mapping):
        return None
    container, started, last = block.get("container"), block.get("started_at"), block.get("last_index")
    if not isinstance(container, str) or not SNAPSHOT_CONTAINER.fullmatch(container) or not isinstance(started, str) or not started:
        return None
    if type(last) is not int or last < -1:
        return None
    return container, started, last


# The listener's log is a file in its own writable layer, so a listener taken over by a target can rewrite a
# line it wrote earlier. The run loop keeps the byte length and the SHA-256 of what it read of the log, at the snapshot
# before the call and once more when the call ends (run.py, extra["oast_listener"], its `end` field), and the listener is
# observed only when the verifier's own read begins, byte for byte, with the latest of those.
KEPT_SHA256 = re.compile(r"[0-9a-f]{64}")
CALLBACK_NOT_KEPT = ("the scan's record keeps no length and SHA-256 of the listener's log as the harness read it, so the log read now cannot be "
                     "shown to begin with what the harness read, and a missing callback is not a true negative")
# With no end read kept (its field null, or absent), only the snapshot's bytes were kept, and a taken-over
# listener can make the end read fail on purpose and then rewrite any line after the snapshot. A token in the window
# still confirms, but no token gives no true negative: the harness seals no negative over lines it did not keep.
CALLBACK_END_UNREAD = ("the harness's read of the listener's log when the scan's tool returned did not succeed, so the lines written during the scan "
                       "were never kept, and a missing callback is not a true negative")
CALLBACK_REWRITTEN = ("the listener's log as read now does not begin with the bytes the harness read of it for the scan, so a line it held may "
                      "have been rewritten, and a missing callback is not a true negative")


# Silence is no answer. A scan that was blocked, or a target with no route to the listener, leaves the
# same empty window as a target without the weakness, so a drop needs a callback that shows the way was open.
CALLBACK_SILENT = ("no request carrying any token of this scan reached Knight's listener after the call began, so nothing shows the target could "
                   "reach it, and a missing callback is not a true negative")


# Why a drop does not stand when the one callback it would rest on could be Knight's own (verifier._judge_callbacks).
CALLBACK_KNIGHTS_OWN = ("a call of this engagement that started after the scan began could have sent the one callback that shows the target can reach "
                        "Knight's listener, so a missing callback is not a true negative")


# How the reason of a drop ends today. A drop whose words lack it was given on silence, by the rule before
# (findings._unsettled_before).
CALLBACK_SIBLING = ("while one carried a token the same scan sent at another place, so the target could reach the listener and no callback confirms "
                    "the finding")


def _kept_mark(mark: Any) -> tuple[int, str] | None:
    """The byte length and the SHA-256 one harness read of the log recorded, or None when `mark` is not that record."""
    if not isinstance(mark, Mapping):
        return None
    size, digest = mark.get("log_bytes"), mark.get("log_sha256")
    if type(size) is not int or size < 0 or not isinstance(digest, str) or not KEPT_SHA256.fullmatch(digest):
        return None
    return size, digest


def callback_marks(block: Any) -> tuple[tuple[int, str], ...] | None:
    """Every mark a scan's listener block kept of the harness's reads of the listener's log, in the order read: the
    snapshot's, then the end read's when the call recorded one.

    An end read that failed, or none, is recorded as null or left out, and the snapshot's mark alone is kept. None when
    the block keeps no mark in its one shape: a record written by an older Knight keeps none, and a snapshot or an end
    field that is neither null nor a mark is not one the harness wrote. None is never observed."""
    if not isinstance(block, Mapping):
        return None
    snapshot, end = _kept_mark(block), block.get("end")
    if snapshot is None:
        return None
    if end is None:
        return (snapshot,)
    kept_end = _kept_mark(end)
    return None if kept_end is None else (snapshot, kept_end)


def callback_kept(block: Any) -> tuple[int, str] | None:
    """The byte length and the SHA-256 of the latest read of the listener's log a scan's listener block kept: the end
    read's when the call recorded one, else the snapshot's, or None as callback_marks gives it."""
    marks = callback_marks(block)
    return None if marks is None else marks[-1]


def callback_log_begins(marks: Sequence[tuple[int, str]], log: bytes) -> bool:
    """Whether `log` begins, byte for byte, with the bytes of every read the harness kept the length and SHA-256 of,
    each read no shorter than the one before it: lines appended after them still count, and a line the harness read
    that was rewritten or lost, or two reads of the harness's own that disagree, do not."""
    sizes = [size for size, _ in marks]
    return sizes == sorted(sizes) and all(len(log) >= size and hashlib.sha256(log[:size]).hexdigest() == digest for size, digest in marks)


def callback_tokens(finding: Mapping[str, Any], alerts: Any) -> tuple[str, ...]:
    """Every token the scan's own record says it sent at the finding's place, in sorted order; none when it holds
    none.

    `alerts` are the alert records of the scan's vouched run record (parse.zap_json_v1), where a probe record holds, in
    `attack`, the token alone. A record counts when it is of the finding's rule and at the finding's own scheme, port,
    method, path and parameter, and its `attack` is a token in its one shape, by a full match. A finding is one place,
    and a scan may send two requests there (one page linked with two sets of parameters is two nodes to the scanner),
    so the place may hold two tokens. Each is this scan's own, from this scan's own vouched record, so a callback
    carrying any of them confirms the finding, and nothing foreign is accepted. With none, the caller's verdict is
    inconclusive: a token is never taken from a reply, from an alert's free text, or from anything but what the scan
    recorded it sent. Two places another alert blanked to one text are two findings (findings.finding_id), so there a record
    counts only when it gives this finding's own id: a callback for the one never confirms the other.
    """
    from knight import findings, loot

    if isinstance(alerts, (str, bytes, Mapping)) or not isinstance(alerts, Sequence):
        return ()
    loc, std = finding.get("location"), finding.get("standards")
    if not isinstance(loc, Mapping) or not isinstance(std, Mapping):
        return ()
    tokens = set()
    for record in alerts:
        if not isinstance(record, Mapping) or record.get("plugin_id") != std.get("zap_plugin_id") or record.get("alert_ref") != std.get("zap_alert_ref"):
            continue
        if any(record.get(key) != loc.get(key) for key in PROBE_PLACE):
            continue
        blanked = any(f"{{loot:{loot.OTHER_KIND}}}" in str(loc.get(key)) for key in ("path", "param"))
        if blanked and findings.finding_id(str(finding.get("engagement")), str(finding.get("target")), dict(record)) != finding.get("id"):
            continue
        attack = record.get("attack")
        if isinstance(attack, str) and CALLBACK_TOKEN.fullmatch(attack):
            tokens.add(attack)
    return tuple(sorted(tokens))


def callback_scan_tokens(alerts: Any) -> tuple[str, ...]:
    """Every token the scan's own record says it sent, at any place, in sorted order: the scan has one target, so a
    callback with any of them shows that target could reach the listener. The parser refuses a report in which one token
    sits at two places (parse.zap_json_v1)."""
    if isinstance(alerts, (str, bytes, Mapping)) or not isinstance(alerts, Sequence):
        return ()
    held = (r.get("attack") for r in alerts if isinstance(r, Mapping))
    return tuple(sorted({t for t in held if isinstance(t, str) and CALLBACK_TOKEN.fullmatch(t)}))


def callback_window(snapshot: tuple[str, str, int] | None, read: Any, interactions: Any) -> tuple[bool, list[Mapping[str, Any]]]:
    """Whether the listener was observed for a call, and the interactions inside the call's window.

    `snapshot` is what the call's run record kept just before it began (callback_snapshot), `read` the record of the
    verifier's read of the listener (the `callback_read` chain entry's data: the container id and the start time read
    then), and `interactions` every record of the log read then. The listener is observed only when the read names the
    same container and the same start time as the snapshot, so a listener made again or started again in between is
    not, and the log holds at least as many records as the snapshot counted, so an index that went backwards is not.
    Observed, the window is every interaction whose index is above the snapshot's last index; the upper bound is
    whatever the log held at the read, so a late callback counts. Not observed, the window is empty.
    """
    if snapshot is None or not isinstance(read, Mapping) or isinstance(interactions, (str, bytes, Mapping)) or not isinstance(interactions, Sequence):
        return False, []
    container, started, last = snapshot
    if (read.get("container"), read.get("started_at")) != (container, started):
        return False, []
    if not all(isinstance(r, Mapping) and type(r.get("index")) is int for r in interactions) or len(interactions) - 1 < last:
        return False, []
    return True, [r for r in interactions if r["index"] > last]


def judge_callback_read(finding: Mapping[str, Any], alerts: Any, listener: Any, read: Any, interactions: Any, read_seq: int | None, *,
                        log: bytes | None, silence_drops: bool = False) -> CallbackVerdict:
    """The verdict on a blind finding from the scan's own vouched record and one read of the listener's log.

    `alerts` and `listener` are the scan record's alert records and its listener block: the first gives every token
    the scan sent at the finding's place (callback_tokens), the second the snapshot the window starts above
    (callback_snapshot), and the length and SHA-256 of each read of the log the harness made for the scan
    (callback_marks). `read` is the record of the read of the listener's log, `log` the bytes of that log and
    `interactions` its records, or all None when the listener could not be read; `read_seq` is the audit chain entry of
    the read, which a confirming interaction is cited by. `log` has no default, so no caller judges without it. The
    listener is observed only when the log begins with the bytes of every read the harness kept, each no shorter than
    the one before: a record that kept none
    gives CALLBACK_NOT_KEPT, and a log that does not begin with them CALLBACK_REWRITTEN, both inconclusive. With no end
    read kept, a token in the window still confirms, and no token gives CALLBACK_END_UNREAD, inconclusive, never
    not_reproduced. `silence_drops` is judge_callback's. knight
    verify judges with this when it writes a verdict, and findings.collect judges with it again, from the same vouched
    record and the same sealed log, every time the chain is read.
    """
    criteria = table().sha256

    def cannot(reason: str) -> CallbackVerdict:
        return CallbackVerdict("inconclusive", None, None, None, criteria, reason)

    why = callback_confirmable(finding)
    if why is not None:
        return cannot(why)
    snapshot = callback_snapshot(listener)
    if snapshot is None:
        return cannot("the scan that reported it recorded no callback listener with a snapshot of its log, so no callback can be placed after that scan began")
    tokens = callback_tokens(finding, alerts)
    if not tokens:
        return cannot("the scan's own record holds no token it sent at this place, so no callback can be matched to it")
    if read is None or interactions is None or log is None:
        return cannot("Knight's callback listener could not be read as one well-formed listener with a whole log, so a missing callback is not a "
                      "true negative")
    marks = callback_marks(listener)
    if marks is None:
        return cannot(CALLBACK_NOT_KEPT)
    observed, window = callback_window(snapshot, read, interactions)
    if observed and not callback_log_begins(marks, log):
        return cannot(CALLBACK_REWRITTEN)
    verdict = judge_callback(finding, tokens, [{**r, "chain_seq": read_seq} for r in window], observed=observed,
                             scan_tokens=callback_scan_tokens(alerts), silence_drops=silence_drops)
    if (verdict.result == "not_reproduced" or verdict.reason == CALLBACK_SILENT) and listener.get("end") is None:
        return cannot(CALLBACK_END_UNREAD)
    return verdict


def callback_fixture_problems(folder: Path) -> list[str]:
    """Each callback row judged on its fixtures in `folder`: <plugin id>-positive.jsonl, a listener log that carries the
    call's token, must confirm, and -negative.jsonl, one that carries only other tokens or null, must not: it is
    inconclusive, and a drop once those other tokens are the same scan's.

    The repository checker runs this, so a judge that confirms every callback, or one that confirms none, fails the
    build. The fixtures are listener output, read through the registry's callback_v1 entry, and judged against the fixed
    FIXTURE_TOKEN, each record tagged with its own index as the chain entry a harness would record it in.
    """
    from knight import parse

    problems = []
    for plugin, row in sorted(table().callbacks.items()):
        finding = {
            "found_by": {"lane": "web", "tool": CALLBACK_SOURCE[0], "profile": CALLBACK_SOURCE[1]},
            "standards": {"zap_plugin_id": plugin, "zap_alert_ref": row["alert_refs"][0]},
        }
        for kind, wants in (("positive", ("reproduced", "reproduced")), ("negative", ("inconclusive", "not_reproduced"))):
            name = f"{plugin}-{kind}.jsonl"
            try:
                records = parse.parse("callback_v1", (folder / name).read_bytes())
            except (OSError, parse.ParseError) as exc:
                problems.append(f"{name}: cannot read the callback fixture for row {plugin}: {exc}")
                continue
            held = tuple(r["token"] for r in records if r["token"] is not None)
            for scan_tokens, want in zip(((), held), wants, strict=True):
                got = judge_callback(finding, FIXTURE_TOKEN, [{**r, "chain_seq": r["index"]} for r in records], observed=True, scan_tokens=scan_tokens)
                if got.result != want:
                    problems.append(f"{name}: callback row {plugin} judged it {got.result}, not {want} ({got.reason})")
    return problems
