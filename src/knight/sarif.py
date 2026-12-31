"""SARIF export: the findings report's model as a Static Analysis Results Interchange Format (SARIF) 2.1.0 document.

`document` takes the full model `report.build` made from the audit chain at one
head, and the verified scope that model was built under, and returns the SARIF
document as a dict. It reads the finding records at the same head through
`findings.collect` and `findings.lifecycle`, since the model's lines carry a
finding's id but not its standard ids, and it changes nothing: no chain entry,
no record, no Markdown report.

What becomes a result:

- Each finding section 4 lists (verified at the head, rejected by no tester) is
  one result of kind `fail`, at the level `LEVELS` gives ZAP's risk.
- Each candidate section 6 lists whose latest verdict is
  `finding_replay_inconclusive` is one result of kind `open` and level `none`:
  a finding that needs review. Any other candidate, and every dropped web
  finding, is left out.
- Each finding section 6 lists as fixed that a later scan reported again is one
  result of kind `open` and level `none` too. A fixed finding no scan reported
  since is left out. From `knight.report/14` on each finding section 6 lists as
  not shown fixed is such an open result too.
- Each fact line of section 7, "Not tested and why", is one coverage result of
  kind `open` (a target or call that did not finish, or a Model Context
  Protocol (MCP) server whose tools were not judged or that lists no tools),
  or `notApplicable` for what the planner skipped and for a recording of a
  target's traffic, which is no test of it; each fixed by-design row is
  one `notApplicable` result carrying the by-design table's SHA-256. The
  tester's own rows are prose from the notes file, rest on no chain entry, and
  are left out.
- Each of the two kinds smugglex and the cache scanner report that has findings is
  one result of a rule of its own, `knight/web/request_smuggling` or
  `knight/web/cache_poisoning` (`_scan_result`), counted as a lane is below.
- Each lane of the lane table other than web that holds findings is one result
  of the rule `OTHER_LANE_RULE` (`_other_lane_result`): kind `fail` at level
  `error` when any of that lane's findings is verified, and kind `review` at
  level `none` when none is, since SARIF 2.1.0 gives a result of any kind
  other than `fail` the level `none`. knight ci reads no risk from it.
  It holds the lane's table key, how many findings, dropped ones counted
  too, and how many of them are verified, and the words "the signed report
  lists them": nothing from a finding. The run's properties hold the same
  counts under `other_lanes`, which
  is absent when no other lane holds a finding, so a web only document is the
  one it was. A finding of a lane the table does not hold refuses the document.
  The signed report is the only output that lists every lane's findings.

A finding's rule id is Knight's own, `knight/web/zap_baseline/<ZAP plugin id>`,
built from the integer `standards.zap_plugin_id` of a finding ZAP's baseline
reported, the source the verifier's criteria table keys its rows on
(catalog/verification.yaml, `web.zap_baseline`). SARIF names rules for that
source alone (`SOURCE`): a finding other work reported, ZAP's active scan
among them, is left out of the document. One coverage result,
`knight/coverage/other_source`, says so in fixed text and counts in its
properties each such finding that would otherwise be a result: verified in
section 4, or in section 6 a candidate whose latest verdict is inconclusive, a
fixed finding a later scan reported again or a finding not shown fixed.
Like a baseline finding, a dropped one or a candidate with any other latest
verdict is left out with no count. So the document and `knight ci` still read
such an engagement.
The CWE goes in the rule's properties and as a cross reference to the CWE
taxonomy. No title, scanner text or model text reaches a rule id, a rule or a
message: every message is Knight's fixed text and the standard ids.

`fingerprints` gives each finding result two SHA-256 values under
`partialFingerprints`: `knight/primary/v1` over the rule id, the alert
reference and the place (target, scheme, port, method, the path as the
location shows it, parameter name), which is the finding id's key with the
engagement left out and the path cut, so the same weakness at the same place
matches across runs and engagements; and
`knight/class/v1` over the rule id and the place without the parameter, for
grouping. A coverage result's primary fingerprint is made of fixed
identifiers only (`_gap`): its rule, the scope entry that covers its place
(`UNNAMED` when none does), the line's status text without the chain entry
number a planner line cites, the Knight names on its line (lane, tool, profile,
failure class, failure word, OSINT source and subject kind, MCP server scope
id, an AI endpoint's scope id and its line's tool) and the reason codes of the chain entries it rests on. No reason text and
no raw target, subject or skip text goes in, hashed or not, since a SHA-256 of
a short free text such as an address is reversed by guessing; so two gaps
that differ only in reason text, or in a target the scope does not name, share
a primary fingerprint. Its class fingerprint covers the rule and the scope
target.

What a result never holds: an evidence excerpt, an attack, a title, a gate or
failure reason, a verdict reason, a loot handle, a secret the loot detectors
found, or a host or address no scope target covers. A finding result's
location is its target, which a scope target must cover and no excluded entry
or flagged decoy may, with its scheme, port and the finding's own path as the
crawl reported it; the path stops before any query, fragment or path
parameter, and before the segment that holds a loot placeholder (`_path`).
The rest of the path is kept, so a value carried in a path segment reaches
the document. A coverage result names the scope entry that covers
its target, and no place at all when none does. A finding result's
properties hold the record and evidence SHA-256 it rests on and the verdict
result; a coverage result's hold the chain entries and SHA-256 values its
section 7 claim names, or the by-design table's SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from knight import __version__, audit, decision, findings, records, report

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
VERSION = "2.1.0"
TOOL = "Knight"
REPOSITORY = "https://github.com/ET-sec/knight"
# ZAP's risk, as the finding schema's severity enum holds it, to a SARIF level. SARIF has no level below note for a
# failed result, so informational reads as note too.
LEVELS = {"high": "error", "medium": "warning", "low": "note", "informational": "note"}
RULE_PREFIX = "knight/web/zap_baseline/"
# The one source SARIF names rules for. A finding other work reported is left out, and OTHER_SOURCE's note says so.
SOURCE = ("zap", "baseline")
OTHER_SOURCE = "other_source"
PRIMARY = "knight/primary/v1"
CLASS = "knight/class/v1"
CWE = {"name": "CWE"}
INCONCLUSIVE = "finding_replay_inconclusive"
# Section 7's fact lines by the fixed text they start with: the coverage rule, the result kind and whether the line
# names a target in its first host value. An OSINT query's subject is never a scope target, so it names no place. An MCP
# server's line (report._not_judged, report._no_tools) names the call's target, which the scope's targets cover as a web
# call's does; the server's scope id is a name on the line, so the primary fingerprint holds it. An AI endpoint's line
# (report._ai_not_judged) opens "Not judged: " too, so its longer opening comes first and it is never filed as an MCP one;
# the endpoint's scope id is a name on it, as the server's is.
COVERAGE: tuple[tuple[str, str, str, bool], ...] = (
    ("Target ", "target_not_finished", "open", True),
    ("No answer shown: ", "target_unanswered", "open", True),
    ("Called in part: ", "called_in_part", "open", True),
    ("Refused: ", "refused", "open", True),
    ("Cut short by a stop: ", "halted", "open", True),
    ("Failed: ", "failed", "open", True),
    ("Outcome unknown: ", "abandoned", "open", True),
    ("OSINT query ", "osint_unfinished", "open", False),
    ("Not judged: AI endpoint ", "ai_not_judged", "open", True),
    ("Not judged: results of ", "results_not_judged", "open", True),
    ("Not judged: ", "mcp_not_judged", "open", True),
    ("No tool listed: ", "mcp_no_tools", "open", True),
    ("The site refused the crawl: ", "target_refused", "open", True),
    ("Recorded and not tested: ", "recorded", "notApplicable", True),
    ("Not fully tested: ", "not_whole", "open", True),
    ("Not mapped whole: ", "not_whole", "open", True),
    ("Not crawled whole: ", "not_whole", "open", True),
    ("Not looked at: ", "not_looked_at", "open", True),
    # A finished grpcurl call: nothing of its test is missing, so it is no gap, and how fast it asked is not on record.
    ("Requests not counted: ", "requests_not_counted", "notApplicable", True),
    ("Login not known: ", "login_not_known", "open", True),
    ("Skipped by the planner", "planner_skipped", "notApplicable", True),
    ("Adversary profile ", "profile_no_verdict", "open", True),
    # A finished read of these lanes, each with what it did not look at. A cloud account and a recorded cluster are no target of the scope.
    ("Cloud account read: ", "read_in_part", "notApplicable", False),
    ("Cloud repositories read: ", "read_in_part", "notApplicable", False),
    ("Recorded cluster file read: ", "read_in_part", "notApplicable", False),
    ("Sign-in walk: ", "read_in_part", "notApplicable", True),
    ("Collected directory read: ", "read_in_part", "notApplicable", True),
    ("Offline token check: ", "read_in_part", "notApplicable", True),
)
COVERAGE_TEXT = {
    "target_not_finished": "No call that tests this scope target ran to completion.",
    "target_unanswered": "Calls finished on this scope target, and none of them shows that it answered.",
    "called_in_part": "Some addresses of this scope target are shown to have answered, and not all; section 7 of the report says how many.",
    "refused": "A call was refused, so it tested nothing.",
    "halted": "A call was cut short by a stop.",
    "failed": "A call failed before it finished.",
    "abandoned": "A call was abandoned after it may have reached the target; its outcome is unknown.",
    "osint_unfinished": "An open source intelligence (OSINT) query did not finish.",
    "mcp_not_judged": "A Model Context Protocol (MCP) server's tools were not judged; section 7 says why.",
    "results_not_judged": "A call findings are taken from failed or was cut short, so its results were not judged; section 7 names it.",
    "mcp_no_tools": "A Model Context Protocol (MCP) server lists no tools, so Knight had no tool of it to judge.",
    "target_refused": "The site refused a crawl, so finding nothing there does not mean that it is clean; section 7 says more.",
    "ai_not_judged": "An artificial intelligence (AI) endpoint's garak probes or PyRIT conversations were not judged; section 7 says why.",
    "recorded": "A capture recorded this target's traffic, which is no test of it.",
    "not_whole": "A call here is not shown to have tested its target in full; section 7 of the report says why.",
    "not_looked_at": "A target or a port here gave Knight's scans nothing to go on, so no rule looked further; section 7 of the report says which.",
    "requests_not_counted": "A call finished, and how many requests its tool sent is not on record; section 7 of the report says more.",
    "login_not_known": "An agent platform is there, and whether it asks for credentials is not known.",
    "planner_skipped": "The planner skipped this area.",
    "read_in_part": "A read finished; section 7 of the report says what it did not look at.",
    "profile_no_verdict": "Techniques of an adversary profile a plan recorded have no detection verdict; section 5 lists each.",
    "by_design": "Knight does not test this area by design.",
    "not_tested": "The report's section 7 lists this as not tested.",
    OTHER_SOURCE: ("Findings from work other than ZAP's baseline, ZAP's active scan among them, are left out of this document; "
                   "the Markdown report lists them."),
}
# The last cut a path takes before it becomes a location: a query, a fragment or a path parameter can carry a value a
# target or a session wrote.
PATH_STOPS = "?#;"
# The place a coverage result's primary fingerprint names when no scope entry covers it.
UNNAMED = "unnamed"
# A reason code as the run loop and the OSINT lane write one (run.PARSER_REFUSED and the rest): a fixed identifier.
REASON_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
# A percent sign, with the two hex digits of the octet it encodes when it has them.
PERCENT = re.compile(r"%([0-9A-Fa-f]{2})?")
URI_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/!$&'()*+,=:@%")


# The one lane whose findings SARIF has a shape for. Each other lane of the lane table that holds findings is one
# counted result of OTHER_LANE_RULE instead, and a lane the table does not hold is refused.
WEB_LANE = "web"
OTHER_LANE_RULE = "knight/other_lane_findings"
SCAN_RULE = "knight/web/"
OTHER_LANE_TEXT = "Findings of a lane other than web, which this file counts and the signed report lists."


class SarifError(Exception):
    """A SARIF document cannot be made from this model as asked."""


def _sha256(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _hashes(values: list[Any]) -> list[str]:
    return list(dict.fromkeys(v for v in values if isinstance(v, str) and records.SHA256.fullmatch(v)))


def exported(finding: dict[str, Any]) -> bool:
    """Whether the finding is one SARIF names a rule for: one ZAP's baseline reported (SOURCE)."""
    by = finding.get("found_by") or {}
    return by.get("lane") == "web" and (by.get("tool"), by.get("profile")) == SOURCE


def rule_id(finding: dict[str, Any]) -> str:
    """Knight's rule id for a finding ZAP's baseline reported, from its integer plugin id alone."""
    if not exported(finding):
        by = finding.get("found_by") or {}
        raise SarifError(f"finding {finding.get('id')} was reported by {by.get('tool')}/{by.get('profile')}, "
                         "and SARIF names rules for ZAP's baseline alone")
    plugin = (finding.get("standards") or {}).get("zap_plugin_id")
    if type(plugin) is not int or plugin < 0:
        raise SarifError(f"finding {finding.get('id')} carries no ZAP plugin id")
    return f"{RULE_PREFIX}{plugin}"


def fingerprints(finding: dict[str, Any]) -> dict[str, str]:
    """The primary and class fingerprints of a finding: SHA-256 over its rule and place, with no engagement in either.

    The place's path is the one the location shows (`_path`), so nothing a target wrote after the cut moves either. A finding whose
    place another alert blanked (findings.place_withheld) puts its id in the primary one, or two of them would read as one."""
    loc, std = finding["location"], finding["standards"]
    place = {"rule": rule_id(finding), "target": finding["target"], "scheme": loc["scheme"], "port": loc["port"], "method": loc["method"],
             "path": _path(loc["path"])}
    own = {"finding": finding["id"]} if findings.place_withheld(finding) else {}
    return {"primary": _sha256({**place, "alert_ref": std["zap_alert_ref"], "param": loc["param"], **own}), "class": _sha256(place)}


def _named(sc: dict[str, Any], target: str) -> str | None:
    """The scope target entry that covers `target`, None when none does or an excluded entry or flagged decoy covers it."""
    if any(isinstance(e, str) and report._covers(e, target) for field in ("excluded", "flagged_decoys") for e in sc.get(field) or []):
        return None
    for entry in sc.get("targets") or []:
        if isinstance(entry, str) and report._covers(entry, target):
            return entry
    return None


def _path(path: str) -> str:
    """The path a location shows: cut before any query, fragment, path parameter or loot handle, percent encoded, with
    each encoded octet in upper case hex and each percent sign that starts none encoded."""
    for stop in PATH_STOPS:
        path = path.split(stop, 1)[0]
    at = path.find("{loot:")
    if at >= 0:
        path = path[: path.rfind("/", 0, at) + 1]
    path = "".join(c if c in URI_SAFE else "".join(f"%{b:02X}" for b in c.encode()) for c in path)
    # A percent sign that starts an encoded octet stays, its hex digits upper case; any other is itself encoded.
    path = PERCENT.sub(lambda m: m[0].upper() if m[1] else "%25", path)
    return path if path.startswith("/") else "/" + path


def _uri(finding: dict[str, Any]) -> str:
    loc, target = finding["location"], finding["target"]
    if loc["scheme"] not in ("http", "https") or type(loc["port"]) is not int:
        raise SarifError(f"finding {finding['id']} has no http or https origin")
    host = f"[{target}]" if ":" in target else target
    port = "" if loc["port"] == (443 if loc["scheme"] == "https" else 80) else f":{loc['port']}"
    return f"{loc['scheme']}://{host}{port}{_path(loc['path'])}"


def _cwe(finding: dict[str, Any]) -> int | None:
    cwe = finding["standards"].get("cwe")
    return cwe if type(cwe) is int else None


def _finding_rule(finding: dict[str, Any]) -> dict[str, Any]:
    plugin, cwe = finding["standards"]["zap_plugin_id"], _cwe(finding)
    rule: dict[str, Any] = {
        "id": rule_id(finding),
        "name": f"ZapBaseline{plugin}",
        "shortDescription": {"text": f"ZAP baseline passive rule {plugin}, as Knight's verifier judges it."},
        "properties": {"cwe": cwe, "zap_plugin_id": plugin},
    }
    if cwe is not None:
        rule["relationships"] = [{"target": {"id": str(cwe), "toolComponent": dict(CWE)}, "kinds": ["relevant"]}]
    return rule


def _finding_result(sc: dict[str, Any], finding: dict[str, Any], kind: str, verdict: dict[str, Any], unshown: bool = False, doubtful: bool = False) -> dict[str, Any]:
    """One finding's result: `fail` for a verified one, and `open` for one that needs review: a candidate the verifier could not
    decide, or a finding a retest showed fixed and a later scan reported again. `unshown` is one a retest called fixed on replies
    that do not settle it today: open too, so a code scanning view does not close its alert as fixed. `doubtful` is a verified
    one whose own replies do not: it stays a result at its level, and its message says what the report says of it."""
    if _named(sc, finding["target"]) is None:
        raise SarifError(f"finding {finding['id']} is on a target the scope does not name")
    plugin, cwe = finding["standards"]["zap_plugin_id"], _cwe(finding)
    std = f"ZAP baseline rule {plugin}" + (f" (CWE-{cwe})" if cwe is not None else "")
    text = (f"Knight verified {std} by replaying it with a second tool." if kind == "fail"
            else f"A retest showed {std} fixed, and a later scan reported it again; it needs review." if finding["status"] == "fixed"
            else f"{std} is a candidate Knight's verifier could not decide; it needs review.")
    if doubtful:
        text += report.DOUBTFUL["verified"]
    if unshown:
        text = f"Knight once verified {std}. A retest called it fixed on replies that do not settle it today, so it is not shown fixed."
    if findings.place_withheld(finding):
        text += f" Its place: {findings.WITHHELD}."
    d = verdict.get("data") or {}
    sources = finding["sources"]
    prints = fingerprints(finding)
    out: dict[str, Any] = {
        "ruleId": rule_id(finding),
        "kind": kind,
        "level": LEVELS[finding["severity"]["risk"]] if kind == "fail" else "none",
        "message": {"text": text},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(finding)}}}],
        "partialFingerprints": {PRIMARY: prints["primary"], CLASS: prints["class"]},
    }
    if cwe is not None:
        out["taxa"] = [{"id": str(cwe), "toolComponent": dict(CWE)}]
    out["properties"] = {
        "record_sha256": _hashes([*(s.get("record_sha256") for s in sources), d.get("record_sha256")]),
        "evidence_sha256": _hashes([*(s.get("evidence_sha256") for s in sources), d.get("evidence_sha256")]),
        "verdict_result": "not_shown_fixed" if unshown else findings.JUDGED_KINDS[str(verdict.get("kind"))],
    }
    return out


def _coverage_rule(name: str) -> dict[str, Any]:
    return {"id": f"knight/coverage/{name}", "name": "".join(w.title() for w in name.split("_")), "shortDescription": {"text": COVERAGE_TEXT[name]}}


def _codes(claim: report.Claim, chain: dict[int, Any]) -> list[str]:
    """The reason codes of the chain entries a line's claim names, sorted, each a fixed identifier (REASON_CODE)."""
    found = set()
    for seq, _sha in claim.entries:
        data = chain.get(seq)
        code = data.get("reason_code") if isinstance(data, dict) else None
        if isinstance(code, str) and REASON_CODE.fullmatch(code):
            found.add(code)
    return sorted(found)


def _tools(claim: report.Claim, chain: dict[int, Any]) -> list[str]:
    """The tools of the call entries a line's claim names, sorted, each a fixed identifier (REASON_CODE)."""
    found = set()
    for seq, _sha in claim.entries:
        data = chain.get(seq)
        tool = data.get("tool") if isinstance(data, dict) else None
        if isinstance(tool, str) and REASON_CODE.fullmatch(tool):
            found.add(tool)
    return sorted(found)


def _coverage(sc: dict[str, Any], line: report.Line, chain: dict[int, Any], design: tuple[tuple[tuple[str, str], ...], str]) -> dict[str, Any] | None:
    """The coverage result for one section 7 line, None for a line that is not a gap (the heading text, the tester's prose).
    `design` is the by-design table the model's renderer printed and its SHA-256 (`report.by_design`)."""
    first = line.parts[0] if line.parts and isinstance(line.parts[0], str) else ""
    if line.style == "text":
        rows, table = design
        for area, reason in rows:
            if first == f"By design: {area}: {reason}":
                return {"ruleId": "knight/coverage/by_design", "kind": "notApplicable", "level": "none",
                        "message": {"text": f"Not tested by design: {area}: {reason}"},
                        "partialFingerprints": {PRIMARY: _sha256({"rule": "knight/coverage/by_design", "area": area}),
                                                CLASS: _sha256({"rule": "knight/coverage/by_design"})},
                        "properties": {"by_design_sha256": table}}
        return None
    # A sanitized_only line is the client's wording of the line before it, so it is no gap of its own.
    if line.style != "fact" or line.claim is None or line.sanitized_only:
        return None
    name, kind, places = "not_tested", "open", False
    for prefix, rule, how, names in COVERAGE:
        if first.startswith(prefix):
            name, kind, places = rule, how, names
            break
    hosts = [p.text for p in line.parts if isinstance(p, report.Value) and p.kind == "host"]
    entry = _named(sc, hosts[0]) if places and hosts else None
    rule = f"knight/coverage/{name}"
    # An AI endpoint's scope id, an MCP server's, and a lane, tool or profile the catalog does not hold are names here,
    # as they were before the report gave each a kind of its own for the sanitized tier's handle (report.AI_ENDPOINT_KIND,
    # report.MCP_SERVER_KIND, report.UNCATALOGUED_KIND), so each fingerprint is the one it was.
    labels = [p.text for p in line.parts if isinstance(p, report.Value)
              and p.kind in ("name", report.AI_ENDPOINT_KIND, report.MCP_SERVER_KIND, report.UNCATALOGUED_KIND)]
    # An AI endpoint's line names its tool in words alone (report._ai_not_judged writes one line per endpoint, target, tool and reason), so the tool
    # of the call entries it rests on joins the names: a garak line and a PyRIT line on one endpoint are two alerts.
    if name == "ai_not_judged":
        labels += _tools(line.claim, chain)
    # A line on a binary names no host. Its SHA-256 tells whose file it is, so the names hold its place in the signed
    # scope's list instead, and two binaries refused for one reason are two alerts.
    binaries = [r.get("sha256") for r in sc.get("artifacts") or [] if isinstance(r, dict)]
    labels += [f"artifact {binaries.index(p.text) + 1}" if p.text in binaries else "artifact not listed"
               for p in line.parts if isinstance(p, report.Value) and p.kind == report.ARTIFACT_KIND]
    out: dict[str, Any] = {"ruleId": rule, "kind": kind, "level": "none", "message": {"text": COVERAGE_TEXT[name]}}
    if entry is not None:
        out["locations"] = [{"logicalLocations": [{"fullyQualifiedName": entry, "kind": "resource"}]}]
    # The primary fingerprint holds fixed identifiers only: no reason text and no raw target, subject or skip text, hashed
    # or not, since a hash of a short free text is reversed by guessing. The names hold the failure class when the entry
    # records one, and the status text drops the chain entry a planner line cites, which moves per run.
    gap = {
        "rule": rule, "target": UNNAMED if entry is None else entry, "names": labels, "status": first.split(" at audit chain entry ", 1)[0],
        "reason_codes": _codes(line.claim, chain),
    }
    out["partialFingerprints"] = {PRIMARY: _sha256(gap), CLASS: _sha256({"rule": rule, "target": entry})}
    out["properties"] = {"chain_entries": [{"seq": seq, "hash": sha} for seq, sha in line.claim.entries], "sha256": list(line.claim.sha256)}
    return out


def _section(model: report.Model, number: int) -> report.Section:
    for s in model.sections:
        if s.number == number:
            return s
    raise SarifError(f"the report model holds no section {number}")


def _other_lanes(found: dict[str, dict[str, Any]]) -> dict[str, dict[str, int]]:
    """For each lane of the lane table other than web that holds findings, in key order, how many and how many of them
    are verified. A lane the table does not hold is refused, quoted cut (findings.lane_text)."""
    unknown = sorted({findings.lane_text(f.get("lane")) for f in found.values() if not isinstance(f.get("lane"), str) or f["lane"] not in findings.LANES})
    if unknown:
        raise SarifError(f"SARIF counts findings only of a lane the lane table holds, and the engagement holds findings of lane {', '.join(unknown)}")
    out: dict[str, dict[str, int]] = {}
    for key in sorted(findings.LANES):
        held = [f for f in found.values() if f["lane"] == key]
        if key != WEB_LANE and held:
            out[key] = {"findings": len(held), "verified": sum(f.get("status") == "verified" for f in held)}
    return out


def _other_lane_result(key: str, counts: dict[str, int]) -> dict[str, Any]:
    """The one result for lane `key` of the lane table: Knight's fixed words, the key and two whole numbers. It is a
    fail result at error when any of the lane's findings is verified, so unverified ones in any number never lower it,
    and a review result at level none when none is (SARIF 2.1.0 sections 3.27.9 and 3.27.10: a level other than none
    goes only with kind fail). ci.highest passes over its rule by name, since no ZAP risk stands behind it."""
    n, verified = counts["findings"], counts["verified"]
    text = (f"Lane {key} holds {n} finding{'' if n == 1 else 's'}, {verified} of them verified, which SARIF does not carry; "
            "the signed report lists them.")
    return {
        "ruleId": OTHER_LANE_RULE,
        "kind": "fail" if verified else "review",
        "level": "error" if verified else "none",
        "message": {"text": text},
        "partialFingerprints": {PRIMARY: _sha256({"rule": OTHER_LANE_RULE, "lane": key}), CLASS: _sha256({"rule": OTHER_LANE_RULE})},
        "properties": {"lane": key, "findings": n, "verified": verified},
    }


def _scan_kinds(found: dict[str, dict[str, Any]]) -> dict[str, dict[str, int]]:
    """For each kind of finding a scan with no ZAP rule reports (findings.SCAN_KINDS) that has any, by the kind's word, how many and
    how many of them are verified."""
    held = {kind: [f for f in found.values() if findings.scan_kind(f) == kind] for kind in findings.SCAN_KINDS}
    return {kind.removeprefix("web."): {"findings": len(each), "verified": sum(f.get("status") == "verified" for f in each)} for kind, each in held.items() if each}


def _scan_result(kind: str, counts: dict[str, int]) -> dict[str, Any]:
    """The one result for the findings of `kind`, as _other_lane_result gives one for a lane: a fail at error when any is verified,
    which a scanner that stops at an error then sees, and a review at none when none is."""
    n, verified, rule = counts["findings"], counts["verified"], f"{SCAN_RULE}{kind}"
    return {
        "ruleId": rule,
        "kind": "fail" if verified else "review",
        "level": "error" if verified else "none",
        "message": {"text": f"{n} {kind.replace('_', ' ')} finding{'' if n == 1 else 's'}, {verified} of them verified; the signed report lists them."},
        "partialFingerprints": {PRIMARY: _sha256({"rule": rule}), CLASS: _sha256({"rule": rule})},
        "properties": {"type": kind, "findings": n, "verified": verified},
    }


def _ids(lines: tuple[report.Line, ...], style: str, start: str | None = None) -> list[str]:
    """The finding id each line of `style` names first, for lines whose first part is `start` when given."""
    out = []
    for line in lines:
        if line.style != style or (start is not None and (not line.parts or line.parts[0] != start)):
            continue
        ids = [p.text for p in line.parts if isinstance(p, report.Value) and p.kind == "id"]
        if ids:
            out.append(ids[0])
    return out


def listed(model: report.Model) -> list[str]:
    """The ids of the findings section 4 of `model` lists: verified at its head and rejected by no tester, whether or
    not SARIF names a rule for them (`exported`)."""
    return _ids(_section(model, 4).lines, "heading")


def document(model: report.Model, verified_scope: dict[str, Any]) -> dict[str, Any]:
    """The SARIF 2.1.0 document for the full report model `model`, built under `verified_scope`."""
    if model.sanitized:
        raise SarifError("SARIF is made from the full model; the sanitized tier's handles name no place")
    if not isinstance(verified_scope, dict) or (verified_scope.get("authorization") or {}).get("signature_verified") is not True:
        raise SarifError("the scope's signature was not verified")
    if verified_scope.get("engagement") != model.engagement or decision.scope_sha256(verified_scope) != model.scope_sha256:
        raise SarifError("the scope is not the one the report model was built under")
    seq = model.head["seq"]
    try:
        # The findings as the model's renderer read them: up to knight.report/5 with no ai finding (report.NO_AI), and
        # with the operator's public key the model was built with, so a rejection moves a finding here as it did there.
        ai, races = model.renderer not in report.NO_AI, model.renderer not in report.NO_RACES
        older: list[str] | None = None if model.renderer in report.NO_COUNTS else []
        found = {f["id"]: f for f in findings.collect_complete(model.engagement, seq, ai=ai, races=races, public_key=model.public_key,
                                                                    verified_scope=verified_scope, resettle=model.renderer not in report.DROP_STANDS, older=older,
                                                                    without=report.left_out(model.renderer))}
        life = findings.lifecycle(model.engagement, seq, ai=ai, races=races, without=report.left_out(model.renderer))
        chain = {e["seq"]: e.get("data") for e in audit.entries(model.engagement) if e["seq"] <= seq}
    except (findings.FindingError, records.RecordError, audit.AuditError) as exc:
        raise SarifError(str(exc)) from exc
    # Rule ids, fingerprints and levels are made from a web finding's ZAP fields; a finding of another lane has none, so
    # each such lane is counted in one result below, and sections 4 and 6 skip its findings.
    other = _other_lanes(found)
    rules: dict[str, dict[str, Any]] = {}
    out: list[dict[str, Any]] = []
    # Findings from work SARIF names no rule for, left out and counted in one coverage note.
    left = 0
    for fid in listed(model):
        f = found.get(fid)
        ver = (f or {}).get("verification") or {}
        if f is None or f["status"] != "verified":
            raise SarifError(f"section 4 lists finding {fid}, which is not verified at audit chain entry {seq}")
        if f["lane"] != WEB_LANE:
            continue
        verdict = next((e for e in life.get(fid, []) if e.get("seq") == ver.get("chain_seq")), None)
        # A finding a retest showed fixed and a later one found back stands on that retest's entry, never on a verify's.
        # A business logic finding is a person's yes, not a verdict's; like the other work SARIF names no
        # rule for, it is counted in the coverage note alone.
        if verdict is None or verdict.get("kind") not in (*findings.VERDICTS, findings.RETEST_REPRODUCED, findings.CONFIRMED):
            raise SarifError(f"finding {fid} has no verdict entry at audit chain entry {ver.get('chain_seq')}")
        if not exported(f):
            left += findings.scan_kind(f) is None
            continue
        rules.setdefault(rule_id(f), _finding_rule(f))
        out.append(_finding_result(verified_scope, f, "fail", verdict, doubtful=fid in (older or [])))
    for fid in _ids(_section(model, 6).lines, "fact", "Not verified:"):
        f = found.get(fid)
        verdicts = [e for e in life.get(fid, []) if e.get("kind") in findings.VERDICTS]
        if f is None or f["lane"] != WEB_LANE or f["status"] != "candidate" or not verdicts or verdicts[-1].get("kind") != INCONCLUSIVE:
            continue
        if not exported(f):
            left += findings.scan_kind(f) is None
            continue
        rules.setdefault(rule_id(f), _finding_rule(f))
        out.append(_finding_result(verified_scope, f, "open", verdicts[-1]))
    for fid in _ids(_section(model, 6).lines, "fact", "Fixed:") if model.renderer not in report.NO_SEEN_AGAIN else []:
        f = found.get(fid)
        if f is None or f["lane"] != WEB_LANE or findings.seen_since_fixed(f, life.get(fid, [])) is None:
            continue
        if not exported(f):
            left += 1
            continue
        rules.setdefault(rule_id(f), _finding_rule(f))
        out.append(_finding_result(verified_scope, f, "open", [e for e in life[fid] if e.get("kind") == findings.RETEST_FIXED][-1]))
    for fid in _ids(_section(model, 6).lines, "fact", "Not shown fixed:"):
        f = found.get(fid)
        entry = next((e for e in life.get(fid, []) if f is not None and e.get("seq") == (f.get("verification") or {}).get("chain_seq")), None)
        if f is None or f["status"] != "fixed" or entry is None:
            raise SarifError(f"section 6 lists finding {fid} as not shown fixed, and no retest of it is at audit chain entry {seq}")
        if f["lane"] != WEB_LANE:
            continue
        if not exported(f):
            left += findings.scan_kind(f) is None
            continue
        rules.setdefault(rule_id(f), _finding_rule(f))
        out.append(_finding_result(verified_scope, f, "open", entry, unshown=True))
    design = report.by_design(model.renderer)
    for line in _section(model, 7).lines:
        result = _coverage(verified_scope, line, chain, design)
        if result is not None:
            name = result["ruleId"].removeprefix("knight/coverage/")
            rules.setdefault(result["ruleId"], _coverage_rule(name))
            out.append(result)
    if left:
        rule = f"knight/coverage/{OTHER_SOURCE}"
        rules[rule] = _coverage_rule(OTHER_SOURCE)
        out.append({"ruleId": rule, "kind": "open", "level": "none", "message": {"text": COVERAGE_TEXT[OTHER_SOURCE]},
                    "partialFingerprints": {PRIMARY: _sha256({"rule": rule}), CLASS: _sha256({"rule": rule})},
                    "properties": {"findings_left_out": left}})
    for kind, counts in _scan_kinds(found).items():
        text = f"{kind.replace('_', ' ').capitalize()} findings, which this file counts and the signed report lists."
        rules[f"{SCAN_RULE}{kind}"] = {"id": f"{SCAN_RULE}{kind}", "name": "".join(w.capitalize() for w in kind.split("_")), "shortDescription": {"text": text}}
        out.append(_scan_result(kind, counts))
    for key, counts in other.items():
        rules.setdefault(OTHER_LANE_RULE, {"id": OTHER_LANE_RULE, "name": "OtherLaneFindings", "shortDescription": {"text": OTHER_LANE_TEXT}})
        out.append(_other_lane_result(key, counts))
    order = sorted(rules)
    for result in out:
        result["ruleIndex"] = order.index(result["ruleId"])
    properties: dict[str, Any] = {"head": {"seq": seq, "hash": model.head["hash"]}, "scope_sha256": model.scope_sha256}
    if other:
        properties["other_lanes"] = other
    return {
        "$schema": SCHEMA_URI,
        "version": VERSION,
        "runs": [{
            "tool": {"driver": {"name": TOOL, "version": __version__, "informationUri": REPOSITORY, "rules": [rules[r] for r in order]}},
            "results": out,
            "properties": properties,
        }],
    }
