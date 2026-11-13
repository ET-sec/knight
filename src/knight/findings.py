"""Findings: what a scanner reported, as candidate records the verifier and the report build on.

A finding starts as a `candidate` built from one parsed scanner alert. Only
the verifier moves it to `verified`, after a second tool reproduces it, and
the verifier or the tester of record moves it to `dropped`, each with the
evidence decision 0019 asks for (docs/decisions/0019-finding-record.md).

`collect` lists every finding as a `knight.finding/2` document: its `lane`
is the lane it was found in, and a reproduce block the verifier filled names
in `replays` the replay entries its verdict rests on, whose sends add up to
the three a verdict needs. A verdict entry that names one replay call in
`replay_entry` alone gives a block of that one entry with all three sends;
one that also carries `replay_entries` gives a block of each entry it names,
with the sends each call asked for. A verdict entry written before either
change still reads the same, so a chain written under `knight.finding/1`
lists the same findings, with the same ids, as finding/2.
schemas/finding.schema.json still takes a finding/1 document.

A finding's state is read from the chain, never stored. `knight verify`
writes one verdict entry per finding it judged: `finding_replayed`
(reproduced), `finding_dropped` (not_reproduced) or
`finding_replay_inconclusive`, each naming the replay `call` entry it was
judged on in `replay_entry`; one that carries `replay_entries` names every
replay call it was judged on there, in chain order, `replay_entry` the last
of them. The tester of record drops a candidate or a verified finding
with `reject` (`knight findings reject`), a `finding_rejected` entry holding
the reason and a statement the operator signed under the scope's signer
policy, as a pause is acknowledged; the finding becomes `dropped` with result
`rejected` by the tester, and nothing reopens it. `TRANSITIONS` is the one
table of which entry kind moves a finding from which state to which, and who
may write it; an inconclusive verdict has no row, so it moves nothing, and a
rejection is checked for its statement before it moves anything. `collect`
fills `reproduce` and `verification` from the verdict that last moved a
finding, and before it accepts any verdict it checks it: each replay entry is a finished replay call the chain
vouches for, of this finding's request, the first of them later than every
source the finding had when the verdict was written, and the replies in
their records give the same verdict when the judge (verify/web.py) runs
again. A verdict judged on a replay older than a source the finding already had is listed and moves
nothing, so the finding stays a candidate for the next replay; `knight
verify` checks the same order before it appends (`reported_after`). A
verdict that fails any other check stops the listing, as a record that no
longer matches its hash does, so nothing built on `collect` shows a state
the chain does not prove.
A dropped finding a later scan reports again after its verdict returns to a
candidate, as a stale replay leaves a verdict moving nothing, so the next
`knight verify` replays it and a target cannot make a drop permanent; a scan
no later than the verdict only adds the source and the finding stays dropped.
`collect` with `reopen=False` keeps every drop final, as the chain read
before that rule; `report` reads that way for a report rendered as
`knight.report/1` or `knight.report/2`, so such a report lints as written.
`lifecycle` lists the entries that named each finding, from the
same read. Both take `upto`, a chain sequence number: records and verdicts
are then read only from entries up to and including it, so a finding's
state at that head stays the same after later scans and verdicts.

The engagement's audit chain is the index: findings come only from the run
records it vouches for, read through records.py, so a planted record the
chain does not name is never read, and a record or evidence file whose bytes
no longer match their hashes stops the listing. An alert counts only for the
origin the call was approved for: the target, or the address the gate
approved, on the scheme and port the run record says the call used.

A finding's id is stable: a hash of the engagement, the target as the gate
approved it, the place (scheme, port, method, path, parameter) and the
scanner's rule (plugin id and alert reference). The same alert at the same
place in a later scan is the same finding, with one more source. Nothing in
the id is free text a target wrote except the path and parameter, which the
parser has already percent-encoded or cleaned and capped.

Every text field a target could have written (title, path, parameter,
evidence, attack) stays inert text; renderers pass it through output.py.
The findings report (report.py) is a reader: it calls `collect` and
`lifecycle` at the head it is pinned at, lists in its findings section only
what `collect` gives as `verified`, and changes no state.

A replay call names a finding, and `request` gives the request to resend:
the finding's method and path, with a Host header built from the call's
approved target or address, never from the finding. It refuses a finding the
chain does not vouch for, one that is no longer a candidate, one another tool
or profile than ZAP's baseline reported, a method other than GET or HEAD, an
origin other than the call's, a path the parser cut, and a path or parameter
that holds a loot placeholder, since that is a secret Knight will not resend.
`request_bytes` gives the exact bytes the replay tool writes for a request
(replay/replay.py) and their SHA-256, which the call's chain entry carries in
`replay_of` and each send's printed hash must equal.

What differs between lanes lives in one table, `LANES`, keyed by a
finding's `lane`, one `Lane` row each: the record field and parsers its
candidates come from, its rules beyond the schema, how a verdict is judged
again, its reproduce block, `reported_after`, and how report sections 4 and
6 print it. `collect`, `problems` and the report read a finding's row and
nothing else of its lane. The web lane, ZAP's alerts and their replays, is
the one row today.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from knight import loot, records, schema
from knight.output import terminal
from knight.gate import repo_root
from knight.verify import web

if TYPE_CHECKING:
    # Only for the types of a row's report printers: report.py imports this module.
    from knight.report import Line, _Chain

SCHEMA_ID = "knight.finding/2"
# The ids schemas/finding.schema.json takes, one branch each: finding/2 adds the lane and the web reproduce block's replays.
# collect writes finding/2; a finding/1 document still validates under its own branch.
SCHEMA_IDS = ("knight.finding/1", "knight.finding/2")
STATUSES = ("candidate", "verified", "dropped")
# Which record field holds scanner alerts, and the tool and parser each came from.
ALERT_PARSERS = {"zap": "zap_json_v1"}
# The work a finding may come from to be replayed in M3: ZAP's passive baseline, scan class. A replay of anything
# above scan class waits for M3b, and the gate refuses it too (policy/gate.rego, replay_ok).
REPLAY_SOURCES = {("zap", "baseline")}
REPLAY_METHODS = ("GET", "HEAD")
# The replay tool's fixed header list, in the order it writes them (replay/replay.py).
REPLAY_USER_AGENT = "knight-replay (authorized security test)"
# The moves a chain entry makes: (from state, entry kind, to state, who writes it), one row each. The verifier owns
# these rows; the tester of record's rows join the same table.
TRANSITIONS: tuple[tuple[str, str, str, str], ...] = (
    ("candidate", "finding_replayed", "verified", "verifier"),
    ("candidate", "finding_dropped", "dropped", "verifier"),
    ("candidate", "finding_rejected", "dropped", "tester"),
    ("verified", "finding_rejected", "dropped", "tester"),
)
# The tester of record's signed rejection (`reject`), and the longest reason and signer name the record holds.
REJECTED = "finding_rejected"
REASON_MAX = 512
NAME_MAX = 128
# The verifier's three verdict kinds and the result each states. The inconclusive kind has no row above: it moves nothing.
VERDICTS = {"finding_replayed": "reproduced", "finding_dropped": "not_reproduced", "finding_replay_inconclusive": "inconclusive"}
VERIFIER = {"kind": "verifier", "name": "knight verify"}
# The lane, tool and profile of a replay call, as a reproduce block names them.
REPLAY_CALL = ("web", "replay", "request")
REPRODUCE_FIELDS = ("lane", "tool", "profile", "request", "criteria", "run_id", "chain_seq", "evidence_sha256")

# OWASP Top 10 2021: the CWE ids each category lists under "List of Mapped CWEs"
# (https://owasp.org/Top10/, read 2026-10-16). CWE-259 is listed under both A02 and A07.
OWASP_TOP10_2021: dict[str, tuple[int, ...]] = {
    "A01:2021": (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275),
    "A02:2021": (259, 261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916),
    "A03:2021": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
    "A04:2021": (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173),
    "A05:2021": (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174),
    "A06:2021": (937, 1035, 1104),
    "A07:2021": (255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216),
    "A08:2021": (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
    "A09:2021": (117, 223, 532, 778),
    "A10:2021": (918,),
}


class FindingError(Exception):
    """Findings cannot be listed from records the audit chain vouches for."""


@dataclass(frozen=True)
class Lane:
    """One row of the lane table (`LANES`): everything that differs between the lanes a finding can be found in.

    `name` is the finding's `lane`. `field` names the vouched run record field
    that holds the lane's parsed results, `parsers` the tool each comes from
    and its parser, and `build` turns one record's results into candidate
    findings. `problems` holds a finding/2 document of the lane to the rules
    the schema cannot state. `replay_call` is the lane, tool and profile of the
    call a verdict is judged on, `judged_again` judges a verdict entry again
    from the chain, on the finished replay calls of that call alone, `blocks`
    fills the reproduce and verification blocks, and `reported_after` names a
    later call that may have reported the finding again. `replayable` is the
    lane's hook in `knight verify` (verifier.plan): why a candidate is not
    replayed, or None when it is; a row with no hook has None there, and
    knight verify replays none of its findings. `listing` gives the lines
    `knight findings` prints for one finding.

    The report prints a finding through its row. `section4_intro` is the line
    that opens section 4 above the lane's verified findings, `section4` gives
    the section 4 lines for one verified finding, between its heading and
    the tester's notes, and `section6` the section 6 lines for the lane's
    findings that are not in section 4, with the SHA-256 of a criteria table
    when a line printed it. `section10` gives the section 10 lines for one
    candidate, and `replay_seqs` the chain entries of the replays a finding's
    reproduce block rests on, which every claim on the finding cites.

    A finding's id names one finding of one lane: `collect` merges the
    sources of one id, and refuses an id already held under another lane.
    A new lane's ids must not collide with another lane's, so a new lane
    puts its lane into its own id hash. The web lane's ids (`finding_id`)
    hash no lane and stay as they are, since every web finding rests on them.
    """

    name: str
    field: str
    parsers: Mapping[str, str]
    build: Callable[[str, records.Reader, dict[str, Any], dict[str, Any], dict[str, Any], Any], list[dict[str, Any]]]
    problems: Callable[[dict[str, Any]], list[str]]
    replay_call: tuple[str, str, str]
    judged_again: Callable[[records.Reader, dict[str, Any], dict[str, Any], dict[int, tuple[dict[str, Any], dict[str, Any]]], dict[int, dict[str, Any]]],
                           tuple[dict[str, Any], dict[str, Any]] | None]
    blocks: Callable[..., tuple[dict[str, Any], dict[str, Any]]]
    reported_after: Callable[[dict[str, Any], int, list[dict[str, Any]]], int | None]
    replayable: Callable[[dict[str, Any]], str | None] | None
    listing: Callable[[dict[str, Any]], list[str]]
    section4_intro: str
    section4: Callable[[_Chain, dict[str, Any], dict[str, list[dict[str, Any]]], str], list[Line]]
    section6: Callable[[_Chain, list[dict[str, Any]], dict[str, list[dict[str, Any]]], str], tuple[list[Line], str | None]]
    section10: Callable[[_Chain, dict[str, Any], str], list[Line]]
    replay_seqs: Callable[[dict[str, Any], str], list[int]]


def lane_row(lane: Any, where: str) -> Lane:
    """The row of `LANES` for `lane`; a lane the table does not hold fails closed, naming `where` it was met and the lane."""
    row = LANES.get(lane) if isinstance(lane, str) else None
    if row is None:
        raise FindingError(f"{where} is of lane {lane!r}, which the lane table does not hold, so Knight lists no finding of it")
    return row


def owasp_top10_2021(cwe: int | None) -> list[str]:
    """The OWASP Top 10 2021 categories that list this CWE, in order; empty when none does."""
    return [cat for cat, cwes in OWASP_TOP10_2021.items() if cwe in cwes]


def finding_schema(root: Path | None = None) -> dict[str, Any]:
    return json.loads(((root or repo_root()) / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))


def problems(finding: Any) -> list[str]:
    """Every way a finding breaks schemas/finding.schema.json or a rule of decision 0019 the schema cannot state; empty when it fits."""
    s = finding_schema()
    out: list[str] = []
    schema.validate(finding, s, s, "finding", out)
    if isinstance(finding, dict):
        # The top level lists lane for finding/2, so the schema alone would let a finding/1 document carry one.
        if finding.get("schema") == SCHEMA_IDS[0] and "lane" in finding:
            out.append(f"finding.lane: a {SCHEMA_IDS[0]} document has no lane; the lane came with {SCHEMA_IDS[1]}")
        if finding.get("schema") == SCHEMA_IDS[1]:
            # The lane's own rules; a lane the schema does not allow is named by the schema above.
            lane = finding.get("lane")
            row = LANES.get(lane) if isinstance(lane, str) else None
            if row is not None:
                out += row.problems(finding)
        else:
            # A finding/1 document has no lane, and every finding/1 finding is a web one, so web's replay rules hold it.
            out += _replay_problems(finding)
    return out


def _replay_problems(f: dict[str, Any]) -> list[str]:
    """The replay comes from a second tool, never the scanner that reported the finding, and a verifier's verdict rests
    on the replay that gave it (`_verdict_problems`): the web lane's rules, and every finding/1 document's."""
    out: list[str] = []
    rep, by = f.get("reproduce"), f.get("found_by")
    if isinstance(rep, dict) and isinstance(by, dict) and rep.get("tool") is not None and rep.get("tool") == by.get("tool"):
        out.append(f"finding.reproduce.tool: {rep['tool']!r} is the tool that reported the finding; the replay needs a second tool")
    return out + _verdict_problems(rep, f.get("verification"))


def _web_problems(f: dict[str, Any]) -> list[str]:
    """The web row's rules beyond the schema: the replay rules every finding/1 document keeps too (`_replay_problems`),
    then the rules of a knight.finding/2 web finding (`_web_finding_2_problems`)."""
    return _replay_problems(f) + _web_finding_2_problems(f)


def _web_finding_2_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 web finding keeps that the schema cannot state, read from the document alone.

    The lane is the one the finding was found in. A reproduce block is empty
    only for a candidate and for a finding the tester rejected, and a full one
    names its replay entries. Only the verifier fills a block, and the tester
    of record's rejection of a verified finding keeps it, so a full block
    always rests on replays that add up to the sends a verdict needs, run in
    chain order and end at the block's own run, entry and evidence; it names the
    replay call and the request the finding was seen with, of work a replay
    may come from, at a location whose url its own fields give, with no path
    the parser cut and no secret's place in its path or param. The verdict or
    the tester's rejection comes after every replay entry, and under a
    verifier's verdict every entry comes after each source the finding had at
    the verdict.
    """
    out: list[str] = []
    rep, ver, by, loc = f.get("reproduce"), f.get("verification"), f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    if "lane" in f and isinstance(by.get("lane"), str) and f["lane"] != by["lane"]:
        out.append(f"finding.lane: {f['lane']!r} is not the lane of found_by, {by['lane']!r}")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no replay")
        return out
    missing = [k for k in (*REPRODUCE_FIELDS, "replays") if k not in rep]
    if missing:
        out.append(f"finding.reproduce: a web reproduce block needs replays and every replay field; missing {', '.join(missing)}")
        return out
    # Only the verifier fills a block, so the rules below hold it under a tester's rejection too. The tester rejects a
    # finding after the verdict that filled its block, so a rejection comes after the replays as a verdict does.
    verdict = result in ("reproduced", "not_reproduced")
    replays = rep["replays"]
    if not isinstance(replays, list) or not replays or not all(isinstance(e, dict) and type(e.get("chain_seq")) is int and type(e.get("sends")) is int for e in replays):
        # The schema names what is wrong with each entry.
        return out
    sends = sum(e["sends"] for e in replays)
    if sends != web.SENDS:
        out.append(f"finding.reproduce.replays: the sends add up to {sends}, and a verdict needs {web.SENDS}")
    seqs = [e["chain_seq"] for e in replays]
    if any(a >= b for a, b in zip(seqs, seqs[1:], strict=False)):
        out.append(f"finding.reproduce.replays: the entries' chain_seq values {seqs} do not each come after the one before")
    last = replays[-1]
    for key in ("run_id", "chain_seq", "evidence_sha256"):
        if rep[key] != last.get(key):
            out.append(f"finding.reproduce.{key}: {rep[key]} is not the last replay entry's {last.get(key)}")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= max(seqs)):
        out.append(f"finding.verification.chain_seq: {seq} is not after every replay entry; the last is {max(seqs)}")
    if verdict and type(seq) is int:
        # _judged_again holds the replay it judges to this, and this rule holds every entry: a replay no later than a source
        # the finding had at its verdict is stale. A rejection keeps the block of an earlier verdict whose chain entry the
        # document no longer holds, so only a verdict is held.
        sources = f.get("sources")
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq] if isinstance(sources, list) else []
        stale = [n for n in seqs if earlier and n <= max(earlier)]
        if stale:
            out.append(f"finding.reproduce.replays: the entries at chain_seq {stale} are not after {max(earlier)}, the last source the finding had at its verdict")
    for key, want in zip(("lane", "tool", "profile"), REPLAY_CALL, strict=True):
        if rep[key] != want:
            out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the replay call's {want!r}")
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if (by.get("tool"), by.get("profile")) not in list(REPLAY_SOURCES):
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} is not work a replay may come from")
    loc = loc if isinstance(loc, dict) else {}
    # request() refuses a path the parser cut and a path or param that holds a secret's place, so no verifier's block rests on one.
    if loc.get("path_truncated") is True:
        out.append("finding.location.path_truncated: the parser cut the path short, and the verifier never replays a cut path")
    for key in ("path", "param"):
        if isinstance(loc.get(key), str) and loot.HANDLE_TEXT.search(loc[key]):
            out.append(f"finding.location.{key}: {loc[key]!r} holds a secret's place, and the verifier never resends a secret")
    whole = (isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int
             and isinstance(loc.get("method"), str) and isinstance(loc.get("path"), str))
    # candidate builds the url from these fields, and the request below is built from them, so the url cannot name another place.
    if whole and loc.get("url") != _url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_url(loc)!r}")
    req = rep["request"]
    if not isinstance(req, dict):
        return out
    if req.get("method") not in REPLAY_METHODS:
        out.append(f"finding.reproduce.request.method: {req.get('method')!r} is not a method a replay sends ({', '.join(REPLAY_METHODS)})")
    if not whole:
        return out
    # The request is the one _judged_again and knight verify build from the location, field by field.
    if req.get("method") in REPLAY_METHODS and req["method"] != loc["method"]:
        out.append(f"finding.reproduce.request.method: {req['method']!r} is not the method the finding was seen with, {loc['method']!r}")
    header = host_header(loc["host"], loc["scheme"], loc["port"])
    url = f"{loc['scheme']}://{header}{loc['path']}"
    if req.get("url") != url:
        out.append(f"finding.reproduce.request.url: {req.get('url')!r} is not the finding's own, {url!r}")
    if "param" not in req:
        out.append(f"finding.reproduce.request: names no param, and the finding's own is {loc.get('param')!r}")
    elif req["param"] != loc.get("param"):
        out.append(f"finding.reproduce.request.param: {req['param']!r} is not the finding's own, {loc.get('param')!r}")
    sha256: str | None
    try:
        _, sha256 = request_bytes(loc["method"], loc["path"], header)
    except UnicodeEncodeError:
        # A request the replay tool could not write is no finding's own; the schema already holds the path to printable text.
        sha256 = None
    if req.get("request_sha256") != sha256:
        out.append(f"finding.reproduce.request.request_sha256: {req.get('request_sha256')} is not the hash of the finding's own request, {sha256}")
    return out


def _verdict_problems(rep: Any, ver: Any) -> list[str]:
    """A verifier's verdict rests on its replay: the full reproduce block, the same evidence, and a verdict entry after the replay's."""
    if not isinstance(ver, dict) or ver.get("result") not in ("reproduced", "not_reproduced"):
        return []
    rep = rep if isinstance(rep, dict) else {}
    missing = [k for k in REPRODUCE_FIELDS if k not in rep]
    if missing:
        return [f"finding.reproduce: a {ver['result']} verdict by the verifier needs the replay that gave it; missing {', '.join(missing)}"]
    out = []
    if ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the replay's evidence {rep['evidence_sha256']}")
    seq, replayed = ver.get("chain_seq"), rep["chain_seq"]
    if type(seq) is not int or type(replayed) is not int or seq <= replayed:
        out.append(f"finding.verification.chain_seq: {seq} is not after the replay's chain entry {replayed}")
    return out


def finding_id(engagement: str, target: str, alert: dict[str, Any]) -> str:
    """The same rule at the same place in the same engagement gives the same id, whatever run saw it."""
    key = {
        "engagement": engagement,
        "target": target,
        "scheme": alert["scheme"],
        "port": alert["port"],
        "method": alert["method"],
        "path": alert["path"],
        "param": alert.get("param"),
        "plugin_id": alert["plugin_id"],
        "alert_ref": alert["alert_ref"],
    }
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def _url(alert: dict[str, Any]) -> str:
    default = 443 if alert["scheme"] == "https" else 80
    host = f"[{alert['host']}]" if ":" in alert["host"] else alert["host"]
    return f"{alert['scheme']}://{host}" + ("" if alert["port"] == default else f":{alert['port']}") + alert["path"]


def candidate(engagement: str, call: dict[str, Any], alert: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """One candidate finding from one parsed alert and the chain entry that vouches for it, as a knight.finding/2 document.

    Its `lane` is the lane of the call that found it, the same value as
    `found_by.lane`. The id hashes the same fields it did under finding/1, so
    no finding's id moved with the schema id.
    """
    target = records.canonical_target(call["target"])
    return {
        "schema": SCHEMA_ID,
        "lane": call["lane"],
        "id": finding_id(engagement, target, alert),
        "engagement": engagement,
        "status": "candidate",
        "title": alert["alert"],
        "target": target,
        "location": {
            "url": _url(alert),
            "scheme": alert["scheme"],
            "host": alert["host"],
            "port": alert["port"],
            "path": alert["path"],
            "path_truncated": alert["path_truncated"],
            "method": alert["method"],
            "param": alert.get("param"),
        },
        "standards": {
            "cwe": alert.get("cwe"),
            "owasp_top10_2021": owasp_top10_2021(alert.get("cwe")),
            "wasc": alert.get("wasc"),
            "zap_plugin_id": alert["plugin_id"],
            "zap_alert_ref": alert["alert_ref"],
        },
        # As the scanner reported them; Knight's own priority comes later, from the formula.
        "severity": {"scale": "zap", "risk": alert["risk"], "confidence": alert["confidence"]},
        "evidence_excerpt": alert.get("evidence"),
        "attack": alert.get("attack"),
        "basis": "derived",
        "found_by": {"lane": call["lane"], "tool": call["tool"], "profile": call.get("profile"), "parser": ALERT_PARSERS[call["tool"]]},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _origin(body: dict[str, Any], name: str) -> tuple[str, int]:
    """The scheme and port the call used, as its run record states them; the call's own inputs must agree."""
    origin = body.get("origin")
    if not isinstance(origin, dict) or origin.get("scheme") not in ("http", "https") or type(origin.get("port")) is not int or not 1 <= origin["port"] <= 65535:
        raise FindingError(f"record {name} does not say which scheme and port its call used")
    inputs = body["call"].get("inputs") or {}
    for key in ("scheme", "port"):
        if key in inputs and inputs[key] != origin[key]:
            raise FindingError(f"record {name} says the call used {key} {origin[key]!r}, but the call asked for {inputs[key]!r}")
    return origin["scheme"], origin["port"]


def _web_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                    alerts: Any) -> list[dict[str, Any]]:
    """The web lane's candidates from one vouched record's alerts, one per alert, in the record's order; each names the
    record's chain entry as its one source, the same mapping for every candidate of the record."""
    name = data["record"]
    call = body["call"]
    # _read has held the call's tool to the row's parsers.
    if not isinstance(alerts, list):
        raise FindingError(f"record {name} holds alerts from a tool that reports none")
    if not alerts:
        return []
    # A record written before loot.py carries the values; the same scrub moves them to the store at read time (LOOT-01).
    alerts, _ = loot.scrub(engagement, data["run_id"], call["tool"], alerts, loot.FIELDS[ALERT_PARSERS[call["tool"]]])
    evidence = reader.evidence_digest(body, name)
    scheme, port = _origin(body, name)
    target = records.canonical_target(call["target"])
    approved = call.get("resolved_address")
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": evidence,
        "resolved_address": approved,
    }
    out = []
    for alert in alerts:
        if not isinstance(alert, dict) or not isinstance(alert.get("host"), str):
            raise FindingError(f"record {name} holds an alert that is not a mapping with a host")
        # An alert speaks only for the origin the gate approved: its target or address, on the call's scheme and port.
        if alert["host"] not in (target, approved):
            raise FindingError(f"record {name} holds an alert for {alert['host']}, a host the gate did not approve for this call")
        if (alert.get("scheme"), alert.get("port")) != (scheme, port):
            raise FindingError(f"record {name} holds an alert for {alert.get('scheme')}://{alert['host']}:{alert.get('port')}, not the scheme and port the call used ({scheme}, {port})")
        try:
            out.append(candidate(engagement, call, alert, source))
        except (KeyError, TypeError) as exc:
            raise FindingError(f"record {name} holds an alert without the fields a finding needs: {exc}") from exc
    return out


def collect(engagement: str, upto: int | None = None, reader: records.Reader | None = None, reopen: bool = True) -> list[dict[str, Any]]:
    """Every finding from the run records the engagement's audit chain vouches for, in the state its verdicts give, ordered by id.

    With `upto`, only chain entries up to and including that sequence number
    count, for records and verdicts alike, so a finding reads as it stood at
    that entry. `reader` reads the records, the engagement's own reader by default.
    With `reopen` False a verifier's drop stays final when a later scan reports
    the finding again; the entries each finding names do not change.
    """
    found, _life = _read(engagement, upto, reader, reopen)
    return [found[k] for k in sorted(found)]


def lifecycle(engagement: str, upto: int | None = None) -> dict[str, list[dict[str, Any]]]:
    """For each finding `collect` lists, the chain entries that named it, in chain order, from the same read and checks.

    Those are its verdict entries and the replay calls whose `replay_of`
    names it. A replay call covers every finding at its request but names
    one, so a verdict's `replay_entry` is how to reach the call it was judged
    on. A finding nothing named has an empty list. `upto` stops the read at
    that entry, as `collect` does.
    """
    _found, life = _read(engagement, upto)
    return {k: life[k] for k in sorted(life)}


def _read(engagement: str, upto: int | None = None, reader: records.Reader | None = None, reopen: bool = True) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """The findings by id, each moved by the verdicts that hold, and the entries that named each, from one read of the chain."""
    found: dict[str, dict[str, Any]] = {}
    # The finished replay calls the chain vouches for, by the row whose replay call each is and then by sequence number,
    # each with its entry data and record, so a row judges a verdict again only on its own lane's replays.
    replays: dict[str, dict[int, tuple[dict[str, Any], dict[str, Any]]]] = {name: {} for name in LANES}
    try:
        if reader is not None and reader.engagement != engagement:
            raise FindingError(f"the reader given is for engagement {reader.engagement}, not {engagement}")
        reader = reader or records.open(engagement)
        head, vouched = reader.vouched_records(upto)
        for entry, data, body in vouched:
            called = (data.get("lane"), data.get("tool"), data.get("profile"))
            for row in LANES.values():
                if called == row.replay_call:
                    replays[row.name][entry["seq"]] = (data, body)
            # Each lane's results field gives that lane's candidates, built by its row.
            for row in LANES.values():
                results = body.get(row.field)
                if results is None:
                    continue
                # A record's results are built by the row of its call's lane, and only that row.
                lane = (body.get("call") or {}).get("lane")
                if lane_row(lane, f"record {data.get('record')}") is not row:
                    raise FindingError(f"record {data.get('record')} is of lane {lane!r} and holds {row.field}, which only lane {row.name!r} reports")
                # Only a tool the row names a parser for reports the lane's results.
                if (body.get("call") or {}).get("tool") not in row.parsers:
                    raise FindingError(f"record {data.get('record')} holds {row.field} from a tool that reports none")
                for f in row.build(engagement, reader, entry, data, body, results):
                    source = f["sources"][0]
                    held = found.get(f["id"])
                    if held is not None:
                        # An id names one finding of one lane, so another lane's finding is refused, never merged in.
                        if held.get("lane") != f.get("lane"):
                            raise FindingError(f"finding {f['id']} is held under lane {held.get('lane')!r}, and record {data.get('record')} "
                                               f"reports it under lane {f.get('lane')!r}; an id names one finding of one lane")
                        if source not in held["sources"]:
                            held["sources"].append(source)
                        continue
                    found[f["id"]] = f
        # Every source is merged in before a verdict is read, so a drop a later scan reports again can reopen on that source.
        life = _verdicts(reader, found, replays, _entries(engagement, head), reopen)
    except (records.RecordError, loot.LootError) as exc:
        raise FindingError(str(exc)) from exc
    # Checked once every source is merged in, so a finding that grew past what the schema allows is caught too.
    for f in found.values():
        wrong = problems(f)
        if wrong:
            raise FindingError(f"finding {f['id']} breaks the schema: {wrong[0]}")
    return found, life


def _entries(engagement: str, head: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The chain entries up to the head the records were read at, and no further, so verdicts and records come from one chain."""
    if head is None:
        return []
    _head, entries = records.counted(engagement, head["seq"])
    if entries[-1]["hash"] != head["hash"]:
        raise FindingError(f"the audit chain for {engagement!r} changed under the reader at entry {head['seq']}")
    return entries


def _verdicts(reader: records.Reader, found: dict[str, dict[str, Any]], replays: dict[str, dict[int, tuple[dict[str, Any], dict[str, Any]]]],
              entries: list[dict[str, Any]], reopen: bool) -> dict[str, list[dict[str, Any]]]:
    """Walk the chain once: list the entries that name each finding, check every verdict, and move each finding by TRANSITIONS.
    A verdict is judged again by its finding's row, on that row's replays alone (`replays[row.name]`). With `reopen`
    False no scan reopens a drop."""
    life: dict[str, list[dict[str, Any]]] = {fid: [] for fid in found}
    rows = {(row[0], row[1]): row for row in TRANSITIONS}
    by_seq = {e["seq"]: e for e in entries}
    # The findings each scan call reported, by the call's sequence number, and the findings a verifier drop holds.
    sourced: dict[int, list[str]] = {}
    for f in found.values():
        for s in f["sources"]:
            sourced.setdefault(s["chain_seq"], []).append(f["id"])
    reopenable: set[str] = set()
    for entry in entries:
        kind, data = entry.get("kind"), entry.get("data")
        if not isinstance(data, dict):
            continue
        if kind == "call":
            named = data.get("replay_of")
            if isinstance(named, dict) and isinstance(named.get("finding"), str) and named["finding"] in life:
                life[named["finding"]].append(entry)
            # A scan that reports a dropped finding again after its drop verdict returns it to a
            # candidate, as a stale replay (below) leaves a verdict moving nothing, so the next knight verify replays it
            # and a target cannot make a drop permanent. It reopens here, at the scan's own entry, so an entry between
            # the drop and the scan is read against the drop, as knight verify's append check read it.
            for fid in sourced.get(entry["seq"], []):
                if fid in reopenable:
                    reopenable.discard(fid)
                    found[fid]["status"], found[fid]["reproduce"], found[fid]["verification"] = "candidate", {}, None
            continue
        if kind == REJECTED:
            f = found.get(data.get("finding")) if isinstance(data.get("finding"), str) else None
            if f is None:
                raise FindingError(f"audit entry {entry['seq']} is a {kind} entry for {data.get('finding')!r}, which no record the audit chain vouches for reported")
            life[f["id"]].append(entry)
            ver = _rejection(f, entry)
            row = rows.get((f["status"], kind))
            # A finding already dropped has no row: the first move it took is the one it keeps.
            if row is not None and ver["by"]["kind"] == row[3]:
                f["status"] = row[2]
                f["verification"] = ver
            continue
        if kind not in VERDICTS:
            continue
        fid = data.get("finding")
        f = found.get(fid) if isinstance(fid, str) else None
        if f is None:
            raise FindingError(f"audit entry {entry['seq']} is a {kind} verdict for {fid!r}, which no record the audit chain vouches for reported")
        life[f["id"]].append(entry)
        own = lane_row(f.get("lane"), f"finding {f['id']}")
        held = own.judged_again(reader, f, entry, replays[own.name], by_seq)
        row = rows.get((f["status"], kind))
        if row is not None and held is not None and data["by"]["kind"] == row[3]:
            f["status"] = row[2]
            f["reproduce"], f["verification"] = held
            # Only a verifier drop reopens on a later scan; a verified finding keeps its verdict.
            if f["status"] == "dropped" and reopen:
                reopenable.add(f["id"])
    return life


def _rejection(f: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    """The verification block a `finding_rejected` entry gives once it holds; FindingError says why it does not.

    The reader has no public key, so it checks what it can from the chain:
    the entry's statement, which the operator signed, names this engagement,
    this finding and the same reason, and the entry carries a signature and a
    signer. The rejection has no evidence of its own, so the block's evidence
    is null, and a verified finding keeps the reproduce block of its replay.
    """
    seq, data = entry["seq"], entry["data"]
    where = f"audit entry {seq}, a {REJECTED} entry for finding {f['id']},"
    reason, statement, signer = data.get("reason"), data.get("statement"), data.get("signer")
    try:
        said = json.loads(statement) if isinstance(statement, str) else None
    except ValueError:
        said = None
    if not isinstance(said, dict):
        raise FindingError(f"{where} carries no signed statement")
    if (said.get("reject"), said.get("engagement"), said.get("finding"), said.get("reason")) != ("finding", entry.get("engagement"), f["id"], reason):
        raise FindingError(f"{where} carries a statement that names another engagement, finding or reason than the entry does")
    operator = said.get("operator")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > REASON_MAX or not isinstance(operator, str) or not 1 <= len(operator) <= NAME_MAX:
        raise FindingError(f"{where} states no reason or no operator a finding record can hold")
    if not isinstance(data.get("signature"), str) or not isinstance(signer, dict) or not isinstance(signer.get("kind"), str):
        raise FindingError(f"{where} carries no signature and signer")
    return {"result": "rejected", "by": {"kind": "tester", "name": operator}, "time": entry["time"], "chain_seq": seq, "evidence_sha256": None, "reason": reason}


def reject(
    engagement: str,
    finding_id: str,
    reason: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """The tester of record drops a finding: append a signed `finding_rejected` entry and return it.

    The finding must be listed at the chain's head, as a candidate or
    verified. The operator signs a statement naming the engagement, the
    finding, the state and head it was read at, and the reason, signed as
    `audit.acknowledge` signs: the key file, and when the scope lists passkey
    approvers a passkey over the same statement, held to the scope's
    `approval_signers` by `passkey.check_document`. The settings in force and
    the passkey's counter are recorded, then the entry with its signer (never
    the assertion, only its digest). Under the chain's write lock the head
    must still be in the chain and no later entry may have moved or named
    the finding in a way TRANSITIONS reads, so a verdict or another rejection
    that landed while this one was signed refuses it.
    """
    from knight import audit, passkey
    from knight.scope import _private_key, _public_key

    if verified_scope.get("engagement") != engagement:
        raise FindingError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    if not isinstance(operator, str) or not 1 <= len(operator) <= NAME_MAX:
        raise FindingError(f"the scope's operator must be 1 to {NAME_MAX} characters for a finding record to name it")
    if not reason.strip() or len(reason) > REASON_MAX:
        raise FindingError(f"a rejection needs a reason of 1 to {REASON_MAX} characters")
    chain = audit.entries(engagement)
    f = next((g for g in collect(engagement, chain[-1]["seq"]) if g["id"] == finding_id), None) if chain else None
    if f is None:
        raise FindingError(f"no finding {finding_id} is recorded for {engagement!r}")
    if f["status"] == "dropped":
        raise FindingError(f"finding {finding_id} is already dropped, at audit chain entry {f['verification']['chain_seq']}")
    head = {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]}
    statement = json.dumps({"engagement": engagement, "reject": "finding", "finding": finding_id, "status": f["status"], "head": head,
                            "reason": reason, "operator": operator, "time": audit._now()}, sort_keys=True).encode()
    signature = _private_key(private_key).sign(statement)
    try:
        _public_key(public_key).verify(signature, statement)
    except Exception as exc:  # noqa: BLE001 - any failure means the key does not match
        raise FindingError("the private key does not match the operator's public key") from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": base64.b64encode(signature).decode("ascii")}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"reject finding {finding_id} at audit chain entry {head['seq']} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to reject a finding")
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise FindingError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning
    moves = {row[1] for row in TRANSITIONS}

    def unmoved(now: list[dict[str, Any]]) -> str | None:
        if len(now) <= head["seq"] or {"seq": now[head["seq"]]["seq"], "hash": now[head["seq"]]["hash"]} != head:
            return f"the audit chain of {engagement!r} no longer holds entry {head['seq']}, which this rejection was signed at"
        for e in now[head["seq"] + 1 :]:
            d = e.get("data")
            if e.get("kind") in moves and isinstance(d, dict) and d.get("finding") == finding_id:
                return f"finding {finding_id} was named by a {e['kind']} entry at audit chain entry {e['seq']} while this rejection was signed; check it with knight findings and reject it again"
        return None

    try:
        return audit.append(engagement, REJECTED, {"finding": finding_id, "reason": reason, "statement": statement.decode(), "signature": signature.hex(), "signer": signer}, unmoved)
    except audit.AuditError as exc:
        raise FindingError(str(exc)) from exc


def _judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]], by_seq: dict[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a verdict entry gives once it holds; FindingError says why it does not.

    A verdict written before `replay_entries` names one replay call in
    `replay_entry` and is read exactly as it was. One that carries
    `replay_entries` names one to three replay calls in chain order, each
    checked as the one call is, with `replay_entry` the last of them, or, for
    an inconclusive verdict on a call that did not finish, that call. An
    inconclusive verdict whose `replay_entry` is None, since its first call
    never reached the chain, may name none; the ones it names are held to the
    same order. Each finished call's record holds as many replies as its
    `sends` input asked for (three when the input is left out), and the
    replies of all of them, in chain order, are judged again as one replay
    (web.judge_replays).

    None for an inconclusive verdict on a call that did not finish, which
    has no replies to judge again, and for a verdict whose first replay entry
    is older than a source the finding had when the verdict was written,
    which speaks for an earlier state of the target. Both move nothing.
    """
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    # The finding's own row: its replay call's tool and its blocks.
    own = lane_row(f.get("lane"), f"finding {f['id']}")
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    loc, by = f["location"], f["found_by"]
    header = host_header(loc["host"], loc["scheme"], loc["port"])
    _, sha256 = request_bytes(loc["method"], loc["path"], header)
    ref = data.get("replay_entry")
    several = "replay_entries" in data
    inconclusive = kind == "finding_replay_inconclusive"
    refs = data["replay_entries"] if several else [ref]
    if several and not (isinstance(refs, list) and (1 if ref is not None or not inconclusive else 0) <= len(refs) <= web.SENDS
                        and all(type(n) is int and 0 <= n < seq for n in refs) and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names replay entries {refs!r}, which are not one to three entries before it in ascending chain order, "
                           "or none for an inconclusive verdict that names no replay entry")
    if inconclusive and ref is None:
        # The first call of the replay was refused or halted before it had a chain entry; nothing to judge, and the verdict moves nothing.
        return None
    done: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
    unfinished = []
    for n in refs:
        call = by_seq.get(n) if type(n) is int and 0 <= n < seq else None
        if call is None:
            raise FindingError(f"{where} names replay entry {n!r}, which is not an entry before it")
        if n not in replays:
            cdata = call.get("data") or {}
            named = cdata.get("replay_of")
            # A replay that was refused, failed or halted leaves no replies, so its verdict can only be inconclusive.
            if inconclusive and call.get("kind") == "call" and cdata.get("tool") == own.replay_call[1] and cdata.get("status") != "done":
                if isinstance(named, dict) and named.get("request_sha256") != sha256:
                    raise FindingError(f"{where} cites replay entry {n}, a replay of another request")
                unfinished.append(n)
                continue
            raise FindingError(f"{where} cites entry {n}, which is not a done replay call the audit chain vouches for")
        cdata, body = replays[n]
        named, call_body = cdata.get("replay_of"), body["call"]
        inputs = call_body.get("inputs") or {}
        if (not isinstance(named, dict) or named.get("request_sha256") != sha256 or (named.get("tool"), named.get("profile")) != (by["tool"], by["profile"])
                or call_body.get("replay_of") != named or (inputs.get("scheme"), inputs.get("port")) != (loc["scheme"], loc["port"])):
            raise FindingError(f"{where} cites replay entry {n}, a replay of another request")
        done.append((n, cdata, body))
    if unfinished:
        # The calls that finished give no credit without the one that did not, so the verdict moves nothing.
        if ref not in unfinished:
            raise FindingError(f"{where} names replay entry {ref}, which is not a call among its replay entries that did not finish")
        return None
    if ref != refs[-1]:
        raise FindingError(f"{where} names replay entry {ref}, which is not the last of its replay entries {refs}")
    want = {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"], "request_sha256": sha256}
    if data.get("request") != want:
        raise FindingError(f"{where} names a request other than the one its finding was seen with")
    cdata, body = replays[ref]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != cdata.get(key):
            raise FindingError(f"{where} names a {key} that does not match its replay entry {ref}")
    evidence = [reader.evidence_digest(body, cdata["record"]) for _n, cdata, body in done]
    # Sources reported after the verdict are a later scan seeing the finding again; they do not unsettle the verdict.
    earlier = [s["chain_seq"] for s in f["sources"] if s["chain_seq"] < seq]
    if earlier and refs[0] <= max(earlier):
        # A scan that reported the finding after the replay began: the verdict is stale, not forged, and moves nothing.
        return None
    replies: list[list[Any]] = []
    held: list[dict[str, Any]] = []
    for (n, cdata, body), digest in zip(done, evidence, strict=True):
        responses = body.get("responses")
        if not isinstance(responses, list) or any(isinstance(r, dict) and r.get("request_sha256") not in (None, sha256) for r in responses):
            raise FindingError(f"{where} cites replay entry {n}, whose record holds no replies to this finding's request")
        sends = (body["call"].get("inputs") or {}).get("sends", web.SENDS)
        if several and (type(sends) is not int or sends != len(responses)):
            raise FindingError(f"{where} cites replay entry {n}, whose call asked for {sends!r} sends and whose record holds {len(responses)} "
                               f"repl{'y' if len(responses) == 1 else 'ies'}")
        replies.append(responses)
        held.append({"chain_seq": n, "run_id": cdata["run_id"], "evidence_sha256": digest, "sends": sends})
    got = web.judge_replays(f, replies) if several else web.judge(f, replies[0])
    if [got.result, got.criteria, got.met, got.reason] != [data.get(k) for k in ("result", "criteria", "met", "reason")]:
        raise FindingError(f"{where} does not hold when its replay is judged again: by {web.TABLE_PATH} ({web.table().sha256[:12]}) the replies give {got.result}")
    last = held[-1]
    return own.blocks(want, got.criteria, last["run_id"], ref, last["evidence_sha256"], got.result, got.reason, entry["time"], seq, held if several else None)


def blocks(request: dict[str, Any], criteria: list[dict[str, Any]], run_id: Any, ref: int, evidence: Any, result: str, reason: str,
           time: str, seq: int, replays: list[dict[str, Any]] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq`, judged on replay entry `ref`, fills in a finding.

    `replays` lists the replay entries the verdict rests on, in chain order,
    the last of them `ref`. With none, the block holds the one replay call
    `knight verify` makes today, at `ref`, carrying all the sends a verdict needs.
    """
    if replays is None:
        replays = [{"chain_seq": ref, "run_id": run_id, "evidence_sha256": evidence, "sends": web.SENDS}]
    reproduce = {"lane": REPLAY_CALL[0], "tool": REPLAY_CALL[1], "profile": REPLAY_CALL[2], "request": request, "criteria": criteria,
                 "run_id": run_id, "chain_seq": ref, "evidence_sha256": evidence, "replays": replays}
    verification = {"result": result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": reason}
    return reproduce, verification


def reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]]) -> int | None:
    """The first finished call after replay entry `ref` that could have reported finding `f` again, or None.

    A call of a tool whose alerts become findings (ALERT_PARSERS), on the
    finding's target, may add a source the replay is older than, and a
    verdict judged on that replay then moves nothing when it is read. It is
    read from chain entries alone, so `knight verify` can check it under the
    append lock and write no such verdict. A target that does not read as one
    counts as the finding's.
    """
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref:
            continue
        if d.get("status") != "done" or d.get("tool") not in ALERT_PARSERS:
            continue
        try:
            same = records.canonical_target(str(d.get("target"))) == f["target"]
        except records.RecordError:
            same = True
        if same:
            return seq
    return None


def host_header(host: str, scheme: str, port: int) -> str:
    """The Host header for a host the gate approved: an IPv6 address in brackets, and `:port` when the port is not the scheme's."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host
    else:
        name = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    return name if port == (443 if scheme == "https" else 80) else f"{name}:{port}"


def request_bytes(method: str, path: str, host: str) -> tuple[bytes, str]:
    """The exact bytes the replay tool writes for one send of this request, and their SHA-256.

    The request line, then Host, User-Agent, Accept and Connection in that
    order, as replay/replay.py writes them through http.client; no cookie and
    no body. The harness binds the hash into the call's `replay_of` before the
    run, and a send whose printed hash differs fails the call.
    """
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {REPLAY_USER_AGENT}", "Accept: */*", "Connection: close", "", ""]
    data = "\r\n".join(lines).encode("ascii")
    return data, hashlib.sha256(data).hexdigest()


def request(engagement: str, finding_id: str, target: str, approved: str | None, scheme: str, port: int,
            reader: records.Reader | None = None, lane: str = REPLAY_CALL[0]) -> dict[str, Any]:
    """The request a replay call resends for a candidate finding the audit chain vouches for; FindingError says why there is none.

    `target` is the call's target as the gate judges it and `approved` the
    address the gate approved for it, or None while none is known. The
    finding's host must be one of the two, and the Host header is built from
    that value of the call's, never from the finding's text. `reader` reads the findings, as for `collect`.
    `lane` is the lane of the replay call served, web's unless named: a
    finding of another lane is refused by name before its location or
    found_by is read.
    """
    found = {f["id"]: f for f in collect(engagement, reader=reader)}
    f = found.get(finding_id)
    if f is None:
        raise FindingError(f"finding {finding_id} is not one the audit chain vouches for in engagement {engagement}, so it is not replayed")
    if f.get("lane") != lane:
        raise FindingError(f"finding {finding_id} is of lane {f.get('lane')!r}, and this replay call is of lane {lane!r}, so it is not replayed")
    if f["status"] != "candidate":
        raise FindingError(f"finding {finding_id} is {f['status']}, and only a candidate is replayed")
    by, loc = f["found_by"], f["location"]
    if (by["tool"], by["profile"]) not in REPLAY_SOURCES:
        raise FindingError(f"finding {finding_id} was found by {by['tool']}/{by['profile']}; only a finding from ZAP's baseline is replayed")
    if loc["method"] not in REPLAY_METHODS:
        raise FindingError(f"finding {finding_id} was seen with method {loc['method']}; only GET and HEAD are replayed")
    if (loc["scheme"], loc["port"]) != (scheme, port):
        raise FindingError(f"finding {finding_id} was seen on {loc['scheme']} port {loc['port']}, not on the {scheme} port {port} this call names")
    try:
        name = records.canonical_target(target)
        address = None if approved is None else records.canonical_target(approved)
    except records.RecordError as exc:
        raise FindingError(str(exc)) from exc
    # The header takes the call's own value that the finding's host equals, so no byte of it comes from the report.
    if loc["host"] == name:
        host = name
    elif address is not None and loc["host"] == address:
        host = address
    else:
        raise FindingError(f"finding {finding_id} is for {loc['host']}, which is neither this call's target {name} nor the address the gate approved, so it is not replayed")
    # A path the parser cut is not the request the scanner sent, so a reply to it speaks for another place.
    if loc["path_truncated"]:
        raise FindingError(f"finding {finding_id} has a path the parser cut short, so the request the scanner sent is not known whole")
    # loot.scrub writes {loot:<kind>} into a path or parameter that held a secret, and {loot:<kind>:<handle>} elsewhere.
    if any(isinstance(v, str) and loot.HANDLE_TEXT.search(v) for v in (loc["path"], loc["param"])):
        raise FindingError(f"finding {finding_id} holds a secret in its path or parameter, and Knight will not resend a secret")
    header = host_header(host, scheme, port)
    return {
        "method": loc["method"],
        "path": loc["path"],
        "host_header": header,
        "url": f"{scheme}://{header}{loc['path']}",
        "source": {"tool": by["tool"], "profile": by["profile"]},
    }


def _web_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one web finding: its id, status, ZAP risk and title, where ZAP saw it, and
    the verdict and replay entry that moved it. Each field the target wrote is escaped for the terminal."""
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    cwe = f"CWE-{std['cwe']}" if std["cwe"] else "no CWE"
    owasp = " ".join(std["owasp_top10_2021"]) or "no OWASP 2021 category"
    param = f" param {t(loc['param'])}" if loc["param"] else ""
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {sev['risk']:<13} {sev['confidence']:<14} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}{param}  {cwe}  {owasp}  zap {std['zap_alert_ref']}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and "chain_seq" in rep:
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, replay entry {rep['chain_seq']}: {t(ver['reason'] or '')}")
    return lines


def _web_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified web finding (report.web_section4)."""
    # Imported here: report.py imports this module, and it is loaded whenever a report prints.
    from knight import report

    return report.web_section4(chain, f, life, renderer)


def _web_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the web findings that are not in section 4 (report.web_section6)."""
    from knight import report

    return report.web_section6(chain, rows, life, renderer)


def _web_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's lines for one web candidate (report.web_section10)."""
    from knight import report

    return report.web_section10(chain, f, renderer)


def _web_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entries of the replays a web finding's reproduce block rests on (report.web_replay_seqs)."""
    from knight import report

    return report.web_replay_seqs(f, renderer)


# The lane table: one row for each lane schemas/finding.schema.json allows a finding's `lane` to name. Code that lists,
# checks, judges or prints a finding reads its lane's row; a new lane adds a row here and its value to that enum.
LANES: dict[str, Lane] = {
    "web": Lane(
        name="web",
        field="alerts",
        parsers=ALERT_PARSERS,
        build=_web_candidates,
        problems=_web_problems,
        replay_call=REPLAY_CALL,
        judged_again=_judged_again,
        blocks=blocks,
        reported_after=reported_after,
        replayable=web.replayable,
        listing=_web_listing,
        section4_intro="Only findings a second tool reproduced appear here.",
        section4=_web_section4,
        section6=_web_section6,
        section10=_web_section10,
        replay_seqs=_web_replay_seqs,
    ),
}
