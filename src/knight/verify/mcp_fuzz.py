"""The mcp-fuzz judges: whether a fresh mcp-fuzz run reproduces a finding an earlier run made.

An mcp-fuzz finding (findings.candidates_mcp_fuzz) rests on the checks one
run of mcpfuzz wrote. Each check sends fixed requests, so a fresh run of the
same profile against the same address and port sends the same bytes, and its
request hashes are the same. The verifier makes one such run for an origin,
internal or audience finding and three for a rug pull (RUG_RUNS), and
`judge(finding, first, fresh)` reads each run's records (parse.mcp_fuzz_v1)
against `first`, the records of the run the finding came from: the finding
holds hashes alone, so the status the first run got is read from its record.

`judge_origin` judges an origin finding, mcp.origin_not_validated, on a
fresh origin run; `judge_rug_pull` a rug pull on a fresh definitions run;
`judge_internal` an internal authorization server on a fresh authorization
run; `judge_audience` an audience finding on a fresh audience run, which
presents a token the operator adds again under its own approval. The origin
run sends three requests:
the control with no Origin, a foreign Origin, and a foreign Host. It returns
a Verdict:

- `reproduced` when the control passes, and origin_foreign_refused fails as
  accepted with the same HTTP status as the first run's and the same request
  hash: the server took the foreign Origin again, on the same request;
- `not_reproduced` when the control passes, and origin_foreign_refused passes
  (403) on the same request hash: the server now refuses the foreign Origin;
- `inconclusive` when the run did not finish or its output was refused
  (None); its records are not a list of records; it holds other than one
  server record, or one that did not send the run's three requests; it holds
  a record the origin run does not write (another kind, another check, a
  check twice or missing, or a result, status and detail the run never writes
  together); the control did not pass; the foreign check is an error; its
  request hash is not the first run's; or it was accepted on another status.
  It is inconclusive too when the finding or its first record holds no failed
  foreign check to compare with. None of these is ever a not_reproduced.

A 403 to another request than the finding's says nothing of the request the
finding rests on, so a request hash that differs is inconclusive whatever the
check gave. host_foreign_refused is recorded and judges nothing, since no
revision of the transport sets a Host rule and it makes no finding.

A rug pull is judged only when it rests on a failed stability check: two
runs whose first tools lists differ, with no check failed, show a change no
request sent again can show, and the mcp row skips such a finding as
observed. The fresh definitions run's first tools list must be the first
whole tools list of the newest run of the finding whose record failed a check
the finding rests on, so both runs started from the same definitions, and
every tools list it served, in both sessions, must have answered whole
(RUG_PARTIAL). Then a check the finding rests on failing again reproduces
it; both checks passing, with every tools list of the first list's hash, does
not (RUG_UNSTABLE otherwise); anything else is inconclusive. knight verify
makes three fresh definitions runs of a rug pull, one after another, and
rug_runs gives their verdict: the first run that reproduced it, whatever a
later run shows (rug_cited names it); not_reproduced only when all three
runs are not_reproduced; otherwise the last run's verdict, or inconclusive
(RUG_FEWER) when the last is not_reproduced and not all three runs are. The
first run's fields of the verdict come from the newest run of the finding
whose record failed the check judged. A stable run of the same server is a
source of the finding too, and neither its first list nor its passed check
stands for the run the finding rests on.

An internal authorization server is judged on the fresh run's metadata
document: one of the authorization servers the finding names, with the class
the first run gave it, named again with auth_server_not_internal failed
reproduces it; the document read and the check passing does not; another
server, another class, an error or another status is inconclusive. So is no
document at all, even on a 404 (INTERNAL_GONE): mcpfuzz records the status
of the last well-known path it read alone, so the record cannot show that
every well-known path answered 404, and a server that answered 503 on the
path that served its document would be dropped while it still names the
internal server. Knight never connects to the named server.

An audience finding is judged as an origin finding is, on the audience run's
three checks: the garbage token refused (garbage_token_refused passed) and
audience_enforced failed as accepted again with the first run's status on
the same request reproduces it. No fresh run drops it: the control passing
and audience_enforced passing is inconclusive (AUDIENCE_REFUSED), since a
refused token cannot be told from one that expired, was revoked or is
another token; anything else is inconclusive too. The request hash does not
cover the token, since the client hashes a fixed placeholder in its place.
Knight cannot see whom an opaque token was made for, so the verdict rests on
the operator's word for the token's audience, as the finding does.

The judge is pure: no I/O but the table read on first use, no clock, no
model and no network. It reads closed words, statuses and hashes alone, and
its reason holds fixed words.

The rows live in catalog/verification.yaml under `mcp_fuzz`, one for each
type a judge reads. Each row is hashed alone, with the table's version, so a
row that comes later moves no verdict of another type, and none of them moves
the mcp part's hash that every inventory verdict states.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
RUNS = 1  # fresh runs any verdict but a rug pull's rests on (RUG_RUNS): each check sends the same fixed requests every time
# A rug pull's verdict rests on RUG_RUNS fresh definitions runs of one knight verify, and it is dropped only when each of
# them shows the tools stable: a server that changes its tools now and then can pass one run.
# A run that shows the rug pull gives the verdict, the first such run; any other verdict is the last run's, and a drop
# on fewer is inconclusive (rug_runs, rug_cited).
RUG_RUNS = 3
ORIGIN = "origin_not_validated"
ORIGIN_TYPE = "mcp." + ORIGIN
ORIGIN_CHECK, ORIGIN_CONTROL, ORIGIN_HOST = "origin_foreign_refused", "origin_absent_control", "host_foreign_refused"
ORIGIN_REQUESTS = 3  # the requests an origin run sends, one for each check (containers/mcpfuzz/checks.py ORIGIN_REQUESTS)
# Each row as the table must hold it, by its key; a type's key is its finding type without the lane's prefix.
RUG = "rug_pull"
RUG_TYPE = "mcp." + RUG
RUG_CHECKS = ("definitions_stable_in_session", "definitions_stable_across_sessions")
INTERNAL = "auth_metadata_internal_server"
INTERNAL_TYPE = "mcp." + INTERNAL
INTERNAL_CHECK, PUBLISHED = "auth_server_not_internal", "metadata_published"
INTERNAL_CLASSES = ("link_local", "loopback", "private", "unspecified")  # findings.MCP_FUZZ_INTERNAL
# The checks an authorization run writes, each once (containers/mcpfuzz/checks.py).
AUTHORIZATION_CHECKS = ("challenge_present", "metadata_published", "metadata_resource_matches", INTERNAL_CHECK, "token_in_query_refused")
AUDIENCE = "token_audience_not_validated"
AUDIENCE_TYPE = "mcp." + AUDIENCE
AUDIENCE_CHECK, AUDIENCE_CONTROL = "audience_enforced", "garbage_token_refused"
# The checks an audience run writes before the authorization run's (containers/mcpfuzz/checks.py AUDIENCE_CHECKS).
AUDIENCE_CHECKS = ("no_token_refused", AUDIENCE_CONTROL, AUDIENCE_CHECK)
# The record kinds each run a judge reads writes, and its checks with the word that counts them. The audience run is
# an authorization run given a foreign server (run.FUZZ_KINDS), so it writes the authorization run's kinds.
RUN_KINDS = {"definitions": ("definitions", "check", "server"), "authorization": ("metadata", "check", "server"),
             "audience": ("metadata", "check", "server")}
RUN_CHECKS = {"origin": "three", "definitions": "two", "authorization": "five", "audience": "three audience"}
RULES: dict[str, dict[str, Any]] = {
    ORIGIN: {"run": "origin", "check": ORIGIN_CHECK, "control": ORIGIN_CONTROL,
             "reproduced": ["control_passes", "check_fails_accepted", "same_status", "same_request"],
             "not_reproduced": ["control_passes", "check_passes", "same_request"]},
    RUG: {"run": "definitions", "checks": list(RUG_CHECKS),
          "reproduced": ["same_first_definitions", "every_tools_list_whole", "a_listed_check_fails"],
          "not_reproduced": ["same_first_definitions", "every_tools_list_whole", "both_checks_pass"]},
    INTERNAL: {"run": "authorization", "check": INTERNAL_CHECK,
               "reproduced": ["document_read", "check_fails", "same_auth_server", "same_class"],
               "not_reproduced": ["document_read", "check_passes"]},
    AUDIENCE: {"run": "audience", "check": AUDIENCE_CHECK, "control": AUDIENCE_CONTROL,
               "reproduced": ["control_passes", "check_fails_accepted", "same_status", "same_request"],
               "not_reproduced": []},
}
RULE_WORDS = {
    ORIGIN: ("the row holds run origin, check origin_foreign_refused, control origin_absent_control, reproduced "
             "control_passes, check_fails_accepted, same_status and same_request, and not_reproduced control_passes, "
             "check_passes and same_request"),
    RUG: ("the row holds run definitions, checks definitions_stable_in_session and definitions_stable_across_sessions, "
          "reproduced same_first_definitions, every_tools_list_whole and a_listed_check_fails, and not_reproduced "
          "same_first_definitions, every_tools_list_whole and both_checks_pass"),
    INTERNAL: ("the row holds run authorization, check auth_server_not_internal, reproduced document_read, check_fails, "
               "same_auth_server and same_class, and not_reproduced document_read and check_passes"),
    AUDIENCE: ("the row holds run audience, check audience_enforced, control garbage_token_refused, reproduced "
               "control_passes, check_fails_accepted, same_status and same_request, and an empty not_reproduced"),
}
# Why a run cannot judge a finding, in the words of the run a judge reads: the same shape rules for each.
NOT_RUN_OF = "the {run} run did not finish or its output was refused, so it cannot judge the finding"
NOT_RECORDS_OF = "the {run} run's output is not a list of fuzz records"
SERVER_COUNT_OF = "the {run} run's record holds {n} server records, and a verdict needs exactly one"
UNWRITTEN_OF = "the {run} run's record holds a record the {run} run does not write, or not each of its {count} checks once"
# The fixed words of a verdict's reason.
REPRODUCED = "the control passed, and the server accepted the foreign Origin again with the same status on the same request"
NOT_REPRODUCED = "the control passed, and the server refused the foreign Origin with 403 on the same request"
NO_FINDING = "the finding is no mcp.origin_not_validated finding that names its foreign Origin request, so no origin run can judge it"
NO_FIRST = ("the finding's first record holds no origin_foreign_refused check that failed as accepted on a 2xx with the "
            "finding's request hash, so no fresh run can be compared with it")
NOT_RUN = NOT_RUN_OF.format(run="origin")
NOT_RECORDS = NOT_RECORDS_OF.format(run="origin")
REQUESTS = f"the origin run's server record does not say it sent the run's {ORIGIN_REQUESTS} requests"
UNWRITTEN = UNWRITTEN_OF.format(run="origin", count=RUN_CHECKS["origin"])
CONTROL = "the control request with no Origin did not pass, so the run says nothing of the server's Origin check"
CHECK_ERROR = "the foreign Origin check could not judge the server, so the run cannot judge the finding"
OTHER_REQUEST = "the foreign Origin request's hash is not the first run's, so the run did not send the request the finding rests on"
OTHER_STATUS = "the server accepted the foreign Origin with another status than the first run got"
# The fixed words of a rug pull verdict's reason.
RUG_REPRODUCED = ("the fresh run's first tools list is the first whole tools list of the newest run of the finding whose "
                  "check failed, and a stability check the finding rests on failed again")
RUG_NOT_REPRODUCED = ("the fresh run's first tools list is the first whole tools list of the newest run of the finding "
                      "whose check failed, and both stability checks passed")
RUG_NO_FINDING = ("the finding is no mcp.rug_pull finding that rests on a failed stability check and names its first "
                  "tools list, so no definitions run can judge it")
RUG_NO_FIRST = ("no run of the finding whose record failed a check it rests on holds a whole first tools list and one "
                "check of the word the fresh run is judged on, so no fresh run can be compared with it")
RUG_NO_LIST = ("the first tools list the definitions run served is not a whole list of its first session, so it cannot show "
               "what the server started from")
RUG_MOVED = ("the fresh run's first tools list is not the first whole tools list of the newest run of the finding whose "
             "check failed, so the two runs did not start from the same definitions")
RUG_MIXED = ("the fresh run failed no stability check the finding rests on and did not pass both, so it cannot judge "
             "the finding")
RUG_PARTIAL = ("a tools list the fresh run served, in either session, did not answer whole: it failed, was cut or names a "
               "next page Knight does not follow, so the run cannot show every definition the server served")
RUG_UNSTABLE = ("both stability checks passed, but a whole tools list the fresh run served has another hash than its first "
                "tools list, so the checks do not show the tools stable")
RUG_FEWER = ("fewer than three fresh definitions runs of one knight verify showed the tools stable, and the last showed no "
             "rug pull, so the runs cannot drop the finding")
# The fixed words of an internal authorization server verdict's reason.
INTERNAL_REPRODUCED = "the metadata document names the finding's internal authorization server again, with the same host class"
INTERNAL_NOT_REPRODUCED = "the metadata document names no internal authorization server"
INTERNAL_GONE = ("the run read no metadata document, and it records the status of the last well-known path it read alone, "
                 "so it cannot show that every well-known path answered 404")
INTERNAL_NO_FINDING = ("the finding is no mcp.auth_metadata_internal_server finding that names its authorization server, "
                       "so no authorization run can judge it")
INTERNAL_NO_FIRST = ("the finding's first record holds no failed auth_server_not_internal check and lists none of the "
                     "finding's authorization servers with an internal class, so no fresh run can be compared with it")
INTERNAL_ERROR = "the metadata document could not be read or judged, so the run cannot judge the finding"
INTERNAL_OTHER = ("the document names other internal authorization servers than the finding's, or the finding's with "
                  "another class, so the run did not show the finding's again")
# The fixed words of an audience verdict's reason.
AUDIENCE_REPRODUCED = ("the garbage token was refused, and the server accepted the operator's token for another server "
                       "again with the same status on the same request")
# A refused token is never a drop. The server refused the operator's token on the finding's request,
# and a token that expired, was revoked or is another token is refused the same way, so the refusal cannot show the
# server checks a token's audience.
AUDIENCE_REFUSED = ("the garbage token was refused, and the server refused the operator's token for another server too, "
                    "which a token that expired, was revoked or is another token also gets, so the run cannot show the server "
                    "checks a token's audience")
AUDIENCE_NO_FINDING = ("the finding is no mcp.token_audience_not_validated finding that names its token request, so no "
                       "audience run can judge it")
AUDIENCE_NO_FIRST = ("the finding's first record holds no audience_enforced check that failed as accepted on a 2xx with the "
                     "finding's request hash, so no fresh run can be compared with it")
AUDIENCE_CONTROL_WORDS = "the garbage token was not refused, so the run says nothing of the token's audience"
AUDIENCE_ERROR = "the audience check could not judge the server, so the run cannot judge the finding"
AUDIENCE_OTHER_REQUEST = "the token request's hash is not the first run's, so the run did not send the request the finding rests on"
AUDIENCE_OTHER_STATUS = "the server accepted the operator's token with another status than the first run got"
# The runs a judge reads, each with its own words for the shape rules.
JUDGED_RUNS = ("origin", "definitions", "authorization", "audience")
# Every fixed reason a judge here writes, and the one it fills with a count (SERVER_COUNT_OF), so a reader that prints
# a verdict's reason prints these words alone (report section 6).
REASONS = (REPRODUCED, NOT_REPRODUCED, NO_FINDING, NO_FIRST, NOT_RUN, NOT_RECORDS, REQUESTS, UNWRITTEN, CONTROL, CHECK_ERROR, OTHER_REQUEST,
           OTHER_STATUS, RUG_REPRODUCED, RUG_NOT_REPRODUCED, RUG_NO_FINDING, RUG_NO_FIRST, RUG_NO_LIST, RUG_MOVED, RUG_MIXED,
           RUG_PARTIAL, RUG_UNSTABLE, RUG_FEWER,
           INTERNAL_REPRODUCED, INTERNAL_NOT_REPRODUCED, INTERNAL_GONE, INTERNAL_NO_FINDING, INTERNAL_NO_FIRST, INTERNAL_ERROR,
           INTERNAL_OTHER, AUDIENCE_REPRODUCED, AUDIENCE_REFUSED, AUDIENCE_NO_FINDING, AUDIENCE_NO_FIRST, AUDIENCE_CONTROL_WORDS,
           AUDIENCE_ERROR, AUDIENCE_OTHER_REQUEST, AUDIENCE_OTHER_STATUS,
           *(f.format(run=r, count=RUN_CHECKS[r]) for r in JUDGED_RUNS[1:] for f in (NOT_RUN_OF, NOT_RECORDS_OF, UNWRITTEN_OF)))
SERVER_COUNT = SERVER_COUNT_OF.replace("{run}", "origin")

Records = Sequence[Mapping[str, Any]] | None


class Table(NamedTuple):
    """The mcp_fuzz rows as loaded and checked."""

    sha256s: dict[str, str]  # each row's own hash, with the table's version, by its key
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the fresh run showed: the result, the judged check's word, and its state, detail, status and request hash
    in the fresh run, the status and request hash of the first run's, the control's word and its state, the Host
    check's state (origin alone), the row's hash, and why; for an internal authorization server, the finding's
    servers the fresh document named again and their classes; for an audience finding, the server the operator's token
    was made for, which the fresh run's call named (findings fills it). All but the result, the hash and the reason are
    None for inconclusive."""

    result: str
    check: str | None
    state: str | None
    detail: str | None
    http_status: int | None
    request_sha256: str | None
    first_http_status: int | None
    first_request_sha256: str | None
    control: str | None
    control_state: str | None
    host_state: str | None
    criteria_sha256: str
    reason: str
    auth_server_sha256s: list[str] | None = None
    host_classes: list[str] | None = None
    foreign_server: str | None = None


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the mcp_fuzz part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get("mcp_fuzz") if isinstance(body, dict) else None
    if not isinstance(part, dict) or set(part) != set(RULES):
        return [f"{TABLE_PATH}: verification.mcp_fuzz holds {', '.join(RULES)}, the mcp-fuzz rows, and no other"]
    return [f"{TABLE_PATH}: mcp_fuzz.{key}: {RULE_WORDS[key]}" for key in RULES if part[key] != RULES[key]]


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its mcp_fuzz part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


def row_sha256(version: Any, key: str, row: Any) -> str:
    """The hash of one row alone, with the table's version: a verdict of the row's type states it."""
    return web.table_sha256({"verification": {"version": version, "mcp_fuzz": {key: row}}})


@functools.cache
def table() -> Table:
    """The mcp_fuzz rows under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body["mcp_fuzz"]
    return Table({key: row_sha256(body.get("version"), key, row) for key, row in rows.items()}, rows)


def criteria_sha256(kind: str) -> str:
    """The hash of the row that judges finding type `kind`; VerifyError when no row does."""
    key = kind.removeprefix("mcp.")
    sha256s = table().sha256s
    if not kind.startswith("mcp.") or key not in sha256s:
        raise VerifyError(f"no row of verification.mcp_fuzz judges {kind}")
    return sha256s[key]


def _records(value: Any) -> bool:
    return not isinstance(value, (str, bytes, Mapping)) and isinstance(value, Sequence) and all(isinstance(r, Mapping) for r in value)


def _status(value: Any) -> bool:
    return value is None or type(value) is int


def _first_foreign(finding: Mapping[str, Any], first: Records, word: str = ORIGIN_CHECK) -> Mapping[str, Any] | None:
    """The first run's check the finding rests on: the one `word` record (origin_foreign_refused by default), failed
    as accepted on a 2xx, of a request hash the finding holds; None when there is no such one record."""
    if not _records(first):
        return None
    assert first is not None
    held = [r for r in first if r.get("record") == "check" and r.get("check") == word]
    if len(held) != 1:
        return None
    (record,) = held
    status = record.get("http_status")
    if (record.get("state"), record.get("detail")) != ("fail", "accepted") or type(status) is not int or not 200 <= status < 300:
        return None
    return record if record.get("request_sha256") in finding["standards"]["request_sha256s"] else None


def judge_origin(finding: Mapping[str, Any], first: Records, fresh: Records) -> Verdict:
    """The verdict a fresh origin run's records give on an origin finding whose first run's records are `first`."""
    criteria = criteria_sha256(ORIGIN_TYPE)

    def cannot(reason: str) -> Verdict:
        return Verdict("inconclusive", None, None, None, None, None, None, None, None, None, None, criteria, reason)

    standards = finding.get("standards")
    if (not isinstance(standards, Mapping) or standards.get("type") != ORIGIN_TYPE or not isinstance(standards.get("request_sha256s"), list)
            or not standards["request_sha256s"]):
        return cannot(NO_FINDING)
    then = _first_foreign(finding, first)
    if then is None:
        return cannot(NO_FIRST)
    if fresh is None:
        return cannot(NOT_RUN)
    if not _records(fresh):
        return cannot(NOT_RECORDS)
    servers = [r for r in fresh if r.get("record") == "server"]
    if len(servers) != 1:
        return cannot(SERVER_COUNT_OF.format(run="origin", n=len(servers)))
    if type(servers[0].get("requests")) is not int or servers[0]["requests"] != ORIGIN_REQUESTS:
        return cannot(REQUESTS)
    checks = [r for r in fresh if r.get("record") == "check"]
    if (len(checks) + 1 != len(fresh) or sorted(str(r.get("check")) for r in checks) != sorted(parse.MCP_FUZZ_ORIGIN_CHECKS)
            or not all(_status(r.get("http_status")) and parse._fuzz_origin_written(str(r["check"]), str(r.get("state")), r.get("http_status"), r.get("detail"))
                       for r in checks)):
        return cannot(UNWRITTEN)
    by = {str(r["check"]): r for r in checks}
    control, check, host = by[ORIGIN_CONTROL], by[ORIGIN_CHECK], by[ORIGIN_HOST]
    if control.get("state") != "pass":
        return cannot(CONTROL)
    if check.get("state") not in ("pass", "fail"):
        return cannot(CHECK_ERROR)
    if check.get("request_sha256") != then["request_sha256"]:
        return cannot(OTHER_REQUEST)
    if check["state"] == "fail" and check.get("http_status") != then["http_status"]:
        return cannot(OTHER_STATUS)
    result, reason = ("reproduced", REPRODUCED) if check["state"] == "fail" else ("not_reproduced", NOT_REPRODUCED)
    return Verdict(result, ORIGIN_CHECK, check["state"], check.get("detail"), check.get("http_status"), check["request_sha256"],
                   then["http_status"], then["request_sha256"], ORIGIN_CONTROL, "pass", host.get("state"), criteria, reason)


def _fresh_checks(run: str, fresh: Records, checks: tuple[str, ...], also: tuple[str, ...] = ()) -> tuple[str | None, dict[str, Mapping[str, Any]]]:
    """The fresh run's check records by word, or the fixed reason it cannot judge in the run's words: a run that did
    not finish, output that is not records, other than one server record, or a record of a kind the run does not
    write, a check it does not write, a status that is not a whole number, or not each of `checks` once. A check of
    `also` may be there at most once too: the audience run writes the authorization run's checks after its own."""
    if fresh is None:
        return NOT_RUN_OF.format(run=run), {}
    if not _records(fresh):
        return NOT_RECORDS_OF.format(run=run), {}
    servers = [r for r in fresh if r.get("record") == "server"]
    if len(servers) != 1:
        return SERVER_COUNT_OF.format(run=run, n=len(servers)), {}
    held = [r for r in fresh if r.get("record") == "check"]
    words = [str(r.get("check")) for r in held]
    if (any(r.get("record") not in RUN_KINDS[run] for r in fresh) or sorted(w for w in words if w in checks) != sorted(checks)
            or len(set(words)) != len(words) or not set(words) <= {*checks, *also} or not all(_status(r.get("http_status")) for r in held)):
        return UNWRITTEN_OF.format(run=run, count=RUN_CHECKS[run]), {}
    return None, {str(r["check"]): r for r in held}


def failed(run: Records, words: Sequence[str]) -> bool:
    """Whether a run's records hold a check of one of `words` that failed."""
    return run is not None and _records(run) and any(r.get("record") == "check" and r.get("check") in words and r.get("state") == "fail" for r in run)


def _whole_first(r: Mapping[str, Any]) -> bool:
    """Whether record `r` is a whole tools list of the first session: answered, not cut, and naming no next page."""
    return (r.get("record") == "definitions" and r.get("list") == "tools" and r.get("session") == 1 and r.get("status") == "ok"
            and r.get("cut") is False and r.get("more") is False)


def every_tools_list_whole(run: Records) -> bool:
    """Whether every tools list a run's records hold, in both sessions, answered whole: status ok, not cut, and naming
    no next page. The client follows no cursor, so a list cut or naming a next page shows its first page alone, and a
    tool the server changed on a later page shows in no hash and no check. False for a run with no tools list."""
    if run is None or not _records(run):
        return False
    tools = [r for r in run if r.get("record") == "definitions" and r.get("list") == "tools"]
    return bool(tools) and all(r.get("status") == "ok" and r.get("cut") is False and r.get("more") is False for r in tools)


def _first_tools(fresh: Sequence[Mapping[str, Any]]) -> Any:
    """The hash of the first tools list the fresh run served when it is a whole list of the first session; else None,
    since a run whose first list is not whole cannot show what the server started from."""
    for r in fresh:
        if r.get("record") == "definitions" and r.get("list") == "tools":
            return r.get("definitions_sha256") if _whole_first(r) else None
    return None


def first_whole_tools(run: Records) -> str | None:
    """The hash of the first whole tools list of the first session a run of the finding served, in record order, as
    the finding's hashes order them (findings._fuzz_candidates): a list before it that got an error, or was cut, holds
    none of the definitions the run started from. None when the run holds no records or no such list (R4C3)."""
    if run is None or not _records(run):
        return None
    return next((r["definitions_sha256"] for r in run if _whole_first(r) and isinstance(r.get("definitions_sha256"), str)), None)


def judge_rug_pull(finding: Mapping[str, Any], first: Records, fresh: Records, older: Sequence[Records] = ()) -> Verdict:
    """The verdict a fresh definitions run's records give on a rug pull finding that rests on a failed stability check,
    whose newest source run's records are `first` and whose earlier source runs' are `older`, newest first. The fresh
    run's first tools list is compared with the first whole one of the newest of them whose record failed a check the
    finding lists (first_whole_tools, R4C3), and the first run's fields come from the newest whose record failed the
    check judged: a stable run of the same server is a source of the finding too (R3C3, R3C4). A rug pull two runs'
    tools lists alone make is an observation and is never judged (RUG_NO_FINDING). A fresh run is judged only when
    every tools list it holds, both sessions, answered whole (every_tools_list_whole); otherwise it is inconclusive
    (RUG_PARTIAL), a failed check beside a list that is not whole too, since such a run cannot show every definition
    the server served. A run whose two checks passed gives not_reproduced only when every tools list it
    holds has its first list's hash, as the quiet rule asks of a later run; otherwise it is inconclusive (RUG_UNSTABLE)."""
    criteria = criteria_sha256(RUG_TYPE)

    def cannot(reason: str) -> Verdict:
        return Verdict("inconclusive", None, None, None, None, None, None, None, None, None, None, criteria, reason)

    standards, severity = finding.get("standards"), finding.get("severity")
    listed = severity.get("checks") if isinstance(severity, Mapping) else None
    hashes = standards.get("definitions_sha256s") if isinstance(standards, Mapping) else None
    if (not isinstance(standards, Mapping) or standards.get("type") != RUG_TYPE or not isinstance(listed, list) or not listed
            or not all(w in RUG_CHECKS for w in listed) or not isinstance(hashes, list) or not hashes):
        return cannot(RUG_NO_FINDING)
    why, by = _fresh_checks("definitions", fresh, RUG_CHECKS)
    if why is not None:
        return cannot(why)
    assert fresh is not None
    start = _first_tools(fresh)
    if start is None:
        return cannot(RUG_NO_LIST)
    if not every_tools_list_whole(fresh):
        return cannot(RUG_PARTIAL)
    runs = [r for r in (first, *older) if r is not None and failed(r, listed)]
    begun = first_whole_tools(runs[0]) if runs else None
    if begun is None:
        return cannot(RUG_NO_FIRST)
    if start != begun:
        return cannot(RUG_MOVED)
    again = [w for w in RUG_CHECKS if w in listed and by[w].get("state") == "fail"]
    if again:
        result, reason, word = "reproduced", RUG_REPRODUCED, again[0]
    elif all(by[w].get("state") == "pass" for w in RUG_CHECKS):
        # Two passed checks are taken as every list hashing as the first only when the records say so too, as the
        # quiet rule (findings._mcp_fuzz_quiet) reads them: the client as written records no other run.
        if any(r.get("definitions_sha256") != start for r in fresh if r.get("record") == "definitions" and r.get("list") == "tools"):
            return cannot(RUG_UNSTABLE)
        result, reason, word = "not_reproduced", RUG_NOT_REPRODUCED, next(w for w in RUG_CHECKS if w in listed)
    else:
        return cannot(RUG_MIXED)
    source = next((r for r in runs if failed(r, (word,))), None)
    then = [r for r in source if r.get("record") == "check" and r.get("check") == word] if source is not None else []
    if len(then) != 1:
        return cannot(RUG_NO_FIRST)
    check = by[word]
    return Verdict(result, word, check.get("state"), check.get("detail"), check.get("http_status"), check.get("request_sha256"),
                   then[0].get("http_status"), then[0].get("request_sha256"), None, None, None, criteria, reason)


def _named(records_: Sequence[Mapping[str, Any]]) -> list[tuple[Any, Any]]:
    """The (hash, class) pairs of the authorization servers the run's metadata documents list with an internal class."""
    return [(e.get("url_sha256"), e.get("host_class")) for r in records_ if r.get("record") == "metadata" and r.get("source") == "document"
            and isinstance(r.get("auth_servers"), list) for e in r["auth_servers"] if isinstance(e, Mapping) and e.get("host_class") in INTERNAL_CLASSES]


def judge_internal(finding: Mapping[str, Any], first: Records, fresh: Records) -> Verdict:
    """The verdict a fresh authorization run's records give on an internal authorization server finding whose first
    run's records are `first`: the first run's failed check and the finding's servers its document listed with an
    internal class, against the fresh run's document. Knight never connects to a server a document names."""
    criteria = criteria_sha256(INTERNAL_TYPE)

    def cannot(reason: str) -> Verdict:
        return Verdict("inconclusive", None, None, None, None, None, None, None, None, None, None, criteria, reason)

    standards = finding.get("standards")
    servers = standards.get("auth_server_sha256s") if isinstance(standards, Mapping) else None
    classes = standards.get("host_classes") if isinstance(standards, Mapping) else None
    if (not isinstance(standards, Mapping) or standards.get("type") != INTERNAL_TYPE or not isinstance(servers, list) or not servers
            or not isinstance(classes, list) or not classes):
        return cannot(INTERNAL_NO_FINDING)
    failed = [r for r in first if r.get("record") == "check" and r.get("check") == INTERNAL_CHECK] if _records(first) and first is not None else []
    named_then = [p for p in _named(first or []) if p[0] in servers and p[1] in classes] if failed else []
    if len(failed) != 1 or failed[0].get("state") != "fail" or not named_then:
        return cannot(INTERNAL_NO_FIRST)
    then = failed[0]
    why, by = _fresh_checks("authorization", fresh, AUTHORIZATION_CHECKS)
    if why is not None:
        return cannot(why)
    assert fresh is not None
    published, check = by[PUBLISHED], by[INTERNAL_CHECK]

    def gave(result: str, reason: str, named: list[tuple[Any, Any]]) -> Verdict:
        return Verdict(result, INTERNAL_CHECK, check.get("state"), check.get("detail"), check.get("http_status"), check.get("request_sha256"),
                       then.get("http_status"), then.get("request_sha256"), None, None, None, criteria, reason,
                       [h for h in servers if any(p[0] == h for p in named)], [c for c in INTERNAL_CLASSES if any(p[1] == c for p in named)])

    named_now = _named(fresh)
    # No document on a 404 drops nothing: the record holds the last well-known path's status alone (INTERNAL_GONE).
    gone = (published.get("state"), published.get("detail"), published.get("http_status")) == ("fail", "not_found", 404)
    if gone and (check.get("state"), check.get("detail")) == ("skipped", "no_document") and not named_now:
        return cannot(INTERNAL_GONE)
    if published.get("state") != "pass":
        return cannot(INTERNAL_ERROR)
    if check.get("state") == "pass" and not named_now:
        return gave("not_reproduced", INTERNAL_NOT_REPRODUCED, [])
    if check.get("state") != "fail" or not named_now:
        return cannot(INTERNAL_ERROR)
    again = [p for p in named_now if p in named_then]
    if not again:
        return cannot(INTERNAL_OTHER)
    return gave("reproduced", INTERNAL_REPRODUCED, again)


def judge_audience(finding: Mapping[str, Any], first: Records, fresh: Records) -> Verdict:
    """The verdict a fresh audience run's records give on an audience finding whose first run's records are `first`:
    the garbage token refused and audience_enforced failed as accepted again on the first run's status and request
    reproduces it. No fresh run drops it: the control and the check passing on the finding's request is inconclusive
    (AUDIENCE_REFUSED), since a refused token cannot be told from one that expired, was revoked or is another token.
    The token is the operator's, added again to the slot of the server it names (the source call's
    foreign_server), and whom it was made for is the operator's word."""
    criteria = criteria_sha256(AUDIENCE_TYPE)

    def cannot(reason: str) -> Verdict:
        return Verdict("inconclusive", None, None, None, None, None, None, None, None, None, None, criteria, reason)

    standards = finding.get("standards")
    if (not isinstance(standards, Mapping) or standards.get("type") != AUDIENCE_TYPE or not isinstance(standards.get("request_sha256s"), list)
            or not standards["request_sha256s"]):
        return cannot(AUDIENCE_NO_FINDING)
    then = _first_foreign(finding, first, AUDIENCE_CHECK)
    if then is None:
        return cannot(AUDIENCE_NO_FIRST)
    why, by = _fresh_checks("audience", fresh, AUDIENCE_CHECKS, AUTHORIZATION_CHECKS)
    if why is not None:
        return cannot(why)
    control, check = by[AUDIENCE_CONTROL], by[AUDIENCE_CHECK]
    if control.get("state") != "pass":
        return cannot(AUDIENCE_CONTROL_WORDS)
    state = (check.get("state"), check.get("detail"))
    if state not in (("fail", "accepted"), ("pass", None)):
        return cannot(AUDIENCE_ERROR)
    if check.get("request_sha256") != then["request_sha256"]:
        return cannot(AUDIENCE_OTHER_REQUEST)
    if state[0] == "pass":
        return cannot(AUDIENCE_REFUSED)
    if check.get("http_status") != then["http_status"]:
        return cannot(AUDIENCE_OTHER_STATUS)
    return Verdict("reproduced", AUDIENCE_CHECK, state[0], state[1], check.get("http_status"), check["request_sha256"],
                   then["http_status"], then["request_sha256"], AUDIENCE_CONTROL, "pass", None, criteria, AUDIENCE_REPRODUCED)


JUDGES = {ORIGIN_TYPE: judge_origin, RUG_TYPE: judge_rug_pull, INTERNAL_TYPE: judge_internal, AUDIENCE_TYPE: judge_audience}


def fixed_reason(reason: Any) -> bool:
    """Whether `reason` is one a judge here writes: one of REASONS, or SERVER_COUNT_OF for a run a judge reads with a
    whole number in it."""
    if not isinstance(reason, str):
        return False
    if reason in REASONS:
        return True
    for run in JUDGED_RUNS:
        head, tail = SERVER_COUNT_OF.replace("{run}", run).split("{n}")
        count = reason.removeprefix(head).removesuffix(tail)
        if reason.startswith(head) and reason.endswith(tail) and count.isascii() and count.isdigit():
            return True
    return False


def judge(finding: Mapping[str, Any], first: Records, fresh: Records, older: Sequence[Records] = ()) -> Verdict:
    """The verdict a fresh mcp-fuzz run's records give on a fuzz finding, by the judge of its type, on the records of
    its newest source run, `first`; a rug pull's judge reads its earlier source runs' too, `older`, newest first. A type
    no judge reads is judged as an origin finding is, which names it no origin finding and leaves it inconclusive."""
    standards = finding.get("standards")
    kind = standards.get("type") if isinstance(standards, Mapping) else None
    if kind == RUG_TYPE:
        return judge_rug_pull(finding, first, fresh, older)
    return JUDGES.get(str(kind), judge_origin)(finding, first, fresh)


def rug_cited(verdicts: Sequence[Verdict]) -> int:
    """The index, among a rug pull's fresh runs' verdicts in chain order (at least one), of the run whose verdict
    rug_runs gives and the verdict cites: the first that reproduced, else the last (R5C2)."""
    return next((n for n, v in enumerate(verdicts) if v.result == "reproduced"), len(verdicts) - 1)


def rug_runs(verdicts: Sequence[Verdict]) -> Verdict:
    """The verdict a rug pull's fresh definitions runs of one knight verify give together, each run's own verdict in
    chain order (at least one): the first reproduced run's, since a run that shows the rug pull shows the server's
    tools moved whatever a later run shows (R5C2). With none, the last run's, unless it is not_reproduced, which
    stands only when there are RUG_RUNS verdicts and every one is not_reproduced. Otherwise inconclusive (RUG_FEWER): a
    run that could not judge the rug pull beside a later stable run leaves the server's tools unproven stable, and the
    verdict cites the last run, which showed none. rug_cited names the run cited."""
    cited = verdicts[rug_cited(verdicts)]
    if cited.result != "not_reproduced" or (len(verdicts) == RUG_RUNS and all(v.result == "not_reproduced" for v in verdicts)):
        return cited
    return Verdict("inconclusive", None, None, None, None, None, None, None, None, None, None, cited.criteria_sha256, RUG_FEWER)
