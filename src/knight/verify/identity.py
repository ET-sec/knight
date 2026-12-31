"""The identity judge: whether one fresh jwt_tool live call of three rounds reproduces an identity finding.

An identity lane finding comes from a jwt_tool live call that ended done and whose parse.jwt_tool_v1 records hold a
forged token the application took: a line with `matches_baseline` true, which is the wrapper's word for a 2xx reply
that held the signed canary. The wrapper sends a forged token only after the operator's own
token got that same reply, and a request with no token right after it did not (the
control, `open_page`), so a done call proves the check works at that moment. The verifier makes one more live call of the finding's
target, scheme, port, token check and attack, signed by a person, which sends the operator's token once, the control
once, and then the attack's forged tokens in three rounds, seconds apart: one signature and one
token for the three looks. `judge(finding, calls)` reads that call's records, split into its three rounds by their
order, the digest of the signed token check it was made under and the address it reached (`Fresh`), and returns a Verdict. **There is no `not_reproduced`**: the live profile is
exploit class, and a finding of an exploit class profile is never dropped by itself; a person closes it.

- `reproduced` when the call is done under the finding's check, its records are three whole rounds of the finding's
  attack, and at least one forged token was taken in each round, at whatever address (three matches may
  verify; the judge counts first);
- `inconclusive` with the reason REFUSED when the call is done under the finding's check at the newest source's
  address, its records are three whole rounds of the attack, and every forged token of each round was refused. **For a
  forged token a refusal is the answer**: the operator's token got the canary first in that same call, so a 401, a
  403, a 2xx without the canary or any other status but 408, 429 and 5xx is the server turning the forged token away, not a block or
  silence. The reason says that much and no more: this attack, at this check, at that time, and a person closes it;
- `inconclusive` otherwise: a call that did not finish or whose output was refused (None), which covers a
  `no_canary` stop (the operator's own token was not taken, so nothing was sent), a network stop and a run that
  stopped part way with a taken line kept (run.jwt_stopped), and an `open_page` stop; a forged token answered with 408, 429 or 5xx in a
  call that had none taken (BUSY); a count of calls other than
  CALLS; records out of shape, of another attack, or other than ROUNDS times what the attack sends; a check whose
  signed entry changed since the finding was made; no token taken in any round at another address than the finding's
  newest source, or at none; a token taken in one or two of the three rounds.

The judge is pure: no I/O but the table read on first use, no clock, no model, no network, and it makes no call. It
reads the attack word, `matches_baseline` and the status of each record, each of which the parser already held to its
form, and the check digests, and its reason holds fixed words. It never reads a token, a reply or a hash of either.

The rows live in catalog/verification.yaml under `identity`, one for each attack the live profile names, each the same
rule: the fields a taken line must share, the count of calls and of rounds, and the severity and weakness a finding of the attack
states. `table()` loads and checks them on first use, never at import, and its hash covers the identity part, the
table's version, SENDS, the busy statuses, the words of every reason and the judge's own number (JUDGE), so every number a verdict rests on is under it and the rows move no other lane's hash.
"""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
# A change of this number needs a way of its own for older verdicts: the reader counts a verdict's calls before it asks for its table.
CALLS = 1  # fresh live calls a verdict rests on: one signed call
ROUNDS = 3  # the rounds of forged tokens that one call sends, the three looks
TYPE = "identity.forged_token_accepted"  # the finding type the rows judge, as a finding's standards name it
# The finding type jwt_tool's offline profile makes: a token's signing key is empty or a word of the public list. No row
# judges it, since the one question was answered from the token alone and asking it again answers the same.
WEAK_KEY_TYPE = "identity.weak_signing_key"
# The attacks the live profile names (profiles/identity/jwt_tool.live.yaml), in its order; key_confusion is in no profile.
ATTACKS = ("alg_none", "null_sig", "psychic_sig", "jwks_inject")
# Attacks the live profile no longer sends. One that was once here stays in ATTACKS, and in this list, for good (parse.NUCLEI_RETIRED's rule).
RETIRED: frozenset[str] = frozenset()
# How many forged tokens each attack sends in one whole run (parse.JWT_SENDS): fewer or more is no run of the parser.
SENDS = {attack: parse.JWT_SENDS[attack] for attack in ATTACKS}
# Statuses of a service that was busy or broken: a forged token answered so was not refused, and the
# look is inconclusive; the wrapper stops the run on one of them for the operator's own token or the control.
BUSY_STATUSES = frozenset((408, 429, *range(500, 600)))
SCALE = "knight-identity"  # Knight's own severity scale for the lane
# Each row: the fields each round's taken line must share with the finding, the count of calls and of rounds, and what a
# finding of the attack states. Every attack is a signature the server did not check, so each is critical and CWE-347.
RULE = {"same": ["attack", "check"], "calls": CALLS, "rounds": ROUNDS, "severity": {"scale": SCALE, "rating": "critical"}, "cwe": "CWE-347"}
# What a weak signing key finding states: anyone who looks the key up can sign a token of any user, so it is critical, and
# the key is CWE-521, a weak password requirement, on a basis derived from the token and the list alone.
WEAK_KEY_SEVERITY = {"scale": SCALE, "rating": "critical"}
WEAK_KEY_CWE = "CWE-521"
WEAK_KEY_BASIS = "derived"
# The finding type Knight's sign-in walk makes (parse.oidcflow_v1): one check of an issuer's sign-in it answered in a way the standards tell it
# not to. No verdict judges one: each walk signs in and is a signed call of its own.
WALK_TYPE = "identity.sign_in_check_failed"
WALK_BASIS = "observed"  # Knight's own client read each answer


class WalkFault(NamedTuple):
    """What a finding of one answer states: its title, its rating on Knight's scale, the weakness where one names it, and the page that says the
    issuer should answer otherwise."""

    title: str
    rating: str
    cwe: str | None
    source: str


_BCP, _OAUTH, _OIDC = "RFC 9700, section 2.1", "RFC 6749, section 4.1.2", "OpenID Connect Core 1.0, section 2"
# By check, variant and answer. Every other answer of the walk is good, or says that nothing was learned (`unread`), or stopped the walk.
WALK_FAULTS: dict[tuple[str, str | None, str], WalkFault] = {
    ("redirect", "lookalike_host", "accepted"): WalkFault(
        "The sign-in service sends a sign-in code to a look-alike of the registered host", "high", "CWE-601", _BCP),
    ("redirect", "other_path", "accepted"): WalkFault(
        "The sign-in service sends a sign-in code to a path of the registered host that nobody registered", "medium", "CWE-601", _BCP),
    ("redirect", "other_scheme", "accepted"): WalkFault(
        "The sign-in service sends a sign-in code to the registered address under the other of http and https", "medium", "CWE-601", _BCP),
    ("state", None, "changed"): WalkFault(
        "The sign-in service sends back another state than it was given, so an application cannot tell its own sign-in from a forged one", "medium", "CWE-352", _OAUTH),
    ("state", None, "absent"): WalkFault(
        "The sign-in service sends back no state, so an application cannot tell its own sign-in from a forged one", "medium", "CWE-352", _OAUTH),
    ("pkce", None, "not_asked_at_authorize"): WalkFault(
        "The sign-in service hands out a sign-in code without asking for a PKCE challenge", "low", None, "RFC 9700, section 2.1.1"),
    ("nonce", None, "differs"): WalkFault("The token of a sign-in holds another nonce than the sign-in was given, so an old token cannot be told from a new one", "medium", "CWE-294", _OIDC),
    ("nonce", None, "absent"): WalkFault("The token of a sign-in holds no nonce, so an old token cannot be told from a new one", "medium", "CWE-294", _OIDC),
    ("audience", None, "differs"): WalkFault("The token of a sign-in does not name the application alone as the one it is for", "low", None, _OIDC),
}
# What an answer leaves open, said beside the finding it makes.
WALK_OPEN = {
    "pkce": "whether the token endpoint checks a verifier was not tried",
    "audience": "a token may name more than one, so a person reads which",
}
# The finding type Knight's directory reader makes (parse.directory_paths_v1): a group that holds every account of a kind, by rule or by default,
# leads to a computer as its administrator. Any other path the reader works out may be as somebody meant it, and only the owner can say.
DIRECTORY_TYPE = "identity.everyone_administers_a_computer"
DIRECTORY_SEVERITY = {"scale": SCALE, "rating": "high"}
DIRECTORY_CWE = "CWE-269"
DIRECTORY_BASIS = "derived"  # worked out from the collected data; nothing was tried
# The groups, by a word of Knight's own and the name Windows gives each: the first four by an id every domain has alike, the others by the last
# number of a domain's own id (Microsoft, Security identifiers).
DIRECTORY_GROUPS = {
    "everyone": "Everyone", "authenticated_users": "Authenticated Users", "users": "Users", "guests": "Guests",
    "domain_users": "Domain Users", "domain_guests": "Domain Guests", "domain_computers": "Domain Computers",
}
_SHARED_IDS = {"S-1-1-0": "everyone", "S-1-5-11": "authenticated_users", "S-1-5-32-545": "users", "S-1-5-32-546": "guests"}
_DOMAIN_IDS = {"513": "domain_users", "514": "domain_guests", "515": "domain_computers"}


def directory_group(nodes: Sequence[str]) -> str | None:
    """The group of DIRECTORY_GROUPS on a path that stands nearest to its computer, or None when there is none: that one is what gives the right."""
    for node in reversed(nodes[1:-1]):
        word = _SHARED_IDS.get(node) or (_DOMAIN_IDS.get(node.rpartition("-")[2]) if node.startswith("S-1-5-21-") else None)
        if word is not None:
            return word
    return None


# What a verdict rests on: Knight's own wrapper read each reply and judged the canary in it.
BASIS = "observed"
# The fixed words of a verdict's reason.
REPRODUCED = ("each of the three rounds of the fresh live call sent the attack's forged tokens at the finding's check, and the application "
              "took one in each round; the rounds lie seconds apart in one call")
# Wherever words leave a finding to a person, they say that a rejection is for good.
REJECTED = "It may stay open; look again before you reject it, since no later call brings back a finding a person rejected."
REFUSED = ("each of the three rounds of the fresh live call sent every forged token of the attack at the finding's check, after the "
           "operator's own token got the canary and a request with no token did not, and the application answered each forged token "
           "without it; the rounds lie seconds apart in one call, and the live profile is exploit class, so no fresh call drops the "
           "finding and a person closes it. " + REJECTED)
BUSY = ("the fresh live call had no forged token taken, and the service answered one with 408, 429 or 5xx, busy or broken, so "
        "nothing was refused and the call cannot judge the finding; run knight verify again")
ELSEWHERE = ("the fresh live call had no forged token taken, and it reached another address than the finding's newest source, or "
             "the finding names none, so it cannot judge the finding")
SOME = "the fresh live call had a forged token taken in some but not all of its three rounds, so it cannot judge the finding"
FAILED = ("the fresh live call did not finish or its output was refused, so it cannot judge the finding; a call that "
          "stopped is run again, whatever it sent before it stopped")
COUNT = "a verdict rests on exactly one fresh live call of three rounds"
SHAPE = "the fresh live call's records are not three whole rounds of the finding's attack in the parser's shape"
MOVED = ("the fresh live call was made under another signed entry of the finding's token check than the finding was, so it "
         "tested another path or canary and cannot judge the finding; a check whose path or canary was corrected takes a new "
         "id in the scope, which makes a new finding, and the old one is closed by a person")
UNJUDGED = f"the finding names no {TYPE} of an attack the table holds, so no call can judge it"
# Every reason `judge` gives, under the table's hash: a word mended under an unmoved hash would read as a forged verdict.
REASONS = (REPRODUCED, REFUSED, BUSY, ELSEWHERE, SOME, FAILED, COUNT, SHAPE, MOVED, UNJUDGED)
# The judge's own number: it goes up by one with every change of what `judge`, or the lane's row that hands it the calls, answers.
# The table's hash covers it, so a verdict of an older judge reads as another table's and never as a forged one.
JUDGE = 1


class Fresh(NamedTuple):
    """One fresh live call as the verifier hands it: its jwt_checks records (the target the run loop adds beside the
    parser's keys), the digest of the signed token_checks entry it was made under (`check_sha256`), and the address it
    reached."""

    records: Any
    check_sha256: Any
    address: Any  # the address the call reached, its run record's resolved_address


Calls = Sequence[Fresh | None]


class Table(NamedTuple):
    """The identity rows as loaded and checked."""

    sha256: str  # of the identity part's canonical JSON, with the table's version, SENDS, the busy statuses, REASONS and JUDGE
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the fresh call showed: the result, in how many of its rounds a forged token was taken (None when it cannot say),
    the basis, the criteria rows' hash, the finding's check digest the calls were held to, and why."""

    result: str
    taken: int | None
    basis: str
    criteria_sha256: str
    check_sha256: str | None
    reason: str


def check_sha256(entry: Mapping[str, Any]) -> str:
    """The SHA-256 of one signed token_checks entry's canonical JSON (id, target, scheme, port, path and canary;
    scope.token_check_problem holds it to those): a finding holds it in place of the path and canary themselves."""
    return hashlib.sha256(json.dumps(dict(entry), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the identity part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get("identity") if isinstance(body, dict) else None
    if not isinstance(part, dict) or list(part) != list(ATTACKS):
        return [f"{TABLE_PATH}: verification.identity holds one row for each attack of the live profile, in its order, and no other"]
    return [f"{TABLE_PATH}: identity.{key}: the row holds same, attack and check, calls, {CALLS}, rounds, {ROUNDS}, severity, {SCALE} critical, and cwe, CWE-347"
            for key, row in part.items() if row != RULE]


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its identity part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


@functools.cache
def table() -> Table:
    """The identity rows under the repository root, loaded and checked on first use; VerifyError says what is wrong,
    and is not cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body["identity"]
    # How many forged tokens each attack sends decides a whole run as much as a row does, so a verdict's hash covers it too.
    held = {"version": body.get("version"), "identity": rows, "sends": SENDS, "busy": sorted(BUSY_STATUSES), "reasons": list(REASONS), "judge": JUDGE}
    return Table(web.table_sha256({"verification": held}), rows)


def _key(finding: Mapping[str, Any]) -> tuple[str, str] | None:
    """The finding's attack and check digest, or None when it names no attack of the table, no check id or no digest."""
    standards = finding.get("standards") if isinstance(finding, Mapping) else None
    if not isinstance(standards, Mapping) or standards.get("type") != TYPE:
        return None
    attack, check, digest = standards.get("attack"), standards.get("check"), standards.get("check_sha256")
    if attack not in ATTACKS or not isinstance(check, str) or not check or not _digest(digest):
        return None
    return attack, digest


def _digest(value: Any) -> bool:
    """Whether `value` is a SHA-256 as hexdigest writes it."""
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _taken(records: Any, attack: str) -> int | None:
    """In how many of one done call's three rounds a forged token was taken, or None when its records are not three whole
    rounds of `attack`: exactly ROUNDS times the tokens the attack sends (parse.JWT_SENDS), in the order sent, each a record
    of that attack with a true or false `matches_baseline`."""
    sends = SENDS[attack]
    if isinstance(records, (str, bytes, Mapping)) or not isinstance(records, Sequence) or len(records) != sends * ROUNDS:
        return None
    if not all(isinstance(r, Mapping) and r.get("attack") == attack and type(r.get("matches_baseline")) is bool and type(r.get("status")) is int
               for r in records):
        return None
    return sum(1 for n in range(ROUNDS) if any(r["matches_baseline"] for r in records[n * sends:(n + 1) * sends]))


def _newest_address(finding: Mapping[str, Any]) -> str | None:
    """The address the finding's newest source reached (its highest chain entry's resolved_address), or None when the
    finding names no source with one (a fresh call goes there)."""
    sources = finding.get("sources") if isinstance(finding, Mapping) else None
    held = [s for s in sources if isinstance(s, Mapping) and type(s.get("chain_seq")) is int] if isinstance(sources, list) else []
    if not held:
        return None
    address = max(held, key=lambda s: s["chain_seq"]).get("resolved_address")
    return address if isinstance(address, str) and address else None


def judge(finding: Mapping[str, Any], calls: Calls) -> Verdict:
    """The verdict one fresh live call of three rounds gives on an identity finding (the module docstring's rule)."""
    criteria = table().sha256
    key = _key(finding)
    digest = key[1] if key else None

    def cannot(reason: str, taken: int | None = None) -> Verdict:
        return Verdict("inconclusive", taken, BASIS, criteria, digest, reason)

    if key is None:
        return cannot(UNJUDGED)
    if isinstance(calls, (str, bytes, Mapping)) or not isinstance(calls, Sequence) or len(calls) != CALLS:
        return cannot(COUNT)
    if any(c is None for c in calls):
        return cannot(FAILED)
    if not all(isinstance(c, Fresh) for c in calls):
        return cannot(SHAPE)
    if any(c.check_sha256 != digest for c in calls):
        return cannot(MOVED)
    (call,) = calls
    taken = _taken(call.records, key[0])
    if taken is None:
        return cannot(SHAPE)
    # Count first: three rounds taken verify wherever the call went; only a miss asks the address.
    if taken == ROUNDS:
        return Verdict("reproduced", taken, BASIS, criteria, digest, REPRODUCED)
    if taken:
        return cannot(SOME, taken)
    # A busy or broken service refused nothing, and these words never lead a person to a rejection.
    if any(r["status"] in BUSY_STATUSES for r in call.records):
        return cannot(BUSY, 0)
    newest = _newest_address(finding)
    if newest is None or call.address != newest:
        return cannot(ELSEWHERE, 0)
    return cannot(REFUSED, 0)
