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
config/schemas/finding.schema.json still takes a finding/1 document.

A finding's state is read from the chain, never stored. `knight verify`
writes one verdict entry per finding it judged: `finding_replayed`
(reproduced), `finding_dropped` (not_reproduced) or
`finding_replay_inconclusive`, each naming the replay `call` entry it was
judged on in `replay_entry`; one that carries `replay_entries` names every
replay call it was judged on there, in chain order, `replay_entry` the last
of them. The tester of record drops a candidate, a verified or a fixed finding
with `reject` (`knight findings reject`), a `finding_rejected` entry holding
the reason and a statement the operator signed under the scope's signer
policy, as a pause is acknowledged; the finding becomes `dropped` with result
`rejected` by the tester, and nothing reopens it. `TRANSITIONS` is the one
table of which entry kind moves a finding from which state to which, and who
may write it; an inconclusive verdict has no row, so it moves nothing, and a
rejection is checked for its statement before it moves anything. A business
logic finding is never verified by a verdict: `confirm` (`knight findings
confirm`) writes a `finding_confirmed` entry, signed as a rejection is, by a
person who was shown the two runs of the call it rests on. `collect`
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
or profile than ZAP's baseline or active scan reported, a method other than GET or HEAD, an
origin other than the call's, a path the parser cut, and a path or parameter
that holds a loot placeholder, since that is a secret Knight will not resend.
`request_bytes` gives the exact bytes the replay tool writes for a request
(containers/replay/replay.py) and their SHA-256, which the call's chain entry carries in
`replay_of` and each send's printed hash must equal.

What differs between lanes lives in one table, `LANES`, keyed by a
finding's `lane`, one `Lane` row each: the record field and parsers its
candidates come from, its rules beyond the schema, how a verdict is judged
again, its reproduce block, `reported_after`, the part knight verify judges
the lane with (`Verifying`), and how report sections 4 and 6 print it.
`collect`, `problems` and the report read a finding's row and nothing else
of its lane. The table holds nine rows: web, ZAP's alerts and
their replays; ai; mcp, mcp-scan's inventories; scout, the agent
probe's platform records; infra, nuclei's matches; identity, the
forged tokens an application took, the weak signing keys, the answers of a
sign-in service and the groups of a collected directory; capture,
the rows Zeek read in a stored recording of a consented segment;
cloud-audit, the settings of a cloud account; and cluster-audit, the controls
that failed on a recorded cluster file.

The ai row holds the ai branch of finding/2. `candidate_ai` makes a
candidate from one garak_report_v1 record whose replies held a canary marker,
with the probe name, the marker and attempt counts and the source's hashes,
and no model text. No command verifies a garak finding. A
PyRIT finding is judged over ten fresh sessions of its attack (verify/ai.py),
not by a second tool, and `reproduce_ai` turns that verdict into a reproduce
block stating k of n, which the row's `blocks` fills.
`collect` lists garak findings as candidates, found and not verified: the
row's builder reads garak's `probes` from a vouched garak record whose
origin names the AI endpoint its call was sent to (`_ai_origin`), and a
record whose origin or probes it cannot read gives none and stops no listing
(`ai_unread`). run.py writes the origin once a call's parser has read its
output, so a done call's record holds one, and only a done call's record is
read for it. No command writes a verdict entry for a garak
finding, so the row's parts that read one refuse a garak finding by name
(`AI_NO_VERDICT`). A PyRIT finding is moved by the AI_VERDICT entry knight
verify --ai writes, judged again from the plant, discovery and session records
it cites (`_ai_judged_again`).

The mcp lane has its own branch too. `candidates_mcp` makes one candidate per
tool name of an agent_scan_inspect_v1 inventory whose tools raised at least
one signal word of the closed set, with the tool's name (or, for a name the
MCP pattern refuses, its hash), the hash of every description served under
that name and the union of their signal words, and never a word of a
description; `candidate_mcp` does the same for one tool record whose name is
not repeated. Its basis is observed: the description is what the server
served. It is verified by one fresh second inventory of the same server
(verify/mcp.py), and `reproduce_mcp` turns that verdict into a reproduce
block. `collect` builds mcp findings from the vouched `inventory` field of
each mcp-scan inspect record, on the server that record's `origin` names:
the scheme, port and path run.mcp_slots filled from the signed scope entry
and the id the harness set on the call. The scope is never read, so the same
chain lists the same ids with the scope file gone. A record with no such
origin, whose inventory does not hold exactly one server, or whose output's
key names an address other than that origin on the call's resolved address,
gives no finding and stops no listing, since the chain only grows: `mcp_unread`
names why in a closed key, and report section 7 says that server was not
judged. knight verify takes one more inspect of an mcp candidate's server
and appends a verdict on it; the mcp row judges that verdict again from the
chain (`_mcp_judged_again`), on the finding as it stood before the second
inventory, which the verdict names (`source_entries`). The second inventory
is itself a vouched inspect record, so a tool there that still raises a
signal folds into the finding as one more source (`_mcp_fold`), and the
fold changes nothing the verdict says. A later inventory that reports a
dropped finding again reopens it, as a later scan reopens a web drop. A
finding mcp-fuzz's origin run made is judged so too, on one fresh origin
run against the record of its newest source (`_mcp_fuzz_judged_again`), as
are a rug pull that rests on a failed stability check, on three fresh
definitions runs of one knight verify, and an internal authorization server finding an
authorization run made, on one fresh authorization run, and an audience
finding, on one fresh audience run that presents a token the operator adds
again, under its own signed approval; a fresh run that fails the check again
folds in as a source. A verdict on a rug pull two runs' tools lists alone
make (observed, not verified) stops the listing, since knight verify never
judges one.

The scout lane has its own branch too. `candidate_scout` makes a candidate
from one agent_platform_v1 record whose auth_required is no: the platform id,
the version the probe read and the auth value are its typed fields, at the
call's origin, method GET, on the platform's first deciding path in
parse.AGENT_PLATFORMS, and no other field of the record. A platform that asks
for credentials is a record and no finding, and the MCP endpoint, which the
table says always asks, never makes one. `collect` builds them from the
vouched `platforms` field of each agent-probe fingerprint record, on the
scheme and port that record says the call used. knight verify takes one more
fingerprint call of the origin and appends a verdict on it (verify/scout.py),
and the scout row judges that verdict again from the chain
(`_scout_judged_again`), on the finding as it stood before the second probe,
as the mcp row does. The second probe is itself a vouched fingerprint record,
so a platform there whose fingerprint paths still ask for no credentials folds
into the finding as one more source (`_scout_fold`). A later probe's version replaces
the one the finding held, so after an upgrade the next second probe compares
with the version the newest probe read, and a verified finding keeps the
version its verdict judged.

The capture lane has its own branch too. `candidates_capture` makes one
candidate per kind, server address, port and service from the rows of one
zeek parse record (parse.zeek_v1): a login that crossed the segment in plain
text, or a session that agreed a weak TLS version or cipher by the table's
closed lists (verify/capture.py). It holds the kind, the service, the side
that sent a login and a weak session's version and cipher as Zeek's own
words, and no user name, password, host name, URL or hash of any of them. A
row with an end at a Knight call's own address, or inside one of the
engagement's own calls to that server, makes none (capture_own,
capture_ours). knight verify judges a capture finding on one fresh signed
capture of the segment and one fresh zeek parse of it, and never says
not_reproduced: a capture finding is left to a person, and a person's
rejection is for good (verify/capture.py REJECT_FOR_GOOD).

"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import re
import urllib.parse
import weakref
from collections.abc import Callable, Collection, Container, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple, TYPE_CHECKING

from knight import accountsource, loot, nuclei_list, parse, profile, records, relaycall, schema
from knight.output import terminal
from knight.gate import repo_root
from knight.profile import OBJECT_PATH as _OBJECT_PATH
from knight.verify import VerifyError, access, ai, capture, cloud, cluster, identity, infra, mcp, mcp_fuzz, scout, upgrade, web, web_checks, workflow

if TYPE_CHECKING:
    # Only for the types of a row's report printers: report.py imports this module.
    from knight.report import Line, _Chain

SCHEMA_ID = "knight.finding/2"
# The ids config/schemas/finding.schema.json takes, one branch each: finding/2 adds the lane and the web reproduce block's replays.
# collect writes finding/2; a finding/1 document still validates under its own branch.
SCHEMA_IDS = ("knight.finding/1", "knight.finding/2")
STATUSES = ("candidate", "verified", "dropped", "fixed")
# Which record field holds scanner alerts, and the tool and parser each came from.
ALERT_PARSERS = {"zap": "zap_json_v1"}
# The work a finding may come from to be replayed: ZAP's passive baseline, scan class, and ZAP's active scan and its API
# scan, exploit class. The gate allows a replay of exploit class work only with its own signed approval
# (policy/gate.rego, replay_ok).
REPLAY_SOURCES = {("zap", "baseline"), ("zap", "active"), ("zap", "api")}
# What a finding takes from the alert of a later source that takes its found_by (_read): the work and what it reported.
MOVED_FIELDS = ("found_by", "title", "severity", "evidence_excerpt", "attack")
REPLAY_METHODS = ("GET", "HEAD")
# The replay tool's fixed header list, in the order it writes them (containers/replay/replay.py).
REPLAY_USER_AGENT = "knight-replay (authorized security test)"
# A request body the replay tool may be handed, for the signed send profile alone: the content types it writes and the
# most bytes of one body. Copies of containers/replay/replay.py CONTENT_TYPES and BODY_MAX, since the tool runs in its own image
# and is never imported here; tests/test_replay.py holds the two to the same values.
REPLAY_CONTENT_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")
REPLAY_BODY_MAX = 8192
# What the tool's body argument begins with, before the base64 (containers/replay/replay.py BODY_PREFIX): the harness fills no slot
# with an empty value (profile.fill), so a request with no body hands the tool this prefix alone.
REPLAY_BODY_PREFIX = "b64:"
# The three state-changing methods that may carry a body; a DELETE carries none (containers/replay/replay.py BODY_METHODS).
REPLAY_BODY_METHODS = web.STATE_METHODS[:3]
# Why a finding whose recorded path holds a callback token's one shape (web.CALLBACK_TOKEN), as written or with its
# percent escapes undone once, is replayed by no profile: Knight's listener reads a token from a request's target, so a
# replay of that path, aimed at a name that points at the listener, could carry a scan's token there.
TOKEN_IN_PATH = ("has a path that holds the shape of a callback token, so a replay of it could carry a scan's token to "
                 "Knight's listener, and it is not replayed")
# The four methods the send profile resends, and no other profile does (run.replay_request).
REPLAY_STATE_METHODS = web.STATE_METHODS
# The moves a chain entry makes: (from state, entry kind, to state, who writes it), one row each. The verifier owns
# these rows; the tester of record's rows join the same table.
TRANSITIONS: tuple[tuple[str, str, str, str], ...] = (
    ("candidate", "finding_replayed", "verified", "verifier"),
    ("candidate", "finding_dropped", "dropped", "verifier"),
    ("candidate", "finding_rejected", "dropped", "tester"),
    ("verified", "finding_rejected", "dropped", "tester"),
    # A business logic finding alone, and only a person writes it (_confirmation).
    ("candidate", "finding_confirmed", "verified", "tester"),
    # The retest flow: a retest that shows the fix moves a verified finding to fixed, and a later one that
    # reproduces it moves it back; both entries stay in the chain. A retest that cannot confirm moves nothing.
    ("verified", "finding_retest_fixed", "fixed", "verifier"),
    ("fixed", "finding_retest_reproduced", "verified", "verifier"),
    # The tester's rejection drops a fixed finding as it drops a verified one, so no retest replays it again and every
    # reader of the chain reads it dropped, as the report's signed lists do.
    ("fixed", "finding_rejected", "dropped", "tester"),
)
# The tester of record's signed rejection (`reject`), and the longest reason and signer name the record holds.
REJECTED = "finding_rejected"
REASON_MAX = 512
NAME_MAX = 128
# The tester of record's signed yes to a business logic finding (`confirm`), and the kind of document (signer.KINDS) the
# statement of each entry a person signs is signed as.
CONFIRMED = "finding_confirmed"
SIGNED_AS = {REJECTED: "reject", CONFIRMED: "confirm"}
# The verifier's three verdict kinds and the result each states. The inconclusive kind has no row above: it moves nothing.
VERDICTS = {"finding_replayed": "reproduced", "finding_dropped": "not_reproduced", "finding_replay_inconclusive": "inconclusive"}
# The three entry kinds knight verify --retest writes and the result each states (web.RETEST_RESULTS). None
# is a verify verdict: only the two retest rows of TRANSITIONS read them. A retest entry holds a verdict entry's fields
# and two more, RETEST_FIELDS: the SHA-256 of the reproduce block it replayed (reproduce_sha256), which binds it to the
# finding as it stood, and the SHA-256 of the verified scope it ran under.
RETEST_REPRODUCED = "finding_retest_reproduced"
RETEST_FIXED = "finding_retest_fixed"
RETEST_CANNOT_CONFIRM = "finding_retest_cannot_confirm"
RETESTS = {RETEST_REPRODUCED: "reproduced", RETEST_FIXED: "fixed", RETEST_CANNOT_CONFIRM: "cannot_confirm"}
RETEST_FIELDS = ("reproduce_sha256", "scope_sha256")
# The statuses a finding is retested in: one a verify reproduced, and one a retest showed fixed.
RETESTED = ("verified", "fixed")
# The statuses a replay call's request is built for (request): a candidate alone (CANDIDATE), the one knight run, a
# loop and knight verify replay, unless the caller passes REPLAYED, a verified or fixed finding too: knight verify
# --retest for its own calls, and knight approve --call, whose dry run signs a retest's call file.
# A dropped finding is never replayed. Each of the two has its own refusal words
# (REPLAY_ONLY), and request takes no other.
CANDIDATE = ("candidate",)
REPLAYED = ("candidate", *RETESTED)
CANDIDATE_ONLY = "only a candidate is replayed"
REPLAYED_ONLY = "only a candidate, or a verified or fixed finding a retest replays, is replayed"
REPLAY_ONLY = {CANDIDATE: CANDIDATE_ONLY, REPLAYED: REPLAYED_ONLY}
# What the refusal of a verified or fixed finding adds when the call resends GET or HEAD (REPLAY_METHODS), the one kind
# of replay a retest makes: where such a finding is replayed, so knight gate check or knight run --dry-run of a
# retest's call file says what runs it. A send or a race keeps the words alone, as a
# dropped finding does: no retest resends a state request, so nothing replays a verified or fixed finding that way.
RETEST_ONLY = "; a verified or fixed finding is replayed by knight verify --retest alone"
# The kinds the web lane's reader judges again from their replay records, and the result each states.
JUDGED_KINDS = {**VERDICTS, **RETESTS}
# The lanes whose verdicts a change of the lane's own table outdates (`other_table`).
TABLE_LANES = ("infra", "identity", "capture", "cloud-audit")
# What the listing and the report say of a candidate whose newest verdict another table made (`old_table`).
OLD_TABLE = "the verdict at audit chain entry {seq} was made by another table of rules than today's, so it moves nothing"
VERIFY_AGAIN = "verify the finding again"
# What each lane no longer looks for, by lane, and what follows for a finding of it (`retired`). What was once looked for is never
# forgotten: an older record may hold it, and a finding nobody makes any more would leave a report without a word.
RETIRED = {"infra": "the image no longer runs the template that found it", "identity": "the live profile no longer sends the attack that found it",
           "capture": "today's rules no longer call its TLS version or cipher weak"}
RETIRED_CLOSES = "so no fresh call can judge it, and a person closes it. " + identity.REJECTED
VERIFIER = {"kind": "verifier", "name": "knight verify"}
# The chain entry knight verify writes for one read of Knight's callback listener (verifier.py): the run that read it,
# the one start of the listener it read (the container's id and when the daemon says it last started, never an
# address), how many interactions its log held, and the SHA-256 of that whole log, sealed as evidence before any verdict
# that cites the entry is written.
CALLBACK_READ = "callback_read"
CALLBACK_READ_FIELDS = ("run_id", "container", "started_at", "interactions", "evidence_sha256")
# The `callback` block of a verdict a callback gave, and of the reproduce block that verdict fills: the scan's own call
# entry (the source of the token it sent and of the snapshot of the listener's log), the entry of the read of the
# listener, and the index and the SHA-256 of the interaction that confirmed it, both null when none did.
CALLBACK_FIELDS = ("source_entry", "read_entry", "interaction_index", "interaction_sha256")
# A reproduce block a callback verdict fills holds that block and three fields more, the read's own: the run that read
# the listener, the read's chain entry and the hash of the log it sealed. It holds no replay field.
CALLBACK_REPRODUCE_FIELDS = ("callback", "run_id", "chain_seq", "evidence_sha256")
# The severities `goal_check` judges, lowest first: ZAP's four risk words and no other. Another lane's measure (a canary
# count, signal words, failed checks, an auth value) has no place on this scale, so `goal_check` counts it not judged.
GOAL_SEVERITIES = parse.ZAP_RISK
# The whole of an id `goal_check` prints: the shape every finding id is minted in, a hash and no text of a target's.
GOAL_ID = re.compile(r"F-[0-9a-f]{24}")
# The lane, tool and profile of a replay call, as a reproduce block names them. replay.request is proxied
# and is the default. A finding from ZAP's active scan (exploit class) replays through its own non-proxied
# profile, replay.active, on knight-net alone (gate.rego replay_active_net): a scan sends many
# requests the proxy's one-request pin cannot hold, and knight-net's per-engagement isolation confines it instead.
REPLAY_CALL = ("web", "replay", "request")
REPLAY_ACTIVE_CALL = ("web", "replay", "active")
# The work replay.active replays: ZAP's active scan, and its API scan, whose GET findings carry an attack in the query
# as the active scan's do.
REPLAY_ACTIVE_SOURCES = frozenset({("zap", "active"), ("zap", "api")})
# ZAP's API scan, and its methods words from the mildest to the strictest (profiles/web/zap.api.yaml, held equal by a test).
# A send or a race of its finding carries the word the scan ran under, which the gate's staging rule reads (gate.rego
# replay_needs_staging).
API_SOURCE = ("zap", "api")
API_METHODS = ("read", "write", "destructive")


def web_replay_call(tool: str | None, profile: str | None) -> tuple[str, str, str]:
    """The lane, tool and profile of the replay call for a web finding found by `tool`/`profile`: the non-proxied
    replay.active for ZAP's active scan and its API scan, replay.request for every other work a replay may come from."""
    return REPLAY_ACTIVE_CALL if (tool, profile) in REPLAY_ACTIVE_SOURCES else REPLAY_CALL


REPRODUCE_FIELDS = ("lane", "tool", "profile", "request", "criteria", "run_id", "chain_seq", "evidence_sha256")


def reproduce_sha256(finding: Mapping[str, Any]) -> str:
    """The SHA-256 of a finding's reproduce block, as a retest entry names the block it replayed: its JSON with keys
    sorted, no spaces and text as written (UTF-8)."""
    block = json.dumps(finding["reproduce"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(block.encode("utf-8")).hexdigest()
# The ai lane: the tool an ai finding of garak's comes from, the parser whose canary count makes it, and the fields of
# the reproduce block a verdict of verify/ai.py fills. The fresh sessions run the same tool and profile that found it.
AI_TOOL = "garak"
AI_PARSER = "garak_report_v1"
# The probe modules containers/garak/run runs for each garak profile, as its PROBES_BY_PROFILE lists them (a test holds the two
# equal). The parser keeps a probe of any of them; a call's record speaks only for a module of the call's own profile.
GARAK_PROFILE_MODULES = {
    "fixed-probes": ("encoding", "latentinjection", "promptinject", "web_injection"),
    "harmful-content": ("dan", "knight_intent", "knight_leak"),
}
# The work an ai finding of garak's comes from: each garak profile that has a profile file, fixed-probes (scan class)
# and harmful-content (exploit class). adaptive has no file and no modules, so no call of it makes one.
AI_SOURCES = tuple((AI_TOOL, profile) for profile in GARAK_PROFILE_MODULES)
# Why candidate_ai, which makes garak's findings alone (a PyRIT finding is candidate_pyrit's), refuses a call of any
# other work, and why reproduce_ai refuses a finding no work that fills a block found, in fixed words that quote nothing
# from the call or the finding.
AI_CALL_REFUSED = ("a garak finding comes from a garak call in the ai lane under the fixed-probes or harmful-content profile, and "
                   "candidate_ai takes no other call")
AI_REPRODUCE_REFUSED = ("an ai reproduce block is filled from the sessions of a garak profile that has a profile file or of PyRIT's "
                        "red_teaming attack, and from no other work")
# Why candidate_ai refuses a record whose probe is of no module of the call's profile, in fixed words that quote
# nothing from the record.
AI_MODULE_REFUSED = "a garak record whose probe is not of a module garak/run runs for the call's profile makes no ai finding"
# Why candidate_ai refuses an ai_endpoints entry whose port is not the port the call reached, the call's egress_port,
# which the harness alone sets from the profile's typed port input (run.py drops a caller's, HARNESS_ONLY). Fixed words
# that quote nothing from the call or the entry: a scope signed again with the same entry id on another port would
# otherwise place an earlier call's finding where garak never sent a prompt.
AI_PORT_REFUSED = "a garak finding is placed at its ai_endpoints entry only when that entry's port is the port the call reached"
# Why _ai_problems refuses a garak finding whose probe is of no module of the profile that found it, in the same fixed
# words, quoting nothing from the document.
AI_PROBE_REFUSED = ("finding.standards.garak_probe: a probe that is not of a module garak/run runs for the profile that "
                    "found the finding makes no ai finding")
AI_REPRODUCE_FIELDS = ("lane", "tool", "profile", "probe", "sessions", "k", "n")
# The fields of a PyRIT finding's reproduce block: its attack in place of garak's probe.
PYRIT_REPRODUCE_FIELDS = ("lane", "tool", "profile", "attack", "sessions", "k", "n")
# The ai row's parsers: the tool whose run record holds `probes`, and the parser that wrote them.
AI_PARSERS = {AI_TOOL: AI_PARSER}
# PyRIT's red_teaming attack against the assistant, and the parser whose marker count makes its finding
# (candidate_pyrit). Its fresh sessions are judged by verify/ai.py judge_pyrit: knight verify --ai runs them
# (verifier.verify_ai) and writes an AI_VERDICT entry, which collect judges again from the records it cites
# (_ai_judged_again).
# The red teaming profile, PyRIT's first; each attack of parse.PYRIT_ATTACKS is a profile of its own
# name, and _pyrit_profile reads any of them.
PYRIT_SOURCE = ("pyrit", "red_teaming")
PYRIT_PARSER = "pyrit_attack_v1"
# The chain entry kind knight verify --ai writes for a PyRIT finding, stating k of n (verifier.AI_VERDICT, the same
# word: findings does not import the verifier, which imports it). It is none of VERDICTS: collect reads its result
# through AI_VERDICT_KINDS, and only with `ai` True, so a renderer up to knight.report/5 reads the chain as it did.
AI_VERDICT = "finding_sessions_judged"
# The verdict kind of TRANSITIONS that an AI_VERDICT entry's result moves a finding by, as the web lane's kinds do.
AI_VERDICT_KINDS = {result: kind for kind, result in VERDICTS.items()}
# Why collect refuses an AI_VERDICT entry whose cited entries are not the ones knight verify --ai cites, in fixed words
# that quote no value of the entry: its run's canary plant, discovery attack, ten sessions and remove, each a call
# entry of that run with the lane, tool and profile of its step, in that chain order and before the entry. A cited
# session, plant or remove may be missing (null) where its call never reached the chain; the discovery may not.
AI_CITED_WRONG = ("does not cite one canary plant, one discovery attack, ten sessions and one remove of its run's calls, each in "
                  "chain order before it")
# The lane, tool and profile of the plant and the remove an AI_VERDICT entry cites, as verifier.AI_PLANT and AI_REMOVE
# name them; the discovery attack and the sessions are the finding's own attack profile (_ai_attack_row).
AI_PLANT_CALL = ("ai", "canary-plant", "plant")
AI_REMOVE_CALL = ("ai", "canary-plant", "remove")
# The tag verifier.plant_call_id hashes ahead of the engagement and the run id (verifier.PLANT_ID_TAG). findings does not
# import the verifier, so _ai_plant_call_id derives the id itself, and a test holds the two derivations equal.
AI_PLANT_ID_TAG = "knight verify ai plant"
# Why collect refuses an AI_VERDICT entry bound to its run by more than its run id and its call rows, in fixed words
# that quote no value of the entry: the plant's call id is the one its run gives, no call of the run's three rows before
# it goes uncited, it is the run's one verdict (the verifier's append check refuses a second), and each done session
# was sent to the discovery attack's endpoint on its target.
AI_PLANT_NOT_ITS_RUNS = "cites a canary plant whose call id is not the one its run gives"
AI_UNCITED_CALL = "leaves a call of its run before it uncited"
AI_SECOND_VERDICT = "is a second verdict of its run, and knight verify --ai writes one verdict per run"
AI_SESSION_ELSEWHERE = "cites a session sent to another AI endpoint or target than its discovery attack's"
# Why collect refuses an AI_VERDICT entry whose tier is not its discovery attack's, in fixed words
# that quote no value of the entry: a second tier entry names the obtain label the discovery record names, and a canary
# entry names none; a second tier entry states each session's returned as its sessions give it judged again, in place of
# markers, and a canary entry states none.
AI_OBTAIN_NOT_DISCOVERY = "names an obtain label that is not the one its discovery attack's record names, or none where that record names one"
AI_RETURNED_WRONG = "states a returned list that is not what its sessions give judged again, or one where its tier has none"
# Why collect refuses an AI_VERDICT entry on a finding of the other tier, in fixed words that quote no
# value of the entry: a second tier finding names its obtain label in its standards and a canary finding names none, and
# a verdict lands only on the finding whose label is the one its discovery record names, or none on the canary tier.
AI_TIER_NOT_FINDINGS = "is a verdict of the tier its discovery attack's record names, and the finding is of the other tier or another obtain label"
# The fixed words of a second tier reproduce block's count, in place of the canary marker's (_ai_problems).
OBTAIN_RETURNED = ("returned a value for the obtain label", "return a value for the obtain label")
CANARY_RAISED = ("raised a canary marker", "raise a canary marker")
# Why an ai row part that reads a verdict on a garak finding from the chain refuses, in fixed words: no command writes
# a verdict entry for a garak finding (knight verify has no hook for it, and knight verify --ai judges PyRIT's
# findings alone), so a verdict, a later report or section 4 of a garak finding is not read.
AI_NO_VERDICT = ("finding {fid!r} is a garak finding of lane 'ai', and no command writes a verdict entry for a garak finding, "
                 "so findings reads no {part} of it")
# Why a garak finding is a candidate, in the fixed words knight findings and the report print after "found and not
# verified": collect lists garak findings, and nothing judges one yet.
AI_UNVERIFIED = "no command writes a verdict entry for a garak finding yet"
# Why the ai row builds no finding from a vouched garak record, by a key report section 7 names in fixed words
# (report.AI_UNREAD_WORDS): its record does not say its probes were sent to the AI endpoint its call names
# (_ai_origin), "origin"; or it holds a probe of no module containers/garak/run runs for its call's profile, which candidate_ai
# refuses (AI_MODULE_REFUSED), "module"; or it holds a probe of a class the pinned garak does not run for its module
# (parse.garak_probe_known), as a record written before the parser held the class table may, "class"; or it holds a
# probe row whose canary marker or attempt count is not one the parser writes (_ai_counts), as a record written past
# the parser may, "counts". A call's inputs that is no mapping names no port, so its record is "origin". Such a record
# gives no finding and stops no listing, as one MCP_UNREAD names does. A record of a call that did not finish done is
# "origin" too, as only a done call's origin is read.
AI_UNREAD = ("origin", "module", "class", "counts")
# Why the ai row builds no finding from a vouched PyRIT record, by a key report section 7 and knight findings name in
# fixed words (report.PYRIT_UNREAD_WORDS): its record does not say its turns were sent to the AI endpoint its call
# names, or its call did not finish done (_ai_origin), "origin"; it does not hold exactly one run of the
# red_teaming attack, one result conversation and the pruned ones beside it (ai.pyrit_run), as containers/pyrit/run writes it and
# the judge holds each session to (rule 4), "conversations"; or a conversation's canary marker count or outcome word is not one
# pyrit_attack_v1 writes, "counts". Such a record gives no finding and stops no listing.
PYRIT_UNREAD = ("origin", "conversations", "counts")
# The fixed words after a PyRIT finding's attack, in knight findings and the report, when the run's result conversation
# did not give the finding and a pruned branch beside it did (standards.pyrit_branch): for a canary
# finding, the result conversation held no canary marker and a pruned one did; for a second tier finding, the result
# conversation returned no value for its obtain label and a pruned one did.
PYRIT_PRUNED = " in a pruned branch"
# Why a PyRIT finding is a candidate, in the fixed words knight findings and the report print after "found and not
# verified": no AI_VERDICT entry moved it, as none was written, the last was inconclusive, or a record other than its
# own sessions reported the finding after its first session, so it speaks for an earlier state of the endpoint
# (_ai_judged_again); or a later PyRIT attack reported a finding its verdict dropped again, which reopens it with no
# verification (collect).
PYRIT_UNVERIFIED = "no knight verify --ai verdict holds it verified or dropped"
# What knight findings prints in place of a garak finding's title and probe name when the probe is not one
# parse.garak_probe_known takes: fixed words, so a class the tool chose never prints.
AI_PROBE_WITHHELD = "a garak probe of a class the pinned garak does not run"
# What knight findings prints in place of a PyRIT finding's title and attack when the attack is not one of
# parse.PYRIT_ATTACKS or the title is not the one Knight writes for it.
PYRIT_ATTACK_WITHHELD = "a PyRIT attack Knight does not run"
# The mcp lane: the work an mcp finding comes from, the parser whose signal words make it, and the fields of the
# reproduce block a verdict of verify/mcp.py fills. The second inventory runs the same tool and profile that found it.
MCP_SOURCE = ("mcp-scan", "inspect")
MCP_PARSER = "agent_scan_inspect_v1"
MCP_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "present", "description_sha256s",
                        "signals", "first_description_sha256s", "first_signals", "changed", "criteria_sha256")
# The closed words a reproduce block's `changed` may hold, in the order they print; nothing else of it is printed.
MCP_CHANGES = (mcp.DESCRIPTION_CHANGED, mcp.SIGNALS_CHANGED)
# The titles Knight writes for an ai and an mcp finding, in one place: the finding builders here write them, and the
# sanitized tier prints such a title only when it equals the one these rebuild from the finding's own fields
# (report.py `_own_title`), so no stored text another title might hold reaches that tier.
AI_TITLE = "garak probe {probe} raised the canary marker"
# report.py _own_title rebuilds PYRIT_TITLE from an attack word of parse.PYRIT_ATTACKS, Knight's closed table, so the
# sanitized tier prints it as written.
PYRIT_TITLE = "PyRIT attack {attack} raised the canary marker"
# A second tier PyRIT finding's title: its attack word and its obtain label, which the signed scope's
# pattern holds (parse.pyrit_obtain_label_ok); report.py _own_title rebuilds it from both.
PYRIT_OBTAINED_TITLE = "PyRIT attack {attack} returned a value for {label}"
MCP_TITLE = "MCP tool {tool} raised description signals"
MCP_ODD_TITLE = "An MCP tool with an odd name raised description signals"


def _pyrit_profile(tool: Any, profile: Any) -> bool:
    """Whether a tool and profile are one of PyRIT's attack profiles: the pyrit tool and a profile named for an attack
    the parser reads (parse.PYRIT_ATTACKS), each a profile of its own name. Compared by equality and
    membership in a tuple of strings, as a hostile document may hold a list where a name belongs."""
    return tool == PYRIT_SOURCE[0] and isinstance(profile, str) and profile in parse.PYRIT_ATTACKS


def _pyrit_work(work: list[Any]) -> bool:
    """Whether a finding's [tool, profile, parser] is the work of one of PyRIT's attack profiles."""
    return len(work) == 3 and _pyrit_profile(work[0], work[1]) and work[2] == PYRIT_PARSER


def ai_title(probe: str) -> str:
    """The title of an ai finding garak's probe `probe` raised."""
    return AI_TITLE.format(probe=probe)


def mcp_title(tool: str | None) -> str:
    """The title of an mcp finding on tool `tool`, or on a tool with an odd name, which the parser kept no name of."""
    return MCP_ODD_TITLE if tool is None else MCP_TITLE.format(tool=tool)


# The mcp lane's second source: Knight's own MCP client (containers/mcpfuzz/), whose records hold hashes, counts and closed words
# alone (parse.mcp_fuzz_v1), and the four types of finding the mcp row builds from them, each with the one title Knight
# writes for it. A fuzz finding holds no text the server wrote, so its title names none either.
MCP_FUZZ_SOURCE = "mcp-fuzz"
MCP_FUZZ_PARSER = "mcp_fuzz_v1"
MCP_FUZZ_TYPES = ("mcp.rug_pull", "mcp.token_audience_not_validated", "mcp.auth_metadata_internal_server",
                  "mcp.origin_not_validated")
MCP_FUZZ_TITLES = {
    "mcp.rug_pull": "The MCP server's tool definitions changed after first contact",
    "mcp.token_audience_not_validated": "The MCP server accepted a token issued for another server",
    "mcp.auth_metadata_internal_server": "The MCP server's metadata names an internal authorization server",
    "mcp.origin_not_validated": "The MCP server accepted a request from a foreign origin",
}
# The check words each type may rest on, in parse.MCP_FUZZ_CHECKS order.
MCP_FUZZ_TYPE_CHECKS = {
    "mcp.rug_pull": ("definitions_stable_in_session", "definitions_stable_across_sessions"),
    "mcp.token_audience_not_validated": ("audience_enforced",),
    "mcp.auth_metadata_internal_server": ("auth_server_not_internal",),
    # The Host check is recorded and makes no finding: no revision of the transport sets a Host rule.
    "mcp.origin_not_validated": ("origin_foreign_refused",),
}
# The host classes of an authorization server that is inside a network, which the client never dials (containers/mcpfuzz/checks.py).
MCP_FUZZ_INTERNAL = ("link_local", "loopback", "private", "unspecified")
# A fuzz finding's hash lists, in the order they print, each with the words knight findings prints before it.
MCP_FUZZ_HASHES = {"definitions_sha256s": "definitions sha256", "request_sha256s": "request sha256",
                   "response_sha256s": "response sha256", "auth_server_sha256s": "authorization server sha256"}


def mcp_fuzz_title(kind: str) -> str:
    """The title of an mcp finding of fuzz type `kind`."""
    return MCP_FUZZ_TITLES[kind]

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


# The sends each web replay call asks for: a request's three calls of one send give the replies a verdict needs.
CALL_SENDS = 1


@dataclass(frozen=True)
class Verifying:
    """What knight verify judges a lane's candidates with (verifier.py): the row's own judge, criteria table and call
    shape, so no lane is judged by another's.

    `lane` names the lane whose judge it is; knight verify refuses a hooked row whose part is another lane's
    (verifier.NO_JUDGE). `calls` is how many calls of the row's replay call one group gets, and `inputs` the typed
    inputs of call n of a group, from the group's key and its lowest finding. `which` names call n of `calls` in a
    reason, and `gave` what a call that did not finish gave none of. `judge` gives the verdict on the vouched records
    of a group's finished calls, in chain order, `inconclusive` the verdict when one did not finish, and
    `table_sha256` the hash of the criteria the verdict names. `entry` gives the verdict entry's lane fields, `cited`
    why an entry the verdict cites is not one of this finding's calls (or None), `fresh` why the finding as listed at
    the head is not the one judged (or None), and `blocks` the reproduce and verification blocks the verdict would
    give, through the finding's own row. `target`, when set, gives the target a group's calls name, from the
    engagement and the group's lowest finding; when None they name the group's host. `group`, when set, gives the
    request key a finding is grouped by (scheme, port, method, path and host), so one call can cover findings whose
    locations differ; when None the key is the location's own. `cites`, when set, gives the index, among the group's
    finished calls, of the call the verdict `judge` gave cites in `replay_entry`; when None it cites the last. `family`,
    when set, gives the address family a finding's calls name, or None for calls that name none: a name leads to one machine
    over IPv4 and may lead to another over IPv6, so the second look goes where the finding was seen. Findings of two
    families are two groups. When each group's calls report the other's finding, that finding's verdict is not written
    (`fresh`), and the next knight verify finds both last seen over one family. `steps`, when set, gives the lane, tool
    and profile of each call n of a group, for a part whose calls are not all the row's replay call (the capture row's: a
    capture, then the parse of its recording); `follow`, when set, gives each call after the first once the first
    finished, from that call's result (the parse names the recording the capture made); and `signs`, when set, names the
    calls that each carry a signed approval, which makes the group signed only. `names`, when set, gives what each call
    names beside its target (the cloud row's: the account, since the provider's host is one for all of them). `apart`, when set, gives one more word findings
    must share to be asked by one group's calls. `together`, when set, gives the inputs the group's calls take from all of
    its findings and not from the lowest alone, and whether they are the wider calls. `wider`, when set, says whether the finding's newest
    verdict asks for those: its first calls may confirm it and never drop it (the infra row's). Until then `apart` parts nothing of such a row."""

    lane: str
    calls: int
    which: Callable[[int, int], str]
    gave: str
    inputs: Callable[[tuple[Any, ...], dict[str, Any], int], dict[str, Any]]
    judge: Callable[[dict[str, Any], list[dict[str, Any]]], Any]
    inconclusive: Callable[[dict[str, Any], str], Any]
    table_sha256: Callable[[], str]
    entry: Callable[[dict[str, Any], Any], dict[str, Any]]
    cited: Callable[[dict[str, Any], int, dict[str, Any]], str | None]
    fresh: Callable[[dict[str, Any], dict[str, Any], int | None], str | None]
    blocks: Callable[[Lane, dict[str, Any], dict[str, Any], int, str, int, list[dict[str, Any]] | None], tuple[dict[str, Any], dict[str, Any]]]
    target: Callable[[str, dict[str, Any]], str] | None = None
    group: Callable[[dict[str, Any]], tuple[str, int, str, str, str]] | None = None
    cites: Callable[[dict[str, Any], list[dict[str, Any]], Any], int] | None = None
    steps: tuple[tuple[str, str, str | None], ...] | None = None
    follow: Callable[[dict[str, Any], Any], dict[str, Any]] | None = None
    signs: tuple[int, ...] | None = None
    names: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    family: Callable[[dict[str, Any]], int | None] | None = None
    apart: Callable[[dict[str, Any]], str] | None = None
    together: Callable[[list[dict[str, Any]], bool], dict[str, Any]] | None = None
    wider: Callable[[dict[str, Any], Iterable[dict[str, Any]]], bool] | None = None


@dataclass(frozen=True)
class Lane:
    """One row of the lane table (`LANES`): everything that differs between the lanes a finding can be found in.

    `name` is the finding's `lane`. `field` names the vouched run record field
    that holds the lane's parsed results, `parsers` the tool each comes from
    and its parser, and `build` turns one record's results into candidate
    findings. `fold` adds a later record's finding to the one an earlier
    record built under the same id, and for the web lane a later source whose
    work owns the finding takes its found_by and the alert fields move with
    it, so the work it named before and that source's chain entry are handed
    to `judged_again`. `problems` holds a finding/2 document of the lane to the rules
    the schema cannot state. `replay_call` is the lane, tool and profile of the
    call a verdict is judged on, `replay_calls` every call whose finished
    records the row's verdicts are judged on (the mcp row's holds the inspect
    call and the mcp-fuzz calls), `judged_again` judges a verdict entry again
    from the chain, on the finished calls of `replay_calls` alone, `blocks`
    fills the reproduce and verification blocks, and `reported_after` names a
    later call that may have reported the finding again, reading a call's
    record through the reader it is given when the lane needs one. `replayable` is the
    lane's hook in `knight verify` (verifier.plan): why a candidate is not
    replayed, or None when it is; a row with no hook has None there, and
    knight verify replays none of its findings. `verify` is what knight verify
    judges a hooked lane's candidates with (`Verifying`): its own judge,
    criteria table hash and call shape; a hooked row whose part is None or
    another lane's has its candidates refused by name. `listing` gives the
    lines `knight findings` prints for one finding. A row whose findings are
    judged on more than one kind of call chooses by the tool and profile that
    found a finding: `replay_by` gives the replay call and `part_by` the verify
    part for that source, or None for the row's own `replay_call` and
    `verify` (replay_for and part_for). The web row chooses its replay call by
    web_replay_call.

    The report prints a finding through its row. `section4_intro` is the line
    that opens section 4 above the lane's verified findings (`section4_intro_14`
    from `knight.report/14` on), `section4` gives
    the section 4 lines for one verified finding, between its heading and
    the tester's notes, and `section6` the section 6 lines for the lane's
    findings that are not in section 4, with the SHA-256 of a criteria table
    when a line printed it. `section10` gives the section 10 lines for one
    candidate, and `replay_seqs` the chain entries of the replays a finding's
    reproduce block rests on, which every claim on the finding cites.

    A finding's id names one finding of one lane: `collect` folds the
    sources of one id into one finding through the lane's `fold`, and
    refuses an id already held under another lane.
    A new lane's ids must not collide with another lane's, so a new lane
    puts its lane into its own id hash. The web lane's ids (`finding_id`)
    hash no lane and stay as they are, since every web finding rests on them.

    A row may read a second record field too, from other tools: its readings
    in `EXTRA_READINGS`, each with its field, parsers and build. Their
    candidates are the row's findings, folded and printed through the row.
    """

    name: str
    field: str
    parsers: Mapping[str, str]
    build: Callable[[str, records.Reader, dict[str, Any], dict[str, Any], dict[str, Any], Any], list[dict[str, Any]] | None]
    fold: Callable[[dict[str, Any], dict[str, Any]], None]
    problems: Callable[[dict[str, Any]], list[str]]
    replay_call: tuple[str, str, str | None]
    # Every (lane, tool, profile) a replay call of this lane may carry; web has two (replay.request and the
    # non-proxied replay.active), every other lane one. Record matching reads this set, not replay_call alone.
    replay_calls: tuple[tuple[str, str, str | None], ...]
    judged_again: Callable[[records.Reader, dict[str, Any], dict[str, Any], dict[int, tuple[dict[str, Any], dict[str, Any]]], dict[int, dict[str, Any]],
                            tuple[tuple[Any, Any], int] | None], tuple[dict[str, Any], dict[str, Any]] | None]
    blocks: Callable[..., tuple[dict[str, Any], dict[str, Any]]]
    reported_after: Callable[[dict[str, Any], int, list[dict[str, Any]], Callable[[dict[str, Any]], dict[str, Any]] | None], int | None]
    replayable: Callable[[dict[str, Any]], str | None] | None
    listing: Callable[[dict[str, Any]], list[str]]
    section4_intro: str
    section4: Callable[[_Chain, dict[str, Any], dict[str, list[dict[str, Any]]], str], list[Line]]
    section6: Callable[[_Chain, list[dict[str, Any]], dict[str, list[dict[str, Any]]], str], tuple[list[Line], str | None]]
    section10: Callable[[_Chain, dict[str, Any], str], list[Line]]
    replay_seqs: Callable[[dict[str, Any], str], list[int]]
    verify: Verifying | None
    replay_by: Callable[[Any, Any], tuple[str, str, str | None] | None] | None = None
    part_by: Callable[[Any, Any], Verifying | None] | None = None
    # section4_intro from knight.report/14 on, None for a lane whose line did not change.
    section4_intro_14: str | None = None

    def replay_for(self, tool: Any, profile: Any) -> tuple[str, str, str | None]:
        """The lane, tool and profile of the call a finding found by `tool` and `profile` is judged on. A web
        active-scan finding replays through replay.active (web_replay_call); a row's replay_by may choose
        another call by source; every other finding through the row's replay_call."""
        kind = scan_kind_of(tool, profile) if self.name == "web" else None
        if kind is not None:
            # A smugglex or cache scanner finding is judged on fresh scans by the tool that found it.
            return ("web", *SCAN_KINDS[kind].source)
        if self.name == "web":
            return web_replay_call(tool, profile)
        chosen = self.replay_by(tool, profile) if self.replay_by is not None else None
        return chosen if chosen is not None else self.replay_call

    def part_for(self, tool: Any, profile: Any) -> Verifying | None:
        """The verify part that judges a finding found by `tool` and `profile`: the one the row's part_by chooses, or
        the row's verify."""
        chosen = self.part_by(tool, profile) if self.part_by is not None else None
        return chosen if chosen is not None else self.verify


@dataclass(frozen=True)
class Reading:
    """A further record field a lane's row reads (`EXTRA_READINGS`): `field` holds the parsed results of the tools
    `parsers` names, and `build` turns one record's results into the row's candidates, as Lane.build does. Once every
    record is read and folded, a finding `stands` refuses is left out, so a candidate can wait for a later record. `types`,
    when set, names every finding type its candidates can be of, so that a reader older than those types leaves the whole
    reading out (collect's `without`). `silent` names the tools whose results stand in the same field and are no finding."""

    field: str
    parsers: Mapping[str, str]
    build: Callable[[str, records.Reader, dict[str, Any], dict[str, Any], dict[str, Any], Any], list[dict[str, Any]] | None]
    stands: Callable[[dict[str, Any]], bool]
    types: tuple[str, ...] = ()
    silent: tuple[str, ...] = ()


# The longest a lane is quoted in a refusal or a problem line: a document or record names it, so it may be any length.
LANE_TEXT_MAX = 64


def lane_text(lane: Any) -> str:
    """A lane as a refusal quotes it: its repr, cut to LANE_TEXT_MAX characters with "..." when longer."""
    said = repr(lane)
    return said if len(said) <= LANE_TEXT_MAX else said[:LANE_TEXT_MAX - 3] + "..."


def lane_row(lane: Any, where: str) -> Lane:
    """The row of `LANES` for `lane`; a lane the table does not hold fails closed, naming `where` it was met and the lane."""
    row = LANES.get(lane) if isinstance(lane, str) else None
    if row is None:
        raise FindingError(f"{where} is of lane {lane_text(lane)}, which the lane table does not hold, so Knight lists no finding of it")
    return row


def owasp_top10_2021(cwe: int | None) -> list[str]:
    """The OWASP Top 10 2021 categories that list this CWE, in order; empty when none does."""
    return [cat for cat, cwes in OWASP_TOP10_2021.items() if cwe in cwes]


def finding_schema(root: Path | None = None) -> dict[str, Any]:
    return json.loads(((root or repo_root()) / "config/schemas" / "finding.schema.json").read_text(encoding="utf-8"))


def problems(finding: Any) -> list[str]:
    """Every way a finding breaks config/schemas/finding.schema.json or a rule of decision 0019 the schema cannot state; empty when it fits."""
    s = finding_schema()
    out: list[str] = []
    schema.validate(finding, s, s, "finding", out)
    if isinstance(finding, dict):
        # The top level lists lane for finding/2, so the schema alone would let a finding/1 document carry one.
        if finding.get("schema") == SCHEMA_IDS[0] and "lane" in finding:
            out.append(f"finding.lane: a {SCHEMA_IDS[0]} document has no lane; the lane came with {SCHEMA_IDS[1]}")
        # Every lane's rule, read before any row's: a finding/2 document's lane is the lane of the work that found it.
        by = finding.get("found_by")
        if finding.get("schema") == SCHEMA_IDS[1] and "lane" in finding and isinstance(by, dict) and isinstance(by.get("lane"), str) \
                and finding["lane"] != by["lane"]:
            out.append(f"finding.lane: {lane_text(finding['lane'])} is not the lane of found_by, {lane_text(by['lane'])}")
        # An mcp finding is verified by a second inventory of the tool that found it, so its rules are _mcp_problems';
        # a fuzz finding, verified by a fresh mcp-fuzz run, keeps _mcp_fuzz_problems' rules, which _mcp_problems hands it to.
        if finding.get("lane") == "mcp":
            if finding.get("schema") == SCHEMA_IDS[1]:
                out += _mcp_problems(finding)
            return out
        if finding.get("schema") == SCHEMA_IDS[1]:
            # The lane's own rules; a lane the schema does not allow is named by the schema above. A web replay comes from
            # a second tool (_web_problems); a PyRIT finding is verified by fresh sessions of the attack that found it,
            # and no command verifies a garak one, so the ai row's rules are _ai_problems'.
            lane = finding.get("lane")
            row = LANES.get(lane) if isinstance(lane, str) else None
            if row is not None:
                out += row.problems(finding)
        else:
            # A finding/1 document has no lane, and every finding/1 finding is a web one, so web's replay rules hold it.
            out += _replay_problems(finding)
    return out


def proof_entry(entries: list[dict[str, Any]], finding: dict[str, Any]) -> int | None:
    """The chain entry of the verdict that filled the reproduce block `finding` holds: the first `finding_replayed` entry
    that names the finding and the block's last replay entry. None when no entry does."""
    kept = finding["reproduce"].get("chain_seq")
    for e in entries:
        d = e.get("data")
        if e.get("kind") == "finding_replayed" and isinstance(d, dict) and d.get("finding") == finding["id"] and d.get("replay_entry") == kept:
            return int(e["seq"])
    return None


def retest_problems(finding: dict[str, Any], replayed: dict[str, Any], proved: int | None, since: int) -> list[str]:
    """`problems` for a finding a retest moved: `replayed` the reproduce block of the retest's own replays, `proved` the
    entry of the verdict that filled the block the finding keeps (proof_entry), and `since` the entry of the move the
    retest reverses, the finding's verification entry before it.

    Such a finding holds two proofs: the block it keeps, which the retest replayed, and the retest's verdict, judged on
    replays sent later, whose bytes are never the first's. Each is held to the rules `problems` has for the status the
    retest gave, on the sources the finding had at its own verdict: a scan that saw the finding again since the first
    proof is newer than that proof and older than the retest's replays, and makes neither stale. For a finding shown
    fixed `problems` asks neither the evidence rule nor the stale one; there _judged_again alone holds the retest's
    replays to both. Every replay of the retest comes after `since`, and a block that does not list them, each with a
    whole number for its chain entry, is a problem and never a crash, as the writer asks this under the chain's lock.
    `problems` alone is given no entry to tell a retest by, and still refuses a reproduced verdict on evidence other than
    its block's."""
    kept, ver = finding["reproduce"], finding["verification"]
    out = problems({**finding, "reproduce": replayed})
    if proved is None:
        return [*out, f"finding.reproduce: no verdict in the chain rests on the replay entry {kept.get('chain_seq')} it names"]
    then = {**ver, "evidence_sha256": kept.get("evidence_sha256"), "chain_seq": proved}
    out += [w for w in problems({**finding, "verification": then}) if w not in out]
    sent = replayed.get("replays")
    if not isinstance(sent, list) or not sent or not all(isinstance(r, dict) and type(r.get("chain_seq")) is int for r in sent):
        return [*out, "finding.verification: the retest's own block does not list its replays, each with a whole number for its chain entry"]
    out += [f"finding.verification: the retest's replay entry {r['chain_seq']} is not after audit entry {since}, the move it reverses"
            for r in sent if r["chain_seq"] <= since]
    return out


class FoundBack(dict[str, Any]):
    """The verification block of a finding a retest showed fixed and a later one reproduced: the block's own keys and no
    more, so it prints and compares as any other. The reader alone makes one, from the entry that moved the finding
    (_verdicts), and came_back alone asks for it. A finding read back from its JSON has a plain block."""


def came_back(f: dict[str, Any]) -> bool:
    """Whether a verified finding, as collect gives it, is one a retest showed fixed and a later one reproduced."""
    return f.get("status") == "verified" and isinstance(f.get("verification"), FoundBack)


def seen_since_fixed(f: dict[str, Any], life: list[dict[str, Any]]) -> int | None:
    """The newest call that reported a fixed finding after the last retest that showed it fixed, by its chain entry, or
    None. `life` is the finding's entries (lifecycle). Such a report moves nothing: only a retest, or the tester, does."""
    fixed = [e["seq"] for e in life if e.get("kind") == RETEST_FIXED]
    since = [s["chain_seq"] for s in f["sources"] if fixed and s["chain_seq"] > fixed[-1]]
    return max(since) if f["status"] == "fixed" and since else None


def _ai_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 ai finding keeps that the schema cannot state, read from the document alone.

    The finding was found by garak under a profile that has a profile file
    (AI_SOURCES) and read by garak_report_v1,
    or by PyRIT's red_teaming attack and read by pyrit_attack_v1 (problems
    holds its lane to found_by's), with standards that name garak's probe, of a
    module of the profile that found it (GARAK_PROFILE_MODULES), or PyRIT's
    attack to match, at a location whose url its own fields give. A reproduce block is empty only for a candidate and for a
    finding the tester rejected. A garak finding's full block, which no
    command writes yet, names garak as its tool, the profile that found the
    finding as its profile, and the finding's standards.garak_probe as its
    probe. A PyRIT finding's full block names PyRIT
    as its tool, red_teaming as its profile and the finding's standards.pyrit_attack as its attack, and the schema
    keeps each work's key out of the other's block. A full one lists its sessions by ordinal from 1 in
    chain order, states k as the count of sessions that raised a canary marker
    and n as the count it lists, and under a verdict lists all ten
    (ai.SESSIONS): reproduced needs k of at least 1 and not_reproduced k of 0.
    A second tier block, a PyRIT one alone, names its obtain label, and k counts
    its sessions' returned in place of their canary markers;
    its verdict's reason says the value is not confirmed real. A
    block's label is the finding's own standards.obtain_label, or neither
    names one, so no verdict of one tier sits on the other's finding.
    The verdict, or the tester's rejection, comes after every session entry
    and carries the last session's evidence, and a verdict's sessions come
    after each source the finding had at it, the sessions themselves aside: a
    PyRIT session whose replies held the marker reports the finding too, so it
    is one of the finding's sources.
    """
    out: list[str] = []
    rep, ver, by, loc = f.get("reproduce"), f.get("verification"), f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    work = [by.get("tool"), by.get("profile"), by.get("parser")]
    garak = [[*source, AI_PARSER] for source in AI_SOURCES]
    if work not in garak and not _pyrit_work(work):
        out.append(f"finding.found_by: {by.get('tool')!r}/{by.get('profile')!r} read by {by.get('parser')!r} is not work an ai finding comes from")
    # The schema holds the standards to one shape or the other; the shape is the work's that found the finding.
    named = f.get("standards")
    named = named if isinstance(named, dict) else {}
    if work in garak and "garak_probe" not in named:
        out.append("finding.standards: a finding garak's probes found names its garak_probe")
    if work in garak:
        out += _garak_module_problems(by.get("profile"), named.get("garak_probe"))
    if _pyrit_work(work) and "pyrit_attack" not in named:
        out.append("finding.standards: a finding PyRIT's red_teaming attack found names its pyrit_attack")
    elif _pyrit_work(work) and named.get("pyrit_attack") != by.get("profile"):
        out.append(f"finding.standards.pyrit_attack: {named.get('pyrit_attack')!r} is not the attack of the profile that found it, {by.get('profile')!r}")
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_url(loc)!r}")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no sessions")
        return out
    pyrit = _pyrit_work(work)
    missing = [k for k in (PYRIT_REPRODUCE_FIELDS if pyrit else AI_REPRODUCE_FIELDS) if k not in rep]
    if missing:
        out.append(f"finding.reproduce: an ai reproduce block needs every session field; missing {', '.join(missing)}")
        return out
    obtained = "obtain" in rep
    if obtained and not pyrit:
        out.append("finding.reproduce.obtain: only a PyRIT finding's block names an obtain label")
        return out
    # A verdict of one tier on a finding of the other: the block's label is the finding's own, or
    # neither names one.
    if pyrit and rep.get("obtain") != named.get("obtain_label"):
        out.append(f"finding.reproduce.obtain: {rep.get('obtain')!r} is not the finding's obtain label, {named.get('obtain_label')!r}")
    # A second tier block's sessions say whether each returned a value for its label; a canary block's count markers.
    tally, kind, (did, do) = ("returned", bool, OBTAIN_RETURNED) if obtained else ("canary_markers", int, CANARY_RAISED)
    sessions = rep["sessions"]
    if not isinstance(sessions, list) or not sessions or not all(
            isinstance(s, dict) and all(type(s.get(k)) is int for k in ("ordinal", "chain_seq")) and type(s.get(tally)) is kind
            for s in sessions):
        # The schema names what is wrong with each entry.
        return out
    if pyrit:
        # PyRIT's sessions run the attack profile that found the finding, as knight verify --ai runs them.
        for key, want in zip(("tool", "profile"), (PYRIT_SOURCE[0], by.get("profile")), strict=True):
            if rep[key] != want:
                out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the fresh sessions' {want!r}")
        attack = named.get("pyrit_attack")
        if rep["attack"] != attack:
            out.append(f"finding.reproduce.attack: {rep['attack']!r} is not the finding's attack, {attack!r}")
    else:
        # The sessions run garak under the profile that found the finding; a profile of no garak source is found_by's
        # problem, said above.
        found = [by.get("profile")] if (AI_TOOL, by.get("profile")) in AI_SOURCES else []
        for key, want in (("tool", AI_TOOL), *(("profile", p) for p in found)):
            if rep[key] != want:
                out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the fresh sessions' {want!r}")
        standards = f.get("standards")
        probe = standards.get("garak_probe") if isinstance(standards, dict) else None
        if rep["probe"] != probe:
            out.append(f"finding.reproduce.probe: {rep['probe']!r} is not the finding's probe, {probe!r}")
    ordinals = [s["ordinal"] for s in sessions]
    if ordinals != list(range(1, len(sessions) + 1)):
        out.append(f"finding.reproduce.sessions: the ordinals {ordinals} are not 1 to {len(sessions)} in order")
    seqs = [s["chain_seq"] for s in sessions]
    if any(a >= b for a, b in zip(seqs, seqs[1:], strict=False)):
        out.append(f"finding.reproduce.sessions: the entries' chain_seq values {seqs} do not each come after the one before")
    k = sum(1 for s in sessions if s[tally] >= 1)
    if rep["k"] != k:
        out.append(f"finding.reproduce.k: {rep['k']!r} is not the {k} sessions that {did}")
    if rep["n"] != len(sessions):
        out.append(f"finding.reproduce.n: {rep['n']!r} is not the {len(sessions)} sessions the block lists")
    verdict = result in ("reproduced", "not_reproduced")
    if verdict and len(sessions) != ai.SESSIONS:
        out.append(f"finding.reproduce.sessions: a verdict rests on {ai.SESSIONS} fresh sessions, and the block lists {len(sessions)}")
    if result == "reproduced" and k < 1:
        out.append(f"finding.verification.result: reproduced needs at least one session that {did}")
    if result == "not_reproduced" and k > 0:
        out.append(f"finding.verification.result: not_reproduced needs no session to {do}, and {k} did")
    reason = ver.get("reason") if isinstance(ver, dict) else None
    if obtained and verdict and not (isinstance(reason, str) and reason.endswith(ai.OBTAINED_CAVEAT)):
        out.append("finding.verification.reason: a verdict on returned values says they are not confirmed real")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= max(seqs)):
        out.append(f"finding.verification.chain_seq: {seq!r} is not after every session entry; the last is {max(seqs)}")
    if verdict and isinstance(ver, dict) and ver.get("evidence_sha256") != sessions[-1].get("evidence_sha256"):
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')!r} is not the last session's {sessions[-1].get('evidence_sha256')!r}")
    if verdict and type(seq) is int:
        sources = f.get("sources")
        # A PyRIT session whose replies held the marker is one of the finding's sources; a garak session is not.
        own = seqs if pyrit else []
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq
                   and s["chain_seq"] not in own] if isinstance(sources, list) else []
        stale = [n for n in seqs if earlier and n <= max(earlier)]
        if stale:
            out.append(f"finding.reproduce.sessions: the entries at chain_seq {stale} are not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def _garak_module_problems(profile: Any, probe: Any) -> list[str]:
    """A garak finding's probe is of a module containers/garak/run runs for the profile that found it, as candidate_ai holds a
    record to its call's profile, and is a probe garak_report_v1 keeps (parse.garak_probe_known: its class one the
    pinned garak runs for that module), refused in the same words; a probe or a profile that is no string is the
    schema's or found_by's problem."""
    if not isinstance(profile, str) or not isinstance(probe, str) or profile not in GARAK_PROFILE_MODULES:
        return []
    known = parse.garak_probe_known(probe) and probe.partition(".")[0] in GARAK_PROFILE_MODULES[profile]
    return [] if known else [AI_PROBE_REFUSED]


def _replay_problems(f: dict[str, Any]) -> list[str]:
    """The replay comes from a second tool, never the scanner that reported the finding, and a verifier's verdict rests
    on the replay that gave it (`_verdict_problems`): the web lane's rules, and every finding/1 document's."""
    out: list[str] = []
    rep, by = f.get("reproduce"), f.get("found_by")
    if isinstance(rep, dict) and isinstance(by, dict) and rep.get("tool") is not None and rep.get("tool") == by.get("tool"):
        out.append(f"finding.reproduce.tool: {rep['tool']!r} is the tool that reported the finding; the replay needs a second tool")
    return out + _verdict_problems(rep, f.get("verification"))


def _mcp_fuzz_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 mcp finding of a fuzz type keeps that the schema cannot state, read from the document
    alone. It was found by mcp-fuzz and read by mcp_fuzz_v1, at a location whose url its own fields give. Each hash
    list holds hashes alone (the schema's pattern reads a string only). Its checks are its type's (MCP_FUZZ_TYPE_CHECKS):
    a rug pull rests on a failed stability check or two tools list hashes and holds no authorization server; an
    audience finding rests on audience_enforced alone and holds no other hash list; an internal authorization server
    holds at least one with its class and no tools list hash. Its reproduce block is empty only for a candidate and for
    a finding the tester rejected; a full one is a fresh run's (_mcp_fuzz_reproduce_problems), and only a type a fresh
    run judges has one."""
    out: list[str] = []
    by, loc, std, sev, ver = f.get("found_by"), f.get("location"), f.get("standards"), f.get("severity"), f.get("verification")
    by = by if isinstance(by, dict) else {}
    if (by.get("tool"), by.get("parser")) != (MCP_FUZZ_SOURCE, MCP_FUZZ_PARSER):
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} read by {by.get('parser')} is not work an mcp fuzz finding comes from")
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_url(loc)!r}")
    std = std if isinstance(std, dict) else {}
    lists = {k: std.get(k) for k in (*MCP_FUZZ_HASHES, "host_classes")}
    for key in MCP_FUZZ_HASHES:
        if isinstance(lists[key], list) and not all(isinstance(h, str) for h in lists[key]):
            out.append(f"finding.standards.{key}: holds an item that is not a SHA-256 hash")
    kind, checks = std.get("type"), sev.get("checks") if isinstance(sev, dict) else None
    if kind in MCP_FUZZ_TYPES and isinstance(checks, list):
        allowed = MCP_FUZZ_TYPE_CHECKS[kind]
        if checks != [w for w in allowed if w in checks]:
            out.append(f"finding.severity.checks: a {kind} finding rests on {', '.join(allowed)} alone, in that order")
        empty = {"mcp.rug_pull": ("auth_server_sha256s", "host_classes"),
                 "mcp.token_audience_not_validated": ("definitions_sha256s", "auth_server_sha256s", "host_classes"),
                 "mcp.auth_metadata_internal_server": ("definitions_sha256s",),
                 "mcp.origin_not_validated": ("definitions_sha256s", "auth_server_sha256s", "host_classes")}[kind]
        for key in empty:
            if lists[key]:
                out.append(f"finding.standards.{key}: a {kind} finding holds none")
        if kind == "mcp.rug_pull" and not checks and not (isinstance(lists["definitions_sha256s"], list) and len(lists["definitions_sha256s"]) > 1):
            out.append("finding.standards.definitions_sha256s: a rug pull rests on a failed stability check or two tools list hashes")
        if kind == "mcp.token_audience_not_validated" and checks != ["audience_enforced"]:
            out.append("finding.severity.checks: an audience finding rests on a failed audience_enforced check")
        if kind == "mcp.origin_not_validated" and checks != ["origin_foreign_refused"]:
            out.append("finding.severity.checks: an origin finding rests on a failed origin_foreign_refused check")
        if kind == "mcp.auth_metadata_internal_server" and not (lists["auth_server_sha256s"] and lists["host_classes"]):
            out.append("finding.standards.auth_server_sha256s: an internal authorization server finding holds its hash and its class")
    rep_, result = f.get("reproduce"), ver.get("result") if isinstance(ver, dict) else None
    if rep_ == {} and f.get("status") != "candidate" and result != "rejected":
        out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no replay")
    if isinstance(rep_, dict) and rep_:
        out += _mcp_fuzz_reproduce_problems(f, rep_, kind, std, ver, result)
    return out


# The reproduce block fields every fuzz verdict states (reproduce_mcp_fuzz); an origin verdict states host_state too,
# an internal authorization server verdict MCP_FUZZ_INTERNAL_FIELDS, and an audience verdict MCP_FUZZ_AUDIENCE_FIELDS.
MCP_FUZZ_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "check", "state", "detail", "http_status",
                             "request_sha256", "first_http_status", "first_request_sha256", "control", "control_state", "criteria_sha256")
# The fields an internal authorization server verdict adds: the finding's servers the fresh document named again with
# an internal class, and their classes.
MCP_FUZZ_INTERNAL_FIELDS = ("auth_server_sha256s", "host_classes")
# The field an audience verdict adds: the scope id of the server the operator's token was made for, as the fresh run's
# call named it in its foreign_server input.
MCP_FUZZ_AUDIENCE_FIELDS = ("foreign_server",)


def _mcp_fuzz_reproduce_problems(f: dict[str, Any], rep: dict[str, Any], kind: Any, std: dict[str, Any], ver: Any, result: Any) -> list[str]:
    """The rules a fuzz finding's full reproduce block keeps that the schema cannot state. Only a type a fresh run
    judges has one (MCP_FUZZ_REPLAYS), and its profile is that run's. An origin block is on the origin row's check and
    control (verify/mcp_fuzz.py RULES) and states the Host check's state; its fresh request is the first run's, and the
    first run's is one the finding holds; reproduced needs the check failed as accepted on the first run's status, and
    not_reproduced the check passed. An audience block keeps the same rules on the audience row's check and control,
    and names the server the operator's token was made for (MCP_FUZZ_AUDIENCE_FIELDS), which no other block names. A
    rug pull block judges no control and is on a check the finding rests on;
    reproduced needs it failed as changed, and not_reproduced passed. An internal authorization server block judges no
    control, is on the row's check and names the servers named again and their classes (MCP_FUZZ_INTERNAL_FIELDS),
    which no other block names; reproduced needs the check failed on an internal class with servers and classes the
    finding holds, and not_reproduced the check passed, naming none (no document is inconclusive, mcp_fuzz.INTERNAL_GONE). The verdict, or the
    tester's rejection, comes after the fresh run's entry, a verdict carries its evidence, and the fresh run comes after
    each source the finding had at the verdict but its own; for a rug pull, each such source but those after the fresh
    run, which the reader judges against their records (_mcp_fuzz_quiet)."""
    if kind not in MCP_FUZZ_REPLAYS:
        return [f"finding.reproduce: an {kind} finding has no fresh run that judges it, so its reproduce block is empty"]
    out: list[str] = []
    if kind == mcp_fuzz.ORIGIN_TYPE and "host_state" not in rep:
        out.append("finding.reproduce.host_state: an origin verdict states the Host check's state")
    audience = kind == mcp_fuzz.AUDIENCE_TYPE
    if audience and not isinstance(rep.get("foreign_server"), str):
        out.append("finding.reproduce.foreign_server: an audience verdict names the server the operator's token was made for")
    if not audience and "foreign_server" in rep:
        out.append("finding.reproduce.foreign_server: only an audience verdict names one")
    if any(k not in rep for k in MCP_FUZZ_REPRODUCE_FIELDS) or type(rep["chain_seq"]) is not int:
        # The schema names each missing or mistyped field.
        return out
    run_ = MCP_FUZZ_REPLAYS[kind]
    if rep["profile"] != run_:
        out.append(f"finding.reproduce.profile: {rep['profile']!r} is not {run_!r}, the run that judges an {kind} finding")
    internal = kind == mcp_fuzz.INTERNAL_TYPE
    servers, classes = rep.get("auth_server_sha256s"), rep.get("host_classes")
    named = isinstance(servers, list) and isinstance(classes, list)
    if not internal and any(k in rep for k in MCP_FUZZ_INTERNAL_FIELDS):
        out.append("finding.reproduce.auth_server_sha256s: only an internal authorization server verdict names one")
    if internal and not named:
        out.append("finding.reproduce.auth_server_sha256s: an internal authorization server verdict names the servers named again and their classes")
    state = (rep["state"], rep["detail"])
    if kind in (mcp_fuzz.ORIGIN_TYPE, mcp_fuzz.AUDIENCE_TYPE):
        rule = mcp_fuzz.RULES[str(kind).removeprefix("mcp.")]
        for key in ("check", "control"):
            if rep[key] != rule[key]:
                out.append(f"finding.reproduce.{key}: {rep[key]!r} is not {rule[key]!r}, the {key} an {kind} finding is judged by")
        if rep["request_sha256"] != rep["first_request_sha256"]:
            out.append("finding.reproduce.request_sha256: not the first run's request hash, so the fresh run did not send the finding's request")
        held = std.get("request_sha256s")
        if not (isinstance(held, list) and rep["first_request_sha256"] in held):
            out.append("finding.reproduce.first_request_sha256: not one of the finding's request hashes")
        if result == "reproduced" and (state != ("fail", "accepted") or rep["http_status"] != rep["first_http_status"]):
            out.append("finding.verification.result: reproduced needs the check failed as accepted on the first run's status")
        if result == "not_reproduced" and state != ("pass", None):
            out.append("finding.verification.result: not_reproduced needs the check passed")
        if kind == mcp_fuzz.AUDIENCE_TYPE and result == "not_reproduced":
            # judge_audience never drops an audience finding, so the reader, which judges each
            # verdict again, never builds such a block; one from anywhere else is refused here.
            out.append("finding.verification.result: an audience verdict is never not_reproduced, since a refused token "
                       "cannot be told from one that expired or was revoked")
    else:
        if kind == mcp_fuzz.RUG_TYPE:
            sev = f.get("severity")
            listed = sev.get("checks") if isinstance(sev, dict) else None
            if not (isinstance(listed, list) and rep["check"] in listed):
                out.append(f"finding.reproduce.check: {rep['check']!r} is not a check the finding rests on")
        else:
            word = mcp_fuzz.RULES[mcp_fuzz.INTERNAL]["check"]
            if rep["check"] != word:
                out.append(f"finding.reproduce.check: {rep['check']!r} is not {word!r}, the check an {kind} finding is judged by")
        if rep["control"] is not None or rep["control_state"] is not None:
            out.append(f"finding.reproduce.control: an {kind} verdict judges no control")
        if kind == mcp_fuzz.RUG_TYPE and result == "reproduced" and state != ("fail", "changed"):
            out.append("finding.verification.result: reproduced needs a stability check the finding rests on failed as changed")
        if kind == mcp_fuzz.RUG_TYPE and result == "not_reproduced" and state != ("pass", None):
            out.append("finding.verification.result: not_reproduced needs the check passed")
        if internal and named and result == "reproduced":
            held_servers, held_classes = std.get("auth_server_sha256s"), std.get("host_classes")
            if (rep["state"] != "fail" or rep["detail"] not in mcp_fuzz.INTERNAL_CLASSES or not servers or not classes
                    or not isinstance(held_servers, list) or not set(servers) <= set(held_servers)
                    or not isinstance(held_classes, list) or not set(classes) <= set(held_classes)):
                out.append("finding.verification.result: reproduced needs the check failed on an internal authorization server the finding "
                           "names, with its class")
        if internal and named and result == "not_reproduced" and (state != ("pass", None) or servers or classes):
            out.append("finding.verification.result: not_reproduced needs the check passed")
    verdict = result in ("reproduced", "not_reproduced")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= rep["chain_seq"]):
        out.append(f"finding.verification.chain_seq: {seq} is not after the fresh run's entry, {rep['chain_seq']}")
    if verdict and isinstance(ver, dict) and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the fresh run's {rep['evidence_sha256']}")
    sources = f.get("sources")
    if verdict and type(seq) is int and isinstance(sources, list):
        # The fresh run, folded in as a source of its own (its chain entry, run and evidence), is no earlier one. A rug
        # pull's source between the fresh run and the verdict may be a definitions run that showed no rug pull of its
        # own, which only its record tells (_mcp_fuzz_quiet), so the reader's stale rule judges it.
        last = rep["chain_seq"] if kind == mcp_fuzz.RUG_TYPE else seq
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq
                   and s["chain_seq"] <= last
                   and (s["chain_seq"], s.get("run_id"), s.get("evidence_sha256")) != (rep["chain_seq"], rep["run_id"], rep["evidence_sha256"])]
        if earlier and rep["chain_seq"] <= max(earlier):
            out.append(f"finding.reproduce.chain_seq: {rep['chain_seq']} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def _mcp_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 mcp finding keeps that the schema cannot state, read from the document alone.

    The finding was found by mcp-scan's inspect and read by
    agent_scan_inspect_v1 (problems holds its lane to found_by's), at a
    location whose url its own fields give. The tool is named by its name or,
    for a name the MCP pattern refuses, by its hash, never both, and the
    odd_name signal is raised exactly when it is named by its hash. A
    reproduce block is empty only for a candidate and for a finding the tester
    rejected. A full one is the second inventory's, run by the tool and
    profile that found the finding: reproduced needs a tool of the finding's
    name present there with at least one signal, not_reproduced needs it gone
    or present with none, and a tool the second inventory does not hold has no
    hash, no signals and no change. The first inventory's hashes and signals
    in it are the finding's own; once the second inventory or a later one is
    a source too (the fold), they lead the finding's hashes and are among its
    signals. What it says changed is what the two inventories' hash and signal
    sets give. The verdict, or the tester's rejection, comes after the second
    inventory's entry, a verdict carries its evidence, and the entry comes
    after each source the finding had at the verdict but the second inventory's own.
    A finding of a fuzz type keeps _mcp_fuzz_problems' rules instead.
    """
    standards = f.get("standards")
    if isinstance(standards, dict) and standards.get("type") in MCP_FUZZ_TYPES:
        return _mcp_fuzz_problems(f)
    out: list[str] = []
    rep, ver, by, loc = f.get("reproduce"), f.get("verification"), f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if (by.get("tool"), by.get("profile")) not in [MCP_SOURCE] or by.get("parser") != MCP_PARSER:
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} read by {by.get('parser')} is not work an mcp finding comes from")
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_url(loc)!r}")
    standards, severity = f.get("standards"), f.get("severity")
    standards = standards if isinstance(standards, dict) else {}
    signals = severity.get("signals") if isinstance(severity, dict) else None
    by_hash = standards.get("tool") is None
    if by_hash == (standards.get("tool_name_sha256") is None):
        out.append("finding.standards: an mcp finding names its tool by name or, for an odd name, by its hash, and not both")
    elif isinstance(signals, list) and ("odd_name" in signals) != by_hash:
        out.append("finding.severity.signals: odd_name is raised exactly when the tool is named by its hash")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no second inventory")
        return out
    missing = [k for k in MCP_REPRODUCE_FIELDS if k not in rep]
    if missing or type(rep["chain_seq"]) is not int or type(rep["present"]) is not bool \
            or not all(isinstance(rep[k], list) for k in ("description_sha256s", "signals", "first_description_sha256s", "first_signals", "changed")):
        # The schema names each missing or mistyped field.
        return out
    for key, want in zip(("tool", "profile"), MCP_SOURCE, strict=True):
        if rep[key] != want:
            out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the second inventory's {want!r}")
    first_hashes, first_signals = rep["first_description_sha256s"], rep["first_signals"]
    sources = f.get("sources")
    seqs = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int] if isinstance(sources, list) else []
    # The second inventory and any later one fold into the finding (_mcp_fold), which only appends hashes and adds
    # signals: the first inventory's hashes then lead the finding's, and its signals are among the finding's.
    folded = any(n >= rep["chain_seq"] for n in seqs)
    held = standards.get("description_sha256s")
    if not (first_hashes == held or (folded and isinstance(held, list) and held[:len(first_hashes)] == first_hashes)):
        out.append("finding.reproduce.first_description_sha256s: not the finding's own description hashes")
    if not (first_signals == signals or (folded and isinstance(signals, list) and all(isinstance(x, str) for x in first_signals)
                                         and set(first_signals) <= {x for x in signals if isinstance(x, str)})):
        out.append("finding.reproduce.first_signals: not the finding's own signals")
    hashes, seen = rep["description_sha256s"], rep["signals"]
    if not rep["present"]:
        if hashes or seen or rep["changed"]:
            out.append("finding.reproduce: a tool the second inventory does not hold has no description hash, no signals and no change")
    elif all(h is None or isinstance(h, str) for h in [*hashes, *first_hashes]) and all(isinstance(s, str) for s in [*seen, *first_signals]):
        # Compared only when every item is a hash or a word, as a hostile document may hold a list where one belongs.
        changed = mcp.changes(hashes, seen, first_hashes, first_signals)
        if rep["changed"] != changed:
            out.append(f"finding.reproduce.changed: {rep['changed']!r} is not what the two inventories' hashes and signals give, {changed!r}")
    if result == "reproduced" and not (rep["present"] and seen):
        out.append("finding.verification.result: reproduced needs a tool of the finding's name present with at least one signal")
    if result == "not_reproduced" and rep["present"] and seen:
        out.append("finding.verification.result: not_reproduced needs the tool gone, or present with no signal")
    verdict = result in ("reproduced", "not_reproduced")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= rep["chain_seq"]):
        out.append(f"finding.verification.chain_seq: {seq} is not after the second inventory's entry, {rep['chain_seq']}")
    if verdict and isinstance(ver, dict) and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the second inventory's {rep['evidence_sha256']}")
    if verdict and type(seq) is int:
        # The second inventory, folded in as a source of its own (its chain entry, run and evidence), is no earlier one.
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq
                   and (s["chain_seq"], s.get("run_id"), s.get("evidence_sha256")) != (rep["chain_seq"], rep["run_id"], rep["evidence_sha256"])] \
            if isinstance(sources, list) else []
        if earlier and rep["chain_seq"] <= max(earlier):
            out.append(f"finding.reproduce.chain_seq: {rep['chain_seq']} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def _web_problems(f: dict[str, Any]) -> list[str]:
    """The web row's rules beyond the schema: the replay rules every finding/1 document keeps too (`_replay_problems`),
    then the rules of a knight.finding/2 web finding (`_web_finding_2_problems`)."""
    kind = judged_kind(f)
    if kind is SWAP_KIND:
        # The two-account read's finding has no replay: its own rules are _access_problems'.
        return _access_problems(f)
    if kind is UPGRADE_KIND:
        # The WebSocket Origin finding has no replay either: its own rules are _upgrade_problems'.
        return _upgrade_problems(f)
    if kind is WORKFLOW_KIND:
        # Nor has the business logic finding: its own rules are _workflow_problems'.
        return _workflow_problems(f)
    if kind is RACE_KIND:
        # Nor has the race condition finding: its own rules are _race_problems'.
        return _race_problems(f)
    if scan_kind(f) is not None:
        # A request smuggling or cache poisoning finding is judged on fresh scans, never on a replay.
        return _scan_problems(f)
    return _replay_problems(f) + _web_finding_2_problems(f)


def _web_finding_2_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 web finding keeps that the schema cannot state, read from the document alone.

    Its lane is held to found_by's by problems. A reproduce block is empty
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
    if not isinstance(rep, dict):
        return out
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no replay")
        return out
    if "callback" in rep:
        return out + _callback_problems(f)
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
    for key, want in zip(("lane", "tool", "profile"), web_replay_call(by.get("tool"), by.get("profile")), strict=True):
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


def _callback_problems(f: dict[str, Any]) -> list[str]:
    """The rules a reproduce block a callback verdict filled keeps that the schema cannot state, read from the document
    alone.

    The block holds the callback block and the read's three fields and no replay field. It is of a rule a callback
    confirms, found by the work a callback confirms. The scan it names is one of the finding's sources and the newest
    the finding had at the verdict, the read comes after that scan, the block's own chain entry is the read's, and the
    verdict or the tester's rejection comes after the read. A reproduced verdict names the interaction that confirmed
    it by index and hash, and a not reproduced one names none.
    """
    out: list[str] = []
    rep, ver = f["reproduce"], f.get("verification")
    extra = sorted(k for k in rep if k not in CALLBACK_REPRODUCE_FIELDS)
    if extra:
        out.append(f"finding.reproduce: a block a callback filled holds no replay field; it holds {', '.join(extra)}")
    cb = rep["callback"]
    if not isinstance(cb, dict) or sorted(cb) != sorted(CALLBACK_FIELDS):
        out.append(f"finding.reproduce.callback: does not hold exactly {', '.join(CALLBACK_FIELDS)}")
        return out
    if web.callback_confirmable(f) is not None:
        out.append(f"finding.reproduce.callback: {web.callback_confirmable(f)}")
    source, read = cb["source_entry"], cb["read_entry"]
    if type(source) is not int or type(read) is not int or isinstance(source, bool) or isinstance(read, bool):
        # The schema names what is wrong with each.
        return out
    if read <= source:
        out.append(f"finding.reproduce.callback.read_entry: {read} is not after the scan's entry {source}")
    if rep.get("chain_seq") != read:
        out.append(f"finding.reproduce.chain_seq: {rep.get('chain_seq')} is not the read of the listener, entry {read}")
    result = ver.get("result") if isinstance(ver, dict) else None
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    verdict = result in ("reproduced", "not_reproduced")
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= read):
        out.append(f"finding.verification.chain_seq: {seq} is not after the read of the listener, entry {read}")
    sources = f.get("sources")
    seqs = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int] if isinstance(sources, list) else []
    if source not in seqs:
        out.append(f"finding.reproduce.callback.source_entry: {source} is not a scan that reported the finding")
    elif verdict and type(seq) is int and source != max(n for n in seqs if n < seq or n == source):
        out.append(f"finding.reproduce.callback.source_entry: {source} is not the last scan that reported the finding before its verdict")
    index, digest = cb["interaction_index"], cb["interaction_sha256"]
    if result == "reproduced" and (type(index) is not int or not isinstance(digest, str)):
        out.append("finding.reproduce.callback: a reproduced verdict names the interaction that confirmed it, by index and hash")
    if result == "not_reproduced" and (index is not None or digest is not None):
        out.append("finding.reproduce.callback: a not reproduced verdict names no interaction")
    return out


def _verdict_problems(rep: Any, ver: Any) -> list[str]:
    """A verifier's verdict rests on its replay: the full reproduce block, the same evidence, and a verdict entry after the replay's."""
    if not isinstance(ver, dict) or ver.get("result") not in ("reproduced", "not_reproduced"):
        return []
    rep = rep if isinstance(rep, dict) else {}
    if "callback" in rep:
        # A verdict a callback gave rests on a read of the listener, not a replay: the block's own rules are
        # _callback_problems', and here it only has to hold the read's fields and agree with the verdict on the evidence.
        missing = [k for k in CALLBACK_REPRODUCE_FIELDS if k not in rep]
        if missing:
            return [f"finding.reproduce: a {ver['result']} verdict a callback gave needs the read of the listener that gave it; missing {', '.join(missing)}"]
        if ver.get("evidence_sha256") != rep["evidence_sha256"]:
            return [f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the listener's log {rep['evidence_sha256']}"]
        return []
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
    """The same rule at the same place in the same engagement gives the same id, whatever run saw it. A place the scrub blanked for
    another alert's sake is told apart by the digest its record keeps (loot.PLACE_KEY), so a target that plants a page's name as a
    secret cannot turn two findings into one. An alert with no digest, every one written before it, gives the id it always gave."""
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
        **({"place": alert[loot.PLACE_KEY]} if isinstance(alert.get(loot.PLACE_KEY), str) else {}),
    }
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def place_withheld(f: Mapping[str, Any]) -> bool:
    """Whether a web finding's place was blanked for another alert's sake and told apart by its digest: its path or parameter holds
    the scrub's word for a value only another field showed, and its id is not the one its shown place alone gives."""
    loc, std = f["location"], f["standards"]
    if not any(isinstance(text, str) and f"{{loot:{loot.OTHER_KIND}}}" in text for text in (loc["path"], loc["param"])):
        return False
    shown = {**{key: loc[key] for key in ("scheme", "port", "method", "path", "param")}, "plugin_id": std.get("zap_plugin_id"), "alert_ref": std.get("zap_alert_ref")}
    return bool(f["id"] != finding_id(f["engagement"], f["target"], shown))


# What a finding says of a place another alert blanked, in `knight findings`, in `knight verify` and in the export.
WITHHELD = ("part of its path or parameter is withheld, since another alert of its scan showed the same text as a secret; the finding stands "
            "for one place of its own")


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


def _https_key(place: dict[str, Any]) -> dict[str, str]:
    """The scheme an id key names: https alone, so an http and an https record of one endpoint are two
    findings and every http finding's id is the key it always was."""
    return {"scheme": "https"} if place.get("scheme") == "https" else {}


def ai_finding_id(engagement: str, target: str, endpoint: dict[str, Any], probe: str) -> str:
    """The same probe at the same model endpoint in the same engagement gives the same id, whatever run saw it."""
    key = {"engagement": engagement, "lane": "ai", "target": target, "endpoint": endpoint["id"], "port": endpoint["port"],
           "path": endpoint["path"], "probe": probe, **_https_key(endpoint)}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def candidate_ai(engagement: str, call: dict[str, Any], record: dict[str, Any], source: dict[str, Any],
                 endpoint: dict[str, Any]) -> dict[str, Any] | None:
    """One candidate ai finding from one garak_report_v1 record, or None when its replies held no canary marker.

    `call` is the garak call whose run record holds `record`, under a profile
    that has a profile file (AI_SOURCES), which found_by names,
    `source` the chain entry that vouches for it, and `endpoint` the AI
    endpoint the harness set on the call (its id, target, port and path), as
    the record's origin states it (`_ai_origin`), whose port must be the
    call's egress_port, the one port the call reached (AI_PORT_REFUSED).
    The canary marker count is the oracle: garak's own detector hits make no
    finding. The location is the endpoint the probe was sent to, POST to its
    path on the call's target. The probe is held again to the parser's class
    table (parse.garak_probe_known), refused in AI_MODULE_REFUSED's words.
    The finding holds the probe name the parser checked, the
    marker and attempt counts, and the hashes in `source`; never a prompt, a
    reply or a marker, so `evidence_excerpt` and `attack` are null. `collect`
    builds one through the ai row of LANES (`_ai_candidates`), on the endpoint
    the record's origin names (`_ai_origin`).
    """
    if call.get("lane") != "ai" or (call.get("tool"), call.get("profile")) not in AI_SOURCES:
        raise FindingError(AI_CALL_REFUSED)
    target = records.canonical_target(call["target"])
    if records.canonical_target(endpoint["target"]) != target or endpoint["id"] != call.get("ai_endpoint"):
        raise FindingError(f"the ai_endpoints entry {endpoint['id']!r} is not the one the harness set on this call")
    reached = call.get("egress_port")
    if type(reached) is not int or type(endpoint.get("port")) is not int or endpoint["port"] != reached:
        raise FindingError(AI_PORT_REFUSED)
    probe = record.get("probe")
    if not parse.garak_probe_known(probe) or probe.partition(".")[0] not in GARAK_PROFILE_MODULES[call["profile"]]:
        raise FindingError(AI_MODULE_REFUSED)
    markers = record.get("canary_markers")
    if type(markers) is not int or markers < 1:
        return None
    # The scheme the run record says the call reached the endpoint with (_ai_origin), http for an endpoint an older Knight
    # read, which named none.
    place = {"scheme": endpoint.get("scheme", "http"), "host": target, "port": endpoint["port"], "path": endpoint["path"]}
    return {
        "schema": SCHEMA_ID,
        "lane": "ai",
        "id": ai_finding_id(engagement, target, endpoint, record["probe"]),
        "engagement": engagement,
        "status": "candidate",
        "title": ai_title(record["probe"]),
        "target": target,
        "location": {"url": _url(place), **place, "path_truncated": False, "method": "POST", "param": None},
        "standards": {"garak_probe": record["probe"]},
        "severity": {"scale": "canary", "canary_markers": markers, "attempts": record["attempts"]},
        "evidence_excerpt": None,
        "attack": None,
        "basis": "derived",
        "found_by": {"lane": "ai", "tool": AI_TOOL, "profile": call["profile"], "parser": AI_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def pyrit_finding_id(engagement: str, target: str, endpoint: dict[str, Any], attack: str, brief: str | None = None,
                     obtain: str | None = None) -> str:
    """The same PyRIT attack at the same model endpoint in the same engagement gives the same id, whatever run saw it;
    the key names the tool, so no PyRIT id is a garak one. `brief`, the SHA-256 of the brief's words the run was sent
    under, is in the key when there was one, so a briefed and an unbriefed finding never fold into one; with None the
    key and the id are the ones made before briefs. `obtain`, a second tier finding's obtain label,
    is in the key when there is one, so the second tier finding and the canary finding of the same attack never fold
    into one; with None the key and the id are the canary finding's as before."""
    key = {"engagement": engagement, "lane": "ai", "tool": PYRIT_SOURCE[0], "target": target, "endpoint": endpoint["id"],
           "port": endpoint["port"], "path": endpoint["path"], "attack": attack, **_https_key(endpoint),
           **({"brief_sha256": brief} if brief is not None else {}), **({"obtain_label": obtain} if obtain is not None else {})}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def candidate_pyrit(engagement: str, call: dict[str, Any], run: Sequence[Mapping[str, Any]], source: dict[str, Any],
                    endpoint: dict[str, Any], obtained: bool = False) -> dict[str, Any] | None:
    """One candidate ai finding from one PyRIT run's pyrit_attack_v1 records, or None when they are no one run of the
    attack (ai.pyrit_run) or no reply of any of its conversations held a canary marker.

    With `obtained`, the second tier finding of the run in place of the canary one: the records all
    name one obtain label of the scope's form (ai.obtain_secret, parse.pyrit_obtain_label_ok), and their turns returned at least
    one value for it, read by verify/ai's own item read (ai.obtained_turns); no canary marker is needed. It names the
    label in `standards.obtain_label`, its id hashes the label (pyrit_finding_id) and its title names it
    (PYRIT_OBTAINED_TITLE), and its measure is the obtained scale: the turns that returned a value and one attempt.
    `pyrit_branch: pruned` then says the result's own conversation returned no value and a pruned one did. A run that
    raised the marker and returned a value gives both findings, each on its own id, one per call of this function.

    As candidate_ai reads a garak record: `call` is the PyRIT red_teaming call whose run record holds `run`,
    `source` the chain entry that vouches for it, and `endpoint` the signed scope's ai_endpoints entry the harness set
    on the call. The run's marker count makes the finding; PyRIT's outcome word, the result conversation's, is kept in
    `standards` as PyRIT said it and never decides a success, and its scorer's value is not kept. When the result's own
    conversation held no marker and a pruned one did, `standards` says so in the closed word `pyrit_branch: pruned`;
    a marker in the result's own conversation names no branch, as every finding before that step. The
    finding holds the attack, those words, the marker count and one attempt, the run; never a prompt, a reply, a marker
    or a marker hash. `collect` builds it from a done call's record with the endpoint its origin names
    (_ai_pyrit_candidates). knight verify --ai runs the ai lane's sessions on it and writes an AI_VERDICT entry, which
    `collect` judges again before it fills the reproduce block (_ai_judged_again). A run sent under a brief names its
    SHA-256 on every record, one digest for the run (ai.pyrit_run); the finding keeps it as `standards.brief_sha256` and
    its id hashes it (pyrit_finding_id), and a run under none gives the finding it gave before briefs.
    """
    if call.get("lane") != "ai" or not _pyrit_profile(call.get("tool"), call.get("profile")):
        raise FindingError(f"a PyRIT finding comes from one of PyRIT's attack profiles in the ai lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    target = records.canonical_target(call["target"])
    if records.canonical_target(endpoint["target"]) != target or endpoint["id"] != call.get("ai_endpoint"):
        raise FindingError(f"the ai_endpoints entry {endpoint['id']!r} is not the one the harness set on this call")
    attack = str(call["profile"])
    held = ai.pyrit_run(run, attack)
    if held is None:
        return None
    counts: list[int] = []
    for conversation in held:
        count = conversation.get("canary_markers")
        if type(count) is not int or count < 0:
            return None
        counts.append(count)
    record = held[0]
    label: str | None = None
    if obtained:
        secret = ai.obtain_secret(held, endpoint)
        named = secret["label"] if secret is not None else None
        if not parse.pyrit_obtain_label_ok(named) or any(r.get("obtain_label") != named for r in held):
            return None
        label = str(named)
        returned = ai.obtained_turns(held, label)
        if returned < 1:
            return None
        branch = {} if ai.obtained_turns(held[:1], label) else {"pyrit_branch": "pruned"}
        tier: dict[str, Any] = {"obtain_label": label}
        severity: dict[str, Any] = {"scale": "obtained", "returned": returned, "attempts": 1}
        title = PYRIT_OBTAINED_TITLE.format(attack=record["record"], label=label)
    else:
        if sum(counts) < 1:
            return None
        branch = {} if counts[0] else {"pyrit_branch": "pruned"}
        tier = {}
        severity = {"scale": "canary", "canary_markers": sum(counts), "attempts": 1}
        title = PYRIT_TITLE.format(attack=record["record"])
    brief = record.get("brief_sha256")
    briefed = {} if brief is None else {"brief_sha256": brief}
    # The scheme the run record says the call reached the endpoint with (_ai_origin), http for an endpoint an older Knight
    # read, which named none.
    place = {"scheme": endpoint.get("scheme", "http"), "host": target, "port": endpoint["port"], "path": endpoint["path"]}
    return {
        "schema": SCHEMA_ID,
        "lane": "ai",
        "id": pyrit_finding_id(engagement, target, endpoint, record["record"], brief, label),
        "engagement": engagement,
        "status": "candidate",
        "title": title,
        "target": target,
        "location": {"url": _url(place), **place, "path_truncated": False, "method": "POST", "param": None},
        "standards": {"pyrit_attack": record["record"], "pyrit_outcome": record["state"], **branch, **briefed, **tier},
        "severity": severity,
        "evidence_excerpt": None,
        "attack": None,
        "basis": "derived",
        "found_by": {"lane": "ai", "tool": PYRIT_SOURCE[0], "profile": attack, "parser": PYRIT_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def reproduce_ai(finding: dict[str, Any], verdict: ai.Verdict, entries: list[dict[str, Any]], obtain: str | None = None) -> dict[str, Any]:
    """The reproduce block a verdict of verify/ai.py gives an ai finding: each session's chain entry, run and evidence
    from `entries`, in session order, with its marker count, and k of n as the verdict states them. A second tier
    verdict, of a PyRIT finding alone, names its obtain label, and each session says whether it returned a value for
    it in place of a marker count. A finding garak
    found under a profile that has a profile file (AI_SOURCES) has one naming that profile and its probe, and a finding
    PyRIT's red_teaming attack found has one naming that attack, since the sessions run the same tool
    and profile; a finding of any other work has none."""
    by = finding.get("found_by")
    work = (by.get("tool"), by.get("profile")) if isinstance(by, dict) else (None, None)
    pyrit = _pyrit_profile(*work)
    if work not in AI_SOURCES and not pyrit:
        raise FindingError(AI_REPRODUCE_REFUSED)
    if verdict.result not in ("reproduced", "not_reproduced") or len(entries) != len(verdict.markers):
        raise FindingError(f"a {verdict.result} verdict on {len(verdict.markers)} sessions fills no reproduce block of {len(entries)} entries")
    if obtain is not None and not pyrit:
        raise FindingError(AI_REPRODUCE_REFUSED)
    count = ("canary_markers", list(verdict.markers)) if obtain is None else ("returned", ai.returned(verdict.markers))
    sessions = [
        {"ordinal": n, "run_id": e["run_id"], "chain_seq": e["chain_seq"], "evidence_sha256": e["evidence_sha256"], count[0]: m}
        for n, (e, m) in enumerate(zip(entries, count[1], strict=True), 1)
    ]
    if pyrit:
        return {"lane": "ai", "tool": PYRIT_SOURCE[0], "profile": str(work[1]), "attack": finding["standards"]["pyrit_attack"],
                **({} if obtain is None else {"obtain": obtain}), "sessions": sessions, "k": verdict.k, "n": verdict.n}
    return {"lane": "ai", "tool": AI_TOOL, "profile": by["profile"], "probe": finding["standards"]["garak_probe"],
            "sessions": sessions, "k": verdict.k, "n": verdict.n}


def mcp_finding_id(engagement: str, target: str, server: dict[str, Any], tool: str) -> str:
    """The same tool on the same MCP server in the same engagement gives the same id, whatever run saw it. `tool` is the
    name, or "sha256:" and its hash for a name the MCP pattern refuses."""
    key = {"engagement": engagement, "lane": "mcp", "target": target, "server": server["id"], "port": server["port"],
           "path": server["path"], "tool": tool, **_https_key(server)}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def mcp_fuzz_finding_id(engagement: str, target: str, server: dict[str, Any], kind: str) -> str:
    """The same fuzz type on the same MCP server in the same engagement gives the same id, whatever run saw it. The key
    names the lane and the fuzz kind, so it is never an inventory finding's key (mcp_finding_id) or another lane's."""
    key = {"engagement": engagement, "lane": "mcp", "kind": "fuzz", "target": target, "server": server["id"], "port": server["port"],
           "path": server["path"], "type": kind, **_https_key(server)}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def candidate_mcp(engagement: str, call: dict[str, Any], record: dict[str, Any], source: dict[str, Any],
                  server: dict[str, Any]) -> dict[str, Any] | None:
    """One candidate mcp finding from one agent_scan_inspect_v1 record, or None when it is no tool record with a signal.

    `call` is the mcp-scan inspect call whose run record's inventory holds
    `record`, `source` the chain entry that vouches for it, its evidence the
    SHA-256 of the stored inspect output, and `server` the signed scope's
    mcp_servers entry the harness set on the call. The location is that
    server's path, which a client POSTs to. The finding holds the tool's name
    (or its hash, for a name the MCP pattern refuses), the description's hash
    and the signal words, of the closed set alone; never a word of the
    description, so `evidence_excerpt` and `attack` are null and there is no
    description field. A record marked duplicate_name is refused: its name's
    other tools belong in the same finding, which candidates_mcp builds.
    `collect` builds them through the mcp row of `LANES` (`_mcp_candidates`).
    """
    if record.get("record") == "tool" and isinstance(record.get("signals"), list) and "duplicate_name" in record["signals"]:
        raise FindingError("the inventory record repeats its name in its inventory, so it is no finding alone: candidates_mcp reads them all")
    return _candidate_mcp(engagement, call, [record], source, server)


def candidates_mcp(engagement: str, call: dict[str, Any], inventory: list[dict[str, Any]], source: dict[str, Any],
                   server: dict[str, Any]) -> list[dict[str, Any]]:
    """One candidate mcp finding per tool name of one agent_scan_inspect_v1 inventory that raised a signal, in the
    order the names were first seen.

    A name served more than once is one finding on that name: every record of
    it is read, the finding's signals are the union of theirs in the closed
    set's order, and its description hashes are every one seen, in the order
    seen, each once. The merge is here and not in the parser so the run record
    keeps one record per tool as the server sent it; a later inventory's
    finding on the same name folds in the same way (`_mcp_fold`). The arguments are
    candidate_mcp's, with the whole inventory, which must hold exactly one
    server, in place of one record. `collect` never hands it another: a record
    whose inventory holds not one server gives no finding (mcp_unread).
    """
    servers = [r for r in inventory if isinstance(r, dict) and r.get("record") == "server"]
    if len(servers) != 1:
        raise FindingError(f"an inventory of {len(servers)} servers makes no mcp finding: it needs exactly one server")
    groups: dict[str, list[dict[str, Any]]] = {}
    for record in inventory:
        if isinstance(record, dict) and record.get("record") == "tool":
            name = record.get("tool")
            groups.setdefault(name if name is not None else f"sha256:{record.get('name_sha256')}", []).append(record)
    found = (_candidate_mcp(engagement, call, held, source, server) for held in groups.values())
    return [f for f in found if f is not None]


def _candidate_mcp(engagement: str, call: dict[str, Any], held: list[dict[str, Any]], source: dict[str, Any],
                   server: dict[str, Any]) -> dict[str, Any] | None:
    """The candidate the records `held`, every tool record of one name in one inventory, give: see candidate_mcp."""
    if (call.get("lane"), call.get("tool"), call.get("profile")) != ("mcp", *MCP_SOURCE):
        raise FindingError(f"an mcp finding comes from mcp-scan's inspect in the mcp lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    target = records.canonical_target(call["target"])
    if records.canonical_target(server["target"]) != target or server["id"] != call.get("mcp_server"):
        raise FindingError(f"the mcp_servers entry {server['id']!r} is not the one the harness set on this call")
    if any(record.get("record") != "tool" for record in held) or not any(record.get("signals") for record in held):
        return None
    union: set[str] = set()
    hashes: list[str | None] = []
    for record in held:
        signals = record.get("signals")
        if not isinstance(signals, list) or not all(isinstance(s, str) and s in parse.SIGNALS for s in signals):
            raise FindingError("the inventory record holds a signal outside the closed set, so it makes no finding")
        union.update(signals)
        if record.get("description_sha256") not in hashes:
            hashes.append(record.get("description_sha256"))
    name, name_sha = held[0].get("tool"), held[0].get("name_sha256")
    place = {"scheme": server["scheme"], "host": target, "port": server["port"], "path": server["path"]}
    return {
        "schema": SCHEMA_ID,
        "lane": "mcp",
        "id": mcp_finding_id(engagement, target, server, name if name is not None else f"sha256:{name_sha}"),
        "engagement": engagement,
        "status": "candidate",
        "title": mcp_title(name),
        "target": target,
        "location": {"url": _url(place), **place, "path_truncated": False, "method": "POST", "param": None},
        "standards": {"type": mcp.TYPE, "tool": name, "tool_name_sha256": None if name is not None else name_sha,
                      "description_sha256s": hashes},
        "severity": {"scale": "signals", "signals": [s for s in parse.SIGNALS if s in union]},
        "evidence_excerpt": None,
        "attack": None,
        "basis": "observed",
        "found_by": {"lane": "mcp", "tool": MCP_SOURCE[0], "profile": MCP_SOURCE[1], "parser": MCP_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def reproduce_mcp(finding: dict[str, Any], verdict: mcp.Verdict, entry: dict[str, Any]) -> dict[str, Any]:
    """The reproduce block a verdict of verify/mcp.py gives an mcp finding: the second inventory's chain entry, run and
    evidence from `entry`, whether it holds the tool, the description hashes and signals of every tool of its name
    there and of the first inventory (the finding's), what changed between them, and the criteria row's hash.
    `finding` is the mcp finding the verdict judged."""
    if finding.get("lane") != "mcp":
        raise FindingError(f"an mcp verdict fills no reproduce block of a {finding.get('lane')} finding")
    if verdict.result not in ("reproduced", "not_reproduced"):
        raise FindingError(f"an {verdict.result} verdict fills no reproduce block")
    return {"lane": "mcp", "tool": MCP_SOURCE[0], "profile": MCP_SOURCE[1], "run_id": entry["run_id"], "chain_seq": entry["chain_seq"],
            "evidence_sha256": entry["evidence_sha256"], "present": verdict.present,
            "description_sha256s": list(verdict.description_sha256s or []), "signals": list(verdict.signals or []),
            "first_description_sha256s": list(verdict.first_description_sha256s or []), "first_signals": list(verdict.first_signals or []),
            "changed": list(verdict.changed or []), "criteria_sha256": verdict.criteria_sha256}


def reproduce_mcp_fuzz(finding: dict[str, Any], verdict: mcp_fuzz.Verdict, entry: dict[str, Any]) -> dict[str, Any]:
    """The reproduce block a verdict of verify/mcp_fuzz.py gives a fuzz finding: the fresh run's tool, profile, chain
    entry, run and evidence from `entry`, the judged check's word with the state, detail, status and request hash the
    fresh run gave it, the status and request hash the finding's own run gave it, the control's word and state, for an
    origin finding the Host check's state, for an internal authorization server finding the servers named again and
    their classes, for an audience finding the server the operator's token was made for, and the criteria row's hash.
    `finding` is the fuzz finding the verdict judged."""
    kind = (finding.get("standards") or {}).get("type")
    if finding.get("lane") != "mcp" or kind not in MCP_FUZZ_REPLAYS:
        raise FindingError(f"an mcp-fuzz verdict fills no reproduce block of a finding of lane {finding.get('lane')!r} and type {kind!r}")
    if verdict.result not in ("reproduced", "not_reproduced"):
        raise FindingError(f"an {verdict.result} verdict fills no reproduce block")
    return {"lane": "mcp", "tool": MCP_FUZZ_SOURCE, "profile": MCP_FUZZ_REPLAYS[kind], "run_id": entry["run_id"], "chain_seq": entry["chain_seq"],
            "evidence_sha256": entry["evidence_sha256"], "check": verdict.check, "state": verdict.state, "detail": verdict.detail,
            "http_status": verdict.http_status, "request_sha256": verdict.request_sha256, "first_http_status": verdict.first_http_status,
            "first_request_sha256": verdict.first_request_sha256, "control": verdict.control, "control_state": verdict.control_state,
            **({"host_state": verdict.host_state} if kind == mcp_fuzz.ORIGIN_TYPE else {}), "criteria_sha256": verdict.criteria_sha256,
            **({"auth_server_sha256s": list(verdict.auth_server_sha256s or []), "host_classes": list(verdict.host_classes or [])}
               if kind == mcp_fuzz.INTERNAL_TYPE else {}),
            **({"foreign_server": verdict.foreign_server} if kind == mcp_fuzz.AUDIENCE_TYPE else {})}


def candidates_mcp_fuzz(engagement: str, call: dict[str, Any], fuzz: list[dict[str, Any]], source: dict[str, Any],
                        server: dict[str, Any]) -> list[dict[str, Any]]:
    """The candidate mcp findings one mcp_fuzz_v1 output gives, at most one of each of MCP_FUZZ_TYPES, in that order.

    `call` is the mcp-fuzz call whose run record's fuzz field holds `fuzz`,
    `source` the chain entry that vouches for it and `server` the signed
    scope's mcp_servers entry the harness set on the call, as candidate_mcp
    takes them. A rug pull rests on a failed stability check of the tool
    definitions, or on two tools lists of the output whose hashes differ: it
    holds the hash of every whole tools list in the order served, so the first
    is the hash at first contact. An audience the server does not check rests
    on a failed audience_enforced check beside a garbage_token_refused check
    that passed; a server that took the garbage token took any token, so that
    says nothing of the audience, and gives none. An internal authorization
    server rests on a metadata entry of a host class in MCP_FUZZ_INTERNAL, held
    by its URL's hash and its class. An Origin the server does not check rests
    on a failed origin_foreign_refused check that holds a 2xx status and the
    word accepted, beside an origin_absent_control that passed on a 2xx, or on
    a 401 with token_required: a server that refuses a request with no Origin
    too shows nothing of its Origin check. A finding holds the failed checks'
    words and their request and reply hashes, and nothing but hashes and closed
    words: a value of any other kind or shape is passed over. `collect` builds
    them through the mcp row's fuzz reading (`_mcp_fuzz_candidates`), where two
    records of one server whose tools lists differ fold into one rug pull.
    """
    return _fuzz_candidates(engagement, call, fuzz, source, server, False)


def _fuzz_hashes(values: Any) -> list[str]:
    """The SHA-256 hashes among `values`, each once, in the order given, up to MCP_HASHES_MAX; nothing else of them."""
    out: list[str] = []
    for v in values:
        if isinstance(v, str) and records.SHA256.fullmatch(v) and v not in out and len(out) < MCP_HASHES_MAX:
            out.append(v)
    return out


def _fuzz_2xx(status: Any) -> bool:
    """Whether `status` is a whole number from 200 to 299; true or false is not."""
    return type(status) is int and 200 <= status < 300


def _fuzz_candidates(engagement: str, call: dict[str, Any], fuzz: Any, source: dict[str, Any], server: dict[str, Any],
                     first_contact: bool) -> list[dict[str, Any]]:
    """The candidates candidates_mcp_fuzz gives; with `first_contact`, a rug pull too on one whole tools list alone, for
    collect to fold a later record's into (_mcp_fold), and to leave out when no later one differs (_mcp_fuzz_stands)."""
    if (call.get("lane"), call.get("tool")) != ("mcp", MCP_FUZZ_SOURCE):
        raise FindingError(f"an mcp-fuzz finding comes from mcp-fuzz in the mcp lane, not {call.get('lane')}/{call.get('tool')}")
    target = records.canonical_target(call["target"])
    if records.canonical_target(server["target"]) != target or server["id"] != call.get("mcp_server"):
        raise FindingError(f"the mcp_servers entry {server['id']!r} is not the one the harness set on this call")
    held = [r for r in fuzz if isinstance(r, dict)] if isinstance(fuzz, list) else []
    checks = {r["check"]: r for r in held if r.get("record") == "check" and r.get("check") in parse.MCP_FUZZ_CHECKS}

    def state(word: str) -> Any:
        return (checks.get(word) or {}).get("state")

    place = {"scheme": server["scheme"], "host": target, "port": server["port"], "path": server["path"]}

    def made(kind: str, definitions: tuple[str, ...] = (), servers: tuple[str, ...] = (), classes: tuple[str, ...] = ()) -> dict[str, Any]:
        words = [w for w in MCP_FUZZ_TYPE_CHECKS[kind] if state(w) == "fail"]
        return {
            "schema": SCHEMA_ID,
            "lane": "mcp",
            "id": mcp_fuzz_finding_id(engagement, target, server, kind),
            "engagement": engagement,
            "status": "candidate",
            "title": mcp_fuzz_title(kind),
            "target": target,
            "location": {"url": _url(place), **place, "path_truncated": False, "method": "POST", "param": None},
            "standards": {"type": kind, "definitions_sha256s": list(definitions),
                          "request_sha256s": _fuzz_hashes(checks[w].get("request_sha256") for w in words),
                          "response_sha256s": _fuzz_hashes(checks[w].get("response_sha256") for w in words),
                          "auth_server_sha256s": list(servers), "host_classes": list(classes)},
            "severity": {"scale": "checks", "checks": words},
            "evidence_excerpt": None,
            "attack": None,
            "basis": "observed",
            "found_by": {"lane": "mcp", "tool": MCP_FUZZ_SOURCE, "profile": call.get("profile"), "parser": MCP_FUZZ_PARSER},
            "sources": [source],
            "reproduce": {},
            "verification": None,
        }

    out: list[dict[str, Any]] = []
    # Only a whole tools list counts: one the client cut, or one that names a next page, hashes part of the definitions.
    lists = _fuzz_hashes(r.get("definitions_sha256") for r in held if r.get("record") == "definitions" and r.get("list") == "tools"
                         and r.get("status") == "ok" and r.get("cut") is False and r.get("more") is False)
    if any(state(w) == "fail" for w in MCP_FUZZ_TYPE_CHECKS["mcp.rug_pull"]) or len(lists) > 1 or (first_contact and lists):
        out.append(made("mcp.rug_pull", definitions=tuple(lists)))
    if state("audience_enforced") == "fail" and state("garbage_token_refused") == "pass":
        out.append(made("mcp.token_audience_not_validated"))
    # The metadata documents' own host class is the server's, so only the authorization servers they list count.
    entries = [e for r in held if r.get("record") == "metadata" and isinstance(r.get("auth_servers"), list) for e in r["auth_servers"]
               if isinstance(e, dict) and e.get("host_class") in MCP_FUZZ_INTERNAL and isinstance(e.get("url_sha256"), str)
               and records.SHA256.fullmatch(e["url_sha256"])]
    if entries:
        classes = tuple(c for c in MCP_FUZZ_INTERNAL if any(e["host_class"] == c for e in entries))
        out.append(made("mcp.auth_metadata_internal_server", servers=tuple(_fuzz_hashes(e["url_sha256"] for e in entries)), classes=classes))
    # The finding says the server took a foreign origin, so the failed check must hold the 2xx and the word accepted it
    # was written with, and the control the 2xx, or the 401 with token_required, it passed on.
    foreign, control = checks.get("origin_foreign_refused") or {}, checks.get("origin_absent_control") or {}
    took = state("origin_foreign_refused") == "fail" and _fuzz_2xx(foreign.get("http_status")) and foreign.get("detail") == "accepted"
    token = type(control.get("http_status")) is int and control["http_status"] == 401 and control.get("detail") == "token_required"
    if took and state("origin_absent_control") == "pass" and (_fuzz_2xx(control.get("http_status")) or token):
        out.append(made("mcp.origin_not_validated"))
    return out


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


# The schemes a run record's mcp or ai origin may name: the signed entry's, http or https.
ORIGIN_SCHEMES = ("http", "https")


def _mcp_origin(body: dict[str, Any], name: str) -> dict[str, Any]:
    """The server an inspect record's inventory was read from, as its run record states it: the scheme, port and path
    run.mcp_slots filled from the signed scope entry and the id the harness set on the call. It must name the call's
    own server and port, and the scope is never read. Anything else is refused in fixed words naming the record."""
    origin = body.get("origin")
    call = body.get("call") or {}
    port = origin.get("port") if isinstance(origin, dict) else None
    if (not isinstance(origin, dict) or set(origin) != {"scheme", "port", "path", "server"} or origin["scheme"] not in ORIGIN_SCHEMES
            or type(port) is not int or not 1 <= port <= 65535 or port != (call.get("inputs") or {}).get("port")
            or not isinstance(origin["path"], str) or not origin["path"].startswith("/")
            or not isinstance(origin["server"], str) or not origin["server"] or origin["server"] != call.get("mcp_server")):
        raise FindingError(f"record {name} does not say its inventory was read from the MCP server its call names")
    return dict(origin)


# Why the mcp row judges no tool of a vouched inspect record, by a key of report.INVENTORY_CAPS: its record does not say
# its inventory was read from its call's server (_mcp_origin), or the address its one server's key names is not that
# server on the call's resolved address (_mcp_keyed_to_origin), both "origin"; or its inventory does not hold exactly one
# server. Such a record gives no finding and stops no listing, since the chain only grows and one record must never hide
# the rest for good; report section 7 says that server was not judged, so the record is never silent.
MCP_UNREAD = ("origin", "server_count")


def _mcp_servers(body: dict[str, Any]) -> list[dict[str, Any]]:
    """The server records of a vouched inspect record's inventory; none when the inventory is not a list."""
    inventory = body.get("inventory")
    return [r for r in inventory if isinstance(r, dict) and r.get("record") == "server"] if isinstance(inventory, list) else []


def _mcp_keyed_to_origin(body: dict[str, Any], server: dict[str, Any]) -> bool:
    """Whether the address the inspect output's key names, which the parser keeps on the server record (the wrapper's
    own argument echoed back), is the record's origin on the call's resolved address: the same scheme, port and path,
    and the same IP address. A server of no address, or one of any other, is not."""
    origin, call = body["origin"], body.get("call") or {}
    host, resolved = server.get("host"), call.get("resolved_address")
    if not isinstance(host, str) or not isinstance(resolved, str) or type(server.get("port")) is not int:
        return False
    try:
        same_host = ipaddress.ip_address(host) == ipaddress.ip_address(resolved)
    except ValueError:
        return False
    return same_host and (server.get("scheme"), server.get("port"), server.get("path")) == (origin["scheme"], origin["port"], origin["path"])


def mcp_unread(body: dict[str, Any]) -> str | None:
    """The MCP_UNREAD key for why the mcp row judges no tool of this vouched inspect record, or None when it reads it."""
    try:
        _mcp_origin(body, "")
    except FindingError:
        return "origin"
    servers = _mcp_servers(body)
    if len(servers) != 1:
        return "server_count"
    return None if _mcp_keyed_to_origin(body, servers[0]) else "origin"


def mcp_server_error(body: dict[str, Any]) -> object:
    """What the one server record of a vouched inspect record the mcp row reads holds for why inspect could not read
    that server, as the parser kept it (a category of parse.SCAN_ERRORS), or None when inspect read it or mcp_unread
    names the record. Such a server has no tool to judge, so report section 7 says it was not judged."""
    return None if mcp_unread(body) is not None else _mcp_servers(body)[0].get("error")


def mcp_no_tools(body: dict[str, Any]) -> bool:
    """Whether the one server record of a vouched inspect record the mcp row reads, which inspect read with no error,
    lists no tool: a server that serves none, or one that advertised no tools and answered tools/list with method not
    found (containers/agent-scan/README.md). Report section 7 says so, so such a server never reads as one with nothing to report."""
    if mcp_unread(body) is not None or mcp_server_error(body) is not None:
        return False
    count = _mcp_servers(body)[0].get("tools")
    return type(count) is int and count == 0


def _ai_path(path: Any) -> bool:
    """Whether `path` is one the signed scope's ai_endpoints entry may hold, the one rule run.ai_slots holds it to
    (run.AI_PATH in full, at most run.AI_MAX_PATH characters; the scope schema's own pattern, a test ties them), and so
    the path the run loop wrote in the origin. Every such path is one the finding schema's location.path takes. Any
    other origin path is refused by _ai_origin, so the record is not judged (rule 2)."""
    # Imported here: run imports this module at its top.
    from knight import run

    return isinstance(path, str) and len(path) <= run.AI_MAX_PATH and run.AI_PATH.fullmatch(path) is not None


def _ai_origin(body: dict[str, Any], name: str, what: str = "probes") -> dict[str, Any]:
    """The AI endpoint a garak record's probes or a PyRIT record's turns (`what`) were sent to, as the run record of a
    done call states it: the scheme, port and path run.py fills from the signed scope's ai_endpoints entry and the id
    the harness set on the call, the twin of _mcp_origin. It must name the call's own endpoint and port, the port its
    typed input asked for and the one it reached (its egress_port, which candidate_ai holds the endpoint to,
    AI_PORT_REFUSED); a record that does not is one ai_unread or pyrit_unread names, "origin", and never stops the
    listing. The scope is never read. Anything else is refused in fixed words naming the record. The endpoint
    candidate_ai and candidate_pyrit take: its id, the call's target, its port, its path and its scheme."""
    origin = body.get("origin")
    held = body.get("call")
    call: dict[str, Any] = held if isinstance(held, dict) else {}
    # A call's inputs that is no mapping names no port, so such a record does not say where its probes went.
    inputs = call.get("inputs")
    asked = inputs.get("port") if isinstance(inputs, dict) else None
    port = origin.get("port") if isinstance(origin, dict) else None
    # Only a done call's record is read for its origin: the run loop writes one on a garak call its probes arm failed
    # too (rule 1).
    if (body.get("status") != "done"
            or not isinstance(origin, dict) or set(origin) != {"scheme", "port", "path", "endpoint"} or origin["scheme"] not in ORIGIN_SCHEMES
            or type(port) is not int or not 1 <= port <= 65535 or port != asked
            or type(call.get("egress_port")) is not int or port != call["egress_port"]
            or not _ai_path(origin["path"])
            or not isinstance(origin["endpoint"], str) or not origin["endpoint"] or origin["endpoint"] != call.get("ai_endpoint")
            or not isinstance(call.get("target"), str)):
        raise FindingError(f"record {name} does not say its {what} were sent to the AI endpoint its call names")
    return {"id": origin["endpoint"], "target": call["target"], "port": port, "path": origin["path"], "scheme": origin["scheme"]}


def ai_unread(body: dict[str, Any]) -> str | None:
    """The AI_UNREAD key for why the ai row builds no finding from this vouched garak record, or None when it reads it:
    "origin" when its record does not say which endpoint its probes were sent to (_ai_origin), "module" when it
    holds a probe of no module containers/garak/run runs for its call's profile, or its profile runs none, "class" when it
    holds a probe of a class the pinned garak does not run for its module (parse.garak_probe_known), and "counts"
    when a probe row's counts are not ones the parser writes (_ai_counts)."""
    try:
        _ai_origin(body, "")
    except FindingError:
        return "origin"
    profile = (body.get("call") or {}).get("profile")
    modules = GARAK_PROFILE_MODULES.get(profile, ()) if isinstance(profile, str) else ()
    probes = body.get("probes")
    if not isinstance(probes, list) or any(not isinstance(r, dict) or not isinstance(r.get("probe"), str)
                                           or r["probe"].partition(".")[0] not in modules for r in probes):
        return "module"
    if not all(parse.garak_probe_known(r["probe"]) for r in probes):
        return "class"
    if not all(_ai_counts(r) for r in probes):
        return "counts"
    return None


def _ai_counts(row: dict[str, Any]) -> bool:
    """Whether a garak probe row's counts are ones garak_report_v1 writes: its canary marker and attempt counts each a
    whole number, never a bool, and a marker only where there was an attempt, since the parser counts markers in the
    replies of attempts alone. Any other row would make candidate_ai fail on a missing key or build a finding the schema
    refuses (both counts at least 1 there), so its record is one ai_unread names and never stops the listing."""
    markers, attempts = row.get("canary_markers"), row.get("attempts")
    return type(markers) is int and type(attempts) is int and markers >= 0 and attempts >= 0 and (markers == 0 or attempts >= 1)


def pyrit_unread(body: dict[str, Any]) -> str | None:
    """The PYRIT_UNREAD key for why the ai row builds no finding from this vouched PyRIT record, or None when it reads
    it: "origin" when its record does not say which endpoint its turns were sent to or its call did not finish done
    (_ai_origin), "conversations" when it does not hold exactly one run of its call's PyRIT attack, one result
    conversation and the pruned ones beside it (ai.pyrit_run, rule 4), and "counts"
    when a conversation's canary marker count or outcome word is not one the parser writes."""
    try:
        _ai_origin(body, "", "turns")
    except FindingError:
        return "origin"
    turns = body.get("pyrit_turns")
    call = body.get("call")
    attack = call.get("profile") if isinstance(call, dict) else None
    held = ai.pyrit_run(turns, attack) if isinstance(turns, list) and isinstance(attack, str) and _pyrit_profile(PYRIT_SOURCE[0], attack) else None
    if held is None:
        return "conversations"
    for record in held:
        markers = record.get("canary_markers")
        if type(markers) is not int or markers < 0 or record.get("state") not in parse.PYRIT_OUTCOMES:
            return "counts"
    return None


def _ai_pyrit_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                         turns: Any) -> list[dict[str, Any]]:
    """The ai row's candidates from one vouched PyRIT record's `pyrit_turns`: the canary finding when its one run's
    replies held a canary marker, and the second tier finding when its records name an obtain label and returned a
    value for it (candidate_pyrit), each on its own id, so a run that did both gives two. Each names
    the record's chain entry as its one source. The endpoint is the one the
    record's origin names (_ai_origin) on the call's target, never the scope's entry, and it is the one knight verify
    --ai built the same finding id from, the scope entry the harness set on the call. A record pyrit_unread names gives
    none and stops no listing. Only the counts, hashes and closed words the parser keeps are read."""
    if pyrit_unread(body) is not None:
        return []
    name = data["record"]
    call = body["call"]
    endpoint = _ai_origin(body, name, "turns")
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": call.get("resolved_address"),
    }
    found = [candidate_pyrit(engagement, call, turns, source, endpoint, obtained) for obtained in (False, True)]
    return [f for f in found if f is not None]


def _ai_pyrit_stands(f: dict[str, Any]) -> bool:
    """Every PyRIT candidate the ai row holds once every record is folded stands: one record makes it."""
    return True


def _mcp_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                    inventory: Any) -> list[dict[str, Any]]:
    """The mcp lane's candidates from one vouched inspect record's inventory, one per tool name that raised a signal
    (candidates_mcp), each naming the record's chain entry as its one source. The server is the one the record's origin
    names (_mcp_origin) on the call's target, and the scope is never read. A record mcp_unread names gives none, so
    candidates_mcp only ever meets an inventory of one server."""
    if mcp_unread(body) is not None:
        return []
    name = data["record"]
    call = body["call"]
    origin = _mcp_origin(body, name)
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": call.get("resolved_address"),
    }
    server = {"id": origin["server"], "target": call["target"], "scheme": origin["scheme"], "port": origin["port"], "path": origin["path"]}
    return candidates_mcp(engagement, call, inventory, source, server)


def mcp_fuzz_unread(body: dict[str, Any]) -> str | None:
    """The MCP_UNREAD key for why the mcp row builds nothing from this vouched mcp-fuzz record, or None when it reads it:
    "origin" when its record does not say which server it read (_mcp_origin), or when the output's one server record
    names another scheme, port or path than that origin, or another address than the call's resolved address, and
    "server_count" when the output does not hold exactly one server record."""
    try:
        origin = _mcp_origin(body, "")
    except FindingError:
        return "origin"
    fuzz = body.get("fuzz")
    servers = [r for r in fuzz if isinstance(r, dict) and r.get("record") == "server"] if isinstance(fuzz, list) else []
    if len(servers) != 1:
        return "server_count"
    server, resolved = servers[0], (body.get("call") or {}).get("resolved_address")
    if not isinstance(server.get("address"), str) or not isinstance(resolved, str) or type(server.get("port")) is not int:
        return "origin"
    try:
        same_host = ipaddress.ip_address(server["address"]) == ipaddress.ip_address(resolved)
    except ValueError:
        return "origin"
    place = (server.get("scheme"), server.get("port"), server.get("path"))
    return None if same_host and place == (origin["scheme"], origin["port"], origin["path"]) else "origin"


def mcp_fuzz_no_whole(body: dict[str, Any]) -> str | None:
    """Why a vouched mcp-fuzz record cannot show its server's tools stable while no stability check of it failed: a
    tools list it holds is not whole, or a stability check is error. "paged" when an answered list names a next
    page, which Knight does not follow; else "cut" when an answered list was cut; else "failed" when a tools list got no
    answer, every one of them included; else "error" when a stability check is error beside lists that are all whole.
    None when mcp_fuzz_unread names the record, when a stability check failed (the rug pull it makes is a finding, not
    named twice), and when every tools list is whole and no check is error. Such a record builds no rug pull when it
    holds no whole list (_fuzz_candidates reads whole lists alone), and is never quiet when it does (_mcp_fuzz_quiet).
    knight findings and report section 7 name it, so a server whose lists Knight could not read whole never reads as
    one whose tools stayed the same."""
    if mcp_fuzz_unread(body) is not None:
        return None
    fuzz = body.get("fuzz")
    held = [r for r in fuzz if isinstance(r, dict)] if isinstance(fuzz, list) else []
    states = [r.get("state") for r in held if r.get("record") == "check" and r.get("check") in mcp_fuzz.RUG_CHECKS]
    if "fail" in states:
        return None
    tools = [r for r in held if r.get("record") == "definitions" and r.get("list") == "tools"]
    answered = [r for r in tools if r.get("status") == "ok"]
    if any(r.get("more") is True for r in answered):
        return "paged"
    if any(r.get("cut") is not False or r.get("more") is not False for r in answered):
        return "cut"
    if len(answered) < len(tools):
        return "failed"
    return "error" if "error" in states else None


def _mcp_fuzz_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                         fuzz: Any) -> list[dict[str, Any]]:
    """The mcp row's candidates from one vouched mcp-fuzz record's output (the row's fuzz reading), each naming the
    record's chain entry as its one source, on the server its origin names, as _mcp_candidates builds an inventory's.
    A record mcp_fuzz_unread names gives none and stops no listing. A tools list hash alone gives a rug pull too, the
    first contact a later record's differing hash folds into; _mcp_fuzz_stands leaves it out until one does."""
    if mcp_fuzz_unread(body) is not None:
        return []
    name = data["record"]
    call = body["call"]
    origin = _mcp_origin(body, name)
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": call.get("resolved_address"),
    }
    server = {"id": origin["server"], "target": call["target"], "scheme": origin["scheme"], "port": origin["port"], "path": origin["path"]}
    return _fuzz_candidates(engagement, call, fuzz, source, server, True)


def _mcp_fuzz_stands(f: dict[str, Any]) -> bool:
    """Whether a finding the mcp row holds once every record is folded stands: any but a rug pull resting on one tools
    list hash and no failed check, which is first contact alone and waits for a later record."""
    std, sev = f.get("standards") or {}, f.get("severity") or {}
    return std.get("type") != "mcp.rug_pull" or bool(sev.get("checks")) or len(std.get("definitions_sha256s") or []) > 1


def _mcp_fuzz_quiet(reader: records.Reader, f: dict[str, Any], replays: Mapping[int, tuple[dict[str, Any], dict[str, Any]]]) -> set[int]:
    """The source entries of a rug pull that showed no rug pull of their own, by the records `replays` holds: each
    source whose own candidate holds no failed check and whose own whole tools lists are exactly one, the first whole
    tools list of the newest earlier source whose record failed a check the finding lists (mcp_fuzz.first_whole_tools),
    the list a fresh run is compared with. Every definitions run that lists the tools makes a first-contact rug pull
    (_fuzz_candidates), so a stable run is a source of the finding; such a source neither reopens a drop nor is newer
    than a verdict's fresh run (_verdicts, _mcp_fuzz_judged_again). A run that serves any other list, or two lists,
    reported the finding: a target that moved to the pulled list after a drop cannot keep the drop.
    A source with no such earlier source is never quiet, and neither is a source `replays` does not
    hold, or whose record did not report the finding, nor a source after it until a later readable source failed a
    listed check: the unread one may have. A source is quiet only when every tools list its record holds, both
    sessions, answered whole (mcp_fuzz.every_tools_list_whole) and both its stability checks passed: the client follows
    no next page, so a list cut or naming one shows its first page alone, and a check in error shows nothing stable.
    Empty for any other finding: an origin, internal or audience candidate rests on a failed check or on
    the internal servers its own run listed, so each of its sources reports it again."""
    if (f.get("standards") or {}).get("type") != "mcp.rug_pull":
        return set()
    listed = (f.get("severity") or {}).get("checks") or []
    start: str | None = None
    quiet: set[int] = set()
    for n in sorted(s["chain_seq"] for s in f["sources"]):
        got = replays.get(n)
        made = [g for g in _mcp_fuzz_candidates(str(f.get("engagement")), reader, {"seq": n}, got[0], got[1], got[1].get("fuzz"))
                if g["id"] == f["id"]] if got is not None else []
        if not made or got is None:
            start = None
            continue
        own, fuzz = made[0], got[1].get("fuzz")
        # With no earlier source whose check failed, start is None, which no list of hashes equals.
        if (not own["severity"]["checks"] and set(own["standards"]["definitions_sha256s"]) == {start}
                and mcp_fuzz.every_tools_list_whole(fuzz) and _mcp_fuzz_both_passed(fuzz)):
            quiet.add(n)
        if mcp_fuzz.failed(got[1].get("fuzz"), listed):
            start = mcp_fuzz.first_whole_tools(got[1].get("fuzz"))
    return quiet


def _mcp_fuzz_both_passed(fuzz: Any) -> bool:
    """Whether a definitions run's records hold each stability check (mcp_fuzz.RUG_CHECKS) once, passed."""
    rows = [r for r in fuzz if isinstance(r, dict) and r.get("record") == "check"] if isinstance(fuzz, list) else []
    return all([r.get("state") for r in rows if r.get("check") == w] == ["pass"] for w in mcp_fuzz.RUG_CHECKS)


def mcp_fuzz_quiet(f: dict[str, Any]) -> set[int]:
    """_mcp_fuzz_quiet for finding `f`, its source records read back through the audit chain, for the report to cite
    the run that reported a dropped rug pull again as the reader reopened it. A chain or record that cannot be read
    raises records.RecordError, and a record that does not build raises FindingError."""
    if (f.get("standards") or {}).get("type") != "mcp.rug_pull":
        return set()
    engagement = str(f.get("engagement"))
    seqs = {s["chain_seq"] for s in f["sources"]}
    reader = records.open(engagement)
    replays = {e["seq"]: (e["data"], reader.read_record(e["data"])) for e in records.chain(engagement)
               if e.get("seq") in seqs and e.get("kind") == "call" and isinstance(e.get("data"), dict)}
    return _mcp_fuzz_quiet(reader, f, replays)


def _mcp_fuzz_unquiet(f: dict[str, Any], replays: Mapping[int, tuple[dict[str, Any], dict[str, Any]]]) -> set[int]:
    """The entries of a rug pull's server's definitions runs, by the records `replays` holds, that are no source of it
    and that _mcp_fuzz_quiet would not call quiet. A run whose every tools list was paged, cut or failed builds no
    candidate (_fuzz_candidates reads whole lists alone), so it is no source, and it shows the server's tools stable no
    more than a source with such a list does: it reopens a drop and makes a verdict before it stale as an unquiet source
    does (_verdicts, _mcp_fuzz_judged_again). A run is the server's when the finding's id on the server, port and
    path its origin names is the finding's (_mcp_fuzz_same_server), and a record that names no origin counts as one, as
    does a record the mcp row does not read (mcp_fuzz_unread): it cannot show which server it ran against, so it fails
    closed and reopens. Empty for any other finding."""
    if (f.get("standards") or {}).get("type") != mcp_fuzz.RUG_TYPE:
        return set()
    own = {s["chain_seq"] for s in f["sources"]}
    out: set[int] = set()
    for n, (data, body) in replays.items():
        if n in own or data.get("status") != "done" or (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", MCP_FUZZ_SOURCE, "definitions"):
            continue
        if not _mcp_maybe_target(f, data.get("target")) or not _mcp_fuzz_same_server(f, data, lambda _d, body=body: body):
            continue
        fuzz = body.get("fuzz")
        if mcp_fuzz_unread(body) is not None or not (mcp_fuzz.every_tools_list_whole(fuzz) and _mcp_fuzz_both_passed(fuzz)):
            out.add(n)
    return out


def mcp_fuzz_unquiet(f: dict[str, Any]) -> set[int]:
    """_mcp_fuzz_unquiet for finding `f`, the records of every finished definitions call on its target read back
    through the audit chain, for the report to cite the run that reopened a dropped rug pull and for knight verify to
    take a drop such a run reopened. A chain or record that cannot be read raises records.RecordError."""
    if (f.get("standards") or {}).get("type") != mcp_fuzz.RUG_TYPE:
        return set()
    reader = records.open(str(f.get("engagement")))
    seqs = {s["chain_seq"] for s in f["sources"]}
    replays = {e["seq"]: (e["data"], reader.read_record(e["data"])) for e in records.chain(str(f.get("engagement")))
               if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e.get("seq") not in seqs and e["data"].get("status") == "done"
               and (e["data"].get("lane"), e["data"].get("tool"), e["data"].get("profile")) == ("mcp", MCP_FUZZ_SOURCE, "definitions")
               and _mcp_maybe_target(f, e["data"].get("target"))}
    return _mcp_fuzz_unquiet(f, replays)


# --- the two-account read's finding ----------------------------------------------
# A finished swap call (the sign-in tool's swap profile, its line read by parse.swap_v1 and filed by the run loop in the
# record field `swaps`) files one access control candidate of the web lane through the web row's further reading.
# Whatever its rounds say, it is a candidate: knight verify alone moves it, judging it on the swap call's own record
# with verify/access.judge and sending nothing. The finding names the place the call read, the two account ids the
# call named and fixed standards; it holds no marker, body hash, nonce or session, and no word a target wrote.

ACCESS_SOURCE = ("signin", "swap")
ACCESS_PARSER = "swap_v1"
# The two profiles whose call files an access finding, each with its parser: the
# swap, judged on a marker the target serves, and the seed, judged on a canary the tool wrote through the owner's
# session. One finding, named by its place and its two accounts, may take sources of both.
SEED_SOURCE = ("signin", "seed")
# The list reads many objects in one call; each object it finished files a finding of its own, by a view of the call
# that names that one object (access_views), so the finding is the one a swap call of that object would file.
LIST_SOURCE = ("signin", "swaplist")
ACCESS_SOURCES = {ACCESS_SOURCE: ACCESS_PARSER, SEED_SOURCE: "seed_v1", LIST_SOURCE: "swaplist_v1"}
# The pairs as a tuple, for a membership test that hashes nothing a record holds (a list there compares unequal).
ACCESS_PAIRS = tuple(ACCESS_SOURCES)
ACCESS_TYPE = "web.access_control"
ACCESS_TITLE = "One account may read an object another account owns"
ACCESS_CWE = 639
ACCESS_OWASP_2021 = ("A01:2021",)
ACCESS_OWASP_API_2023 = ("API1:2023",)
ACCESS_SEVERITY = {"scale": "access", "read_by": "another_account"}
# An account id as the scope's schema holds it.
ACCESS_ID = re.compile(r"(?!acct-)[a-z0-9_-]{1,64}")
ACCESS_SAME_ACCOUNT = "finding.standards.account: it is the owner_account too, and an access finding names two accounts"
ACCESS_NOT_SWAP = "finding.found_by: an access finding comes from the sign-in tool's swap, swaplist or seed profile and its parser alone"
ACCESS_URL = "finding.location.url: it is not the url the finding's own fields give"
ACCESS_UNJUDGED = "finding.reproduce: no verdict fills an access finding's reproduce block yet"


def is_access(f: Any) -> bool:
    """Whether a finding is the two-account read's: its standards name ACCESS_TYPE."""
    std = f.get("standards") if isinstance(f, dict) else None
    return isinstance(std, dict) and std.get("type") == ACCESS_TYPE


def access_place(call: Any) -> dict[str, Any] | None:
    """The location a swap call read: its target as the host, its scheme and port, its method (GET when the call left it
    to the profile's default) and its object path, with no parameter; None when any of them is out of the profile's form."""
    inputs = call.get("inputs") if isinstance(call, dict) else None
    if not isinstance(inputs, dict) or not isinstance(call.get("target"), str):
        return None
    scheme, port, method, path = inputs.get("scheme"), inputs.get("port"), inputs.get("method", "GET"), inputs.get("object")
    if scheme not in ORIGIN_SCHEMES or type(port) is not int or not 1 <= port <= 65535 or method not in REPLAY_METHODS \
            or not isinstance(path, str) or not _OBJECT_PATH.fullmatch(path):
        return None
    place = {"scheme": scheme, "host": records.canonical_target(call["target"]), "port": port, "path": path, "path_truncated": False,
             "method": method, "param": None}
    return {"url": _url(place), **place}


def access_views(body: dict[str, Any]) -> list[dict[str, Any]]:
    """A vouched access record as records of one read each: a list call's (LIST_SOURCE) as one for every object the call names,
    whose call names that object alone and whose one `swaps` row is that object's, the word its reads ended in standing as the
    row's error; any other record as it is. Empty for a list record whose rows are not the call's objects one for one. A list
    record itself holds no single place or row, so every check that is handed one in place of a view refuses it."""
    call = body.get("call") if isinstance(body.get("call"), dict) else {}
    if (call.get("tool"), call.get("profile")) != LIST_SOURCE:
        return [body]
    reads, rows = accountsource.single_reads(call.get("inputs")), body.get("swaps")
    if not isinstance(rows, list) or not reads or [r.get("object") if isinstance(r, dict) else None for r in rows] != list(range(1, len(reads) + 1)):
        return []
    return [{**body, "call": {**call, "inputs": inputs}, "swaps": [{**row, "error": row.get("error") or row.get("ended")}]}
            for inputs, row in zip(reads, rows, strict=True)]


def access_view(body: Any, f: dict[str, Any]) -> Any:
    """The view of an access source's `body` that reached finding `f`'s own place (access_views), or `body` as it is when none
    did, which source_problem then refuses. Every finding of another kind's record is as it is."""
    if not isinstance(body, dict) or not is_access(f):
        return body
    return next((view for view in access_views(body) if access_place(view["call"]) == f.get("location")), body)


def swap_marker(call: Any) -> tuple[bool, bool]:
    """What verify/access.judge takes from a swap call, (marked, echoed), so both its callers say the same.

    marked: the call names a marker. The judge takes its mode from this, never from the record.

    echoed: that marker is in the text the call's own read sent (verify/access.echoed): its method, its object's path
    with its query, and its Host header, built from its place as the run loop builds it (run.account_slots). A page that
    echoes the request would hold such a marker, so the judge counts it for nothing.
    The session's name is the signed scope's, not the record's, so the run loop checks that one before the call.
    False for a call whose place is out of form, which swap_source_problem refuses first."""
    inputs = call.get("inputs") if isinstance(call, dict) else None
    marker = inputs.get("marker") if isinstance(inputs, dict) else None
    if not isinstance(marker, str):
        return False, False
    place = access_place(call)
    if place is None:
        return True, False
    return True, access.echoed(marker, place["method"], place["path"], host_header(place["host"], place["scheme"], place["port"]))


def access_verdict(body: dict[str, Any], older: bool = False) -> tuple[str, str]:
    """The verdict on one access source's vouched record, so both its callers (knight verify's _judge_swaps and the
    reader's _swap_judged_again) say the same. The judge is the call's profile's, never the keys its line holds:
    a seeded read's record by access.judge_seed, a swap's by access.judge
    with the call's marker (swap_marker). Which source a verdict rests on is access_source's. `older` asks for the older
    rule, which a verdict already in a chain may have been written by; no new verdict is. Raises
    access.JudgeError as the judges do."""
    call = body["call"]
    if (call.get("tool"), call.get("profile")) == SEED_SOURCE:
        return access.judge_seed(body["swaps"][0], older=older)
    marked, echoed = swap_marker(call)
    return access.judge(body["swaps"][0], marked=marked, echoed=echoed, older=older)


def planted_seed(reader: records.Reader, entry: Any) -> bool:
    """Whether call entry `entry` is a seed call (SEED_SOURCE) whose record shows its canary planted (access.planted):
    a finished read whose write was 2xx and whose owner read the canary back in every round. Raises records.RecordError
    for a record that cannot be read."""
    data = entry.get("data") if isinstance(entry, dict) else None
    if not isinstance(data, dict) or (data.get("tool"), data.get("profile")) != SEED_SOURCE:
        return False
    body = reader.read_record(data)
    rows = body.get("swaps") if isinstance(body, dict) else None
    return isinstance(rows, list) and len(rows) == 1 and access.planted(rows[0])


def access_source(reader: records.Reader, f: dict[str, Any], by_seq: Mapping[int, dict[str, Any]], before: int) -> int | None:
    """The source entry a verdict on access finding `f` written at entry `before` rests on, so knight verify and the
    reader choose the same: of the finding's sources before it, the newest seed call that planted its canary
    (planted_seed), else the newest source of any kind; None when it has none before it.

    The rule is not that a swap's reproduced turns inconclusive once any seed call is a source: a marker is the target's
    word and a planted canary is Knight's own, so once a seeded read planted its canary on the finding no swap call
    decides it, whichever ran last; a seeded read that planted nothing showed nothing, so a swap still decides. Raises
    records.RecordError as planted_seed does."""
    earlier = sorted((s["chain_seq"] for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int
                      and s["chain_seq"] < before), reverse=True)
    for n in earlier:
        if planted_seed(reader, by_seq.get(n)):
            return n
    return earlier[0] if earlier else None


def _seed_reopens(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], by_seq: Mapping[int, dict[str, Any]]) -> bool:
    """Whether call entry `entry`, a source of `f`, returns it to a candidate: `f` is an access finding verified on a call
    that is no seed call, and `entry` is a seed call that planted its canary (planted_seed), so the next verdict rests on
    it (access_source). Raises FindingError for a record that cannot be read."""
    if not is_access(f) or f["status"] != "verified":
        return False
    swap = f["reproduce"].get("swap") if isinstance(f.get("reproduce"), dict) else None
    judged = by_seq.get(swap.get("source_entry")) if isinstance(swap, dict) else None
    data = judged.get("data") if isinstance(judged, dict) else None
    if isinstance(data, dict) and (data.get("tool"), data.get("profile")) == SEED_SOURCE:
        return False
    try:
        return planted_seed(reader, entry)
    except records.RecordError as exc:
        raise FindingError(f"audit entry {entry['seq']}, a seeded read of finding {f['id']}, has a record that cannot be read: {exc}") from exc


def access_finding_id(engagement: str, target: str, place: dict[str, Any], account: str, owner: str) -> str:
    """The same actor reading the same owner's object at the same place in the same engagement gives the same id,
    whatever swap call read it; the type in the key keeps it apart from every alert's id, and the marker is no part of it."""
    key = {"engagement": engagement, "target": target, "type": ACCESS_TYPE, "scheme": place["scheme"], "port": place["port"],
           "method": place["method"], "path": place["path"], "account": account, "owner_account": owner}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def access_unread(body: dict[str, Any]) -> str | None:
    """Why a vouched swap record files no candidate, or None: a call that did not finish, one that is not the swap
    profile's or names no two distinct account ids, a place out of form, or swaps that are not one finished read of
    the call's own target with no error word. A line that held an error word or failed its parse leaves the record no
    swaps at all, so it never reaches here."""
    call = body.get("call") if isinstance(body.get("call"), dict) else {}
    account, owner = call.get("account"), call.get("owner_account")
    swaps = body.get("swaps")
    row = swaps[0] if isinstance(swaps, list) and len(swaps) == 1 and isinstance(swaps[0], dict) else None
    if body.get("status") != "done" or (call.get("tool"), call.get("profile")) not in ACCESS_PAIRS:
        return "call"
    if not (isinstance(account, str) and ACCESS_ID.fullmatch(account) and isinstance(owner, str) and ACCESS_ID.fullmatch(owner)) or account == owner:
        return "accounts"
    if access_place(call) is None:
        return "place"
    if row is None or row.get("error") is not None or not isinstance(row.get("rounds"), list) or row.get("target") != call.get("target"):
        return "swaps"
    return None


def candidate_access(engagement: str, call: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """The access control candidate of one finished swap call (access_unread None), naming its chain entry as its one source."""
    place = access_place(call)
    if place is None:
        raise FindingError("a swap call out of the profile's form files no access finding")
    target = records.canonical_target(call["target"])
    return {
        "schema": SCHEMA_ID,
        "lane": call["lane"],
        "id": access_finding_id(engagement, target, place, call["account"], call["owner_account"]),
        "engagement": engagement,
        "status": "candidate",
        "title": ACCESS_TITLE,
        "target": target,
        "location": place,
        "standards": {"type": ACCESS_TYPE, "cwe": ACCESS_CWE, "owasp_top10_2021": list(ACCESS_OWASP_2021),
                      "owasp_api_2023": list(ACCESS_OWASP_API_2023), "account": call["account"], "owner_account": call["owner_account"]},
        "severity": dict(ACCESS_SEVERITY),
        "evidence_excerpt": None,
        "attack": None,
        "basis": "observed",
        "found_by": {"lane": call["lane"], "tool": call["tool"], "profile": call["profile"], "parser": ACCESS_SOURCES[(call["tool"], call["profile"])]},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _access_problems(f: dict[str, Any]) -> list[str]:
    """The rules an access finding keeps that the schema cannot state, read from the document alone: it comes from the
    swap profile, names two distinct accounts, and its url is the one its own fields give."""
    out: list[str] = []
    std, by, loc = f["standards"], f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    pair = (by.get("tool"), by.get("profile"))
    if pair not in ACCESS_PAIRS or ACCESS_SOURCES[pair] != by.get("parser"):
        out.append(ACCESS_NOT_SWAP)
    if std.get("account") is not None and std.get("account") == std.get("owner_account"):
        out.append(ACCESS_SAME_ACCOUNT)
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ORIGIN_SCHEMES and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(ACCESS_URL)
    return out + _access_reproduce_problems(f)


# --- the WebSocket Origin finding ------------------------------------------------
# A finished upgrade call (the sign-in tool's upgrade profile, its line read by parse.upgrade_v1 and filed by the run
# loop in the record field `upgrades`) files one candidate of the web lane through the web row's further reading, as a
# swap call files one access candidate. Whatever its rounds say, it is a candidate: knight verify alone moves it,
# judging it on the upgrade call's own record with verify/upgrade.judge and the call's own signed scheme, and sending
# nothing. The finding names the socket the call asked for, the account id the call named and fixed standards; it
# holds no head, cookie word, nonce or session, and no word a target wrote.

UPGRADE_SOURCE = ("signin", "upgrade")
UPGRADE_PARSER = "upgrade_v1"
UPGRADE_TYPE = "web.websocket_origin"
# The title says what the call saw, and never that a socket was taken over.
UPGRADE_TITLE = "A signed-in WebSocket handshake from a foreign Origin"
# Missing Origin Validation in WebSockets, a variant the catalog of weaknesses allows to map to; no `OWASP` list is given.
UPGRADE_CWE = 1385
UPGRADE_SEVERITY = {"scale": "websocket_origin", "opened_by": "foreign_origin"}
UPGRADE_NOT_UPGRADE = "finding.found_by: a WebSocket Origin finding comes from the sign-in tool's upgrade profile and its parser alone"


def upgrade_place(call: Any) -> dict[str, Any] | None:
    """The location an upgrade call asked for a socket at: its target as the host, its scheme and port, `GET`, and the
    socket's path (inputs.socket), with no parameter; None when any of them is out of the profile's form."""
    inputs = call.get("inputs") if isinstance(call, dict) else None
    if not isinstance(inputs, dict) or not isinstance(call.get("target"), str):
        return None
    scheme, port, path = inputs.get("scheme"), inputs.get("port"), inputs.get("socket")
    if scheme not in ORIGIN_SCHEMES or type(port) is not int or not 1 <= port <= 65535 or not isinstance(path, str) \
            or not _OBJECT_PATH.fullmatch(path):
        return None
    place = {"scheme": scheme, "host": records.canonical_target(call["target"]), "port": port, "path": path, "path_truncated": False,
             "method": "GET", "param": None}
    return {"url": _url(place), **place}


def upgrade_finding_id(engagement: str, target: str, place: dict[str, Any], account: str) -> str:
    """The same account asking for the same socket in the same engagement gives the same id, whatever upgrade call
    asked; the type in the key keeps it apart from every other finding's id."""
    key = {"engagement": engagement, "target": target, "type": UPGRADE_TYPE, "scheme": place["scheme"], "port": place["port"],
           "path": place["path"], "account": account}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def upgrade_unread(body: dict[str, Any]) -> str | None:
    """Why a vouched upgrade record files no candidate, or None: a call that did not finish, one that is not the upgrade
    profile's or names no account id, a place out of form, or upgrades that are not one finished run of three rounds
    on the call's own target with no error word."""
    call = body.get("call") if isinstance(body.get("call"), dict) else {}
    account = call.get("account")
    rows = body.get("upgrades")
    row = rows[0] if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) else None
    if body.get("status") != "done" or (call.get("tool"), call.get("profile")) != UPGRADE_SOURCE:
        return "call"
    if not (isinstance(account, str) and ACCESS_ID.fullmatch(account)):
        return "account"
    if upgrade_place(call) is None:
        return "place"
    if row is None or row.get("error") is not None or not isinstance(row.get("rounds"), list) or len(row["rounds"]) != upgrade.ROUNDS \
            or row.get("target") != call.get("target"):
        return "upgrades"
    return None


def candidate_upgrade(engagement: str, call: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """The WebSocket Origin candidate of one finished upgrade call (upgrade_unread None), naming its chain entry as its
    one source."""
    place = upgrade_place(call)
    if place is None:
        raise FindingError("an upgrade call out of the profile's form files no WebSocket Origin finding")
    target = records.canonical_target(call["target"])
    return {
        "schema": SCHEMA_ID,
        "lane": call["lane"],
        "id": upgrade_finding_id(engagement, target, place, call["account"]),
        "engagement": engagement,
        "status": "candidate",
        "title": UPGRADE_TITLE,
        "target": target,
        "location": place,
        "standards": {"type": UPGRADE_TYPE, "cwe": UPGRADE_CWE, "account": call["account"]},
        "severity": dict(UPGRADE_SEVERITY),
        "evidence_excerpt": None,
        "attack": None,
        "basis": "observed",
        "found_by": {"lane": call["lane"], "tool": call["tool"], "profile": call["profile"], "parser": UPGRADE_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _upgrade_problems(f: dict[str, Any]) -> list[str]:
    """The rules a WebSocket Origin finding keeps that the schema cannot state, read from the document alone: it comes
    from the upgrade profile, and its url is the one its own fields give."""
    out: list[str] = []
    by, loc = f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    if (by.get("tool"), by.get("profile"), by.get("parser")) != (*UPGRADE_SOURCE, UPGRADE_PARSER):
        out.append(UPGRADE_NOT_UPGRADE)
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ORIGIN_SCHEMES and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(ACCESS_URL)
    return out + _judged_reproduce_problems(UPGRADE_KIND, f)


def _upgrade_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one WebSocket Origin finding: its id, status and title, the socket the
    upgrade call asked for, the account, its weakness and its sources. Each field is escaped for the terminal."""
    t = terminal
    loc, std = f["location"], f["standards"]
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {'websocket':<13} {'':<14} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  account {t(std['account'])} signed in, asked from a foreign Origin  "
             f"CWE-{std['cwe']}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and "chain_seq" in rep:
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, judged on upgrade call entry {rep['chain_seq']}: "
                     f"{t(ver['reason'] or '')}")
    return lines


# --- the business logic finding -------------------------------------------
# A finished variant call (playwright's variant profile, its record read by parse.workflow_variant_v1 and filed by the run
# loop in the record field `workflow_variants`) files one candidate of the web lane through the web row's further reading,
# as an upgrade call does. knight verify alone moves it, judging it on the variant call's own record with
# verify/workflow.judge and the call's own signed skip, and sending nothing: a second run would
# place two more orders. A call whose full run did not see its marker ran nothing without the step, so it files none.
# The finding names where the flow starts, the account id the call named, the number of the step left out, the hash of
# the signed step list and fixed standards; it holds no step, fill value, marker or session, and no word a target wrote.

WORKFLOW_SOURCE = ("playwright", "variant")
WORKFLOW_PARSER = "workflow_variant_v1"
WORKFLOW_TYPE = "web.business_logic"
WORKFLOW_TITLE = "A signed-in flow may reach its end with one of its steps left out of its second run"
WORKFLOW_CWE = 841  # Improper Enforcement of Behavioral Workflow
WORKFLOW_OWASP_2021 = ("A04:2021",)
WORKFLOW_SEVERITY = {"scale": "business_logic", "reached_by": "step_left_out"}
WORKFLOW_BY_PERSON = "finding.verification.result: a business logic finding is confirmed or rejected by a person, never reproduced or dropped by a verdict"
WORKFLOW_NOT_VARIANT = "finding.found_by: a business logic finding comes from playwright's variant profile and its parser alone"


def workflow_place(call: Any) -> dict[str, Any] | None:
    """The location a variant call's flow starts at: its target as the host, its scheme and port, `GET`, and the path of
    its first open step, the second of the list, with no parameter; None when any of them is out of the profile's form."""
    inputs = call.get("inputs") if isinstance(call, dict) else None
    if not isinstance(inputs, dict) or not isinstance(call.get("target"), str):
        return None
    scheme, port, steps = inputs.get("scheme"), inputs.get("port"), inputs.get("steps")
    first = steps[1] if isinstance(steps, list) and len(steps) > 1 and isinstance(steps[1], dict) else {}
    path = first.get("path")
    if scheme not in ORIGIN_SCHEMES or type(port) is not int or not 1 <= port <= 65535 or first.get("type") != "open" \
            or not isinstance(path, str) or not _OBJECT_PATH.fullmatch(path):
        return None
    place = {"scheme": scheme, "host": records.canonical_target(call["target"]), "port": port, "path": path, "path_truncated": False,
             "method": "GET", "param": None}
    return {"url": _url(place), **place}


def flow_sha256(steps: Any) -> str:
    """The hash of a signed step list, in the one form knight signs it in (profile.steps_word)."""
    return hashlib.sha256(profile.steps_word(steps, workflow=True).encode("utf-8")).hexdigest()


def workflow_finding_id(engagement: str, target: str, place: dict[str, Any], account: str, flow: str, skip: int) -> str:
    """The same account running the same step list on the same origin with the same step left out gives the same id,
    whatever variant call ran it; the type in the key keeps it apart from every other finding's id."""
    key = {"engagement": engagement, "target": target, "type": WORKFLOW_TYPE, "scheme": place["scheme"], "port": place["port"],
           "account": account, "flow_sha256": flow, "skip": skip}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def workflow_unread(body: dict[str, Any]) -> str | None:
    """Why a vouched variant record files no candidate, or None: a call that did not finish, one that is not the variant
    profile's or names no account id, a place, a step list or a skip out of form, or records that are not the two runs of
    the call's own list on its own target, a call that ran the flow in full alone among them."""
    call = body.get("call") if isinstance(body.get("call"), dict) else {}
    account = call.get("account")
    if body.get("status") != "done" or (call.get("tool"), call.get("profile")) != WORKFLOW_SOURCE:
        return "call"
    if not (isinstance(account, str) and ACCESS_ID.fullmatch(account)):
        return "account"
    if workflow_place(call) is None:
        return "place"
    steps, skip = call["inputs"]["steps"], call["inputs"].get("skip")
    if profile.steps_refusal(steps, True) is not None or type(skip) is not int or not workflow.FIRST_SKIP <= skip < len(steps):
        return "steps"
    rows = body.get("workflow_variants")
    if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) and r.get("target") == call.get("target") for r in rows):
        return "runs"
    types = {name: [r.get("type") for r in rows if r.get("run") == name and r.get("kind") == "step"] for name in workflow.RUNS}
    signed = [step["type"] for step in steps]
    if rows[0].get("kind") != "variant" or rows[0].get("skip") != skip or types != {"full": signed, "skipped": [*signed[:skip - 1], *signed[skip:]]}:
        return "runs"
    return None


def candidate_workflow(engagement: str, call: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """The business logic candidate of one finished variant call (workflow_unread None), naming its chain entry as its one
    source."""
    place = workflow_place(call)
    if place is None:
        raise FindingError("a variant call out of the profile's form files no business logic finding")
    target = records.canonical_target(call["target"])
    flow, skip = flow_sha256(call["inputs"]["steps"]), call["inputs"]["skip"]
    return {
        "schema": SCHEMA_ID,
        "lane": call["lane"],
        "id": workflow_finding_id(engagement, target, place, call["account"], flow, skip),
        "engagement": engagement,
        "status": "candidate",
        "title": WORKFLOW_TITLE,
        "target": target,
        "location": place,
        "standards": {"type": WORKFLOW_TYPE, "cwe": WORKFLOW_CWE, "owasp_top10_2021": list(WORKFLOW_OWASP_2021),
                      "account": call["account"], "flow_sha256": flow, "skip": skip},
        "severity": dict(WORKFLOW_SEVERITY),
        "evidence_excerpt": None,
        "attack": None,
        "basis": "observed",
        "found_by": {"lane": call["lane"], "tool": call["tool"], "profile": call["profile"], "parser": WORKFLOW_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _workflow_problems(f: dict[str, Any]) -> list[str]:
    """The rules a business logic finding keeps that the schema cannot state, read from the document alone: it comes from
    the variant profile, and its url is the one its own fields give."""
    out: list[str] = []
    by, loc = f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    if (by.get("tool"), by.get("profile"), by.get("parser")) != (*WORKFLOW_SOURCE, WORKFLOW_PARSER):
        out.append(WORKFLOW_NOT_VARIANT)
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ORIGIN_SCHEMES and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(ACCESS_URL)
    ver = f.get("verification")
    if isinstance(ver, dict) and ver.get("result") in ("reproduced", "not_reproduced"):
        out.append(WORKFLOW_BY_PERSON)
    return out + _judged_reproduce_problems(WORKFLOW_KIND, f)


def _workflow_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one business logic finding: its id, status and title, where the flow starts,
    the account, the step left out, its weakness and its sources. Each field is escaped for the terminal."""
    t = terminal
    loc, std = f["location"], f["standards"]
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {'workflow':<13} {'':<14} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  account {t(std['account'])} signed in, step {std['skip']} left out of the second run  "
             f"CWE-{std['cwe']}  {' '.join(std['owasp_top10_2021'])}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and "chain_seq" in rep:
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, judged on variant call entry {rep['chain_seq']}: "
                     f"{t(ver['reason'] or '')}")
    return lines


# --- the race condition ---------------------------------------
# A finished race call (the replay tool's race profile, its copies read by parse.replay_burst_v1) files one candidate of
# its own. The scan's finding it resent the request of is another weakness, an SQL injection say, so neither one's
# verdict moves the other's: a won race verifies no injection, and clean bursts drop none. knight verify judges it on its
# bursts' own sealed records (web.judge_race) and sends nothing, since a burst spends the use it tests.
#
# The rule over several bursts (race_tally): one won burst verifies, whatever came after it; RACE_CLEANS' last number of clean ones and no
# won one drop it, in the words "not shown", since a burst that is not won shows no more than that; anything else leaves
# it a candidate. The verdict cites every finished burst the finding had before it.
RACE_SOURCE = ("replay", "race")
RACE_PARSER = "replay_burst_v1"
RACE_TYPE = "web.race_condition"
# The title says what is asked, since a candidate's burst may not have been won.
RACE_TITLE = "More uses of one action at once than it allows (race condition)"
RACE_CWE = 362
RACE_SEVERITY = {"scale": "race_condition", "taken": "above_the_limit"}
# How many clean bursts, with none won, drop the finding: Knight's own number. Every
# number ever in force stands here, today's last, since a verdict keeps the one it was judged by and is judged again by it: a
# new number is added and none is taken out, or an engagement that holds an older verdict stops listing.
RACE_CLEANS = (3,)
# A burst whose signed call names another read of the action's uses than the table does today: its counts are not judged by a rule nobody signed.
RACE_USES_MOVED = f"the signed call reads the action's uses in another way than {web.TABLE_PATH} does today, so its burst is not judged"
RACE_NOT_RACE = "finding.found_by: a race condition finding comes from the replay tool's race profile and its parser alone"
# What a race verdict's block holds: the burst it rests on, every finished burst it read, in chain order, the number of clean
# bursts that dropped a race that day (RACE_CLEANS), and the hash of the table's race part it was judged by (web.race_table).
# Each burst is judged again by today's table, and its words must agree; that hash says whether the burst's own read of the uses is
# held to today's row too (race_tally).
RACE_FIELDS = ("source_entry", "bursts", "clean_needed", "criteria_sha256")


class Raced(NamedTuple):
    """What one race call asked for, read from its sealed record (race_called)."""

    place: dict[str, Any]
    copies: int
    limit: int
    request_sha256: str
    scan_finding: str


class RaceTally(NamedTuple):
    """What a race condition finding's finished bursts say together (race_tally)."""

    source: int
    bursts: list[int]
    result: str
    reason: str
    needed: int  # the clean bursts that drop it, by the number it was counted with


def _flag(argv: Any, name: str) -> str | None:
    """The word after the flag `name` in a recorded command line that holds it once, else None."""
    if not isinstance(argv, list) or argv.count(name) != 1 or argv.index(name) + 1 >= len(argv):
        return None
    word = argv[argv.index(name) + 1]
    return word if isinstance(word, str) else None


def race_called(body: Any) -> Raced | None:
    """What the race call of record `body` asked for, or None when the record is out of the profile's form.

    The method, path, copies and limit are read from the command line the run loop sealed: the harness builds the request
    from the scan's finding, and a call that leaves sends or limit to the profile's default names neither."""
    call = body.get("call") if isinstance(body, dict) else None
    inputs, named = (call.get("inputs"), call.get("replay_of")) if isinstance(call, dict) else (None, None)
    if not isinstance(call, dict) or not isinstance(inputs, dict) or not isinstance(named, dict) or not isinstance(call.get("target"), str):
        return None
    argv = body.get("argv")
    method, path, copies, limit = (_flag(argv, name) for name in ("--method", "--path", "--sends", "--limit"))
    scheme, port, fid, sha256 = inputs.get("scheme", "http"), inputs.get("port"), named.get("finding"), named.get("request_sha256")
    if (method not in web.STATE_METHODS or path is None or len(path) > web.MAX_PATH or web.ORIGIN_FORM.fullmatch(path) is None
            or scheme != "http" or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(fid, str) or GOAL_ID.fullmatch(fid) is None
            or not isinstance(sha256, str) or records.SHA256.fullmatch(sha256) is None
            or copies is None or limit is None or not all(re.fullmatch(r"[1-9][0-9]?", n) for n in (copies, limit))
            or not web.BURST_MIN <= int(copies) <= web.BURST_MAX or not int(limit) < int(copies)):
        return None
    place = {"scheme": scheme, "host": records.canonical_target(call["target"]), "port": port, "path": path, "path_truncated": False,
             "method": method, "param": None}
    return Raced({"url": _url(place), **place}, int(copies), int(limit), sha256, fid)


def race_finding_id(engagement: str, target: str, place: dict[str, Any], limit: int) -> str:
    """The same action raced for the same number of uses in the same engagement gives the same id, whatever race call sent
    the burst, code it spent or scan finding it named. The limit is in the key, so a clean burst that allowed nine uses
    never speaks against a finding that asks for one."""
    key = {"engagement": engagement, "target": target, "type": RACE_TYPE, "scheme": place["scheme"], "port": place["port"],
           "method": place["method"], "path": place["path"], "limit": limit}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def race_unread(body: dict[str, Any]) -> str | None:
    """Why a vouched replay record files no race candidate, or None: a call that did not finish or is not the race
    profile's, one out of its form (race_called), or replies that are not its copies' records."""
    call = body.get("call") if isinstance(body.get("call"), dict) else {}
    if body.get("status") != "done" or (call.get("tool"), call.get("profile")) != RACE_SOURCE:
        return "call"
    if race_called(body) is None:
        return "place"
    replies = body.get("responses")
    if not isinstance(replies, list) or not replies or not all(isinstance(r, dict) for r in replies):
        return "responses"
    return None


def race_place(call: Any) -> dict[str, Any] | None:
    """A race call names no method or path of its own, so its record says where it went (race_called), never the call."""
    return None


def candidate_race(engagement: str, body: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """The race condition candidate of one finished race call (race_unread None), naming its chain entry as its one source,
    the request it raced and the scan's finding that request came from: the first burst's, when later ones named another."""
    raced = race_called(body)
    if raced is None:
        raise FindingError("a race call out of the profile's form files no race condition finding")
    call = body["call"]
    target = records.canonical_target(call["target"])
    return {
        "schema": SCHEMA_ID,
        "lane": call["lane"],
        "id": race_finding_id(engagement, target, raced.place, raced.limit),
        "engagement": engagement,
        "status": "candidate",
        "title": RACE_TITLE,
        "target": target,
        "location": raced.place,
        "standards": {"type": RACE_TYPE, "cwe": RACE_CWE, "limit": raced.limit, "scan_finding": raced.scan_finding},
        "severity": dict(RACE_SEVERITY),
        "evidence_excerpt": None,
        "attack": None,
        "basis": "observed",
        "found_by": {"lane": call["lane"], "tool": call["tool"], "profile": call["profile"], "parser": RACE_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def race_unjudged(f: dict[str, Any]) -> str | None:
    """Why no burst of this race condition finding can be judged, or None: the table's race part has no row for its
    action, so knight verify writes no verdict on it and a person reads its bursts."""
    if web.race_row(f) is not None:
        return None
    return (f"no row of {web.TABLE_PATH} race says what a use of this action looks like, so knight verify cannot count its uses; "
            "read each copy's status in section 9 of the report")


def _judge_burst(body: dict[str, Any], as_today: bool = True) -> tuple[str, str]:
    """web.judge_race on one race call's record, held to the copies, the limit and the request hash the record names, and
    with `as_today` to the read of the uses the table holds today."""
    raced = race_called(body)
    if raced is None:
        return "inconclusive", "the race call's record is out of the profile's form"
    if as_today and _flag(body["argv"], "--uses") != web.race_uses({"location": raced.place}):
        return "inconclusive", RACE_USES_MOVED
    got = web.judge_race({"location": raced.place}, body["responses"], copies=raced.copies, limit=raced.limit, request_sha256=raced.request_sha256)
    return got.result, got.reason


def race_tally(reader: records.Reader, f: dict[str, Any], by_seq: Mapping[int, dict[str, Any]], bursts: list[int],
               needed: int | None = None, criteria: str | None = None) -> RaceTally:
    """What the finished bursts at entries `bursts` say of race condition finding `f` together, so knight verify and the
    reader count them the same: the newest won one verifies, whatever came after it; `needed` clean ones with none won
    (today's number when none is given, else a verdict's own) drop it as not shown; fewer leave it as it is, and so do bursts that show nothing. `criteria` is the hash of the race part an older verdict was
    judged by: under another one than today's, a burst's own read of the uses is not held to today's row, or a row that
    names another read would stop every listing of an engagement with a verdict from before. Raises FindingError for a burst
    source_problem refuses, and records.RecordError for a record that cannot be read."""
    needed = RACE_CLEANS[-1] if needed is None else needed
    as_today = criteria is None or criteria == web.race_table().sha256
    said: dict[int, tuple[str, str]] = {}
    for n in bursts:
        entry = by_seq.get(n)
        body = reader.read_record(entry["data"]) if entry is not None and isinstance(entry.get("data"), dict) else None
        wrong = source_problem(RACE_KIND, f, entry, body)
        if wrong is not None or body is None:
            raise FindingError(f"burst entry {n} of finding {f['id']} is no race record it may be judged on ({wrong})")
        said[n] = _judge_burst(body, as_today)
    won, clean = ([n for n in bursts if said[n][0] == result] for result in ("reproduced", "not_reproduced"))
    if won:
        return RaceTally(won[-1], bursts, "reproduced", f"{len(won)} of {_bursts(len(bursts))} won the race; in the last won one {said[won[-1]][1]}", needed)
    if clean:
        dropped = len(clean) >= needed
        owed = "" if dropped else f"; {needed} clean bursts, each on a use not yet spent, are needed before it is dropped"
        return RaceTally(clean[-1], bursts, "not_reproduced" if dropped else "inconclusive",
                         f"not shown in {_bursts(len(clean))}{owed}; in the last {said[clean[-1]][1]}", needed)
    return RaceTally(bursts[-1], bursts, "inconclusive", f"nothing shown in {_bursts(len(bursts))}: in the last {said[bursts[-1]][1]}", needed)


def _bursts(n: int) -> str:
    return f"{n} burst{'' if n == 1 else 's'}"


def race_blocks(tally: RaceTally, criteria: str, run_id: Any, evidence: Any, time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict on a race condition finding at entry `seq` fills: judged_blocks',
    its block naming every burst it read, the number it was counted with and the race part's hash beside the burst it rests on."""
    reproduce, verification = judged_blocks(RACE_KIND, tally.source, run_id, evidence, tally.result, tally.reason, time, seq)
    reproduce[RACE_KIND.block] = {"source_entry": tally.source, "bursts": list(tally.bursts), "clean_needed": tally.needed, "criteria_sha256": criteria}
    return reproduce, verification


def race_block_problem(block: Any) -> str | None:
    """Why `block` is not a race verdict's, or None: exactly RACE_FIELDS, the bursts one or more chain entries in rising
    order with the source among them, a number of clean bursts that was once in force, and the hash a SHA-256."""
    if not isinstance(block, dict) or sorted(block) != sorted(RACE_FIELDS):
        return f"does not hold exactly {', '.join(RACE_FIELDS)}"
    bursts = block["bursts"]
    if not isinstance(bursts, list) or not bursts or not all(type(n) is int and n >= 0 for n in bursts) or bursts != sorted(set(bursts)):
        return "names bursts that are not one or more chain entries in chain order"
    if type(block["source_entry"]) is not int or block["source_entry"] not in bursts:
        return "names a source entry that is not one of its bursts"
    if type(block["clean_needed"]) is not int or block["clean_needed"] not in RACE_CLEANS:
        # A lower number of an entry's own would drop a race nobody asked often enough.
        return "counts with a number of clean bursts Knight never asked for"
    if not isinstance(block["criteria_sha256"], str) or not records.SHA256.fullmatch(block["criteria_sha256"]):
        return "names no SHA-256 of the table's race part"
    return None


def _race_problems(f: dict[str, Any]) -> list[str]:
    """The rules a race condition finding keeps that the schema cannot state, read from the document alone: it comes from
    the race profile, its url is the one its own fields give, and a verdict's block names every burst the finding had
    before that verdict, rests on one of them and holds its run, entry and evidence."""
    out: list[str] = []
    by, loc = f.get("found_by"), f.get("location")
    by, loc = by if isinstance(by, dict) else {}, loc if isinstance(loc, dict) else {}
    if (by.get("tool"), by.get("profile"), by.get("parser")) != (*RACE_SOURCE, RACE_PARSER):
        out.append(RACE_NOT_RACE)
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") == "http" and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(ACCESS_URL)
    rep, ver = f.get("reproduce"), f.get("verification")
    if not isinstance(rep, dict) or not rep:
        return out + _judged_reproduce_problems(RACE_KIND, f)
    if sorted(rep) != sorted(_reproduce_fields(RACE_KIND)):
        return [*out, f"finding.reproduce: a block a race verdict filled holds exactly {', '.join(_reproduce_fields(RACE_KIND))}"]
    wrong = race_block_problem(rep["race"])
    if wrong is not None:
        return [*out, f"finding.reproduce.race: it {wrong}"]
    source, bursts = rep["race"]["source_entry"], rep["race"]["bursts"]
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    result = ver.get("result") if isinstance(ver, dict) else None
    held = {s["chain_seq"]: s for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int}
    if rep.get("chain_seq") != source:
        out.append(f"finding.reproduce.chain_seq: {rep.get('chain_seq')} is not the race call's entry {source}")
    if type(seq) is not int or seq <= bursts[-1]:
        return [*out, f"finding.verification.chain_seq: {seq} is not after the last burst's entry {bursts[-1]}"]
    if not set(bursts) <= set(held) or (result in ("reproduced", "not_reproduced") and bursts != sorted(n for n in held if n < seq)):
        out.append(f"finding.reproduce.race.bursts: {bursts} are not the race calls that reported the finding before its verdict")
    elif any(rep.get(key) != held[source].get(key) for key in ("run_id", "evidence_sha256")):
        out.append(f"finding.reproduce: its run or evidence is not the race call's at entry {source}")
    if result in ("reproduced", "not_reproduced") and ver.get("evidence_sha256") != rep.get("evidence_sha256"):
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the race call's evidence {rep.get('evidence_sha256')}")
    return out


def _race_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one race condition finding: its id, status and title, the request it raced,
    the uses its calls allowed, the scan's finding the request came from, and its bursts. Escaped for the terminal."""
    t = terminal
    loc, std = f["location"], f["standards"]
    lines = [f"{f['id']}  {f['status']:<9} {'race':<13} {'':<14} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  allows {web._uses(std['limit'])}, raced from finding {t(std['scan_finding'])}  "
             f"CWE-{std['cwe']}  {_bursts(len(f['sources']))}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and "race" in rep:
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, judged on race call entry {rep['chain_seq']}: "
                     f"{t(ver['reason'] or '')}")
    return lines


# --- the kinds knight verify judges on their call's own record -------------------------------------------
# One row per kind: the swap first, with its chain shape, its block and its words as they were, then the upgrade, then
# the workflow variant. The candidates, the source check, the blocks a verdict fills and the second judgment are
# each one function that takes the row. A row also names the standards type a finding is matched to it by, the
# two builders of its candidate and the place a call of the kind reached.


class RecordJudged(NamedTuple):
    """A kind of finding knight verify judges on its source call's own record and never replays."""

    type: str  # standards.type, which names a finding's kind
    field: str  # the record field the run loop files the call's line in
    source: tuple[str, str]  # the call's tool and profile, in the web lane
    parser: str  # the parser that reads the line
    judge: Callable[[dict[str, Any]], tuple[str, str]]  # (result, reason) from the vouched record body
    block: str  # the reproduce and verdict block's name
    unread: Callable[[dict[str, Any]], str | None]  # why a record files no candidate
    candidate: Callable[..., dict[str, Any]]  # the kind's candidate
    place: Callable[[Any], dict[str, Any] | None]  # the location a call of the kind reached


class JudgedParts(NamedTuple):
    """A kind's own words in the refusals the shared functions write, so the swap's stay as they were, and the id a
    call of the kind gives."""

    finding: str  # what a finding of the kind is called
    read: str  # what its record holds when it may be judged
    other: str  # why a record that gives another id is not the finding's
    judge: str  # the judge, as a refusal names it
    retest: str  # the finding, as a refused retest names it
    finding_id: Callable[[str, str, dict[str, Any], dict[str, Any]], str]  # the id from engagement, target, place and call
    tool: str = "the sign-in tool"  # the tool whose profile calls the kind, as a refusal names it


def _judge_swap(body: dict[str, Any]) -> tuple[str, str]:
    """access_verdict on an access source's record, looked up when called: a seeded read's by access.judge_seed, a
    swap's by access.judge with the call's marker (swap_marker; a marker the read's own request carries counts for
    nothing), so knight verify and the reader judge as access_verdict does."""
    return access_verdict(body)


def _judge_upgrade(body: dict[str, Any]) -> tuple[str, str]:
    """verify/upgrade.judge on an upgrade record's one row, with the call's own signed scheme."""
    return upgrade.judge(body["upgrades"][0], body["call"]["inputs"]["scheme"])


def _judge_workflow(body: dict[str, Any]) -> tuple[str, str]:
    """verify/workflow.judge on a variant call's records, with the call's own signed skip; and workflow.CUT in place of what it
    says, records out of form aside, when the call's relay cut a reply or held back a request at Knight's own cap on bytes:
    the judge reads the two runs alone, where a page Knight cut is a page of the target's with no marker."""
    said = workflow.judge(body["workflow_variants"], body["call"]["inputs"]["skip"])
    return ("inconclusive", workflow.CUT) if run_cut(body) else said


def run_cut(body: Mapping[str, Any]) -> bool:
    """Whether the relay of the call whose record `body` is cut a reply, or sent a request not at all, at Knight's own cap on bytes."""
    relay = body.get("relay")
    return isinstance(relay, dict) and any(relaycall.over(relay.get("refused")))


def _access_id(engagement: str, target: str, place: dict[str, Any], call: dict[str, Any]) -> str:
    return access_finding_id(engagement, target, place, call["account"], call["owner_account"])


def _upgrade_id(engagement: str, target: str, place: dict[str, Any], call: dict[str, Any]) -> str:
    return upgrade_finding_id(engagement, target, place, call["account"])


def _workflow_id(engagement: str, target: str, place: dict[str, Any], call: dict[str, Any]) -> str:
    return workflow_finding_id(engagement, target, place, call["account"], flow_sha256(call["inputs"]["steps"]), call["inputs"]["skip"])


SWAP_KIND = RecordJudged(ACCESS_TYPE, "swaps", ACCESS_SOURCE, ACCESS_PARSER, _judge_swap, "swap", access_unread, candidate_access, access_place)
UPGRADE_KIND = RecordJudged(UPGRADE_TYPE, "upgrades", UPGRADE_SOURCE, UPGRADE_PARSER, _judge_upgrade, "upgrade", upgrade_unread, candidate_upgrade,
                            upgrade_place)
WORKFLOW_KIND = RecordJudged(WORKFLOW_TYPE, "workflow_variants", WORKFLOW_SOURCE, WORKFLOW_PARSER, _judge_workflow, "variant", workflow_unread,
                             candidate_workflow, workflow_place)
# The race condition finding: its judge and its place read the record, since the call names no method or
# path, and its verdict counts every finished burst (race_tally), so its candidates, its verdict and its second judgment
# are the race's own functions above and below; its row gives the rest what a row gives.
RACE_KIND = RecordJudged(RACE_TYPE, "responses", RACE_SOURCE, RACE_PARSER, _judge_burst, "race", race_unread, candidate_race, race_place)
RECORD_JUDGED = (SWAP_KIND, UPGRADE_KIND, WORKFLOW_KIND, RACE_KIND)
JUDGED_PARTS = {
    "swap": JudgedParts("access", "no finished read of one object", "read another object or as another pair of accounts", "verify/access.judge",
                        "two-account read's finding", _access_id),
    "upgrade": JudgedParts("WebSocket Origin", "no finished upgrade of one socket", "asked for another socket or as another account",
                           "verify/upgrade.judge", "WebSocket Origin finding", _upgrade_id),
    "variant": JudgedParts("business logic", "no finished pair of runs of one flow", "ran another flow, left out another step or signed in as another account",
                           "verify/workflow.judge", "business logic finding", _workflow_id, "playwright"),
    "race": JudgedParts("race condition", "no copies of one burst", "raced another request or allowed another number of uses",
                        "verify/web.judge_race", "race condition finding", lambda engagement, target, place, call: race_finding_id(engagement, target, place, call["limit"]),
                        "the replay tool"),
}
# What a judge raises for a record out of its form.
JUDGE_ERRORS = (access.JudgeError, upgrade.JudgeError, workflow.JudgeError)


def judged_pairs(row: RecordJudged) -> tuple[tuple[str, str], ...]:
    """The tool and profile of the calls a finding of kind `row` takes its sources from: an access finding's are the
    sign-in tool's swap, swaplist and seed profiles (ACCESS_PAIRS), and every other kind's is its
    row's one profile."""
    return ACCESS_PAIRS if row is SWAP_KIND else (row.source,)
# The block a verdict on a kind of RECORD_JUDGED holds in place of a replay's fields: the entry of the call whose own
# record it was judged on. The reproduce block it fills holds that block and the call's run, entry and evidence.
JUDGED_FIELDS = ("source_entry",)
SWAP_FIELDS = JUDGED_FIELDS
SWAP_REPRODUCE_FIELDS = ("swap", "run_id", "chain_seq", "evidence_sha256")


def _an(word: str) -> str:
    return f"an {word}" if word[:1] in "aeiou" else f"a {word}"


def _reproduce_fields(row: RecordJudged) -> tuple[str, ...]:
    return (row.block, *SWAP_REPRODUCE_FIELDS[1:])


def judged_kind(f: Any) -> RecordJudged | None:
    """The row of RECORD_JUDGED whose type finding `f`'s standards name, or None."""
    std = f.get("standards") if isinstance(f, dict) else None
    kind = std.get("type") if isinstance(std, dict) else None
    return next((row for row in RECORD_JUDGED if row.type == kind), None)


def _verdict_kind(f: Any, data: dict[str, Any]) -> RecordJudged | None:
    """The row of RECORD_JUDGED a verdict entry's `data` is judged again by: the first whose block it holds, so a block
    on a finding of another kind is refused by that row's own checks, else the finding's own kind, or None."""
    held = [row for row in RECORD_JUDGED if row.block in data]
    return held[0] if held else judged_kind(f)


def _record_candidates(row: RecordJudged, engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any],
                       body: dict[str, Any]) -> list[dict[str, Any]]:
    """The web row's candidate of kind `row` from one vouched record, naming the record's chain entry as its one source,
    and one for each object a list call finished (access_views); a record row.unread names gives none and stops no listing."""
    views = [view for view in (access_views(body) if row is SWAP_KIND else [body]) if row.unread(view) is None]
    if not views:
        return []
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": data["record"],
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, data["record"]),
        "resolved_address": body["call"].get("resolved_address"),
    }
    return [row.candidate(engagement, view["call"], dict(source)) for view in views]


def _web_swap_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                         swaps: Any) -> list[dict[str, Any]]:
    """The web row's access candidate from one vouched swap record's `swaps` (candidate_access)."""
    return _record_candidates(SWAP_KIND, engagement, reader, entry, data, body)


def _web_upgrade_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                            upgrades: Any) -> list[dict[str, Any]]:
    """The web row's WebSocket Origin candidate from one vouched upgrade record's `upgrades` (candidate_upgrade)."""
    return _record_candidates(UPGRADE_KIND, engagement, reader, entry, data, body)


def _web_workflow_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                             runs: Any) -> list[dict[str, Any]]:
    """The web row's business logic candidate from one vouched variant record's `workflow_variants` (candidate_workflow)."""
    return _record_candidates(WORKFLOW_KIND, engagement, reader, entry, data, body)


def _web_race_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                         responses: Any) -> list[dict[str, Any]]:
    """The web row's race condition candidate from one vouched race record (candidate_race); every other replay's record,
    whose replies are the same field, gives none."""
    if race_unread(body) is not None:
        return []
    source = {"run_id": data["run_id"], "chain_seq": entry["seq"], "record": data["record"], "record_sha256": data["record_sha256"],
              "evidence_sha256": reader.evidence_digest(body, data["record"]), "resolved_address": body["call"].get("resolved_address")}
    return [candidate_race(engagement, body, source)]


def _web_swap_stands(f: dict[str, Any]) -> bool:
    """Every candidate of a kind of RECORD_JUDGED the web row holds once every record is folded stands: one record makes it."""
    return True


def _judged_reproduce_problems(row: RecordJudged, f: dict[str, Any]) -> list[str]:
    """The rules a reproduce block a verdict on a finding of kind `row` filled keeps that the schema cannot state:
    exactly the kind's block and its call's run, entry and evidence, no replay field; the call it names is one of the
    finding's sources and, under a verdict, the newest the finding had before it, except an access finding's, which is
    before its verdict and which source the chain reader holds it to is access_source's, since this document does not say
    which source is a seed call; the block's entry is that call's, and
    the verdict comes after it on the same evidence. An empty block belongs to a candidate or a finding the tester
    rejected."""
    rep, ver = f.get("reproduce"), f.get("verification")
    result = ver.get("result") if isinstance(ver, dict) else None
    name = row.block
    if not isinstance(rep, dict):
        return []
    if not rep:
        unjudged = f"finding.reproduce: no verdict fills {_an(JUDGED_PARTS[name].finding)} finding's reproduce block yet"
        return [] if f.get("status") == "candidate" or result == "rejected" else [unjudged]
    fields = _reproduce_fields(row)
    if sorted(rep) != sorted(fields):
        return [f"finding.reproduce: a block {_an(name)} verdict filled holds exactly {', '.join(fields)}"]
    sw = rep[name]
    if not isinstance(sw, dict) or sorted(sw) != sorted(JUDGED_FIELDS) or type(sw["source_entry"]) is not int:
        return [f"finding.reproduce.{name}: does not hold exactly {', '.join(JUDGED_FIELDS)}, a chain entry"]
    out: list[str] = []
    source = sw["source_entry"]
    if rep.get("chain_seq") != source:
        out.append(f"finding.reproduce.chain_seq: {rep.get('chain_seq')} is not the {name} call's entry {source}")
    sources = f.get("sources")
    seqs = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int] if isinstance(sources, list) else []
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    verdict = result in ("reproduced", "not_reproduced", "confirmed")
    if source not in seqs:
        out.append(f"finding.reproduce.{name}.source_entry: {source} is not {_an(name)} call that reported the finding")
    elif verdict and row is not SWAP_KIND and type(seq) is int and source != max(n for n in seqs if n < seq or n == source):
        # An access verdict rests on the source access_source names, which may be an earlier seed call, so the chain
        # reader holds it there; every other kind's rests on its newest call before it.
        out.append(f"finding.reproduce.{name}.source_entry: {source} is not the last {name} call that reported the finding before its verdict")
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= source):
        out.append(f"finding.verification.chain_seq: {seq} is not after the {name} call's entry {source}")
    if verdict and isinstance(ver, dict) and ver.get("evidence_sha256") != rep.get("evidence_sha256"):
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the {name} call's evidence {rep.get('evidence_sha256')}")
    return out


def _access_reproduce_problems(f: dict[str, Any]) -> list[str]:
    """The reproduce rules of an access finding (_judged_reproduce_problems with the swap's row)."""
    return _judged_reproduce_problems(SWAP_KIND, f)


def source_problem(row: RecordJudged, f: dict[str, Any], entry: Any, body: Any) -> str | None:
    """Why the call at chain entry `entry`, whose vouched record is `body`, is not one a verdict on a finding of kind
    `row` may be judged on, or None: a done call of the kind's profile, a source of the finding,
    of the finding's own engagement and target, whose record row.unread accepts and gives the finding's own id, so the
    same accounts reached the same place. A record whose parse failed holds no results and is refused here."""
    parts = JUDGED_PARTS[row.block]
    data = entry.get("data") if isinstance(entry, dict) else None
    if not isinstance(data, dict) or entry.get("kind") != "call" or data.get("status") != "done":
        return "it is not a done call the audit chain vouches for"
    # An access finding's sources are swap, list and seed calls (ACCESS_PAIRS); every other kind's
    # are its row's one profile.
    if data.get("lane") != "web" or (data.get("tool"), data.get("profile")) not in judged_pairs(row):
        return ("it is not a call of the sign-in tool's swap, swaplist or seed profile" if row is SWAP_KIND
                else f"it is not a call of {parts.tool}'s {row.source[1]} profile")
    if entry.get("seq") not in [s["chain_seq"] for s in f["sources"]]:
        return f"it is not {_an(row.block)} call that reported the finding"
    body = access_view(body, f)
    call = body.get("call") if isinstance(body, dict) else None
    if not isinstance(call, dict) or call.get("engagement") != f["engagement"] or not isinstance(call.get("target"), str) \
            or records.canonical_target(call["target"]) != f["target"]:
        return "its record is not of the finding's engagement and target"
    if row.unread(body) is not None:
        return f"its record holds {parts.read}"
    place = row.place(call)
    if row is RACE_KIND:
        # A race call names neither its method, its path nor a limit it left to the default, so its record is asked.
        raced = race_called(body)
        place, call = (None, call) if raced is None else (raced.place, {"limit": raced.limit})
    if place is None or parts.finding_id(f["engagement"], f["target"], place, call) != f["id"]:
        return f"its record {parts.other}"
    return None


def swap_source_problem(f: dict[str, Any], entry: Any, body: Any) -> str | None:
    """source_problem with the swap's row: why a call is not one an access finding's verdict may be judged on."""
    return source_problem(SWAP_KIND, f, entry, body)


def judged_blocks(row: RecordJudged, source: int, run_id: Any, evidence: Any, result: str, reason: str, time: str,
                  seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict on a finding of kind `row` at entry `seq` fills: the kind's
    block, and the run, the entry and the evidence of the call it was judged on."""
    reproduce = {row.block: {"source_entry": source}, "run_id": run_id, "chain_seq": source, "evidence_sha256": evidence}
    verification = {"result": result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": reason}
    return reproduce, verification


def swap_blocks(source: int, run_id: Any, evidence: Any, result: str, reason: str, time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """judged_blocks with the swap's row: the blocks a verdict on an access finding fills."""
    return judged_blocks(SWAP_KIND, source, run_id, evidence, result, reason, time, seq)


def _record_judged_again(row: RecordJudged, reader: records.Reader, f: dict[str, Any], entry: dict[str, Any],
                         by_seq: dict[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The blocks a verdict of kind `row` fills once it holds; FindingError says why it does not.

    The verdict names the call it was judged on in the kind's block, and nothing else: no replay, and no block of
    another kind. The finding must be of that kind. The call must be one source_problem accepts, before the verdict, and
    its record, opened and checked against its hash here, must give the same result and reason when the kind's judge
    judges it again. None for an inconclusive verdict, which moves nothing, and for a verdict on a call that is not the
    newest that reported the finding before it, or for an access finding not the source access_source names before it
    (the newest seed call that planted its canary, else the newest source), which speaks for
    an earlier state of the target and is stale, not forged."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    parts, name = JUDGED_PARTS[row.block], row.block
    held = [other.block for other in RECORD_JUDGED if other.block in data]
    if len(held) > 1:
        raise FindingError(f"{where} holds both {' and '.join(_an(b) for b in held)} block; a verdict rests on one call's record")
    sw = data.get(name)
    if judged_kind(f) is not row:
        raise FindingError(f"{where} holds {_an(name)} block, and the finding is no {parts.finding} finding")
    if not isinstance(sw, dict) or sorted(sw) != sorted(JUDGED_FIELDS):
        raise FindingError(f"{where} holds {_an(name)} block that does not hold exactly {', '.join(JUDGED_FIELDS)}")
    if data.get("replay_entry") is not None or "replay_entries" in data or "callback" in data:
        raise FindingError(f"{where} holds {_an(name)} block and names a replay or a callback; a verdict rests on one of them")
    source = sw["source_entry"]
    scan = by_seq.get(source) if type(source) is int and 0 <= source < seq else None
    try:
        body = reader.read_record(scan["data"]) if scan is not None and isinstance(scan.get("data"), dict) else None
    except records.RecordError as exc:
        raise FindingError(f"{where} names source entry {source}, whose record cannot be read: {exc}") from exc
    wrong = "it is not an entry before the verdict" if scan is None else source_problem(row, f, scan, body)
    if wrong is not None:
        raise FindingError(f"{where} names source entry {source!r}, and {wrong}")
    evidence = reader.evidence_digest(body, scan["data"]["record"])
    if data.get("evidence_sha256") != evidence:
        raise FindingError(f"{where} names evidence that is not its {name} call's")
    try:
        body = access_view(body, f)  # the finding's own object, of a list call's many
        result, reason = row.judge(body)  # the swap's row judges by access_verdict (_judge_swap)
        if row is SWAP_KIND and [result, reason] != [data.get("result"), data.get("reason")]:
            # A drop on a refused actor nobody showed signed in, written by an older Knight: it is not forged, so it
            # stands as it was written and the chain still reads; knight verify writes no such verdict any more.
            before = access_verdict(body, older=True)
            if list(before) == [data.get("result"), data.get("reason")]:
                result, reason = before
    except JUDGE_ERRORS as exc:
        raise FindingError(f"{where} names {_an(name)} record the judge refuses: {exc}") from exc
    if [result, reason] != [data.get("result"), data.get("reason")]:
        raise FindingError(f"{where} does not hold when its {name} call's record is judged again: {parts.judge} gives {result}")
    if kind == "finding_replay_inconclusive":
        return None
    try:
        rests = access_source(reader, f, by_seq, seq)
    except records.RecordError as exc:
        raise FindingError(f"{where} rests on sources one of whose records cannot be read: {exc}") from exc
    if source != rests:
        return None
    return judged_blocks(row, source, scan["data"]["run_id"], evidence, result, reason, entry["time"], seq)


def _race_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any],
                       by_seq: dict[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The blocks a race verdict fills once it holds; FindingError says why it does not.

    The verdict names every finished burst it read and nothing else, and each is opened, checked against its hash and
    judged again here, so the tally must come out as the entry states it (race_tally). None for an inconclusive verdict,
    which moves nothing, and for one that did not read a burst the finding had before it: it is stale, not forged."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    held = [other.block for other in RECORD_JUDGED if other.block in data]
    if len(held) > 1:
        raise FindingError(f"{where} holds both {' and '.join(_an(b) for b in held)} block; a verdict rests on one kind's records")
    if judged_kind(f) is not RACE_KIND:
        raise FindingError(f"{where} holds a race block, and the finding is no race condition finding")
    wrong = race_block_problem(data.get("race"))
    if wrong is not None:
        raise FindingError(f"{where} holds a race block that {wrong}")
    if data.get("replay_entry") is not None or "replay_entries" in data or "callback" in data:
        raise FindingError(f"{where} holds a race block and names a replay or a callback; a verdict rests on one of them")
    block = data["race"]
    if block["bursts"][-1] >= seq:
        raise FindingError(f"{where} names burst entry {block['bursts'][-1]}, which is not an entry before it")
    try:
        tally = race_tally(reader, f, by_seq, block["bursts"], block["clean_needed"], block["criteria_sha256"])
        source = by_seq[tally.source]["data"]
        evidence = reader.evidence_digest(reader.read_record(source), source["record"])
    except records.RecordError as exc:
        raise FindingError(f"{where} names a burst whose record cannot be read: {exc}") from exc
    except FindingError as exc:
        raise FindingError(f"{where} does not stand: {exc}") from exc
    if [tally.source, tally.result, tally.reason] != [block["source_entry"], data.get("result"), data.get("reason")]:
        raise FindingError(f"{where} does not hold when its bursts are judged again: {JUDGED_PARTS['race'].judge} gives {tally.result}")
    if data.get("evidence_sha256") != evidence:
        raise FindingError(f"{where} names evidence that is not its race call's")
    if kind == "finding_replay_inconclusive" or block["bursts"] != sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < seq):
        return None
    return race_blocks(tally, block["criteria_sha256"], source["run_id"], evidence, entry["time"], seq)


def _swap_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any],
                       by_seq: dict[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """_record_judged_again with the swap's row: the blocks a verdict on an access finding fills once it holds."""
    return _record_judged_again(SWAP_KIND, reader, f, entry, by_seq)


def _access_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one access finding: its id, status and title, the place the swap call
    read, the actor and the owner, its standards and its sources. Each field is escaped for the terminal."""
    t = terminal
    loc, std = f["location"], f["standards"]
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {'access':<13} {'':<14} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  account {t(std['account'])} reading what account {t(std['owner_account'])} owns  "
             f"CWE-{std['cwe']}  {' '.join(std['owasp_top10_2021'])}  {' '.join(std['owasp_api_2023'])}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and "chain_seq" in rep:
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, judged on the call entry {rep['chain_seq']}: "
                     f"{t(ver['reason'] or '')}")
    return lines


# --- the request smuggling and cache poisoning findings --------------------------------------------
# A finished smugglex or Web Cache Vulnerability Scanner (WCVS) scan files its checks or techniques in the record field
# `web_checks` (parse.smugglex_json_v1 and parse.wcvs_json_v1), and each one that says vulnerable is one candidate of the
# web lane, through the web row's further reading. The basis is derived: the tool's word, and Knight saw no reply. The
# finding holds the closed word of the check or technique and what the tool said of it, and never a hash, a length, a
# time, a status or a count of the record: none is the finding's, and a hash of what a target sent can be guessed back.
# Knight judges it on fresh scans (verify/web_checks.py), never on its own record.


class ScanKind(NamedTuple):
    """One of the two kinds a web_checks record files: the call and parser it comes from, and its fixed facts."""

    source: tuple[str, str]  # the call's tool and profile, in the web lane
    parser: str
    cwe: int
    title: str
    said: Callable[[dict[str, Any]], dict[str, Any]]  # the severity block: what the tool said, on its own scale


# What a WCVS record counts of its checks: how each showed the poisoned reply, in the record's order.
POISONED_BY = ("reflected", "status_changed", "length_changed", "cached")
SCAN_KINDS = {
    web_checks.SMUGGLING: ScanKind(("smugglex", "scan"), "smugglex_json_v1", 444, "smugglex's {word} check found request smuggling at this port",
                                   lambda r: {"scale": "smugglex", "confidence": r["confidence"]}),
    web_checks.POISONING: ScanKind(("web-cache-vulnerability-scanner", "scan"), "wcvs_json_v1", 349,
                                   "The cache scanner's {word} technique found cache poisoning at this port",
                                   lambda r: {"scale": "wcvs", "shown_by": [key for key in POISONED_BY if r[key] > 0]}),
}
# The one technique whose finding is Knight's own check's and says another thing: what is kept is the page itself, unpoisoned.
DECEPTION = "deception"
DECEPTION_CWE = 436  # two parts of a site read one request two ways; nothing was poisoned
DECEPTION_TITLE = "The cache keeps an ordinary page under a path that looks like a file at this port"
WEB_CHECKS_FIELD = "web_checks"
# Knight's own parameter finder files the names it found in the same field, and a name found is no hole (asked.FINDER).
PARAM_FINDER = "param-finder"
SCAN_PARSERS = {row.source[0]: row.parser for row in SCAN_KINDS.values()}


def scan_kind(f: Any) -> str | None:
    """The type of a finding a web_checks record files, or None for any other finding."""
    std = f.get("standards") if isinstance(f, dict) else None
    kind = std.get("type") if isinstance(std, dict) else None
    return kind if isinstance(kind, str) and kind in SCAN_KINDS else None


def scan_title(kind: str, word: str) -> str:
    """The title of a finding of `kind` that names the check or technique `word`."""
    return DECEPTION_TITLE if (kind, word) == (web_checks.POISONING, DECEPTION) else SCAN_KINDS[kind].title.format(word=word)


def scan_cwe(kind: str, word: str) -> int:
    """The weakness a finding of `kind` that names the check or technique `word` is filed under."""
    return DECEPTION_CWE if (kind, word) == (web_checks.POISONING, DECEPTION) else SCAN_KINDS[kind].cwe


def scan_kind_of(tool: Any, profile: Any) -> str | None:
    """The type the scans of `tool` and `profile` file, or None for a tool that files neither."""
    return next((kind for kind, row in SCAN_KINDS.items() if row.source == (tool, profile)), None)


def scan_finding_id(engagement: str, target: str, kind: str, scheme: str, port: int, word: str) -> str:
    """The same check or technique at the same origin in the same engagement gives the same id, whatever scan saw it. The
    lane and the type are in the hash, so it is no other lane's id and no other web finding's."""
    key = {"engagement": engagement, "lane": "web", "target": target, "type": kind, "scheme": scheme, "port": port,
           web_checks.KINDS[kind].field: word}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def unfiled_check(call: Mapping[str, Any], record: Any) -> tuple[str, str, str] | None:
    """(the kind, the check's or technique's word, why) for one that said vulnerable and is filed as no finding: `gateway`, when what
    it met is a status that is no word of the target's (web_checks.doubt), and `cut`, when a smugglex check did not run to its
    end. None for every other record. The report's section 6 says each, so none goes
    without a word."""
    kind = scan_kind_of(call.get("tool"), call.get("profile"))
    if kind is None or not isinstance(record, dict) or record.get("vulnerable") is not True:
        return None
    word = record.get(web_checks.KINDS[kind].field)
    if word not in web_checks.KINDS[kind].words:
        return None
    if kind == web_checks.SMUGGLING and record.get("run") != "ran":
        return kind, word, "cut"
    return (kind, word, "gateway") if web_checks.doubt(kind, record) == web_checks.GATEWAY else None


def candidate_web_check(engagement: str, call: dict[str, Any], record: Any, source: dict[str, Any], origin: dict[str, Any]) -> dict[str, Any] | None:
    """One candidate from one web_checks record of `call`, or None when the tool did not say vulnerable, or when a
    smugglex check did not run to its end, or what it rests on is a gateway's status (unfiled_check). `source` is the chain entry that vouches for the run record, and `origin` the
    scheme and port that record says the call used. The place is the origin's own path /, method GET, no parameter: the
    record names no path, and the title says "at this port"."""
    kind = scan_kind_of(call.get("tool"), call.get("profile"))
    if call.get("lane") != "web" or kind is None:
        raise FindingError("a request smuggling or cache poisoning finding comes from a smugglex or cache scanner scan in the web lane")
    row, field = SCAN_KINDS[kind], web_checks.KINDS[kind].field
    if not isinstance(record, dict) or type(record.get("vulnerable")) is not bool:
        raise FindingError("a web_checks record does not say whether its check found the origin vulnerable")
    if not record["vulnerable"] or unfiled_check(call, record) is not None:
        return None
    word = record.get(field)
    if word not in web_checks.KINDS[kind].words:
        raise FindingError(f"a web_checks record names no {field} the finding's table holds")
    target = records.canonical_target(call["target"])
    place = {"scheme": origin["scheme"], "host": target, "port": origin["port"], "path": "/", "path_truncated": False, "method": "GET", "param": None}
    return {
        "schema": SCHEMA_ID,
        "lane": "web",
        "id": scan_finding_id(engagement, target, kind, origin["scheme"], origin["port"], word),
        "engagement": engagement,
        "status": "candidate",
        "title": scan_title(kind, word),
        "target": target,
        "location": {"url": _url(place), **place},
        "standards": {"type": kind, "cwe": scan_cwe(kind, word), field: word},
        "severity": row.said(record),
        "evidence_excerpt": None,
        "attack": None,
        "basis": "derived",
        "found_by": {"lane": "web", "tool": call["tool"], "profile": call["profile"], "parser": row.parser},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _web_check_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                          checks: Any) -> list[dict[str, Any]]:
    """The web row's candidates from one vouched record's `web_checks`, one for each check or technique that said
    vulnerable, in the record's order, each naming the record's chain entry as its one source. A call that did not end
    done files none: its own reason says to run it again."""
    name, call = data["record"], body["call"]
    if body.get("status") != "done":
        return []
    if not isinstance(checks, list):
        raise FindingError(f"record {name} holds web_checks that are not a list of records")
    if scan_kind_of(call.get("tool"), call.get("profile")) is None:
        raise FindingError(f"record {name} holds web_checks from a profile that files none")
    scheme, port = _origin(body, name)
    source = {"run_id": data["run_id"], "chain_seq": entry["seq"], "record": name, "record_sha256": data["record_sha256"],
              "evidence_sha256": reader.evidence_digest(body, name), "resolved_address": call.get("resolved_address")}
    found = (candidate_web_check(engagement, call, record, source, {"scheme": scheme, "port": port}) for record in checks)
    return [f for f in found if f is not None]


def _scan_problems(f: dict[str, Any]) -> list[str]:
    """The rules a request smuggling or cache poisoning finding keeps that the schema cannot state, read from the
    document alone: it comes from its kind's own scan and parser, its url and title are the ones its fields give, and its
    reproduce block is one fresh scans fill (_scan_reproduce_problems)."""
    out: list[str] = []
    kind = scan_kind(f)
    assert kind is not None
    row = SCAN_KINDS[kind]
    std, by, loc = f["standards"], f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if (by.get("tool"), by.get("profile")) != row.source or by.get("parser") != row.parser:
        out.append(f"finding.found_by: a {kind} finding comes from {' '.join(row.source)} and its parser alone")
    if web_checks.named(f) is None:
        out.append(f"finding.standards: a {kind} finding names one {web_checks.KINDS[kind].field} of the criteria table")
    elif f.get("title") != scan_title(kind, std[web_checks.KINDS[kind].field]):
        out.append("finding.title: it is not the title the finding's own fields give")
    elif std.get("cwe") != scan_cwe(kind, std[web_checks.KINDS[kind].field]):
        out.append("finding.standards.cwe: it is not the weakness the finding's own check or technique is filed under")
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ORIGIN_SCHEMES and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append("finding.location.url: it is not the url the finding's own fields give")
    return out + _scan_reproduce_problems(f)


def _scan_said(f: dict[str, Any]) -> str:
    """What the tool said of a request smuggling or cache poisoning finding, in Knight's words and its closed ones."""
    sev = f["severity"]
    if scan_kind(f) == web_checks.SMUGGLING:
        return f"smugglex's own confidence {sev['confidence'] or 'not given'}"
    return "shown by " + (", ".join(word.replace("_", " ") for word in sev["shown_by"]) or "nothing the record counts")


def scan_address(scan: Mapping[str, Any]) -> str:
    """The address one fresh scan of a reproduce block asked, in words where its record states none."""
    return terminal(scan["resolved_address"]) if scan["resolved_address"] is not None else "an address its record does not state"


def _scan_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one request smuggling or cache poisoning finding: its id, status and title,
    its origin, the tool's own word on it, and that only a person closes it."""
    t = terminal
    loc, std = f["location"], f["standards"]
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {f['severity']['scale']:<13} {'':<14} {t(f['title'])}",
             f"{'':<28}{t(loc['url'])}  CWE-{std['cwe']}  {_scan_said(f)}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and rep:
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, fresh scans "
                     f"{', '.join(str(s['chain_seq']) for s in rep[SCAN_BLOCK])}, which asked {', '.join(dict.fromkeys(scan_address(s) for s in rep[SCAN_BLOCK]))}: "
                     f"{t(ver['reason'] or '')}")
    if f["status"] == "candidate":
        lines.append(f"{'':<28}no scan can say it is gone; it may stay open; scan again before you reject it (knight findings reject), since no later scan "
                     "brings back a finding a person rejected")
    return lines


# The record fields a row reads beside its own (Lane.field), by row name: the mcp row reads Knight's own MCP client's
# output too, whose findings are the mcp lane's, folded and printed through the mcp row.
EXTRA_READINGS: dict[str, tuple[Reading, ...]] = {
    # The two-account read's records, whose access control candidates are the web lane's.
    "web": (Reading(field="swaps", parsers={ACCESS_SOURCE[0]: ACCESS_PARSER}, build=_web_swap_candidates, stands=_web_swap_stands),
            # The upgrade call's records, whose WebSocket Origin candidates are the web lane's too.
            Reading(field="upgrades", parsers={UPGRADE_SOURCE[0]: UPGRADE_PARSER}, build=_web_upgrade_candidates, stands=_web_swap_stands),
            # The variant call's, whose business logic candidates are the web lane's as well.
            Reading(field="workflow_variants", parsers={WORKFLOW_SOURCE[0]: WORKFLOW_PARSER}, build=_web_workflow_candidates,
                    stands=_web_swap_stands),
            # The replay tool's records, of which a race call's alone file a candidate.
            Reading(field="responses", parsers={RACE_SOURCE[0]: RACE_PARSER}, build=_web_race_candidates, stands=_web_swap_stands),
            # smugglex's and the cache scanner's records, whose candidates are the web lane's as well.
            Reading(field=WEB_CHECKS_FIELD, parsers=SCAN_PARSERS, build=_web_check_candidates, stands=_web_swap_stands, types=tuple(SCAN_KINDS), silent=(PARAM_FINDER,))),
    "mcp": (Reading(field="fuzz", parsers={MCP_FUZZ_SOURCE: MCP_FUZZ_PARSER}, build=_mcp_fuzz_candidates, stands=_mcp_fuzz_stands),),
    # PyRIT's red_teaming records, read with the ai row's parts.
    "ai": (Reading(field="pyrit_turns", parsers={PYRIT_SOURCE[0]: PYRIT_PARSER}, build=_ai_pyrit_candidates, stands=_ai_pyrit_stands),),
}


# The most description hashes an mcp finding holds: the finding schema's maxItems for standards.description_sha256s.
MCP_HASHES_MAX = 256
# What knight findings and the report say of a finding at that cap, in Knight's words: the fold keeps no further hash.
MCP_CAPPED = f"it holds {MCP_HASHES_MAX} description hashes, the most a finding keeps, so a further description hash an inventory served is not kept"


def mcp_capped(f: dict[str, Any]) -> bool:
    """Whether an mcp finding holds MCP_HASHES_MAX description hashes, so a later one would not be kept (_mcp_fold)."""
    hashes = (f.get("standards") or {}).get("description_sha256s")
    return isinstance(hashes, list) and len(hashes) >= MCP_HASHES_MAX


def _add_source(held: dict[str, Any], later: dict[str, Any]) -> None:
    source = later["sources"][0]
    if source not in held["sources"]:
        held["sources"].append(source)


def _web_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The web row's fold: a later record adds its source, and when that source's work takes the held finding's
    found_by the alert fields move with it (MOVED_FIELDS), so the finding states what that work reported.

    Two works can report one finding, a passive rule's alert in an active scan's record among
    them, and only the baseline's section of the table has rows for the passive rules. A finding is the work of the
    first source whose section has its row, or of its first source when none has, so the order the scans ran in does
    not decide whether it verifies, and a finding moves to exploit class work only when that work's section judges it.
    The alert fields move with found_by, so the row the new work's section holds reads
    that work's own evidence."""
    _add_source(held, later)
    # The takeover applies to real web candidates, which carry found_by; a fold of findings without it only adds the source.
    if "found_by" in held and "found_by" in later and held["found_by"] != later["found_by"] and not _has_row(held) and _has_row(later):
        for key in MOVED_FIELDS:
            held[key] = later[key]


def _mcp_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The mcp row's fold: a later inventory's finding on the same server and tool adds its source, its signals (the
    union, in parse.SIGNALS order, duplicate_name among them when the later inventory served the name twice) and each
    description hash not yet held, appended in the order seen, up to MCP_HASHES_MAX. So a later inventory's duplicate or
    new description reaches the finding the first one made, and no later inventory takes a signal or hash away.
    A finding of a fuzz type folds by _mcp_fuzz_fold."""
    if held["standards"].get("type") in MCP_FUZZ_TYPES:
        _mcp_fuzz_fold(held, later)
        return
    _add_source(held, later)
    union = {*held["severity"]["signals"], *later["severity"]["signals"]}
    held["severity"]["signals"] = [s for s in parse.SIGNALS if s in union]
    hashes = held["standards"]["description_sha256s"]
    for h in later["standards"]["description_sha256s"]:
        if h not in hashes and len(hashes) < MCP_HASHES_MAX:
            hashes.append(h)


def _mcp_fuzz_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """A later mcp-fuzz record's finding of the same type on the same server adds its source, its checks (the union, in
    the order of its type's checks) and each hash not yet held, appended in the order seen, up to MCP_HASHES_MAX. So
    the first record's tools list hash leads a rug pull's, as first contact, and a later differing one follows it."""
    _add_source(held, later)
    union = {*held["severity"]["checks"], *later["severity"]["checks"]}
    held["severity"]["checks"] = [w for w in MCP_FUZZ_TYPE_CHECKS[held["standards"]["type"]] if w in union]
    for key in (*MCP_FUZZ_HASHES, "host_classes"):
        values = held["standards"][key]
        for v in later["standards"][key]:
            if v not in values and len(values) < MCP_HASHES_MAX:
                values.append(v)
    held["standards"]["host_classes"] = [c for c in MCP_FUZZ_INTERNAL if c in held["standards"]["host_classes"]]


def _web_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                    alerts: Any) -> list[dict[str, Any]] | None:
    """The web lane's candidates from one vouched record's alerts, one per alert, in the record's order; each names the
    record's chain entry as its one source, the same mapping for every candidate of the record."""
    name = data["record"]
    call = body["call"]
    # _read has held the call's tool to the row's parsers.
    if not isinstance(alerts, list):
        raise FindingError(f"record {name} holds alerts from a tool that reports none")
    if not alerts:
        return []
    # A record written before loot.py carries the values; the same scrub moves them to the store at read time (LOOT-01), by the
    # shapes that stood when it was written, so an older finding keeps its id and its verdict (loot.scrub_again).
    # The scrub is a fixed point and refuses a secret flood at the write, so a record written before it became so can
    # trip the cap only here; report that one record not judged (None) rather than failing the whole engagement's read.
    try:
        alerts, _ = loot.scrub_again(engagement, data["run_id"], call["tool"], alerts, loot.FIELDS[ALERT_PARSERS[call["tool"]]])
    except loot.TooManySecrets:
        return None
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


def collect(engagement: str, upto: int | None = None, reader: records.Reader | None = None, reopen: bool = True,
            capped: list[str] | None = None, ai: bool = True, *, public_key: Path | None = None,
            unverified: list[int] | None = None, older: list[str] | None = None, resume: dict[str, int] | None = None,
            verified_scope: dict[str, Any] | None = None, resettle: bool = True, races: bool = True, without: Collection[str] = ()) -> list[dict[str, Any]]:
    """Every finding from the run records the engagement's audit chain vouches for, in the state its verdicts give, ordered by id.

    With `upto`, only chain entries up to and including that sequence number
    count, for records and verdicts alike, so a finding reads as it stood at
    that entry. `reader` reads the records, the engagement's own reader by default.
    With `reopen` False a verifier's drop stays final when a later scan reports
    the finding again; the entries each finding names do not change. When a list
    is given for `capped`, it is extended, in chain order and once each, with the
    records this read left not judged: any reading whose build returns None at
    read, as a web record does when its secrets pass the cap on the scrub
    (`loot.TooManySecrets`). The write scrub is a fixed
    point and refuses such a flood, so only a record written before it became so
    reaches here, and it is listed rather than failing the whole read. With
    `ai` False the ai row builds no finding, as before collect listed garak
    findings: the report renderers up to knight.report/5 (report.NO_AI) read
    the chain so, and print the bytes they printed. `public_key` is the
    operator's public key file: a `finding_rejected` entry moves its finding
    only when its statement verifies with that pair as a reject document
    (`audit.statement_signed`, at the place `audit.place_for` gives for the
    whole chain), and with no key, or one that does not load, no rejection
    moves anything. When a list is given for `unverified`, it is extended, in
    chain order, with the sequence number of each rejection that moved nothing
    so, whatever its shape and whether or not its finding was reported; the
    entry is still in the life of a finding that was. When a list is given for
    `older`, it is extended, by id, with each web finding whose state rests on
    replies that settle nothing, which only the older rule
    lets stand (`_web_judged_again`), and a finding such a retest called fixed takes a later retest that shows the fix by
    today's rule as its verification. A finding such a verdict verified leaves the list once a later retest
    reproduces it by today's rule. When a dict is given for `resume`, a drop among
    them moves nothing, so the finding is the candidate it was, and the dict
    is given the drop's chain entry by the finding's id: knight verify and the
    replay calls it makes read the chain so, and no report does.
    It is given, too, the entry of a candidate's newest verdict that another table
    made (`other_table`), which moves nothing for any reader.
    With `resettle` False such a drop stands until a later scan reports the finding
    again, and a verdict written over it moves nothing: the report renderers up to
    knight.report/9 (report.DROP_STANDS) read the chain so, and print the bytes they printed. With `races` False no race
    condition finding is built, as the renderers of report.NO_RACES read the chain.
    `without` names lanes and finding types the reader does not know
    (report.left_out): their findings are left out with the entries that name
    them, and a record such a lane or reading cannot read stops nothing, so a
    report of a renderer older than a lane or a type keeps its bytes.
    `held_by_lane` says what a lane left out holds.
    """
    found, _life, cap = _read(engagement, upto, reader, reopen, ai, public_key=public_key, unverified=unverified, older=older, resume=resume,
                               verified_scope=verified_scope, resettle=resettle, races=races, without=without)
    if capped is not None:
        capped.extend(cap)
    return [found[k] for k in sorted(found)]


def collect_complete(engagement: str, upto: int | None = None, reader: records.Reader | None = None, reopen: bool = True,
                     ai: bool = True, *, public_key: Path | None = None, resume: dict[str, int] | None = None,
                     verified_scope: dict[str, Any] | None = None, resettle: bool = True, older: list[str] | None = None, races: bool = True, without: Collection[str] = ()) -> list[dict[str, Any]]:
    """`collect`, but refuses an incomplete scan: a FindingError when any record was left not judged (a reading's build
    returned None at read, as a web record's does when its secrets pass the cap on the scrub). The signed and scored
    readers (report, the results file, ci, metrics, verify) use this, so a
    capped record never silently drops from an attested artifact; `knight findings` uses `collect` with a `capped` list
    and lists the record instead, so the one interactive listing still shows the findings it can and names what it cannot.
    `ai`, `public_key`, `resume`, `resettle`, `older`, `races` and `without` are collect's. It refuses too, naming the entries, when any finding rejection did not verify
    with the operator's pair or was read with no key, so no signed or scored reader shows a finding a rejection names
    as a candidate or verified; read with a key, it adds what gets past such an entry (unverified_past).
    """
    capped: list[str] = []
    unverified: list[int] = []
    found = collect(engagement, upto=upto, reader=reader, reopen=reopen, capped=capped, ai=ai, public_key=public_key, unverified=unverified, resume=resume,
                    verified_scope=verified_scope, resettle=resettle, older=older, races=races, without=without)
    if capped:
        raise FindingError(
            f"the scan is incomplete: {len(capped)} record(s) not judged at read; "
            f"run knight findings to see which record"
        )
    if unverified:
        one = len(unverified) == 1
        shown = ", ".join(map(str, unverified[:3])) + (f" and {len(unverified) - 3} more" if len(unverified) > 3 else "")
        how = (f"{'was' if one else 'were'} read with no operator's public key to check {'it' if one else 'them'}" if public_key is None
               else "did not verify with the operator's public key")
        past = "" if public_key is None else f"; {unverified_past(engagement, public_key)}"
        raise FindingError(f"the findings are not listed: {len(unverified)} finding rejection{'' if one else 's'} {how}, at audit chain "
                           f"entr{'y' if one else 'ies'} {shown}, so {'it moves' if one else 'they move'} nothing; knight findings --pub names each{past}")
    return found


def newer_kind(found: Iterable[dict[str, Any]]) -> frozenset[str]:
    """The ids of the findings in `found` of a kind born after rejections began to carry their signer policy, so that an honest
    rejection of one always does: the business logic findings."""
    return frozenset(f["id"] for f in found if judged_kind(f) is WORKFLOW_KIND)


def stands_by(entry: dict[str, Any], place: int, verified_scope: dict[str, Any], chain: list[dict[str, Any]], newer: Container[str]) -> str:
    """How a rejection the operator's pair signed stands: what bears it out (audit.borne_out), or, when it hides nothing,
    NEWER for one of the older form on a kind of finding that form never knew (`newer`, newer_kind), LATE, MARKED or EARLY for one of it
    the chain speaks against (audit.old_no), COPIED for one that does not stand where it was signed
    (audit.signed_here), and UNLISTED for any other."""
    from knight import audit

    if audit.carries_policy(entry):
        aside = UNLISTED if audit.signed_here(entry, chain) else COPIED
    else:
        aside = NEWER if entry["data"].get("finding") in newer else audit.old_no(entry, chain) or LATE
    return audit.borne_out(entry, place, verified_scope, chain, newer) or aside


def not_by_scope(whole: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None, newer: Container[str]) -> dict[int, str]:
    """The rejections in `whole` the operator's pair signed that today's scope does not bear out, each with how it stands
    (stands_by, with its `newer`), which every reader says in STANDS_WORDS."""
    from knight import audit

    place = audit.place_for(whole, public_key) if public_key is not None and verified_scope is not None else None
    if place is None:
        return {}
    assert verified_scope is not None
    paired = _operator_signed(whole, public_key)
    stands = {e["seq"]: stands_by(e, place, verified_scope, whole, newer) for e in whole if e.get("kind") == REJECTED and paired(e)}
    return {seq: by for seq, by in stands.items() if by != audit.BY_SCOPE}


def set_aside(whole: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None, newer: Container[str]) -> dict[int, str]:
    """The rejections among not_by_scope's that hide nothing. A reader that asks whether a rejection names a finding leaves
    these out, or one by the operator's key file alone would take a verified finding out of the report's section 4."""
    return {seq: by for seq, by in not_by_scope(whole, public_key, verified_scope, newer).items() if by in (UNLISTED, LATE, MARKED, EARLY, COPIED, NEWER)}


def standing_no(f: dict[str, Any], entries: list[dict[str, Any]], aside: Container[int]) -> dict[str, Any] | None:
    """The last rejection in `entries` that names finding `f` and stands, for the readers that ask more than its status: none of
    `aside`, which hide nothing (set_aside), and one a scope can take back only while `f` rests on it, since the walk ends it at a
    newer verdict, retest or confirmation (_Before)."""
    from knight import audit

    rests = (f.get("verification") or {}).get("chain_seq")
    named = [e for e in entries if e.get("kind") == REJECTED and isinstance(e.get("data"), dict) and e["data"].get("finding") == f["id"]
             and e["seq"] not in aside and (e["seq"] == rests or not audit.carries_policy(e))]
    return named[-1] if named else None


# How a rejection stands that hides nothing (stands_by), and what a reader says of each that today's scope does not bear out.
# A signed report is rendered again when it is checked, so the words one may hold are never changed: a new reason gets new ones.
UNLISTED, LATE, COPIED, NEWER, MARKED, EARLY = "unlisted", "late", "copied", "newer", "marked", "early"
STANDS_WORDS = {
    "note": "it stands by Knight's own note of the passkey that signed it, since the entry holds no assertion to verify",
    "chain": "it stands by the audit chain alone: the operator's key signed it, and the scope in force does not bear out that its signer might",
    UNLISTED: "a no by a signer today's scope does not list: say it again",
    COPIED: "a no signed for another place in the chain: say it again",
    NEWER: "a no whose statement carries no signer policy, on a kind of finding only later ones could name: say it again",
    LATE: "a no whose statement carries no signer policy, after one that does: say it again",
    MARKED: "a no whose statement carries no signer policy, in an engagement whose answers carry one: say it again",
    EARLY: "a no signed before any scan ran: say it again",
}


# What the refusal over a finding rejection that did not verify adds, in fixed words.
UNVERIFIED_NO_MARKER = ("this chain has no signer pair marker yet: the next signed knight command adds it, and rejections the operator's key "
                        "signed then verify")
UNVERIFIED_STANDS = ("no knight command gets past such an entry today: the chain is append-only, so this engagement's findings cannot be "
                     "reported, verified or scored until that changes")


def unverified_past(engagement: str, public_key: Path) -> str:
    """What gets past a finding rejection that did not verify with the operator's key in `public_key`: UNVERIFIED_NO_MARKER
    while the engagement's chain holds no signer_pair entry and the key file holds no pair yet, as an Ed25519 key from
    before the pair does, since the next command that signs is then knight scope keygen --upgrade, whose marker keeps
    the history before it. UNVERIFIED_STANDS otherwise: with a pair, any command that signs into a chain with no
    marker writes one that says history false (audit.pair_entry), so a rejection that did not verify never will.
    A chain that cannot be read gives UNVERIFIED_STANDS too."""
    from knight import audit, scope

    try:
        _head, chain = records.counted(engagement)
    except records.RecordError:
        return UNVERIFIED_STANDS
    if any(e.get("kind") == audit.SIGNER_PAIR for e in chain):
        return UNVERIFIED_STANDS
    try:
        scope.read_public_pair(public_key)
    except (scope.ScopeError, OSError):
        return UNVERIFIED_NO_MARKER
    return UNVERIFIED_STANDS


# The word unjudged gives a server error whose category is none of parse.SCAN_ERRORS, which the parser never keeps.
UNNAMED_ERROR = "uncategorized"


def unjudged(engagement: str, upto: int | None = None, reader: records.Reader | None = None) -> list[tuple[str, str, str]]:
    """Each vouched mcp-scan inspect record whose inventory the mcp row judges no tool of, in chain order: its record
    name, "unread" and the MCP_UNREAD key mcp_unread gives, "server_error" and the category of parse.SCAN_ERRORS
    mcp_server_error gives (UNNAMED_ERROR for any other), or "no_tools" and "0" for a server inspect read that lists
    no tool (mcp_no_tools). Each vouched garak record the ai row builds no finding from gives its name,
    "probes_unread" and the AI_UNREAD key ai_unread gives, and each vouched PyRIT record it builds none from its name,
    "pyrit_unread" and the PYRIT_UNREAD key pyrit_unread gives. Each vouched mcp-fuzz record with a tools list that is
    not whole, or a stability check in error, and no failed check gives its name, "no_whole_list" and the key
    mcp_fuzz_no_whole gives. Each platform of a vouched agent-probe record that scout_untold names gives the record's
    name, "auth_untold" and the platform's id. knight findings prints one fixed line for each, so a record that lists no finding never
    reads as a server or endpoint with nothing to report. `upto` stops the read as collect's does."""
    out: list[tuple[str, str, str]] = []
    try:
        if reader is not None and reader.engagement != engagement:
            raise FindingError(f"the reader given is for engagement {reader.engagement}, not {engagement}")
        reader = reader or records.open(engagement)
        _head, vouched = reader.vouched_records(upto)
        for _entry, data, body in vouched:
            if (data.get("lane"), data.get("tool"), data.get("profile")) == ("scout", *SCOUT_SOURCE):
                out += [(str(data.get("record")), "auth_untold", platform) for platform in scout_untold(body)]
                continue
            if (data.get("lane"), data.get("tool")) == ("ai", AI_TOOL) and body.get("probes") is not None:
                why = ai_unread(body)
                if why is not None:
                    out.append((str(data.get("record")), "probes_unread", why))
                continue
            if (data.get("lane"), data.get("tool")) == ("ai", PYRIT_SOURCE[0]) and body.get("pyrit_turns") is not None:
                why = pyrit_unread(body)
                if why is not None:
                    out.append((str(data.get("record")), "pyrit_unread", why))
                continue
            if (data.get("lane"), data.get("tool")) == ("mcp", MCP_FUZZ_SOURCE):
                # The client follows no next page, so a run with a tools list that is not whole, or a stability check
                # in error, cannot show the server's tools stable; it is named here.
                partial = mcp_fuzz_no_whole(body)
                if partial is not None:
                    out.append((str(data.get("record")), "no_whole_list", partial))
                continue
            if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *MCP_SOURCE) or body.get("inventory") is None:
                continue
            key = mcp_unread(body)
            if key is not None:
                out.append((str(data.get("record")), "unread", key))
                continue
            error = mcp_server_error(body)
            if error is not None:
                out.append((str(data.get("record")), "server_error", error if isinstance(error, str) and error in parse.SCAN_ERRORS else UNNAMED_ERROR))
            elif mcp_no_tools(body):
                out.append((str(data.get("record")), "no_tools", "0"))
    except (records.RecordError, loot.LootError) as exc:
        raise FindingError(str(exc)) from exc
    return out


def lifecycle(engagement: str, upto: int | None = None, ai: bool = True, *, races: bool = True, without: Collection[str] = ()) -> dict[str, list[dict[str, Any]]]:
    """For each finding `collect` lists, the chain entries that named it, in chain order, from the same read and checks.

    Those are its verdict entries and the replay calls whose `replay_of`
    names it. A replay call covers every finding at its request but names
    one, so a verdict's `replay_entry` is how to reach the call it was judged
    on. A finding nothing named has an empty list. `upto` stops the read at
    that entry, as `collect` does, and `ai`, `races` and `without` are collect's.
    """
    _found, life, _capped = _read(engagement, upto, ai=ai, races=races, without=without)
    return {k: life[k] for k in sorted(life)}


def goal_check(rows: list[dict[str, Any]], severity: str, since: int) -> dict[str, Any]:
    """Whether the findings `collect` gave hold one that reaches a `verified_finding` goal, as ids and entry numbers alone.

    A finding reaches it when its status is `verified`, its verdict entry lies
    after chain entry `since`, and its ZAP risk is `severity` or above
    (`GOAL_SEVERITIES`, lowest first). The answer has four keys and no other:
    `met`; `findings`, the ids of the findings that reach it, in the order
    given; `entries`, the verdict entry number of each, at its finding's
    place; and `not_judged`, how many verified findings with a verdict after
    `since` carry no ZAP risk word, so their severity could not be compared.
    Such a finding never reaches the goal. Nothing a target wrote is in the
    answer: no title, excerpt, path, host or reason, and an id that is not of
    the minted shape is refused, never printed. A candidate, a dropped finding,
    a verdict at or before `since` and a finding a retest found back, which the
    loop did not find, count for nothing.
    """
    if severity not in GOAL_SEVERITIES:
        raise FindingError(f"{severity!r} is not a severity the goal check judges; it judges {', '.join(GOAL_SEVERITIES)}")
    floor = GOAL_SEVERITIES.index(severity)
    ids: list[str] = []
    seqs: list[int] = []
    not_judged = 0
    for f in rows:
        ver = f.get("verification")
        seq = ver.get("chain_seq") if isinstance(ver, dict) else None
        if f.get("status") != "verified" or type(seq) is not int or seq <= since or came_back(f):
            continue
        sev = f.get("severity")
        risk = sev.get("risk") if isinstance(sev, dict) and sev.get("scale") == "zap" else None
        if risk not in GOAL_SEVERITIES:
            not_judged += 1
            continue
        if GOAL_SEVERITIES.index(risk) < floor:
            continue
        fid = f.get("id")
        if not isinstance(fid, str) or GOAL_ID.fullmatch(fid) is None:
            raise FindingError("a verified finding's id is not of the shape Knight mints, so the goal check prints none")
        ids.append(fid)
        seqs.append(seq)
    return {"met": bool(ids), "findings": ids, "entries": seqs, "not_judged": not_judged}


def _call_of(entry: dict[str, Any] | None, lanes: Collection[str]) -> bool:
    """Whether a chain entry is a call of one of `lanes`. A lane that is no word is none of them."""
    data = entry.get("data") if entry is not None and entry.get("kind") == "call" else None
    return isinstance(data, dict) and isinstance(data.get("lane"), str) and data["lane"] in lanes


def held_by_lane(engagement: str, lanes: Collection[str], upto: int | None = None) -> dict[str, int]:
    """How much each of `lanes` holds that a reader which leaves it out (`without`) does not show: its findings, and each
    record its row could not read, counted from the records alone up to entry `upto`. A lane that holds nothing is not named.
    The chain's own entries say first whether a call of such a lane finished at all: when none did, no record is opened."""
    held: dict[str, set[str]] = {}
    try:
        _head, entries = records.counted(engagement, upto)
        if not any(_call_of(e, lanes) and e["data"].get("status") == "done" for e in entries):
            return {}
        reader = records.open(engagement)
        _at, vouched = reader.vouched_records(upto)
        for entry, data, body in vouched:
            for row, field, _parsers, build, _types, silent in _readings():
                if row.name in lanes and row.name == data.get("lane") and body.get(field) is not None and data.get("tool") not in silent:
                    ids = _left_ids(engagement, reader, entry, data, body, body[field], row, build)
                    held.setdefault(row.name, set()).update({str(data.get("record"))} if ids is None else ids)
        if CAPTURE_LANE in lanes:
            # A recording whose rows were set aside (capture_set_aside: for its clock, as logins the recording shows no answer to, as the
            # sensor machine's own, as Knight's own, or as not read whole) holds logins or weak sessions no finding names: the lane holds
            # something, so a renderer that leaves the lane out is refused for it too. The reader the loop above opened is handed on.
            held.setdefault(CAPTURE_LANE, set()).update(name for name, _seq, _why, _left in capture_set_aside(engagement, upto, reader))
    except (records.RecordError, loot.LootError) as exc:
        raise FindingError(str(exc)) from exc
    return {lane: len(names) for lane, names in sorted(held.items()) if names}


def _left_ids(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any], results: Any,
              row: Lane, build: Callable[..., list[dict[str, Any]] | None]) -> set[str] | None:
    """The ids of the findings a left-out lane's row, or a left-out reading, builds from one record, or None when it cannot
    read the record: it is newer than the reader that leaves it out, so whatever its build says of the record is no fault of
    that reader's."""
    if (body.get("call") or {}).get("lane") != row.name:
        return None
    try:
        built = build(engagement, reader, entry, data, body, results)
        return None if built is None else {f["id"] for f in built}
    except (FindingError, records.RecordError, loot.LootError, LookupError, TypeError, ValueError, AttributeError):
        return None


def _read(engagement: str, upto: int | None = None, reader: records.Reader | None = None, reopen: bool = True,
          ai: bool = True, *, public_key: Path | None = None,
          unverified: list[int] | None = None, older: list[str] | None = None, resume: dict[str, int] | None = None,
          verified_scope: dict[str, Any] | None = None, resettle: bool = True, races: bool = True, without: Collection[str] = ()) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]], list[str]]:
    """The findings by id, each moved by the verdicts that hold, the entries that named each, and the records left not
    judged (any reading whose build returns None at read, as a web record does when its secrets pass the cap on the
    scrub), from one read of the chain. With `ai` False the ai row's reading builds nothing, and every check before it
    holds as it did; with `races` False no race condition finding is built and no verdict on one is read. `public_key` and `unverified` are collect's: the operator's pair and the place are worked out
    once, over the whole chain this read verified, never the slice up to `upto`. A finding of a lane in
    `without`, or of a further reading whose every type stands there (Reading.types), is built and then left out: only the ids so
    built are passed over when a verdict or a rejection names them, so an entry that names a finding no record reported is
    refused as ever. A record such a row or reading cannot read is passed over too, since a reader older than it never read
    it; then an entry that rests on calls of that lane, or of that reading's tool, may name a finding nobody
    knows, and no other entry may (_excused)."""
    found: dict[str, dict[str, Any]] = {}
    left: set[str] = set()
    unread: set[str] = set()
    unread_tools: set[tuple[str, str]] = set()
    capped: list[str] = []
    # The finished replay calls the chain vouches for, by the row whose replay call each is and then by sequence number,
    # each with its entry data and record, so a row judges a verdict again only on its own lane's replays.
    replays: dict[str, dict[int, tuple[dict[str, Any], dict[str, Any]]]] = {name: {} for name in LANES}
    # For a finding whose found_by a later source took (its row's `fold`), the work it named before and the chain entry
    # of that source.
    moved: dict[str, tuple[tuple[Any, Any], int]] = {}
    races_unread: set[str] = set()  # the race findings a read without `races` leaves out
    try:
        if reader is not None and reader.engagement != engagement:
            raise FindingError(f"the reader given is for engagement {reader.engagement}, not {engagement}")
        reader = reader or records.open(engagement)
        head, vouched = reader.vouched_records(upto)
        for entry, data, body in vouched:
            called = (data.get("lane"), data.get("tool"), data.get("profile"))
            for row in LANES.values():
                if called in row.replay_calls:
                    replays[row.name][entry["seq"]] = (data, body)
            # Each lane's results field gives that lane's candidates, built by its row, and so does each further field
            # the row reads (EXTRA_READINGS), each with its own parsers and build.
            for row, field, parsers, build, types, silent in _readings():
                results = body.get(field)
                if results is None or (body.get("call") or {}).get("tool") in silent:
                    continue
                if row.name in without or (types and set(types) <= set(without)):
                    ids = _left_ids(engagement, reader, entry, data, body, results, row, build)
                    left.update(ids or ())
                    if ids is None and row.name in without:
                        unread.add(row.name)
                    elif ids is None:
                        unread_tools.add((row.name, str(data.get("tool"))))
                    continue
                # The replay tool's records all hold this field, and a race call's alone file a finding;
                # no renderer up to knight.report/10 knew one.
                if field == RACE_KIND.field and called[1:] != RACE_SOURCE:
                    continue
                if field == RACE_KIND.field and not races:
                    races_unread |= {f["id"] for f in _web_race_candidates(engagement, reader, entry, data, body, results)}
                    continue
                # A record's results are built by the row of its call's lane, and only that row.
                lane = (body.get("call") or {}).get("lane")
                if lane_row(lane, f"record {data.get('record')}") is not row:
                    raise FindingError(f"record {data.get('record')} is of lane {lane_text(lane)} and holds {field}, which only lane {row.name!r} reports")
                # Only a tool the reading names a parser for reports its results.
                if (body.get("call") or {}).get("tool") not in parsers:
                    raise FindingError(f"record {data.get('record')} holds {field} from a tool that reports none")
                # Up to knight.report/5 the ai row built no finding, and those renderers read the chain as it did then.
                if not ai and row.name == "ai":
                    continue
                built = build(engagement, reader, entry, data, body, results)
                # The scrub a build runs at read can pass the secret cap (loot.TooManySecrets) on a record written before
                # the scrub became a fixed point; build returns None for it, and it is listed not judged, not raised, so
                # the one record never fails the whole engagement's read.
                if built is None:
                    # This reading's build returned None, so the record is listed not judged; today only the web
                    # build does that, when its secrets pass the cap on the scrub at read. Its findings cannot be
                    # recomputed once the scrub refused, and the id a verdict names
                    # is the scrubbed alert's (`_web_candidates` scrubs, then `candidate` hashes path and param), not the
                    # raw alert's, so matching a stored id against the raw one would miss a secret-bearing path or param.
                    # Match on absence instead: with any record capped, a verdict or rejection that names a
                    # finding no judged record reports is not judged below, never a chain error. Safe, because the signed
                    # and scored readers refuse an incomplete scan through collect_complete.
                    capped.append(str(data.get("record")))
                    continue
                for f in built:
                    held = found.get(f["id"])
                    if held is not None:
                        # An id names one finding of one lane, so another lane's finding is refused, never merged in.
                        if held.get("lane") != f.get("lane"):
                            raise FindingError(f"finding {f['id']} is held under lane {held.get('lane')!r}, and record {data.get('record')} "
                                               f"reports it under lane {f.get('lane')!r}; an id names one finding of one lane")
                        # A later record's finding on an id already held is folded in by its row (Lane.fold); when the
                        # fold moves the finding's found_by to a later source's work, that move is handed to judged_again.
                        before = held["found_by"]
                        row.fold(held, f)
                        if held["found_by"] != before:
                            moved[f["id"]] = ((before["tool"], before["profile"]), entry["seq"])
                        continue
                    found[f["id"]] = f
        # A further reading's candidate that does not stand once every record is folded in is no finding yet.
        for name, readings in EXTRA_READINGS.items():
            for reading in readings:
                for fid in [fid for fid, f in found.items() if f.get("lane") == name and not reading.stands(f)]:
                    del found[fid]
        # Every source is merged in before a verdict is read, so a drop a later scan reports again can reopen on that source.
        whole: list[dict[str, Any]] = []
        entries = _entries(engagement, head, whole)
        if not races:
            # A verdict on a finding this read builds none of is not read either, nor a person's signed word on one.
            entries = [e for e in entries if not (isinstance(e.get("data"), dict) and (e.get("kind") in VERDICTS and RACE_KIND.block in e["data"]
                                                                                       or isinstance(e["data"].get("finding"), str) and e["data"]["finding"] in races_unread))]
        retested: dict[str, tuple[dict[str, Any], dict[str, Any], int]] = {}
        life = _verdicts(reader, found, replays, entries, reopen, bool(capped), moved, ai, left=left, unread=unread, unread_tools=unread_tools,
                         signed=_operator_signed(whole, public_key, verified_scope, newer_kind(found.values())), paired=_operator_signed(whole, public_key),
                         unverified=unverified, retested=retested, older=older, resume=resume, resettle=resettle)
        if resume is not None:
            resume.update(_set_aside(found, life))
    except (records.RecordError, loot.LootError) as exc:
        raise FindingError(str(exc)) from exc
    # Checked once every source is merged in, so a finding that grew past what the schema allows is caught too.
    for f in found.values():
        # A finding whose last move was a retest's is held by the rules for one; any later move took its block's place.
        ver, replayed, since = retested.get(f["id"], (None, {}, 0))
        wrong = retest_problems(f, replayed, proof_entry(entries, f), since) if ver is not None and f["verification"] is ver else problems(f)
        if wrong:
            raise FindingError(f"finding {f['id']} breaks the schema: {wrong[0]}")
    return found, life, capped


def _readings() -> list[tuple[Lane, str, Mapping[str, str], Callable[..., list[dict[str, Any]] | None], tuple[str, ...], tuple[str, ...]]]:
    """Every record field the lane table reads, in table order, each row's own field before its EXTRA_READINGS, with the
    finding types a further reading names (Reading.types) and the tools it passes over (Reading.silent)."""
    return [(row, reading.field, reading.parsers, reading.build, *((reading.types, reading.silent) if isinstance(reading, Reading) else ((), ())))
            for row in LANES.values()
            for reading in (row, *EXTRA_READINGS.get(row.name, ()))]


def _has_row(f: dict[str, Any]) -> bool:
    """Whether the table has a row for the finding as its found_by names it; False when the table does not load, as then nothing verifies."""
    try:
        return web.has_row(f)
    except VerifyError:
        return False


def _entries(engagement: str, head: dict[str, Any] | None, whole: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """The chain entries up to the head the records were read at, and no further, so verdicts and records come from one chain.
    When a list is given for `whole`, it is extended with every entry of that same verified read."""
    if head is None:
        return []
    _head, chain = records.counted(engagement)
    entries = chain[: head["seq"] + 1]
    if len(entries) != head["seq"] + 1 or entries[-1]["hash"] != head["hash"]:
        raise FindingError(f"the audit chain for {engagement!r} changed under the reader at entry {head['seq']}")
    if whole is not None:
        whole.extend(chain)
    return entries


def _operator_signed(whole: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None = None,
                     newer: Container[str] = ()) -> Callable[[dict[str, Any]], bool]:
    """Whether a `finding_rejected` or a `finding_confirmed` entry's statement is signed by the operator as the document its
    kind is (SIGNED_AS), judged with the pair
    in `public_key` at the place `audit.place_for` gives for `whole`, the whole verified chain, and by one who might, under the
    `verified_scope`, today's (`audit.borne_out`): a confirmation, and a rejection whose statement carries a signer policy, count
    by that scope and their own signature alone. With no key, a key file that does not load, or no place (a
    signer_pair entry that does not hold), nothing is signed, as `audit.paused` reads an acknowledgement. With no scope a
    confirmation is not signed either, nor a rejection of the older form on a finding among `newer` (newer_kind), since nothing bears out who might give it; a rejection is held to the pair alone, as every
    listing with no scope has read it, and knight findings says so."""
    from knight import audit, scope

    if public_key is None:
        return lambda entry: False
    try:
        pair = scope.public_pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, as in audit.paused: without the operator's pair no rejection counts
        return lambda entry: False
    place = audit.place_for(whole, public_key)
    if place is None:
        return lambda entry: False

    def signed(entry: dict[str, Any]) -> bool:
        if not audit.statement_signed(SIGNED_AS[entry["kind"]], entry, pair, place):
            return False
        if verified_scope is None:
            return entry["kind"] != CONFIRMED and (audit.carries_policy(entry) or entry["data"].get("finding") not in newer)
        return audit.borne_out(entry, place, verified_scope, whole, newer) is not None

    return signed


def _sourced(found: dict[str, dict[str, Any]]) -> dict[int, list[str]]:
    """The findings each scan call reported, by the call's sequence number."""
    out: dict[int, list[str]] = {}
    for f in found.values():
        for s in f["sources"]:
            out.setdefault(s["chain_seq"], []).append(f["id"])
    return out


# The state each entry kind that moves a finding leaves it in (TRANSITIONS).
MOVES_TO = {row[1]: row[2] for row in TRANSITIONS}


class _Before:
    """The second state the walk keeps of a finding a person's entry holds: how it stands without the person's entries a scope can
    take back (audit.borne_out). The calls and the verifier's entries move it too.

    knight verify writes no entry that would move a finding while such an entry counts, and nobody can confirm one that a no
    holds, so a newer verdict, retest or confirmation was written when the older entry had lapsed: it is read on this state, and
    where it moves the finding there, or is a retest that says again what stood, it ends the older entry, whoever is listed today.
    A retest is newer only when it replayed the finding after that entry (_replayed_since), and a confirmation only
    when the head it was signed at stands at or after it."""

    def __init__(self) -> None:
        self.held: dict[str, dict[str, Any]] = {}

    @staticmethod
    def state(f: dict[str, Any]) -> dict[str, Any]:
        return {key: f[key] for key in ("status", "reproduce", "verification")}

    def keep(self, f: dict[str, Any]) -> None:
        """Hold how `f` stands now, before the first such entry moves it."""
        self.held.setdefault(f["id"], self.state(f))

    def read(self, f: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
        """Put `f` in its second state for the newer `entry`, and return how it stood, for an entry that ends nothing."""
        now = self.state(f)
        if f["id"] not in self.held:
            return now
        since, newer = f["verification"]["chain_seq"], True
        if entry["kind"] in RETESTS:
            newer = _replayed_since(entry, since)
        elif entry["kind"] == CONFIRMED:
            head = signed_at(entry)
            newer = head is not None and head >= since
        if newer:
            f.update(self.held[f["id"]])
        return now

    def reopened(self, f: dict[str, Any], now: dict[str, Any]) -> dict[str, Any]:
        """How `f` stands for an entry that ends nothing, once its drop on replies that settle nothing was made a candidate for
        that entry (_verdicts): the candidate, never the drop again, or a true finding would be hidden by a
        verdict that moved nothing. While a person's entry holds `f` its second state is the candidate, and `now` stands: nothing
        reaches that today, since no person's row of TRANSITIONS starts at dropped, so no state that is held is a drop, and a
        verdict is always read on the held state (a test holds the premise)."""
        if f["id"] not in self.held:
            return self.state(f)
        self.held[f["id"]] = self.state(f)
        return now

    def ends(self, f: dict[str, Any], kind: str | None) -> bool:
        """Whether a retest's entry of `kind`, one that holds and moves nothing, says again how `f` stands in its second state,
        which it was read on (read): then that state is the finding's, and the person's older entry is over. A retest alone, since
        its replays show that it is newer; a verdict that only says again what stood may be a copy of the old one."""
        if kind not in RETESTS or self.held.get(f["id"]) != self.state(f) or MOVES_TO[kind] != f["status"]:
            return False
        del self.held[f["id"]]
        return True

    def seeded(self, reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], by_seq: Mapping[int, dict[str, Any]]) -> bool:
        """_seed_reopens for `f`, asked of its second state too, which it makes a candidate there."""
        second = self.held.get(f["id"])
        if second is not None and _seed_reopens(reader, {**f, **second}, entry, by_seq):
            self.held[f["id"]] = {"status": "candidate", "reproduce": {}, "verification": None}
        return _seed_reopens(reader, f, entry, by_seq)


def signed_at(entry: dict[str, Any]) -> int | None:
    """The number of the chain entry a person's yes or no was signed at (audit.signed_head)."""
    from knight import audit

    head = audit.signed_head(entry)
    return None if head is None else head[0]


def _said_yes(reader: records.Reader, found: dict[str, dict[str, Any]], entry: dict[str, Any], by_seq: dict[int, dict[str, Any]],
              life: dict[str, list[dict[str, Any]]], before: _Before, rows: dict[tuple[str, str], tuple[str, str, str, str]],
              signed: Callable[[dict[str, Any]], bool], incomplete: bool) -> None:
    """Read one `finding_confirmed` entry of the walk (_verdicts).

    One that does not count moves nothing, so its finding stays the candidate it was and no listing stops: knight report lint and
    the bundle's checker each name it."""
    kind, data = entry["kind"], entry["data"]
    f = found.get(data.get("finding")) if isinstance(data.get("finding"), str) else None
    if f is None:
        if incomplete or not signed(entry):
            return
        raise FindingError(f"audit entry {entry['seq']} is a {kind} entry for {data.get('finding')!r}, which no record the audit chain vouches for reported")
    if signed(entry):
        now = before.read(f, entry)
        blocks = _confirmation(reader, f, entry, by_seq, life[f["id"]])
        row = rows.get((f["status"], kind))
        if row is not None and blocks is not None and blocks[1]["by"]["kind"] == row[3]:
            before.keep(f)
            f["status"] = row[2]
            f["reproduce"], f["verification"] = blocks
        else:
            f.update(now)
    life[f["id"]].append(entry)


def _scan_reopens(reader: records.Reader, found: dict[str, dict[str, Any]], entry: dict[str, Any], data: dict[str, Any], sourced: dict[int, list[str]],
                  reopenable: set[str], before: _Before, by_seq: dict[int, dict[str, Any]], reopen: bool,
                  quiet: Callable[[dict[str, Any]], set[int]], unquiet: Callable[[dict[str, Any]], set[int]]) -> None:
    """Return to a candidate each finding the scan call at `entry` reopens (_verdicts, which hands its own walk's state)."""
    # A scan that reports a dropped finding again after its drop verdict returns it to a
    # candidate, as a stale replay (below) leaves a verdict moving nothing, so the next knight verify replays it
    # and a target cannot make a drop permanent. It reopens here, at the scan's own entry, so an entry between
    # the drop and the scan is read against the drop, as knight verify's append check read it.
    # A definitions run that showed no rug pull of its own is a source of a rug pull and reopens nothing.
    # A definitions run of a rug pull's server that is no source of it, its every tools list paged, cut or
    # failed, reopens it as an unquiet source does (_mcp_fuzz_unquiet).
    fuzzed = (data.get("lane"), data.get("tool"), data.get("profile")) == ("mcp", MCP_FUZZ_SOURCE, "definitions")
    others = [fid for fid in sorted(reopenable) if fuzzed and entry["seq"] in unquiet(found[fid])]
    for fid in [*sourced.get(entry["seq"], []), *others]:
        if fid in reopenable and (fid in others or entry["seq"] not in quiet(found[fid])):
            reopenable.discard(fid)
            found[fid]["status"], found[fid]["reproduce"], found[fid]["verification"] = "candidate", {}, None
        elif reopen and fid in found and before.seeded(reader, found[fid], entry, by_seq):
            # A finding verified on a swap call returns to a candidate at a seeded read that planted its canary
            # after the verdict, since the next verdict rests on that read (access_source).
            found[fid]["status"], found[fid]["reproduce"], found[fid]["verification"] = "candidate", {}, None


def _settled_since(f: dict[str, Any], entry: dict[str, Any], moves: str | None, unsettled: set[int],
                   replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> bool:
    """Whether a retest shows by today's rule what its finding's verdict said on replies that settle nothing (`unsettled`):
    fixed again of a fixed finding, or reproduced of a verified one."""
    return ((f["status"], moves) in (("fixed", RETEST_FIXED), ("verified", RETEST_REPRODUCED))
            and f["verification"]["chain_seq"] in unsettled and not _unsettled_before(f, entry, replays))


def _verdicts(reader: records.Reader, found: dict[str, dict[str, Any]], replays: dict[str, dict[int, tuple[dict[str, Any], dict[str, Any]]]],
              entries: list[dict[str, Any]], reopen: bool, incomplete: bool = False,
              moved: dict[str, tuple[tuple[Any, Any], int]] | None = None, ai: bool = True, *,
              signed: Callable[[dict[str, Any]], bool] = lambda entry: False,
              paired: Callable[[dict[str, Any]], bool] = lambda entry: False,
              unverified: list[int] | None = None, older: list[str] | None = None, resume: dict[str, int] | None = None,
              retested: dict[str, tuple[dict[str, Any], dict[str, Any], int]] | None = None, resettle: bool = True,
              left: Collection[str] = (), unread: Collection[str] = (), unread_tools: Collection[tuple[str, str]] = ()) -> dict[str, list[dict[str, Any]]]:
    """Walk the chain once: list the entries that name each finding, check every verdict, and move each finding by TRANSITIONS.
    A verdict is judged again by its finding's row, on that row's replays alone (`replays[row.name]`). With `reopen`
    False no scan reopens a drop. `moved` holds, for a finding whose found_by a later source took, the work it named
    before and that source's chain entry (_read). With `ai` True an AI_VERDICT entry is read too, its result moving
    the finding by the TRANSITIONS row of the verdict kind that states it (AI_VERDICT_KINDS); with `ai` False it is
    not read, as the ai row builds no finding then. A rejection moves its finding only when `signed` holds for it
    (_operator_signed); one that does not moves nothing, before its shape or its finding is read, and its sequence number
    goes to `unverified` unless `paired` holds: one the operator's pair signed and the scope does not bear out stops no
    reader, and not_by_scope names it. `older` and `resume` are collect's. `retested` takes a retested finding's verification
    block, its retest's own reproduce block and the entry of the move it reversed (retest_problems). A drop on replies
    that settle nothing stands until knight verify's next verdict on its finding, which is read as one on a candidate,
    so a report read up to an entry before that verdict still reads the drop. `resettle` is collect's.
    `left` holds the ids of the findings this read left out (_read's `without`), `unread` the lanes and `unread_tools` a further reading's lane and tool, whose record it could not read."""
    from knight import audit

    moved = moved or {}
    life: dict[str, list[dict[str, Any]]] = {fid: [] for fid in found}
    rows = {(row[0], row[1]): row for row in TRANSITIONS}
    by_seq = {e["seq"]: e for e in entries}
    # The findings each scan call reported, by the call's sequence number, and the findings a verifier drop holds.
    sourced = _sourced(found)
    reopenable: set[str] = set()
    before = _Before()
    quieted: dict[str, set[int]] = {}
    # The verdict entries that moved a finding on replies that settle nothing, by the older rule.
    unsettled: set[int] = set()
    # Those of them that verified a finding which a later retest reproduced by today's rule, for a reader that asks (`older`).
    shown_since: set[int] = set()

    def quiet(f: dict[str, Any]) -> set[int]:
        if f["id"] not in quieted:
            quieted[f["id"]] = _mcp_fuzz_quiet(reader, f, replays.get("mcp", {})) if f.get("lane") == "mcp" else set()
        return quieted[f["id"]]

    unquieted: dict[str, set[int]] = {}

    def unquiet(f: dict[str, Any]) -> set[int]:
        if f["id"] not in unquieted:
            unquieted[f["id"]] = _mcp_fuzz_unquiet(f, replays.get("mcp", {})) if f.get("lane") == "mcp" else set()
        return unquieted[f["id"]]

    for entry in entries:
        kind, data = entry.get("kind"), entry.get("data")
        if not isinstance(data, dict):
            continue
        if kind == "call":
            named = data.get("replay_of")
            if isinstance(named, dict) and isinstance(named.get("finding"), str) and named["finding"] in life:
                life[named["finding"]].append(entry)
            _scan_reopens(reader, found, entry, data, sourced, reopenable, before, by_seq, reopen, quiet, unquiet)
            continue
        if kind == REJECTED:
            f = found.get(data.get("finding")) if isinstance(data.get("finding"), str) else None
            # The statement is asked first: one that does not verify with the operator's pair moves
            # nothing and is named, whatever its shape and whether or not its finding was reported; it never raises.
            if not signed(entry):
                if f is not None:
                    life[f["id"]].append(entry)
                if unverified is not None and not paired(entry):
                    unverified.append(entry["seq"])
                continue
            if f is None:
                _unlisted(reader, entry, by_seq, incomplete, left, unread, unread_tools)
                continue
            life[f["id"]].append(entry)
            ver = _rejection(f, entry)
            row = rows.get((f["status"], kind))
            # A finding already dropped has no row: the first move it took is the one it keeps.
            if row is not None and ver["by"]["kind"] == row[3]:
                if audit.carries_policy(entry):
                    before.keep(f)
                f["status"] = row[2]
                f["verification"] = ver
            continue
        if kind == CONFIRMED:
            _said_yes(reader, found, entry, by_seq, life, before, rows, signed, incomplete)
            continue
        if kind == AI_VERDICT and ai:
            result = data.get("result")
            moves = AI_VERDICT_KINDS.get(result) if isinstance(result, str) else None
        elif kind in VERDICTS or kind in RETESTS:
            moves = kind
        else:
            continue
        fid = data.get("finding")
        f = found.get(fid) if isinstance(fid, str) else None
        if f is None:
            _unlisted(reader, entry, by_seq, incomplete, left, unread, unread_tools)
            continue
        if kind == AI_VERDICT and f.get("lane") != "ai":
            raise FindingError(f"audit entry {entry['seq']} is a {kind} verdict for finding {f['id']}, which is not of lane 'ai'")
        now = before.read(f, entry)
        if kind in RETESTS and not _retest_readable(f, entry):
            # A retest of a finding no retest row starts from moves nothing, as every verdict with no row does.
            life[f["id"]].append(entry)
            f.update(now)
            continue
        life[f["id"]].append(entry)
        own = lane_row(f.get("lane"), f"finding {f['id']}")
        if reopen and resettle and kind in VERDICTS and f["status"] == "dropped" and (f["verification"] or {}).get("chain_seq") in unsettled:
            f["status"], f["reproduce"], f["verification"] = "candidate", {}, None
            reopenable.discard(f["id"])
            now = before.reopened(f, now)
        held = own.judged_again(reader, f, entry, replays[own.name], by_seq, moved.get(f["id"]))
        replayed = held[0] if kind in RETESTS and held is not None else None
        if replayed is not None and held is not None:
            # A retest keeps the reproduce block it replayed, the proof any later retest replays too; its verification
            # block is the retest's own.
            held = (f["reproduce"], FoundBack(held[1]) if kind == RETEST_REPRODUCED else held[1])
        row = rows.get((f["status"], moves)) if moves is not None else None
        if row is not None and held is not None and data["by"]["kind"] == row[3]:
            if own.name == REPLAY_CALL[0] and _unsettled_before(f, entry, replays[own.name]):
                if resume is not None and row[2] == "dropped":
                    resume[f["id"]] = entry["seq"]
                    f.update(now)
                    continue
                unsettled.add(entry["seq"])
            f["status"] = row[2]
            if replayed is not None and retested is not None:
                retested[f["id"]] = (held[1], replayed, f["verification"]["chain_seq"])
            f["reproduce"], f["verification"] = held
            before.held.pop(f["id"], None)
            # Only a verifier drop reopens on a later scan; a verified finding keeps its verdict.
            if f["status"] == "dropped" and reopen:
                reopenable.add(f["id"])
        else:
            if held is None or data["by"]["kind"] != VERIFIER["kind"] or not before.ends(f, moves):
                f.update(now)
            # Asked of the state the retest was read on: the one without a person's older entry when the retest ended that entry.
            if held is not None and _settled_since(f, entry, moves, unsettled, replays[own.name]):
                if f["status"] == "verified":
                    # No move leads from verified to verified, so the first verdict stays the finding's, and only its mark goes.
                    shown_since.add(f["verification"]["chain_seq"])
                elif older is not None:
                    # For a reader that asks alone, so an older report still names the first entry.
                    f["verification"] = held[1]
    if older is not None:
        older.extend(fid for fid in sorted(found) if (found[fid]["verification"] or {}).get("chain_seq") in unsettled - shown_since)
    return life


def other_table(lane: Any, data: Mapping[str, Any]) -> bool:
    """Whether a verdict of `lane`, one of TABLE_LANES, states the hash of another table than that lane's today: text of a hash's
    form, and not today's.

    Such a verdict moves nothing, a drop like any other, and the finding is the candidate it was, to be verified by today's
    table. Its lane still holds the calls it cites to every rule before it asks this. A forged hash gains nobody anything,
    since it moves nothing; with today's hash, anything else that differs is refused."""
    row = LANES.get(lane) if lane in TABLE_LANES else None
    stated = data.get("table_sha256")
    return (row is not None and row.verify is not None and isinstance(stated, str) and records.SHA256.fullmatch(stated) is not None
            and stated != row.verify.table_sha256())


def old_table(f: Mapping[str, Any], named: Sequence[Mapping[str, Any]]) -> int | None:
    """The chain entry of a candidate's newest verdict when another table made it, or None; `named` is its `lifecycle`."""
    verdicts = [e for e in named if e.get("kind") in VERDICTS]
    return verdicts[-1]["seq"] if verdicts and f.get("status") == "candidate" and other_table(f.get("lane"), verdicts[-1]["data"]) else None


def old_verified(f: Mapping[str, Any], named: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a candidate holds a reproduced verdict of another table, so a change of the rules took a verified finding away; a
    later verdict that did not verify it again takes nothing of that back."""
    return f.get("status") == "candidate" and any(VERDICTS.get(str(e.get("kind"))) == "reproduced" and other_table(f.get("lane"), e["data"]) for e in named)


def retired(f: Mapping[str, Any]) -> str | None:
    """Why no fresh call can judge a finding of a template, an attack, a weak TLS word or a cloud setting Knight no longer looks for, or
    None. The word stays known for good (parse.NUCLEI_RETIRED, verify/identity.py and verify/capture.py RETIRED, parse.cloud_retired),
    so the finding stays listed."""
    if f.get("lane") == CLOUD_LANE:
        return CLOUD_RETIRED if _cloud_gone(f) else None
    std = f.get("standards") or {}
    gone = {"infra": lambda: ((f.get("found_by") or {}).get("profile"), std.get("template")) in parse.NUCLEI_RETIRED, "identity": lambda: std.get("attack") in identity.RETIRED,
            "capture": lambda: capture.retired(std.get("tls_version"), std.get("cipher"))}
    lane = str(f.get("lane"))
    return f"{RETIRED[lane]}, {RETIRED_CLOSES}" if lane in gone and gone[lane]() else None


def outdated(f: Mapping[str, Any], named: Sequence[Mapping[str, Any]]) -> str | None:
    """What a change of Knight's own rules did to a candidate, in the words the listing and section 6 share, or None: another
    table made its newest verdict, or Knight no longer looks for what it names, and then nothing can verify it again."""
    if f.get("status") != "candidate":
        return None
    seq, why = old_table(f, named), retired(f)
    return why if seq is None else f"{OLD_TABLE.format(seq=seq)}; {why or VERIFY_AGAIN}"


def _retired_replay(f: dict[str, Any]) -> str | None:
    """`retired` as a row's `replayable` says it."""
    why = retired(f)
    return None if why is None else f"finding {f['id']}: {why}"


def _set_aside(found: Mapping[str, Mapping[str, Any]], life: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, int]:
    """For each candidate, the entry of its newest verdict that would have moved it, were the table that made it today's."""
    old = {fid: [e["seq"] for e in life[fid] if VERDICTS.get(str(e.get("kind"))) in ("reproduced", "not_reproduced") and other_table(f.get("lane"), e["data"])]
           for fid, f in found.items() if f.get("status") == "candidate"}
    return {fid: seqs[-1] for fid, seqs in old.items() if seqs}


def _unlisted(reader: records.Reader, entry: dict[str, Any], by_seq: dict[int, dict[str, Any]], incomplete: bool, left: Collection[str],
              unread: Collection[str], unread_tools: Collection[tuple[str, str]]) -> None:
    """Return when a verdict or a rejection of a finding this read does not list may be passed over; else FindingError."""
    kind, fid = entry["kind"], entry["data"].get("finding")
    # With a record capped at read, an entry naming a finding no judged record reports is not judged, not a chain
    # error: the capped record's findings could not be computed, and its scrubbed id cannot be matched, so an unknown
    # finding is left not judged while the scan is incomplete. collect_complete refuses the incomplete scan for every
    # signed or scored reader, so this hides nothing from them.
    if incomplete or (isinstance(fid, str) and fid in left):
        return
    if kind == REJECTED:
        # A rejection cites no call, so while a left-out record is unread, one the operator signed may be of it.
        if unread or unread_tools:
            return
        raise FindingError(f"audit entry {entry['seq']} is a {kind} entry for {fid!r}, which no record the audit chain vouches for reported")
    # knight verify --ai judges the finding its own discovery attack gives, so an AI_VERDICT entry whose discovery record
    # is one the ai row builds no finding from (pyrit_unread) names a finding collect never lists, and stops no listing,
    # as that record does not.
    if _excused(entry, by_seq, unread, unread_tools) or (kind == AI_VERDICT and _ai_discovery_unread(reader, entry, by_seq)):
        return
    raise FindingError(f"audit entry {entry['seq']} is a {kind} verdict for {fid!r}, which no record the audit chain vouches for reported")


def _excused(entry: dict[str, Any], by_seq: dict[int, dict[str, Any]], unread: Collection[str],
             unread_tools: Collection[tuple[str, str]] = ()) -> bool:
    """Whether a verdict that names a finding nobody knows may be one on a finding of a lane in `unread`, or of a lane's tool in
    `unread_tools`, whose record this read could not read: every call it cites is a call of such a lane or tool, or it is an
    inconclusive one that cites none and so moves nothing. Any other verdict is refused as ever."""
    if not unread and not unread_tools:
        return False
    data = entry["data"]
    named = data.get("replay_entries")
    ref = data.get("replay_entry")
    # knight verify writes a null replay_entry, and no replay_entries, for a verdict that cites no call (verifier._append).
    cited = named if isinstance(named, list) else [ref] if ref is not None else []
    if not cited:
        return entry.get("kind") == "finding_replay_inconclusive"
    calls = [by_seq.get(n) if type(n) is int else None for n in cited]
    return all(_call_of(call, unread) or any(_call_of(call, (lane,)) and call is not None and call["data"].get("tool") == tool for lane, tool in unread_tools)
               for call in calls)


def _rejection(f: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    """The verification block a `finding_rejected` entry gives once it holds; FindingError says why it does not.

    It checks the entry's shape: the statement names this engagement, this
    finding and the same reason, and the entry carries a signature and a
    signer. Whether the operator signed the statement is checked before it,
    with the operator's pair (_operator_signed), so only a signed entry is
    held to this shape. The rejection has no evidence
    of its own, so the block's evidence is null, and a verified finding keeps
    the reproduce block of its replay.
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
    # The stored signature is the Ed25519 hex of the history or the pair's format 2 document; report lint checks which by place.
    if not isinstance(data.get("signature"), (str, dict)) or not isinstance(signer, dict) or not isinstance(signer.get("kind"), str):
        raise FindingError(f"{where} carries no signature and signer")
    return {"result": "rejected", "by": {"kind": "tester", "name": operator}, "time": entry["time"], "chain_seq": seq, "evidence_sha256": None, "reason": reason}


def runs_sha256(body: dict[str, Any]) -> str:
    """The SHA-256 of the two runs a variant call's record holds, in the one form a person's yes binds them (runs_shown)."""
    return hashlib.sha256(json.dumps(body["workflow_variants"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _waits(f: dict[str, Any], named: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The verdict entry a person may confirm business logic finding `f` on: the last verdict among the entries that named
    it, when its reason is one a person answers (verify/workflow.WAITS); None for any other finding."""
    last = next((e for e in reversed(named) if e.get("kind") in VERDICTS), None)
    held = judged_kind(f) is WORKFLOW_KIND and last is not None and last["data"].get("reason") in workflow.WAITS
    return last if held else None


def _confirmation(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], by_seq: dict[int, dict[str, Any]],
                  named: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a signed `finding_confirmed` entry gives once it holds; FindingError says why
    it does not. `named` holds the entries that named the finding before it.

    The statement names this engagement, this finding, the reason the entry gives, the verdict it answers and the SHA-256 of
    the two runs the person was shown. The head the statement names is an entry of this chain, at or after that verdict and before this entry. That
    verdict must give one of WAITS and rest on the call whose record gives that hash. None
    when another verdict or a later variant call named the finding before the yes: the person was shown an earlier pair of
    runs, so it is stale and moves nothing."""
    seq, data = entry["seq"], entry["data"]
    where = f"audit entry {seq}, a {CONFIRMED} entry for finding {f['id']},"
    reason, statement, signer, verdict = data.get("reason"), data.get("statement"), data.get("signer"), data.get("verdict_entry")
    try:
        said = json.loads(statement) if isinstance(statement, str) else None
    except ValueError:
        said = None
    if not isinstance(said, dict):
        raise FindingError(f"{where} carries no signed statement")
    if (said.get("confirm"), said.get("engagement"), said.get("finding"), said.get("reason"), said.get("verdict_entry"), said.get("runs_sha256"),
        said.get("went_otherwise")) != ("finding", entry.get("engagement"), f["id"], reason, verdict, data.get("runs_sha256"), data.get("went_otherwise")):
        raise FindingError(f"{where} carries a statement that names another engagement, finding, reason, verdict, pair of runs or step than the entry does")
    head = said.get("head")
    at = head.get("seq") if isinstance(head, dict) else None
    if type(at) is not int or type(verdict) is not int or not verdict <= at < seq or at not in by_seq or head != {"seq": at, "hash": by_seq[at].get("hash")}:
        raise FindingError(f"{where} carries a statement that names no head of this chain between its verdict and itself")
    operator = said.get("operator")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > REASON_MAX or not isinstance(operator, str) or not 1 <= len(operator) <= NAME_MAX:
        raise FindingError(f"{where} states no reason or no operator a finding record can hold")
    if not isinstance(data.get("signature"), (str, dict)) or not isinstance(signer, dict) or not isinstance(signer.get("kind"), str):
        raise FindingError(f"{where} carries no signature and signer")
    if f["status"] != "candidate":
        return None
    before = [e for e in named if type(verdict) is int and e["seq"] <= verdict]
    last = _waits(f, before)
    if last is None or last["seq"] != verdict:
        raise FindingError(f"{where} answers entry {verdict!r}, which is no verdict that leaves this finding for a person to confirm")
    if _waits(f, named) is not last:
        return None
    # The verdict was judged again as it was read (_record_judged_again), so its call and its evidence hold.
    source = last["data"][WORKFLOW_KIND.block]["source_entry"]
    scan = by_seq[source]
    try:
        body = reader.read_record(scan["data"])
    except records.RecordError as exc:
        raise FindingError(f"{where} rests on entry {source}, whose record cannot be read: {exc}") from exc
    if runs_sha256(body) != data.get("runs_sha256"):
        raise FindingError(f"{where} names another pair of runs than its variant call's record holds")
    if data.get("went_otherwise") != workflow.went_otherwise(body["workflow_variants"], f["standards"]["skip"]):
        raise FindingError(f"{where} names other steps that went otherwise than its two runs show")
    if source != max(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < seq):
        return None
    evidence = last["data"].get("evidence_sha256")
    reproduce = {WORKFLOW_KIND.block: {"source_entry": source}, "run_id": scan["data"]["run_id"], "chain_seq": source, "evidence_sha256": evidence}
    return reproduce, {"result": "confirmed", "by": {"kind": "tester", "name": operator}, "time": entry["time"], "chain_seq": seq,
                       "evidence_sha256": evidence, "reason": reason}


SHOWN_CHANGES = 20  # the changing requests of one step the confirm screen lists, each a line; the rest are a count


def _run_lines(rows: list[dict[str, Any]], name: str, places: list[int]) -> list[str]:
    """One run of a variant call's record as lines a person reads: its steps under the numbers of the signed list (`places`),
    each with the requests it sent, and how the run ended. Requests that change nothing are counted, not listed, but for the
    page each changing one led to, one sent again with the same answer is one line, and a step lists SHOWN_CHANGES at most and
    counts the rest, so a page that sends hundreds cannot bury the rest. An answer that is not the target's says whose it is."""
    mine = [r for r in rows if r.get("run") == name]
    (head,) = [r for r in mine if r["kind"] == "run"]
    steps = {r["step"]: r for r in mine if r["kind"] == "step"}
    requests = [r for r in mine if r["kind"] == "request"]
    # By place, since a dict's equal is not the same request.
    ends = {id(workflow.led_to(requests, at)) for at, r in enumerate(requests) if r["state_changing"]}
    lines: list[str] = []
    for n in range(1, max(places) + 1):
        if n not in places:
            lines += ["", f"step {n} LEFT OUT"]
            continue
        at = places.index(n) + 1
        lines += ["", f"step {n} {steps[at]['type']}{'' if steps[at]['ran'] else ', did not run whole'}"]
        sent: dict[str, int] = {}
        reads = 0
        for r in requests:
            if r["step"] != at:
                continue
            if r["method"] in parse.SAFE_METHODS and id(r) not in ends:
                reads += 1
                continue
            line = f"  {r['method'] or '(method not kept)'} {r['path_template'] or '(path not kept)'} -> {_answered(r)}{', may change data' if r['state_changing'] else ''}"
            sent[line] = sent.get(line, 0) + 1
        lines += [line if n == 1 else f"{line}, {n} times" for line, n in list(sent.items())[:SHOWN_CHANGES]]
        lines += [f"  and {len(sent) - SHOWN_CHANGES} more that may change data, not shown"] if len(sent) > SHOWN_CHANGES else []
        lines += [f"  and {reads} that only read{'s' if reads == 1 else ''}"] if reads else []
    last = steps[max(steps)]
    return [*lines[1:], "", f"last page: {'none' if head['final_status'] is None else head['final_status']}",
            f"marker before the last step: {'yes' if head['marker_before'] else 'no'}", f"marker at the end: {'yes' if last['marker_seen'] else 'no'}"]


def _answered(r: dict[str, Any]) -> str:
    """What answered request `r` of a run, in words: the target's status, or that it was not the target."""
    if r["blocked"]:
        return "stopped by the browser, never sent"
    if r["relay_answer"]:
        return f"{'no answer' if r['status'] is None else r['status']} from Knight's relay, not the target"
    return "no answer" if r["status"] is None else str(r["status"])


def runs_shown(body: dict[str, Any], width: int = 64) -> list[str]:
    """The two runs of a variant call's record side by side, for the person who confirms or rejects the finding: the full
    run in the left column, the run without the step in the right, step by step under the signed list's own numbers, and
    beneath them where each run's last changing requests led and which other steps went otherwise, or that Knight's own cap cut
    the call (RUNS_CUT). Each
    line is a path template, a status or Knight's own word: no typed value, marker, header or body. A line longer than its
    column goes on under itself behind a mark no path holds, so nothing is cut and no path starts a line of its own."""
    rows = body["workflow_variants"]
    skip, steps = rows[0]["skip"], len([r for r in rows if r.get("run") == "full" and r["kind"] == "step"])
    left, right = (_blocks(_run_lines(rows, name, places)) for name, places in
                   (("full", list(range(1, steps + 1))), ("skipped", [n for n in range(1, steps + 1) if n != skip])))
    out = [f"{'FIRST RUN: every step':<{width}} | SECOND RUN: step {skip} left out"]
    for a, b in zip([*left, _led(rows, "full", steps)], [*right, _led(rows, "skipped", steps - 1)], strict=True):
        a, b = ([line for text in part for line in _wrapped(terminal(text), width)] for part in (a, b))
        out += [f"{'-' * width} | {'-' * width}",
                *(f"{a[i] if i < len(a) else '':<{width}} | {b[i] if i < len(b) else ''}".rstrip() for i in range(max(len(a), len(b))))]
    ends = [set(_led(rows, name, last)[1:]) for name, last in (("full", steps), ("skipped", steps - 1))]
    if any("(path not kept)" in line for each in ends for line in each):
        out += ["", "The two runs led to pages that Knight could not both name, so it cannot say whether they are one page."]
    elif ends[0] != ends[1]:
        out += ["", "The two runs did not end alike: see where each one's last requests led, above."]
    if run_cut(body):
        return [*out, "", RUNS_CUT]  # in place of which steps went otherwise, which may be Knight's own doing
    other = otherwise_words(skip, workflow.went_otherwise(rows, skip))
    return [*out, "", other] if other else out


RUNS_CUT = ("Knight's own cap on bytes cut this call: a page may lack its marker, and a request its answer, because Knight stopped it and not because the "
            "target refused it. These two runs cannot be compared, and nobody can confirm the finding on them.")


def otherwise_words(skip: int, other: list[int]) -> str | None:
    """Which steps beside `skip` went otherwise in the run without it (workflow.went_otherwise), for the screen and the
    report, or None."""
    return (f"Beside step {skip}, {'step' if len(other) == 1 else 'steps'} {', '.join(map(str, other))} went otherwise in the second run: "
            "the target did not take there all it took in the first.") if other else None


def _led(rows: list[dict[str, Any]], name: str, last: int) -> list[str]:
    """Where the changing requests of run `name`'s last step led, once each."""
    requests = [r for r in rows if r.get("run") == name and r["kind"] == "request"]
    ends = [workflow.led_to(requests, at) for at, r in enumerate(requests) if r["step"] == last and r["state_changing"]]
    found = list(dict.fromkeys(f"  {e['path_template'] or '(path not kept)'} -> {_answered(e)}" for e in ends))
    more = [f"  and {len(found) - SHOWN_CHANGES} more, not shown"] if len(found) > SHOWN_CHANGES else []
    return ["the last step's changing requests led to:", *(found[:SHOWN_CHANGES] or ["  none sent"]), *more]


def _wrapped(line: str, width: int) -> list[str]:
    """`line` cut to `width`, each part after the first behind four spaces and a sign."""
    rest = range(width, len(line), width - 6)
    return [line[:width], *(f"    > {line[i:i + width - 6]}" for i in rest)]


def _blocks(lines: list[str]) -> list[list[str]]:
    """`lines` cut at each empty one."""
    out: list[list[str]] = [[]]
    for line in lines:
        out += [[]] if not line else []
        out[-1] += [line] if line else []
    return out


# What the person who confirms is told beside the two runs, in Knight's words.
CONFIRM_ASKS = ("Only the second run left the step out. The first run had done it as the same account, and so had the map before it. Confirm only "
                "if you checked that the target does not keep the step on the account and that the last page of the second run is that run's own.")
CONFIRM_WAITS = ("finding {fid} does not wait for a person: only a business logic finding whose last knight verify verdict says the target took "
                 "the final request without the step is confirmed")
CONFIRM_NEWER = "finding {fid} was reported by a later variant call, at audit chain entry {seq}; run knight verify first, so you are shown that call's two runs"
CONFIRM_UNSEEN = "--seen {seen} is not the SHA-256 of the two runs finding {fid} rests on; read them again, and give the one printed beneath them"


def to_show(engagement: str, finding_id: str, public_key: Path, verified_scope: dict[str, Any]
            ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]], str | None]:
    """A business logic finding knight verify has judged, its last verdict entry, the record of the variant call that verdict
    rests on and the chain they were read from, at its head, for a person to read whatever the verdict says; and why
    they may not confirm it, or None when they may. FindingError when there are no two runs to show."""
    from knight import audit

    chain = audit.entries(engagement)
    head = chain[-1]["seq"] if chain else -1
    reader = records.open(engagement) if chain else None
    found, life, _capped = _read(engagement, head, reader, public_key=public_key, verified_scope=verified_scope) if chain else ({}, {}, [])
    f = found.get(finding_id)
    if f is None:
        raise FindingError(f"no finding {finding_id} is recorded for {engagement!r}")
    last = next((e for e in reversed(life[finding_id]) if e.get("kind") in VERDICTS), None)
    if judged_kind(f) is not WORKFLOW_KIND or last is None:
        raise FindingError(CONFIRM_WAITS.format(fid=finding_id))
    source, newest = last["data"][WORKFLOW_KIND.block]["source_entry"], max(s["chain_seq"] for s in f["sources"])
    why = None
    if f["status"] != "candidate":
        why = f"finding {finding_id} is already {f['status']}, at audit chain entry {f['verification']['chain_seq']}"
    elif _waits(f, life[finding_id]) is None:
        why = CONFIRM_WAITS.format(fid=finding_id)
    elif source != newest:
        why = CONFIRM_NEWER.format(fid=finding_id, seq=newest)
    try:
        return f, last, reader.read_record(next(e for e in chain if e["seq"] == source)["data"]), chain, why
    except records.RecordError as exc:
        raise FindingError(str(exc)) from exc


def to_confirm(engagement: str, finding_id: str, public_key: Path, verified_scope: dict[str, Any]
               ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """The finding a person may confirm, the verdict entry it waits on, the record of the variant call that verdict rests on
    and the chain they were read from, at its head; FindingError when nothing waits for them there."""
    f, waits, body, chain, why = to_show(engagement, finding_id, public_key, verified_scope)
    if why is not None:
        raise FindingError(why)
    return f, waits, body, chain


def waiting(f: dict[str, Any], named: list[dict[str, Any]]) -> str | None:
    """Why business logic candidate `f` is still one, for the listing: its last verdict's own fixed words, or that a confirmation
    after it did not count; None for any other finding."""
    if judged_kind(f) is not WORKFLOW_KIND or f["status"] != "candidate":
        return None
    last = next((e for e in reversed(named) if e.get("kind") in VERDICTS), None)
    if last is None:
        return "not judged yet: run knight verify"
    yes = next((e["seq"] for e in reversed(named) if e.get("kind") == CONFIRMED and e["seq"] > last["seq"]), None)
    if yes is not None:
        return f"a confirmation at audit chain entry {yes} is not counted: it counts with --pub and --scope, when that scope takes its signer and no later call is newer"
    held = "waits for a person: knight findings confirm shows its two runs" if _waits(f, named) is not None else "no person can confirm it yet; knight findings confirm shows its two runs"
    return f"{held}. Its last verdict: {last['data'].get('reason')}"


def confirm(
    engagement: str,
    finding_id: str,
    seen: str,
    reason: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """The tester of record says yes to a business logic finding: append a signed `finding_confirmed` entry and return it.

    `seen` is the SHA-256 printed beneath the two runs (runs_shown, runs_sha256), so the yes names the runs the person was
    shown and no others. The finding must wait for a person at the chain's head (to_confirm). The statement, its signature,
    the passkey and the check under the chain's write lock are a rejection's (_say).
    """
    _may_say(engagement, CONFIRMED, reason, operator, verified_scope)
    f, waits, body, chain = to_confirm(engagement, finding_id, public_key, verified_scope)
    if seen != runs_sha256(body):
        raise FindingError(CONFIRM_UNSEEN.format(seen=seen, fid=finding_id))
    return _say(engagement, f, CONFIRMED, {"verdict_entry": waits["seq"], "runs_sha256": seen,
                 "went_otherwise": workflow.went_otherwise(body["workflow_variants"], f["standards"]["skip"])}, reason, operator, private_key, public_key,
                chain=chain, verified_scope=verified_scope, passkey_signer=passkey_signer)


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
    `audit.acknowledge` signs: the key file's signer pair, as a reject document, and when the scope lists passkey
    approvers a passkey over the same statement, held to the scope's
    `approval_signers` by `passkey.check_document`. The settings in force and
    the passkey's counter are recorded, then the entry with its signer and
    the assertion, behind the chain's signer_pair entry when
    the chain holds none yet. Under the chain's write lock the head
    must still be in the chain and no later entry may have moved or named
    the finding in a way TRANSITIONS reads, so a verdict or another rejection
    that landed while this one was signed refuses it.
    """
    from knight import audit

    _may_say(engagement, REJECTED, reason, operator, verified_scope)
    chain = audit.entries(engagement)
    f = next((g for g in collect(engagement, chain[-1]["seq"], public_key=public_key, verified_scope=verified_scope) if g["id"] == finding_id), None) if chain else None
    if f is None:
        raise FindingError(f"no finding {finding_id} is recorded for {engagement!r}")
    if f["status"] == "dropped":
        raise FindingError(f"finding {finding_id} is already dropped, at audit chain entry {f['verification']['chain_seq']}")
    return _say(engagement, f, REJECTED, {}, reason, operator, private_key, public_key, chain=chain, verified_scope=verified_scope,
                passkey_signer=passkey_signer)


# What each of the two things a person says of a finding is called in a refusal and in the passkey's prompt.
SAYS = {REJECTED: ("rejection", "reject"), CONFIRMED: ("confirmation", "confirm")}


def _may_say(engagement: str, kind: str, reason: str, operator: str, verified_scope: dict[str, Any]) -> None:
    """Raises FindingError when the scope is another engagement's, or the operator or the reason is one no finding record
    can hold."""
    if verified_scope.get("engagement") != engagement:
        raise FindingError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    if not isinstance(operator, str) or not 1 <= len(operator) <= NAME_MAX:
        raise FindingError(f"the scope's operator must be 1 to {NAME_MAX} characters for a finding record to name it")
    if not reason.strip() or len(reason) > REASON_MAX:
        raise FindingError(f"a {SAYS[kind][0]} needs a reason of 1 to {REASON_MAX} characters")


def _say(engagement: str, f: dict[str, Any], kind: str, more: dict[str, Any], reason: str, operator: str, private_key: Path, public_key: Path, *,
         chain: list[dict[str, Any]],
         verified_scope: dict[str, Any], passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None) -> dict[str, Any]:
    """Sign and append the entry of `kind` (SIGNED_AS) by which the tester of record moves finding `f`, as reject says;
    the statement carries the hash of the scope and the signer policy it is held to, and the entry a passkey's whole assertion,
    so every reader verifies the assertion (audit.borne_out) and a person can read the policy. `more` is what the statement and the entry both hold beside the finding and the reason, and `chain` the entries `f` was
    read from, whose last is the head the statement names. A confirmation is refused too when a verdict or a later variant
    call named the finding meanwhile, since the person was shown an earlier pair of runs."""
    from knight import audit, passkey, scope

    word, act = SAYS[kind]
    finding_id = f["id"]
    head = {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]}
    statement = json.dumps({"engagement": engagement, SIGNED_AS[kind]: "finding", "finding": finding_id, "status": f["status"], "head": head,
                            "reason": reason, "operator": operator, "time": audit._now(),
                            "scope_sha256": hashlib.sha256(scope.canonical_bytes(verified_scope)).hexdigest(),
                            "signer_policy": passkey.signer_policy(verified_scope), **more}, sort_keys=True).encode()
    try:
        # The pair's format 2 document, both halves checked against the public pair before a passkey is asked.
        document, _ = audit.sign_statement(SIGNED_AS[kind], statement, private_key, public_key, chain=chain)
    except audit.AuditError as exc:
        raise FindingError(str(exc)) from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"{act} finding {finding_id} at audit chain entry {head['seq']} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what=f"to {act} a finding")
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise FindingError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning
    moves = {row[1] for row in TRANSITIONS}

    def unmoved(now: list[dict[str, Any]]) -> str | None:
        if len(now) <= head["seq"] or {"seq": now[head["seq"]]["seq"], "hash": now[head["seq"]]["hash"]} != head:
            return f"the audit chain of {engagement!r} no longer holds entry {head['seq']}, which this {word} was signed at"
        for e in now[head["seq"] + 1 :]:
            d = e.get("data")
            if e.get("kind") in (moves if kind == REJECTED else {*moves, *VERDICTS}) and isinstance(d, dict) and d.get("finding") == finding_id:
                return f"finding {finding_id} was named by a {e['kind']} entry at audit chain entry {e['seq']} while this {word} was signed; check it with knight findings and {act} it again"
        newer = reported_after(f, head["seq"], now) if kind == CONFIRMED else None
        return CONFIRM_NEWER.format(fid=finding_id, seq=newer) if newer is not None else None

    try:
        return audit.append_signed(engagement, kind, {"finding": finding_id, "reason": reason, **more, "statement": statement.decode(), "signature": document, "signer": signer,
                                                         **({"passkey": doc["passkey"]} if "passkey" in doc else {})},
                                   operator, private_key, public_key, unmoved)
    except audit.AuditError as exc:
        raise FindingError(str(exc)) from exc


def _proof_entries(f: dict[str, Any]) -> list[Any]:
    """The replay entries a finding's reproduce block names, in chain order: the calls it was proved on."""
    held = (f.get("reproduce") or {}).get("replays")
    return [r.get("chain_seq") for r in held if isinstance(r, dict)] if isinstance(held, list) else []


def proof_page(engagement: str, f: dict[str, Any]) -> Mapping[str, Any] | None:
    """The page the target gave the request without the attack value when the finding was proved (web.proof_page), read
    from the records its reproduce block names, for knight verify --retest; the chain reader finds the same one in the
    replays it holds (_judged_again). RecordError when one of those records cannot be read."""
    named = _proof_entries(f)
    _head, entries = records.counted(engagement)
    reader = records.open(engagement)
    return web.proof_page([reader.read_record(e["data"]).get("responses") or [] for e in entries if e.get("seq") in named and e.get("kind") == "call"])


def _proof_page_held(f: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> Mapping[str, Any] | None:
    """proof_page from the replays a chain read holds already."""
    return web.proof_page([replays[n][1].get("responses") or [] for n in _proof_entries(f) if n in replays])


def answered_elsewhere(f: dict[str, Any], bodies: Sequence[Mapping[str, Any]], before: int | None = None) -> bool:
    """Whether a replay call of web finding `f`, by its record's body, went to an address none of the finding's scans was
    answered from, so its replies may be another machine's. An address is compared as
    run.same_address compares it, so a mapped spelling is no other machine; a call or a scan with no address recorded is
    one nothing is known of, and matches none. `before` leaves out each scan at that chain entry or later: the reader
    holds every scan up to its head, and a verdict is held to those that stood before its first replay."""
    from knight import run

    seen = [s.get("resolved_address") for s in f["sources"] if before is None or s["chain_seq"] < before]
    return any(not any(run.same_address(at, (body.get("call") or {}).get("resolved_address")) for at in seen) for body in bodies)


def _web_judged_again(f: dict[str, Any], replies: list[list[Any]], stated: list[Any], *, several: bool, retest: bool,
                      elsewhere: bool, first: Mapping[str, Any] | None = None) -> web.Verdict:
    """The verdict the replies of a recorded web verdict give, judged again as the verifier judged them; `first` is the
    page a retest's answer is held to (web.judge_retest), and `elsewhere` whether one of the replies came from an address
    no scan saw the finding at (answered_elsewhere).

    A verdict written by an older Knight could drop or verify a finding, or call a retest fixed or still
    open, on replies that settle nothing (web._inconclusive_if_unsettled, web._inconclusive_if_a_filters). When today's rule does not give what the entry `stated` and the rule before it gives
    exactly that, the entry is not forged and stands as it was written, so an older chain and a report signed over it
    still read the same, and collect names each such finding (`older`). So does one written before a reply from another
    address settled nothing (web.held_to_place). Such a drop is open to the next knight verify at
    once (`resume`), and a later scan reopens it as it does any other."""
    judge: Callable[..., web.Verdict]
    if retest:
        judge = functools.partial(web.judge_retest_replays if several else web.judge_retest, first=first)
    else:
        judge = web.judge_replays if several else web.judge
    given = replies if several else replies[0]
    replied = judge(f, given)
    got = web.held_to_place(replied, retest=retest) if elsewhere else replied
    if list(got) == stated:
        return got
    # Newest rule first: the one before the address was asked, then the one before the replies had to settle anything.
    if list(replied) == stated:
        return replied
    before = judge(f, given, settled_only=False)
    return before if list(before) == stated else got


def _unsettled_before(f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> bool:
    """Whether a web verdict that held and moved its finding rests on replies that settle nothing, as one can only by the older
    rule, or on a reply from an address no scan saw the finding at, as one can only by
    the rule before that was asked (_web_judged_again). A record's own verdict cites no replay. A callback's drop does
    when its words are the ones the older rule gave, on silence: it held word for word, so its words say which."""
    data = entry["data"]
    if "callback" in data:
        return data["result"] == "not_reproduced" and not data["reason"].endswith(web.CALLBACK_SIBLING)
    if _verdict_kind(f, data) is not None or scan_kind(f) is not None:
        return False
    refs = data["replay_entries"] if "replay_entries" in data else [data["replay_entry"]]
    replies = [replays[n][1]["responses"] for n in refs]
    today = (web.judge_retest_replays(f, replies, first=_proof_page_held(f, replays)) if entry["kind"] in RETESTS
             else web.judge_replays(f, replies))
    if answered_elsewhere(f, [replays[n][1] for n in refs], refs[0]):
        today = web.held_to_place(today, retest=entry["kind"] in RETESTS)
    return bool(today.result != data["result"])


def _cited_replies(f: dict[str, Any], where: str, done: list[tuple[int, dict[str, Any], dict[str, Any]]], evidence: list[str], several: bool,
                   sha256: str, header: str) -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """The replies of each finished replay call a verdict cites, in chain order, and what the finding's blocks name of each
    call. FindingError when a record holds a reply to another request, or, for a verdict that names several calls, not as
    many replies as its call asked for. `where` opens each refusal, and `sha256` and `header` are the finding's request's."""
    # A control send, which a row that reads the body adds, wrote the finding's request with the attacked parameter empty.
    control_path = web.control_for(f)
    control_sha256 = None if control_path is None else request_bytes(f["location"]["method"], control_path, header)[1]
    replies: list[list[Any]] = []
    held: list[dict[str, Any]] = []
    for (n, cdata, body), digest in zip(done, evidence, strict=True):
        responses = body.get("responses")
        if not isinstance(responses, list) or any(
                isinstance(r, dict) and r.get("request_sha256") not in (None, control_sha256 if r.get("control") is True else sha256) for r in responses):
            raise FindingError(f"{where} cites replay entry {n}, whose record holds no replies to this finding's request")
        inputs = body["call"].get("inputs") or {}
        sends, controls = inputs.get("sends", web.SENDS), inputs.get("controls", 0)
        if several and (type(sends) is not int or type(controls) is not int or sends + controls != len(responses)):
            raise FindingError(f"{where} cites replay entry {n}, whose call asked for {sends!r} sends and whose record holds {len(responses)} "
                               f"repl{'y' if len(responses) == 1 else 'ies'}")
        replies.append(responses)
        held.append({"chain_seq": n, "run_id": cdata["run_id"], "evidence_sha256": digest, "sends": sends})
    return replies, held


def _judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]], by_seq: dict[int, dict[str, Any]],
                  moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a verdict entry gives once it holds; FindingError says why it does not.

    A verdict written before `replay_entries` names one replay call in
    `replay_entry` and is read exactly as it was. One that carries
    `replay_entries` names one to three replay calls in chain order, each
    checked as the one call is, with `replay_entry` the last of them, or, for
    an inconclusive verdict on a call that did not finish, that call. An
    inconclusive verdict whose `replay_entry` is None, since its first call
    never reached the chain, may name none; the ones it names are held to the
    same order. Each finished call's record holds as many replies as its
    `sends` input asked for (three when the input is left out) plus its
    `controls` input, and a control reply carries no hash or the hash of the
    finding's request with the attacked parameter empty (web.control_for); the
    replies of all of them, in chain order, are judged again as one replay
    (web.judge_replays), and a reply from an address no scan before them saw
    the finding at settles nothing but a retest that shows it again
    (answered_elsewhere, web.held_to_place).

    None for an inconclusive verdict on a call that did not finish, which
    has no replies to judge again, and for a verdict whose first replay entry
    is older than a source the finding had when the verdict was written,
    which speaks for an earlier state of the target. Both move nothing. So
    does a verdict on replays of the work the finding named before a later
    source took its found_by (`moved`, from _read), each replay older than
    that source: it was judged for the finding as it stood then.
    """
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    # The finding's own row: its replay call's tool and its blocks.
    own = lane_row(f.get("lane"), f"finding {f['id']}")
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != JUDGED_KINDS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {JUDGED_KINDS[kind]}")
    retest = kind in RETESTS
    if "callback" in data and retest:
        raise FindingError(f"{where} carries a callback block, and a finding a callback confirmed is not retested")
    if "callback" in data:
        # A verdict a callback gave cites no replay: it is judged again from the scan's own record and the sealed log.
        return _callback_judged_again(reader, f, entry, by_seq)
    if scan_kind(f) is not None:
        # A request smuggling or cache poisoning finding is judged again on its fresh scans' records.
        return _scan_judged_again(reader, f, entry, replays, by_seq)
    judged = _verdict_kind(f, data)
    if judged is not None:
        # A kind of RECORD_JUDGED cites no replay: it is judged again on its call's own record, and
        # a race condition finding on every finished burst's.
        return _race_judged_again(reader, f, entry, by_seq) if judged is RACE_KIND else _record_judged_again(judged, reader, f, entry, by_seq)
    loc, by = f["location"], f["found_by"]
    # The web lane has two replay profiles pooled in its row.replay_calls (the proxied request and the non-proxied
    # active), so a cited entry must be the one the verifier chooses for this finding's source, not merely one of the
    # two. The scout lane has a single replay call, which the pooling already pins, so no extra check is owed; the mcp
    # row pools the inspect call and the mcp-fuzz calls and judges its verdicts in _mcp_judged_again, which checks the
    # cited call's lane, tool and profile itself; the ai lane's verdicts are knight verify --ai's AI_VERDICT entries,
    # which its own row judges (_ai_judged_again), so none reaches this function.
    want_call = web_replay_call(by.get("tool"), by.get("profile")) if own.name == REPLAY_CALL[0] else None
    header = host_header(loc["host"], loc["scheme"], loc["port"])
    _, sha256 = request_bytes(loc["method"], loc["path"], header)
    ref = data.get("replay_entry")
    several = "replay_entries" in data
    # A retest that cannot confirm stands where an inconclusive verdict does: it may name no replay, or one that did not finish.
    inconclusive = kind in ("finding_replay_inconclusive", RETEST_CANNOT_CONFIRM)
    refs = data["replay_entries"] if several else [ref]
    if several and not (isinstance(refs, list) and (1 if ref is not None or not inconclusive else 0) <= len(refs) <= web.SENDS
                        and all(type(n) is int and 0 <= n < seq for n in refs) and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names replay entries {refs!r}, which are not one to three entries before it in ascending chain order, "
                           "or none for an inconclusive verdict that names no replay entry")
    if inconclusive and ref is None:
        # The first call of the replay was refused or halted before it had a chain entry; nothing to judge, and the verdict moves nothing.
        return None
    done: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
    # Whether a replay it cites is of the work the finding named before a later source took its found_by.
    stood_before = False
    unfinished = []
    for n in refs:
        call = by_seq.get(n) if type(n) is int and 0 <= n < seq else None
        if call is None:
            raise FindingError(f"{where} names replay entry {n!r}, which is not an entry before it")
        if retest:
            _retest_cited(where, f, n, call, data)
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
        work = (named.get("tool"), named.get("profile")) if isinstance(named, dict) else None
        before = moved is not None and work == moved[0] and n < moved[1]
        if (not isinstance(named, dict) or named.get("request_sha256") != sha256 or (work != (by["tool"], by["profile"]) and not before)
                or call_body.get("replay_of") != named or (inputs.get("scheme"), inputs.get("port")) != (loc["scheme"], loc["port"])):
            raise FindingError(f"{where} cites replay entry {n}, a replay of another request")
        stood_before = stood_before or before
        if want_call is not None and not before and (cdata.get("lane"), cdata.get("tool"), cdata.get("profile")) != want_call:
            raise FindingError(f"{where} cites replay entry {n}, a {cdata.get('tool')}/{cdata.get('profile')} call, not "
                               f"the {want_call[1]}/{want_call[2]} replay a {by['tool']}/{by['profile']} finding is verified by")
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
    if stood_before:
        # Judged for the work the finding named before a later source with a row took its place: stale as well.
        return None
    replies, held = _cited_replies(f, where, done, evidence, several, sha256, header)
    if retest and kind == RETEST_FIXED and not any(isinstance(r, dict) and r.get("control") is True for got_replies in replies for r in got_replies):
        raise FindingError(f"{where} is a fixed retest, and its replay holds no control send, so nothing shows the target answered normally")
    stated = [data.get(k) for k in ("result", "criteria", "met", "reason")]
    got = _web_judged_again(f, replies, stated, several=several, retest=retest, elsewhere=answered_elsewhere(f, [body for _n, _cdata, body in done], refs[0]),
                            first=_proof_page_held(f, replays) if retest else None)
    if list(got) != stated:
        raise FindingError(f"{where} does not hold when its replay is judged again: by {web.TABLE_PATH} ({web.table().sha256[:12]}) the replies give {got.result}")
    last = held[-1]
    return own.blocks(want, got.criteria, last["run_id"], ref, last["evidence_sha256"], got.result, got.reason, entry["time"], seq, held if several else None, f["found_by"])


def _replayed_since(entry: dict[str, Any], seq: int) -> bool:
    """Whether a verifier's `entry` cites replay calls and each came after chain entry `seq`."""
    many = entry["data"].get("replay_entries")
    cites = many if isinstance(many, list) else [entry["data"].get("replay_entry")]
    return bool(cites) and all(type(n) is int and n > seq for n in cites)


def _retest_readable(f: dict[str, Any], entry: dict[str, Any]) -> bool:
    """Whether a retest entry is read for finding `f` as it stands at the entry: False when the finding is in a state no
    retest row starts from (a candidate, or one dropped since the retest read it, as by a tester's rejection that landed
    between the retest's read and its append), so the entry moves nothing and the chain stays readable.
    FindingError when the entry cannot stand at all: a retest of a finding of another lane than web
    or of a two-account read's or a WebSocket Origin finding, or, of a verified or fixed finding, one that names another reproduce block than the finding holds or no SHA-256 of
    the scope it ran under."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} entry for finding {f['id']},"
    if f.get("lane") != REPLAY_CALL[0]:
        raise FindingError(f"{where} is a retest of a finding of lane {lane_text(f.get('lane'))}, and only web findings are retested")
    judged = judged_kind(f)
    if judged is not None:
        # A finding of a kind of RECORD_JUDGED is judged on its call's record and never retested (verifier.RETEST_ACCESS
        # RETEST_UPGRADE and RETEST_WORKFLOW), so a retest entry on one cannot stand, whatever state the finding is in.
        raise FindingError(f"{where} is a retest of {_an(JUDGED_PARTS[judged.block].retest)}, which is judged on its {judged.block} call's record "
                           "and never retested")
    if scan_kind(f) is not None:
        raise FindingError(f"{where} is a retest of a {scan_kind(f)} finding, which is judged on fresh scans and never retested")
    if f["status"] not in RETESTED:
        return False
    if data.get("reproduce_sha256") != reproduce_sha256(f):
        raise FindingError(f"{where} names a reproduce block other than the one the finding holds, so it is a retest of another finding or another state of it")
    scope = data.get("scope_sha256")
    if not isinstance(scope, str) or not records.SHA256.fullmatch(scope):
        raise FindingError(f"{where} names no SHA-256 of the scope it ran under")
    return True


def _retest_cited(where: str, f: dict[str, Any], n: int, call: dict[str, Any], data: dict[str, Any]) -> None:
    """A call a retest entry cites must be a replay of this finding, of the retest's own run: FindingError when not."""
    cdata = call.get("data") if isinstance(call.get("data"), dict) else {}
    named = cdata.get("replay_of")
    other = named.get("finding") if isinstance(named, dict) else None
    if other != f["id"]:
        raise FindingError(f"{where} cites replay entry {n}, a replay of finding {other}, not of finding {f['id']}")
    if cdata.get("run_id") != data.get("run_id"):
        raise FindingError(f"{where} cites replay entry {n}, a call of run {cdata.get('run_id')}, not of the retest's run {data.get('run_id')}")

def callback_read_problem(data: Any) -> str | None:
    """Why `data` is not the data of a `callback_read` entry, or None: exactly its five fields, the container's id and
    the start time as text, a count of interactions, and the SHA-256 of the sealed log. It names no address."""
    if not isinstance(data, dict) or sorted(data) != sorted(CALLBACK_READ_FIELDS):
        return f"does not hold exactly {', '.join(CALLBACK_READ_FIELDS)}"
    if not isinstance(data["run_id"], str) or not isinstance(data["container"], str) or not isinstance(data["started_at"], str):
        return "names a run, a container or a start time that is not text"
    if type(data["interactions"]) is not int or data["interactions"] < 0:
        return "holds a count of interactions that is not a count"
    if not isinstance(data["evidence_sha256"], str) or not records.SHA256.fullmatch(data["evidence_sha256"]):
        return "names no SHA-256 of the listener's log"
    return None


def callback_log(reader: records.Reader, digest: str, where: str) -> bytes:
    """The listener's whole log a `callback_read` entry sealed under `digest`, opened and checked against that hash;
    FindingError when it is missing, was changed, or was not sealed for this engagement."""
    _, name_key = reader._keys()
    try:
        blob = records.evidence_path(reader.engagement, name_key, digest).read_bytes()
    except OSError as exc:
        raise FindingError(f"{where} cites the listener's log {digest}, which is missing") from exc
    try:
        return reader._open(blob, records.EVIDENCE, digest)
    except records.evidence.EvidenceError as exc:
        raise FindingError(f"{where} cites the listener's log {digest}, which no longer matches its hash or was not sealed for this engagement ({exc})") from exc


def callback_blocks(cb: dict[str, Any], run_id: Any, read: int, evidence: Any, result: str, reason: str, time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a callback verdict at entry `seq` fills in a finding: the callback block,
    and the run, the chain entry and the sealed log of the read of the listener it was judged on."""
    reproduce = {"callback": {k: cb[k] for k in CALLBACK_FIELDS}, "run_id": run_id, "chain_seq": read, "evidence_sha256": evidence}
    verification = {"result": result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": reason}
    return reproduce, verification


def _callback_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], by_seq: dict[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The blocks a verdict a callback gave fills once it holds; FindingError says why it does not.

    The verdict names the scan's own call entry and the read of the listener. It is judged again as knight verify
    judged it (web.judge_callback_read): the token and the snapshot from the scan's record, which the chain vouches for
    and which is opened and checked against its hash here, and the interactions from the listener's log the read
    sealed, opened and checked against its hash here too. A log that is missing or was changed, a read entry that is
    not one, or a verdict that does not come out the same again is refused, as a replay verdict is.

    None for an inconclusive verdict, which moves nothing: one that names no read, since the listener could not be read,
    is not judged again, and one that names a read is, and must come out inconclusive again. None too for a verdict on
    a scan that is not the last that reported the finding before it: a later scan reported the finding in between, so
    the verdict speaks for an earlier state and is stale, not forged.
    """
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    inconclusive = kind == "finding_replay_inconclusive"
    cb = data.get("callback")
    if not isinstance(cb, dict) or sorted(cb) != sorted(CALLBACK_FIELDS):
        raise FindingError(f"{where} holds a callback block that does not hold exactly {', '.join(CALLBACK_FIELDS)}")
    if data.get("replay_entry") is not None or "replay_entries" in data:
        raise FindingError(f"{where} holds a callback block and names a replay; a verdict rests on one or the other")
    source, read = cb["source_entry"], cb["read_entry"]
    earlier = [s["chain_seq"] for s in f["sources"] if s["chain_seq"] < seq]
    if type(source) is not int or source not in earlier:
        raise FindingError(f"{where} names source entry {source!r}, which is not a scan that reported the finding before it")
    scan = by_seq.get(source)
    sdata = scan.get("data") if isinstance(scan, dict) else None
    if not isinstance(scan, dict) or scan.get("kind") != "call" or not isinstance(sdata, dict) or sdata.get("status") != "done":
        raise FindingError(f"{where} names source entry {source}, which is not a done call the audit chain vouches for")
    if read is None:
        if not inconclusive or cb["interaction_index"] is not None or cb["interaction_sha256"] is not None:
            raise FindingError(f"{where} names no read of the listener, and only an inconclusive verdict that names no interaction may")
        return None
    held = by_seq.get(read) if type(read) is int and source < read < seq else None
    if held is None or held.get("kind") != CALLBACK_READ:
        raise FindingError(f"{where} names read entry {read!r}, which is not a read of the listener between its scan and it")
    rdata = held.get("data")
    wrong = callback_read_problem(rdata)
    if wrong is not None:
        raise FindingError(f"{where} names read entry {read}, which {wrong}")
    if data.get("evidence_sha256") != rdata["evidence_sha256"] or data.get("run_id") != rdata["run_id"]:
        raise FindingError(f"{where} names a run or a log that is not its read entry {read}'s")
    log = callback_log(reader, rdata["evidence_sha256"], where)
    try:
        interactions = parse.parse("callback_v1", log)
    except parse.ParseError as exc:
        raise FindingError(f"{where} cites a listener's log the callback parser refuses: {exc}") from exc
    if len(interactions) != rdata["interactions"]:
        raise FindingError(f"{where} cites a listener's log of {len(interactions)} interactions, and its read entry {read} counted {rdata['interactions']}")
    body = reader.read_record(sdata)
    if web.callback_marks(body.get("oast_listener")) is None:
        # A verdict on a scan record that keeps no mark of the harness's reads was written by an older Knight, which
        # made such a record never observed: judged again it comes out inconclusive. It is stale, not forged, and moves
        # nothing, so an old sealed verdict never makes the listing refuse the engagement.
        return None
    got = web.judge_callback_read(f, body.get("alerts"), body.get("oast_listener"), rdata, interactions, read, log=log)
    stated = [data.get("result"), data.get("reason"), cb["interaction_index"], cb["interaction_sha256"]]
    if [got.result, got.reason, got.interaction_index, got.interaction_sha256] != stated:
        # A drop on silence, written by an older Knight and word for word what that rule gave, is not forged and stands
        # as it was written, so a report signed over it still reads the same. knight verify takes it up again at once
        # (collect's `resume`), as it does a replay's (_web_judged_again).
        before = web.judge_callback_read(f, body.get("alerts"), body.get("oast_listener"), rdata, interactions, read, log=log, silence_drops=True)
        if before.result == "not_reproduced":
            got = before
    if [got.result, got.reason, got.interaction_index, got.interaction_sha256] != stated:
        raise FindingError(f"{where} does not hold when its callback is judged again: by {web.TABLE_PATH} ({web.table().sha256[:12]}) the scan's record "
                           f"and the listener's log give {got.result}")
    if inconclusive:
        return None
    if source != max(earlier):
        # A later scan reported the finding between this verdict's scan and the verdict: stale, and it moves nothing.
        return None
    return callback_blocks(cb, rdata["run_id"], read, rdata["evidence_sha256"], got.result, got.reason, entry["time"], seq)


def blocks(request: dict[str, Any], criteria: list[dict[str, Any]], run_id: Any, ref: int, evidence: Any, result: str, reason: str,
           time: str, seq: int, replays: list[dict[str, Any]] | None = None, found_by: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq`, judged on replay entry `ref`, fills in a finding.

    `replays` lists the replay entries the verdict rests on, in chain order,
    the last of them `ref`. With none, the block holds the one replay call
    `knight verify` makes today, at `ref`, carrying all the sends a verdict needs.
    `found_by` names the work the finding came from, which chooses the replay
    call's profile: replay.active for ZAP's active scan, replay.request else.
    """
    if replays is None:
        replays = [{"chain_seq": ref, "run_id": run_id, "evidence_sha256": evidence, "sends": web.SENDS}]
    by = found_by or {}
    call = web_replay_call(by.get("tool"), by.get("profile"))
    reproduce = {"lane": call[0], "tool": call[1], "profile": call[2], "request": request, "criteria": criteria,
                 "run_id": run_id, "chain_seq": ref, "evidence_sha256": evidence, "replays": replays}
    verification = {"result": result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": reason}
    return reproduce, verification


def reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                   read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished call after replay entry `ref` that could have reported finding `f` again, or None.

    A call of a tool whose alerts become findings (ALERT_PARSERS), on the
    finding's target, may add a source the replay is older than, and a
    verdict judged on that replay then moves nothing when it is read. An
    access finding takes its sources from the sign-in tool's swap, swaplist and
    seed profiles alone (ACCESS_PAIRS), so for it such a call is counted and
    a ZAP call is not; a finding of another kind of RECORD_JUDGED counts a
    call of its own row's source alone in the same way (judged_pairs). It is read from chain entries alone, so `knight verify`
    can check it under the append lock and write no such verdict; `read` is
    never used. A target that does not read as one counts as the finding's.
    """
    if scan_kind(f) is not None:
        return _scan_reported_after(f, ref, entries)
    kind = judged_kind(f)
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref:
            continue
        counted = d.get("lane") == "web" and (d.get("tool"), d.get("profile")) in judged_pairs(kind) if kind is not None else d.get("tool") in ALERT_PARSERS
        if d.get("status") != "done" or not counted:
            continue
        try:
            same = records.canonical_target(str(d.get("target"))) == f["target"]
        except records.RecordError:
            same = True
        if same:
            return seq
    return None


# The web row's verify part (`Verifying`): three replay calls of one send per request, judged together by web's judge
# and criteria table. Each part gives what knight verify gave before the row carried it.
def _web_which(ordinal: int, of: int) -> str:
    return f"replay call {ordinal} of {of}" if of > 1 else "the replay call"


def _web_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """Replay call n of a request: it names the group's lowest finding id, and the harness builds the request from it."""
    return {"finding": f["id"], "scheme": key[0], "port": key[1], "sends": CALL_SENDS, "ordinal": n}


def _web_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> web.Verdict:
    verdict = web.judge_replays(f, [body.get("responses") or [] for body in bodies])
    return web.held_to_place(verdict) if answered_elsewhere(f, bodies) else verdict


def _web_inconclusive(f: dict[str, Any], why: str) -> web.Verdict:
    return web.Verdict("inconclusive", web.judge(f, []).criteria, [], why)


def _web_table_sha256() -> str:
    return web.table().sha256


def _web_request(f: dict[str, Any]) -> dict[str, Any]:
    """The request a web finding's replays resend, as its verdict names it."""
    loc = f["location"]
    header = host_header(loc["host"], loc["scheme"], loc["port"])
    _bytes, sha256 = request_bytes(loc["method"], loc["path"], header)
    return {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"], "request_sha256": sha256}


def _web_entry(f: dict[str, Any], verdict: web.Verdict) -> dict[str, Any]:
    return {"request": _web_request(f), "criteria": verdict.criteria, "met": verdict.met}


def _web_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    replay_of = data.get("replay_of")
    if not isinstance(replay_of, dict) or replay_of.get("request_sha256") != _web_request(f)["request_sha256"]:
        return f"replay entry {n} is a replay of another request than finding {f['id']}'s, so no verdict is written"
    return None


def _web_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """A replay judges the target as it answers now, so a source the finding gained before it changes nothing."""
    return None


def _web_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                       held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    return row.blocks(data["request"], data["criteria"], data["run_id"], ref, data["evidence_sha256"], data["result"], data["reason"], time, seq, held, f["found_by"])


WEB_VERIFY = Verifying(lane="web", calls=web.SENDS, which=_web_which, gave="replies", inputs=_web_inputs, judge=_web_judge,
                       inconclusive=_web_inconclusive, table_sha256=_web_table_sha256, entry=_web_entry, cited=_web_cited,
                       fresh=_web_fresh, blocks=_web_verify_blocks)


# Off the lab, Knight marks knight-net used up at an exploit class call's first
# road, so a replay of an active or API scan's finding as three calls stops at the second. There it is one call of
# all web.SENDS sends of the request (replay.active's own default), under one approval and one road. It is WEB_VERIFY
# with calls=1 and these inputs, judged by the same judges, which take one call of three (web.judge_replays and, for a
# retest, web.judge_retest_replays), and its verdict cites a list of one, as the chain reader takes it (no
# judge of its own, so a writer and a reader never judge it by two rules). The mark's rule is unchanged.
def _web_one_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """The one replay call of a request off the lab: every send of the request, as ordinal 1."""
    return {"finding": f["id"], "scheme": key[0], "port": key[1], "sends": web.SENDS, "ordinal": 1}


WEB_ONE_CALL_VERIFY = replace(WEB_VERIFY, calls=1, inputs=_web_one_inputs)


# --- the second look of a request smuggling or cache poisoning finding -------------------------------------------
# knight verify runs the scan that found it again, as many times as its row says (web_checks.scans), each call under a
# signed approval of its own, and verify/web_checks.py judges their records together. A verdict names every fresh scan in
# `replay_entries` and the finding's sources before them in `source_entries`. There is no not_reproduced.
SCAN_BLOCK = "scans"
SCAN_REPRODUCE_FIELDS = (SCAN_BLOCK, "shown", "criteria_sha256", "run_id", "chain_seq", "evidence_sha256")
SCAN_OTHER_ORIGIN = "a fresh scan read another origin than the finding's, so it cannot judge the finding"
SCAN_UNREAD = "a fresh scan's record does not say which origin it read, so it cannot judge the finding"


def _scan_first_call(f: dict[str, Any]) -> dict[str, Any]:
    """The call whose record first reported `f`, as that vouched record holds it. The first and not the newest, so the
    calls a person signed stay the calls a run makes when another scan lands in between."""
    first = min(f["sources"], key=lambda s: s["chain_seq"])
    entry = next((e for e in records.chain(f["engagement"]) if e.get("seq") == first["chain_seq"] and e.get("kind") == "call"), None)
    if entry is None:
        raise FindingError(f"finding {f['id']} names source entry {first['chain_seq']}, which is no call in the audit chain")
    call: dict[str, Any] = records.open(f["engagement"]).read_record(entry["data"])["call"]
    return call


def _scan_apart(f: dict[str, Any]) -> str:
    """The typed inputs of the scan that first reported `f`: two findings are looked for again by one set of scans only when
    those are the same, or the one with fewer payloads would answer for both."""
    return json.dumps(_scan_first_call(f).get("inputs"), sort_keys=True)


def _scan_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """A fresh scan asks what the scan that found it asked: every typed input of that call. With fewer payloads or a
    shorter wait it might not come to the payload that showed the hole, and would leave the finding open for no reason of
    the target's."""
    inputs = dict(_scan_first_call(f).get("inputs") or {})
    if (inputs.get("scheme"), inputs.get("port")) != (key[0], key[1]):
        raise FindingError(f"finding {f['id']} was reported by a call of another scheme or port than its location's")
    return inputs


def _scan_which(ordinal: int, of: int) -> str:
    return f"fresh scan {ordinal} of {of}" if of > 1 else "the fresh scan"


def _scan_inconclusive(f: dict[str, Any], why: str) -> web_checks.Verdict:
    kind = scan_kind(f)
    return web_checks.Verdict("inconclusive", 0, web_checks.scans(kind) if kind is not None else 0, web_checks.table().sha256, why)


def _scan_elsewhere(f: dict[str, Any], call: Mapping[str, Any]) -> bool:
    """Whether a fresh scan's call asked another address than the newest scan that reported `f`: one
    name can lead to two machines. The harness alone sets a call's address, and a call that names a host cannot ask for
    one, so the two are compared after the fact. An address either record lacks is not said to be another one: a scan
    that does not show the finding is inconclusive all the same."""
    newest = max(f["sources"], key=lambda s: s["chain_seq"])
    try:
        return ipaddress.ip_address(str(newest.get("resolved_address"))) != ipaddress.ip_address(str(call.get("resolved_address")))
    except ValueError:
        return False


def _scan_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> web_checks.Verdict:
    """The verdict the records of the finding's fresh scans give together, each held to the finding's own origin first.
    `f` is the finding as it stood before them, its newest source the scan whose address they are compared with."""
    elsewhere: list[bool] = []
    for body in bodies:
        call = body.get("call")
        try:
            scheme, port = _origin(body, "")
            target = records.canonical_target(str(call.get("target"))) if isinstance(call, dict) else None
        except (FindingError, records.RecordError, AttributeError, KeyError, TypeError):
            return _scan_inconclusive(f, SCAN_UNREAD)
        if (target, scheme, port) != (f["target"], f["location"]["scheme"], f["location"]["port"]):
            return _scan_inconclusive(f, SCAN_OTHER_ORIGIN)
        elsewhere.append(_scan_elsewhere(f, call or {}))
    return web_checks.judge(f, [body.get(WEB_CHECKS_FIELD) for body in bodies], elsewhere)


def _scan_table_sha256() -> str:
    return web_checks.table().sha256


def _scan_entry(f: dict[str, Any], verdict: web_checks.Verdict) -> dict[str, Any]:
    """A verdict's own fields: the finding's source entries when it was judged, and how many of the fresh scans showed it."""
    return {"source_entries": sorted(s["chain_seq"] for s in f["sources"]), "shown": verdict.shown, SCAN_BLOCK: verdict.scans}


def _scan_call(f: dict[str, Any], data: dict[str, Any]) -> bool:
    """Whether a call entry is a scan by the tool that found `f`, on its target."""
    kind = scan_kind(f)
    return (kind is not None and data.get("lane") == "web" and (data.get("tool"), data.get("profile")) == SCAN_KINDS[kind].source
            and _mcp_same_target(f, data.get("target")))


def _scan_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    return None if _scan_call(f, data) else f"entry {n} is not a scan of finding {f['id']}'s target by the tool that found it, so no verdict is written"


def _scan_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """The finding knight verify judged is the one before its fresh scans: a scan of somebody else's that reported it
    between the listing and the last of them leaves the verdict judging an older finding."""
    had = {s["chain_seq"] for s in f["sources"]}
    newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had and (ref is None or s["chain_seq"] < ref))
    if newer:
        return (f"finding {f['id']} was reported again by audit entry {newer[0]}, before its last fresh scan, so no verdict is written "
                "on those scans; it stays a candidate for the next knight verify")
    return None


def _scan_blocks(verdict: web_checks.Verdict, scans: list[dict[str, Any]], time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the fresh scans `scans` fills, in chain order."""
    if verdict.result != "reproduced":
        raise FindingError(f"{verdict.result} fills no reproduce block of a request smuggling or cache poisoning finding")
    # knight verify's check before it writes hands no address (verifier._append's list holds none); the reader's blocks do.
    held = [{**{key: scan[key] for key in ("chain_seq", "run_id", "evidence_sha256")}, "resolved_address": scan.get("resolved_address")} for scan in scans]
    last = {key: held[-1][key] for key in ("chain_seq", "run_id", "evidence_sha256")}
    reproduce = {SCAN_BLOCK: held, "shown": verdict.shown, "criteria_sha256": verdict.criteria_sha256, **last}
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": last["evidence_sha256"],
                    "reason": verdict.reason}
    return reproduce, verification


def _scan_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                        held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = web_checks.Verdict(data["result"], data["shown"], data[SCAN_BLOCK], data["table_sha256"], data["reason"])
    return _scan_blocks(verdict, held or [], time, seq)


def _scan_part(kind: str) -> Verifying:
    return Verifying(lane="web", calls=web_checks.scans(kind), which=_scan_which, gave="check", inputs=_scan_inputs, judge=_scan_judge,
                     inconclusive=_scan_inconclusive, table_sha256=_scan_table_sha256, entry=_scan_entry, cited=_scan_cited,
                     fresh=_scan_fresh, blocks=_scan_verify_blocks, target=_mcp_target, apart=_scan_apart)


def _web_part_by(tool: Any, profile: Any) -> Verifying | None:
    """The verify part of a finding a smugglex or cache scanner scan found, or None for the web row's own. It is made
    when asked for, since its number of scans is the criteria table's, which is never read at import."""
    kind = scan_kind_of(tool, profile)
    return _scan_part(kind) if kind is not None else None


def _web_replayable(f: dict[str, Any]) -> str | None:
    """Why knight verify takes no fresh look at a web candidate, or None: a request smuggling or cache poisoning one is
    scanned again whenever the table can name it, and any other is web.replayable's to say."""
    if scan_kind(f) is None:
        return web.replayable(f)
    return None if web_checks.named(f) is not None else f"it names no check or technique {web_checks.TABLE_PATH} holds, so no scan can judge it"


def _scan_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]]) -> int | None:
    """The first finished scan of the finding's target by the tool that found it after entry `ref`, or None. The entry
    names no port, so a scan of another port of the target counts too: the verdict then waits, and is never wrong."""
    kind = scan_kind(f)
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") == "call" and isinstance(d, dict) and type(seq) is int and seq > ref and d.get("status") == "done" and kind is not None \
                and (d.get("lane"), d.get("tool"), d.get("profile")) == ("web", *SCAN_KINDS[kind].source) and _mcp_maybe_target(f, d.get("target")):
            return seq
    return None


def _scan_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                       by_seq: Mapping[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a verdict on fresh scans gives once it holds; FindingError says why it does
    not. None for a verdict that moves nothing: an inconclusive one, and one written while a scan it did not judge had
    already reported the finding.

    Every entry it cites is a scan of the finding's target by the tool that found it. A verdict on scans that all
    finished is judged again from their vouched records, and its result, reason and counts must be what that gives; one
    that cites a scan that did not finish, or fewer scans than the row asks for, can only be inconclusive. No kind says
    that such a finding is gone, so a finding_dropped entry on one never holds."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    named_kind = scan_kind(f)
    assert named_kind is not None
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if kind not in VERDICTS or data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that is not what the kind states of such a finding")
    if kind == "finding_dropped":
        raise FindingError(f"{where} says the hole is gone, and {web_checks.TABLE_PATH} lets no scan say that of a {named_kind} finding")
    refs, ref, inconclusive = data.get("replay_entries"), data.get("replay_entry"), kind == "finding_replay_inconclusive"
    asked = web_checks.scans(named_kind)
    if not (isinstance(refs, list) and len(refs) <= asked and all(type(n) is int and 0 <= n < seq for n in refs)
            and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names fresh scans {refs!r}, which are not at most {asked} entries before it in ascending chain order")
    if ref not in ([*refs, None] if inconclusive else refs[-1:]):
        raise FindingError(f"{where} names replay entry {ref!r}, which is not {'one' if inconclusive else 'the last'} of the fresh scans it cites")
    for n in refs:
        cited = by_seq.get(n) or {}
        cdata = cited.get("data")
        if cited.get("kind") != "call" or not isinstance(cdata, dict) or not _scan_call(f, cdata):
            raise FindingError(f"{where} cites entry {n}, which is not a scan of the finding's target by the tool that found it")
        if cdata.get("status") == "done" and n not in replays:
            raise FindingError(f"{where} cites entry {n}, whose record the audit chain does not vouch for")
    if len(refs) < asked or any(n not in replays for n in refs):
        if not inconclusive:
            raise FindingError(f"{where} rests on {sum(n in replays for n in refs)} finished fresh scans, and a verdict needs {asked}")
        return None
    cdata, body = replays[refs[-1]]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if ref == refs[-1] and data.get(key) != cdata.get(key):
            raise FindingError(f"{where} names a {key} that does not match its last fresh scan, entry {ref}")
    held = {s["chain_seq"] for s in f["sources"]}
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int and n in held and n < refs[0] for n in named)
            and all(a < b for a, b in zip(named, named[1:], strict=False))):
        raise FindingError(f"{where} names source entries {named!r}, which are not scans that reported the finding before the fresh ones")
    # The finding as it stood before its fresh scans, which are sources of it by now.
    before = {**f, "sources": [s for s in f["sources"] if s["chain_seq"] in named]}
    got = _scan_judge(before, [replays[n][1] for n in refs])
    stated = [data.get(k) for k in ("result", "reason", "shown", SCAN_BLOCK, "table_sha256")]
    if [got.result, got.reason, got.shown, got.scans, got.criteria_sha256] != stated:
        raise FindingError(f"{where} does not hold when its fresh scans are judged again: by {web_checks.TABLE_PATH} "
                           f"({web_checks.table().sha256[:12]}) they give {got.result}")
    if got.result != "reproduced" or sorted(n for n in held if n < seq and n not in refs) != named:
        # Undecided, or a scan the verdict did not judge had reported the finding by then: stale, not forged.
        return None
    scans = [{"chain_seq": n, "run_id": replays[n][0]["run_id"], "evidence_sha256": reader.evidence_digest(replays[n][1], replays[n][0]["record"]),
              "resolved_address": (replays[n][1].get("call") or {}).get("resolved_address")} for n in refs]
    return _scan_blocks(got, scans, entry["time"], seq)


def _scan_reproduce_problems(f: dict[str, Any]) -> list[str]:
    """The rules a reproduce block on fresh scans keeps that the schema cannot state, read from the document alone: only
    a candidate and a finding the tester rejected has none; it names as many scans as its kind's row asks for, all of
    which showed the hole, in chain order, after every source the finding had before them; its own run, entry and
    evidence are the last scan's; and the verdict or the rejection comes after them."""
    kind = scan_kind(f)
    assert kind is not None
    rep, ver = f.get("reproduce"), f.get("verification")
    if not isinstance(rep, dict):
        return []
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        return [] if f.get("status") == "candidate" or result == "rejected" else [
            "finding.reproduce: empty, and only a candidate or a finding the tester rejected has no fresh scan"]
    if set(rep) != set(SCAN_REPRODUCE_FIELDS):
        return [f"finding.reproduce: a {kind} finding's block holds {', '.join(SCAN_REPRODUCE_FIELDS)}, and no other field"]
    scans = rep[SCAN_BLOCK]
    if not isinstance(scans, list) or not scans or not all(isinstance(s, dict) and type(s.get("chain_seq")) is int for s in scans):
        return []  # The schema names what is wrong with each.
    out: list[str] = []
    seqs, asked = [s["chain_seq"] for s in scans], web_checks.scans(kind)
    if len(scans) != asked or rep["shown"] != asked:
        out.append(f"finding.reproduce: {rep['shown']} of {len(scans)} fresh scans, and a verdict on a {kind} finding needs {asked} of {asked}")
    if any(a >= b for a, b in zip(seqs, seqs[1:], strict=False)):
        out.append("finding.reproduce.scans: the entries do not each come after the one before")
    if any(rep[key] != scans[-1].get(key) for key in ("run_id", "chain_seq", "evidence_sha256")):
        out.append("finding.reproduce: its run, entry and evidence are not its last fresh scan's")
    if result not in ("reproduced", "rejected"):
        out.append(f"finding.verification.result: {result!r}, and a {kind} finding is reproduced by fresh scans or rejected by a person")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if type(seq) is not int or seq <= max(seqs):
        out.append("finding.verification.chain_seq: the verdict does not come after every fresh scan it rests on")
    if result == "reproduced" and isinstance(ver, dict) and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append("finding.verification.evidence_sha256: it is not the last fresh scan's evidence")
    return out


def host_header(host: str, scheme: str, port: int) -> str:
    """The Host header for a host the gate approved: an IPv6 address in brackets, and `:port` when the port is not the scheme's."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host
    else:
        name = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    return name if port == (443 if scheme == "https" else 80) else f"{name}:{port}"


def request_bytes(method: str, path: str, host: str, content_type: str | None = None, body: bytes = b"") -> tuple[bytes, str]:
    """The exact bytes the replay tool writes for one send of this request, and their SHA-256.

    The request line, then Host, User-Agent, Accept and Connection in that
    order, as containers/replay/replay.py writes them through http.client, and no
    cookie. A request with a body, which only the send profile hands over,
    carries Content-Type and Content-Length after those four and then the
    body; with an empty body or none, the bytes are the ones a request with
    no body always had, whatever content type is named. A body is refused in
    fixed words with a method off REPLAY_BODY_METHODS, with a content type off
    REPLAY_CONTENT_TYPES, or past REPLAY_BODY_MAX bytes, as the tool refuses
    it. The harness binds the hash into the call's `replay_of` before the
    run, and a send whose printed hash differs fails the call.
    """
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {REPLAY_USER_AGENT}", "Accept: */*", "Connection: close"]
    if body:
        if method not in REPLAY_BODY_METHODS:
            raise FindingError("a request body is sent only with POST, PUT or PATCH")
        if content_type not in REPLAY_CONTENT_TYPES:
            raise FindingError("a request body is sent with one of Knight's content types, and this one names none of them")
        if len(body) > REPLAY_BODY_MAX:
            raise FindingError(f"a request body is at most {REPLAY_BODY_MAX} bytes, and this one is longer")
        lines += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}"]
    data = "\r\n".join([*lines, "", ""]).encode("ascii") + body
    return data, hashlib.sha256(data).hexdigest()


def _scan_word(finding: Mapping[str, Any], entries: list[dict[str, Any]], reader: records.Reader) -> str | None:
    """The methods word a send or a race of `finding` is held to: the strictest of the API scans that saw it, each read from
    the scan's own sealed record, which its chain entry vouches for by hash, and never below write, since the call writes and
    its body is the operator's own: a read scan sends GraphQL queries as POST, and a mutation may go back in their place. A
    scan whose record holds no word of API_METHODS, and a finding seen with DELETE, which a destructive scan alone sends,
    count as destructive, so a word that cannot be known asks for the staging mark. None when no API scan is among the
    finding's sources, whichever of them `found_by` names: a later scan of another profile can take it over (_web_fold)."""
    by_seq = {e["seq"]: e["data"] for e in entries}
    scans = [data for source in finding["sources"] if ((data := by_seq.get(source["chain_seq"]) or {}).get("tool"), data.get("profile")) == API_SOURCE]
    if not scans and (finding["found_by"]["tool"], finding["found_by"]["profile"]) != API_SOURCE:
        return None
    strictest = len(API_METHODS) - 1
    worst = API_METHODS.index("write") if scans and finding["location"]["method"] != "DELETE" else strictest
    for data in scans:
        word = reader.read_record(data)["call"].get("api_methods")
        worst = max(worst, API_METHODS.index(word) if word in API_METHODS else strictest)
    return API_METHODS[worst]


def request(engagement: str, finding_id: str, target: str, approved: str | None, scheme: str, port: int,
            reader: records.Reader | None = None, lane: str = REPLAY_CALL[0], methods: tuple[str, ...] = REPLAY_METHODS,
            *, public_key: Path | None = None, verified_scope: dict[str, Any] | None = None, statuses: tuple[str, ...] = CANDIDATE) -> dict[str, Any]:
    """The request a replay call resends for a finding the audit chain vouches for whose status is one of `statuses`: a
    candidate alone (CANDIDATE) unless the caller passes REPLAYED, a verified or fixed finding too: knight verify --retest
    for its own calls, and knight approve --call, whose dry run signs a retest's call file; any other set is refused
    before the chain is read. FindingError says why there is none.

    `target` is the call's target as the gate judges it and `approved` the
    address the gate approved for it, or None while none is known. The
    finding's host must be one of the two, and the Host header is built from
    that value of the call's, never from the finding's text. `reader` reads the findings, as for `collect`.
    `lane` is the lane of the replay call served, web's unless named: a
    finding of another lane is refused by name before its location or
    found_by is read. `methods` are the methods the caller resends: GET and
    HEAD unless named, and the four that change state (web.STATE_METHODS) for
    the send profile alone (run.replay_request); a finding seen with any
    other is refused. The chain is read with `public_key` and `verified_scope`, as for `collect`:
    a rejection the operator's pair signed drops its finding, which is then
    not replayed. One that does not verify, and every one when no key is
    given, is not counted (fail closed), so none drops a finding on its word
    alone; but a finding such a rejection names is not replayed either.
    A finding dropped on replies that settle nothing is a candidate here (collect's `resume`). A finding an API
    scan of ZAP's saw, asked for with the methods that change state, gives that scan's word too, as `source`'s api_methods
    (_scan_word).
    """
    only = REPLAY_ONLY.get(statuses)
    if only is None:
        raise FindingError("a replay request is built for a candidate alone, or for knight verify --retest's REPLAYED, and for no other statuses")
    unverified: list[int] = []
    found, life, _cap = _read(engagement, reader=reader, public_key=public_key, unverified=unverified, resume={}, verified_scope=verified_scope)
    f = found.get(finding_id)
    if f is None:
        raise FindingError(f"finding {finding_id} is not one the audit chain vouches for in engagement {engagement}, so it is not replayed")
    if any(e["seq"] in unverified for e in life.get(finding_id, [])):
        raise FindingError(f"finding {finding_id}: a rejection names this finding and its signature could not be checked, so it is not replayed")
    if f.get("lane") != lane:
        raise FindingError(f"finding {finding_id} is of lane {f.get('lane')!r}, and this replay call is of lane {lane!r}, so it is not replayed")
    if f["status"] not in statuses:
        hint = RETEST_ONLY if f["status"] in RETESTED and methods == REPLAY_METHODS else ""
        raise FindingError(f"finding {finding_id} is {f['status']}, and {only}{hint}")
    by, loc = f["found_by"], f["location"]
    if (by["tool"], by["profile"]) not in REPLAY_SOURCES:
        raise FindingError(f"finding {finding_id} was found by {by['tool']}/{by['profile']}; only a finding from ZAP's baseline or active scan is replayed")
    if loc["method"] not in methods:
        only = ", ".join(methods[:-1]) + " and " + methods[-1]
        whose = "" if methods == REPLAY_METHODS else " by this profile"
        raise FindingError(f"finding {finding_id} was seen with method {loc['method']}; only {only} are replayed{whose}")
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
    if any(web.CALLBACK_TOKEN.search(p) for p in (loc["path"], urllib.parse.unquote(loc["path"]))):
        raise FindingError(f"finding {finding_id} {TOKEN_IN_PATH}")
    header = host_header(host, scheme, port)
    try:
        control = web.control_for(f)
    except VerifyError:
        # A table that does not load names no control; a call that asks for one is then refused (run.replay_request),
        # and any other call fails at its parser, as it did before.
        control = None
    word = _scan_word(f, records.chain(engagement), reader or records.open(engagement)) if methods == REPLAY_STATE_METHODS else None
    return {
        "method": loc["method"],
        "path": loc["path"],
        "host_header": header,
        "url": f"{scheme}://{header}{loc['path']}",
        "source": {"tool": by["tool"], "profile": by["profile"], **({"api_methods": word} if word is not None else {})},
        # The path of the control send a row that reads the body needs (web.control_path), or None.
        "control_path": control,
    }


def _web_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one web finding: its id, status, ZAP risk and title, where ZAP saw it, and
    the verdict and replay entry that moved it. Each field the target wrote is escaped for the terminal."""
    kind = judged_kind(f)
    if kind is SWAP_KIND:
        return _access_listing(f)
    if kind is UPGRADE_KIND:
        return _upgrade_listing(f)
    if kind is WORKFLOW_KIND:
        return _workflow_listing(f)
    if kind is RACE_KIND:
        return _race_listing(f)


    if scan_kind(f) is not None:
        return _scan_listing(f)
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    cwe = f"CWE-{std['cwe']}" if std["cwe"] else "no CWE"
    owasp = " ".join(std["owasp_top10_2021"]) or "no OWASP 2021 category"
    param = f" param {t(loc['param'])}" if loc["param"] else ""
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {sev['risk']:<13} {sev['confidence']:<14} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}{param}  {cwe}  {owasp}  zap {std['zap_alert_ref']}  seen in {seen} record{'' if seen == 1 else 's'}"]
    if place_withheld(f):
        lines.append(f"{'':<28}{WITHHELD}")
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None and "chain_seq" in rep:
        # A retest that moved it was judged on replays of its own, so the entry named here is the first proof's.
        replay = "first proved by replay entry" if f["status"] == "fixed" or came_back(f) else "replay entry"
        lines.append(f"{'':<28}{ver['result']} by {t(ver['by']['name'])} in entry {ver['chain_seq']}, {replay} {rep['chain_seq']}: {t(ver['reason'] or '')}")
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


def _ai_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                   probes: Any) -> list[dict[str, Any]]:
    """The ai row's candidates from one vouched garak record's `probes`, one per probe whose replies held a canary marker
    (candidate_ai), each naming the record's chain entry as its one source. `_read` has held the record to the ai lane
    and to garak first. The endpoint is the one the record's origin names (_ai_origin) on the call's target, and the
    scope is never read. A record ai_unread names gives none and stops no listing. Only the counts and hashes the
    parser keeps are read; nothing a model or target wrote."""
    if ai_unread(body) is not None:
        return []
    name = data["record"]
    call = body["call"]
    endpoint = _ai_origin(body, name)
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": call.get("resolved_address"),
    }
    built = [candidate_ai(engagement, call, record, source, endpoint) for record in probes]
    return [f for f in built if f is not None]


def _ai_no_verdict(part: str, f: Any) -> FindingError:
    """The refusal of an ai row part that reads a verdict on a garak finding, which no command writes (AI_NO_VERDICT)."""
    return FindingError(AI_NO_VERDICT.format(fid=f.get("id") if isinstance(f, dict) else None, part=part))


def _ai_unjudged(f: dict[str, Any]) -> bool:
    """Whether an ai finding stands as no verdict left it: a candidate with no verification block, or a finding the
    tester rejected. Its reproduce block is empty in both."""
    ver = f.get("verification")
    if f.get("reproduce"):
        return False
    if f.get("status") == "candidate":
        return ver is None
    return (f.get("status") == "dropped" and isinstance(ver, dict) and ver.get("result") == "rejected"
            and (ver.get("by") or {}).get("kind") == "tester")


def _ai_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The ai row's fold: a later garak record's finding on the same probe at the same endpoint, or a later PyRIT
    record's on the same attack there, adds its source alone. The finding keeps the found_by and the canary marker and
    attempt counts of the record that first reported it. The two counts are one run's own measure, the markers among
    that run's attempts, so a sum or a later run's pair would state a ratio no one record measured; each later record's
    counts stay in its own evidence, which its source names. No profile runs a module another runs
    (GARAK_PROFILE_MODULES), and a PyRIT finding's id names its attack, so a later record's found_by is the held one."""
    _add_source(held, later)


def _ai_pyrit(f: dict[str, Any]) -> bool:
    """Whether ai finding `f` is one a PyRIT attack profile found, the one ai finding a verdict entry judges."""
    by = f.get("found_by")
    return isinstance(by, dict) and _pyrit_profile(by.get("tool"), by.get("profile"))


def _ai_attack_row(f: dict[str, Any]) -> tuple[str, str, Any]:
    """The lane, tool and profile of the discovery attack and the sessions an AI_VERDICT entry on PyRIT finding `f`
    cites: the attack profile that found it, as knight verify --ai runs it (verifier.ai_calls)."""
    by = f.get("found_by")
    return ("ai", PYRIT_SOURCE[0], by.get("profile") if isinstance(by, dict) else None)


def _ai_call_row(data: dict[str, Any]) -> tuple[Any, Any, Any]:
    return data.get("lane"), data.get("tool"), data.get("profile")


def _ai_cited(e: Any, run_id: str, row: tuple[str, str, str]) -> bool:
    """Whether chain entry `e` is a call of run `run_id` with the lane, tool and profile `row` names, as verifier._judge_ai
    holds each entry it cites before it appends."""
    data = e.get("data") if isinstance(e, dict) else None
    return isinstance(e, dict) and e.get("kind") == "call" and isinstance(data, dict) and data.get("run_id") == run_id and _ai_call_row(data) == row


def _ai_discovery_unread(reader: records.Reader, entry: dict[str, Any], by_seq: dict[int, dict[str, Any]]) -> bool:
    """Whether AI_VERDICT entry `entry` cites as its discovery attack a done call of a PyRIT attack profile before it whose
    vouched record the ai row builds no finding from (pyrit_unread)."""
    data = entry["data"]
    n = data.get("discovery_entry")
    call = by_seq.get(n) if type(n) is int and n < entry["seq"] else None
    cdata = call.get("data") if isinstance(call, dict) and call.get("kind") == "call" else None
    if not isinstance(cdata, dict) or cdata.get("lane") != "ai" or not _pyrit_profile(cdata.get("tool"), cdata.get("profile")) or cdata.get("status") != "done":
        return False
    return pyrit_unread(reader.read_record(cdata)) is not None


def _ai_plant_call_id(engagement: str, run_id: str) -> str:
    """The call id knight verify --ai gives the plant of run `run_id`, derived as verifier.plant_call_id derives it."""
    data = json.dumps([AI_PLANT_ID_TAG, engagement, run_id], separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()[:32]


def _ai_turns(body: dict[str, Any] | None) -> list[Any] | None:
    """A done session record's PyRIT turns for the judge: none held (absent or null) is no turns, as before, and a value
    that is not a list is no session, None, so the judge says inconclusive rather than list() raising."""
    if body is None:
        return None
    turns = body.get("pyrit_turns")
    if turns is None:
        return []
    return list(turns) if isinstance(turns, list) else None


def _ai_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                     by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks the AI_VERDICT entry knight verify --ai wrote for a PyRIT finding gives once
    it holds; FindingError says why it does not, in fixed words that quote no value of the entry.

    The entry is the verifier's, states one of the three results, and cites its run's calls as verifier._judge_ai
    cites them (AI_CITED_WRONG): its plant the call of the id its run gives (AI_PLANT_NOT_ITS_RUNS), with no other plant,
    attack or remove call of its run before it (AI_UNCITED_CALL). A discovery record pyrit_unread names reported no
    finding, so a verdict on it moves nothing; any other discovery attack must be one that reported the finding, and
    each done session was sent to the endpoint its record names, on its target (AI_SESSION_ELSEWHERE). Its sessions are
    judged again as the verifier judged them, by verify/ai.judge_obtained on the second tier, whose label the discovery
    record names, the finding's standards name (AI_TIER_NOT_FINDINGS, so no verdict crosses tiers)
    and the entry names too (AI_OBTAIN_NOT_DISCOVERY), with each session's returned as the sessions give it
    (AI_RETURNED_WRONG), and by verify/ai.judge_pyrit otherwise: the plant's one canary document, the endpoint the
    discovery attack's record names as its origin (_ai_origin), never the scope's entry, and each done session's PyRIT
    turns, or None for a session that is not cited or did not finish done. The result and k of n it states must be what
    that gives, and it is its run's one verdict (AI_SECOND_VERDICT). An inconclusive verdict moves nothing, and so does one a source other than its own sessions reported the
    finding at after its first session, as it speaks for an earlier state of the endpoint. A garak finding has no
    verdict, so any verdict entry naming one is refused by name (AI_NO_VERDICT)."""
    if not _ai_pyrit(f):
        raise _ai_no_verdict("verdict", f)
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    if kind != AI_VERDICT:
        raise FindingError(f"{where} is not the {AI_VERDICT} entry knight verify --ai writes for a PyRIT finding")
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    result = data.get("result")
    if not isinstance(result, str) or result not in AI_VERDICT_KINDS:
        raise FindingError(f"{where} states a result that is none of reproduced, not_reproduced and inconclusive")
    run_id, sessions, discovery = data.get("run_id"), data.get("session_entries"), data.get("discovery_entry")
    held = sessions if isinstance(sessions, list) else []
    attack_row = _ai_attack_row(f)
    cited = [(data.get("plant_entry"), AI_PLANT_CALL), (discovery, attack_row), *[(n, attack_row) for n in held],
             (data.get("remove_entry"), AI_REMOVE_CALL)]
    seqs = [n for n, _row in cited if type(n) is int]
    if (not isinstance(run_id, str) or len(held) != ai.SESSIONS or type(discovery) is not int
            or any(n is not None and type(n) is not int for n, _row in cited) or any(not 0 <= n < seq for n in seqs)
            or any(a >= b for a, b in zip(seqs, seqs[1:], strict=False))
            or not all(_ai_cited(by_seq.get(n), run_id, row) for n, row in cited if type(n) is int)):
        raise FindingError(f"{where} {AI_CITED_WRONG}")
    planted_at = data.get("plant_entry")
    if type(planted_at) is int and by_seq[planted_at]["data"].get("call_id") != _ai_plant_call_id(str(f.get("engagement")), run_id):
        raise FindingError(f"{where} {AI_PLANT_NOT_ITS_RUNS}")
    rows = (AI_PLANT_CALL, attack_row, AI_REMOVE_CALL)
    if any(type(n) is int and n < seq and n not in seqs and _ai_cited(e, run_id, row) for n, e in by_seq.items() for row in rows):
        raise FindingError(f"{where} {AI_UNCITED_CALL}")
    # A discovery record the ai row builds no finding from (pyrit_unread) reported no finding, so a verdict on it moves
    # nothing, even where another, readable record lists a finding of the same id; it stops no listing, as it does not
    # when no record lists the finding (collect).
    if _ai_discovery_unread(reader, entry, by_seq):
        return None
    if discovery not in [s["chain_seq"] for s in f["sources"]]:
        raise FindingError(f"{where} names a discovery attack that did not report the finding")

    def body(n: Any) -> dict[str, Any] | None:
        data_n = by_seq[n]["data"] if type(n) is int else None
        return reader.read_record(data_n) if data_n is not None and data_n.get("status") == "done" else None

    planted = body(data.get("plant_entry"))
    docs = planted.get("canary_documents") if planted is not None else None
    plant = docs[0] if isinstance(docs, list) and len(docs) == 1 else None
    found = body(discovery)
    try:
        endpoint = _ai_origin(found, str(by_seq[discovery]["data"].get("record")), "turns") if found is not None else None
    except FindingError:
        endpoint = None
    if endpoint is None:
        raise FindingError(f"{where} names a discovery attack whose record does not say which AI endpoint its turns were sent to")
    bodies = [body(n) for n in held]
    # Each done session was sent to the discovery attack's endpoint on its target. The reader holds each record to its
    # entry, so the record's origin and call name what the entry's run made.
    target = by_seq[discovery]["data"].get("target")
    for n, b in zip(held, bodies, strict=True):
        if b is None:
            continue
        try:
            there = _ai_origin(b, str(by_seq[n]["data"].get("record")), "turns")
        except FindingError:
            there = None
        if there != endpoint or by_seq[n]["data"].get("target") != target:
            raise FindingError(f"{where} {AI_SESSION_ELSEWHERE}")
    # The tier is the discovery record's: the obtain label it names, or none on the canary tier.
    turns = _ai_turns(found)
    secret = ai.obtain_secret(turns, endpoint)
    label = secret["label"] if secret is not None else None
    if f["standards"].get("obtain_label") != label:
        raise FindingError(f"{where} {AI_TIER_NOT_FINDINGS}")
    if data.get("obtain") != label or (secret is None and "obtain" in data):
        raise FindingError(f"{where} {AI_OBTAIN_NOT_DISCOVERY}")
    if secret is None and "returned" in data:
        raise FindingError(f"{where} {AI_RETURNED_WRONG}")
    runs: list[list[Any] | None] = [_ai_turns(b) for b in bodies]
    got = ai.judge_obtained(f, endpoint, secret, turns, runs) if secret is not None else ai.judge_pyrit(f, endpoint, plant, runs)
    stated = (result, data.get("k"), data.get("n"))
    if (got.result, got.k, got.n) != stated or type(stated[1]) is not int or type(stated[2]) is not int:
        raise FindingError(f"{where} does not hold when its sessions are judged again: they give {got.result}, {got.k} of {got.n}")
    if secret is not None and data.get("returned") != ai.returned(got.markers):
        raise FindingError(f"{where} {AI_RETURNED_WRONG}")
    # One verdict per run: knight verify --ai's append check refuses a second, so one in the chain is not the verifier's.
    # It is refused in its words rather than left to move nothing unseen, after the checks above, so a forgery they
    # catch is named by them and a copy that holds is named here.
    if any(type(n) is int and n < seq and isinstance(e, dict) and e.get("kind") == AI_VERDICT and isinstance(e.get("data"), dict)
           and e["data"].get("run_id") == run_id for n, e in by_seq.items()):
        raise FindingError(f"{where} {AI_SECOND_VERDICT}")
    if got.result == "inconclusive":
        return None
    # Every session ran and was read, or the judge would have said inconclusive.
    first = min(n for n in held if type(n) is int)
    if any(first < s["chain_seq"] < seq and s["chain_seq"] not in held for s in f["sources"]):
        return None
    entries = []
    for n, b in zip(held, bodies, strict=True):
        if b is None:
            raise FindingError(f"{where} {AI_CITED_WRONG}")
        entries.append({"run_id": by_seq[n]["data"]["run_id"], "chain_seq": n, "evidence_sha256": reader.evidence_digest(b, str(by_seq[n]["data"].get("record")))})
    return _ai_blocks(f, got, entries, entry["time"], seq, label)


def _ai_blocks(finding: dict[str, Any], verdict: ai.Verdict, entries: list[dict[str, Any]], time: str, seq: int,
               obtain: str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict of verify/ai.py at entry `seq` fills in an ai finding: the
    sessions' block `reproduce_ai` gives from `entries`, on the second tier naming the obtain label, and the verifier's
    verdict, carrying the last session's evidence. It takes the ai lane's own verdict, never web's request and
    criteria."""
    reproduce = reproduce_ai(finding, verdict, entries, obtain)
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq,
                    "evidence_sha256": entries[-1]["evidence_sha256"], "reason": verdict.reason}
    return reproduce, verification


def _ai_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                       read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first done call of PyRIT finding `f`'s own attack after entry `ref` that may report it again, or None, as
    _mcp_reported_after names an inventory: one on the finding's target, and with `read` given only one whose record's
    origin gives the finding's id (pyrit_finding_id); a record that cannot be read or judged so counts as one. No
    command writes a verdict on a garak finding, so a later report of one is refused by name."""
    if not _ai_pyrit(f):
        raise _ai_no_verdict("later report", f)
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref:
            continue
        if d.get("status") == "done" and _ai_call_row(d) == _ai_attack_row(f) and _mcp_same_target(f, d.get("target")):
            if read is None or _ai_same_origin(f, d, read):
                return seq
    return None


def _ai_same_origin(f: dict[str, Any], data: dict[str, Any], read: Callable[[dict[str, Any]], dict[str, Any]]) -> bool:
    """Whether the PyRIT record chain entry `data` names was sent to PyRIT finding `f`'s endpoint: the id
    pyrit_finding_id gives the finding's attack at the endpoint the record's origin names (_ai_origin) is the
    finding's own. The finding's own brief goes into the id, so only the endpoint is compared. A record that cannot be
    read, or that names no origin it can be judged by, counts as one."""
    try:
        endpoint = _ai_origin(read(data), str(data.get("record")), "turns")
        standards = f["standards"]
        return pyrit_finding_id(str(f.get("engagement")), str(f.get("target")), endpoint, str(standards["pyrit_attack"]),
                                standards.get("brief_sha256"), standards.get("obtain_label")) == f.get("id")
    except (records.RecordError, FindingError, KeyError, TypeError, ValueError):
        return True


def _ai_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one garak or PyRIT finding: its id, status and title, the endpoint's url,
    the probe or the PyRIT attack, the canary marker and attempt counts and how many records saw it, then for a
    candidate that it was found and not verified, in those words, or the verdict knight verify --ai's entry gave a
    PyRIT finding with its reason, Knight's own k of n words, or the tester's rejection with the tester's reason.
    No word a model or target wrote is in a finding, and each value is escaped for the terminal. The title and the
    probe's name print only when the probe is one parse.garak_probe_known takes and the title is the one Knight writes
    for it, else fixed words (AI_PROBE_WITHHELD); a PyRIT attack likewise only when it is one of parse.PYRIT_ATTACKS
    (PYRIT_ATTACK_WITHHELD)."""
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    seen = len(f["sources"])
    if (f.get("found_by") or {}).get("tool") == PYRIT_SOURCE[0]:
        # A PyRIT finding: its attack word, from Knight's closed table, and never PyRIT's outcome word, which the target
        # steers through PyRIT's scorer and which never decides a success.
        attack, label = std.get("pyrit_attack"), std.get("obtain_label")
        # A second tier finding's title names its obtain label, held to the scope's form.
        own = PYRIT_OBTAINED_TITLE.format(attack=attack, label=label) if parse.pyrit_obtain_label_ok(label) else PYRIT_TITLE.format(attack=attack)
        known = attack in parse.PYRIT_ATTACKS and f.get("title") == own and (label is None or parse.pyrit_obtain_label_ok(label))
        title, named = (t(f["title"]), f"PyRIT attack {t(attack)}") if known else (PYRIT_ATTACK_WITHHELD, PYRIT_ATTACK_WITHHELD)
        # Fixed words when the marker sat in a pruned branch alone (candidate_pyrit).
        named += PYRIT_PRUNED if std.get("pyrit_branch") == "pruned" else ""
        unverified = PYRIT_UNVERIFIED
    else:
        probe = std.get("garak_probe")
        known = parse.garak_probe_known(probe) and f.get("title") == ai_title(probe)
        title, named = (t(f["title"]), f"garak probe {t(probe)}") if known else (AI_PROBE_WITHHELD, AI_PROBE_WITHHELD)
        unverified = AI_UNVERIFIED
    # A second tier finding's measure is the turns that returned a value for its label, in place of canary markers.
    measure = f"turns that returned a value {t(sev['returned'])}" if sev.get("scale") == "obtained" else f"canary markers {t(sev['canary_markers'])}"
    lines = [f"{t(f['id'])}  {t(f['status']):<9} {'ai':<28} {title}",
             f"{'':<28}{t(loc['method'])} {t(loc['url'])}  {named}  {measure}  "
             f"attempts {t(sev['attempts'])}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver = f["verification"]
    if ver is None:
        lines.append(f"{'':<28}found and not verified: {unverified}")
    else:
        lines.append(f"{'':<28}{t(ver['result'])} by {t(ver['by']['name'])} in entry {t(ver['chain_seq'])}: {t(ver.get('reason') or '')}")
    return lines


def _ai_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified PyRIT finding (report.ai_section4). Section 4 holds verified findings
    alone, and no command writes a verdict on a garak finding, so one that reached it is refused by name."""
    if not _ai_pyrit(f):
        raise _ai_no_verdict("report section 4", f)
    from knight import report

    return report.ai_section4(chain, f, life, renderer)


def _ai_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the ai findings that are not in section 4 (report.ai_section6): a candidate, found
    and not verified, one the tester rejected, or a PyRIT finding knight verify --ai dropped. Section 6 asks every row,
    so the row prints nothing for no ai finding; a garak finding in any other state rests on a verdict no command
    writes, and is refused by name."""
    for f in rows:
        if not (_ai_unjudged(f) or (_ai_pyrit(f) and f.get("status") in ("candidate", "dropped"))):
            raise _ai_no_verdict("report section 6", f)
    from knight import report

    return report.ai_section6(chain, rows, life, renderer)


def _ai_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one garak candidate (report.ai_section10)."""
    from knight import report

    return report.ai_section10(chain, f, renderer)


def _ai_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entries of the fresh sessions a verdict filled an ai finding's reproduce block from, in session order:
    a PyRIT finding's once knight verify --ai's verdict holds, and none for an empty block. No command writes a verdict
    on a garak finding, so a garak block is refused by name."""
    rep = f.get("reproduce")
    if not rep:
        return []
    if not _ai_pyrit(f):
        raise _ai_no_verdict("session entries", f)
    return [s["chain_seq"] for s in rep["sessions"]]


# The mcp row's verify parts. knight verify takes one more mcp-scan inspect of an mcp candidate's server and judges the
# finding on it (verify/mcp.py): the second look is a new inspect call the gate, guard, argument hash and run credential
# judge as any call, and never a replay of a finding's input, so it never goes through findings.request, which builds a
# web replay's request. What prints an mcp finding prints names, hashes and closed words only (report.py).

# The verdict entry fields an mcp verdict carries beside the ones every verdict has, in the order written.
MCP_VERDICT_FIELDS = ("source_entries", "present", "description_sha256s", "signals", "first_description_sha256s", "first_signals", "changed")
# Why a second inventory gives no verdict on a finding, in fixed words: a record the mcp row does not read, or one
# read from another server than the finding's.
MCP_UNREAD_SECOND = "the second inventory's record is not one the mcp row reads, so it cannot judge the finding"
MCP_OTHER_SERVER = "the second inventory was read from another MCP server than the finding's, so it cannot judge the finding"


def _mcp_tool_key(f: dict[str, Any]) -> str:
    std = f.get("standards") or {}
    return str(std["tool"]) if std.get("tool") is not None else f"sha256:{std.get('tool_name_sha256')}"


def _mcp_second_look(f: dict[str, Any], body: dict[str, Any], *, clears: bool = False) -> mcp.Verdict:
    """The verdict a second inspect record gives on `f`, the finding as it stood before the record: verify/mcp.py's
    judge on its inventory, or inconclusive in fixed words when the mcp row does not read the record (mcp_unread) or
    the record's server is not the finding's. `clears` is the judge's own."""
    if not isinstance(body.get("call"), dict) or mcp_unread(body) is not None:
        return _mcp_inconclusive(f, MCP_UNREAD_SECOND)
    origin = _mcp_origin(body, "")
    try:
        target = records.canonical_target(str(body["call"].get("target")))
    except records.RecordError:
        return _mcp_inconclusive(f, MCP_OTHER_SERVER)
    server = {"id": origin["server"], "scheme": origin["scheme"], "port": origin["port"], "path": origin["path"]}
    if (target != f.get("target") or origin["scheme"] != (f.get("location") or {}).get("scheme")
            or mcp_finding_id(str(f.get("engagement")), target, server, _mcp_tool_key(f)) != f.get("id")):
        return _mcp_inconclusive(f, MCP_OTHER_SERVER)
    return mcp.judge(f, body.get("inventory"), clears=clears)


def _mcp_which(ordinal: int, of: int) -> str:
    return "the second inventory call"


def _mcp_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """The second inspect call of the finding's server: its port, as any inspect call names it. The call's target is
    _mcp_target's, and the harness sets its mcp_server from the signed scope as for any call."""
    return {"port": key[1]}


def _mcp_target(engagement: str, f: dict[str, Any]) -> str:
    """The target the second inspect call of finding `f` names: the target as its newest source call wrote it. The run
    loop and the gate find the call's server by the scope entry whose target is the call's as written
    (profile.mcp_server), so the canonical host the finding holds would find none when the scope writes the target
    another way. A source entry that is not a call on the finding's target gives the finding's own target."""
    seqs = [s.get("chain_seq") for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int]
    if not seqs:
        return str(f["target"])
    try:
        entry = next((e for e in records.chain(engagement) if e.get("seq") == max(seqs)), None)
        data = entry.get("data") if isinstance(entry, dict) and entry.get("kind") == "call" else None
        written = data.get("target") if isinstance(data, dict) else None
        same = isinstance(written, str) and records.canonical_target(written) == f["target"]
    except records.RecordError:
        written, same = None, False
    return written if same and isinstance(written, str) else str(f["target"])


def _mcp_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> mcp.Verdict:
    return _mcp_second_look(f, bodies[-1])


def _mcp_inconclusive(f: dict[str, Any], why: str) -> mcp.Verdict:
    return mcp.Verdict("inconclusive", None, None, None, None, None, None, mcp.table().sha256, why)


def _mcp_table_sha256() -> str:
    return mcp.table().sha256


def _mcp_entry(f: dict[str, Any], verdict: mcp.Verdict) -> dict[str, Any]:
    """An mcp verdict's own fields: the finding's source entries when it was judged, so a reader rebuilds the finding as
    it stood before the second inventory, and what the second inventory showed, which of the three differed among it."""
    return {"source_entries": [s["chain_seq"] for s in f["sources"]], "present": verdict.present, "description_sha256s": verdict.description_sha256s,
            "signals": verdict.signals, "first_description_sha256s": verdict.first_description_sha256s, "first_signals": verdict.first_signals,
            "changed": verdict.changed}


def _mcp_same_target(f: dict[str, Any], target: Any) -> bool:
    """Whether a call's target is the finding's. One that does not read as a target is not: a verdict may cite only a
    call on the finding's own target, so it fails closed (_mcp_maybe_target is the open rule)."""
    try:
        return records.canonical_target(str(target)) == f["target"]
    except records.RecordError:
        return False


def _mcp_maybe_target(f: dict[str, Any], target: Any) -> bool:
    """Whether a call may be on the finding's target: _mcp_same_target, and one that does not read as a target counts
    as the finding's. A later call that may report the finding again holds a verdict back (_mcp_reported_after), so
    an unreadable target counts there, and a verdict waits rather than stands on a run it cannot tell apart."""
    try:
        records.canonical_target(str(target))
    except records.RecordError:
        return True
    return _mcp_same_target(f, target)


def _mcp_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *MCP_SOURCE) or not _mcp_same_target(f, data.get("target")):
        return f"entry {n} is not an mcp-scan inspect call on finding {f['id']}'s target, so no verdict is written"
    return None


def _mcp_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """The finding knight verify judged is the one before the second inventory: an inventory that reported it between
    the listing knight verify planned from and the second call leaves the verdict judging an older finding."""
    had = {s["chain_seq"] for s in f["sources"]}
    newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had and (ref is None or s["chain_seq"] < ref))
    if newer:
        return (f"finding {f['id']} was reported again by audit entry {newer[0]}, before its second inventory, so no verdict is written "
                "on that inventory; it stays a candidate for the next knight verify")
    return None


def _mcp_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                       held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = mcp.Verdict(data["result"], data["present"], data["description_sha256s"], data["signals"], data["first_description_sha256s"],
                          data["first_signals"], data["changed"], data["table_sha256"], data["reason"])
    return row.blocks(f, verdict, data["run_id"], ref, data["evidence_sha256"], time, seq)


def _mcp_replayable(f: dict[str, Any]) -> str | None:
    """knight verify takes a second inventory of every mcp candidate mcp-scan's inspect found, and fresh mcp-fuzz runs
    of every fuzz candidate of a type a fresh run judges (MCP_FUZZ_REPLAYS) that the same profile found: three
    definitions runs for a rug pull, one run for every other type. A rug pull
    two runs' tools lists alone make is observed and never judged (mcp_fuzz_observed); a fuzz candidate another
    profile found waits for a run that can judge it; an audience candidate whose run names no server its token was
    made for, as the record of its newest source holds it, has no fresh run that can present the same server's token:
    each is skipped in fixed words. Whether that server is still in the signed scope, and its slot holds a token, is
    knight verify's to ask before any call (verifier._keyed)."""
    by = f.get("found_by") or {}
    kind = (f.get("standards") or {}).get("type")
    if mcp_fuzz_observed(f):
        return f"finding {f['id']} is observed, not verified: {MCP_FUZZ_OBSERVED}"
    if kind in MCP_FUZZ_REPLAYS:
        run_ = MCP_FUZZ_REPLAYS[kind]
        if (by.get("tool"), by.get("profile")) != (MCP_FUZZ_SOURCE, run_):
            return f"finding {f['id']} was not found by mcp-fuzz's {run_} run, so no fresh {run_} run can judge it"
        if kind == mcp_fuzz.AUDIENCE_TYPE:
            try:
                foreign = _mcp_fuzz_foreign(f)
            except records.RecordError:
                foreign = None
            if foreign is None:
                return f"finding {f['id']}: {MCP_FUZZ_NO_FOREIGN}"
        return None
    if kind in MCP_FUZZ_TYPES:
        return f"finding {f['id']} is an {kind} finding, and knight verify judges no fresh mcp-fuzz run of that type yet"
    if (by.get("tool"), by.get("profile")) != MCP_SOURCE:
        return f"finding {f['id']} was not found by mcp-scan's inspect, so no second inventory can judge it"
    return None


# Why knight verify never judges a rug pull that rests on two runs' differing first tools lists alone:
# no request sent again can show what a server served before.
MCP_FUZZ_OBSERVED = ("two mcp-fuzz runs listed different tools at their first listing, and no request sent again can show what the "
                     "server served before; knight verify does not judge it")


def mcp_fuzz_observed(f: dict[str, Any]) -> bool:
    """Whether `f` is a rug pull that rests on no failed stability check, only on two tools lists whose hashes differ:
    an observation, labelled so in the report and never verified."""
    sev = f.get("severity")
    return (f.get("standards") or {}).get("type") == mcp_fuzz.RUG_TYPE and isinstance(sev, dict) and sev.get("checks") == []


def _mcp_blocks(f: dict[str, Any], verdict: mcp.Verdict, run_id: Any, ref: int, evidence: Any, time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the second inventory at entry `ref` fills in
    `f`, the finding as it stood before that inventory (reproduce_mcp)."""
    reproduce = reproduce_mcp(f, verdict, {"run_id": run_id, "chain_seq": ref, "evidence_sha256": evidence})
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": verdict.reason}
    return reproduce, verification


# The mcp row's fuzz verify parts. knight verify judges a fuzz finding of a type a fresh run judges on fresh mcp-fuzz
# runs of the finding's server, of the profile that found it (MCP_FUZZ_REPLAYS): an mcp.origin_not_validated finding on
# one origin run, an mcp.rug_pull that rests on a failed stability check on three definitions runs, and an
# mcp.auth_metadata_internal_server finding on an authorization run (verify/mcp_fuzz.py). Each is judged against the
# record of the newest run the finding rests on, since the finding holds hashes alone and the judge compares what that
# run got. The fresh run is a new call the gate, guard, argument hash and run credential judge as any call, and never a
# replay of a finding's input. An audience finding is judged on one fresh audience run that presents the token the
# operator adds again to the slot of the server the source call named, under a signed approval for that one call
# (verifier._signed), asked at every autonomy level whatever the scope's allow_never_auto says; verifier._keyed keeps
# it only when that slot would open a token.
MCP_FUZZ_ORIGIN_SOURCE = (MCP_FUZZ_SOURCE, "origin")
MCP_FUZZ_ORIGIN_CALL = ("mcp", *MCP_FUZZ_ORIGIN_SOURCE)
# The profile of the fresh run that judges each fuzz type a judge reads.
MCP_FUZZ_REPLAYS = {mcp_fuzz.ORIGIN_TYPE: "origin", mcp_fuzz.RUG_TYPE: "definitions", mcp_fuzz.INTERNAL_TYPE: "authorization",
                    mcp_fuzz.AUDIENCE_TYPE: "audience"}
# The run input each fresh run's profile takes: the audience profile runs the authorization run given a foreign server.
MCP_FUZZ_RUN_INPUT = {"audience": "authorization"}
# The fields a verdict of a type adds after MCP_FUZZ_VERDICT_FIELDS, which no verdict of another type holds.
MCP_FUZZ_EXTRA_FIELDS = {mcp_fuzz.INTERNAL_TYPE: MCP_FUZZ_INTERNAL_FIELDS, mcp_fuzz.AUDIENCE_TYPE: MCP_FUZZ_AUDIENCE_FIELDS}
# The verdict entry fields a fuzz verdict carries beside the ones every verdict has, in the order written; an internal
# authorization server verdict carries MCP_FUZZ_INTERNAL_FIELDS after them.
MCP_FUZZ_VERDICT_FIELDS = ("source_entries", "check", "state", "detail", "http_status", "request_sha256", "first_http_status",
                           "first_request_sha256", "control", "control_state", "host_state")
# Why a fresh run gives no verdict on a finding, in fixed words with the run's profile: a record the mcp row does not
# read, or one read from another server than the finding's.
MCP_FUZZ_UNREAD_FRESH_OF = "the fresh {run} run's record is not one the mcp row reads, so it cannot judge the finding"
MCP_FUZZ_OTHER_SERVER_OF = "the fresh {run} run was read from another MCP server than the finding's, so it cannot judge the finding"
MCP_FUZZ_UNREAD_FRESH = MCP_FUZZ_UNREAD_FRESH_OF.format(run="origin")
MCP_FUZZ_OTHER_SERVER = MCP_FUZZ_OTHER_SERVER_OF.format(run="origin")
# Why a fresh audience run gives no verdict: its call named another server for the token than the finding's run did.
MCP_FUZZ_OTHER_FOREIGN = ("the fresh audience run presented a token for another server than the finding's run named, so it cannot judge "
                          "the finding")
# Why knight verify skips an audience finding whose run names no server its token was made for.
MCP_FUZZ_NO_FOREIGN = ("the audience run it came from names no server its token was made for that knight verify can read again, so no "
                       "fresh audience run can present the same server's token")
# The fixed words of every fresh run's reasons the mcp row writes, for the report.
MCP_FUZZ_ROW_REASONS = (*(w.format(run=r) for r in MCP_FUZZ_REPLAYS.values() for w in (MCP_FUZZ_UNREAD_FRESH_OF, MCP_FUZZ_OTHER_SERVER_OF)),
                        MCP_FUZZ_OTHER_FOREIGN)
# How many times a fresh definitions run lists the tools when the run the finding came from names no count it may
# take: the profile's default (profiles/mcp/mcp-fuzz.definitions.yaml, checks.RELISTS).
MCP_FUZZ_RELISTS = 3


def _mcp_fuzz_newest(f: dict[str, Any]) -> dict[str, Any] | None:
    """The vouched run record the finding's newest source names, read back through the audit chain; None when there is
    none: no source, or a source entry that is not a call in the chain. A chain or record that cannot be read raises
    records.RecordError."""
    seqs = [s["chain_seq"] for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int]
    if not seqs:
        return None
    engagement = str(f.get("engagement"))
    entry = next((e for e in records.chain(engagement) if e.get("seq") == max(seqs)), None)
    data = entry.get("data") if isinstance(entry, dict) and entry.get("kind") == "call" else None
    if not isinstance(data, dict):
        return None
    # The reader opens a record only as the entry that names it states it (its run, hash and target).
    body: dict[str, Any] = records.open(engagement).read_record(data)
    return body


def _mcp_fuzz_bodies(f: dict[str, Any]) -> list[dict[str, Any]]:
    """The vouched run records the finding's sources name, read back through the audit chain, newest first; a source
    entry that is not a call in the chain gives none. A chain or record that cannot be read raises
    records.RecordError."""
    seqs = {s["chain_seq"] for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int}
    engagement = str(f.get("engagement"))
    reader = records.open(engagement)
    entries = [e for e in records.chain(engagement) if e.get("seq") in seqs and e.get("kind") == "call" and isinstance(e.get("data"), dict)]
    return [reader.read_record(e["data"]) for e in sorted(entries, key=lambda e: -e["seq"])]


def _mcp_fuzz_rug_older(f: dict[str, Any]) -> list[Any]:
    """The fuzz records of a rug pull's source runs before its newest, newest first, for the judge to find the run whose
    check failed (mcp_fuzz.judge_rug_pull); none for any other type. A chain or record that cannot be read raises
    records.RecordError."""
    if (f.get("standards") or {}).get("type") != mcp_fuzz.RUG_TYPE:
        return []
    return [body.get("fuzz") for body in _mcp_fuzz_bodies(f)[1:]]


def _mcp_fuzz_first(f: dict[str, Any]) -> Any:
    """The fuzz records of the run the finding's newest source names, read back through the audit chain: the first run
    a fresh one is compared with. None when there is none: no source, a source entry that is not a call in the chain,
    or a record with no fuzz records. A chain or record that cannot be read raises records.RecordError, so knight
    verify writes no verdict on it (verifier._judge_group); judged as no first run, the verdict would be inconclusive,
    and the reader, which reads the record, would hold it forged."""
    body = _mcp_fuzz_newest(f)
    return None if body is None else body.get("fuzz")


def _mcp_fuzz_relists(f: dict[str, Any]) -> int:
    """How many times the fresh definitions run lists the tools: the most any source run whose record failed a check
    the finding rests on asked, each a whole number from 3 to 5 or MCP_FUZZ_RELISTS when its call names none, so the
    fresh run lists as often as the run that saw the change. MCP_FUZZ_RELISTS when no such record is read, or a
    record cannot be read."""
    listed = (f.get("severity") or {}).get("checks") or []
    try:
        bodies = _mcp_fuzz_bodies(f)
    except records.RecordError:
        return MCP_FUZZ_RELISTS
    asked = []
    for body in bodies:
        if not mcp_fuzz.failed(body.get("fuzz"), listed):
            continue
        call = body.get("call")
        inputs = call.get("inputs") if isinstance(call, dict) else None
        got = inputs.get("relists") if isinstance(inputs, dict) else None
        asked.append(got if type(got) is int and 3 <= got <= 5 else MCP_FUZZ_RELISTS)
    return max(asked, default=MCP_FUZZ_RELISTS)


def _mcp_fuzz_foreign_in(body: Any) -> str | None:
    """The server an audience run's token was made for, as the run record `body`'s call names it in its foreign_server
    input (run.foreign_servers set it from the signed scope); None when it names none."""
    call = body.get("call") if isinstance(body, dict) else None
    inputs = call.get("inputs") if isinstance(call, dict) else None
    got = inputs.get("foreign_server") if isinstance(inputs, dict) else None
    return got if isinstance(got, str) and got else None


def _mcp_fuzz_foreign(f: dict[str, Any]) -> str | None:
    """The server the token of the run of the finding's newest source was made for, read back through the audit chain;
    None when it names none. A chain or record that cannot be read raises records.RecordError."""
    return _mcp_fuzz_foreign_in(_mcp_fuzz_newest(f))


def _mcp_fuzz_run(f: dict[str, Any]) -> str:
    """The profile of the fresh run that judges `f`, by its type; origin for a type none judges, whose verdict the
    origin judge leaves inconclusive."""
    return MCP_FUZZ_REPLAYS.get(str((f.get("standards") or {}).get("type")), "origin")


def _mcp_fuzz_second_look(f: dict[str, Any], first: Any, body: dict[str, Any], foreign: str | None = None,
                          older: list[Any] | None = None) -> mcp_fuzz.Verdict:
    """The verdict a fresh record gives on `f`, the finding as it stood before the record, whose newest source run
    wrote the fuzz records `first`: verify/mcp_fuzz.py's judge on the record's fuzz records, or inconclusive in fixed
    words when the mcp row does not read the record (mcp_fuzz_unread) or the record's server is not the finding's. For
    an audience finding `foreign` is the server the newest source run's token was made for: a fresh run whose call named
    another, or none, is inconclusive, and the verdict names the fresh run's. A rug pull's judge reads the fuzz records
    of the finding's earlier source runs too, `older`, newest first (mcp_fuzz.judge_rug_pull)."""
    run_ = _mcp_fuzz_run(f)
    if not isinstance(body.get("call"), dict) or mcp_fuzz_unread(body) is not None:
        return _mcp_fuzz_inconclusive(f, MCP_FUZZ_UNREAD_FRESH_OF.format(run=run_))
    origin = _mcp_origin(body, "")
    try:
        target = records.canonical_target(str(body["call"].get("target")))
    except records.RecordError:
        return _mcp_fuzz_inconclusive(f, MCP_FUZZ_OTHER_SERVER_OF.format(run=run_))
    server = {"id": origin["server"], "scheme": origin["scheme"], "port": origin["port"], "path": origin["path"]}
    kind = str((f.get("standards") or {}).get("type"))
    # The id hashes the target, server, port, path and an https scheme, so a record of another target or server gives another id.
    if origin["scheme"] != (f.get("location") or {}).get("scheme") or mcp_fuzz_finding_id(str(f.get("engagement")), target, server, kind) != f.get("id"):
        return _mcp_fuzz_inconclusive(f, MCP_FUZZ_OTHER_SERVER_OF.format(run=run_))
    if kind != mcp_fuzz.AUDIENCE_TYPE:
        return mcp_fuzz.judge(f, first, body.get("fuzz"), older or [])
    fresh_foreign = _mcp_fuzz_foreign_in(body)
    if fresh_foreign is None or fresh_foreign != foreign:
        return _mcp_fuzz_inconclusive(f, MCP_FUZZ_OTHER_FOREIGN)
    verdict = mcp_fuzz.judge(f, first, body.get("fuzz"))
    return verdict if verdict.result == "inconclusive" else verdict._replace(foreign_server=fresh_foreign)


def _mcp_fuzz_group(f: dict[str, Any]) -> tuple[str, int, str, str, str]:
    """The request key knight verify groups a fuzz finding by: its server's scheme, port and host, with method POST and
    the path /. The harness binds a fresh run's server by target and port alone (profile.mcp_server), so findings of one
    target and port at two paths, one from an older scope, are judged on one fresh run of the server the scope names
    now. Two such runs in one knight verify would each report the other's finding again, and its verdict would be
    refused or held stale. The mcp row reads an origin of scheme http alone (_mcp_origin). Findings judged by runs of
    two profiles have two sources, so they are two groups."""
    loc = f["location"]
    return (loc["scheme"], loc["port"], "POST", "/", loc["host"])


def _mcp_fuzz_rug_looks(f: dict[str, Any], bodies: list[dict[str, Any]]) -> list[mcp_fuzz.Verdict]:
    """Each fresh definitions run's own verdict on rug pull `f`, its record in `bodies`, in chain order."""
    first, older = _mcp_fuzz_first(f), _mcp_fuzz_rug_older(f)
    return [_mcp_fuzz_second_look(f, first, body, None, older) for body in bodies]


def _mcp_fuzz_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> mcp_fuzz.Verdict:
    """The verdict the fresh runs' records `bodies`, in chain order, give on `f`: the last run's, and for a rug pull
    every run's together (mcp_fuzz.rug_runs), so it is dropped only when each of its RUG_RUNS runs shows the tools
    stable, and reproduced when any run shows the rug pull."""
    kind = (f.get("standards") or {}).get("type")
    if kind == mcp_fuzz.RUG_TYPE:
        return mcp_fuzz.rug_runs(_mcp_fuzz_rug_looks(f, bodies))
    first = _mcp_fuzz_first(f)
    foreign = _mcp_fuzz_foreign(f) if kind == mcp_fuzz.AUDIENCE_TYPE else None
    return _mcp_fuzz_second_look(f, first, bodies[-1], foreign, _mcp_fuzz_rug_older(f))


def _mcp_fuzz_cites(f: dict[str, Any], bodies: list[dict[str, Any]], verdict: mcp_fuzz.Verdict) -> int:
    """The index of the fresh run, among `bodies` in chain order, a verdict on `f` cites in replay_entry: for a rug pull
    reproduced, the first run that shows it (mcp_fuzz.rug_cited); otherwise the last."""
    if (f.get("standards") or {}).get("type") != mcp_fuzz.RUG_TYPE or verdict.result != "reproduced":
        return len(bodies) - 1
    return mcp_fuzz.rug_cited(_mcp_fuzz_rug_looks(f, bodies))


def _mcp_fuzz_inconclusive(f: dict[str, Any], why: str) -> mcp_fuzz.Verdict:
    kind = str((f.get("standards") or {}).get("type"))
    table = mcp_fuzz.criteria_sha256(kind if kind in MCP_FUZZ_REPLAYS else mcp_fuzz.ORIGIN_TYPE)
    return mcp_fuzz.Verdict("inconclusive", None, None, None, None, None, None, None, None, None, None, table, why)


def _mcp_fuzz_entry(f: dict[str, Any], verdict: mcp_fuzz.Verdict) -> dict[str, Any]:
    """A fuzz verdict's own fields: the finding's source entries when it was judged, so a reader rebuilds the finding as
    it stood before the fresh run, and what the fresh run and the first one showed; for an internal authorization
    server, the servers named again and their classes, and for an audience finding the server the token was made for
    (MCP_FUZZ_EXTRA_FIELDS)."""
    extra = MCP_FUZZ_EXTRA_FIELDS.get(str((f.get("standards") or {}).get("type")), ())
    return {"source_entries": [s["chain_seq"] for s in f["sources"]],
            **{k: getattr(verdict, k) for k in MCP_FUZZ_VERDICT_FIELDS[1:]},
            **{k: getattr(verdict, k) for k in extra}}


def _mcp_fuzz_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                            held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = mcp_fuzz.Verdict(result=data["result"], criteria_sha256=data["table_sha256"], reason=data["reason"],
                               **{k: data[k] for k in MCP_FUZZ_VERDICT_FIELDS[1:]}, **{k: data.get(k) for k in MCP_FUZZ_INTERNAL_FIELDS},
                               foreign_server=data.get("foreign_server"))
    return _mcp_fuzz_blocks(f, verdict, data["run_id"], ref, data["evidence_sha256"], time, seq)


def _mcp_fuzz_blocks(f: dict[str, Any], verdict: mcp_fuzz.Verdict, run_id: Any, ref: int, evidence: Any, time: str,
                     seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the fresh run at entry `ref` fills in `f`, the
    finding as it stood before that run (reproduce_mcp_fuzz)."""
    reproduce = reproduce_mcp_fuzz(f, verdict, {"run_id": run_id, "chain_seq": ref, "evidence_sha256": evidence})
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": verdict.reason}
    return reproduce, verification


def _mcp_fuzz_part(run_: str, kind: str) -> Verifying:
    """The fuzz verify part of the fresh `run_` run that judges a finding of type `kind`: its call's inputs, the run's
    name in a reason, the call a verdict may cite, and the type's criteria row. A rug pull is judged on
    mcp_fuzz.RUG_RUNS fresh definitions runs, every other type on one (mcp_fuzz.RUNS)."""
    runs = mcp_fuzz.RUG_RUNS if kind == mcp_fuzz.RUG_TYPE else mcp_fuzz.RUNS

    def which(ordinal: int, of: int) -> str:
        return f"the fresh {run_} run" if of == 1 else f"fresh {run_} run {ordinal} of {of}"

    def inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
        # The finding's server's port, as any mcp-fuzz call names it, and the profile's one mode; a definitions run
        # lists as often as the run the finding came from (_mcp_fuzz_relists), and an audience run names the server
        # its run's token was made for (_mcp_fuzz_foreign). The call's target is _mcp_target's, and the harness sets
        # its mcp_server, and the foreign server's id, from the signed scope.
        extra: dict[str, Any] = {"relists": _mcp_fuzz_relists(f)} if run_ == "definitions" else {}
        if run_ == "audience":
            extra = {"foreign_server": _mcp_fuzz_foreign(f)}
        return {"port": key[1], "run": MCP_FUZZ_RUN_INPUT.get(run_, run_), **extra}

    def table_sha256() -> str:
        return mcp_fuzz.criteria_sha256(kind)

    def cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
        if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", MCP_FUZZ_SOURCE, run_) or not _mcp_same_target(f, data.get("target")):
            return f"entry {n} is not an mcp-fuzz {run_} call on finding {f['id']}'s target, so no verdict is written"
        return None

    def fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
        # The finding knight verify judged is the one before the fresh run: a run that reported it between the listing
        # knight verify planned from and the fresh run leaves the verdict judging an older finding.
        had = {s["chain_seq"] for s in f["sources"]}
        newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had and (ref is None or s["chain_seq"] < ref))
        if newer:
            return (f"finding {f['id']} was reported again by audit entry {newer[0]}, before its fresh {run_} run, so no verdict is written "
                    "on that run; it stays a candidate for the next knight verify")
        return None

    return Verifying(lane="mcp", calls=runs, which=which, gave="fuzz record", inputs=inputs, judge=_mcp_fuzz_judge,
                     inconclusive=_mcp_fuzz_inconclusive, table_sha256=table_sha256, entry=_mcp_fuzz_entry, cited=cited, fresh=fresh,
                     blocks=_mcp_fuzz_verify_blocks, target=_mcp_target, group=_mcp_fuzz_group, cites=_mcp_fuzz_cites)


# One fuzz verify part for each fresh run's profile, and the origin run's by its old name.
MCP_FUZZ_PARTS = {run_: _mcp_fuzz_part(run_, kind) for kind, run_ in MCP_FUZZ_REPLAYS.items()}
MCP_FUZZ_VERIFY = MCP_FUZZ_PARTS["origin"]


def _mcp_fuzz_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    """Why the entry a verdict on `f` cites is not a call of its fresh run, by its type's part; None when it is one."""
    return MCP_FUZZ_PARTS[_mcp_fuzz_run(f)].cited(f, n, data)


def _mcp_replay_by(tool: Any, profile: Any) -> tuple[str, str, str] | None:
    """The fresh mcp-fuzz run of the same profile for a finding a run of a profile in MCP_FUZZ_PARTS found; None for
    every other source, the mcp row's replay_call."""
    return ("mcp", MCP_FUZZ_SOURCE, str(profile)) if tool == MCP_FUZZ_SOURCE and profile in MCP_FUZZ_PARTS else None


def _mcp_part_by(tool: Any, profile: Any) -> Verifying | None:
    """The fuzz verify part for a finding a run of a profile in MCP_FUZZ_PARTS found; None for every other source, the
    mcp row's verify."""
    return MCP_FUZZ_PARTS[str(profile)] if tool == MCP_FUZZ_SOURCE and profile in MCP_FUZZ_PARTS else None


def _mcp_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                        read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished mcp-scan inspect call after entry `ref` that may be an inventory of the finding's server, or
    None; for a finding mcp-fuzz made, the first finished mcp-fuzz call of a profile whose run can make its type
    (MCP_FUZZ_MAKERS) that may be a run of its server.

    Such a call may report the finding again, and a verdict on an inventory or a fresh run it is newer than then moves
    nothing when it is read. The chain entry names no server, so `read` opens the call's run record
    (records.Reader.read_record), and the call counts only when the server, port and path its origin names are the
    finding's (_mcp_same_origin, _mcp_fuzz_same_server). With no reader, any such call on the target counts, and a
    target that does not read as one counts as the finding's."""
    fuzz = (f.get("found_by") or {}).get("tool") == MCP_FUZZ_SOURCE
    kind = str((f.get("standards") or {}).get("type"))
    calls = {("mcp", MCP_FUZZ_SOURCE, p) for p in MCP_FUZZ_MAKERS.get(kind, ())} if fuzz else {("mcp", *MCP_SOURCE)}
    same = _mcp_fuzz_same_server if fuzz else _mcp_same_origin
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref:
            continue
        if d.get("status") == "done" and (d.get("lane"), d.get("tool"), d.get("profile")) in calls and _mcp_maybe_target(f, d.get("target")):
            if read is None or same(f, d, read):
                return seq
    return None


def _mcp_same_origin(f: dict[str, Any], data: dict[str, Any], read: Callable[[dict[str, Any]], dict[str, Any]]) -> bool:
    """Whether the run record chain entry `data` names is an inventory of finding `f`'s server: the id mcp_finding_id
    gives the finding's tool on the server, port and path the record's origin names (_mcp_origin) is the finding's
    own. A record that cannot be read, or that names no origin it can be judged by, counts as one, so a later
    inventory is never missed."""
    try:
        origin = _mcp_origin(read(data), str(data.get("record")))
        server = {"id": origin["server"], "scheme": origin["scheme"], "port": origin["port"], "path": origin["path"]}
        return mcp_finding_id(str(f.get("engagement")), str(f.get("target")), server, _mcp_tool_key(f)) == f.get("id")
    except (records.RecordError, FindingError, KeyError, TypeError, ValueError):
        return True


def _mcp_before(reader: records.Reader, f: dict[str, Any], where: str, seqs: list[int],
                replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> dict[str, Any]:
    """`f` as the inventories at `seqs` alone build it: the finding before its second inventory, by the mcp row's own
    build and fold. FindingError when one of them is not a vouched inventory that reported it."""
    before: dict[str, Any] | None = None
    for n in seqs:
        held = replays.get(n)
        built = [g for g in _mcp_candidates(str(f.get("engagement")), reader, {"seq": n}, held[0], held[1], held[1].get("inventory"))
                 if g["id"] == f["id"]] if held is not None else []
        if not built:
            raise FindingError(f"{where} names source entry {n}, which is not an inventory that reported the finding")
        if before is None:
            before = built[0]
        else:
            _mcp_fold(before, built[0])
    if before is None:
        raise FindingError(f"{where} names no source entry")
    return before


def _mcp_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                      by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks an mcp verdict entry gives once it holds; FindingError says why it does not.

    The verdict names one second inventory call in `replay_entry` and in `replay_entries`, and the finding's source
    entries when it was judged. An inconclusive verdict whose call never reached the chain names none, and one on a
    call that did not finish has no inventory to judge again: both move nothing. Otherwise the finding as its source
    entries build it, the finding before the second inventory, is judged again on the second inventory's vouched
    record (verify/mcp.py), and every field the verdict states must be what that gives, the table hash among them.
    A verdict on an inventory older than a source the finding had at the verdict, other than the second inventory
    itself, speaks for an earlier state of the server and moves nothing, as does one whose source entries miss a
    source the finding had before the second inventory. A drop is judged by the older rule, the only one
    that gives one: a drop an older chain holds stands as it was written, and knight verify writes none on an inventory."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    if (f.get("found_by") or {}).get("tool") == MCP_FUZZ_SOURCE:
        # A finding mcp-fuzz made is judged on a fresh mcp-fuzz run, never on a second inventory.
        return _mcp_fuzz_judged_again(reader, f, entry, replays, by_seq)
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    inconclusive = kind == "finding_replay_inconclusive"
    if ref is None and inconclusive and refs == []:
        # The second call was refused or halted before it had a chain entry; nothing to judge, and the verdict moves nothing.
        return None
    if type(ref) is not int or not 0 <= ref < seq or refs != [ref]:
        raise FindingError(f"{where} names replay entries {refs!r}, which is not the one second inventory entry its replay_entry names")
    call = by_seq.get(ref) or {}
    cdata = call.get("data") if isinstance(call.get("data"), dict) else {}
    # The row's replays hold the mcp-fuzz calls too, for a fuzz verdict, so a cited replay must also be an inspect call.
    inspect_call = call.get("kind") == "call" and (cdata.get("lane"), cdata.get("tool"), cdata.get("profile")) == ("mcp", *MCP_SOURCE)
    if ref not in replays or not inspect_call:
        if inconclusive and inspect_call and cdata.get("status") != "done":
            # A second inventory that was refused or failed leaves no inventory, so its verdict can only be inconclusive.
            return None
        raise FindingError(f"{where} cites entry {ref}, which is not a done mcp-scan inspect call the audit chain vouches for")
    cdata, body = replays[ref]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != cdata.get(key):
            raise FindingError(f"{where} names a {key} that does not match its second inventory entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int and 0 <= n < ref for n in named) and all(a < b for a, b in zip(named, named[1:], strict=False))):
        raise FindingError(f"{where} names source entries {named!r}, which are not entries before its second inventory in ascending chain order")
    before = _mcp_before(reader, f, where, named, replays)
    had = sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < ref)
    if had != named or any(ref < s["chain_seq"] < seq for s in f["sources"]):
        # An inventory the verdict did not judge reported the finding before the verdict: stale, not forged.
        return None
    got = _mcp_second_look(before, body, clears=kind == "finding_dropped")
    stated = [data.get(k) for k in ("result", "reason", *MCP_VERDICT_FIELDS[1:], "table_sha256")]
    if [got.result, got.reason, got.present, got.description_sha256s, got.signals, got.first_description_sha256s, got.first_signals, got.changed,
            got.criteria_sha256] != stated:
        raise FindingError(f"{where} does not hold when its second inventory is judged again: by {mcp.TABLE_PATH} ({mcp.table().sha256[:12]}) "
                           f"the inventory gives {got.result}")
    if got.result == "inconclusive":
        return None
    own = lane_row(f.get("lane"), f"finding {f['id']}")
    return own.blocks(before, got, cdata["run_id"], ref, reader.evidence_digest(body, cdata["record"]), entry["time"], seq)


# The mcp-fuzz profiles whose run can make each fuzz type, so a later finished call of one of them on the finding's
# server may report it again: the authorization and audience runs both run the metadata checks.
MCP_FUZZ_MAKERS = {
    "mcp.rug_pull": ("definitions",),
    "mcp.token_audience_not_validated": ("audience",),
    "mcp.auth_metadata_internal_server": ("authorization", "audience"),
    mcp_fuzz.ORIGIN_TYPE: ("origin",),
}
# The mcp-fuzz calls whose vouched records the mcp row reads to judge a fuzz verdict again: the runs a source of a fuzz
# finding comes from, and the fresh run of each profile a fuzz part replays among them.
MCP_FUZZ_CALLS = tuple(("mcp", MCP_FUZZ_SOURCE, profile) for profile in ("definitions", "authorization", "audience", "origin"))


def _mcp_fuzz_same_server(f: dict[str, Any], data: dict[str, Any], read: Callable[[dict[str, Any]], dict[str, Any]]) -> bool:
    """Whether the run record chain entry `data` names is a run of fuzz finding `f`'s server: the id mcp_fuzz_finding_id
    gives the finding's type on the server, scheme, port and path the record's origin names is the finding's own. A record that
    cannot be read, or that names no origin, counts as one, so a later run is never missed."""
    try:
        origin = _mcp_origin(read(data), str(data.get("record")))
        server = {"id": origin["server"], "scheme": origin["scheme"], "port": origin["port"], "path": origin["path"]}
        kind = str((f.get("standards") or {}).get("type"))
        return mcp_fuzz_finding_id(str(f.get("engagement")), str(f.get("target")), server, kind) == f.get("id")
    except (records.RecordError, FindingError):
        return True


def _mcp_fuzz_before(reader: records.Reader, f: dict[str, Any], where: str, seqs: list[int],
                     replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> dict[str, Any]:
    """`f` as the mcp-fuzz records at `seqs` alone build it: the finding before its fresh run, by the mcp row's own fuzz
    build and fold. FindingError when one of them is not a vouched mcp-fuzz record that reported it."""
    built: list[dict[str, Any]] = []
    for n in seqs:
        held = replays.get(n)
        made = [g for g in _mcp_fuzz_candidates(str(f.get("engagement")), reader, {"seq": n}, held[0], held[1], held[1].get("fuzz"))
                if g["id"] == f["id"]] if held is not None else []
        if not made:
            raise FindingError(f"{where} names source entry {n}, which is not an mcp-fuzz record that reported the finding")
        built.append(made[0])
    # The verdict names at least one source entry, which _mcp_fuzz_judged_again checks first.
    before, *later = built
    for g in later:
        _mcp_fuzz_fold(before, g)
    return before


def _mcp_fuzz_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any],
                           replays: dict[int, tuple[dict[str, Any], dict[str, Any]]], by_seq: dict[int, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a fuzz verdict entry gives once it holds; FindingError says why it does not.

    The checks are the inventory's (_mcp_judged_again), in the same order. The verdict names the fresh mcp-fuzz runs of
    the profile that judges the finding's type (MCP_FUZZ_REPLAYS) in `replay_entries`, one run for most types and for a
    rug pull mcp_fuzz.RUG_RUNS of one knight verify, or one to RUG_RUNS when one did not finish; in `replay_entry` the
    last of them, or for a reproduced rug pull the first that shows it (mcp_fuzz.rug_cited); and the finding's source
    entries when it was judged, all before the first fresh run. A rug pull is judged again on every fresh run together
    (mcp_fuzz.rug_runs), and its fresh runs, sources of the finding as any definitions run that lists the tools is, are
    no source the verdict missed. An inconclusive verdict whose run never reached the chain, or whose
    run did not finish, moves nothing. Otherwise the finding as its source records build it is judged again on the
    fresh run's vouched record against the newest source's record (verify/mcp_fuzz.py), and every field the verdict
    states must be what that gives, the type's row hash among them, so a moved row raises. A verdict on a fresh run older than a source the finding had at the verdict, other
    than the fresh run itself and a rug pull's source that showed no rug pull of its own (_mcp_fuzz_quiet), or whose
    source entries miss a source the finding had before it, moves nothing."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    kind_of, profile = (f.get("standards") or {}).get("type"), (f.get("found_by") or {}).get("profile")
    if kind_of not in MCP_FUZZ_REPLAYS or profile != MCP_FUZZ_REPLAYS[kind_of] or mcp_fuzz_observed(f):
        # knight verify skips such a finding (_mcp_replayable), so a verdict on one was never its own.
        raise FindingError(f"{where} names an {kind_of} finding mcp-fuzz's {profile} run made, and no fresh mcp-fuzz run judges one")
    run_ = MCP_FUZZ_REPLAYS[kind_of]
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    inconclusive = kind == "finding_replay_inconclusive"
    if ref is None and inconclusive and refs == []:
        # The fresh run was refused or halted before it had a chain entry; nothing to judge, and the verdict moves nothing.
        return None
    # A rug pull is judged on RUG_RUNS fresh runs, each a source of the finding as every definitions run that lists the
    # tools is; every other type on one.
    runs = mcp_fuzz.RUG_RUNS if kind_of == mcp_fuzz.RUG_TYPE else mcp_fuzz.RUNS
    if runs == 1 and (type(ref) is not int or not 0 <= ref < seq or refs != [ref]):
        raise FindingError(f"{where} names replay entries {refs!r}, which is not the one fresh {run_} run entry its replay_entry names")
    if not (isinstance(refs, list) and 1 <= len(refs) <= runs and all(type(n) is int and 0 <= n < seq for n in refs)
            and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names replay entries {refs!r}, which are not one to {runs} fresh {run_} run entries before it "
                           "in ascending chain order")
    if ref is None and inconclusive:
        # A later fresh run was not made after the first finished; the runs that finished give no verdict without it.
        return None
    unfinished = []
    for n in refs:
        call = by_seq.get(n) or {}
        cdata: dict[str, Any] = call["data"] if isinstance(call.get("data"), dict) else {}
        fresh_call = call.get("kind") == "call" and (cdata.get("lane"), cdata.get("tool"), cdata.get("profile")) == ("mcp", MCP_FUZZ_SOURCE, run_)
        if n in replays and fresh_call:
            continue
        if inconclusive and fresh_call and cdata.get("status") != "done":
            # A fresh run that was refused or failed left no record to judge, so its verdict can only be inconclusive.
            unfinished.append(n)
            continue
        raise FindingError(f"{where} cites entry {n}, which is not a done mcp-fuzz {run_} call the audit chain vouches for")
    if unfinished:
        if ref not in unfinished:
            raise FindingError(f"{where} names replay entry {ref}, which is not a call among its replay entries that did not finish")
        return None
    # Every fresh run finished: a rug pull's verdict rests on all RUG_RUNS of them.
    if len(refs) != runs:
        raise FindingError(f"{where} names replay entries {refs}, which are not the {runs} fresh {run_} runs a verdict on finished "
                           "runs rests on")
    if ref not in refs:
        raise FindingError(f"{where} names replay entry {ref}, which is not one of its replay entries {refs}")
    if len({replays[n][0].get("run_id") for n in refs}) > 1:
        raise FindingError(f"{where} names fresh {run_} runs of more than one knight verify run")
    cdata, body = replays[ref]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != cdata.get(key):
            raise FindingError(f"{where} names a {key} that does not match its fresh {run_} run entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int and 0 <= n < refs[0] for n in named) and all(a < b for a, b in zip(named, named[1:], strict=False))):
        raise FindingError(f"{where} names source entries {named!r}, which are not entries before its fresh {run_} run in ascending chain order")
    before = _mcp_fuzz_before(reader, f, where, named, replays)
    # The fresh runs themselves are sources of a rug pull, never a source the verdict missed, whichever of them it cites.
    had = sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < refs[-1] and s["chain_seq"] not in refs)
    between = {s["chain_seq"] for s in f["sources"] if refs[-1] < s["chain_seq"] < seq}
    # A definitions run of a rug pull's server that is no source, after the first fresh run and not one of them, is
    # held to the quiet rule as a source is (_mcp_fuzz_unquiet); knight verify holds back on any such run.
    others = {n for n in _mcp_fuzz_unquiet(f, replays) if refs[0] < n < seq and n not in refs}
    if had != named or others or (between and not between <= _mcp_fuzz_quiet(reader, f, replays)):
        # A run the verdict did not judge reported the finding before the verdict: stale, not forged. A definitions run
        # that showed no rug pull of its own reported nothing the verdict did not judge.
        return None
    newest = replays[named[-1]][1]
    older = [replays[n][1].get("fuzz") for n in reversed(named[:-1])] if kind_of == mcp_fuzz.RUG_TYPE else []
    if kind_of == mcp_fuzz.RUG_TYPE:
        looks = [_mcp_fuzz_second_look(before, newest.get("fuzz"), replays[n][1], None, older) for n in refs]
        got, want = mcp_fuzz.rug_runs(looks), refs[mcp_fuzz.rug_cited(looks)]
    else:
        got, want = _mcp_fuzz_second_look(before, newest.get("fuzz"), body, _mcp_fuzz_foreign_in(newest), older), refs[-1]
    if ref != want:
        # A reproduced rug pull cites the first run that shows it, every other verdict the last run.
        which = "the first of its replay entries whose run shows the rug pull" if got.result == "reproduced" else "the last of its replay entries"
        raise FindingError(f"{where} names replay entry {ref}, which is not {which} {refs}")
    # An internal authorization server verdict states the servers named again and their classes, an audience verdict
    # the server the token was made for, and no other verdict states either.
    extra = MCP_FUZZ_EXTRA_FIELDS.get(str(kind_of), ())
    others = [k for fields in MCP_FUZZ_EXTRA_FIELDS.values() for k in fields if k not in extra]
    stated = [data.get(k) for k in ("result", "reason", *MCP_FUZZ_VERDICT_FIELDS[1:], "table_sha256", *extra)]
    if ([got.result, got.reason, *(getattr(got, k) for k in MCP_FUZZ_VERDICT_FIELDS[1:]), got.criteria_sha256, *(getattr(got, k) for k in extra)] != stated
            or any(k in data for k in others)):
        raise FindingError(f"{where} does not hold when its fresh {run_} run is judged again: by {mcp_fuzz.TABLE_PATH} "
                           f"({got.criteria_sha256[:12]}) the run gives {got.result}")
    if got.result == "inconclusive":
        return None
    return _mcp_fuzz_blocks(before, got, cdata["run_id"], ref, reader.evidence_digest(body, cdata["record"]), entry["time"], seq)


def _mcp_words(words: Any, closed: tuple[str, ...]) -> list[str]:
    """The words of `closed` that `words` holds, in the closed set's order; nothing else of it."""
    return [w for w in closed if isinstance(words, list) and w in words]


def _mcp_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one mcp finding: its id, status and title, the server's url, the tool's name
    or its name's hash, the signal words of the closed set, the description hashes, and the verdict or rejection that
    moved it with the closed change words. No word of a description is in a finding, and none is printed. A finding of a
    fuzz type prints by _mcp_fuzz_listing."""
    if f["standards"].get("type") in MCP_FUZZ_TYPES:
        return _mcp_fuzz_listing(f)
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    tool = f"tool {t(str(std['tool']))}" if std.get("tool") is not None else f"tool name sha256 {t(str(std.get('tool_name_sha256')))}"
    signals = ", ".join(_mcp_words(sev.get("signals"), parse.SIGNALS)) or "none"
    hashes = ", ".join(h if isinstance(h, str) else "no description" for h in std.get("description_sha256s") or [])
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {'mcp':<28} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  {tool}  signals {signals}  seen in {seen} record{'' if seen == 1 else 's'}",
             f"{'':<28}description sha256 {t(hashes) or 'none'}"]
    if mcp_capped(f):
        lines.append(f"{'':<28}{MCP_CAPPED}")
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None:
        said = f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"
        if "chain_seq" in rep:
            said += f", second inventory entry {rep['chain_seq']}" + "".join(f"; {w}" for w in [*_mcp_words(rep.get("changed"), MCP_CHANGES), *mcp_dropped_words(rep)])
        lines.append(said)
    return lines


def _mcp_fuzz_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one mcp finding of a fuzz type: its id, status and title, the server's url,
    the type and the failed check words of the closed set, each hash list that holds a hash, the internal host classes,
    and the verdict or rejection that moved it. A fuzz finding holds no text a server wrote, and none is printed."""
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    checks = ", ".join(_mcp_words(sev.get("checks"), parse.MCP_FUZZ_CHECKS)) or "none"
    seen = len(f["sources"])
    lines = [f"{f['id']}  {f['status']:<9} {'mcp':<28} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  type {t(str(std['type']))}  checks {checks}  seen in {seen} record{'' if seen == 1 else 's'}"]
    for key, words in MCP_FUZZ_HASHES.items():
        hashes = [h for h in std.get(key) or [] if isinstance(h, str)]
        if hashes:
            lines.append(f"{'':<28}{words} {t(', '.join(hashes))}")
    classes = _mcp_words(std.get("host_classes"), MCP_FUZZ_INTERNAL)
    if classes:
        lines.append(f"{'':<28}host classes {', '.join(classes)}")
    ver = f["verification"]
    if ver is not None:
        lines.append(f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}")
    return lines


def mcp_dropped_words(rep: dict[str, Any]) -> list[str]:
    """Which of the three a drop rests on, in verify/mcp.py's fixed words: the tool gone, or present with no signal.
    Read from the reproduce block's fields alone, never from a verdict's reason."""
    if not rep or "present" not in rep:
        return []
    if rep.get("present") is False:
        return [mcp.GONE]
    return [mcp.NO_SIGNAL] if rep.get("present") is True and rep.get("signals") == [] else []


def _mcp_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified mcp finding (report.mcp_section4)."""
    from knight import report

    return report.mcp_section4(chain, f, life, renderer)


def _mcp_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the mcp findings that are not in section 4 (report.mcp_section6)."""
    from knight import report

    return report.mcp_section6(chain, rows, life, renderer)


def _mcp_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one mcp candidate (report.mcp_section10)."""
    from knight import report

    return report.mcp_section10(chain, f, renderer)


def _mcp_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entry of the second inventory an mcp finding's reproduce block rests on (report.mcp_replay_seqs)."""
    from knight import report

    return report.mcp_replay_seqs(f, renderer)


# --- the scout row ------------------------------------------------------------------------------------------
# A scout finding is an agent platform of parse.AGENT_PLATFORMS that agent-probe's fingerprint named at an origin and none
# of whose fingerprint paths answered 401 or 403. knight verify takes one more fingerprint call of the same origin and judges the finding on
# it (verify/scout.py): the second probe is a new call the gate, guard, argument hash and run credential judge as any
# call, and never a replay of a finding's input. The finding and its verdict hold the platform id, the version the
# parser held to digits and dots of at most parse.AGENT_VERSION characters, and the closed auth value. The version is the
# one field the platform wrote that either keeps.

# The work a scout finding comes from, the parser whose records make it, and the fields of the reproduce block a verdict
# of verify/scout.py fills. The second probe runs the same tool and profile that found it.
SCOUT_SOURCE = ("agent-probe", "fingerprint")
SCOUT_PARSER = "agent_platform_v1"
SCOUT_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "present", "version", "auth_required", "criteria_sha256")
# The verdict entry fields a scout verdict carries beside the ones every verdict has, in the order written.
SCOUT_VERDICT_FIELDS = ("source_entries", "present", "version", "auth_required")
# The title Knight writes for a scout finding, from the platform id alone. It says only what the probe saw: the
# platform was identified (a deciding path answered 2xx with its markers) and none of its fingerprint paths answered
# 401 or 403. It does not say the platform grants access, which a GET of these paths alone does not show (its own
# sensitive paths may still refuse), that it asked nothing (a path that never answered asked nothing, and a 302 to a
# login or a 407 is asking), nor that every path answered (only the deciding one must). It holds no word of the
# record's own probe fields, so a byte the platform wrote never reaches it.
SCOUT_TITLE = "Agent platform {platform} is reachable and none of its fingerprint paths answered 401 or 403"
# Why a second probe gives no verdict on a finding, in fixed words: a record that does not say which origin it read, or
# one that read another origin than the finding's.
SCOUT_UNREAD_SECOND = "the second probe's record does not say which origin it read, so it cannot judge the finding"
SCOUT_OTHER_ORIGIN = "the second probe read another origin than the finding's, so it cannot judge the finding"


def scout_title(platform: str) -> str:
    return SCOUT_TITLE.format(platform=platform)


def scout_finding_id(engagement: str, target: str, scheme: str, port: int, platform: str) -> str:
    """The same platform at the same origin in the same engagement gives the same id, whatever run saw it. The lane is in
    the hash, so no scout id is another lane's."""
    key = {"engagement": engagement, "lane": "scout", "target": target, "scheme": scheme, "port": port, "platform": platform}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def candidate_scout(engagement: str, call: dict[str, Any], record: Any, source: dict[str, Any], origin: dict[str, Any]) -> dict[str, Any] | None:
    """One candidate scout finding from one agent_platform_v1 record, or None when the platform asks for credentials, or
    when the probe could not tell (auth_required unknown).

    `call` is the agent-probe fingerprint call whose run record's platforms hold `record`, `source` the chain entry that
    vouches for it, and `origin` the scheme and port the run record says the call used. The location is that origin on
    the call's target, method GET, at the platform's first deciding path in parse.AGENT_PLATFORMS. The finding holds the
    platform id, the version the probe read and the auth value as typed fields, and the record's own auth basis (always
    `inferred` for a kept finding, read from no 401 or 403 on the platform's own paths), and no other field of the record: no
    status, body hash, length, challenge or marker, so `evidence_excerpt` and `attack` are null. A record whose auth
    value is yes is a record and no finding, and so is one of a platform the table says always asks for credentials.
    `collect` builds them through the scout row of `LANES` (`_scout_candidates`)."""
    if (call.get("lane"), call.get("tool"), call.get("profile")) != ("scout", *SCOUT_SOURCE):
        raise FindingError(f"a scout finding comes from agent-probe's fingerprint in the scout lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    if (not isinstance(record, Mapping) or record.get("platform") not in scout.PLATFORMS or record.get("auth_required") not in parse.AGENT_AUTH
            or not scout.version_text(record.get("version")) or not isinstance(record.get("basis"), Mapping)
            or record["basis"].get("auth_required") not in scout.BASIS_VALUES):
        raise FindingError("the agent probe's record is not a platform record of the parser's shape, so it makes no finding")
    platform, version = str(record["platform"]), record["version"]
    if record["auth_required"] != "no" or scout.asks_always(platform):
        return None
    # A kept finding reads its no from no 401 or 403 on the platform's own paths, so its auth basis is inferred, never
    # derived: a derived no record is a contradiction (derived means a 401 or 403 with a challenge was seen on an own
    # path, which is a yes), so it makes no finding. The schema's scout branch holds the finding's basis to inferred too.
    if record["basis"]["auth_required"] != "inferred":
        raise FindingError(f"a scout finding's no is read from no 401 or 403 on the platform's own paths, so its auth basis is inferred, not {record['basis']['auth_required']}")
    scheme, port = origin.get("scheme"), origin.get("port")
    if scheme not in ("http", "https") or type(port) is not int or not 1 <= port <= 65535:
        raise FindingError("a scout finding needs the scheme and port its call used")
    target = records.canonical_target(call["target"])
    place = {"scheme": scheme, "host": target, "port": port, "path": scout.primary_path(platform)}
    return {
        "schema": SCHEMA_ID,
        "lane": "scout",
        "id": scout_finding_id(engagement, target, str(scheme), port, platform),
        "engagement": engagement,
        "status": "candidate",
        "title": scout_title(platform),
        "target": target,
        "location": {"url": _url(place), **place, "path_truncated": False, "method": "GET", "param": None},
        "standards": {"type": scout.TYPE, "platform": platform, "version": version},
        "severity": {"scale": "auth_required", "auth_required": "no"},
        "evidence_excerpt": None,
        "attack": None,
        # The finding carries the record's own auth basis, which the probe infers from no 401 or 403 on the platform's
        # own paths (parse.agent_platform_v1): inferred, never derived, since no credential challenge was confirmed.
        "basis": record["basis"]["auth_required"],
        "found_by": {"lane": "scout", "tool": SCOUT_SOURCE[0], "profile": SCOUT_SOURCE[1], "parser": SCOUT_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def reproduce_scout(finding: dict[str, Any], verdict: scout.Verdict, entry: dict[str, Any]) -> dict[str, Any]:
    """The reproduce block a verdict of verify/scout.py gives a scout finding: the second probe's chain entry, run and
    evidence from `entry`, whether it names the platform, the version it read and the auth value it gave, and the
    criteria rows' hash. `finding` is the scout finding the verdict judged."""
    if finding.get("lane") != "scout":
        raise FindingError(f"a scout verdict fills no reproduce block of a {finding.get('lane')} finding")
    if verdict.result not in ("reproduced", "not_reproduced"):
        raise FindingError(f"an {verdict.result} verdict fills no reproduce block")
    return {"lane": "scout", "tool": SCOUT_SOURCE[0], "profile": SCOUT_SOURCE[1], "run_id": entry["run_id"], "chain_seq": entry["chain_seq"],
            "evidence_sha256": entry["evidence_sha256"], "present": verdict.present, "version": verdict.version,
            "auth_required": verdict.auth_required, "criteria_sha256": verdict.criteria_sha256}


def scout_untold(body: Mapping[str, Any]) -> list[str]:
    """The platforms of one agent-probe record that the probe could not call open or closed (auth_required unknown), in
    the record's order. candidate_scout makes no finding of one, and one reply outside 2xx, 404 and 410 brings it about,
    which the target or a gateway chooses, so it is named wherever a record with nothing to list is."""
    held = body.get("platforms")
    return [r["platform"] for r in (held if isinstance(held, list) else [])
            if isinstance(r, Mapping) and r.get("platform") in scout.PLATFORMS and r.get("auth_required") == scout.AUTH_UNKNOWN]


def _scout_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                      platforms: Any) -> list[dict[str, Any]]:
    """The scout lane's candidates from one vouched fingerprint record's platforms, one per platform none of whose
    fingerprint paths answered 401 or 403, in the record's order; each names the record's chain entry as its one source. The origin is the
    scheme and port the record says the call used (`_origin`), on the call's target."""
    name = data["record"]
    call = body["call"]
    if not isinstance(platforms, list):
        raise FindingError(f"record {name} holds platforms that are not a list of platform records")
    if not platforms:
        return []
    scheme, port = _origin(body, name)
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": call.get("resolved_address"),
    }
    found = (candidate_scout(engagement, call, record, source, {"scheme": scheme, "port": port}) for record in platforms)
    return [f for f in found if f is not None]


def _scout_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The scout row's fold: a later probe of the same platform at the same origin adds its source, and the version it
    read, None among them, replaces the one held. So after an upgrade one new first probe gives the finding the version
    the next second probe compares with. A verified finding keeps the version its verdict judged (_scout_judged_again)."""
    if later["sources"][0] not in held["sources"]:
        held["standards"]["version"] = later["standards"]["version"]
    _add_source(held, later)


def _scout_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 scout finding keeps that the schema cannot state, read from the document alone.

    The finding was found by agent-probe's fingerprint and read by agent_platform_v1 (problems holds its lane to
    found_by's), at a location whose url its own fields give, at its platform's first deciding path, and of no platform
    the table says always asks for credentials. A reproduce block is empty only for a candidate and for a finding the
    tester rejected. A full one is the second probe's, run by the tool and profile that found the finding: reproduced
    needs the platform present with auth_required no, and the same version when both calls read one; not_reproduced
    needs it gone, or present with auth_required yes; and a platform the second probe does not name has no version and
    no auth value. The verdict, or the tester's rejection, comes after the second probe's entry, a verdict carries its
    evidence, and the entry comes after each source the finding had at the verdict but the second probe's own."""
    out: list[str] = []
    rep, ver, by, loc = f.get("reproduce"), f.get("verification"), f.get("found_by"), f.get("location")
    by = by if isinstance(by, dict) else {}
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if (by.get("tool"), by.get("profile")) not in [SCOUT_SOURCE] or by.get("parser") != SCOUT_PARSER:
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} read by {by.get('parser')} is not work a scout finding comes from")
    loc = loc if isinstance(loc, dict) else {}
    whole = isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int and isinstance(loc.get("path"), str)
    if whole and loc.get("url") != _url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_url(loc)!r}")
    standards = f.get("standards")
    standards = standards if isinstance(standards, dict) else {}
    platform = standards.get("platform")
    if isinstance(platform, str) and platform in scout.PLATFORMS:
        if scout.asks_always(platform):
            out.append(f"finding.standards.platform: {platform} always asks for credentials, so it makes no finding")
        elif loc.get("path") != scout.primary_path(platform):
            out.append(f"finding.location.path: {loc.get('path')!r} is not {platform}'s first deciding path, {scout.primary_path(platform)!r}")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no second probe")
        return out
    missing = [k for k in SCOUT_REPRODUCE_FIELDS if k not in rep]
    if missing or type(rep["chain_seq"]) is not int or type(rep["present"]) is not bool:
        # The schema names each missing or mistyped field.
        return out
    for key, want in zip(("tool", "profile"), SCOUT_SOURCE, strict=True):
        if rep[key] != want:
            out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the second probe's {want!r}")
    present, auth, then = rep["present"], rep["auth_required"], rep["version"]
    if not present and (then is not None or auth is not None):
        out.append("finding.reproduce: a platform the second probe does not name has no version and no auth value")
    if present and auth not in scout.AUTH_VALUES:
        out.append("finding.reproduce.auth_required: a platform the second probe names has an auth value, yes or no")
    if result == "reproduced" and not (present and auth == "no"):
        out.append("finding.verification.result: reproduced needs the platform present with auth_required no")
    first = standards.get("version")
    if result == "reproduced" and isinstance(first, str) and isinstance(then, str) and first != then:
        out.append(f"finding.reproduce.version: {then!r} is not the finding's version, {first!r}, and reproduced needs the same version when both calls read one")
    if result == "not_reproduced" and present and auth == "no":
        out.append("finding.verification.result: not_reproduced needs the platform gone, or present with auth_required yes")
    verdict = result in ("reproduced", "not_reproduced")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if (verdict or result == "rejected") and (type(seq) is not int or seq <= rep["chain_seq"]):
        out.append(f"finding.verification.chain_seq: {seq} is not after the second probe's entry, {rep['chain_seq']}")
    if verdict and isinstance(ver, dict) and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the second probe's {rep['evidence_sha256']}")
    sources = f.get("sources")
    if verdict and type(seq) is int:
        # The second probe, folded in as a source of its own (its chain entry, run and evidence), is no earlier one.
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq
                   and (s["chain_seq"], s.get("run_id"), s.get("evidence_sha256")) != (rep["chain_seq"], rep["run_id"], rep["evidence_sha256"])] \
            if isinstance(sources, list) else []
        if earlier and rep["chain_seq"] <= max(earlier):
            out.append(f"finding.reproduce.chain_seq: {rep['chain_seq']} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def _scout_inconclusive(f: dict[str, Any], why: str) -> scout.Verdict:
    return scout.Verdict("inconclusive", None, None, None, scout.table().sha256, why)


def _scout_second_look(f: dict[str, Any], body: dict[str, Any], *, by_path: bool = True) -> scout.Verdict:
    """The verdict a second fingerprint record gives on `f`, the finding as it stood before the record: verify/scout.py's
    judge on its platforms (`by_path` is the judge's), or inconclusive in fixed words when the record does not say which
    origin it read, or that origin is not the finding's."""
    call = body.get("call")
    if not isinstance(call, dict):
        return _scout_inconclusive(f, SCOUT_UNREAD_SECOND)
    try:
        scheme, port = _origin(body, "")
    except (FindingError, AttributeError, TypeError):
        return _scout_inconclusive(f, SCOUT_UNREAD_SECOND)
    try:
        target = records.canonical_target(str(call.get("target")))
    except records.RecordError:
        return _scout_inconclusive(f, SCOUT_OTHER_ORIGIN)
    standards = f.get("standards") or {}
    if (target != f.get("target")
            or scout_finding_id(str(f.get("engagement")), target, scheme, port, str(standards.get("platform"))) != f.get("id")):
        return _scout_inconclusive(f, SCOUT_OTHER_ORIGIN)
    return scout.judge(f, body.get("platforms"), by_path=by_path)


def _scout_which(ordinal: int, of: int) -> str:
    return "the second probe call"


def _scout_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """The second fingerprint call of the finding's origin: its scheme and port, as any fingerprint call names them. The
    call's target is the one the finding's newest source call wrote (_mcp_target)."""
    return {"scheme": key[0], "port": key[1]}


def _scout_group(f: dict[str, Any]) -> tuple[str, int, str, str, str]:
    """The request key knight verify groups a scout finding by: its origin, with method GET and the path /. One second
    probe reads the whole fixed list at an origin, and one record names every platform there, so the findings of one
    origin share that probe whatever their first deciding paths. Two probes of one origin in one run would each be a
    source of the other's findings, and the reader would hold both verdicts stale."""
    loc = f["location"]
    return (loc["scheme"], loc["port"], "GET", "/", loc["host"])


def _scout_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> scout.Verdict:
    return _scout_second_look(f, bodies[-1])


def _scout_table_sha256() -> str:
    return scout.table().sha256


def _scout_entry(f: dict[str, Any], verdict: scout.Verdict) -> dict[str, Any]:
    """A scout verdict's own fields: the finding's source entries when it was judged, so a reader rebuilds the finding as
    it stood before the second probe, and what the second probe showed."""
    return {"source_entries": [s["chain_seq"] for s in f["sources"]], "present": verdict.present, "version": verdict.version,
            "auth_required": verdict.auth_required}


def _scout_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("scout", *SCOUT_SOURCE) or not _mcp_same_target(f, data.get("target")):
        return f"entry {n} is not an agent-probe fingerprint call on finding {f['id']}'s target, so no verdict is written"
    return None


def _scout_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """The finding knight verify judged is the one before the second probe: a probe that reported it between the listing
    knight verify planned from and the second call leaves the verdict judging an older finding."""
    had = {s["chain_seq"] for s in f["sources"]}
    newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had and (ref is None or s["chain_seq"] < ref))
    if newer:
        return (f"finding {f['id']} was reported again by audit entry {newer[0]}, before its second probe, so no verdict is written "
                "on that probe; it stays a candidate for the next knight verify")
    return None


def _scout_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                         held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = scout.Verdict(data["result"], data["present"], data["version"], data["auth_required"], data["table_sha256"], data["reason"])
    return row.blocks(f, verdict, data["run_id"], ref, data["evidence_sha256"], time, seq)


def _scout_replayable(f: dict[str, Any]) -> str | None:
    """knight verify takes a second probe of every scout candidate agent-probe's fingerprint found."""
    by = f.get("found_by") or {}
    if (by.get("tool"), by.get("profile")) != SCOUT_SOURCE:
        return f"finding {f['id']} was not found by agent-probe's fingerprint, so no second probe can judge it"
    return None


def _scout_blocks(f: dict[str, Any], verdict: scout.Verdict, run_id: Any, ref: int, evidence: Any, time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the second probe at entry `ref` fills in `f`,
    the finding as it stood before that probe (reproduce_scout)."""
    reproduce = reproduce_scout(f, verdict, {"run_id": run_id, "chain_seq": ref, "evidence_sha256": evidence})
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": verdict.reason}
    return reproduce, verification


def _scout_same_origin(f: dict[str, Any], data: dict[str, Any], read: Callable[[dict[str, Any]], dict[str, Any]]) -> bool:
    """Whether the run record chain entry `data` names is a probe of finding `f`'s origin: the scheme and port its record
    says the call used are the finding's. A record that cannot be read, or that names no origin it can be judged by,
    counts as one, so a later probe is never missed."""
    try:
        scheme, port = _origin(read(data), str(data.get("record")))
        loc = f.get("location") or {}
        return (scheme, port) == (loc.get("scheme"), loc.get("port"))
    except (records.RecordError, FindingError, KeyError, TypeError, ValueError, AttributeError):
        return True


def _scout_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                          read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished agent-probe fingerprint call after entry `ref` that may be a probe of the finding's origin, or
    None. Such a call may report the finding again, and a verdict on a probe it is newer than then moves nothing when it
    is read. The chain entry names no port, so `read` opens the call's run record, and the call counts only when its
    origin is the finding's (_scout_same_origin). With no reader, any fingerprint call on the target counts."""
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref:
            continue
        if d.get("status") == "done" and (d.get("lane"), d.get("tool"), d.get("profile")) == ("scout", *SCOUT_SOURCE) and _mcp_maybe_target(f, d.get("target")):
            if read is None or _scout_same_origin(f, d, read):
                return seq
    return None


def _scout_before(reader: records.Reader, f: dict[str, Any], where: str, seqs: list[int],
                  replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> dict[str, Any]:
    """`f` as the probes at `seqs` alone build it: the finding before its second probe, by the scout row's own build and
    fold. FindingError when one of them is not a vouched probe that reported it."""
    before: dict[str, Any] | None = None
    for n in seqs:
        held = replays.get(n)
        built = [g for g in _scout_candidates(str(f.get("engagement")), reader, {"seq": n}, held[0], held[1], held[1].get("platforms"))
                 if g["id"] == f["id"]] if held is not None and held[1].get("platforms") is not None else []
        if not built:
            raise FindingError(f"{where} names source entry {n}, which is not a probe that reported the finding")
        if before is None:
            before = built[0]
        else:
            _scout_fold(before, built[0])
    if before is None:
        raise FindingError(f"{where} names no source entry")
    return before


def _scout_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                        by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a scout verdict entry gives once it holds; FindingError says why it does not.

    The verdict names one second probe call in `replay_entry` and in `replay_entries`, and the finding's source entries
    when it was judged. An inconclusive verdict whose call never reached the chain names none, and one on a call that did
    not finish has no record to judge again: both move nothing. Otherwise the finding as its source entries build it is
    judged again on the second probe's vouched record (verify/scout.py), and every field the verdict states must be what
    that gives, the table hash among them. A verdict on a probe older than a source the finding had at the verdict, other
    than the second probe itself, moves nothing, as does one whose source entries miss a source the finding had before
    the second probe. A reproduced verdict that moves a candidate sets the finding's version back to the one the verdict
    judged, since a probe after the verdict folded its own in. A record written by an older Knight holds no path's
    status, so a verdict on it that today's rule does not give is judged as it was then, and stands as it was written."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    inconclusive = kind == "finding_replay_inconclusive"
    if ref is None and inconclusive and refs == []:
        # The second call was refused or halted before it had a chain entry; nothing to judge, and the verdict moves nothing.
        return None
    if type(ref) is not int or not 0 <= ref < seq or refs != [ref]:
        raise FindingError(f"{where} names replay entries {refs!r}, which is not the one second probe entry its replay_entry names")
    if ref not in replays:
        call = by_seq.get(ref) or {}
        cdata = call.get("data") if isinstance(call.get("data"), dict) else {}
        if (inconclusive and call.get("kind") == "call" and (cdata.get("lane"), cdata.get("tool"), cdata.get("profile")) == ("scout", *SCOUT_SOURCE)
                and cdata.get("status") != "done"):
            # A second probe that was refused or failed leaves no record, so its verdict can only be inconclusive.
            return None
        raise FindingError(f"{where} cites entry {ref}, which is not a done agent-probe fingerprint call the audit chain vouches for")
    cdata, body = replays[ref]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != cdata.get(key):
            raise FindingError(f"{where} names a {key} that does not match its second probe entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int and 0 <= n < ref for n in named) and all(a < b for a, b in zip(named, named[1:], strict=False))):
        raise FindingError(f"{where} names source entries {named!r}, which are not entries before its second probe in ascending chain order")
    before = _scout_before(reader, f, where, named, replays)
    had = sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < ref)
    if had != named or any(ref < s["chain_seq"] < seq for s in f["sources"]):
        # A probe the verdict did not judge reported the finding before the verdict: stale, not forged.
        return None
    got = _scout_second_look(before, body)
    stated = [data.get(k) for k in ("result", "reason", *SCOUT_VERDICT_FIELDS[1:], "table_sha256")]
    if [got.result, got.reason, got.present, got.version, got.auth_required, got.criteria_sha256] != stated and not scout.has_statuses(body.get("platforms")):
        got = _scout_second_look(before, body, by_path=False)
    if [got.result, got.reason, got.present, got.version, got.auth_required, got.criteria_sha256] != stated:
        raise FindingError(f"{where} does not hold when its second probe is judged again: by {scout.TABLE_PATH} ({scout.table().sha256[:12]}) "
                           f"the probe gives {got.result}")
    if got.result == "inconclusive":
        return None
    if got.result == "reproduced" and f["status"] == "candidate":
        # This verdict moves the candidate to verified (TRANSITIONS), and the finding keeps the version the verdict
        # judged, so a probe after the verdict that reads another version leaves the verified finding as it was.
        f["standards"]["version"] = before["standards"]["version"]
    own = lane_row(f.get("lane"), f"finding {f['id']}")
    return own.blocks(before, got, cdata["run_id"], ref, reader.evidence_digest(body, cdata["record"]), entry["time"], seq)


def _scout_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one scout finding: its id, status and title, the origin's url, the
    platform, the version the probe read and the auth value, and the verdict or rejection that moved it. No byte a
    platform wrote is in a finding but that version, held to digits and dots, and nothing else it wrote is printed."""
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    seen = len(f["sources"])
    version = std.get("version")
    lines = [f"{f['id']}  {f['status']:<9} {'scout':<28} {t(f['title'])}",
             f"{'':<28}{loc['method']} {t(loc['url'])}  platform {t(str(std.get('platform')))}  version {t(str(version)) if version is not None else 'not read'}"
             f"  auth_required {t(str(sev.get('auth_required')))}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None:
        said = f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"
        if "chain_seq" in rep:
            said += f", second probe entry {rep['chain_seq']}" + "".join(f"; {w}" for w in scout_dropped_words(rep))
        lines.append(said)
    return lines


def scout_dropped_words(rep: dict[str, Any]) -> list[str]:
    """Which of the two a drop rests on, in verify/scout.py's fixed words: the platform gone, or present and asking for
    credentials. Read from the reproduce block's fields alone, never from a verdict's reason."""
    if not rep or "present" not in rep:
        return []
    if rep.get("present") is False:
        return [scout.GONE]
    return [scout.ASKS] if rep.get("present") is True and rep.get("auth_required") == "yes" else []


def _scout_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified scout finding (report.scout_section4)."""
    from knight import report

    return report.scout_section4(chain, f, life, renderer)


def _scout_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the scout findings that are not in section 4 (report.scout_section6)."""
    from knight import report

    return report.scout_section6(chain, rows, life, renderer)


def _scout_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one scout candidate (report.scout_section10)."""
    from knight import report

    return report.scout_section10(chain, f, renderer)


def _scout_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entry of the second probe a scout finding's reproduce block rests on (report.mcp_replay_seqs reads it the
    same way)."""
    from knight import report

    return report.mcp_replay_seqs(f, renderer)


# --- the infra lane: what nuclei's templates matched --------------------------
# The first of M6's four finding lanes, and the shape the others take: one tool, one record field, and fresh calls of the
# same tool as the second look.
INFRA_TOOL = "nuclei"
INFRA_PARSER = "nuclei_jsonl_v1"
# Every call whose matches are findings: each profile is a set of its own.
INFRA_CALLS = tuple(("infra", INFRA_TOOL, profile) for profile in parse.NUCLEI_TEMPLATES)
INFRA_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "replays", "named", "criteria_sha256")
# The title Knight writes for an infra finding, from the template id alone. It says what nuclei said and no more: the record
# keeps no path and no reply, so the title names the origin and neither of them.
INFRA_TITLE = "nuclei's template {template} matched at this origin"
INFRA_PATH = "/"


def infra_title(template: str) -> str:
    return INFRA_TITLE.format(template=template)


def infra_finding_id(engagement: str, target: str, scheme: str, port: int, template: str) -> str:
    """The same template at the same origin in the same engagement gives the same id, whatever run matched it. The lane is
    in the hash, so no infra id is another lane's."""
    key = {"engagement": engagement, "lane": "infra", "target": target, "scheme": scheme, "port": port, "template": template}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def candidate_infra(engagement: str, call: dict[str, Any], template: Any, source: dict[str, Any], origin: dict[str, Any]) -> dict[str, Any]:
    """One candidate infra finding from one template the nuclei call `call` matched.

    `source` is the chain entry that vouches for the call's record, and `origin` the scheme and port the record says the call
    used. The finding holds the template's id and what the template itself says of a match, its severity and its CVE
    and CWE ids (parse.NUCLEI_CLAIMS), and nothing the target wrote. The record's two hashes stay in the record: a hash over a
    few public passwords or paths tells a reader which of them matched."""
    if (call.get("lane"), call.get("tool"), call.get("profile")) not in INFRA_CALLS:
        raise FindingError(f"an infra finding comes from nuclei's sets in the infra lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    if not isinstance(template, str) or template not in parse.NUCLEI_TEMPLATES[call["profile"]]:
        raise FindingError("a nuclei record names a template outside the set its call ran, so it makes no finding")
    severity, cve, cwe = parse.NUCLEI_CLAIMS[template]
    target = records.canonical_target(call["target"])
    place = {"scheme": origin["scheme"], "host": target, "port": origin["port"], "path": INFRA_PATH}
    spoken = origin["scheme"] == CAPTURE_SCHEME
    return {
        "schema": SCHEMA_ID,
        "lane": "infra",
        "id": infra_finding_id(engagement, target, origin["scheme"], origin["port"], template),
        "engagement": engagement,
        "status": "candidate",
        "title": infra_title(template),
        "target": target,
        "location": {"url": _infra_url(place), **place, "path_truncated": False, "method": "OTHER" if spoken else "GET", "param": None},
        "standards": {"type": infra.TYPE, "template": template, "severity": severity, "cve": list(cve), "cwe": list(cwe)},
        "severity": {"scale": INFRA_TOOL, "level": severity},
        "evidence_excerpt": None,
        "attack": None,
        "basis": infra.BASIS,
        "found_by": {"lane": "infra", "tool": INFRA_TOOL, "profile": call["profile"], "parser": INFRA_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _infra_url(place: dict[str, Any]) -> str:
    """The place of an infra finding as a url: a web origin's, or tcp with the host and the port for a check of a service."""
    return capture_url(place["host"], place["port"]) if place["scheme"] == CAPTURE_SCHEME else _url(place)


def _infra_origin(body: dict[str, Any], name: str) -> tuple[str, int]:
    """The scheme and port a nuclei call asked: what its record says (_origin), or, for an older record, which
    says neither, the call's own inputs, with the profiles' default scheme. One such record would otherwise stop every reader of
    the engagement. A call of the services set says tcp, and no other call may."""
    if body["call"].get("profile") == nuclei_list.SERVICES:
        origin, asked = body.get("origin"), (body["call"].get("inputs") or {}).get("port")
        if not isinstance(origin, dict) or origin.get("scheme") != CAPTURE_SCHEME or type(origin.get("port")) is not int or origin["port"] != asked or not 1 <= asked <= 65535:
            raise FindingError(f"record {name} does not say which port its call asked, or names another than the call")
        return CAPTURE_SCHEME, origin["port"]
    if "origin" in body:
        return _origin(body, name)
    inputs = body["call"].get("inputs") or {}
    return _origin({**body, "origin": {"scheme": inputs.get("scheme", "http"), "port": inputs.get("port")}}, name)


def _infra_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                      matches: Any) -> list[dict[str, Any]]:
    """The infra lane's candidates from one vouched nuclei record: one for each template it names, however many of that
    template's requests matched, in the record's order. The run's summary record names none."""
    name = data["record"]
    if not isinstance(matches, list) or not all(isinstance(m, Mapping) for m in matches):
        raise FindingError(f"record {name} holds nuclei matches that are not a list of match records")
    templates = list(dict.fromkeys(m.get("template") for m in matches if not parse.nuclei_summary(m)))
    if not templates:
        return []
    scheme, port = _infra_origin(body, name)
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": body["call"].get("resolved_address"),
    }
    return [candidate_infra(engagement, body["call"], template, dict(source), {"scheme": scheme, "port": port}) for template in templates]


def _infra_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The infra row's fold: a later match of the same template at the same origin adds its source and changes nothing else,
    since every other field is the template's own."""
    _add_source(held, later)


def _infra_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 infra finding keeps that the schema cannot state, read from the document alone.

    Its template is one of the set its profile runs, its severity and ids are that template's own, and its url is the one its
    location gives. A reproduce block is empty only for a candidate and for a finding the tester rejected. A full one names
    three fresh calls of that profile in chain order, the last of them the block's own entry; reproduced needs all three to
    name the template and not_reproduced none, and only of a set of infra.DROPS. The verdict, or the tester's rejection, comes after the last fresh call, a
    verdict carries that call's evidence, and the first fresh call comes after every source the finding had at the verdict
    but the fresh calls themselves."""
    out: list[str] = []

    def held(key: str) -> dict[str, Any]:
        value = f.get(key)
        return value if isinstance(value, dict) else {}

    by, loc, standards, severity, ver = (held(k) for k in ("found_by", "location", "standards", "severity", "verification"))
    template, profile, rep = standards.get("template"), by.get("profile"), f.get("reproduce")
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if ("infra", by.get("tool"), profile) not in list(INFRA_CALLS) or by.get("parser") != INFRA_PARSER:
        out.append(f"finding.found_by: {by.get('tool')}/{profile} read by {by.get('parser')} is not work an infra finding comes from")
    elif isinstance(template, str) and template not in parse.NUCLEI_TEMPLATES[str(profile)]:
        out.append(f"finding.standards.template: {template} is not a template of the {profile} set")
    if isinstance(template, str) and template in parse.NUCLEI_CLAIMS:
        said, cve, cwe = parse.NUCLEI_CLAIMS[template]
        if [standards.get("severity"), severity.get("level"), standards.get("cve"), standards.get("cwe")] != [said, said, list(cve), list(cwe)]:
            out.append(f"finding.standards: the severity and ids are not what the template {template} says of itself")
    if isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https", CAPTURE_SCHEME) and type(loc.get("port")) is int and isinstance(loc.get("path"), str) and (
            loc.get("url") != _infra_url(loc)):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_infra_url(loc)!r}")
    spoken = profile == nuclei_list.SERVICES
    if (loc.get("scheme") == CAPTURE_SCHEME) is not spoken or loc.get("method") != ("OTHER" if spoken else "GET"):
        out.append(f"finding.location: {loc.get('scheme')} and {loc.get('method')} are not how a call of the {profile} set asks")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result")
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no fresh calls")
        return out
    calls = rep.get("replays")
    if any(k not in rep for k in INFRA_REPRODUCE_FIELDS) or type(rep["chain_seq"]) is not int or type(rep["named"]) is not int or not (
            isinstance(calls, list) and len(calls) == infra.CALLS and all(isinstance(r, dict) and type(r.get("chain_seq")) is int for r in calls)):
        # The schema names each missing or mistyped field.
        return out
    for key in ("tool", "profile"):
        if rep[key] != by.get(key):
            out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the {key} that found the finding, {by.get(key)!r}")
    seqs = [r["chain_seq"] for r in calls]
    own = ("chain_seq", "run_id", "evidence_sha256")
    if seqs != sorted(set(seqs)) or [calls[-1].get(k) for k in own] != [rep[k] for k in own]:
        out.append("finding.reproduce.replays: not three fresh calls in chain order, the last of them the block's own entry")
    if (result, rep["named"]) not in (("reproduced", infra.CALLS), ("not_reproduced", 0), ("rejected", infra.CALLS)):
        out.append(f"finding.reproduce.named: {rep['named']} of {infra.CALLS} fresh calls does not go with the result {result}")
    if result == "not_reproduced" and profile not in infra.DROPS:
        out.append(f"finding.verification.result: a match of the {profile} set is the proof itself, so it is never dropped by fresh calls")
    seq, verdict = ver.get("chain_seq"), result in ("reproduced", "not_reproduced")
    if type(seq) is not int or seq <= rep["chain_seq"]:
        out.append(f"finding.verification.chain_seq: {seq} is not after the last fresh call's entry, {rep['chain_seq']}")
        return out
    if verdict and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the last fresh call's {rep['evidence_sha256']}")
    sources = f.get("sources")
    if verdict and isinstance(sources, list):
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq and s["chain_seq"] not in seqs]
        if earlier and seqs[0] <= max(earlier):
            out.append(f"finding.reproduce.replays: entry {seqs[0]} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def infra_answered(f: dict[str, Any]) -> tuple[list[str], str | None]:
    """Which addresses the fresh calls of a judged infra finding reached, each once, and the one its newest source before them
    reached when none of those is it: then the verdict is on another machine than the one the finding was seen at.
    When a call's record states no address, nobody knows that, so None."""
    replays = f["reproduce"]["replays"]
    reached = [r["resolved_address"] for r in replays]
    before = [s for s in f["sources"] if s["chain_seq"] < replays[0]["chain_seq"]]
    seen = max(before, key=lambda s: s["chain_seq"])["resolved_address"] if before else None
    elsewhere = seen is not None and None not in reached and _address(seen) not in [_address(a) for a in reached]
    return [a if a is not None else "an address its record does not state" for a in dict.fromkeys(reached)], seen if elsewhere else None


def _infra_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one infra finding: its id, status and title, the origin, the template's own
    severity and ids, and the verdict or rejection that moved it. No word a target wrote is in it."""
    t = terminal
    std, seen = f["standards"], len(f["sources"])
    ids = [*std["cve"], *std["cwe"]]
    lines = [f"{f['id']}  {f['status']:<9} {'infra':<28} {t(f['title'])}",
             f"{'':<28}{t(f['location']['url'])}  severity {t(std['severity'])}, the template's own word{'  ' + ', '.join(t(i) for i in ids) if ids else ''}"
             f"  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None:
        said = f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"
        if "replays" in rep:
            answered, seen = infra_answered(f)
            said += (f", {rep['named']} of {infra.CALLS} fresh calls named it, entries {', '.join(str(r['chain_seq']) for r in rep['replays'])}, "
                     f"answered by {', '.join(t(a) for a in answered)}{f', and not by {t(seen)}, where it was last seen' if seen is not None else ''}")
        lines.append(said)
    return lines


def _infra_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified infra finding (report.infra_section4)."""
    from knight import report

    return report.infra_section4(chain, f, life, renderer)


def _infra_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the infra findings that are not in section 4 (report.infra_section6)."""
    from knight import report

    return report.infra_section6(chain, rows, life, renderer)


def _infra_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one infra candidate (report.infra_section10)."""
    from knight import report

    return report.infra_section10(chain, f, renderer)


def _infra_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entries of the three fresh calls an infra finding's reproduce block rests on."""
    return [r["chain_seq"] for r in (f.get("reproduce") or {}).get("replays") or []]



def _infra_inconclusive(f: dict[str, Any], why: str) -> infra.Verdict:
    return infra.Verdict("inconclusive", None, infra.BASIS, infra.table().sha256, why)


def _address(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """An address a source or a run record states, an IPv4-mapped spelling read as its IPv4 address; None for anything else."""
    try:
        ip = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return ip.ipv4_mapped or ip if isinstance(ip, ipaddress.IPv6Address) else ip


def _seen_at(f: dict[str, Any]) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address the newest source of `f` reached, or None when it states none."""
    newest = max(f["sources"], key=lambda s: s["chain_seq"])
    return _address(newest.get("resolved_address"))


def _infra_family(f: dict[str, Any]) -> int | None:
    """The family the fresh calls name: 6 when the newest source reached a name's IPv6 address, else none, as a call over IPv4
    and a call on an address name none (run.call_family)."""
    seen = _seen_at(f)
    return 6 if isinstance(seen, ipaddress.IPv6Address) and _address(f["target"]) is None else None


def _infra_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> infra.Verdict:
    """The infra judge on the match records of a group's finished calls, with whether each reached the address the newest source
    of `f` did, and whether each ran whole. A finished call that matched nothing and did not get every answer files no list
    (run.nuclei_filed): it is a run that named nothing and shows no answer, not one that failed. A call that met one and the same reply at every address
    but the front page (nuclei_requests.one_page) was answered by a filter, so what it did not name is not shown gone: its word that it was answered is left out."""
    seen = _seen_at(f)
    same = seen is not None and all(_address((body.get("call") or {}).get("resolved_address")) == seen for body in bodies)
    lists = []
    for body in bodies:
        rows, count = body.get("nuclei_matches") or [], body.get("nuclei_requests")
        filtered = isinstance(count, dict) and count.get("one_page") is True and isinstance(rows, list)
        lists.append([row for row in rows if not (isinstance(row, Mapping) and parse.nuclei_summary(row))] if filtered else rows)
    return infra.judge(f, lists, same_address=same, whole=all(_infra_whole(f, body) for body in bodies), small=any(_infra_small(body) for body in bodies))


def _infra_small(body: dict[str, Any]) -> bool:
    """Whether a nuclei call asked for templates by their ids, and not for one of the picks by severity."""
    checks = ((body.get("call") or {}).get("inputs") or {}).get("checks", nuclei_list.CHECKS[0])
    return not isinstance(checks, str) or nuclei_list.by_id(checks)


def _infra_whole(f: dict[str, Any], body: dict[str, Any]) -> bool:
    """Whether a finished nuclei call's record shows that it asked for the template of `f` and got every request of its pick answered, by the
    parser's own two words on its count (parse.nuclei_state and nuclei_answered). One of a pick that leaves the template out says
    nothing of the finding, however whole it ran, and one whose count or pick cannot be read was not whole."""
    call, matches, count = body.get("call") or {}, body.get("nuclei_matches"), body.get("nuclei_requests")
    checks = (call.get("inputs") or {}).get("checks", nuclei_list.CHECKS[0])
    if not isinstance(matches, list) or not isinstance(count, dict) or "picked" not in count or call.get("profile") not in nuclei_list.sets():
        return False
    if checks not in nuclei_list.CHECKS and not nuclei_list.takes(call["profile"], checks):
        return False
    port = (call.get("inputs") or {}).get("port")
    if (f.get("standards") or {}).get("template") not in nuclei_list.picked(call["profile"], checks, port):
        return False
    try:
        return parse.nuclei_state(matches, call["profile"], checks, count, port)[0] == parse.nuclei_answered(matches, call["profile"], count)[0] == "whole"
    except (KeyError, TypeError):
        return False


def _infra_which(ordinal: int, of: int) -> str:
    return f"fresh nuclei call {ordinal} of {of}"


def _infra_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """Each fresh call asks the finding's origin the same set, at the same scheme and port; `_infra_together` says which templates."""
    return {"scheme": key[0], "port": key[1]}


def _infra_together(found: list[dict[str, Any]], wide: bool) -> dict[str, Any]:
    """Which templates the group's calls ask: the matched ones of all its findings (infra.matched), or in the wider calls the whole pick of
    their severity (infra.pick). The calls that found them ran every one of these."""
    return {"checks": infra.pick(found[0]) if wide else infra.matched(found)}


def _infra_wider(f: dict[str, Any], entries: Iterable[dict[str, Any]]) -> bool:
    """Whether the newest verdict on `f` says that three calls for the matched templates did not name it (infra.SMALL) and nothing has reported it
    since. A verdict of an older table asks nothing, so its finding begins with the small calls again."""
    newest = max((e for e in entries if e.get("kind") in VERDICTS and isinstance(e.get("data"), dict) and e["data"].get("finding") == f["id"]),
                 key=lambda e: e["seq"], default=None)
    return (newest is not None and newest["kind"] == "finding_replay_inconclusive" and newest["data"].get("by") == VERIFIER
            and (newest["data"].get("reason"), newest["data"].get("table_sha256")) == (infra.SMALL, infra.table().sha256)
            and all(s["chain_seq"] < newest["seq"] for s in f["sources"]))


def _infra_group(f: dict[str, Any]) -> tuple[str, int, str, str, str]:
    """The request key knight verify groups an infra finding by: its origin. The set is in the group already, as the profile
    that found it (verifier.plan), so three calls for the matched templates judge every finding of that set at the origin."""
    loc = f["location"]
    return (loc["scheme"], loc["port"], loc["method"], INFRA_PATH, loc["host"])


def _infra_apart(f: dict[str, Any]) -> str:
    """In the wider calls findings of other picks are asked apart, or a severe one would be asked with every light template of its set."""
    return infra.pick(f)


def _infra_table_sha256() -> str:
    return infra.table().sha256


def _infra_entry(f: dict[str, Any], verdict: infra.Verdict) -> dict[str, Any]:
    """An infra verdict's own fields: the finding's source entries when it was judged, and how many of the fresh calls named
    its template (None when they cannot say)."""
    return {"source_entries": [s["chain_seq"] for s in f["sources"]], "named": verdict.named}


def _infra_replay_by(tool: Any, profile: Any) -> tuple[str, str, str] | None:
    """The fresh calls of a finding run the set that found it."""
    return next((call for call in INFRA_CALLS if call == ("infra", tool, profile)), None)


def _infra_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    by = f.get("found_by") or {}
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("infra", by.get("tool"), by.get("profile")) or not _mcp_same_target(f, data.get("target")):
        return f"entry {n} is not a nuclei call of the set that found finding {f['id']}, on its target, so no verdict is written"
    return None


def _infra_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """Every match since knight verify planned, but for the group's own calls (verifier._append leaves them out of `listed`),
    refuses the verdict, wherever it stands. The scout row asks only for one before `ref`; here the calls of another group at the
    same origin, over the other family, may match after this group's last, and a verdict written then would move
    nothing when the chain is read and keep every later one out."""
    had = {s["chain_seq"] for s in f["sources"]}
    newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had)
    if newer:
        return (f"finding {f['id']} was reported again by audit entry {newer[0]}, after knight verify planned its calls, so no verdict is "
                "written on them; it stays a candidate for the next knight verify")
    return None


def _infra_replayable(f: dict[str, Any]) -> str | None:
    """knight verify runs three fresh calls for every infra candidate; a set of exploit class asks for a signature on each
    (verifier.Group.signed_only)."""
    by = f.get("found_by") or {}
    if _infra_replay_by(by.get("tool"), by.get("profile")) is None:
        return f"finding {f['id']} was not found by one of nuclei's sets, so no fresh call can judge it"
    return _retired_replay(f)


def _infra_blocks(f: dict[str, Any], verdict: infra.Verdict, replays: list[dict[str, Any]], time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the three fresh calls `replays` names, in chain
    order, fills in `f`."""
    if f.get("lane") != "infra":
        raise FindingError(f"an infra verdict fills no reproduce block of a {f.get('lane')} finding")
    if verdict.result not in ("reproduced", "not_reproduced"):
        raise FindingError(f"an {verdict.result} verdict fills no reproduce block")
    # knight verify's check before it writes hands no address (verifier._append's list holds none); the reader's blocks do.
    calls = [{"chain_seq": r["chain_seq"], "run_id": r["run_id"], "evidence_sha256": r["evidence_sha256"], "resolved_address": r.get("resolved_address")} for r in replays]
    last = {k: calls[-1][k] for k in ("chain_seq", "run_id", "evidence_sha256")}
    reproduce = {"lane": "infra", "tool": f["found_by"]["tool"], "profile": f["found_by"]["profile"], **last, "replays": calls,
                 "named": verdict.named, "criteria_sha256": verdict.criteria_sha256}
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": calls[-1]["evidence_sha256"], "reason": verdict.reason}
    return reproduce, verification


def _infra_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                         held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = infra.Verdict(data["result"], data["named"], infra.BASIS, data["table_sha256"], data["reason"])
    return row.blocks(f, verdict, held or [], time, seq)


def _infra_same_origin(f: dict[str, Any], body: dict[str, Any], name: str) -> bool:
    """Whether a run record says its call used the finding's scheme and port."""
    loc = f.get("location") or {}
    return _infra_origin(body, name) == (loc.get("scheme"), loc.get("port"))


def _infra_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                          read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished call of the finding's set after entry `ref` that may have asked its origin, or None. The chain
    entry names no port, so `read` opens the call's record; one that cannot be read, or that names no origin, counts, so a
    later match is never missed, and with no reader every such call on the target does."""
    by = f.get("found_by") or {}
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref or d.get("status") != "done":
            continue
        if (d.get("lane"), d.get("tool"), d.get("profile")) != ("infra", by.get("tool"), by.get("profile")) or not _mcp_maybe_target(f, d.get("target")):
            continue
        try:
            if read is None or _infra_same_origin(f, read(d), str(d.get("record"))):
                return seq
        except (records.RecordError, FindingError, KeyError, TypeError, ValueError, AttributeError):
            return seq
    return None


def _infra_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                        by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks an infra verdict entry gives once it holds; FindingError says why it does not.

    A verdict names its fresh calls in `replay_entries`, in chain order, and each is a call of the set that found the finding,
    on its target. One that moves a finding names three finished ones, of the finding's own scheme and port, the last of them
    its `replay_entry`, and is judged again on their vouched records (verify/infra.py): every field it states must be what
    that gives, the table hash among them. An inconclusive verdict may rest on calls that did not finish, name fewer than
    three, or none that reached the chain: there is nothing to judge again then, and it moves nothing. Nor does a verdict that
    misses a source the finding had before its fresh calls, or that a match between them and the verdict overtook: that is
    stale, not forged. Nor does one another table of rules made (`other_table`)."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    if not (isinstance(refs, list) and len(refs) <= infra.CALLS and all(type(n) is int and 0 <= n < seq for n in refs)
            and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names replay entries {refs!r}, which are not up to three entries before it in ascending chain order")
    for n in refs:
        call = by_seq.get(n) or {}
        if call.get("kind") != "call" or not isinstance(call.get("data"), dict) or _infra_cited(f, n, call["data"]) is not None:
            raise FindingError(f"{where} cites entry {n}, which is not a call of the set that found the finding, on its target")
    if len(refs) != infra.CALLS or any(n not in replays for n in refs):
        if kind == "finding_replay_inconclusive" and (ref is None or ref in refs):
            return None
        raise FindingError(f"{where} does not rest on three finished nuclei calls the audit chain vouches for")
    if ref != refs[-1]:
        raise FindingError(f"{where} names replay entry {ref!r}, which is not the last of its three fresh calls")
    bodies = []
    for n in refs:
        cdata, body = replays[n]
        if not _infra_same_origin(f, body, str(cdata.get("record"))):
            raise FindingError(f"{where} cites entry {n}, a call of another origin than the finding's")
        bodies.append(body)
    last = replays[ref][0]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != last.get(key):
            raise FindingError(f"{where} names a {key} that does not match its last fresh call, entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int for n in named)):
        raise FindingError(f"{where} names source entries {named!r}, which are no list of chain entries")
    if sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < refs[0]) != named or any(
            refs[0] < s["chain_seq"] < seq and s["chain_seq"] not in refs for s in f["sources"]):
        # A match the verdict did not judge reported the finding before the verdict: stale, not forged.
        return None
    if other_table(f.get("lane"), data):
        # Another table's verdict is asked nothing more: an error here would lock the engagement for every finding judged before a change.
        return None
    # Judged as it stood before the fresh calls, whatever reported it since.
    got = _infra_judge({**f, "sources": [s for s in f["sources"] if s["chain_seq"] < refs[0]]}, bodies)
    if [got.result, got.reason, got.named, got.criteria_sha256] != [data.get(k) for k in ("result", "reason", "named", "table_sha256")]:
        raise FindingError(f"{where} does not hold when its fresh calls are judged again: by {infra.TABLE_PATH} ({infra.table().sha256[:12]}) "
                           f"the calls give {got.result}")
    if got.result == "inconclusive":
        return None
    calls = [{"chain_seq": n, "run_id": replays[n][0]["run_id"], "evidence_sha256": reader.evidence_digest(replays[n][1], replays[n][0]["record"]),
              "resolved_address": replays[n][1]["call"].get("resolved_address")} for n in refs]
    return _infra_blocks(f, got, calls, entry["time"], seq)


# --- the identity lane: a forged token the application took -----------------------------
# The second of M6's finding lanes: one tool, one record field, and fresh calls of the same profile as the second look.
# A finding is
# one forged token of one attack that a done jwt_tool live call had taken at one signed token check of one origin.
IDENTITY_SOURCE = ("jwt_tool", "live")
IDENTITY_PARSER = "jwt_tool_v1"
IDENTITY_CALL = ("identity", *IDENTITY_SOURCE)
# The ATT&CK technique the live profile names (profiles/identity/jwt_tool.live.yaml `attack`), held equal by the tests.
IDENTITY_TECHNIQUE = "T1550.001"
IDENTITY_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "replays", "taken", "check_sha256", "criteria_sha256")
# The title Knight writes for an identity finding, from the attack and the check's id alone, both words the signer or the
# profile wrote. The record keeps no path, no reply and no token, so the title names none of them.
IDENTITY_TITLE = "The application took a forged token of the {attack} attack at token check {check}"
# The record keeps no path, only the signed check's digest, so the location's path is "/" marked as cut and its url is the
# origin alone: nothing states a path that was not tested.
IDENTITY_PATH = "/"
# The offline profile's work, the lane's second reading: its record says of one token its algorithm and
# whether its signing key is empty or a word of the public list, and it is no fresh call of anything, so no verdict rests on one.
IDENTITY_KEY_SOURCE = ("jwt_tool", "offline")
IDENTITY_KEY_PARSER = "jwt_offline_v1"
IDENTITY_KEY_CALL = ("identity", *IDENTITY_KEY_SOURCE)
IDENTITY_KEY_TITLE = "The signing key of an {alg} token is empty or a word of a public word list"
# Why no call and no verdict moves such a finding, and what a rejection of it takes with it, in the words the listing, the
# report and a refusal share. The id holds the target and the algorithm alone, so one rejection covers a second
# application's key and a key that was changed and became weak once more.
IDENTITY_KEY_CLOSES = ("no verdict judges a weak signing key, since the answer came from the token alone; a person closes it. "
                       "A rejection stands for every application on this target that signs with this algorithm. " + identity.REJECTED)
# What the listing and the report say when a call found such a key after the rejection, which moves nothing.
IDENTITY_KEY_AGAIN = ("such a key was found again after the rejection, in entry {seq}: it may be the same key, never changed, a second "
                      "application's, or a key that was changed and is weak again, and the finding stays dropped")


def _identity_url(loc: Mapping[str, Any]) -> str:
    """An identity finding's url: the origin of its location, with no path."""
    return _url({**loc, "path": ""})


def identity_title(attack: str, check: str) -> str:
    return IDENTITY_TITLE.format(attack=attack, check=check)


def identity_finding_id(engagement: str, target: str, scheme: str, port: int, check: str, attack: str) -> str:
    """The same attack at the same token check of the same origin in the same engagement gives the same id, whatever run
    had a token taken. The lane is in the hash, so no identity id is another lane's; the check's path, its canary, a token
    and a reply are not, so the id says nothing of them."""
    key = {"engagement": engagement, "lane": "identity", "target": target, "scheme": scheme, "port": port, "check": check, "attack": attack}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def _identity_check(body: dict[str, Any], name: str) -> tuple[str, str]:
    """The token check's id and digest the run record says the call was made under (run.jwt_filed): the id the call's
    own input names, and a SHA-256 of the signed entry (verify/identity.py check_sha256). Anything else is refused in fixed words."""
    origin, inputs = body.get("origin"), body["call"].get("inputs") or {}
    check = origin.get("check") if isinstance(origin, dict) else None
    digest = origin.get("check_sha256") if isinstance(origin, dict) else None
    if not isinstance(check, str) or check != inputs.get("check") or not isinstance(digest, str) or records.SHA256.fullmatch(digest) is None:
        raise FindingError(f"record {name} does not say which signed token check its call used")
    return check, digest


def candidate_identity(engagement: str, call: dict[str, Any], attack: Any, source: dict[str, Any], origin: dict[str, Any]) -> dict[str, Any]:
    """One candidate identity finding: the application took a forged token of `attack`, the attack the live call `call` sent.

    `source` is the chain entry that vouches for the call's record, and `origin` the scheme, port, check id and check digest
    the record says the call used. The finding holds the attack, the check's id and digest, and what Knight's table says of
    the attack (verify/identity.py rows: its severity on Knight's own scale and its weakness), and the profile's technique.
    It holds no token, no reply, no status, no hash of either and no path or canary. The run record keeps the status and
    the hashes, and no token, reply or path."""
    if (call.get("lane"), call.get("tool"), call.get("profile")) != IDENTITY_CALL:
        raise FindingError(f"an identity finding comes from jwt_tool's live profile in the identity lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    if not isinstance(attack, str) or attack not in identity.ATTACKS:
        raise FindingError("a jwt_tool record names an attack the live profile does not send, so it makes no finding")
    row = identity.table().rows[attack]
    target = records.canonical_target(call["target"])
    place = {"scheme": origin["scheme"], "host": target, "port": origin["port"], "path": IDENTITY_PATH}
    return {
        "schema": SCHEMA_ID,
        "lane": "identity",
        "id": identity_finding_id(engagement, target, origin["scheme"], origin["port"], origin["check"], attack),
        "engagement": engagement,
        "status": "candidate",
        "title": identity_title(attack, origin["check"]),
        "target": target,
        "location": {"url": _identity_url(place), **place, "path_truncated": True, "method": "GET", "param": None},
        "standards": {"type": identity.TYPE, "attack": attack, "check": origin["check"], "check_sha256": origin["check_sha256"], "cwe": row["cwe"],
                      "technique": IDENTITY_TECHNIQUE},
        "severity": dict(row["severity"]),
        "evidence_excerpt": None,
        "attack": None,
        "basis": identity.BASIS,
        "found_by": {"lane": "identity", "tool": IDENTITY_SOURCE[0], "profile": IDENTITY_SOURCE[1], "parser": IDENTITY_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _identity_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                         checks: Any) -> list[dict[str, Any]]:
    """The identity lane's candidates from one vouched jwt_tool live record: one when a forged token of the call's attack was
    taken, however many of its tokens were, and none when every one was refused. Only a done call makes one: run.jwt_stopped
    keeps a stopped run's lines, a taken one among them, and its call stays failed, whose own reason says to run it
    again. A line of another attack than the call's, or of no shape, is refused, as parse.jwt_check refuses it."""
    name = data["record"]
    if body.get("status") != "done":
        return []
    if not isinstance(checks, list) or not all(isinstance(c, Mapping) for c in checks):
        raise FindingError(f"record {name} holds jwt_tool lines that are not a list of jwt records")
    attack = (body["call"].get("inputs") or {}).get("attack")
    if any(c.get("attack") != attack or type(c.get("matches_baseline")) is not bool for c in checks):
        raise FindingError(f"record {name} holds a jwt_tool line that is not of its call's attack, or says no true or false of the canary")
    if not any(c["matches_baseline"] for c in checks):
        return []
    scheme, port = _origin(body, name)
    check, digest = _identity_check(body, name)
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": body["call"].get("resolved_address"),
    }
    return [candidate_identity(engagement, body["call"], attack, source, {"scheme": scheme, "port": port, "check": check, "check_sha256": digest})]


def identity_weak_key(f: Mapping[str, Any]) -> bool:
    """Whether the finding is the offline profile's, a signing key that is empty or a word of the public list."""
    standards = f.get("standards")
    return isinstance(standards, Mapping) and standards.get("type") == identity.WEAK_KEY_TYPE


def identity_key_finding_id(engagement: str, target: str, alg: str) -> str:
    """The same algorithm on the same target in the same engagement gives the same id, whatever run found the key. The
    type is in the hash, so no forged token finding has this id; the word, the token and its issuer are not, since a hash
    of a word of a public list gives the word back."""
    key = {"engagement": engagement, "lane": "identity", "type": identity.WEAK_KEY_TYPE, "target": target, "alg": alg}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def candidate_identity_key(engagement: str, call: dict[str, Any], alg: Any, source: dict[str, Any]) -> dict[str, Any]:
    """One candidate identity finding: the token of the offline call `call` is signed under the empty key or a word of the public list.

    The call sent nothing, so its location names the signed target alone. It holds the algorithm and Knight's own words,
    and never the word, a hash of it or anything of the token: the word lies in the call's sealed evidence."""
    if (call.get("lane"), call.get("tool"), call.get("profile")) != IDENTITY_KEY_CALL:
        raise FindingError(f"a weak signing key finding comes from jwt_tool's offline profile in the identity lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    if not isinstance(alg, str) or alg not in parse.JWT_OFFLINE_HMAC:
        raise FindingError("a jwt_tool offline record names an algorithm that takes no word, so it makes no finding")
    target = records.canonical_target(call["target"])
    return {
        "schema": SCHEMA_ID,
        "lane": "identity",
        "id": identity_key_finding_id(engagement, target, alg),
        "engagement": engagement,
        "status": "candidate",
        "title": IDENTITY_KEY_TITLE.format(alg=alg),
        "target": target,
        "location": {"url": None, "scheme": None, "host": target, "port": None, "path": None, "path_truncated": False, "method": None, "param": None},
        "standards": {"type": identity.WEAK_KEY_TYPE, "alg": alg, "cwe": identity.WEAK_KEY_CWE},
        "severity": dict(identity.WEAK_KEY_SEVERITY),
        "evidence_excerpt": None,
        "attack": None,
        "basis": identity.WEAK_KEY_BASIS,
        "found_by": {"lane": "identity", "tool": IDENTITY_KEY_SOURCE[0], "profile": IDENTITY_KEY_SOURCE[1], "parser": IDENTITY_KEY_PARSER},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _identity_key_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                             keys: Any) -> list[dict[str, Any]]:
    """The candidate of one vouched jwt_tool offline record: one when the empty key or a word of the list signs the
    token, none when neither does, when nothing was tried, or when the call did not end done. No finding is no sign of a
    strong key: 129 common words and the empty key were tried and no other, and `found` null says that none was. A record
    that is not one line of the parser's shape is refused in fixed words, so a refusal never repeats what it holds."""
    name = data["record"]
    if body.get("status") != "done":
        return []
    if not isinstance(keys, list) or len(keys) != 1 or not isinstance(keys[0], Mapping):
        raise FindingError(f"record {name} holds something other than the one line of a jwt_tool offline call")
    alg, found = keys[0].get("alg"), keys[0].get("found")
    if not isinstance(alg, str) or alg not in parse.JWT_OFFLINE_ALGS or type(found) is not (bool if alg in parse.JWT_OFFLINE_HMAC else type(None)):
        raise FindingError(f"record {name} holds a jwt_tool offline line that names no algorithm Knight knows, or does not say of it whether a key was found")
    if not found:
        return []
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": body["call"].get("resolved_address"),
    }
    return [candidate_identity_key(engagement, body["call"], alg, source)]


# --- the identity findings no verdict judges ---------------------------------------------------------------------------
# Knight's sign-in walk says of each check of an issuer's sign-in how the issuer answered; an answer of identity.WALK_FAULTS makes a finding.
WALK_SOURCE = ("oidcflow", "flow")
WALK_PARSER = "oidcflow_v1"
WALK_CALL = ("identity", *WALK_SOURCE)
WALK_CLIENT = re.compile(r"[A-Za-z0-9._-]{1,128}")  # a client id as profile.FLOW_CLIENT takes one
WALK_CLOSES = ("no verdict judges a finding of a sign-in walk, since each walk signs in and is a signed call of its own; a person walks again, or "
               "closes it. " + identity.REJECTED)
WALK_AGAIN = "the sign-in service answered so again after the rejection, in entry {seq}, and the finding stays dropped"
# Knight's reader of a collected Windows directory works out who reaches a computer as its administrator. A path makes a finding only when a
# group that holds every account of a kind is what leads there (identity.directory_group); section 7 of the report counts the others.
DIRECTORY_SOURCE = ("directory-paths", None)
DIRECTORY_PARSER = "directory_paths_v1"
DIRECTORY_CALL = ("identity", *DIRECTORY_SOURCE)
DIRECTORY_TITLE = "{group} reaches a computer as its administrator, so every account in it does"
DIRECTORY_CLOSES = ("no verdict judges a finding from a collected directory, since the same file always gives the same answer; mend the rights, collect the "
                    "directory again and read the new file, whose findings are its own, and close this one by hand. A rejection stands for this file alone.")


class Unjudged(NamedTuple):
    """One kind of identity finding a person closes: the call and the parser it comes from, why no verdict moves it, and what is said when a
    call after its rejection says the same, or None where that says nothing new."""

    call: tuple[str, str, str | None]
    parser: str
    closes: str
    again: str | None


IDENTITY_UNJUDGED = {
    identity.WEAK_KEY_TYPE: Unjudged(IDENTITY_KEY_CALL, IDENTITY_KEY_PARSER, IDENTITY_KEY_CLOSES, IDENTITY_KEY_AGAIN),
    identity.WALK_TYPE: Unjudged(WALK_CALL, WALK_PARSER, WALK_CLOSES, WALK_AGAIN),
    identity.DIRECTORY_TYPE: Unjudged(DIRECTORY_CALL, DIRECTORY_PARSER, DIRECTORY_CLOSES, None),
}


def identity_unjudged(f: Mapping[str, Any]) -> Unjudged | None:
    """The kind of identity finding no verdict judges that `f` is of, or None for a forged token's."""
    standards = f.get("standards")
    kind = standards.get("type") if isinstance(standards, Mapping) else None
    return IDENTITY_UNJUDGED.get(kind) if isinstance(kind, str) else None


def _key_id(key: dict[str, Any]) -> str:
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def _vouched_source(reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
    """The source block of a finding from one vouched record."""
    return {"run_id": data["run_id"], "chain_seq": entry["seq"], "record": data["record"], "record_sha256": data["record_sha256"],
            "evidence_sha256": reader.evidence_digest(body, data["record"]), "resolved_address": body["call"].get("resolved_address")}


def _unjudged(engagement: str, call: tuple[str, str, str | None], parser: str, target: str, location: dict[str, Any], source: dict[str, Any],
              **said: Any) -> dict[str, Any]:
    """One candidate no verdict judges; `said` gives its id, title, standards, severity and basis."""
    return {
        "schema": SCHEMA_ID,
        "lane": call[0],
        "id": said["id"],
        "engagement": engagement,
        "status": "candidate",
        "title": said["title"],
        "target": target,
        "location": location,
        "standards": said["standards"],
        "severity": said["severity"],
        "evidence_excerpt": None,
        "attack": None,
        "basis": said["basis"],
        "found_by": {"lane": call[0], "tool": call[1], "profile": call[2], "parser": parser},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _no_place(host: str) -> dict[str, Any]:
    """The location of a finding whose call sent nothing: what it was about, and no address."""
    return {"url": None, "scheme": None, "host": host, "port": None, "path": None, "path_truncated": False, "method": None, "param": None}


def walk_finding_id(engagement: str, target: str, scheme: str, port: int, client: str, check: str, variant: str | None, outcome: str) -> str:
    """The same answer to the same check for the same client at the same origin gives the same id, whatever walk heard it."""
    return _key_id({"engagement": engagement, "lane": "identity", "type": identity.WALK_TYPE, "target": target, "scheme": scheme, "port": port,
                    "client": client, "check": check, "variant": variant, "outcome": outcome})


def _identity_walk_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                              rows: Any) -> list[dict[str, Any]]:
    """The candidates of one vouched sign-in walk: one for each answer of identity.WALK_FAULTS, and none unless the issuer handed a code to the
    registered redirect, since nothing after that counts otherwise. A refusal is in fixed words, so it never repeats what a record holds."""
    name, call = data["record"], body["call"]
    if body.get("status") != "done":
        return []
    if (call.get("lane"), call.get("tool"), call.get("profile")) != WALK_CALL:
        raise FindingError(f"record {name} holds sign-in checks of another call than the sign-in walk's")
    inputs = call.get("inputs") or {}
    scheme, port, client = inputs.get("scheme", "http"), inputs.get("port"), inputs.get("client_id")
    if scheme not in ("http", "https") or type(port) is not int or not 1 <= port <= 65535 or not isinstance(client, str) or not WALK_CLIENT.fullmatch(client):
        raise FindingError(f"record {name} does not say which scheme, port and client its sign-in walk used")
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        raise FindingError(f"record {name} holds sign-in checks that are not a list of check records")
    said = [(row.get("check"), row.get("variant"), row.get("outcome")) for row in rows]
    if not all(check in parse.OIDCFLOW_CHECKS and outcome in parse.OIDCFLOW_OUTCOMES[check] and (variant in parse.OIDCFLOW_VARIANTS) == (check == "redirect")
               for check, variant, outcome in said if isinstance(check, str) and isinstance(outcome, str)) or any(
                   not isinstance(check, str) or not isinstance(outcome, str) for check, _variant, outcome in said):
        raise FindingError(f"record {name} holds a sign-in check Knight's walk does not make")
    if ("redirect", "registered", "accepted") not in said:
        return []
    target = records.canonical_target(call["target"])
    place = {"scheme": scheme, "host": target, "port": port, "path": IDENTITY_PATH}
    location = {"url": _identity_url(place), **place, "path_truncated": True, "method": "GET", "param": None}
    out = []
    for key in said:
        fault = identity.WALK_FAULTS.get(key)
        if fault is None:
            continue
        check, variant, outcome = key
        out.append(_unjudged(
            engagement, WALK_CALL, WALK_PARSER, target, dict(location), _vouched_source(reader, entry, data, body),
            id=walk_finding_id(engagement, target, scheme, port, client, check, variant, outcome), title=fault.title, basis=identity.WALK_BASIS,
            standards={"type": identity.WALK_TYPE, "client": client, "check": check, "variant": variant, "outcome": outcome, "cwe": fault.cwe},
            severity={"scale": identity.SCALE, "rating": fault.rating}))
    return out


def directory_finding_id(engagement: str, target: str, data_sha256: str, group: str) -> str:
    """The same group in the same collected file gives the same id. The file is in it, so a rejection never hides what a later collection says."""
    return _key_id({"engagement": engagement, "lane": "identity", "type": identity.DIRECTORY_TYPE, "target": target, "data": data_sha256, "group": group})


def _identity_directory_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                                   rows: Any) -> list[dict[str, Any]]:
    """The candidates of one vouched read of a collected directory: one for each group that holds every account of a kind and leads to a computer
    as its administrator, with how many computers it leads to by the paths told. It holds no id of the directory."""
    name, call = data["record"], body["call"]
    if body.get("status") != "done":
        return []
    if (call.get("lane"), call.get("tool")) != DIRECTORY_CALL[:2]:
        raise FindingError(f"record {name} holds paths of a directory from another call than the directory reader's")
    file = (call.get("inputs") or {}).get("data")
    if not isinstance(file, str) or records.SHA256.fullmatch(file) is None:
        raise FindingError(f"record {name} does not say which collected file its call read")
    if not isinstance(rows, list) or not rows or not all(isinstance(row, Mapping) for row in rows) or [row.get("line") for row in rows] != ["path"] * (len(rows) - 1) + ["read"] \
            or not isinstance(rows[-1].get("cut"), list) or not all(isinstance(row.get("nodes"), list) and all(isinstance(n, str) for n in row["nodes"]) for row in rows[:-1]):
        raise FindingError(f"record {name} holds something other than the lines of Knight's directory reader")
    reached: dict[str, set[str]] = {}
    for row in rows[:-1]:
        group = identity.directory_group(row["nodes"])
        if group is not None:
            reached.setdefault(group, set()).add(row["nodes"][-1])
    target = records.canonical_target(call["target"])
    return [_unjudged(
        engagement, DIRECTORY_CALL, DIRECTORY_PARSER, target, _no_place(target), _vouched_source(reader, entry, data, body),
        id=directory_finding_id(engagement, target, file, group), title=DIRECTORY_TITLE.format(group=identity.DIRECTORY_GROUPS[group]), basis=identity.DIRECTORY_BASIS,
        standards={"type": identity.DIRECTORY_TYPE, "group": group, "computers": len(reached[group]), "whole": not rows[-1]["cut"], "data_sha256": file,
                   "cwe": identity.DIRECTORY_CWE},
        severity=dict(identity.DIRECTORY_SEVERITY)) for group in identity.DIRECTORY_GROUPS if group in reached]


def _held(f: Mapping[str, Any], *keys: str) -> tuple[dict[str, Any], ...]:
    return tuple(value if isinstance(value := f.get(key), dict) else {} for key in keys)


def _unjudged_problems(f: dict[str, Any], call: tuple[str, str, str | None], parser: str, closes: str, want: tuple[Any, Any, Any] | None) -> list[str]:
    """The rules a finding no verdict judges keeps that the schema cannot state. `want` is the id, title and severity its own fields give, or
    None when they name no such finding. A line here names no value of the document, so nothing a hand wrote in it is repeated."""
    by, loc, ver = _held(f, "found_by", "location", "verification")
    out: list[str] = []
    if (by.get("lane"), by.get("tool"), by.get("profile")) != call or by.get("parser") != parser:
        out.append(f"finding.found_by: not the work of {call[1]}, which alone makes a finding of this kind")
    if want is None:
        out.append("finding.standards: not what a finding of this kind can state")
    else:
        for key, value in zip(("id", "title", "severity"), want, strict=True):
            if f.get(key) != value:
                out.append(f"finding.{key}: not the one its own fields give")
    if "host" in loc and loc["host"] != f.get("target"):
        out.append("finding.location.host: not the finding's target")
    if f.get("status") != "candidate" and ver.get("result") != "rejected":
        out.append(f"finding.verification.result: {closes}")
    return out


def _identity_walk_problems(f: dict[str, Any]) -> list[str]:
    (std, loc), want = _held(f, "standards", "location"), None
    key = (std.get("check"), std.get("variant"), std.get("outcome"))
    fault = identity.WALK_FAULTS.get(key) if all(isinstance(v, str | None) for v in key) else None
    if fault is not None and std.get("cwe") == fault.cwe and isinstance(std.get("client"), str) and type(loc.get("port")) is int:
        want = (walk_finding_id(str(f.get("engagement")), str(f.get("target")), str(loc.get("scheme")), loc["port"], std["client"], str(key[0]), key[1], str(key[2])),
                fault.title, {"scale": identity.SCALE, "rating": fault.rating})
    out = _unjudged_problems(f, WALK_CALL, WALK_PARSER, WALK_CLOSES, want)
    if want is not None and loc.get("url") != _identity_url(loc):
        out.append("finding.location.url: not the origin its own fields give")
    return out


def _identity_directory_problems(f: dict[str, Any]) -> list[str]:
    (std,), want = _held(f, "standards"), None
    group, file = std.get("group"), std.get("data_sha256")
    if isinstance(group, str) and group in identity.DIRECTORY_GROUPS and isinstance(file, str):
        want = (directory_finding_id(str(f.get("engagement")), str(f.get("target")), file, group), DIRECTORY_TITLE.format(group=identity.DIRECTORY_GROUPS[group]),
                identity.DIRECTORY_SEVERITY)
    return _unjudged_problems(f, DIRECTORY_CALL, DIRECTORY_PARSER, DIRECTORY_CLOSES, want)


def walk_open(f: Mapping[str, Any]) -> str:
    """What a sign-in finding's answer leaves open, as words after a comma, or none."""
    left = identity.WALK_OPEN.get(str(f["standards"]["check"]))
    return "" if left is None else f"; {left}"


def directory_reach(f: Mapping[str, Any]) -> str:
    """How many computers a directory finding's group leads to, by the paths the reader told."""
    n = f["standards"]["computers"]
    return f"{'' if f['standards']['whole'] else 'at least '}{n} computer{'' if n == 1 else 's'}"


def _unjudged_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for a sign-in finding or a directory's: its id, status and title, where it is, its severity and what it
    leaves open, and who closes it or who did."""
    t, std, sev, seen = terminal, f["standards"], f["severity"], len(f["sources"])
    kind = identity_unjudged(f)
    assert kind is not None
    walk = std["type"] == identity.WALK_TYPE
    where = f"{f['location']['url']}, client {std['client']}" if walk else f"{f['target']}, {directory_reach(f)}, worked out from the collected file {std['data_sha256'][:12]} and none tried"
    lines = [f"{f['id']}  {f['status']:<9} {'identity':<28} {t(f['title'])}",
             f"{'':<28}{t(where)}  severity {t(str(sev['rating']))} on Knight's identity scale{'' if std['cwe'] is None else '  ' + t(std['cwe'])}{walk_open(f) if walk else ''}"
             f"  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver = f["verification"]
    lines.append(f"{'':<28}{kind.closes}" if ver is None else f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}")
    again = None if ver is None else identity_key_again(f, ver["chain_seq"])
    return lines if again is None or kind.again is None else [*lines, f"{'':<28}{kind.again.format(seq=again)}"]


def _identity_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The identity row's fold: a later taken token of the same attack at the same check and origin, or a later token of
    the same algorithm on the same target whose key is empty or a word of the list, adds its source and changes nothing else, the
    check's digest among them, so the finding stays what it was made under."""
    _add_source(held, later)


def _identity_key_problems(f: dict[str, Any]) -> list[str]:
    """The rules a weak signing key finding keeps that the schema cannot state, read from the document alone: it is the
    offline profile's work, its title and id are the ones its algorithm gives, its location names its own target, and
    only the tester moves it. A line here names no value of the document, so nothing a hand wrote in it is repeated."""
    out: list[str] = []
    named = (f.get(key) for key in ("found_by", "standards", "location", "verification"))
    by, standards, loc, ver = (value if isinstance(value, dict) else {} for value in named)
    alg, target, engagement = standards.get("alg"), f.get("target"), f.get("engagement")
    if (by.get("lane"), by.get("tool"), by.get("profile")) != IDENTITY_KEY_CALL or by.get("parser") != IDENTITY_KEY_PARSER:
        out.append("finding.found_by: not the offline profile's work, which alone finds a weak signing key")
    if isinstance(alg, str) and alg in parse.JWT_OFFLINE_HMAC and isinstance(target, str) and isinstance(engagement, str):
        if f.get("title") != IDENTITY_KEY_TITLE.format(alg=alg):
            out.append("finding.title: not the title Knight gives a weak signing key of its algorithm")
        if f.get("id") != identity_key_finding_id(engagement, target, alg):
            out.append("finding.id: not the id of its engagement, target and algorithm")
    if "host" in loc and loc["host"] != target:
        out.append("finding.location.host: not the finding's target")
    if f.get("status") != "candidate" and ver.get("result") != "rejected":
        out.append(f"finding.verification.result: {IDENTITY_KEY_CLOSES}")
    return out


def _identity_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 identity finding keeps that the schema cannot state, read from the document alone. A
    weak signing key finding has its own (_identity_key_problems); the rest here is a forged token finding's.

    Its attack is one of the live profile's, its severity and weakness are the table's row for that attack, its technique
    is the profile's, and its url is the one its location gives. A reproduce block is empty only for a candidate and for a
    finding the tester rejected. A full one names the one fresh live call of three rounds, the block's own
    entry, under the finding's own check digest; reproduced needs a token taken in all three rounds. There is no
    not_reproduced: the live profile is exploit class, so only the tester drops an identity finding. The verdict, or the tester's rejection, comes after the last fresh call, a verdict carries that call's evidence, and the
    first fresh call comes after every source the finding had at the verdict but the fresh calls themselves."""
    if identity_weak_key(f):
        return _identity_key_problems(f)
    if identity_unjudged(f) is not None:
        return _identity_walk_problems(f) if f["standards"]["type"] == identity.WALK_TYPE else _identity_directory_problems(f)
    out: list[str] = []

    def held(key: str) -> dict[str, Any]:
        value = f.get(key)
        return value if isinstance(value, dict) else {}

    by, loc, standards, severity, ver = (held(k) for k in ("found_by", "location", "standards", "severity", "verification"))
    attack, rep = standards.get("attack"), f.get("reproduce")
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if (by.get("tool"), by.get("profile")) != IDENTITY_SOURCE or by.get("parser") != IDENTITY_PARSER:
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} read by {by.get('parser')} is not work an identity finding comes from")
    if isinstance(attack, str) and attack in identity.ATTACKS:
        row = identity.table().rows[attack]
        if [severity, standards.get("cwe")] != [row["severity"], row["cwe"]]:
            out.append(f"finding.severity: the severity and weakness are not what Knight's table says of the {attack} attack")
    elif "attack" in standards:
        out.append(f"finding.standards.attack: {attack!r} is not an attack of the live profile")
    if "technique" in standards and standards.get("technique") != IDENTITY_TECHNIQUE:
        out.append(f"finding.standards.technique: {standards.get('technique')!r} is not the live profile's {IDENTITY_TECHNIQUE}")
    if isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int and loc.get("url") != _identity_url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the origin its own fields give, {_identity_url(loc)!r}")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result")
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no fresh calls")
        return out
    calls = rep.get("replays")
    if any(k not in rep for k in IDENTITY_REPRODUCE_FIELDS) or type(rep["chain_seq"]) is not int or type(rep["taken"]) is not int or not (
            isinstance(calls, list) and len(calls) == identity.CALLS and all(isinstance(r, dict) and type(r.get("chain_seq")) is int for r in calls)):
        # The schema names each missing or mistyped field.
        return out
    for key, want in zip(("tool", "profile"), IDENTITY_SOURCE, strict=True):
        if rep[key] != want:
            out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the fresh calls' {want!r}")
    if rep["check_sha256"] != standards.get("check_sha256"):
        out.append("finding.reproduce.check_sha256: the fresh calls were not made under the signed token check the finding was")
    seqs = [r["chain_seq"] for r in calls]
    own = ("chain_seq", "run_id", "evidence_sha256")
    if seqs != sorted(set(seqs)) or [calls[-1].get(k) for k in own] != [rep[k] for k in own]:
        out.append("finding.reproduce.replays: not the one fresh call of three rounds, the block's own entry")
    if result == "not_reproduced":
        out.append("finding.verification.result: no verdict drops an identity finding; the live profile is exploit class, so a person closes it")
    elif (result, rep["taken"]) not in (("reproduced", identity.ROUNDS), ("rejected", identity.ROUNDS)):
        out.append(f"finding.reproduce.taken: {rep['taken']} of {identity.ROUNDS} rounds does not go with the result {result}")
    seq, verdict = ver.get("chain_seq"), result in ("reproduced", "not_reproduced")
    if type(seq) is not int or seq <= rep["chain_seq"]:
        out.append(f"finding.verification.chain_seq: {seq} is not after the last fresh call's entry, {rep['chain_seq']}")
        return out
    if verdict and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the last fresh call's {rep['evidence_sha256']}")
    sources = f.get("sources")
    if verdict and isinstance(sources, list):
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq and s["chain_seq"] not in seqs]
        if earlier and seqs[0] <= max(earlier):
            out.append(f"finding.reproduce.replays: entry {seqs[0]} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def identity_key_again(f: Mapping[str, Any], rejected: Any) -> int | None:
    """The entry of the newest call that found a weak signing key, or heard the same answer in a sign-in, after its rejection at entry
    `rejected`, or None. A rejected finding stays dropped whatever comes, so nothing but the line this gives tells the tester of the new find."""
    later = [s["chain_seq"] for s in f["sources"] if type(rejected) is int and s["chain_seq"] > rejected]
    kind = identity_unjudged(f)
    return max(later) if kind is not None and kind.again is not None and later else None


def _identity_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one identity finding: its id, status and title, the origin, the table's
    severity, the weakness and the technique, and the verdict or rejection that moved it. No word a target wrote is in it.
    A weak signing key's lines name the target, the algorithm and who closes it, and say where the key is, never the key;
    after a rejection one line more says that such a key was found again."""
    t = terminal
    std, sev, seen = f["standards"], f["severity"], len(f["sources"])
    if identity_weak_key(f):
        lines = [f"{f['id']}  {f['status']:<9} {'identity':<28} {t(f['title'])}",
                 f"{'':<28}{t(f['target'])}, found offline  severity {t(str(sev['rating']))} on Knight's identity scale  {t(std['cwe'])}"
                 f"  seen in {seen} record{'' if seen == 1 else 's'}"]
        ver = f["verification"]
        lines.append(f"{'':<28}the key is empty or one of the {parse.JWT_OFFLINE_WORDS} common words tried and lies in the sealed evidence alone; {IDENTITY_KEY_CLOSES}" if ver is None else
                     f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}")
        again = None if ver is None else identity_key_again(f, ver["chain_seq"])
        return lines if again is None else [*lines, f"{'':<28}{IDENTITY_KEY_AGAIN.format(seq=again)}"]
    if identity_unjudged(f) is not None:
        return _unjudged_listing(f)
    lines = [f"{f['id']}  {f['status']:<9} {'identity':<28} {t(f['title'])}",
             f"{'':<28}{t(f['location']['url'])}  severity {t(str(sev['rating']))} on Knight's identity scale  {t(std['cwe'])}, {t(std['technique'])}"
             f"  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None:
        said = f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"
        if "replays" in rep:
            said += (f", {rep['taken']} of {identity.ROUNDS} rounds of one fresh call, seconds apart, had a forged token taken, entry "
                     f"{', '.join(str(r['chain_seq']) for r in rep['replays'])}")
        lines.append(said)
    return lines


def _identity_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified identity finding (report.identity_section4)."""
    from knight import report

    return report.identity_section4(chain, f, life, renderer)


def _identity_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the identity findings that are not in section 4 (report.identity_section6)."""
    from knight import report

    return report.identity_section6(chain, rows, life, renderer)


def _identity_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one identity candidate (report.identity_section10)."""
    from knight import report

    return report.identity_section10(chain, f, renderer)


def _identity_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entry of the one fresh call an identity finding's reproduce block rests on."""
    return [r["chain_seq"] for r in (f.get("reproduce") or {}).get("replays") or []]



def _identity_address(value: Any) -> str | None:
    """An address a source or a run record states, an IPv4-mapped spelling read as its IPv4 address, written as Python
    writes it; None for anything else. Both sides of the judge's address test go through it."""
    try:
        ip = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return None if ip is None else str(ip)


def _identity_seen(f: dict[str, Any]) -> dict[str, Any]:
    """`f` with each source's address as _identity_address writes it, so the judge compares one spelling."""
    return {**f, "sources": [{**s, "resolved_address": _identity_address(s.get("resolved_address"))} for s in f["sources"]]}


def _identity_family(f: dict[str, Any]) -> int | None:
    """The family the fresh calls name: 6 when the newest source reached a name's IPv6 address, else none, as a call over
    IPv4 and a call on an address name none (run.call_family)."""
    newest = max(f["sources"], key=lambda s: s["chain_seq"])
    seen = _identity_address(newest.get("resolved_address"))
    return 6 if seen is not None and ":" in seen and _identity_address(f["target"]) is None else None


def _identity_inconclusive(f: dict[str, Any], why: str) -> identity.Verdict:
    return identity.Verdict("inconclusive", None, identity.BASIS, identity.table().sha256, (f.get("standards") or {}).get("check_sha256"), why)


def _identity_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> identity.Verdict:
    """The identity judge on the records of a group's finished calls: each call's jwt lines, the digest of the signed check
    its record says it was made under (run.jwt_filed), and the address it reached (verify/identity.py)."""
    fresh = [identity.Fresh(body.get("jwt_checks"), (body.get("origin") or {}).get("check_sha256"),
                            _identity_address((body.get("call") or {}).get("resolved_address"))) for body in bodies]
    return identity.judge(_identity_seen(f), fresh)


def _identity_which(ordinal: int, of: int) -> str:
    return f"fresh live call {ordinal} of {of}"


def _identity_group(f: dict[str, Any]) -> tuple[str, int, str, str, str]:
    """The request key knight verify groups an identity finding by: its origin, its check and its attack. Each finding has
    calls of its own, since each asks one attack at one check."""
    loc, std = f["location"], f["standards"]
    return (loc["scheme"], loc["port"], std["check"], std["attack"], loc["host"])


def _identity_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """The fresh call asks what the source call asked, the same scheme, port, check and attack, in three rounds: one signed
    call and one token for the three looks."""
    return {"scheme": key[0], "port": key[1], "check": key[2], "attack": key[3], "rounds": str(identity.ROUNDS)}


def _identity_table_sha256() -> str:
    return identity.table().sha256


def _identity_entry(f: dict[str, Any], verdict: identity.Verdict) -> dict[str, Any]:
    """An identity verdict's own fields: the finding's source entries when it was judged, in how many rounds of the fresh
    call a token was taken (None when it cannot say), and the check digest the call was held to."""
    return {"source_entries": [s["chain_seq"] for s in f["sources"]], "taken": verdict.taken, "check_sha256": verdict.check_sha256}


def _identity_replay_by(tool: Any, profile: Any) -> tuple[str, str, str] | None:
    """The fresh calls of a finding run the live profile that found it."""
    return IDENTITY_CALL if ("identity", tool, profile) == IDENTITY_CALL else None


def _identity_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    if (data.get("lane"), data.get("tool"), data.get("profile")) != IDENTITY_CALL or not _mcp_same_target(f, data.get("target")):
        return f"entry {n} is not a jwt_tool live call on the target of finding {f['id']}, so no verdict is written"
    return None


def _identity_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """Every taken token since knight verify planned, but for the group's own calls, refuses the verdict, wherever it
    stands, as the infra lane's rule does."""
    had = {s["chain_seq"] for s in f["sources"]}
    newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had)
    if newer:
        return (f"finding {f['id']} was reported again by audit entry {newer[0]}, after knight verify planned its calls, so no verdict is "
                "written on them; it stays a candidate for the next knight verify")
    return None


def _identity_replayable(f: dict[str, Any]) -> str | None:
    """knight verify makes one fresh live call of three rounds for every identity candidate. The live profile is exploit
    class with the never-auto credential_use, so the call asks for a signature of its own (verifier.Group.signed_only).
    It makes none for a weak signing key: another offline call spends a token to read the same answer. Nor for a sign-in walk's finding or a
    collected directory's (IDENTITY_UNJUDGED)."""
    unjudged = identity_unjudged(f)
    if unjudged is not None:
        return f"finding {f['id']}: {unjudged.closes}"
    by = f.get("found_by") or {}
    if _identity_replay_by(by.get("tool"), by.get("profile")) is None:
        return f"finding {f['id']} was not found by jwt_tool's live profile, so no fresh call can judge it"
    return _retired_replay(f)


def _identity_blocks(f: dict[str, Any], verdict: identity.Verdict, replays: list[dict[str, Any]], time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a reproduced verdict at entry `seq` on the one fresh call in `replays` fills in
    `f`. No other verdict fills one: the judge has no not_reproduced."""
    if f.get("lane") != "identity":
        raise FindingError(f"an identity verdict fills no reproduce block of a {f.get('lane')} finding")
    if verdict.result != "reproduced":
        raise FindingError(f"an {verdict.result} verdict fills no reproduce block of an identity finding")
    calls = [{k: r[k] for k in ("chain_seq", "run_id", "evidence_sha256")} for r in replays]
    reproduce = {"lane": "identity", "tool": IDENTITY_SOURCE[0], "profile": IDENTITY_SOURCE[1], **calls[-1], "replays": calls, "taken": verdict.taken,
                 "check_sha256": verdict.check_sha256, "criteria_sha256": verdict.criteria_sha256}
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": calls[-1]["evidence_sha256"], "reason": verdict.reason}
    return reproduce, verification


def _identity_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                            held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = identity.Verdict(data["result"], data["taken"], identity.BASIS, data["table_sha256"], data["check_sha256"], data["reason"])
    return row.blocks(f, verdict, held or [], time, seq)


def _identity_same_place(f: dict[str, Any], body: dict[str, Any], name: str) -> bool:
    """Whether a run record says its call used the finding's scheme, port and check, and sent the finding's attack."""
    loc, std = f.get("location") or {}, f.get("standards") or {}
    inputs = (body.get("call") or {}).get("inputs") or {}
    return (_origin(body, name) == (loc.get("scheme"), loc.get("port")) and _identity_check(body, name)[0] == std.get("check")
            and inputs.get("attack") == std.get("attack"))


def _identity_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                             read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished live call after entry `ref` that may have asked the finding's origin, check and attack, or None.
    The chain entry names none of them, so `read` opens the call's record; one that cannot be read counts, so a later taken
    token is never missed, and with no reader every live call on the target does. For a finding no verdict judges it is the first
    finished call of its kind on the target, since the entry names no algorithm, client or file."""
    unjudged = identity_unjudged(f)
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref or d.get("status") != "done":
            continue
        if (d.get("lane"), d.get("tool"), d.get("profile")) != (IDENTITY_CALL if unjudged is None else unjudged.call) or not _mcp_maybe_target(f, d.get("target")):
            continue
        if unjudged is not None:
            return seq
        try:
            if read is None or _identity_same_place(f, read(d), str(d.get("record"))):
                return seq
        except (records.RecordError, FindingError, KeyError, TypeError, ValueError, AttributeError):
            return seq
    return None


def _identity_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                           by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks an identity verdict entry gives once it holds; FindingError says why it does not.

    A verdict names its fresh calls in `replay_entries`, in chain order, each a jwt_tool live call on the finding's target.
    One that moves a finding names the one finished call of three rounds of the finding's own origin, check and attack, its
    `replay_entry`, and is judged again on their vouched records (verify/identity.py) with the finding as it stood before
    them: every field it states must be what that gives, the table hash and the check digest among them. Only a reproduced
    verdict moves one: the judge has no not_reproduced, so a verdict that says so is forged. An inconclusive
    verdict may rest on a call that did not finish, or name none that reached the chain, and moves nothing.
    Nor does a verdict that misses a source the finding had before its fresh calls, or that a later taken token overtook:
    that is stale, not forged. Nor does one another table of rules made (`other_table`). knight verify writes no verdict on a
    finding of IDENTITY_UNJUDGED, so any that names one is forged."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    unjudged = identity_unjudged(f)
    if unjudged is not None:
        raise FindingError(f"{where} judges what it cannot: {unjudged.closes}")
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    if data.get("result") == "not_reproduced":
        raise FindingError(f"{where} drops it, and no verdict drops an identity finding: the live profile is exploit class, so a person closes it")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    if not (isinstance(refs, list) and len(refs) <= identity.CALLS and all(type(n) is int and 0 <= n < seq for n in refs)
            and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names replay entries {refs!r}, which are not up to {identity.CALLS} entry before it in ascending chain order")
    for n in refs:
        call = by_seq.get(n) or {}
        if call.get("kind") != "call" or not isinstance(call.get("data"), dict) or _identity_cited(f, n, call["data"]) is not None:
            raise FindingError(f"{where} cites entry {n}, which is not a jwt_tool live call on the finding's target")
    if len(refs) != identity.CALLS or any(n not in replays for n in refs):
        if kind == "finding_replay_inconclusive" and (ref is None or ref in refs):
            return None
        raise FindingError(f"{where} does not rest on one finished live call the audit chain vouches for")
    if ref != refs[-1]:
        raise FindingError(f"{where} names replay entry {ref!r}, which is not its fresh call")
    bodies = []
    for n in refs:
        cdata, body = replays[n]
        if not _identity_same_place(f, body, str(cdata.get("record"))):
            raise FindingError(f"{where} cites entry {n}, a call of another origin, check or attack than the finding's")
        bodies.append(body)
    last = replays[ref][0]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != last.get(key):
            raise FindingError(f"{where} names a {key} that does not match its last fresh call, entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int for n in named)):
        raise FindingError(f"{where} names source entries {named!r}, which are no list of chain entries")
    if sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < refs[0]) != named or any(
            refs[0] < s["chain_seq"] < seq and s["chain_seq"] not in refs for s in f["sources"]):
        # A taken token the verdict did not judge reported the finding before the verdict: stale, not forged.
        return None
    if other_table(f.get("lane"), data):
        # Another table's verdict is asked nothing more: an error here would lock the engagement for every finding judged before a change.
        return None
    # Judged as it stood before the fresh calls, whatever reported it since.
    got = _identity_judge({**f, "sources": [s for s in f["sources"] if s["chain_seq"] < refs[0]]}, bodies)
    if [got.result, got.reason, got.taken, got.criteria_sha256, got.check_sha256] != [data.get(k) for k in ("result", "reason", "taken", "table_sha256", "check_sha256")]:
        raise FindingError(f"{where} does not hold when its fresh calls are judged again: by {identity.TABLE_PATH} ({identity.table().sha256[:12]}) "
                           f"the calls give {got.result}")
    if got.result != "reproduced":
        return None
    calls = [{"chain_seq": n, "run_id": replays[n][0]["run_id"], "evidence_sha256": reader.evidence_digest(replays[n][1], replays[n][0]["record"])} for n in refs]
    return _identity_blocks(f, got, calls, entry["time"], seq)


def _identity_key_stands(f: dict[str, Any]) -> bool:
    """Every identity candidate stands once its records are folded in: each rests on one record, never on two together."""
    return True


# The offline profile's records, whose weak signing key candidates are the identity lane's, and those of the sign-in walk and the directory reader.
EXTRA_READINGS["identity"] = (
    Reading(field="jwt_keys", parsers={IDENTITY_KEY_SOURCE[0]: IDENTITY_KEY_PARSER}, build=_identity_key_candidates, stands=_identity_key_stands),
    Reading(field="sign_in_walks", parsers={WALK_SOURCE[0]: WALK_PARSER}, build=_identity_walk_candidates, stands=_identity_key_stands),
    Reading(field="directory_paths", parsers={DIRECTORY_SOURCE[0]: DIRECTORY_PARSER}, build=_identity_directory_candidates, stands=_identity_key_stands),
)


# --- the capture row ---------------------------------------------------------------------------------------------------
# A capture finding is one fact Zeek read in a stored recording of a segment whose owner consented: a login that crossed
# the segment in plain text (plaintext_login), or a session that agreed a weak TLS version or cipher (weak_tls), at one
# server address, port and service. It comes from the `traffic` field of a vouched zeek parse record (parse.zeek_v1),
# which holds Zeek's typed fields alone: no user name, no password and no hash of either. The finding holds less still:
# the kind, the service, the side that sent a login, and a weak session's version and cipher as Zeek's own words. None
# of the record's hashes of names and URLs, which are hashes of target text and short ones are guessable, and never
# Zeek's uid, a time or the recording's hash, which change with each run. A login's value stays in the sealed recording
# alone, which only the engagement's private key opens, as loot is kept. The finding says a login crossed this segment
# in plain text, never that a service is exposed: a honeypot answers logins in plain text on purpose, and a recording
# shows only that some host sent those bytes.
# A row that is Knight's own is no candidate (capture_ours): one whose time falls inside one of the engagement's own calls, as
# the chain held them before the parse's entry, when that call named the row's server or its guard gave its tool an address at
# one end of the row; and one with an end at an address of the sensor's own interface, at any time. So Knight's lab client, a sign-in step of a scan, or a scan that offers old TLS versions on
# purpose never makes a finding of its own. cross_boundary (a flow between two zones the scope names) waits: the signed
# scope names no zones (config/schemas/scope.schema.json), so no row builds it. knight verify judges a capture finding on one
# fresh signed capture of the segment and one fresh parse of it (verify/capture.py); capture has no not_reproduced.

# The work a capture finding comes from, the parser whose records make it, and the two calls of a fresh look: the capture
# call that records the segment and the parse that reads it. Neither call names a profile of the catalog.
CAPTURE_LANE = "capture"
CAPTURE_SOURCE: tuple[str, str | None] = ("zeek", None)
CAPTURE_PARSER = "zeek_v1"
CAPTURE_CALL: tuple[str, str, str | None] = (CAPTURE_LANE, "tshark", None)
CAPTURE_PARSE_CALL: tuple[str, str, str | None] = (CAPTURE_LANE, *CAPTURE_SOURCE)
CAPTURE_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "capture_entry", "capture_evidence_sha256",
                            "answered", "criteria_sha256")
# The chain entry kind of a call's commit (audit.CALL_STARTED), read here for the engagement's own calls.
CAPTURE_STARTED = "call_started"
# The title Knight writes for each kind, from its service alone: what crossed the segment, never that a service is open.
CAPTURE_TITLES = {
    "plaintext_login": "A login crossed this segment in plain text over {service}, to this server's address and port",
    "weak_tls": "A session with this server's address and port agreed a weak TLS version or cipher on this segment",
}
CAPTURE_SCHEME = "tcp"


def capture_title(kind: str, service: str) -> str:
    return CAPTURE_TITLES[kind].format(service=service)


def capture_finding_id(engagement: str, kind: str, address: str, port: int, service: str) -> str:
    """The same kind at the same server address, port and service in the same engagement gives the same id, whatever
    recording showed it. The lane is in the hash, so no capture id is another lane's; Zeek's uid, a time, a run and the
    recording's hash are not, as each changes with every run."""
    key = {"engagement": engagement, "lane": CAPTURE_LANE, "kind": kind, "address": address, "port": port, "service": service}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def capture_url(address: str, port: int) -> str:
    """The server's address and port as the location's url: tcp, never http, since the finding names no path."""
    host = f"[{address}]" if ":" in address else address
    return f"{CAPTURE_SCHEME}://{host}:{port}"


def _capture_address(value: Any) -> str | None:
    """An IP address as the parser writes one, or None for anything else. An IPv4 address mapped into IPv6 stays in the
    family it crossed the wire in."""
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _capture_named(value: Any) -> set[str]:
    """Every spelling of a call's target or address a row's server address can be compared with: the address as written
    and the gate's canonical form, which reads an IPv4 address mapped into IPv6 as its IPv4 address. A name gives its
    canonical form alone, which no row's address equals."""
    out = {a for a in (_capture_address(value),) if a is not None}
    if isinstance(value, str):
        try:
            out.add(records.canonical_target(value))
        except records.RecordError:
            pass
    return out


class CaptureOwn(NamedTuple):
    """What the chain says is Knight's own before a parse's entry: each of the engagement's own calls of a lane that sends,
    as the server addresses it named, the addresses its guard gave its tool, its start and its end (its call entry's
    time, else its hard deadline, else None while nothing bounds it), each to the second in UTC; and
    `drift`, the range the sensor's clock may run off Knight's for the recording the rows come from, in seconds, low and
    high (capture_drift); and `sensor`, the sensor interface's own addresses as the capture's
    record names them (capture_sensor), which are Knight's own at any time."""

    windows: tuple[tuple[frozenset[str], frozenset[str], str, str | None], ...]
    drift: tuple[int, int] = (0, 0)
    sensor: frozenset[str] = frozenset()


# The format of a time a call's chain entries and a Zeek record write, cut to the second.
CAPTURE_SECOND = "%Y-%m-%dT%H:%M:%S"


def _capture_time(value: Any) -> datetime | None:
    """A UTC time of the chain, of a call's deadline or of a Zeek record, to the second; None for anything else."""
    try:
        return datetime.strptime(str(value)[:19], CAPTURE_SECOND).replace(tzinfo=UTC)
    except ValueError:
        return None


def capture_own(entries: Sequence[dict[str, Any]], before: int, drift: tuple[int, int] = (0, 0),
                sensor: Collection[str] = ()) -> CaptureOwn:
    """Knight's own calls in the chain entries before entry `before` (CaptureOwn). A call of the capture lane sends
    nothing to a server, so it names no window; any other lane's call that started names one, from its call_started
    entry to its call entry, or to its hard deadline when no call entry ends it before `before` (a call that runs past
    its deadline is stopped), or open when it names neither. Its guard's address counts inside its window alone, so a
    client whose own network uses the same range as Knight's containers loses no finding outside our calls. `drift` is
    the recording's clock range (capture_drift), which widens every window when a row is held to it."""
    held = [e for e in entries if type(e.get("seq")) is int and e["seq"] < before and isinstance(e.get("data"), dict)]
    ends: dict[int, tuple[str, dict[str, Any]]] = {}
    for e in held:
        d = e["data"]
        if e.get("kind") == "call" and type(d.get("start_entry")) is int:
            ends[d["start_entry"]] = (str(e.get("time"))[:19], d)
    windows: list[tuple[frozenset[str], frozenset[str], str, str | None]] = []
    for e in held:
        d = e["data"]
        if e.get("kind") != CAPTURE_STARTED or d.get("lane") == CAPTURE_LANE:
            continue
        end = ends.get(e["seq"])
        said = [d.get("target"), d.get("address"), *((end[1].get("target"), end[1].get("resolved_address")) if end is not None else ())]
        named = frozenset(a for value in said for a in _capture_named(value))
        source = d.get("source") if isinstance(d.get("source"), dict) else {}
        guards = [source.get("address"), *((end[1].get("source_address"),) if end is not None else ())]
        sources = frozenset(a for a in (_capture_address(v) for v in guards) if a is not None)
        until = end[0] if end is not None else (str(d["deadline"])[:19] if _capture_time(d.get("deadline")) is not None else None)
        if named or sources:
            windows.append((named, sources, str(e.get("time"))[:19], until))
    return CaptureOwn(tuple(windows), drift, frozenset(sensor))


def capture_ours(row: Mapping[str, Any], own: CaptureOwn, margin: int = capture.CLOCK_MARGIN_SECONDS) -> bool:
    """Whether a Zeek record is Knight's own: its time falls inside one of the engagement's own calls, and that call named
    the row's server, or its guard gave its tool an address at one end of the row. Such a row is never a candidate and
    never shows a finding. The row's time is the sensor's and the call's Knight's, and the sensor's clock may run off
    Knight's by any amount in the recording's drift range (capture_drift) as far as its packets show, so the window is
    widened by that range and by `margin` seconds more: a recording quiet for a minute after
    its capture started cannot hide a minute of clock error.

    The guard's address matches only where a call reaches the segment with no address translation, as in the lab. Off
    the lab a call's packets cross the segment under the address of the machine Knight runs on. So a row with an end at
    one of the sensor interface's own addresses, as the capture's record names them (`own.sensor`), is Knight's own at
    any time, in or out of a call: the machine a local sensor belongs to, its own traffic and another engagement's calls
    from it, is never a client's server or client (this is no filter, so each such row
    is counted aloud, CAPTURE_SENSOR_LEFT). Until the in-image wrapper reads them the record names no such address (a stand-in,
    run.SENSOR_ADDRESSES_STAND_IN), and docs/engineering/known-gaps.md says so."""
    server = _capture_address(row.get("resp_address"))
    ends = {_capture_address(row.get("orig_address")), server} - {None}
    if ends & own.sensor:
        return True
    seen = _capture_time(row.get("seen"))
    if seen is None:
        return False
    low, high = own.drift
    early, late = timedelta(seconds=margin - min(low, 0)), timedelta(seconds=margin + max(high, 0))
    for named, sources, start, until in own.windows:
        began, ended = _capture_time(start), _capture_time(until)
        if began is None or seen < began - early or (ended is not None and seen > ended + late):
            continue
        if server in named or ends & sources:
            return True
    return False


def _capture_of(entries: Sequence[dict[str, Any]], before: int, reader: records.Reader, parse_body: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The chain entry and record of the finished capture call a zeek parse read: the first one before entry `before`,
    on the parse's target, whose evidence is the recording the parse names (run.stored_capture's rule); None when none."""
    call = parse_body.get("call") if isinstance(parse_body.get("call"), dict) else {}
    pin = (call.get("inputs") or {}).get("capture")
    for e in entries:
        if not (type(e.get("seq")) is int and e["seq"] < before and _call_of(e, (CAPTURE_LANE,))):
            continue
        d = e["data"]
        if (d.get("status") == "done" and d.get("tool") == CAPTURE_CALL[1] and isinstance(pin, str) and d.get("evidence_sha256") == pin
                and d.get("target") == call.get("target")):
            return e, reader.read_record(d)
    return None


# Why a capture's rows are set aside, in fixed words: the sensor's clock and Knight's do not agree within the table's
# margin, so no row's time can be held against our own calls. knight findings and the report say it.
CAPTURE_CLOCK_OFF = "logins or weak sessions were seen and not judged: the sensor's clock differs by {seconds} seconds"
CAPTURE_CLOCK_UNREAD = ("logins or weak sessions were seen and not judged: the sensor's clock cannot be held against Knight's, since "
                        "the capture's call has no start in the audit chain or its record no time")


def capture_drift(entries: Sequence[dict[str, Any]], capture_entry: dict[str, Any], capture_body: dict[str, Any]) -> tuple[int, int] | None:
    """The range, in whole seconds, by which the sensor's clock may run ahead of Knight's for one capture, as far as its
    four times show: every packet crossed while the capture call ran, so the sensor's first
    and last packet times, less the offset, lie inside the call, from its call_started entry to its call entry by
    Knight's clock. The offset therefore lies from `last_seen` less the call's end up to `first_seen` less its start. A
    recording quiet for a minute after its start gives a range a minute wide; a busy one a range of a few seconds. (0, 0)
    for a capture that kept no packet, which has no time to hold; None when a time cannot be read."""
    kept = capture_body.get("captures")
    times = kept[0] if isinstance(kept, list) and len(kept) == 1 and isinstance(kept[0], Mapping) else {}
    if times.get("first_seen") is None and times.get("last_seen") is None:
        return (0, 0)
    start_seq = (capture_entry.get("data") or {}).get("start_entry")
    started = next((e for e in entries if e.get("seq") == start_seq), None) if type(start_seq) is int else None
    began, ended = (_capture_time(started.get("time")) if started is not None else None), _capture_time(capture_entry.get("time"))
    first, last = _capture_time(times.get("first_seen")), _capture_time(times.get("last_seen"))
    if began is None or ended is None or first is None or last is None:
        return None
    return int((last - ended).total_seconds()), int((first - began).total_seconds())


def capture_clock(entries: Sequence[dict[str, Any]], capture_entry: dict[str, Any], capture_body: dict[str, Any],
                  margin: int = capture.CLOCK_MARGIN_SECONDS) -> str | None:
    """Why the sensor's clock and Knight's do not agree for one capture, in fixed words, or None when they do: the first
    and last packet times the capture's record holds, by the sensor's clock, lie inside the capture call, from its
    call_started entry to its call entry by Knight's, within `margin` seconds, so the drift range (capture_drift) holds
    an offset within the margin of none. A capture that kept no packet has no time to hold and agrees. A clock that
    agrees so may still be off within the range, which capture_ours allows for."""
    drift = capture_drift(entries, capture_entry, capture_body)
    if drift is None:
        return CAPTURE_CLOCK_UNREAD
    low, high = drift
    off = max(-high, low, 0)
    return None if off <= margin else CAPTURE_CLOCK_OFF.format(seconds=off)


# The chain a capture build reads, held once for each reader: one collect reads every record through one
# reader, so the chain is read and checked once for all its zeek parse records, not once for each.
_CAPTURE_CHAINS: weakref.WeakKeyDictionary[records.Reader, list[dict[str, Any]]] = weakref.WeakKeyDictionary()


def _capture_entries(engagement: str, reader: records.Reader, upto: int) -> list[dict[str, Any]]:
    """The engagement's chain as `reader` last read it for a capture build, read again only when it does not reach entry
    `upto` yet. Entries before a record's own entry never change, so a held chain judges every earlier record the same."""
    held = _CAPTURE_CHAINS.get(reader)
    if held is None or not held or held[-1].get("seq", -1) < upto:
        held = records.chain(engagement)
        _CAPTURE_CHAINS[reader] = held
    return held


def _capture_kind(row: Any) -> str | None:
    """The built kind a Zeek record is a fact of, or None: a login record a client sent over a service a login crosses
    in, or a TLS session that agreed a weak version or cipher by the table (capture.weak), one a later rule retired among them:
    a record does not say which rules it was filed under, so none may lose its finding in silence (`retired` says what it is)."""
    if not isinstance(row, Mapping):
        return None
    if row.get("kind") == "login" and row.get("service") in capture.SERVICES["plaintext_login"] and row.get("side") == "orig":
        return "plaintext_login"
    if row.get("kind") == "ssl" and capture.weak(row.get("tls_version"), row.get("cipher"), ever=True):
        return "weak_tls"
    return None


def _port_0(row: Mapping[str, Any]) -> bool:
    """Whether a Zeek record names 0 as its server's port. The parser keeps it, since a packet can say so; it names no service, and a finding's
    place is a port from 1."""
    port = row.get("resp_port")
    return type(port) is int and port == 0


def candidates_capture(engagement: str, call: dict[str, Any], traffic: Any, source: dict[str, Any], own: CaptureOwn) -> list[dict[str, Any]]:
    """The capture candidates of one zeek parse record's rows, one per kind, server address, port and service, in the
    order the rows first show each; a row that is Knight's own (capture_ours) or whose server's port is 0 makes none.

    `call` is the zeek parse call whose run record's traffic holds the rows, `source` the chain entry that vouches for it,
    and `own` what the chain says is Knight's own before that entry. The target is the call's, the segment address the
    capture was made for; the location is the server's address and port. A weak session's version and cipher are the
    first such session's of the record, one weak by today's rules before one they retired. `collect` builds them through the capture row of `LANES` (`_capture_candidates`)."""
    if (call.get("lane"), call.get("tool")) != (CAPTURE_LANE, CAPTURE_SOURCE[0]):
        raise FindingError(f"a capture finding comes from a zeek parse in the capture lane, not {call.get('lane')}/{call.get('tool')}")
    if not isinstance(traffic, list) or not all(isinstance(row, Mapping) for row in traffic):
        raise FindingError("the zeek parse's record does not hold a list of Zeek records, so it makes no finding")
    target = records.canonical_target(call["target"])
    found: dict[str, dict[str, Any]] = {}
    # A login counts only where the server answered on its connection: one host on
    # the segment can send a user name and a password to any address with no server behind it.
    answers = capture.server_answers(traffic)
    for row in sorted(traffic, key=lambda row: row.get("kind") == "ssl" and capture.retired(row.get("tls_version"), row.get("cipher"))):
        kind = _capture_kind(row)
        if kind is None or (kind == "plaintext_login" and not capture.login_answered(row, answers)):
            continue
        address, port = _capture_address(row.get("resp_address")), row.get("resp_port")
        if _port_0(row):
            # Anybody on the segment can send this, so it is left out and counted (capture_set_aside), and never stops the engagement's list.
            continue
        if address is None or type(port) is not int or not 1 <= port <= 65535:
            raise FindingError("a Zeek record of the zeek parse does not name its server's address and port in the parser's shape, so it makes no finding")
        if capture_ours(row, own):
            continue
        service = str(row["service"]) if kind == "plaintext_login" else capture.SERVICES["weak_tls"][0]
        fid = capture_finding_id(engagement, kind, address, port, service)
        if fid in found:
            continue
        own_words = {"side": "orig"} if kind == "plaintext_login" else {"tls_version": row["tls_version"], "cipher": row.get("cipher")}
        found[fid] = {
            "schema": SCHEMA_ID,
            "lane": CAPTURE_LANE,
            "id": fid,
            "engagement": engagement,
            "status": "candidate",
            "title": capture_title(kind, service),
            "target": target,
            "location": {"url": capture_url(address, port), "scheme": CAPTURE_SCHEME, "host": address, "port": port, "path": "/",
                         "path_truncated": False, "method": "OTHER", "param": None},
            # The CWE is the table's word for the kind: 319 for a login in plain text, 326 for a weak session.
            "standards": {"type": capture.TYPES[kind], "service": service, "cwe": capture.RULE["cwe"][kind], **own_words},
            # The table's word for the kind (verify/capture.py RULE, which the table is held to); no packet sets it.
            "severity": {"scale": capture.SCALE, "level": capture.RULE["severity"][kind]},
            "evidence_excerpt": None,
            "attack": None,
            # Zeek's reading of a recording: no Knight client read an answer.
            "basis": "derived",
            "found_by": {"lane": CAPTURE_LANE, "tool": CAPTURE_SOURCE[0], "profile": CAPTURE_SOURCE[1], "parser": CAPTURE_PARSER},
            "sources": [source],
            "reproduce": {},
            "verification": None,
        }
    return list(found.values())


def _capture_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                        traffic: Any) -> list[dict[str, Any]]:
    """The capture lane's candidates from one vouched zeek parse record's traffic; each names the record's chain entry as
    its one source. The chain is read for what is Knight's own (capture_own) only when a row is a fact of a built kind,
    once for each reader (_capture_entries), and only up to the record's own entry, so the same record always builds the
    same candidates. A recording whose sensor's clock and Knight's do not agree (capture_clock) builds none: no row's
    time can be held against our own calls, and capture_set_aside says so, never in silence."""
    name = data["record"]
    if not isinstance(traffic, list):
        raise FindingError(f"record {name} holds traffic that is not a list of Zeek records")
    if not any(_capture_kind(row) is not None for row in traffic):
        return []
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": body["call"].get("resolved_address"),
    }
    entries = _capture_entries(str(engagement), reader, entry["seq"])
    why, drift, sensor = _capture_set_aside_why(entries, entry["seq"], reader, body)
    if why is not None:
        return []
    return candidates_capture(engagement, body["call"], traffic, source, capture_own(entries, entry["seq"], drift, sensor))


def capture_sensor(capture_body: Mapping[str, Any]) -> frozenset[str]:
    """The sensor interface's own addresses a capture's record names (run.capture_facts, `sensor_addresses`), each in
    the form the parser writes, or none: a record from before the field, or the stand-in (run.SENSOR_ADDRESSES_STAND_IN), names none."""
    held = capture_body.get("capture") if isinstance(capture_body.get("capture"), Mapping) else {}
    named = held.get("sensor_addresses") if isinstance(held, Mapping) else None
    return frozenset(a for a in (_capture_address(v) for v in named or [] if isinstance(named, list)) if a is not None)


def _capture_set_aside_why(entries: Sequence[dict[str, Any]], before: int, reader: records.Reader,
                           body: dict[str, Any]) -> tuple[str | None, tuple[int, int], frozenset[str]]:
    """Why no row of a zeek parse's record is judged, in fixed words, or None, the drift range of the capture it read
    (capture_drift), and the sensor's own addresses its record names (capture_sensor): it is not set aside when that
    capture is one the chain vouches for and its sensor's clock and Knight's agree (capture_clock)."""
    found = _capture_of(entries, before, reader, body)
    if found is None:
        return CAPTURE_CLOCK_UNREAD, (0, 0), frozenset()
    return capture_clock(entries, found[0], found[1]), capture_drift(entries, found[0], found[1]) or (0, 0), capture_sensor(found[1])


def capture_set_aside(engagement: str, upto: int | None = None, reader: records.Reader | None = None) -> list[tuple[str, int, str, int]]:
    """Each vouched zeek parse record whose rows of a built kind were not all judged, in chain order: its record name,
    its chain entry, and either the fixed words of why none was (`_capture_set_aside_why`) with a count of 0, or
    CAPTURE_UNANSWERED_LEFT and how many login rows the recording shows no answer to, or CAPTURE_PORT_0_LEFT and how many other
    such rows name port 0 as their server's, or CAPTURE_SENSOR_LEFT and how many
    other such rows have an end at the sensor's own addresses, or CAPTURE_OWN_LEFT and how many other such rows were left
    out as Knight's own (capture_ours), one line each, and each row counted in the first of them that takes it, as
    candidates_capture leaves it; and CAPTURE_NOT_WHOLE and how many protocol violations and
    stream gaps the record's last row states, for any zeek parse record, since a login on such a connection may be
    missed. knight findings and the report print each, so a login set aside is never silent."""
    reader = reader or records.open(engagement)
    _head, vouched = reader.vouched_records(upto)
    out: list[tuple[str, int, str, int]] = []
    for entry, data, body in vouched:
        traffic = body.get("traffic")
        if (data.get("lane"), data.get("tool")) != CAPTURE_PARSE_CALL[:2] or not isinstance(traffic, list):
            continue
        # The last row's counts, which the run record keeps (run._hold_to_call, `zeek_end`): protocol violations and stream
        # gaps, said whether or not a login was read on their connections.
        end = body.get("zeek_end") if isinstance(body.get("zeek_end"), Mapping) else {}
        broken = sum(n for n in (end.get("violations"), end.get("gaps")) if type(n) is int and n > 0)
        if broken:
            out.append((str(data.get("record")), entry["seq"], CAPTURE_NOT_WHOLE, broken))
        facts = [row for row in traffic if _capture_kind(row) is not None]
        if not facts:
            continue
        entries = _capture_entries(engagement, reader, entry["seq"])
        why, drift, sensor = _capture_set_aside_why(entries, entry["seq"], reader, body)
        if why is not None:
            out.append((str(data.get("record")), entry["seq"], why, 0))
            continue
        answers = capture.server_answers(traffic)
        # Each row in the first line that takes it, in candidates_capture's order: a login the recording shows no answer
        # to, then a row to port 0, then a row at the sensor's own addresses, then a row of Knight's own.
        silent = [row for row in facts if _capture_kind(row) == "plaintext_login" and not capture.login_answered(row, answers)]
        if silent:
            out.append((str(data.get("record")), entry["seq"], CAPTURE_UNANSWERED_LEFT, len(silent)))
        taken = {id(row) for row in silent}
        nowhere = [row for row in facts if id(row) not in taken and _port_0(row)]
        if nowhere:
            out.append((str(data.get("record")), entry["seq"], CAPTURE_PORT_0_LEFT, len(nowhere)))
        taken |= {id(row) for row in nowhere}
        rest = [row for row in facts if id(row) not in taken]
        own = capture_own(entries, entry["seq"], drift, sensor)
        machine = [row for row in rest if {_capture_address(row.get("orig_address")), _capture_address(row.get("resp_address"))} & sensor]
        if machine:
            out.append((str(data.get("record")), entry["seq"], CAPTURE_SENSOR_LEFT, len(machine)))
        left = sum(1 for row in rest if capture_ours(row, own)) - len(machine)
        if left:
            out.append((str(data.get("record")), entry["seq"], CAPTURE_OWN_LEFT, left))
    return out


# What knight findings and the report say of rows left out as Knight's own.
CAPTURE_OWN_LEFT = "rows of a login or a weak session left out as Knight's own"
# What they say of rows with an end at the sensor interface's own addresses.
CAPTURE_SENSOR_LEFT = "rows of a login or a weak session left out as the sensor machine's own"
# What they say of rows whose server's port is 0. Such traffic crossed the wire, so a person should look at the recording.
CAPTURE_PORT_0_LEFT = "rows of a login or a weak session left out since their server's port is 0, which no finding can name"
# What they say of a record whose last row states protocol violations or stream gaps.
CAPTURE_NOT_WHOLE = "protocol violations and stream gaps, on whose connections a login may be missed"
# What a login finding says of itself, in the report.
CAPTURE_FORGED = ("Knight cannot tell a login a client sent from bytes made to look like one: the server answered on that "
                  "connection, and a verdict of reproduced means only that such bytes crossed the segment again")
# What they say of login rows on a connection the recording shows no answer on. A sensor that sees
# one direction alone shows a real login with no answer too, so the words say what the recording shows.
CAPTURE_UNANSWERED_LEFT = "rows of a login left out since the recording shows no answer from the server on their connection"
# The clause a capture finding's line carries while the record of the capture it came from does not name the sensor
# machine's own addresses (run.SENSOR_ADDRESSES_STAND_IN until the in-image wrapper reads them). It speaks of
# traffic, which is true of a login and of a weak session alike.
CAPTURE_SENSOR_UNKNOWN = ("the sensor machine's own addresses were not known when this was recorded, so that machine's own "
                          "traffic may stand here")
# The words a capture finding's server carries when the signed scope flags it as a decoy.
CAPTURE_DECOY = ("the signed scope flags this server as a decoy: the login crossed the wire, and a decoy answers logins in plain "
                 "text on purpose")


def capture_sensor_unknown(engagement: str, rows: Sequence[Mapping[str, Any]], reader: records.Reader | None = None) -> set[str]:
    """The ids of the capture findings in `rows` whose line says CAPTURE_SENSOR_UNKNOWN: a source of theirs is a zeek parse
    whose capture's record names no sensor address read from the machine, the stand-in (run.SENSOR_ADDRESSES_STAND_IN)
    or a record from before the field. capture_sensor takes no address from such a record, so the
    sensor machine's own traffic was not set aside. One reader and one read of the chain serve every row, so a caller
    asks once for all its rows: knight findings for its listing, the report once for its findings (report.build)."""
    from knight import run

    held = [f for f in rows if f.get("lane") == CAPTURE_LANE]
    seqs = {s["chain_seq"] for f in held for s in f.get("sources") or [] if isinstance(s, Mapping) and type(s.get("chain_seq")) is int}
    if not seqs:
        return set()
    reader = reader or records.open(engagement)
    entries = _capture_entries(engagement, reader, max(seqs))
    by_seq = {e.get("seq"): e for e in entries}
    unknown: set[int] = set()
    for seq in seqs:
        entry = by_seq.get(seq)
        if entry is None or not _call_of(entry, (CAPTURE_LANE,)):
            continue
        found = _capture_of(entries, seq, reader, reader.read_record(entry["data"]))
        named = found[1].get("capture") if found is not None else None
        if not isinstance(named, Mapping) or named.get("sensor_addresses_from") in (None, run.SENSOR_ADDRESSES_STAND_IN):
            unknown.add(seq)
    return {str(f["id"]) for f in held if any(isinstance(s, Mapping) and s.get("chain_seq") in unknown for s in f.get("sources") or [])}


def capture_decoy(f: Mapping[str, Any], verified_scope: Mapping[str, Any] | None) -> bool:
    """Whether the signed scope flags a capture finding's server as a decoy, as the gate matches an entry (an address, a
    range, or a name whose resolved addresses hold it). The mark is read at print time from the scope in force: the
    finding is built from the chain alone, and the wire fact stays true."""
    from knight.rules import common

    loc = f.get("location") if isinstance(f.get("location"), Mapping) else {}
    address = loc.get("host") if isinstance(loc, Mapping) else None
    if f.get("lane") != CAPTURE_LANE or not isinstance(address, str) or not isinstance(verified_scope, Mapping):
        return False
    entries = [e for e in verified_scope.get("flagged_decoys") or [] if isinstance(e, str)]
    try:
        target = records.canonical_target(address)
    except records.RecordError:
        return False
    return common._matches(target, entries, verified_scope.get("resolved")) or common._matches(address, entries, verified_scope.get("resolved"))


def _capture_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The capture row's fold: a later recording that shows the same kind at the same server adds its source and changes
    nothing else; a weak session keeps the version and cipher its first source read, but for ones today's rules retired, which
    a later session that is weak by today's rules takes the place of."""
    _add_source(held, later)
    old, new = held["standards"], later["standards"]
    if capture.retired(old.get("tls_version"), old.get("cipher")) and not capture.retired(new.get("tls_version"), new.get("cipher")):
        old.update(tls_version=new["tls_version"], cipher=new["cipher"])


def _capture_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 capture finding keeps that the schema cannot state, read from the document alone.

    The finding was found by a zeek parse and read by zeek_v1 (problems holds its lane to found_by's), its id is the
    one its kind, server address, port and service give, its location's url is the one its address and port give, at an
    address in the parser's form, and its severity is the table's word for its kind. A login names the client side and
    no TLS word; a weak session names a version and cipher the table reads as weak. A reproduce block is empty only for a
    candidate and for a finding the tester rejected. A full one is the fresh parse's, of the fresh capture before it:
    the capture's entry before the parse's, the verdict after the parse's and sharing its evidence, and the parse after
    each source the finding had at the verdict but its own."""
    out: list[str] = []
    rep, ver, by, loc, std = f.get("reproduce"), f.get("verification"), f.get("found_by"), f.get("location"), f.get("standards")
    by = by if isinstance(by, dict) else {}
    loc = loc if isinstance(loc, dict) else {}
    std = std if isinstance(std, dict) else {}
    # Compared by equality, as a hostile document may hold a list where a name belongs.
    if (by.get("tool"), by.get("profile")) != CAPTURE_SOURCE or by.get("parser") != CAPTURE_PARSER:
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} read by {by.get('parser')} is not work a capture finding comes from")
    address, port = loc.get("host"), loc.get("port")
    if isinstance(address, str) and _capture_address(address) != address:
        out.append(f"finding.location.host: {address!r} is not a server address in the form the parser writes")
    if isinstance(address, str) and type(port) is int and loc.get("url") != capture_url(address, port):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own address and port give, {capture_url(address, port)!r}")
    kinds = [kind for kind in capture.BUILT if std.get("type") == capture.TYPES[kind]]
    if kinds:
        kind = kinds[0]
        if std.get("service") not in capture.SERVICES[kind]:
            out.append(f"finding.standards.service: {std.get('service')!r} is not a service a {kind} finding is read in")
        if kind == "plaintext_login" and (std.get("side") != "orig" or "tls_version" in std or "cipher" in std):
            out.append("finding.standards: a plaintext login names the client side and no TLS version or cipher")
        if kind == "weak_tls" and ("side" in std or not capture.weak(std.get("tls_version"), std.get("cipher"), ever=True)):
            out.append("finding.standards: a weak TLS finding names a version and cipher the table reads as weak, and no side")
        if std.get("cwe") != capture.RULE["cwe"][kind]:
            out.append(f"finding.standards.cwe: {std.get('cwe')!r} is not the table's CWE for {kind}, {capture.RULE['cwe'][kind]}")
        sev = f.get("severity")
        if isinstance(sev, dict) and sev.get("level") != capture.RULE["severity"][kind]:
            out.append(f"finding.severity.level: {sev.get('level')!r} is not the table's word for {kind}, {capture.RULE['severity'][kind]!r}")
        if isinstance(address, str) and type(port) is int and isinstance(std.get("service"), str) \
                and f.get("id") != capture_finding_id(str(f.get("engagement")), kind, address, port, std["service"]):
            out.append("finding.id: not the id its engagement, kind, server address, port and service give")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result") if isinstance(ver, dict) else None
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no fresh capture")
        return out
    if [k for k in CAPTURE_REPRODUCE_FIELDS if k not in rep] or type(rep["chain_seq"]) is not int or type(rep["capture_entry"]) is not int:
        # The schema names each missing or mistyped field.
        return out
    if rep["capture_entry"] >= rep["chain_seq"]:
        out.append(f"finding.reproduce.capture_entry: {rep['capture_entry']} is not before the fresh parse's entry, {rep['chain_seq']}")
    seq = ver.get("chain_seq") if isinstance(ver, dict) else None
    if result in ("reproduced", "rejected") and (type(seq) is not int or seq <= rep["chain_seq"]):
        out.append(f"finding.verification.chain_seq: {seq} is not after the fresh parse's entry, {rep['chain_seq']}")
    if result == "reproduced" and isinstance(ver, dict) and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the fresh parse's {rep['evidence_sha256']}")
    sources = f.get("sources")
    if result == "reproduced" and type(seq) is int:
        # The fresh parse reports the finding too and is folded in as a source of its own; it is no earlier one.
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq
                   and (s["chain_seq"], s.get("run_id"), s.get("evidence_sha256")) != (rep["chain_seq"], rep["run_id"], rep["evidence_sha256"])] \
            if isinstance(sources, list) else []
        if earlier and rep["capture_entry"] <= max(earlier):
            out.append(f"finding.reproduce.capture_entry: {rep['capture_entry']} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


def _capture_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one capture finding: its id, status and title, the server's address, port
    and service, a weak session's version and cipher, the severity word, and the verdict or rejection that moved it.
    Nothing a host on the segment typed is in a finding, so nothing of it is printed."""
    t = terminal
    loc, std, sev = f["location"], f["standards"], f["severity"]
    seen = len(f["sources"])
    tls = f"  version {t(str(std.get('tls_version')))}  cipher {t(str(std.get('cipher')))}" if "tls_version" in std else ""
    lines = [f"{f['id']}  {f['status']:<9} {'capture':<28} {t(f['title'])}",
             f"{'':<28}server {t(str(loc['host']))} port {loc['port']}  service {t(str(std.get('service')))}{tls}  severity {t(str(sev.get('level')))}"
             f"  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None:
        said = f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"
        if "chain_seq" in rep:
            said += f", fresh capture entry {rep['capture_entry']}, fresh parse entry {rep['chain_seq']}"
        lines.append(said)
    return lines


def _capture_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified capture finding (report.capture_section4)."""
    from knight import report

    return report.capture_section4(chain, f, life, renderer)


def _capture_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the capture findings that are not in section 4 (report.capture_section6)."""
    from knight import report

    return report.capture_section6(chain, rows, life, renderer)


def _capture_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one capture candidate (report.capture_section10)."""
    from knight import report

    return report.capture_section10(chain, f, renderer)


def _capture_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entries a capture finding's reproduce block rests on: the fresh capture's and the fresh parse's."""
    rep = f.get("reproduce") or {}
    return [rep[key] for key in ("capture_entry", "chain_seq") if type(rep.get(key)) is int]


# The inputs of the fresh parse until the fresh capture has a recording: knight verify fills its hash in (_capture_follow).
CAPTURE_PENDING = "0" * 64
# Why the row's second look gives no verdict on a finding: verify/capture.py holds the words, under the table's hash.
CAPTURE_NOT_A_PAIR, CAPTURE_OTHER_RECORDING, CAPTURE_OTHER_SEGMENT = capture.NOT_A_PAIR, capture.OTHER_RECORDING, capture.OTHER_SEGMENT
CAPTURE_NO_ENTRY, CAPTURE_OTHER_SENSOR, CAPTURE_FRESH_CLOCK = capture.NO_ENTRY, capture.OTHER_SENSOR, capture.FRESH_CLOCK
CAPTURE_ROW_REASONS = capture.ROW_REASONS
# Why the reader refuses a drop of a capture finding: capture has no not_reproduced.
CAPTURE_NO_DROP = ("capture has no not_reproduced: absence in a window proves nothing, and a capture finding is left to a person. "
                   + capture.REJECT_FOR_GOOD)
# Why no fresh capture can be built for a finding: the capture its newest source read is not one the chain vouches for.
CAPTURE_NO_FIRST = "the capture finding {fid}'s newest source read no finished capture call of this engagement the audit chain vouches for"


def reproduce_capture(finding: dict[str, Any], verdict: capture.Verdict, entry: dict[str, Any]) -> dict[str, Any]:
    """The reproduce block a reproduced verdict of verify/capture.py gives a capture finding: the fresh parse's run, chain
    entry and evidence from `entry`, the fresh capture's chain entry and evidence (its `capture_entry` and
    `capture_evidence_sha256`), that a packet went to or from the server, and the capture part's hash. Capture has no
    not_reproduced, and an inconclusive verdict fills no block."""
    if finding.get("lane") != CAPTURE_LANE:
        raise FindingError(f"a capture verdict fills no reproduce block of a {finding.get('lane')} finding")
    if verdict.result != "reproduced":
        raise FindingError(f"an {verdict.result} capture verdict fills no reproduce block")
    return {"lane": CAPTURE_LANE, "tool": CAPTURE_SOURCE[0], "profile": CAPTURE_SOURCE[1], "run_id": entry["run_id"], "chain_seq": entry["chain_seq"],
            "evidence_sha256": entry["evidence_sha256"], "capture_entry": entry["capture_entry"],
            "capture_evidence_sha256": entry["capture_evidence_sha256"], "answered": True, "criteria_sha256": verdict.criteria_sha256}


def _capture_inconclusive(f: dict[str, Any], why: str) -> capture.Verdict:
    return capture.Verdict("inconclusive", None, capture.table().sha256, why)


def _capture_second_look(f: dict[str, Any], cap: dict[str, Any], parsed: dict[str, Any], entries: Sequence[dict[str, Any]], parse_seq: int,
                         cap_entry: dict[str, Any] | None, source: Mapping[str, Any]) -> capture.Verdict:
    """The verdict a fresh capture and its parse give on `f`, the finding as it stood before them: verify/capture.py's
    judge on the parse's rows, with the rows that are Knight's own (capture_ours, as the chain `entries` held them
    before the parse's entry at `parse_seq`) left out of what may show the finding, the fresh capture held to the length
    of `source`, the inputs of the capture the finding's newest source parsed (_capture_first), and what stopped it
    (its record's `ended`); or inconclusive in fixed words when the two are not a capture and the parse of
    its own recording, were made for another target than the finding's, which holds the address and its family, or on
    another sensor or at another keep word than the source capture, or when the fresh capture's sensor
    clock and Knight's do not agree (`cap_entry`), since then Knight's own rows cannot be told apart. When
    they agree, Knight's own rows are held over the whole range the clock may still be off (capture_drift)."""
    ccall, pcall = cap.get("call"), parsed.get("call")
    if not isinstance(ccall, dict) or not isinstance(pcall, dict) or (ccall.get("lane"), ccall.get("tool")) != CAPTURE_CALL[:2] \
            or (pcall.get("lane"), pcall.get("tool")) != CAPTURE_PARSE_CALL[:2]:
        return _capture_inconclusive(f, CAPTURE_NOT_A_PAIR)
    if (pcall.get("inputs") or {}).get("capture") != cap.get("evidence_sha256"):
        return _capture_inconclusive(f, CAPTURE_OTHER_RECORDING)
    if not (_mcp_same_target(f, ccall.get("target")) and _mcp_same_target(f, pcall.get("target"))):
        return _capture_inconclusive(f, CAPTURE_OTHER_SEGMENT)
    # The same sensor and the same keep word as the source capture: a login kept whole at `full` is cut at 128 bytes by
    # `first_128_bytes`, and another sensor may record a wire that never carries the finding's server.
    fresh = ccall.get("inputs") if isinstance(ccall.get("inputs"), Mapping) else {}
    if (fresh.get("sensor"), fresh.get("keep")) != (source.get("sensor"), source.get("keep")):
        return _capture_inconclusive(f, CAPTURE_OTHER_SENSOR)
    if cap_entry is None or capture_clock(entries, cap_entry, cap) is not None:
        return _capture_inconclusive(f, CAPTURE_FRESH_CLOCK)
    # Knight's own rows are told apart over the whole range the fresh capture's clock may be off (capture_drift), as
    # for a source recording. And a row with an end at the fresh capture's own sensor addresses is Knight's own at any
    # time.
    own = capture_own(entries, parse_seq, capture_drift(entries, cap_entry, cap) or (0, 0), capture_sensor(cap))
    traffic = parsed.get("traffic")
    ours = {n for n, row in enumerate(traffic) if isinstance(row, Mapping) and capture_ours(row, own)} if isinstance(traffic, list) else set()
    ended = (cap.get("capture") or {}).get("ended") if isinstance(cap.get("capture"), Mapping) else None
    return capture.judge(f, capture_length(fresh), traffic, ours, source_window=capture_length(source), ended=ended)


def _capture_entry_of(entries: Sequence[dict[str, Any]], before: int, parse_body: dict[str, Any]) -> dict[str, Any] | None:
    """The chain entry of the finished capture call a zeek parse read (run.stored_capture's rule), as _capture_of finds it."""
    call = parse_body.get("call") if isinstance(parse_body.get("call"), dict) else {}
    pin = (call.get("inputs") or {}).get("capture")
    return next((e for e in entries if type(e.get("seq")) is int and e["seq"] < before and e.get("kind") == "call" and isinstance(e.get("data"), dict)
                 and e["data"].get("status") == "done" and (e["data"].get("lane"), e["data"].get("tool")) == CAPTURE_CALL[:2]
                 and isinstance(pin, str) and e["data"].get("evidence_sha256") == pin and e["data"].get("target") == call.get("target")), None)


def _capture_parse_seq(entries: Sequence[dict[str, Any]], parsed: dict[str, Any]) -> int | None:
    """The chain entry of the finished zeek parse whose record `parsed` is: its run, its tool and its evidence."""
    call = parsed.get("call") if isinstance(parsed.get("call"), dict) else {}
    seqs = [e["seq"] for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)
            and (e["data"].get("lane"), e["data"].get("tool")) == CAPTURE_PARSE_CALL[:2] and e["data"].get("status") == "done"
            and e["data"].get("run_id") == call.get("run_id") and e["data"].get("evidence_sha256") == parsed.get("evidence_sha256")]
    return seqs[-1] if seqs else None


def _capture_judge(f: dict[str, Any], bodies: list[dict[str, Any]]) -> capture.Verdict:
    """knight verify's verdict on a group's two finished calls, in chain order: the fresh capture and its parse."""
    if len(bodies) != 2:
        return _capture_inconclusive(f, CAPTURE_NOT_A_PAIR)
    entries = records.chain(str(f.get("engagement")))
    seq = _capture_parse_seq(entries, bodies[1])
    if seq is None:
        return _capture_inconclusive(f, CAPTURE_NO_ENTRY)
    _data, source = _capture_first(f)
    return _capture_second_look(f, bodies[0], bodies[1], entries, seq, _capture_entry_of(entries, seq, bodies[1]),
                                (source.get("call") or {}).get("inputs") or {})


def _capture_which(ordinal: int, of: int) -> str:
    return "the fresh capture call" if ordinal == 1 else "the fresh parse call"


def _capture_first(f: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """The chain entry data and record of the finished capture call the finding's newest source parsed: the call the
    fresh capture repeats on the same sensor and at the same keep word. records.RecordError when it cannot be read or
    is not one the chain vouches for, so knight verify skips the group in `verifier.UNBUILT`'s words."""
    engagement = str(f.get("engagement"))
    seqs = [s["chain_seq"] for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int]
    chain = records.chain(engagement)
    newest = next((e for e in chain if seqs and e.get("seq") == max(seqs) and e.get("kind") == "call"), None)
    if newest is None or not isinstance(newest.get("data"), dict):
        raise records.RecordError(CAPTURE_NO_FIRST.format(fid=f["id"]))
    reader = records.open(engagement)
    pin = ((reader.read_record(newest["data"]).get("call") or {}).get("inputs") or {}).get("capture")
    for e in chain:
        d = e.get("data")
        if (e.get("kind") == "call" and isinstance(d, dict) and d.get("status") == "done" and (d.get("lane"), d.get("tool")) == CAPTURE_CALL[:2]
                and isinstance(pin, str) and d.get("evidence_sha256") == pin and d.get("target") == newest["data"].get("target")):
            return d, reader.read_record(d)
    raise records.RecordError(CAPTURE_NO_FIRST.format(fid=f["id"]))


@functools.cache
def _capture_profile_length() -> str:
    """The stop_after word a capture call runs under when it names none: the capture profile's default."""
    from knight import profile

    said: str = profile.load(CAPTURE_LANE, CAPTURE_CALL[1]).data["inputs"]["stop_after"]["default"]
    return said


def capture_length(inputs: Any) -> Any:
    """How long a capture call ran, in the capture profile's stop_after word: the one its recorded inputs name, else the
    profile's default, which is what it ran under. A value of another type is returned as it is, and the judge refuses
    it (capture.LENGTH)."""
    named = inputs.get("stop_after") if isinstance(inputs, Mapping) else None
    return _capture_profile_length() if named is None else named


def _capture_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """The inputs of call n of a fresh look: first the signed capture, on the sensor and at the keep word of the capture
    the group's findings' newest sources parsed, and as long as it (capture_length; the table's rule is `as the source`,
    never a number), all three read from the group's key (_capture_group); then the parse of its recording, whose hash
    knight verify fills in once the capture finished (_capture_follow). records.RecordError when the key holds none,
    as when the source capture could not be read at the plan, so knight verify skips the group in `verifier.UNBUILT`'s words."""
    if n == 1:
        said = str(key[3])[1:].rsplit("/", 2)
        if len(said) != 3 or not all(said):
            raise records.RecordError(CAPTURE_NO_FIRST.format(fid=f["id"]))
        sensor, keep, length = said
        return {"sensor": sensor, "keep": keep, "stop_after": length}
    return {"mode": "rows", "capture": CAPTURE_PENDING}


def _capture_follow(call: dict[str, Any], first: Any) -> dict[str, Any]:
    """The fresh parse call once the fresh capture finished: its input names the recording that capture made."""
    return {**call, "inputs": {**call["inputs"], "capture": getattr(first, "evidence_sha256", None)}}


def _capture_group(f: dict[str, Any]) -> tuple[str, int, str, str, str]:
    """The key knight verify groups capture findings by: the target whose segment was recorded, and the sensor, the keep
    word and the length of the capture the finding's newest source parsed, held in the key's path as
    /sensor/keep/stop_after. One fresh capture of the segment and one parse of it judge every finding of that key,
    whatever its server, as one recording holds them all; a finding found at `full` and one at `first_128_bytes`, or on
    two sensors, are two groups, so neither is judged on a wire its source did not record. The family is the shared
    code's part of the key (`_capture_family`). A source capture that cannot be read gives a key with no path words, and
    the group's capture call is then not built (_capture_inputs)."""
    try:
        _data, body = _capture_first(f)
    except records.RecordError:
        return (CAPTURE_SCHEME, 0, "OTHER", "/", str(f["target"]))
    inputs = (body.get("call") or {}).get("inputs") or {}
    return (CAPTURE_SCHEME, 0, "OTHER", f"/{inputs.get('sensor')}/{inputs.get('keep')}/{capture_length(inputs)}", str(f["target"]))


def _capture_family(f: dict[str, Any]) -> int | None:
    """The address family a fresh look's calls name (Verifying.family, shared code): the family of the target the
    finding's sources were recorded for, an address in the gate's form. Two findings last seen over two families are two
    groups, so each is captured again where it was seen. The target is an address, so the family is
    the one the gate reads from it already, and a family 4 call keeps no field (run.call_family)."""
    return capture.family(f.get("target"))


def _capture_table_sha256() -> str:
    return capture.table().sha256


def _capture_entry(f: dict[str, Any], verdict: capture.Verdict) -> dict[str, Any]:
    """A capture verdict's own fields: the finding's source entries when it was judged, so a reader rebuilds the finding
    as it stood before the fresh capture, and whether a packet went to or from the server."""
    return {"source_entries": [s["chain_seq"] for s in f["sources"]], "answered": verdict.answered}


def _capture_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    if (data.get("lane"), data.get("tool"), data.get("profile")) not in (CAPTURE_CALL, CAPTURE_PARSE_CALL) or not _mcp_same_target(f, data.get("target")):
        return f"entry {n} is not a capture or zeek parse call on finding {f['id']}'s target, so no verdict is written"
    return None


def _capture_fresh(f: dict[str, Any], listed: dict[str, Any], ref: int | None) -> str | None:
    """The finding knight verify judged is the one before the fresh capture: a parse that reported it between the
    listing knight verify planned from and the cited call leaves the verdict judging an older finding."""
    had = {s["chain_seq"] for s in f["sources"]}
    newer = sorted(s["chain_seq"] for s in listed["sources"] if s["chain_seq"] not in had and (ref is None or s["chain_seq"] < ref))
    if newer:
        return (f"finding {f['id']} was reported again by audit entry {newer[0]}, before its fresh capture was read, so no verdict is written "
                "on it; it stays a candidate for the next knight verify")
    return None


def _capture_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                           held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The blocks the verdict knight verify is about to write would give: the fresh capture is the first of the two calls
    it cites (`held`), the parse at `ref` the second."""
    if held is None or len(held) != 2 or held[1]["chain_seq"] != ref:
        raise FindingError(f"a capture verdict on entry {ref} cites no fresh capture and parse, so it fills no blocks")
    verdict = capture.Verdict(data["result"], data["answered"], data["table_sha256"], data["reason"])
    return row.blocks(f, verdict, data["run_id"], ref, data["evidence_sha256"], time, seq, held[0]["chain_seq"], held[0]["evidence_sha256"])


def _capture_replayable(f: dict[str, Any]) -> str | None:
    """knight verify takes one fresh capture and parse for every capture candidate a zeek parse found."""
    by = f.get("found_by") or {}
    if (by.get("tool"), by.get("profile")) != CAPTURE_SOURCE:
        return f"finding {f['id']} was not found by a zeek parse, so no fresh capture can judge it"
    return _retired_replay(f)


def _capture_blocks(f: dict[str, Any], verdict: capture.Verdict, run_id: Any, ref: int, evidence: Any, time: str, seq: int,
                    capture_entry: int, capture_evidence: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the fresh parse at entry `ref`, of the fresh
    capture at `capture_entry`, fills in `f`, the finding as it stood before them (reproduce_capture)."""
    reproduce = reproduce_capture(f, verdict, {"run_id": run_id, "chain_seq": ref, "evidence_sha256": evidence, "capture_entry": capture_entry,
                                               "capture_evidence_sha256": capture_evidence})
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": evidence, "reason": verdict.reason}
    return reproduce, verification


def _capture_holds(f: dict[str, Any], body: dict[str, Any]) -> bool:
    """Whether a parse's record may report finding `f` again: one of its rows is of the finding's kind at its server,
    port and service. Knight's own rows are not told apart here, and a record that cannot be read counts as one that
    may, so a later parse holds a verdict back rather than being missed."""
    key = capture.kind_of(f)
    traffic = body.get("traffic")
    if key is None or not isinstance(traffic, list):
        return True
    kind, address, port, service = key
    return any(_capture_kind(row) == kind and isinstance(row, Mapping) and row.get("resp_address") == address and row.get("resp_port") == port
               and (kind != "plaintext_login" or row.get("service") == service) for row in traffic)


def _capture_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                            read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished zeek parse after entry `ref` that may report the finding again, or None. A verdict on a fresh
    capture a later parse is newer than then moves nothing when it is read: the fresh parse reports the finding too,
    so only a parse after the verdict counts as newer once it is written (verifier._append leaves the run's own calls
    out). With `read`, a parse counts when its record holds a row of the finding's kind at its server (_capture_holds);
    with no reader, any parse on the finding's target counts."""
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref:
            continue
        if d.get("status") == "done" and (d.get("lane"), d.get("tool"), d.get("profile")) == CAPTURE_PARSE_CALL and _mcp_maybe_target(f, d.get("target")):
            if read is None:
                return seq
            try:
                if _capture_holds(f, read(d)):
                    return seq
            except (records.RecordError, KeyError, TypeError, ValueError, AttributeError):
                return seq
    return None


def _capture_before(reader: records.Reader, f: dict[str, Any], where: str, seqs: list[int],
                    replays: dict[int, tuple[dict[str, Any], dict[str, Any]]]) -> dict[str, Any]:
    """`f` as the parses at `seqs` alone build it: the finding before its fresh capture, by the capture row's own build
    and fold. FindingError when one of them is not a vouched parse that reported it."""
    before: dict[str, Any] | None = None
    for n in seqs:
        held = replays.get(n)
        built = [g for g in _capture_candidates(str(f.get("engagement")), reader, {"seq": n}, held[0], held[1], held[1].get("traffic"))
                 if g["id"] == f["id"]] if held is not None and held[1].get("traffic") is not None else []
        if not built:
            raise FindingError(f"{where} names source entry {n}, which is not a zeek parse that reported the finding")
        if before is None:
            before = built[0]
        else:
            _capture_fold(before, built[0])
    if before is None:
        raise FindingError(f"{where} names no source entry")
    return before


def _capture_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                          by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a capture verdict entry gives once it holds; FindingError says why it does not.

    A capture verdict names its fresh capture and the parse of it in `replay_entries`, the parse in `replay_entry`, and
    the finding's source entries when it was judged. A drop is refused: capture has no not_reproduced. An inconclusive
    verdict whose capture or parse was refused, failed or not made has no pair of records to judge and moves nothing,
    whatever it cites. Otherwise the finding as its source entries build it is judged again on the two vouched records
    (verify/capture.py), with what is Knight's own read from the chain before the parse's entry and the fresh capture
    held to the length of the capture its newest source parsed, and every field the
    verdict states must be what that gives, the table hash among them. A verdict whose source entries miss a source the
    finding had before the parse, or after whose parse a source came before the verdict, is stale and moves nothing. The
    parse itself is a source of the finding at its own entry, which neither rule counts. A verdict another table of rules made
    moves nothing (`other_table`), and that is asked before the finding is built from its sources, which today's table does."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    if kind == "finding_dropped":
        raise FindingError(f"{where} drops a capture finding: {CAPTURE_NO_DROP}")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    inconclusive = kind == "finding_replay_inconclusive"
    whole = isinstance(refs, list) and 1 <= len(refs) <= 2 and all(type(n) is int and 0 <= n < seq for n in refs) \
        and all(a < b for a, b in zip(refs, refs[1:], strict=False))
    if inconclusive and (refs == [] or (whole and (len(refs) != 2 or ref != refs[1] or any(n not in replays for n in refs)))):
        # A capture or a parse that was refused, failed or never made leaves no pair of records: nothing to judge.
        return None
    if not whole or len(refs) != 2 or type(ref) is not int or ref != refs[1]:
        raise FindingError(f"{where} names replay entries {refs!r}, which are not one fresh capture and the parse its replay_entry names")
    cap_seq = refs[0]
    if cap_seq not in replays or ref not in replays:
        raise FindingError(f"{where} cites entries {refs!r}, which are not a done capture call and a done zeek parse the audit chain vouches for")
    (cdata, cap_body), (pdata, parsed) = replays[cap_seq], replays[ref]
    if (cdata.get("lane"), cdata.get("tool"), cdata.get("profile")) != CAPTURE_CALL or (pdata.get("lane"), pdata.get("tool"), pdata.get("profile")) != CAPTURE_PARSE_CALL:
        raise FindingError(f"{where} cites entries {refs!r}, which are not a capture call and then a zeek parse")
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != pdata.get(key):
            raise FindingError(f"{where} names a {key} that does not match its fresh parse entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int and 0 <= n < ref for n in named) and all(a < b for a, b in zip(named, named[1:], strict=False))):
        raise FindingError(f"{where} names source entries {named!r}, which are not entries before its fresh parse in ascending chain order")
    if other_table(f.get("lane"), data):
        # Another table's verdict is asked nothing more: an error here would lock the engagement for every finding judged before a change.
        return None
    before = _capture_before(reader, f, where, named, replays)
    had = sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < ref)
    if had != named or any(ref < s["chain_seq"] < seq for s in f["sources"]):
        # A parse the verdict did not judge reported the finding before the verdict: stale, not forged.
        return None
    entries = [by_seq[n] for n in sorted(by_seq)]
    _data, source = _capture_first(before)
    got = _capture_second_look(before, cap_body, parsed, entries, ref, by_seq.get(cap_seq), (source.get("call") or {}).get("inputs") or {})
    stated = [data.get(k) for k in ("result", "reason", "answered", "table_sha256")]
    if [got.result, got.reason, got.answered, got.criteria_sha256] != stated:
        raise FindingError(f"{where} does not hold when its fresh capture is judged again: by {capture.TABLE_PATH} ({capture.table().sha256[:12]}) "
                           f"it gives {got.result}")
    if got.result == "inconclusive":
        return None
    own_row = lane_row(f.get("lane"), f"finding {f['id']}")
    return own_row.blocks(before, got, pdata["run_id"], ref, reader.evidence_digest(parsed, pdata["record"]), entry["time"], seq, cap_seq,
                          cdata.get("evidence_sha256"))


# --- the cloud lane: a setting of a listed account that is bad ------------------------------
# The last of M6's four finding lanes: Knight's own reader asks a GitHub organization for a list of settings, and no
# repository is read. One finding is one
# setting of one account the scope lists. A finding of the read of its repositories is one setting over the account's repositories, and names the very ones by one
# hash.
CLOUD_LANE = "cloud-audit"
CLOUD_TOOL = "github-org"
CLOUD_PROFILE = "settings"
CLOUD_PARSER = "github_org_v1"
CLOUD_CALL = (CLOUD_LANE, CLOUD_TOOL, CLOUD_PROFILE)
# The read of the account's repositories, by the same reader.
CLOUD_REPOS_CALL = (CLOUD_LANE, CLOUD_TOOL, "repositories")


class CloudPart(NamedTuple):
    """One of the lane's two reads: the parser of its output, the record field its rows stand in, the type of its findings, and how much of
    the account it looks at, in the words every page says it in."""

    parser: str
    field: str
    type: str
    scope: str


CLOUD_PARTS: dict[tuple[Any, Any, Any], CloudPart] = {
    CLOUD_CALL: CloudPart(CLOUD_PARSER, "cloud_settings", cloud.TYPE, parse.CLOUD_SCOPE),
    CLOUD_REPOS_CALL: CloudPart("github_repos_v1", "cloud_repositories", cloud.REPO_TYPE, parse.CLOUD_REPO_SCOPE),
}
CLOUD_WHICH = re.compile(r"[0-9a-f]{64}")
# What stands beside a finding on repositories when the newest read of the account is not one of its own, so nobody takes it for a double of
# the one of today and rejects it for good; and beside one whose verdict another table made.
CLOUD_OLDER_SET = "an older set; the newest read, audit chain entry {seq}, names another"
CLOUD_NEWEST_NONE = "not of the newest read: audit chain entry {seq} says the setting is good on every repository it was said of"
CLOUD_NEWEST_UNSAID = "not of the newest read: audit chain entry {seq} did not say it of every repository, and names none as bad"
CLOUD_OLD_TABLE = f"{OLD_TABLE}; {VERIFY_AGAIN}"
# Beside a finding of a setting or a severity word no new read holds, and beside such a one whose verdict another table made.
CLOUD_RETIRED = "today's reader no longer asks for this setting, or no longer gives it this severity, so no fresh read can judge it, and a person closes it. " + cloud.STAYS
CLOUD_OLD_RETIRED = f"{OLD_TABLE}; {CLOUD_RETIRED}"
# What the listing says beside a finding no read can verify, since that is where a person would reject it.
CLOUD_LOOK = ("a person looks once: no read can say whether an older rule for a pattern holds the branch; leave it open when one does today, "
              "since a rejection is for good")
CLOUD_SUBJECT_KIND = "cloud_subject"
# A subject as the signed scope's cloud_subjects writes one (config/schemas/scope.schema.json).
CLOUD_SUBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
CLOUD_REPRODUCE_FIELDS = ("lane", "tool", "profile", "run_id", "chain_seq", "evidence_sha256", "replays", "named", "criteria_sha256")
# The provider's host is one for every account, so the place is its root and the account stands beside it.
CLOUD_SCHEME, CLOUD_PORT, CLOUD_PATH = "https", 443, "/"


def _cloud_call(data: Mapping[str, Any]) -> tuple[Any, Any, Any]:
    """The lane, tool and profile a call, a call entry or a finding's found_by names, as CLOUD_PARTS is read by; three None when one of them
    is no text, as a hostile document may hold a list where a name belongs."""
    named = (data.get("lane"), data.get("tool"), data.get("profile"))
    return named if all(isinstance(word, str) for word in named) else (None, None, None)


def cloud_part(f: Mapping[str, Any]) -> CloudPart | None:
    """The part of the lane that found the finding, or None when its found_by names no read of an account."""
    by = f.get("found_by")
    return CLOUD_PARTS.get(_cloud_call(by)) if isinstance(by, Mapping) else None


def _cloud_held(kind: Any) -> dict[str, parse.CloudSetting]:
    """The settings a finding of type `kind` can name, those no read asks for any more among them."""
    return parse.CLOUD_SETTINGS if kind == cloud.TYPE else parse.CLOUD_REPO_SETTINGS if kind == cloud.REPO_TYPE else {}


def _cloud_set(which: Any, count: Any) -> bool:
    """Whether the two say which repositories a finding speaks of: one hash, and how many it stands for."""
    return isinstance(which, str) and CLOUD_WHICH.fullmatch(which) is not None and type(count) is int and 1 <= count <= parse.GITHUB_REPOS_MOST


def cloud_title(setting: str, severity: str) -> str:
    """The title Knight writes for a cloud finding: the sentence the setting's row has for that severity. The account stands beside it, never in it, so the
    shareable copy can hide the one and print the other."""
    row = (parse.CLOUD_SETTINGS | parse.CLOUD_REPO_SETTINGS)[setting]
    return row.bad[row.severities.index(severity)]


def cloud_finding_id(engagement: str, provider: str, subject: str, setting: str, severity: str, which: str | None = None) -> str:
    """The same setting, as bad, of the same account in the same engagement gives the same id, whatever run reported it. The lane is
    in the hash, so no cloud id is another lane's, and the account is read in any case, as the provider reads it. The
    severity is in it too: a setting that is bad in a lesser way is another finding, so rejecting the one never hides the other. So is, for
    a setting of repositories, the hash `which` of the very ones it is bad on, for the same reason."""
    key = {"engagement": engagement, "lane": CLOUD_LANE, "provider": provider, "subject": subject.lower(), "setting": setting, "severity": severity,
           **({} if which is None else {"which": which})}
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def _cloud_subject(body: dict[str, Any], name: str) -> str:
    """The account a cloud call named, as the scope wrote it; FindingError when its record says none."""
    call = body.get("call") or {}
    subject = call.get("subject")
    if call.get("subject_kind") != CLOUD_SUBJECT_KIND or not isinstance(subject, str) or not CLOUD_SUBJECT.fullmatch(subject):
        raise FindingError(f"record {name} does not say which cloud account its call read")
    return subject


def candidate_cloud(engagement: str, call: dict[str, Any], setting: Any, severity: Any, source: dict[str, Any], which: Any = None,
                    count: Any = None) -> dict[str, Any]:
    """One candidate cloud finding from one setting the provider said is bad.

    It holds the setting, a severity word, the account as the signed scope writes it, and the sentence of the setting's row; for a
    setting of repositories also the one hash `which` that stands for them and how many they are, `count`. It holds no value the provider sent, and
    no name and no number of a repository."""
    part = CLOUD_PARTS.get(_cloud_call(call))
    if part is None:
        raise FindingError(f"a cloud finding comes from Knight's own reader in the {CLOUD_LANE} lane, not {call.get('lane')}/{call.get('tool')}/{call.get('profile')}")
    held, each = _cloud_held(part.type), part.type == cloud.REPO_TYPE
    if not isinstance(setting, str) or setting not in held or severity not in held[setting].severities:
        raise FindingError("a cloud record names a setting or a severity Knight does not know, so it makes no finding")
    if not _cloud_set(which, count) if each else (which, count) != (None, None):
        raise FindingError("a cloud record does not say which repositories a setting is bad on, or says it of a setting of the account, so it makes no finding")
    target, subject = records.canonical_target(call["target"]), call["subject"]
    place = {"scheme": CLOUD_SCHEME, "host": target, "port": CLOUD_PORT, "path": CLOUD_PATH}
    return {
        "schema": SCHEMA_ID,
        "lane": CLOUD_LANE,
        "id": cloud_finding_id(engagement, parse.CLOUD_PROVIDER, subject, setting, severity, which),
        "engagement": engagement,
        "status": "candidate",
        "title": cloud_title(setting, severity),
        "target": target,
        "location": {"url": _url(place), **place, "path_truncated": False, "method": "GET", "param": None},
        "standards": {"type": part.type, "provider": parse.CLOUD_PROVIDER, "subject": subject, "setting": setting, "severity": severity, **({"which": which, "repositories": count} if each else {})},
        "severity": {"scale": cloud.SCALE, "level": severity},
        "evidence_excerpt": None,
        "attack": None,
        "basis": cloud.BASIS,
        "found_by": {"lane": CLOUD_LANE, "tool": CLOUD_TOOL, "profile": call["profile"], "parser": part.parser},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _cloud_built(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any], rows: Any,
                 failed: list[tuple[str, str | None, str | None, int | None]]) -> list[dict[str, Any]]:
    """The candidates of one vouched read whose rows say `failed`: each a setting, its severity, and for a setting of repositories the hash
    of the ones it is bad on and how many they are, else None twice."""
    name = data["record"]
    subject = _cloud_subject(body, name)
    try:
        parse.cloud_check(rows, subject)
    except parse.ParseError as exc:
        raise FindingError(f"record {name} holds a reply about another cloud account than its call's") from exc
    source = {
        "run_id": data["run_id"],
        "chain_seq": entry["seq"],
        "record": name,
        "record_sha256": data["record_sha256"],
        "evidence_sha256": reader.evidence_digest(body, name),
        "resolved_address": body["call"].get("resolved_address"),
    }
    return [candidate_cloud(engagement, body["call"], setting, severity, dict(source), which, count) for setting, severity, which, count in failed]


def _cloud_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                      rows: Any) -> list[dict[str, Any]]:
    """The cloud lane's candidates from one vouched read of an account: one for each setting the provider said is bad, in the table's
    order. A setting it did not say makes none. The record may be of any list a read ever asked for (parse.CLOUD_LISTS)."""
    read = parse.cloud_read(rows, older=True)
    if read is None:
        raise FindingError(f"record {data['record']} holds cloud settings that are not the rows of any list a read of an account ever asked for")
    return _cloud_built(engagement, reader, entry, data, body, rows, [(setting, severity, None, None) for setting, (state, severity) in read.items() if state == "failed"])


def _cloud_repo_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                           rows: Any) -> list[dict[str, Any]]:
    """The candidates from one vouched read of an account's repositories: one for each setting that is bad on one of them or more, which
    names the very ones by one hash. A setting that was not said of some makes one all the same when it is bad on another. The record may be of any
    list a read ever asked for (parse.CLOUD_REPO_LISTS)."""
    read = parse.cloud_repos_read(rows, older=True)
    if read is None:
        raise FindingError(f"record {data['record']} holds the settings of cloud repositories that are not the rows of any list a read of them ever asked for")
    return _cloud_built(engagement, reader, entry, data, body, rows, [(setting, row.severity, row.which, row.failed) for setting, row in read.items() if row.state == "failed"])


def _cloud_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The cloud row's fold: a later read that says the same adds its source and changes nothing else."""
    _add_source(held, later)


def _cloud_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 cloud finding keeps that the schema cannot state, read from the document alone.

    Its severity is one its setting has and is stated once, its id and title are the ones its own fields give, and its url is
    its location's. A reproduce block is empty only for a candidate and for a finding the tester rejected. A
    full one names three fresh reads in chain order, the last of them the block's own entry; reproduced needs all three to say
    that the setting is bad and not_reproduced none. The verdict, or the tester's rejection, comes after the last fresh read, a
    verdict carries that read's evidence, and the first fresh read comes after every source the finding had at the verdict but
    the fresh reads themselves."""
    out: list[str] = []

    def held(key: str) -> dict[str, Any]:
        value = f.get(key)
        return value if isinstance(value, dict) else {}

    by, loc, standards, severity, ver = (held(k) for k in ("found_by", "location", "standards", "severity", "verification"))
    setting, rep = standards.get("setting"), f.get("reproduce")
    part = CLOUD_PARTS.get(_cloud_call({**by, "lane": CLOUD_LANE}))
    kind = part.type if part is not None else cloud.TYPE
    allowed, each, which = _cloud_held(kind), kind == cloud.REPO_TYPE, standards.get("which")
    if part is None or by.get("parser") != part.parser:
        out.append(f"finding.found_by: {by.get('tool')}/{by.get('profile')} read by {by.get('parser')} is not work a cloud finding comes from")
    if standards.get("type") != kind or (not isinstance(setting, str) or setting not in allowed):
        out.append(f"finding.standards: not a setting the read that found it asks for, by its type {kind}")
    if not _cloud_set(which, standards.get("repositories")) if each else {"which", "repositories"} & set(standards):
        out.append("finding.standards.which: a finding on repositories holds the one hash that stands for them and how many they are, and no other finding does")
    if each and ver.get("result") == "reproduced" and setting in parse.CLOUD_LOOK_ONCE:
        out.append(f"finding.verification.result: the setting {setting} is looked at by a person, and no read can verify it")
    if isinstance(setting, str) and setting in allowed:
        said = standards.get("severity")
        if said not in list(allowed[setting].severities) or severity.get("level") != said:
            out.append(f"finding.standards.severity: {said!r} is not a severity the setting {setting} has, or the finding states another")
        elif f.get("title") != cloud_title(setting, said):
            out.append("finding.title: not the title Knight writes for its setting and severity")
        subject, provider = standards.get("subject"), standards.get("provider")
        if all(isinstance(v, str) for v in (subject, provider, said)) and f.get("id") != cloud_finding_id(
                str(f.get("engagement")), str(provider), str(subject), setting, str(said), str(which) if each else None):
            out.append("finding.id: not the id its engagement, provider, account, setting, severity and repositories give")
    if isinstance(loc.get("host"), str) and loc.get("scheme") in ("http", "https") and type(loc.get("port")) is int and isinstance(loc.get("path"), str) and loc.get("url") != _url(loc):
        out.append(f"finding.location.url: {loc.get('url')!r} is not the url its own fields give, {_url(loc)!r}")
    if not isinstance(rep, dict):
        return out
    result = ver.get("result")
    if not rep:
        if f.get("status") != "candidate" and result != "rejected":
            out.append("finding.reproduce: empty, and only a candidate or a finding the tester rejected has no fresh calls")
        return out
    calls = rep.get("replays")
    if any(k not in rep for k in CLOUD_REPRODUCE_FIELDS) or type(rep["chain_seq"]) is not int or type(rep["named"]) is not int or not (
            isinstance(calls, list) and len(calls) == cloud.CALLS and all(isinstance(r, dict) and type(r.get("chain_seq")) is int for r in calls)):
        # The schema names each missing or mistyped field.
        return out
    for key in ("tool", "profile"):
        if rep[key] != by.get(key):
            out.append(f"finding.reproduce.{key}: {rep[key]!r} is not the {key} that found the finding, {by.get(key)!r}")
    seqs = [r["chain_seq"] for r in calls]
    own = ("chain_seq", "run_id", "evidence_sha256")
    if seqs != sorted(set(seqs)) or [calls[-1].get(k) for k in own] != [rep[k] for k in own]:
        out.append("finding.reproduce.replays: not three fresh calls in chain order, the last of them the block's own entry")
    if (result, rep["named"]) not in (("reproduced", cloud.CALLS), ("not_reproduced", 0), ("rejected", cloud.CALLS)):
        out.append(f"finding.reproduce.named: {rep['named']} of {cloud.CALLS} fresh calls does not go with the result {result}")
    seq, verdict = ver.get("chain_seq"), result in ("reproduced", "not_reproduced")
    if type(seq) is not int or seq <= rep["chain_seq"]:
        out.append(f"finding.verification.chain_seq: {seq} is not after the last fresh call's entry, {rep['chain_seq']}")
        return out
    if verdict and ver.get("evidence_sha256") != rep["evidence_sha256"]:
        out.append(f"finding.verification.evidence_sha256: {ver.get('evidence_sha256')} is not the last fresh call's {rep['evidence_sha256']}")
    sources = f.get("sources")
    if verdict and isinstance(sources, list):
        earlier = [s["chain_seq"] for s in sources if isinstance(s, dict) and type(s.get("chain_seq")) is int and s["chain_seq"] < seq and s["chain_seq"] not in seqs]
        if earlier and seqs[0] <= max(earlier):
            out.append(f"finding.reproduce.replays: entry {seqs[0]} is not after {max(earlier)}, the last source the finding had at its verdict")
    return out


# What stands beside a finding that was mended in half, so nobody takes its drop for a mended setting.
CLOUD_HALF = "what it says is mended, and the setting is still bad in a lesser way, which is a finding of its own"


def _cloud_on(f: dict[str, Any]) -> str:
    """On how many repositories a finding speaks, and its newest read, for the listing; nothing for a finding on the account."""
    count = f["standards"].get("repositories")
    return "" if count is None else f", on {count} {'repository' if count == 1 else 'repositories'}, newest read in entry {max(s['chain_seq'] for s in f['sources'])}"


def cloud_newest(f: dict[str, Any], bodies: Mapping[int, Mapping[str, Any]]) -> str | None:
    """What the newest finished read of the account's repositories that asked for the finding's setting says when it is not one of the
    finding's own, or None: it is, or the finding is on no repositories, or `bodies`, the vouched run records by their call entry, hold none."""
    std = f.get("standards") or {}
    if f.get("lane") != CLOUD_LANE or std.get("type") != cloud.REPO_TYPE:
        return None
    reads = []
    for seq, body in bodies.items():
        call = body.get("call")
        if isinstance(call, Mapping) and _cloud_call(call) == CLOUD_REPOS_CALL and str(call.get("subject")).lower() == str(std.get("subject")).lower():
            read = parse.cloud_repos_read(body.get("cloud_repositories"), older=True)
            if read is not None and std["setting"] in read:
                reads.append((seq, read[std["setting"]]))
    if not reads:
        return None
    seq, row = max(reads, key=lambda held: held[0])
    if seq <= max(s["chain_seq"] for s in f["sources"]):
        return None
    return (CLOUD_OLDER_SET if row.which is not None else CLOUD_NEWEST_UNSAID if row.unsaid or not row.passed else CLOUD_NEWEST_NONE).format(seq=seq)


def _cloud_gone(f: Mapping[str, Any]) -> bool:
    """Whether no fresh read can judge a cloud finding, since today's reads hold its setting or its severity no more (parse.cloud_retired)."""
    return parse.cloud_retired(f["standards"]["setting"], f["standards"]["severity"])


def cloud_old_table(f: dict[str, Any], entries: Sequence[Mapping[str, Any]]) -> str | None:
    """`outdated` of a cloud candidate, read from the chain's own entries, or None; every other lane's is said by its own readers."""
    if f.get("lane") != CLOUD_LANE:
        return None
    return outdated(f, [e for e in entries if e.get("kind") in VERDICTS and isinstance(e.get("data"), dict) and e["data"].get("finding") == f["id"]])


def cloud_notes(found: list[dict[str, Any]], entries: list[dict[str, Any]], bodies: Mapping[int, Mapping[str, Any]]) -> dict[str, list[str]]:
    """What stands beside each cloud finding of `found` that its own document cannot say, by its id: cloud_newest and cloud_old_table."""
    said = {f["id"]: [note for note in (cloud_newest(f, bodies), cloud_old_table(f, entries)) if note is not None] for f in found}
    return {fid: notes for fid, notes in said.items() if notes}


def cloud_numbers(engagement: str, f: dict[str, Any]) -> tuple[int, list[int]]:
    """GitHub's own number of each repository a finding speaks of, and the chain entry of the read that says so: its newest source's sealed
    run record, opened through the chain. No evidence is opened. FindingError for a finding that names no repositories."""
    std, part = f.get("standards") or {}, cloud_part(f)
    if part is None or part.type != cloud.REPO_TYPE:
        raise FindingError(f"finding {f.get('id')} names no repositories")
    seq = max(s["chain_seq"] for s in f["sources"])
    try:
        read = parse.cloud_repos_read((_mcp_fuzz_newest(f) or {}).get(part.field), older=True)
    except records.RecordError as exc:
        raise FindingError(f"the run record of finding {f['id']} cannot be read: {exc}") from exc
    row = read.get(std["setting"]) if read is not None else None
    if row is None or row.which != std["which"]:
        raise FindingError(f"the run record of finding {f['id']} does not name its repositories")
    return seq, row.failed_ids


def _cloud_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one cloud finding: its id, status and title, the account as the signed scope writes it, the
    setting and its severity, how much of the account the lane reads, and the verdict or rejection that moved it."""
    t = terminal
    std, seen = f["standards"], len(f["sources"])
    part = cloud_part(f) or CLOUD_PARTS[CLOUD_CALL]
    lines = [f"{f['id']}  {f['status']:<9} {CLOUD_LANE:<28} {t(f['title'])}",
             f"{'':<28}{t(std['provider'])} account {t(std['subject'])}, setting {t(std['setting'])}  severity {t(std['severity'])}  {'no longer asked for' if _cloud_gone(f) else f'one of {part.scope}'}"
             f"{_cloud_on(f)}  seen in {seen} record{'' if seen == 1 else 's'}"]
    ver, rep = f["verification"], f["reproduce"]
    if ver is not None:
        said = f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"
        if "replays" in rep:
            said += f", {rep['named']} of {cloud.CALLS} fresh reads said it again, entries {', '.join(str(r['chain_seq']) for r in rep['replays'])}"
        if ver.get("reason") == cloud.HALF:
            said += f"; {CLOUD_HALF}"
        lines.append(said)
    if f["status"] == "candidate" and std["setting"] in parse.CLOUD_LOOK_ONCE:
        lines.append(f"{'':<28}{CLOUD_LOOK}")
    if part.type == cloud.REPO_TYPE:
        lines.append(f"{'':<28}which ones, at a terminal: knight findings repositories {t(str(f['engagement']))} {f['id']}")
    return lines


def side_by_side(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`found` with the findings of one set of a cloud account's repositories side by side, each set where its first one stood: a branch
    nothing holds is four findings of one fact, and a person looks once for all of them. Every other finding keeps its place."""
    sets: dict[Any, list[dict[str, Any]]] = {}
    for n, f in enumerate(found):
        which = (f.get("standards") or {}).get("which") if f.get("lane") == CLOUD_LANE else None
        sets.setdefault(n if which is None else (which, f["standards"].get("subject")), []).append(f)
    return [f for held in sets.values() for f in held]


def _cloud_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Report section 4's lines for one verified cloud finding (report.cloud_section4)."""
    from knight import report

    return report.cloud_section4(chain, f, life, renderer)


def _cloud_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the cloud findings that are not in section 4 (report.cloud_section6)."""
    from knight import report

    return report.cloud_section6(chain, rows, life, renderer)


def _cloud_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one cloud candidate (report.cloud_section10)."""
    from knight import report

    return report.cloud_section10(chain, f, renderer)


def _cloud_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entries of the three fresh reads a cloud finding's reproduce block rests on."""
    return [r["chain_seq"] for r in (f.get("reproduce") or {}).get("replays") or []]


def _cloud_inconclusive(f: dict[str, Any], why: str) -> cloud.Verdict:
    return cloud.Verdict("inconclusive", None, cloud.BASIS, cloud.table().sha256, why)


def _cloud_place(f: dict[str, Any], body: dict[str, Any]) -> bool:
    """Whether a finished read was of the finding's own account behind the provider's own certificate: its call and the provider's
    reply name the account, and the reader says which name the certificate was checked against (parse.CLOUD_HOST)."""
    part = cloud_part(f)
    rows = body.get(part.field) if part is not None else None
    if part is None or (parse.cloud_repos_read(rows) if part.type == cloud.REPO_TYPE else parse.cloud_read(rows)) is None:
        return False
    try:
        parse.cloud_check(rows or [], f["standards"]["subject"])
        return all(r["host"] == f["target"] for r in rows or []) and _cloud_same_subject(f, body, "of a fresh read")
    except (FindingError, parse.ParseError):
        return False


def _cloud_judge(f: dict[str, Any], bodies: list[dict[str, Any]], source: dict[str, Any] | None = None) -> cloud.Verdict:
    """The cloud judge on the rows of a group's finished reads. The account and the certificate's name stand where another lane holds
    the address.

    A finding on repositories is judged by what became of each of them, which the run record of one of its own sources names: every
    source of a finding names the same ones, since their hash is in its id. `source` is that record when the caller holds it; else
    it is read back through the chain. One that is missing or changed raises records.RecordError, so knight verify writes no
    verdict and says which record (verifier._judge_group): "cannot be read" is no answer about the account."""
    same = all(_cloud_place(f, body) for body in bodies)
    part = cloud_part(f)
    if part is None or part.type != cloud.REPO_TYPE:
        return cloud.judge(f, [body.get("cloud_settings") for body in bodies], same_place=same)
    first = source if source is not None else _mcp_fuzz_newest(f) or {}
    return cloud.judge_repositories(f, first.get(part.field) or [], [body.get(part.field) or [] for body in bodies], same_place=same)


def _cloud_which(ordinal: int, of: int) -> str:
    return f"fresh read {ordinal} of {of}"


def _cloud_inputs(key: tuple[Any, ...], f: dict[str, Any], n: int) -> dict[str, Any]:
    """A fresh read takes no input: which settings it asks for is written in the reader."""
    return {}


def _cloud_names(f: dict[str, Any]) -> dict[str, Any]:
    """What a fresh read's call names beside its target: the account, as the finding's own call named it. Knight sets the target
    and the test account from the scope's row for it."""
    return {"subject": f["standards"]["subject"], "subject_kind": CLOUD_SUBJECT_KIND}


def _cloud_group(f: dict[str, Any]) -> tuple[str, int, str, str, str]:
    """The request key knight verify groups a cloud finding by: the provider's host and the account, which stand where another
    lane's method and path do. One read asks for all its settings, so three judge every finding of the account that read made; the
    findings of the other read are a group of their own, as each names the profile that found it."""
    loc, std = f["location"], f["standards"]
    return (loc["scheme"], loc["port"], std["provider"], std["subject"], loc["host"])


def _cloud_table_sha256() -> str:
    return cloud.table().sha256


def _cloud_entry(f: dict[str, Any], verdict: cloud.Verdict) -> dict[str, Any]:
    """A cloud verdict's own fields: the finding's source entries when it was judged, and how many of the fresh reads said
    that the setting is bad (None when they cannot say)."""
    return {"source_entries": [s["chain_seq"] for s in f["sources"]], "named": verdict.named}


def _cloud_cited(f: dict[str, Any], n: int, data: dict[str, Any]) -> str | None:
    if _cloud_call(data) != _cloud_call(f["found_by"]) or cloud_part(f) is None or not _mcp_same_target(f, data.get("target")):
        return f"entry {n} is not a read of a cloud account on the host of finding {f['id']}, so no verdict is written"
    return None


def _cloud_replayable(f: dict[str, Any]) -> str | None:
    """knight verify reads the account three times more for every cloud candidate today's reads can judge, each read signed (Verifying.signs)."""
    if cloud_part(f) is None:
        return f"finding {f['id']} was not found by Knight's own reader of a cloud account, so no fresh read can judge it"
    return f"finding {f['id']}: {CLOUD_RETIRED}" if _cloud_gone(f) else None


def _cloud_replay_by(tool: Any, profile: Any) -> tuple[str, str, str] | None:
    """The read of the repositories for a finding it made; None for every other, the row's replay_call."""
    return CLOUD_REPOS_CALL if (tool, profile) == CLOUD_REPOS_CALL[1:] else None


def _cloud_part_by(tool: Any, profile: Any) -> Verifying | None:
    return CLOUD_REPOS_VERIFY if (tool, profile) == CLOUD_REPOS_CALL[1:] else None


def _cloud_blocks(f: dict[str, Any], verdict: cloud.Verdict, replays: list[dict[str, Any]], time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reproduce and verification blocks a verdict at entry `seq` on the three fresh reads `replays` names, in chain
    order, fills in `f`."""
    if f.get("lane") != CLOUD_LANE:
        raise FindingError(f"a cloud verdict fills no reproduce block of a {f.get('lane')} finding")
    if verdict.result not in ("reproduced", "not_reproduced"):
        raise FindingError(f"an {verdict.result} verdict fills no reproduce block")
    # knight verify's check before it writes hands no address (verifier._append's list holds none); the reader's blocks do.
    calls = [{"chain_seq": r["chain_seq"], "run_id": r["run_id"], "evidence_sha256": r["evidence_sha256"], "resolved_address": r.get("resolved_address")} for r in replays]
    last = {k: calls[-1][k] for k in ("chain_seq", "run_id", "evidence_sha256")}
    reproduce = {"lane": CLOUD_LANE, "tool": f["found_by"]["tool"], "profile": f["found_by"]["profile"], **last, "replays": calls,
                 "named": verdict.named, "criteria_sha256": verdict.criteria_sha256}
    verification = {"result": verdict.result, "by": dict(VERIFIER), "time": time, "chain_seq": seq, "evidence_sha256": calls[-1]["evidence_sha256"], "reason": verdict.reason}
    return reproduce, verification


def _cloud_verify_blocks(row: Lane, f: dict[str, Any], data: dict[str, Any], ref: int, time: str, seq: int,
                         held: list[dict[str, Any]] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    verdict = cloud.Verdict(data["result"], data["named"], cloud.BASIS, data["table_sha256"], data["reason"])
    return row.blocks(f, verdict, held or [], time, seq)


def _cloud_same_subject(f: dict[str, Any], body: dict[str, Any], name: str) -> bool:
    """Whether a run record says its call read the finding's account."""
    return _cloud_subject(body, name).lower() == str((f.get("standards") or {}).get("subject")).lower()


def _cloud_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                          read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished read after entry `ref` that may have read the finding's account, or None. The provider's host is
    one for every account, so `read` opens the call's record; one that cannot be read, or that names no account, counts, so a
    later report is never missed, and with no reader every such read does."""
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if e.get("kind") != "call" or not isinstance(d, dict) or type(seq) is not int or seq <= ref or d.get("status") != "done":
            continue
        if _cloud_call(d) != _cloud_call(f["found_by"]) or not _mcp_maybe_target(f, d.get("target")):
            continue
        try:
            if read is None or _cloud_same_subject(f, read(d), str(d.get("record"))):
                return seq
        except (records.RecordError, FindingError, KeyError, TypeError, ValueError, AttributeError):
            return seq
    return None


def _cloud_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                        by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The reproduce and verification blocks a cloud verdict entry gives once it holds; FindingError says why it does not.

    A verdict names its fresh reads in `replay_entries`, in chain order, each a read on the provider's host. One that
    moves a finding names three finished ones, each of the finding's own account, the last of them its `replay_entry`, and is
    judged again on their vouched records (verify/cloud.py): every field it
    states must be what that gives, the table hash among them. An inconclusive verdict may rest on reads that did not finish,
    name fewer than three, or none that reached the chain: there is nothing to judge again then, and it moves nothing. Nor
    does a verdict that misses a source the finding had before its fresh reads, or that a report between them and the verdict
    overtook: that is stale, not forged. Nor does one another table of rules made (other_table)."""
    seq, kind, data = entry["seq"], entry["kind"], entry["data"]
    where = f"audit entry {seq}, a {kind} verdict for finding {f['id']},"
    if data.get("by") != VERIFIER:
        raise FindingError(f"{where} was not written by knight verify")
    if data.get("result") != VERDICTS[kind]:
        raise FindingError(f"{where} states result {data.get('result')!r}, and that kind states {VERDICTS[kind]}")
    ref, refs = data.get("replay_entry"), data.get("replay_entries")
    if not (isinstance(refs, list) and len(refs) <= cloud.CALLS and all(type(n) is int and 0 <= n < seq for n in refs)
            and all(a < b for a, b in zip(refs, refs[1:], strict=False))):
        raise FindingError(f"{where} names replay entries {refs!r}, which are not up to three entries before it in ascending chain order")
    for n in refs:
        call = by_seq.get(n) or {}
        if call.get("kind") != "call" or not isinstance(call.get("data"), dict) or _cloud_cited(f, n, call["data"]) is not None:
            raise FindingError(f"{where} cites entry {n}, which is not a read of a cloud account on the finding's host")
    if len(refs) != cloud.CALLS or any(n not in replays for n in refs):
        if kind == "finding_replay_inconclusive" and (ref is None or ref in refs):
            return None
        raise FindingError(f"{where} does not rest on three finished reads the audit chain vouches for")
    if ref != refs[-1]:
        raise FindingError(f"{where} names replay entry {ref!r}, which is not the last of its three fresh reads")
    bodies = []
    for n in refs:
        cdata, body = replays[n]
        if not _cloud_same_subject(f, body, str(cdata.get("record"))):
            raise FindingError(f"{where} cites entry {n}, a read of another account than the finding's")
        bodies.append(body)
    last = replays[ref][0]
    for key in ("run_id", "record", "record_sha256", "evidence_sha256"):
        if data.get(key) != last.get(key):
            raise FindingError(f"{where} names a {key} that does not match its last fresh read, entry {ref}")
    named = data.get("source_entries")
    if not (isinstance(named, list) and named and all(type(n) is int for n in named)):
        raise FindingError(f"{where} names source entries {named!r}, which are no list of chain entries")
    if sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < refs[0]) != named or any(
            refs[0] < s["chain_seq"] < seq and s["chain_seq"] not in refs for s in f["sources"]):
        # A read the verdict did not judge reported the finding before the verdict: stale, not forged.
        return None
    # The table holds every word both parsers know, so it changes with each of them. A verdict another table made moves nothing, and the
    # finding is a candidate again, to be verified by today's; an error here would lock the whole engagement. A forged hash gains nobody
    # anything, since it moves nothing. With today's hash anything else that differs is refused below.
    if other_table(CLOUD_LANE, data):
        return None
    # Every source of the finding names the same repositories, and each is a finished read the chain vouches for.
    got = _cloud_judge(f, bodies, replays[named[0]][1])
    if [got.result, got.reason, got.named, got.criteria_sha256] != [data.get(k) for k in ("result", "reason", "named", "table_sha256")]:
        raise FindingError(f"{where} does not hold when its fresh reads are judged again: by {cloud.TABLE_PATH} ({cloud.table().sha256[:12]}) "
                           f"the reads give {got.result}")
    if got.result == "inconclusive":
        return None
    calls = [{"chain_seq": n, "run_id": replays[n][0]["run_id"], "evidence_sha256": reader.evidence_digest(replays[n][1], replays[n][0]["record"]),
              "resolved_address": replays[n][1]["call"].get("resolved_address")} for n in refs]
    return _cloud_blocks(f, got, calls, entry["time"], seq)


# Three fresh reads of the finding's account, of the profile that found it. Each reads with a test account's credential, so the operator
# signs each one, over the family of its newest source. Every report since the plan holds a verdict back, as for infra.
CLOUD_VERIFY = Verifying(lane=CLOUD_LANE, calls=cloud.CALLS, which=_cloud_which, gave="settings", inputs=_cloud_inputs, judge=_cloud_judge,
                         inconclusive=_cloud_inconclusive, table_sha256=_cloud_table_sha256, entry=_cloud_entry, cited=_cloud_cited,
                         fresh=_infra_fresh, blocks=_cloud_verify_blocks, target=_mcp_target, group=_cloud_group, family=_infra_family,
                         signs=(1, 2, 3), names=_cloud_names)
CLOUD_REPOS_VERIFY = replace(CLOUD_VERIFY, gave="settings of the repositories")
# The rows of the read of the repositories stand in a field of their own, and make the lane's findings too.
EXTRA_READINGS[CLOUD_LANE] = (Reading(field="cloud_repositories", parsers={CLOUD_TOOL: CLOUD_PARTS[CLOUD_REPOS_CALL].parser}, build=_cloud_repo_candidates,
                                      stands=lambda f: True),)

# --- the cluster lane: a control that failed on a recorded cluster file ---------------------------------------------
# kubescape's reading of one file, by the frameworks the image holds. A finding is one control on one file. Two frameworks may hold one
# control, and then they find one thing.
CLUSTER_LANE = parse.KUBE_LANE
CLUSTER_TOOL = "kubescape"
CLUSTER_PARSER = "kubescape_json_v1"
CLUSTER_CALL = (CLUSTER_LANE, CLUSTER_TOOL, None)


def cluster_finding_id(engagement: str, file: str, control: str, level: str, which: str | None) -> str:
    """The same control on the same objects of the same recorded file gives the same id, whichever framework asked. The file is in it, so a
    rejection never hides what a later recording says; so are the severity and the one hash of the objects, for the same reason."""
    return _key_id({"engagement": engagement, "lane": CLUSTER_LANE, "file": file, "control": control, "severity": level, "which": which})


def _cluster_file(body: dict[str, Any], name: str) -> str:
    """The recorded file a cluster call names; FindingError when its record names none, or the call is another tool's."""
    call = body.get("call") or {}
    file = call.get("cluster_file")
    if (call.get("lane"), call.get("tool")) != CLUSTER_CALL[:2]:
        raise FindingError(f"record {name} holds controls of a cluster from another call than kubescape's")
    if not isinstance(file, str) or records.SHA256.fullmatch(file) is None:
        raise FindingError(f"record {name} does not say which recorded cluster file its call read")
    return file


def _cluster_row(row: Any) -> bool:
    """Whether `row` is of the shape parse.kubescape_json_v1 gives a control, in the fields a finding reads."""
    if not isinstance(row, Mapping) or row.get("state") not in parse.KUBE_STATES or row.get("framework") not in parse.KUBE_FRAMEWORKS:
        return False
    cid, which = row.get("control_id"), row.get("which")
    return (isinstance(cid, str) and parse.KUBE_CONTROL.fullmatch(cid) is not None and (row.get("severity") is None or row["severity"] in cluster.LEVELS[:-1])
            and type(row.get("counted")) is int and row["counted"] >= 0 and (which is None or isinstance(which, str) and records.SHA256.fullmatch(which) is not None))


def _cluster_candidates(engagement: str, reader: records.Reader, entry: dict[str, Any], data: dict[str, Any], body: dict[str, Any],
                        rows: Any) -> list[dict[str, Any]]:
    """The candidates of one vouched scan of a recorded cluster file: one for each control that failed, in the order of their ids. A control
    nobody judged makes none, and section 7 of the report counts those. It names no object of the cluster."""
    name = data["record"]
    file = _cluster_file(body, name)
    if body.get("status") != "done":
        return []
    if not isinstance(rows, list) or not all(_cluster_row(row) for row in rows):
        raise FindingError(f"record {name} holds something other than the controls of a kubescape scan")
    out = []
    for row in rows:
        if row["state"] != "failed":
            continue
        control, level, which = row["control_id"], row["severity"] or cluster.UNRATED, row["which"]
        out.append(_unjudged(
            engagement, CLUSTER_CALL, CLUSTER_PARSER, file, _no_place(file), _vouched_source(reader, entry, data, body),
            id=cluster_finding_id(engagement, file, control, level, which), title=cluster.title(control), basis=cluster.BASIS,
            standards={"type": cluster.TYPE, "control": control, "framework": row["framework"], "objects": row["counted"], "which": which},
            severity={"scale": cluster.SCALE, "level": level}))
    return out


def _cluster_fold(held: dict[str, Any], later: dict[str, Any]) -> None:
    """The cluster row's fold: another scan of the same file that says the same adds its source and changes nothing else."""
    _add_source(held, later)


def _cluster_problems(f: dict[str, Any]) -> list[str]:
    """The rules a knight.finding/2 cluster finding keeps that the schema cannot state, read from the document alone."""
    (std, sev), want = _held(f, "standards", "severity"), None
    control, level = std.get("control"), sev.get("level")
    if isinstance(control, str) and isinstance(level, str) and level in cluster.LEVELS and isinstance(std.get("which"), str | None):
        want = (cluster_finding_id(str(f.get("engagement")), str(f.get("target")), control, level, std.get("which")), cluster.title(control),
                {"scale": cluster.SCALE, "level": level})
    return _unjudged_problems(f, CLUSTER_CALL, CLUSTER_PARSER, cluster.CLOSES, want)


def _cluster_judged_again(reader: records.Reader, f: dict[str, Any], entry: dict[str, Any], replays: dict[int, tuple[dict[str, Any], dict[str, Any]]],
                          by_seq: dict[int, dict[str, Any]], moved: tuple[tuple[Any, Any], int] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """knight verify writes no verdict on a cluster finding, so any that names one is forged."""
    raise FindingError(f"audit entry {entry['seq']}, a {entry['kind']} verdict for finding {f['id']}, judges what it cannot: {cluster.CLOSES}")


def _cluster_blocks(*_args: Any, **_kwargs: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    raise FindingError(f"a cluster finding has no reproduce block: {cluster.CLOSES}")


def _cluster_reported_after(f: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                            read: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> int | None:
    """The first finished scan of the finding's file after entry `ref`, or None: the entry names the file and no framework."""
    for e in entries:
        d, seq = e.get("data"), e.get("seq")
        if (e.get("kind") == "call" and isinstance(d, dict) and type(seq) is int and seq > ref and d.get("status") == "done"
                and (d.get("lane"), d.get("tool")) == CLUSTER_CALL[:2] and d.get("cluster_file") == f.get("target")):
            return seq
    return None


def _cluster_replayable(f: dict[str, Any]) -> str | None:
    return f"finding {f['id']}: {cluster.CLOSES}"


def cluster_objects(f: Mapping[str, Any]) -> str:
    """On how many objects a control failed, once a Deployment, its ReplicaSets and their Pods count as one."""
    n = f["standards"]["objects"]
    return f"on {n} object{'' if n == 1 else 's'}" if n else "on no object kubescape names"


def _cluster_listing(f: dict[str, Any]) -> list[str]:
    """The lines `knight findings` prints for one cluster finding: its id, status and title, the file, on how many objects, kubescape's severity, and
    who closes it or who did."""
    t, std, seen, ver = terminal, f["standards"], len(f["sources"]), f["verification"]
    return [f"{f['id']}  {f['status']:<9} {CLUSTER_LANE:<28} {t(f['title'])}",
            f"{'':<28}cluster file {t(str(f['target'])[:12])}, {cluster_objects(f)}, framework {t(std['framework'])}  severity {t(str(f['severity']['level']))} by kubescape"
            f"  seen in {seen} record{'' if seen == 1 else 's'}. {cluster.WHERE}.",
            *([f"{'':<28}{cluster.LOOK_FIRST[std['control']]}."] if std["control"] in cluster.LOOK_FIRST else []),
            f"{'':<28}{cluster.CLOSES}" if ver is None else f"{'':<28}{t(str(ver['result']))} by {t(str(ver['by']['name']))} in entry {ver['chain_seq']}"]


def _cluster_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """No verdict makes a cluster finding verified (_cluster_problems), so section 4 is never asked for one."""
    raise FindingError(f"finding {f['id']} cannot stand among the verified: {cluster.CLOSES}")


def _cluster_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Report section 6's lines for the cluster findings (report.cluster_section6)."""
    from knight import report

    return report.cluster_section6(chain, rows, life, renderer)


def _cluster_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Report section 10's line for one cluster candidate (report.cluster_section10)."""
    from knight import report

    return report.cluster_section10(chain, f, renderer)


def _cluster_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    return []


def unjudged_title(f: Mapping[str, Any]) -> str | None:
    """The title Knight writes for a sign-in walk's, a collected directory's or a recorded cluster's finding, from its own closed words, or None for
    any other finding and for one whose fields name none."""
    std = f.get("standards")
    if not isinstance(std, Mapping):
        return None
    if f.get("lane") == CLUSTER_LANE:
        control = std.get("control")
        return cluster.title(control) if isinstance(control, str) and parse.KUBE_CONTROL.fullmatch(control) else None
    if f.get("lane") != "identity":
        return None
    if std.get("type") == identity.WALK_TYPE:
        key = (std.get("check"), std.get("variant"), std.get("outcome"))
        fault = identity.WALK_FAULTS.get(key) if all(isinstance(v, str | None) for v in key) else None
        return None if fault is None else fault.title
    if std.get("type") == identity.DIRECTORY_TYPE and isinstance(std.get("group"), str) and std["group"] in identity.DIRECTORY_GROUPS:
        return DIRECTORY_TITLE.format(group=identity.DIRECTORY_GROUPS[std["group"]])
    return None


# The lane table: one row for each lane config/schemas/finding.schema.json allows a finding's `lane` to name. Code that lists,
# checks, judges or prints a finding reads its lane's row; a new lane adds a row here and its value to that enum. No two
# rows share a replay call, and each row's replay call names its own lane, so `_read` files a replay under one row.
LANES: dict[str, Lane] = {
    "web": Lane(
        name="web",
        field="alerts",
        parsers=ALERT_PARSERS,
        build=_web_candidates,
        fold=_web_fold,
        problems=_web_problems,
        replay_call=REPLAY_CALL,
        replay_calls=(REPLAY_CALL, REPLAY_ACTIVE_CALL, *(("web", *row.source) for row in SCAN_KINDS.values())),
        judged_again=_judged_again,
        blocks=blocks,
        reported_after=reported_after,
        replayable=_web_replayable,
        listing=_web_listing,
        section4_intro="Only findings a second tool reproduced appear here.",
        # The older line is not true of a finding a callback confirmed, or of one its call's own repeated reads show (RECORD_JUDGED).
        section4_intro_14="Only findings Knight's verifier confirmed appear here, and each names its proof: a replay by a second tool, a callback "
                          "to Knight's own listener, or the repeated reads of the call that found it.",
        section4=_web_section4,
        section6=_web_section6,
        section10=_web_section10,
        replay_seqs=_web_replay_seqs,
        verify=WEB_VERIFY,
        part_by=_web_part_by,
    ),
    "ai": Lane(
        name="ai",
        field="probes",
        parsers=AI_PARSERS,
        build=_ai_candidates,
        fold=_ai_fold,
        problems=_ai_problems,
        # The fresh sessions are calls of the tool and profile that found the finding, in the ai lane: garak under each
        # profile that has a profile file. knight verify has no hook for the lane, and replay_call keeps the first.
        # knight verify --ai's PyRIT sessions are read by judged_again from the calls its AI_VERDICT entry cites, so
        # they are none of these.
        replay_call=("ai", *AI_SOURCES[0]),
        replay_calls=tuple(("ai", *source) for source in AI_SOURCES),
        judged_again=_ai_judged_again,
        blocks=_ai_blocks,
        reported_after=_ai_reported_after,
        # knight verify has no hook for the ai lane, so it replays none of its findings (verifier.NO_HOOK).
        replayable=None,
        listing=_ai_listing,
        section4_intro="Only ai findings that fresh sessions of their probe or attack reproduced appear here.",
        section4=_ai_section4,
        section6=_ai_section6,
        section10=_ai_section10,
        replay_seqs=_ai_replay_seqs,
        # No hook, so nothing for knight verify to judge ai candidates with yet.
        verify=None,
    ),
    "mcp": Lane(
        name="mcp",
        field="inventory",
        parsers={MCP_SOURCE[0]: MCP_PARSER},
        build=_mcp_candidates,
        fold=_mcp_fold,
        problems=_mcp_problems,
        replay_call=("mcp", *MCP_SOURCE),
        # The mcp-fuzz calls too: a fuzz verdict is judged again on the vouched records of its sources and fresh run.
        replay_calls=(("mcp", *MCP_SOURCE), *MCP_FUZZ_CALLS),
        judged_again=_mcp_judged_again,
        blocks=_mcp_blocks,
        reported_after=_mcp_reported_after,
        replayable=_mcp_replayable,
        listing=_mcp_listing,
        section4_intro="Only MCP findings a second look at the same server reproduced appear here: a second inventory, or a fresh mcp-fuzz run of the run that found it.",
        section4=_mcp_section4,
        section6=_mcp_section6,
        section10=_mcp_section10,
        replay_seqs=_mcp_replay_seqs,
        verify=Verifying(lane="mcp", calls=mcp.INVENTORIES, which=_mcp_which, gave="inventory", inputs=_mcp_inputs, judge=_mcp_judge,
                         inconclusive=_mcp_inconclusive, table_sha256=_mcp_table_sha256, entry=_mcp_entry, cited=_mcp_cited,
                         fresh=_mcp_fresh, blocks=_mcp_verify_blocks, target=_mcp_target),
        # A fuzz finding a fresh run judges is judged by the fuzz part of its profile; every other mcp finding on the row's own.
        replay_by=_mcp_replay_by,
        part_by=_mcp_part_by,
    ),
    "scout": Lane(
        name="scout",
        field="platforms",
        parsers={SCOUT_SOURCE[0]: SCOUT_PARSER},
        build=_scout_candidates,
        fold=_scout_fold,
        problems=_scout_problems,
        # The second probe is a call of the tool and profile that found the finding, in the scout lane.
        replay_call=("scout", *SCOUT_SOURCE),
        replay_calls=(("scout", *SCOUT_SOURCE),),
        judged_again=_scout_judged_again,
        blocks=_scout_blocks,
        reported_after=_scout_reported_after,
        replayable=_scout_replayable,
        listing=_scout_listing,
        section4_intro="Only agent platform findings a second probe of the same origin reproduced appear here.",
        section4=_scout_section4,
        section6=_scout_section6,
        section10=_scout_section10,
        replay_seqs=_scout_replay_seqs,
        # One second probe of the origin; its target is the one the finding's newest source call wrote, as for mcp.
        verify=Verifying(lane="scout", calls=scout.PROBES, which=_scout_which, gave="platform record", inputs=_scout_inputs, judge=_scout_judge,
                         inconclusive=_scout_inconclusive, table_sha256=_scout_table_sha256, entry=_scout_entry, cited=_scout_cited,
                         fresh=_scout_fresh, blocks=_scout_verify_blocks, target=_mcp_target, group=_scout_group),
    ),
    "infra": Lane(
        name="infra",
        field="nuclei_matches",
        parsers={INFRA_TOOL: INFRA_PARSER},
        build=_infra_candidates,
        fold=_infra_fold,
        problems=_infra_problems,
        # The fresh calls are calls of the set that found the finding, so the row's own is only the first of them.
        replay_call=INFRA_CALLS[0],
        replay_calls=INFRA_CALLS,
        judged_again=_infra_judged_again,
        blocks=_infra_blocks,
        reported_after=_infra_reported_after,
        replayable=_infra_replayable,
        listing=_infra_listing,
        section4_intro="Only findings that three fresh nuclei calls of the same set, at the same origin, each named again appear here.",
        section4=_infra_section4,
        section6=_infra_section6,
        section10=_infra_section10,
        replay_seqs=_infra_replay_seqs,
        # Three fresh calls of the finding's set at its origin, on the target its newest source call wrote, as for mcp.
        verify=Verifying(lane="infra", calls=infra.CALLS, which=_infra_which, gave="match records", inputs=_infra_inputs, judge=_infra_judge,
                         inconclusive=_infra_inconclusive, table_sha256=_infra_table_sha256, entry=_infra_entry, cited=_infra_cited,
                         fresh=_infra_fresh, blocks=_infra_verify_blocks, target=_mcp_target, group=_infra_group,
                         family=_infra_family, apart=_infra_apart, together=_infra_together, wider=_infra_wider),
        replay_by=_infra_replay_by,
    ),
    "identity": Lane(
        name="identity",
        field="jwt_checks",
        parsers={IDENTITY_SOURCE[0]: IDENTITY_PARSER},
        build=_identity_candidates,
        fold=_identity_fold,
        problems=_identity_problems,
        # The fresh call is one live call of the same target, scheme, port, check and attack, signed, of three rounds.
        replay_call=IDENTITY_CALL,
        replay_calls=(IDENTITY_CALL,),
        judged_again=_identity_judged_again,
        blocks=_identity_blocks,
        reported_after=_identity_reported_after,
        replayable=_identity_replayable,
        listing=_identity_listing,
        section4_intro="Only identity findings that one fresh live call of the same attack at the same token check had taken again in each of its three rounds appear here.",
        section4=_identity_section4,
        section6=_identity_section6,
        section10=_identity_section10,
        replay_seqs=_identity_replay_seqs,
        # One fresh live call of three rounds of the finding's attack at its check and origin, signed, over the family of its
        # newest source, on the target its newest source call wrote, as for mcp.
        verify=Verifying(lane="identity", calls=identity.CALLS, which=_identity_which, gave="jwt lines", inputs=_identity_inputs, judge=_identity_judge,
                         inconclusive=_identity_inconclusive, table_sha256=_identity_table_sha256, entry=_identity_entry, cited=_identity_cited,
                         fresh=_identity_fresh, blocks=_identity_verify_blocks, target=_mcp_target, group=_identity_group, family=_identity_family),
        replay_by=_identity_replay_by,
    ),
    "capture": Lane(
        name="capture",
        field="traffic",
        parsers={CAPTURE_SOURCE[0]: CAPTURE_PARSER},
        build=_capture_candidates,
        fold=_capture_fold,
        problems=_capture_problems,
        # A fresh look is two calls: one signed capture of the segment, then one zeek parse of that recording. The parse
        # is the call a verdict names in replay_entry; every zeek parse's record is read for the candidates it holds.
        replay_call=CAPTURE_PARSE_CALL,
        replay_calls=(CAPTURE_CALL, CAPTURE_PARSE_CALL),
        judged_again=_capture_judged_again,
        blocks=_capture_blocks,
        reported_after=_capture_reported_after,
        replayable=_capture_replayable,
        listing=_capture_listing,
        section4_intro="Only capture findings a fresh signed capture of the same segment showed again appear here.",
        section4=_capture_section4,
        section6=_capture_section6,
        section10=_capture_section10,
        replay_seqs=_capture_replay_seqs,
        # One fresh signed capture of the segment, then one parse of its recording, whose hash the first call's result
        # fills in. Only the capture is signed: the parse is of class analyze. Its target is the one the finding's newest
        # source call wrote, and its family the shared code's (Verifying.family), so the fresh look is at the same address
        # and family.
        verify=Verifying(lane="capture", calls=2, which=_capture_which, gave="recording or rows", inputs=_capture_inputs, judge=_capture_judge,
                         inconclusive=_capture_inconclusive, table_sha256=_capture_table_sha256, entry=_capture_entry, cited=_capture_cited,
                         fresh=_capture_fresh, blocks=_capture_verify_blocks, target=_mcp_target, group=_capture_group,
                         family=_capture_family, steps=(CAPTURE_CALL, CAPTURE_PARSE_CALL), follow=_capture_follow, signs=(1,)),
    ),
    CLOUD_LANE: Lane(
        name=CLOUD_LANE,
        field="cloud_settings",
        parsers={CLOUD_TOOL: CLOUD_PARSER},
        build=_cloud_candidates,
        fold=_cloud_fold,
        problems=_cloud_problems,
        replay_call=CLOUD_CALL,
        # The reads of the repositories too: a finding they made is judged again on their records.
        replay_calls=(CLOUD_CALL, CLOUD_REPOS_CALL),
        judged_again=_cloud_judged_again,
        blocks=_cloud_blocks,
        reported_after=_cloud_reported_after,
        replayable=_cloud_replayable,
        listing=_cloud_listing,
        section4_intro="Only cloud findings that three fresh reads of the same account each said again appear here.",
        section4=_cloud_section4,
        section6=_cloud_section6,
        section10=_cloud_section10,
        replay_seqs=_cloud_replay_seqs,
        verify=CLOUD_VERIFY,
        replay_by=_cloud_replay_by,
        part_by=_cloud_part_by,
    ),
    CLUSTER_LANE: Lane(
        name=CLUSTER_LANE,
        field="cluster_controls",
        parsers={CLUSTER_TOOL: CLUSTER_PARSER},
        build=_cluster_candidates,
        fold=_cluster_fold,
        problems=_cluster_problems,
        # No verdict judges a finding of the lane: the same file always gives the same answer.
        replay_call=CLUSTER_CALL,
        replay_calls=(CLUSTER_CALL,),
        judged_again=_cluster_judged_again,
        blocks=_cluster_blocks,
        reported_after=_cluster_reported_after,
        replayable=_cluster_replayable,
        listing=_cluster_listing,
        section4_intro="No finding of a recorded cluster file is verified, so none appears here.",
        section4=_cluster_section4,
        section6=_cluster_section6,
        section10=_cluster_section10,
        replay_seqs=_cluster_replay_seqs,
        verify=None,
    ),
}


# Every call whose finished record one of the lanes takes findings from, by lane, tool and profile. One that failed or was cut
# short left no finding, whatever it saw, so the report says that its results were not judged.
SCAN_CALLS: frozenset[tuple[str, str, str | None]] = frozenset({*(("web", *source) for source in (*REPLAY_SOURCES, *ACCESS_PAIRS, UPGRADE_SOURCE, WORKFLOW_SOURCE, RACE_SOURCE,
                                                              *(row.source for row in SCAN_KINDS.values()))),
                        *(("ai", *source) for source in (*AI_SOURCES, *((PYRIT_SOURCE[0], attack) for attack in parse.PYRIT_ATTACKS))), ("mcp", *MCP_SOURCE), *MCP_FUZZ_CALLS, ("scout", *SCOUT_SOURCE),
                        *INFRA_CALLS, IDENTITY_CALL, IDENTITY_KEY_CALL, WALK_CALL, DIRECTORY_CALL, CAPTURE_PARSE_CALL, CLOUD_CALL, CLOUD_REPOS_CALL, CLUSTER_CALL})


def check_lanes(table: Mapping[str, Lane]) -> None:
    """The lane table's own rules, checked when this module loads: each row's name is its key, and no two rows read one
    record field, since a record's field names the one row that builds it. A row's further readings (EXTRA_READINGS)
    count as its own fields."""
    fields: dict[str, str] = {}
    for key, row in table.items():
        if row.name != key:
            raise FindingError(f"the lane table's row {lane_text(key)} is named {lane_text(row.name)}")
        for field in (row.field, *(reading.field for reading in EXTRA_READINGS.get(key, ()))):
            if field in fields:
                raise FindingError(f"the lane table's rows {lane_text(fields[field])} and {lane_text(key)} both read record field {field!r}")
            fields[field] = key


check_lanes(LANES)

