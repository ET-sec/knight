"""The change log: what a call that can change data on its target writes in the audit chain, before its tool starts and after.

A call whose bound catalog row carries the never-auto effect `data_change`
(the catalog members its exec_sha256 hashes, binding.projection) writes one
`change` object in its `call_started` entry, the commit the run loop writes
once its guard is up and before its tool starts (commit.py). So a change that
may happen is in the chain before it can happen, and a commit that cannot be
written starts no tool. Its closing `call` entry carries one `change_outcome`.
Every other call writes neither key, and its entries keep their bytes.

`change` holds a fixed set of keys (KEYS), each always present, taken from the
call's hashed members and the request the harness built, never from a reply:
the effect, the kind of call (KINDS: replay, scan, call, canary, seed, workflow or emulate), lane, tool,
profile, target, scheme and port, and for a replay the finding, its source, the method, the path, the
content type when a body was sent, the body's SHA-256 and length, and the
request's SHA-256. `undo` is a word from a fixed table (UNDO); Knight undoes
nothing itself. A scan that names seeds adds one key, `seeds`, the paths with
their query it opens before its spider, sorted as the argument hash binds them,
so an abandoned seeded scan still says where it went first; a scan
with no seeds writes exactly KEYS, as before seeds existed. The parameter
finder's scan adds one key, `page`, the one page it asks hundreds of times, with
its query, as the argument hash binds it. A race call (the
replay tool's race profile) adds one key, `burst`, the count of
copies of its one request it sends together; every other replay writes
exactly KEYS. An emulate change adds two keys: `atomic`, the technique and
guid of the one test it runs, from the slots the harness filled, and
`account`, the id of the test account it runs as, the call's own top-level id.
The path is the one value a target chose: it is written only
as the slot the argument hash binds, held here to origin form and 1,024
characters, and the change is refused otherwise.

`change_outcome` says whether the request went out. `sent` is true only when
a reply record carries the request's hash, which the replay tool sets once it
has written the request whole (for a seeded read, once its line names the
write's status: below); false only when the tool's container never
started; and null otherwise, since a container killed between its write and
its line may have sent, and Knight cannot count which of a scan's requests
landed. A null means: treat the target as changed. A race call's outcome adds
`copies_sent`, the copies whose reply carries the request hash, and
`statuses`, each copy's status in order, since `status` alone names one copy;
a signed-in workflow call's adds WORKFLOW_OUTCOME_KEYS, below; every other outcome holds exactly OUTCOME_KEYS.

A workflow call sends what a page's buttons send, so no request hash can name its changes. Its outcome is counted from
the browser's own record instead: `second_run`, whether a variant's run without the step was made;
`changes_taken`, how many requests that may change state the target answered 2xx or 3xx, a page's own among them; and
`sessions_left`, how many times it signed in, since it never signs out. `sent` and `replied` are true once one such
request was answered; an interim answer (100 to 199) is none, and shows only that the request was sent. A page can keep
a request out of that record, so a count of none never says nothing changed: `sent` is then null, as for a call that
failed and kept no record. `changes_taken` is null too where a request that may change state has no final answer in the
record, or where the call's relay kept the target's answer back (`_kept_back`): a site could take an order and hide it
behind an answer that comes after its page left, or behind one long reply.

A seeded read (the sign-in tool's seed profile) writes
the method PATCH, its object's path, the one member it sets (`member`, its one
key beyond KEYS), the JSON content type, the body's length and restore_prior;
its canary is made after the entry, so no hash. Its outcome takes the write's
status from the tool's line (`sent` and `replied` true once a status came back),
the line the run filed or, for a call that failed on a later read's error
word, the one it parsed and filed nowhere (run.signin_failed).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from typing import Any

from knight import findings, parse, profile, relaycall
from knight.verify import web

EFFECT = "data_change"
# The kind of each profile that can change data on its target, by (tool, catalog profile). A profile whose catalog row
# carries data_change and that has no row here is refused before it runs (NO_KIND), so none runs unlogged.
KINDS = {
    ("replay", "send"): "replay",
    # The race profile resends the send profile's request as a burst of copies: one change, its copies
    # counted in the burst key below.
    ("replay", "race"): "replay",
    ("zap", "active"): "scan",
    # A web API scan is a scan: its requests are the definition's, read back from the evidence.
    ("zap", "api"): "scan",
    # A smugglex scan is a scan too: its payloads are smugglex's, and the evidence holds its report.
    ("smugglex", "scan"): "scan",
    # A Web Cache Vulnerability Scanner scan is one as well: its probes are WCVS's, and the evidence holds
    # its report.
    ("web-cache-vulnerability-scanner", "scan"): "scan",
    # The parameter finder's run is one too: its requests are the word list's, and the evidence
    # holds what it printed.
    ("param-finder", "guess"): "scan",
    # sqlmap's detection runs are scans: their payloads are sqlmap's, and the evidence holds what it printed.
    ("sqlmap", "detect-risk1"): "scan",
    ("sqlmap", "detect-risk2"): "scan",
    ("sqlmap", "detect-risk3"): "scan",
    # ffuf's guessed names are asked for with GET or HEAD, any of which a server may act on: a scan, whose evidence
    # holds what each found name answered.
    ("ffuf", "dir"): "scan",
    ("ffuf", "params"): "scan",
    ("mcp-call", "call"): "call",
    ("mcp-call", "call_token"): "call",
    # canary-plant's plant writes one synthetic document on the target and its remove deletes it: the
    # entry's profile says which, and the call entry's plants and removes fields pair them.
    ("canary-plant", "plant"): "canary",
    ("canary-plant", "remove"): "canary",
    # The sign-in tool's seeded read writes one JSON member of the owner's object
    # with one PATCH before it reads: one change, its canary made inside the container after this entry is written.
    ("signin", "seed"): "seed",
    # invoke-atomic's run runs one Atomic test, then its cleanup, on one emulation host;
    # the change names the test. With no row here every call is refused.
    ("invoke-atomic", "run"): "emulate",
    # The signed-in workflow map runs the operator's typed steps through one flow, whose clicks
    # and fills can place an order or change an account: one change, the steps' count and the fill steps' indexes named,
    # never a fill's value; what each request was, the evidence says.
    ("playwright", "workflow"): "workflow",
    # Its variant runs the same steps twice, the second time less one: one change that names two runs.
    ("playwright", "variant"): "workflow",
}
# How to undo a replayed request, by method. Knight reads no prior value before a send and undoes nothing itself.
UNDO = {"POST": "delete_created", "PUT": "restore_prior", "PATCH": "restore_prior", "DELETE": "restore_from_backup"}
# A scan's or a call's requests are not known one by one: the evidence says what they were.
SEE_EVIDENCE = "see_evidence"
KEYS = ("effect", "kind", "lane", "tool", "profile", "target", "scheme", "port", "finding", "source", "method", "path",
        "content_type", "body_sha256", "body_bytes", "request_sha256", "undo")
OUTCOME_KEYS = ("sent", "status", "replied")
# What a burst's outcome adds (a race change, which carries `burst`): how many copies went out, and each copy's status.
BURST_OUTCOME_KEYS = ("copies_sent", "statuses")
WORKFLOW_OUTCOME_KEYS = ("second_run", "changes_taken", "sessions_left")
NO_KIND = ("this call can change data on its target and Knight has no change log kind for its profile, so it would run "
           "unlogged; the call is refused")
PATH_REFUSED = ("the path this replay would resend is not in origin form within 1024 characters, so its change log "
                "entry cannot name it; the call is refused")
BODY_REFUSED = "the body slot of this replay is not the prefix and standard base64 the harness writes, so the call is refused"
# The replay source the change names: the finding, the tool and profile that recorded it, and the request's hash.
SOURCE_KEYS = ("finding", "tool", "profile", "request_sha256")
NO_SOURCE = "this send names no recorded request for its change log entry to name, so the call is refused"
API_REFUSED = ("this API scan's change log entry cannot name the definition it reads and the words it may send, from "
               "the scope entry the harness named and the call's typed inputs, so the call is refused")
# A web API scan's api key: the scope entry's id, the definition's hash, and the slots and words of the call.
API_SLOT_KEYS = {"kind": "api.kind", "format": "api.format", "base_path": "api.base_path"}
EMULATE_REFUSED = ("this emulate call's change log entry cannot name the test it runs, from the slots the harness filled, "
                   "and the test account it runs as, so the call is refused")
METHOD_REFUSED = ("this send's method is not one the change log has an undo word for (POST, PUT, PATCH or DELETE), so "
                  "the call is refused")
# A race call's copies (profile.BURST_MIN to profile.BURST_MAX), which profile.validate and the tool hold too.
BURST_MIN, BURST_MAX = 2, 10
BURST_REFUSED = "this race call names no count of copies from 2 to 10 for its change log entry, so the call is refused"
# A seeded read's write (the sign-in tool's seed profile): PATCH of the call's object, a JSON body of one member holding
# the canary, 32 hexadecimal characters the tool makes after this entry is written, so the entry names the body's
# length and never its hash. SEED_BODY_FIXED is the body's bytes but the member's name: {"", ":", "", the canary, "}.
SEED_METHOD = "PATCH"
SEED_CONTENT_TYPE = "application/json"
SEED_BODY_FIXED = len('{"":""}') + 32
PAGE_REFUSED = "this parameter finder call names no page its change log entry can hold, so the call is refused"
SEED_REFUSED = ("this seeded read's change log entry cannot name the object it writes and the one member it sets, from "
                "the call's typed inputs, so the call is refused")
WORKFLOW_REFUSED = ("this workflow call's change log entry cannot name its steps from the call's typed steps input, so the "
                    "call is refused")


def effects(bound: dict[str, Any]) -> list[str]:
    """The never-auto effects of the call's bound catalog row: the tool's and its profile's."""
    catalog = bound["catalog"]
    return [*catalog["never_auto"], *catalog["profile_never_auto"]]


def change(call: dict[str, Any], bound: dict[str, Any], slots: dict[str, str], values: dict[str, Any],
           port: int | None) -> tuple[dict[str, Any] | None, str | None]:
    """The call's `change` and None, (None, None) for a call that cannot change data, or (None, why) for one refused."""
    if EFFECT not in effects(bound):
        return None, None
    kind = KINDS.get((str(call["tool"]), str(call.get("profile"))))
    if kind is None:
        return None, NO_KIND
    # A call's scheme is the mcp.scheme slot the harness fills from the signed scope (run.mcp_slots); a replay's and a scan's is the input.
    scheme = slots.get("mcp.scheme") if kind == "call" else values.get("scheme")
    if kind == "canary":
        # The ai lane's own scheme, the one the call's origin names: no ai profile takes a scheme input.
        # Imported here, not at the top, since run imports this module; by the time a call asks, both are loaded.
        from knight import run

        scheme = run.AI_SCHEME
    entry: dict[str, Any] = dict.fromkeys(KEYS)
    entry.update(effect=EFFECT, kind=kind, lane=call["lane"], tool=call["tool"], profile=call.get("profile"), target=call["target"],
                 scheme=scheme if scheme in ("http", "https") else None, port=port, undo=SEE_EVIDENCE)
    if kind == "seed":
        return _seed(entry, values)
    if kind == "workflow":
        return _workflow(entry, values)
    if kind != "replay":
        # A seeded scan's seeds, sorted as profile.values sorts them; written only when the call names one, so an
        # unseeded call's entry keeps its bytes.
        seeds = values.get("seeds")
        if kind == "scan" and isinstance(seeds, list) and seeds:
            entry["seeds"] = sorted(str(seed) for seed in seeds)
        # The parameter finder's page, written for it alone, so every other scan's entry keeps its bytes.
        if (call["tool"], call.get("profile")) == ("param-finder", "guess"):
            page = values.get("page")
            if not isinstance(page, str) or len(page) > profile.OBJECT_PATH_MAX or profile.OBJECT_PATH.fullmatch(page) is None:
                return None, PAGE_REFUSED
            entry["page"] = page
        # A web API scan names what it read and what it may send, written only for zap/api, so every other scan's entry
        # keeps its bytes. The words are the harness's fields, which must agree with the typed inputs the argument hash
        # binds; the kind, format and base path are the slots the harness filled from the same scope entry.
        if (call["tool"], call.get("profile")) == ("zap", "api"):
            api = {"entry": call.get("api_definition"), "definition_sha256": values.get("definition"),
                   **{k: slots.get(slot) for k, slot in API_SLOT_KEYS.items()}, "methods": call.get("api_methods"), "values": call.get("api_values")}
            if (not all(isinstance(v, str) and v for v in api.values()) or api["methods"] != values.get("methods")
                    or api["values"] != values.get("values")):
                return None, API_REFUSED
            entry["api"] = api
        if kind == "emulate":
            atomic = {"technique": slots.get("atomic.technique"), "guid": slots.get("atomic.guid")}
            account = call.get("account")
            if not all(isinstance(v, str) and v for v in (*atomic.values(), account)):
                return None, EMULATE_REFUSED
            entry["atomic"] = atomic
            entry["account"] = account
        return entry, None
    path = slots.get("replay.path")
    if not isinstance(path, str) or len(path) > web.MAX_PATH or web.ORIGIN_FORM.fullmatch(path) is None:
        return None, PATH_REFUSED
    encoded = slots.get("replay.body_encoded", "")
    if not encoded.startswith(findings.REPLAY_BODY_PREFIX):
        return None, BODY_REFUSED
    try:
        body = base64.b64decode(encoded[len(findings.REPLAY_BODY_PREFIX):], validate=True)
    except (binascii.Error, ValueError):
        return None, BODY_REFUSED
    # The replay request ran first and held both, so neither refusal is reached today; each is a fixed refusal with
    # its record, never a raised error, so a later caller that skips it still cannot run unlogged.
    replay_of = call.get("replay_of")
    if not isinstance(replay_of, dict) or not all(isinstance(replay_of.get(k), str) for k in SOURCE_KEYS):
        return None, NO_SOURCE
    method = slots.get("replay.method")
    if method not in UNDO:
        return None, METHOD_REFUSED
    entry.update(finding=replay_of["finding"], source={"tool": replay_of["tool"], "profile": replay_of["profile"]}, method=method, path=path,
                 content_type=values.get("content_type") if body else None, body_sha256=hashlib.sha256(body).hexdigest(), body_bytes=len(body),
                 request_sha256=replay_of["request_sha256"], undo=UNDO[method])
    # A race call's copies, the sends input the argument hash binds, written only for replay/race, so a send call's
    # entry keeps its bytes, as an unseeded scan's does. Every copy that landed is one change to undo.
    if (call["tool"], call.get("profile")) == ("replay", "race"):
        copies = values.get("sends")
        if type(copies) is not int or not BURST_MIN <= copies <= BURST_MAX:
            return None, BURST_REFUSED
        entry["burst"] = copies
    return entry, None


def _seed(entry: dict[str, Any], values: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """A seeded read's change: the method, the object's path and
    the one member the write sets, from the call's typed inputs, the body's content type and its length, which the
    member's name fixes since the canary is always 32 characters, and the undo word of a PATCH. The canary is made
    inside the container after this entry is written, so it holds no body hash and no request hash; the member is
    written only for this kind, so every other entry keeps its bytes. The object is not read back or restored."""
    path, member = values.get("object"), values.get("seed_field")
    if (not isinstance(path, str) or len(path) > web.MAX_PATH or web.ORIGIN_FORM.fullmatch(path) is None
            or not isinstance(member, str) or profile.SEED_FIELD.fullmatch(member) is None):
        return None, SEED_REFUSED
    entry.update(method=SEED_METHOD, path=path, content_type=SEED_CONTENT_TYPE, body_bytes=SEED_BODY_FIXED + len(member),
                 undo=UNDO[SEED_METHOD])
    entry["member"] = member
    return entry, None


def _workflow(entry: dict[str, Any], values: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """A signed-in workflow map's change: `workflow`, its one key beyond KEYS, holds the count of the call's typed steps, the index from 1 of each fill step, from the steps input the
    argument hash binds, and the most runs of them the call makes: 1, or 2 for a variant, whose second may not be sent. A fill's value is the operator's own text, signed into that hash, and is never written
    here; the requests the steps made are the evidence's. Written only for this kind, so every other entry keeps its
    bytes. The steps are read from the one word the call's checked values hold (profile.steps_word), the very text the
    argument hash binds, and never from the call's own list."""
    word = values.get("steps")
    try:
        steps = json.loads(word) if isinstance(word, str) else None
    except ValueError:
        steps = None
    if not isinstance(steps, list) or profile.steps_refusal(steps, True) is not None:
        return None, WORKFLOW_REFUSED
    entry["workflow"] = {"steps": len(steps), "fills": [n for n, step in enumerate(steps, 1) if step.get("type") == "fill"],
                         "runs": 2 if entry["profile"] == "variant" else 1}
    return entry, None


def pending(entry: dict[str, Any]) -> dict[str, Any]:
    """What the run loop keeps once a call's commit with this change is written, until its record settles the outcome."""
    # The change's own request hash, null for a scan or a call, which outcome compares each reply's with. A race
    # change's count of copies is kept too, so its outcome is the burst's and every other state keeps its keys.
    return {"kind": entry["kind"], "started": None, "request_sha256": entry["request_sha256"],
            **({"burst": entry["burst"]} if "burst" in entry else {})}


def _status(reply: dict[str, Any]) -> int | None:
    """A reply record's status when it is an HTTP status, else None."""
    status = reply.get("status")
    return status if type(status) is int and 100 <= status <= 599 else None


def _final(row: dict[str, Any]) -> int | None:
    """A request row's status when the target's final answer gave it, else None: 100 to 199 is an interim answer, which says
    nothing of what the target did."""
    status = _status(row)
    return status if status is not None and status >= 200 else None


# The relay's words, beside a cut at Knight's own cap on bytes, for a request that may have reached the target though the browser holds the
# relay's own answer to it: the target broke the connection or never answered, or framed its reply two ways.
KEPT_BACK = ("upstream_failed", "target_framing_ambiguous")


def _kept_back(rows: list[dict[str, Any]], refused: Any) -> bool:
    """Whether the target may have taken a change that `rows` do not show. True once the relay, by its own count of what it
    `refused`, cut any reply at Knight's own cap; for a request that may change state, and that the browser did not stop, with
    no final answer, whatever the relay says, since an answer that comes after the page left leaves it no word; and for
    one that holds the relay's own answer beside a KEPT_BACK word. A request the relay refused or never sent, whose answer is
    the relay's own with no such word, changed nothing."""
    if relaycall.over(refused).cut:
        return True
    words = refused if isinstance(refused, dict) else {}
    kept = any(type(words.get(word)) is int and words[word] > 0 for word in KEPT_BACK)
    changing = [r for r in rows if r.get("kind") == "request" and r.get("blocked") is not True
                and str(r.get("method")).upper() not in parse.SAFE_METHODS]
    return any(_final(r) is None or (kept and r.get("relay_answer") is True) for r in changing)


def _workflow_outcome(never: bool, rows: list[dict[str, Any]] | None, refused: Any) -> dict[str, Any]:
    """A signed-in workflow call's outcome from its record's rows (parse.workflow_v1 or workflow_variant_v1), None when it kept
    none, and from its relay's `refused` table (_kept_back)."""
    if rows is None:
        return {"sent": False if never else None, "status": None, "replied": None, "second_run": False if never else None,
                "changes_taken": 0 if never else None, "sessions_left": 0 if never else None}
    changing = [r for r in rows if r.get("kind") == "request" and r.get("state_changing") is True]
    answered = [status for status in map(_final, changing) if status is not None]
    second = any(r.get("run") == "skipped" for r in rows)
    sent = any(_status(r) is not None for r in changing)
    return {"sent": True if sent else None, "status": None, "replied": True if answered else None, "second_run": second,
            "changes_taken": None if _kept_back(rows, refused) else sum(200 <= status <= 399 for status in answered), "sessions_left": 1 + second}


def outcome(state: dict[str, Any], responses: list[dict[str, Any]] | None, seeds: list[dict[str, Any]] | None = None,
            workflow: list[dict[str, Any]] | None = None, refused: Any = None) -> dict[str, Any]:
    """The `change_outcome` of a committed call: `state` is pending's, its `started` False once the tool is known never
    to have started; `responses` are the reply records the run kept, or None, and `seeds` a seeded read's record (the
    run's swaps, or the parsed line of a seed call that failed: run.signin_failed), or None, and `workflow` a signed-in
    workflow call's rows, or None, with `refused`, what the call's relay counts it refused. Settled once: a settled
    outcome is kept.

    A burst's outcome (a state that carries `burst`) adds BURST_OUTCOME_KEYS, since `status` is one copy's and each copy
    that landed is one change to undo: `copies_sent`, the replies that carry the change's own request hash, and
    `statuses`, each copy's status in order, None for a copy with none. With no record both are null unless the tool
    never started (0 and an empty list): Knight cannot say how many went out. Every other outcome keeps its keys."""
    if set(state) in (set(OUTCOME_KEYS), {*OUTCOME_KEYS, *BURST_OUTCOME_KEYS}, {*OUTCOME_KEYS, *WORKFLOW_OUTCOME_KEYS}):
        return state
    never = state.get("started") is False
    if state.get("kind") == "seed":
        # A seeded read's write carries no request hash a reply could name:
        # its status is the one the tool printed for the write, which it reads only once the write went out whole.
        # No record, or none with a status, says nothing, so the target is to be treated as changed.
        written = next((r.get("seed_status") for r in seeds or [] if isinstance(r, dict)), None)
        status = written if type(written) is int and 100 <= written <= 599 else None
        answered = True if status is not None else (False if never else None)
        return {"sent": answered, "status": status, "replied": answered}
    if state.get("kind") == "workflow":
        return _workflow_outcome(never, workflow, refused)
    if state.get("kind") != "replay":
        return {"sent": False if never else None, "status": None, "replied": None}
    replies = [r for r in responses or [] if isinstance(r, dict) and not r.get("control")]
    statuses = [status for status in map(_status, replies) if status is not None]
    # Sent only on a reply that carries this change's own request hash; one that names another hash is not its send.
    own = state.get("request_sha256")
    carrying = [r for r in replies if isinstance(own, str) and r.get("request_sha256") == own]
    settled: dict[str, Any] = {"sent": True if carrying else (False if never else None), "status": statuses[0] if statuses else None,
                               "replied": bool(statuses)}
    if "burst" not in state:
        return settled
    if responses is None:
        return {**settled, "copies_sent": 0 if never else None, "statuses": [] if never else None}
    return {**settled, "copies_sent": len(carrying), "statuses": [_status(r) for r in replies]}


def entries(chain: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each change in the chain with its outcome, paired by the call entry's `start_entry` as audit.open_starts pairs
    them; a call that never closed shows its change with no call entry and no outcome."""
    found: dict[int, dict[str, Any]] = {}
    for e in chain:
        data = e.get("data")
        if not isinstance(data, dict) or type(e.get("seq")) is not int:
            continue
        if e.get("kind") == "call_started" and isinstance(data.get("change"), dict):
            found[e["seq"]] = {"start_entry": e["seq"], "change": data["change"], "call_entry": None, "outcome": None}
        elif e.get("kind") == "call" and type(data.get("start_entry")) is int and data["start_entry"] in found:
            # A closing entry with no outcome (reconcile's abandoned close) is paired too, with no outcome: treat it as changed.
            outcome = data.get("change_outcome")
            found[data["start_entry"]].update(call_entry=e["seq"], outcome=outcome if isinstance(outcome, dict) else None)
    return list(found.values())
