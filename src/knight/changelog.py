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
the effect, the kind of call (KINDS: replay, scan, call or canary), lane, tool,
profile, target, scheme and port, and for a replay the finding, its source, the method, the path, the
content type when a body was sent, the body's SHA-256 and length, and the
request's SHA-256. `undo` is a word from a fixed table (UNDO); Knight undoes
nothing itself. A scan that names seeds adds one key, `seeds`, the paths with
their query it opens before its spider, sorted as the argument hash binds them,
so an abandoned seeded scan still says where it went first; a scan
with no seeds writes exactly KEYS, as before seeds existed. The path is the one value a target chose: it is written only
as the slot the argument hash binds, held here to origin form and 1,024
characters, and the change is refused otherwise.

`change_outcome` says whether the request went out. `sent` is true only when
a reply record carries the request's hash, which the replay tool sets once it
has written the request whole; false only when the tool's container never
started; and null otherwise, since a container killed between its write and
its line may have sent, and Knight cannot count which of a scan's requests
landed. A null means: treat the target as changed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Any

from knight import findings
from knight.verify import web

EFFECT = "data_change"
# The kind of each profile that can change data on its target, by (tool, catalog profile). A profile whose catalog row
# carries data_change and that has no row here is refused before it runs (NO_KIND), so none runs unlogged.
KINDS = {
    ("replay", "send"): "replay",
    ("zap", "active"): "scan",
    # A web API scan is a scan: its requests are the definition's, read back from the evidence.
    ("zap", "api"): "scan",
    ("mcp-call", "call"): "call",
    ("mcp-call", "call_token"): "call",
    # canary-plant's plant writes one synthetic document on the target and its remove deletes it: the
    # entry's profile says which, and the call entry's plants and removes fields pair them.
    ("canary-plant", "plant"): "canary",
    ("canary-plant", "remove"): "canary",
}
# How to undo a replayed request, by method. Knight reads no prior value before a send and undoes nothing itself.
UNDO = {"POST": "delete_created", "PUT": "restore_prior", "PATCH": "restore_prior", "DELETE": "restore_from_backup"}
# A scan's or a call's requests are not known one by one: the evidence says what they were.
SEE_EVIDENCE = "see_evidence"
KEYS = ("effect", "kind", "lane", "tool", "profile", "target", "scheme", "port", "finding", "source", "method", "path",
        "content_type", "body_sha256", "body_bytes", "request_sha256", "undo")
OUTCOME_KEYS = ("sent", "status", "replied")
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
METHOD_REFUSED = ("this send's method is not one the change log has an undo word for (POST, PUT, PATCH or DELETE), so "
                  "the call is refused")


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
    if kind != "replay":
        # A seeded scan's seeds, sorted as profile.values sorts them; written only when the call names one, so an
        # unseeded call's entry keeps its bytes.
        seeds = values.get("seeds")
        if kind == "scan" and isinstance(seeds, list) and seeds:
            entry["seeds"] = sorted(str(seed) for seed in seeds)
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
    return entry, None


def pending(entry: dict[str, Any]) -> dict[str, Any]:
    """What the run loop keeps once a call's commit with this change is written, until its record settles the outcome."""
    # The change's own request hash, null for a scan or a call, which outcome compares each reply's with.
    return {"kind": entry["kind"], "started": None, "request_sha256": entry["request_sha256"]}


def outcome(state: dict[str, Any], responses: list[dict[str, Any]] | None) -> dict[str, Any]:
    """The `change_outcome` of a committed call: `state` is pending's, its `started` False once the tool is known never
    to have started; `responses` are the reply records the run kept, or None. Settled once: a settled outcome is kept."""
    if set(state) == set(OUTCOME_KEYS):
        return state
    never = state.get("started") is False
    if state.get("kind") != "replay":
        return {"sent": False if never else None, "status": None, "replied": None}
    replies = [r for r in responses or [] if isinstance(r, dict) and not r.get("control")]
    statuses = [r["status"] for r in replies if type(r.get("status")) is int and 100 <= r["status"] <= 599]
    # Sent only on a reply that carries this change's own request hash; one that names another hash is not its send.
    own = state.get("request_sha256")
    written = isinstance(own, str) and any(r.get("request_sha256") == own for r in replies)
    return {"sent": True if written else (False if never else None), "status": statuses[0] if statuses else None, "replied": bool(statuses)}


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
