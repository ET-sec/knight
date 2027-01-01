"""The osint lane: one passive lookup about one subject the signed scope lists (decision 0018).

A call names a source (a catalog id such as `crtsh`), a subject kind and a
subject. It never names a target, and nothing it finds becomes one. The run
for one call, failing closed at every step:

1. Check the call's shape and pick the destination: the source's endpoint,
   chosen from the catalog (crt.sh), from the bundled IANA bootstrap files
   (the registry for an RDAP lookup) or from `config/knight.toml` (the first
   DNS over HTTPS resolver the catalog lists, for mail posture). A domain that
   is a public suffix is refused here, and so is a source this run already
   stopped after a 403 or 429. Before any of that, a run id the verified
   audit chain names in a pause no signed acknowledgement answers is
   refused, as the run loop refuses it (decision 0016).
2. Ask the gate with the destination's name, resolve the name, and ask again
   with the address. The gate checks the subject against the scope's
   `osint` block and the destination against the catalog, separately. A run
   paused or a lane stopped is asked about after the first gate check, before
   the name is resolved. A source whose profile names a broker map (censys, shodan)
   needs a key the audit chain names, in a key file whose clear id is that
   one, and a broker host that is the destination the gate passed; a lookup
   without that key is refused `tool_key_missing`, class `operator`, with
   nothing sent. Its key id has a budget across calls (the broker map's
   `budget`): the requests the chain says its brokers forwarded in the last
   `per_days` days, each call counted once and a call whose report was lost,
   or whose start no query settles, at the whole cap, plus this lookup's cap
   must fit it, or the lookup is refused `key_budget_spent`, class
   `operator`, with nothing sent (key_budget_used); it is read again under
   the source's lock. Its key has a max age, 90 days or the scope's
   `osint.key_max_age_days`, counted from the chain's `tool_key` entry that
   added it: an older key is refused `key_too_old`, class `operator`, with
   nothing sent, before the source's lock (key_age_refusal). The event log
   gets a notice for a key opened, each broker refusal code, a lost broker
   report and a spent budget, naming the source and the key id alone.
   Then make the fetcher's images ready, the guard's and,
   for a brokered lookup, the broker's, and ask the
   Docker daemon that will run it who it is, as run.execute does: a daemon
   that does not answer fails the lookup, every query recorded after that
   names the daemon, and an exploit or capture class source on a rootful
   daemon is refused (decision 0007, with no override; every source is recon
   today, so this refuses nothing yet).
3. Wait out the source's catalog rate, counted from the last query to it that
   the audit chain holds, and ask about a run or lane stop again, so a stop
   that came during the wait sends nothing. Record the lookup's start in the
   audit chain (`call_started`), the lookup's commit: its call id, minted
   when the lookup began and leased (reconcile.lease) until it returns, its
   daemon, the address its guard opens, and its hard deadline, the
   profile's timeout plus commit.TOOL_GRACE_SECONDS from now, never past the
   window end. A halt finds that daemon even if this process dies, and
   knight reconcile settles the start once the lease is free: a start no
   query names gets an `abandoned` query, which takes no further one. Every
   query after the start names it and every query of the lookup names its
   call id. This lane takes no claim, no spend and no address slot; its
   slot is the source's lock. Then start an egress guard open to that one
   address on TCP port 443 only and run Knight's fetcher (containers/osint/fetch.py)
   inside it, the same hardened container every tool gets, both named and
   labelled with the call (guard.call_labels); the guard drops all traffic
   and exits commit.GUARD_GRACE_SECONDS after the hard deadline. A halt, a
   run stop or a lane stop is asked about just before the guard starts and
   again once it is up. A brokered lookup's start also names its key id. Only
   after the start is its key opened (records.open_tool_key) and handed to
   the call's broker (broker.py), which starts in the guard's network after
   the guard and before the fetcher, takes the key on its standard input
   alone, and adds it to each request it forwards, at most the profile's
   `max_requests` and no sooner than the source's catalog interval after the
   one before; the fetcher asks the broker on loopback and never holds the
   key.
4. Record every query in the audit chain: source, subject, time, bytes sent
   and received and the SHA-256 of the reply, and refused, skipped and failed
   ones too. A brokered lookup's queries name its key id, and those written
   once the run returns the broker's counts (`broker_requests`,
   `broker_refused`), also when the run ended in a run error once the
   report was read, or `broker_report: lost` when it was not read whole. A
   403 or 429 stops the source for the rest of the run. A halt or a lane stop while the fetch
   runs kills the fetcher: its queries are
   recorded, the call reads as halted, and nothing it found is kept. A run
   stop lets a fetch already under way finish. The fetcher's timeout is cut
   to the seconds left before its hard deadline, measured once its guard is
   up. When that deadline is the engagement window's end, a fetch whose
   guard comes up after it never starts and one killed there reads as
   halted with the cause `window_closed`; an earlier deadline cuts the fetch
   as its own timeout would (failed), and one passed before the fetch
   started refuses it as `infra_transient`.
5. Parse each reply with the source's parser (osint_parse.py), which turns
   person-identifying fields into keyed tokens or drops them before anything
   is written. A raw reply is kept only when the scope sets `keep_raw`, and
   then sealed to the engagement's public key under a keyed name. The parse
   runs in a forked child under a CPU and a memory limit, with a deadline
   (_bounded_facts); one that runs past them is refused `infra_fatal`, with
   fixed words, and no run credential counts it.
6. Write the facts as a record the audit chain vouches for. `knight osint
   list` reads only such records. Names and address ranges are candidates.

Facts records are sealed to the engagement's key (records.py), and the
lookup reads the writer card for it before its start (keystore.ensure); a
lookup that cannot have one is refused `infra_fatal`. The token key that
keys person tokens comes from the same writer card; no key file sits beside
the data. Facts records and raw replies live under the engagement's folder,
`records.osint_dir`. `knight engagement close` destroys the engagement's
keys and purges that folder (close.py).

A source whose profile names a broker map takes one application programming
interface (API) key per engagement, which `knight osint key add` keeps sealed
in the engagement's `toolkeys/` folder (records.write_tool_key; `add_key`,
`remove_key`). The audit chain's `tool_key` entries name the source and the
key id, never the key, and `stored_keys` reads the key ids from them alone.
A lookup reads the key only after its start entry, and only the call's
broker is handed it.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import gc
import hashlib
import hmac
import ipaddress
import json
import os
import re
import resource
import secrets
import selectors
import signal
import socket
import subprocess
import threading
import time
import urllib.parse
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

import dns.rdata

from knight import anchor, audit, authorize, binding, buckets, commit, container, credential, daemons, dnsnames, egress, eventlog, failure, gate, guard, images, keystore, loot, observe, osint_parse, parse, parsers, paths, profile, reconcile, run, services, supply, tools
# Imported under other names: `records` below is this module's own public reader, and `broker` a profile's map.
from knight import broker as brokers
from knight import records as record_store

# dnspython imports the class of each DNS record type from disk the first time a reply carries one
# (dns.rdata.get_rdata_class), and the mail posture parse reads every record of every reply in the forked child of
# _bounded_facts, which opens no file and takes no import lock. So every class dnspython has is loaded here, before any
# fork, and a type it has none for reads as generic data at once, as it did before after a failed import.
dns.rdata.load_all_types(disable_dynamic_load=True)  # type: ignore[no-untyped-call]

LANE = "osint"
# Every lookup is one attempt at its call: a redirect hop is a call of its own, with its own id.
ATTEMPT = 1
# The one TCP port the fetcher connects to (containers/osint/fetch.py, Pinned) and so the only one the egress guard opens. Every
# source is HTTPS today; a source on another port would need the fetcher to dial it and a note on decision 0018.
EGRESS_PORT = 443
KINDS = ("domain", "hostname", "organization", "asn", "ip_range", "code_org", "cloud_account", "bucket")
STOP_STATUSES = (403, 429)


def answers_of(stops: tuple[int, ...]) -> tuple[int, ...]:
    """The statuses that answer a question of a call these ones stop. Where a 403 stops nothing it says that something is
    closed, and a 404 that it is not there, which is what such a call asks."""
    return (200,) if 403 in stops else (200, 403, 404)


REDIRECTS = (301, 302, 303, 307, 308)
# Sources that look up one address and take no range (GA-297): their broker's path holds one address as written.
ONE_ADDRESS_SOURCES = ("censys", "shodan")
ONE_ADDRESS = "this source looks up one address, written with no prefix length, so a subject of a range is refused"
# Sources whose host lookup takes an IPv4 address alone: Shodan documents no IPv6 subject for it, so one is refused
# before the gate with this fixed text until it does.
IPV4_ONLY_SOURCES = ("shodan",)
IPV4_ONLY = "this source looks up one IPv4 address, so an IPv6 subject is refused"
# A status a source answers that its own reference says is the operator's account setup, never the subject's doing:
# the lookup fails class operator with this fixed text, which a run credential never counts, and the reply's own
# text is never copied. A 403 or 429 among them still stops the source for the run (STOP_STATUSES).
# Censys lists 422 Missing Organization ID without saying when it fires; a Free account's token needs no id.
# Shodan documents no code for a bad key or a plan refusal, so 401 and 403 are taken as those; it names 404 only for
# an invalid address, which Knight never sends, so a 404 is a record Shodan does not hold.
SETUP_STATUSES: dict[str, dict[int, str]] = {
    "censys": {422: "censys answered HTTP 422, which its reference lists as 422 Missing Organization ID: the operator's Censys account setup, never the address asked about"},
    "shodan": {
        401: "shodan answered HTTP 401: the operator's Shodan key was not accepted, never the address asked about",
        403: "shodan answered HTTP 403: the operator's Shodan plan does not allow the host lookup, never the address asked about",
        404: "shodan answered HTTP 404: Shodan holds no record of the address, and the text of its reply is dropped",
    },
}
# Sources whose 429 and 5xx answers are the source's own load: the lookup fails class infra_transient, which a run
# credential never counts.
TRANSIENT_SOURCES = ("shodan",)
# Fields a call may carry. The destination and its address are the harness's to fill.
CALL_FIELDS = {"engagement", "run_id", "lane", "tool", "subject_kind", "subject"}
# The one field more a lookup by a program of another maker carries: the outside service it asks, a row of the program's own
# entry in the catalog. The gate refuses a program's lookup without it, and one of Knight's own with it.
SERVICE = "service"
MAX_SUBJECT = 253
MAX_LINES = 64
MAX_QUESTION = 300
# The source endpoint's name lookup through the system resolver: one query for IPv4 and, only when that finds none,
# one for IPv6, each cut off after LOOKUP_QUERY_SECONDS and both together after LOOKUP_SECONDS.
LOOKUP_QUERY_SECONDS = 5.0
LOOKUP_SECONDS = 10.0
# A lookup waits for its source's lock at most the source's rate wait plus this.
SOURCE_LOCK_SLACK_SECONDS = 30.0
ENVELOPE_INT_FIELDS = ("request_bytes", "response_bytes")
QUERY, FACTS, STOPPED = "osint_query", record_store.OSINT_FACTS, "osint_source_stopped"
# The reason of a lookup whose parser returned facts its declaration does not allow (parsers.check_facts). It is fixed
# text: the field error can quote what the parser wrote, which came from the reply.
FACTS_REFUSED = "the parser returned facts its declared fields do not allow, a fault in Knight, so no record is kept"
# The bound on one open source intelligence (OSINT) parse. parsers.facts reads
# bytes a third party sent, so it runs in a forked child under a CPU and an address space limit, and the parent waits
# for its answer at most OSINT_PARSE_WALL_SECONDS (_bounded_facts). Measured on the Linux build host, 2026-11-09, for 16 MiB (mebibyte)
# replies, the most parse.MAX_INPUT lets through, in the shapes that cost the most (empty JSON objects or lists, many
# certificates, many names): 1.0 to 3.1 seconds of CPU on a loaded machine, and an address space that grew by at most
# 480 MiB, with a peak resident set of 527 MiB. With 256 MiB of headroom the empty-object replies ran out of memory;
# 512 MiB was enough.
# The limits are these constants alone: nothing in a reply or a scope widens or removes them.
# CPU seconds the child may spend: past them its own CPU timer ends it (SIGPROF), and the system's CPU limit signals it
# to stop, and sends SIGKILL one second later.
OSINT_PARSE_CPU_SECONDS = 10
# Address space the child may add to what it holds at the fork, which is the parent's own and grows with its threads.
# What it holds is read from /proc/self/statm; where that cannot be read, as on macOS, which has none, the child sets
# no address space limit, and the CPU limit and the deadlines bound the parse alone.
OSINT_PARSE_AS_BYTES = 1024 * 1024 * 1024
# Seconds the parent waits for the child's answer before it kills it, for a child that blocks and so spends no CPU.
OSINT_PARSE_WALL_SECONDS = 30.0
# Seconds past OSINT_PARSE_WALL_SECONDS at which the child's own timer ends it (SIGALRM, with the system's default
# action), so a child that blocks ends even when its parent died, or was stopped, before it could kill it.
OSINT_PARSE_CHILD_SLACK_SECONDS = 1.0
# The reason of a lookup whose parse ran past its bound, or whose child died before it answered or answered in a shape
# the parent does not read. It is fixed text, so nothing of the reply reaches the result or the chain.
PARSE_BOUND = "the osint parse ran past its CPU, memory or time limit, or its child ended without a whole, well-formed answer, a limit of Knight's, so no record is kept"
# The reason code beside PARSE_BOUND, which says which bound fired: the CPU limit or a deadline, the address space
# limit, a limit the child could not set, or an answer the parent could not read whole and well formed. A reply can
# cost more than the bound, so only BOUND_UNSET is Knight's alone.
BOUND_CPU_OR_TIME, BOUND_MEMORY, BOUND_UNSET, BOUND_SHORT_ANSWER = "cpu_or_time", "memory", "unset", "short_answer"
# The signals that end a child which ran past its CPU or its time: the CPU limit's SIGXCPU, and its SIGKILL a second
# later, the child's own CPU timer (SIGPROF) and its own deadline (SIGALRM). A SIGKILL this process did not send, such
# as the kernel's out-of-memory killer's, is coded BOUND_CPU_OR_TIME too.
LIMIT_SIGNALS = (signal.SIGXCPU, signal.SIGKILL, signal.SIGPROF, signal.SIGALRM)
# The bytes that open the child's one answer: the length of the JSON that follows, big-endian.
FRAME_HEADER = 8
# The most JSON the parent reads as the child's answer, which is the facts and the redactor's state. The parent reads it
# outside the bound, so it is held to a few MiB. The facts are checked in the child (parsers.check_facts: at most
# parsers.MAX_FACTS, each field at its declared cap) and so is the redactor (osint_parse.MAX_TOKENS and
# MAX_CATEGORIES, at most about 3.2 megabytes when full); the largest answer measured, 2026-11-09, was 1.2 megabytes,
# for a 16 MiB crt.sh reply that filled all 1,000 person tokens. A longer answer is refused before the parent reads it.
OSINT_PARSE_ANSWER_BYTES = 8 * 1024 * 1024
# The most the parent reads from the pipe at once.
PIPE_CHUNK = 1 << 16
# The most descriptors the child closes: up to the open file limit, never past this, and up to this when the system
# names no limit. Where the system has no call that closes a range at once, as on macOS, each number is closed in turn,
# about 0.1 s for 2^20 of them, so a much larger limit would spend the child's deadline. A descriptor numbered at or
# above this cap stays open in the child.
MAX_FD = 1 << 20
# The codes of a question the fetcher failed or skipped in its own words. The audit chain outlives the shred of the
# engagement's evidence, so the query keeps the question, the HTTP status, a fixed reason and the code
# (`reason_code`); the fetcher's text is sealed under the engagement's key and the query names its hash (`detail_sha256`).
FETCH_ERROR, FETCH_SKIPPED = "fetch_error", "fetch_skipped"
# A lookup that raised out of its lane (dispatch.py `raised`): the chain keeps fixed words and the exception's type
# name, and the text, which can quote what a source wrote, is sealed for the key holder (record_refusal, _keep_raised)
# under the code a raised tool call writes (run.LANE_RAISED), so `knight osint queries --detail` reads it.
LANE_RAISED = run.LANE_RAISED
# The most bytes of a raised lookup's sealed text object, serialized: a longer text keeps its first part, marked `cut`
# with the whole text's length. One object per raised lookup, so a batch of N raised lookups seals at most N times
# this. The one place the bound is set: the owner's yes is needed on its value.
RAISED_TEXT_CAP = 64 * 1024
# The most distinct secrets one raised lookup's text may move to the loot store (loot.detect). A text the source wrote
# could hold thousands, each a sealed loot file, so past this the text is not kept and nothing goes to loot.
RAISED_SECRETS_CAP = 16
# Why a raised lookup's text was not kept, the query's `detail_unkept`, beside `detail_kept: false`; a closed set:
# the verified scope names another engagement (no key is read for it), the engagement is closed, it has no writer
# card, its text held more secrets than RAISED_SECRETS_CAP, or a loot or evidence write failed. `closed` is _keep_raised's
# answer alone and never reaches a written entry: a closed engagement's chain takes no entry, on its closed marker alone
# too (audit.not_closed), so the query that would carry it is refused.
UNKEPT_SCOPE, UNKEPT_CLOSED, UNKEPT_NO_KEY, UNKEPT_SECRETS, UNKEPT_WRITE = "scope", "closed", "no_key", "too_many_secrets", "not_written"
# The field cap loot.scrub cuts the scrubbed text to: none it can reach, since _within_cap cuts it to RAISED_TEXT_CAP.
SCRUB_UNCUT = 1 << 62
UNKEPT = frozenset({UNKEPT_SCOPE, UNKEPT_CLOSED, UNKEPT_NO_KEY, UNKEPT_SECRETS, UNKEPT_WRITE})
# The code of a brokered lookup refused because the engagement keeps no key for its source that the chain names.
TOOL_KEY_MISSING = "tool_key_missing"
# The code of a brokered lookup refused because its key id's budget across calls (the broker map's `budget`) is spent.
KEY_BUDGET_SPENT = "key_budget_spent"
# The code of a brokered lookup refused because its key is as old as its max age, or older: KEY_MAX_AGE_DAYS, or the
# scope's osint.key_max_age_days, from the chain's tool_key entry that added it. knight doctor warns from
# KEY_WARN_DAYS, or two thirds of a lower max (key_warn_days).
KEY_TOO_OLD = "key_too_old"
KEY_MAX_AGE_DAYS = 90
KEY_WARN_DAYS = 60
# What a brokered lookup's queries say in `broker_report` when the broker's report was incomplete; its counts are null.
BROKER_REPORT_LOST = "lost"
# The class of path each of the broker's refusal codes (broker.REFUSAL_CODES) means, for the event log's
# broker_refused (events.PATH_CLASSES): a line it could not read, a request after its call ended, one to another
# target, one by a method it never checked a path for, one to a path off the profile's list, and one to a listed path
# refused for its body, the request cap or the upstream.
PATH_CLASS = {
    "malformed": "unread",
    "call_ended": "unknown",
    "target": "not_a_path",
    "method": "unchecked",
    "path": "off_list",
    "body": "listed",
    "rate_cap": "listed",
    "upstream": "listed",
}
# The gate's hostname() rule, so a subject the gate could never match is refused before anything is recorded.
HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
ASN = re.compile(r"AS[0-9]{1,10}")


class OsintError(Exception):
    """The call cannot be run or read, for the reason given."""


class SubjectError(OsintError):
    """The lookup's subject is one no question of a program can hold, whatever service it goes to."""


@dataclass
class Result:
    status: str  # "done", "refused", "failed" or "halted"
    call: dict[str, Any]
    reasons: list[str] = field(default_factory=list)
    queries: int = 0
    facts: int = 0
    candidates: int = 0
    people: int = 0
    record: Path | None = None
    stopped: int | None = None
    # The three below are run.Result's, set the same way, so the batch dispatcher reads a lookup as it reads a call.
    # Set only from the gate's stop_lane value: this lookup reached a flagged decoy.
    stop_lane: bool = False
    # Set only when the policy gate itself refused the lookup; a withheld subject, a stop and a fetch error leave it unset.
    gate_refused: bool = False
    # The gate said the refusal is one the whole run shares (scope, halt, window).
    run_wide: bool = False
    # Refused before the gate because the signed scope does not list the subject; it counts toward the injection pause
    # as a gate refusal does (decision 0016).
    withheld: bool = False
    # Why the lookup did not run or did not finish (failure.py), as run.Result carries it; written into its query entry.
    failure_class: str | None = None
    # Set only when the caller's `held` callback said stop before the lookup's start entry (execute), as run.Result's:
    # nothing recorded the lookup, and the dispatcher hands it back to the caller not run.
    held_back: bool = False
    # A fixed code for why the lookup failed, as run.Result's: set only for a parse the bound refused, to which bound
    # fired (BOUND_CPU_OR_TIME, BOUND_MEMORY, BOUND_UNSET or BOUND_SHORT_ANSWER).
    reason_code: str | None = None
    # As run.Result's: the gate's no_answer on a decoy refusal made without the policy's answer, for the operator's
    # terminal and knight ci alone (gate.down). Never put in the reasons.
    gate_no_answer: str | None = None


# --- where things live ----------------------------------------------------------


def engagement_dir(engagement: str) -> Path:
    """The engagement's OSINT folder (records.osint_dir), made owner-only on first use."""
    try:
        return paths.private_dir(record_store.osint_dir(engagement))
    except record_store.RecordError as exc:
        raise OsintError(str(exc)) from exc


def token_key(engagement: str) -> bytes:
    """The key person tokens are made under: the engagement's writer card holds it (keystore.WriterCard.token_key)."""
    try:
        return keystore.ensured(engagement).token_key
    except keystore.KeystoreError as exc:
        raise OsintError(str(exc)) from exc


def keep_raw(engagement: str, digest: str, data: bytes) -> str:
    """Store one raw reply sealed to the engagement's public key; returns the file name.

    records.keep_sealed seals and writes it without reading it back, and keeps a reply already kept as it was.
    """
    try:
        return record_store.keep_sealed(engagement, digest, data).name
    except record_store.RecordError as exc:
        raise OsintError(str(exc)) from exc


def read_raw(engagement: str, digest: str) -> bytes:
    """A kept raw reply, opened with the engagement's private key and checked against its hash. Only a SHA-256 names one."""
    try:
        return record_store.open(engagement).sealed(digest)
    except record_store.RecordError as exc:
        raise OsintError(str(exc)) from exc


# --- the source and its destination ---------------------------------------------


def source(tool: str) -> dict[str, Any]:
    """The catalog's osint map for a source, or OsintError when the tool is not an osint source."""
    entry = tools.catalog().get(tool)
    if not isinstance(entry, dict) or entry.get("lanes") != [LANE] or not isinstance(entry.get("osint"), dict):
        raise OsintError(f"{tool!r} is not an osint source in the catalog")
    if "program" in entry["osint"]:
        raise OsintError(f"{tool!r} is a program of another maker, whose lookup names the one service it asks")
    return entry["osint"]


# The reasons of a program's lookup that is refused before the gate is asked. Fixed text: the service is the caller's word.
NO_QUESTION = "a program's question holds a plain domain alone, in lower case letters, digits and hyphens and two labels or more, or a bucket as the scope lists one"
ANOTHER_STORE = "a storage bucket is asked of the service its entry begins with, and of no other"
NO_BUCKETS_PATH = "a bucket of that name would stand where Google's host has another interface, so its answer would say nothing of the bucket"
NO_SERVICE = "the call names no program of the catalog with a sound row for the service it names"
KEY_WANTED = "the service answers only with a key, and this version hands a program none, so nothing was asked"


def asked_row(call: dict[str, Any]) -> dict[str, Any]:
    """The catalog's map of who a lookup asks: for one of Knight's own its source's (source), and for a program of another
    maker the row of the one service the call names, in the same shape, with `program` true.

    A program's map holds the service's one host as `endpoints`, its rate and its port, the `scheme` the row says, the
    program's own `word` for the service, whether it wants a `key`, and the `questions` the program may ask it about the
    subject. A service no scope may list has no questions: the gate refuses it, and _door makes no proxy without one.
    OsintError for a program or a service the catalog does not hold, a row out of form, and a service with several hosts,
    since a call's guard opens one."""
    if SERVICE not in call:
        return source(call["tool"])
    known = tools.catalog()
    lane = services.programs(known).get(call["tool"])
    if lane is None:
        # One of Knight's own that names a service: the gate refuses it in its own words.
        return source(call["tool"])
    rows, asks = lane.get("services"), lane.get("asks")
    row = rows.get(call[SERVICE]) if isinstance(rows, dict) else None
    word = asks.get(call[SERVICE]) if isinstance(asks, dict) else None
    if not isinstance(row, dict) or not isinstance(word, str) or services.services_unsound(row) or len(row["hosts"]) != 1:
        raise OsintError(NO_SERVICE)
    try:
        questions = services.questions(call["tool"], call[SERVICE], call["subject"], known=known) if row["listed"] == services.MAY else ()
    except services.ServiceError as exc:
        if (bucket := services.bucket_of(call["subject"])) is not None:
            raise SubjectError(ANOTHER_STORE if bucket[0] != call[SERVICE] else NO_BUCKETS_PATH) from exc
        if services.HOST.fullmatch(call["subject"]) is None:
            raise SubjectError(NO_QUESTION) from exc
        raise OsintError(NO_SERVICE) from exc
    return {"program": True, "endpoints": row["hosts"], "rate": row["rate"], "egress_port": row["port"], "scheme": "http" if row["clear_text"] else "https",
            "word": word, "key": row["key"], "questions": questions, "subject_kinds": lane.get("subject_kinds") or [],
            "stops": tuple(row.get("stops", STOP_STATUSES)), "counts": word if call["tool"] in COUNTS_ERRORS else None}


def interval_seconds(src: dict[str, Any]) -> float:
    rate = src.get("rate") or {}
    requests, per = rate.get("requests"), rate.get("per_seconds")
    if type(requests) is not int or type(per) is not int or requests < 1 or per < 1:
        raise OsintError("the catalog gives the source no usable rate")
    return per / requests


def canonical_subject(kind: str, subject: str) -> str:
    """The subject as the gate and the fetcher read it. Raises OsintError for one no kind can hold."""
    if not isinstance(subject, str) or not subject.strip() or len(subject) > MAX_SUBJECT or parse.CONTROL.search(subject):
        raise OsintError("the subject must be text of at most 253 characters with no control characters")
    if kind in ("domain", "hostname"):
        name = subject.strip().lower().rstrip(".")
        if not name.isascii() or len(name) > MAX_SUBJECT or not HOSTNAME.fullmatch(name):
            raise OsintError(f"a {kind} subject is a host name: ASCII letters, digits and hyphens in dot-separated labels of at most 63 characters")
        return name
    if kind == "asn":
        number = subject.strip().upper()
        if not ASN.fullmatch(number):
            raise OsintError("an asn subject is AS followed by its number")
        return number
    if kind == "ip_range":
        try:
            net = ipaddress.ip_network(subject.strip(), strict=True)
        except ValueError as exc:
            raise OsintError("an ip_range subject is an address, or a range written at its network address") from exc
        return str(net.network_address) if net.num_addresses == 1 and "/" not in subject else str(net)
    if kind == "bucket":
        if services.bucket_of(subject) is None:
            raise OsintError("a bucket subject is the service that is asked, a slash and the bucket's name, in lower case, such as aws-s3-eu-west-1/example-files")
        return subject
    return subject.strip()


class BundledFileError(OSError):
    """A file Knight bundles that cannot be parsed: Knight's own fault, as a missing one is, so infra_fatal and uncounted."""


@contextlib.contextmanager
def _bundled(name: str) -> Iterator[None]:
    """Turns a parse error of a bundled file, a JSONDecodeError or a UnicodeDecodeError, into BundledFileError, and a
    file that differs from its pin (authorize.PinnedFileError) too."""
    try:
        yield
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BundledFileError(f"{name} does not parse: {exc}") from exc
    except authorize.PinnedFileError as exc:
        raise BundledFileError(str(exc)) from exc


def _bootstrap_domain(domain: str) -> str:
    with _bundled("rdap-dns.json"):
        doc = json.loads(authorize.pinned("rdap-dns.json"))
    best: tuple[int, str] | None = None
    for suffixes, urls in doc.get("services") or []:
        good = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
        for suffix in suffixes:
            if good and (domain == suffix or domain.endswith("." + suffix)) and (best is None or len(suffix) > best[0]):
                best = (len(suffix), good[0])
    if best is None:
        raise OsintError(f"the bundled RDAP bootstrap lists no registry for {domain}")
    return best[1] if best[1].endswith("/") else best[1] + "/"


def rdap_bases() -> set[str]:
    """Every registry base URL the bundled bootstrap files name, for domains and for addresses."""
    with _bundled("rdap-dns.json"):
        doc = json.loads(authorize.pinned("rdap-dns.json"))
    bases = {u if u.endswith("/") else u + "/" for _, urls in doc.get("services") or [] for u in urls if isinstance(u, str) and u.startswith("https://")}
    with _bundled("an rdap-ipv bootstrap file"):
        return bases | authorize._registries()


def destination(tool: str, src: dict[str, Any], kind: str, subject: str, scope: dict[str, Any], via: str | None = None) -> tuple[str, str]:
    """(endpoint host, URL) for this call. The gate, not this function, decides whether the host may be reached. A program
    makes its own questions and takes no URL."""
    if src.get("program"):
        return src["endpoints"][0], ""
    if via is not None:
        url = via
    elif tool == "rdap":
        with _bundled("an rdap-ipv bootstrap file"):
            url = _bootstrap_domain(subject) if kind == "domain" else authorize._rdap_base(str(ipaddress.ip_network(subject).network_address))
    elif tool == "mail_posture":
        listed = set(src.get("endpoints") or [])
        url = next((r for r in authorize.resolvers() if urllib.parse.urlsplit(r).hostname in listed), None)
        if url is None:
            raise OsintError("no resolver under [authorization] in config/knight.toml is a mail_posture endpoint in the catalog")
    else:
        ends = src.get("endpoints") or []
        if not ends:
            raise OsintError(f"the catalog lists no endpoint for {tool}")
        url = f"https://{ends[0]}/"
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    if not host:
        raise OsintError(f"{url!r} names no host")
    try:
        on_port = parts.scheme == "https" and parts.port in (None, EGRESS_PORT)
    except ValueError:
        # urllib raises on a port that is not a number from 0 to 65535: no more the guard's port than 8443 is.
        on_port = False
    if not on_port:
        # Refused here, before the gate: the guard could not reach it, and the fetcher would refuse it only after a
        # guard and a container had started and the source lock had stamped a send that never happened.
        raise OsintError(f"{url!r} is not an https address on port {EGRESS_PORT}, the one port the osint guard opens")
    return host, url


def _ask_resolver(host: str, family: int, seconds: float) -> list[str]:
    """One getaddrinfo query on a daemon thread, which the lookup leaves behind if it has not answered in `seconds`."""
    answer: dict[str, Any] = {}

    def ask() -> None:
        try:
            answer["infos"] = socket.getaddrinfo(host, 443, family=family, type=socket.SOCK_STREAM)
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller's thread, which raises it
            answer["error"] = exc

    worker = threading.Thread(target=ask, name="knight-osint-resolve", daemon=True)
    worker.start()
    worker.join(max(seconds, 0.0))
    if worker.is_alive():
        raise OsintError(f"cannot resolve {host}: the system resolver did not answer within {seconds:g} seconds")
    if "error" in answer:
        raise answer["error"]
    return [i[4][0] for i in answer["infos"]]


def resolve_host(host: str) -> str:
    """The address the fetcher will connect to: the first IPv4 address the system resolver gives, else IPv6.

    Each query is cut off after LOOKUP_QUERY_SECONDS and the lookup after LOOKUP_SECONDS; a query that is cut off
    ends the lookup, since a resolver that hangs on one would hang on the next. osint.execute records the
    OsintError as infra_transient.
    """
    deadline = time.monotonic() + LOOKUP_SECONDS
    why: OSError | None = None
    for family in (socket.AF_INET, socket.AF_INET6):
        left = min(LOOKUP_QUERY_SECONDS, deadline - time.monotonic())
        if left <= 0:
            raise OsintError(f"cannot resolve {host}: the system resolver did not answer within {LOOKUP_SECONDS:g} seconds")
        try:
            found = _ask_resolver(host, family, left)
        except OSError as exc:
            why = exc
            continue
        if found:
            return found[0]
    if why is not None:
        raise OsintError(f"cannot resolve {host}: {why}") from why
    raise OsintError(f"{host} has no address")


def own_destination(address: str) -> str | None:
    """Where `address` sits among this machine's own addresses and the prefixes it is on (authorize.host_networks), in
    either family, or None when it sits in none of them. A destination is a third-party source and never a target, so
    no scope entry opens a prefix here.

    Raises authorize.AuthorizationError when this machine's addresses cannot be read, and ValueError when `address` is
    no IP address; osint.execute refuses the lookup on either.
    """
    found = authorize._inside_own(ipaddress.ip_address(address), authorize.host_networks(), [])
    return None if found is None else authorize._where(found)


def dkim_selectors(scope: dict[str, Any], subject: str) -> list[str]:
    listed = ((scope.get("osint") or {}).get("dkim_selectors") or {}) if isinstance(scope.get("osint"), dict) else {}
    for domain, sels in listed.items() if isinstance(listed, dict) else []:
        if isinstance(domain, str) and domain.lower().rstrip(".") == subject and isinstance(sels, list):
            return [s for s in sels if isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?", s)][:16]
    return []


# --- what the chain says about this run -----------------------------------------


def chain(engagement: str) -> list[dict[str, Any]]:
    text = audit.read_text(engagement)
    return audit.verified_entries(text, engagement) if text else []


# The sources a 403 or 429 stopped, by their chain's path, run and source. Set before the reply is written (_record), so
# this process asks such a source nothing more in that run even when the chain took no entry of it.
_STOPPED_HERE: dict[tuple[str, str, str], int] = {}


def stopped_by(entries: list[dict[str, Any]], run_id: str, tool: str, engagement: str) -> int | None:
    """The HTTP status that stopped this source in this run, as this process or the chain's `entries` know it, or None."""
    here = _STOPPED_HERE.get((str(audit.chain_path(engagement)), run_id, tool))
    if here is not None:
        return here
    for e in entries:
        d = e.get("data") or {}
        if e.get("kind") == STOPPED and d.get("run_id") == run_id and d.get("source") == tool:
            return d.get("http_status")
    return None


def wait_needed(entries: list[dict[str, Any]], tool: str, interval: float, now: datetime) -> float:
    """Seconds until the source may be asked again, counted from the last query to it the chain records."""
    sent = [e["time"] for e in entries if e.get("kind") == QUERY and (e.get("data") or {}).get("source") == tool and (e.get("data") or {}).get("sent")]
    if not sent:
        return 0.0
    last = datetime.strptime(max(sent), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    return max(0.0, interval - (now - last).total_seconds())


WITHHELD = "(not listed in the scope; withheld)"
# What the chain says about a refused call whose subject it may not hold. Fixed text: a reason built from the
# gate's or an exception's words could carry the subject in an escaped spelling no replace would find.
WITHHELD_REASON = "refused before anything was asked: the subject is not one the signed scope lists under a kind the lane takes, in the shape that kind allows, so it is withheld here"


# What the chain says about a lookup of the wrong shape (_check_call): a field missing, of another kind or too many. Its
# subject may be a person's name, and so may any other field or a field's own name, so nothing of them is written.
MALFORMED = "(malformed lookup; withheld)"
MALFORMED_REASON = ("the lookup is malformed, so its entry leaves out what it asked about: a lookup takes six fields of plain text, "
                    "none of them empty, and no other field")


def listed(scope: dict[str, Any], kind: str, subject: str) -> bool:
    """Whether the signed scope lists this canonical subject under its kind, read the way the gate reads it."""
    block = scope.get("osint") if isinstance(scope.get("osint"), dict) else {}
    subjects = block.get("subjects") if isinstance(block.get("subjects"), dict) else {}

    def items(key: str) -> list[str]:
        value = subjects.get(key)
        return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []

    low = subject.strip().lower().rstrip(".")
    if kind == "domain":
        return low in {d.lower().rstrip(".") for d in items("domains")}
    if kind == "hostname":
        return low in {h.lower().rstrip(".") for h in items("hostnames")} or any(low.endswith("." + d.lower().rstrip(".")) for d in items("domains"))
    if kind == "ip_range":
        try:
            net = ipaddress.ip_network(low, strict=False)
            return any(net.version == (r := ipaddress.ip_network(x.lower(), strict=False)).version and net.subnet_of(r) for x in items("ip_ranges"))
        except ValueError:
            return False
    if kind == "asn":
        return subject.upper() in {a.upper() for a in items("asns")}
    if kind == "bucket":
        return subject in items("buckets")
    key = {"organization": "organizations", "code_org": "code_orgs", "cloud_account": "cloud_accounts"}.get(kind)
    return key is not None and subject.strip().lower() in {x.strip().lower() for x in items(key)}


def recordable(scope: dict[str, Any], kind: str, subject: str) -> bool:
    """The audit chain holds a subject only when it has its kind's shape and the signed scope lists it.

    The chain is append-only and can never be purged, so anything else, a person's name or address above all,
    is recorded as withheld, with fixed reason text.
    """
    if kind not in KINDS:
        return False
    try:
        return listed(scope, kind, canonical_subject(kind, subject))
    except OsintError:
        return False


def asked_as(call: dict[str, Any]) -> str:
    """Who a lookup asks, by the one name its lock, its pace and its stop go by: the service a program's lookup names, and the
    source itself for one of Knight's own. A service both can ask bears one name (services.problems), so the two never ask it
    side by side, and one that stopped the one is stopped for the other. A public resolver bears two (services.RESOLVERS)."""
    return str(call.get(SERVICE, call["tool"]))


def _sourced(call: dict[str, Any]) -> dict[str, str]:
    """`source`, who was asked, as an entry of the chain names it, and for a program's lookup `program` beside it, who asked.
    Each is the caller's word, so one the catalog does not hold is withheld (_is_source)."""
    if SERVICE not in call:
        return {"source": call["tool"] if _is_source(call["tool"]) else WITHHELD}
    try:
        lane = services.programs(tools.catalog()).get(call["tool"])
    except (tools.CatalogError, *run.CATALOG_UNREAD):
        lane = None
    rows = lane.get("services") if lane is not None else None
    return {"source": call[SERVICE] if isinstance(rows, dict) and call[SERVICE] in rows else WITHHELD, "program": call["tool"] if lane is not None else WITHHELD}


def _asker(call: dict[str, Any]) -> dict[str, str]:
    """`source`, and for a program's lookup `program`, of a lookup the gate has passed: the catalog held both by then."""
    return {"source": asked_as(call), **({"program": call["tool"]} if SERVICE in call else {})}


def _is_source(tool: str) -> bool:
    # A catalog the strict reader refuses (tools.CatalogError), or one that cannot be read (run.CATALOG_UNREAD), vouches
    # for no source, so a query records the source as withheld and the error's message, which can quote a tool name or a
    # line read from that catalog, reaches no entry.
    try:
        source(tool)
    except (OsintError, tools.CatalogError, *run.CATALOG_UNREAD):
        return False
    return True


def _query(call: dict[str, Any], *, call_id: str | None = None, **data: Any) -> dict[str, Any]:
    """Record one query. One that names a start is refused once an `abandoned` query names that start (`abandon`), and
    every one once the chain holds `engagement_closed`, so a lookup that outlived close cannot extend a closed chain.

    `call_id` is the id osint.execute minted for the lookup; a lookup the dispatcher refused before the lane has none.
    """
    body = _query_body(call, call_id, **data)
    start = body.get("start_entry")
    return audit.append(call["engagement"], QUERY, body,
                        check=audit.not_closed(call["engagement"], _not_abandoned(start) if type(start) is int else None))


def _store_only(engagement: str) -> bool:
    """True when a refusal of a lookup must not be written: the engagement's chain file is gone yet a store is still
    sealed under its old key. Appending would create a fresh chain at the path a backup must be restored to, and once
    one entry is there the skip never fires again, so every refusal of the lookup, not only the keystore.ensure one,
    checks this in one place."""
    return not os.path.lexists(audit.chain_path(engagement)) and keystore.sealed_store_present(engagement)


def _query_body(call: dict[str, Any], call_id: str | None, **data: Any) -> dict[str, Any]:
    if isinstance(data.get("reasons"), list):
        # A typed value that holds a secret never reaches the chain, as in a refused call's entry (run.write_record).
        data["reasons"] = loot.withhold(data["reasons"], call)
    return {
        # The lookup's call id, the same in its start, its container names and labels, and every query it records.
        **({"call_id": call_id} if call_id is not None else {}),
        "run_id": call["run_id"],
        # The kind and the source are the caller's words too: recorded only when they are the lane's own.
        **_sourced(call),
        "subject_kind": call["subject_kind"] if call["subject_kind"] in KINDS else WITHHELD,
        "subject": call["subject"],
        "destination": call.get("destination"),
        "destination_address": call.get("destination_address"),
        "question": None,
        "sent": False,
        "status": None,
        "http_status": None,
        "started": None,
        "request_bytes": 0,
        "response_bytes": 0,
        "response_sha256": None,
        "reasons": [],
        # The daemon that runs the fetcher, once the lane has asked it; a query refused before that names none.
        **({"daemon": call["daemon"]} if "daemon" in call else {}),
        # The call start the fetch was recorded under, so a halt reads this lookup as finished; only once one is written.
        **({"start_entry": call["start_entry"]} if "start_entry" in call else {}),
        # The id of the key a brokered lookup runs with, once the chain and the key file agree on it; never the key, and
        # a lookup with no broker names none, so its queries keep their shape.
        **({"key_id": call["key_id"]} if "key_id" in call else {}),
        **data,
    }


def abandoned_at(entries: list[dict[str, Any]], seq: int) -> int | None:
    """The chain entry of the `abandoned` query naming the start at entry `seq`, or None."""
    for e in entries:
        data = e.get("data")
        if e.get("kind") == QUERY and isinstance(data, dict) and data.get("status") == reconcile.ABANDONED and type(data.get("start_entry")) is int and data["start_entry"] == seq:
            return int(e["seq"])
    return None


def _not_abandoned(seq: int) -> Callable[[list[dict[str, Any]]], str | None]:
    """The check on a query naming the start at entry `seq`: a start knight reconcile abandoned takes no further query."""

    def check(entries: list[dict[str, Any]]) -> str | None:
        at = abandoned_at(entries, seq)
        return None if at is None else f"the osint call started at entry {seq} was abandoned at entry {at} by knight reconcile, so it takes no further query"

    return check


def abandon(
    engagement: str,
    start: dict[str, Any],
    *,
    reasons: list[str],
    removed: list[str],
    unstopped: bool,
    check: Callable[[list[dict[str, Any]]], str | None],
) -> dict[str, Any]:
    """Settle an osint start that no query names, for knight reconcile: one `osint_query` with status `abandoned`.

    An osint call's outcome is the queries naming its start, one or several (a mail posture lookup writes six), so
    reconcile abandons a start only when none names it, and `_query` refuses any query after this one. The entry
    carries the start's call id, run, source, daemon and destination address, failure class `unknown_outcome`, and
    `unstopped` when the daemon did not confirm the call's containers gone, which keeps the start open. Its subject
    and its kind are null, since the start does not record them, and so is `sent`: whether a question went out is
    not known. `check` is reconcile's, run under the chain's lock: the start is still open and nothing names it.
    Raises audit.AuditError when the chain refuses the entry.
    """
    data = start["data"]
    call = {
        "engagement": engagement,
        "run_id": data.get("run_id"),
        "tool": str(data.get("tool")),
        **({SERVICE: data[SERVICE]} if isinstance(data.get(SERVICE), str) else {}),
        "subject_kind": None,
        "subject": None,
        "destination_address": data.get("address"),
        "daemon": data.get("daemon"),
        "start_entry": start["seq"],
    }
    body = _query_body(
        call, data.get("call_id"), subject_kind=None, sent=None, status=reconcile.ABANDONED, reasons=reasons, containers_removed=removed,
        failure_class=failure.UNKNOWN_OUTCOME, **({"unstopped": True} if unstopped else {}),
    )
    return audit.append(engagement, QUERY, body, check=check)


class SourceLock:
    """The held lock for one source. Its file also holds when the source was last asked, by any engagement: the moment a lookup's
    container started and, once it came back, the moment it did, so the wait is never counted from a question older than the last."""

    def __init__(self, fd: int) -> None:
        self._fd = fd

    def last_sent(self, now: float) -> float | None:
        """The epoch second of the last send, or `now` when the file holds something else, so the full wait applies."""
        os.lseek(self._fd, 0, os.SEEK_SET)
        text = os.read(self._fd, 64).decode("ascii", "replace").strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            return now

    def sent(self, when: float) -> None:
        """Written over the last stamp and then cut to length, so a full disk leaves the last one and never an empty file, which
        reads as never asked."""
        stamp = f"{when:.6f}".encode("ascii")
        os.lseek(self._fd, 0, os.SEEK_SET)
        os.write(self._fd, stamp)
        os.ftruncate(self._fd, len(stamp))
        os.fsync(self._fd)


@contextlib.contextmanager
def source_lock(tool: str, src: dict[str, Any] | None = None) -> Iterator[SourceLock]:
    """One holder at a time per source, across processes and engagements, from reading when it was last asked to recording the reply.

    Without it two runs read the same last query, both decide no wait is due, and both ask at once. The lock
    file under KNIGHT_HOME also records the last send, so two engagements cannot ask one source back to back.
    A waiter gives up with audit.LockTimeout after the source's rate wait plus SOURCE_LOCK_SLACK_SECONDS. The rate is
    read from `src`, the source's osint map, when given (_execute passes the one it read), and from the catalog otherwise.
    """
    bound = interval_seconds(source(tool) if src is None else src) + SOURCE_LOCK_SLACK_SECONDS
    folder = paths.private_dir(run.knight_home() / "osint-locks")
    fd = os.open(folder / f"{tool}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        audit.wait_lock(fd, fcntl.LOCK_EX, bound, f"the lock of source {tool}")
        yield SourceLock(fd)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


# --- the fetcher's output --------------------------------------------------------


def envelopes(stdout: bytes) -> list[dict[str, Any]]:
    """The fetcher's JSON lines, each checked for shape; the reply bodies decoded. Raises ParseError."""
    out = []
    lines = parse.utf8(stdout, "the fetcher's output").splitlines()
    if len(lines) > MAX_LINES:
        raise parse.ParseError(f"the fetcher wrote more than {MAX_LINES} lines")
    for line in lines:
        if not line.strip():
            continue
        # The refusal reads "the fetcher wrote a line that is not JSON", the words _record copies into the query entry.
        doc = parse.loads(line, "the fetcher wrote a line that")
        if not isinstance(doc, dict) or not isinstance(doc.get("question"), str) or len(doc["question"]) > MAX_QUESTION:
            raise parse.ParseError("the fetcher wrote a line with no question")
        env: dict[str, Any] = {"question": parse.clean(doc["question"]), "skipped": parse.clean(doc["skipped"]) if isinstance(doc.get("skipped"), str) else None}
        status = doc.get("status")
        env["status"] = status if type(status) is int and 100 <= status <= 599 else None
        for k in ENVELOPE_INT_FIELDS:
            v = doc.get(k, 0)
            env[k] = v if type(v) is int and v >= 0 else 0
        env["started"] = doc.get("started") if isinstance(doc.get("started"), str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z", doc["started"]) else None
        env["error"] = parse.clean(doc["error"]) if isinstance(doc.get("error"), str) else None
        # A redirect's Location is kept as the registry sent it, so _redirect_base picks the base from the host the
        # registry named, never from a copy the clean changed or cut; one past 2048 characters is dropped whole. Nothing
        # writes it into the chain or a record: a reason names it by its length and SHA-256, `location_sent` (row X14).
        sent = doc.get("location")
        env["location"] = sent if isinstance(sent, str) and len(sent) <= 2048 else None
        # What a failed redirect's reason names, for one that was dropped too: only a reply with no Location went nowhere.
        env["location_sent"] = authorize.hashed(sent) if isinstance(sent, str) and sent else None
        body = doc.get("body_b64")
        try:
            env["body"] = base64.b64decode(body, validate=True) if isinstance(body, str) else None
        except (binascii.Error, ValueError) as exc:
            raise parse.ParseError("the fetcher wrote a reply body that is not base64") from exc
        if env["body"] is not None:
            env["response_bytes"] = len(env["body"])
        out.append(env)
    return out


def numbered(question: str, n: int) -> str:
    """How the chain names a question that was asked before or has a word left open: with its place among all the call asked."""
    return f"{question} (question {n})"


def door_envelopes(report: egress.Report | None, spec: egress.Spec) -> list[dict[str, Any]]:
    """What a program asked through the call's egress proxy, one envelope a question in the shape `envelopes` gives, so
    _record writes a program's questions as it writes the fetcher's. Read from the proxy's own frames and never from what
    the program printed: each request frame is one question whole, which the harness held to the call's list
    (egress.Handle). A question whose reply did not arrive whole has no status and says so. Raises ParseError for no
    report, for one that is not believed and for one whose frames and exchanges do not match.

    A question is named as the call's list spells it. One with a place left open is asked once a page, and what stood
    there was the service's word, so the place stays open and the question's number tells the pages apart: nothing a
    service wrote reaches the audit chain. So does a question asked again, since a program may ask one twice or try it anew.
    """
    if report is None:
        raise parse.ParseError("the egress proxy gave no report")
    if report.garbled:
        raise parse.ParseError("the egress proxy said something it never writes")
    asked, at = [], 0
    while at < len(report.log):
        size = int.from_bytes(report.log[at:at + 4], "big")
        frame = report.log[at + 4:at + 4 + size]
        at += 4 + size
        if frame[:1] == b"Q":
            asked.append(frame[1:])
    replies = [reply for (request, _), reply in zip(report.hashes, report.replies, strict=True) if request is not None]
    if len(asked) != len(replies):
        raise parse.ParseError("the egress proxy's log does not hold each question it reported")
    listed = list(zip(spec.forms, egress.question_patterns(spec), strict=True))
    out: list[dict[str, Any]] = []
    for n, (request, reply) in enumerate(zip(asked, replies, strict=True), 1):
        form = next((form for form, whole in listed if whole.fullmatch(request)), None)
        if form is None:
            raise parse.ParseError("the egress proxy's log holds a request that is no question")
        read = egress.parse_reply(reply, request.split(b" ", 1)[0]) if reply is not None else None
        whole = read is not None and not read[3]
        again = any(place in form for place in egress.OPEN_WORDS) or any(env["question"] == form for env in out)
        out.append({"question": numbered(form, n) if again else form, "skipped": None, "status": read[0] if read is not None else None,
                    "error": None if whole else "the reply did not arrive whole", "started": None, "location": None, "location_sent": None,
                    "body": read[2] if read is not None else None, **dict.fromkeys(ENVELOPE_INT_FIELDS, 0),
                    "request_bytes": len(request), "response_bytes": len(read[2]) if read is not None else 0})
    return out


def cut_stop(report: egress.Report) -> int | None:
    """The status by which a service said stop in an answer that did not arrive whole, which no envelope can show, or None."""
    return next((status for code, status in egress.CUT_STOPS.items() if report.refused.get(code)), None)


def door_short(report: egress.Report, stops: tuple[int, ...] = STOP_STATUSES) -> str | None:
    """Why the names a program printed are not all its service holds, or None when every question was asked and answered. The
    program itself ends well on each of these, so its own exit says nothing: a refused, stopped or broken question must never
    read as a domain with no names."""
    refused = {code: n for code, n in sorted(report.refused.items()) if n}
    if not report.complete:
        return f"the call's egress proxy did not finish ({report.error or 'no reason given'}), so it is not known what was asked"
    if (status := cut_stop(report)) is not None:
        return f"the service answered HTTP {status} and its answer broke off, so it is not asked again in this run"
    if refused.get("stopped"):
        return f"the service answered {' or '.join(map(str, stops))}, and the program asked again, which the egress proxy did not let through"
    if refused.get("form"):
        return f"the program asked {refused['form']} time(s) for something its catalog row does not list, which was refused"
    if refused:
        return "a question got no whole answer (" + ", ".join(f"{code} {n}" for code, n in refused.items()) + ")"
    if not report.exchanges:
        return "the program asked nothing"
    return None


# The errors a program always meets at a service: subfinder tries crt.sh's database before its page, and the guard lets no such
# call out.
ALWAYS_FAILED = {"crtsh": 1}
# The programs that end with a count of their own errors (own_errors). Of any other the proxy's report says what was answered.
COUNTS_ERRORS = ("subfinder",)
COUNTS_NO_ERRORS = ("dnsx", "s3scanner")
# The program whose every answer is read again from the proxy's log (osint_parse.dnsx_json_v1), since it is silent about a name that is
# not there and about one whose answer was lost.
LOOKS_UP = "dnsx"


def own_errors(said: bytes, word: str) -> int | None:
    """How many errors subfinder counted at the service it calls `word`, from the table it ends its standard error with under
    -stats, or None when no such row or more than one is there. By itself it ends with exit 0 and no word of an error when the
    service never answered: it prints a warning only when it is asked to be verbose, and then every name too. Nothing else of
    what it says is read, since the rest quotes the service."""
    rows = re.findall(rb"(?m)^ " + re.escape(word.encode()) + rb" +[0-9a-z.]{1,20} +-?[0-9]{1,10} +[0-9]{1,10} +([0-9]{1,10})[ \r]*$", said)
    return int(rows[0]) if len(rows) == 1 else None


# An answer that says in full that there is nothing.
EMPTY = re.compile(rb"\s*(\[\s*\]|\{\s*\}|null)?\s*")


def _program_short(report: egress.Report, envs: list[dict[str, Any]], proc: Any, service: str, word: str | None, stops: tuple[int, ...] = STOP_STATUSES) -> str | None:
    """Why the names a program printed are not all its service holds, as far as its run shows: the service answered a question
    with a status that is no answer to it (answers_of), a question got no whole answer (door_short), the program failed, or it
    counts an error of its own or does not give its count. `word` is None for a program that gives none. None when nothing speaks against the list; what its names show is _names_short's to say."""
    # Of a bucket's questions buckets.py says what each status means, a try after a 5xx among them.
    odd = next((env["status"] for env in envs if env["status"] not in (None, 200)), None) if 403 in stops else None
    if odd is not None:
        return f"the service answered HTTP {odd}"
    if (why := door_short(report, stops)) is not None:
        return why
    if proc.returncode:
        return f"the program exited with {proc.returncode}"
    if word is None:
        return None
    errors = own_errors(proc.stderr, word)
    if errors is None:
        return "the program did not say how many errors it met at this service, so its list may not be whole"
    more = errors - ALWAYS_FAILED.get(service, 0)
    return f"the program itself counts {more} error(s) at this service, so its list may not be whole" if more > 0 else None


def _handed(call: dict[str, Any], envs: list[dict[str, Any]], verdict: dict[str, str] | None, printed: bytes) -> bytes:
    """What a program's parser reads: what it printed, and beside it, where Knight goes by what the proxy saw, that."""
    if verdict is not None:
        return buckets.handed(verdict, buckets.permission_list(envs, call["subject"]), printed)
    return json.dumps(dnsnames.handed(call["subject"], envs, printed), sort_keys=True).encode() if call["tool"] == LOOKS_UP else printed


def _names_short(counts: dict[str, Any], envs: list[dict[str, Any]]) -> str | None:
    """Why the names Knight read from a program's lines are not all its service holds, or None: Knight's own caps cut them, a
    line was no name it could read, or nothing was printed though the service answered with something. A refusal can come as
    a 200 in a sentence, which the program passes over without a word."""
    if counts.get("truncated"):
        return "Knight keeps no more names or lines of one answer than this"
    if counts.get("unparseable"):
        return f"{counts['unparseable']} line(s) the program printed were no name Knight could read"
    if not counts.get("lines") and not all(EMPTY.fullmatch(env["body"] or b"") for env in envs):
        return "the service answered, and no name was read in its answer"
    return None


def _judged_scope(call: dict[str, Any], src: dict[str, Any], scope: dict[str, Any], prover: authorize.Prover | None, public_key: Path | None) -> dict[str, Any]:
    """The scope the gate judges a lookup by: for a program's, a copy that holds the owner's proof for the lookup's own
    subject (authorize.Prover.attach_subject), and for one of Knight's own the scope as it is, with no prover made. A halted
    engagement asks no resolver either: its copy is halted and holds no proof, so the gate refuses it. Nor is anyone asked
    about a subject of a kind the program does not take, a company's name shaped like a domain, say: the gate refuses it. Nor about a
    storage bucket: nobody can prove a cloud account yet, and the gate takes one in a self_owned scope alone."""
    if not src.get("program"):
        return scope
    halted = audit.halted(call["engagement"])
    if halted or call["subject_kind"] not in src["subject_kinds"] or call["subject_kind"] == "bucket":
        auth = scope.get("authorization")
        kept = {k: v for k, v in auth.items() if k not in ("domain_proofs", "address_proofs", "admin_ranges", "authority_check")} if isinstance(auth, dict) else auth
        return {**scope, **({"halted": True} if halted else {}), "authorization": kept}
    return (prover or authorize.Prover(public_key=public_key)).attach_subject(scope, call["subject_kind"], call["subject"])


def _held_to_its_road(call: dict[str, Any], src: dict[str, Any], prof: profile.Profile) -> profile.Profile:
    """The profile, once a program's goes through the egress proxy and one of Knight's own does not: nothing but the proxy
    holds a program to the questions the catalog lists. ProfileError otherwise."""
    if (prof.proxy is not None) is not bool(src.get("program")):
        what = "names no egress proxy, and a program asks through it alone" if src.get("program") else "names an egress proxy, and one of Knight's own lookups asks through none"
        raise profile.ProfileError(f"the profile of {call['tool']} {what}")
    return prof


def _door(call: dict[str, Any], call_id: str, prof: profile.Profile, src: dict[str, Any], until: datetime, interval: float, image: str) -> egress.Launch:
    """The egress proxy one program's lookup goes out through: to the one host, address and port the gate passed, for the
    listed questions about the subject alone, at the pace of the service's row, until the guard's end. Its authority is made
    and dropped here, each in the chain (egress.issue). A lookup with no question listed gets none, since a proxy with no
    list holds a tool to its host alone."""
    if not src["questions"] or prof.proxy is None:
        raise egress.ProxyError("the catalog lists no question of the program to this service")
    caps = prof.proxy
    spec = egress.Spec(call["destination"], call["destination_address"], call["egress_port"], caps["max_exchanges"], caps["max_log_bytes"], caps["max_body"], caps["max_reply"],
                       until=int(until.timestamp()), scheme=src["scheme"], forms=src["questions"], interval=interval, stops=src["stops"])
    issued = egress.issue(
        call["engagement"], call_id, call["destination"], until,
        made=lambda authority: run.authority_entry(call, call_id, egress.AUTHORITY, {"name": authority.name, **authority.made()}),
        ended=lambda authority: run.authority_entry(call, call_id, egress.AUTHORITY_END, {"certificate_sha256": authority.certificate_sha256, **authority.ended()}))
    return egress.Launch(spec, issued, b"", image)


def _not_ready(exc: brokers.BrokerError | egress.ProxyError, engagement: str, killed: str | None) -> tuple[str, str, str, dict[str, bool]]:
    """The reason, status, class and marks of a lookup whose broker, or whose program's egress proxy, did not say it was
    ready, so no fetcher started and nothing was sent. `killed` is why the lane stopped, or None.

    A broker's text names the key id alone, and its key was zeroed. One whose kill its daemon did not confirm may still run
    holding the key, and when the daemon did not confirm the guard gone its text says so too (`left`); either way the query
    keeps the start open (audit.open_starts) for a halt or knight reconcile to find. A halt or a lane stop in its ready wait
    kills it; a kill the daemon did not confirm lets the error through, filed as that stop all the same and naming the kill:
    the kill switch reads halted, a lane stop refused, as before the fetch. Only a fetch a lane stop killed as it ran reads
    halted."""
    gone = {"unstopped": True} if exc.left is not None else {}
    beside, it = ("broker", "fetch") if isinstance(exc, brokers.BrokerError) else ("egress proxy", "program")
    if audit.halted(engagement):
        return f"the engagement was halted while the call's {beside} started, so no {it} ran: {exc}", "halted", failure.POLICY, gone
    if killed:
        return f"{killed}; the call's {beside} was killed before it was ready, so no {it} ran: {exc}", "refused", failure.DECOY, {"lane_stopped": True, **gone}
    return f"the call's {beside} did not start, so no {it} ran: {exc}", "failed", failure.INFRA_TRANSIENT, gone


def _asked_before(call: dict[str, Any], scope: dict[str, Any], report: egress.Report | None, spec: egress.Spec, result: Result, why: str, cls: str, **after: Any) -> int:
    """Record what a program asked before its run failed, a failed query for each question the proxy let out, and the stop a
    403 or 429 among them means; how many entries that wrote. A run that has no report of the proxy's writes none here: the
    caller's own entry says that questions may have gone out."""
    if report is None:
        return 0
    asked = Result("failed", call)
    if report.exchanges or report.garbled:
        _record(call, scope, None, asked, judged=(why, cls), door=(report, spec), **after)
    result.stopped = asked.stopped
    return asked.queries


def _listed_names(scope: dict[str, Any]) -> list[str]:
    """The domains and hostnames the scope lists: a name found in a certificate is kept only under one of them."""
    block = scope.get("osint") if isinstance(scope.get("osint"), dict) else {}
    subjects = block.get("subjects") if isinstance(block.get("subjects"), dict) else {}
    return sorted({v.lower().rstrip(".") for k in ("domains", "hostnames") for v in (subjects.get(k) if isinstance(subjects.get(k), list) else []) if isinstance(v, str)})


def parser_name(tool: str, src: dict[str, Any] | None = None) -> str:
    """The registered osint parser the catalog's osint map names for a source's replies: _execute reads it once,
    before the gate, and _facts runs it and the open source intelligence (OSINT) record names it. OsintError when
    the map names none, so no source is read by a parser it did not name. The map is `src` when given (_execute passes
    the one it read, so the catalog is read once per lookup), and the catalog's otherwise.

    The source's profile names its parser too, and that copy is bound into exec_sha256 through the profile's bytes, so
    the two must agree here as well as in scripts/check_repo.py: a catalog edited in an installed tree raises
    OsintError rather than have a reply read by a parser the bound profile does not name.
    """
    if src is not None and src.get("program"):
        # A program's entry in the catalog names no parser, so its profile alone does.
        try:
            printed = profile.load(LANE, tool).data.get("parser")
        except profile.ProfileError as exc:
            raise OsintError(str(exc)) from exc
        if not isinstance(printed, str) or printed not in parsers.REGISTRY or parsers.REGISTRY[printed].kind != "osint":
            raise OsintError(f"the profile of {tool!r} names no registered osint parser")
        return printed
    name = (source(tool) if src is None else src).get("parser")
    entry = parsers.REGISTRY.get(name) if isinstance(name, str) else None
    if entry is None or entry.kind != "osint":
        raise OsintError(f"the catalog names no registered osint parser for {tool!r}")
    try:
        named = profile.load(LANE, tool).data.get("parser")
    except profile.ProfileError as exc:
        raise OsintError(str(exc)) from exc
    if named != entry.name:
        raise OsintError(f"the catalog names osint parser {entry.name!r} for {tool!r}, and its profile names {named!r}")
    return entry.name


def _facts(name: str, envs: list[dict[str, Any]], subject: str, kind: str, selectors: list[str], red: osint_parse.Redactor, under: list[str] | None = None) -> dict[str, Any]:
    """What the osint parser `name` (parser_name) reads from the replies that arrived, read under the parse bound
    (_bounded_facts). ParseError when it refuses them, ParseBoundError when the parse ran past its bound."""
    # Whatever arrived is parsed, a reply cut off at its deadline included; the parser refuses what does not hold together.
    answered = {e["question"]: e["body"] for e in envs if e["status"] == 200 and e["body"] is not None}
    return _bounded_facts(name, answered, subject, kind, selectors, red, under)


class ParseBoundError(Exception):
    """An OSINT parse ran past its CPU, memory or time limit, or its child ended before it answered: the lookup is
    refused infra_fatal, uncounted, with the fixed words of PARSE_BOUND, and `code` says which bound fired
    (BOUND_CPU_OR_TIME, BOUND_MEMORY, BOUND_UNSET or BOUND_SHORT_ANSWER)."""

    def __init__(self, code: str) -> None:
        super().__init__(PARSE_BOUND)
        self.code = code


class ParseFault(RuntimeError):
    """The OSINT parser raised something other than a ParseError in its bounded child: a fault in Knight, which leaves
    the lane as it did before the bound, for dispatch.raised to record. It names the parser and the exception's type."""


# Where a redactor keeps what it counted and tokenized (osint_parse.Redactor): the child hands these back with the facts.
REDACTOR_STATE = ("counts", "withheld", "people", "over_cap")
# The exception type name a ParseFault may repeat; anything else is named as an exception alone.
EXCEPTION_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# A person token as osint_parse.Redactor.person makes one.
PERSON_TOKEN = re.compile(rf"person#[0-9a-f]{{{osint_parse.TOKEN_HEX}}}")
# The signals the bounded child ignores: Ctrl+C, and the stop and hangup that cli._interrupt turns into a
# KeyboardInterrupt. They reach the whole process group, the child too, which runs no handler of this process: it
# finishes its parse, and the CPU limit, the deadline and the parent's SIGKILL are what end it early.
CHILD_IGNORES = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _bounded_facts(name: str, answered: dict[str, bytes], subject: str, kind: str, selectors: list[str], red: osint_parse.Redactor, under: list[str] | None = None) -> dict[str, Any]:
    """parsers.facts(name, answered, subject, kind, selectors, red, under), run in a forked child under the parse bound.

    The child closes every descriptor but its pipe and the standard three, arms a CPU timer and lowers its CPU limit
    (both OSINT_PARSE_CPU_SECONDS),
    address space (OSINT_PARSE_AS_BYTES over what it holds at the fork, where _address_space measures that) and core
    file limits, runs the parse, writes one answer to the pipe and leaves by os._exit: it opens no file, takes no lock
    of its own and never raises past the fork, since another thread of this process may have held a lock when it
    forked. The forking thread blocks CHILD_IGNORES across the fork, and the child ignores them before it lets them
    through, so no handler of this process runs in it. The answer is JSON, which carries a result of plain JSON values
    as the parser returned it, and what the redactor counted and tokenized, which is copied back into `red`. The parent
    waits OSINT_PARSE_WALL_SECONDS for it, then kills the child, and reaps it either way; the child's own timer ends it
    OSINT_PARSE_CHILD_SLACK_SECONDS later, for a parent that could not.

    Raises ParseError, a FieldError kept as one, with the parser's own words when it refused the replies, as before
    the bound; FieldError with fixed words when the result holds a value that is not plain JSON, and with check_facts's
    own words when the child's check_facts refused it; ParseBoundError, whose code says which bound fired, when the
    child ran past a limit, could not set one, ended without its whole answer, answered more than
    OSINT_PARSE_ANSWER_BYTES or in a shape _answered does not read, or was killed at the deadline; and ParseFault for
    any other exception the parser raised.
    """
    base = _address_space()
    limit = None if base is None else base + OSINT_PARSE_AS_BYTES
    read_end, write_end = os.pipe()
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, CHILD_IGNORES)
    try:
        pid = os.fork()
    except BaseException:
        # Both ends are closed before the mask is restored, so an interrupt delivered then leaks neither.
        os.close(read_end)
        os.close(write_end)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        raise
    if pid == 0:
        # Whatever the child raises, here or in _bounded_child, ends it: nothing of it unwinds through the run loop.
        try:
            _bounded_child(read_end, write_end, mask, limit, name, answered, subject, kind, selectors, red, under)
        finally:
            os._exit(1)
    # Until _answer returns, an interrupt of this process ends the wait as the deadline does.
    frame: bytes | str = ANSWER_DEADLINE
    try:
        # The write end is closed before the mask is restored, so an interrupt delivered then leaks no descriptor.
        os.close(write_end)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        frame = _answer(read_end, time.monotonic() + OSINT_PARSE_WALL_SECONDS)
    finally:
        os.close(read_end)
        if frame == ANSWER_DEADLINE:
            # The deadline passed or this process was interrupted, so the child may still be running: it is killed,
            # which does nothing to one that has exited but not been reaped. A child whose pipe closed, or whose answer
            # was refused on its length, is never killed: it has exited, or will once it finds the pipe closed, and
            # the system may already have reaped it and given its number to another process, as it does for every
            # child of a process that ignores `SIGCHLD`.
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        code = _reap(pid)
    # A child the system reaped already (this process ignores `SIGCHLD`) has no exit code to read, and its whole answer
    # is read as any other: only a child that ended in a signal or a code other than 0 is refused. One the deadline or
    # a limit's signal ended ran past its CPU or its time, wherever it was.
    if frame == ANSWER_DEADLINE or (code is not None and -code in LIMIT_SIGNALS):
        raise ParseBoundError(BOUND_CPU_OR_TIME)
    if not isinstance(frame, bytes) or (code is not None and code != 0):
        raise ParseBoundError(BOUND_SHORT_ANSWER)
    return _answered(frame, name, red)


def _address_space() -> int | None:
    """The bytes of address space this process holds, from /proc/self/statm, or None where that cannot be read."""
    try:
        with open("/proc/self/statm", "rb") as f:
            pages = int(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return pages * resource.getpagesize()


def _bounded_child(read_end: int, write_end: int, mask: set[int | signal.Signals], limit: int | None, name: str, answered: dict[str, bytes], subject: str, kind: str, selectors: list[str], red: osint_parse.Redactor, under: list[str] | None) -> NoReturn:
    """The forked child of _bounded_facts: the limits, the parse and one answer, then os._exit, whatever happens.
    `mask` is the forking thread's signal mask from before it blocked CHILD_IGNORES, and `limit` its address space
    limit, None when the parent could not measure what it held."""
    code = 1
    try:
        # No collection here, from the first step on, since any allocation may start one: a finalizer of an object
        # another thread left behind could act on the parent's files.
        gc.disable()
        # The signals of an interrupt or a stop are ignored before they are let through, so a pending one is dropped.
        for signum in CHILD_IGNORES:
            signal.signal(signum, signal.SIG_IGN)
        # The child's own deadline, which the system keeps however the parent ends.
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_REAL, OSINT_PARSE_WALL_SECONDS + OSINT_PARSE_CHILD_SLACK_SECONDS)
        # The child's own CPU timer, beside the CPU limit set below: on macOS that limit did not end a parse that reads
        # the clock on every pass, and this timer did.
        signal.signal(signal.SIGPROF, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_PROF, OSINT_PARSE_CPU_SECONDS)
        # The CPU limit's own signal, with its default action whatever this process ignores (an ignore survives exec).
        signal.signal(signal.SIGXCPU, signal.SIG_DFL)
        # The forking thread's mask comes back without the limit signals: one blocked there (a launcher's mask survives
        # exec) would leave a timer's signal pending and the parse running on.
        signal.pthread_sigmask(signal.SIG_SETMASK, set(mask) - set(LIMIT_SIGNALS))
        os.close(read_end)
        # Every descriptor this process held but the pipe and the standard three is closed, so the child keeps no
        # file lock (flock) and no other pipe's end open past the moment the parent lets go of it, up to MAX_FD.
        top = os.sysconf("SC_OPEN_MAX")
        os.closerange(3, write_end)
        os.closerange(write_end + 1, min(top, MAX_FD) if top > write_end else MAX_FD)
        try:
            _lower(resource.RLIMIT_CORE, 0, 0)
            _lower(resource.RLIMIT_CPU, OSINT_PARSE_CPU_SECONDS, OSINT_PARSE_CPU_SECONDS + 1)
            if limit is not None:
                _lower(resource.RLIMIT_AS, limit, limit)
        except (OSError, ValueError):
            answer: dict[str, Any] = {"bound": BOUND_UNSET}
        else:
            answer = _child_parse(name, answered, subject, kind, selectors, red, under)
        data = json.dumps(answer).encode()
        _write_all(write_end, len(data).to_bytes(FRAME_HEADER, "big") + data)
        code = 0
    except BaseException:  # noqa: BLE001 - nothing may raise past the fork; the parent reads a short answer as an overrun
        code = 1
    finally:
        os._exit(code)


def _lower(which: int, soft: int, hard: int) -> None:
    """Lower the limit `which` to (soft, hard), each never above the one already set: a hard limit only root could
    raise, and a soft limit below the bound, such as one set with ulimit -S, already holds the parse tighter."""
    held_soft, held_hard = resource.getrlimit(which)
    if held_hard != resource.RLIM_INFINITY:
        hard = min(hard, held_hard)
    if held_soft != resource.RLIM_INFINITY:
        soft = min(soft, held_soft)
    resource.setrlimit(which, (min(soft, hard), hard))


def _child_parse(name: str, answered: dict[str, bytes], subject: str, kind: str, selectors: list[str], red: osint_parse.Redactor, under: list[str] | None) -> dict[str, Any]:
    """The answer the child writes: the result and the redactor's state, the parser's refusal, or a fixed code."""
    try:
        parsed = parsers.facts(name, answered, subject, kind, selectors, red, under)
    except MemoryError:
        return {"bound": BOUND_MEMORY}
    except parse.ParseError as exc:
        return {"refused": str(exc), "field": isinstance(exc, parsers.FieldError)}
    except Exception as exc:  # noqa: BLE001 - handed to the parent, which raises ParseFault
        # KeyboardInterrupt and SystemExit are no fault of the parser: they end the child with no answer.
        return {"fault": type(exc).__name__}
    if not _plain_json(parsed):
        return {"not_plain": True}
    try:
        # The result is held to the parser's declaration here, inside the bound, so a parser fault that returned too
        # much is refused before it reaches the pipe; the parent checks what it reads again.
        parsers.check_facts(name, parsed)
    except parsers.FieldError as exc:
        return {"refused": str(exc), "field": True}
    state = {key: getattr(red, key) for key in REDACTOR_STATE}
    state["people"] = {token: sorted(categories) for token, categories in state["people"].items()}
    return {"parsed": parsed, "redactor": state}


def _plain_json(value: object) -> bool:
    """Whether `value` holds only dicts with text keys, lists, text, numbers, true or false and None, so JSON carries
    it unchanged. A stack in place of recursion, as parsers._plain walks."""
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            if not all(type(key) is str for key in item):
                return False
            stack.extend(item.values())
        elif type(item) is list:
            stack.extend(item)
        elif type(item) not in (str, int, float, bool, type(None)):
            return False
    return True


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


# Why _answer read no answer: the monotonic deadline passed, the pipe closed before the whole answer, or the length the
# answer named is more than OSINT_PARSE_ANSWER_BYTES.
ANSWER_DEADLINE, ANSWER_ENDED, ANSWER_PAST_CAP = "deadline", "ended", "past_cap"


def _answer(fd: int, deadline: float) -> bytes | str:
    """The child's one answer: FRAME_HEADER bytes of length, then that many bytes of JSON. ANSWER_ENDED when the pipe
    closed before the whole answer, ANSWER_PAST_CAP when the length is more than OSINT_PARSE_ANSWER_BYTES, and
    ANSWER_DEADLINE when the monotonic `deadline` passed."""
    got = bytearray()
    want: int | None = None
    with selectors.DefaultSelector() as ready:
        ready.register(fd, selectors.EVENT_READ)
        while want is None or len(got) < want:
            left = deadline - time.monotonic()
            if left <= 0:
                return ANSWER_DEADLINE
            if not ready.select(left):
                continue
            chunk = os.read(fd, PIPE_CHUNK)
            if not chunk:
                return ANSWER_ENDED
            got += chunk
            if want is None and len(got) >= FRAME_HEADER:
                want = FRAME_HEADER + int.from_bytes(got[:FRAME_HEADER], "big")
                if want > FRAME_HEADER + OSINT_PARSE_ANSWER_BYTES:
                    return ANSWER_PAST_CAP
    return bytes(got[FRAME_HEADER:want])


def _reap(pid: int) -> int | None:
    """The child's exit code, negative for the signal that ended it, or None when the system reaped it already, as it
    does for every child of a process that ignores `SIGCHLD`."""
    try:
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    except ChildProcessError:
        return None


def _answered(frame: bytes, name: str, red: osint_parse.Redactor) -> dict[str, Any]:
    """The result in the child's answer, with the redactor's state copied into `red`, or the error the answer names.

    The answer is read only in the shapes _child_parse writes, each with exactly its keys and their types, and the
    redactor's state only within the caps a Redactor keeps; a result that is not a mapping raises the FieldError
    check_facts raises for one. The child's two codes raise ParseBoundError with that code, and anything else raises
    it with BOUND_SHORT_ANSWER, each with the fixed words of PARSE_BOUND. Either leaves `red` as it was."""
    try:
        answer = json.loads(frame)
    except (ValueError, RecursionError) as exc:
        raise ParseBoundError(BOUND_SHORT_ANSWER) from exc
    keys = set(answer) if type(answer) is dict else set()
    if keys == {"parsed", "redactor"}:
        state = _redactor_state(answer["redactor"])
        if type(answer["parsed"]) is not dict:
            # The parser returned something other than a mapping, which check_facts refused before the bound.
            raise parsers.FieldError(f"{name} did not return exactly facts and counts")
        red.counts, red.withheld, red.people, red.over_cap = state
        parsed: dict[str, Any] = answer["parsed"]
        return parsed
    if keys == {"refused", "field"} and type(answer["refused"]) is str and type(answer["field"]) is bool:
        # The one text of the child's that the parent repeats, into the lookup's reasons: capped first, so no more of
        # it is read, then cleaned of control and direction characters.
        refused = parse.clean(answer["refused"][: parse.MAX_FIELD]) or ""
        raise (parsers.FieldError if answer["field"] else parse.ParseError)(refused)
    if keys == {"not_plain"} and answer["not_plain"] is True:
        raise parsers.FieldError(f"{name} returned a value that is not plain JSON")
    if keys == {"fault"}:
        fault = answer["fault"]
        named = fault if isinstance(fault, str) and EXCEPTION_NAME.fullmatch(fault) else "an exception"
        raise ParseFault(f"the osint parser {name} raised {named} in its bounded child")
    if keys == {"bound"} and answer["bound"] in (BOUND_MEMORY, BOUND_UNSET):
        # The two codes only the child can know: its parse ran out of memory, or a limit could not be set.
        raise ParseBoundError(answer["bound"])
    raise ParseBoundError(BOUND_SHORT_ANSWER)


def _redactor_state(state: object) -> tuple[Counter[str], int, dict[str, set[str]], dict[str, int]]:
    """counts, withheld, people and over_cap from the child's answer, in the types a Redactor holds them, or
    ParseBoundError when they are not the shape and size a Redactor keeps: at most MAX_CATEGORIES categories and
    osint_parse.OTHER, at most MAX_TOKENS tokens, each of the categories it counted, and every count a whole number of
    0 or more."""
    if type(state) is not dict or set(state) != set(REDACTOR_STATE):
        raise ParseBoundError(BOUND_SHORT_ANSWER)
    counts, withheld, people, over_cap = (state[key] for key in REDACTOR_STATE)
    if not (
        type(counts) is dict
        and len(counts) <= osint_parse.MAX_CATEGORIES + 1
        and all(type(category) is str and len(category) <= osint_parse.MAX_CATEGORY and _count(n) for category, n in counts.items())
        and _count(withheld)
        and type(people) is dict
        and len(people) <= osint_parse.MAX_TOKENS
        and all(
            PERSON_TOKEN.fullmatch(token)
            and type(categories) is list
            and all(type(category) is str and category in counts for category in categories)
            and len(set(categories)) == len(categories)
            for token, categories in people.items()
        )
        and type(over_cap) is dict
        and set(over_cap) == {"tokens", "categories"}
        and all(_count(n) for n in over_cap.values())
    ):
        raise ParseBoundError(BOUND_SHORT_ANSWER)
    return Counter(counts), withheld, {token: set(categories) for token, categories in people.items()}, dict(over_cap)


def _count(value: object) -> bool:
    """Whether `value` is a whole number of 0 or more, true and false excluded."""
    return type(value) is int and value >= 0


# --- one call --------------------------------------------------------------------


def _check_call(call: Any) -> dict[str, Any]:
    if not isinstance(call, dict):
        raise OsintError("a call is a mapping")
    extra = sorted(set(call) - CALL_FIELDS - {SERVICE})
    if extra:
        raise OsintError(f"an osint call takes only {', '.join(sorted(CALL_FIELDS))}; {extra[0]!r} is not one of them")
    missing = [f for f in sorted(CALL_FIELDS) if not isinstance(call.get(f), str) or not call[f]]
    if missing:
        raise OsintError(f"call is missing {', '.join(missing)}")
    if call["lane"] != LANE:
        raise OsintError(f"an osint call is in lane {LANE}, not {call['lane']!r}")
    # It names the service's lock file (source_lock), so nothing but a plain name gets past here.
    if SERVICE in call and not (isinstance(call[SERVICE], str) and services.NAME.fullmatch(call[SERVICE])):
        raise OsintError("an osint call's service is one name in lower case letters, digits and hyphens")
    for key in ("engagement", "run_id"):
        if not paths.safe_id(call[key]):
            raise OsintError(f"call {key} {call[key]!r} must be letters, digits, dot, dash or underscore")
    return dict(call)


def _malformed(call: Any) -> dict[str, Any]:
    """What a lookup `_check_call` refuses is recorded as: its engagement and its run, its source and its kind when each is
    text, which `_query_body` writes only when it is a word of the lane's own, and MALFORMED for its subject, whatever it
    was. OsintError for one that names no engagement and run in a sound form, since no entry can stand for it."""
    if not isinstance(call, dict) or not all(isinstance(call.get(k), str) and paths.safe_id(call[k]) for k in ("engagement", "run_id")):
        raise OsintError("the lookup is malformed and names no engagement and run in a sound form, so it is recorded nowhere")
    source_name, kind = (call[k] if isinstance(call.get(k), str) else "" for k in ("tool", "subject_kind"))
    return {"engagement": call["engagement"], "run_id": call["run_id"], "lane": LANE, "tool": source_name, "subject_kind": kind, "subject": MALFORMED}


def _raised_object(text: str, length: int, cut: bool, salt: str) -> bytes:
    """The sealed object of a raised lookup's text, in the shape records `query_detail` opens: a refusal names no
    question, and `salt`, random per object, keeps its hash in the chain from confirming a guessed text."""
    doc = {"question": None, "error": text, "skipped": False, "length": length, "cut": cut, "salt": salt}
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def _within_cap(text: str, length: int, salt: str) -> tuple[str, bool]:
    """The longest start of `text` whose object fits RAISED_TEXT_CAP serialized bytes, and whether it was cut. A
    character takes at least one serialized byte, so a text longer than the cap in characters cannot fit and is never
    serialized whole; JSON escapes take more, so the start is then found by halving, no object built from more than
    the cap's count of characters. A cut never ends inside a loot placeholder, which would read as text."""
    if len(text) <= RAISED_TEXT_CAP and len(_raised_object(text, length, False, salt)) <= RAISED_TEXT_CAP:
        return text, False
    # The whole text does not fit uncut, so a start marked cut is always shorter than the text: `cut` is one byte
    # shorter than its `false`, and without the bound a text over by that one byte would be kept whole and marked cut.
    low, high = 0, min(len(text) - 1, RAISED_TEXT_CAP)
    while low < high:
        mid = (low + high + 1) // 2
        if len(_raised_object(text[:mid], length, True, salt)) <= RAISED_TEXT_CAP:
            low = mid
        else:
            high = mid - 1
    for m in loot.WRITTEN.finditer(text):
        if m.start() < low < m.end():
            low = m.start()
            break
    return text[:low], True


def _keep_raised(call: dict[str, Any], verified_scope: dict[str, Any], text: str) -> dict[str, Any]:
    """Seal a raised lookup's text for the key holder; the query fields that name it, or say why it was not kept.

    In this order: the scope must name the call's engagement (no card is read for another), the engagement must be
    open and hold its writer card; the text is cut to RAISED_TEXT_CAP serialized bytes, so no longer text reaches
    loot.detect; the secrets found in what is kept are counted, and past RAISED_SECRETS_CAP nothing is kept and
    nothing goes to loot; each is moved to the loot store and replaced by its handle (loot.scrub); then the one object
    is sealed (records.store_evidence). A secret that cannot go to loot leaves the text unsealed, so no object holds
    one. Nothing here raises: whatever fails, of any type, is `detail_kept: false` with its UNKEPT word."""
    engagement = call["engagement"]
    length = len(text)
    unkept = {"reason_code": LANE_RAISED, "detail_kept": False, "text_length": length}
    try:
        if keystore.scope_refusal(engagement, verified_scope) is not None:
            return {**unkept, "detail_unkept": UNKEPT_SCOPE}
        if audit.marker_refusal(engagement) is not None:
            return {**unkept, "detail_unkept": UNKEPT_CLOSED}
        try:
            keystore.ensured(engagement)
        except (keystore.KeystoreError, record_store.RecordError, OSError):
            return {**unkept, "detail_unkept": UNKEPT_NO_KEY}
        salt = secrets.token_hex(16)
        kept, cut = _within_cap(text, length, salt)
        found = len({value for _, value in loot.detect(kept)})
        if found > RAISED_SECRETS_CAP:
            return {**unkept, "detail_unkept": UNKEPT_SECRETS, "secrets_found": found}
        if found:
            tool = call["tool"] if _is_source(call["tool"]) else WITHHELD
            (row,), _ = loot.scrub(engagement, call["run_id"], tool, [{"error": kept}], {"error": SCRUB_UNCUT})
            kept, more = _within_cap(row["error"], length, salt)
            cut = cut or more
        digest = record_store.store_evidence(engagement, _raised_object(kept, length, cut, salt))
    except Exception:  # noqa: BLE001 - the text is kept or not; the refusal is recorded either way
        return {**unkept, "detail_unkept": UNKEPT_WRITE}
    return {"reason_code": LANE_RAISED, "detail_kept": True, "detail_sha256": digest}


def record_refusal(call: dict[str, Any], verified_scope: dict[str, Any], reasons: list[str], failure_class: str | None = None,
                   raised: str | None = None, **marks: bool) -> Result:
    """Record a lookup the batch dispatcher refused before it reached this lane, and return it as refused.

    Every query is recorded, refused ones included (decision 0018 item 9), so a lookup refused because its lane
    stopped, its run paused or its run credential is gone still writes an `osint_query` entry, marked with the stop
    it follows (`lane_stopped` or `run_stopped`) so a renewal leaves it uncounted. The call is checked as execute
    checks it, and one of the wrong shape is recorded in fixed words (`_malformed`), with MALFORMED_REASON beside the
    reasons given; it raises OsintError, recording nothing, only when such a call names no sound engagement and run. A
    subject the signed scope does not list is recorded as withheld; the reasons are the dispatcher's own words, never
    built from this call. The query
    carries `failure_class` when given, and otherwise the class of the stop it follows (failure.MARKS).

    `raised` is the text of an exception the lookup raised out of its lane (dispatch.py `raised`). Once the call is
    checked it is sealed for the key holder (_keep_raised), and the query carries LANE_RAISED with the object's hash,
    or `detail_kept: false` and why; the text itself is in neither the query nor the Result. For a call of the wrong
    shape nothing is sealed, and its query names no text.
    """
    try:
        call = _check_call(call)
    except OsintError:
        call, reasons, raised = _malformed(call), [*reasons, MALFORMED_REASON], None
    else:
        kind = call["subject_kind"]
        call["subject"] = canonical_subject(kind, call["subject"]) if recordable(verified_scope, kind, call["subject"]) else WITHHELD
    mismatch = keystore.scope_refusal(call["engagement"], verified_scope)
    if mismatch:
        # That engagement's chain is not this scope's to write, so nothing is recorded, as run.execute refuses such a
        # call.
        return Result("refused", call, reasons=[*reasons, mismatch], run_wide=True, failure_class=failure.POLICY)
    set_marks = {k: True for k, v in marks.items() if v}
    cls = failure_class or failure.of(set_marks)
    coded = _keep_raised(call, verified_scope, raised) if raised is not None else {}
    if _store_only(call["engagement"]):
        # As in `refuse`: in the store-only state the append would make a fresh chain at the path a backup must be
        # restored to, so this dispatcher refusal records nothing either.
        return Result("refused", call, reasons=reasons, queries=0, failure_class=cls, reason_code=coded.get("reason_code"))
    _query(call, status="refused", reasons=reasons, **set_marks, **({"failure_class": cls} if cls else {}), **coded)
    return Result("refused", call, reasons=reasons, queries=1, failure_class=cls, reason_code=coded.get("reason_code"))


def execute(
    call: dict[str, Any],
    verified_scope: dict[str, Any],
    *,
    lane_stopped: Callable[[], str | None] | None = None,
    run_stopped: Callable[[], str | None] | None = None,
    resolver: Callable[[str], str] = resolve_host,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    via: str | None = None,
    redirects: int = 1,
    public_key: Path | None = None,
    pinned: anchor.Anchor | None = None,
    call_id: str | None = None,
    held: Callable[[], bool] | None = None,
    at_decoy: Callable[[], None] | None = None,
    scope_moved: Callable[[], tuple[str, bool] | None] | None = None,
    prover: authorize.Prover | None = None,
) -> Result:
    """Check and run one osint call, record every query, and keep what it found as candidate facts.

    `prover` holds the run's owner proofs, as run.execute takes it; without one a program's lookup checks its subject's
    afresh. Knight's own lookups need none.

    `pinned` is the root-owned anchor as the caller read it: dispatch.py `execute_many` passes its read for each
    lookup knight run starts. When its admin mode is on (decision B10), the lookup's call_started entry carries
    `anchor_admin` and `anchor_sha256`, in the form commit.py `entry_data` gives a call's commit, so a lookup run
    under admin mode says so in the chain. Otherwise the entry keeps the shape it had. `knight osint run` passes none.

    The lookup's call id is minted first, so its start, its containers' names and labels and every query it records
    name it, and its lease (reconcile.lease) is held from there until it returns, so knight reconcile leaves the
    lookup alone while this process lives and may settle it once the process has died. A call whose engagement
    cannot name a folder takes no lease; _execute refuses it before anything is recorded. The rest is _execute's.
    `call_id`, when given, is the id the lookup runs under in place of a new one: knightd hands each lookup the id its
    queue row holds (dispatch.execute_many `call_ids`). It must be 32 lowercase hex digits, else OsintError before any
    entry or lease. The call document never names it.
    `scope_moved`, when given, is asked once the rate wait ends, as run.execute asks it.
    `held`, when given, is the caller's hold, asked without waiting, as run.execute asks it: after the run and lane
    stops once the gate passes the destination's name, again once the images are ready, before the writer card and
    the tool set, again once the rate wait ends, just before the lookup's start entry, its first chain write of its
    own, and last under the chain's lock as that entry is appended (run.py `ask_under_lock`). A True answer ends the
    lookup there, with no query entry and no start, in a Result marked `held_back`,
    which the dispatcher hands back. It is never asked once the start is written: a hold that lands after it lets the
    fetch start (docs/engineering/known-gaps.md, Known gaps). An RDAP redirect's second fetch asks it again as a lookup of its own; a
    stop there cannot hand the lookup back, since its first fetch started, so that fetch is refused and recorded.
    """
    if call_id is None:
        call_id = secrets.token_hex(16)
    elif not isinstance(call_id, str) or not re.fullmatch(r"[0-9a-f]{32}", call_id):
        raise OsintError("call_id must be 32 lowercase hex digits")
    engagement = call.get("engagement") if isinstance(call, dict) else None
    # A lookup for an engagement the scope does not name takes no lease under it either; _execute refuses it.
    if not isinstance(engagement, str) or not paths.safe_id(engagement) or keystore.scope_refusal(engagement, verified_scope):
        return _execute(call, verified_scope, lane_stopped=lane_stopped, run_stopped=run_stopped, resolver=resolver, sleep=sleep, now=now, via=via, redirects=redirects, public_key=public_key, call_id=call_id,
                        pinned=pinned, held=held, at_decoy=at_decoy, scope_moved=scope_moved, prover=prover)
    with reconcile.lease(engagement, call_id):
        return _execute(call, verified_scope, lane_stopped=lane_stopped, run_stopped=run_stopped, resolver=resolver, sleep=sleep, now=now, via=via, redirects=redirects, public_key=public_key, call_id=call_id,
                        pinned=pinned, held=held, at_decoy=at_decoy, scope_moved=scope_moved, prover=prover)


def _refusal(call: dict[str, Any], call_id: str, result: Result, reasons: list[str], status: str, marks: dict[str, bool], absent: dict[str, str],
             reported: dict[str, Any], at_decoy: Callable[[], None] | None, *, cls: str, by_gate: bool, run_wide: bool, code: str | None, max_age: int | None) -> Result:
    """Fill `result` as a refused, failed or halted lookup and write its query. `marks` holds only the marks that are set.

    A refusal that only follows a run, lane or source stop is marked as one (run_stopped, lane_stopped or
    source_stopped), and one at a flagged decoy as `decoy`, as a call's record is, so a run credential can
    leave it uncounted. A mark is written only when set, so every other query entry keeps its shape. The
    failure class is written on every refused, failed or halted query, `code`, when given, as its reason_code, and
    `max_age`, the key max age a key_too_old refusal was held to, as its key_max_age_days, as a start names it.

    At a decoy `at_decoy`, when given, is called before the query is written. With it given, a refusal at a decoy or one
    a target caused is returned even when its query cannot be written, as run.record_refusal returns a call's.
    """
    stop_lane = marks.get("decoy", False)
    result.status, result.reasons = status, reasons
    result.gate_refused, result.run_wide, result.stop_lane = by_gate, run_wide, stop_lane
    result.failure_class = cls
    result.gate_no_answer = absent.get("gate_no_answer")
    if stop_lane and at_decoy is not None:
        at_decoy()
    if _store_only(call["engagement"]):
        # The chain is gone and a store is still sealed under its old key; writing this refusal would make a fresh
        # chain at the path a backup must be restored to, so record nothing and leave queries 0.
        return result
    coded = {"reason_code": code} if code is not None else {}
    held_to = {"key_max_age_days": max_age} if max_age is not None else {}
    try:
        _query(call, call_id=call_id, status=status, reasons=reasons, **marks, **coded, **held_to, **absent, **reported, failure_class=cls)
    except Exception as exc:  # noqa: BLE001 - raised again unless the run acts on the refusal, written or not
        if at_decoy is None or not (stop_lane or cls == failure.TARGET_CAUSED):
            raise
        result.reasons = [*reasons, run.refusal_unwritten(exc)]
        return result
    result.queries = 1
    return result


def _start_refusal(engagement: str, chained: list[dict[str, Any]], held: Callable[[], bool] | None, held_under_lock: list[bool], unanswered: list[str],
                   public_key: Path | None, verified_scope: dict[str, Any]) -> str | None:
    """Why a lookup's start must not be written, asked under the chain's lock, or None. What refused it is left in
    `unanswered` or `held_under_lock`, for the caller to say."""
    # A halt only the chain shows refuses this start as it does a tool's (commit.last_moment). Where the file
    # stands, `stopped` refuses just after the start, in the kill switch's own words.
    standing = None if audit.halted(engagement) else audit.standing(chained, public_key, verified_scope)
    if standing is not None:
        unanswered.append(standing)
        return standing
    # The caller's hold, asked once more under the chain's lock: a hold that landed while this append waited
    # for the lock hands the lookup back too, with nothing sent and nothing written (run.py `ask_under_lock`).
    if held is not None and run.ask_under_lock(held):
        held_under_lock.append(True)
        return run.HELD_BEFORE_COMMIT
    return None


def _execute(
    call: dict[str, Any],
    verified_scope: dict[str, Any],
    *,
    lane_stopped: Callable[[], str | None] | None,
    run_stopped: Callable[[], str | None] | None,
    resolver: Callable[[str], str],
    sleep: Callable[[float], None],
    now: Callable[[], datetime],
    via: str | None,
    redirects: int,
    public_key: Path | None,
    call_id: str,
    pinned: anchor.Anchor | None = None,
    held: Callable[[], bool] | None = None,
    at_decoy: Callable[[], None] | None = None,
    scope_moved: Callable[[], tuple[str, bool] | None] | None = None,
    prover: authorize.Prover | None = None,
) -> Result:
    """Check and run one osint call under the call id `call_id` (execute), record every query, and keep what it found.

    A run id the verified audit chain names in a pause that no acknowledgement signed with the operator's key
    (`public_key`) answers is refused first, as run.execute refuses it (run.pause_refusal, decision 0016), so a
    paused run stays paused in this lane in every process; without the key no acknowledgement counts, and a chain
    that does not verify refuses too. The refusal is marked `run_stopped` when it only follows a pause.

    `lane_stopped` and `run_stopped`, when given, are the dispatcher's, as run.execute takes them: each returns
    why the osint lane or the whole run stopped, or None. Both are asked once the gate passes the destination's
    name and before the name is resolved, again once the rate wait ends, just before the guard starts and again
    once it is up. A call that follows either is refused and its query marked; only the kill switch reads as
    halted. A halt or a lane stop is asked about once more after the fetch, because either kills the lane's
    containers; a run stop is not, since a call already running its tool finishes (decision 0016 point 6).
    A refusal by the gate carries its verdicts on the result (gate_refused, run_wide, stop_lane), as run.execute's
    does, so the dispatcher counts it toward the pause and stops the lane at a decoy the same way.
    The daemon that runs the fetcher is asked who it is once the images are ready and before the rate wait; its
    name, socket and id go into every query recorded after that and into the facts record, and its runtime is
    judged by run.rootless_refusal with no override. An RDAP redirect is a call of its own and asks again.
    A destination address the gate passes is refused before any guard when it is this machine's own address or sits
    on a prefix this machine is on (own_destination), in either family.
    A lookup whose profile names a broker checks its key id against the chain before the source's lock, opens its key
    only after its start entry, and runs through the call's broker (broker.Launch), the one place the key is handed.
    A program's lookup (asked_row) is judged by its subject's own proof and runs through the call's egress proxy (_door).
    """
    call = _check_call(call)
    mismatch = keystore.scope_refusal(call["engagement"], verified_scope)
    if mismatch:
        # As run.execute: a lookup for an engagement its scope does not name is refused before anything is written, for
        # the gate's reason, run-wide, since that engagement's chain is not this scope's to write.
        return Result("refused", call, reasons=[mismatch], run_wide=True, failure_class=failure.POLICY)
    kind = call["subject_kind"]
    result = Result("refused", call)
    # What a brokered lookup's queries say of its broker, set once box.run returns or raises a RunError (broker_counts);
    # empty before that, when box.run raises a BrokerError, and for every lookup with no broker, so their queries keep
    # their shape.
    reported: dict[str, Any] = {}

    # Only a decoy refusal the gate gave no answer about says why its decision is absent (gate.Decision.no_answer);
    # refuse_gate sets it, so every other query keeps its shape.
    absent: dict[str, str] = {}

    def refuse(reasons: list[str], status: str = "refused", *, cls: str, by_gate: bool = False, run_wide: bool = False, stop_lane: bool = False, code: str | None = None, max_age: int | None = None, **marks: bool) -> Result:
        return _refusal(call, call_id, result, reasons, status, {k: True for k, v in {**marks, "decoy": stop_lane}.items() if v}, absent, reported, at_decoy, cls=cls,
                        by_gate=by_gate, run_wide=run_wide, code=code, max_age=max_age)

    def refuse_gate(verdict: gate.Decision) -> Result:
        # As run.execute reads the gate: a gate that could not answer at all is infrastructure, never its refusal, and
        # a lane stop is never dropped, whatever class the decision carries.
        if verdict.no_answer:
            absent["gate_no_answer"] = verdict.no_answer
        if verdict.failure_class:
            return refuse(verdict.reasons, cls=failure.DECOY if verdict.stop_lane else verdict.failure_class, stop_lane=verdict.stop_lane)
        cls = failure.DECOY if verdict.stop_lane else failure.POLICY if verdict.run_wide else failure.TARGET_CAUSED
        return refuse(verdict.reasons, cls=cls, by_gate=True, run_wide=verdict.run_wide, stop_lane=verdict.stop_lane)

    def run_or_lane() -> tuple[str, str] | None:
        # Why the run or the osint lane stopped, and the mark its refusal carries: the run first, as run.execute asks.
        why = run_stopped() if run_stopped else None
        if why:
            return why, "run_stopped"
        why = lane_stopped() if lane_stopped else None
        return (why, "lane_stopped") if why else None

    def held_back() -> Result:
        # Asked after the run and lane stops: the caller held the batch, and nothing of the lookup is in the chain.
        result.status, result.reasons, result.failure_class, result.held_back = "refused", [run.HELD_BEFORE_COMMIT], failure.OPERATOR, True
        return result

    listed = recordable(verified_scope, kind, call["subject"])
    # Nothing built from a subject the scope does not list is written, whatever refuses the lookup.
    call["subject"] = canonical_subject(kind, call["subject"]) if listed else WITHHELD
    # A pause outlives the process that wrote it. A lookup refused by it only follows it, so it counts neither as
    # withheld nor at renewal.
    paused = run.pause_refusal(call["engagement"], call["run_id"], public_key, verified_scope)
    if paused is not None:
        return refuse([paused[0]], cls=paused[2], run_stopped=paused[1])
    if not listed:
        # Refused before the gate: the gate would refuse it too.
        result.withheld = True
        return refuse([WITHHELD_REASON], cls=failure.TARGET_CAUSED)
    verified_scope = audit.apply_halt(verified_scope)
    try:
        halted_status = stopped_by(chain(call["engagement"]), call["run_id"], asked_as(call), call["engagement"])
    except audit.LockTimeout as exc:
        # Knight's own lock, so never counted; the query entry is written if the lock is free by then.
        return refuse([str(exc)], "failed", cls=exc.failure_class)
    if halted_status is not None:
        return refuse([f"source {asked_as(call)} answered HTTP {halted_status} earlier in run {call['run_id']}, so it is stopped for the rest of the run"], cls=failure.TOOL, source_stopped=True)
    # The bundled Public Suffix List and RDAP bootstrap files are Knight's own: one it cannot read refuses the query as
    # infra_fatal, recorded and never counted at renewal, where an older Knight let it escape the lane unrecorded.
    suffixes_read = False
    try:
        if kind in ("domain", "hostname") and authorize.suffixes().registrable(call["subject"]) is None:
            return refuse([f"subject {call['subject']!r} is a public suffix, which no single organization holds"], cls=failure.POLICY)
        suffixes_read = True
        # The lookup's one read of the source's osint map: its parser and its rate come from this map too (parser_name
        # and source_lock take it and read no catalog of their own). The egress port (profile.egress_fields) and the
        # gate (gate.ask, which loads catalog/ from disk) still read the file again, so a catalog that changes after
        # this read can still change the lookup through them. A catalog the strict reader refuses
        # (tools.CatalogError) or one that cannot be read (run.CATALOG_UNREAD) is refused here with run.py's fixed words
        # and code (run.CATALOG_REFUSED), so nothing read from it reaches the chain; a tool that is no osint source
        # keeps its fixed reason.
        try:
            src = asked_row(call)
        except (tools.CatalogError, *run.CATALOG_UNREAD):
            return refuse([run.CATALOG_REFUSED_REASON], cls=failure.POLICY, code=run.CATALOG_REFUSED)
        except OsintError as exc:
            raise exc if isinstance(exc, SubjectError) else OsintError(NO_SERVICE if SERVICE in call else "the call names no osint source in the catalog") from None
        # The parser that reads the replies, named by that map: a source with no registered osint parser, or one its
        # profile does not name, is refused before the gate and the fetch, so nothing is sent for replies no parser
        # would read. Knight's own catalog and profile, so never counted.
        try:
            parser = parser_name(call["tool"], src)
        except OsintError as exc:
            return refuse([str(exc)], cls=failure.INFRA_FATAL)
        # Before the gate, as a public suffix is: the gate would pass a range the scope lists, and the broker's path
        # takes one address alone. Fixed text, so nothing of the subject is echoed. The source cannot answer for such a
        # subject, which the scope may well list, so the refusal is a lookup Knight will not make, class infra_fatal,
        # which a run credential never counts.
        if call["tool"] in ONE_ADDRESS_SOURCES and "/" in call["subject"]:
            return refuse([ONE_ADDRESS], cls=failure.INFRA_FATAL)
        if call["tool"] in IPV4_ONLY_SOURCES and ":" in call["subject"]:
            return refuse([IPV4_ONLY], cls=failure.INFRA_FATAL)
        if src.get("key") == "required" and src["questions"]:
            return refuse([KEY_WANTED], cls=failure.INFRA_FATAL)
        if src.get("offline"):
            raise OsintError(f"{call['tool']} is an offline source, and no offline source is built yet")
        call["destination"], url = destination(call["tool"], src, kind, call["subject"], verified_scope, via)
        # The gate judges the call on the port the guard opens, which the catalog names for the source.
        call |= {"egress_port": src["egress_port"]} if src.get("program") else profile.egress_fields(LANE, call["tool"], None, {})
        if call.get("egress_port") != EGRESS_PORT and not src.get("program"):
            raise OsintError(f"the catalog gives {call['tool']} no egress_port of {EGRESS_PORT}, the one port the osint guard opens")
    except OSError as exc:
        return refuse([f"cannot read a file Knight bundles: {exc}"], cls=failure.INFRA_FATAL)
    except (OsintError, authorize.AuthorizationError, ValueError) as exc:
        return refuse([str(exc)], cls=failure.POLICY if suffixes_read else failure.INFRA_FATAL)
    try:
        judged_by = _judged_scope(call, src, verified_scope, prover, public_key)
    except (audit.AuditError, authorize.AuthorizationError, UnicodeDecodeError) as exc:
        return refuse([f"the subject's owner could not be checked, so nobody is asked: {exc}"], "failed", cls=failure.of_error(exc, failure.POLICY))
    # A lookup bound to this thread (observe.bind, knightd's pump) is named in its qualify stage, its opa eval in flight.
    with observe.stage("qualify"), observe.in_flight("opa eval"):
        verdict = gate.ask(call, judged_by)
    if not verdict.allow:
        return refuse_gate(verdict)
    # A run paused or a lane stopped since this call was handed over: nothing resolved, no wait, nothing sent.
    stop = run_or_lane()
    if stop:
        return refuse([stop[0]], cls=failure.MARKS[stop[1]], **{stop[1]: True})
    if held is not None and held():
        return held_back()
    try:
        call["destination_address"] = resolver(call["destination"])
    except OsintError as exc:
        return refuse([str(exc)], "failed", cls=failure.INFRA_TRANSIENT)
    with observe.stage("qualify"), observe.in_flight("opa eval"):
        verdict = gate.ask(call, judged_by)
    if not verdict.allow:
        # A destination address the gate refuses is the kind of refusal a poisoned answer causes, so the dispatcher counts it.
        return refuse_gate(verdict)
    # The gate refuses only special ranges, so an address on this machine's own network or prefix passes it, in either
    # family. Asked once the gate has passed the address, so a refusal the gate counts keeps its class, and before any
    # guard, classed as a resolve failure is: no target caused it. A machine whose addresses cannot be read refuses too.
    try:
        where = own_destination(call["destination_address"])
    except (authorize.AuthorizationError, ValueError) as exc:
        return refuse([str(exc)], cls=failure.INFRA_TRANSIENT)
    if where is not None:
        return refuse([f"{call['destination']} resolves to {call['destination_address']}, {where}; a lookup never goes to this machine's own network"], cls=failure.INFRA_TRANSIENT)
    interval = interval_seconds(src)
    selectors = dkim_selectors(verified_scope, call["subject"]) if call["tool"] == "mail_posture" else []
    def unready(exc: Exception) -> Result:
        if isinstance(exc, images.BuildCut):
            # A build the window cut is the window's, filed as osint's other window ends.
            reported["cause"] = credential.WINDOW_CLOSED
            return refuse([str(exc)], "halted", cls=failure.POLICY)
        # A daemon that does not answer may answer later; a profile, image or guard Knight cannot make ready is its own.
        cls = failure.INFRA_TRANSIENT if isinstance(exc, daemons.DaemonError) else failure.INFRA_FATAL
        return refuse([str(exc)], "failed", cls=cls)

    try:
        # The backend names its daemon once for the lookup, so its image, guard, broker and fetcher all reach that one.
        box = container.backend()
        prof = _held_to_its_road(call, src, profile.load(LANE, call["tool"]))
    except (daemons.DaemonError, profile.ProfileError, images.ImageError, guard.GuardError) as exc:
        return unready(exc)
    if prof.broker is not None:
        # A lookup whose profile names a broker sends the engagement's key for its source, through the call's broker
        # alone. Before any image, the source's lock and the rate wait, with nothing sent: the chain must name the
        # source's key (stored_keys) and the key file's clear id must be that one. Neither opens the key.
        try:
            named = stored_keys(call["engagement"]).get(call["tool"])
            filed = record_store.tool_key_id(call["engagement"], call["tool"])
        except audit.LockTimeout as exc:
            return refuse([str(exc)], "failed", cls=exc.failure_class)
        except record_store.RecordError as exc:
            return refuse([str(exc)], cls=failure.INFRA_FATAL)
        if named is None or filed != named:
            # The operator's setup, which a run credential never counts.
            return refuse([_keyless(call["engagement"], call["tool"], named, filed)], cls=failure.OPERATOR, code=TOOL_KEY_MISSING)
        call["key_id"] = named
        # The broker connects to the address the gate passed for the destination, so its host is that destination,
        # one of the source's catalog endpoints; a profile that names another is Knight's own.
        host = prof.broker.get("host")
        if host not in (src.get("endpoints") or []) or host != call["destination"]:
            return refuse([f"the broker map of source {call['tool']} names host {host!r}, which is not {call['destination']}, the catalog endpoint the gate passed for this lookup"], cls=failure.INFRA_FATAL)
        # The key's age and its budget across calls, read from the chain before any image, the source's lock and the
        # rate wait, with nothing sent and nothing opened: a key too old is the operator's to replace and a spent budget
        # theirs to raise or wait out, and neither is counted. The age runs from the chain's tool_key entry alone, since
        # the chain is signed and kept whole and the event log is neither.
        try:
            key_max_days = key_max_age_days(verified_scope)
        except OsintError as exc:
            return refuse([str(exc)], cls=failure.OPERATOR)
        try:
            held_entries = chain(call["engagement"])
        except audit.LockTimeout as exc:
            return refuse([str(exc)], "failed", cls=exc.failure_class)
        aged = key_age_refusal(held_entries, call["tool"], named, key_max_days, now())
        if aged is not None:
            return refuse([aged], cls=failure.OPERATOR, code=KEY_TOO_OLD, max_age=key_max_days)
        spent = budget_refusal(held_entries, call["tool"], named, prof.broker, now())
        if spent is not None:
            eventlog.emit("key_budget_spent", engagement=call["engagement"], call_id=call_id, source=call["tool"], key_id=named)
            return refuse([spent], cls=failure.OPERATOR, code=KEY_BUDGET_SPENT)
    broker_image = ""
    try:
        argv = prof.argv({}, {
            "subject": call["subject"],
            "subject_kind": kind,
            "osint.url": url,
            "osint.interval_seconds": f"{interval:g}",
            "osint.dkim_selectors": ",".join(selectors) or ".",
            "resolved_ip": call["destination_address"],
            # The fetcher of a brokered lookup asks the call's broker on loopback, at the broker module's one address.
            **({profile.BROKER_SLOT: brokers.URL} if prof.broker is not None else {}),
            **({profile.SERVICE_SLOT: src["word"], **run.PROXY_SLOTS} if prof.proxy is not None else {}),
        })
        with observe.stage("prepare"), images.builds_until(credential.window_end(verified_scope)):
            image = box.image(prof, call["engagement"])
            guard_image = box.guard_image(call["engagement"])
            # OOM-FC: the fetcher carries a call id, so it runs a holder; ready its image here,
            # before the claim, as the guard's is, so a daemon that cannot build or load it refuses before the tool runs.
            holder_image = box.holder_image(call["engagement"])
            if prof.broker is not None:
                broker_image = _broker_image(box, call["engagement"])
            proxy_image = run.proxy_image(box, call["engagement"], None) if prof.proxy is not None else ""
        # After the images and before the rate wait, as run.execute asks it before its claim: a daemon that is not
        # there costs no wait, and every query from here on names the one that runs the fetcher.
        ident = box.identity()
    except (daemons.DaemonError, profile.ProfileError, images.ImageError, guard.GuardError) as exc:
        return unready(exc)
    call["daemon"] = {k: ident[k] for k in ("name", "host", "id")}
    # Decision 0007 as run.execute applies it, with no override for a lookup: every source is recon class today
    # (catalog, check_repo and gate), so this refuses nothing yet, and confined_vm is never an osint basis.
    refused, _ = run.rootless_refusal(prof, ident, allow_rootful=False)
    if refused:
        return refuse([refused], cls=failure.POLICY)
    # The images can take minutes to make ready: a hold that landed meanwhile ends the lookup before the writer card
    # and the tool set, which may write to the chain.
    if held is not None and held():
        return held_back()
    # The facts record and the evidence are sealed to the engagement's key, so the writer card comes before the start;
    # a lookup that cannot have one is refused infra_fatal, which renewal never counts (keystore.ensure).
    try:
        keystore.ensure(call["engagement"], scope=verified_scope)
    except audit.LockTimeout as exc:
        return refuse([str(exc)], "failed", cls=exc.failure_class)
    except keystore.KeystoreError as exc:
        # The chain may be gone with a store still sealed under its old key (the store-only state): `refuse` checks for
        # that in one place and records nothing then, as it does for every earlier refusal of this lookup, so a backup
        # restore has no fresh chain to overwrite. A refusal with no sealed store (passphrase custody with no key, say)
        # still records its one osint_query entry, as every refused lookup does; every later create still refuses, so
        # nothing fails open (known-gaps.md).
        return refuse([str(exc)], cls=failure.INFRA_FATAL)
    # Before the start, the chain names the tools in force as run.execute records them (GA-305a). A lookup runs only
    # Knight's own images, and its entry names the same lock hash and tools, so a call after it at that lock writes none.
    # Tools Knight cannot name (ToolSetError) leave the lookup to go on with no entry, since it runs none of them.
    try:
        supply.record_tool_set(call["engagement"])
    except supply.ToolSetError:
        pass
    except (audit.AuditError, UnicodeDecodeError) as exc:
        return refuse([f"the audit chain cannot take the tool set, so no lookup runs: {exc}"], "failed", cls=failure.of_error(exc, failure.POLICY))

    marks: dict[str, bool] = {}
    it = "program" if src.get("program") else "fetch"  # what runs, in the reasons below

    def stopped(guard_up: bool) -> str | None:
        # Asked just before the guard starts and again once it is up, in one order: the halt, the run, the lane.
        if audit.halted(call["engagement"]):
            return f"engagement halted by kill switch before the {it} started"
        stop = run_or_lane()
        if stop is None:
            return None
        # The stop was decided once, by the run or at the decoy; this call only follows it.
        marks[stop[1]] = True
        return stop[0]

    # From reading the chain for the rate to recording the reply, one holder per source, across processes.
    with contextlib.ExitStack() as holding:
        try:
            lock = holding.enter_context(source_lock(asked_as(call), src))
        except audit.LockTimeout as exc:
            # Nothing was read for the rate and nothing sent: Knight's own lock, so the refusal is never counted.
            return refuse([str(exc)], "failed", cls=exc.failure_class)
        try:
            entries = chain(call["engagement"])
        except audit.LockTimeout as exc:
            return refuse([str(exc)], "failed", cls=exc.failure_class)
        halted_status = stopped_by(entries, call["run_id"], asked_as(call), call["engagement"])
        if halted_status is not None:
            return refuse([f"source {asked_as(call)} answered HTTP {halted_status} earlier in run {call['run_id']}, so it is stopped for the rest of the run"], cls=failure.TOOL, source_stopped=True)
        if prof.broker is not None:
            # Read again under the lock, so a lookup of the same key that took it first and spent the budget is counted.
            spent = budget_refusal(entries, call["tool"], call["key_id"], prof.broker, now())
            if spent is not None:
                eventlog.emit("key_budget_spent", engagement=call["engagement"], call_id=call_id, source=call["tool"], key_id=call["key_id"])
                return refuse([spent], cls=failure.OPERATOR, code=KEY_BUDGET_SPENT)
        # The longer of two waits: from this engagement's last query, and from the last send by any engagement.
        at = now()
        wait = wait_needed(entries, asked_as(call), interval, at)
        last = lock.last_sent(at.timestamp())
        if last is not None:
            wait = max(wait, interval - (at.timestamp() - last))
        if wait > 0:
            sleep(wait)
        # A scope signed again while this lookup got ready or waited: asked first, since the read can take a while.
        signed_again = scope_moved() if scope_moved is not None else None
        if signed_again is not None:
            return refuse([signed_again[0]], cls=failure.POLICY if signed_again[1] else failure.OPERATOR, **({"run_stopped": True} if signed_again[1] else {}))
        # The wait can last the source's whole interval, 12 seconds for crt.sh: a run paused or a lane stopped in
        # that time reaches no container, and the lock stamps no send.
        stop = run_or_lane()
        if stop:
            return refuse([stop[0]], cls=failure.MARKS[stop[1]], **{stop[1]: True})
        # The caller's hold, asked just before the start entry and once more under the chain's lock as it is appended:
        # a hold that landed during the wait hands the lookup back with nothing sent and nothing written, and the lock
        # stamps no send.
        if held is not None and held():
            return held_back()
        # The start is this lookup's commit: no claim, no spend and no address slot in this lane, whose slot is the
        # source's lock held here. Its hard deadline counts from now: the profile's timeout plus
        # commit.TOOL_GRACE_SECONDS, never past the window end; the fetcher and its guard carry it as a label.
        window_end = credential.window_end(verified_scope)
        if window_end is None and isinstance(verified_scope.get("window"), dict):
            # scope.verify and the gate refuse such a scope; here, as at a tool call's commit, no end is not read as no limit.
            return refuse([commit.WINDOW_UNREAD], cls=failure.POLICY)
        hard = commit.deadline_after(now(), prof.timeout_seconds, window_end)
        # Whether the hard deadline is the window end, so a fetch cut or never started there was stopped by the window.
        window_bound = commit.window_bound(hard, window_end)
        # Before the fetcher's guard, under the lock: a halt reads the open starts to find every daemon that may run
        # this engagement's work, the fetcher's included, even when the process running this lookup dies, and
        # knight reconcile finds the call's containers by the call id it records. A closed engagement takes no start: close may
        # have landed since the gate answered, and a start after it would stand in a closed chain, or begin a new one.
        held_under_lock: list[bool] = []
        unanswered: list[str] = []

        try:
            with observe.stage("commit"), observe.in_flight("chain lock wait"):
                started = audit.append(call["engagement"], audit.CALL_STARTED, {
                    "call_id": call_id, "run_id": call["run_id"], "lane": LANE, "tool": call["tool"], "plan": None, "daemon": call["daemon"], **({SERVICE: call[SERVICE]} if SERVICE in call else {}),
                    "address": call["destination_address"], "deadline": hard.strftime(commit.DEADLINE_FORMAT),
                    # Only under admin mode, so every other start keeps its shape (commit.py entry_data).
                    **({"anchor_admin": True, "anchor_sha256": pinned.sha256} if pinned is not None and pinned.admin else {}),
                    # Only for a brokered lookup, so every other start keeps its shape: the id of the key it runs with,
                    # and the max age that key was held to, which knight doctor reads its warning from.
                    **({"key_id": call["key_id"], "key_max_age_days": key_max_days} if "key_id" in call else {}),
                }, check=audit.not_closed(call["engagement"], lambda chained: _start_refusal(call["engagement"], chained, held, held_under_lock, unanswered, public_key, verified_scope)))
        except audit.AuditError:
            if held_under_lock:
                return held_back()
            if unanswered:
                return refuse(unanswered, cls=failure.POLICY, run_stopped=True)
            raise
        call["start_entry"] = started["seq"]
        # One construction site for every source and every redirect hop: each guard opens the port the gate passed alone. The
        # guard drops all traffic and exits commit.GUARD_GRACE_SECONDS after the hard deadline, never past the window end.
        until = commit.guard_until(hard, window_end)
        isolation = container.Isolation(
            guard.EGRESS_NETWORK, call["run_id"], call["engagement"], LANE, allowed=call["destination_address"], port=call["egress_port"], guard_image=guard_image,
            call_id=call_id, attempt=ATTEMPT, deadline=hard, until=until, holder_image=holder_image, daemon_id=ident["id"],
        )
        launch = None
        if prof.broker is not None:
            # The key is opened only now, after the start that names its id, so a halt or knight reconcile finds the
            # call whose broker holds it. It leaves this process on the broker's standard input alone (broker.start),
            # which zeroes it; a refusal before that zeroes it here. Nothing was sent, so a refusal is never counted.
            try:
                key_id, key = record_store.open_tool_key(call["engagement"], call["tool"])
            except record_store.RecordError as exc:
                return refuse([str(exc)], cls=failure.INFRA_FATAL)
            try:
                if key_id != call["key_id"]:
                    raise brokers.BrokerError(f"the API key file of source {call['tool']} now holds key id {key_id}, and this lookup started with {call['key_id']}")
                spec = brokers.spec_for(prof, call, key_id, until=until, interval=interval)
                launch = brokers.Launch(spec, brokers.Credential(key_id, key), broker_image)
            except brokers.BrokerError as exc:
                key[:] = bytes(len(key))
                return refuse([str(exc)], cls=failure.INFRA_FATAL)
            eventlog.emit("key_opened", engagement=call["engagement"], call_id=call_id, source=call["tool"], key_id=key_id)
        door = None
        if prof.proxy is not None:
            try:
                door = _door(call, call_id, prof, src, until, interval, proxy_image)
            except (egress.EgressError, egress.ProxyError, audit.AuditError, UnicodeDecodeError) as exc:
                return refuse([f"the lookup's egress proxy could not be made, so nothing was asked: {exc}"], cls=failure.of_error(exc, failure.INFRA_FATAL))
            holding.callback(door.issued.leaf.zero)
        try:
            # No fetch runs past its hard deadline, as run.execute caps a tool: box.run cuts the profile's timeout to the seconds left
            # before it, once the guard is up, and starts none after it. The container ran, so questions may have gone out, whatever
            # came of it: `ran` notes the start and stamps the send, which is stamped again before the lock goes, as the last question
            # may be minutes younger. A brokered lookup's broker starts after its guard, before the fetcher, and closes before the guard goes.
            fetched: list[bool] = []

            def ran() -> None:
                fetched.append(True)
                lock.sent(now().timestamp())

            holding.callback(lambda: lock.sent(now().timestamp()) if fetched else None)
            outcome = box.run(
                prof, argv, image, isolation, name=f"knight-{call_id}-{ATTEMPT}", timeout=prof.timeout_seconds, stopped=stopped,
                ran=ran, deadline=hard, clock=now, broker=launch, **({} if door is None else {"egress": door}),
            )
        except (guard.GuardError, daemons.DaemonError) as exc:
            # A guard that failed to start and may still stand keeps the start open, named (guard.left_of).
            return refuse([guard.words_with_left(exc)], "failed", cls=failure.INFRA_TRANSIENT, **({"unstopped": True} if guard.left_of(exc) else {}))
        except (brokers.BrokerError, egress.ProxyError) as exc:
            said, status, cls, gone = _not_ready(exc, call["engagement"], lane_stopped() if lane_stopped else None)
            return refuse([said], status, cls=cls, **gone)
        except container.RunError as exc:
            # The container ran, so questions may have gone out: recorded as sent, so the rate holds for the next call.
            # A fetch whose only failure was its guard's removal finished; one whose kill or guard removal its daemon
            # did not confirm keeps its start open (audit.open_starts).
            unstopped = {"unstopped": True} if isinstance(exc, container.UnstoppedError) else {}
            if prof.broker is not None:
                if not exc.broker_started:
                    # The run error was raised before the broker ever started (a holder fault, a pre-commit refusal):
                    # no broker ran, so no request went out and the key's budget is not charged.
                    reported.update(broker_counts(None))
                else:
                    # A broker box.run started is closed and its report read before box.run raises, and the RunError
                    # carries that report (container.RunError.broker); with none read the counts are unknown and lost.
                    reported.update(broker_counts(exc.broker, lost=exc.broker is None))
                broker_events(call["engagement"], call_id, call["tool"], reported)
            if exc.window_cut and window_bound:
                # The fetch ran into the window end and was killed there: the window stopped it, as a halt would. A cut
                # at a hard deadline before the window end is the fetcher's own timeout, as the profile's would be.
                said = f"the engagement window ended at {verified_scope['window']['end']} while the {it} ran: {exc}"
                before = _asked_before(call, verified_scope, exc.egress, door.spec, result, said, failure.POLICY, call_id=call_id, **unstopped) if door is not None else 0
                _query(call, call_id=call_id, sent=bool(fetched), status="halted", reasons=[said], cause=credential.WINDOW_CLOSED, **unstopped, **reported, failure_class=failure.POLICY)
                result.status, result.reasons, result.queries, result.failure_class = "halted", [said], before + 1, failure.POLICY
                return result
            if not fetched:
                said = f"no {it} ran: {exc}"
            elif isinstance(exc.__cause__, guard.GuardError):
                said = f"the {it} ran, but {exc}"
            else:
                said = f"the {it} was cut off: {exc}"
            # Cut off at its timeout is the fetcher's own failure, as a tool's is; anything else is the guard or the daemon.
            cls = failure.TOOL if isinstance(exc.__cause__, subprocess.TimeoutExpired) else failure.INFRA_TRANSIENT
            before = _asked_before(call, verified_scope, exc.egress, door.spec, result, said, cls, call_id=call_id, **unstopped) if door is not None else 0
            _query(call, call_id=call_id, sent=bool(fetched), status="failed", reasons=[said], **unstopped, **reported, failure_class=cls)
            result.status, result.reasons, result.queries, result.failure_class = "failed", [str(exc)], before + 1, cls
            return result
        if prof.broker is not None:
            # Every query written from here on says what the call's broker reported, or that its report was lost.
            reported.update(broker_counts(outcome.broker))
            broker_events(call["engagement"], call_id, call["tool"], reported)
        if outcome.closed and not window_bound:
            # The guard came up after a hard deadline before the window end, which only a wall clock that jumped (a sleep
            # of the host) or a guard that took longer than the fetcher's whole timeout can do: Knight's own timing, so
            # nothing was sent and the lookup can be run again.
            said = f"the call's hard deadline {hard.strftime(commit.DEADLINE_FORMAT)} passed before its {it} started"
            return refuse([said], cls=failure.INFRA_TRANSIENT, unstopped=outcome.unstopped)
        if outcome.closed:
            # The guard came up after the window ended, so the fetch never started and nothing was sent.
            said = f"the engagement window ended at {verified_scope['window']['end']} before the {it} started"
            _query(call, call_id=call_id, sent=False, status="halted", reasons=[said], cause=credential.WINDOW_CLOSED, **({"unstopped": True} if outcome.unstopped else {}), **reported, failure_class=failure.POLICY)
            result.status, result.reasons, result.failure_class = "halted", [said], failure.POLICY
            return result
        if outcome.stopped:
            # A run or lane stop is followed and refused, as run.execute refuses it; only the kill switch reads as halted.
            cls = failure.DECOY if marks.get("lane_stopped") and not marks.get("run_stopped") else failure.POLICY
            return refuse([outcome.stopped], "refused" if marks else "halted", cls=cls, **marks, **({"unstopped": True} if outcome.unstopped else {}))
        # A fetch that finished keeps its reply when only its guard's removal was not confirmed: every query it records
        # says so, so none of them closes the start (audit.open_starts) and the next halt dials the daemon.
        after = {"unstopped": True, "cleanup": outcome.cleanup} if outcome.cleanup else {}
        after.update(reported)
        # The memory verdict for the fetcher's container (OOM-FC), judged here, before _record writes any query, so each
        # reply's query of a fetch that was not clean is written failed with the reason and class run.execute gives a
        # tool: a halt, a crash or a close before the query below leaves none done.
        memory, code = outcome.memory, outcome.proc.returncode if outcome.proc is not None else None
        mem_verdict = run.memory_verdict(
            memory.oom_killed if memory is not None else None,
            memory.counted if memory is not None else None,
        )
        judged: tuple[str, str, str] | None = None
        reason = mem_verdict.reason
        if mem_verdict.outcome == "killed" and reason is not None:
            judged = (reason, failure.TOOL, reason)
        elif mem_verdict.outcome == "unknown" and reason is not None:
            detail = run._unreadable_detail(memory)
            judged = (reason, failure.INFRA_TRANSIENT, reason + (f" ({'; '.join(detail)})" if detail else ""))
        with observe.stage("collect"):
            recorded = _record(call, verified_scope, outcome.proc, result, judged=judged[:2] if judged is not None else None, door=(outcome.egress, door.spec) if door is not None else None, call_id=call_id, **after)
    # A halt or a lane stop kills the lane's containers, this fetcher's among them. What it wrote before it died is
    # recorded as queries and never kept as facts, as run.execute stores a killed tool's output and parses none of it.
    # When its memory record named a kill or could not be read, _record wrote those queries failed, so none reads done.
    killed = lane_stopped() if lane_stopped else None
    if audit.halted(call["engagement"]) or killed:
        result.status, result.failure_class = "halted", failure.DECOY if killed else failure.POLICY
        result.reasons = [f"{killed}; this call's container was killed" if killed else f"the engagement was halted while the {it} ran; its container was killed"]
        return result
    # Then the memory verdict, as run.execute judges a tool's: a fetcher whose child the memory limit killed can still
    # exit 0 with well-formed replies, so a killed verdict fails the lookup whatever it exited, as the tool's (the class
    # of a 137), and an unknown verdict fails it closed. The replies' queries are already in the chain, failed by the
    # judgment above, with the hashes of what came back; one more query says why, no fact is kept and no redirect is
    # followed. docker run's own exits (run.DOCKER_EXITS) with an unknown verdict and no reply, when the fetcher's
    # container never started, keep the failure _record gave them, as run.execute keeps Docker's own error (Row
    # 13: a fetcher that started and exited 125 to 127 itself fails closed with the verdict's reason, as a
    # tool call does, read from the State's StartedAt into container.MemoryRecord.started through run._docker_own).
    if judged is not None and (mem_verdict.outcome == "killed" or recorded is not None
                               or not run._docker_own(code, memory.started if memory is not None else None)):
        reason, cls, said = judged
        result.reasons, result.failure_class = [reason], cls
        _query(call, call_id=call_id, status="failed", reasons=[said], failure_class=cls, **after)
        result.status, result.queries = "failed", result.queries + 1
        return result
    if recorded is None:
        return result
    envs, hashes = recorded
    first = envs[0]
    if call["tool"] == "rdap" and first["status"] in REDIRECTS and redirects > 0:
        nxt = _redirect_base(first["location"])
        if nxt is None:
            # The registry chose the Location, so the reason names it only by its length and SHA-256, never its text.
            to = f"a Location of {first['location_sent']}" if first["location_sent"] else "nowhere"
            moved = f"the registry redirected to {to}, which no bundled bootstrap file names"
            result.status, result.reasons, result.failure_class = "failed", [moved], failure.TOOL
            return result
        again = {k: call[k] for k in CALL_FIELDS}
        # The next hop is a call of its own, checked like the first, and it follows the same run and lane stops and asks
        # the caller's hold the same way.
        hop = execute(again, verified_scope, lane_stopped=lane_stopped, run_stopped=run_stopped, resolver=resolver, sleep=sleep, now=now, via=nxt, redirects=redirects - 1, public_key=public_key, held=held, at_decoy=at_decoy, scope_moved=scope_moved)
        if hop.held_back:
            # The first fetch wrote its start and its query, so the lookup cannot go back to queued: the held hop is a
            # refusal of its own, recorded, and the lookup finishes with it.
            _query(again, call_id=call_id, sent=False, status="refused", reasons=[run.HELD_BEFORE_COMMIT], failure_class=failure.OPERATOR)
            hop.held_back, hop.queries = False, 1
        return hop
    printed = None if outcome.egress is None else (outcome.proc.stdout[: container.MAX_OUTPUT], _program_short(outcome.egress, envs, outcome.proc, call[SERVICE], src["counts"], src["stops"]))
    return _keep_facts(call, verified_scope, envs, hashes, kind, selectors, result, parser, printed=printed, call_id=call_id, **after)


def _record(call: dict[str, Any], scope: dict[str, Any], proc: Any, result: Result, judged: tuple[str, str] | None = None, door: tuple[egress.Report | None, egress.Spec] | None = None, **after: Any) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]] | None:
    """Record every question the fetcher reports, and stop the source on a 403 or 429, or on the statuses its service's row
    names (egress.STOPS). None when nothing usable came back.

    `judged` is the reason and the failure class _execute read from the fetcher's memory record, when it named a kill
    or could not be read: each reply's query is then written failed with that reason first and that class, and keeps
    its hash and its kept raw body as a clean fetch's does. `after` is written into every query recorded here: the
    lookup's `call_id`, `unstopped` and `cleanup` for a fetch whose guard's removal was not confirmed, and a brokered
    lookup's broker counts (broker_counts). `door` is what a program's egress proxy reported and was told: the questions of
    such a lookup are read from it (door_envelopes) and never from what the program printed.
    """
    engagement = call["engagement"]
    stops = door[1].stops if door is not None else STOP_STATUSES
    answered = answers_of(stops)
    block = scope.get("osint") if isinstance(scope.get("osint"), dict) else {}
    try:
        envs = envelopes(proc.stdout[: container.MAX_OUTPUT]) if door is None else door_envelopes(*door)
    except parse.ParseError as exc:
        what = "the fetcher's output" if door is None else "the egress proxy's report"
        _query(call, sent=True, status="failed", reasons=[f"{what} was refused: {exc}"], failure_class=failure.TOOL, **after)
        result.status, result.reasons, result.queries, result.failure_class = "failed", [str(exc)], 1, failure.TOOL
        return None
    if not envs:
        why = f"the fetcher exited with {proc.returncode} and asked nothing" if door is None or door[0] is None else str(door_short(door[0], stops))
        _query(call, status="failed", reasons=[why], failure_class=failure.TOOL, **after)
        result.status, result.reasons, result.queries, result.failure_class = "failed", [why], 1, failure.TOOL
        return None
    hashes: dict[str, dict[str, Any]] = {}
    stop = next((env["status"] for env in envs if env["status"] in stops), None if door is None or door[0] is None else cut_stop(door[0]))
    if stop is not None:
        # The stop first: each entry below can fail, and the one that says the source is stopped comes last.
        _STOPPED_HERE.setdefault((str(audit.chain_path(engagement)), call["run_id"], asked_as(call)), stop)
    for env in envs:
        body = env["body"]
        digest = hashlib.sha256(body).hexdigest() if body is not None else None
        # A bucket's permissions name each person who holds one, so no reply about a bucket is kept, whatever the scope says.
        if body is not None and block.get("keep_raw") is True and digest and call["subject_kind"] != "bucket":
            keep_raw(engagement, digest, body)
        coded: dict[str, str] = {}
        setup = SETUP_STATUSES.get(call["tool"], {}).get(env["status"]) if not env["skipped"] and not env["error"] else None
        if env["skipped"]:
            status, reasons, coded["reason_code"] = "skipped", ["the fetcher skipped the question"], FETCH_SKIPPED
        elif env["error"] and door is not None:
            # The harness's own words (door_envelopes), which hold nothing a service wrote.
            status, reasons = "failed", [env["error"]]
        elif env["error"]:
            # A reply cut off at its deadline keeps its status line and the bytes that arrived.
            status, reasons, coded["reason_code"] = "failed", ["the fetcher reported an error"], FETCH_ERROR
        elif env["status"] is None:
            status, reasons = "failed", ["no HTTP status"]
        elif setup is not None:
            # The operator's account setup (SETUP_STATUSES), so the query is class operator and nothing counts it.
            status, reasons = "failed", [setup]
        else:
            status, reasons = ("done" if env["status"] in answered else "failed"), ([] if env["status"] in answered else [f"HTTP {env['status']}"])
        if coded:
            detail = {"question": env["question"], "error": env["error"], "skipped": env["skipped"]}
            coded["detail_sha256"] = record_store.store_evidence(engagement, (json.dumps(detail, indent=2, sort_keys=True) + "\n").encode())
        classed = {"failure_class": failure.OPERATOR} if setup is not None else {}
        if setup is None and status == "failed" and not coded and _transient(call["tool"], env["status"]):
            classed = {"failure_class": failure.INFRA_TRANSIENT}
        if judged is not None:
            # A fetch that was not clean: no reply's query reads done, and the reply's own reason follows the record's.
            status, reasons, classed = "failed", [judged[0], *reasons], {"failure_class": judged[1]}
        entry = _query(call, question=env["question"], sent=not env["skipped"], status=status, http_status=env["status"], started=env["started"],
                       request_bytes=env["request_bytes"], response_bytes=env["response_bytes"], response_sha256=digest, reasons=reasons, **coded, **classed, **after)
        hashes[env["question"]] = {"response_sha256": digest, "audit_seq": entry["seq"]}
    result.queries = len(envs)
    if stop is not None:
        audit.append(engagement, STOPPED, {"run_id": call["run_id"], **_asker(call), "http_status": stop})
        result.stopped = stop
    return envs, hashes


def _transient(tool: str, status: Any) -> bool:
    """Whether `status` is a 429 or 5xx answer from a source whose such answers are its own load (TRANSIENT_SOURCES)."""
    return tool in TRANSIENT_SOURCES and type(status) is int and (status == 429 or 500 <= status <= 599)


def _keep_facts(call: dict[str, Any], scope: dict[str, Any], envs: list[dict[str, Any]], hashes: dict[str, dict[str, Any]], kind: str, selectors: list[str], result: Result, parser: str, printed: tuple[bytes, str | None] | None = None, **after: Any) -> Result:
    """Parse the replies with `parser`, the name _execute read from the catalog before the fetch, check the facts
    against its declaration and keep them in a sealed record that names it.

    `after` is what _record wrote into every query of the fetch, the lookup's `call_id` among it; a parse the bound
    refused writes it into its own query too. `printed` is what a program wrote on its standard output, which its parser
    reads in place of the replies, and why its names are not all the service holds, or None (_program_short; what the names
    themselves show joins it here, _names_short): such a lookup keeps the names
    it has and fails, in the record, in one more query and in its result, so a list cut short never reads as a whole one."""
    engagement = call["engagement"]
    block = scope.get("osint") if isinstance(scope.get("osint"), dict) else {}
    verdict = buckets.judged(envs, call["subject"]) if kind == "bucket" else None
    if verdict is None and not any(e["status"] == 200 and e["body"] is not None for e in envs):
        result.status = "failed"
        setup = [s for e in envs if not e["skipped"] and not e["error"] and (s := SETUP_STATUSES.get(call["tool"], {}).get(e["status"])) is not None]
        if setup:
            # The operator's setup, never the subject's doing: a run credential never counts class operator.
            result.reasons, result.failure_class = setup[:1], failure.OPERATOR
            return result
        result.reasons = [f"{e['question']}: {e['skipped'] or e['error'] or ('HTTP ' + str(e['status']))}" for e in envs]
        if any(not e["skipped"] and not e["error"] and _transient(call["tool"], e["status"]) for e in envs):
            # The source's own load, never the subject's doing (TRANSIENT_SOURCES).
            result.failure_class = failure.INFRA_TRANSIENT
        return result
    red = osint_parse.Redactor(token_key(engagement), block.get("personal_data", "redact"))
    try:
        started = time.monotonic()
        read = envs if printed is None else [{"question": call["tool"], "status": 200, "body": _handed(call, envs, verdict, printed[0])}]
        parsed = _facts(parser, read, call["subject"], kind, selectors, red, _listed_names(scope))
        # How long the bounded parse took, its fork, wait and reap included, in whole milliseconds.
        # The query entries are already in the chain, so the time goes in the facts entry written below.
        parse_ms = round((time.monotonic() - started) * 1000)
        # The check runs before the loop below pops question and adds candidate and provenance, so it reads the
        # parser's own result.
        parsers.check_facts(parser, parsed)
    except parsers.FieldError:
        # FieldError is a ParseError, so it is caught first: Knight's own fault, never the subject's, so neither the
        # injection pause nor a run credential counts it (decision 0039).
        result.status = "failed"
        result.reasons = [FACTS_REFUSED]
        result.failure_class = failure.INFRA_FATAL
        return result
    except parse.ParseError as exc:
        result.status, result.reasons = "failed", [f"parser refused the reply: {exc}"]
        return result
    except ParseBoundError as exc:
        # A limit of Knight's on its own parse (_bounded_facts). A reply can cost more than the bound, so a refusal
        # other than BOUND_UNSET may be the reply's doing, and the reason code says which bound fired. Neither the
        # injection pause nor a run credential counts it as yet; the reason and the code are fixed text, so nothing of
        # the reply reaches them. The reply's queries are already in the chain, so the code goes in one more query of
        # the lookup, as its reason_code, the field a fetcher failure writes (FETCH_ERROR).
        result.status, result.reasons, result.failure_class = "failed", [PARSE_BOUND], failure.INFRA_FATAL
        result.reason_code = exc.code
        _query(call, status="failed", reasons=[PARSE_BOUND], reason_code=exc.code, failure_class=failure.INFRA_FATAL, **after)
        result.queries += 1
        return result
    short = None if printed is None else (buckets.short(verdict, call["subject"], parsed) if verdict is not None else None) or printed[1] or (dnsnames.short(parsed["counts"]) if call["tool"] == LOOKS_UP else _names_short(parsed["counts"], envs) if verdict is None else None)
    facts = []
    for fact in parsed["facts"]:
        question = fact.pop("question", None)
        asked = [question] if question else ([q for q in hashes if hashes[q]["response_sha256"]] if call["tool"] == "mail_posture" or printed is not None else [envs[0]["question"]])
        # Names and address ranges are candidates: found, never targets until the scope lists them and is signed again.
        fact["candidate"] = fact["kind"] in ("name", "address_range")
        fact["provenance"] = {
            **_asker(call),
            "subject_kind": kind,
            "subject": call["subject"],
            "destination": call["destination"],
            "queries": [{"question": q, **hashes[q]} for q in asked if q in hashes],
        }
        facts.append(fact)
    people = red.summary()
    record = {
        "time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "engagement": engagement,
        "run_id": call["run_id"],
        "source": asked_as(call),
        "program": call["tool"],
        "not_whole": short,
        # The parser _facts ran on the reply; the facts entry covers it through the record's hash.
        "parser": parser,
        "subject_kind": kind,
        "subject": call["subject"],
        "destination": call["destination"],
        "destination_address": call["destination_address"],
        "daemon": call["daemon"],
        "start_entry": call["start_entry"],
        "facts": facts,
        "counts": parsed["counts"],
        "people": people,
    }
    # Only a program's record says who asked, and only a list that was cut short says why.
    for key, said in (("program", SERVICE in call), ("not_whole", bool(short))):
        if not said:
            del record[key]
    raw = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    # The record is stored once, sealed; evidence_sha256 names that same record (records.Reader.vouched_osint checks it).
    path, record_sha256 = record_store.write_osint_record(engagement, f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}-{call['tool']}.json", raw)
    candidates = sum(f["candidate"] for f in facts)
    audit.append(engagement, FACTS, {
        "run_id": call["run_id"], **_asker(call), "subject_kind": kind, "subject": call["subject"],
        "record": path.name, "record_sha256": record_sha256, "evidence_sha256": record_sha256,
        "facts": len(facts), "candidates": candidates, "people": sum(people["people_by_category"].values()),
        "parse_ms": parse_ms,
    })
    failed = [e for e in envs if e["status"] != 200 or e["error"]] if verdict is None else []
    result.status = "failed" if failed and not facts else "done"
    result.reasons = [f"{e['question']}: {e['skipped'] or e['error'] or ('HTTP ' + str(e['status']))}" for e in failed]
    result.facts, result.candidates, result.people, result.record = len(facts), candidates, sum(people["people_by_category"].values()), path
    if short:
        said = short if verdict is not None or call["tool"] == LOOKS_UP else f"{short}, so the list of {asked_as(call)} was not read whole; the names read before that are kept: {len(facts)}"
        _query(call, status="failed", reasons=[said], failure_class=failure.TOOL, **after)
        result.status, result.reasons, result.failure_class, result.queries = "failed", [said], failure.TOOL, result.queries + 1
    return result


# A redirect's Location as _redirect_base reads it: printable ASCII alone, with no space.
READABLE_LOCATION = re.compile(r"[\x21-\x7e]+")


def _redirect_base(location: str | None) -> str | None:
    """The bundled registry base for a redirect's host, so the next call is built and gated like the first.

    `location` is the Location as the registry sent it (envelopes), and it is read only when every character of it is
    printable ASCII (READABLE_LOCATION). urlsplit cleans a URL of its own accord: it strips leading control characters
    and spaces, removes a tab, a carriage return and a line feed anywhere, and its hostname folds case past ASCII, so the
    Kelvin sign reads as k. With that check, a character parse.clean would strip, a pad its cut would drop, and a
    character urlsplit removes or folds can never make a host read as a bundled one. None when the Location holds any
    other character, names no bundled host, or is one urlsplit cannot read, whose ValueError would quote the registry's
    own text out of the lane. Either way _execute fails the lookup as a redirect no bundled bootstrap file names: the
    result's reasons name the Location by its length and SHA-256, while the chain's osint_query entry gives only the
    reply's HTTP status as its reason."""
    if not location or not READABLE_LOCATION.fullmatch(location):
        return None
    try:
        host = urllib.parse.urlsplit(location).hostname
    except ValueError:
        return None
    return next((b for b in sorted(rdap_bases()) if urllib.parse.urlsplit(b).hostname == host), None)


# --- source API keys ---------------------------------------------------------------

# The chain entry `knight osint key add` and `remove` append: what was done, the source and the key id, and for an add
# the id of the key it replaced. Nothing of the key itself is recorded; records.write_tool_key keeps it sealed.
TOOL_KEY_ENTRY = "tool_key"


def broker_map(tool: str) -> dict[str, Any] | None:
    """The `broker` map the source's profile names, or None when it names none.

    Only a source whose lookups run through a call's broker takes a key, since the broker is the one place a key is
    handed to. The profile loader checks the map (profile.validate); censys and shodan are the shipped profiles that name one.
    """
    try:
        found = profile.load(LANE, tool).data.get("broker")
    except profile.ProfileError as exc:
        raise OsintError(f"source {tool!r} has no usable profile, so it takes no API key: {exc}") from exc
    return found if isinstance(found, dict) else None


def keyed_source(tool: str) -> None:
    """Refuse a source that cannot take an API key: one that is not an osint source in the catalog, or whose profile
    names no broker map. `knight osint key add` asks this before it reads the key, so nothing is typed for nothing."""
    source(tool)
    if broker_map(tool) is None:
        raise OsintError(f"source {tool!r} names no broker in its profile, so its lookups send no API key and none is kept for it")


def stored_keys(engagement: str) -> dict[str, str]:
    """The key id of each source's stored key, as the verified audit chain's last `tool_key` entry per source names it.

    The chain is the record: a key file whose id no entry names is never used (a lookup checks the file's id against
    this). Nothing is opened.
    """
    return live_keys(chain(engagement))


def live_keys(entries: list[dict[str, Any]]) -> dict[str, str]:
    """The key id of each source's stored key in the chain `entries` (stored_keys), read from them alone."""
    keys: dict[str, str] = {}
    for e in entries:
        d = e.get("data") or {}
        if e.get("kind") != TOOL_KEY_ENTRY or not isinstance(d.get("source"), str):
            continue
        if d.get("op") == "added" and isinstance(d.get("key_id"), str):
            keys[d["source"]] = d["key_id"]
        elif d.get("op") == "removed":
            keys.pop(d["source"], None)
    return keys


def _keyless(engagement: str, tool: str, named: str | None, filed: str | None) -> str:
    """Why a brokered lookup has no key it may use: the chain names none, or the key file holds another id or none."""
    add = "add one with knight osint key add"
    if named is None and filed is None:
        return f"engagement {engagement} keeps no API key for source {tool}, whose lookups run through a broker; {add}"
    if named is None:
        return f"the API key file of source {tool} in engagement {engagement} holds key id {filed}, which no tool_key entry in the audit chain names; {add}"
    if filed is None:
        return f"the audit chain names key id {named} for source {tool} in engagement {engagement}, and no key file holds it; {add}"
    return f"the API key file of source {tool} in engagement {engagement} holds key id {filed}, and the audit chain names {named}; {add}"


def _broker_image(box: container.Backend, engagement: str) -> str:
    """The call's broker image, made ready on the backend's own daemon as its guard's image is (images.ensure)."""
    daemon = getattr(box, "daemon", None)
    if not isinstance(daemon, daemons.Daemon):
        raise images.ImageError("the backend names no Docker daemon to make the broker's image ready on")
    return images.ensure(binding.BROKER_FOLDER, daemon=daemon, engagement=engagement)


def broker_counts(report: brokers.Report | None, *, lost: bool = False) -> dict[str, Any]:
    """What a brokered lookup's queries say of its broker once box.run returned or raised a RunError.

    The requests it forwarded and its refusals by code; zero requests and no refusals when no broker started (a lookup
    stopped before its broker); and `broker_report: lost` with null counts when its report was incomplete, or `lost` is
    set because box.run raised a RunError that carries no report (RunError.broker), since Knight cannot vouch for a
    count it never got whole. A broker that never said ready (BrokerError) gets nothing from here, so its query carries
    no count.
    """
    if lost or (report is not None and not report.complete):
        return {"broker_report": BROKER_REPORT_LOST, "broker_requests": None, "broker_refused": None}
    if report is None:
        return {"broker_requests": 0, "broker_refused": {}}
    return {"broker_requests": report.requests, "broker_refused": dict(report.refused)}


def broker_events(engagement: str, call_id: str, tool: str, counts: dict[str, Any]) -> None:
    """The event log's notices for what a brokered lookup's queries say of its broker (broker_counts): a
    broker_report_lost when its report was lost, else one broker_refused per refusal code, with its path class
    (PATH_CLASS) and count. Each names the source and the call alone; eventlog.emit never raises."""
    if counts.get("broker_report") == BROKER_REPORT_LOST:
        eventlog.emit("broker_report_lost", engagement=engagement, call_id=call_id, source=tool)
        return
    refused = counts.get("broker_refused")
    for code, count in sorted(refused.items() if isinstance(refused, dict) else []):
        if code in PATH_CLASS:
            eventlog.emit("broker_refused", engagement=engagement, call_id=call_id, source=tool, code=code,
                          path_class=PATH_CLASS[code], count=count)


def key_budget_used(entries: list[dict[str, Any]], key_id: str, cap: int, since: datetime) -> int:
    """The requests the chain says the brokers of `key_id` forwarded since `since`, counted once per call.

    A call is counted when its start or one of its queries names the key id at or after `since`; a time Knight cannot
    read counts as inside the window. All of a call's queries carry the same counts, so it counts the largest any of
    them says (_forwarded). A call that may have forwarded requests no query counts takes the whole `cap`, the
    profile's `max_requests` now: one whose report was lost, one whose start no query settles yet (in flight, or its
    process died), one knight reconcile settled as abandoned, and one whose `broker_requests` is anything but a whole
    number of 0 or more, so a forged count fails closed. A call refused before its broker forwarded nothing.
    """
    calls: set[str] = set()
    queries: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        data = e.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("call_id"), str):
            continue
        if e.get("kind") == QUERY:
            queries.setdefault(data["call_id"], []).append(data)
        if e.get("kind") not in (QUERY, audit.CALL_STARTED) or data.get("key_id") != key_id:
            continue
        try:
            at = datetime.strptime(e.get("time") or "", "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
        except (TypeError, ValueError):
            at = since
        if at >= since:
            calls.add(data["call_id"])
    return sum(max((_forwarded(d, cap) for d in queries.get(call_id, [])), default=cap) for call_id in calls)


def _forwarded(query: dict[str, Any], cap: int) -> int:
    """The requests one query of a brokered call says its broker forwarded, or `cap` when it cannot vouch for fewer.

    A lost report and an abandoned call count the cap. A query with no `broker_requests` was written before box.run
    returned, so one that says nothing was sent is a refusal before the broker and counts 0, and any other counts the
    cap. A `broker_requests` counts as itself only when it is a whole number of 0 or more (bool refused); a negative or
    fractional number, a boolean, text or null counts the cap.
    """
    if query.get("broker_report") == BROKER_REPORT_LOST or query.get("status") == reconcile.ABANDONED:
        return cap
    if "broker_requests" not in query:
        return 0 if query.get("sent") is False else cap
    n = query["broker_requests"]
    return n if type(n) is int and n >= 0 else cap


def budget_refusal(entries: list[dict[str, Any]], tool: str, key_id: str, broker: dict[str, Any], at: datetime) -> str | None:
    """Why a lookup of `tool` with `key_id` would spend past its key's budget (key_budget_used), or None when it fits."""
    budget, cap = broker["budget"], broker["max_requests"]
    used = key_budget_used(entries, key_id, cap, at - timedelta(days=budget["per_days"]))
    if used + cap <= budget["requests"]:
        return None
    return (
        f"key {key_id} of source {tool} has forwarded {used} of the {budget['requests']} requests its budget allows "
        f"in {budget['per_days']} days, and this lookup may forward {cap} more, so nothing is sent"
    )


def key_max_age_days(verified_scope: dict[str, Any]) -> int:
    """The most days a source's key may be used after it was added: the scope's `osint.key_max_age_days`, a whole
    number of 1 to 365 (the scope schema's bounds), or KEY_MAX_AGE_DAYS when it names none. OsintError for any other
    value, so a value the schema would refuse never reads as no limit."""
    osint_block = verified_scope.get("osint")
    if not isinstance(osint_block, dict) or "key_max_age_days" not in osint_block:
        return KEY_MAX_AGE_DAYS
    days = osint_block["key_max_age_days"]
    if type(days) is not int or not 1 <= days <= 365:
        raise OsintError("the scope's osint.key_max_age_days is not a whole number of 1 to 365, so no brokered lookup runs")
    return days


def key_warn_days(max_days: int) -> int:
    """How old a key is when knight doctor first warns of it: KEY_WARN_DAYS, or two thirds of a lower max age."""
    return min(KEY_WARN_DAYS, 2 * max_days // 3)


def key_added_at(entries: list[dict[str, Any]], tool: str, key_id: str) -> datetime | None:
    """When the chain's first tool_key entry that added `key_id` for `tool` was written, or None when no entry adds it
    or its time cannot be read. A key's age runs from this entry alone: the chain is signed and kept whole, and the
    event log is neither, since it rotates and no signature covers it."""
    for e in entries:
        d = e.get("data")
        if e.get("kind") != TOOL_KEY_ENTRY or not isinstance(d, dict):
            continue
        if d.get("op") == "added" and d.get("source") == tool and d.get("key_id") == key_id:
            try:
                return datetime.strptime(e.get("time") or "", "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
            except (TypeError, ValueError):
                return None
    return None


def key_age_refusal(entries: list[dict[str, Any]], tool: str, key_id: str, max_days: int, at: datetime) -> str | None:
    """Why a lookup of `tool` with `key_id` may not use its key at `at`: it was added `max_days` days ago or more
    (key_added_at), or the chain gives no time it was added, which fails closed. None when it is younger."""
    added = key_added_at(entries, tool, key_id)
    replace = "add a new one with knight osint key add"
    if added is None:
        return f"the audit chain gives no time key {key_id} of source {tool} was added, so its age cannot be told and nothing is sent; {replace}"
    age = at - added
    if age < timedelta(days=max_days):
        return None
    return (
        f"key {key_id} of source {tool} was added {age.days} days ago, and a key is used for at most {max_days} days, "
        f"so nothing is sent; {replace}"
    )


def add_key(engagement: str, source_name: str, key: bytes | bytearray, verified_scope: dict[str, Any]) -> str:
    """Keep `key` sealed as the source's API key in the engagement, replacing an earlier one; returns the new key id.

    Refused (OsintError) for a source keyed_source refuses, and for an engagement the verified scope does not name or
    one that cannot have a writer card (keystore.ensure), before anything is written. records.write_tool_key checks
    the key, refuses a closed engagement and writes the file; the chain then gains one `tool_key` entry naming the
    source, the new key id and the id it replaced. A chain that refuses the entry (closed meanwhile) leaves no key
    file behind. No refusal holds a byte of the key.

    A key identical to the source's live key is refused with nothing written (_live_key_again), since a second
    `added` entry would restart the key's age and open a fresh request budget for the same token. A different token
    for the same account is taken: Knight cannot see the account.
    """
    keyed_source(source_name)
    try:
        keystore.ensure(engagement, scope=verified_scope)
        replaced = stored_keys(engagement).get(source_name)
        if replaced is not None:
            again = _live_key_again(engagement, source_name, key)
            if again is not None:
                raise OsintError(f"engagement {engagement!r} already keeps this API key for source {source_name!r}, as "
                                 f"key id {again}: adding it again would restart its age and its request budget, so "
                                 "nothing is written; replace the token at the source and add the new one")
        key_id = record_store.write_tool_key(engagement, source_name, key)
    except (keystore.KeystoreError, record_store.RecordError, audit.AuditError) as exc:
        raise OsintError(str(exc)) from exc
    try:
        audit.append(engagement, TOOL_KEY_ENTRY, {"op": "added", "source": source_name, "key_id": key_id, "replaced": replaced},
                     check=audit.not_closed(engagement))
    except BaseException:
        # A key the chain does not name would never be used; it is not left lying in the store.
        with contextlib.suppress(record_store.RecordError):
            record_store.remove_tool_key(engagement, source_name)
        raise
    return key_id


def _live_key_again(engagement: str, source_name: str, key: bytes | bytearray) -> str | None:
    """The key id of the source's stored key when `key` is that key, else None.

    The stored key is opened, compared with `key` in constant time (hmac.compare_digest) and zeroed on every path. A
    stored key that does not open is None here, so add_key replaces it as before.
    """
    try:
        key_id, current = record_store.open_tool_key(engagement, source_name)
    except record_store.RecordError:
        return None
    try:
        return key_id if hmac.compare_digest(current, key) else None
    finally:
        current[:] = bytes(len(current))


def remove_key(engagement: str, source_name: str, verified_scope: dict[str, Any]) -> str:
    """Remove the source's stored key from the engagement and record its id in one `removed` entry; returns that id.

    Refused for an engagement the verified scope does not name, a closed one, and one that keeps no key for the source.
    """
    why = keystore.scope_refusal(engagement, verified_scope)
    if why:
        raise OsintError(why)
    if audit.marker_there(engagement):
        raise OsintError(f"engagement {engagement} is closed, and close removed its API keys with the rest of its store")
    try:
        key_id = record_store.tool_key_id(engagement, source_name)
        if key_id is None:
            raise OsintError(f"engagement {engagement!r} has no API key stored for source {source_name!r}")
        record_store.remove_tool_key(engagement, source_name)
        audit.append(engagement, TOOL_KEY_ENTRY, {"op": "removed", "source": source_name, "key_id": key_id},
                     check=audit.not_closed(engagement))
    except (record_store.RecordError, audit.AuditError) as exc:
        raise OsintError(str(exc)) from exc
    return key_id


# --- reading back ------------------------------------------------------------------


def records(engagement: str) -> list[dict[str, Any]]:
    """Every facts record the audit chain vouches for, opened and checked by records.Reader.vouched_osint."""
    try:
        return record_store.open(engagement).vouched_osint()
    except record_store.RecordError as exc:
        raise OsintError(str(exc)) from exc


def summary(engagement: str) -> dict[str, Any]:
    """Candidates merged by kind and value with every source that found them, the other facts, people counts, and each
    program's list that was not read whole, so nobody takes its names for all there are."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    facts, people, not_whole = [], 0, []
    for rec in records(engagement):
        if rec.get("not_whole"):
            not_whole.append({"source": rec["source"], "program": rec.get("program"), "subject": rec["subject"], "why": rec["not_whole"], "record": rec["seq"]})
        people += sum((rec.get("people") or {}).get("people_by_category", {}).values())
        for f in rec.get("facts") or []:
            if f.get("candidate") is not True:
                facts.append(f)
                continue
            key = (f["kind"], f["value"])
            have = merged.setdefault(key, {**f, "found_by": []})
            have["found_by"].append({"source": f["provenance"]["source"], "found_in": f.get("found_in"), "record": rec["seq"]})
    candidates = [merged[k] for k in sorted(merged)]
    for c in candidates:
        c.pop("provenance", None)
    return {"candidates": candidates, "facts": facts, "people": people, "not_whole": not_whole}


def queries(engagement: str) -> list[dict[str, Any]]:
    """Every query the engagement's audit chain records, read through records.chain."""
    try:
        entries = record_store.chain(engagement)
    except record_store.RecordError as exc:
        raise OsintError(str(exc)) from exc
    return [{"seq": e["seq"], "time": e["time"], **e["data"]} for e in entries if e.get("kind") == QUERY]
