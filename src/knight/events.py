"""The one versioned event schema for everything Knight emits outside the audit chain's own entries.

An event is one JSON object with exactly the nine fields of `FIELDS`, every one always present, `null` where it does
not apply:

- `schema`: `SCHEMA`, `knight.event/1`. The number after the slash rises only when a field is removed, renamed,
  retyped or changes meaning, or a category or a severity changes meaning; a new key in `data` or a new kind under
  an existing category never raises it. `validate` accepts only the current version, which `make` writes.
- `time`: when it happened, in Coordinated Universal Time (UTC), as RFC 3339 with six fractional digits and a `Z`
  (`TIME_FORMAT`), the form audit.py writes its entries' times in, so one parser reads both.
- `category`: exactly one of `CATEGORIES`. `audit` is what Knight did, exported from the chain, which stays the
  source; `finding` what it found and verified; `error` what went wrong, with its failure class (decision 0039)
  and reason code; `alert` something that needs a person now; `health` that Knight is alive and has room; `notice`
  routine operation.
- `severity`: an integer on the RFC 5424 syslog scale, 0 the most urgent to 7 debug, in a field of its own, never
  in the category's name. The constants avoid the scale's own words where a category shares them: RFC 5424 calls
  severity 1 "alert" and 5 "notice", here `IMMEDIATE` and `SIGNIFICANT`, so the word alert names only the category.
  Each category allows the severities `CATEGORY_SEVERITIES` lists: the `alert` category only 0 to 2.
- `kind`: what happened, a lowercase name; each kind belongs to one category (`KINDS`, below).
- `engagement`: the engagement id, or null for an event of knightd's own; `call_id`: 32 lowercase hexadecimal
  characters, or null.
- `knight_version`: the version of Knight that wrote it.
- `data`: a flat object of at most `MAX_DATA_KEYS` keys, each a lowercase name, each value a bool, an integer no
  larger in size than 2**53, a finite float or null, or a string its kind allows: one of a closed list (`Enum`) or
  one of the fixed forms of `PATTERNS`, a call id, a hash, a lowercase name, a tool's name or a key id. An `error`
  event's data holds no null. A fixed form bounds a string's length and alphabet, so no payload, target, tool
  argument, receiver address or secret fits one; that a lowercase name or a tool's name is one of Knight's own words,
  a chain entry's kind or a tools lock's tool, rests on the code that emits it, which passes nothing else. A key id
  is a random token the key file names in the clear (records.KEY_ID), never derived from the key.

Each kind is one row of `TABLE`, the one literal table of kinds, registered into `KINDS` as this module loads
(`register`): its name, its one category, the severities it is emitted at (the first is its default) and its data
keys, each with what it takes. `validate` holds an event of a registered kind to its row: its category, one of its
severities and exactly its data keys. An event of a kind no row names is held to the shape alone and takes no string
value; eventlog.py writes only registered kinds.

An encoded event (`encode`) is one line of ASCII JSON of at most `MAX_BYTES` bytes, newline included. Every transport
carries the same event; none has a shape of its own, and this module names none.

`OCSF_CLASS` is the one table that maps each category to an Open Cybersecurity Schema Framework (OCSF) class, and
`OCSF_SEVERITY` maps each severity to an OCSF `severity_id`; adapters read them here and keep no copy. The values
were checked against the OCSF schema at release `OCSF_VERSION`.

docs/events.md describes the logs for operators and points here for every table, copying none; docs/engineering/known-gaps.md, Known
gaps, says what they leave open, such as `finding` and `alert` having no kind yet and no event being evidence.

This module is one of knightd's own (scripts/check_repo.py `KNIGHTD_MODULES`): it imports only the standard
library, `knight` for its version, `paths`, and `failure` for its class names, and it writes nothing.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, NamedTuple

import knight
from knight import failure, paths

SCHEMA = "knight.event/1"
FIELDS = ("schema", "time", "category", "severity", "kind", "engagement", "call_id", "knight_version", "data")
CATEGORIES = ("audit", "finding", "error", "alert", "health", "notice")

# The RFC 5424 severities, most urgent first. Its names for 1 and 5 are left out, since categories use them.
EMERGENCY = 0
IMMEDIATE = 1
CRITICAL = 2
FAILURE = 3
WARNING = 4
SIGNIFICANT = 5
INFORMATIONAL = 6
DEBUG = 7
SEVERITIES = (EMERGENCY, IMMEDIATE, CRITICAL, FAILURE, WARNING, SIGNIFICANT, INFORMATIONAL, DEBUG)

# The severities each category allows. Only something that needs a person now is in the `alert` category, so it
# takes the three most urgent; a kind it gets names its own within them.
CATEGORY_SEVERITIES: dict[str, tuple[int, ...]] = {
    "audit": SEVERITIES,
    "finding": SEVERITIES,
    "error": SEVERITIES,
    "alert": (EMERGENCY, IMMEDIATE, CRITICAL),
    "health": SEVERITIES,
    "notice": SEVERITIES,
}
# The severity a kind of the category takes when it names none; only `alert` has one, since every kind of another
# category names its own.
CATEGORY_DEFAULT: dict[str, int] = {"alert": IMMEDIATE}

# The OCSF release the two tables below were checked against: the ocsf-schema repository's tag 1.9.0 (released
# 2026-08-03). A class_uid is the uid of the class's category
# times 1000 plus the class's own uid: Application Activity is category 6 and Findings category 2, and Base Event,
# in no category, is 0.
OCSF_VERSION = "1.9.0"


class OcsfClass(NamedTuple):
    """An OCSF event class: its class_uid and its caption in the schema."""

    uid: int
    name: str


OCSF_CLASS: dict[str, OcsfClass] = {
    "audit": OcsfClass(6003, "API Activity"),
    "finding": OcsfClass(2002, "Vulnerability Finding"),
    "error": OcsfClass(6008, "Application Error"),
    "alert": OcsfClass(2004, "Detection Finding"),
    "health": OcsfClass(6002, "Application Lifecycle"),
    "notice": OcsfClass(0, "Base Event"),
}
# OCSF severity_id by severity: 6 Fatal, 5 Critical, 4 High, 3 Medium, 2 Low, 1 Informational.
OCSF_SEVERITY: dict[int, int] = {EMERGENCY: 6, IMMEDIATE: 5, CRITICAL: 5, FAILURE: 4, WARNING: 3, SIGNIFICANT: 2,
                                 INFORMATIONAL: 1, DEBUG: 1}

TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
KIND = re.compile(r"[a-z][a-z0-9_]{0,63}")
CALL_ID = re.compile(r"[0-9a-f]{32}")
HASH = re.compile(r"[0-9a-f]{64}")
# A tool's name as the tools lock gives it: the form of supply.TOOL, which tests/test_cli_tools.py holds this to, kept
# here since this module imports nothing of supply.py.
TOOL = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
# A source key's id: the form of records.KEY_ID, which tests/test_events.py holds this to, kept here since this module
# imports nothing of records.py.
KEY_ID = re.compile(r"[0-9a-f]{16}")
MAX_DATA_KEYS = 8
# The longest encoded event, in bytes, its newline included.
MAX_BYTES = 4096
LARGEST_INT = 2**53


class EventError(ValueError):
    """An event that does not fit the schema. The message names the field and never repeats the value it refused."""


class Enum(NamedTuple):
    """A data value that is one string of a closed list, each a lowercase name."""

    values: tuple[str, ...]


class Pattern(NamedTuple):
    """A data value that is one string of a fixed form, bounded in length and alphabet."""

    name: str
    form: re.Pattern[str]


CALL_ID_PATTERN = Pattern("call id", CALL_ID)
HASH_PATTERN = Pattern("hash", HASH)
NAME_PATTERN = Pattern("lowercase name", KIND)
TOOL_PATTERN = Pattern("tool name", TOOL)
KEY_ID_PATTERN = Pattern("key id", KEY_ID)
# The only forms a string data value takes outside an Enum.
PATTERNS = (CALL_ID_PATTERN, HASH_PATTERN, NAME_PATTERN, TOOL_PATTERN, KEY_ID_PATTERN)

# The reason codes of the error kinds, closed lists: each hold the pump places for a fault (engagement_held), and
# each reason a stopped pump loop names (pump_stopped, observe.PUMP_REASONS). Together they are the keys of
# pump.ERROR_CODES, which maps each to its failure class; this module imports neither, and a test holds them equal.
HOLD_REASONS = ("scope_invalid", "scope_unrecorded", "file_refused", "setup_failed", "dispatch_failed",
                "payload_unreadable", "sched_unwritten")
STOP_REASONS = ("runtime_error", "memory_error", "os_error", "exception")
# A call's broker's refusal codes (broker.REFUSAL_CODES), and the class of path each means (osint.PATH_CLASS): a line
# it could not read, a request after its call ended, one to another target, one by another method, one to a path off
# the profile's list, and one to a listed path refused for its body, the request cap or the upstream. This module
# imports neither module, and a test holds both lists equal to theirs.
BROKER_REFUSALS = ("call_ended", "malformed", "target", "method", "path", "body", "rate_cap", "upstream")
PATH_CLASSES = ("unread", "unknown", "not_a_path", "unchecked", "off_list", "listed")

# What one data key of a kind takes: `bool`, `int` (up to 2**53 in size), `float` (finite), an Enum or a Pattern.
Spec = type | Enum | Pattern


class Kind(NamedTuple):
    """One kind of event: its name, the one category it belongs to, the severities it is emitted at, the first its
    default (none: the category's default, when it has one), and its data keys, each with its Spec."""

    name: str
    category: str
    severities: tuple[int, ...]
    data: Mapping[str, Spec]


def _number(value: object) -> bool:
    """A finite float, or an integer no larger in size than 2**53; never handed to math.isfinite as an integer, which
    raises OverflowError past the largest float."""
    if type(value) is float:
        return math.isfinite(value)
    return type(value) is int and abs(value) <= LARGEST_INT


def _data(data: object) -> None:
    if type(data) is not dict:
        raise EventError("the event's data is not an object")
    if len(data) > MAX_DATA_KEYS:
        raise EventError(f"the event's data has more than {MAX_DATA_KEYS} keys")
    for key, value in data.items():
        if type(key) is not str or KIND.fullmatch(key) is None:
            raise EventError("a key of the event's data is not a lowercase name of at most 64 characters")
        if not (value is None or type(value) is bool or _number(value)):
            raise EventError("a value of the event's data is not a bool, a whole number up to 2**53, a finite number "
                             "or null")


def _spec(spec: object) -> bool:
    if spec is bool or spec is int or spec is float:
        return True
    if type(spec) is Enum:
        values = spec.values
        return (type(values) is tuple and len(values) > 0 and len(set(values)) == len(values)
                and all(type(v) is str and KIND.fullmatch(v) is not None for v in values))
    return type(spec) is Pattern and spec in PATTERNS


def _fits(value: object, spec: Spec) -> bool:
    if spec is bool:
        return type(value) is bool
    if spec is int:
        return type(value) is int and abs(value) <= LARGEST_INT
    if spec is float:
        return type(value) is float and math.isfinite(value)
    if type(spec) is Enum:
        return type(value) is str and value in spec.values
    return type(value) is str and type(spec) is Pattern and spec.form.fullmatch(value) is not None


def _kind_data(data: object, spec: Mapping[str, Spec], nullable: bool = True) -> None:
    """Hold `data` to its kind's keys; a value may be null only when `nullable`, which an error event never is."""
    if type(data) is not dict:
        raise EventError("the event's data is not an object")
    if set(data) != set(spec):
        raise EventError("the event's data does not hold exactly the keys its kind names")
    for key, value in data.items():
        if (value is not None or not nullable) and not _fits(value, spec[key]):
            raise EventError(f"the event's data key {key} does not hold what its kind allows")


def register(kind: Kind, into: dict[str, Kind] | None = None) -> Kind:
    """Add `kind` to `into` (KINDS by default) and return the row as registered, its severities filled in from the
    category's default when it names none. EventError when it names no category of CATEGORIES, its name is not a
    lowercase name, it has no severity or one its category does not allow, a data key is not a lowercase name or
    takes no Spec, it has more than MAX_DATA_KEYS keys, or its name is registered already as another row, under
    another category above all."""
    table = KINDS if into is None else into
    category = kind.category
    if type(category) is not str or category not in CATEGORIES:
        raise EventError("an event kind names no category of events.CATEGORIES")
    if type(kind.name) is not str or KIND.fullmatch(kind.name) is None:
        raise EventError("an event kind's name is not a lowercase name of at most 64 characters")
    severities = tuple(kind.severities)
    if not severities and category in CATEGORY_DEFAULT:
        severities = (CATEGORY_DEFAULT[category],)
    if not severities or any(type(s) is not int or s not in CATEGORY_SEVERITIES[category] for s in severities):
        raise EventError(f"event kind {kind.name} names no severity, or one its category does not allow")
    data = dict(kind.data)
    if len(data) > MAX_DATA_KEYS or not all(type(key) is str and KIND.fullmatch(key) is not None and _spec(spec)
                                            for key, spec in data.items()):
        raise EventError(f"event kind {kind.name} has more than {MAX_DATA_KEYS} data keys, or one that is not a "
                         "lowercase name taking a bool, a number, an Enum or one of events.PATTERNS")
    row = Kind(kind.name, category, severities, data)
    found = table.get(kind.name)
    if found is not None and found.category != category:
        raise EventError(f"event kind {kind.name} is registered already under another category")
    if found is not None and found != row:
        raise EventError(f"event kind {kind.name} is registered already with other severities or data")
    table[kind.name] = row
    return row


def validate(event: object, kinds: Mapping[str, Kind] | None = None) -> None:
    """Raise EventError, naming the field, unless `event` is one event of the current schema; see the module docstring
    for each field's rule. An event of a kind in `kinds` (KINDS by default) is held to its row. An encoded event over
    MAX_BYTES is refused too."""
    if type(event) is not dict:
        raise EventError("an event is a JSON object")
    for field in FIELDS:
        if field not in event:
            raise EventError(f"the event has no {field} field")
    if len(event) != len(FIELDS):
        raise EventError("the event has a field outside events.FIELDS")
    if type(event["schema"]) is not str or event["schema"] != SCHEMA:
        raise EventError("the event's schema is not the one this Knight writes")
    when = event["time"]
    if type(when) is not str or TIME.fullmatch(when) is None:
        raise EventError("the event's time is not UTC in the form 2026-11-05T12:00:00.123456Z")
    try:
        datetime.strptime(when, TIME_FORMAT)
    except ValueError:
        raise EventError("the event's time is not a real UTC time") from None
    category = event["category"]
    if type(category) is not str or category not in CATEGORIES:
        raise EventError("the event's category is not one of events.CATEGORIES")
    severity = event["severity"]
    if type(severity) is not int or severity not in CATEGORY_SEVERITIES[category]:
        raise EventError("the event's severity is not a whole number its category allows")
    if type(event["kind"]) is not str or KIND.fullmatch(event["kind"]) is None:
        raise EventError("the event's kind is not a lowercase name of at most 64 characters")
    engagement = event["engagement"]
    if engagement is not None and (type(engagement) is not str or not paths.safe_id(engagement)):
        raise EventError("the event's engagement is not null or an engagement id")
    call_id = event["call_id"]
    if call_id is not None and (type(call_id) is not str or CALL_ID.fullmatch(call_id) is None):
        raise EventError("the event's call_id is not null or 32 lowercase hexadecimal characters")
    if type(event["knight_version"]) is not str or event["knight_version"] != knight.__version__:
        raise EventError("the event's knight_version is not this Knight's version")
    row = (KINDS if kinds is None else kinds).get(event["kind"])
    if row is None:
        _data(event["data"])
    else:
        if category != row.category:
            raise EventError("the event's category is not its kind's")
        if severity not in row.severities:
            raise EventError("the event's severity is not one its kind allows")
        # An error event always carries its reason code and its failure class.
        _kind_data(event["data"], row.data, nullable=category != "error")
    if len(_dumps(event)) + 1 > MAX_BYTES:
        raise EventError(f"the event is longer than {MAX_BYTES} bytes as a line")


def _dumps(event: Mapping[str, Any]) -> bytes:
    return json.dumps(event, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def make(kind: str, category: str, severity: int, engagement: str | None, call_id: str | None,
         data: Mapping[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """The event of `kind` in `category` at `severity`, with the fields in FIELDS order, time `now` (an aware time,
    written as UTC) or the present, checked by `validate`. EventError when it does not fit, a naive `now` included."""
    if now is None:
        now = datetime.now(UTC)
    elif now.tzinfo is None or now.utcoffset() is None:
        raise EventError("the event's time must say its offset from UTC")
    event: dict[str, Any] = {
        "schema": SCHEMA,
        "time": now.astimezone(UTC).strftime(TIME_FORMAT),
        "category": category,
        "severity": severity,
        "kind": kind,
        "engagement": engagement,
        "call_id": call_id,
        "knight_version": knight.__version__,
        "data": dict(data) if isinstance(data, Mapping) else data,
    }
    validate(event)
    return event


def encode(event: Mapping[str, Any]) -> bytes:
    """`event`, validated, as one line of ASCII JSON with sorted keys and a newline; EventError when it does not fit."""
    validate(dict(event))
    return _dumps(event) + b"\n"


# The one table of event kinds; each kind is a row once. Slice 2.5, PR2 adds its rows commit by commit.
TABLE: tuple[Kind, ...] = (
    # knightd's own health (knightd.py): its loop's heartbeat; its dead man's switch's state as it starts, a code and
    # never the address or the fault's words; and the slots it runs calls in, with the engagements of unfinished rows.
    Kind("heartbeat", "health", (INFORMATIONAL,), {}),
    Kind("deadman_state", "health", (INFORMATIONAL, WARNING),
         {"state": Enum(("on", "off_no_receiver", "off_fault", "stopping"))}),
    Kind("capacity", "health", (INFORMATIONAL,), {"slots": int, "engagements": int}),
    # The pump (pump.py): a batch's run as it is handed to the dispatcher, with its calls, and once it has ended, with
    # the calls it answered; a pump loop that stopped, and an engagement the pump held for a fault, each with a reason
    # code of pump.ERROR_CODES and the failure class it maps to.
    Kind("run_started", "notice", (INFORMATIONAL,), {"calls": int}),
    Kind("run_ended", "notice", (INFORMATIONAL,), {"calls": int}),
    Kind("pump_stopped", "error", (CRITICAL,),
         {"reason_code": Enum(STOP_REASONS), "failure_class": Enum(failure.NAMES)}),
    Kind("engagement_held", "error", (FAILURE,),
         {"reason_code": Enum(HOLD_REASONS), "failure_class": Enum(failure.NAMES)}),
    # The command line (cli.py): a tool knight tools install reports installed, by its name alone, once the install has
    # returned; and a setting of those a passkey policy record holds (passkey.Settings.summary), which no path emits yet.
    Kind("tool_installed", "notice", (SIGNIFICANT,), {"tool": TOOL_PATTERN}),
    Kind("settings_changed", "notice", (SIGNIFICANT,), {"setting": Enum((
        "mode", "required", "device_bound", "allow_synced", "allow_key_file", "from_admin_file", "admin_approvers",
        "anchored", "anchor_admin", "anchor_approvers", "anchor_sha256"))}),
    # The audit chain (eventlog.export_chain): each entry's seq, hash and kind, at the entry's own time, and nothing
    # else of the entry: no body, no target, no argument and no key id.
    Kind("chain_entry", "audit", (INFORMATIONAL,), {"seq": int, "hash": HASH_PATTERN, "entry_kind": NAME_PATTERN}),
    # A brokered lookup (osint.py), each under its call id and naming its source alone: a key opened and handed to the
    # call's broker, by its id; each refusal code the broker's report gives, with its path class and count; a broker
    # report that was lost, so its counts are unknown; and a lookup refused because its key's budget is spent. None
    # holds the key, the subject or the address.
    Kind("key_opened", "notice", (INFORMATIONAL,), {"source": TOOL_PATTERN, "key_id": KEY_ID_PATTERN}),
    Kind("broker_refused", "notice", (WARNING,),
         {"source": TOOL_PATTERN, "code": Enum(BROKER_REFUSALS), "path_class": Enum(PATH_CLASSES), "count": int}),
    Kind("broker_report_lost", "notice", (WARNING,), {"source": TOOL_PATTERN}),
    Kind("key_budget_spent", "notice", (WARNING,), {"source": TOOL_PATTERN, "key_id": KEY_ID_PATTERN}),
)
KINDS: dict[str, Kind] = {}
for _row in TABLE:
    register(_row)
