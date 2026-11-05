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
- `kind`: what happened, a lowercase name; each kind belongs to one category.
- `engagement`: the engagement id, or null for an event of knightd's own; `call_id`: 32 lowercase hexadecimal
  characters, or null.
- `knight_version`: the version of Knight that wrote it.
- `data`: a flat object of at most `MAX_DATA_KEYS` keys, each a lowercase name, each value a bool, an integer no
  larger in size than 2**53, a finite float or null. No string value is taken yet, so no free text, payload, target
  argument, receiver address or secret can enter an event.

An encoded event (`encode`) is one line of ASCII JSON of at most `MAX_BYTES` bytes, newline included. Every transport
carries the same event; none has a shape of its own, and this module names none.

`OCSF_CLASS` is the one table that maps each category to an Open Cybersecurity Schema Framework (OCSF) class, and
`OCSF_SEVERITY` maps each severity to an OCSF `severity_id`; adapters read them here and keep no copy. The values
were checked against the OCSF schema at release `OCSF_VERSION`.

This module is one of knightd's own (scripts/check_repo.py `KNIGHTD_MODULES`): it imports only the standard
library, `knight` for its version and `paths`, and it writes nothing.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, NamedTuple

import knight
from knight import paths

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
MAX_DATA_KEYS = 8
# The longest encoded event, in bytes, its newline included.
MAX_BYTES = 4096
LARGEST_INT = 2**53


class EventError(ValueError):
    """An event that does not fit the schema. The message names the field and never repeats the value it refused."""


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


def validate(event: object) -> None:
    """Raise EventError, naming the field, unless `event` is one event of the current schema; see the module docstring
    for each field's rule. An encoded event over MAX_BYTES is refused too."""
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
    _data(event["data"])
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
