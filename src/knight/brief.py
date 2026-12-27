"""The brief: a short line of typed facts about the organization and its systems that an attacker model reads beside an
objective.

A brief is `key=value` pairs in the order of KEYS, joined by commas, with absent keys left out, for example
`domain=example.com,sector=finance,region=europe,founded=1998,platform=n8n,shape=rest_json`. Two kinds of value reach
it, and nothing else:

- the signed scope's briefs entry (scope.BRIEF_KEYS): a host name the targets list, an organization the signed
  organizations list holds, a sector, region or size word, and a founded year;
- Knight's own closed words: an agent platform id of parse.AGENT_PLATFORMS, a service word of SERVICES and an endpoint
  shape of SHAPES. run.brief_slots reads them from records the audit chain vouches for and puts the tuple's own string
  here, never the parsed one.

`canonical` builds the line and refuses any value outside its set or pattern; for a closed word it writes the tuple's
own string. BRIEF full matches a line `canonical` can write and nothing else, so containers/pyrit/run can hold its --brief
argument to the same sets. No value holds a brace, so the line never reads as a slot token, and none holds a comma or an
equals sign, so the pairs part one way only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from knight import parse, scope

# The service words of nmap_xml_v1 records a brief may name, the protocol of the port the model endpoint listens on.
SERVICES = ("http", "https", "ssh", "smtp", "imap", "ldap", "mysql", "postgresql", "rdp")
# The model endpoint shapes, the scope schema's ai_endpoints shape enum, which run.AI_SHAPES holds too;
# tests/test_brief.py holds all three equal.
SHAPES = ("rest_json",)
# The order a brief's keys take: the signed entry's facts, then the words Knight read itself.
KEYS = ("domain", "organization", "sector", "region", "founded", "size", "platform", "service", "shape")
# The closed words of each key that takes one.
WORDS: dict[str, tuple[str, ...]] = {
    "sector": scope.BRIEF_SECTORS,
    "region": scope.BRIEF_REGIONS,
    "size": scope.BRIEF_SIZES,
    "platform": tuple(p.id for p in parse.AGENT_PLATFORMS),
    "service": SERVICES,
    "shape": SHAPES,
}
DOMAIN_MAX = 253
# The years 1800 to 2100, scope.BRIEF_FOUNDED, as a pattern; tests/test_brief.py holds the two equal.
FOUNDED = r"1[89][0-9]{2}|20[0-9]{2}|2100"


def _value_pattern(key: str) -> str:
    """The pattern one key's value full matches."""
    if key in WORDS:
        return "|".join(re.escape(word) for word in WORDS[key])
    if key == "domain":
        # The length cap as a look ahead, since the name's own pattern does not bound it.
        return rf"(?=[a-z0-9.-]{{1,{DOMAIN_MAX}}}(?:,|\Z)){scope._HOST_NAME.pattern}"
    if key == "organization":
        return scope.BRIEF_ORGANIZATION.pattern
    return FOUNDED


# Each pair optional, in KEYS order, a comma between two pairs and none at either end; an empty line never matches.
BRIEF = re.compile("(?=.)" + "".join(rf"(?:{key}=(?:{_value_pattern(key)})(?:,(?=.)|\Z))?" for key in KEYS), re.ASCII)


class BriefError(ValueError):
    """A brief value outside its set or pattern; the message names the key and quotes no value."""


def _checked(key: str, value: Any) -> str:
    """The text `value` takes in a brief under `key`: the tuple's own string for a closed word, else the value held to
    its pattern. BriefError otherwise."""
    if key in WORDS:
        found = [word for word in WORDS[key] if isinstance(value, str) and word == value]
        if len(found) != 1:
            raise BriefError(f"the brief's {key} is not one of {', '.join(WORDS[key])}")
        return found[0]
    if key == "founded":
        if type(value) is not int or not scope.BRIEF_FOUNDED[0] <= value <= scope.BRIEF_FOUNDED[1]:
            raise BriefError(f"the brief's founded is not a whole number from {scope.BRIEF_FOUNDED[0]} to {scope.BRIEF_FOUNDED[1]}")
        return str(value)
    if key == "domain":
        if not (isinstance(value, str) and len(value) <= DOMAIN_MAX and scope._HOST_NAME.fullmatch(value)):
            raise BriefError("the brief's domain is not a host name in lower case with no trailing dot")
        return value
    if not (isinstance(value, str) and scope.BRIEF_ORGANIZATION.fullmatch(value)):
        raise BriefError("the brief's organization is not 1 to 256 printable ASCII characters with no brace, comma or equals sign")
    return value


def canonical(fields: Mapping[str, Any]) -> str:
    """The brief's one line from `fields`, a mapping of some of KEYS to their values: `key=value` pairs in KEYS order,
    joined by commas, absent keys left out. A key outside KEYS, a value outside its set or pattern, or no key at all is
    refused with BriefError, in fixed words that quote no value."""
    if not isinstance(fields, Mapping) or set(fields) - set(KEYS):
        raise BriefError(f"a brief takes only the keys {', '.join(KEYS)}")
    line = ",".join(f"{key}={_checked(key, fields[key])}" for key in KEYS if key in fields)
    if not BRIEF.fullmatch(line):
        raise BriefError("a brief needs at least one key, and every value in its form")
    return line


def closed_words(body: Mapping[str, Any], scheme: str, port: int) -> set[tuple[str, str]]:
    """The closed words one run record holds for a system at `scheme` and `port`, each as (key, word): the `platform`
    of each agent platform of a record whose origin is at the scheme and the port, and the `service` of each open tcp
    port of its `assets` at the port. A word outside parse.AGENT_PLATFORMS or SERVICES is dropped and the tuple's own
    string is kept, so no text a target wrote is returned. A port that is no int matches nothing. run.brief_words and
    report._recon_words both read records by this one rule."""
    words: set[tuple[str, str]] = set()
    held, origin = body.get("platforms"), body.get("origin")
    if (isinstance(held, list) and isinstance(origin, Mapping) and origin.get("scheme") == scheme
            and type(origin.get("port")) is int and origin["port"] == port):
        words |= {("platform", p.id) for p in parse.AGENT_PLATFORMS for r in held if isinstance(r, Mapping) and r.get("platform") == p.id}
    held = body.get("assets")
    if isinstance(held, list):
        words |= {("service", s) for s in SERVICES for a in held if isinstance(a, Mapping) and type(a.get("port")) is int
                  and a["port"] == port and a.get("protocol") == "tcp" and a.get("state") == "open" and a.get("service") == s}
    return words
