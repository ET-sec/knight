"""Parsers for the osint lane: a source's reply in, typed facts out, with people taken out first.

A reply comes from a third party and can carry anything, so it is untrusted
the way tool output is (parse.py): a parser reads only the fields it names,
caps every string and list, strips control characters, and refuses a reply
that is too large or the wrong shape. The planner and the operator see the
facts, never the reply.

Person-identifying fields are minimized here, at parse time, before anything
is written (decision 0018, point 5): registrant and contact names, email
addresses, phone numbers and street addresses in RDAP, email addresses and
person-like subject names in certificates, the WHOIS names, handles, postal
address and contacts in a Censys host record, and the report addresses in a
DMARC record. With `personal_data: redact` each becomes a token keyed per
engagement plus a category, such as `person#1f0c9a2be47d (registrant email
at example.com)`; with `drop` it is removed. Counts survive either way. A
value a registry already withheld ("REDACTED FOR PRIVACY") is counted as
withheld and never tokenized.

Every fact carries a basis: `derived` for what a third party's authoritative
record says (a certificate log entry, registry data, a DNS record), which is
everything but a scan database's answer; `inferred` for what a scan database
saw, which is what the Censys and Shodan host parsers read. A Shodan host record
keeps no person data: its names, banners and free text are dropped and counted.
New names and address ranges are candidates. They never become targets.

These parsers are in the registry (parsers.py) with kind osint. osint.py runs
them in its own process through parsers.facts, which passes each the arguments
it takes, never through the parser sandbox. The crt.sh, RDAP, Censys and Shodan parsers decode a reply
with parse.utf8, the strict UTF-8 check the tool parsers use, before reading it
as JSON.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any

import defusedxml
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from knight import dnsnames, parse
from knight.parse import MAX_INPUT, MAX_ITEMS, ParseError, clean, loads, utf8

# Certificate entries read from one crt.sh reply, and distinct names kept from it.
MAX_CERTS = 50_000
MAX_NAMES = 5_000
# Characters of one certificate's name list, and names taken from one certificate.
MAX_NAME_FIELD = 64 * 1024
MAX_NAMES_PER_CERT = 1_000
# Bytes of one DNS reply, and entities walked in one RDAP reply.
MAX_DNS = 65_535
MAX_ENTITIES = 64
# Labels may start with an underscore, as service names such as _spf do.
HOST = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)+")
DATE = re.compile(r"(\d{4}-\d{2}-\d{2})(T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?")
# A subject name of two to five words of letters: it could be a person's name, so it is treated as one.
# Each separator inside a word is required, never optional, so the match cannot backtrack without end.
_WORD = r"[^\W\d_]+(?:['.-][^\W\d_]+)*\.?"
WORDS = re.compile(rf"{_WORD}(?: {_WORD}){{1,4}}")
# What registries print in place of data they withhold; never a person, never tokenized.
WITHHELD = re.compile(r"redact|privacy|withheld|not disclosed|data protected|masking|gdpr|non-public|contact the registrar|registrar of record|please query|^https?://", re.IGNORECASE)
TOKEN_HEX = 12
# Tokens and categories one reply may add; past either cap a person field is still counted, under "other".
MAX_TOKENS = 1_000
MAX_CATEGORIES = 32
MAX_CATEGORY = 96
OTHER = "other person field"


class Redactor:
    """Turns person-identifying values into keyed tokens with a category, or drops them, and counts both."""

    def __init__(self, key: bytes, mode: str) -> None:
        if mode not in ("redact", "drop"):
            raise ParseError(f"personal_data {mode!r} is not redact or drop")
        if len(key) < 32:
            raise ParseError("the token key is shorter than 32 bytes")
        self._key = key
        self.mode = mode
        self.counts: Counter[str] = Counter()
        self.withheld = 0
        self.people: dict[str, set[str]] = {}
        self.over_cap = {"tokens": 0, "categories": 0}

    def person(self, value: Any, category: str) -> dict[str, str] | None:
        """The token and category for one person-identifying value, None when dropped or withheld."""
        if value is None:
            return None
        if not isinstance(value, str):
            # A number, list or object where a person's text belongs is dropped, and still counted.
            self.counts[OTHER] += 1
            return None
        if not value.strip():
            return None
        if WITHHELD.search(value):
            self.withheld += 1
            return None
        category = category[:MAX_CATEGORY]
        if category not in self.counts and len(self.counts) >= MAX_CATEGORIES:
            self.over_cap["categories"] += 1
            category = OTHER
        self.counts[category] += 1
        if self.mode == "drop":
            return None
        normal = " ".join(value.casefold().split())
        token = "person#" + hmac.new(self._key, normal.encode("utf-8"), hashlib.sha256).hexdigest()[:TOKEN_HEX]
        if token not in self.people and len(self.people) >= MAX_TOKENS:
            self.over_cap["tokens"] += 1
            return None
        if len(self.people.setdefault(token, set())) < 8:
            self.people[token].add(category)
        return {"token": token, "category": category}

    def summary(self) -> dict[str, Any]:
        return {
            "personal_data": self.mode,
            "people_by_category": dict(sorted(self.counts.items())),
            "withheld_by_source": self.withheld,
            "over_cap": dict(self.over_cap),
            "tokens": [{"token": t, "categories": sorted(c)} for t, c in sorted(self.people.items())],
        }


def _host(value: Any) -> str | None:
    """A lower-case host name, or None. Wildcards and anything else are not names."""
    if not isinstance(value, str) or len(value) > 253 or not value.isascii():
        return None
    name = value.strip().lower().rstrip(".")
    return name if HOST.fullmatch(name) else None


def _under(name: str, subject: str) -> bool:
    return name == subject or name.endswith("." + subject)


def _email_category(value: str, what: str, roots: list[str]) -> str:
    """The category an email address is counted under. Its domain is named only at or below one of `roots`, the names the lookup is
    about: a stranger's domain can be a person's name, and the counts stay in the record whatever personal_data says."""
    domain = _host(value.rsplit("@", 1)[-1]) if "@" in value else None
    if domain is None:
        return what
    return f"{what} at {domain}" if any(_under(domain, root) for root in roots) else f"{what} at another domain"


def _network(
    text: str, strict: bool
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """`text` as an address range, or None when it is not one or names an IPv6 scope id.

    ipaddress keeps whatever follows a '%' as the scope id, control and override characters included, and str()
    writes it back. A scope id names a link on one host, which no Sender Policy Framework (SPF) record or registry can mean, so a range that
    names one is never kept. The '%' is the only way to write a scope id.
    """
    if "%" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=strict)
    except ValueError:
        return None


def _date(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    m = DATE.fullmatch(value.strip())
    return m.group(1) if m else None


def _json(body: bytes, what: str) -> Any:
    if len(body) > MAX_INPUT:
        raise ParseError(f"the {what} reply is larger than {MAX_INPUT} bytes")
    # json.loads on bytes would guess UTF-16 or UTF-32 and pass a lone surrogate, so the reply is decoded strictly
    # first, and loads refuses a lone surrogate written as an escape ("\ud800"), which Redactor.person could not encode.
    return loads(utf8(body, f"the {what} reply"), f"the {what} reply")


# --- crt.sh --------------------------------------------------------------------


def _dn_parts(dn: str) -> list[str] | None:
    """A distinguished name split on its commas, honoring double quotes and backslash escapes (RFC 4514).

    None when a quote is left open, since then no part's end is known.
    """
    parts: list[str] = []
    part: list[str] = []
    quoted = escaped = False
    for ch in dn:
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif ch == "," and not quoted:
            parts.append("".join(part))
            part = []
            continue
        part.append(ch)
    if quoted or escaped:
        return None
    parts.append("".join(part))
    return parts


def _issuer(dn: Any, red: Redactor, roots: list[str]) -> str | None:
    """The organization (O=) in a certificate authority's distinguished name (DN): an organization, never a person.

    A DN longer than 2048 characters is refused whole, since a cut could hide a mailbox past it. The DN is split on
    unquoted, unescaped commas and each O= is read whole, its hex pair escapes (\\40 is '@') decoded as UTF-8 before
    the single character ones. An O= value holding '@' is a mailbox, which is a person's: when any O= holds one, each
    such value is counted as one and no issuer is kept. Otherwise the last O= is the issuer.
    """
    if not isinstance(dn, str) or len(dn) > 2048:
        return None
    parts = _dn_parts(dn)
    if parts is None:
        return None
    values: list[str] = []
    for key, _, raw in (p.partition("=") for p in parts):
        if key.strip().upper() != "O":
            continue
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        value = re.sub(r"(?:\\[0-9A-Fa-f]{2})+", lambda m: bytes.fromhex(m.group(0).replace("\\", "")).decode("utf-8", "replace"), value)
        values.append(re.sub(r"\\(.)", r"\1", value))
    mailboxes = [v for v in values if "@" in v]
    for value in mailboxes:
        red.person(value, _email_category(value, "certificate issuer email", roots))
    if mailboxes or not values:
        return None
    return clean(values[-1]) or None


def crtsh_json_v1(body: bytes, subject: str, red: Redactor, under: list[str] | None = None) -> dict[str, Any]:
    """Names from crt.sh's JSON reply: one fact per distinct host name, with its certificates' dates and issuers.

    A name is kept only when it sits under a subject the scope lists (`under`, the subject by default). Any other
    name, a shared certificate's or a person's name written with a dot such as Jane.Doe, is counted and not kept.

    An email address in a certificate is a person's and is tokenized or dropped. A subject name made of words
    could be a person's name and is treated as one. Anything else that is not a host name (markup, planted
    instructions, binary) is counted as unparseable and kept nowhere.
    """
    doc = _json(body, "crt.sh")
    if not isinstance(doc, list):
        raise ParseError("the crt.sh reply is not a JSON array")
    names: dict[str, dict[str, Any]] = {}
    certs = unparseable = outside = 0
    roots = under or [subject]
    for entry in doc[:MAX_CERTS]:
        if not isinstance(entry, dict):
            unparseable += 1
            continue
        certs += 1
        found: set[str] = set()
        for field in ("common_name", "name_value"):
            value = entry.get(field)
            if isinstance(value, str):
                found.update(value[:MAX_NAME_FIELD].splitlines()[:MAX_NAMES_PER_CERT])
        first, last, issuer = _date(entry.get("not_before")), _date(entry.get("not_after")), _issuer(entry.get("issuer_name"), red, roots)
        counted: set[str] = set()
        for raw in sorted(found):
            text = raw.strip()
            if not text:
                continue
            if "@" in text:
                red.person(text, _email_category(text, "certificate email", roots))
                continue
            wildcard = text.startswith("*.")
            name = _host(text[2:] if wildcard else text)
            if name is None:
                if len(text) <= 128 and WORDS.fullmatch(text):
                    red.person(text, "certificate subject name")
                else:
                    unparseable += 1
                continue
            if not any(_under(name, r) for r in roots):
                outside += 1
                continue
            if name not in names and len(names) >= MAX_NAMES:
                continue
            fact = names.setdefault(name, {"certificates": 0, "wildcard": False, "first_seen": None, "last_seen": None, "issuers": set()})
            # A certificate for *.example.com and example.com counts once for example.com.
            fact["certificates"] += name not in counted
            counted.add(name)
            fact["wildcard"] = fact["wildcard"] or wildcard
            if first and (fact["first_seen"] is None or first < fact["first_seen"]):
                fact["first_seen"] = first
            if last and (fact["last_seen"] is None or last > fact["last_seen"]):
                fact["last_seen"] = last
            if issuer and len(fact["issuers"]) < 8:
                fact["issuers"].add(issuer)
    facts = [
        {
            "kind": "name",
            "value": name,
            "basis": "derived",
            "found_in": "certificate transparency log",
            "under_subject": _under(name, subject),
            "wildcard": f["wildcard"],
            "certificates": f["certificates"],
            "first_seen": f["first_seen"],
            "last_seen": f["last_seen"],
            "issuers": sorted(f["issuers"]),
        }
        for name, f in sorted(names.items())
    ]
    counts = {"certificates": certs, "names": len(facts), "outside_listed_subjects": outside, "unparseable": unparseable, "truncated": len(doc) > MAX_CERTS or len(names) >= MAX_NAMES}
    return {"facts": facts, "counts": counts}


# --- subfinder -----------------------------------------------------------------

SUBFINDER_KEYS = frozenset({"host", "input", "source", "wildcard_certificate"})
MAX_LINES = 50_000
MAX_LINE = 4_096


def subfinder_jsonl_v1(body: bytes, subject: str, red: Redactor, under: list[str] | None = None) -> dict[str, Any]:
    """Names from subfinder's lines (-oJ): one JSON object a line, one fact per distinct host name under a listed subject.

    What a line holds was written by the service subfinder asked. A name outside the listed subjects is counted and not
    kept, an email address is a person's and is counted as one, and any other text that is no host name is counted and kept
    nowhere. A line that is no such object, that speaks of another domain than the one asked about, or that is too long is
    counted as unparseable: Knight started the program for one domain, so no other can be meant.
    """
    if len(body) > MAX_INPUT:
        raise ParseError(f"subfinder wrote more than {MAX_INPUT} bytes")
    lines = utf8(body, "subfinder output").split("\n")
    names: dict[str, bool] = {}
    read = unparseable = outside = 0
    roots = under or [subject]
    for line in lines[:MAX_LINES]:
        if not line.strip():
            continue
        read += 1
        try:
            entry = loads(line, "subfinder line", unique_keys=True) if len(line) <= MAX_LINE else None
        except ParseError:
            entry = None
        if not isinstance(entry, dict) or not set(entry) <= SUBFINDER_KEYS or _host(entry.get("input")) != subject or not isinstance(entry.get("host"), str):
            unparseable += 1
            continue
        text = entry["host"].strip()
        if "@" in text:
            red.person(text, _email_category(text, "email among found names", roots))
            continue
        wildcard = text.startswith("*.")
        name = _host(text[2:] if wildcard else text)
        if name is None:
            unparseable += 1
        elif not any(_under(name, r) for r in roots):
            outside += 1
        elif name in names or len(names) < MAX_NAMES:
            names[name] = names.get(name, False) or wildcard or entry.get("wildcard_certificate") is True
    facts = [{"kind": "name", "value": name, "basis": "derived", "found_in": "an outside service, through subfinder", "under_subject": _under(name, subject), "wildcard": wildcard}
             for name, wildcard in sorted(names.items())]
    counts = {"lines": read, "names": len(facts), "outside_listed_subjects": outside, "unparseable": unparseable, "truncated": len(lines) > MAX_LINES or len(names) >= MAX_NAMES}
    return {"facts": facts, "counts": counts}


BUCKET_ANSWERS = ("yes", "no", "not known")
NO_LIST = "no list"  # buckets.NO_LIST, said of the permissions alone
# The rights S3Scanner names for each of the two groups of strangers, and Knight's words for them.
BUCKET_RIGHTS = {"read": "list its files", "write": "write files", "read_acl": "read the rights", "write_acl": "change the rights", "full_control": "everything"}
# Amazon's permission list: its own namespace, the attribute that says what kind of grantee stands there, the two groups any stranger
# is in, the one group that is no stranger, the elements each other kind holds, and the word for each right. At most 100 grants fit in one.
LIST_SPACE, GRANTEE_KIND = "{http://s3.amazonaws.com/doc/2006-03-01/}", "{http://www.w3.org/2001/XMLSchema-instance}type"
GROUP_NAMES = {"everyone": "http://acs.amazonaws.com/groups/global/AllUsers", "signed_in": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"}
LOG_WRITERS = "http://acs.amazonaws.com/groups/s3/LogDelivery"
# Amazon's own name for a caller with no key, where a list names a user and no group (its guide, acl-overview). S3Scanner passes it over.
NO_KEY_USER = "65a011a29cdf8ec533ec3d1ccaae921c"
GRANTEE_NAMES = {"CanonicalUser": "ID", "AmazonCustomerByEmail": "EmailAddress"}
OTHER_GRANTEES = {"CanonicalUser": {"ID", "DisplayName"}, "AmazonCustomerByEmail": {"EmailAddress"}}
LIST_RIGHTS = {"READ": "read", "WRITE": "write", "READ_ACP": "read_acl", "WRITE_ACP": "write_acl", "FULL_CONTROL": "full_control"}
MAX_LIST, MAX_GRANTS = 1 << 17, 1_000


class _OtherForm(Exception):
    """The permission list is not in the form Amazon writes it in."""


def _held_in(element: ET.Element, space: str, names: set[str], once: bool = True, kind: bool = False) -> list[tuple[str, ET.Element]]:
    """The elements right below `element`, by their names, all of them among `names`, each at most once when `once`, no text beside them.
    `element` itself holds no attribute, or when `kind` the one that says what kind of grantee it is."""
    if set(element.attrib) != ({GRANTEE_KIND} if kind else set()) or (element.text or "").strip() or any((child.tail or "").strip() for child in element):
        raise _OtherForm
    found = [(child.tag[len(space):], child) for child in element if isinstance(child.tag, str) and child.tag.startswith(space)]
    if len(found) != len(element) or not {name for name, _ in found} <= names or once and len({name for name, _ in found}) != len(found):
        raise _OtherForm
    return found


def _word(element: ET.Element) -> str:
    if len(element) or element.attrib:
        raise _OtherForm
    return (element.text or "").strip()


def _granted(listed: Any) -> tuple[dict[str, set[str]], set[str]] | None:
    """The rights a bucket's permission list, as Amazon's store sent it, gives to everyone and to anyone signed in, and those of everyone's
    that it gives to NO_KEY_USER alone, or None for one that is not whole in Amazon's own form. Of the owner and of any other
    grantee nothing leaves here. The reading is strict: a
    list with an element, a kind of grantee, a group or a right Knight does not know could give a stranger something this does not
    see, so it reads as not known and never as no right."""
    if not isinstance(listed, str) or len(listed) > MAX_LIST or "<!DOCTYPE" in listed:
        return None
    declared = parse.DECLARED_ENCODING.match(listed.encode())
    if declared and declared.group(1).lower() not in (b"utf-8", b"utf8"):
        return None
    held: dict[str, set[str]] = {who: set() for who in GROUP_NAMES}
    by_user: set[str] = set()
    try:
        root = parse._xml(listed)
        space = LIST_SPACE if root.tag.startswith(LIST_SPACE) else ""
        if root.tag != f"{space}AccessControlPolicy":
            return None
        whole = dict(_held_in(root, space, {"Owner", "AccessControlList"}))
        for _, word in _held_in(whole["Owner"], space, OTHER_GRANTEES["CanonicalUser"]) if "Owner" in whole else ():
            _word(word)
        grants = _held_in(whole["AccessControlList"], space, {"Grant"}, once=False)
        if len(grants) > MAX_GRANTS:
            return None
        for _, grant in grants:
            parts = dict(_held_in(grant, space, {"Grantee", "Permission"}))
            grantee, right = parts["Grantee"], LIST_RIGHTS[_word(parts["Permission"])]
            kind = grantee.attrib[GRANTEE_KIND]
            named = {name: _word(word) for name, word in _held_in(grantee, space, {"URI"} if kind == "Group" else OTHER_GRANTEES[kind], kind=True)}
            if kind != "Group":
                if not named.get(GRANTEE_NAMES[kind]):  # nobody can tell whom it means
                    return None
                if named.get("ID") == NO_KEY_USER:
                    by_user.add(right)
            elif (group := named["URI"]) != LOG_WRITERS:
                held[next(who for who, name in GROUP_NAMES.items() if name == group)].add(right)
    except (ET.ParseError, defusedxml.DefusedXmlException, _OtherForm, KeyError, StopIteration, ValueError):
        return None
    alone = by_user - held["everyone"]
    return {**held, "everyone": held["everyone"] | by_user}, alone


def s3scanner_json_v1(body: bytes, subject: str, red: Redactor) -> dict[str, Any]:
    """One fact about one bucket: Knight's own verdict on what the store answered (buckets.judged), and, where a stranger may
    read the permission list, the rights the two groups of strangers hold in the list the store sent (_granted). They are None,
    not known, where there is no list or one Knight could not read whole, each one at Google among them, and an empty list says that the
    group holds none.

    The line of the image's wrapper, S3Scanner's own reading, gives nothing. It is held to its whole form and against the list, and one that
    is missing, that is not in its form, that calls a right unknown (2) or that names other rights is counted. Two of its ten
    numbers are not compared: after it read the list, S3Scanner writes over them what its other two questions said, that everyone may
    read the rights and whether everyone may list the files. Nor is a right the list gives to NO_KEY_USER alone, which it passes over.
    No word of the bucket's owner is in the fact."""
    doc = loads(utf8(body, "bucket answer"), "bucket answer", unique_keys=True)
    verdict = doc.get("verdict") if isinstance(doc, dict) else None
    if not isinstance(verdict, dict) or set(verdict) != {"exists", "listing", "permissions", "elsewhere"} or not all(v in BUCKET_ANSWERS or k == "permissions" and v == NO_LIST for k, v in verdict.items()) or not isinstance(doc.get("printed"), str):
        raise ParseError("the bucket answer holds no verdict of Knight's")
    name, open_list = subject.partition("/")[2], verdict["permissions"] == "yes"
    groups = {"everyone": "all_users", "signed_in": "auth_users"}
    try:
        line = loads(doc["printed"], "the wrapper's line", unique_keys=True) if len(doc["printed"]) <= MAX_LINE else None
    except ParseError:
        line = None
    keys = {f"{who}_{right}" for who in groups.values() for right in BUCKET_RIGHTS}
    sound = isinstance(line, dict) and line.get("bucket") == name and (
        (line.get("result") is True and set(line) == {"bucket", "result", *keys} and all(type(line[k]) is int and line[k] in (0, 1, 2) for k in keys))
        or (line.get("result") is False and set(line) == {"bucket", "result"}))
    read = _granted(doc.get("listed")) if open_list else None
    given, passed_over = read if read is not None else (None, set())
    held = {key: None if given is None else [said for right, said in BUCKET_RIGHTS.items() if right in given[key]] for key in groups}
    same = sound and line["result"] and given is not None and all(
        line[f"{who}_{right}"] == (1 if right in given[key] and not (key == "everyone" and right in passed_over) else 0) for key, who in groups.items() for right in BUCKET_RIGHTS if (key, right) not in WRITTEN_OVER)
    fact = {"kind": "bucket", "value": subject, "basis": "derived", "name": name, **{k: verdict[k] for k in ("exists", "listing", "permissions")}, **held}
    return {"facts": [fact], "counts": {"rights_told": sum(len(v or ()) for v in held.values()), "unparseable": 0 if sound and (same or not open_list) else 1}}


# The two numbers of S3Scanner's line that are not the list's (its checkPermissions).
WRITTEN_OVER = {("everyone", "read"), ("everyone", "read_acl")}


def _looked_up(answer: Any, name: str, kind: str) -> tuple[str, list[str], list[str]] | None:
    """One DNS answer as (exists, addresses, aliases), or None for one that cannot be read, that answers another question or
    whose resolver gave up. An answer with no error and no record says `no address` and not that the name is there: some zones
    answer so for every name they do not hold. The addresses are the ones the name leads to, through at most MAX_ALIASES other names."""
    if not isinstance(answer, str):
        return None
    try:
        got = dns.message.from_wire(bytes.fromhex(answer))
        at, rdtype = dns.name.from_text(name), dns.rdatatype.from_text(kind)
        if not got.flags & dns.flags.QR or got.flags & dns.flags.TC or len(got.question) != 1 or got.question[0].name != at or got.question[0].rdtype != rdtype:
            return None
        if got.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) or any(isinstance(o, dns.edns.EDEOption) and int(o.code) in BENT_ANSWERS for o in got.options):
            return None
        aliases: list[str] = []
        while (alias := next((r for r in got.answer if r.name == at and r.rdclass == dns.rdataclass.IN and r.rdtype == dns.rdatatype.CNAME), None)) is not None:
            at = alias[0].target
            aliases.append(at.to_text(omit_final_dot=True).lower())
            if len(aliases) > MAX_ALIASES:
                return None
        found = [r.address for rrset in got.answer if rrset.name == at and rrset.rdclass == dns.rdataclass.IN and rrset.rdtype == rdtype for r in rrset]
    except (ValueError, TypeError, AttributeError, dns.exception.DNSException):
        return None
    # The code speaks of the last name of the chain, so a name with an alias is there whatever it leads to.
    return dnsnames.YES if aliases or found else dnsnames.NO if got.rcode() == dns.rcode.NXDOMAIN else dnsnames.NO_ADDRESS, sorted(set(found)), aliases


def _there(*both: tuple[str, list[str], list[str]] | None) -> str:
    """What the two answers about one name say together. One that found something settles it, and so does one that says there is
    no such name when the other was lost; two that speak against each other, or a lost one beside `no address`, settle nothing."""
    said = {one[0] for one in both if one is not None}
    if dnsnames.YES in said:
        return dnsnames.YES
    if said == {dnsnames.NO} or (said == {dnsnames.NO_ADDRESS} and None not in both):
        return said.pop()
    return dnsnames.NOT_KNOWN


MAX_ALIASES = 16
# What a resolver says beside an answer it was told to bend: blocked, censored or filtered (RFC 8914). Such a one says nothing of the name.
BENT_ANSWERS = (15, 16, 17)
# More than two whole answers can hold (65,535 bytes each, 16 for an address), and the line that repeats them: nothing is cut in silence.
MAX_ADDRESSES, MAX_LOOKUP_LINE = 8_192, 1 << 19


def dnsx_json_v1(body: bytes, subject: str, red: Redactor) -> dict[str, Any]:
    """One fact about one host name, read from the resolver's four answers as the egress proxy saw them (dnsnames.handed): whether
    the name is there, where it leads, and whether a name nobody set up below it answers too. When it does, nobody can tell
    whether the name itself was set up, and the fact says that.

    Two answers about the name that speak against each other count as unanswered, since they settle nothing.

    dnsx prints no line for a name that is not there and none for one whose answer was lost, so its line is only held against
    the answers: a missing or another one is counted as unparseable. A name an alias leads to is kept when it is a plain
    host name, and it is no name to test: the owner of the alias's target is somebody else."""
    doc = loads(utf8(body, "name lookup"), "name lookup", unique_keys=True)
    answers = doc.get("answers") if isinstance(doc, dict) else None
    if not isinstance(answers, list) or len(answers) != len(dnsnames.FORMS) or not isinstance(doc.get("printed"), str):
        raise ParseError("the name lookup holds no four answers")
    v4, v6, *rest = (_looked_up(answer, name, kind) for answer, (name, kind) in zip(answers, [(n, k) for n in (subject, dnsnames.below(subject)) for k in dnsnames.KINDS], strict=True))

    addresses = [a for one in (v4, v6) if one is not None for a in one[1]]
    chain = list(dict.fromkeys(a for one in (v4, v6) if one is not None for a in one[2]))
    aliases = [a for a in chain if HOST.fullmatch(a)]
    leads = dnsnames.YES if addresses else dnsnames.NOT_KNOWN if v4 is None or v6 is None else dnsnames.NO
    below = _there(*rest)
    exists = _there(v4, v6)
    # A name nobody set up is answered by a catch-all above it, and then so is the one below it (RFC 4592, 2.2.1). With what the one
    # below it says lost, nobody can tell whose answer the first one is.
    if exists == dnsnames.YES and below != dnsnames.NO and below != dnsnames.NO_ADDRESS:
        exists = dnsnames.ANY if below == dnsnames.YES else dnsnames.NOT_KNOWN
    fact = {"kind": "host_name", "value": subject, "basis": "derived", "exists": exists, "leads": leads, "addresses": addresses, "aliases": aliases,
            "any_below": dnsnames.NO if below == dnsnames.NO_ADDRESS else below}
    try:
        line = loads(doc["printed"], "the wrapper's line", unique_keys=True) if len(doc["printed"]) <= MAX_LOOKUP_LINE else None
    except ParseError:
        line = None
    printed = line if isinstance(line, dict) and line.get("name") == subject else {}
    held = [x for kind in dnsnames.KINDS for x in (printed.get(kind) if isinstance(printed.get(kind), list) else [])]
    try:
        same = sorted(str(ipaddress.ip_address(x)) for x in held) == sorted(str(ipaddress.ip_address(x)) for x in addresses)
    except ValueError:
        same = False
    # Silence is right for a name that leads to no address, and wrong for one that does.
    agrees = same if printed.get("result") is True else printed.get("result") is False and not addresses
    return {"facts": [fact], "counts": {"unanswered": sum(one is None for one in (v4, v6, *rest)) or (2 if fact["exists"] == dnsnames.NOT_KNOWN else 0), "aliases_dropped": len(chain) - len(aliases), "unparseable": 0 if agrees else 1}}


# --- RDAP ----------------------------------------------------------------------


def _vcard(entity: dict[str, Any]) -> dict[str, list[Any]]:
    """The properties of an entity's jCard (RFC 7095), by name, each a list of values."""
    out: dict[str, list[Any]] = {}
    card = entity.get("vcardArray")
    if not (isinstance(card, list) and len(card) == 2 and isinstance(card[1], list)):
        return out
    for prop in card[1][:MAX_ITEMS]:
        if isinstance(prop, list) and len(prop) >= 4 and isinstance(prop[0], str):
            out.setdefault(prop[0].lower(), []).append(prop[3])
    return out


def _entities(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Every entity in a reply, nested ones included, at most MAX_ENTITIES and three levels deep."""
    out: list[dict[str, Any]] = []
    level = [e for e in doc.get("entities") or [] if isinstance(e, dict)] if isinstance(doc.get("entities"), list) else []
    for _ in range(3):
        nxt = []
        for ent in level:
            if len(out) >= MAX_ENTITIES:
                return out
            out.append(ent)
            if isinstance(ent.get("entities"), list):
                nxt += [e for e in ent["entities"] if isinstance(e, dict)]
        level = nxt
    return out


def _country(values: list[Any]) -> str | None:
    """A two-letter country from a jCard adr value (the last of its seven parts); the rest of an address is a person's."""
    for v in values:
        if isinstance(v, list) and v and isinstance(v[-1], str) and re.fullmatch(r"[A-Za-z]{2}", v[-1].strip()):
            return v[-1].strip().upper()
    return None


def _contact(ent: dict[str, Any], roles: list[str], red: Redactor, roots: list[str]) -> dict[str, Any]:
    """One non-registrar entity: an organization's name is kept only when the record itself marks it an organization."""
    card = _vcard(ent)
    role = "/".join(roles) or "contact"
    org_kind = any(isinstance(k, str) and k.lower() == "org" for k in card.get("kind", []))
    out: dict[str, Any] = {"roles": roles, "organization": None, "country": _country(card.get("adr", [])), "people": []}
    for name in card.get("fn", []):
        if org_kind and isinstance(name, str) and not WITHHELD.search(name):
            out["organization"] = clean(name)
        elif (t := red.person(name, f"{role} name")) is not None:
            out["people"].append(t)
    for org in card.get("org", []) if not org_kind else []:
        value = org[0] if isinstance(org, list) and org else org
        if (t := red.person(value, f"{role} organization field")) is not None:
            out["people"].append(t)
    for email in card.get("email", []):
        if isinstance(email, str) and (t := red.person(email, _email_category(email, f"{role} email", roots))) is not None:
            out["people"].append(t)
    for tel in card.get("tel", []):
        if (t := red.person(tel, f"{role} phone")) is not None:
            out["people"].append(t)
    for adr in card.get("adr", []):
        parts = [p for p in (adr[:-1] if isinstance(adr, list) else []) if isinstance(p, str) and p.strip()]
        if parts and (t := red.person(" ".join(parts), f"{role} postal address")) is not None:
            out["people"].append(t)
    return out


def _registrar(ent: dict[str, Any]) -> dict[str, Any]:
    card = _vcard(ent)
    name = next((clean(n) for n in card.get("fn", []) if isinstance(n, str)), None)
    ids = ent.get("publicIds")
    iana = next(
        (str(p.get("identifier")) for p in (ids if isinstance(ids, list) else []) if isinstance(p, dict) and p.get("type") == "IANA Registrar ID" and re.fullmatch(r"\d{1,8}", str(p.get("identifier")))),
        None,
    )
    return {"name": name, "iana_id": iana}


def _events(doc: dict[str, Any]) -> dict[str, str]:
    out = {}
    for ev in doc.get("events") or [] if isinstance(doc.get("events"), list) else []:
        if isinstance(ev, dict) and ev.get("eventAction") in ("registration", "expiration", "last changed") and (d := _date(ev.get("eventDate"))):
            out[ev["eventAction"].replace(" ", "_")] = d
    return out


def _blocks(doc: dict[str, Any]) -> list[str]:
    blocks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    try:
        start, end = ipaddress.ip_address(doc["startAddress"]), ipaddress.ip_address(doc["endAddress"])
        if start.version == end.version and start <= end:
            blocks += list(ipaddress.summarize_address_range(start, end))[:MAX_ITEMS]
    except (KeyError, TypeError, ValueError):
        pass
    for cidr in (doc.get("cidr0_cidrs") or [])[:MAX_ITEMS] if isinstance(doc.get("cidr0_cidrs"), list) else []:
        try:
            prefix = cidr.get("v4prefix") or cidr.get("v6prefix")
            net = _network(f"{prefix}/{int(cidr['length'])}", strict=True)
        except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
            continue
        if net is not None:
            blocks.append(net)
    return sorted({str(b) for b in blocks})


# The status values RDAP registers (RFC 9083 section 10.2.2 and the IANA RDAP JSON values registry); any other is counted, never kept.
RDAP_STATUS = frozenset(
    "validated|renew prohibited|update prohibited|transfer prohibited|delete prohibited|proxy|private|removed|obscured|associated|"
    "active|inactive|locked|pending create|pending renew|pending transfer|pending update|pending delete|add period|auto renew period|"
    "client delete prohibited|client hold|client renew prohibited|client transfer prohibited|client update prohibited|pending restore|"
    "redemption period|renew period|server delete prohibited|server renew prohibited|server transfer prohibited|server update prohibited|"
    "server hold|transfer period".split("|")
)
# The entity roles RDAP registers (RFC 9083 section 10.2.4). A role outside them is counted, never kept.
RDAP_ROLES = frozenset("registrant technical administrative abuse billing registrar reseller sponsor proxy notifications noc".split())
# A network's handle is kept only in a form a registry gives it: ARIN's NET- or NET6- handles of hex groups,
# or an address range or prefix (RIPE NCC, APNIC, AFRINIC, LACNIC). Anything else, and a network name that is
# not the owner organization already kept, could be a person's name (JANE-DOE, JDOE1) and is tokenized.
ARIN_HANDLE = re.compile(r"NET6?-[0-9A-F]{1,8}(-[0-9A-F]{1,8}){1,16}")
# The words registries use in a network's type (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC).
NETWORK_TYPE_WORDS = frozenset(
    "ALLOCATION ALLOCATED ASSIGNMENT ASSIGNED DIRECT REALLOCATION REALLOCATED REASSIGNMENT REASSIGNED PORTABLE NON-PORTABLE "
    "PA PI LEGACY UNSPECIFIED AGGREGATED-BY-LIR ALLOCATED-BY-RIR ALLOCATED-BY-LIR ALLOCATED-ASSIGNED LIR-PARTITIONED "
    "SUB-ALLOCATED ANYCAST RESERVED EARLY-REGISTRATION IANA NETWORK".split()
)


def _registry_handle(value: Any) -> str | None:
    # ipaddress keeps whatever follows a '%' as an IPv6 scope id, control characters and all, and no registry
    # writes one into a handle, so a handle holding '%' is never kept in a registry's form.
    if not isinstance(value, str) or len(value) > 100 or "%" in value:
        return None
    if ARIN_HANDLE.fullmatch(value):
        return value
    parts = [x.strip() for x in value.split(" - ")]
    try:
        if len(parts) == 2:
            first, last = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[1])
            return f"{first} - {last}" if first.version == last.version and first <= last else None
        return str(ipaddress.ip_network(value, strict=True))
    except ValueError:
        return None


def _same_org(a: str, b: str | None) -> bool:
    def norm(x: str) -> str:
        return "".join(c for c in x.casefold() if c.isalnum())

    return b is not None and bool(norm(a)) and norm(a) == norm(b)


def _network_label(doc: dict[str, Any], owner: str | None, red: Redactor) -> tuple[str | None, str | None, list[dict[str, str]]]:
    """The network's handle and name as kept, and tokens for any that could name a person."""
    people = []
    handle = _registry_handle(doc.get("handle"))
    if handle is None and (t := red.person(doc.get("handle"), "network handle")) is not None:
        people.append(t)
    raw_name = doc.get("name")
    name = clean(raw_name) if isinstance(raw_name, str) and _same_org(raw_name, owner) else None
    if name is None and (t := red.person(raw_name, "network name")) is not None:
        people.append(t)
    return handle, name, people


def _network_type(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    words = value.upper().split()
    return " ".join(words) if words and all(w in NETWORK_TYPE_WORDS for w in words) else None


def rdap_json_v1(body: bytes, subject: str, kind: str, red: Redactor) -> dict[str, Any]:
    """Registration data for a domain or an address range: organization facts kept, contacts minimized."""
    doc = _json(body, "RDAP")
    if not isinstance(doc, dict):
        raise ParseError("the RDAP reply is not a JSON object")
    cls = doc.get("objectClassName")
    registrar, contacts, unknown_roles = None, [], 0
    for ent in _entities(doc):
        given = [r for r in ent.get("roles") or [] if isinstance(r, str)] if isinstance(ent.get("roles"), list) else []
        roles = sorted({r.lower() for r in given if r.lower() in RDAP_ROLES})
        unknown_roles += len(given) - len([r for r in given if r.lower() in RDAP_ROLES])
        # Only an entity whose one role is registrar is the registrar; any other entity's names are minimized.
        if roles == ["registrar"]:
            registrar = registrar or _registrar(ent)
        else:
            contacts.append(_contact(ent, roles, red, [subject]))
    facts: list[dict[str, Any]] = []
    if kind == "domain":
        if cls != "domain":
            raise ParseError("the RDAP reply for a domain is not a domain object")
        if _host(doc.get("ldhName")) != subject:
            raise ParseError("the RDAP reply is for a different domain than the one asked about")
        servers = sorted({h for ns in (doc.get("nameservers") or [])[:MAX_ITEMS] if isinstance(ns, dict) and (h := _host(ns.get("ldhName")))}) if isinstance(doc.get("nameservers"), list) else []
        secure = doc.get("secureDNS") if isinstance(doc.get("secureDNS"), dict) else {}
        facts.append({
            "kind": "registration",
            "value": subject,
            "basis": "derived",
            "status": sorted({v.lower() for v in doc.get("status") or [] if isinstance(v, str) and v.lower() in RDAP_STATUS}) if isinstance(doc.get("status"), list) else [],
            "events": _events(doc),
            "registrar": registrar,
            "nameservers": servers,
            "dnssec_signed": secure.get("delegationSigned") if isinstance(secure.get("delegationSigned"), bool) else None,
            "contacts": contacts,
        })
        facts += [{"kind": "name", "value": h, "basis": "derived", "found_in": "registry name server list", "under_subject": _under(h, subject)} for h in servers]
    else:
        if cls != "ip network":
            raise ParseError("the RDAP reply for an address range is not an ip network object")
        blocks = _blocks(doc)
        asked = ipaddress.ip_network(subject, strict=False)
        if not any(asked.version == ipaddress.ip_network(b).version and asked.subnet_of(ipaddress.ip_network(b)) for b in blocks):
            raise ParseError("the RDAP reply's network does not contain the range asked about")
        owner = next((c["organization"] for c in contacts if "registrant" in c["roles"] and c["organization"]), None)
        handle, name, named = _network_label(doc, owner, red)
        facts.append({
            "kind": "network",
            "value": subject,
            "basis": "derived",
            "handle": handle,
            "name": name,
            "people": named,
            "type": _network_type(doc.get("type")),
            "country": clean(doc.get("country")) if isinstance(doc.get("country"), str) and re.fullmatch(r"[A-Za-z]{2}", doc["country"]) else None,
            "owner": owner,
            "blocks": blocks,
            "events": _events(doc),
            "contacts": contacts,
        })
        facts += [{"kind": "address_range", "value": b, "basis": "derived", "found_in": "registry network record", "contains_subject": True} for b in blocks]
    return {"facts": facts, "counts": {"contacts": len(contacts), "unknown_roles": unknown_roles}}


# --- Censys ----------------------------------------------------------------------

# A service name as Censys writes it in a service's `protocol` (HTTP, SSH, CWMP): any other value is counted, never kept.
CENSYS_SERVICE = re.compile(r"[A-Z0-9][A-Z0-9_.+-]{0,31}")
CENSYS_TRANSPORTS = frozenset({"tcp", "udp", "quic"})
# The free text of an autonomous system and a WHOIS network, and an organization's country, all dropped and counted.
CENSYS_FREE_TEXT = (("autonomous_system", "description"), ("autonomous_system", "name"), ("network", "handle"), ("network", "allocation_type"), ("organization", "country"))
CENSYS_ROLES = ("abuse", "admin", "tech")


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _censys_services(raw: Any, asked: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[list[dict[str, Any]], dict[str, int]]:
    services: dict[tuple[int, str | None, str | None], dict[str, Any]] = {}
    counts = {"services": 0, "services_unreadable": 0, "service_names_dropped": 0}
    for s in raw[:MAX_ITEMS] if isinstance(raw, list) else []:
        counts["services"] += 1
        port = s.get("port") if isinstance(s, dict) else None
        try:
            other = isinstance(s, dict) and s.get("ip") is not None and ipaddress.ip_address(s["ip"]) != asked
        except (TypeError, ValueError):
            other = True
        # A port no transport has, or a service Censys reports for another address, is counted and kept nowhere.
        if not isinstance(s, dict) or type(port) is not int or not 1 <= port <= 65535 or other:
            counts["services_unreadable"] += 1
            continue
        name = s.get("protocol")
        service = name if isinstance(name, str) and CENSYS_SERVICE.fullmatch(name) else None
        if name is not None and service is None:
            counts["service_names_dropped"] += 1
        transport = s.get("transport_protocol")
        kept = transport.lower() if isinstance(transport, str) and transport.lower() in CENSYS_TRANSPORTS else None
        services[(port, kept, service)] = {"port": port, "transport": kept, "service": service}
    return [services[k] for k in sorted(services, key=lambda k: (k[0], k[1] or "", k[2] or ""))], counts


def _censys_whois(whois: dict[str, Any], red: Redactor) -> tuple[list[dict[str, str]], int]:
    """Tokens for every WHOIS value that could name a person, and the number of contacts read."""
    org, net = _obj(whois.get("organization")), _obj(whois.get("network"))
    people = []
    for value, category in ((org.get("name"), "WHOIS organization name"), (org.get("handle"), "WHOIS organization handle"), (net.get("name"), "WHOIS network name")):
        if (t := red.person(value, category)) is not None:
            people.append(t)
    postal = [org.get(k) for k in ("street", "city", "state", "postal_code")]
    parts = [p for p in postal if isinstance(p, str) and p.strip()]
    if parts and (t := red.person(" ".join(parts), "WHOIS organization postal address")) is not None:
        people.append(t)
    contacts = 0
    for role in CENSYS_ROLES:
        listed = org.get(f"{role}_contacts")
        for c in listed[:MAX_ENTITIES] if isinstance(listed, list) else []:
            if not isinstance(c, dict):
                continue
            contacts += 1
            email = c.get("email")
            for value, category in (
                (c.get("name"), f"WHOIS {role} contact name"),
                (c.get("handle"), f"WHOIS {role} contact handle"),
                (email, _email_category(email, f"WHOIS {role} contact email", []) if isinstance(email, str) else ""),
            ):
                if (t := red.person(value, category)) is not None:
                    people.append(t)
    return people, contacts


def censys_host_v1(body: bytes, subject: str, red: Redactor) -> dict[str, Any]:
    """One address's host record from the Censys Platform API: what Censys's scans saw there, as `inferred` facts.

    Kept: the address, each service's port, transport and service name (the reply's `protocol`), the autonomous system
    number and the country code. Dropped and counted: every DNS name, forward and reverse, the autonomous system's name
    and description, the location below the country, and the WHOIS free text. WHOIS names, handles, the organization's
    postal address and every contact are person data, tokenized or dropped as `personal_data` says. A reply about
    another address is refused, as rdap_json_v1 refuses one about another domain.
    """
    doc = _json(body, "Censys")
    resource = _obj(_obj(doc).get("result")).get("resource")
    if not isinstance(resource, dict):
        raise ParseError("the Censys reply holds no result.resource object")
    try:
        found = ipaddress.ip_address(resource.get("ip"))
        asked = ipaddress.ip_address(subject)
    except (TypeError, ValueError) as exc:
        raise ParseError("the Censys reply names no address, or the subject is not one address") from exc
    if found != asked:
        raise ParseError("the Censys reply is about a different address than the one asked about")
    services, counts = _censys_services(resource.get("services"), asked)
    system, location, dns_part = _obj(resource.get("autonomous_system")), _obj(resource.get("location")), _obj(resource.get("dns"))
    asn = system.get("asn")
    country = location.get("country_code")
    whois = _obj(resource.get("whois"))
    people, contacts = _censys_whois(whois, red)
    names = dns_part.get("names")
    reverse = _obj(dns_part.get("reverse_dns")).get("names")
    forward = dns_part.get("forward_dns")
    parts = {"autonomous_system": system, "network": _obj(whois.get("network")), "organization": _obj(whois.get("organization"))}
    counts |= {
        "names_dropped": sum(len(x) for x in (names, reverse, forward) if isinstance(x, list | dict)),
        "free_text_dropped": sum(isinstance(parts[where].get(key), str) for where, key in CENSYS_FREE_TEXT),
        "location_fields_dropped": len([k for k in location if k != "country_code"]),
        "contacts": contacts,
    }
    fact = {
        "kind": "host",
        "value": str(asked),
        "basis": "inferred",
        "services": services,
        "asn": f"AS{asn}" if type(asn) is int and 0 < asn < 2**32 else None,
        "country": country.upper() if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country) else None,
        "contacts": people,
    }
    return {"facts": [fact], "counts": counts}


# --- Shodan ----------------------------------------------------------------------

# A service name as Shodan writes it in a service's `_shodan.module` (ssh, https, dns-udp): any other value is counted,
# never kept.
SHODAN_MODULE = re.compile(r"[a-z0-9][a-z0-9_.+-]{0,31}")
SHODAN_TRANSPORTS = frozenset({"tcp", "udp"})
SHODAN_ASN = re.compile(r"AS([0-9]{1,10})")
# The fields of a service the parser reads or counts on their own; every other field of a service is dropped and counted.
SHODAN_SERVICE_READ = frozenset({"port", "transport", "_shodan", "data", "hostnames", "domains", "ip", "ip_str"})
SHODAN_FREE_TEXT = ("org", "isp", "os")
SHODAN_LOCATION = ("country_name", "country_code3", "city", "region_code", "postal_code", "area_code", "dma_code", "latitude", "longitude")


def _names(*lists: Any) -> int:
    return sum(len(x) for x in lists if isinstance(x, list))


def _shodan_services(doc: dict[str, Any], asked: ipaddress.IPv4Address) -> tuple[list[dict[str, Any]], dict[str, int]]:
    services: dict[tuple[int, str | None, str | None], dict[str, Any]] = {}
    counts = {"ports": 0, "services": 0, "services_unreadable": 0, "service_names_dropped": 0, "banners_dropped": 0, "service_fields_dropped": 0, "names_dropped": 0}
    raw = doc.get("data")
    for s in raw[:MAX_ITEMS] if isinstance(raw, list) else []:
        counts["services"] += 1
        if not isinstance(s, dict):
            counts["services_unreadable"] += 1
            continue
        # The banner, the service's names and every field the parser does not read are dropped and counted, whatever
        # else the service holds.
        counts["banners_dropped"] += isinstance(s.get("data"), str)
        counts["names_dropped"] += _names(s.get("hostnames"), s.get("domains"))
        counts["service_fields_dropped"] += len([k for k in s if k not in SHODAN_SERVICE_READ])
        port = s.get("port")
        where = s.get("ip_str")
        try:
            other = where is not None and ipaddress.ip_address(where) != asked
        except (TypeError, ValueError):
            other = True
        # A port no transport has, or a service Shodan reports for another address, is counted and kept nowhere.
        if type(port) is not int or not 1 <= port <= 65535 or other:
            counts["services_unreadable"] += 1
            continue
        name = _obj(s.get("_shodan")).get("module")
        service = name if isinstance(name, str) and SHODAN_MODULE.fullmatch(name) else None
        if name is not None and service is None:
            counts["service_names_dropped"] += 1
        transport = s.get("transport")
        kept = transport.lower() if isinstance(transport, str) and transport.lower() in SHODAN_TRANSPORTS else None
        services[(port, kept, service)] = {"port": port, "transport": kept, "service": service}
    seen = {k[0] for k in services}
    ports = doc.get("ports")
    for port in ports[:MAX_ITEMS] if isinstance(ports, list) else []:
        counts["ports"] += 1
        if type(port) is not int or not 1 <= port <= 65535:
            counts["services_unreadable"] += 1
        elif port not in seen:
            # A port Shodan lists with no service it describes keeps its number alone.
            services[(port, None, None)] = {"port": port, "transport": None, "service": None}
            seen.add(port)
    return [services[k] for k in sorted(services, key=lambda k: (k[0], k[1] or "", k[2] or ""))], counts


def shodan_host_v1(body: bytes, subject: str, red: Redactor) -> dict[str, Any]:
    """One IPv4 address's host record from the Shodan API: what Shodan's crawlers saw there, as `inferred` facts.

    Kept: the address, the ports Shodan lists, each described service's port, transport and service name (the reply's
    `_shodan.module`), the autonomous system number and the country code. Dropped and counted: every host name and
    domain, the organization, the ISP and the operating system as free text, the location below the country, the tags,
    and in each service its banner, its names and every other field. The path asks `minify=true`, which leaves the
    services out, so data[] is read only when Shodan sends it anyway. Nothing the parser keeps names a person, so `red`
    tokenizes nothing. A reply about another address is refused, as censys_host_v1 refuses one, and an IPv6 subject is
    refused, since Shodan does not document IPv6 for the host lookup. The `error` text of a reply is never read.
    """
    del red
    doc = _json(body, "Shodan")
    if not isinstance(doc, dict):
        raise ParseError("the Shodan reply is not one object")
    try:
        asked = ipaddress.IPv4Address(subject)
    except (TypeError, ValueError) as exc:
        raise ParseError("the subject of a Shodan host lookup is not one IPv4 address") from exc
    written = doc.get("ip_str")
    try:
        found = ipaddress.ip_address(written) if isinstance(written, str) else None
    except ValueError:
        found = None
    if found is None or str(found) != written:
        raise ParseError("the Shodan reply names no address in ip_str, or names it in a form Shodan does not write")
    if found != asked:
        raise ParseError("the Shodan reply is about a different address than the one asked about")
    services, counts = _shodan_services(doc, asked)
    asn, country = doc.get("asn"), doc.get("country_code")
    number = int(m.group(1)) if isinstance(asn, str) and (m := SHODAN_ASN.fullmatch(asn)) else asn if type(asn) is int else None
    tags = doc.get("tags")
    counts |= {
        "names_dropped": counts["names_dropped"] + _names(doc.get("hostnames"), doc.get("domains")),
        "free_text_dropped": sum(isinstance(doc.get(k), str) for k in SHODAN_FREE_TEXT),
        "location_fields_dropped": sum(doc.get(k) is not None for k in SHODAN_LOCATION),
        "tags_dropped": len(tags) if isinstance(tags, list) else 0,
    }
    fact = {
        "kind": "host",
        "value": str(asked),
        "basis": "inferred",
        "services": services,
        "asn": f"AS{number}" if number is not None and 0 < number < 2**32 else None,
        "country": country.upper() if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country) else None,
    }
    return {"facts": [fact], "counts": counts}


# --- mail posture ----------------------------------------------------------------

# The questions mail_posture asks, by what they are for.
DNS_LOOKUP_TERMS = {"include", "a", "mx", "ptr", "exists", "redirect"}
SPF_TERM = re.compile(r"([+?~-]?)(all|include|a|mx|ptr|ip4|ip6|exists|redirect|exp)(?:([:=/])(\S*))?", re.IGNORECASE)


# The response codes that answer a question: the records, or that the name does not exist. Any other is a server's failure
# or refusal, which says nothing about the records.
ANSWERED_RCODES = ("NOERROR", "NXDOMAIN")


def _answer(body: bytes, qname: str, qtype: str) -> tuple[str, list[Any]]:
    """The rcode and the rdata of type `qtype` in one DNS reply, after checking it answers the question asked."""
    if len(body) > MAX_DNS:
        raise ParseError(f"a DNS reply is larger than {MAX_DNS} bytes")
    try:
        msg = dns.message.from_wire(body)
    except (dns.exception.DNSException, ValueError) as exc:
        raise ParseError(f"a DNS reply for {qtype} {qname} does not parse") from exc
    want = dns.name.from_text(qname)
    rdtype = dns.rdatatype.from_text(qtype)
    if len(msg.question) != 1 or msg.question[0].name != want or msg.question[0].rdtype != rdtype:
        raise ParseError(f"a DNS reply answers a different question than {qtype} {qname}")
    rcode = dns.rcode.to_text(msg.rcode())
    rdatas = [rd for rrset in msg.answer if rrset.rdtype == rdtype for rd in rrset]
    rdatas = rdatas[:MAX_ITEMS]
    if rdtype == dns.rdatatype.TXT:
        # A TXT record's strings are joined before the decode, since one character may be split across two of them.
        # A record that is not UTF-8 costs the question: reading it with replacement characters
        # would report a record the DNS did not send.
        for rd in rdatas:
            try:
                b"".join(rd.strings).decode("utf-8")
            except UnicodeDecodeError as exc:
                why = f"a DNS reply for {qtype} {qname} holds a TXT string that is not UTF-8"
                raise ParseError(why) from exc
    return rcode, rdatas


def _txt(rdatas: list[Any]) -> list[str]:
    # _answer has already refused a TXT reply that is not UTF-8, so this strict decode does not fail.
    return [b"".join(rd.strings).decode("utf-8")[:4096] for rd in rdatas]


def _tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";")[:MAX_ITEMS]:
        key, sep, value = part.partition("=")
        if sep and re.fullmatch(r"\s*[A-Za-z]{1,16}\s*", key):
            out[key.strip().lower()] = value.strip()
    return out


def _spf(records: list[str]) -> tuple[dict[str, Any], list[str]]:
    spf = [r for r in records if r.lower().startswith("v=spf1") and (len(r) == 6 or r[6] == " ")]
    if not spf:
        return {"present": False}, []
    out: dict[str, Any] = {"present": True, "records": len(spf), "all": None, "includes": [], "dns_lookup_terms": 0, "unparseable_terms": 0}
    ranges: list[str] = []
    for term in spf[0].split()[1:MAX_ITEMS * 4]:
        m = SPF_TERM.fullmatch(term)
        if m is None:
            out["unparseable_terms"] += 1
            continue
        qualifier, name, value = m.group(1) or "+", m.group(2).lower(), m.group(4) or ""
        if name in DNS_LOOKUP_TERMS:
            out["dns_lookup_terms"] += 1
        if name == "all":
            out["all"] = qualifier
        elif name in ("include", "redirect") and (h := _host(value)) and len(out["includes"]) < MAX_ITEMS:
            out["includes"].append(h)
        elif name in ("ip4", "ip6"):
            if (net := _network(value, strict=False)) is None:
                out["unparseable_terms"] += 1
            else:
                ranges.append(str(net))
    # RFC 7208 section 4.6.4 allows 10 terms that cause DNS lookups; Knight counts the top record only.
    out["over_lookup_limit"] = out["dns_lookup_terms"] > 10
    return out, sorted(set(ranges))[:MAX_ITEMS]


def _dmarc(records: list[str], red: Redactor, subject: str) -> dict[str, Any]:
    found = [r for r in records if r.replace(" ", "").lower().startswith("v=dmarc1")]
    if not found:
        return {"present": False}
    tags = _tags(found[0])
    out: dict[str, Any] = {"present": True, "records": len(found)}
    for key in ("p", "sp", "pct", "adkim", "aspf", "fo"):
        if key in tags and re.fullmatch(r"[A-Za-z0-9:]{1,16}", tags[key]):
            out[key] = tags[key].lower()
    for key in ("rua", "ruf"):
        domains, people = set(), []
        for uri in tags.get(key, "").split(",")[:MAX_ITEMS]:
            address = uri.strip()
            if address.lower().startswith("mailto:"):
                address = address[7:].split("!", 1)[0]
                if (d := _host(address.rsplit("@", 1)[-1])) is not None:
                    domains.add(d)
                if (t := red.person(address, _email_category(address, "DMARC report address", [subject]))) is not None:
                    people.append(t)
        out[f"{key}_domains"] = sorted(domains)
        out[f"{key}_people"] = people
    return out


def mail_posture_v1(answers: dict[str, bytes | None], subject: str, selectors: list[str], red: Redactor) -> dict[str, Any]:
    """MX, SPF, DMARC, the MTA-STS TXT record and DKIM selector presence from the resolver's replies.

    `answers` maps each question ("TXT _dmarc.example.com") to its reply body, or None when it went unanswered.
    """
    posture: dict[str, Any] = {"kind": "mail_posture", "value": subject, "basis": "derived", "unanswered": [], "unparseable": []}
    facts: list[dict[str, Any]] = []

    def ask(qtype: str, name: str) -> tuple[str, list[Any]] | None:
        body = answers.get(f"{qtype} {name}")
        if body is None:
            posture["unanswered"].append(f"{qtype} {name}")
            return None
        try:
            got = _answer(body, name, qtype)
        except ParseError:
            # One reply cut off or answering another question costs only that question; nothing from it is used.
            posture["unanswered"].append(f"{qtype} {name}")
            posture["unparseable"].append(f"{qtype} {name}")
            return None
        if got[0] not in ANSWERED_RCODES:
            # A server failure or a refusal says nothing about the records, so its question goes unanswered and no
            # posture field is written from it.
            posture["unanswered"].append(f"{qtype} {name}")
            return None
        return got

    mx = ask("MX", subject)
    if mx is not None:
        hosts = sorted({(rd.preference, rd.exchange.to_text().rstrip(".").lower()) for rd in mx[1]})
        # A domain that does not exist takes no mail; an empty answer for one that does falls back to its address.
        posture["accepts_mail"] = mx[0] != "NXDOMAIN" and not (len(hosts) == 1 and hosts[0][1] in ("", "."))
        posture["mx"] = [{"preference": p, "host": h} for p, h in hosts if _host(h)]
        facts += [{"kind": "name", "value": h["host"], "basis": "derived", "found_in": "MX record", "under_subject": _under(h["host"], subject), "question": f"MX {subject}"} for h in posture["mx"]]
    apex = ask("TXT", subject)
    if apex is not None:
        posture["spf"], ranges = _spf(_txt(apex[1]))
        facts += [{"kind": "address_range", "value": r, "basis": "derived", "found_in": "SPF record", "question": f"TXT {subject}"} for r in ranges]
    dmarc = ask("TXT", f"_dmarc.{subject}")
    if dmarc is not None:
        posture["dmarc"] = _dmarc(_txt(dmarc[1]), red, subject)
    sts = ask("TXT", f"_mta-sts.{subject}")
    if sts is not None:
        found = [_tags(r) for r in _txt(sts[1]) if r.replace(" ", "").lower().startswith("v=stsv1")]
        sid = found[0].get("id", "") if found else ""
        posture["mta_sts"] = {"present": bool(found), "id": sid if re.fullmatch(r"[A-Za-z0-9]{1,32}", sid) else None}
    dkim = {}
    for sel in selectors:
        got = ask("TXT", f"{sel}._domainkey.{subject}")
        if got is None:
            continue
        keys = [_tags(r) for r in _txt(got[1]) if "p=" in r.replace(" ", "")]
        dkim[sel] = "absent" if not keys else ("revoked" if not keys[0].get("p") else "present")
    posture["dkim"] = dkim
    return {"facts": [posture, *facts], "counts": {"questions": 4 + len(selectors), "unanswered": len(posture["unanswered"]), "unparseable": len(posture["unparseable"])}}
