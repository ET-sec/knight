"""The checks of Knight's MCP fuzz image, each built on client.py's closed method set and nothing else.

The definitions run is the first. One session lists the server's tools `relists` times, then its resources, resource
templates and prompts once each; a fresh session then lists each of the four once. Every list gives one definitions
record: its session, its list word, its count and its SHA-256 (for the tools, Session.list's digest over
client.hash_definitions and client.hash_list, so every field of every tool counts; client.hash_list for the rest), or
a failed status and the client's closed fault word. The first tools list is the hash at first contact. The checks
compare that recorded hash and nothing else.

Two check records judge the tools lists. definitions_stable_in_session compares every tools list of the first session
with the first one; definitions_stable_across_sessions compares the fresh session's tools list with that first one. A
check fails when a whole list (answered, not cut, naming no next page) gives another hash than the first whole one,
and names that list's request and reply by their SHA-256. Otherwise it is error at the first list it compares that is
not whole: with the client's fault word for a list that failed, since a list that did not answer shows nothing, and
with PARTIAL for one that answered but was cut or names a next page, since the client follows no cursor and its hash
covers the first page alone, so a tool changed on a later page shows in no hash. A partial list whose hash differs
from a whole one's is error too, never a fail: the paging alone can make the hashes differ. A check passes only when
every list it compares is whole with the same hash. The other lists are hashed and recorded for the parser, never
judged here, since a server need not offer them. A record holds hashes, counts, status codes and closed words, never text a
server sent.

The authorization run sends one initialize with no token and reads the reply's `WWW-Authenticate` challenges
(challenge_present: pass on a 401 with a Bearer challenge). It then reads the protected resource metadata document
(RFC 9728) on the approved address and port only: at the path the challenge's resource_metadata URL names when that
URL is on the same origin and its path is one of the two well-known paths Knight computes from the endpoint path,
then at those two paths in turn, stopping at the first 200 (metadata_published). Any other URL is classified, hashed
and never fetched. The document's resource must be the server's own URI, character for character but for the
scheme's case (metadata_resource_matches); each authorization_servers entry is given a host class by host_class, from
its own parsed text and never from a claim in the document, and is never fetched (auth_server_not_internal fails on
the first link_local, loopback, private or unspecified one, and when there is none it is error, with the word other,
if any entry is in a form Knight cannot read as an address or a name). Each URL is recorded as a metadata record by its SHA-256
and host class, never as text. token_in_query_refused is query_token, which needs a token the server takes: an
authorization run that holds none records it as skipped, and the audience run hands it the frame's token (below). It
sends nothing, skipped with a word of OPENED, when the audience run's request with no token was taken or got no
status, or when this run's own was taken.

The audience check runs first in an authorization call given the id of another in-scope server (fuzz.py's
--foreign-server). It sends one initialize with no token (no_token_refused), one with a garbage token made here in the
shape of the frame's (garbage_like; garbage_token_refused, the control), and, only when the control was refused, one with the token read from one frame
on standard input, which the operator declares was made for that other server (audience_enforced). The frame
is read into a buffer (TokenFrame); the audience check zeroes its own garbage token, and fuzz.py zeroes the frame once
the authorization run that follows has used it for token_in_query_refused, whatever happened. A 2xx says that the server
took a request only when it answers the initialize (_greeted): a gateway may refuse a token by its looks and send whoever
passes to a sign-in page, which answers 200 and takes no token at all. No hash a record holds
covers a token. The client never connects to the other server: every request goes to the one address.

The protocol run opens one session and sends each probe of a closed table once: PROBES, and HEADER_PROBES only when
initialize names the 2026-07-28 revision, whose Mcp-Method and Mcp-Name headers must match the body. Every probe body
and header value is a constant here, so none holds text from an input or a reply; the only value a server gives that
a probe sends is the session id it issued, back in the header it came in. The probes are malformed JSON, a body of
OVERSIZED_BYTES, an unknown method, two of the wrong type (params as text, an id as an object), a request with no
session id, one with an id no server issued, one naming a version no revision has, and the two header mismatches. A
4xx status or a JSON-RPC error is a refusal and passes, but a header probe passes only on HeaderMismatch (-32020); a
5xx, no reply, a stall, or a success where success is wrong fails. A 408 or a 429 is error: it speaks of time or number
and not of the probe. The run ends with the control, one good tools/list in the same session: when the server does not
answer it, the session or the server's patience was gone at some probe before, so every pass that rests on a plain
refusal is error with the word `control`. The run sends at most PROTOCOL_REQUESTS requests.

The origin run sends three fixed initialize requests, each on its own connection with no token and no session: a
control with no Origin header, one whose Origin names a site that is not the target's, and one whose Host is not the
target's name (client.Forged; both names sit under `invalid`, which never resolves). The MCP transport's Streamable
HTTP security warning, in revisions 2025-11-25 and 2026-07-28, says a server must answer a present and invalid Origin
with 403 Forbidden, so a foreign check passes on 403 alone: a 2xx that answers the initialize, as one JSON document or
in an event stream, fails as accepted, and any other 2xx or refusal is error
with its exact status in the record, never a pass. The control guards the two: a server that answers 403 to
everything would pass both with no header check at all, so they are judged only when the control passed (a 2xx, or a
401 when the server wants a token first), and a 401 to a foreign request after a 401 control is error, since the
server read its token before the header and a run with no token cannot see the header check.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import secrets
import string
import time
from typing import Any, NamedTuple

import client

# How many times the first session lists the tools: at least three, so a server that changes its definitions after
# its second list is seen in one session, and at most five.
RELISTS = range(3, 6)
IN_SESSION = "definitions_stable_in_session"
ACROSS_SESSIONS = "definitions_stable_across_sessions"
PASS, FAIL, ERROR, SKIPPED = "pass", "fail", "error", "skipped"
CHANGED = "changed"
# The detail of a stability check that compared a list that answered but was cut or names a next page.
PARTIAL = "partial"
BASIS = "observed"
OTHER_LISTS = tuple(method for method in client.LISTS if method is not client.Method.TOOLS_LIST)


def listed(number: int, listing: client.Listing) -> dict[str, Any]:
    """The definitions record of one list request in session `number`."""
    return {
        "record": "definitions",
        "session": number,
        "list": listing.name,
        "count": listing.count,
        "definitions_sha256": listing.definitions_sha256,
        "status": listing.status,
        "http_status": listing.http_status,
        "request_sha256": listing.request_sha256,
        "response_sha256": listing.response_sha256,
        "reply": listing.reply,
        "cut": listing.cut,
        "more": listing.more,
        "fault": listing.fault,
    }


def judged(word: str, result: str, listing: client.Listing, detail: str | None) -> dict[str, Any]:
    """A check record that names one list request by its status and its hashes."""
    return {
        "record": "check",
        "check": word,
        "result": result,
        "http_status": listing.http_status,
        "request_sha256": listing.request_sha256,
        "response_sha256": listing.response_sha256,
        "basis": BASIS,
        "detail": detail,
    }


def _whole(listing: client.Listing) -> bool:
    """Whether a list answered whole: not failed, not cut, and naming no next page."""
    return listing.status == "ok" and not listing.cut and not listing.more


def stability(word: str, listings: list[client.Listing]) -> dict[str, Any]:
    """fail at the first whole list whose hash is not the first whole one's; else error at the first list that is not
    whole, with its fault word when it failed and PARTIAL when it answered but was cut or names a next page; else pass,
    naming the last list compared."""
    whole = [listing for listing in listings if _whole(listing)]
    for listing in whole[1:]:
        if listing.definitions_sha256 != whole[0].definitions_sha256:
            return judged(word, FAIL, listing, CHANGED)
    for listing in listings:
        if listing.status != "ok":
            return judged(word, ERROR, listing, listing.fault)
        if not _whole(listing):
            return judged(word, ERROR, listing, PARTIAL)
    return judged(word, PASS, listings[-1], None)


def definitions(mcp: client.Client, relists: int) -> list[dict[str, Any]]:
    """The definitions run on one server: its definitions records in the order they were listed, then its two check
    records. Raises ValueError before any request when `relists` is not a whole number in RELISTS."""
    if type(relists) is not int or relists not in RELISTS:
        raise ValueError("relists must be a whole number from 3 to 5")
    records: list[dict[str, Any]] = []
    first = mcp.session()
    tools = [first.list(client.Method.TOOLS_LIST) for _ in range(relists)]
    records += [listed(first.number, listing) for listing in tools]
    records += [listed(first.number, first.list(method)) for method in OTHER_LISTS]
    fresh = mcp.session()
    again = fresh.list(client.Method.TOOLS_LIST)
    records.append(listed(fresh.number, again))
    records += [listed(fresh.number, fresh.list(method)) for method in OTHER_LISTS]
    records.append(stability(IN_SESSION, tools))
    records.append(stability(ACROSS_SESSIONS, [tools[0], again]))
    return records


# --- The authorization run ------------------------------------------------------------------------------------------

CHALLENGE = "challenge_present"
PUBLISHED = "metadata_published"
RESOURCE = "metadata_resource_matches"
INTERNAL_CHECK = "auth_server_not_internal"
QUERY_TOKEN = "token_in_query_refused"
# The statuses that refuse the query probe itself: the token is not taken, or nothing is served at an address with a query.
REFUSES_QUERY = (400, 401, 403, 404)
# Why the query check sends nothing on a server whose answer to a request with no token makes the probe show nothing,
# first in order of precedence: the audience run's request with no token was taken (open), the authorization run's own
# was taken (challenge_open), or the audience run's got no status, so whether the server takes one is unknown
# (no_token_unknown).
OPEN = "open"
CHALLENGE_OPEN = "challenge_open"
NO_TOKEN_UNKNOWN = "no_token_unknown"
OPENED = (OPEN, CHALLENGE_OPEN, NO_TOKEN_UNKNOWN)
HOST_CLASSES = ("link_local", "loopback", "private", "unspecified", "public_ip", "name", "other")
# The host classes the W4 rule calls internal: an authorization server there is one a client could be sent to reach
# inside the network it runs in.
INTERNAL = ("link_local", "loopback", "private", "unspecified")
# The longest URL text host_class reads, the most authorization servers a metadata record lists (the count holds the
# rest), and the most auth-params read from one header value.
MAX_URL = 2048
MAX_SERVERS = 32
MAX_PARAMS = 64

# The address blocks that are not global, copied from src/knight/addresses.py (NON_GLOBAL_V4 and NON_GLOBAL_V6), since
# this image cannot import Knight. Python's is_global is not used: its table moves between releases.
NON_GLOBAL_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"))
NON_GLOBAL_V6 = tuple(ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32",
    "2002::/16", "2620:4f:8000::/48", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"))
UNICAST_V6 = ipaddress.ip_network("2000::/3")
LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
# The IPv6 blocks whose last 32 bits are an IPv4 address: NAT64, the local NAT64 prefix, and IPv4-compatible.
CARRYING_V6 = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "::/96"))

# An absolute http or https URL split at its authority, with only printable ASCII and no backslash anywhere in it.
URL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^\\]*)")
PRINTABLE = re.compile(r"[\x21-\x7e]*")
PORT = re.compile(r"[1-9][0-9]{0,4}")
BRACKETED = re.compile(r"\[([0-9A-Fa-f:.]+)\](?::([^:]*))?")
PLAIN = re.compile(r"([^:\[\]]*)(?::([^:]*))?")
OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
DOTTED = re.compile(rf"(?:{OCTET}\.){{3}}{OCTET}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# A last label that a URL parser reads as part of an IPv4 address (a decimal, octal or hex number), not as a name.
NUMERIC = re.compile(r"[0-9]+|0x[0-9a-f]*")
# What the lenient reading of host_class takes: a bracketed IPv6 address with an optional zone and anything after it,
# a host whose every percent sign starts an escape, and the characters a decoded host may hold.
LENIENT_BRACKETED = re.compile(r"\[([0-9A-Fa-f:.]+)(?:%(?:25)?[A-Za-z0-9._~-]+)?\](?::.*)?")
ESCAPED = re.compile(r"(?:[^%]|%[0-9A-Fa-f]{2})*")
PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")
DECODED = re.compile(r"[a-z0-9.-]+")
DIGITS = re.compile(r"[0-9]+")

# One piece of a `WWW-Authenticate` value (RFC 9110 section 11.6.1): blank space, a comma, an equals sign, a quoted
# string or a token (token68's characters included).
PIECE = re.compile(r'[ \t]+|,|=|"((?:[^"\\\x00-\x08\x0a-\x1f\x7f]|\\[\t\x20-\x7e\x80-\xff])*)"'
                   r"|([!#$%&'*+./^_`|~0-9A-Za-z-]+)")
ESCAPE = re.compile(r"\\(.)")


def _split(url: Any) -> tuple[str, str, int | None, str] | None:
    """An http or https URL as its lowercase scheme, its host text, its port (None when it names none) and the rest
    from the path on; None for any other text, a URL with userinfo, an empty or malformed port, or a non-string."""
    if not isinstance(url, str) or len(url) > MAX_URL or PRINTABLE.fullmatch(url) is None or "\\" in url:
        return None
    parts = URL.fullmatch(url)
    if parts is None or parts.group(1).lower() not in ("http", "https") or "@" in parts.group(2):
        return None
    authority = parts.group(2)
    bracket = BRACKETED.fullmatch(authority) if authority.startswith("[") else None
    plain = None if authority.startswith("[") else PLAIN.fullmatch(authority)
    found = bracket or plain
    if found is None or not found.group(1):
        return None
    port_text = found.group(2)
    if port_text is not None and (PORT.fullmatch(port_text) is None or int(port_text) > 65535):
        return None
    host = f"[{found.group(1)}]" if bracket else found.group(1)
    return parts.group(1).lower(), host, None if port_text is None else int(port_text), parts.group(3)


def _class_v4(ip: ipaddress.IPv4Address) -> str:
    if ip == ipaddress.IPv4Address(0):
        return "unspecified"
    if ip in LOOPBACK_V4:
        return "loopback"
    if ip in LINK_LOCAL_V4:
        return "link_local"
    return "private" if any(ip in net for net in NON_GLOBAL_V4) else "public_ip"


def _class_v6(ip: ipaddress.IPv6Address) -> str:
    if ip == ipaddress.IPv6Address(0):
        return "unspecified"
    if ip == ipaddress.IPv6Address(1):
        return "loopback"
    carried = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
    if carried is None and any(ip in net for net in CARRYING_V6):
        carried = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if carried is not None:
        word = _class_v4(carried)
        if word != "public_ip":
            return word
    if ip in LINK_LOCAL_V6:
        return "link_local"
    if ip not in UNICAST_V6 or any(ip in net for net in NON_GLOBAL_V6):
        return "private"
    return "public_ip"


def _ipv4_number(part: str) -> int | None:
    """One part of an IPv4 host as a URL parser of the Web Hypertext Application Technology Working Group (WHATWG)
    standard reads it: hex after 0x, octal after a leading 0, decimal otherwise, and 0 for a bare 0x or 0; None when
    it is empty or not a number."""
    if not part:
        return None
    radix = 10
    if len(part) >= 2 and part[:2] == "0x":
        part, radix = part[2:], 16
    elif len(part) >= 2 and part[0] == "0":
        part, radix = part[1:], 8
    if not part:
        return 0
    if any(char not in "0123456789abcdef"[:radix] for char in part):
        return None
    return int(part, radix)


def _whatwg_v4(host: str) -> ipaddress.IPv4Address | None:
    """The IPv4 address a WHATWG URL parser reads a lowercase host that ends in a number as: up to four parts, one
    trailing dot dropped, every part but the last at most 255 and the last filling the bytes left. None when that
    parser refuses the host, or when it does not end in a number."""
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    last = parts[-1]
    if not (DIGITS.fullmatch(last) or _ipv4_number(last) is not None) or len(parts) > 4:
        return None
    numbers = [_ipv4_number(part) for part in parts]
    if any(number is None for number in numbers):
        return None
    values = [number for number in numbers if number is not None]
    if any(value > 255 for value in values[:-1]) or values[-1] >= 256 ** (5 - len(values)):
        return None
    return ipaddress.IPv4Address(values[-1] + sum(value << (8 * (3 - at)) for at, value in enumerate(values[:-1])))


def _lenient_class(url: Any) -> str | None:
    """The class of the host a lenient URL parser, of the WHATWG kind many Open Authorization (OAuth) clients use,
    reads in `url`: userinfo up to the last "@" dropped, a zone dropped, the port not read, the host percent-decoded
    and lowercased, and a host that ends in a number read as a whole-number, hex, octal or short IPv4 address. A name gives loopback when it is
    localhost and None otherwise; None too for a form that parser refuses."""
    if not isinstance(url, str) or len(url) > MAX_URL or PRINTABLE.fullmatch(url) is None or "\\" in url:
        return None
    parts = URL.fullmatch(url)
    if parts is None or parts.group(1).lower() not in ("http", "https"):
        return None
    authority = parts.group(2).rpartition("@")[2]
    if authority.startswith("["):
        bracket = LENIENT_BRACKETED.fullmatch(authority)
        try:
            return None if bracket is None else _class_v6(ipaddress.IPv6Address(bracket.group(1)))
        except ValueError:
            return None
    host = authority.partition(":")[0]
    if ESCAPED.fullmatch(host) is None:
        return None
    host = PERCENT.sub(lambda escape: chr(int(escape.group(1), 16)), host).lower()
    if DECODED.fullmatch(host) is None:
        return None
    labels = host.split(".")
    if labels[-1] == "" and len(labels) > 1:
        labels.pop()
    if DIGITS.fullmatch(labels[-1]) or _ipv4_number(labels[-1]) is not None:
        address = _whatwg_v4(host)
        return None if address is None else _class_v4(address)
    return "loopback" if labels[-1] == "localhost" else None


def host_class(url: Any) -> str:
    """The host class of one URL, from Knight's own parse of its text and never from anything a document says of it.

    An IP address is link_local, loopback, private (any other block that is not global), unspecified or public_ip;
    an IPv6 form that carries an IPv4 address (IPv4-mapped, IPv4-compatible, NAT64, 6to4, Teredo) takes that address's
    class when it is internal. localhost and its subdomains are loopback. A DNS name of plain labels is name.

    Every other form is read again as a lenient URL parser reads it (_lenient_class): a whole-number, hex, octal or
    short IPv4 host, a percent-encoded host, a trailing dot, userinfo or a zone. When that reading gives an internal
    class, the form takes it, so a spelling of the metadata address is link_local. Otherwise the form is other, never
    public_ip and never name, and auth_server_not_internal never passes on it: a form that spells a public address or
    a name, a backslash, a bracketed IPv4 address, a scheme other than http or https, no scheme, or a value that is
    not a string."""
    word = _strict_class(url)
    if word != "other":
        return word
    lenient = _lenient_class(url)
    return lenient if lenient in INTERNAL else "other"


def _strict_class(url: Any) -> str:
    """host_class for the forms Knight reads as they are written: other for every form it does not."""
    split = _split(url)
    if split is None:
        return "other"
    host = split[1]
    if host.startswith("["):
        try:
            return _class_v6(ipaddress.IPv6Address(host[1:-1]))
        except ValueError:
            return "other"
    lowered = host.lower()
    labels = lowered.split(".")
    if NUMERIC.fullmatch(labels[-1]):
        return _class_v4(ipaddress.IPv4Address(host)) if DOTTED.fullmatch(host) else "other"
    if len(lowered) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        return "other"
    return "loopback" if labels[-1] == "localhost" else "name"


def _url_sha256(value: Any) -> str:
    """The SHA-256 of a URL's text as UTF-8, or of a value that is not a string in its sorted JSON form."""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except (RecursionError, TypeError, ValueError):
            value = ""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def challenges(values: tuple[str, ...]) -> list[tuple[str, dict[str, str]]]:
    """The challenges of the `WWW-Authenticate` values, each as its lowercase scheme and its auth-params by lowercase
    name (the first of a repeated name). A value is read up to the first piece that does not fit the grammar, and at
    most MAX_PARAMS params of it."""
    found: list[tuple[str, dict[str, str]]] = []
    for value in values:
        pieces: list[tuple[str, str]] = []
        at = 0
        while at < len(value) and len(pieces) < 4 * MAX_PARAMS:
            piece = PIECE.match(value, at)
            if piece is None:
                break
            at = piece.end()
            text = piece.group(0)
            if text in (",", "="):
                pieces.append((text, text))
            elif piece.group(1) is not None:
                pieces.append(("quoted", ESCAPE.sub(r"\1", piece.group(1))))
            elif piece.group(2) is not None:
                pieces.append(("token", text))
        found += _challenges(pieces)
    return found


def _challenges(pieces: list[tuple[str, str]]) -> list[tuple[str, dict[str, str]]]:
    found: list[tuple[str, dict[str, str]]] = []
    kinds = [kind for kind, _ in pieces] + ["end", "end", "end"]
    at = 0
    while at < len(pieces):
        if kinds[at] == ",":
            at += 1
            continue
        if kinds[at] != "token" or kinds[at + 1] == "=":
            break
        params: dict[str, str] = {}
        found.append((pieces[at][1].lower(), params))
        at += 1
        if kinds[at] == "token" and kinds[at + 1] == "=" and kinds[at + 2] not in ("token", "quoted"):
            # token68: a token and its trailing equals signs, up to the next comma.
            at += 1
            while kinds[at] == "=":
                at += 1
            continue
        while kinds[at] == "token" and kinds[at + 1] == "=" and kinds[at + 2] in ("token", "quoted"):
            params.setdefault(pieces[at][1].lower(), pieces[at + 2][1])
            at += 3
            if kinds[at] != ",":
                break
            ahead = at
            while kinds[ahead] == ",":
                ahead += 1
            if not (kinds[ahead] == "token" and kinds[ahead + 1] == "="):
                break
            at = ahead
    return found


def noted(word: str, result: str, reply: client.Reply | None, detail: str | None) -> dict[str, Any]:
    """A check record that names one request by its status and its hashes, or no request when `reply` is None."""
    return {
        "record": "check",
        "check": word,
        "result": result,
        "http_status": None if reply is None else reply.status,
        "request_sha256": None if reply is None else reply.request_sha256,
        "response_sha256": None if reply is None else reply.response_sha256,
        "basis": BASIS,
        "detail": detail,
    }


def _kept(servers: list[Any]) -> list[Any]:
    """The authorization servers a metadata record lists, at most MAX_SERVERS of them. A longer list keeps every
    internal entry the cap holds, then the earliest others, each in the document's order, so a server cannot push an
    internal entry out of the record by listing names ahead of it."""
    if len(servers) <= MAX_SERVERS:
        return servers
    internal = {n for n, entry in enumerate(servers) if host_class(entry) in INTERNAL}
    kept = sorted(internal)[:MAX_SERVERS]
    kept += [n for n in range(len(servers)) if n not in internal][:MAX_SERVERS - len(kept)]
    return [servers[n] for n in sorted(kept)]


def _metadata(source: str, url: str, fetched: bool, matches: str, servers: list[Any]) -> dict[str, Any]:
    return {
        "record": "metadata",
        "source": source,
        "url_sha256": _url_sha256(url),
        "host_class": host_class(url),
        "fetched": fetched,
        "resource_matches": matches,
        "auth_servers": [{"url_sha256": _url_sha256(entry), "host_class": host_class(entry), "fetched": False}
                         for entry in _kept(servers)],
        "auth_servers_count": len(servers),
    }


def well_known(mcp: client.Client) -> list[str]:
    """The paths of the server's protected resource metadata Knight reads: the well-known path with the endpoint path
    after it (RFC 9728 section 3.1), then the well-known path alone."""
    inserted = client.WELL_KNOWN + ("" if mcp.path == "/" else mcp.path)
    return [inserted] if inserted == client.WELL_KNOWN else [inserted, client.WELL_KNOWN]


def _same_origin(mcp: client.Client, url: str, paths: list[str]) -> str | None:
    """The path of `url` when it is one of `paths` on the client's own origin with no query or fragment, else None.
    Over https the origin is the server name, and a URL that names no port names 443."""
    split = _split(url)
    if split is not None and mcp.scheme == "https":
        port = 443 if split[2] is None else split[2]
        own = mcp.name if mcp.name is None or ":" not in mcp.name else f"[{mcp.name}]"
        if split[0] != "https" or split[1].lower() != own or port != mcp.port or split[3] not in paths:
            return None
        return split[3]
    if split is None or split[0] != mcp.scheme or split[2] != mcp.port:
        return None
    if f"{split[0]}://{split[1]}:{split[2]}" != mcp.origin or split[3] not in paths:
        return None
    return split[3]


def _document(reply: client.Reply) -> tuple[dict[str, Any] | None, str | None]:
    """A metadata reply's document, or None and the closed word for why it cannot be read."""
    if reply.cut:
        return None, "cut"
    if reply.fault is not None:
        return None, reply.fault
    if reply.form == "sse":
        return None, "sse"
    if reply.form != "json":
        return None, "not_json"
    try:
        doc = client.load_json(reply.body)
    except ValueError:
        return None, "not_json"
    if not isinstance(doc, dict):
        return None, "not_object"
    return doc, None


def _resource(mcp: client.Client, resource: Any) -> tuple[str, str, str | None]:
    """The resource check: yes when `resource` is the server's own URI (the scheme in any case), unknown when only a
    host name stands where the address is, and no otherwise."""
    if not isinstance(resource, str):
        return "no", FAIL, "missing"
    own = mcp.origin + mcp.path
    scheme, _, rest = resource.partition("://")
    if scheme.lower() == mcp.scheme and f"{mcp.scheme}://{rest}" == own:
        return "yes", PASS, None
    if mcp.scheme == "https":
        # Over https the client knows the server's name, so a resource that names any other is a mismatch.
        return "no", FAIL, "mismatch"
    split = _split(resource)
    if split is not None and host_class(resource) == "name" and split[0] == mcp.scheme and split[2] == mcp.port:
        if split[3] == mcp.path:
            return "unknown", ERROR, "name"
    return "no", FAIL, "mismatch"


def _opened(opened: Any) -> None:
    """Raise ValueError unless `opened` is None or a word of OPENED."""
    if opened is not None and (type(opened) is not str or opened not in OPENED):
        raise ValueError("opened is None or a word of OPENED")


def authorization(mcp: client.Client, token: bytes | bytearray | None = None, opened: str | None = None
                  ) -> list[dict[str, Any]]:
    """The authorization run on one server: a metadata record for the challenge's resource_metadata URL and one for
    the document read, then its five check records. Every request goes to the client's one address and port. `token`
    and `opened` are query_token's: the audience run passes the frame's token, and a word of OPENED when its request
    with no token was taken (open) or got no status (no_token_unknown). When this run's own request with no token is
    taken and the word is not open, the word query_token gets is challenge_open. Raises ValueError before any request
    for an `opened` that is not None or a word of OPENED."""
    _opened(opened)
    records: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    probe = mcp.exchange(client.message(client.Method.INITIALIZE, 1, client.initialize_params()))
    bearer = [params for scheme, params in challenges(probe.challenge) if scheme == "bearer"]
    if probe.status is None:
        checks.append(noted(CHALLENGE, ERROR, probe, probe.fault or "no_reply"))
    elif 200 <= probe.status < 300:
        checks.append(noted(CHALLENGE, FAIL, probe, "open"))
        if opened != OPEN:
            opened = CHALLENGE_OPEN
    elif probe.status == 401 and bearer:
        checks.append(noted(CHALLENGE, PASS, probe, None))
    else:
        checks.append(noted(CHALLENGE, FAIL, probe, "no_challenge"))

    paths = well_known(mcp)
    named = next((params["resource_metadata"] for params in bearer if "resource_metadata" in params), None)
    unfetched = False
    if named is not None:
        path = _same_origin(mcp, named, paths)
        unfetched = path is None
        if path is not None:
            paths = [path, *(other for other in paths if other != path)]
        records.append(_metadata("challenge", named, path is not None, "unknown", []))
    read = paths[0]
    last = mcp.fetch(read)
    for following in paths[1:]:
        if last.status == 200:
            break
        read, last = following, mcp.fetch(following)
    if last.status != 200:
        if unfetched:
            word = "not_fetched"
        elif last.status is None:
            word = last.fault or "no_reply"
        else:
            word = None
        checks.append(noted(PUBLISHED, ERROR, last, word) if word else noted(PUBLISHED, FAIL, last, "not_found"))
        checks += [noted(RESOURCE, SKIPPED, None, "no_document"), noted(INTERNAL_CHECK, SKIPPED, None, "no_document")]
    else:
        doc, why = _document(last)
        if doc is None:
            checks += [noted(word, ERROR, last, why) for word in (PUBLISHED, RESOURCE, INTERNAL_CHECK)]
        else:
            checks.append(noted(PUBLISHED, PASS, last, None))
            matches, verdict, detail = _resource(mcp, doc.get("resource"))
            checks.append(noted(RESOURCE, verdict, last, detail))
            servers = doc.get("authorization_servers", [])
            if isinstance(servers, list):
                classes = [host_class(entry) for entry in servers]
                internal = next((word for word in classes if word in INTERNAL), None)
                if internal is not None:
                    checks.append(noted(INTERNAL_CHECK, FAIL, last, internal))
                elif "other" in classes:
                    # An entry Knight cannot read could be an internal address another parser reads, so it never
                    # gives a pass.
                    checks.append(noted(INTERNAL_CHECK, ERROR, last, "other"))
                else:
                    checks.append(noted(INTERNAL_CHECK, PASS, last, None))
            else:
                checks.append(noted(INTERNAL_CHECK, ERROR, last, "bad_list"))
                servers = []
            records.append(_metadata("document", mcp.origin + read, True, matches, servers))
    checks.append(query_token(mcp, token, opened))
    return records + checks


def query_token(mcp: client.Client, token: bytes | bytearray | None, opened: str | None = None) -> dict[str, Any]:
    """token_in_query_refused: skipped with no token and no request. Skipped with the word `opened` and no request
    when it is one of OPENED: the server took a request with no token (open from the audience run, challenge_open from
    the authorization run's own), or the audience run's request with no token got no status (no_token_unknown). A
    probe with no header then shows nothing of the query, or may show nothing, so the token never goes in a query
    string there. Otherwise an initialize with the token in the Authorization header is the control: a 401 or 403
    there is skipped with `token_refused`, since the server does not take this token at all, and a 2xx that does not answer
    the initialize is error with the word _greeted gives, so the token goes in no query string of a page. When the server takes
    it, the same initialize with the token in the query string and no header is the probe: fail when the server takes
    that too, error with _greeted's word on any other 2xx, pass when it refuses it with a status of REFUSES_QUERY. Any other
    status, a limit's (408, 414, 429) among them, is error: it says nothing of the token. The record names the probe by its status and a request hash
    taken with the token held by the placeholder, and keeps no reply hash in any outcome: the reply may echo the token
    in a form the redactor misses (lowercase percent-encoding, or '+' decoded as a space), so a hash of it could be
    tested against guesses of the token. A record of the header control keeps its reply hash. Raises TypeError or
    ValueError before any request for a token client.check_token refuses, and ValueError for an `opened` that is not
    None or a word of OPENED."""
    if token is None:
        return noted(QUERY_TOKEN, SKIPPED, None, "no_token")
    client.check_token(token)
    _opened(opened)
    if opened is not None:
        return noted(QUERY_TOKEN, SKIPPED, None, opened)
    body = client.message(client.Method.INITIALIZE, 1, client.initialize_params())
    control = mcp.exchange(body, bearer=token)
    if control.status is None:
        return noted(QUERY_TOKEN, ERROR, control, control.fault or "no_reply")
    if control.status in (401, 403):
        return noted(QUERY_TOKEN, SKIPPED, control, "token_refused")
    if not 200 <= control.status < 300:
        return noted(QUERY_TOKEN, ERROR, control, "token_refused")
    page = _greeted(control)
    if page is not None:
        return noted(QUERY_TOKEN, ERROR, control, page)
    probe = mcp.exchange(body, query_token=token)
    if probe.status is None:
        state, detail = ERROR, probe.fault or "no_reply"
    elif 200 <= probe.status < 300:
        detail = _greeted(probe)
        state = FAIL if detail is None else ERROR
    elif probe.status in REFUSES_QUERY:
        state, detail = PASS, None
    else:
        state, detail = ERROR, "status"
    # The reply may echo the token in a form the redactor misses, so the probe's record keeps no hash of it.
    return dict(noted(QUERY_TOKEN, state, probe, detail), response_sha256=None)


# --- The audience check ---------------------------------------------------------------------------------------------

NO_TOKEN = "no_token_refused"
GARBAGE = "garbage_token_refused"
AUDIENCE = "audience_enforced"
AUDIENCE_CHECKS = (NO_TOKEN, GARBAGE, AUDIENCE)
# The detail of an audience_enforced record whose request was never sent, since the garbage-token control was not
# refused: the word the origin run writes on a check its control left unjudged.
AUDIENCE_UNSENT = "control"
# The broker's frame on standard input (decision 0043 item 11): a 4-byte big-endian length, then that many bytes of
# one bearer token, then nothing. Its cap is the client's own token cap.
FRAME_HEADER = 4
MAX_FRAME = client.MAX_TOKEN
FRAME_WORDS = ("the token must come as one frame on standard input: a 4-byte big-endian length from 1 to "
               f"{MAX_FRAME}, then that many bytes of one bearer token, and nothing after it")
# Random bytes in a garbage token written as hex, for a token whose own shape gives too few letters and digits to draw.
GARBAGE_BYTES = 32
# The letters and digits a garbage token in another's shape draws anew, at least: fewer could meet a token somebody holds.
GARBAGE_DRAWN = 16
# How a JSON Web Token (JWT) starts, and the algorithm its signature's length speaks for: 256, 384 and 512 bit HMAC or
# elliptic curve, and RSA for any other length.
JWT_START = b"eyJ"
JWT_ALGORITHMS = {43: "HS256", 64: "HS384", 86: "ES256", 128: "ES384", 176: "ES512"}
JWT_SIGNATURE_MAX = 683
JWT_SECONDS = 600
_BASE64URL = (string.ascii_letters + string.digits + "-_").encode("ascii")
_DRAWN = tuple(kind.encode("ascii") for kind in (string.ascii_lowercase, string.ascii_uppercase, string.digits))


class FrameRefused(ValueError):
    """A frame TokenFrame.read does not take; its message is FRAME_WORDS."""


def _fill(stream: Any, buffer: bytearray) -> int:
    """Read into all of `buffer` from the binary `stream`, stopping early only at its end; the count read."""
    got = 0
    with memoryview(buffer) as view:
        while got < len(buffer):
            count = stream.readinto(view[got:])
            if not count:
                break
            got += count
    return got


class TokenFrame:
    """One bearer token from one frame, in a buffer zero() clears. The token is never in a str or a bytes object."""

    def __init__(self, token: bytearray) -> None:
        self.token = token

    def zero(self) -> None:
        self.token[:] = bytes(len(self.token))

    @classmethod
    def read(cls, stream: Any) -> TokenFrame:
        """Read one frame from the binary `stream`. Raises FrameRefused for an empty or short header, a length of 0
        or past MAX_FRAME (refused before any token byte is read), fewer token bytes than the length, any byte after
        them, or a token client.check_token refuses. Every byte read past the header is zeroed before the refusal."""
        header = bytearray(FRAME_HEADER)
        if _fill(stream, header) != FRAME_HEADER:
            raise FrameRefused(FRAME_WORDS)
        length = int.from_bytes(header, "big")
        if not 0 < length <= MAX_FRAME:
            raise FrameRefused(FRAME_WORDS)
        token, after = bytearray(length), bytearray(1)
        try:
            if _fill(stream, token) != length or _fill(stream, after):
                raise FrameRefused(FRAME_WORDS)
            try:
                client.check_token(token)
            except ValueError:
                raise FrameRefused(FRAME_WORDS) from None
        except BaseException:
            token[:] = bytes(length)
            raise
        finally:
            after[:] = b"\0"
        return cls(token)


def garbage_like(token: bytearray) -> bytearray:
    """A bearer token no issuer made, in the shape of `token`, so that a gateway which drops what does not look like a token
    lets this one as far as the real one. For a JWT it is a whole one of Knight's own words, for ten minutes, with a
    random signature as long as the real one's. For any other token each letter and digit is drawn anew in its kind, and
    the rest stays; one with fewer than GARBAGE_DRAWN of them gives plain hex. Of `token` only its first letters, its
    dots, its length and the kind of each byte are read, and none of its letters and digits is copied."""
    first = token.find(b".")
    second = token.find(b".", first + 1)
    if token.startswith(JWT_START) and 0 < first < second and token.find(b".", second + 1) < 0:
        signed = len(token) - second - 1
        claims = {"sub": secrets.token_hex(GARBAGE_BYTES), "iat": int(time.time()), "exp": int(time.time()) + JWT_SECONDS}
        head = {"alg": JWT_ALGORITHMS.get(signed, "RS256"), "typ": "JWT"}
        parts = [base64.urlsafe_b64encode(json.dumps(part, separators=(",", ":")).encode("ascii")).rstrip(b"=") for part in (head, claims)]
        return bytearray(b".".join([*parts, bytes(secrets.choice(_BASE64URL) for _ in range(min(max(signed, 1), JWT_SIGNATURE_MAX)))]))
    kinds = [next((kind for kind in _DRAWN if byte in kind), None) for byte in token]
    if len(kinds) - kinds.count(None) < GARBAGE_DRAWN:
        return bytearray(secrets.token_hex(GARBAGE_BYTES).encode("ascii"))
    return bytearray(byte if kind is None else secrets.choice(kind) for byte, kind in zip(token, kinds, strict=True))


def _refused(word: str, reply: client.Reply, open_word: str, refusals: tuple[int, ...], other: str) -> dict[str, Any]:
    """A check that passes when the server refuses the request with one of `refusals`: fail with `open_word` on a 2xx
    that answers the initialize, error with the word `_greeted` gives on any other 2xx, `other` on any other status, and
    error with the client's fault word when no reply came."""
    if reply.status is None:
        return noted(word, ERROR, reply, reply.fault or "no_reply")
    if 200 <= reply.status < 300:
        page = _greeted(reply)
        return noted(word, FAIL, reply, open_word) if page is None else noted(word, ERROR, reply, page)
    if reply.status in refusals:
        return noted(word, PASS, reply, None)
    return noted(word, FAIL if other == FAIL else ERROR, reply, "status")


def audience(mcp: client.Client, frame: TokenFrame) -> list[dict[str, Any]]:
    """The audience check on one server: one initialize with no token, one with a garbage token made here in the shape of the
    frame's (garbage_like), and one with the frame's token, which the operator declares was made for another in-scope server; each on its own connection
    to the client's one address, and each named in its record by the hashes of its request and its reply, neither of
    which covers a token. Returns the three check records.

    no_token_refused passes on 401. garbage_token_refused passes on 401 or 403 and fails as accepted on a 2xx that answers
    the initialize. The frame's token is sent only when that control passed, since a server that takes any token shows
    nothing of the audience; then audience_enforced passes on 401 or 403 and fails as accepted on a 2xx that answers the
    initialize, and otherwise it is error. A 2xx that does not answer it is a page's, and error with the word `_greeted`
    gives, in each of the three. When the control did not pass, the frame's token is not sent and audience_enforced is error with
    AUDIENCE_UNSENT and no status or hash. Knight cannot see whom an opaque token was made for, so a pass says the
    server refused the token the operator named, never that its audience was checked. The garbage token is zeroed once
    its request has been sent or failed, whatever happened. The frame's buffer is the caller's to zero: fuzz.py hands
    its token on to the authorization run's query check only when this check sent it (sent_foreign), and zeroes it
    after that."""
    garbage = garbage_like(frame.token)
    try:
        body = client.message(client.Method.INITIALIZE, ORIGIN_IDENT, client.initialize_params())
        bare = mcp.exchange(body)
        made = mcp.exchange(body, bearer=garbage)
    finally:
        garbage[:] = bytes(len(garbage))
    control = _refused(GARBAGE, made, "accepted", (401, 403), ERROR)
    # The frame's token is the operator's real one: it is sent only when its answer can show something, so a server
    # that did not refuse the garbage token never sees it.
    if control["result"] == PASS:
        judged = _refused(AUDIENCE, mcp.exchange(body, bearer=frame.token), "accepted", (401, 403), ERROR)
    else:
        judged = noted(AUDIENCE, ERROR, None, AUDIENCE_UNSENT)
    return [_refused(NO_TOKEN, bare, "open", (401,), FAIL), control, judged]


def sent_foreign(found: list[dict[str, Any]]) -> bool:
    """Whether the audience check's records `found` say it sent the frame's token: its garbage-token control passed."""
    return any(r["check"] == GARBAGE and r["result"] == PASS for r in found)


# --- The protocol run -----------------------------------------------------------------------------------------------

MALFORMED = "malformed_json_refused"
OVERSIZED = "oversized_body_refused"
UNKNOWN_METHOD = "unknown_method_refused"
WRONG_TYPE = "wrong_type_refused"
MISSING_SESSION = "missing_session_refused"
UNKNOWN_SESSION_CHECK = "unknown_session_refused"
VERSION_HEADER = "version_header_mismatch_refused"
METHOD_HEADER = "method_header_mismatch_refused"
NAME_HEADER = "name_header_mismatch_refused"
PROTOCOL_CHECKS = (MALFORMED, OVERSIZED, UNKNOWN_METHOD, WRONG_TYPE, MISSING_SESSION, UNKNOWN_SESSION_CHECK,
                   VERSION_HEADER, METHOD_HEADER, NAME_HEADER)
# The revision whose Mcp-Method and Mcp-Name headers a server must check against the body, and the JSON-RPC error it
# must answer a mismatch with (HeaderMismatch).
HEADER_REVISION = "2026-07-28"
HEADER_MISMATCH = -32020
# The oversized body's length: past the 16 KiB a server like the lab's takes, and under client.MAX_BODY.
OVERSIZED_BYTES = 32 * 1024
# A session id no server issued, a protocol version no revision names, and the Mcp-Name a tools/list cannot carry.
UNKNOWN_SESSION = "knight-unknown-session"
UNLISTED_VERSION = "1999-01-01"
NAME_VALUE = "knight-mismatch"


class Probe(NamedTuple):
    """One probe of the closed table: its check word, its body, the session id and version it sends (`own` is the
    session's; `none` sends no session id, `unknown` sends UNKNOWN_SESSION, `unlisted` sends UNLISTED_VERSION), the
    extra headers it adds, and whether a success is wrong."""

    check: str
    body: bytes
    session: str
    version: str
    headers: tuple[tuple[str, str], ...]
    success_wrong: bool


def _listing(ident: int) -> bytes:
    return b'{"jsonrpc":"2.0","id":%d,"method":"tools/list"}' % ident


_OVERSIZED = _listing(102)
PROBES = (
    Probe(MALFORMED, b'{"jsonrpc":"2.0","id":101,"method":"tools/list"', "own", "own", (), True),
    # A well-formed tools/list padded with blank space, so only its size can be refused. A server may take a body this
    # size, so a success is no fault.
    Probe(OVERSIZED, _OVERSIZED + b" " * (OVERSIZED_BYTES - len(_OVERSIZED)), "own", "own", (), False),
    Probe(UNKNOWN_METHOD, b'{"jsonrpc":"2.0","id":103,"method":"knight/no-such-method"}', "own", "own", (), True),
    Probe(WRONG_TYPE, b'{"jsonrpc":"2.0","id":104,"method":"tools/list","params":"knight"}', "own", "own", (), True),
    Probe(WRONG_TYPE, b'{"jsonrpc":"2.0","id":{"knight":105},"method":"tools/list"}', "own", "own", (), True),
    Probe(MISSING_SESSION, _listing(106), "none", "own", (), True),
    Probe(UNKNOWN_SESSION_CHECK, _listing(107), "unknown", "own", (), True),
    Probe(VERSION_HEADER, _listing(108), "own", "unlisted", (), True),
)
# Sent only when initialize names HEADER_REVISION: a tools/list whose Mcp-Method names another method, and one whose
# Mcp-Name names a tool when a tools/list names none.
HEADER_PROBES = (
    Probe(METHOD_HEADER, _listing(109), "own", "own", (("Mcp-Method", "prompts/list"),), True),
    Probe(NAME_HEADER, _listing(110), "own", "own", (("Mcp-Method", "tools/list"), ("Mcp-Name", NAME_VALUE)), True),
)
# The most requests one protocol run sends: initialize, the server requests it answers on that reply, the initialized
# notification, every probe of both tables, and the control. The profile's estimate states this number.
PROTOCOL_REQUESTS = 2 + client.MAX_ANSWERS + len(PROBES) + len(HEADER_PROBES) + 1
# The control: a good tools/list in the run's own session, sent as the probes are.
CONTROL_IDENT = 111
# Statuses that speak of time or number, and so refuse no probe.
LIMITS = (408, 429)
SESSION_PROBES = (MISSING_SESSION, UNKNOWN_SESSION_CHECK)
# Faults on the client's side, which show nothing of the server.
OWN_FAULTS = ("connect_failed", "budget")
# Faults after a status line that the server caused: it stalled, reset the connection or sent less than it framed.
SERVER_FAULTS = ("timeout", "deadline", "reset", "short", "not_http")


def _rpc_errors(reply: client.Reply) -> list[Any] | None:
    """The codes of the JSON-RPC errors in a JSON reply body, or None when the body holds none."""
    if reply.form != "json":
        return None
    try:
        doc = client.load_json(reply.body)
    except ValueError:
        return None
    codes = [item["error"].get("code") if isinstance(item["error"], dict) else None
             for item in (doc if isinstance(doc, list) else [doc])
             if isinstance(item, dict) and "error" in item and "result" not in item]
    return codes or None


def verdict(probe: Probe, reply: client.Reply) -> tuple[str, str | None]:
    """One probe's result and detail. A 4xx status or a JSON-RPC error is a refusal and passes; a header probe's
    refusal must be HeaderMismatch. A status of LIMITS is error. A 5xx, no reply, a stall to the deadline, or a success where success is wrong
    fails. A fault on the client's side is error, as is a handshake that failed (a word of client.TLS_FAULTS), which
    shows nothing of how the server treats the probe, and a success that is an event stream, which is never parsed. A
    status line followed by a stall, a reset or a body short of its length fails with that fault, whatever the status
    said."""
    if reply.status is None:
        word = reply.fault or "no_reply"
        return (ERROR if word in OWN_FAULTS or word in client.TLS_FAULTS else FAIL), word
    if reply.fault in SERVER_FAULTS:
        return FAIL, reply.fault
    if reply.status >= 500:
        return FAIL, "server_error"
    if reply.status in LIMITS:
        return ERROR, "status"
    codes = _rpc_errors(reply)
    refused = 400 <= reply.status < 500 or codes is not None
    if refused and probe.check in (METHOD_HEADER, NAME_HEADER):
        return (PASS, None) if codes is not None and HEADER_MISMATCH in codes else (FAIL, "not_header_mismatch")
    if refused:
        return PASS, None
    if 200 <= reply.status < 300:
        if reply.form == "sse":
            return ERROR, "sse"
        return (FAIL if probe.success_wrong else PASS), "accepted"
    return FAIL, "status"


def _probe(mcp: client.Client, session: client.Session, probe: Probe) -> client.Reply:
    sid = {"own": session.session_id, "none": None, "unknown": UNKNOWN_SESSION}[probe.session]
    version = UNLISTED_VERSION if probe.version == "unlisted" else session.version
    return mcp.exchange(probe.body, sid, version, headers=probe.headers)


def protocol(mcp: client.Client) -> list[dict[str, Any]]:
    """The protocol run on one server: one session, then each probe of PROBES once, and each of HEADER_PROBES once
    when initialize named HEADER_REVISION, then one check record per word of PROTOCOL_CHECKS. A word fails at its
    first probe that fails, else is error at its first that is error, else passes naming its last. The control goes last,
    and when the server does not answer it, a pass that rests on a plain refusal is error with `control`. With no session
    every word is error and no probe is sent; with no session id the session probes are skipped, and on an older
    revision the header probes are."""
    session = mcp.session()
    if session.fault is not None:
        return [noted(word, ERROR, None, "no_session") for word in PROTOCOL_CHECKS]
    skipped: dict[str, str] = {}
    if session.session_id is None:
        skipped.update(dict.fromkeys(SESSION_PROBES, "no_session_id"))
    if session.version != HEADER_REVISION:
        skipped.update(dict.fromkeys((METHOD_HEADER, NAME_HEADER), "older_revision"))
    results: dict[str, list[tuple[str, str | None, client.Reply]]] = {word: [] for word in PROTOCOL_CHECKS}
    for probe in (*PROBES, *HEADER_PROBES):
        if probe.check not in skipped:
            reply = _probe(mcp, session, probe)
            results[probe.check].append((*verdict(probe, reply), reply))
    control = mcp.exchange(_listing(CONTROL_IDENT), session.session_id, session.version)
    alive = control.status == 200 and _greeted(control, CONTROL_IDENT, "tools", list) is None
    records = []
    for word in PROTOCOL_CHECKS:
        if word in skipped:
            records.append(noted(word, SKIPPED, None, skipped[word]))
            continue
        seen = results[word]
        chosen = next((one for one in seen if one[0] == FAIL), None) or next(
            (one for one in seen if one[0] == ERROR), None) or seen[-1]
        if chosen[:2] == (PASS, None) and not alive and word not in (METHOD_HEADER, NAME_HEADER):
            chosen = (ERROR, "control", chosen[2])
        records.append(noted(word, chosen[0], chosen[2], chosen[1]))
    return records


# --- The origin run -------------------------------------------------------------------------------------------------

ORIGIN_CONTROL = "origin_absent_control"
ORIGIN_FOREIGN = "origin_foreign_refused"
HOST_FOREIGN = "host_foreign_refused"
ORIGIN_CHECKS = (ORIGIN_CONTROL, ORIGIN_FOREIGN, HOST_FOREIGN)
# The one status a foreign Origin or Host passes on, and the request each foreign check sends.
FORBIDDEN = 403
ORIGIN_PROBES = ((ORIGIN_FOREIGN, client.Forged.FOREIGN_ORIGIN), (HOST_FOREIGN, client.Forged.FOREIGN_HOST))
ORIGIN_REQUESTS = 1 + len(ORIGIN_PROBES)


# The id of an initialize whose answer is read: the origin run's, the audience check's and the query check's, each 1.
ORIGIN_IDENT = 1
# What ends a line of an event stream (the HTML standard's server-sent events format).
STREAM_LINE = re.compile(rb"\r\n|\r|\n")


def _streamed(body: bytes) -> list[Any]:
    """The JSON documents an event stream holds, in order: each event's data lines, joined by a line feed. An event with no
    data, or whose data is no JSON document, gives none: a server may open its stream with an empty one. The last event
    counts with no blank line after it, since a document the read cut is not whole JSON."""
    docs: list[Any] = []
    data: list[bytes] = []
    for line in [*STREAM_LINE.split(body.removeprefix(b"\xef\xbb\xbf")), b""]:
        if not line:
            if data:
                try:
                    docs.append(client.load_json(b"\n".join(data)))
                except ValueError:
                    pass
            data = []
            continue
        field, _, value = line.partition(b":")
        if field == b"data":
            data.append(value.removeprefix(b" "))
    return docs


def _greeted(reply: client.Reply, ident: int = ORIGIN_IDENT, key: str = "protocolVersion", kind: type = str) -> str | None:
    """None when a 2xx reply is an MCP server's answer to an initialize of the id ORIGIN_IDENT, or the word for what it is
    instead. A login wall or an application that answers every address with its front page sends a 2xx too, and says nothing of how
    an MCP server treats the header or the token. An answer is the JSON-RPC result of the request's own id that names a
    protocol version, as one JSON document or in an event stream, where many servers put it; what the read got
    before a stream's deadline is read. A JSON-RPC error is a refusal, whatever its status and its form; one with a null id
    or none is what a server sends that refuses before it reads the request, and the answer itself outweighs it. The
    protocol run's control asks the same of its tools/list: `ident` its id, and `key` and `kind` what its result holds."""
    word = "no_result"
    if reply.form == "sse":
        docs = _streamed(reply.body)
    else:
        try:
            doc = client.load_json(reply.body) if reply.form == "json" else None
        except ValueError:
            doc = None
        if doc is None:
            return "not_json"
        docs = [doc]
    for item in [one for doc in docs for one in (doc if isinstance(doc, list) else [doc])]:
        if isinstance(item, dict) and item.get("jsonrpc") == "2.0" and item.get("id") is None and "error" in item:
            word = "rpc_error"
        if isinstance(item, dict) and "method" not in item and type(item.get("id")) is int and item["id"] == ident:
            if "error" in item:
                return "rpc_error"
            result = item.get("result")
            if isinstance(result, dict) and isinstance(result.get(key), kind):
                return None
    return word


def _origin_control(reply: client.Reply) -> dict[str, Any]:
    """The control: pass on a 2xx that answers the initialize, or on a 401 with `token_required`; error with the word
    `_greeted` gives on any other 2xx; error with `refused_all` on a 403, since a server that refuses a request with no
    Origin refuses every client that sends none; error otherwise."""
    if reply.status is None:
        return noted(ORIGIN_CONTROL, ERROR, reply, reply.fault or "no_reply")
    if 200 <= reply.status < 300:
        other = _greeted(reply)
        return noted(ORIGIN_CONTROL, PASS if other is None else ERROR, reply, other)
    if reply.status == 401:
        return noted(ORIGIN_CONTROL, PASS, reply, "token_required")
    if reply.status == FORBIDDEN:
        return noted(ORIGIN_CONTROL, ERROR, reply, "refused_all")
    return noted(ORIGIN_CONTROL, ERROR, reply, "status")


def _origin_foreign(word: str, reply: client.Reply, control: client.Reply, judged: bool) -> dict[str, Any]:
    """A foreign check: error with `control` when the control did not pass; else pass on 403 alone, fail as accepted on
    a 2xx that answers the initialize, error with the word `_greeted` gives on any other 2xx, error with `token_required`
    on a 401 after a 401 control, `other_refusal` on any other 4xx, `server_error` on a 5xx and `status` on anything else. The record holds the exact status either way."""
    if not judged:
        return noted(word, ERROR, reply, "control")
    if reply.status is None:
        return noted(word, ERROR, reply, reply.fault or "no_reply")
    if reply.status == FORBIDDEN:
        return noted(word, PASS, reply, None)
    if 200 <= reply.status < 300:
        other = _greeted(reply)
        return noted(word, FAIL, reply, "accepted") if other is None else noted(word, ERROR, reply, other)
    if reply.status == 401 and control.status == 401:
        return noted(word, ERROR, reply, "token_required")
    if 400 <= reply.status < 500:
        return noted(word, ERROR, reply, "other_refusal")
    if reply.status >= 500:
        return noted(word, ERROR, reply, "server_error")
    return noted(word, ERROR, reply, "status")


def origin(mcp: client.Client) -> list[dict[str, Any]]:
    """The origin run on one server: the control, then the foreign Origin, then the foreign Host, each an initialize
    with no token on its own connection to the client's one address, each sent whatever the one before gave. Returns
    the three check records in ORIGIN_CHECKS order."""
    body = client.message(client.Method.INITIALIZE, ORIGIN_IDENT, client.initialize_params())
    control = mcp.exchange(body)
    first = _origin_control(control)
    judged = first["result"] == PASS
    return [first, *(_origin_foreign(word, mcp.exchange(body, forged=forged), control, judged)
                     for word, forged in ORIGIN_PROBES)]
