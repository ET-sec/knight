"""Knight's own Model Context Protocol (MCP) client: standard library only, one address, HTTP or HTTPS.

It speaks JSON-RPC 2.0 over the Streamable HTTP transport to the one address and port it is given, on one path, and
sends only the methods of Method: initialize, the initialized notification, ping and the four list methods. A method
outside that set cannot be built, because the one function that writes a message takes a Method member, never text.

The initialize request declares an empty capabilities object, so the server is told of no client feature at all. A
request the server makes of its own on a reply is counted, and the first MAX_ANSWERS of a run are answered with one
fixed method-not-found error each, outside the MAX_REQUESTS budget the checks draw on. No
redirect is followed, no pagination cursor is sent back, and no address or URL a server names is ever dialled: each
request is one new connection to the address the caller gave. Every read is bounded in bytes and in time, by the
constants below, and a reply with the event-stream media type is recorded as such and never parsed here; the origin run
alone reads the data lines of one (checks.py _streamed).

Besides the JSON-RPC methods, fetch sends one GET, and only for a protected resource metadata document (RFC 9728,
OAuth 2.0 Protected Resource Metadata) at the well-known path on the same address, whose path is Knight's own
constant followed by the endpoint path the caller gave. A bearer token, when a check presents one, goes in the
Authorization header or the query string of one request; the SHA-256 of that request and of its reply is taken with
the token replaced by a fixed placeholder, so no hash covers it, and the request's bytes are zeroed once sent.

exchange also sends the protocol run's probes, each a body from checks.py's closed table: a body is bytes of at most
MAX_BODY, the ceiling on what any request carries, and every header the caller may set is checked first. The session
id and the protocol version must be plain, and the only other headers are the two of EXTRA_HEADERS with plain values,
so no caller can break a request line or add a header of its own.

The origin run's two forged requests are the one exception, and a closed one: `forged` takes a member of Forged and
nothing else. FOREIGN_ORIGIN adds one Origin header naming FOREIGN_ORIGIN_VALUE, and FOREIGN_HOST writes
FOREIGN_HOST_VALUE as the value of the one Host header. Both are constants here, under the top-level name `invalid`,
which RFC 2606 section 2 and RFC 6761 section 6.4 reserve so that it never resolves; the client never looks either up,
since it dials the one address it was given.

Over https (a client made with scheme https and the scope entry's target as its name) each request's connection still
goes to the one address and port, and is wrapped in TLS before any request byte is written: the context trusts BUNDLE
alone, the Mozilla bundle the image ships and checks at build, never the machine's store, asks TLS 1.2 at least,
offers the hybrid key exchange X25519MLKEM768 first and every classical group after it, and checks the chain and that
the certificate names the server name, which is also the name sent as Server Name Indication. No argument turns either
check off. A handshake that fails ends that request with nothing sent, a token included, and gives its closed word as
the reply's fault: cert_untrusted, cert_name, cert_expired, cert_other or tls_failed, mcp-call's table. The Host header
names the server name, with the port when it is not 443, and the server's own URI (origin) is https and that name. The
client keeps the peer facts of its handshakes as closed words, hashes and counts (tls_facts).

Nothing a server sends is printed or kept past the call that read it: a caller gets status codes, counts, SHA-256
hashes and closed words. fuzz.py is the entry that prints them.

A list's hash covers every item whole. A tools list's is a digest over two hashes (Session.list): hash_definitions,
the agent_scan_inspect_v1 hash of each tool's name, description and input schema, and hash_list, over each whole tool
object, so a hint, a title or an output schema that changes moves it too. A tools list with an input schema nested past
SCHEMA_DEPTH is failed, since hash_definitions hashes such a schema as "", and so is one that names a tool twice, since
both hashes sort their entries and a swap of the two definitions would move neither.
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import time
from typing import Any, NamedTuple


class Method(enum.Enum):
    """The closed set of methods the client sends."""

    INITIALIZE = "initialize"
    INITIALIZED = "notifications/initialized"
    PING = "ping"
    TOOLS_LIST = "tools/list"
    RESOURCES_LIST = "resources/list"
    RESOURCE_TEMPLATES_LIST = "resources/templates/list"
    PROMPTS_LIST = "prompts/list"


METHODS = Method
NOTIFICATIONS = frozenset({Method.INITIALIZED})


class Forged(enum.Enum):
    """The closed set of forged headers a request may carry: an Origin of a foreign site, or a foreign Host."""

    FOREIGN_ORIGIN = "origin"
    FOREIGN_HOST = "host"
# Each list method, the word a record names its list by, and the key its result holds the items under.
LISTS = {
    Method.TOOLS_LIST: ("tools", "tools"),
    Method.RESOURCES_LIST: ("resources", "resources"),
    Method.RESOURCE_TEMPLATES_LIST: ("resource_templates", "resourceTemplates"),
    Method.PROMPTS_LIST: ("prompts", "prompts"),
}

CLIENT_NAME = "knight-mcp-fuzz"
CLIENT_VERSION = "1"
USER_AGENT = "knight-mcp-fuzz (authorized security test)"
# The capabilities the initialize request declares: none.
CAPABILITIES: dict[str, Any] = {}
PROTOCOL_VERSION = "2025-11-25"
# The protocol versions a record names by their own text; any other is the word OTHER.
KNOWN_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")
OTHER = "other"

SCHEMES = ("http", "https")
# The trust list an https request checks a certificate against, alone: the image copies config/authorization/cacert.pem
# here and checks its SHA-256 at build (Dockerfile; scripts/check_repo.py check_tool_trust).
BUNDLE = "/opt/knight/cacert.pem"
# The TLS versions a handshake may end in, and the leaf facts the server record lists; it counts them all.
TLS_VERSIONS = ("TLSv1.2", "TLSv1.3")
MAX_LEAVES = 8
# The OpenSSL verify codes of a certificate that failed its check, by the closed word each gives, and the words of a
# handshake that failed: containers/mcp-call/mcp_call.py's tables, which tests/test_mcp_fuzz.py holds this copy to.
CERT_FAULTS = {2: "cert_untrusted", 18: "cert_untrusted", 19: "cert_untrusted", 20: "cert_untrusted",
               21: "cert_untrusted", 62: "cert_name", 64: "cert_name", 9: "cert_expired", 10: "cert_expired"}
TLS_FAULTS = ("cert_untrusted", "cert_name", "cert_expired", "cert_other", "tls_failed")
# A host name as the gate holds a scope target: lower case, labels of letters, digits and inner dashes, no trailing
# dot; mcp-call's pattern.
SERVER_NAME = re.compile(r"(?=[a-z0-9.-]{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")

# --- The TLS facts every https client of Knight's records, closed words alone ---------------
# This block is the same in containers/mcp-call/mcp_call.py, containers/mcpfuzz/client.py, containers/canary/canary_plant.py, containers/pyrit/run and containers/garak/run;
# tests hold the copies equal.
# The TLS version a handshake agreed, as a closed word; any other version is other.
TLS_VERSION_WORDS = {"TLSv1.3": "tls1.3", "TLSv1.2": "tls1.2"}
# The key exchange groups the client offers, in OpenSSL 3.5's group list form, which is OpenSSL 3.5's own default: the
# hybrid X25519MLKEM768 first, with a key share for it and for X25519, then every classical group TLS falls back to. A
# server that takes no hybrid agrees a classical group, and nothing refuses it for that. A Python whose ssl has no
# set_groups (3.12) offers the same list from the image's openssl.cnf.
GROUP_ORDER = "*X25519MLKEM768/*X25519:secp256r1/X448:secp384r1:secp521r1/ffdhe2048:ffdhe3072"
# The agreed group as a closed word: OpenSSL's name in lower case when it is one of these, other for any other name, and
# unknown when the image's Python cannot say which group was agreed (no SSLSocket.group before 3.15).
GROUP_WORDS = ("x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "x25519", "x448", "secp256r1", "secp384r1",
               "secp521r1", "ffdhe2048", "ffdhe3072", "other", "unknown")
GROUP_ALIASES = {"prime256v1": "secp256r1"}
# The key type of the leaf certificate a server showed, by the object identifier (OID) of its subjectPublicKeyInfo
# algorithm, and its size: a Rivest Shamir Adleman (RSA) modulus in bits, an elliptic curve by its field size, Ed25519
# as 256, a Module-Lattice Digital Signature Algorithm (ML-DSA) key by its parameter set (44, 65 or 87). Any other key, or a certificate this cannot read that far, is other with no size.
KEY_WORDS = ("rsa", "ecdsa", "ed25519", "mldsa", "other")
# Each object identifier is written as its arcs, a tuple of whole numbers.
KEY_OIDS = {(1, 2, 840, 113549, 1, 1, 1): "rsa", (1, 2, 840, 10045, 2, 1): "ecdsa", (1, 3, 101, 112): "ed25519",
            (2, 16, 840, 1, 101, 3, 4, 3, 17): "mldsa", (2, 16, 840, 1, 101, 3, 4, 3, 18): "mldsa",
            (2, 16, 840, 1, 101, 3, 4, 3, 19): "mldsa"}
CURVE_SIZES = {(1, 2, 840, 10045, 3, 1, 7): 256, (1, 3, 132, 0, 34): 384, (1, 3, 132, 0, 35): 521}
MLDSA_SIZES = {(2, 16, 840, 1, 101, 3, 4, 3, 17): 44, (2, 16, 840, 1, 101, 3, 4, 3, 18): 65,
               (2, 16, 840, 1, 101, 3, 4, 3, 19): 87}


def version_word(version: object) -> str:
    """The closed word of the TLS version a handshake agreed (TLS_VERSION_WORDS), other for any other."""
    return TLS_VERSION_WORDS.get(version, "other") if isinstance(version, str) else "other"


def group_word(tls: object) -> str:
    """The closed word of the group a handshake on `tls` agreed (GROUP_WORDS): unknown when this Python's socket cannot
    say, other for a name outside the set."""
    named = getattr(tls, "group", None)
    if not callable(named):
        return "unknown"
    name = named()
    if not isinstance(name, str):
        return "other"
    word = GROUP_ALIASES.get(name.lower(), name.lower())
    return word if word in GROUP_WORDS[:-2] else "other"


def offer_groups(context: object) -> None:
    """Offer GROUP_ORDER on `context` when this Python's ssl can set groups; otherwise the image's openssl.cnf sets it."""
    setter = getattr(context, "set_groups", None)
    if callable(setter):
        setter(GROUP_ORDER)


# The cipher suites the client offers for TLS 1.2, in OpenSSL's cipher list form. First Python's own default list,
# whose suites all have forward secrecy: Elliptic Curve Diffie-Hellman (ECDH) or ephemeral Diffie-Hellman (DHE) key
# exchange, with AES in Galois/Counter Mode (AESGCM), ChaCha20 or AES. It is kept whole but for its bar on a SHA-1
# message check. After it come the suites whose key exchange is the server's own RSA key (kRSA), with AES, so a far end
# that speaks nothing newer is still reached. None is ever offered with no authentication or no encryption, nor an
# export grade (EXPORT), RC4, 3DES or MD5 one, nor AES in its counter mode with a cipher block chaining check (AESCCM),
# which Python's list leaves out too. Security level 2 holds every key to 112 bits at least. TLS 1.3's suites are
# OpenSSL's own, all modern, and are not set here.
# +SHA1 moves every suite with SHA-1 message authentication after the authenticated-encryption ones, and static
# RSA comes last, so a far end that honours the client's order agrees a modern suite whenever it offers one.
CIPHERS = "@SECLEVEL=2:ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES:DHE+AES:+SHA1:kRSA+AESGCM:kRSA+AES:!aNULL:!eNULL:!aDSS:!AESCCM:!EXPORT:!RC4:!3DES:!MD5"
# The kind of suite a handshake agreed, as a closed word: modern, or legacy for one a far end gets only from CIPHERS'
# tail (the server's own key exchange, or a bare SHA-1 message check).
SUITE_WORDS = ("modern", "legacy")


def suite_word(tls: object) -> str:
    """The closed word of the suite a handshake on `tls` agreed (SUITE_WORDS), read from the OpenSSL name its cipher()
    gives first. A name that starts TLS_ is a TLS 1.3 suite and modern. A TLS 1.2 suite is legacy when its key exchange
    is not ephemeral, a name starting with neither ECDHE- nor DHE- (Elliptic Curve Diffie-Hellman Ephemeral, ECDHE), or
    its message check is a bare SHA-1, a name ending -SHA; otherwise modern. Anything this cannot read is legacy."""
    cipher = getattr(tls, "cipher", None)
    agreed = cipher() if callable(cipher) else None
    name = agreed[0] if isinstance(agreed, tuple) and agreed else None
    if not isinstance(name, str):
        return "legacy"
    if name.startswith("TLS_"):
        return "modern"
    return "legacy" if not name.startswith(("ECDHE-", "DHE-")) or name.endswith("-SHA") else "modern"


def offer_ciphers(context: ssl.SSLContext) -> None:
    """Offer CIPHERS on `context` for TLS 1.2."""
    context.set_ciphers(CIPHERS)


def _der(data: bytes, at: int, end: int) -> tuple[int, int, int]:
    """One Distinguished Encoding Rules (DER) element at `at`, within `end`: its tag and the start and end of its
    value. Raises ValueError."""
    if at + 2 > end:
        raise ValueError("short")
    tag, first = data[at], data[at + 1]
    at += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if not 1 <= count <= 4 or at + count > end:
            raise ValueError("length")
        length = int.from_bytes(data[at:at + count], "big")
        at += count
    if at + length > end:
        raise ValueError("long")
    return tag, at, at + length


def _oid(value: bytes) -> tuple[int, ...]:
    """The arcs of a DER object identifier's value. Raises ValueError."""
    parts: list[int] = []
    number = 0
    for byte in value:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0
    if not parts or value[-1] & 0x80:
        raise ValueError("oid")
    first = min(parts[0] // 40, 2)
    return (first, parts[0] - 40 * first, *parts[1:])


def leaf_key(der: bytes) -> tuple[str, int | None]:
    """The key type of a leaf certificate's subjectPublicKeyInfo as a word of KEY_WORDS, and its size (KEY_OIDS);
    ("other", None) for any other key, and for a certificate this cannot read that far. It reads the DER bytes the
    handshake gave and trusts nothing in them: the certificate was already checked."""
    try:
        _, at, end = _der(der, 0, len(der))
        _, at, end = _der(der, at, end)
        fields: list[tuple[int, int, int]] = []
        while at < end and len(fields) < 7:
            tag, start, stop = _der(der, at, end)
            fields.append((tag, start, stop))
            at = stop
        if fields and fields[0][0] == 0xA0:
            fields = fields[1:]
        tag, at, end = fields[5]
        if tag != 0x30:
            raise ValueError("spki")
        tag, algorithm, algorithm_end = _der(der, at, end)
        tag, oid_at, oid_end = _der(der, algorithm, algorithm_end)
        if tag != 0x06:
            raise ValueError("algorithm")
        oid = _oid(der[oid_at:oid_end])
        kind = KEY_OIDS.get(oid, "other")
        if kind == "ecdsa":
            tag, curve_at, curve_end = _der(der, oid_end, algorithm_end)
            return kind, CURVE_SIZES.get(_oid(der[curve_at:curve_end])) if tag == 0x06 else None
        if kind == "rsa":
            tag, bits, bits_end = _der(der, algorithm_end, end)
            if tag != 0x03 or der[bits] != 0:
                raise ValueError("bit string")
            _, key, key_end = _der(der, bits + 1, bits_end)
            tag, modulus, modulus_end = _der(der, key, key_end)
            if tag != 0x02:
                raise ValueError("modulus")
            return kind, int.from_bytes(der[modulus:modulus_end], "big").bit_length()
        if kind == "ed25519":
            return kind, 256
        if kind == "mldsa":
            return kind, MLDSA_SIZES[oid]
        return "other", None
    except (ValueError, IndexError, KeyError):
        return "other", None
# --- end of the TLS facts block -----------------------------------------------------------------------------------
# The most bytes a request body may hold, and the headers a caller may add besides those exchange writes itself, with
# the plain values each may take. A protocol version a request names is a date of the revision's form.
MAX_BODY = 64 * 1024
EXTRA_HEADERS = ("Mcp-Method", "Mcp-Name")
HEADER_VALUE = re.compile(r"[A-Za-z0-9/._-]{1,64}")
VERSION_TEXT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# The origin run's fixed foreign values (Forged): a site that is not the target's, as a browser would name it in an
# Origin header, and a host name that is not the target's. Both sit under `invalid`, which never resolves.
FOREIGN_ORIGIN_VALUE = "http://knight-origin-check.invalid"
FOREIGN_HOST_VALUE = "knight-host-check.invalid"
# The well-known path of a protected resource metadata document (RFC 9728 section 3), and the most one may read.
WELL_KNOWN = "/.well-known/oauth-protected-resource"
MAX_METADATA = 64 * 1024
# A bearer token a check may present: the b64token form of RFC 6750 section 2.1, so it cannot break a request line or
# a header, and at most MAX_TOKEN bytes. The placeholder stands in for it in every hash, and the query key is the one
# RFC 6750 section 2.3 names.
TOKEN = re.compile(rb"[A-Za-z0-9._~+/-]+=*")
MAX_TOKEN = 4096
PLACEHOLDER = b"<token>"
QUERY_KEY = b"access_token"
UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
HEX_DIGITS = b"0123456789ABCDEF"
# The scope schema's endpoint path pattern and its maxLength, as containers/agent-scan/run holds them.
PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
MAX_PATH = 256

# Bounds on what one request reads: the status line and headers, the header count, and the body bytes. A reply past
# a bound is cut there and flagged.
MAX_HEAD = 16 * 1024
MAX_HEADERS = 64
MAX_REPLY = 1024 * 1024
CHUNK = 64 * 1024
# Requests one Client sends in all, and items one list may hold.
MAX_REQUESTS = 64
MAX_ITEMS = 10_000
# Server requests one Client answers in all, each with the fixed refusal and outside MAX_REQUESTS, so a server that asks
# on every reply cannot spend the checks' request budget; past this they are counted only.
MAX_ANSWERS = 8
# Seconds one socket operation may wait, and seconds one request may take from its connect to its last byte.
SOCKET_SECONDS = 10.0
REQUEST_SECONDS = 30.0
_clock = time.monotonic
# Requests a second one Client may start, as the scope schema bounds limits.requests_per_second_per_target; the
# client's own clock and sleep for that spacing, apart from the deadline clock above.
MIN_RATE, MAX_RATE = 1, 10000
_rate_clock = time.monotonic
_sleep = time.sleep

# A session id is sent back only when it is this plain; an id of a server request is echoed in the fixed error only
# when it is a whole number JSON can carry exactly, or text this plain.
SESSION_ID = re.compile(r"[A-Za-z0-9._~+=-]{1,128}")
ECHO_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_ECHO_INT = 2**53
METHOD_NOT_FOUND = -32601

# agent_scan_inspect_v1's tool name pattern and schema depth (src/knight/parse.py TOOL_NAME and INSPECT_SCHEMA_DEPTH).
TOOL_NAME = re.compile(r"(?=[^A-Za-z0-9]*[A-Za-z0-9])[A-Za-z0-9_.-]{1,128}")
SCHEMA_DEPTH = 64

STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?")
# One repeat for the value, whose blanks _head takes off: with a repeat of blanks on either side of it, a line of blanks
# that cannot match was tried at every split of them, for hours, with no deadline in between.
HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([^\r\n]*)")
LENGTH = re.compile(r"[0-9]{1,15}")
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
MAX_CHUNK_LINE = 256


def message(method: Method, ident: int | None = None, params: dict[str, Any] | None = None) -> bytes:
    """The bytes of one JSON-RPC message: a request when `ident` is given, the notification otherwise."""
    if not isinstance(method, Method):
        raise TypeError("a method is a member of Method")
    if (ident is None) != (method in NOTIFICATIONS) or (ident is not None and type(ident) is not int):
        raise ValueError("a request takes a whole number id and a notification none")
    doc: dict[str, Any] = {"jsonrpc": "2.0"}
    if ident is not None:
        doc["id"] = ident
    doc["method"] = method.value
    if params is not None:
        doc["params"] = params
    return json.dumps(doc, separators=(",", ":")).encode()


def refusal(ident: int | str) -> bytes:
    """The one answer the client gives a request the server makes of it."""
    error = {"code": METHOD_NOT_FOUND, "message": "Method not found"}
    return json.dumps({"jsonrpc": "2.0", "id": ident, "error": error}, separators=(",", ":")).encode()


def echoable(ident: Any) -> bool:
    if type(ident) is int:
        return -MAX_ECHO_INT <= ident <= MAX_ECHO_INT
    return type(ident) is str and ECHO_ID.fullmatch(ident) is not None


def initialize_params() -> dict[str, Any]:
    """The initialize request's params: the version asked for, the empty capabilities and the fixed client name."""
    return {"protocolVersion": PROTOCOL_VERSION, "capabilities": dict(CAPABILITIES),
            "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION}}


def check_token(token: Any) -> None:
    """Raise TypeError unless `token` is bytes, and ValueError unless it is one bearer token of the RFC 6750 form."""
    if not isinstance(token, (bytes, bytearray)):
        raise TypeError("a token is bytes")
    if not 0 < len(token) <= MAX_TOKEN or TOKEN.fullmatch(token) is None:
        raise ValueError("a token is one bearer token of the RFC 6750 form")


def _quoted(token: bytes | bytearray) -> bytearray:
    """The token percent-encoded for a query value, in a buffer the caller zeroes. The buffer is made at its full size
    and filled in place, so no copy of the token is left in a block a resize freed."""
    out = bytearray(sum(1 if byte in UNRESERVED else 3 for byte in token))
    at = 0
    for byte in token:
        if byte in UNRESERVED:
            out[at] = byte
            at += 1
        else:
            out[at], out[at + 1], out[at + 2] = 0x25, HEX_DIGITS[byte >> 4], HEX_DIGITS[byte & 0x0F]
            at += 3
    return out


def _joined(parts: list[bytes | bytearray]) -> bytearray:
    """`parts` copied into one buffer made at their total size, each by slice assignment, so the buffer is never
    resized and a token among the parts is copied once, into memory the caller zeroes."""
    out = bytearray(sum(len(part) for part in parts))
    at = 0
    for part in parts:
        out[at:at + len(part)] = part
        at += len(part)
    return out


def _redacted(data: bytes | bytearray, secrets: tuple[bytearray, ...]) -> bytes:
    out = bytes(data)
    for secret in secrets:
        if secret:
            out = out.replace(secret, PLACEHOLDER)
    return out


def request_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("a key appears twice")
        out[key] = value
    return out


def _constant(word: str) -> Any:
    raise ValueError("not a JSON number")


def load_json(data: bytes) -> Any:
    """A reply body as JSON, strictly: UTF-8, no repeated key, no NaN or Infinity. Raises ValueError."""
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except RecursionError as exc:
        raise ValueError("nested too deep") from exc


def _canonical(doc: Any) -> str:
    try:
        return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except RecursionError as exc:
        raise ValueError("nested too deep") from exc


def _deep(schema: dict[str, Any]) -> bool:
    """Whether a schema holds a container past SCHEMA_DEPTH levels, the root being level 1."""
    stack: list[tuple[Any, int]] = [(schema, 1)]
    while stack:
        item, depth = stack.pop()
        if not isinstance(item, (dict, list)):
            continue
        if depth > SCHEMA_DEPTH:
            return True
        stack.extend((value, depth + 1) for value in (item.values() if isinstance(item, dict) else item))
    return False


def hash_definitions(tools: Any) -> str:
    """The SHA-256 of a tools list as agent_scan_inspect_v1 takes a server's definitions_sha256: over the sorted
    entries of every tool, each its name (or `sha256:` and the name's hash when the name is not plain), its
    description's hash (or "" when it has none) and its input schema's canonical hash (or "" past SCHEMA_DEPTH).
    So the server's spacing and key order do not move it. Raises ValueError on a list agent_scan_inspect_v1 refuses."""
    if not isinstance(tools, list):
        raise ValueError("the tools are not a list")
    entries = []
    for tool in tools:
        if not isinstance(tool, dict):
            raise ValueError("a tool is not an object")
        name, description, schema = tool.get("name"), tool.get("description"), tool.get("inputSchema")
        annotations = tool.get("annotations")
        if not isinstance(name, str):
            raise ValueError("a tool name is not text")
        if description is not None and not isinstance(description, str):
            raise ValueError("a tool description is not text or null")
        if not isinstance(schema, dict):
            raise ValueError("a tool input schema is not an object")
        if annotations is not None and not isinstance(annotations, dict):
            raise ValueError("a tool's annotations are not an object or null")
        for hint in ("readOnlyHint", "destructiveHint"):
            value = None if annotations is None else annotations.get(hint)
            if value is not None and type(value) is not bool:
                raise ValueError("a tool hint is not true, false or null")
        schema_sha = "" if _deep(schema) else _sha(_canonical(schema))
        entries.append([name if TOOL_NAME.fullmatch(name) else "sha256:" + _sha(name),
                        "" if description is None else _sha(description), schema_sha])
    return hashlib.sha256(json.dumps(sorted(entries), separators=(",", ":")).encode()).hexdigest()


def hash_list(items: Any) -> str:
    """The SHA-256 of any other list: over the sorted hashes of each item's canonical JSON. Raises ValueError."""
    if not isinstance(items, list):
        raise ValueError("the items are not a list")
    digests = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("an item is not an object")
        digests.append(_sha(_canonical(item)))
    return hashlib.sha256(json.dumps(sorted(digests), separators=(",", ":")).encode()).hexdigest()


class Reply(NamedTuple):
    """What one request read. `fault` is None or a closed word; `session` holds the reply's session headers, kept in
    memory for the next request, and `challenge` its `WWW-Authenticate` headers, kept for a check to read; neither is
    ever printed."""

    status: int | None
    form: str | None
    request_sha256: str
    response_sha256: str | None
    cut: bool
    fault: str | None
    session: tuple[str, ...]
    body: bytes
    challenge: tuple[str, ...] = ()


class Answer(NamedTuple):
    reply: Reply
    result: dict[str, Any] | None
    fault: str | None


class Listing(NamedTuple):
    """One list request, in hashes, counts and closed words. `name` is the list's word in LISTS."""

    name: str
    count: int | None
    definitions_sha256: str | None
    status: str
    http_status: int | None
    request_sha256: str | None
    response_sha256: str | None
    reply: str | None
    cut: bool
    more: bool
    fault: str | None


def _form(content_type: list[str] | None, body: bytes) -> str:
    if not body:
        return "empty"
    media = content_type[0].split(";", 1)[0].strip().lower() if content_type and len(content_type) == 1 else ""
    if media == "application/json":
        return "json"
    if media == "text/event-stream":
        return "sse"
    return "other"


def _head(raw: bytes) -> tuple[int, dict[str, list[str]]] | None:
    lines = raw.split(b"\r\n")
    status = STATUS_LINE.fullmatch(lines[0])
    if status is None or len(lines) - 1 > MAX_HEADERS:
        return None
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        field = HEADER.fullmatch(line)
        if field is None:
            return None
        headers.setdefault(field.group(1).decode("ascii").lower(), []).append(field.group(2).strip(b" \t").decode("latin-1"))
    return int(status.group(1)), headers


def _framing(status: int, headers: dict[str, list[str]]) -> int | str | None:
    """The body's length, "chunked", or None to read to the close. Raises ValueError on framing HTTP does not allow."""
    if status < 200:
        raise ValueError("an interim reply")
    if status in (204, 304):
        return 0
    coding, length = headers.get("transfer-encoding"), headers.get("content-length")
    if coding is not None:
        if length is not None or len(coding) != 1 or coding[0].lower() != "chunked":
            raise ValueError("a transfer coding other than chunked alone")
        return "chunked"
    if length is not None:
        if len(length) != 1 or LENGTH.fullmatch(length[0]) is None:
            raise ValueError("a content length that is not one whole number")
        return int(length[0])
    return None


def _dechunk(data: bytes) -> tuple[bytes, bool] | None:
    """A chunked body's bytes so far and whether its last chunk was read; None when the chunk framing is broken."""
    out = bytearray()
    pos = 0
    while True:
        end = data.find(b"\r\n", pos)
        if end < 0:
            return (bytes(out), False) if len(data) - pos <= MAX_CHUNK_LINE else None
        size_text = data[pos:end].split(b";", 1)[0].strip()
        if CHUNK_SIZE.fullmatch(size_text) is None:
            return None
        size = int(size_text, 16)
        if size == 0:
            return bytes(out), True
        start = end + 2
        if len(data) < start + size + 2:
            return bytes(out), False
        if data[start + size:start + size + 2] != b"\r\n":
            return None
        out += data[start:start + size]
        pos = start + size + 2

def _framed(raw: bytes, framing: int | str | None, fault: str | None) -> tuple[bytes, str | None]:
    """The body of a reply whose bytes after its head are `raw`, by its `framing` (a Content-Length, "chunked", or
    None for the bytes to the close), and the read's fault: `fault` as it was, or "short" or "not_http" for a body its
    framing says was cut or is not one. Reads and writes nothing."""
    if isinstance(framing, int):
        return raw[:framing], fault if fault is not None or len(raw) >= framing else "short"
    if framing == "chunked":
        chunks = _dechunk(raw)
        if chunks is None:
            return b"", fault if fault is not None else "not_http"
        return chunks[0], fault if fault is not None or chunks[1] else "short"
    return raw, fault


def server_name(text: str) -> bool:
    """Whether `text` is a server name the client takes: an IP address in its canonical form, or a host name in lower
    case with no trailing dot whose last label is not digits alone (mcp-call's rule)."""
    try:
        return str(ipaddress.ip_address(text)) == text
    except ValueError:
        return SERVER_NAME.fullmatch(text) is not None and not text.rsplit(".", 1)[-1].isdigit()


def tls_context() -> ssl.SSLContext:
    """The one TLS context of an https client: BUNDLE alone as its trust list, never the machine's store, TLS 1.2 at
    least, HTTP/1.1 as the one protocol it offers, GROUP_ORDER offered, and the certificate and its name both checked.
    Raises RuntimeError when either check is off, which no code here does, and OSError when BUNDLE cannot be read."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    context.set_alpn_protocols(["http/1.1"])
    offer_groups(context)
    offer_ciphers(context)
    context.options |= ssl.OP_NO_RENEGOTIATION
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise RuntimeError("the TLS context must check the certificate and its name")
    return context


def cert_fault(code: int | None) -> str:
    """The closed word of a certificate that failed its check, by its OpenSSL verify code (CERT_FAULTS)."""
    return CERT_FAULTS.get(code, "cert_other") if type(code) is int else "cert_other"


# The version words from the lowest up, so a client that saw two reports the lower.
VERSION_ORDER = ("other", "tls1.2", "tls1.3")


def _ready(sock: socket.socket, deadline: float) -> bool:
    """Set the socket's timeout for its next operation; False once the request's deadline has passed."""
    left = deadline - _clock()
    if left <= 0:
        return False
    sock.settimeout(min(SOCKET_SECONDS, left))
    return True


class Client:
    """The one server the client talks to, and the counts across every session it opens there."""

    def __init__(self, scheme: str, address: str, port: int, path: str, *, rate: int, name: str | None = None) -> None:
        if type(rate) is not int or not MIN_RATE <= rate <= MAX_RATE:
            raise ValueError("the rate must be a whole number from 1 to 10000")
        if scheme not in SCHEMES:
            raise ValueError("the scheme must be http or https")
        if (name is None and scheme == "https") or (name is not None and not (isinstance(name, str) and server_name(name))):
            raise ValueError("an https client takes the scope entry's target as its server name")
        if not isinstance(address, str) or "%" in address:
            raise ValueError("the address must be an IP address with no zone")
        ip = ipaddress.ip_address(address)
        if str(ip) != address:
            raise ValueError("the address must be in its canonical form")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("the port must be a whole number from 1 to 65535")
        if not isinstance(path, str) or len(path) > MAX_PATH or PATH.fullmatch(path) is None:
            raise ValueError("the path must be an endpoint path")
        self.scheme, self.address, self.port, self.path, self.name = scheme, address, port, path, name
        self._family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        self._host = f"[{address}]:{port}" if ip.version == 6 else f"{address}:{port}"
        # The server's own URI as the client reaches it, with no path: the one origin every request goes to. Over http
        # it names the address and port; over https the server name, with the port only when it is not 443.
        self.origin = f"{scheme}://{self._host}"
        # Over https: the one context, built once before any connection, the Host header of the server name, and the
        # peer facts of each handshake (tls_facts).
        self._context = tls_context() if scheme == "https" else None
        if self._context is not None and name is not None:
            named = f"[{name}]" if ":" in name else name
            self._host = named if port == 443 else f"{named}:{port}"
            self.origin = f"https://{self._host}"
        self.tls_versions: set[str] = set()
        self.groups: set[str] = set()
        self.suites: set[str] = set()
        self.leaves: set[str] = set()
        self.keys: set[tuple[str, int | None]] = set()
        # The closed words of the handshakes that failed. A check whose request had one is error, naming the word as
        # its detail, or no_session when the session never opened.
        self.tls_faults: set[str] = set()
        self.sessions = 0
        self.requests = 0
        self.server_requests_refused = 0
        # Of `requests`, the refusals sent to server requests (MAX_ANSWERS), which MAX_REQUESTS does not count.
        self.answers = 0
        self.protocol_version: str | None = None
        # Each request starts at least 1/rate seconds after the one before it, on _rate_clock.
        self.rate = rate
        self._next_start: float | None = None

    def session(self) -> Session:
        """A new session, initialized: the initialize request, then the initialized notification."""
        self.sessions += 1
        opened = Session(self, self.sessions)
        opened._open()
        return opened

    def exchange(self, body: bytes, session: str | None = None, version: str | None = None, *,
                 bearer: bytes | bytearray | None = None, query_token: bytes | bytearray | None = None,
                 headers: tuple[tuple[str, str], ...] = (), answer: bool = False, forged: Forged | None = None) -> Reply:
        """POST one JSON-RPC body on a new connection to the one address, and read the reply within the bounds. A
        token given as `bearer` goes in the Authorization header, one given as `query_token` in the query string
        under QUERY_KEY; either is checked first, and no hash the Reply holds covers it. `headers` adds each of
        EXTRA_HEADERS at most once. `forged`, a member of Forged, adds the one Origin header FOREIGN_ORIGIN_VALUE or
        writes FOREIGN_HOST_VALUE as the one Host header's value. Raises ValueError before any connection for a body
        past MAX_BODY, a session id or version that is not plain, or a header outside EXTRA_HEADERS or with a value
        that is not plain, and TypeError for a `forged` that is not None or a member of Forged."""
        if type(body) is not bytes or len(body) > MAX_BODY:
            raise ValueError("a body is bytes of at most MAX_BODY")
        if session is not None and (type(session) is not str or SESSION_ID.fullmatch(session) is None):
            raise ValueError("a session id is plain")
        if version is not None and (type(version) is not str or VERSION_TEXT.fullmatch(version) is None):
            raise ValueError("a protocol version is a revision date")
        names = [name for name, _ in headers]
        if len(set(names)) != len(names) or not all(
                name in EXTRA_HEADERS and type(value) is str and HEADER_VALUE.fullmatch(value) is not None
                for name, value in headers):
            raise ValueError("a header is one of EXTRA_HEADERS, once, with a plain value")
        if forged is not None and not isinstance(forged, Forged):
            raise TypeError("a forged header is a member of Forged")
        if bearer is not None and query_token is not None:
            raise ValueError("a token goes in the header or the query, not both")
        host = FOREIGN_HOST_VALUE if forged is Forged.FOREIGN_HOST else self._host
        token = bearer if bearer is not None else query_token
        if token is not None:
            check_token(token)
        quoted = _quoted(token) if query_token is not None and token is not None else bytearray()

        def build(query: bytes | bytearray | None, header: bytes | bytearray | None) -> bytearray:
            parts: list[bytes | bytearray] = [b"POST " + self.path.encode("ascii")]
            if query is not None:
                parts += [b"?" + QUERY_KEY + b"=", query]
            head = [f" HTTP/1.1\r\nHost: {host}", f"User-Agent: {USER_AGENT}",
                    "Accept: application/json, text/event-stream", "Content-Type: application/json",
                    f"Content-Length: {len(body)}", "Connection: close"]
            if session is not None:
                head.append(f"Mcp-Session-Id: {session}")
            if version is not None:
                head.append(f"MCP-Protocol-Version: {version}")
            head += [f"{name}: {value}" for name, value in headers]
            if forged is Forged.FOREIGN_ORIGIN:
                head.append(f"Origin: {FOREIGN_ORIGIN_VALUE}")
            parts.append("\r\n".join(head).encode("ascii"))
            if header is not None:
                parts += [b"\r\nAuthorization: Bearer ", header]
            parts += [b"\r\n\r\n", body]
            return _joined(parts)

        in_query, in_header = query_token is not None, bearer is not None
        digest = request_sha256(bytes(build(PLACEHOLDER if in_query else None, PLACEHOLDER if in_header else None)))
        request = build(quoted if in_query else None, token if in_header else None)
        secrets = (bytearray(token), quoted) if token is not None else ()
        try:
            return self._send(request, digest, MAX_REPLY, secrets, answer)
        finally:
            for buffer in (request, quoted, *secrets):
                buffer[:] = bytes(len(buffer))

    def fetch(self, path: str) -> Reply:
        """GET one protected resource metadata document on a new connection to the one address, reading at most
        MAX_METADATA bytes. The path is WELL_KNOWN, alone or followed by an endpoint path; any other raises
        ValueError before a connection."""
        if (not isinstance(path, str) or len(path) > len(WELL_KNOWN) + MAX_PATH or PATH.fullmatch(path) is None
                or not (path == WELL_KNOWN or path.startswith(WELL_KNOWN + "/"))):
            raise ValueError("a fetch takes a protected resource metadata path")
        head = [f"GET {path} HTTP/1.1", f"Host: {self._host}", f"User-Agent: {USER_AGENT}", "Accept: application/json",
                "Connection: close"]
        request = bytearray(("\r\n".join(head) + "\r\n\r\n").encode("ascii"))
        return self._send(request, request_sha256(bytes(request)), MAX_METADATA, ())

    def _pace(self) -> None:
        """Wait until 1/rate seconds have passed since the last request started, so the client starts no more than the
        signed scope's per-target rate; time a request took counts toward that wait. After a wait the clock is read
        again, so a late wake brings no request nearer the one before it."""
        now = _rate_clock()
        if self._next_start is not None and now < self._next_start:
            _sleep(self._next_start - now)
            now = _rate_clock()
        self._next_start = now + 1 / self.rate

    def _send(self, request: bytearray, digest: str, limit: int, secrets: tuple[bytearray, ...],
              answer: bool = False) -> Reply:
        # A refusal to a server request draws on MAX_ANSWERS alone; every other request on MAX_REQUESTS alone.
        if (self.answers >= MAX_ANSWERS) if answer else (self.requests - self.answers >= MAX_REQUESTS):
            return Reply(None, None, digest, None, False, "budget", (), b"")
        self.requests += 1
        self.answers += answer
        self._pace()
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        try:
            return self._talk(sock, request, digest, limit, secrets)
        finally:
            sock.close()

    def _talk(self, sock: socket.socket, request: bytearray, digest: str, limit: int,
              secrets: tuple[bytearray, ...]) -> Reply:
        deadline = _clock() + REQUEST_SECONDS
        if not _ready(sock, deadline):
            return Reply(None, None, digest, None, False, "deadline", (), b"")
        try:
            sock.connect((self.address, self.port))
        except OSError:
            return Reply(None, None, digest, None, False, "connect_failed", (), b"")
        if not _ready(sock, deadline):
            return Reply(None, None, digest, None, False, "deadline", (), b"")
        if self._context is None:
            return self._io(sock, request, digest, limit, secrets, deadline)
        # The handshake ends before any request byte is written, so a certificate that fails its check gets nothing.
        try:
            tls = self._context.wrap_socket(sock, server_hostname=self.name, do_handshake_on_connect=False)
        except OSError:
            return self._refused(digest, "tls_failed")
        try:
            try:
                tls.do_handshake()
            except ssl.SSLCertVerificationError as exc:
                return self._refused(digest, cert_fault(exc.verify_code))
            except TimeoutError:
                return Reply(None, None, digest, None, False, "timeout", (), b"")
            except OSError:
                return self._refused(digest, "tls_failed")
            version, leaf = tls.version(), tls.getpeercert(binary_form=True)
            if version not in TLS_VERSIONS or not leaf:
                return self._refused(digest, "tls_failed")
            self.tls_versions.add(version_word(version))
            self.groups.add(group_word(tls))
            self.suites.add(suite_word(tls))
            self.leaves.add(hashlib.sha256(leaf).hexdigest())
            self.keys.add(leaf_key(leaf))
            if not _ready(tls, deadline):
                return Reply(None, None, digest, None, False, "deadline", (), b"")
            return self._io(tls, request, digest, limit, secrets, deadline)
        finally:
            tls.close()

    def _refused(self, digest: str, word: str) -> Reply:
        """The reply of a request whose handshake failed with `word`, which tls_faults keeps."""
        self.tls_faults.add(word)
        return Reply(None, None, digest, None, False, word, (), b"")

    def tls_facts(self) -> dict[str, Any]:
        """The peer facts of an https client, closed words, hashes and counts, none of them secret: the lowest TLS
        version a handshake agreed (None when none ended), the sorted words of the groups agreed, the sorted SHA-256
        hashes of the distinct leaf certificates, at most MAX_LEAVES, how many there were, and the distinct key types
        and sizes of those leaves, sorted, at most MAX_LEAVES; mcp-call's keys and order. Then the sorted words of the
        handshakes that failed, since a check record whose session never opened names only no_session. Last, the suite
        word: legacy when any handshake agreed a legacy suite, else modern, and None when none ended."""
        leaves = sorted(self.leaves)
        keys = sorted(self.keys, key=lambda key: (key[0], -1 if key[1] is None else key[1]))
        return {
            "tls_version": min(self.tls_versions, key=VERSION_ORDER.index) if self.tls_versions else None,
            "tls_groups": sorted(self.groups),
            "peer_cert_sha256s": leaves[:MAX_LEAVES],
            "peer_cert_count": len(leaves),
            "peer_keys": [{"type": kind, "size": size} for kind, size in keys[:MAX_LEAVES]],
            "tls_faults": sorted(self.tls_faults),
            "tls_suite": ("legacy" if "legacy" in self.suites else "modern") if self.tls_versions else None,
        }

    def _io(self, sock: socket.socket, request: bytearray, digest: str, limit: int, secrets: tuple[bytearray, ...],
            deadline: float) -> Reply:
        """Write the request on a connected socket, plain or TLS, and read the reply within the bounds."""
        unsent: str | None = None
        try:
            sock.sendall(request)
        except TimeoutError:
            return Reply(None, None, digest, None, False, "timeout", (), b"")
        except OSError:
            # A server may answer and close before it reads the whole body, as one that refuses a body past its cap
            # does, so its reply is still read; with no reply, the fault is the failed send.
            unsent = "send_failed"
        received = bytearray()
        start = -1
        status: int | None = None
        headers: dict[str, list[str]] = {}
        framing: int | str | None = None
        cut, fault, complete = False, None, False
        while not complete:
            if not _ready(sock, deadline):
                fault = "deadline"
                break
            try:
                data = sock.recv(CHUNK)
            except TimeoutError:
                fault = "timeout"
                break
            except OSError:
                fault = "reset"
                break
            if not data:
                break
            received += data
            if start < 0:
                end = received.find(b"\r\n\r\n")
                if end < 0 or end > MAX_HEAD:
                    if end > MAX_HEAD or len(received) > MAX_HEAD + 3:
                        cut, fault = True, "cut"
                        break
                    continue
                parsed = _head(bytes(received[:end]))
                if parsed is None:
                    fault = "not_http"
                    break
                status, headers = parsed
                start = end + 4
                try:
                    framing = _framing(status, headers)
                except ValueError:
                    fault = "not_http"
                    break
            body = received[start:]
            if len(body) > limit:
                cut, fault = True, "cut"
                break
            if isinstance(framing, int):
                complete = len(body) >= framing
            elif framing == "chunked" and body.endswith(b"\r\n\r\n"):
                chunks = _dechunk(bytes(body))
                complete = chunks is not None and chunks[1]
        response = request_sha256(_redacted(received, secrets)) if received else None
        if start < 0:
            if unsent is not None or fault is None:
                fault = unsent or ("no_reply" if not received else "not_http")
            return Reply(None, None, digest, response, cut, fault, (), b"")
        body_bytes, fault = _framed(bytes(received[start:]), framing, fault)
        form = _form(headers.get("content-type"), body_bytes)
        return Reply(status, form, digest, response, cut, fault, tuple(headers.get("mcp-session-id", ())), body_bytes,
                     tuple(headers.get("www-authenticate", ())))


class Session:
    """One MCP session on the client's one server: `list(method)` sends one list request and gives a Listing.
    `session_id` is the id the server issued on initialize, or None when it issued none."""

    def __init__(self, client: Client, number: int) -> None:
        self.client = client
        self.number = number
        self.session_id: str | None = None
        self.version: str | None = None
        self.fault: str | None = None
        self._next = 0

    def _open(self) -> None:
        answer = self._call(Method.INITIALIZE, initialize_params())
        if answer.fault is not None or answer.result is None:
            self.fault = answer.fault or "no_result"
            return
        issued = answer.reply.session
        if len(issued) > 1 or (issued and SESSION_ID.fullmatch(issued[0]) is None):
            self.fault = "session_id"
            return
        self.session_id = issued[0] if issued else None
        version = answer.result.get("protocolVersion")
        word = version if isinstance(version, str) and version in KNOWN_VERSIONS else OTHER
        self.client.protocol_version = word
        if word == OTHER:
            self.fault = "version"
            return
        self.version = word
        self.client.exchange(message(Method.INITIALIZED), self.session_id, self.version)

    def _call(self, method: Method, params: dict[str, Any] | None) -> Answer:
        self._next += 1
        ident = self._next
        reply = self.client.exchange(message(method, ident, params), self.session_id, self.version)
        if reply.fault is not None:
            return Answer(reply, None, reply.fault)
        doc: Any = None
        parsed = False
        if reply.form == "json":
            try:
                doc = load_json(reply.body)
                parsed = True
            except ValueError:
                pass
            if parsed:
                self._refuse(doc)
        if reply.status != 200:
            return Answer(reply, None, "status")
        if reply.form == "sse":
            return Answer(reply, None, "sse")
        if not parsed:
            return Answer(reply, None, "not_json")
        found = None
        for item in doc if isinstance(doc, list) else [doc]:
            if (isinstance(item, dict) and "method" not in item and type(item.get("id")) is int
                    and item["id"] == ident and ("result" in item or "error" in item)):
                found = item
                break
        if found is None:
            return Answer(reply, None, "no_result")
        if "error" in found:
            return Answer(reply, None, "rpc_error")
        if not isinstance(found["result"], dict):
            return Answer(reply, None, "no_result")
        return Answer(reply, found["result"], None)

    def _refuse(self, doc: Any) -> None:
        """Count each request the server made of the client on a reply, and answer it with the fixed error while the
        client's MAX_ANSWERS last."""
        for item in doc if isinstance(doc, list) else [doc]:
            if not (isinstance(item, dict) and "method" in item and "id" in item):
                continue
            self.client.server_requests_refused += 1
            if self.client.answers < MAX_ANSWERS and echoable(item["id"]):
                self.client.exchange(refusal(item["id"]), self.session_id, self.version, answer=True)

    def ping(self) -> str | None:
        """Send ping; None when the server answered it, or the fault's closed word."""
        if self.fault is not None:
            return "no_session"
        return self._call(Method.PING, None).fault

    def list(self, method: Method) -> Listing:
        """Send one list request, once: no cursor is followed, and `more` says the server named a next page.

        A tools list's hash is the SHA-256 of the canonical JSON of two hashes: hash_definitions, which checks the list
        as agent_scan_inspect_v1 reads it and is that parser's hash, and hash_list, over each whole tool object. So a
        change to any field of any tool moves it: a hint, a title or an output schema as much as a name, a description
        or an input schema. A tools list hash_definitions refuses, one with an input schema nested past SCHEMA_DEPTH,
        which hash_definitions would hash as "", or one that names a tool twice, is failed with bad_list, so it is
        never whole: both hashes sort their entries, so a swap of two definitions under one name would move neither,
        and a host that keeps the first or the last of a repeated name would take the other. Any other list's hash is
        hash_list's, and one it refuses is failed with bad_list too."""
        if not isinstance(method, Method):
            raise TypeError("a method is a member of Method")
        if method not in LISTS:
            raise ValueError("not a list method")
        word, key = LISTS[method]
        if self.fault is not None:
            return Listing(word, None, None, "failed", None, None, None, None, False, False, "no_session")
        answer = self._call(method, None)
        reply = answer.reply

        def failed(fault: str) -> Listing:
            return Listing(word, None, None, "failed", reply.status, reply.request_sha256, reply.response_sha256,
                           reply.form, reply.cut, False, fault)

        if answer.fault is not None or answer.result is None:
            return failed(answer.fault or "no_result")
        items = answer.result.get(key)
        if not isinstance(items, list):
            return failed("bad_list")
        if len(items) > MAX_ITEMS:
            return failed("too_many")
        try:
            if method is Method.TOOLS_LIST:
                inspected = hash_definitions(items)
                names = [tool["name"] for tool in items]
                if len(set(names)) != len(names) or any(_deep(tool["inputSchema"]) for tool in items):
                    return failed("bad_list")
                digest = _sha(_canonical([inspected, hash_list(items)]))
            else:
                digest = hash_list(items)
        except ValueError:
            return failed("bad_list")
        more = answer.result.get("nextCursor") is not None
        return Listing(word, len(items), digest, "ok", reply.status, reply.request_sha256, reply.response_sha256,
                       reply.form, reply.cut, more, None)
