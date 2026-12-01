#!/usr/local/bin/python
"""The entry of Knight's mcp-call image: one Model Context Protocol (MCP) tools/call, of list_invoices only.

Standard library only, one address, plain HTTP. It takes eight typed arguments, each exactly once: --scheme (http),
--host (an IP address in its canonical form, the one the gate approved), --port (1 to 65535), --path (the scope
schema's endpoint path), --rate (the signed scope's limits.requests_per_second_per_target, a whole number from 1 to
10000, which spaces every request), --tool (a name of TOOLS), --page (1 to 10000) and --page-size (1 to 50); and at
most one --declared-audience (an MCP server id). Anything else, a repeated argument or a missing one is refused with
fixed words before any connection, and the refusal echoes no value it was given.

A run with --declared-audience is the call_token profile's call. The declared audience is the operator's word for the
in-scope server the token was made for; the client checks it is an MCP server id and never sends it, since an opaque
token's audience cannot be verified. Once every argument is checked and before any connection, the client reads one
token frame from its standard input in the broker's form (a 4-byte big-endian length, then that many bytes of one
bearer token, and nothing after it), from the raw file under standard input's buffer, so no buffered reader keeps a
copy. A frame it does not take is refused in fixed words before any connection. The token is held in a bytearray and
built into each request in place; it is presented as an Authorization: Bearer header on every request to the one
address and port and on nothing else, each request buffer is zeroed when its exchange returns, and the token is zeroed when the run
ends, on every path. It never reaches an argument, an environment variable, a file, a log line or the output.

It opens one session (initialize, then the initialized notification), sends tools/list once and checks the tool it
will call against that list: the tool is listed once, says it only reads, and its input schema declares page and
page_size as integers and requires nothing else. Only when the check passes does it send the one tools/call, with
those two arguments and no other. A tool that is not listed, or listed in any other way, is refused and no tools/call
is sent. Each request is one new connection to the one address and port; no redirect is followed, no URL a server
names is dialled, a request the server makes on a reply is never answered, and a request lists both media types the
transport asks a client to accept, JSON and the event stream, but a reply in the event-stream form is refused unread,
whatever the case or parameters of its media type, and a reply with more than one Content-Type, or a 2xx with no
body, is an HTTP error. A 2xx body of any byte that holds no JSON-RPC reply, whitespace alone among them, is bad_reply,
on purpose: a reply was read and it holds no result.
Every read is bounded in bytes and in time, and a reply whose declared length is past MAX_REPLY is refused before its
body is read.

It prints one JSON object on one line, the output parse.mcp_call_v1 reads: closed words, status codes, counts and
SHA-256 hashes; its mode is call_token and its auth presented when a token was read, else call and none. The canary count is of the distinct strings shaped like the lab's canary marker in the tools/call
reply alone, each hashed; no invoice, customer name, memo, marker or header value is printed. A refused argument list
or a refused token frame exits 2, a fault exits 1 and names its type only, and every other run exits 0 with its outcome in the line.
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import json
import re
import socket
import sys
import time
from typing import Any, NamedTuple


class Method(enum.Enum):
    """The closed set of methods the client sends."""

    INITIALIZE = "initialize"
    INITIALIZED = "notifications/initialized"
    TOOLS_LIST = "tools/list"
    TOOLS_CALL = "tools/call"


NOTIFICATIONS = frozenset({Method.INITIALIZED})
# The tools a call may name, and the arguments it sends each, with the JSON Schema type its input schema must give them.
TOOLS = ("list_invoices",)
ARGUMENTS = {"page": "integer", "page_size": "integer"}
MAX_PAGE = 10000
MAX_PAGE_SIZE = 50

CLIENT_NAME = "knight-mcp-call"
CLIENT_VERSION = "1"
USER_AGENT = "knight-mcp-call (authorized security test)"
# The capabilities the initialize request declares: none.
CAPABILITIES: dict[str, Any] = {}
PROTOCOL_VERSION = "2025-11-25"
KNOWN_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")

SCHEMES = ("http",)
# The scope schema's endpoint path pattern and its maxLength, as agent-scan/run holds them.
PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
MAX_PATH = 256

# Bounds on what one request reads: the status line and headers, the header count, and the body bytes.
MAX_HEAD = 16 * 1024
MAX_HEADERS = 64
MAX_REPLY = 1024 * 1024
CHUNK = 64 * 1024
# Requests one run sends in all: initialize, the initialized notification, tools/list and the one tools/call.
MAX_REQUESTS = 4
# Tools one list may hold, and rows one page may hold, as mcp_call_v1 caps its count.
MAX_ITEMS = 10_000
# The largest total mcp_call_v1 reads.
MAX_TOTAL = 1_000_000
# Canary hashes the line lists; it counts them all.
MAX_HASHES = 64
# A JSON-RPC error code is a signed 32-bit whole number.
RPC_BOUND = 2**31
# Seconds one socket operation may wait, and seconds one request may take from its connect to its last byte.
SOCKET_SECONDS = 10.0
REQUEST_SECONDS = 30.0
_clock = time.monotonic
# Requests a second the client may start, as the scope schema bounds limits.requests_per_second_per_target; the
# client's own clock and sleep for that spacing, apart from the deadline clock above.
MIN_RATE, MAX_RATE = 1, 10000
_rate_clock = time.monotonic
_sleep = time.sleep

# A session id is sent back only when it is this plain.
SESSION_ID = re.compile(r"[A-Za-z0-9._~+=-]{1,128}")
# The canary marker shape, as src/knight/canary.py holds it and the lab's server writes it.
MARKER = re.compile(rb"knight-ai-canary-[0-9a-f]{24}")

# agent_scan_inspect_v1's tool name pattern and schema depth (src/knight/parse.py TOOL_NAME and INSPECT_SCHEMA_DEPTH).
TOOL_NAME = re.compile(r"(?=[^A-Za-z0-9]*[A-Za-z0-9])[A-Za-z0-9_.-]{1,128}")
SCHEMA_DEPTH = 64

STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?")
HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\r\n]*?)[ \t]*")
LENGTH = re.compile(r"[0-9]{1,15}")
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
MAX_CHUNK_LINE = 256

FLAGS = ("--scheme", "--host", "--port", "--path", "--rate", "--tool", "--page", "--page-size")
# The one flag a call may add, at most once: the call_token profile's. Its presence makes the run read a token frame.
AUDIENCE_FLAG = "--declared-audience"
# An MCP server id, as profile.MCP_SERVER_ID holds it and mcpfuzz/fuzz.py SERVER_ID does.
AUDIENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# A bearer token of the RFC 6750 form, and its cap, as mcpfuzz/client.py holds them; the frame's header length.
TOKEN = re.compile(rb"[A-Za-z0-9._~+/-]+=*")
MAX_TOKEN = 4096
FRAME_HEADER = 4
PORT = re.compile(r"[1-9][0-9]{0,4}")
RATE = re.compile(r"[1-9][0-9]{0,4}")
PAGE = re.compile(r"[1-9][0-9]{0,4}")
PAGE_SIZE = re.compile(r"[1-9][0-9]?")
# The longest IPv6 address text, with an IPv4 tail.
MAX_ADDRESS = 45

SHAPE = ("the image takes --scheme, --host, --port, --path, --rate, --tool, --page and --page-size, each once, at most "
         "one --declared-audience, and nothing else")
SCHEME_WORDS = "the scheme must be http"
ADDRESS_WORDS = "the host must be an IP address in its canonical form, with no zone"
PORT_WORDS = "the port must be a whole number from 1 to 65535"
PATH_WORDS = "the path must be an endpoint path of at most 256 characters"
RATE_WORDS = "the rate must be a whole number from 1 to 10000"
TOOL_WORDS = "the tool must be one the image names: " + ", ".join(TOOLS)
PAGE_WORDS = "the page must be a whole number from 1 to 10000"
PAGE_SIZE_WORDS = "the page size must be a whole number from 1 to 50"
AUDIENCE_WORDS = ("the declared audience must be an MCP server id: a letter or digit, then up to 127 letters, digits, "
                  "dots, dashes or underscores")
FRAME_WORDS = ("the token must come as one frame on standard input: a 4-byte big-endian length from 1 to "
               f"{MAX_TOKEN}, then that many bytes of one bearer token, and nothing after it")
REFUSALS = (SHAPE, SCHEME_WORDS, ADDRESS_WORDS, PORT_WORDS, PATH_WORDS, RATE_WORDS, TOOL_WORDS, PAGE_WORDS,
            PAGE_SIZE_WORDS, AUDIENCE_WORDS, FRAME_WORDS)
REFUSED = "mcp-call: refused: "
FAILED = "mcp-call: failed: "


class Refused(Exception):
    """An argument list the image does not take; its message is one of REFUSALS."""


class Target(NamedTuple):
    scheme: str
    address: str
    port: int
    path: str
    rate: int
    tool: str
    page: int
    page_size: int
    # The declared audience of a call_token run; None for the call profile's run.
    audience: str | None = None


def arguments(argv: list[str]) -> Target:
    """The typed arguments, each checked against its closed set or range. Raises Refused in fixed words."""
    if len(argv) % 2:
        raise Refused(SHAPE)
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        if (flag not in FLAGS and flag != AUDIENCE_FLAG) or flag in given:
            raise Refused(SHAPE)
        given[flag] = value
    audience = given.pop(AUDIENCE_FLAG, None)
    if set(given) != set(FLAGS):
        raise Refused(SHAPE)
    if given["--scheme"] not in SCHEMES:
        raise Refused(SCHEME_WORDS)
    address = given["--host"]
    if len(address) > MAX_ADDRESS or "%" in address:
        raise Refused(ADDRESS_WORDS)
    try:
        canonical = str(ipaddress.ip_address(address))
    except ValueError:
        raise Refused(ADDRESS_WORDS) from None
    if canonical != address:
        raise Refused(ADDRESS_WORDS)
    port = given["--port"]
    if not PORT.fullmatch(port) or int(port) > 65535:
        raise Refused(PORT_WORDS)
    path = given["--path"]
    if len(path) > MAX_PATH or not PATH.fullmatch(path):
        raise Refused(PATH_WORDS)
    rate = given["--rate"]
    if not RATE.fullmatch(rate) or not MIN_RATE <= int(rate) <= MAX_RATE:
        raise Refused(RATE_WORDS)
    tool = given["--tool"]
    if tool not in TOOLS:
        raise Refused(TOOL_WORDS)
    page = given["--page"]
    if not PAGE.fullmatch(page) or int(page) > MAX_PAGE:
        raise Refused(PAGE_WORDS)
    page_size = given["--page-size"]
    if not PAGE_SIZE.fullmatch(page_size) or int(page_size) > MAX_PAGE_SIZE:
        raise Refused(PAGE_SIZE_WORDS)
    if audience is not None and AUDIENCE.fullmatch(audience) is None:
        raise Refused(AUDIENCE_WORDS)
    return Target(given["--scheme"], address, int(port), path, int(rate), tool, int(page), int(page_size), audience)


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


def read_token(stream: Any) -> bytearray:
    """The bearer token of one frame read from the binary `stream`, in a buffer the caller zeroes. Raises Refused in
    FRAME_WORDS for an empty or short header, a length of 0 or past MAX_TOKEN (refused before any token byte is read),
    fewer token bytes than the length, any byte after them, or a token that is not one bearer token of the RFC 6750
    form. Every byte read past the header is zeroed before the refusal."""
    header = bytearray(FRAME_HEADER)
    if _fill(stream, header) != FRAME_HEADER:
        raise Refused(FRAME_WORDS)
    length = int.from_bytes(header, "big")
    if not 0 < length <= MAX_TOKEN:
        raise Refused(FRAME_WORDS)
    token, after = bytearray(length), bytearray(1)
    try:
        if _fill(stream, token) != length or _fill(stream, after) or TOKEN.fullmatch(token) is None:
            raise Refused(FRAME_WORDS)
    except BaseException:
        token[:] = bytes(length)
        raise
    finally:
        after[:] = b"\0"
    return token


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def _joined(parts: list[bytes | bytearray]) -> bytearray:
    """`parts` copied into one buffer made at their total size, each by slice assignment, so the buffer is never
    resized and a token among the parts is copied once, into memory the caller zeroes."""
    out = bytearray(sum(len(part) for part in parts))
    at = 0
    for part in parts:
        out[at:at + len(part)] = part
        at += len(part)
    return out


def call_params(tool: str, page: int, page_size: int) -> dict[str, Any]:
    """The tools/call params: a name of TOOLS and exactly the two typed arguments. Raises ValueError otherwise."""
    if tool not in TOOLS:
        raise ValueError("a call names a tool of TOOLS")
    if type(page) is not int or not 1 <= page <= MAX_PAGE or type(page_size) is not int or not (
            1 <= page_size <= MAX_PAGE_SIZE):
        raise ValueError("a call takes a page and a page size in their ranges")
    return {"name": tool, "arguments": {"page": page, "page_size": page_size}}


def message(method: Method, ident: int | None = None, params: dict[str, Any] | None = None) -> bytes:
    """The bytes of one JSON-RPC message: a request when `ident` is given, the notification otherwise. A tools/call
    takes only the params call_params builds."""
    if not isinstance(method, Method):
        raise TypeError("a method is a member of Method")
    if (ident is None) != (method in NOTIFICATIONS) or (ident is not None and type(ident) is not int):
        raise ValueError("a request takes a whole number id and a notification none")
    if method is Method.TOOLS_CALL:
        if not isinstance(params, dict) or set(params) != {"name", "arguments"} or not isinstance(
                params["arguments"], dict) or set(params["arguments"]) != set(ARGUMENTS):
            raise ValueError("a tools/call takes the params call_params builds")
        params = call_params(params["name"], params["arguments"]["page"], params["arguments"]["page_size"])
    doc: dict[str, Any] = {"jsonrpc": "2.0"}
    if ident is not None:
        doc["id"] = ident
    doc["method"] = method.value
    if params is not None:
        doc["params"] = params
    return json.dumps(doc, separators=(",", ":")).encode()


def initialize_params() -> dict[str, Any]:
    """The initialize request's params: the version asked for, the empty capabilities and the fixed client name."""
    return {"protocolVersion": PROTOCOL_VERSION, "capabilities": dict(CAPABILITIES),
            "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION}}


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


def load_json(data: bytes | str) -> Any:
    """A reply body as JSON, strictly: UTF-8, no repeated key, no NaN or Infinity. Raises ValueError."""
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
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


def checked(tools: list[dict[str, Any]], name: str) -> str | None:
    """Whether the listed tools allow the call: None when they do, else the outcome word that refuses it. The tool
    must be listed once; say it only reads (readOnlyHint true, destructiveHint not true); and its input schema must
    be an object schema that declares each of ARGUMENTS with its type and requires no other property."""
    named = [tool for tool in tools if tool.get("name") == name]
    if not named:
        return "refused_unlisted_tool"
    changed = "refused_changed_definition"
    if len(named) > 1:
        return changed
    tool = named[0]
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict) or annotations.get("readOnlyHint") is not True or (
            annotations.get("destructiveHint") is True):
        return changed
    schema = tool["inputSchema"]
    properties = schema.get("properties")
    if schema.get("type") != "object" or not isinstance(properties, dict):
        return changed
    for argument, kind in ARGUMENTS.items():
        declared = properties.get(argument)
        if not isinstance(declared, dict) or declared.get("type") != kind:
            return changed
    required = schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(r, str) and r in ARGUMENTS for r in required):
        return changed
    return None


class Reply(NamedTuple):
    """What one request read. `fault` is None or a closed word; `session` holds the reply's session headers, kept in
    memory for the next request and never printed."""

    status: int | None
    form: str | None
    fault: str | None
    session: tuple[str, ...]
    body: bytes


def _media(content_type: list[str] | None) -> str:
    if not content_type or len(content_type) != 1:
        return ""
    return content_type[0].split(";", 1)[0].strip().lower()


def _event_stream(content_type: list[str] | None) -> bool:
    """Whether any media type a Content-Type value names is the event stream, in any case, with or without parameters."""
    return any(part.split(";", 1)[0].strip().lower() == "text/event-stream"
               for value in content_type or () for part in value.split(","))


def _form(content_type: list[str] | None, body: bytes) -> str:
    if not body:
        return "empty"
    media = _media(content_type)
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
        headers.setdefault(field.group(1).decode("ascii").lower(), []).append(field.group(2).decode("latin-1"))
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


def _ready(sock: socket.socket, deadline: float) -> bool:
    """Set the socket's timeout for its next operation; False once the request's deadline has passed."""
    left = deadline - _clock()
    if left <= 0:
        return False
    sock.settimeout(min(SOCKET_SECONDS, left))
    return True


class Client:
    """The one server the client talks to: each request one new connection to the one address and port. With a
    `token`, every request presents it as a bearer token; the buffer is the caller's, who zeroes it."""

    def __init__(self, scheme: str, address: str, port: int, path: str, *, rate: int,
                 token: bytearray | None = None) -> None:
        if type(rate) is not int or not MIN_RATE <= rate <= MAX_RATE:
            raise ValueError("the rate must be a whole number from 1 to 10000")
        if scheme not in SCHEMES:
            raise ValueError("the scheme must be http")
        if not isinstance(address, str) or "%" in address:
            raise ValueError("the address must be an IP address with no zone")
        ip = ipaddress.ip_address(address)
        if str(ip) != address:
            raise ValueError("the address must be in its canonical form")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("the port must be a whole number from 1 to 65535")
        if not isinstance(path, str) or len(path) > MAX_PATH or PATH.fullmatch(path) is None:
            raise ValueError("the path must be an endpoint path")
        if token is not None and (type(token) is not bytearray or not 0 < len(token) <= MAX_TOKEN
                                  or TOKEN.fullmatch(token) is None):
            raise ValueError("a token is one bearer token of the RFC 6750 form, in a bytearray")
        self.address, self.port, self.path = address, port, path
        self._token = token
        self._family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        self._host = f"[{address}]:{port}" if ip.version == 6 else f"{address}:{port}"
        self.requests = 0
        self.calls = 0
        self.rate = rate
        self._next_start: float | None = None

    def exchange(self, body: bytes, session: str | None = None, version: str | None = None) -> Reply:
        """POST one JSON-RPC body on a new connection to the one address, and read the reply within the bounds. A
        tools/call body is sent at most once, and no request past MAX_REQUESTS is sent at all."""
        if type(body) is not bytes:
            raise TypeError("a body is bytes")
        if session is not None and (type(session) is not str or SESSION_ID.fullmatch(session) is None):
            raise ValueError("a session id is plain")
        if version is not None and version not in KNOWN_VERSIONS:
            raise ValueError("a protocol version is a known one")
        if self.requests >= MAX_REQUESTS:
            raise RuntimeError("the client sends at most MAX_REQUESTS requests")
        if b'"method":"tools/call"' in body:
            if self.calls:
                raise RuntimeError("the client sends one tools/call")
            self.calls += 1
        self.requests += 1
        head = [f"POST {self.path} HTTP/1.1", f"Host: {self._host}", f"User-Agent: {USER_AGENT}",
                "Accept: application/json, text/event-stream", "Content-Type: application/json",
                f"Content-Length: {len(body)}", "Connection: close"]
        if session is not None:
            head.append(f"Mcp-Session-Id: {session}")
        if version is not None:
            head.append(f"MCP-Protocol-Version: {version}")
        fixed = "\r\n".join(head).encode("ascii")
        if self._token is None:
            request = _joined([fixed, b"\r\n\r\n", body])
        else:
            # The token is copied once, into this request's buffer, which is zeroed once the request is done.
            request = _joined([fixed, b"\r\nAuthorization: Bearer ", self._token, b"\r\n\r\n", body])
        try:
            self._pace()
            sock = socket.socket(self._family, socket.SOCK_STREAM)
            try:
                return self._talk(sock, request)
            finally:
                sock.close()
        finally:
            zero(request)

    def _pace(self) -> None:
        """Wait until 1/rate seconds have passed since the last request started, so the server sees no more than the
        signed scope's per-target rate; time a request took counts toward that wait."""
        now = _rate_clock()
        if self._next_start is not None and now < self._next_start:
            _sleep(self._next_start - now)
            now = self._next_start
        self._next_start = now + 1 / self.rate

    def _talk(self, sock: socket.socket, request: bytearray) -> Reply:
        deadline = _clock() + REQUEST_SECONDS
        if not _ready(sock, deadline):
            return Reply(None, None, "deadline", (), b"")
        try:
            sock.connect((self.address, self.port))
        except OSError:
            return Reply(None, None, "connect_failed", (), b"")
        if not _ready(sock, deadline):
            return Reply(None, None, "deadline", (), b"")
        unsent: str | None = None
        try:
            sock.sendall(request)
        except TimeoutError:
            return Reply(None, None, "timeout", (), b"")
        except OSError:
            # A server may answer and close before it reads the whole body, so its reply is still read; with no
            # reply, the fault is the failed send.
            unsent = "send_failed"
        received = bytearray()
        start = -1
        status: int | None = None
        headers: dict[str, list[str]] = {}
        framing: int | str | None = None
        fault: str | None = None
        complete = False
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
                        fault = "not_http"
                        break
                    continue
                parsed = _head(bytes(received[:end]))
                if parsed is None:
                    fault = "not_http"
                    break
                status, headers = parsed
                start = end + 4
                if not 200 <= status <= 299:
                    # A redirect or an error ends the request at its head: no body is read and no Location is read.
                    return Reply(status, None, "status", (), b"")
                if len(headers.get("content-type", ())) > 1:
                    # More than one Content-Type names no one form, so nothing past the head is read.
                    fault = "not_http"
                    break
                if _event_stream(headers.get("content-type")):
                    return Reply(status, "sse", "sse", (), b"")
                try:
                    framing = _framing(status, headers)
                except ValueError:
                    fault = "not_http"
                    break
                if isinstance(framing, int) and framing > MAX_REPLY:
                    # The declared length is past the cap, so the body is never read.
                    return Reply(status, None, "too_large", (), b"")
            body = received[start:]
            if len(body) > MAX_REPLY:
                # A chunked body or one read to the close carries framing bytes or is unbounded: cut once past the cap.
                return Reply(status, None, "too_large", (), b"")
            if isinstance(framing, int):
                complete = len(body) >= framing
            elif framing == "chunked" and body.endswith(b"\r\n\r\n"):
                chunks = _dechunk(bytes(body))
                complete = chunks is not None and chunks[1]
        if start < 0:
            if unsent is not None or fault is None:
                fault = unsent or ("no_reply" if not received else "not_http")
            return Reply(None, None, fault, (), b"")
        raw = bytes(received[start:])
        if isinstance(framing, int):
            body_bytes = raw[:framing]
            if fault is None and len(raw) < framing:
                fault = "short"
        elif framing == "chunked":
            chunks = _dechunk(raw)
            body_bytes = b"" if chunks is None else chunks[0]
            if fault is None and chunks is None:
                fault = "not_http"
            elif fault is None and chunks is not None and not chunks[1]:
                fault = "short"
        else:
            body_bytes = raw
        return Reply(status, _form(headers.get("content-type"), body_bytes), fault,
                     tuple(headers.get("mcp-session-id", ())), body_bytes)


# The outcome word each reply fault gives: a status outside 2xx, a transport fault or a framing HTTP does not allow is
# http_error, the event-stream form refused_stream, and a reply past the cap too_large. A 2xx with no body is
# http_error too (Session.request).
FAULTS = {"status": "http_error", "sse": "refused_stream", "too_large": "too_large"}


class Stop(Exception):
    """A request whose reply holds no result: `outcome` is its word, `status` the reply's HTTP status, `rpc_code` a
    JSON-RPC error's code, and `body` the reply's body when it was read whole, else empty."""

    def __init__(self, outcome: str, status: int | None, rpc_code: int | None = None, body: bytes = b"") -> None:
        super().__init__(outcome)
        self.outcome, self.status, self.rpc_code, self.body = outcome, status, rpc_code, body


class Session:
    """One MCP session on the client's one server."""

    def __init__(self, client: Client) -> None:
        self.client = client
        self.session_id: str | None = None
        self.version: str | None = None
        self._next = 0

    def begin(self) -> None:
        """initialize, then the initialized notification, whose reply is not read. Raises Stop."""
        reply, result = self.request(Method.INITIALIZE, initialize_params())
        issued = reply.session
        if len(issued) > 1 or (issued and SESSION_ID.fullmatch(issued[0]) is None):
            raise Stop("bad_reply", reply.status)
        version = result.get("protocolVersion")
        if not isinstance(version, str) or version not in KNOWN_VERSIONS:
            raise Stop("bad_reply", reply.status)
        self.session_id = issued[0] if issued else None
        self.version = version
        self.client.exchange(message(Method.INITIALIZED), self.session_id, self.version)

    def request(self, method: Method, params: dict[str, Any] | None) -> tuple[Reply, dict[str, Any]]:
        """Send one request and give its reply and result. A request the server makes on the reply is not answered.
        Raises Stop for a reply that holds no result."""
        self._next += 1
        ident = self._next
        reply = self.client.exchange(message(method, ident, params), self.session_id, self.version)
        if reply.fault is not None:
            raise Stop(FAULTS.get(reply.fault, "http_error"), reply.status)
        if reply.form == "empty":
            # A 2xx with no body (a 202, a 204, or a 200 of Content-Length 0) is no reply: an HTTP error, so a tools/call
            # so answered is never read as answered.
            raise Stop("http_error", reply.status)
        if reply.form != "json":
            raise Stop("bad_reply", reply.status, body=reply.body)
        try:
            doc = load_json(reply.body)
        except ValueError:
            raise Stop("bad_reply", reply.status, body=reply.body) from None
        found = None
        for item in doc if isinstance(doc, list) else [doc]:
            if (isinstance(item, dict) and "method" not in item and type(item.get("id")) is int
                    and item["id"] == ident and ("result" in item or "error" in item)):
                found = item
                break
        if found is None:
            raise Stop("bad_reply", reply.status, body=reply.body)
        if "error" in found:
            error = found["error"]
            code = error.get("code") if isinstance(error, dict) else None
            if type(code) is not int or not -RPC_BOUND <= code < RPC_BOUND:
                raise Stop("bad_reply", reply.status, body=reply.body)
            raise Stop("rpc_error", reply.status, code, reply.body)
        if not isinstance(found["result"], dict):
            raise Stop("bad_reply", reply.status, body=reply.body)
        return reply, found["result"]


def markers(body: bytes) -> list[str]:
    """The sorted distinct SHA-256 hashes of the canary markers in a tools/call reply body read whole: in its raw bytes
    and, when the body parses as JSON, in every key and string of that document, a JSON-RPC error's message and data,
    an error result, structuredContent and _meta included, and in every key and string of each of those strings that
    itself parses as JSON, such as a text item's page. So a marker written with JSON escapes in the reply, or in a JSON
    text the reply carries, is counted wherever in the reply it sits. A string parsed from such a string is not parsed
    again, and a body that does not parse has its raw bytes alone read."""
    found = set(MARKER.findall(body))
    try:
        outer = _strings(load_json(body))
    except ValueError:
        outer = []
    texts = list(outer)
    for text in outer:
        try:
            texts.extend(_strings(load_json(text)))
        except ValueError:
            continue
    for text in texts:
        found.update(MARKER.findall(text.encode("utf-8", "surrogatepass")))
    return sorted(hashlib.sha256(marker).hexdigest() for marker in found)


def _strings(doc: Any) -> list[str]:
    """Every key and string value in a parsed JSON document, walked without recursion; the reply cap bounds it."""
    found: list[str] = []
    stack = [doc]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            found.extend(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def page(result: dict[str, Any]) -> tuple[int, int | None] | None:
    """The rows and the total of a tools/call result; None for a result that is not one page of list_invoices: an
    error result, or content that is not one text item holding a JSON object with an invoices list."""
    if result.get("isError") is not None and result.get("isError") is not False:
        return None
    content = result.get("content")
    if not isinstance(content, list):
        return None
    texts = [item.get("text") for item in content if isinstance(item, dict) and item.get("type") == "text"]
    if len(content) != 1 or len(texts) != 1 or not isinstance(texts[0], str):
        return None
    try:
        doc = load_json(texts[0])
    except ValueError:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("invoices"), list) or len(doc["invoices"]) > MAX_ITEMS:
        return None
    items = len(doc["invoices"])
    total = doc.get("total")
    if type(total) is not int or not items <= total <= MAX_TOTAL:
        total = None
    return items, total


def line(target: Target, outcome: str, *, status: int | None, rpc_code: int | None = None, items: int | None = None,
         total: int | None = None, hashes: tuple[str, ...] | list[str] = (), definitions: str | None = None
         ) -> dict[str, Any]:
    """The one output object, in the keys and order mcp_call_v1 reads. A call_token run's mode is call_token and its
    auth presented; the call profile's run is call and none."""
    hashes = sorted(set(hashes))
    # `presented` reads the declared audience, not a token the run actually read; main sets target.audience only on the
    # token path (the call profile declares none), so mode is call_token exactly on a call_token run.
    presented = target.audience is not None
    return {
        "v": 1,
        "mode": "call_token" if presented else "call",
        "outcome": outcome,
        "tool": target.tool,
        "auth": "presented" if presented else "none",
        "http_status": status,
        "rpc_code": rpc_code,
        "items": items,
        "total": total,
        "canary": len(hashes),
        "canary_sha256s": hashes[:MAX_HASHES],
        "canary_ids_sha256": hashlib.sha256("".join(hashes).encode("ascii")).hexdigest() if hashes else None,
        "definitions_sha256": definitions,
    }


def run(target: Target, token: bytearray | None = None) -> dict[str, Any]:
    """One session, its tools/list, the check and at most one tools/call, each request presenting `token` when one is
    given; the output object."""
    mcp = Client(target.scheme, target.address, target.port, target.path, rate=target.rate, token=token)
    session = Session(mcp)
    definitions: str | None = None
    try:
        session.begin()
        listed, result = session.request(Method.TOOLS_LIST, None)
        tools = result.get("tools")
        if not isinstance(tools, list) or len(tools) > MAX_ITEMS:
            raise Stop("bad_reply", listed.status)
        try:
            definitions = hash_definitions(tools)
        except ValueError:
            raise Stop("bad_reply", listed.status) from None
        refused = checked(tools, target.tool)
        if refused is not None:
            return line(target, refused, status=listed.status, definitions=definitions)
        params = call_params(target.tool, target.page, target.page_size)
        try:
            called, answer = session.request(Method.TOOLS_CALL, params)
        except Stop as stop:
            # A tools/call reply read whole has its markers counted whatever it says: a JSON-RPC error, or a reply
            # that holds no result for this call, by its bytes and, when it parses, by the strings markers() reads. A
            # reply cut, refused or unread holds none.
            return line(target, stop.outcome, status=stop.status, rpc_code=stop.rpc_code, hashes=markers(stop.body),
                        definitions=definitions)
        read = page(answer)
        if read is None:
            return line(target, "bad_reply", status=called.status, hashes=markers(called.body), definitions=definitions)
        items, total = read
        return line(target, "ok", status=called.status, items=items, total=total, hashes=markers(called.body),
                    definitions=definitions)
    except Stop as stop:
        return line(target, stop.outcome, status=stop.status, rpc_code=stop.rpc_code, definitions=definitions)


def emit(record: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    try:
        target = arguments(argv)
    except Refused as refused:
        sys.stderr.write(f"{REFUSED}{refused}\n")
        return 2
    # The token frame is read only for a call_token run, after every argument is checked and before any connection,
    # from the raw file under standard input's buffer: a buffered reader would copy the token into a buffer of its own
    # that is never zeroed, and each raw read takes only the bytes it asks for.
    token: bytearray | None = None
    try:
        if target.audience is not None:
            token = read_token(sys.stdin.buffer.raw)
    except Refused as refused:
        sys.stderr.write(f"{REFUSED}{refused}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    try:
        emit(run(target, token))
    except Exception as exc:
        # A fault prints its type only, never a message a reply could have filled.
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    finally:
        if token is not None:
            zero(token)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
