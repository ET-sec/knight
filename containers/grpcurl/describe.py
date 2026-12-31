#!/usr/local/bin/python
"""Knight's gRPC listing program, the entrypoint of the grpcurl image.

Knight's profile (profiles/web/grpcurl.list.yaml) hands this script seven
flags, each exactly once and each as two arguments, in any order:

    --address   the IP address the gate approved, IPv4 or IPv6
    --target    the call's target, a host name or an IP address
    --port      the one port the call names, 1 to 65535
    --scheme    http or https
    --rate      the scope's requests a second per target, 1 to 10000
    --seconds   the most seconds the whole run may take, 1 to MAX_SECONDS
    --cap       the most bytes of grpcurl's output read in the whole run,
                1 to MAX_CAP

Each value is checked before anything runs, and any other argument, a flag
given twice, a flag missing or a value off its form ends the run with one
fixed line on standard error that quotes no value.

It then runs grpcurl, one process at a time, with no shell, nothing on
standard input and the environment ENV with an empty home folder:

    /usr/local/bin/grpcurl -connect-timeout <s> -max-time <s>
        -max-msg-sz <bytes> -authority <target>[:<port>]
        (-plaintext | -cacert /opt/knight/cacert.pem)
        <address>:<port> (list | describe <symbol>)

grpcurl reads the word after the address as a verb when it is list or
describe, and as a method to call when it is anything else. command() is the
one place a command line is built: the verb is one of VERBS, a symbol goes
after describe alone, and it must match the protobuf name grammar, so it can
be neither a flag nor a method to call.

First comes list. A server that offers no reflection answers with
`reflection: absent`, one that denies it with `reflection: refused`, and
neither is an empty list of services. Then comes describe for each service,
and for each message type its methods name, within MAX_SERVICES, MAX_METHODS,
MAX_MESSAGES and MAX_FIELDS, the byte cap and the seconds. Two processes
start at least one second over the rate apart, and `calls` says how many were
started. Each opens one connection and sends its reflection requests over it
with no pause. The server decides how many files one describe must fetch, so
one process can send requests that way for up to CALL_SECONDS, and each
process fetches them again; nothing here paces them. What was left out is
named in the key `cut`, `seconds` also when grpcurl gave up by itself.
`certificate` is checked for https, since grpcurl gives no answer over a
connection whose certificate does not hold for the target's name, and none for
http.

grpcurl's output is the server's own text. It is read up to the cap, the
process group is killed at the cap and at the deadline, and nothing of its
standard error is printed. One JSON document goes to standard output and the
exit code is 0. A run that got no answer to the first question prints one
fixed line on standard error and exits 2. Knight's parser,
parse.grpcurl_list_v1, reads the document. Standard library only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from typing import Any, NamedTuple

BINARY = "/usr/local/bin/grpcurl"
# Mozilla's bundle, the one trust list an https call holds the certificate to.
BUNDLE = "/opt/knight/cacert.pem"
# All of the environment grpcurl gets, but HOME, which names an empty folder made for the run. Go's TLS and gRPC
# libraries read settings from the environment, a proxy and a file for the session's keys among them, so none of this
# process's own is handed on.
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
VERBS = ("list", "describe")
FLAGS = ("address", "target", "port", "scheme", "rate", "seconds", "cap")
SCHEMES = ("http", "https")
PORTS = {"http": 80, "https": 443}
MAX_RATE = 10000
MAX_SECONDS = 600
MAX_CAP = 16 * 1024 * 1024
MAX_SERVICES = 100
MAX_METHODS = 200  # of one service
MAX_MESSAGES = 300
MAX_FIELDS = 300  # of one message
MAX_NAME = 512
MAX_STDERR = 64 * 1024
MAX_MESSAGE_SIZE = 4 * 1024 * 1024  # of one reflection answer, grpcurl's -max-msg-sz
CONNECT_SECONDS = 10
CALL_SECONDS = 30  # the longest one grpcurl process may take
FAILED = 2

# What a run can leave out, by the cap that stopped it.
CUTS = ("bytes", "fields", "messages", "methods", "seconds", "services")
# How a service or a message was answered: read; failed when grpcurl ended in an error for it; unread when its text is
# not the form grpcurl prints; not_asked when a cap or the deadline came first.
STATES = ("read", "failed", "unread", "not_asked")

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# The protobuf language's full identifier: names of ASCII letters, digits and underscores joined by dots.
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
SCALARS = frozenset(("double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64",
                     "sfixed32", "sfixed64", "bool", "string", "bytes"))
# One token of grpcurl's proto text: white space and comments are matched to be skipped.
TOKEN = re.compile(r"""(?P<skip>\s+|//[^\n]*|/\*.*?\*/)
    |(?P<name>\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)
    |(?P<text>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
    |(?P<number>[0-9][0-9A-Za-z_.+]*)
    |(?P<mark>[{}()\[\]<>;=,:+\-./])""", re.VERBOSE | re.DOTALL)
OPENS = {"{": "}", "[": "]", "(": ")", "<": ">"}

LIST_ERROR = b"Failed to list services: "
ABSENT = LIST_ERROR + b"server does not support the reflection API"
DENIED = tuple(LIST_ERROR + b"rpc error: code = " + code + b" desc = " for code in (b"PermissionDenied", b"Unauthenticated"))
UNREACHED = b"Failed to dial target host "
# How an error reads when grpcurl's own limit ended it: the whole of a dial's, and the start of a call's status.
LATE = b"context deadline exceeded"
LATE_STATUS = b"rpc error: code = DeadlineExceeded desc = "

NO_CONNECTION = "not listed: no gRPC connection to the target, or its certificate does not hold for the name"
NO_TIME = "not listed: the target did not answer in the time allowed"
NO_LIST = "not listed: grpcurl ended in an error the server caused"
NOT_NAMES = "not listed: the answer is not a list of protobuf names"
NOT_STARTED = "not listed: grpcurl could not be started"


class Refused(Exception):
    """A flag or a run Knight does not allow, in fixed words that quote no value."""


class Unread(Exception):
    """A text that is not the form grpcurl prints."""


class Call(NamedTuple):
    address: str
    target: str
    port: int
    scheme: str
    rate: int
    seconds: int
    cap: int

    @property
    def dialled(self) -> str:
        return f"[{self.address}]:{self.port}" if ":" in self.address else f"{self.address}:{self.port}"

    @property
    def authority(self) -> str:
        """The name each request asks for: with its port, as a client writes it, unless the port is the scheme's own. A
        front end may pick its service by both. The certificate is held to the name alone."""
        return self.target if self.port == PORTS[self.scheme] else f"{self.target}:{self.port}"


class Answer(NamedTuple):
    """What one grpcurl process left: how it ended (ok, error, seconds or bytes) and its two streams, capped."""

    ended: str
    out: bytes
    err: bytes


def _whole(value: str, least: int, most: int, words: str) -> int:
    # isdigit is true for digits of other scripts, so the value is held to ASCII; a leading zero is refused so each
    # number has one spelling. The length is held first, since int() refuses a very long number in words of its own.
    if len(value) > 10 or not (value.isascii() and value.isdigit()) or (len(value) > 1 and value[0] == "0") \
            or not least <= int(value) <= most:
        raise Refused(words)
    return int(value)


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if "%" in value or (ip.version == 4 and str(ip) != value):
        return None
    return ip


def _address(value: str) -> str:
    ip = _ip(value)
    if ip is None:
        raise Refused("the address is not an IP address")
    return ip.compressed


def _target(value: str) -> str:
    # A host name of letters, digits and dashes, in lower case, or an IP address; an IPv6 one goes in brackets.
    words = "the target is not a host name or an IP address"
    lowered = value.lower()
    if ":" in lowered:
        ip = _ip(lowered)
        if ip is None or ip.version != 6:
            raise Refused(words)
        return f"[{ip.compressed}]"
    labels = lowered.split(".")
    if not value.isascii() or len(lowered) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise Refused(words)
    if labels[-1].isdigit() and _ip(lowered) is None:
        raise Refused(words)
    return lowered


def parse_flags(argv: list[str]) -> Call:
    """The call these flags name, or Refused."""
    words = "the flags are not the seven the profile passes, each once"
    if len(argv) != 2 * len(FLAGS):
        raise Refused(words)
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in FLAGS or name in given:
            raise Refused(words)
        given[name] = value
    address, target = _address(given["address"]), _target(given["target"])
    port = _whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535")
    if given["scheme"] not in SCHEMES:
        raise Refused("the scheme is not http or https")
    rate = _whole(given["rate"], 1, MAX_RATE, f"the rate is not a whole number from 1 to {MAX_RATE}")
    seconds = _whole(given["seconds"], 1, MAX_SECONDS, f"the seconds are not a whole number from 1 to {MAX_SECONDS}")
    cap = _whole(given["cap"], 1, MAX_CAP, f"the cap is not a whole number from 1 to {MAX_CAP}")
    return Call(address, target, port, given["scheme"], rate, seconds, cap)


def is_name(value: str) -> bool:
    return len(value) <= MAX_NAME and NAME.fullmatch(value) is not None


def command(call: Call, verb: str, symbol: str | None = None, seconds: int = CALL_SECONDS) -> list[str]:
    """The one grpcurl command line for this verb, or Refused: list takes no symbol, and describe takes one protobuf
    name. Every flag stands before the address, and grpcurl reads none after it."""
    if verb not in VERBS or (verb == "describe") != (symbol is not None) or (symbol is not None and not is_name(symbol)):
        raise Refused("Knight asks grpcurl to list, or to describe one protobuf name, and nothing else")
    argv = [BINARY, "-connect-timeout", str(min(CONNECT_SECONDS, seconds)), "-max-time", str(seconds),
            "-max-msg-sz", str(MAX_MESSAGE_SIZE), "-authority", call.authority]
    argv += ["-plaintext"] if call.scheme == "http" else ["-cacert", BUNDLE]
    argv += [call.dialled, verb]
    return argv if symbol is None else [*argv, symbol]


def run(argv: list[str], cap: int, seconds: float, home: str) -> Answer:
    """Run one command in a process group of its own and read it, up to `cap` bytes of output and until `seconds` are
    over; the whole group is killed at either, and at the end in any case."""
    deadline = time.monotonic() + seconds
    try:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env={**ENV, "HOME": home}, start_new_session=True)
    except OSError:
        raise Refused(NOT_STARTED) from None
    assert child.stdout is not None and child.stderr is not None
    out, err, ended = bytearray(), bytearray(), ""
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(child.stdout, selectors.EVENT_READ, out)
            ready.register(child.stderr, selectors.EVENT_READ, err)
            while ready.get_map() and not ended:
                left = deadline - time.monotonic()
                if left <= 0:
                    ended = "seconds"
                    break
                for key, _ in ready.select(left):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        ready.unregister(key.fileobj)
                    elif key.data is err:
                        # Read on past its cap, so a full pipe cannot hold the process, and dropped.
                        err += chunk[:MAX_STDERR - len(err)]
                    else:
                        out += chunk
                        if len(out) > cap:
                            ended = "bytes"
        if not ended:
            try:
                ended = "ok" if child.wait(max(0.0, deadline - time.monotonic())) == 0 else "error"
            except subprocess.TimeoutExpired:
                ended = "seconds"
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # the group ended by itself
        child.wait()
        child.stdout.close()
        child.stderr.close()
    return Answer(ended, bytes(out[:cap]), bytes(err))


def gave_up(err: bytes, dialled: str, symbol: str | None) -> bool:
    """Whether grpcurl's error for this question says that its own limit ended it. Only the words grpcurl and gRPC write
    in front of the server's are read, since the text behind them can quote anything."""
    if err.strip() == UNREACHED + f'"{dialled}": '.encode() + LATE:
        return True
    starts = [LIST_ERROR] if symbol is None else [f'Failed to {what} symbol "{symbol}": '.encode() for what in ("resolve", "describe")]
    return err.startswith(tuple(start + LATE_STATUS for start in starts))


class _Text:
    """grpcurl's proto text, token by token, with every character past the last token still at hand (rest)."""

    def __init__(self, text: str, at: int = 0):
        self.text, self.at = text, at
        self.held: str | None = None
        self.kind = ""
        self.after = at

    def peek(self) -> str:
        while self.held is None:
            found = TOKEN.match(self.text, self.at)
            if found is None:
                raise Unread
            if found.lastgroup == "skip":
                self.at = found.end()
                continue
            self.held, self.kind, self.after = found[0], str(found.lastgroup), found.end()
        return self.held

    def take(self, *wanted: str) -> str:
        """The next token, which must be one of `wanted` when any is named."""
        token = self.peek()
        if wanted and token not in wanted:
            raise Unread
        self.at, self.held = self.after, None
        return token

    def name(self) -> str:
        token = self.peek()
        if self.kind != "name" or not is_name(token.removeprefix(".")):
            raise Unread
        return self.take()

    def word(self) -> str:
        """A name of one part."""
        token = self.name()
        if "." in token:
            raise Unread
        return token

    def skip(self, end: str) -> None:
        """Everything up to and with the next `end` outside brackets."""
        closers: list[str] = []
        while True:
            token = self.take()
            if not closers and token == end:
                return
            if token in OPENS and token != "<":
                closers.append(OPENS[token])
            elif token in ("}", "]", ")") and (not closers or closers.pop() != token):
                raise Unread

    def block(self) -> None:
        """A whole { } block."""
        self.take("{")
        self.skip("}")

    def rest(self) -> str:
        return self.text[self.at:]


def _typed(name: str) -> str:
    """A field's type as Knight writes it: a scalar's word, or a message's or an enum's full name after a dot, which is
    how grpcurl prints one."""
    return name if name in SCALARS or name.startswith(".") else f".{name}"


def _heading(text: str, name: str, kind: str, opener: str) -> _Text:
    """The text behind grpcurl's own first line for `name` and the opening of its block."""
    first = f"{name} is a {kind}:\n"
    if not text.startswith(first):
        raise Unread
    tokens = _Text(text, len(first))
    tokens.take(opener)
    if tokens.word() != name.rpartition(".")[2]:
        raise Unread
    return tokens


def read_service(text: str, name: str) -> tuple[list[dict[str, Any]], bool]:
    """The methods grpcurl's text gives for the service `name`, at most MAX_METHODS, and whether there were more."""
    tokens = _heading(text, name, "service", "service")
    tokens.take("{")
    methods: list[dict[str, Any]] = []
    more = False
    while tokens.peek() != "}":
        word = tokens.take("rpc", "option", ";")
        if word == "option":
            tokens.skip(";")
        if word != "rpc":
            continue
        method: dict[str, Any] = {"name": tokens.word()}
        for side, stream in (("input", "client_streaming"), ("output", "server_streaming")):
            if side == "output":
                tokens.take("returns")
            tokens.take("(")
            # A type can be named stream too, so the word is the mark of a stream only when a name follows it.
            named = tokens.name()
            streaming = named == "stream" and tokens.peek() != ")"
            method[side] = (tokens.name() if streaming else named).removeprefix(".")
            method[stream] = streaming
            tokens.take(")")
        if tokens.peek() == "{":
            tokens.block()
        else:
            tokens.take(";")
        if len(methods) < MAX_METHODS:
            methods.append(method)
        else:
            more = True
    tokens.take("}")
    if tokens.rest().strip():
        raise Unread
    return methods, more


def _fields(tokens: _Text) -> Iterator[dict[str, Any]]:
    """Each field of the message block `tokens` stands in, up to and with its closing brace. A one-of's fields come as
    the message's own; a nested type, an extension, an option and a reserved range are passed over."""
    inside = False
    while True:
        token = tokens.peek()
        if token == "}":
            tokens.take()
            if not inside:
                return
            inside = False
            continue
        if token == ";":
            tokens.take()
            continue
        if token in ("option", "reserved", "extensions"):
            tokens.skip(";")
            continue
        if token in ("message", "enum", "extend"):
            tokens.take()
            tokens.name()
            tokens.block()
            continue
        if token == "oneof" and not inside:
            tokens.take()
            tokens.word()
            tokens.take("{")
            inside = True
            continue
        label = tokens.take() if token in ("optional", "required", "repeated") else ""
        named = tokens.name()
        if named == "map" and tokens.peek() == "<":
            tokens.take("<")
            key = tokens.word()
            tokens.take(",")
            value = _typed(tokens.name())
            tokens.take(">")
            if key not in SCALARS:
                raise Unread
            kind = f"map<{key},{value}>"
        else:
            kind = "group" if named == "group" else _typed(named)
        name = tokens.word()
        tokens.take("=")
        tokens.take()
        if tokens.kind != "number":
            raise Unread
        if tokens.peek() == "[":
            tokens.take()
            tokens.skip("]")
        if kind == "group":
            # A group's field carries its type's name in lower case.
            name = name.lower()
            tokens.block()
        else:
            tokens.take(";")
        yield {"name": name, "type": kind, "repeated": label == "repeated"}


def read_message(text: str, name: str) -> tuple[list[dict[str, Any]], bool]:
    """The fields grpcurl's text gives for the message `name`, at most MAX_FIELDS, and whether there were more."""
    tokens = _heading(text, name, "message", "message")
    tokens.take("{")
    fields: list[dict[str, Any]] = []
    more = False
    for field in _fields(tokens):
        if len(fields) < MAX_FIELDS:
            fields.append(field)
        else:
            more = True
    if tokens.rest().strip():
        raise Unread
    return fields, more


class Listing:
    """One run: what is left of its seconds and bytes, the pace and the count of its processes, and what it had to leave
    out."""

    def __init__(self, call: Call, home: str):
        self.call, self.home = call, home
        self.calls = 0
        self.end = time.monotonic() + call.seconds
        self.left = call.cap
        self.next = 0.0
        self.cut: set[str] = set()

    def ask(self, verb: str, symbol: str | None = None) -> Answer | None:
        """One grpcurl process, started at least one second over the rate after the one before it; None when the
        seconds or the bytes are used up."""
        if self.left <= 0:
            self.cut.add("bytes")
            return None
        wait = max(0.0, self.next - time.monotonic())
        # grpcurl's own limits are whole seconds, so a run with less than one left starts nothing more.
        if self.end - time.monotonic() - wait < 1:
            self.cut.add("seconds")
            return None
        time.sleep(wait)
        self.next = time.monotonic() + 1 / self.call.rate
        left = self.end - time.monotonic()
        seconds = max(1, min(CALL_SECONDS, int(left)))
        # grpcurl gives up by itself after `seconds`; the kill comes a moment later, and never past the run's end.
        answer = run(command(self.call, verb, symbol, seconds), self.left, min(left, seconds + 2), self.home)
        self.calls += 1
        self.left -= len(answer.out)
        # grpcurl counts whole seconds, so it can give up by itself before this program's clock does.
        if answer.ended == "error" and gave_up(answer.err, self.call.dialled, symbol):
            answer = answer._replace(ended="seconds")
        if answer.ended in ("seconds", "bytes"):
            self.cut.add(answer.ended)
        return answer

    def names(self) -> tuple[str, list[str]]:
        """The reflection word and the names the server lists."""
        answer = self.ask("list")
        if answer is None or answer.ended == "seconds":
            raise Refused(NO_TIME)
        if answer.ended == "error":
            if answer.err.startswith(ABSENT):
                return "absent", []
            if answer.err.startswith(DENIED):
                return "refused", []
            raise Refused(NO_CONNECTION if answer.err.startswith(UNREACHED) else NO_LIST)
        try:
            lines = answer.out.decode("ascii").split("\n")
        except UnicodeDecodeError:
            raise Refused(NOT_NAMES) from None
        # The last piece is empty behind a whole last line, and the start of a name where the byte cap fell in one.
        last = lines.pop()
        if (last and answer.ended == "ok") or (not lines and answer.ended == "ok"):
            raise Refused(NOT_NAMES)
        if lines == ["(No services)"]:
            return "offered", []
        if not all(is_name(line) for line in lines):
            raise Refused(NOT_NAMES)
        return "offered", list(dict.fromkeys(lines))

    def describe(self, name: str) -> tuple[str, str]:
        """How the server answered for `name`, one of STATES, and grpcurl's text for it."""
        answer = self.ask("describe", name)
        if answer is None:
            return "not_asked", ""
        if answer.ended != "ok":
            return "failed", ""
        try:
            return "read", answer.out.decode("utf-8")
        except UnicodeDecodeError:
            return "unread", ""

    def service(self, name: str) -> dict[str, Any]:
        state, text = self.describe(name)
        methods: list[dict[str, Any]] = []
        if state == "read":
            try:
                methods, more = read_service(text, name)
            except Unread:
                state = "unread"
            else:
                self.cut |= {"methods"} if more else set()
        return {"name": name, "state": state, "methods": methods}

    def message(self, name: str) -> dict[str, Any]:
        state, text = self.describe(name)
        fields: list[dict[str, Any]] = []
        if state == "read":
            try:
                fields, more = read_message(text, name)
            except Unread:
                state = "unread"
            else:
                self.cut |= {"fields"} if more else set()
        return {"name": name, "state": state, "fields": fields}

    def document(self) -> dict[str, Any]:
        reflection, names = self.names()
        if len(names) > MAX_SERVICES:
            names = names[:MAX_SERVICES]
            self.cut.add("services")
        services = [self.service(name) for name in names]
        wanted = list(dict.fromkeys(m[side] for s in services for m in s["methods"] for side in ("input", "output")))
        if len(wanted) > MAX_MESSAGES:
            wanted = wanted[:MAX_MESSAGES]
            self.cut.add("messages")
        messages = [self.message(name) for name in wanted]
        certificate = "checked" if self.call.scheme == "https" else "none"
        return {"knight_grpc": 1, "reflection": reflection, "certificate": certificate, "calls": self.calls,
                "cut": sorted(self.cut), "services": services, "messages": messages}


def main(argv: list[str]) -> int:
    try:
        call = parse_flags(argv)
        with tempfile.TemporaryDirectory(prefix="home-") as home:
            document = Listing(call, home).document()
    except Refused as refusal:
        print(f"grpcurl: {refusal}", file=sys.stderr)
        return FAILED
    except OSError:
        print(f"grpcurl: {NOT_STARTED}", file=sys.stderr)
        return FAILED
    sys.stdout.write(json.dumps(document, ensure_ascii=True, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
