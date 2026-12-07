"""The sign-in tool (signin/signin.py --signin, its own image) and its output parser, parse.signin_v1.

The tool runs here as a process with this interpreter against a small HTTP server each test
starts on loopback, as it runs inside its image, so no test needs Docker. The server keeps the raw bytes of every
request, so a test sees exactly what went on the wire. Every user name, password and session is a canary of the form
lab-canary- and 16 random hexadecimal digits, and no canary may reach the tool's standard output or standard error,
raw, percent-encoded or in base64. Each test below failed before the fix: replay.py, where the mode then lived,
had no sign-in mode and knight.parse had no signin_v1. The tests of that change (the move to signin/) say so each.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import types
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import pytest
import yaml

import childenv
from knight import parse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "signin" / "signin.py"
REPLAY = ROOT / "replay" / "replay.py"
AGENT = "knight-replay (authorized security test)"
KEYS = ["signin_status", "check_status", "session_sha256", "check_body_sha256", "check_body_bytes", "error"]
# The keys of the tool's line: the six above, then the run's nonce, 64 lower-case hexadecimal characters.
LINE_KEYS = [*KEYS, "nonce"]
NONCE = re.compile(r"[0-9a-f]{64}")
TARGET = "shop.knight-lab.test"
SIGNIN_PATH = "/rest/user/login"
CHECK_PATH = "/rest/user/whoami"


def canary() -> str:
    return "lab-canary-" + secrets.token_hex(8)


def frame(data: bytes) -> bytes:
    """The one standard input frame of decision 0043 item 11: a 4-byte big-endian length, then the bytes."""
    return struct.pack(">I", len(data)) + data


def reply(status: int = 200, headers: tuple[tuple[str, str], ...] = (), body: bytes = b"", reason: str = "OK") -> bytes:
    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers)
    return (head + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


class Lab:
    """A loopback HTTP server that keeps every request's head and body and answers by method and path."""

    def __init__(self, replies: dict[tuple[str, str], bytes]) -> None:
        self.replies = replies
        self.requests: list[tuple[bytes, bytes]] = []
        self.connections = 0
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                outer.connections += 1
                head = b""
                while (line := self.rfile.readline(65537)) not in (b"", b"\r\n", b"\n"):
                    head += line
                head += line
                length = 0
                for row in head.split(b"\r\n")[1:]:
                    name, _, value = row.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                body = self.rfile.read(length) if length else b""
                outer.requests.append((head, body))
                words = head.split(b" ")
                key = (words[0].decode(), words[1].decode()) if len(words) >= 3 else ("", "")
                try:
                    self.wfile.write(outer.replies.get(key, reply(404, body=b"no such path", reason="Not Found")))
                except OSError:
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]

    def __enter__(self) -> Lab:
        import threading

        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def lab() -> Iterator[type[Lab]]:
    yield Lab


# The child's Knight home, a folder of the test's own, which the child never reads: the tool imports the standard
# library alone, and child_env's shim keeps the child off this machine's anchor all the same.
HOME: list[Path] = []


@pytest.fixture(autouse=True)
def _child_home(tmp_path: Path) -> Iterator[None]:
    HOME.append(tmp_path / "home")
    yield
    HOME.pop()


def argv(port: int, /, **change: str | None) -> list[str]:
    """The sign-in mode's arguments as the profile builds them, with `change` replacing or dropping a flag's value; a
    key's underscores stand for the flag's dashes."""
    flags = {
        "address": "127.0.0.1", "host_header": f"{TARGET}:{port}", "target": TARGET, "scheme": "http", "port": str(port),
        "kind": "json", "path": SIGNIN_PATH, "username_field": "email", "password_field": "password",
        "session_kind": "cookie", "session_name": "token", "check_path": CHECK_PATH, "session_send": "header",
    }
    flags.update(change)
    out = ["--signin"]
    for name, value in flags.items():
        if value is not None:
            out += [f"--{name.replace('_', '-')}", value]
    return out


def run(args: list[str], stdin: bytes) -> tuple[subprocess.CompletedProcess, dict]:
    """The tool's run and its one record: exactly one JSON line of the seven keys in order, the nonce last and of its
    form, nothing on standard error, and a line parse.signin_v1 keeps as it is. The record returned is the line's six
    keys before the nonce."""
    proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=stdin, capture_output=True,
                          timeout=90, check=False, env=childenv.child_env(HOME[-1]))
    assert proc.stderr == b"", proc.stderr[:300]
    assert proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1, proc.stdout[:300]
    line = json.loads(proc.stdout)
    assert list(line) == LINE_KEYS and isinstance(line["nonce"], str) and NONCE.fullmatch(line["nonce"])
    assert parse.signin_v1(proc.stdout) == [line]
    return proc, {key: line[key] for key in KEYS}


def sha(data: str | bytes) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def forms(secret: str) -> list[bytes]:
    """The ways a secret could leak: raw, percent-encoded, and in base64 (standard and URL-safe)."""
    raw = secret.encode()
    return [raw, quote(secret, safe="").encode(), base64.b64encode(raw), base64.urlsafe_b64encode(raw),
            base64.b64encode(raw).rstrip(b"=")]


def leaked(proc: subprocess.CompletedProcess, secrets_: list[str]) -> list[str]:
    out = proc.stdout + proc.stderr
    return [s for s in secrets_ for form in forms(s) if form in out]


class Account:
    """One lab account's canaries: the user name, the password, the session the server hands out, and a value the
    server puts in a header and in each body."""

    def __init__(self) -> None:
        self.user, self.password, self.session, self.leak = canary(), canary(), canary(), canary()

    def stdin(self) -> bytes:
        return frame(f"{self.user}:{self.password}".encode())

    def all(self) -> list[str]:
        return [self.user, self.password, self.session, self.leak, f"{self.user}:{self.password}"]

    def signed_in(self, **extra: tuple[tuple[str, str], ...]) -> bytes:
        headers = (("Set-Cookie", f"token={self.session}; Path=/; HttpOnly"), ("X-Echo", self.leak), *extra.get("more", ()))
        return reply(200, headers, json.dumps({"echo": self.leak, "user": self.user}).encode())

    def checked(self) -> bytes:
        return reply(200, (("X-Who", self.leak),), json.dumps({"email": self.user, "note": self.leak}).encode())

    def replies(self) -> dict[tuple[str, str], bytes]:
        return {("POST", SIGNIN_PATH): self.signed_in(), ("GET", CHECK_PATH): self.checked()}


def test_the_tool_reads_one_frame_signs_in_and_prints_only_the_fixed_record(lab):
    acct = Account()
    with lab(acct.replies()) as server:
        proc, record = run(argv(server.port), acct.stdin())
    body = json.loads(acct.checked().split(b"\r\n\r\n", 1)[1])
    expected_body = json.dumps(body).encode()
    assert proc.returncode == 0
    assert record == {"signin_status": 200, "check_status": 200, "session_sha256": sha(acct.session),
                      "check_body_sha256": sha(expected_body), "check_body_bytes": len(expected_body), "error": None}
    assert leaked(proc, acct.all()) == []


# The tool's line is the call's evidence, whose
# plaintext SHA-256 goes in the audit chain, so a line holding only statuses and hashes let a chain holder test guesses
# at a session. Each run now ends its line with a nonce of 32 random bytes, so two runs against identical replies print
# lines that differ in the nonce alone and hash apart. Failed before: the two lines were the same bytes.
def test_two_runs_against_identical_replies_differ_only_in_the_nonce(lab):
    acct = Account()
    outputs = []
    for _ in range(2):
        with lab(acct.replies()) as server:
            proc, record = run(argv(server.port), acct.stdin())
        assert record["error"] is None and record["session_sha256"] == sha(acct.session)
        outputs.append(proc.stdout)
    first, second = (json.loads(out) for out in outputs)
    assert first["nonce"] != second["nonce"]
    assert {k: v for k, v in first.items() if k != "nonce"} == {k: v for k, v in second.items() if k != "nonce"}
    assert outputs[0].replace(first["nonce"].encode(), second["nonce"].encode()) == outputs[1]
    assert sha(outputs[0]) != sha(outputs[1])


def _closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# Each path the tool can end on: the replies the server gives, the change to the arguments, the frame, and the error
# word the record must carry.
PATHS = {
    "signed in": (lambda a: a.replies(), {}, None, None),
    "no session": (lambda a: {("POST", SIGNIN_PATH): reply(401, (("X-Echo", a.leak),), a.leak.encode(), "Unauthorized")},
                   {}, None, "no_session"),
    "redirect": (lambda a: {("POST", SIGNIN_PATH): reply(302, (("Location", f"http://192.0.2.9/{a.leak}"),
                                                                ("Set-Cookie", f"token={a.session}")), a.leak.encode(), "Found")},
                 {}, None, "redirect"),
    "second cookie": (lambda a: {("POST", SIGNIN_PATH): a.signed_in(more=(("Set-Cookie", f"token={a.leak}"),))},
                      {}, None, "second_cookie"),
    "too large": (lambda a: {("POST", SIGNIN_PATH): reply(200, (("Set-Cookie", f"token={a.session}"),),
                                                          (a.leak + "\n").encode() * 70000)}, {}, None, "reply_too_large"),
    "check too large": (lambda a: {("POST", SIGNIN_PATH): a.signed_in(),
                                   ("GET", CHECK_PATH): reply(200, (), (a.leak + "\n").encode() * 70000)},
                        {}, None, "reply_too_large"),
    "check redirect": (lambda a: {("POST", SIGNIN_PATH): a.signed_in(),
                                  ("GET", CHECK_PATH): reply(302, (("Location", f"/login?{a.leak}"),), b"", "Found")},
                       {}, None, "redirect"),
    "check refused": (lambda a: {("POST", SIGNIN_PATH): a.signed_in(),
                                 ("GET", CHECK_PATH): reply(401, (("X-Who", a.leak),), a.leak.encode(), "Unauthorized")},
                      {}, None, "check_refused"),
    "bad frame": (lambda a: a.replies(), {}, lambda a: frame(a.password.encode()), "bad_frame"),
    "proxy": (lambda a: a.replies(), {"proxy": "http://127.0.0.1:3128"}, None, "proxy_refused"),
    "bad argument": (lambda a: a.replies(), {"session_name": "token;x"}, None, "bad_argument"),
}


@pytest.mark.parametrize("name", list(PATHS))
def test_the_tool_prints_no_header_value_no_body_and_no_secret_on_any_path(lab, name):
    acct = Account()
    replies, change, stdin, word = PATHS[name]
    with lab(replies(acct)) as server:
        proc, record = run(argv(server.port, **change), stdin(acct) if stdin else acct.stdin())
    assert record["error"] == word
    assert leaked(proc, acct.all()) == []
    # The one line holds the six keys' values alone: whole numbers, hashes, a fixed word and nulls.
    assert all(v is None or type(v) is int or (isinstance(v, str) and (len(v) == 64 or v == word)) for v in record.values())


def test_a_closed_port_is_the_fixed_word_refused_and_prints_no_secret():
    acct = Account()
    proc, record = run(argv(_closed_port()), acct.stdin())
    assert record == {**dict.fromkeys(KEYS), "error": "refused"}
    assert leaked(proc, acct.all()) == []


def test_the_session_is_taken_by_the_named_cookie_and_by_the_named_json_field(lab):
    acct = Account()
    # The named cookie among others, quoted, after one whose name merely starts the same.
    cookies = (("Set-Cookie", f"tokens={acct.leak}; Path=/"), ("Set-Cookie", "language=en"),
               ("Set-Cookie", f'token="{acct.session}"; Path=/; HttpOnly; SameSite=Lax'))
    replies = {("POST", SIGNIN_PATH): reply(200, cookies, b"{}"), ("GET", CHECK_PATH): acct.checked()}
    with lab(replies) as server:
        _, record = run(argv(server.port), acct.stdin())
        (_, _), (get, _) = server.requests
    assert record["session_sha256"] == sha(acct.session) and record["error"] is None
    assert f"\r\nCookie: token={acct.session}\r\n".encode() in get
    # The named top-level string field of a JSON reply: one nested under another key of the same name is not it.
    body = json.dumps({"authentication": {"token": acct.leak, "bid": 1}, "note": "a \"quoted\" token", "token": acct.session,
                       "list": [{"token": acct.leak}]}).encode()
    replies = {("POST", SIGNIN_PATH): reply(200, (("Set-Cookie", f"token={acct.leak}"),), body),
               ("GET", CHECK_PATH): acct.checked()}
    with lab(replies) as server:
        _, record = run(argv(server.port, session_kind="bearer"), acct.stdin())
        (_, _), (get, _) = server.requests
    assert record["session_sha256"] == sha(acct.session) and record["error"] is None
    assert f"\r\nAuthorization: Bearer {acct.session}\r\n".encode() in get and b"Cookie" not in get


@pytest.mark.parametrize("kind, signin", [
    ("cookie", lambda a: reply(200, (("Set-Cookie", f"session={a.session}"),), b"{}")),
    ("cookie", lambda a: reply(200, (("Set-Cookie", "token=; Max-Age=0"),), b"{}")),
    ("cookie", lambda a: reply(401, (("Set-Cookie", f"token={a.session}"),), b"{}", "Unauthorized")),
    ("bearer", lambda a: reply(200, (), json.dumps({"authentication": {"token": a.session}}).encode())),
    ("bearer", lambda a: reply(200, (), json.dumps({"token": ""}).encode())),
    ("bearer", lambda a: reply(200, (), f"<html>token={a.session}</html>".encode())),
    ("bearer", lambda a: reply(200, (), json.dumps([{"token": a.session}]).encode())),
])
def test_a_reply_with_no_session_records_null_and_no_session(lab, kind, signin):
    acct = Account()
    with lab({("POST", SIGNIN_PATH): signin(acct), ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port, session_kind=kind), acct.stdin())
        methods = [head.split(b" ", 1)[0] for head, _ in server.requests]
    assert proc.returncode == 0
    assert record["signin_status"] in (200, 401)
    assert {k: v for k, v in record.items() if k != "signin_status"} == {**dict.fromkeys(KEYS[1:]), "error": "no_session"}
    # No session, no check.
    assert methods == [b"POST"]
    assert leaked(proc, acct.all()) == []


# The lab shop's sign-in reply holds its token one level down, at authentication.token, so a
# bearer session's name may be a dotted path of at most four object keys (replay.py MAX_SESSION_DEPTH). The test of the
# path and the bad_session cases below failed before it: _bearer read a top-level field alone, so every dotted name
# ended in no_session.
def bearer_run(lab, acct: Account, body: object, name: str) -> tuple[subprocess.CompletedProcess, dict, list[bytes]]:
    """One bearer sign-in whose reply body is `body` as JSON, its session named `name`, and the heads the server saw."""
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    with lab({("POST", SIGNIN_PATH): reply(200, (), raw), ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port, session_kind="bearer", session_name=name), acct.stdin())
        heads = [head for head, _ in server.requests]
    assert proc.returncode == 0
    assert leaked(proc, acct.all()) == []
    return proc, record, heads


def test_a_bearer_session_is_taken_at_a_dotted_path_and_the_check_carries_it(lab):
    acct = Account()
    # The lab shop's shape: the token under authentication, beside a top-level token that is not it.
    body = {"token": acct.leak, "authentication": {"bid": 1, "umail": acct.leak, "token": acct.session}}
    _, record, heads = bearer_run(lab, acct, body, "authentication.token")
    assert record["session_sha256"] == sha(acct.session) and record["error"] is None and record["check_status"] == 200
    assert len(heads) == 2 and f"\r\nAuthorization: Bearer {acct.session}\r\n".encode() in heads[1]
    assert acct.leak.encode() not in heads[1] and b"Cookie" not in heads[1]
    # Four levels is the most it follows, and a key may hold an escape.
    body = (b'{"a": {"b": [1, {"c": 2}], "b2.c": {"d": "' + acct.leak.encode() + b'"}, "c": {"d": "'
            + acct.leak.encode() + b'"}, "b\\u0032": {"c": {"d": "' + acct.session.encode() + b'"}}}}')
    _, record, heads = bearer_run(lab, acct, body, "a.b2.c.d")
    assert record["session_sha256"] == sha(acct.session) and record["error"] is None
    assert f"\r\nAuthorization: Bearer {acct.session}\r\n".encode() in heads[1]
    # A name with no dot is still the top-level field, whatever sits below.
    _, record, heads = bearer_run(lab, acct, {"authentication": {"token": acct.leak}, "token": acct.session}, "token")
    assert record["session_sha256"] == sha(acct.session) and record["error"] is None
    assert f"\r\nAuthorization: Bearer {acct.session}\r\n".encode() in heads[1]


@pytest.mark.parametrize("name, body, word", [
    # A step through anything but an object.
    ("authentication.token", lambda a: {"authentication": a.session}, "no_session"),
    ("authentication.token", lambda a: {"authentication": [{"token": a.session}]}, "no_session"),
    ("authentication.token", lambda a: {"authentication": None}, "no_session"),
    # A key the reply does not hold, at the first step and further down.
    ("authentication.token", lambda a: {"auth": {"token": a.session}}, "no_session"),
    ("authentication.token", lambda a: {"authentication": {"tokens": a.session}}, "no_session"),
    ("authentication.token", lambda a: {"authentication": {}}, "no_session"),
    # An end that is not a string with no escape, or an empty one.
    ("authentication.token", lambda a: {"authentication": {"token": 7}}, "bad_session"),
    ("authentication.token", lambda a: {"authentication": {"token": {"value": a.session}}}, "bad_session"),
    ("authentication.token", lambda a: {"authentication": {"token": [a.session]}}, "bad_session"),
    ("authentication.token", lambda a: b'{"authentication": {"token": "' + a.session.encode() + b'\\u0041"}}', "bad_session"),
    ("authentication.token", lambda a: {"authentication": {"token": ""}}, "no_session"),
    # A key on the path named twice, at either step.
    ("authentication.token", lambda a: b'{"authentication": {"token": "' + a.session.encode() + b'"}, "authentication": {}}',
     "bad_session"),
    ("authentication.token", lambda a: b'{"authentication": {"token": "' + a.session.encode() + b'", "token": "x"}}',
     "bad_session"),
    # A fifth level, which it does not follow, and an empty step.
    ("a.b.c.d.e", lambda a: {"a": {"b": {"c": {"d": {"e": a.session}}}}}, "no_session"),
    ("authentication..token", lambda a: {"authentication": {"": {"token": a.session}}}, "no_session"),
    ("authentication.", lambda a: {"authentication": {"": a.session}}, "no_session"),
    # A nested object that does not close, or the body past it.
    ("authentication.token", lambda a: b'{"authentication": {"token": "' + a.session.encode() + b'" "x": 1}}', "no_session"),
    ("authentication.token", lambda a: b'{"authentication": {"token": "' + a.session.encode() + b'"}} x', "no_session"),
])
def test_a_dotted_bearer_path_through_any_other_shape_is_the_fixed_word(lab, name, body, word):
    acct = Account()
    _, record, heads = bearer_run(lab, acct, body(acct), name)
    assert record == {**dict.fromkeys(KEYS), "signin_status": 200, "error": word}
    # No session, no check.
    assert [head.split(b" ", 1)[0] for head in heads] == [b"POST"]


def test_a_redirect_a_second_cookie_and_an_oversized_reply_are_fixed_error_words(lab):
    acct = Account()
    cases = [
        ({("POST", SIGNIN_PATH): reply(303, (("Location", CHECK_PATH), ("Set-Cookie", f"token={acct.session}")), b"", "See Other")},
         {"signin_status": 303, "error": "redirect"}),
        ({("POST", SIGNIN_PATH): acct.signed_in(more=(("Set-Cookie", f"token={acct.session}; Path=/other"),))},
         {"signin_status": 200, "error": "second_cookie"}),
        ({("POST", SIGNIN_PATH): reply(200, (("Set-Cookie", f"token={acct.session}"),), b"x" * (1024 * 1024))},
         {"signin_status": 200, "error": "reply_too_large"}),
    ]
    for replies, expected in cases:
        with lab(replies) as server:
            _, record = run(argv(server.port), acct.stdin())
            methods = [head.split(b" ", 1)[0] for head, _ in server.requests]
        assert record == {**dict.fromkeys(KEYS), **expected}, expected
        # A redirect is not followed, and no check follows any of them.
        assert methods == [b"POST"], expected
    # A bearer reply that names the field twice is no session either, in a word of its own.
    body = b'{"token": "' + acct.session.encode() + b'", "token": "' + acct.leak.encode() + b'"}'
    with lab({("POST", SIGNIN_PATH): reply(200, (), body)}) as server:
        _, record = run(argv(server.port, session_kind="bearer"), acct.stdin())
    assert record == {**dict.fromkeys(KEYS), "signin_status": 200, "error": "bad_session"}
    # The check's own redirect and oversized reply keep the session's hash and the check's status.
    for check, status, kept in ((reply(302, (("Location", "/login"),), b"", "Found"), 302, True),
                                (reply(200, (), b"y" * (1024 * 1024)), 200, False)):
        with lab({("POST", SIGNIN_PATH): acct.signed_in(), ("GET", CHECK_PATH): check}) as server:
            _, record = run(argv(server.port), acct.stdin())
        assert record["signin_status"] == 200 and record["check_status"] == status
        assert record["session_sha256"] == sha(acct.session)
        assert (record["check_body_sha256"] is not None) is kept and (record["check_body_bytes"] is not None) is kept
        assert record["error"] == ("redirect" if kept else "reply_too_large")


# A password's form, its handle and the account it belongs to: a check answered outside 2xx is the fixed word
# check_refused, with the sign-in's status, the session's hash, the check's status and its body's hash and length kept,
# so the run loop fails the call once. Failed before: the error was null and the record read as a session that works.
@pytest.mark.parametrize("status, reason", [(401, "Unauthorized"), (403, "Forbidden"), (404, "Not Found"),
                                            (500, "Internal Server Error")])
def test_a_check_answered_outside_2xx_is_the_fixed_word_check_refused(lab, status, reason):
    acct = Account()
    body = json.dumps({"note": acct.leak}).encode()
    with lab({("POST", SIGNIN_PATH): acct.signed_in(), ("GET", CHECK_PATH): reply(status, (), body, reason)}) as server:
        proc, record = run(argv(server.port), acct.stdin())
        methods = [head.split(b" ", 1)[0] for head, _ in server.requests]
    assert record == {"signin_status": 200, "check_status": status, "session_sha256": sha(acct.session),
                      "check_body_sha256": sha(body), "check_body_bytes": len(body), "error": "check_refused"}
    assert methods == [b"POST", b"GET"] and proc.returncode == 0
    assert leaked(proc, acct.all()) == []


def _raw(head: str, body: bytes = b"") -> bytes:
    """A reply written byte for byte as given, carriage return and line feed line ends, with no Content-Length or Connection header added."""
    return head.replace("\n", "\r\n").encode() + b"\r\n" + body


# Finding 8 of the same read: the framing rules of receive and _chunks, each reached by a reply the server writes byte
# for byte. These cover code that was already right; each fails with its rule taken out of replay.py.
def test_a_chunked_sign_in_and_check_are_read_by_their_chunks(lab):
    acct = Account()
    signed = _raw(f"HTTP/1.1 200 OK\nSet-Cookie: token={acct.session}\nTransfer-Encoding: chunked\nConnection: close\n",
                  b"5\r\nhello\r\n0\r\n\r\n")
    parts = [b'{"email":', b' "x@example.test"}']
    chunked = b"".join(f"{len(p):x}\r\n".encode() + p + b"\r\n" for p in parts) + b"0\r\nX-Trailer: t\r\n\r\n"
    checked = _raw("HTTP/1.1 200 OK\nTransfer-Encoding: Chunked\nConnection: close\n", chunked)
    with lab({("POST", SIGNIN_PATH): signed, ("GET", CHECK_PATH): checked}) as server:
        _, record = run(argv(server.port), acct.stdin())
    body = b"".join(parts)
    assert record == {"signin_status": 200, "check_status": 200, "session_sha256": sha(acct.session),
                      "check_body_sha256": sha(body), "check_body_bytes": len(body), "error": None}


FRAMING = {
    "both length headers": "HTTP/1.1 200 OK\nSet-Cookie: token={s}\nTransfer-Encoding: chunked\nContent-Length: 5\nConnection: close\n",
    "two Content-Length values": "HTTP/1.1 200 OK\nSet-Cookie: token={s}\nContent-Length: 5\nContent-Length: 6\nConnection: close\n",
    "a 1xx": "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nSet-Cookie: token={s}\nContent-Length: 5\nConnection: close\n",
    "a folded header": "HTTP/1.1 200 OK\nSet-Cookie: token={s}\nX-Note: one\n two\nContent-Length: 5\nConnection: close\n",
}


@pytest.mark.parametrize("name", list(FRAMING))
def test_a_reply_framed_two_ways_or_out_of_form_is_bad_reply(lab, name):
    acct = Account()
    signed = _raw(FRAMING[name].format(s=acct.session), b"hello")
    with lab({("POST", SIGNIN_PATH): signed, ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port), acct.stdin())
        methods = [head.split(b" ", 1)[0] for head, _ in server.requests]
    status = 100 if name == "a 1xx" else 200
    assert record == {**dict.fromkeys(KEYS), "signin_status": status, "error": "bad_reply"}
    assert methods == [b"POST"] and leaked(proc, acct.all()) == []


BAD_FRAMES = {
    "empty": b"",
    "short header": b"\x00\x00\x01",
    "length zero": b"\x00\x00\x00\x00",
    "over the cap": struct.pack(">I", 4097) + b"a:" + b"b" * 4095,
    "short body": struct.pack(">I", 40) + b"lab-canary-user:lab-canary-pass",
    "no colon": frame(b"lab-canary-0123456789abcdef"),
    "bytes after the frame": frame(b"user:pass") + b"x",
    "empty user": frame(b":lab-canary-0123456789abcdef"),
    "empty password": frame(b"user:"),
    "a space": frame(b"user:pass word"),
    "a line feed": frame(b"user:pass\nHost: other"),
    "past ascii": frame("user:pässword".encode()),
}


@pytest.mark.parametrize("name", list(BAD_FRAMES))
def test_a_bad_frame_is_refused_before_any_connection(lab, name):
    acct = Account()
    with lab(acct.replies()) as server:
        proc, record = run(argv(server.port), BAD_FRAMES[name])
        seen = (server.connections, list(server.requests))
    assert proc.returncode == 0
    assert record == {**dict.fromkeys(KEYS), "error": "bad_frame"}
    assert seen == (0, [])
    assert b"lab-canary" not in proc.stdout + proc.stderr


@pytest.mark.parametrize("change, word", [
    ({"proxy": "http://127.0.0.1:3128"}, "proxy_refused"),
    # A proxy is refused whatever else the arguments say, https too.
    ({"proxy": "http://127.0.0.1:3128", "scheme": "https"}, "proxy_refused"),
    ({"scheme": "ftp"}, "bad_argument"),
    ({"kind": "xml"}, "bad_argument"),
    ({"session_kind": "basic"}, "bad_argument"),
    ({"path": "//192.0.2.9/login"}, "bad_argument"),
    ({"path": "/login?next=http://192.0.2.9/"}, "bad_argument"),
    ({"check_path": "http://192.0.2.9/"}, "bad_argument"),
    ({"username_field": "email\r\nX-Other: 1"}, "bad_argument"),
    ({"password_field": "a" * 65}, "bad_argument"),
    ({"session_name": "token=x"}, "bad_argument"),
    ({"host_header": "192.0.2.9"}, "bad_argument"),
    ({"host_header": f"{TARGET}:1"}, "bad_argument"),
    ({"address": "localhost"}, "bad_argument"),
    ({"address": "127.000.0.1"}, "bad_argument"),
    ({"port": "0"}, "bad_argument"),
    ({"port": None}, "bad_argument"),
    ({"check_path": None}, "bad_argument"),
])
def test_https_and_a_proxy_are_refused_before_any_connection(lab, change, word):
    acct = Account()
    with lab(acct.replies()) as server:
        port = server.port
        proc, record = run(argv(port, **change), acct.stdin())
        seen = server.connections
    assert proc.returncode == 0 and seen == 0
    assert record == {**dict.fromkeys(KEYS), "error": word}
    assert leaked(proc, acct.all()) == []


def test_a_flag_given_twice_or_unknown_is_refused_before_any_connection(lab):
    acct = Account()
    with lab(acct.replies()) as server:
        base = argv(server.port)
        for args in (base + ["--path", "/other"], base + ["--follow", "yes"], base + ["--path"], base[:-1]):
            proc, record = run(args, acct.stdin())
            assert proc.returncode == 0 and record["error"] == "bad_argument", args
        assert server.connections == 0


# The live run showed the lab shop's check page reads its session from a cookie named token alone,
# while its sign-in answer gives the session as the JSON field authentication.token, so the tool takes a thirteenth
# flag, --session-send: header sends the session as it always did, by --session-kind, and cookie:<name> sends it as the
# one cookie <name> whatever the session's kind. Failed before: the tool took no such flag and refused it as unknown.
def _check_head(port: int, carry: str) -> bytes:
    return (f"GET {CHECK_PATH} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
            f"{carry}\r\nConnection: close\r\n\r\n").encode()


@pytest.mark.parametrize("kind, send, carry", [
    ("bearer", "cookie:token", "Cookie: token={s}"),
    ("bearer", "header", "Authorization: Bearer {s}"),
    ("cookie", "cookie:sid", "Cookie: sid={s}"),
    ("cookie", "header", "Cookie: token={s}"),
])
def test_the_check_carries_the_session_as_the_send_flag_says(lab, kind, send, carry):
    acct = Account()
    # The lab shop's shape for a bearer session, at authentication.token; the named cookie for a cookie session.
    if kind == "bearer":
        signin = reply(200, (), json.dumps({"authentication": {"token": acct.session, "umail": acct.leak}}).encode())
        name = "authentication.token"
    else:
        signin, name = acct.signed_in(), "token"
    with lab({("POST", SIGNIN_PATH): signin, ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port, session_kind=kind, session_name=name, session_send=send), acct.stdin())
        port, (_, (get, get_body)) = server.port, server.requests
    assert record["error"] is None and record["session_sha256"] == sha(acct.session) and record["check_status"] == 200
    # The one session header the send flag names, and no other: a cookie send carries no Authorization line.
    assert get == _check_head(port, carry.format(s=acct.session)) and get_body == b""
    assert (b"Authorization" in get) is (send == "header" and kind == "bearer")
    assert leaked(proc, acct.all()) == []


@pytest.mark.parametrize("args", [
    lambda base: base[:-2],
    lambda base: base + ["--session-send", "header"],
    lambda base: base[:-2] + ["--session-send=cookie:token"],
    # The rest are values in place of header.
    "cookie:", "cookie:a;b", "cookie:a=b", "cookie:a b", "cookie:a\r\nX: y", "cookie:token\n", "cookie:" + "a" * 65,
    "cookies:token", "Cookie:token", "cookie", "Header", "header:token", "bearer", "", "cookie:token:x",
], ids=["missing", "given twice", "equals form", "cookie with no name", "semicolon", "equals sign", "space", "CRLF",
        "trailing newline", "65 characters", "cookies", "upper case Cookie", "cookie alone", "upper case Header",
        "header with a name", "bearer", "empty", "a second colon"])
def test_a_session_send_out_of_form_is_bad_argument_before_any_connection(lab, args):
    acct = Account()
    with lab(acct.replies()) as server:
        base = argv(server.port)
        assert base[-2:] == ["--session-send", "header"]
        proc, record = run(args(base) if callable(args) else base[:-1] + [args], acct.stdin())
        seen = server.connections
    assert proc.returncode == 0 and seen == 0
    assert record == {**dict.fromkeys(KEYS), "error": "bad_argument"}
    assert leaked(proc, acct.all()) == []


def test_a_cookie_send_full_matches_the_session_as_a_cookie_value_before_the_check(lab):
    # A bearer session is held to RFC 6750's b64token, a subset of RFC 6265's cookie-octet, so no bearer session can
    # pass its own match and fail the cookie one, and that check cannot be shown on its own through the bearer path.
    # It is shown here through the cookie path, where a cookie session is held to the same match as it is taken: a
    # session that is no cookie-octet run, a comma in it, is bad_session with no connection for the check, with the send
    # flag at cookie as at header.
    acct = Account()
    for send in ("cookie:sid", "header"):
        signin = reply(200, (("Set-Cookie", f"token={acct.session},{acct.leak}; Path=/"),), b"{}")
        with lab({("POST", SIGNIN_PATH): signin, ("GET", CHECK_PATH): acct.checked()}) as server:
            proc, record = run(argv(server.port, session_send=send), acct.stdin())
            methods = [head.split(b" ", 1)[0] for head, _ in server.requests]
        assert record == {**dict.fromkeys(KEYS), "signin_status": 200, "error": "bad_session"}, send
        assert methods == [b"POST"] and leaked(proc, acct.all()) == []


# The tool exits 0 whenever it printed its one line, so the run loop classes the word by the line and
# never by an exit code. Each run below ends in its word against a closed loopback port: Knight's own words before any
# connection, and refused, a word the target caused, at the connection. The tests that run them failed before the
# commit that made the exit 0: the tool exited 2 for bad_argument, https_refused, proxy_refused and bad_frame, and 1
# for fault. tests/test_run_signin.py feeds these runs' output and exit code to the run loop.
WORD_RUNS = {
    "bad_argument": ({"session_name": "token;x"}, None),
    "proxy_refused": ({"proxy": "http://127.0.0.1:3128"}, None),
    "bad_frame": ({}, frame(b"no-colon-in-this-frame")),
    "fault": ({}, None),
    "refused": ({}, None),
}


def word_run(word: str, home: Path) -> subprocess.CompletedProcess:
    """A run of the real tool that ends in `word` of WORD_RUNS, with `home` as the child's Knight home."""
    change, stdin = WORD_RUNS[word]
    args, env = [sys.executable, "-B", str(SCRIPT), *argv(_closed_port(), **change)], childenv.child_env(home)
    if word != "fault":
        return subprocess.run(args, input=stdin or Account().stdin(), capture_output=True, timeout=90, check=False, env=env)
    # Standard input open for writing alone: the tool's first read of its frame fails with an error no word of its own
    # names, so the run ends in fault with the tool unedited.
    read_end, write_end = os.pipe()
    try:
        return subprocess.run(args, stdin=write_end, capture_output=True, timeout=90, check=False, env=env)
    finally:
        os.close(read_end)
        os.close(write_end)


@pytest.mark.parametrize("word", list(WORD_RUNS))
def test_the_tool_exits_0_with_its_one_line_whatever_the_word(word):
    proc = word_run(word, HOME[-1])
    assert proc.stderr == b"" and proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1, proc.stderr[:300]
    # The nonce is made before the arguments are read, so a bad_argument line and a fault line carry it too.
    nonce = json.loads(proc.stdout).get("nonce")
    assert isinstance(nonce, str) and NONCE.fullmatch(nonce), proc.stdout[:300]
    assert parse.signin_v1(proc.stdout) == [{**dict.fromkeys(KEYS), "error": word, "nonce": nonce}]
    assert proc.returncode == 0


@pytest.mark.parametrize("kind", ["json", "form"])
def test_the_tool_sends_only_to_the_address_it_was_given(lab, kind):
    acct = Account()
    # A password with each byte that JSON or a form must escape.
    password = acct.password + '"\\&=+%/:?#'
    with lab(acct.replies()) as server:
        port = server.port
        proc, record = run(argv(port, kind=kind), frame(f"{acct.user}:{password}".encode()))
        requests, connections = list(server.requests), server.connections
    assert record["error"] is None and proc.returncode == 0
    assert connections == 2 and len(requests) == 2
    (post, body), (get, get_body) = requests
    if kind == "json":
        expected = json.dumps({"email": acct.user, "password": password}, separators=(",", ":")).encode()
        assert json.loads(body) == {"email": acct.user, "password": password}
        ctype = "application/json"
    else:
        expected = f"email={quote(acct.user, safe='')}&password={quote(password, safe='')}".encode()
        ctype = "application/x-www-form-urlencoded"
    assert body == expected
    assert post == (f"POST {SIGNIN_PATH} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
                    f"Content-Type: {ctype}\r\nContent-Length: {len(expected)}\r\nConnection: close\r\n\r\n").encode()
    assert get == (f"GET {CHECK_PATH} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
                   f"Cookie: token={acct.session}\r\nConnection: close\r\n\r\n").encode()
    assert get_body == b""
    assert leaked(proc, [*acct.all(), password]) == []


# --- the sign-in's own image --------------------------------------------------------------------------
# The client that carries a credential trusts the pinned bundle alone, so it shares no image with the replay client,
# which trusts each call's own authority through the egress proxy. Each test below failed before the move: the mode
# lived in replay/replay.py and signin/ did not exist.

# The rules the sign-in keeps as copies of the replay tool's: the tool runs in its own image and imports nothing of
# Knight's, so each is held here to replay.py's by its syntax tree.
SHARED = ("USER_AGENT", "DEADLINE_SECONDS", "SOCKET_SECONDS", "NAME", "HOST_HEADER", "gate_spelling")


def _top_level(path: Path) -> dict[str, str]:
    """Each name a module binds at its top level, by assignment, function or class, and its syntax tree dumped."""
    out: dict[str, str] = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            out.update({t.id: ast.dump(node.value) for t in node.targets if isinstance(t, ast.Name)})
        elif isinstance(node, ast.FunctionDef | ast.ClassDef):
            out[node.name] = ast.dump(node)
    return out


def test_the_sign_in_lives_in_signin_alone_and_nothing_of_it_is_left_in_replay(lab):
    mine, replays = _top_level(SCRIPT), _top_level(REPLAY)
    # tls_context is a name of both and two functions: the replay tool's trusts the --trust file the proxy route hands
    # it, and the sign-in's the image's bundle alone.
    assert set(mine) & set(replays) == {*SHARED, "main", "tls_context"}
    assert mine["tls_context"] != replays["tls_context"] and "BUNDLE" in mine["tls_context"]
    for name in SHARED:
        assert mine[name] == replays[name], name
    text = REPLAY.read_text(encoding="utf-8").lower()
    assert all(word not in text for word in ("signin", "sign-in", "sign in")), "the replay tool names the sign-in"
    # Each tool refuses the other's arguments before any connection: replay.py has no --signin, and the sign-in takes
    # none of the request mode's flags.
    acct = Account()
    with lab(acct.replies()) as server:
        port = server.port
        replay = subprocess.run([sys.executable, "-B", str(REPLAY), *argv(port)], input=acct.stdin(), capture_output=True,
                                timeout=60, check=False, env=childenv.child_env(HOME[-1]))
        request = ["--signin", "--address", "127.0.0.1", "--host-header", f"{TARGET}:{port}", "--target", TARGET,
                   "--scheme", "http", "--port", str(port), "--method", "GET", "--path", "/x", "--sends", "1"]
        proc, record = run(request, acct.stdin())
        seen = server.connections
    assert replay.returncode == 2 and replay.stdout == b"" and seen == 0
    assert proc.returncode == 0 and record == {**dict.fromkeys(KEYS), "error": "bad_argument"}
    assert leaked(replay, acct.all()) == [] and leaked(proc, acct.all()) == []


@pytest.mark.parametrize("extra", [["--trust", "/etc/ssl/certs/ca-certificates.crt"], ["--trust=/opt/knight/cacert.pem"],
                                   ["--cafile", "/etc/ssl/certs/ca-certificates.crt"], ["--capath", "/etc/ssl/certs"]])
def test_the_sign_in_takes_no_trust_flag_and_no_other_authority_than_its_bundle(lab, extra):
    # No argument names another authority, the profile hands none, and the image sets no
    # setting that would; scripts/check_repo.py check_tool_trust holds the source to the bundle it builds with.
    acct = Account()
    with lab(acct.replies()) as server:
        proc, record = run(argv(server.port) + extra, acct.stdin())
        seen = server.connections
    assert proc.returncode == 0 and seen == 0 and record == {**dict.fromkeys(KEYS), "error": "bad_argument"}
    words = yaml.safe_load((ROOT / "profiles" / "web" / "signin.account.yaml").read_text(encoding="utf-8"))
    assert words["build"] == "signin" and words["binary"] == "/opt/knight/signin.py"
    assert all(not str(w).startswith(("--trust", "{proxy")) for each in words["argv_by_profile"].values() for w in each)
    lines = [line for line in (ROOT / "signin" / "Dockerfile").read_text(encoding="utf-8").splitlines()
             if line and not line.startswith((" ", "#"))]
    assert [line for line in lines if line.startswith(("ENV", "ARG", "COPY", "ADD", "ENTRYPOINT", "CMD"))] == [
        "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp", "COPY cacert.pem /opt/knight/cacert.pem",
        "COPY --chmod=0555 signin.py /opt/knight/", 'ENTRYPOINT ["/opt/knight/signin.py"]']


# --- the parser, parse.signin_v1 -------------------------------------------------------------------------------------

H1, H2 = sha("one"), sha("two")
N1 = sha("nonce")  # 64 lower-case hexadecimal characters, the nonce's form
KEPT = [{**row, "nonce": N1} for row in [
    {"signin_status": 200, "check_status": 200, "session_sha256": H1, "check_body_sha256": H2, "check_body_bytes": 42,
     "error": None},
    {"signin_status": 200, "check_status": 401, "session_sha256": H1, "check_body_sha256": H2, "check_body_bytes": 0,
     "error": "check_refused"},
    {"signin_status": 401, "check_status": None, "session_sha256": None, "check_body_sha256": None,
     "check_body_bytes": None, "error": "no_session"},
    {"signin_status": 302, "check_status": None, "session_sha256": None, "check_body_sha256": None,
     "check_body_bytes": None, "error": "redirect"},
    {"signin_status": 200, "check_status": 302, "session_sha256": H1, "check_body_sha256": H2, "check_body_bytes": 0,
     "error": "redirect"},
    {"signin_status": 200, "check_status": None, "session_sha256": H1, "check_body_sha256": None,
     "check_body_bytes": None, "error": "timeout"},
    {"signin_status": 200, "check_status": 200, "session_sha256": H1, "check_body_sha256": None,
     "check_body_bytes": None, "error": "reply_too_large"},
    {"signin_status": None, "check_status": None, "session_sha256": None, "check_body_sha256": None,
     "check_body_bytes": None, "error": "bad_frame"},
    {"signin_status": None, "check_status": None, "session_sha256": None, "check_body_sha256": None,
     "check_body_bytes": None, "error": "refused"},
]]


def line(record: object) -> bytes:
    return json.dumps(record, separators=(",", ":")).encode() + b"\n"


@pytest.mark.parametrize("record", KEPT)
def test_signin_v1_keeps_exactly_the_seven_fields(record):
    got = parse.signin_v1(line(record))
    assert got == [record] and list(got[0]) == LINE_KEYS
    assert parse.SIGNIN_KEYS == tuple(LINE_KEYS)
    assert {"no_session", "redirect", "second_cookie", "reply_too_large", "timeout", "refused", "bad_frame",
            "tls_failed", "check_refused"} <= set(parse.SIGNIN_ERRORS)


GOOD = KEPT[0]
SECRET = "lab-canary-00112233445566ff"
REFUSED = {
    "an extra field": {**GOOD, "session": SECRET},
    "a field missing": {k: v for k, v in GOOD.items() if k != "error"},
    "the fields out of order": dict(reversed(list(GOOD.items()))),
    "an upper-case hash": {**GOOD, "session_sha256": H1.upper()},
    "a short hash": {**GOOD, "session_sha256": H1[:63]},
    "a hash that is the session": {**GOOD, "session_sha256": SECRET},
    "a hash of the body as text": {**GOOD, "check_body_sha256": SECRET + "x" * (64 - len(SECRET))},
    "a word outside the list": {**GOOD, "error": SECRET},
    "a word in another case": {**GOOD, "error": "No_Session"},
    "a status below 100": {**GOOD, "signin_status": 99},
    "a status above 599": {**GOOD, "check_status": 600},
    "a status as text": {**GOOD, "signin_status": "200"},
    "a status as a float": {**GOOD, "signin_status": 200.0},
    "a status as true": {**GOOD, "check_status": True},
    "negative bytes": {**GOOD, "check_body_bytes": -1},
    "bytes past the cap": {**GOOD, "check_body_bytes": 1024 * 1024 + 1},
    "a body hash with no byte count": {**GOOD, "check_body_bytes": None},
    "a check with no session": {**GOOD, "session_sha256": None},
    "a session from a refused sign-in": {**GOOD, "signin_status": 401},
    "no error and no check": {**KEPT[5], "error": None},
    "a refusal before any connection with a status": {**KEPT[7], "signin_status": 200},
    "no session with a session": {**KEPT[2], "session_sha256": H1, "signin_status": 200},
    # Finding 2: no error only with a 2xx check, and check_refused only with a check outside 2xx and 3xx.
    "no error with a refused check": {**KEPT[1], "error": None},
    "check_refused with a 2xx check": {**GOOD, "error": "check_refused"},
    "check_refused with a 3xx check": {**KEPT[4], "error": "check_refused"},
    "check_refused with no check": {**KEPT[5], "error": "check_refused"},
    "a list": [GOOD],
    "a nested record": {**GOOD, "error": {"word": "timeout"}},
    # The nonce is required, last, and 64 lower-case hexadecimal characters. Failed before: the parser
    # held the line to the six keys and refused any nonce, so the cases above with one were refused for that alone.
    "no nonce": {k: v for k, v in GOOD.items() if k != "nonce"},
    "a 63-character nonce": {**GOOD, "nonce": N1[:63]},
    "a 65-character nonce": {**GOOD, "nonce": N1 + "0"},
    "an upper-case nonce": {**GOOD, "nonce": N1.upper()},
    "a nonce that is not hexadecimal": {**GOOD, "nonce": SECRET + "z" * (64 - len(SECRET))},
    "a null nonce": {**GOOD, "nonce": None},
    "a nonce as a number": {**GOOD, "nonce": 7},
    "the nonce out of its place": {"nonce": N1, **{k: v for k, v in GOOD.items() if k != "nonce"}},
}


@pytest.mark.parametrize("name", list(REFUSED))
def test_signin_v1_refuses_anything_but_the_seven_fields_in_their_ranges(name):
    with pytest.raises(parse.ParseError) as caught:
        parse.signin_v1(line(REFUSED[name]))
    # A refusal names a key, never a value.
    assert SECRET not in str(caught.value) and H1.upper() not in str(caught.value) and N1.upper() not in str(caught.value)


@pytest.mark.parametrize("data", [
    line(GOOD)[:-1],
    b" " + line(GOOD),
    line(GOOD) + line(GOOD),
    line(GOOD).replace(b"\n", b"\r\n"),
    b"\xef\xbb\xbf" + line(GOOD),
    line(GOOD).replace(b'"error":null', b'"error":null,"error":null'),
    line(GOOD).replace(b"\n", b"\x00\n"),
    b"",
    b"\n",
    b"null\n",
])
def test_signin_v1_refuses_an_output_that_is_not_one_line_of_one_object(data):
    with pytest.raises(parse.ParseError):
        parse.signin_v1(data)


# --- https with the pinned bundle --------------------------------------------------
# The tool sends an account's password over https only after the target's certificate checks against the bundle its
# image ships (BUNDLE, /opt/knight/cacert.pem) for the name in the Host header, the one the gate approved. A
# certificate the bundle does not hold, one for another name or one out of date ends the run tls_failed before a byte
# of the request is written, and no option, flag or setting turns the check off. A test authority stands in for the
# image's bundle, the tool loaded in this process with BUNDLE pointed at it. Each test below failed before: the tool
# refused --scheme https as https_refused, and had no BUNDLE.

@pytest.fixture
def tool():
    """signin.py, fresh for each test. No __pycache__ lands in the build folder: the image hash would leave it out,
    so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("signin_tool", SCRIPT)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    assert not (SCRIPT.parent / "__pycache__").exists()
    return mod


@pytest.fixture
def authority(tmp_path):
    from tlsstandin import Authority
    (tmp_path / "authority").mkdir()
    return Authority(tmp_path / "authority")


def in_process(mod, capsys, monkeypatch, args: list[str], stdin: bytes) -> dict:
    """One run of the tool in this process: exit 0, one line of the seven keys that signin_v1 keeps, nothing on
    standard error, and no canary of the account in what it printed. The record returned is the six keys before the
    nonce."""
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(stdin))))
    code = mod.main(args)
    out, err = capsys.readouterr()
    assert code == 0 and err == "" and out.count("\n") == 1, (out, err)
    line = json.loads(out)
    assert list(line) == LINE_KEYS and parse.signin_v1(out.encode()) == [line]
    return {key: line[key] for key in KEYS}


def answers(acct: Account):
    replies = acct.replies()

    def answer(message, raw: bytes) -> bytes | None:
        words = raw.split(b" ", 2)
        return replies.get((words[0].decode(), words[1].decode())) if len(words) == 3 else None
    return answer


def test_https_signs_in_once_the_certificate_checks_against_the_bundle_for_the_approved_name(
        tool, authority, capsys, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(TARGET)
    sni: list[str | None] = []
    context.sni_callback = lambda sock, name, ctx: sni.append(name)
    acct = Account()
    s = TLSStandIn(context, answers(acct))
    try:
        record = in_process(tool, capsys, monkeypatch, argv(s.port, scheme="https"), acct.stdin())
    finally:
        s.close()
    assert record["signin_status"] == 200 and record["check_status"] == 200 and record["error"] is None
    assert record["session_sha256"] == sha(acct.session)
    assert s.handshakes == 2 and sni == [TARGET, TARGET] and s.versions[0] in ("TLSv1.2", "TLSv1.3")
    assert [r.split(b"\r\n", 1)[0] for r in s.requests] == [f"POST {SIGNIN_PATH} HTTP/1.1".encode(),
                                                            f"GET {CHECK_PATH} HTTP/1.1".encode()]
    assert all(f"\r\nHost: {TARGET}:{s.port}\r\n".encode() in r for r in s.requests)


@pytest.mark.parametrize("case", ["another authority", "another name", "out of date", "the pinned bundle"])
def test_https_with_a_certificate_the_bundle_does_not_hold_ends_tls_failed_and_sends_no_credential(
        tool, authority, tmp_path, capsys, monkeypatch, case):
    from tlsstandin import Authority, TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    if case == "another authority":
        (tmp_path / "other").mkdir()
        context, _ = Authority(tmp_path / "other", label="Another authority").leaf(TARGET)
    elif case == "another name":
        context, _ = authority.leaf("other.knight-lab.test")
    elif case == "out of date":
        context, _ = authority.leaf(TARGET, expired=True)
    else:
        # The image's own bundle, which does not hold the test authority, while the two settings a default store
        # reads name it: the tool reads neither.
        monkeypatch.setattr(tool, "BUNDLE", str(ROOT / "config" / "authorization" / "cacert.pem"))
        monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
        monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
        context, _ = authority.leaf(TARGET)
    acct = Account()
    s = TLSStandIn(context, answers(acct))
    try:
        record = in_process(tool, capsys, monkeypatch, argv(s.port, scheme="https"), acct.stdin())
    finally:
        s.close()
    assert record == {**dict.fromkeys(KEYS), "error": "tls_failed"}
    assert s.requests == [] and s.handshakes == 0


def test_the_tool_builds_its_https_context_from_the_bundle_alone_with_the_checks_on(tool, authority, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context = tool.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert len(context.get_ca_certs()) == 1
    assert tool.BUNDLE == str(authority.bundle) and tool_bundle_literal() == "/opt/knight/cacert.pem"


def tool_bundle_literal() -> str:
    (value,) = [n.value.value for n in ast.parse(SCRIPT.read_text(encoding="utf-8")).body if isinstance(n, ast.Assign)
                and [getattr(t, "id", None) for t in n.targets] == ["BUNDLE"] and isinstance(n.value, ast.Constant)]
    return value
