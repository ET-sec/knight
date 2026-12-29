"""The sign-in tool (containers/signin/signin.py --signin, its own image) and its output parser, parse.signin_v1.

The tool runs here as a process with this interpreter against a small HTTP server each test
starts on loopback, as it runs inside its image, so no test needs Docker. The server keeps the raw bytes of every
request, so a test sees exactly what went on the wire. Every user name, password and session is a canary of the form
lab-canary- and 16 random hexadecimal digits, and no canary may reach the tool's standard output or standard error,
raw, percent-encoded or in base64. Each test below failed before the fix: replay.py, where the mode then lived,
had no sign-in mode and knight.parse had no signin_v1. The tests of that change (the move to containers/signin/) say so each.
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
import threading
import time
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
SCRIPT = ROOT / "containers/signin" / "signin.py"
REPLAY = ROOT / "containers/replay" / "replay.py"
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
    """A loopback HTTP server that keeps every request's head and body and answers by method and path.

    A GET of CHECK_PATH with no session header is the sign-in's control: it is kept in `strangers` and
    not in `requests` or `connections`, and answered 401, or with `stranger` when that is given. With `counted` it is
    answered and kept as every other request, for the swap and seed modes, whose own checks ask it."""

    def __init__(self, replies: dict[tuple[str, str], bytes], stranger: bytes | None = None, counted: bool = False) -> None:
        self.replies = replies
        self.stranger = reply(401, (), b"", "Unauthorized") if stranger is None else stranger
        self.strangers: list[bytes] = []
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
                words = head.split(b" ")
                key = (words[0].decode(), words[1].decode()) if len(words) >= 3 else ("", "")
                if not counted and key == ("GET", CHECK_PATH) and b"\r\nCookie: " not in head and b"\r\nAuthorization: " not in head:
                    outer.connections -= 1
                    outer.strangers.append(head)
                    self.wfile.write(outer.stranger)
                    return
                outer.requests.append((head, body))
                try:
                    answer = outer.replies.get(key, reply(404, body=b"no such path", reason="Not Found"))
                    # A reply may be a function of the request's head and body, so two accounts can get two sessions.
                    self.wfile.write(answer(head, body) if callable(answer) else answer)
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
                   {}, None, "login_refused"),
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
    ("cookie", lambda a: reply(404, (("Set-Cookie", f"token={a.session}"),), b"{}", "Not Found")),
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
    assert record["signin_status"] in (200, 404)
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


# The tool once took any three digit status, 100 to 999,
# and both parsers take 100 to 599, so one reply of `HTTP/1.1 600 x` made the whole line a parser refusal. A status past
# 599 is the tool's bad_reply now, in both modes, and the line parses (run and run_swap parse it). Failed before: the
# parser refused the line.
def test_a_status_past_599_is_bad_reply_in_both_modes_and_its_line_parses(lab):
    acct = Account()
    odd = _raw("HTTP/1.1 600 x\nContent-Length: 2\nConnection: close\n", b"ok")
    with lab({("POST", SIGNIN_PATH): odd, ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port), acct.stdin())
    assert record == {**dict.fromkeys(KEYS), "error": "bad_reply"} and leaked(proc, acct.all()) == []
    owner, actor = Account(), Account()
    for status in (600, 999):
        late = _raw(f"HTTP/1.1 {status} x\nContent-Length: 2\nConnection: close\n", b"ok")
        with lab(two_accounts(owner, actor, object_reply=late)) as server:
            proc, line = run_swap(swap_argv(server.port), owner.stdin() + actor.stdin())
        assert line["error"] == "bad_reply" and line["rounds"] == [], status
        assert line["owner_signin_status"] == line["actor_signin_status"] == 200
    # The control: 599, the last status of the classes, is read as it is.
    last = _raw("HTTP/1.1 599 x\nContent-Length: 2\nConnection: close\n", b"ok")
    with lab(two_accounts(owner, actor, object_reply=last)) as server:
        _, line = run_swap(swap_argv(server.port), owner.stdin() + actor.stdin())
    assert line["error"] is None and {one["owner"]["status"] for one in line["rounds"]} == {599}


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
# lived in containers/replay/replay.py and containers/signin/ did not exist.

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
    lines = [line for line in (ROOT / "containers/signin" / "Dockerfile").read_text(encoding="utf-8").splitlines()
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
    """signin.py, fresh for each test, with `harden` replaced: it cannot be undone, and the process here is pytest's own."""
    mod = load_tool()
    mod.harden = lambda: None
    return mod


def load_tool():
    """signin.py as it is written. No __pycache__ lands in the build folder: the image hash would leave it out, so a
    build refuses it."""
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


# The kernel pipes a dump to a collector whatever the core
# limit says, so each mode turns off its dumpable flag before it reads an argument or a byte of a password, as the key
# broker does. Each test below failed before: the tool had no harden.
@pytest.mark.parametrize("mode", ["--signin", "--swap", "--seed", "--upgrade"])
def test_a_mode_that_cannot_turn_off_its_dumps_ends_in_fault_with_nothing_read(tool, capsys, monkeypatch, mode):
    def fail() -> None:
        raise OSError("prctl failed")
    monkeypatch.setattr(tool, "harden", fail)
    reads: list[str] = []

    class Unread:
        def __getattr__(self, name: str) -> object:
            reads.append(name)
            raise AttributeError(name)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=Unread())))
    # No flag after the mode, which ends as bad_argument once the arguments are read: fault shows they were not.
    assert tool.main([mode]) == 0
    line = json.loads(capsys.readouterr().out)
    nonce = line.pop("nonce")
    assert NONCE.fullmatch(nonce) and line.pop("error") == "fault" and set(line.values()) == {None} and reads == []


def test_harden_turns_off_the_core_limit_then_the_dumpable_flag_and_raises_when_it_cannot(monkeypatch):
    mod = load_tool()
    seen: list[tuple] = []

    class Libc:
        answer = 0

        def prctl(self, *args: int) -> int:
            seen.append(("prctl", *args))
            return self.answer
    monkeypatch.setattr(mod, "sys", types.SimpleNamespace(platform="linux"))
    monkeypatch.setattr(mod, "resource", types.SimpleNamespace(RLIMIT_CORE="core", setrlimit=lambda *args: seen.append(("rlimit", *args))))
    monkeypatch.setattr(mod, "ctypes", types.SimpleNamespace(CDLL=lambda name, use_errno=False: Libc()))
    mod.harden()
    assert seen == [("rlimit", "core", (0, 0)), ("prctl", 4, 0, 0, 0, 0)]
    # A call that fails, and a C library without one, each raise, which a mode prints as fault.
    monkeypatch.setattr(Libc, "answer", -1)
    with pytest.raises(OSError, match="PR_SET_DUMPABLE"):
        mod.harden()
    monkeypatch.setattr(mod, "ctypes", types.SimpleNamespace(CDLL=lambda name, use_errno=False: object()))
    with pytest.raises(OSError, match="PR_SET_DUMPABLE"):
        mod.harden()
    # Off Linux, where no image runs and only these tests start the tool, the limit alone is set.
    seen.clear()
    monkeypatch.setattr(mod, "sys", types.SimpleNamespace(platform="darwin"))
    mod.harden()
    assert seen == [("rlimit", "core", (0, 0))]


@pytest.mark.skipif(sys.platform != "linux", reason="prctl is Linux's, as the image is")
def test_harden_leaves_its_own_process_with_no_core_dump_and_not_dumpable(tmp_path):
    # In a child, since harden cannot be undone here.
    child = ("import ctypes, importlib.util, resource, sys\n"
             "spec = importlib.util.spec_from_file_location('signin_tool', sys.argv[1])\n"
             "mod = importlib.util.module_from_spec(spec)\n"
             "spec.loader.exec_module(mod)\n"
             "mod.harden()\n"
             "print(resource.getrlimit(resource.RLIMIT_CORE), ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n")  # 3 is PR_GET_DUMPABLE
    done = subprocess.run([sys.executable, "-B", "-c", child, str(SCRIPT)], env=childenv.child_env(tmp_path / "home"),
                          capture_output=True, text=True, timeout=60, check=False)
    assert (done.returncode, done.stdout) == (0, "(0, 0) 0\n"), done.stderr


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
        if raw.startswith(f"GET {CHECK_PATH} ".encode()) and b"\r\nCookie: " not in raw and b"\r\nAuthorization: " not in raw:
            return reply(401, (), b"", "Unauthorized")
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
    assert s.handshakes == 3 and sni == [TARGET] * 3 and s.versions[0] in ("TLSv1.2", "TLSv1.3")
    assert [r.split(b"\r\n", 1)[0] for r in s.requests] == [f"POST {SIGNIN_PATH} HTTP/1.1".encode(),
                                                            f"GET {CHECK_PATH} HTTP/1.1".encode(),
                                                            f"GET {CHECK_PATH} HTTP/1.1".encode()]
    assert [acct.session.encode() in r for r in s.requests] == [False, True, False]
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


# --- The swap mode ------------------------------------------------------------------------------
# One run signs in as two test accounts of one sign-in step, the owner's frame first, then reads one object three
# times in turn as the owner, as the actor and with no session, and prints one line of statuses, hashes, lengths and
# whether each body holds the call's marker. Each test below failed before: the tool had no --swap mode.

SWAP_LINE_KEYS = ["owner_signin_status", "actor_signin_status", "checks", "rounds", "error", "nonce"]
SEND_KEYS = ["status", "body_sha256", "body_bytes", "marker_seen"]
OBJECT = "/api/notes/1"
MARKER = "knight-lab-note-of-owner"
# A check of both sessions and of a request with none, sent before the reads and after them.
SHOWN = {"owner": 200, "actor": 200, "none": 401}


def unchecked(server) -> list[tuple[bytes, bytes]]:
    """The requests the server saw but those for the check path, which tests of their own hold."""
    return [r for r in server.requests if r[0].split(b" ", 2)[1] != CHECK_PATH.encode()]


def checks(server) -> list[bytes]:
    """The heads of the requests for the check path, in the order the server saw them."""
    return [r[0] for r in server.requests if r[0].split(b" ", 2)[1] == CHECK_PATH.encode()]


def signed_in_only(*accounts):
    """A check page that only a session of `accounts` gets, as an application's own account page is."""
    def page(head: bytes, body: bytes) -> bytes:
        known = any(f"token={one.session}".encode() in head for one in accounts)
        return reply(200, (), b'{"user": "someone"}') if known else reply(401, (), b'{"error": "sign in"}')
    return page


def swap_argv(port: int, /, **change: str | None) -> list[str]:
    """The swap mode's arguments: the sign-in step's flags, then the object's method and path and
    the marker; `change` replaces or drops a value, a key's underscores standing for the flag's dashes."""
    flags = {
        "address": "127.0.0.1", "host_header": f"{TARGET}:{port}", "target": TARGET, "scheme": "http", "port": str(port),
        "kind": "json", "path": SIGNIN_PATH, "username_field": "email", "password_field": "password",
        "session_kind": "cookie", "session_name": "token", "check_path": CHECK_PATH, "session_send": "header",
        "request_method": "GET", "request_path": OBJECT, "marker": MARKER,
    }
    flags.update(change)
    out = ["--swap"]
    for name, value in flags.items():
        if value is not None:
            out += [f"--{name.replace('_', '-')}", value]
    return out


def run_swap(args: list[str], stdin: bytes) -> tuple[subprocess.CompletedProcess, dict]:
    """The tool's swap run: exit 0, exactly one JSON line of SWAP_LINE_KEYS in order, the nonce last and of its form,
    each round's three sends of SEND_KEYS, and nothing on standard error. Returns the line without its nonce."""
    proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=stdin, capture_output=True,
                          timeout=120, check=False, env=childenv.child_env(HOME[-1]))
    assert proc.returncode == 0 and proc.stderr == b"", proc.stderr[:300]
    assert proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1, proc.stdout[:300]
    line = json.loads(proc.stdout)
    assert list(line) == SWAP_LINE_KEYS and NONCE.fullmatch(line["nonce"])
    assert line["rounds"] is None or (isinstance(line["rounds"], list) and len(line["rounds"]) <= 3)
    for one in line["rounds"] or []:
        assert list(one) == ["owner", "actor", "none"] and all(list(one[who]) == SEND_KEYS for who in one)
    # Commit 3: the line parses as swap_v1, and the record is the line itself.
    assert parse.swap_v1(proc.stdout) == [line]
    return proc, {key: line[key] for key in SWAP_LINE_KEYS[:-1]}


def two_accounts(owner: Account, actor: Account, object_reply=None) -> dict:
    """The stand-in's replies: each account's sign-in by the user name its body names, and the object."""
    def signin(head: bytes, body: bytes) -> bytes:
        return (owner if owner.user.encode() in body else actor).signed_in()
    obj = object_reply or reply(200, (), json.dumps({"text": MARKER, "owner": "owner"}).encode())
    return {("POST", SIGNIN_PATH): signin, ("GET", CHECK_PATH): signed_in_only(owner, actor), ("GET", OBJECT): obj, ("HEAD", OBJECT): obj}


def test_a_swap_signs_in_as_the_owner_then_the_actor_and_reads_the_object_three_rounds_each_with_its_own_session(lab):
    owner, actor = Account(), Account()
    body = json.dumps({"text": MARKER, "owner": "owner"}).encode()
    with lab(two_accounts(owner, actor)) as server:
        port = server.port
        proc, line = run_swap(swap_argv(port), owner.stdin() + actor.stdin())
        requests = unchecked(server)
    seen = {"status": 200, "body_sha256": sha(body), "body_bytes": len(body), "marker_seen": True}
    assert line == {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [SHOWN] * 2, "error": None,
                    "rounds": [{"owner": seen, "actor": seen, "none": seen}] * 3}
    # The two sign-ins, the owner's first, then nine reads: owner, actor, none, three times. Each read carries its own
    # session and nothing else of the account, and the read with no session carries no Cookie and no Authorization.
    assert [r[0].split(b" ", 2)[:2] for r in requests] == [[b"POST", SIGNIN_PATH.encode()]] * 2 + [[b"GET", OBJECT.encode()]] * 9
    assert owner.user.encode() in requests[0][1] and actor.user.encode() in requests[1][1]
    head = f"GET {OBJECT} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
    for n in range(3):
        reads = requests[2 + 3 * n:5 + 3 * n]
        assert reads[0] == ((head + f"Cookie: token={owner.session}\r\nConnection: close\r\n\r\n").encode(), b"")
        assert reads[1] == ((head + f"Cookie: token={actor.session}\r\nConnection: close\r\n\r\n").encode(), b"")
        assert reads[2] == ((head + "Connection: close\r\n\r\n").encode(), b"")
    assert leaked(proc, [*owner.all(), *actor.all()]) == []


@pytest.mark.parametrize("marker, body, seen", [
    (MARKER, json.dumps({"text": "a page for anyone"}).encode(), False),
    (None, json.dumps({"text": MARKER}).encode(), None),
])
def test_a_swap_says_whether_each_body_holds_the_marker_and_null_when_the_call_gives_none(lab, marker, body, seen):
    owner, actor = Account(), Account()
    with lab(two_accounts(owner, actor, reply(200, (), body))) as server:
        _, line = run_swap(swap_argv(server.port, marker=marker), owner.stdin() + actor.stdin())
    assert line["error"] is None and len(line["rounds"]) == 3
    assert {one[who]["marker_seen"] for one in line["rounds"] for who in one} == {seen}


def test_a_swap_reads_with_head_and_follows_no_redirect(lab):
    owner, actor = Account(), Account()
    moved = reply(302, (("Location", "http://elsewhere.knight-lab.test/"),), b"")
    with lab(two_accounts(owner, actor, moved)) as server:
        _, line = run_swap(swap_argv(server.port), owner.stdin() + actor.stdin())
        count = len(unchecked(server))
    assert count == 11 and line["error"] is None
    assert {one[who]["status"] for one in line["rounds"] for who in one} == {302}
    # A HEAD's reply names a length and sends no body: it is read as empty, never waited for.
    head_reply = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n"
    with lab(two_accounts(owner, actor, head_reply)) as server:
        _, line = run_swap(swap_argv(server.port, request_method="HEAD", marker=None), owner.stdin() + actor.stdin())
        heads = [r[0].split(b" ", 1)[0] for r in unchecked(server)[2:]]
    assert line["error"] is None and heads == [b"HEAD"] * 9
    assert {(one[who]["status"], one[who]["body_bytes"]) for one in line["rounds"] for who in one} == {(200, 0)}


@pytest.mark.parametrize("change, word", [
    ({"request_method": "POST"}, "bad_argument"),
    ({"request_method": "DELETE"}, "bad_argument"),
    ({"request_path": "api/notes/1"}, "bad_argument"),
    ({"request_path": "//elsewhere.knight-lab.test/x"}, "bad_argument"),
    ({"request_path": "/api/notes/1#x"}, "bad_argument"),
    ({"request_path": "/api\\notes"}, "bad_argument"),
    ({"request_path": "/api/notes 1"}, "bad_argument"),
    ({"request_path": "/" + "a" * 1024}, "bad_argument"),
    ({"request_path": None}, "bad_argument"),
    ({"marker": "http://elsewhere"}, "bad_argument"),
    ({"marker": "elsewhere.knight-lab.test"}, "bad_argument"),
    ({"marker": "/api/notes"}, "bad_argument"),
    ({"marker": "short"}, "bad_argument"),
    ({"marker": "m" * 65}, "bad_argument"),
    ({"check_path": None}, "bad_argument"),
    ({"check_path": "//elsewhere.knight-lab.test/x"}, "bad_argument"),
    ({"port": "0"}, "bad_argument"),
    ({"proxy": "http://127.0.0.1:3128"}, "proxy_refused"),
])
def test_a_swap_out_of_form_is_refused_before_any_connection(lab, change, word):
    owner, actor = Account(), Account()
    with lab(two_accounts(owner, actor)) as server:
        proc, line = run_swap(swap_argv(server.port, **change), owner.stdin() + actor.stdin())
        seen = server.connections
    assert seen == 0 and line == {**dict.fromkeys(SWAP_LINE_KEYS[:-1]), "error": word}
    assert leaked(proc, [*owner.all(), *actor.all()]) == []


def test_a_swap_needs_exactly_two_frames_before_any_connection(lab):
    owner, actor = Account(), Account()
    with lab(two_accounts(owner, actor)) as server:
        for stdin in (owner.stdin(), owner.stdin() + actor.stdin() + b"x", owner.stdin() + actor.stdin() + owner.stdin(),
                      owner.stdin() + frame(b"no-colon")):
            proc, line = run_swap(swap_argv(server.port), stdin)
            assert line["error"] == "bad_frame" and line["rounds"] is None
            assert leaked(proc, [*owner.all(), *actor.all()]) == []
        assert server.connections == 0


def test_a_swap_that_fails_after_a_round_keeps_the_rounds_it_finished(lab):
    owner, actor = Account(), Account()
    state = {"reads": 0}

    def flaky(head: bytes, body: bytes) -> bytes:
        state["reads"] += 1
        return reply(200, (), b"ok") if state["reads"] <= 4 else b"not http\r\n\r\n"
    replies = {**two_accounts(owner, actor), ("GET", OBJECT): flaky}
    with lab(replies) as server:
        _, line = run_swap(swap_argv(server.port, marker=None), owner.stdin() + actor.stdin())
    assert line["error"] == "bad_reply" and len(line["rounds"]) == 1


# access.READ_WORDS copies the words a swap read sends
# besides its variable parts, and no test held the copy to the tool. Each send form's real read is built here by the
# tool's own swap_read, its exchange replaced so nothing is sent. The method, the path, the Host header, the session's
# name or cookie name and the session are taken out, and every run of the letters, digits, _ and - a marker is made of
# that is left must sit inside one of READ_WORDS: a marker in the tool's fixed words is then one access.echoed finds.
def test_every_fixed_word_a_swap_read_sends_is_one_the_judge_reads(tool, monkeypatch):
    from knight.verify import access

    sent: list[bytes] = []

    def exchange(a: dict, request: bytearray, reply, head: bool = False) -> None:
        sent.append(bytes(request))
        reply.status = 200

    monkeypatch.setattr(tool, "exchange", exchange)
    base = {"host_header": "shop.lab.test:3000", "request_path": "/api/notes/1?kind=note", "marker": "m" * 8}
    forms = [dict(base, request_method="GET", session_kind="cookie", session_name="sid", session_send="header"),
             dict(base, request_method="HEAD", session_kind="bearer", session_name="token", session_send="header"),
             dict(base, request_method="GET", session_kind="bearer", session_name="token", session_send="cookie:shop_session_id")]
    session = b"S3ss10nValue"
    words = [w.lower() for w in access.READ_WORDS]
    for a in forms:
        for held in (bytearray(session), None):
            sent.clear()
            assert tool.swap_read(a, held, [])["status"] == 200 and len(sent) == 1
            text = sent[0].decode("ascii")
            assert (held is None) == ("Cookie:" not in text and "Authorization:" not in text), text
            for part in (a["request_path"], a["host_header"], session.decode(), a["session_send"].partition(":")[2] or "\n",
                         a["session_name"], a["request_method"]):
                text = text.replace(part, "\n")
            left = re.findall(r"[A-Za-z0-9_-]+", text)
            assert "knight-replay" in left and all(any(run.lower() in w for w in words) for run in left), (a, left)


def test_a_swap_against_apishop_reads_each_object_as_the_access_key_says(lab):
    # The practice API's own handler (lab/apishop/server.py), on loopback: a bearer session in an Authorization header.
    import threading

    spec = importlib.util.spec_from_file_location("apishop_for_the_swap", ROOT / "lab" / "apishop" / "server.py")
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        shop = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(shop)
    finally:
        sys.dont_write_bytecode = before
    names = {"owner": canary() + "@lab.test", "other": canary() + "@lab.test"}
    passwords = {"owner": canary(), "other": canary()}
    for role in names:
        assert shop.answer("POST", shop.SIGNUP_PATH, json.dumps(
            {"name": names[role], "password": passwords[role], "role": role}).encode()).status == 201
    server = ThreadingHTTPServer(("127.0.0.1", 0), shop.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = yaml.safe_load((ROOT / "lab" / "answers" / "access.yaml").read_text())
    stdin = frame(f"{names['owner']}:{passwords['owner']}".encode()) + frame(f"{names['other']}:{passwords['other']}".encode())
    try:
        port = server.server_address[1]
        for row in key["objects"]:
            proc, line = run_swap(swap_argv(port, path=shop.LOGIN_PATH, check_path=key["signin"]["check_path"], username_field="name", session_kind="bearer",
                                            session_name="token", request_path=row["path"], marker=row["marker"]), stdin)
            assert line["error"] is None and line["owner_signin_status"] == line["actor_signin_status"] == 200
            got = {(one["owner"]["status"], one["actor"]["status"], one["none"]["status"],
                    one["owner"]["marker_seen"], one["actor"]["marker_seen"], one["none"]["marker_seen"]) for one in line["rounds"]}
            assert got == {{"weak": (200, 200, 401, True, True, False), "checked": (200, 403, 401, True, False, False),
                            "public": (200, 200, 200, True, True, True)}[row["access"]]}, row["path"]
            assert leaked(proc, [*names.values(), *passwords.values()]) == []
            # Commit 6: the judge reads the tool's real line as the access key says: the note verified, the order and the
            # public news dropped.
            from knight.verify import access
            # The key's markers are in none of their own reads' text, so each is judged on its rounds.
            echoed = access.echoed(row["marker"], "GET", row["path"], f"127.0.0.1:{port}", "token")
            assert not echoed, row["path"]
            word, _ = access.judge(parse.swap_v1(proc.stdout)[0], marked=True, echoed=echoed)
            assert word == {"verified": "reproduced", "dropped": "not_reproduced"}[row["verdict"]], row["path"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_swap_zeroes_every_buffer_that_held_a_frame_a_session_or_a_reply(tool, lab, capsys, monkeypatch):
    owner, actor = Account(), Account()
    zeroed: list[bytearray] = []
    real = tool.zero

    def watch(buffer: bytearray) -> None:
        real(buffer)
        zeroed.append(buffer)
    monkeypatch.setattr(tool, "zero", watch)
    with lab(two_accounts(owner, actor)) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(swap_argv(server.port)) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["error"] is None
    # Both frames and both sessions were among the buffers zeroed (canaries of one length, so each length twice), and
    # every buffer the run zeroed is all zero at its end and holds no canary.
    lengths = [len(buffer) for buffer in zeroed]
    assert lengths.count(len(f"{owner.user}:{owner.password}")) >= 2 and lengths.count(len(owner.session)) >= 2
    assert all(not any(buffer) for buffer in zeroed)
    for secret in (*owner.all(), *actor.all()):
        assert all(secret.encode() not in bytes(buffer) for buffer in zeroed)
    assert all(secret not in out for secret in (*owner.all(), *actor.all()))


def test_the_swap_path_rule_and_its_bound_are_the_replay_tools():
    # The swap mode's origin form and its 1,024 character bound are copies of the replay tool's PATH and MAX_PATH,
    # held to them by their syntax trees, since the tool imports nothing of Knight's. Failed before: no REQUEST_PATH.
    mine, replays = _top_level(SCRIPT), _top_level(REPLAY)
    assert mine["REQUEST_PATH"] == replays["PATH"] and mine["REQUEST_PATH_MAX"] == replays["MAX_PATH"]


# --- parse.swap_v1 ------------------------------------------------------------------------------
# The parser keeps the swap tool's line as it is, after checking every value and that the values agree, so no header,
# body or secret a target sent can ride in a record. Each test below failed before: knight.parse had no swap_v1.

EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def swap_read_row(status=200, body_sha256="b" * 64, body_bytes=17, marker_seen=True) -> dict:
    return {"status": status, "body_sha256": body_sha256, "body_bytes": body_bytes, "marker_seen": marker_seen}


def swap_line(**change) -> dict:
    """A whole swap line as the tool prints it: both sign-ins 200, three rounds, no error; `change` replaces keys."""
    one = {"owner": swap_read_row(), "actor": swap_read_row(), "none": swap_read_row(401, "c" * 64, 30, False)}
    line = {"owner_signin_status": 200, "actor_signin_status": 200, "checks": None, "rounds": [one, one, one], "error": None,
            "nonce": "d" * 64}
    line.update(change)
    if "checks" not in change:
        # What the tool prints beside those rounds: both checks with no error, the first alone when a later send failed.
        line["checks"] = [SHOWN] * (2 if line["error"] is None else 1) if line["error"] is None or line["rounds"] is not None else None
    return line


def swap_bytes(line) -> bytes:
    return (line if isinstance(line, str) else json.dumps(line, separators=(",", ":"))).encode() + b"\n"


ONE_ROUND = {"owner": swap_read_row(), "actor": swap_read_row(), "none": swap_read_row(401, "c" * 64, 30, False)}


@pytest.mark.parametrize("line", [
    swap_line(),
    swap_line(rounds=[{w: swap_read_row(marker_seen=None) for w in ("owner", "actor", "none")}] * 3),
    swap_line(rounds=[{w: swap_read_row(200, EMPTY_SHA, 0) for w in ("owner", "actor", "none")}] * 3),
    swap_line(rounds=[ONE_ROUND], error="timeout"),
    swap_line(rounds=[], error="bad_reply"),
    swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="bad_argument"),
    swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="bad_frame"),
    swap_line(owner_signin_status=401, actor_signin_status=None, rounds=None, error="no_session"),
    swap_line(actor_signin_status=401, rounds=None, error="no_session"),
    swap_line(owner_signin_status=302, actor_signin_status=None, rounds=None, error="redirect"),
    swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="refused"),
    swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="fault"),
])
def test_swap_v1_keeps_a_line_the_tool_prints_as_it_is(line):
    assert parse.swap_v1(swap_bytes(line)) == [line]


@pytest.mark.parametrize("line, key", [
    (swap_line(rounds=[ONE_ROUND] * 2), "rounds"),  # no error, yet fewer than three rounds
    (swap_line(rounds=[ONE_ROUND] * 4, error="timeout"), "rounds"),
    (swap_line(rounds=None), "rounds"),
    (swap_line(error="check_refused"), "error"),  # both checks before it were answered 2xx
    (swap_line(error="no such word"), "error"),
    (swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="proxy_refused", nonce="d" * 64) | {"owner_signin_status": 200}, "error"),
    (swap_line(rounds=None, error="bad_argument"), "error"),
    (swap_line(owner_signin_status=401), "owner_signin_status"),
    (swap_line(owner_signin_status=401, rounds=None, error="timeout"), "actor_signin_status"),
    (swap_line(rounds=[{**ONE_ROUND, "none": swap_read_row(200, "c" * 64, 30, None)}] * 3), "marker_seen"),
    (swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(200, "b" * 64, 0)}] * 3), "body_bytes"),
    (swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(200, "B" * 64)}] * 3), "body_sha256"),
    (swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(99)}] * 3), "status"),
    (swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(None)}] * 3), "status"),
    (swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row() | {"body": "lab-canary-0123456789abcdef"}}] * 3), "keys"),
    (swap_line(rounds=[{"actor": ONE_ROUND["actor"], "owner": ONE_ROUND["owner"], "none": ONE_ROUND["none"]}] * 3), "keys"),
    (swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(marker_seen="yes")}] * 3), "marker_seen"),
    (swap_line(nonce="lab-canary-0123456789abcdef"), "nonce"),
    (swap_line() | {"session": "lab-canary-0123456789abcdef"}, "keys"),
    ({"actor_signin_status": 200, **{k: v for k, v in swap_line().items() if k != "actor_signin_status"}}, "keys"),
])
def test_swap_v1_refuses_a_line_whose_values_do_not_agree_and_names_no_value(line, key):
    with pytest.raises(parse.ParseError) as refused:
        parse.swap_v1(swap_bytes(line))
    assert "lab-canary" not in str(refused.value) and "B" * 64 not in str(refused.value)


def test_swap_v1_refuses_more_than_one_line_and_a_key_given_twice():
    good = swap_bytes(swap_line())
    for data in (good + good, good[:-1], good.replace(b"\n", b"\r\n"), b"\xef\xbb\xbf" + good,
                 good[:-2] + b',"error":"lab-canary-0123456789abcdef"}\n'):
        with pytest.raises(parse.ParseError) as refused:
            parse.swap_v1(data)
        assert "lab-canary" not in str(refused.value)
    assert parse.RECORD_FIELD["swap_v1"] == "swaps" and parse.PARSERS["swap_v1"] is parse.swap_v1


# Part 6 mutation pins: each fault below was refused before, but some by a later check that happened
# to trip too (a line with its line feed cut is also bad JSON), so deleting the check meant for it changed nothing a test
# saw. Each case is now held to the words of its own check.
SWAP_GOOD = swap_bytes(swap_line())
SWAP_KEYS_AS_LIST = json.dumps(list(swap_line())).encode() + b"\n"


@pytest.mark.parametrize("data, words", [
    (lambda: b"x" * (parse.MAX_INPUT + 1), "is larger than"),
    (lambda: SWAP_GOOD[:-1], "does not end with a line feed"),
    (lambda: b"\n", "is not one line"),
    (lambda: b" " + SWAP_GOOD, "is not one line"),
    (lambda: SWAP_GOOD + SWAP_GOOD, "is not one line"),
    (lambda: SWAP_GOOD[:-2] + b',"error":null}\n', "an object holds a key twice"),
    (lambda: SWAP_KEYS_AS_LIST, "is not an object"),
    (lambda: swap_bytes(swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(200, None)}] * 3)), "body_sha256"),
    (lambda: swap_bytes(swap_line(rounds=[{**ONE_ROUND, "owner": swap_read_row(200, "b" * 64, None)}] * 3)), "body_bytes"),
    (lambda: swap_bytes(swap_line(actor_signin_status=401)), "rounds does not agree with actor_signin_status"),
    (lambda: swap_bytes(swap_line(rounds=[ONE_ROUND], error="no_session")), "error does not agree with the sign-in statuses"),
    (lambda: swap_bytes(swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="no_session")),
     "error does not agree with the sign-in statuses"),
    (lambda: swap_bytes(swap_line(actor_signin_status=None, rounds=None, error="redirect")),
     "error does not agree with the sign-in statuses"),
    (lambda: swap_bytes(swap_line(owner_signin_status=None, actor_signin_status=None, rounds=None, error="redirect")),
     "error does not agree with the sign-in statuses"),
], ids=["over the cap", "no line feed", "empty", "leading space", "two lines", "a key twice", "a list", "null hash",
        "null byte count", "rounds after a failed actor", "a session word with rounds", "a session word with no status",
        "a redirect after a 2xx", "a redirect with no status"])
def test_swap_v1_refuses_each_fault_in_the_words_of_its_own_check(data, words):
    with pytest.raises(parse.ParseError) as refused:
        parse.swap_v1(data())
    assert words in str(refused.value)


# --- The seed mode ---------------------------------------------------------------
# One run signs in as the owner and the actor as the swap does, makes a canary of 128 random bits, writes it into the
# object through the owner's session with one PATCH of one JSON member, and reads the object three rounds as the owner,
# the actor and with no session, with GET alone, printing whether each body holds the canary and the canary's SHA-256,
# never the canary. Each test below failed before the fix: the tool had no --seed mode and knight.parse no seed_v1.

SEED_LINE_KEYS = ["owner_signin_status", "actor_signin_status", "checks", "seed_status", "canary_sha256", "rounds", "error", "nonce"]
SEED_READ_KEYS = ["status", "body_sha256", "body_bytes", "canary_seen"]
SEED_FIELD = "knight_seed"
CANARY = re.compile(rb'\{"knight_seed":"([0-9a-f]{32})"\}')


def seed_argv(port: int, /, **change: str | None) -> list[str]:
    """The seed mode's arguments: the sign-in step's flags, then the object's path and the member the
    write sets; `change` replaces or drops a value, or adds a flag, a key's underscores standing for the flag's dashes."""
    flags = {
        "address": "127.0.0.1", "host_header": f"{TARGET}:{port}", "target": TARGET, "scheme": "http", "port": str(port),
        "kind": "json", "path": SIGNIN_PATH, "username_field": "email", "password_field": "password",
        "session_kind": "cookie", "session_name": "token", "check_path": CHECK_PATH, "session_send": "header",
        "request_path": OBJECT, "seed_field": SEED_FIELD,
    }
    flags.update(change)
    out = ["--seed"]
    for name, value in flags.items():
        if value is not None:
            out += [f"--{name.replace('_', '-')}", value]
    return out


def run_seed(args: list[str], stdin: bytes) -> tuple[subprocess.CompletedProcess, dict]:
    """The tool's seed run: exit 0, exactly one JSON line of SEED_LINE_KEYS in order, the nonce last and of its form,
    each round's three reads of SEED_READ_KEYS, nothing on standard error, and a line seed_v1 keeps as it is. Returns
    the line without its nonce."""
    proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=stdin, capture_output=True,
                          timeout=120, check=False, env=childenv.child_env(HOME[-1]))
    assert proc.returncode == 0 and proc.stderr == b"", proc.stderr[:300]
    assert proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1, proc.stdout[:300]
    line = json.loads(proc.stdout)
    assert list(line) == SEED_LINE_KEYS and NONCE.fullmatch(line["nonce"])
    for one in line["rounds"] or []:
        assert list(one) == ["owner", "actor", "none"] and all(list(one[who]) == SEED_READ_KEYS for who in one)
    assert parse.seed_v1(proc.stdout) == [line]
    return proc, {key: line[key] for key in SEED_LINE_KEYS[:-1]}


class Seeded:
    """A stand-in object store for one object: a PATCH through the owner's session keeps the member it sets (unless
    `keeps` is False), and each GET answers by its session: the owner gets the object, the actor gets it too when
    `leaks`, else `actor_status` with a page of its own, and no session gets 401. `write` answers the PATCH."""

    def __init__(self, owner: Account, actor: Account, *, leaks: bool = True, keeps: bool = True, actor_status: int = 403,
                 write: bytes | None = None) -> None:
        self.owner, self.actor, self.leaks, self.keeps, self.actor_status = owner, actor, leaks, keeps, actor_status
        self.write, self.members = write, {"text": "a note of the owner's", "owner": "owner"}

    def page(self) -> bytes:
        return json.dumps(self.members, sort_keys=True).encode()

    def patch(self, head: bytes, body: bytes) -> bytes:
        if f"token={self.owner.session}".encode() in head and self.keeps:
            self.members.update(json.loads(body))
        return self.write or reply(204, ())

    def get(self, head: bytes, body: bytes) -> bytes:
        if f"token={self.owner.session}".encode() in head or (self.leaks and f"token={self.actor.session}".encode() in head):
            return reply(200, (), self.page())
        if f"token={self.actor.session}".encode() in head:
            return reply(self.actor_status, (), b'{"error": "not yours"}')
        return reply(401, (), b'{"error": "sign in"}')

    def replies(self) -> dict:
        def signin(head: bytes, body: bytes) -> bytes:
            return (self.owner if self.owner.user.encode() in body else self.actor).signed_in()
        return {("POST", SIGNIN_PATH): signin, ("GET", CHECK_PATH): signed_in_only(self.owner, self.actor),
                ("PATCH", OBJECT): self.patch, ("GET", OBJECT): self.get}


def test_a_seed_plants_a_canary_through_the_owners_session_and_reads_it_back_as_the_actor(lab):
    owner, actor = Account(), Account()
    store = Seeded(owner, actor)
    with lab(store.replies()) as server:
        port = server.port
        proc, line = run_seed(seed_argv(port), owner.stdin() + actor.stdin())
        requests = unchecked(server)
    # Two sign-ins, the owner's first, one PATCH, then nine GETs: owner, actor, none, three times.
    assert [r[0].split(b" ", 2)[:2] for r in requests] == ([[b"POST", SIGNIN_PATH.encode()]] * 2 + [[b"PATCH", OBJECT.encode()]]
                                                           + [[b"GET", OBJECT.encode()]] * 9)
    # The write: the owner's session, a JSON body of the one member and nothing else, and no other header.
    (canary,) = CANARY.fullmatch(requests[2][1]).groups()
    body = b'{"knight_seed":"' + canary + b'"}'
    assert requests[2] == ((f"PATCH {OBJECT} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
                            f"Cookie: token={owner.session}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                            "Connection: close\r\n\r\n").encode(), body)
    # The reads carry no body and nothing of the canary; the actor's and the sessionless one carry no other session.
    head = f"GET {OBJECT} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
    for n in range(3):
        reads = requests[3 + 3 * n:6 + 3 * n]
        assert reads[0] == ((head + f"Cookie: token={owner.session}\r\nConnection: close\r\n\r\n").encode(), b"")
        assert reads[1] == ((head + f"Cookie: token={actor.session}\r\nConnection: close\r\n\r\n").encode(), b"")
        assert reads[2] == ((head + "Connection: close\r\n\r\n").encode(), b"")
    page = store.page()
    seen = {"status": 200, "body_sha256": sha(page), "body_bytes": len(page), "canary_seen": True}
    refused = {"status": 401, "body_sha256": sha(b'{"error": "sign in"}'), "body_bytes": 20, "canary_seen": False}
    assert line == {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [SHOWN] * 2, "seed_status": 204, "canary_sha256": sha(canary),
                    "error": None, "rounds": [{"owner": seen, "actor": seen, "none": refused}] * 3}
    # The canary is never printed, in any form, nor any secret of either account.
    assert leaked(proc, [canary.decode(), *owner.all(), *actor.all()]) == []


@pytest.mark.parametrize("store, owner_seen, actor_seen, actor_status", [
    (dict(leaks=False), True, False, 403),
    (dict(leaks=False, actor_status=404), True, False, 404),
    (dict(keeps=False), False, False, 200),
], ids=["kept, the actor refused", "kept, the actor told not found", "an unknown member dropped"])
def test_a_seed_says_where_the_canary_was_served_and_where_it_was_not(lab, store, owner_seen, actor_seen, actor_status):
    owner, actor = Account(), Account()
    with lab(Seeded(owner, actor, **store).replies()) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
    assert line["error"] is None and line["seed_status"] == 204 and len(line["rounds"]) == 3
    assert {one["owner"]["canary_seen"] for one in line["rounds"]} == {owner_seen}
    assert {(one["actor"]["status"], one["actor"]["canary_seen"]) for one in line["rounds"]} == {(actor_status, actor_seen)}
    assert {one["none"]["canary_seen"] for one in line["rounds"]} == {False}


@pytest.mark.parametrize("write, status", [(reply(403, (), b'{"error": "read only"}'), 403),
                                           (reply(302, (("Location", f"http://{TARGET}/elsewhere"),)), 302)])
def test_a_seed_whose_write_is_refused_or_redirected_keeps_its_status_follows_nothing_and_still_reads(lab, write, status):
    owner, actor = Account(), Account()
    with lab(Seeded(owner, actor, write=write).replies()) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
        requests = unchecked(server)
    assert line["seed_status"] == status and line["error"] is None and len(line["rounds"]) == 3
    # The write was the only PATCH, no request went to the redirect's place, and the nine reads followed it.
    assert [r[0].split(b" ", 2)[:2] for r in requests][2:] == [[b"PATCH", OBJECT.encode()]] + [[b"GET", OBJECT.encode()]] * 9


@pytest.mark.parametrize("change", [
    dict(seed_field="1note"), dict(seed_field="a-b"), dict(seed_field="a.b"), dict(seed_field="a b"), dict(seed_field=""),
    dict(seed_field="n" * 65), dict(seed_field='a"b'), dict(seed_field=None), dict(request_path="//other.test/x"),
    dict(request_path=None), dict(request_method="GET"), dict(marker="knight-lab-note-of-owner"), dict(check_path=None),
], ids=lambda change: next(iter(change)) + ("=" + repr(next(iter(change.values())))[:12]))
def test_a_seed_out_of_form_is_refused_before_any_connection(lab, change):
    owner, actor = Account(), Account()
    with lab(Seeded(owner, actor).replies()) as server:
        _, line = run_seed(seed_argv(server.port, **change), owner.stdin() + actor.stdin())
        assert server.connections == 0
    assert line == {**dict.fromkeys(SEED_LINE_KEYS[:-1]), "error": "bad_argument"}


def test_a_seed_whose_actor_cannot_sign_in_makes_no_canary_and_writes_nothing(lab):
    owner, actor = Account(), Account()
    store = Seeded(owner, actor)
    replies = store.replies()
    replies[("POST", SIGNIN_PATH)] = lambda head, body: (owner.signed_in() if owner.user.encode() in body
                                                         else reply(401, (), b'{"error": "no"}'))
    with lab(replies) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
        requests = unchecked(server)
    assert line == {"owner_signin_status": 200, "actor_signin_status": 401, "checks": None, "seed_status": None, "canary_sha256": None,
                    "rounds": None, "error": "login_refused"}
    assert [r[0].split(b" ", 1)[0] for r in requests] == [b"POST", b"POST"]


def test_a_seed_zeroes_every_buffer_that_held_a_frame_a_session_a_reply_or_the_canary(tool, lab, capsys, monkeypatch):
    owner, actor = Account(), Account()
    zeroed: list[bytearray] = []
    real = tool.zero

    def watch(buffer: bytearray) -> None:
        real(buffer)
        zeroed.append(buffer)
    monkeypatch.setattr(tool, "zero", watch)
    monkeypatch.setattr(tool, "GAP_SECONDS", 0)
    store = Seeded(owner, actor)
    with lab(store.replies()) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(seed_argv(server.port)) == 0
        (canary,) = CANARY.fullmatch(unchecked(server)[2][1]).groups()
    out = capsys.readouterr().out
    assert json.loads(out)["error"] is None and json.loads(out)["canary_sha256"] == sha(canary)
    # The canary's buffer (32 bytes), its random bytes (16) and the write's body were among the buffers zeroed, and every
    # buffer the run zeroed is all zero at its end and holds neither the canary nor any secret of either account.
    lengths = [len(buffer) for buffer in zeroed]
    assert 32 in lengths and 16 in lengths and len(b'{"knight_seed":""}') + 32 in lengths
    assert lengths.count(len(f"{owner.user}:{owner.password}")) >= 2 and lengths.count(len(owner.session)) >= 2
    assert all(not any(buffer) for buffer in zeroed)
    for secret in (canary.decode(), *owner.all(), *actor.all()):
        assert all(secret.encode() not in bytes(buffer) for buffer in zeroed)
        assert secret not in out


# Every buffer the run built by joining parts (each request, the write's body,
# each read's body) and every reply buffer is zeroed, by identity, not only buffers of a known length.
def test_a_seed_zeroes_each_request_body_and_reply_it_made(tool, lab, capsys, monkeypatch):
    owner, actor = Account(), Account()
    zeroed: list[bytearray] = []
    made: list[bytearray] = []
    real_zero, real_joined, real_reply = tool.zero, tool._joined, tool.Reply

    def watch(buffer: bytearray) -> None:
        real_zero(buffer)
        zeroed.append(buffer)

    def joined(parts: list) -> bytearray:
        out = real_joined(parts)
        made.append(out)
        return out

    def reply() -> object:
        one = real_reply()
        made.append(one.buffer)
        return one
    monkeypatch.setattr(tool, "zero", watch)
    monkeypatch.setattr(tool, "_joined", joined)
    monkeypatch.setattr(tool, "Reply", reply)
    monkeypatch.setattr(tool, "GAP_SECONDS", 0)
    with lab(Seeded(owner, actor).replies()) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(seed_argv(server.port)) == 0
    assert json.loads(capsys.readouterr().out)["error"] is None
    # Two sign-ins (body, request, reply each), six checks (request, reply), the write (body, request, reply) and nine
    # reads (request, reply, body).
    assert len(made) >= 6 + 12 + 3 + 27
    assert [n for n, buffer in enumerate(made) if not any(buffer is z for z in zeroed)] == []


# Commit 4's mutation run (signin.py's seed mode, a statement deleted, survived): each buffer a seed step makes is
# zeroed twice, by the step and by the run's last sweep of `held`, so the sweep hid a step that kept a buffer whole
# until the run's end, or put one nowhere in `held`. Each step is held to its docstring: what it made is in `held` when
# it returns, so a failure at any later point still zeroes it, and is zero by then, but the canary, which the reads
# need; and each read holds the keys of the tool's SEED_READ_KEYS, which are the parser's.
def test_each_seed_step_zeroes_what_it_made_before_it_returns_and_leaves_it_in_held(tool, lab, capsys, monkeypatch):
    owner, actor = Account(), Account()
    made: list[bytearray] = []
    steps: list[str] = []
    real_joined, real_reply = tool._joined, tool.Reply
    real_canary, real_write, real_read = tool.new_canary, tool.seed_write, tool.seed_read

    def joined(parts: list) -> bytearray:
        out = real_joined(parts)
        made.append(out)
        return out

    def made_reply() -> object:
        one = real_reply()
        made.append(one.buffer)
        return one

    # A wrapper never raises, since the tool's own try
    # would catch it and end the run in fault, losing the step; it names the step and the rule broken here, and the test
    # asserts the list empty before anything else.
    wrong: list[str] = []

    def check(ok: bool, step: str, rule: str) -> None:
        if not ok:
            wrong.append(f"{step}: {rule}")

    def kept_and_zero(step: str, held: list[bytearray], since: int, before: int) -> None:
        mine, kept = made[since:], held[before:]
        check(len(mine) == 3, step, f"made {len(mine)} buffers, not 3")
        check(all(any(buffer is k for k in kept) for buffer in mine), step, "a buffer it made is not in held when it returns")
        check(all(not any(buffer) for buffer in mine), step, "a buffer it made is not zero when it returns")
        steps.append(step)

    def canary(held: list[bytearray]) -> bytearray:
        before = len(held)
        out = real_canary(held)
        kept = held[before:]
        check([len(buffer) for buffer in kept] == [tool.CANARY_BYTES, 2 * tool.CANARY_BYTES] and kept[1] is out, "canary",
              "held does not gain its random bytes and then the canary")
        check(len(kept) == 2 and not any(kept[0]) and all(out), "canary", "its random bytes are not zero, or the canary is")
        steps.append("canary")
        return out

    def write(a: dict, session: bytearray, canary_buffer: bytearray, held: list[bytearray], out: dict) -> None:
        since, before = len(made), len(held)
        real_write(a, session, canary_buffer, held, out)
        kept_and_zero("write", held, since, before)

    def read(a: dict, session: bytearray | None, canary_buffer: bytearray, held: list[bytearray]) -> dict:
        since, before = len(made), len(held)
        one = real_read(a, session, canary_buffer, held)
        kept_and_zero("read", held, since, before)
        check(tuple(one) == getattr(tool, "SEED_READ_KEYS", None) == parse.SEED_READ_KEYS, "read",
              "its keys are not the tool's SEED_READ_KEYS, the parser's")
        return one
    for name, value in (("_joined", joined), ("Reply", made_reply), ("new_canary", canary), ("seed_write", write),
                        ("seed_read", read), ("GAP_SECONDS", 0)):
        monkeypatch.setattr(tool, name, value)
    with lab(Seeded(owner, actor).replies()) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(seed_argv(server.port)) == 0
    assert wrong == [], wrong
    assert json.loads(capsys.readouterr().out)["error"] is None
    assert steps == ["canary", "write", *["read"] * 9]


class OneRead:
    """A socket whose first read gives all of `data` that fits, as a loopback or a full receive buffer can."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def settimeout(self, seconds: float) -> None:
        pass

    def recv_into(self, view: memoryview) -> int:
        count = min(len(view), len(self.data))
        view[:count] = self.data[:count]
        self.data = self.data[count:]
        return count


@pytest.mark.parametrize("head, status", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 1048600\r\n\r\n", 200), (b"HTTP/1.1 403 Forbidden\r\n\r\n", 403),
    (b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n", 201), (b"HTTP/1.1 200 OK\r\nX-Long: ", None),
], ids=["a length past the cap", "no length", "chunked", "a head past the cap"])
def test_a_reply_past_the_cap_keeps_its_status_when_it_comes_in_one_read(tool, head, status):
    # The status is there once the head is whole, even when the same read passes the cap.
    one = tool.Reply()
    with pytest.raises(tool.Stop) as stopped:
        tool.receive(OneRead(head + b"x" * (tool.MAX_REPLY + 10)), time.monotonic() + 30, one)
    assert (stopped.value.word, one.status) == ("reply_too_large", status)


def test_a_malformed_head_is_a_bad_reply_whatever_follows_it_in_the_same_read(tool):
    one = tool.Reply()
    with pytest.raises(tool.Stop) as stopped:
        tool.receive(OneRead(b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n" + b"x" * (tool.MAX_REPLY + 10)), time.monotonic() + 30, one)
    assert stopped.value.word == "bad_reply"


# The seed run again: a write or a read whose reply fails after its status (here one past MAX_REPLY) leaves its step before
# the step zeroes that reply, so `held` alone zeroes it; every reply buffer the run made is zero at its end.
@pytest.mark.parametrize("where", ["write", "read"])
def test_a_seed_whose_write_or_read_reply_fails_still_zeroes_that_reply(tool, lab, capsys, monkeypatch, where):
    owner, actor = Account(), Account()
    buffers: list[bytearray] = []
    real_reply = tool.Reply

    def made_reply() -> object:
        one = real_reply()
        buffers.append(one.buffer)
        return one
    monkeypatch.setattr(tool, "Reply", made_reply)
    monkeypatch.setattr(tool, "GAP_SECONDS", 0)
    big = reply(200, (), b"x" * (tool.MAX_REPLY + 10))
    routes = Seeded(owner, actor, write=big if where == "write" else None).replies()
    if where == "read":
        routes[("GET", OBJECT)] = lambda head, body: big
    with lab(routes, counted=True) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(seed_argv(server.port)) == 0
        methods = [r[0].split(b" ", 1)[0] for r in unchecked(server)]
        every = len(server.requests)
    line = json.loads(capsys.readouterr().out)
    assert line["error"] == "reply_too_large" and line["seed_status"] == (200 if where == "write" else 204)
    assert methods == [b"POST", b"POST", b"PATCH", *([b"GET"] if where == "read" else [])]
    assert len(buffers) == every == len(methods) + 3 and all(not any(buffer) for buffer in buffers)


# Commit 4's mutation: each frame is held from the moment it is read, so a run that ends before a frame is used still
# zeroes it: with the actor's frame missing the owner's is never sent, and with the port closed the actor's is never sent.
@pytest.mark.parametrize("stop", ["bad_frame", "refused"])
def test_a_seed_that_ends_before_a_frame_is_used_still_zeroes_that_frame(tool, capsys, monkeypatch, stop):
    owner, actor = Account(), Account()
    frames: list[bytearray] = []
    real = tool.read_frame

    def read(stream: object, last: bool = True) -> bytearray:
        one = real(stream, last)
        frames.append(one)
        return one
    monkeypatch.setattr(tool, "read_frame", read)
    stdin = owner.stdin() + (actor.stdin() if stop == "refused" else b"")
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(stdin))))
    assert tool.main(seed_argv(_closed_port())) == 0
    assert json.loads(capsys.readouterr().out)["error"] == stop
    assert len(frames) == (2 if stop == "refused" else 1) and all(not any(one) for one in frames)


# An error no word names ends the run in fault, and its line drops what the run had filled in (both sign-ins and the
# canary's hash here), as seed_v1 wants of a fault line.
def test_a_seed_that_fails_with_an_error_no_word_names_prints_the_fault_line_alone(tool, lab, capsys, monkeypatch):
    owner, actor = Account(), Account()

    def broken(*args: object) -> None:
        raise RuntimeError("a fault the pin makes")
    monkeypatch.setattr(tool, "seed_write", broken)
    with lab(Seeded(owner, actor).replies()) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(seed_argv(server.port)) == 0
    line = json.loads(capsys.readouterr().out)
    assert line == {**dict.fromkeys(SEED_LINE_KEYS), "error": "fault", "nonce": line["nonce"]}
    assert parse.seed_v1(swap_bytes(line)) == [line]


# The run waits GAP_SECONDS once for each of its ROUNDS rounds, the wait the seed profile's deadline counts.
def test_a_seed_waits_its_gap_once_for_each_round(tool, lab, capsys, monkeypatch):
    owner, actor = Account(), Account()
    gaps: list[float] = []
    real_time = tool.time

    class Clock:
        def __getattr__(self, name: str) -> object:
            return getattr(real_time, name)

        def sleep(self, seconds: float) -> None:
            gaps.append(seconds)
    monkeypatch.setattr(tool, "time", Clock())
    monkeypatch.setattr(tool, "GAP_SECONDS", 0.25)
    with lab(Seeded(owner, actor).replies()) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(seed_argv(server.port)) == 0
    assert json.loads(capsys.readouterr().out)["error"] is None
    assert gaps == [0.25] * tool.ROUNDS


# Each run writes a canary of its own.
def test_two_seeds_write_two_different_canaries(lab):
    sent = []
    for _ in range(2):
        owner, actor = Account(), Account()
        with lab(Seeded(owner, actor).replies()) as server:
            _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
            (canary,) = CANARY.fullmatch(unchecked(server)[2][1]).groups()
        assert line["canary_sha256"] == sha(canary)
        sent.append(canary)
    assert sent[0] != sent[1]


# A write answered with a status whose reply then fails
# keeps that status and the canary's hash on the line, and no read follows.
def test_a_seed_whose_write_reply_runs_past_the_cap_keeps_its_status_and_the_canarys_hash(tool, lab):
    owner, actor = Account(), Account()
    with lab(Seeded(owner, actor, write=reply(200, (), b"x" * (tool.MAX_REPLY + 10))).replies()) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
        (canary,) = CANARY.fullmatch(unchecked(server)[2][1]).groups()
        methods = [r[0].split(b" ", 1)[0] for r in unchecked(server)]
    assert line == {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [SHOWN], "seed_status": 200, "canary_sha256": sha(canary),
                    "rounds": None, "error": "reply_too_large"}
    assert methods == [b"POST", b"POST", b"PATCH"]


class SeededRedirect(Seeded):
    """The actor's read answered with a redirect to another page, which a read must never follow."""

    def get(self, head: bytes, body: bytes) -> bytes:
        if f"token={self.actor.session}".encode() in head:
            return reply(302, (("Location", "/elsewhere"),))
        return super().get(head, body)

    def replies(self) -> dict:
        return {**super().replies(), ("GET", "/elsewhere"): lambda head, body: reply(200, (), self.page())}


class SeededBare(Seeded):
    """A store whose object is the seeded member's value alone, so a page is exactly the canary."""

    def page(self) -> bytes:
        return self.members.get(SEED_FIELD, "nothing yet").encode()


def test_a_seeds_read_follows_no_redirect_and_keeps_its_status(lab):
    owner, actor = Account(), Account()
    with lab(SeededRedirect(owner, actor).replies()) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
        paths = [r[0].split(b" ", 2)[1] for r in unchecked(server)]
    assert b"/elsewhere" not in paths
    assert {one["actor"]["status"] for one in line["rounds"]} == {302} and not any(one["actor"]["canary_seen"] for one in line["rounds"])


def test_a_page_that_is_the_canary_alone_holds_it(lab):
    # The canary at a page's first byte counts, and such a page is the
    # shortest seed_v1 keeps a canary in.
    owner, actor = Account(), Account()
    with lab(SeededBare(owner, actor).replies()) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
    assert {(one["owner"]["body_bytes"], one["owner"]["canary_seen"]) for one in line["rounds"]} == {(32, True)}


def test_the_seed_profile_gives_the_container_time_for_every_exchange_at_its_deadline(tool):
    # Two sign-ins, the six checks, the write and nine
    # reads, each up to DEADLINE_SECONDS, and a gap before each round, all inside the container's limit with room to start.
    seed, swap = (yaml.safe_load((ROOT / "profiles" / "web" / f"signin.{name}.yaml").read_text()) for name in ("seed", "swap"))
    worst = (2 + 6 + 1 + 3 * tool.ROUNDS) * tool.DEADLINE_SECONDS + tool.ROUNDS * tool.GAP_SECONDS
    assert worst == 363 and worst + 30 <= seed["timeout_seconds"]
    # The swap's is one write and one gap less (240 was under its own worst case once the checks came).
    assert (2 + 6 + 3 * tool.ROUNDS) * tool.DEADLINE_SECONDS + (tool.ROUNDS - 1) * tool.GAP_SECONDS + 30 <= swap["timeout_seconds"]
    for prof, sent in ((swap, 17), (seed, 18)):
        assert prof["estimate"]["requests_at_least"] == {"http": sent, "https": sent}


def test_the_seed_field_rule_is_the_harness_input_rule():
    # The tool's SEED_FIELD and the profile's seed_field input type are one pattern, held by their syntax trees, since
    # the tool imports nothing of Knight's.
    from knight import profile

    assert _top_level(SCRIPT)["SEED_FIELD"] == ast.dump(ast.parse(f"re.compile(r{profile.SEED_FIELD.pattern!r})", mode="eval").body)
    assert profile.SEED_FIELD.pattern == r"[A-Za-z_][A-Za-z0-9_]{0,63}"


# --- parse.seed_v1 ----------------------------------------------------------------------------------------------------


def seed_read_row(status=200, body_sha256="b" * 64, body_bytes=40, canary_seen=True) -> dict:
    return {"status": status, "body_sha256": body_sha256, "body_bytes": body_bytes, "canary_seen": canary_seen}


SEED_ROUND = {"owner": seed_read_row(), "actor": seed_read_row(), "none": seed_read_row(401, "c" * 64, 30, False)}


def seed_line(**change) -> dict:
    """A whole seed line as the tool prints it: both sign-ins 200, the write 204, three rounds, no error."""
    line = {"owner_signin_status": 200, "actor_signin_status": 200, "checks": None, "seed_status": 204, "canary_sha256": "a" * 64,
            "rounds": [SEED_ROUND] * 3, "error": None, "nonce": "d" * 64}
    line.update(change)
    if "checks" not in change:
        line["checks"] = [SHOWN] * (2 if line["error"] is None else 1) if line["error"] is None or line["canary_sha256"] is not None else None
    return line


@pytest.mark.parametrize("line", [
    seed_line(),
    seed_line(seed_status=403, rounds=[{w: seed_read_row(canary_seen=False) for w in ("owner", "actor", "none")}] * 3),
    seed_line(seed_status=302),
    seed_line(rounds=[{w: seed_read_row(200, EMPTY_SHA, 0, False) for w in ("owner", "actor", "none")}] * 3),
    seed_line(rounds=[SEED_ROUND], error="timeout"),
    seed_line(rounds=[], error="bad_reply"),
    seed_line(seed_status=None, rounds=None, error="timeout"),
    seed_line(owner_signin_status=None, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None, error="bad_argument"),
    seed_line(owner_signin_status=None, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None, error="fault"),
    seed_line(owner_signin_status=401, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None, error="no_session"),
    seed_line(actor_signin_status=401, seed_status=None, canary_sha256=None, rounds=None, error="no_session"),
    seed_line(owner_signin_status=302, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None, error="redirect"),
    seed_line(owner_signin_status=None, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None, error="refused"),
    seed_line(rounds=None, error="reply_too_large"),
    seed_line(rounds=[{**SEED_ROUND, "owner": seed_read_row(body_sha256="9" * 64, body_bytes=32)}] * 3),
], ids=["whole", "write refused", "write redirected", "empty bodies", "a round then a timeout", "no round then a bad reply",
        "the write timed out", "bad argument", "fault", "owner refused", "actor refused", "owner redirected", "refused",
        "the write answered then cut", "a body that is the canary alone"])
def test_seed_v1_keeps_a_line_the_tool_prints_as_it_is(line):
    assert parse.seed_v1(swap_bytes(line)) == [line]


@pytest.mark.parametrize("line, words", [
    (seed_line(rounds=[SEED_ROUND] * 2), "error does not agree with rounds"),
    (seed_line(rounds=[SEED_ROUND] * 4, error="timeout"), "rounds is not a list"),
    (seed_line(rounds=None), "error does not agree with rounds"),
    (seed_line(seed_status=None), "rounds does not agree with seed_status"),
    (seed_line(canary_sha256=None, rounds=None, error="timeout"), "seed_status does not agree with canary_sha256"),
    (seed_line(actor_signin_status=401, seed_status=None, rounds=None, error="no_session"),
     "canary_sha256 does not agree with actor_signin_status"),
    (seed_line(seed_status=None, rounds=None, error="no_session"), "error does not agree with the sign-in statuses"),
    (seed_line(seed_status=None, rounds=None, error="redirect"), "error does not agree with the sign-in statuses"),
    (seed_line(owner_signin_status=200, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None,
               error="redirect"), "error does not agree with the sign-in statuses"),
    (seed_line(seed_status=None, canary_sha256=None, rounds=None, error="bad_frame"), "error does not agree with the other keys"),
    (seed_line(error="check_refused"), "error does not agree with rounds"),
    (seed_line(error="seed_refused"), "error is not a word of its closed set"),
    (seed_line(canary_sha256="0123456789abcdef0123456789abcdef"), "canary_sha256"),
    (seed_line(seed_status=99), "seed_status"),
    (seed_line(rounds=[{**SEED_ROUND, "none": seed_read_row(401, "c" * 64, 30, None)}] * 3), "canary_seen is not true or false"),
    (seed_line(rounds=[{**SEED_ROUND, "owner": seed_read_row(canary_seen="yes")}] * 3), "canary_seen is not true or false"),
    (seed_line(rounds=[{**SEED_ROUND, "owner": seed_read_row(200, "b" * 64, 0)}] * 3), "body_sha256 does not agree with body_bytes"),
    (seed_line(rounds=[{**SEED_ROUND, "owner": {**seed_read_row(), "marker_seen": True}}] * 3), "keys of a read"),
    (seed_line(rounds=[{**SEED_ROUND, "owner": seed_read_row() | {"body": "lab-canary-0123456789abcdef"}}] * 3), "keys of a read"),
    (seed_line(nonce="lab-canary-0123456789abcdef"), "nonce"),
    (seed_line() | {"canary": "0123456789abcdef0123456789abcdef"}, "exactly the keys"),
    ({k: v for k, v in seed_line().items() if k != "seed_status"}, "exactly the keys"),
    (swap_line(), "exactly the keys"),
    # Each case fails one rule alone.
    (seed_line(owner_signin_status=401), "actor_signin_status does not agree with owner_signin_status"),
    (seed_line(seed_status=None, canary_sha256=None, rounds=None, error="fault"), "error does not agree with the other keys"),
    (seed_line(owner_signin_status=None, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None,
               error="no_session"), "error does not agree with the sign-in statuses"),
    (seed_line(owner_signin_status=None, actor_signin_status=None, seed_status=None, canary_sha256=None, rounds=None,
               error="redirect"), "error does not agree with the sign-in statuses"),
    (seed_line(rounds=[{**SEED_ROUND, "owner": seed_read_row(body_bytes=31)}] * 3), "canary_seen does not agree with body_bytes"),
    (seed_line(rounds=[{**SEED_ROUND, "actor": seed_read_row(200, EMPTY_SHA, 0, True)}] * 3), "canary_seen does not agree with body_bytes"),
    (seed_line(rounds=[SEED_ROUND, {**SEED_ROUND, "actor": seed_read_row(canary_seen=False)}, SEED_ROUND]),
     "rounds item 1 actor canary_seen does not agree with another read of the same body"),
    # Commit 4's mutation: a read's status, body hash and byte count are never null, and a round holds the three reads
    # alone; each was let through by a mutant no test fed.
    (seed_line(rounds=[{**SEED_ROUND, "owner": seed_read_row(status=None)}] * 3), "rounds item 0 owner status is not a whole number from 100 to 599"),
    (seed_line(rounds=[{**SEED_ROUND, "actor": seed_read_row(body_sha256=None)}] * 3),
     "rounds item 0 actor body_sha256 is not 64 lowercase hexadecimal characters"),
    (seed_line(rounds=[{**SEED_ROUND, "none": seed_read_row(401, "c" * 64, None, False)}] * 3), "rounds item 0 none body_bytes is not a whole number"),
    (seed_line(rounds=[{**SEED_ROUND, "other": seed_read_row()}] * 3),
     "rounds item 0 does not hold exactly the owner's, the actor's and the sessionless read"),
])
def test_seed_v1_refuses_a_line_whose_values_do_not_agree_and_names_no_value(line, words):
    with pytest.raises(parse.ParseError) as refused:
        parse.seed_v1(swap_bytes(line))
    assert words in str(refused.value)
    assert "lab-canary" not in str(refused.value) and "0123456789abcdef" not in str(refused.value)


def test_seed_v1_refuses_more_than_one_line_and_files_its_records_with_the_swaps():
    good = swap_bytes(seed_line())
    for data in (good + good, good[:-1], b"\xef\xbb\xbf" + good, b" " + good, b"x" * (parse.MAX_INPUT + 1),
                 good[:-2] + b',"error":"lab-canary-0123456789abcdef"}\n', json.dumps(list(seed_line())).encode() + b"\n"):
        with pytest.raises(parse.ParseError) as refused:
            parse.seed_v1(data)
        assert "lab-canary" not in str(refused.value)
    assert parse.RECORD_FIELD["seed_v1"] == "swaps" and parse.PARSERS["seed_v1"] is parse.seed_v1


# Commit 4's mutation: each output above is refused by a later rule too, so a mutant that dropped the size, line feed or
# repeated key rule survived; here each output breaks its own rule alone and the refusal names that rule.
def test_seed_v1_names_the_rule_an_output_that_is_too_large_unended_or_holds_a_key_twice_breaks():
    good = swap_bytes(seed_line())
    large = good[:-2] + b',"pad":"' + b"x" * parse.MAX_INPUT + b'"}\n'
    twice = b'{"owner_signin_status":200,' + good[1:]
    for data, words in ((large, "is larger than"), (good[:-1], "does not end with a line feed"), (twice, "an object holds a key twice")):
        with pytest.raises(parse.ParseError, match=words):
            parse.seed_v1(data)


def test_a_seed_against_apishop_plants_its_canary_and_is_judged_as_the_access_key_says(lab):
    # Decision D6, offline: the real tool against the practice API's own handler
    # (lab/apishop/server.py) on loopback, with a bearer session, and the judge reading the tool's real line as the
    # access key's seed column says: the note verified, the owner-checked order dropped, and the news, which nobody owns,
    # left a candidate, since its write is refused and no canary is planted. Failed before the fix: no --seed mode, and
    # apishop answered no PATCH of an object.
    import threading

    from knight.verify import access

    spec = importlib.util.spec_from_file_location("apishop_for_the_seed", ROOT / "lab" / "apishop" / "server.py")
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        shop = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(shop)
    finally:
        sys.dont_write_bytecode = before
    names = {"owner": canary() + "@lab.test", "other": canary() + "@lab.test"}
    passwords = {"owner": canary(), "other": canary()}
    for role in names:
        assert shop.answer("POST", shop.SIGNUP_PATH, json.dumps(
            {"name": names[role], "password": passwords[role], "role": role}).encode()).status == 201
    server = ThreadingHTTPServer(("127.0.0.1", 0), shop.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = yaml.safe_load((ROOT / "lab" / "answers" / "access.yaml").read_text())
    stdin = frame(f"{names['owner']}:{passwords['owner']}".encode()) + frame(f"{names['other']}:{passwords['other']}".encode())
    try:
        port = server.server_address[1]
        for row in key["objects"]:
            proc, line = run_seed(seed_argv(port, path=shop.LOGIN_PATH, check_path=key["signin"]["check_path"], username_field="name", session_kind="bearer",
                                            session_name="token", request_path=row["path"]), stdin)
            assert line["error"] is None and line["owner_signin_status"] == line["actor_signin_status"] == 200, row["path"]
            assert line["seed_status"] == (403 if row["owner"] is None else 200), row["path"]
            assert leaked(proc, [*names.values(), *passwords.values()]) == []
            word, _ = access.judge_seed(parse.seed_v1(proc.stdout)[0])
            assert word == {"verified": "reproduced", "dropped": "not_reproduced", "candidate": "inconclusive"}[row["seed"]], row["path"]
    finally:
        server.shutdown()
        server.server_close()


# --- each session is shown signed in, before the reads and after them ---------------------
# The swap and seed modes took any 2xx that set the named cookie as a session. Many applications give every visitor a
# cookie and answer a wrong password 200 with the form again, so an actor that never signed in was refused the object and a
# real access hole was dropped as safe. Now the tool asks the signed scope's check path with each session, and with none,
# before the reads and after them. Each test below failed before: the line had no checks, and the run went on.
# Only a refusal needs that proof. What the actor did read stands whatever a check
# shows, so a page that anyone gets ends the seed mode alone, before its write, and the last check only records.


@pytest.mark.parametrize("mode", ["swap", "seed"])
def test_each_session_and_a_request_with_none_ask_the_check_path_before_the_reads_and_after(lab, mode):
    owner, actor = Account(), Account()
    replies = two_accounts(owner, actor) if mode == "swap" else Seeded(owner, actor).replies()
    with lab(replies, counted=True) as server:
        port = server.port
        proc, line = (run_swap(swap_argv(port), owner.stdin() + actor.stdin()) if mode == "swap"
                      else run_seed(seed_argv(port), owner.stdin() + actor.stdin()))
        order = [r[0].split(b" ", 2)[1] for r in server.requests]
        sent = checks(server)
    assert line["error"] is None and line["checks"] == [SHOWN, SHOWN]
    head = f"GET {CHECK_PATH} HTTP/1.1\r\nHost: {TARGET}:{port}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
    wanted = [(head + f"Cookie: token={owner.session}\r\nConnection: close\r\n\r\n").encode(),
              (head + f"Cookie: token={actor.session}\r\nConnection: close\r\n\r\n").encode(),
              (head + "Connection: close\r\n\r\n").encode()]
    assert sent == wanted * 2
    # Right after the two sign-ins, before the seed's write, and after the last read.
    assert order[2:5] == [CHECK_PATH.encode()] * 3 == order[-3:] and CHECK_PATH.encode() not in order[5:-3]
    assert leaked(proc, [*owner.all(), *actor.all()]) == []


class Visitor(Account):
    """An account whose sign-in failed, though its reply reads as one: 200, and the cookie every visitor gets."""


@pytest.mark.parametrize("mode", ["swap", "seed"])
@pytest.mark.parametrize("who", ["owner", "actor"])
@pytest.mark.parametrize("page", [reply(401, (), b"no"), reply(302, (("Location", "/login"),)), reply(500, (), b"no")])
def test_an_account_that_never_signed_in_ends_the_run_with_no_read_and_no_write(lab, mode, who, page):
    owner, actor = (Visitor() if who == "owner" else Account()), (Visitor() if who == "actor" else Account())
    replies = two_accounts(owner, actor) if mode == "swap" else Seeded(owner, actor, leaks=False).replies()
    good = signed_in_only(*(one for one in (owner, actor) if not isinstance(one, Visitor)))
    replies[("GET", CHECK_PATH)] = lambda head, body: good(head, body) if b"token=" in head and good(head, body).startswith(b"HTTP/1.1 200") else page
    with lab(replies, counted=True) as server:
        _, line = (run_swap(swap_argv(server.port), owner.stdin() + actor.stdin()) if mode == "swap"
                   else run_seed(seed_argv(server.port), owner.stdin() + actor.stdin()))
        requests = unchecked(server)
    status = int(page.split(b" ", 2)[1])
    assert line["error"] == "check_refused" and line["rounds"] is None
    assert line["checks"] == [{"owner": 200, "actor": 200, "none": status} | {who: status}]
    # The sign-ins alone: no read whose refusal could pass for a control that works, and no write to the owner's object.
    assert [r[0].split(b" ", 1)[0] for r in requests] == [b"POST", b"POST"]


def its_object(owner: Account, actor: Account, reads: bool):
    """The owner's object: its owner gets it, the actor too when `reads`, and a request with no session is refused."""
    def page(head: bytes, body: bytes) -> bytes:
        if f"token={owner.session}".encode() in head or (reads and f"token={actor.session}".encode() in head):
            return reply(200, (), json.dumps({"text": MARKER}).encode())
        return reply(403 if b"token=" in head else 401, (), b'{"error": "not yours"}')
    return page


def judged(mode: str, line: dict) -> tuple[str, str]:
    """The judge's verdict on a run's line, as knight verify reads it from the call's record."""
    from knight.verify import access

    return access.judge(line, marked=True, echoed=False) if mode == "swap" else access.judge_seed(line)


# Juice Shop's own /rest/user/whoami answers 200 to a request with no session, so a 2xx there shows nothing.
ANYONES = reply(200, (), b'{"user":{}}')


def test_a_seed_on_a_check_page_that_anyone_gets_writes_nothing(lab):
    owner, actor = Account(), Account()
    with lab({**Seeded(owner, actor).replies(), ("GET", CHECK_PATH): ANYONES}, counted=True) as server:
        _, line = run_seed(seed_argv(server.port), owner.stdin() + actor.stdin())
        requests, asked = unchecked(server), len(checks(server))
    assert line == {**dict.fromkeys(SEED_LINE_KEYS[:-1]), "owner_signin_status": 200, "actor_signin_status": 200,
                    "checks": [{**SHOWN, "none": 200}], "error": "check_open"}
    assert [r[0].split(b" ", 1)[0] for r in requests] == [b"POST", b"POST"] and asked == 3


@pytest.mark.parametrize("reads", [True, False])
def test_a_swap_on_a_check_page_that_anyone_gets_keeps_what_the_actor_read_and_counts_no_refusal(lab, reads):
    from knight.verify import access

    owner, actor = Account(), Account()
    with lab({**two_accounts(owner, actor, its_object(owner, actor, reads)), ("GET", CHECK_PATH): ANYONES}, counted=True) as server:
        _, line = run_swap(swap_argv(server.port), owner.stdin() + actor.stdin())
    assert line["error"] is None and line["checks"] == [{**SHOWN, "none": 200}] * 2 and len(line["rounds"]) == 3
    assert judged("swap", line) == (("reproduced", access.ACTOR_READS) if reads else ("inconclusive", access.UNCHECKED))


# The last check's faults: a session that ended during the reads, and a request with no whole reply, each of the target's.
LAST_CHECKS = {"ended": (reply(401, (), b"expired"), 401), "no reply": (b"", None), "cut short": (reply(200, (), b"x" * 40)[:-20], None)}


@pytest.mark.parametrize("mode", ["swap", "seed"])
@pytest.mark.parametrize("reads", [True, False])
@pytest.mark.parametrize("fault", list(LAST_CHECKS))
def test_a_last_check_that_fails_keeps_what_the_actor_read_and_counts_no_refusal(lab, mode, reads, fault):
    from knight.verify import access

    owner, actor = Account(), Account()
    state = {"checks": 0}
    known, (page, status) = signed_in_only(owner, actor), LAST_CHECKS[fault]

    def failing(head: bytes, body: bytes) -> bytes:
        state["checks"] += 1
        return page if state["checks"] > 3 and actor.session.encode() in head else known(head, body)
    replies = two_accounts(owner, actor, its_object(owner, actor, reads)) if mode == "swap" else Seeded(owner, actor, leaks=reads).replies()
    with lab({**replies, ("GET", CHECK_PATH): failing}, counted=True) as server:
        _, line = (run_swap(swap_argv(server.port), owner.stdin() + actor.stdin()) if mode == "swap"
                   else run_seed(seed_argv(server.port), owner.stdin() + actor.stdin()))
        asked = len(checks(server))
    # The run ends whole: a fault here once ended it in an error word, and a hole the reads had shown was filed nowhere.
    assert line["error"] is None and len(line["rounds"]) == 3 and asked == 6
    assert line["checks"] == [SHOWN, {**SHOWN, "actor": status}]
    wanted = access.ACTOR_READS if mode == "swap" else access.CANARY_READS
    assert judged(mode, line) == (("reproduced", wanted) if reads else ("inconclusive", access.UNCHECKED))


def test_a_first_check_with_no_whole_reply_ends_the_run_before_any_read(lab):
    owner, actor = Account(), Account()
    with lab({**two_accounts(owner, actor), ("GET", CHECK_PATH): b""}) as server:
        _, line = run_swap(swap_argv(server.port), owner.stdin() + actor.stdin())
        requests = unchecked(server)
    assert line["error"] == "bad_reply" and line["checks"] == [] and line["rounds"] is None and len(requests) == 2


def test_a_last_check_whose_reply_fails_zeroes_its_request_and_its_reply_before_it_returns(tool, monkeypatch):
    made: list[bytearray] = []
    real_joined, real_reply = tool._joined, tool.Reply

    def joined(parts: list) -> bytearray:
        made.append(real_joined(parts))
        return made[-1]

    def made_reply() -> object:
        one = real_reply()
        made.append(one.buffer)
        return one

    def cut(a: dict, request: bytearray, one: object, head: bool = False) -> None:
        one.buffer[:4] = b"part"
        raise tool.Stop("bad_reply")
    for name, value in (("_joined", joined), ("Reply", made_reply), ("exchange", cut)):
        monkeypatch.setattr(tool, name, value)
    a = {"check_path": CHECK_PATH, "host_header": TARGET, "session_kind": "cookie", "session_name": "token", "session_send": "header"}
    held: list[bytearray] = []
    seen: list[dict] = []
    tool.check_sessions(a, bytearray(b"owner-session"), bytearray(b"actor-session"), held, seen, last=True)
    assert seen == [{"owner": None, "actor": None, "none": None}]
    assert len(made) == 6 and all(not any(buffer) for buffer in made) and all(any(buffer is h for h in held) for buffer in made)
    with pytest.raises(tool.Stop) as stopped:
        tool.check_sessions(a, bytearray(b"owner-session"), bytearray(b"actor-session"), held, seen)
    assert stopped.value.word == "bad_reply" and len(seen) == 1


@pytest.mark.parametrize("make, name", [(lambda **c: swap_line(**c), "swap_v1"), (lambda **c: seed_line(**c), "seed_v1")], ids=["swap", "seed"])
def test_the_parsers_hold_the_checks_to_the_word_the_run_ended_with(make, name):
    read = getattr(parse, name)
    bad, open_, silent = {**SHOWN, "actor": 401}, {**SHOWN, "none": 200}, dict.fromkeys(SHOWN)
    seed = name == "seed_v1"
    before = dict(rounds=None, seed_status=None, canary_sha256=None) if seed else dict(rounds=None)
    part = dict(rounds=[SEED_ROUND if seed else ONE_ROUND])
    # A first check that anyone passes ends the seed mode, which writes nothing on it, and never the swap mode.
    opened = (make(checks=[open_], error="check_open", **before),) if seed else (
        make(checks=[open_, open_]), make(checks=[open_, bad]), make(checks=[open_], error="timeout", **part))
    for line in (*opened, make(checks=[bad], error="check_refused", **before), make(checks=[SHOWN, bad]), make(checks=[SHOWN, open_]),
                 make(checks=[SHOWN, silent]), make(checks=[SHOWN], error="timeout", **part), make(checks=[], error="timeout", **before)):
        assert read(swap_bytes(line)) == [line], line["checks"]
    never = ((dict(checks=[open_, SHOWN]), "error does not agree with checks"),
             (dict(checks=[open_], error="timeout", **before), "error does not agree with checks"),
             (dict(checks=[open_], error="check_open", seed_status=None, rounds=None), "canary_sha256 does not agree with checks"),
             (dict(checks=[SHOWN], error="check_open", **before), "error does not agree with checks")) if seed else (
             (dict(checks=[open_], error="check_open", **before), "error is not a word of its closed set"),)
    for change, words in (*never, (dict(checks=[SHOWN]), "error does not agree with checks"),
                          (dict(checks=[SHOWN, bad], error="check_refused"), "error does not agree with rounds"),
                          (dict(checks=[SHOWN], error="check_refused", **before), "error does not agree with checks"),
                          (dict(checks=[SHOWN, SHOWN], error="timeout", **part), "error does not agree with checks"),
                          (dict(checks=[bad, SHOWN]), "error does not agree with checks"),
                          (dict(checks=[bad], error="timeout", **before), "error does not agree with checks"),
                          (dict(checks=[bad], error="check_refused", **part), "rounds does not agree with checks"),
                          (dict(checks=[], error="timeout", **part), "rounds does not agree with checks"),
                          (dict(checks=[]), "error does not agree with checks"),
                          (dict(checks=None), "error does not agree with checks"),
                          (dict(checks=[SHOWN] * 3), "checks is not a list of at most 2 checks"),
                          (dict(checks="lab-canary"), "checks is not a list of at most 2 checks"),
                          (dict(checks=[{**SHOWN, "actor": None}] * 2), "checks item 0 actor"),
                          (dict(checks=[{**SHOWN, "actor": "lab-canary"}] * 2), "checks item 0 actor"),
                          (dict(checks=[SHOWN, {**SHOWN, "actor": "lab-canary"}]), "checks item 1 actor"),
                          (dict(checks=[{"actor": 200, "owner": 200, "none": 401}] * 2), "checks item 0 does not hold"),
                          (dict(checks=[SHOWN, SHOWN], rounds=[], error="timeout"), "error does not agree with checks"),
                          (dict(checks=[SHOWN], error="bad_frame", owner_signin_status=None, actor_signin_status=None, **before),
                           "error does not agree with the other keys")):
        with pytest.raises(parse.ParseError) as refused:
            read(swap_bytes(make(**change)))
        assert words in str(refused.value) and "lab-canary" not in str(refused.value), change
    # The line an image from before the checks prints is refused: the harness and its image change together.
    old = {key: value for key, value in make().items() if key != "checks"}
    with pytest.raises(parse.ParseError, match="exactly the keys"):
        read(swap_bytes(old))


# --- The upgrade mode --------------------------------------------------------------------------
# One run signs in as one test account, reads five closed words from the session cookie's attributes, then asks one
# WebSocket endpoint for a socket three rounds in turn: signed in with the target's own Origin, signed in with a fixed
# foreign Origin, and with no session and that foreign Origin. It reads each reply's head alone, closes, and never
# writes a frame. Each test below failed before, test_the_signin_and_swap_lines_keep_their_keys excepted: the tool had
# no --upgrade mode, so its line was the sign-in mode's bad_argument line. That test passed before as well, as it holds
# the two lines that existed then.

UPGRADE_LINE_KEYS = ["signin_status", "samesite", "secure", "partitioned", "path", "kept", "rounds", "error", "nonce"]
HANDSHAKE_KEYS = ["status", "upgrade_ok", "accept_ok", "head_sha256", "head_bytes", "request_sha256"]
UPGRADE_WORDS = {*(w for w in parse.SIGNIN_ERRORS if w not in ("check_refused", "check_open")), "not_cookie_session", "head_too_large"}
SOCKET_PATH = "/ws"
FOREIGN = "https://knight-foreign.invalid"
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# Each round's handshakes, in order. The own one; the signed-in foreign one without Fetch Metadata
# (Chrome's shape) and with it (Firefox's); and the foreign one with no session and no Fetch Metadata.
UPGRADE_WHO = ("own", "foreign_plain", "foreign_fetch", "none")


def upgrade_argv(port: int, /, **change: str | None) -> list[str]:
    """The upgrade mode's arguments: the sign-in step's flags but the check path, then the socket's path; `change`
    replaces or drops a value, a key's underscores standing for the flag's dashes."""
    flags = {
        "address": "127.0.0.1", "host_header": f"{TARGET}:{port}", "target": TARGET, "scheme": "http", "port": str(port),
        "kind": "json", "path": SIGNIN_PATH, "username_field": "email", "password_field": "password",
        "session_kind": "cookie", "session_name": "token", "session_send": "header", "socket_path": SOCKET_PATH,
    }
    flags.update(change)
    out = ["--upgrade"]
    for name, value in flags.items():
        if value is not None:
            out += [f"--{name.replace('_', '-')}", value]
    return out


def upgrade_line(out: bytes) -> dict:
    """The upgrade mode's one line, checked: exactly one JSON line of UPGRADE_LINE_KEYS in order, the nonce last and of
    its form, an error word of the mode's own list, and each round finished the four handshakes of HANDSHAKE_KEYS.
    Returns the line without its nonce."""
    assert out.endswith(b"\n") and out.count(b"\n") == 1, out[:300]
    line = json.loads(out)
    assert list(line) == UPGRADE_LINE_KEYS and NONCE.fullmatch(line["nonce"])
    assert line["error"] is None or line["error"] in UPGRADE_WORDS, line["error"]
    assert line["rounds"] is None or (isinstance(line["rounds"], list) and len(line["rounds"]) <= 3)
    for one in line["rounds"] or []:
        assert list(one) == list(UPGRADE_WHO) and all(list(one[who]) == HANDSHAKE_KEYS for who in one)
    return {key: line[key] for key in UPGRADE_LINE_KEYS[:-1]}


def run_upgrade(args: list[str], stdin: bytes) -> tuple[subprocess.CompletedProcess, dict]:
    """The tool's upgrade run as a process: exit 0, nothing on standard error, and its one line, checked."""
    proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=stdin, capture_output=True,
                          timeout=120, check=False, env=childenv.child_env(HOME[-1]))
    assert proc.returncode == 0 and proc.stderr == b"", proc.stderr[:300]
    return proc, upgrade_line(proc.stdout)


def upgrade_in_process(mod, capsys, monkeypatch, args: list[str], stdin: bytes, *,
                       gap: float | None = 0) -> tuple[str, dict]:
    """One upgrade run in this process with `gap` between rounds, no gap unless asked; None leaves the tool's own
    GAP_SECONDS, for a test that spies on the sleep. Exit 0, nothing on standard error, and its one line, checked.
    Returns what it printed and the line without its nonce."""
    if gap is not None:
        monkeypatch.setattr(mod, "GAP_SECONDS", gap)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(stdin))))
    code = mod.main(args)
    out, err = capsys.readouterr()
    assert code == 0 and err == "", (out, err)
    return out, upgrade_line(out.encode())


def header_values(head: bytes, name: bytes) -> list[bytes]:
    return [value.strip() for row in head.split(b"\r\n")[1:] for key, _, value in [row.partition(b":")]
            if key.strip().lower() == name]


def accept_for(key: bytes) -> bytes:
    """RFC 6455 section 4.2.2: the base64 of the SHA-1 of the key and the protocol's fixed name."""
    return base64.b64encode(hashlib.sha1(key + WS_GUID).digest())


def switching(tail: bytes = b"", accept: bytes | bool | None = None, upgrade: bytes | None = b"websocket",
              connection: bytes | None = b"Upgrade", extra: bytes = b""):
    """A 101 reply to a handshake's head: Upgrade, Connection and the right accept, each left out when None (the
    accept when False, or replaced by `accept`), `extra` header lines, then `tail` after the blank line."""
    def answer(head: bytes) -> bytes:
        (key,) = header_values(head, b"sec-websocket-key")
        rows = [b"HTTP/1.1 101 Switching Protocols"]
        rows += [b"Upgrade: " + upgrade] if upgrade is not None else []
        rows += [b"Connection: " + connection] if connection is not None else []
        if accept is not False:
            rows.append(b"Sec-WebSocket-Accept: " + (accept_for(key) if accept is None or accept is True else accept))
        return b"\r\n".join(rows) + b"\r\n" + extra + b"\r\n" + tail
    return answer


class WSLab:
    """A loopback server that keeps every byte each connection sends, in the order the connections came. It answers
    the sign-in's POST with `signin` and any other request with `upgrade(head)`, then reads on until the client
    closes, so a byte the tool wrote after a head would be kept too."""

    def __init__(self, signin: bytes, upgrade=None) -> None:
        self.signin, self.upgrade = signin, upgrade or switching()
        self.connections: list[bytearray] = []
        self.ended = 0
        self.lock = threading.Lock()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                got = bytearray()
                with outer.lock:
                    outer.connections.append(got)
                sock = self.request
                sock.settimeout(10)
                try:
                    while (end := got.find(b"\r\n\r\n")) < 0:
                        chunk = sock.recv(65536)
                        if not chunk:
                            return
                        got += chunk
                    head = bytes(got[:end + 4])
                    if head.startswith(b"POST "):
                        (length,) = header_values(head, b"content-length")
                        while len(got) < end + 4 + int(length):
                            chunk = sock.recv(65536)
                            if not chunk:
                                return
                            got += chunk
                        sock.sendall(outer.signin)
                    else:
                        sock.sendall(outer.upgrade(head))
                    while chunk := sock.recv(65536):
                        got += chunk
                except OSError:
                    pass
                finally:
                    with outer.lock:
                        outer.ended += 1

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]

    def __enter__(self) -> WSLab:
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        wait = threading.Event()
        for _ in range(500):
            with self.lock:
                if self.ended >= len(self.connections):
                    break
            wait.wait(0.02)
        self.server.shutdown()
        self.server.server_close()

    def heads(self) -> list[bytes]:
        """Every connection's bytes after the sign-in's."""
        return [bytes(c) for c in self.connections[1:]]


def cookie_reply(acct: Account, attributes: str, name: str = "token") -> bytes:
    """The sign-in's reply, setting the session cookie `name` with `attributes` after its value."""
    return reply(200, (("Set-Cookie", f"{name}={acct.session}{attributes}"), ("X-Echo", acct.leak)),
                 json.dumps({"echo": acct.leak}).encode())


def expected_head(port: int, key: bytes, origin: str, session: str | None, site: str | None,
                  host: str | None = None) -> bytes:
    """A handshake's head as the tool writes it; `site` None writes no Sec-Fetch-* line at all."""
    host = host or f"{TARGET}:{port}"
    fetch = (f"Sec-Fetch-Site: {site}\r\nSec-Fetch-Mode: websocket\r\nSec-Fetch-Dest: empty\r\n"
             if site is not None else "")
    text = (f"GET {SOCKET_PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key.decode()}\r\n"
            f"Origin: {origin}\r\n" + fetch
            + (f"Cookie: token={session}\r\n" if session is not None else "") + "\r\n")
    return text.encode()


def test_upgrade_sends_twelve_handshakes_and_no_frame():
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        port = server.port
        proc, line = run_upgrade(upgrade_argv(port), acct.stdin())
    heads = server.heads()
    assert line["error"] is None and line["signin_status"] == 200 and len(line["rounds"]) == 3
    # The sign-in's POST, then twelve handshakes, each on a connection of its own, and not one byte after any head.
    assert len(server.connections) == 13 and server.connections[0].startswith(f"POST {SIGNIN_PATH} HTTP/1.1".encode())
    keys = [header_values(head, b"sec-websocket-key")[0] for head in heads]
    assert len(heads) == 12 and len(set(keys)) == 12 and all(len(base64.b64decode(k, validate=True)) == 16 for k in keys)
    own = f"http://{TARGET}:{port}"
    shapes = (("own", own, acct.session, "same-origin"), ("foreign_plain", FOREIGN, acct.session, None),
              ("foreign_fetch", FOREIGN, acct.session, "cross-site"), ("none", FOREIGN, None, None))
    assert tuple(who for who, *_ in shapes) == UPGRADE_WHO
    for n, one in enumerate(line["rounds"]):
        for m, (who, origin, session, site) in enumerate(shapes):
            head, key = heads[4 * n + m], keys[4 * n + m]
            assert head == expected_head(port, key, origin, session, site), (who, head)
            answered = switching()(head)
            shown = head.replace(acct.session.encode(), b"[session]")
            assert one[who] == {"status": 101, "upgrade_ok": True, "accept_ok": True, "head_sha256": sha(answered),
                                "head_bytes": len(answered), "request_sha256": sha(shown)}, who
    # Path=/ and HttpOnly: no SameSite, no Secure, no Partitioned, a path that covers /ws, and a cookie a browser keeps.
    assert {k: line[k] for k in ("samesite", "secure", "partitioned", "path", "kept")} == {
        "samesite": "absent", "secure": False, "partitioned": False, "path": "covers", "kept": True}
    assert leaked(proc, acct.all()) == []


def test_round_b_origin_is_the_fixed_foreign_name(tool, capsys, monkeypatch):
    acct = Account()
    for host, origin in ((None, None), (TARGET, f"http://{TARGET}")):
        with WSLab(acct.signed_in()) as server:
            args = upgrade_argv(server.port) if host is None else upgrade_argv(server.port, host_header=host)
            _, line = upgrade_in_process(tool, capsys, monkeypatch, args, acct.stdin())
        own = origin or f"http://{TARGET}:{server.port}"
        origins = [header_values(head, b"origin") for head in server.heads()]
        assert line["error"] is None and origins == [[own.encode()], [FOREIGN.encode()], [FOREIGN.encode()],
                                                     [FOREIGN.encode()]] * 3
    # The foreign name is a constant of the tool, and no flag names another.
    assert tool.FOREIGN_ORIGIN == FOREIGN.encode()
    with WSLab(acct.signed_in()) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port, origin="https://elsewhere.test"),
                                     acct.stdin())
    assert line["error"] == "bad_argument" and server.connections == []


@pytest.mark.parametrize("change", [{"session_kind": "bearer"}, {"session_send": "cookie:sid"},
                                    {"session_kind": "bearer", "session_send": "cookie:sid"}])
def test_a_bearer_session_is_refused_before_any_connection(change):
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        proc, line = run_upgrade(upgrade_argv(server.port, **change), acct.stdin())
    assert server.connections == []
    assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": "not_cookie_session"}
    assert leaked(proc, acct.all()) == []


def test_a_byte_after_the_blank_line_is_never_read(tool, capsys, monkeypatch):
    # The server sends a frame in the 101's packet, a canary in it: the head's hash and length are the head's alone.
    acct = Account()
    tail = b"\x81\x1b" + acct.leak.encode()
    with WSLab(acct.signed_in(), switching(tail=tail)) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    heads = server.heads()
    assert line["error"] is None and len(heads) == 12
    for n, one in enumerate(line["rounds"]):
        for m, who in enumerate(UPGRADE_WHO):
            alone = switching()(heads[4 * n + m])
            assert (one[who]["head_sha256"], one[who]["head_bytes"]) == (sha(alone), len(alone))
    assert all(secret not in out for secret in acct.all())


def padded(total: int):
    """A 101 whose head, through its blank line, is `total` bytes long."""
    def answer(head: bytes) -> bytes:
        base = len(switching(extra=b"X-Pad: \r\n")(head))
        return switching(extra=b"X-Pad: " + b"a" * (total - base) + b"\r\n")(head)
    return answer


def test_a_head_past_its_cap_is_refused(tool, capsys, monkeypatch):
    acct = Account()
    assert tool.UPGRADE_HEAD_MAX == 16 * 1024
    with WSLab(acct.signed_in(), padded(16 * 1024)) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] is None and {one[who]["head_bytes"] for one in line["rounds"] for who in one} == {16 * 1024}
    with WSLab(acct.signed_in(), padded(16 * 1024 + 1)) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] == "head_too_large" and line["rounds"] == [] and line["signin_status"] == 200
    assert len(server.connections) == 2 and "a" * 64 not in out


@pytest.mark.parametrize("answer, status, accept_ok", [
    (switching(accept=base64.b64encode(b"x" * 20)), 101, False),
    (switching(accept=False), 101, False),
    (lambda head: switching(accept=switching()(head).split(b"Accept: ")[1].split(b"\r\n")[0].lower())(head), 101, False),
    (lambda head: reply(403, body=b"forbidden", reason="Forbidden"), 403, None),
    (lambda head: reply(200, body=b"a page"), 200, None),
])
def test_a_wrong_accept_is_recorded_as_wrong(tool, capsys, monkeypatch, answer, status, accept_ok):
    acct = Account()
    with WSLab(acct.signed_in(), answer) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] is None and len(line["rounds"]) == 3
    assert {(one[who]["status"], one[who]["accept_ok"]) for one in line["rounds"] for who in one} == {(status, accept_ok)}


@pytest.mark.parametrize("change, upgrade_ok", [
    ({"upgrade": None}, False),
    ({"connection": None}, False),
    ({"upgrade": b"h2c"}, False),
    ({"connection": b"keep-alive"}, False),
    ({"connection": b"upgraded"}, False),
    ({"upgrade": b"WebSocket"}, True),
    ({"connection": b"keep-alive, UPGRADE"}, True),
    ({}, True),
])
def test_a_missing_upgrade_or_connection_header_is_recorded_as_missing(tool, capsys, monkeypatch, change, upgrade_ok):
    acct = Account()
    with WSLab(acct.signed_in(), switching(**change)) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] is None
    assert {(one[who]["upgrade_ok"], one[who]["accept_ok"]) for one in line["rounds"] for who in one} == {(upgrade_ok, True)}


def cookie_words(tool, capsys, monkeypatch, attributes: str, name: str = "token", **change: str) -> dict:
    """The five cookie words of one upgrade run whose sign-in sets the cookie `name` with `attributes`."""
    acct = Account()
    with WSLab(cookie_reply(acct, attributes, name)) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port, session_name=name, **change),
                                       acct.stdin())
    assert line["error"] is None and len(line["rounds"]) == 3
    assert all(secret not in out for secret in acct.all())
    return {k: line[k] for k in ("samesite", "secure", "partitioned", "path", "kept")}


@pytest.mark.parametrize("attributes, word", [
    ("; SameSite=None; Secure", "none"),
    ("; samesite=LAX", "lax"),
    ("; SameSite=Strict", "strict"),
    ("; Path=/; HttpOnly", "absent"),
    ("", "absent"),
    ("; SameSiteX=lax", "absent"),
    ("; SameSite=Bogus", "other"),
    ("; SameSite", "other"),
    ("; SameSite=", "other"),
    ("; SameSite=Lax; SameSite=Strict", "other"),
    ("; SameSite=Lax; samesite=lax", "other"),
    (";  \tSAMESITE \t=\t nOnE ", "none"),
])
def test_samesite_words_are_closed(tool, capsys, monkeypatch, attributes, word):
    assert cookie_words(tool, capsys, monkeypatch, attributes)["samesite"] == word


@pytest.mark.parametrize("attributes, partitioned, secure", [
    ("", False, False),
    ("; Partitioned", True, False),
    ("; partitioned; Partitioned", True, False),
    ("; Partitioned=1", True, False),
    ("; NotPartitioned; Partitionedx", False, False),
    ("; Secure", False, True),
    ("; \tsECURE ", False, True),
    ("; Securex; xSecure", False, False),
    ("; Secure; Partitioned; SameSite=None", True, True),
])
def test_partitioned_is_read_as_a_closed_word(tool, capsys, monkeypatch, attributes, partitioned, secure):
    words = cookie_words(tool, capsys, monkeypatch, attributes)
    assert (words["partitioned"], words["secure"]) == (partitioned, secure)


@pytest.mark.parametrize("attributes, signin_path, socket_path, word", [
    ("", "/api/login", "/ws", "outside"),
    ("; Path=/", "/api/login", "/ws", "covers"),
    ("; Path=/ws", "/api/login", "/ws", "covers"),
    ("; Path=/ws", "/api/login", "/ws/x", "covers"),
    ("; Path=/ws", "/api/login", "/wsx", "outside"),
    ("; Path=/ws/", "/api/login", "/ws", "outside"),
    ("; Path=/ws/", "/api/login", "/ws/x", "covers"),
    ("; Path=/ws", "/api/login", "/ws?room=1", "covers"),
    ("; Path=/ws", "/api/login", "/WS", "outside"),
    ("; path = /ws ", "/api/login", "/ws", "covers"),
    ("", "/ws/login", "/ws/chat", "covers"),
    ("", "/login", "/ws", "covers"),
    ("", "/api/login", "/api", "covers"),
    ("", "/api/login", "/apix", "outside"),
    ("; Path=/ws; Path=/", "/api/login", "/ws", "outside"),
    ("; Path=/; Path=/", "/api/login", "/ws", "outside"),
])
def test_the_path_word_is_covers_or_outside_by_the_path_match_rule(tool, capsys, monkeypatch, attributes, signin_path,
                                                                    socket_path, word):
    got = cookie_words(tool, capsys, monkeypatch, attributes, path=signin_path, socket_path=socket_path)
    assert got["path"] == word


@pytest.mark.parametrize("attributes, signin_path, word", [
    ("; Path=", "/api/login", "outside"),
    ("; Path=", "/login", "covers"),
    ("; Path", "/api/login", "outside"),
    ("; Path=ws", "/api/login", "outside"),
    ("; Path=ws", "/login", "covers"),
])
def test_an_empty_path_attribute_reads_as_absent(tool, capsys, monkeypatch, attributes, signin_path, word):
    assert cookie_words(tool, capsys, monkeypatch, attributes, path=signin_path)["path"] == word


# kept: whether a browser would store the cookie at all. A cookie it rejects or evicts at once read as
# samesite absent or none, path covers, and the tool still sent it itself, so a socket that opened would read as
# reproduced. TARGET is shop.knight-lab.test, and Path=/ makes each path word covers.
PLAIN = {"samesite": "absent", "secure": False, "partitioned": False, "path": "covers"}
SECURE = {**PLAIN, "secure": True}


@pytest.mark.parametrize("attributes, name, words", [
    ("; Path=/; Domain=other.example", "token", PLAIN),
    ("; Path=/; Domain=test", "token", PLAIN),
    ("; Path=/; Domain=knight-lab.test; Domain=knight-lab.test", "token", PLAIN),
    ("; Path=/; Max-Age=0", "token", PLAIN),
    ("; Path=/; Max-Age=-1", "token", PLAIN),
    ("; Path=/; Max-Age=abc", "token", PLAIN),
    ("; Path=/; Max-Age=" + "1" * 4301, "token", PLAIN),
    ("; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "token", PLAIN),
    ("; Path=/; Expires=the day after tomorrow", "token", PLAIN),
    ("; Secure; Path=/ws", "__Host-token", SECURE),
    ("; Secure; Path=/; Domain=shop.knight-lab.test", "__Host-token", SECURE),
    ("; Path=/", "__Secure-token", PLAIN),
    ("; Secure; Path=/; Domain=shop.knight-lab.test", "__HOST-token", SECURE),
    ("; Path=/; Note=a\x00b", "token", PLAIN),
    ("; Path=/; Note=a\nb", "token", PLAIN),
    ("; Path=/; Note=a\x7fb", "token", PLAIN),
])
def test_kept_is_false_for_a_cookie_a_browser_would_not_keep(tool, capsys, monkeypatch, attributes, name, words):
    assert cookie_words(tool, capsys, monkeypatch, attributes, name) == {**words, "kept": False}


@pytest.mark.parametrize("attributes, name, words", [
    ("; Path=/", "token", PLAIN),
    ("; Path=/; Domain=shop.knight-lab.test", "token", PLAIN),
    ("; Path=/; Domain=.knight-lab.test", "token", PLAIN),
    ("; Path=/; Max-Age=3600", "token", PLAIN),
    ("; Path=/; Max-Age=" + "9" * 18, "token", PLAIN),
    ("; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT", "token", PLAIN),
    ("; Path=/; Expires=Wed, 21-Oct-2099 07:28:00 GMT", "token", PLAIN),
    ("; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "token", PLAIN),
    ("; Secure; Path=/", "__Host-token", SECURE),
    ("; Path=/; Note=a\tb", "token", PLAIN),
])
def test_kept_is_true_for_a_cookie_a_browser_keeps(tool, capsys, monkeypatch, attributes, name, words):
    assert cookie_words(tool, capsys, monkeypatch, attributes, name) == {**words, "kept": True}


def test_the_request_hash_holds_no_session(tool, capsys, monkeypatch):
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    heads = server.heads()
    sent = [one[who]["request_sha256"] for one in line["rounds"] for who in UPGRADE_WHO]
    session = acct.session.encode()
    # The signed-in requests carry the session, and their hashes cover the placeholder in its place; the one with no
    # session is hashed as sent. No hash is of a request that holds the session.
    assert [session in head for head in heads] == [True, True, True, False] * 3
    assert sent == [sha(head.replace(session, b"[session]")) for head in heads]
    assert not set(sent) & {sha(head) for head in heads if session in head}
    assert sha(session) not in json.dumps(line)


@pytest.mark.parametrize("change, word", [
    ({"proxy": "http://127.0.0.1:3128"}, "proxy_refused"),
    ({"socket_path": "ws"}, "bad_argument"),
    ({"socket_path": "//elsewhere.knight-lab.test/ws"}, "bad_argument"),
    ({"socket_path": "/ws#x"}, "bad_argument"),
    ({"socket_path": "/ws\\x"}, "bad_argument"),
    ({"socket_path": "/ws x"}, "bad_argument"),
    ({"socket_path": "/" + "a" * 1024}, "bad_argument"),
    ({"socket_path": None}, "bad_argument"),
    ({"check_path": CHECK_PATH}, "bad_argument"),
    ({"request_path": OBJECT}, "bad_argument"),
    ({"port": "0"}, "bad_argument"),
])
def test_upgrade_refuses_a_proxy_before_any_connection(change, word):
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        proc, line = run_upgrade(upgrade_argv(server.port, **change), acct.stdin())
    assert server.connections == []
    assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": word}
    assert leaked(proc, acct.all()) == []


@pytest.mark.parametrize("socket_path", ["/api/../ws", "/api/./ws", "/api/%2e%2e/ws", "//x/ws"])
def test_a_socket_path_with_a_dot_segment_or_an_escape_is_refused(socket_path):
    # A browser resolves dot segments and escapes before it sends the request and before it path-matches
    # the cookie, so the path word is only true of a path with none, the profile's object_path rule.
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        proc, line = run_upgrade(upgrade_argv(server.port, socket_path=socket_path), acct.stdin())
    assert server.connections == []
    assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": "bad_argument"}
    assert leaked(proc, acct.all()) == []


def test_the_socket_path_rule_is_the_profiles_object_path_rule(tool):
    from knight import profile

    assert tool.SOCKET_PATH.pattern == profile.OBJECT_PATH.pattern
    assert tool.REQUEST_PATH_MAX == profile.OBJECT_PATH_MAX


def test_upgrade_reads_one_frame_and_no_byte_after_it(tool, capsys, monkeypatch):
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        for stdin in (acct.stdin() + b"x", acct.stdin() + acct.stdin(), frame(b"no-colon"), b""):
            out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), stdin)
            assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": "bad_frame"}
            assert all(secret not in out for secret in acct.all())
    assert server.connections == []


def test_the_session_is_zeroed_when_a_round_fails(tool, capsys, monkeypatch):
    acct = Account()
    zeroed: list[bytearray] = []
    real = tool.zero

    def watch(buffer: bytearray) -> None:
        real(buffer)
        zeroed.append(buffer)
    monkeypatch.setattr(tool, "zero", watch)
    # The session buffer itself, as take_session returned it, so the test holds that very buffer zeroed: a
    # length check held by the canaries' equal lengths alone.
    sessions: list[bytearray] = []
    take = tool.take_session

    def keep(*args, **kwargs) -> bytearray:
        sessions.append(take(*args, **kwargs))
        return sessions[-1]
    monkeypatch.setattr(tool, "take_session", keep)
    state = {"handshakes": 0}

    def flaky(head: bytes) -> bytes:
        state["handshakes"] += 1
        return switching()(head) if state["handshakes"] <= 4 else b"not http\r\n\r\n"
    with WSLab(acct.signed_in(), flaky) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] == "bad_reply" and len(line["rounds"]) == 1 and line["signin_status"] == 200
    # The session was among the buffers zeroed, by identity, and is all zero at the end; the frame was zeroed too, and
    # every buffer the run zeroed is all zero at its end and holds no canary.
    (session,) = sessions
    assert len(session) == len(acct.session) and any(buffer is session for buffer in zeroed) and not any(session)
    assert len(f"{acct.user}:{acct.password}") in [len(buffer) for buffer in zeroed]
    assert all(not any(buffer) for buffer in zeroed)
    for secret in acct.all():
        assert all(secret.encode() not in bytes(buffer) for buffer in zeroed)
        assert secret not in out


def test_the_signin_and_swap_lines_keep_their_keys(tool, lab, capsys, monkeypatch):
    # The cookie words are read in signed_session, which the sign-in and swap modes share (plan r3 note 1): no cookie word gets into either
    # mode's line gains a key, even for a cookie that names every attribute the upgrade mode reads.
    assert tool.SIGNIN_KEYS == tuple(LINE_KEYS) and tool.SWAP_KEYS == tuple(SWAP_LINE_KEYS)
    assert tool.SEND_KEYS == tuple(SEND_KEYS) and tool.SIGNIN_ERRORS == parse.SIGNIN_ERRORS
    owner, actor = Account(), Account()
    attributes = "; Path=/; Secure; Partitioned; SameSite=None"
    with lab({("POST", SIGNIN_PATH): cookie_reply(owner, attributes), ("GET", CHECK_PATH): owner.checked()}) as server:
        record = in_process(tool, capsys, monkeypatch, argv(server.port), owner.stdin())
    assert record["error"] is None and record["session_sha256"] == sha(owner.session)

    def signin(head: bytes, body: bytes) -> bytes:
        return cookie_reply(owner if owner.user.encode() in body else actor, attributes)
    obj = reply(200, (), json.dumps({"text": MARKER}).encode())
    monkeypatch.setattr(tool, "GAP_SECONDS", 0)
    with lab({("POST", SIGNIN_PATH): signin, ("GET", CHECK_PATH): signed_in_only(owner, actor), ("GET", OBJECT): obj}) as server:
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(owner.stdin() + actor.stdin()))))
        assert tool.main(swap_argv(server.port)) == 0
    out = capsys.readouterr().out
    line = json.loads(out)
    assert list(line) == SWAP_LINE_KEYS and line["error"] is None and parse.swap_v1(out.encode()) == [line]


def test_upgrade_over_https_checks_the_bundle_and_rides_the_session_with_each_origin(tool, authority, capsys, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(TARGET)
    sni: list[str | None] = []
    context.sni_callback = lambda sock, name, ctx: sni.append(name)
    acct = Account()

    def answer(message, raw: bytes) -> bytes:
        return cookie_reply(acct, "; Path=/; Secure; SameSite=None") if raw.startswith(b"POST ") else switching()(raw)
    s = TLSStandIn(context, answer)
    try:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(s.port, scheme="https"), acct.stdin())
    finally:
        s.close()
    assert line["error"] is None and line["signin_status"] == 200 and len(line["rounds"]) == 3
    assert (line["samesite"], line["secure"], line["partitioned"], line["path"]) == ("none", True, False, "covers")
    assert s.handshakes == 13 and sni == [TARGET] * 13
    heads = s.requests[1:]
    assert [header_values(h, b"origin") for h in heads] == [[f"https://{TARGET}:{s.port}".encode()], [FOREIGN.encode()],
                                                            [FOREIGN.encode()], [FOREIGN.encode()]] * 3
    assert {(one[who]["status"], one[who]["upgrade_ok"], one[who]["accept_ok"]) for one in line["rounds"] for who in one} == {
        (101, True, True)}
    assert all(secret not in out for secret in acct.all())


def test_upgrade_over_https_with_another_name_ends_tls_failed_and_sends_nothing(tool, authority, capsys, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf("other.knight-lab.test")
    acct = Account()
    s = TLSStandIn(context, lambda message, raw: acct.signed_in())
    try:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(s.port, scheme="https"), acct.stdin())
    finally:
        s.close()
    assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": "tls_failed"}
    assert s.requests == [] and s.handshakes == 0


def test_the_upgrade_profile_names_the_socket_once_and_the_catalog_row_holds_it(tool):
    from knight import accounts, profile, toolkey

    loaded = profile.load("web", "signin", catalog_profile="upgrade")
    data = loaded.data
    assert (data["id"], data["tool"], data["lane"], data["catalog_profile"], data["class"]) == (
        "signin.upgrade", "signin", "web", "upgrade", "verify")
    assert (data["build"], loaded.binary, loaded.credential_delivery, data["reads_key_once"]) == (
        "signin", "/opt/knight/signin.py", "stdin", True)
    assert (data["mode_input"], data["egress_port"], data["capabilities"]) == ("scheme", "port", [])
    assert data["inputs"] == {"scheme": {"type": "enum", "values": ["http", "https"]}, "port": {"type": "port"},
                              "socket": {"type": "object_path"}}
    assert set(data["argv_by_profile"]) == {"http", "https"}
    assert [w if w != "https" else "http" for w in data["argv_by_profile"]["https"]] == data["argv_by_profile"]["http"]
    assert data["argv_by_profile"]["http"] == [
        "signin", "--upgrade", "--address", "{resolved_ip}", "--host-header", "{account.host_header}", "--target",
        "{target}", "--scheme", "http", "--port", "{inputs.port}", "--kind", "{account.kind}", "--path",
        "{account.path}", "--username-field", "{account.username_field}", "--password-field", "{account.pass_field}",
        "--session-kind", "{account.session_kind}", "--session-name", "{account.session_name}", "--session-send",
        "{account.session_send}", "--socket-path", "{inputs.socket}"]
    # The argv the profile builds is the one the tool takes, flag for flag.
    assert [w for w in data["argv_by_profile"]["http"][1:] if w.startswith("--")] == ["--upgrade", *tool.UPGRADE_FLAGS]
    # One sign-in and twelve handshakes, each at its deadline, and the two gaps fit in the container's time.
    assert data["timeout_seconds"] >= 13 * tool.DEADLINE_SECONDS + (tool.ROUNDS - 1) * tool.GAP_SECONDS
    assert data["estimate"] == {"requests_at_least": {"http": 13, "https": 13}}
    # Commit 3a registered the parser, and the profile names it.
    assert data["evidence"] == ["stdout_jsonl"] and data["parser"] == "upgrade_v1"
    # The comment says the check ends at the handshake and that a socket that opens runs the server's own code.
    text = (ROOT / "profiles" / "web" / "signin.upgrade.yaml").read_text(encoding="utf-8")
    assert "on-open" in text and "changes nothing" not in text and "change nothing" not in text
    entry = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["signin"]
    # Current, with every never-auto effect kept.
    assert entry["status"] == "current" and entry["profiles"]["upgrade"] == "verify"
    assert "upgrade" in entry["single_port"] and entry["profile_never_auto"]["upgrade"] == ["credential_use"]
    assert toolkey.Row("web", "signin", "upgrade") in accounts.PROFILES
    assert toolkey.row("web", "signin", "upgrade") is None


def test_the_upgrade_constants_are_the_ones_the_design_names(tool):
    assert tool.UPGRADE_KEYS == tuple(UPGRADE_LINE_KEYS) and tool.HANDSHAKE_KEYS == tuple(HANDSHAKE_KEYS)
    assert set(tool.UPGRADE_ERRORS) == UPGRADE_WORDS and len(tool.UPGRADE_ERRORS) == len(UPGRADE_WORDS)
    assert tool.UPGRADE_FLAGS == (*(f for f in tool.SIGNIN_FLAGS if f != "--check-path"), "--socket-path")
    assert (tool.ROUNDS, tool.GAP_SECONDS, tool.ACCEPT_GUID) == (3, 1, WS_GUID)
    assert tool.UPGRADE_WHO == UPGRADE_WHO
    assert tool.UPGRADE_KEYS[:6] == ("signin_status", "samesite", "secure", "partitioned", "path", "kept")
    # Commit 2b: the Fetch Metadata values a browser's handshake carries (Fetch Metadata sections 2.1 to 2.3).
    assert (tool.FETCH_SITE_OWN, tool.FETCH_SITE_FOREIGN, tool.FETCH_MODE, tool.FETCH_DEST) == (
        b"same-origin", b"cross-site", b"websocket", b"empty")


# --- Fetch Metadata, and a handshake reply that sets the session again ----------------------
# A server that defends its socket with a Fetch Metadata policy lets in a client that sends no
# Sec-Fetch-Site, so a tool that sends none reads a socket every browser is refused as open. A browser's jar
# holds what the latest reply set for a name, so a handshake reply that sets the session's name again with other words
# leaves the sign-in's words describing a cookie no browser still holds. Each test below failed before its fix but
# the two that hold what must not change, the same words kept and another cookie name changing nothing.
#
# Chrome's handshake carries no Sec-Fetch-* line and Firefox's carries three, so each round
# sends the signed-in foreign handshake both ways, and the no-session one with no Fetch Metadata. The tests below moved
# with that shape, and the Max-Age bound and the 600 rule came in with it.

FETCH_NAMES = (b"sec-fetch-site", b"sec-fetch-mode", b"sec-fetch-dest")


def test_each_handshake_sends_the_fetch_metadata_a_browser_sends(tool, capsys, monkeypatch):
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    heads = server.heads()
    assert line["error"] is None and len(heads) == 12
    marked = {"own": b"same-origin", "foreign_plain": None, "foreign_fetch": b"cross-site", "none": None}
    for n, head in enumerate(heads):
        who = UPGRADE_WHO[n % 4]
        site = marked[who]
        if site is None:
            # Chrome's shape and the bare control: no Sec-Fetch- line anywhere in the head, in any case.
            assert b"sec-fetch-" not in head.lower(), (n, who)
            continue
        rows = head.split(b"\r\n")
        (at,) = [i for i, row in enumerate(rows) if row.lower().startswith(b"origin:")]
        # The three lines come right after the Origin, in this order, once each, and no Sec-Fetch-User (section 2.4).
        want = [b"Sec-Fetch-Site: " + site, b"Sec-Fetch-Mode: websocket", b"Sec-Fetch-Dest: empty"]
        assert rows[at + 1:at + 4] == want, (n, who)
        assert [len(header_values(head, name)) for name in FETCH_NAMES] == [1, 1, 1]
        assert header_values(head, b"sec-fetch-user") == []
    # request_sha256 covers the three lines where they are sent, as it covers the rest.
    sent = [one[who]["request_sha256"] for one in line["rounds"] for who in UPGRADE_WHO]
    assert sent == [sha(head.replace(acct.session.encode(), b"[session]")) for head in heads]


class FetchRequest(dict):
    """A handshake's head as web.dev's policy reads it: req['<lower-case header name>'], None when absent, and
    req.method."""

    def __init__(self, head: bytes) -> None:
        super().__init__()
        self.method = head.split(b" ", 1)[0].decode()
        for name in FETCH_NAMES:
            values = header_values(head, name)
            self[name.decode()] = values[0].decode() if values else None


def resource_isolation_policy(req: FetchRequest) -> bool:
    """web.dev's Resource Isolation Policy ("Protect your resources from web attacks with Fetch Metadata"), word for
    word. It checks no Origin."""
    if not req['sec-fetch-site']:
        return True  # Allow this request
    if req['sec-fetch-site'] in ('same-origin', 'same-site', 'none'):
        return True
    if req['sec-fetch-mode'] == 'navigate' and req.method == 'GET' and req['sec-fetch-dest'] not in ('object', 'embed'):
        return True
    # Reject all other requests that are cross-site and not navigational
    return False


def fetch_metadata_socket(head: bytes) -> bytes:
    """A socket server defended by the Resource Isolation Policy alone: 403 for a request the policy rejects, then a
    101 for any request with the session cookie and a 401 for one without. Commit 3b's judge test reuses it."""
    if not resource_isolation_policy(FetchRequest(head)):
        return reply(403, body=b"forbidden", reason="Forbidden")
    if not any(value.startswith(b"token=") for value in header_values(head, b"cookie")):
        return reply(401, body=b"sign in", reason="Unauthorized")
    return switching()(head)


def test_a_fetch_metadata_policy_lets_the_plain_foreign_handshake_in_and_refuses_the_marked_one(tool, capsys,
                                                                                               monkeypatch):
    # The policy lets in a request with no Sec-Fetch-Site, so Chrome's shape opens the socket with the session and
    # Firefox's is refused; the bare control has no session and gets the server's 401. On 2b's head the tool sent
    # only the marked shape and read 403 where a Chrome page opens the socket.
    acct = Account()
    with WSLab(acct.signed_in(), fetch_metadata_socket) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] is None and len(line["rounds"]) == 3
    got = [tuple(one[who]["status"] for who in UPGRADE_WHO) for one in line["rounds"]]
    assert got == [(101, 101, 403, 401)] * 3, got
    assert all(one[who]["upgrade_ok"] and one[who]["accept_ok"] for one in line["rounds"] for who in UPGRADE_WHO[:2])


def origin_checked_socket(head: bytes) -> bytes:
    """A socket server that checks the Origin against its own Host first (403 for any other), then runs
    fetch_metadata_socket. Both foreign shapes are refused and the own one opens: the shape the judge's test reads
    as not reproduced."""
    (host,) = header_values(head, b"host")
    if header_values(head, b"origin") != [b"http://" + host]:
        return reply(403, body=b"forbidden", reason="Forbidden")
    return fetch_metadata_socket(head)


def test_an_origin_check_refuses_both_foreign_handshakes(tool, capsys, monkeypatch):
    acct = Account()
    with WSLab(acct.signed_in(), origin_checked_socket) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] is None and len(line["rounds"]) == 3
    got = [tuple(one[who]["status"] for who in UPGRADE_WHO) for one in line["rounds"]]
    assert got == [(101, 403, 403, 403)] * 3, got


def resetting(at: int, *cookies: str):
    """A 101 to every handshake, the `at`th of the twelve (from 1) also setting each of `cookies`, a Set-Cookie
    value."""
    state = {"handshakes": 0}

    def answer(head: bytes) -> bytes:
        state["handshakes"] += 1
        extra = b"".join(b"Set-Cookie: " + c.encode() + b"\r\n" for c in cookies) if state["handshakes"] == at else b""
        return switching(extra=extra)(head)
    return answer


def reset_words(tool, capsys, monkeypatch, at: int, *cookies: str) -> dict:
    """One upgrade run whose sign-in sets token=<session>; Path=/; HttpOnly, and whose `at`th handshake reply sets
    each of `cookies`, in which {new} stands for a fresh canary value. Returns the five words, after checking the run
    finished and printed no canary."""
    acct, new = Account(), canary()
    with WSLab(acct.signed_in(), resetting(at, *(c.format(new=new) for c in cookies))) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] is None and len(line["rounds"]) == 3 and len(server.heads()) == 12
    assert all(secret not in out for secret in [*acct.all(), new])
    return {k: line[k] for k in ("samesite", "secure", "partitioned", "path", "kept")}


def test_a_handshake_reply_that_sets_the_session_again_as_lax_reads_as_not_kept(tool, capsys, monkeypatch):
    # The own 101 of the first round sets the session's name again with SameSite=Lax: a browser now holds a Lax cookie
    # it would not send from another site, so kept is false, and samesite stays the sign-in's word.
    words = reset_words(tool, capsys, monkeypatch, 1, "token={new}; Path=/; HttpOnly; SameSite=Lax")
    assert words == {**PLAIN, "kept": False}


@pytest.mark.parametrize("at, cookies", [
    (6, ("token={new}; Path=/; HttpOnly; Partitioned",)),
    (12, ("token={new}; Path=/ws/other; HttpOnly",)),
    (5, ("token=; Path=/; Max-Age=0",)),
    (2, ("token={new}; Path=/; HttpOnly", "token={new}; Path=/; HttpOnly")),
    (7, ("token={new}; Path=/; HttpOnly; Max-Age=" + "1" * 4301,)),
], ids=["partitioned", "narrowed-path", "deleted", "set-twice", "max-age-past-the-bound"])
def test_a_handshake_reply_that_sets_the_session_again_with_other_words_reads_as_not_kept(tool, capsys, monkeypatch,
                                                                                          at, cookies):
    # Any of the twelve replies counts, the no-session one (the twelfth) too; a deletion with an empty value does not
    # end the run as no_session; two Set-Cookies of the name in one head count as differing even with the same words;
    # a Max-Age past the 18-digit bound is not of its form, so the cookie reads as not kept and nothing raises.
    words = reset_words(tool, capsys, monkeypatch, at, *cookies)
    assert words == {**PLAIN, "kept": False}


def test_a_handshake_reply_that_sets_the_session_again_with_the_same_words_keeps_it(tool, capsys, monkeypatch):
    # A rolling session: a new value with the same words, in another order and case, changes nothing.
    for at in (1, 6, 12):
        words = reset_words(tool, capsys, monkeypatch, at, "token={new}; httponly; path=/")
        assert words == {**PLAIN, "kept": True}


def test_a_handshake_reply_setting_another_cookie_name_changes_nothing(tool, capsys, monkeypatch):
    words = reset_words(tool, capsys, monkeypatch, 1, "other={new}; SameSite=Lax", "tokens={new}; Max-Age=0",
                              "Token={new}; Partitioned")
    assert words == {**PLAIN, "kept": True}


@pytest.mark.parametrize("at, rounds", [(1, 0), (6, 1), (12, 2)])
def test_a_handshake_status_over_599_ends_the_run_as_bad_reply(tool, capsys, monkeypatch, at, rounds):
    # upgrade_v1 holds a status to 100 to 599, so the tool ends the run on a larger
    # one instead of printing a line its parser refuses. The rounds finished before it stay.
    acct = Account()
    state = {"handshakes": 0}

    def answer(head: bytes) -> bytes:
        state["handshakes"] += 1
        return b"HTTP/1.1 600 Odd\r\nContent-Length: 0\r\n\r\n" if state["handshakes"] == at else switching()(head)
    with WSLab(acct.signed_in(), answer) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line["error"] == "bad_reply" and line["signin_status"] == 200, line
    assert len(line["rounds"]) == rounds and len(server.heads()) == at
    assert all(secret not in out for secret in acct.all())


# --- The upgrade mode against apishop's own sockets --------------------------------------------
# The practice API's real Handler (lab/apishop/server.py) on loopback, with one cookie account of the key's role, and
# the tool in this process with the argv the live run builds from lab/answers/websocket.yaml: the key's host,
# port, scheme, sign-in path, field names and session, so the Host header is apishop.lab.test:8080 and the tool's own
# Origin is the lab's. The upgrade mode takes no --check-path, so the key's check path is held to the handler apart.
# Only the connection is sent to the loopback port. Failed before the fix: apishop had no cookie sign-in, so the
# sign-in got 404 and the run ended no_session.

def test_the_upgrade_mode_against_apishop_judges_open_inconclusive_over_http_and_checked_not_reproduced(tool, capsys, monkeypatch):
    from knight.verify import upgrade

    key = yaml.safe_load((ROOT / "lab" / "answers" / "websocket.yaml").read_text())
    signin = key["signin"]
    spec = importlib.util.spec_from_file_location("apishop_for_the_upgrade", ROOT / "lab" / "apishop" / "server.py")
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        shop = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(shop)
    finally:
        sys.dont_write_bytecode = before
    name, password = canary() + "@lab.test", canary()
    signed = json.dumps({signin["username_field"]: name, signin["password_field"]: password}).encode()
    assert shop.answer("POST", shop.SIGNUP_PATH, json.dumps({"name": name, "password": password, "role": key["role"]}).encode()).status == 201
    # The key's check path names the key's role for the cookie its sign-in path sets.
    given = shop.answer("POST", signin["path"], signed)
    assert given.status == 200, given.body
    held = given.headers["Set-Cookie"].partition(";")[0]
    assert held.partition("=")[0] == signin["session"]["name"]
    assert shop.answer("GET", signin["check_path"], None, cookie=held).body == {"role": key["role"]}
    server = ThreadingHTTPServer(("127.0.0.1", 0), shop.Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    real = socket.create_connection

    def to_the_shop(address, *args, **kwargs):
        return real(("127.0.0.1", port) if address == ("127.0.0.1", signin["port"]) else address, *args, **kwargs)
    monkeypatch.setattr(socket, "create_connection", to_the_shop)
    # Each socket's twelve handshakes follow from its Origin check in the key: the own Origin opens, no session is 401,
    # and a foreign Origin opens where nothing is checked and is 403 where the own one alone is taken. The verdicts
    # are typed here and compared with the key's rows below.
    up, refused, none = (101, True, True), (403, False, None), (401, False, None)
    foreign = {"none": up, "own": refused}
    expected = {"/ws/open": ("inconclusive", upgrade.OVER_HTTP), "/ws/checked": ("not_reproduced", upgrade.NOT_FOR_THIS_ORIGIN)}
    assert [row["path"] for row in key["endpoints"]] == list(expected)
    assert key["port"] == signin["port"] and key["scheme"] == signin["scheme"]
    try:
        for row in key["endpoints"]:
            shakes = {"own": up, "foreign_plain": foreign[row["origin_check"]], "foreign_fetch": foreign[row["origin_check"]],
                      "none": none}
            args = upgrade_argv(signin["port"], host_header=f"{key['host']}:{signin['port']}", target=key["host"],
                                scheme=signin["scheme"], kind=signin["kind"], path=signin["path"],
                                username_field=signin["username_field"], password_field=signin["password_field"],
                                session_kind=signin["session"]["kind"], session_name=signin["session"]["name"],
                                socket_path=row["path"])
            out, line = upgrade_in_process(tool, capsys, monkeypatch, args, frame(f"{name}:{password}".encode()))
            assert (line["signin_status"], line["error"]) == (200, None), line
            assert {word: line[word] for word in key["cookie"]} == key["cookie"]
            assert len(line["rounds"]) == 3
            for one in line["rounds"]:
                assert {who: (one[who]["status"], one[who]["upgrade_ok"], one[who]["accept_ok"]) for who in one} == shakes, row["path"]
            # The tool's real line through the parser and the judge, with the call's scheme.
            assert upgrade.judge(parse.upgrade_v1(out.encode())[0], signin["scheme"]) == expected[row["path"]], row["path"]
            assert name not in out and password not in out
    finally:
        server.shutdown()
        server.server_close()
    # The key says the same: its own Origin is the tool's, its cookie words are the ones read above, and each
    # endpoint's verdict and reason are the judge's.
    assert key["origin"] == f"{signin['scheme']}://{key['host']}:{signin['port']}"
    assert key["cookie"] == {"samesite": "none", "secure": False, "partitioned": False, "path": "covers", "kept": True}
    assert {row["path"]: (row["verdict"], getattr(upgrade, row["reason"].upper())) for row in key["endpoints"]} == expected


# The mutation run of commits 2, 2b and 3a found each check below standing alone in the upgrade mode: with it weakened
# or deleted, every test of this file still passed.

@pytest.mark.parametrize("attributes, change, kept", [
    ("; Path=/; Domain=0.0.1", {"host_header": "127.0.0.1"}, False),
    ("; Path=/; Domain=127.0.0.1", {"host_header": "127.0.0.1"}, True),
    ("; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Expires=Wed, 21 Oct 2099 07:28:00 GMT", {}, False),
], ids=["domain-suffix-of-an-address", "domain-the-address-itself", "expires-twice"])
def test_kept_refuses_a_domain_that_only_ends_an_address_and_expires_named_twice(tool, capsys, monkeypatch, attributes,
                                                                                change, kept):
    # A host that is an address domain-matches itself alone (RFC 6265 section 5.1.3), so Domain=0.0.1 is refused
    # though 127.0.0.1 ends in .0.0.1; Expires named twice is refused even when both dates are to come.
    assert cookie_words(tool, capsys, monkeypatch, attributes, **change) == {**PLAIN, "kept": kept}


def test_read_head_keeps_the_head_alone_and_zeroes_what_came_after_it(tool):
    head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.sendall(head + b"\x81\x05hello")
        got = tool.Reply(tool.UPGRADE_HEAD_MAX)
        tool.read_head(ours, tool.time.monotonic() + 5, got)
    assert (got.status, got.size, bytes(got.buffer[:got.size])) == (101, len(head), head)
    assert not any(got.buffer[got.size:])


def test_read_head_ends_on_its_deadline_and_on_a_close_before_the_blank_line(tool):
    # A deadline already past is timeout, and nothing is read.
    ours, theirs = socket.socketpair()
    with ours, theirs, pytest.raises(tool.Stop) as caught:
        tool.read_head(ours, tool.time.monotonic() - 1, tool.Reply(tool.UPGRADE_HEAD_MAX))
    assert caught.value.word == "timeout"
    # A silent server is waited on until the deadline, not for the socket's own longer timeout.
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.settimeout(10)
        start = tool.time.monotonic()
        with pytest.raises(TimeoutError):
            tool.read_head(ours, start + 2, tool.Reply(tool.UPGRADE_HEAD_MAX))
        assert tool.time.monotonic() - start < 5
    # A connection closed before the blank line is bad_reply at once.
    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.sendall(b"HTTP/1.1 101 Switching Protocols\r\n")
        theirs.shutdown(socket.SHUT_WR)
        with pytest.raises(tool.Stop) as caught:
            tool.read_head(ours, tool.time.monotonic() + 3, tool.Reply(tool.UPGRADE_HEAD_MAX))
    assert caught.value.word == "bad_reply"


def test_a_handshake_holds_its_request_and_its_reply_and_zeroes_both_before_it_returns(tool):
    # The request carries the session, so it is zeroed as soon as it is sent, and the reply's head once read; both
    # are in `held` too, for the caller to zero on a path that ends early.
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        a = tool.upgrade_arguments(upgrade_argv(server.port))
        held: list[bytearray] = []
        row, moved = tool.handshake(a, tool.FOREIGN_ORIGIN, None, bytearray(acct.session.encode()), held, {})
    (sent,) = [bytes(c) for c in server.connections]
    assert row["status"] == 101 and moved is False and acct.session.encode() in sent
    assert sorted(len(buffer) for buffer in held) == sorted([len(sent), tool.UPGRADE_HEAD_MAX])
    assert all(not any(buffer) for buffer in held)


def test_the_upgrade_rounds_are_spaced_by_the_gap(tool, capsys, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(tool, "time", types.SimpleNamespace(monotonic=tool.time.monotonic, sleep=sleeps.append))
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        _, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin(), gap=None)
    assert line["error"] is None and len(line["rounds"]) == tool.ROUNDS
    # The tool's own gap, kept by gap=None, and the spy in place of the sleep, so nothing waits.
    assert tool.GAP_SECONDS == 1 and sleeps == [tool.GAP_SECONDS] * (tool.ROUNDS - 1)


def test_an_unexpected_failure_in_the_upgrade_mode_prints_the_fault_line_alone(tool, capsys, monkeypatch):
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("unexpected")
    monkeypatch.setattr(tool, "handshake", broken)
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
    assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": "fault"}
    assert all(secret not in out for secret in acct.all())


@pytest.mark.parametrize("failure", [MemoryError, RuntimeError])
def test_a_sign_in_body_that_cannot_be_built_leaves_the_upgrade_modes_frame_zeroed(tool, capsys, monkeypatch, failure):
    # signed_session zeroes the frame only after signin_body returns, so a body that cannot be built leaves the user
    # name and the password whole in it; upgrade() holds the frame from the start and zeroes it in its finally.
    frames: list[bytearray] = []
    read = tool.read_frame

    def keep(*args: object, **kwargs: object) -> bytearray:
        frames.append(read(*args, **kwargs))
        return frames[-1]

    def broken(*args: object, **kwargs: object) -> None:
        raise failure()
    monkeypatch.setattr(tool, "read_frame", keep)
    monkeypatch.setattr(tool, "signin_body", broken)
    acct = Account()
    with WSLab(acct.signed_in()) as server:
        out, line = upgrade_in_process(tool, capsys, monkeypatch, upgrade_argv(server.port), acct.stdin())
        opened = len(server.connections)
    assert line == {**dict.fromkeys(UPGRADE_LINE_KEYS[:-1]), "error": "fault"} and opened == 0
    assert all(secret not in out for secret in acct.all())
    (frame,) = frames
    assert len(frame) > 0 and not any(frame)


# --- a sign-in over http only where the signed scope writes it -------------------------------------------------------
# Each test below failed before c4: a refused password and a missing session were one word, a check page anyone may read
# passed for a login that worked, a space in a password was a bad frame, and a bearer session in a reply of several chunks
# was no session.


@pytest.mark.parametrize("status, reason", [(401, "Unauthorized"), (403, "Forbidden")])
@pytest.mark.parametrize("kind", ["cookie", "bearer"])
def test_a_refused_password_is_a_word_of_its_own(lab, status, reason, kind):
    acct = Account()
    with lab({("POST", SIGNIN_PATH): reply(status, (("X-Echo", acct.leak),), acct.leak.encode(), reason), ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port, session_kind=kind), acct.stdin())
        methods = [head.split(b" ", 1)[0] for head, _ in server.requests]
    assert record == {**dict.fromkeys(KEYS), "signin_status": status, "error": "login_refused"}
    assert methods == [b"POST"] and leaked(proc, acct.all()) == []


def test_a_check_page_that_anyone_may_read_shows_no_login(lab):
    acct = Account()
    with lab(acct.replies(), stranger=reply(200, (), b'{"user":{}}')) as server:
        proc, record = run(argv(server.port), acct.stdin())
        strangers = list(server.strangers)
    assert record["error"] == "check_open" and (record["signin_status"], record["check_status"]) == (200, 200)
    # The control is the check's own request with no session in it, sent once.
    assert len(strangers) == 1 and strangers[0].startswith(f"GET {CHECK_PATH} HTTP/1.1\r\n".encode())
    assert acct.session.encode() not in strangers[0] and leaked(proc, acct.all()) == []


@pytest.mark.parametrize("status, reason", [(401, "Unauthorized"), (403, "Forbidden"), (302, "Found"), (404, "Not Found"), (500, "Internal Server Error")])
def test_a_check_page_that_refuses_a_stranger_shows_the_login(lab, status, reason):
    acct = Account()
    with lab(acct.replies(), stranger=reply(status, (), b"", reason)) as server:
        _, record = run(argv(server.port), acct.stdin())
        assert len(server.strangers) == 1
    assert record["error"] is None


def test_no_control_is_sent_when_the_check_itself_failed(lab):
    acct = Account()
    with lab({("POST", SIGNIN_PATH): acct.signed_in(), ("GET", CHECK_PATH): reply(401, (), b"", "Unauthorized")}) as server:
        _, record = run(argv(server.port), acct.stdin())
        assert record["error"] == "check_refused" and server.strangers == []


@pytest.mark.parametrize("kind", ["json", "form"])
def test_a_password_with_every_character_a_keyboard_types_reaches_the_target_whole(lab, kind):
    acct = Account()
    user, password = "o'brien+test @lab", bytes(range(0x20, 0x7F)).decode()
    with lab(acct.replies()) as server:
        proc, record = run(argv(server.port, kind=kind), frame(f"{user}:{password}".encode()))
        (_, body), _ = server.requests
    assert record["error"] is None, record
    sent = json.loads(body) if kind == "json" else {k: v for k, (v,) in __import__("urllib.parse", fromlist=["parse_qs"]).parse_qs(body.decode(), strict_parsing=True).items()}
    assert sorted(sent.values()) == sorted([user, password])
    assert password.encode() not in proc.stdout


@pytest.mark.parametrize("sizes", [[1], [7, 1, 30], [3] * 40])
def test_a_bearer_session_in_a_reply_of_several_chunks_is_read(lab, sizes):
    acct = Account()
    raw, chunks, at = json.dumps({"echo": acct.leak, "authentication": {"token": acct.session}, "last": [1, 2]}).encode(), [], 0
    for size in [*sizes, len(raw)]:
        if at < len(raw):
            chunks.append(raw[at:at + size])
            at += size
    assert b"".join(chunks) == raw and len(chunks) > 1
    body = b"".join(f"{len(c):x}\r\n".encode() + c + b"\r\n" for c in chunks) + b"0\r\n\r\n"
    signed = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + body
    with lab({("POST", SIGNIN_PATH): signed, ("GET", CHECK_PATH): acct.checked()}) as server:
        proc, record = run(argv(server.port, session_kind="bearer", session_name="authentication.token"), acct.stdin())
    assert record["session_sha256"] == sha(acct.session) and record["error"] is None
    assert leaked(proc, acct.all()) == []


@pytest.mark.parametrize("change, why", [
    ({"error": "check_open", "check_status": 401}, "check_status"), ({"error": "check_open", "check_status": None, "check_body_sha256": None, "check_body_bytes": None}, "check_status"),
    ({"error": "login_refused", "signin_status": 404, "check_status": None, "session_sha256": None, "check_body_sha256": None, "check_body_bytes": None}, "signin_status"),
])
def test_a_line_whose_new_word_does_not_agree_with_its_statuses_is_refused(change, why):
    line = {"signin_status": 200, "check_status": 200, "session_sha256": "a" * 64, "check_body_sha256": "b" * 64, "check_body_bytes": 3, "error": None,
            "nonce": "c" * 64}
    assert parse.signin_v1(json.dumps({**line, "error": "check_open"}).encode() + b"\n")
    with pytest.raises(parse.ParseError, match=f"error does not agree with {why}"):
        parse.signin_v1(json.dumps({**line, **change}).encode() + b"\n")
