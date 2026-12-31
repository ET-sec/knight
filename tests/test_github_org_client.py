"""github-org's client (containers/github-org/github_org.py): two GETs that read the
settings of the one GitHub organization the signed scope names, with its account's token read once from standard input,
and one line of JSON of named settings alone for the github_org_v1 parser.

The client runs in this process against a TLS stand-in each test starts on loopback (tests/tlsstandin.py), its `BUNDLE`
pointed at a test authority, as the image's is the pinned Mozilla bundle, so no test needs Docker or reaches GitHub. The
stand-in holds a certificate for api.github.com and keeps the raw bytes of every request, so a test sees exactly what
went on the wire. Each token is a canary of the form lab-canary- and 16 random hexadecimal digits, and none may reach
the client's standard output or standard error, raw or in base64. Each test failed before the commit: there was no
github-org folder, and for --rate no such flag.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/github-org"
SCRIPT = FOLDER / "github_org.py"
HOST = "api.github.com"
SUBJECT = "acme-lab"
PATHS = [f"/orgs/{SUBJECT}", f"/orgs/{SUBJECT}/actions/permissions/workflow"]
# What GitHub answers for an organization, cut to the fields a test needs: the named settings, and four fields the
# client must never print, one of them of a token's form.
ORGANIZATION = {
    "login": "Acme-Lab", "id": 1, "billing_email": "billing.invalid", "plan": {"name": "team", "seats": 5}, "temp_clone_token": "ghs_canary",
    "two_factor_requirement_enabled": True, "default_repository_permission": "read", "members_can_create_repositories": True,
    "members_can_create_public_repositories": False, "members_can_create_private_repositories": True,
    "members_can_create_internal_repositories": False, "members_can_delete_repositories": False, "is_verified": True,
}
UNNAMED = ("id", "billing_email", "plan", "temp_clone_token")
WORKFLOW = {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}
JSON_TYPE = (("Content-Type", "application/json; charset=utf-8"),)


def canary_key() -> bytes:
    return ("lab-canary-" + secrets.token_hex(8)).encode()


def frame(data: bytes) -> bytes:
    """The one standard input frame of decision 0043 item 11: a 4-byte big-endian length, then the bytes."""
    return struct.pack(">I", len(data)) + data


def reply(status: int = 200, body: bytes = b"", headers: tuple[tuple[str, str], ...] = JSON_TYPE, reason: str = "OK") -> bytes:
    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers)
    return (head + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def asked(raw: bytes) -> str:
    """The path a request names."""
    return raw.split(b" ", 2)[1].decode()


def github(organization: object = ORGANIZATION, workflow: object = WORKFLOW):
    """An answer that gives each of the two paths its reply: bytes as they are, anything else as a 200 of JSON."""
    held = dict(zip(PATHS, (organization, workflow), strict=True))

    def answer(message, raw):
        body = held[asked(raw)]
        return body if isinstance(body, bytes) else reply(200, json.dumps(body).encode())

    return answer


def leaked(printed: bytes, key: bytes) -> bool:
    return any(form in printed for form in (key, base64.b64encode(key), base64.b64encode(key).rstrip(b"=")))


@pytest.fixture
def tool():
    """github_org.py, fresh for each test. No __pycache__ lands in the build folder: the image hash would leave it out,
    so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("github_org_tool", SCRIPT)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    assert not (FOLDER / "__pycache__").exists()
    return mod


@pytest.fixture
def authority(tmp_path):
    from tlsstandin import Authority
    (tmp_path / "authority").mkdir()
    return Authority(tmp_path / "authority")


def argv(port: int, /, **change: str | None) -> list[str]:
    """The client's arguments as the profile builds them, with `change` replacing or dropping a flag's value. The rate is
    the highest a scope may set, so no test but the ones on the pace waits for it."""
    flags: dict[str, str | None] = {"address": "127.0.0.1", "port": str(port), "organization": SUBJECT, "rate": "10000"}
    flags.update(change)
    out: list[str] = []
    for name, value in flags.items():
        if value is not None:
            out += [f"--{name}", value]
    return out


def run(tool, capsysbinary, monkeypatch, args: list[str], stdin: bytes) -> tuple[int, bytes, bytes]:
    """One run of the client in this process: its exit code, standard output and standard error."""
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(stdin))))
    code = tool.main(args)
    out, err = capsysbinary.readouterr()
    return code, out, err


def served(tool, authority, capsysbinary, monkeypatch, answer, *, args=None, stdin=None, key=None):
    """A run against a stand-in holding a leaf for api.github.com that answers with `answer`, with the arguments `args`
    makes of the stand-in's port (argv when None): the run's code, output and error, the stand-in, and the token."""
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(HOST)
    key = key or canary_key()
    s = TLSStandIn(context, answer)
    try:
        code, out, err = run(tool, capsysbinary, monkeypatch, (args or argv)(s.port), frame(key) if stdin is None else stdin)
    finally:
        s.close()
    assert not leaked(out + err, key)
    return code, out, err, s, key


def test_the_client_sends_two_gets_for_the_subject_and_prints_the_named_settings_alone(tool, authority, capsysbinary, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(HOST)
    sni: list[str | None] = []
    context.sni_callback = lambda sock, name, ctx: sni.append(name)
    key = canary_key()
    s = TLSStandIn(context, github())
    try:
        code, out, err = run(tool, capsysbinary, monkeypatch, argv(s.port), frame(key))
    finally:
        s.close()
    assert (code, err) == (0, b"")
    # The shape its parser was written to: one line of JSON and its line feed, the keys in this order.
    assert out == (b'{"knight-github-org": 1, "host": "api.github.com", "organization": {"login": "Acme-Lab", '
                   b'"two_factor_requirement_enabled": true, "default_repository_permission": "read", '
                   b'"members_can_create_repositories": true, "members_can_create_public_repositories": false, '
                   b'"members_can_create_private_repositories": true, "members_can_create_internal_repositories": false, '
                   b'"members_can_delete_repositories": false, "is_verified": true}, '
                   b'"workflow": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}}\n')
    assert s.handshakes == 2 and sni == [HOST, HOST] and set(s.versions) <= {"TLSv1.2", "TLSv1.3"}
    assert [raw.split(b"\r\n") for raw in s.requests] == [
        [f"GET {path} HTTP/1.1".encode(), f"Host: {HOST}:{s.port}".encode(), b"User-Agent: knight-github-org (authorized security test)",
         b"Accept: application/vnd.github+json", b"X-GitHub-Api-Version: 2022-11-28", b"Connection: close",
         b"Authorization: Bearer " + key, b"", b""] for path in PATHS]
    assert not leaked(out + err, key)


# Named fields alone: the whole reply holds a billing address, the plan and, for a
# repository, a key to clone it, and none of it is evidence anybody needs.
def test_no_field_but_the_named_ones_is_printed(tool, authority, capsysbinary, monkeypatch):
    extra = WORKFLOW | {"temp_clone_token": "ghs_canary", "url": "https://example.invalid/x"}
    _, out, _, _, _ = served(tool, authority, capsysbinary, monkeypatch, github(workflow=extra))
    printed = json.loads(out)
    assert list(printed) == ["knight-github-org", "host", "organization", "workflow"]
    assert set(printed["organization"]) == set(ORGANIZATION) - set(UNNAMED) and set(printed["workflow"]) == set(WORKFLOW)
    assert b"ghs_canary" not in out and b"billing" not in out


# GitHub leaves out what a token may not see, so a key it did not send is not there, and a null it did send stands:
# "GitHub did not say" is never made good or bad here.
def test_a_key_github_did_not_send_is_left_out_and_a_null_stands(tool, authority, capsysbinary, monkeypatch):
    answer = github({"login": SUBJECT, "two_factor_requirement_enabled": None}, {})
    code, out, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, answer)
    assert (code, err) == (0, b"")
    assert json.loads(out) == {"knight-github-org": 1, "host": HOST, "organization": {"login": SUBJECT, "two_factor_requirement_enabled": None}, "workflow": {}}


# A named key holds true, false, null or one short word. Anything else ends the run, so nothing long, nested or of a
# key's form rides out in a field with a harmless name. A short word GitHub does not document goes on as it came, and
# the parser refuses it.
@pytest.mark.parametrize("value", [["read"], {"a": 1}, 1, 1.5, "", "Read", "ghs_" + "aB3" * 12, "a" * 33, "read\n", "a b"])
@pytest.mark.parametrize("where", ["organization", "workflow"])
def test_a_named_key_of_any_other_value_ends_bad_reply(tool, authority, capsysbinary, monkeypatch, where, value):
    held = {"organization": ORGANIZATION | {"default_repository_permission": value}} if where == "organization" else {
        "workflow": WORKFLOW | {"default_workflow_permissions": value}}
    assert served(tool, authority, capsysbinary, monkeypatch, github(**held))[:3] == (1, b"", b"bad_reply\n")


def test_a_word_github_does_not_document_is_copied_for_the_parser_to_refuse(tool, authority, capsysbinary, monkeypatch):
    code, out, _, _, _ = served(tool, authority, capsysbinary, monkeypatch, github(workflow={"default_workflow_permissions": "read_all"}))
    assert code == 0 and json.loads(out)["workflow"] == {"default_workflow_permissions": "read_all"}


# The reply names the subject, in any case, or the call fails before the second request: a renamed organization, or a
# reply that names nobody, is not the client's word for this one.
@pytest.mark.parametrize("login", ["other-org", "", None, 7, "acme-lab ", "acme-\u212aab", "MISSING"])
def test_a_reply_that_names_another_organization_ends_not_the_subject_after_one_request(tool, authority, capsysbinary, monkeypatch, login):
    body = {k: v for k, v in ORGANIZATION.items() if k != "login"} | ({} if login == "MISSING" else {"login": login})
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(body))
    assert (code, out, err) == (1, b"", b"not_the_subject\n")
    assert len(s.requests) == 1


# str.lower turns the Kelvin sign into k, so the login's own form is held before the two are compared.
def test_a_login_that_folds_to_the_subject_only_through_unicode_is_not_the_subject(tool, authority, capsysbinary, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(HOST)
    s = TLSStandIn(context, lambda m, raw: reply(200, json.dumps({"login": "\u212anight-lab"}).encode()))
    try:
        result = run(tool, capsysbinary, monkeypatch, argv(s.port, organization="knight-lab"), frame(canary_key()))
    finally:
        s.close()
    assert result == (1, b"", b"not_the_subject\n")


# Every status but 200, on either request, ends the run with its closed word and prints nothing, so no half of the two
# replies is ever read as the whole. A redirect back to the stand-in itself, as GitHub sends for a renamed organization,
# is not followed.
@pytest.mark.parametrize("status, word", [(301, "redirect"), (302, "redirect"), (307, "redirect"), (401, "unauthorized"), (403, "forbidden"),
                                          (404, "not_found"), (429, "other_status"), (500, "other_status"), (204, "other_status"),
                                          (304, "redirect")])
@pytest.mark.parametrize("at", [0, 1])
def test_each_status_but_200_on_either_request_ends_with_its_word_and_prints_nothing(tool, authority, capsysbinary, monkeypatch, at, status, word):
    headers = JSON_TYPE + ((("Location", PATHS[at]),) if 300 <= status < 400 else ())
    refused = reply(status, b"" if status in (204, 304) else json.dumps([ORGANIZATION, WORKFLOW][at]).encode(), headers)
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(**{("organization", "workflow")[at]: refused}))
    assert (code, out, err) == (1, b"", f"{word}\n".encode())
    assert [asked(raw) for raw in s.requests] == PATHS[:at + 1]


# Both bodies are one JSON object in UTF-8, sent as JSON, with no key twice: two readers of one body could else read two
# settings out of it.
BAD_BODIES = {
    "no JSON": reply(200, b"<html>"), "a list": reply(200, b"[]"), "null": reply(200, b"null"), "empty": reply(200, b""),
    "cut": reply(200, b'{"login": "acme-lab"'), "two values": reply(200, b'{"login": "acme-lab"} {}'),
    "a key twice": reply(200, b'{"login": "acme-lab", "is_verified": true, "is_verified": false}'),
    "a key twice inside": reply(200, b'{"login": "acme-lab", "plan": {"a": 1, "a": 2}}'),
    "not a number": reply(200, b'{"login": "acme-lab", "id": NaN}'),
    "no UTF-8": reply(200, b'{"login": "acme-lab", "x": "\xff"}'),
    "deep": reply(200, b'{"login": "acme-lab", "x": ' + b"[" * 200000 + b"]" * 200000 + b"}"),
    "another type": reply(200, b'{"login": "acme-lab"}', (("Content-Type", "text/html"),)),
    "no type": reply(200, b'{"login": "acme-lab"}', ()),
    "two types": reply(200, b'{"login": "acme-lab"}', JSON_TYPE + (("Content-Type", "text/html"),)),
}


@pytest.mark.parametrize("at", [0, 1])
@pytest.mark.parametrize("name", list(BAD_BODIES))
def test_a_body_that_is_not_one_json_object_ends_bad_reply(tool, authority, capsysbinary, monkeypatch, name, at):
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(**{("organization", "workflow")[at]: BAD_BODIES[name]}))
    assert (code, out, err) == (1, b"", b"bad_reply\n")
    assert len(s.requests) == at + 1


# The certificate is checked against the bundle for api.github.com before a byte is written: one the bundle does not
# hold, one for another name or one out of date ends the run tls_failed and sends no token, and the machine's own trust
# settings play no part.
@pytest.mark.parametrize("case", ["another authority", "another name", "out of date", "the pinned bundle"])
def test_a_certificate_that_does_not_check_ends_tls_failed_and_sends_no_token(tool, authority, tmp_path, capsysbinary, monkeypatch, case):
    from tlsstandin import Authority, TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    if case == "another authority":
        (tmp_path / "other").mkdir()
        context, _ = Authority(tmp_path / "other", label="Another authority").leaf(HOST)
    elif case == "another name":
        context, _ = authority.leaf("github.knight-lab.test")
    elif case == "out of date":
        context, _ = authority.leaf(HOST, expired=True)
    else:
        monkeypatch.setattr(tool, "BUNDLE", str(ROOT / "config" / "authorization" / "cacert.pem"))
        monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
        monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
        context, _ = authority.leaf(HOST)
    key = canary_key()
    s = TLSStandIn(context, github())
    try:
        code, out, err = run(tool, capsysbinary, monkeypatch, argv(s.port), frame(key))
        s.settled(1)
    finally:
        s.close()
    assert (code, out, err) == (1, b"", b"tls_failed\n")
    assert s.requests == [] and s.handshakes == 0
    assert not leaked(out + err, key)


# Arguments are checked before any connection: each flag once and nothing else. No flag names a host, so no argument can
# hand the token to another one; the subject is the scope's own id form, so it holds no slash, query or line end.
@pytest.mark.parametrize("change", [
    {"address": None}, {"address": "localhost"}, {"address": "127.0.0.01"}, {"address": "::FFFF:127.0.0.1"}, {"address": "fe80::1%eth0"},
    {"port": None}, {"port": "0"}, {"port": "65536"}, {"port": "08"}, {"port": "443x"},
    {"organization": None}, {"organization": ""}, {"organization": ".."}, {"organization": "acme/../other"}, {"organization": "acme?x=1"},
    {"organization": "acme%2fx"}, {"organization": "acme\r\nX-Injected: y"}, {"organization": "a" * 129}, {"organization": "acm\u00e9"},
    {"rate": None}, {"rate": ""}, {"rate": "0"}, {"rate": "01"}, {"rate": "-1"}, {"rate": "+5"}, {"rate": "1.5"}, {"rate": "1e3"}, {"rate": "10001"},
    {"rate": "99999"}, {"rate": "100000"}, {"rate": " 5"}, {"rate": "5\n"}, {"rate": "\u0665"},
])
def test_an_argument_out_of_form_is_refused_before_any_connection(tool, authority, capsysbinary, monkeypatch, change):
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(), args=lambda port: argv(port, **change))
    assert (code, out, err) == (1, b"", b"bad_argument\n")
    assert s.requests == [] and s.handshakes == 0 and s.refused == 0


def test_an_extra_or_repeated_flag_is_refused_before_any_connection(tool, capsysbinary, monkeypatch):
    for args in (argv(443) + ["--server-name", "github.example.invalid"], argv(443)[:-2] + ["--port", "443"], argv(443)[:-2] + ["--token", "x"]):
        assert run(tool, capsysbinary, monkeypatch, args, frame(canary_key())) == (1, b"", b"bad_argument\n"), args


# The client and the scope hold one subject form and one host, so a row the scope signs is one the client takes.
def test_the_clients_subject_form_and_host_are_the_scopes(tool):
    from knight import scope

    assert (tool.ORGANIZATION.pattern, tool.ORGANIZATION.flags) == (scope.CLOUD_SUBJECT_ID.pattern, scope.CLOUD_SUBJECT_ID.flags)
    assert tool.HOST == scope.CLOUD_PROVIDER_HOSTS["github"] == HOST


# The frame holds the token alone: 16 to 4096 bytes of printable ASCII with no space, and nothing after it. Anything
# else is refused before any connection, with every byte read past the header zeroed.
@pytest.mark.parametrize("stdin", [
    b"", b"\x00\x00", frame(b"k" * 15), struct.pack(">I", 4097) + b"k" * 4097, struct.pack(">I", 20) + b"k" * 10,
    frame(b"k" * 16) + b"x", frame(b"lab-canary key with a space"), frame(b"lab-canary-key\x7f-and-more"), frame(b"lab-canary-key\n-and-more"),
])
def test_a_frame_out_of_form_is_refused_before_any_connection(tool, authority, capsysbinary, monkeypatch, stdin):
    seen: list[bytearray] = []
    real = tool.zero
    monkeypatch.setattr(tool, "zero", lambda buffer: (seen.append(buffer), real(buffer)))
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(), stdin=stdin)
    assert (code, out, err) == (1, b"", b"bad_frame\n")
    assert s.requests == [] and s.handshakes == 0
    assert all(buffer.strip(b"\x00") == b"" for buffer in seen)
    length = int.from_bytes(stdin[:4], "big") if len(stdin) >= 4 else 0
    if tool.MIN_KEY <= length <= tool.MAX_KEY:
        assert any(len(buffer) == length for buffer in seen), length


def test_the_token_both_requests_and_both_replies_are_zeroed(tool, authority, capsysbinary, monkeypatch):
    made: dict[str, list[bytearray]] = {"key": [], "sent": [], "reply": []}
    real_frame, real_request, real_reply = tool.read_frame, tool.request, tool.Reply

    def kept(name, value):
        made[name].append(value)
        return value

    monkeypatch.setattr(tool, "read_frame", lambda stream: kept("key", real_frame(stream)))
    monkeypatch.setattr(tool, "request", lambda path, port, key: kept("sent", real_request(path, port, key)))

    class Kept(real_reply):
        def __init__(self) -> None:
            super().__init__()
            kept("reply", self.buffer)

    monkeypatch.setattr(tool, "Reply", Kept)
    state: list[tuple[bool, bool]] = []

    class Checking:
        def write(self, data) -> int:
            state.append((any(made["key"][0]), any(any(b) for b in made["sent"])))
            return len(data)

        def flush(self) -> None:
            pass

    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=Checking()))
    key = canary_key()
    assert served(tool, authority, capsysbinary, monkeypatch, github(), key=key)[0] == 0
    # Zero before the first byte of the output, not only in the last sweep.
    assert state == [(False, False)], state
    assert [len(made[name]) for name in ("key", "sent", "reply")] == [1, 2, 2] and len(made["key"][0]) == len(key)
    for name, buffers in made.items():
        assert all(buffer and buffer.strip(b"\x00") == b"" for buffer in buffers), name


# A failed first request sends the token once, and the token and that request are zero when the run ends.
def test_a_failed_first_request_zeroes_the_token_and_sends_it_once(tool, authority, capsysbinary, monkeypatch):
    held: list[bytearray] = []
    real_frame, real_request = tool.read_frame, tool.request
    monkeypatch.setattr(tool, "read_frame", lambda stream: (held.append(real_frame(stream)), held[-1])[1])
    monkeypatch.setattr(tool, "request", lambda path, port, key: (held.append(real_request(path, port, key)), held[-1])[1])
    code, _, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(reply(403, b"{}")))
    assert (code, err, len(s.requests), len(held)) == (1, b"forbidden\n", 1, 2)
    assert all(not any(buffer) for buffer in held)


@pytest.mark.parametrize("size", [16, 4096])
def test_a_token_at_either_bound_is_sent_whole(tool, authority, capsysbinary, monkeypatch, size):
    key = (b"lab-canary-" + secrets.token_hex(size).encode())[:size]
    code, _, _, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(), key=key)
    assert (code, len(key), len(s.requests)) == (0, size, 2)
    assert all(b"\r\nAuthorization: Bearer " + key + b"\r\n" in raw for raw in s.requests)


def framed(framing: str, body: bytes) -> bytes:
    if framing == "length":
        return reply(200, body)
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x;ext=1\r\n%s\r\n0\r\nX-T: y\r\n\r\n"
            % (len(body), body))


# A body past MAX_BODY is refused whatever its framing. The cap is lowered here so the test sends little.
@pytest.mark.parametrize("framing", ["length", "chunked"])
def test_a_body_past_the_cap_ends_reply_too_large(tool, authority, capsysbinary, monkeypatch, framing):
    monkeypatch.setattr(tool, "MAX_BODY", 64)
    for size, expected in ((65, (1, b"reply_too_large\n")), (64, (0, b""))):
        body = b'{"login": "acme-lab"}'.ljust(size)
        code, _, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, github(framed(framing, body), {}))
        assert (code, err) == expected, size


# Reply framing, as caldera-import's reader holds it: a reply framed two ways or out of form, a head past MAX_HEAD, one
# cut short and one framed by the close alone, which a cut could not be told from, each end bad_reply.
JSON_LINE = b"Content-Type: application/json\r\n"
BAD_REPLIES = {
    "both length headers": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    "two Content-Length values": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{} ",
    "a 1xx": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n" + JSON_LINE + b"Content-Length: 2\r\n\r\n{}",
    "a folded header": b"HTTP/1.1 200 OK\r\nX-Note: one\r\n two\r\n" + JSON_LINE + b"Content-Length: 2\r\n\r\n{}",
    "a status line out of form": b"HTTP/2 200 OK\r\n" + JSON_LINE + b"Content-Length: 2\r\n\r\n{}",
    "a coding but chunked": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Transfer-Encoding: gzip\r\n\r\n{}",
    "a body cut short": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Content-Length: 10\r\n\r\n{}",
    "framed by the close alone": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Connection: close\r\n\r\n{}",
    "a head cut short": b"HTTP/1.1 200 OK\r\nContent-Len",
    "a chunked body cut short": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n",
    "a head past MAX_HEAD": b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * (64 * 1024) + b"\r\n" + JSON_LINE + b"Content-Length: 2\r\n\r\n{}",
    "a length in hex": b"HTTP/1.1 200 OK\r\n" + JSON_LINE + b"Content-Length: 0x2\r\n\r\n{}",
}


@pytest.mark.parametrize("name", list(BAD_REPLIES))
def test_a_second_reply_framed_two_ways_out_of_form_or_cut_short_ends_bad_reply(tool, authority, capsysbinary, monkeypatch, name):
    # On the second request, where every reply here holds a body the client would else print.
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(workflow=BAD_REPLIES[name]))
    assert (code, out, err) == (1, b"", b"bad_reply\n")
    assert len(s.requests) == 2


def test_the_client_builds_its_context_from_the_bundle_alone_with_the_checks_on(tool, authority, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context = tool.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert len(context.get_ca_certs()) == 1
    (literal,) = [n.value.value for n in ast.parse(SCRIPT.read_text(encoding="utf-8")).body if isinstance(n, ast.Assign)
                  and [getattr(t, "id", None) for t in n.targets] == ["BUNDLE"] and isinstance(n.value, ast.Constant)]
    assert literal == "/opt/knight/cacert.pem"


def test_every_word_the_client_ends_with_is_one_of_its_closed_words(tool):
    stops = {n.args[0].value for n in ast.walk(ast.parse(SCRIPT.read_text(encoding="utf-8"))) if isinstance(n, ast.Call)
             and getattr(n.func, "id", None) == "Stop" and n.args and isinstance(n.args[0], ast.Constant)}
    assert stops and stops <= set(tool.WORDS)
    assert {tool.word_for(s) for s in (301, 401, 403, 404, 500)} == {"redirect", "unauthorized", "forbidden", "not_found", "other_status"}
    assert tool.word_for(200) is None


def test_the_image_ships_the_pinned_bundle_and_runs_the_client_as_nobody():
    assert (FOLDER / "cacert.pem").read_bytes() == (ROOT / "config" / "authorization" / "cacert.pem").read_bytes()
    pinned = hashlib.sha256((FOLDER / "cacert.pem").read_bytes()).hexdigest()
    lines = [line for line in (FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    assert "COPY cacert.pem /opt/knight/cacert.pem" in lines
    assert any(f'echo "{pinned}  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c -' in line for line in lines)
    assert lines[-3:] == ["COPY --chmod=0555 github_org.py github_repos.py /opt/knight/", "USER 65534:65534", 'ENTRYPOINT ["/opt/knight/github_org.py"]']
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "cacert.pem", "github_org.py", "github_repos.py"]


# The two clients that take a key on standard input read a reply and a frame by the same code, so a mend of one that
# leaves the other fails here.
def test_the_shared_reading_code_is_caldera_imports_own():
    def parts(path: Path) -> dict[str, str]:
        return {n.name: ast.dump(n) for n in ast.parse(path.read_text(encoding="utf-8")).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}

    ours, theirs = parts(SCRIPT), parts(ROOT / "containers/caldera-import" / "caldera_import.py")
    for name in ("Stop", "zero", "_fill", "read_frame", "Reply", "_head", "_chunks", "receive", "tls_context", "word_for"):
        assert ours[name] == theirs[name], name


class Clock:
    """A clock that moves only when the client sleeps, or when a test moves it, and the moment each connection began on
    it: the spacing is counted, and no wall clock bounds a test. `late` is how much too long each of the first sleeps runs."""

    def __init__(self, client, monkeypatch, late: tuple[float, ...] = ()) -> None:
        self.now, self.late = 100.0, list(late)
        self.sleeps: list[float] = []
        self.starts: list[float] = []
        real = socket.socket.connect

        def connect(sock, address):
            self.starts.append(self.now)
            return real(sock, address)

        monkeypatch.setattr(client, "_rate_clock", lambda: self.now)
        monkeypatch.setattr(client, "_sleep", self.sleep)
        monkeypatch.setattr(socket.socket, "connect", connect)

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds + (self.late.pop(0) if self.late else 0.0)


# The client holds the scope's rate itself, as mcp-call does. The deadline runs on the wall clock, so it
# is no part of these two.
def test_the_second_request_starts_the_scopes_gap_after_the_first(tool, authority, capsysbinary, monkeypatch):
    clock = Clock(tool, monkeypatch)
    code, _, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, github(), args=lambda port: argv(port, rate="4"))
    assert (code, err, len(s.requests)) == (0, b"", 2)
    assert clock.sleeps == [0.25] and clock.starts == [100.0, 100.25]


def test_the_time_a_request_took_counts_toward_the_gap(tool, authority, capsysbinary, monkeypatch):
    # The first request goes at once. Half a second is the gap at 2 a second: a reply that took 0.2 leaves 0.3 to wait, and
    # one that took five leaves none.
    for took, sleeps in ((0.2, [0.3]), (5.0, [])):
        clock, plain = Clock(tool, monkeypatch), github()

        def slow(message, raw, clock=clock, plain=plain, took=took):
            clock.now += took
            return plain(message, raw)

        code, _, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, slow, args=lambda port: argv(port, rate="2"))
        assert (code, err) == (0, b"") and clock.sleeps == pytest.approx(sleeps), took


def test_both_ends_of_the_scopes_range_are_taken(tool):
    for rate in ("1", "10000"):
        assert tool.arguments(argv(443, rate=rate))["rate"] == rate


def test_the_host_header_leaves_out_port_443(tool):
    key = bytearray(b"k" * 16)
    assert f"\r\nHost: {HOST}\r\n".encode() in tool.request(PATHS[0], "443", key)
    assert f"\r\nHost: {HOST}:8443\r\n".encode() in tool.request(PATHS[0], "8443", key)


def test_a_port_nothing_listens_on_ends_refused(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    assert run(tool, capsysbinary, monkeypatch, argv(port), frame(canary_key())) == (1, b"", b"refused\n")


def test_a_server_that_never_answers_ends_timeout(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(tool, "SOCKET_SECONDS", 0.5)
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1)
    with socket.socket() as quiet:
        quiet.bind(("127.0.0.1", 0))
        quiet.listen(1)
        assert run(tool, capsysbinary, monkeypatch, argv(quiet.getsockname()[1]), frame(canary_key())) == (1, b"", b"timeout\n")


# One deadline holds both requests: each reply comes well inside it, the two together do not. With a deadline of its own
# for each request the run would end 0.
def test_the_two_requests_share_one_deadline(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1.5)
    slow = github()
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, raw: (time.sleep(1), slow(m, raw))[1])
    assert (code, out, err) == (1, b"", b"timeout\n")
    assert len(s.requests) == 2


def test_a_reply_dripped_a_byte_at_a_time_ends_timeout_at_the_one_deadline(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(tool, "SOCKET_SECONDS", 0.5)
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1)
    context, _ = authority.leaf(HOST)
    stop = threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def drip() -> None:
            conn, _ = listener.accept()
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(5)
                    tls.recv(65536)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                    for _ in range(30):
                        if stop.wait(0.2):
                            return
                        tls.sendall(b" ")
            except OSError:
                return

        server = threading.Thread(target=drip, daemon=True)
        server.start()
        began = time.monotonic()
        try:
            result = run(tool, capsysbinary, monkeypatch, argv(listener.getsockname()[1]), frame(canary_key()))
        finally:
            stop.set()
        took = time.monotonic() - began
        server.join(5)
    assert result == (1, b"", b"timeout\n") and took < 4, (result, took)


class Trickle:
    """A standard output that takes at most `most` bytes a write."""

    def __init__(self, most: int) -> None:
        self.most, self.got = most, bytearray()

    def write(self, data) -> int:
        take = bytes(data[:self.most])
        self.got += take
        return len(take)

    def flush(self) -> None:
        pass


def test_every_byte_of_the_line_is_written_however_few_one_write_takes(tool, authority, capsysbinary, monkeypatch):
    for most, expected in ((7, (0, b"")), (0, (1, b"fault\n"))):
        trickle = Trickle(most)
        monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=trickle))
        code, _, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, github())
        assert (code, err) == expected
        assert most == 0 or (trickle.got.endswith(b"}\n") and json.loads(trickle.got)["host"] == HOST)
