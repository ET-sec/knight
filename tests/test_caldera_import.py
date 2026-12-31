"""caldera-import's client (containers/caldera-import/caldera_import.py): one POST of one
operation's event logs to the Caldera server the signed scope lists, with its account's key read once from standard
input, and the reply's body printed unchanged for the caldera_import_v1 parser.

The client runs in this process against a TLS stand-in each test starts on loopback (tests/tlsstandin.py), its `BUNDLE`
pointed at a test authority, as the image's is the pinned Mozilla bundle, so no test needs Docker. The stand-in keeps
the raw bytes of every request, so a test sees exactly what went on the wire. Each key is a canary of the form
lab-canary- and 16 random hexadecimal digits, and no key may reach the client's standard output or standard error, raw
or in base64. Each test failed before the commit: there was no caldera-import folder.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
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

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/caldera-import"
SCRIPT = FOLDER / "caldera_import.py"
TARGET = "caldera.knight-lab.test"
OPERATION = "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d"
EVENT_LOGS = ROOT / "tests" / "fixtures" / "caldera-import" / "event-logs.json"
AGENT = b"User-Agent: knight-caldera-import (authorized security test)"


def canary_key() -> bytes:
    return ("lab-canary-" + secrets.token_hex(8)).encode()


def frame(data: bytes) -> bytes:
    """The one standard input frame of decision 0043 item 11: a 4-byte big-endian length, then the bytes."""
    return struct.pack(">I", len(data)) + data


def reply(status: int = 200, body: bytes = b"", headers: tuple[tuple[str, str], ...] = (), reason: str = "OK") -> bytes:
    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers)
    return (head + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def leaked(printed: bytes, key: bytes) -> bool:
    return any(form in printed for form in (key, base64.b64encode(key), base64.b64encode(key).rstrip(b"=")))


@pytest.fixture
def tool():
    """caldera_import.py, fresh for each test. No __pycache__ lands in the build folder: the image hash would leave it
    out, so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("caldera_import_tool", SCRIPT)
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
    """The client's arguments as the profile builds them, with `change` replacing or dropping a flag's value; a key's
    underscores stand for the flag's dashes."""
    flags: dict[str, str | None] = {"address": "127.0.0.1", "server_name": TARGET, "port": str(port), "operation": OPERATION}
    flags.update(change)
    out: list[str] = []
    for name, value in flags.items():
        if value is not None:
            out += [f"--{name.replace('_', '-')}", value]
    return out


def run(tool, capsysbinary, monkeypatch, args: list[str], stdin: bytes) -> tuple[int, bytes, bytes]:
    """One run of the client in this process: its exit code, standard output and standard error."""
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(raw=io.BytesIO(stdin))))
    code = tool.main(args)
    out, err = capsysbinary.readouterr()
    return code, out, err


def served(tool, authority, capsysbinary, monkeypatch, answer, *, args=None, stdin=None, key=None):
    """A run against a stand-in holding a leaf for TARGET that answers with `answer`, with the arguments `args` makes of
    the stand-in's port (argv when None): the run's code, output and error, the stand-in, and the key it was given."""
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(TARGET)
    key = key or canary_key()
    s = TLSStandIn(context, answer)
    try:
        code, out, err = run(tool, capsysbinary, monkeypatch, (args or argv)(s.port), frame(key) if stdin is None else stdin)
    finally:
        s.close()
    assert not leaked(out + err, key)
    return code, out, err, s, key


def test_the_client_sends_one_post_of_the_event_logs_and_prints_the_body_unchanged(tool, authority, capsysbinary, monkeypatch):
    body = EVENT_LOGS.read_bytes()
    sni: list[str | None] = []
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(TARGET)
    context.sni_callback = lambda sock, name, ctx: sni.append(name)
    key = canary_key()
    s = TLSStandIn(context, lambda message, raw: reply(200, body, (("Content-Type", "application/json"),)))
    try:
        code, out, err = run(tool, capsysbinary, monkeypatch, argv(s.port), frame(key))
    finally:
        s.close()
    assert (code, out, err) == (0, body, b"")
    assert len(parse.caldera_import_v1(out)) == 4
    assert s.handshakes == 1 and sni == [TARGET] and s.versions[0] in ("TLSv1.2", "TLSv1.3")
    (sent,) = s.requests
    head, _, posted = sent.partition(b"\r\n\r\n")
    assert head.split(b"\r\n") == [f"POST /api/v2/operations/{OPERATION}/event-logs HTTP/1.1".encode(), f"Host: {TARGET}:{s.port}".encode(),
                                   AGENT, b"Accept: application/json", b"Content-Type: application/json", b"Content-Length: 30",
                                   b"Connection: close", b"KEY: " + key]
    assert posted == b'{"enable_agent_output": false}'
    assert not leaked(out + err, key)


# Every status but 200 ends the run with its closed word on standard error, prints nothing to standard output and
# follows nothing: a redirect back to the stand-in itself, which would answer a second request, leaves the one request it
# answered the only one sent.
@pytest.mark.parametrize("status, word", [(301, "redirect"), (302, "redirect"), (307, "redirect"), (308, "redirect"),
                                          (401, "unauthorized"), (403, "forbidden"), (404, "not_found"), (500, "other_status"),
                                          (204, "other_status"), (201, "other_status")])
def test_each_status_but_200_ends_with_its_word_prints_nothing_and_follows_nothing(tool, authority, capsysbinary, monkeypatch, status, word):
    elsewhere = (("Location", f"/api/v2/operations/{OPERATION}/event-logs"),) if 300 <= status < 400 else ()
    body = b"" if status == 204 else b'[{"echo": "a body the client must not print"}]'
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, raw: reply(status, body, elsewhere))
    assert (code, out, err) == (1, b"", f"{word}\n".encode())
    assert len(s.requests) == 1 and s.handshakes == 1


# The certificate is checked against the bundle for the call's target before a byte is written: a certificate the bundle
# does not hold, one for another name or one out of date ends the run tls_failed and sends no key, and the machine's own
# trust settings play no part. A target that is an IP address is held to the certificate's IP address names.
@pytest.mark.parametrize("case", ["another authority", "another name", "out of date", "the pinned bundle", "an address the leaf does not name"])
def test_a_certificate_that_does_not_check_ends_tls_failed_and_sends_no_key(tool, authority, tmp_path, capsysbinary, monkeypatch, case):
    from tlsstandin import Authority, TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    server_name = TARGET
    if case == "another authority":
        (tmp_path / "other").mkdir()
        context, _ = Authority(tmp_path / "other", label="Another authority").leaf(TARGET)
    elif case == "another name":
        context, _ = authority.leaf("other.knight-lab.test")
    elif case == "out of date":
        context, _ = authority.leaf(TARGET, expired=True)
    elif case == "the pinned bundle":
        monkeypatch.setattr(tool, "BUNDLE", str(ROOT / "config" / "authorization" / "cacert.pem"))
        monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
        monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
        context, _ = authority.leaf(TARGET)
    else:
        context, _ = authority.leaf(TARGET)
        server_name = "127.0.0.1"
    key = canary_key()
    s = TLSStandIn(context, lambda m, raw: reply(200, b"[]"))
    try:
        code, out, err = run(tool, capsysbinary, monkeypatch, argv(s.port, server_name=server_name), frame(key))
        s.settled(1)
    finally:
        s.close()
    assert (code, out, err) == (1, b"", b"tls_failed\n")
    assert s.requests == [] and s.handshakes == 0
    assert not leaked(out + err, key)


def test_a_target_written_another_way_is_spelled_as_the_gate_spells_it_and_an_address_meets_its_ip_name(
        tool, authority, capsysbinary, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    for written, leaf, host in (("CALDERA.Knight-Lab.Test.", TARGET, TARGET), ("127.0.0.1", "127.0.0.1", "127.0.0.1")):
        context, _ = authority.leaf(leaf)
        s = TLSStandIn(context, lambda m, raw: reply(200, b"[]"))
        try:
            code, out, err = run(tool, capsysbinary, monkeypatch, argv(s.port, server_name=written), frame(canary_key()))
        finally:
            s.close()
        assert (code, out, err) == (0, b"[]", b""), written
        assert f"\r\nHost: {host}:{s.port}\r\n".encode() in s.requests[0], written


# Arguments are checked before any connection: each flag once, nothing else, the address in canonical form, a port, a
# lower-case UUID and a host name or IP address, so nothing reaches the network but what the profile built.
@pytest.mark.parametrize("change", [
    {"address": None}, {"address": "localhost"}, {"address": "127.0.0.01"}, {"address": "::FFFF:127.0.0.1"},
    {"port": None}, {"port": "0"}, {"port": "65536"}, {"port": "08"}, {"port": "443x"},
    {"operation": None}, {"operation": OPERATION.upper()}, {"operation": "../../../etc/passwd"}, {"operation": OPERATION + "/x"},
    {"server_name": None}, {"server_name": "under_score.knight-lab.test"}, {"server_name": "a b"}, {"server_name": ""},
    # An IPv6 zone, which the gate's spelling of a target never holds, and one carrying a line end toward the Host header.
    {"address": "fe80::1%eth0"}, {"server_name": "fe80::1%eth0"}, {"server_name": "fe80::1%a\r\nX-Injected: y"},
])
def test_an_argument_out_of_form_is_refused_before_any_connection(tool, authority, capsysbinary, monkeypatch, change):
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, raw: reply(200, b"[]"),
                                  args=lambda port: argv(port, **change))
    assert (code, out, err) == (1, b"", b"bad_argument\n")
    assert s.requests == [] and s.handshakes == 0 and s.refused == 0


def test_an_extra_or_repeated_flag_is_refused_before_any_connection(tool, capsysbinary, monkeypatch):
    for args in (argv(443) + ["--proxy", "http://127.0.0.1:3128"], argv(443)[:-2] + ["--port", "443"], argv(443)[:-2] + ["--key", "x"]):
        assert run(tool, capsysbinary, monkeypatch, args, frame(canary_key())) == (1, b"", b"bad_argument\n"), args


# The frame holds the key alone: 16 to 4096 bytes of printable ASCII with no space, and nothing after it. Anything else
# is refused before any connection, with every byte read past the header zeroed.
@pytest.mark.parametrize("stdin", [
    b"", b"\x00\x00", frame(b"k" * 15), struct.pack(">I", 4097) + b"k" * 4097, struct.pack(">I", 20) + b"k" * 10,
    frame(b"k" * 16) + b"x", frame(b"lab-canary key with a space"), frame(b"lab-canary-key\x7f-and-more"), frame(b"lab-canary-key\n-and-more"),
])
def test_a_frame_out_of_form_is_refused_before_any_connection(tool, authority, capsysbinary, monkeypatch, stdin):
    seen: list[bytearray] = []
    real = tool.zero
    monkeypatch.setattr(tool, "zero", lambda buffer: (seen.append(buffer), real(buffer)))
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, raw: reply(200, b"[]"), stdin=stdin)
    assert (code, out, err) == (1, b"", b"bad_frame\n")
    assert s.requests == [] and s.handshakes == 0
    assert all(buffer.strip(b"\x00") == b"" for buffer in seen)
    # A frame whose length is in range had its key read into a buffer of that length, and that buffer was zeroed.
    length = int.from_bytes(stdin[:4], "big") if len(stdin) >= 4 else 0
    if tool.MIN_KEY <= length <= tool.MAX_KEY:
        assert any(len(buffer) == length for buffer in seen), length


def test_the_key_the_request_and_the_reply_are_zeroed_when_the_run_ends(tool, authority, capsysbinary, monkeypatch):
    seen: list[bytearray] = []
    made: dict[str, bytearray] = {}
    real_zero, real_frame, real_request, real_reply = tool.zero, tool.read_frame, tool.request, tool.Reply
    monkeypatch.setattr(tool, "zero", lambda buffer: (seen.append(buffer), real_zero(buffer)))
    monkeypatch.setattr(tool, "read_frame", lambda stream: made.setdefault("key", real_frame(stream)))
    monkeypatch.setattr(tool, "request", lambda a, key: made.setdefault("sent", real_request(a, key)))

    class Kept(real_reply):
        def __init__(self) -> None:
            super().__init__()
            made["reply"] = self.buffer

    monkeypatch.setattr(tool, "Reply", Kept)
    key = canary_key()
    code, out, _, _, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, raw: reply(200, b"[]"), key=key)
    assert (code, out) == (0, b"[]")
    assert sorted(made) == ["key", "reply", "sent"] and len(made["key"]) == len(key)
    for name, buffer in made.items():
        assert any(b is buffer for b in seen) and buffer.strip(b"\x00") == b"", name


# A body past MAX_BODY, the most the parser reads, is refused whatever its framing: by its declared length, and as its
# chunks come in. The cap is lowered here so the test sends little.
def framed(framing: str, body: bytes) -> bytes:
    if framing == "length":
        return reply(200, body)
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)


@pytest.mark.parametrize("framing", ["length", "chunked"])
def test_a_body_past_the_cap_ends_reply_too_large(tool, authority, capsysbinary, monkeypatch, framing):
    monkeypatch.setattr(tool, "MAX_BODY", 64)
    for size, expected in ((65, (1, b"", b"reply_too_large\n")), (64, (0, b"[" + b" " * 62 + b"]", b""))):
        body = b"[" + b" " * (size - 2) + b"]"
        code, out, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, r, b=body: framed(framing, b))
        assert (code, out, err) == expected, size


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
    assert lines[-3:] == ["COPY --chmod=0555 caldera_import.py /opt/knight/", "USER 65534:65534", 'ENTRYPOINT ["/opt/knight/caldera_import.py"]']
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "cacert.pem", "caldera_import.py"]


# Reply framing, as the sign-in client's reader holds it (tests/test_signin.py FRAMING) and more: a reply framed two
# ways or out of form, a head past MAX_HEAD, a reply cut short and one framed by the
# close alone, which a cut could not be told from, each end bad_reply after the one request and print nothing.
BAD_REPLIES = {
    "both length headers": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "two Content-Length values": b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
    "a 1xx": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]",
    "a folded header": b"HTTP/1.1 200 OK\r\nX-Note: one\r\n two\r\nContent-Length: 2\r\n\r\n[]",
    "a status line out of form": b"HTTP/2 200 OK\r\nContent-Length: 2\r\n\r\n[]",
    "a header name out of form": b"HTTP/1.1 200 OK\r\nX Note: one\r\nContent-Length: 2\r\n\r\n[]",
    "a coding but chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n[]",
    "a body cut short": b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n[1, 2",
    "framed by the close alone": b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[]",
    "a head cut short": b"HTTP/1.1 200 OK\r\nContent-Len",
    "a chunk size out of form": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
    "a chunk not closed by its line end": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]XX0\r\n\r\n",
    "a chunked body cut short": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n",
    "a head past MAX_HEAD": b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * (64 * 1024) + b"\r\nContent-Length: 2\r\n\r\n[]",
    # Each row below fails on the mutant that drops its rule. A reply framed
    # by the close alone whose body is shaped like chunks; the one transfer coding written twice; and a length that is
    # not digits alone, which int() would read as 2, 20, -2 or refuse.
    "framed by the close alone, shaped like chunks": b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n2\r\n[]\r\n0\r\n\r\n",
    "chunked written twice": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
                              b"2\r\n[]\r\n0\r\n\r\n"),
    "a length with a plus sign": b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n[]",
    "a length with an underscore": b"HTTP/1.1 200 OK\r\nContent-Length: 2_0\r\n\r\n[" + b" " * 18 + b"]",
    "a negative length": b"HTTP/1.1 200 OK\r\nContent-Length: -2\r\n\r\n[]",
    "a length in hex": b"HTTP/1.1 200 OK\r\nContent-Length: 0x2\r\n\r\n[]",
    "an empty length": b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n[]",
}


@pytest.mark.parametrize("name", list(BAD_REPLIES))
def test_a_reply_framed_two_ways_out_of_form_or_cut_short_ends_bad_reply(tool, authority, capsysbinary, monkeypatch, name):
    code, out, err, s, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, raw: BAD_REPLIES[name])
    assert (code, out, err) == (1, b"", b"bad_reply\n")
    assert len(s.requests) == 1


def chunked(*parts: bytes, trailer: bytes = b"") -> bytes:
    return (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"".join(b"%x;ext=1\r\n%s\r\n" % (len(p), p) for p in parts)
            + b"0\r\n" + trailer + b"\r\n")


def test_a_chunked_body_with_extensions_and_a_trailer_is_printed_whole(tool, authority, capsysbinary, monkeypatch):
    raw = chunked(b"[", b"1, ", b"2]", trailer=b"X-Trailer: yes\r\n")
    assert served(tool, authority, capsysbinary, monkeypatch, lambda m, r: raw)[:3] == (0, b"[1, 2]", b"")


def test_a_body_in_more_than_max_chunks_ends_bad_reply(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "MAX_CHUNKS", 3)
    assert served(tool, authority, capsysbinary, monkeypatch, lambda m, r: chunked(b"[", b"1", b"]"))[:3] == (0, b"[1]", b"")
    assert served(tool, authority, capsysbinary, monkeypatch, lambda m, r: chunked(b"[", b"1", b"2", b"]"))[:3] == (1, b"", b"bad_reply\n")


def test_a_declared_length_past_the_cap_is_refused_before_the_body_is_read(tool, authority, capsysbinary, monkeypatch):
    # The head alone, then the close: a client that waited for the body would read the close and end bad_reply.
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (tool.MAX_BODY + 1)
    assert served(tool, authority, capsysbinary, monkeypatch, lambda m, r: head)[:3] == (1, b"", b"reply_too_large\n")


def test_the_body_cap_is_the_parsers(tool):
    assert tool.MAX_BODY == parse.MAX_INPUT and tool.MAX_REPLY == tool.MAX_HEAD + tool.MAX_BODY


def test_a_port_nothing_listens_on_ends_refused(tool, authority, capsysbinary, monkeypatch):
    # The trust list loads before the dial (tls_context), so the test hands it one, as the other exchange tests do;
    # with the image's path missing here the run would end fault before it dialled.
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    assert run(tool, capsysbinary, monkeypatch, argv(port), frame(canary_key())) == (1, b"", b"refused\n")


def test_a_server_that_never_answers_or_answers_past_the_deadline_ends_timeout(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(tool, "SOCKET_SECONDS", 0.5)
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1)
    # A listener that never accepts: the handshake waits until the socket's time is up.
    with socket.socket() as quiet:
        quiet.bind(("127.0.0.1", 0))
        quiet.listen(1)
        assert run(tool, capsysbinary, monkeypatch, argv(quiet.getsockname()[1]), frame(canary_key())) == (1, b"", b"timeout\n")
    # A server that reads the request and answers after the deadline.
    late = served(tool, authority, capsysbinary, monkeypatch, lambda m, r: (time.sleep(2), reply(200, b"[]"))[1])
    assert late[:3] == (1, b"", b"timeout\n")


# One deadline holds the whole exchange: a server that sends its head, then one
# byte of the body every 0.2 seconds, each sooner than one read's time, is cut at the deadline. With the deadline gone and
# each read given the socket's own time, the run would last as long as the server drips (here about six seconds) and end
# bad_reply when it closes.
def test_a_reply_dripped_a_byte_at_a_time_ends_timeout_at_the_one_deadline(tool, authority, capsysbinary, monkeypatch):
    monkeypatch.setattr(tool, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(tool, "SOCKET_SECONDS", 0.5)
    monkeypatch.setattr(tool, "DEADLINE_SECONDS", 1)
    context, _ = authority.leaf(TARGET)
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


# The key and the request are zeroed once the exchange ends, before a byte of the reply is written out:
# the standard output's first write finds both buffers zero already. With those two lines
# gone the last sweep would still zero them, but only after up to 16 MiB had been written.
def test_the_key_and_the_request_are_zero_before_the_body_is_written(tool, authority, capsysbinary, monkeypatch):
    held: dict[str, bytearray] = {}
    real_read, real_request = tool.read_frame, tool.request
    monkeypatch.setattr(tool, "read_frame", lambda raw: held.setdefault("key", real_read(raw)))
    monkeypatch.setattr(tool, "request", lambda a, key: held.setdefault("sent", real_request(a, key)))
    seen: list[tuple[bool, bool]] = []

    class Checking:
        def write(self, data) -> int:
            seen.append((not any(held["key"]), not any(held["sent"])))
            return len(data)

        def flush(self) -> None:
            pass

    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=Checking()))
    code, _, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, r: reply(200, b"[]"))
    assert (code, err) == (0, b"") and seen == [(True, True)], seen
    assert len(held["key"]) >= 16 and len(held["sent"]) > len(held["key"])


@pytest.mark.parametrize("size", [16, 4096])
def test_a_key_at_either_bound_is_sent_whole(tool, authority, capsysbinary, monkeypatch, size):
    key = (b"lab-canary-" + secrets.token_hex(size).encode())[:size]
    code, out, _, s, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, r: reply(200, b"[]"), key=key)
    assert (code, out, len(key)) == (0, b"[]", size)
    assert b"\r\nKEY: " + key + b"\r\n" in s.requests[0]


def test_the_host_header_brackets_an_ipv6_address_and_leaves_out_port_443(tool):
    key = bytearray(b"k" * 16)
    v6 = tool.request({"name": "::1", "address": "::1", "port": "8443", "operation": OPERATION}, key)
    named = tool.request({"name": TARGET, "address": "127.0.0.1", "port": "443", "operation": OPERATION}, key)
    assert b"\r\nHost: [::1]:8443\r\n" in v6 and f"\r\nHost: {TARGET}\r\n".encode() in named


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


def test_every_byte_of_the_body_is_written_however_few_one_write_takes(tool, authority, capsysbinary, monkeypatch):
    body = EVENT_LOGS.read_bytes()
    trickle = Trickle(7)
    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=trickle))
    code, _, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, r: reply(200, body))
    assert (code, err, bytes(trickle.got)) == (0, b"", body)
    # A write that takes nothing ends the run fault.
    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=Trickle(0)))
    code, _, err, _, _ = served(tool, authority, capsysbinary, monkeypatch, lambda m, r: reply(200, body))
    assert (code, err) == (1, b"fault\n")


# The import profile's operation_ref input and the client hold one operation form, a
# UUID in lower case, so a call the profile takes is one the client takes.
def test_the_clients_operation_form_is_the_profiles_operation_ref(tool):
    from knight import profile

    assert (tool.OPERATION.pattern, tool.OPERATION.flags) == (profile.OPERATION_REF.pattern, profile.OPERATION_REF.flags)


# A chunk line that ends in its line end holds an extension of
# at most 1000 bytes, the bound a line with no end yet already has, so no server can make the reader match a long line
# again on every read while its data drips. Failed before: the extension had no bound.
def test_a_chunk_extension_past_1000_bytes_ends_bad_reply_and_one_of_1000_is_taken(tool, authority, capsysbinary, monkeypatch):
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    for size, want in ((1000, (0, b"[]", b"")), (1001, (1, b"", b"bad_reply\n"))):
        raw = head + b"2;" + b"x" * size + b"\r\n[]\r\n0\r\n\r\n"
        assert served(tool, authority, capsysbinary, monkeypatch, lambda m, r, raw=raw: raw)[:3] == want, size
