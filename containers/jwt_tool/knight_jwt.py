#!/usr/local/bin/python
"""Knight's jwt_tool wrapper, run inside the hardened jwt_tool image.

It has two modes. In the live mode one run sends one attack's forged JSON Web Tokens (JWTs) to one path of the call's own origin, the path of the signed
token_checks entry the call names, which the harness passes as --path with its canary. It reads the operator's
token as the one frame on its standard input (decision 0043 item 11: never argv, the environment or a file), a 4-byte
big-endian length and the token, and sends it once, as the baseline. Unless that reply has
a status from 200 to 299 and holds that entry's canary, it stops there and sends no forged token (Q4). It then sends one
request with no token at all, the control: when that reply holds the canary too, the page shows
it to anyone, or a store in front kept the operator's reply, so it stops with `open_page` and sends no forged token. It then forges the attack's tokens with jwt_tool's own functions,
imported, so jwt_tool's main never runs and writes no config file, and sends each itself over a socket to the address
the gate approved, with the call's host as its Host header and, under https, its server name: certificates are checked
against Knight's pinned bundle, BUNDLE (Q2), where jwt_tool's sendToken turns the check off, so a self-signed server is
refused before any token leaves. It never follows a redirect and names no proxy: a call on knight-net reaches its
target directly.

With --rounds 3 it sends the attack's tokens three times over, one round after the other, after the one baseline and
the one control, so one signed call holds the three looks knight verify judges; it waits
ROUND_PAUSE, five seconds, before the second and the third round, so the rounds lie seconds apart. It prints one knight-jwt/1 line for each forged request, in the order sent, the form parse.jwt_tool_v1 reads: the attack, the reply's
status and length, whether a 2xx reply held the canary, the SHA-256 of the reply's body and of the forged token. It prints
no token, reply, claim or header text. A run that stops prints one word of JWT_ERRORS on standard error and exits 1;
the lines printed before it stand.

The offline mode sends nothing and runs in a container with no network. It reads the token
the same way and says whether its signing key is empty or a word of the public list WORDS, which the image holds from
jwt_tool's own archive: for a token signed by a keyed-hash message authentication code (HMAC: HS256, HS384 or HS512) it
signs the token's first two parts with the empty key and then every word of the list and compares, never stopping early,
so its time does not say which word it was. It prints one knight-jwt-offline/1 line, the form parse.jwt_offline_v1
reads: the algorithm as a closed word, whether the empty key or a word of the list signed the token, and that word,
empty for the empty key. `found` false means only that neither the empty key nor any of the 129 common words of that one
list signs the token: it says nothing about how strong the key is. `found` null means that no key was tried at all,
since the token is not signed with HS256, HS384 or HS512. The line is sealed as the call's evidence, and the word goes
nowhere else. Knight's records hold that evidence's SHA-256, and a word out of a public list is guessed back from the
hash of a line that holds nothing else unknown, so the line also carries a fresh random salt; and it is padded to one
length, so its size does not tell the word's.

    jwt.py live --attack A --address IP --host H --scheme http|https --port P --path /p --canary C --rate R --rounds 1|3
    jwt.py offline --list common
"""

from __future__ import annotations

import argparse
import base64
import binascii
import configparser
import contextlib
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import time
from typing import Any, NoReturn

FORMAT = "knight-jwt/1"
# The four attacks of this version: key_confusion needs the server's public key and comes later.
ATTACKS = ("alg_none", "null_sig", "psychic_sig", "jwks_inject")
JWT_ERRORS = ("bad_argument", "bad_frame", "not_a_jwt", "tls_failed", "connect_failed", "timeout", "bad_reply",
              "reply_too_large", "no_canary", "open_page", "canary_in_token", "busy", "forge_failed", "fault")
# A busy or broken service's statuses: on the operator's own token or the control they say nothing of
# the check, so the run stops before any forged token; on a forged token the judge reads the look as inconclusive.
BUSY = frozenset((408, 429, *range(500, 600)))
ROUNDS = (1, 3)  # how many times one call sends the attack's tokens: once, or the three looks of knight verify
ROUND_PAUSE = 5.0  # seconds the wrapper waits before the second and the third round, so the three looks lie seconds apart
FRAME_HEADER = 4  # the frame's big-endian length, decision 0043 item 11
MIN_FRAME, MAX_FRAME = 16, 4096  # the token store's bounds (records.TOOL_KEY_MIN and TOOL_KEY_MAX)
MAX_REPLY = 1024 * 1024  # the most bytes of one reply's body the wrapper reads
TIMEOUT = 15.0  # seconds for each connect and each read
DEADLINE = 110.0  # seconds the whole run may take, under the profile's timeout_seconds, so a slow server stops it in its own word
JWT_TOOL_HOME = "/opt/jwt_tool"
# config/authorization/cacert.pem byte for byte, pinned by trust.PINNED and checked at build (scripts/check_repo.py
# TOOL_TRUST_FOLDERS); on the lab network the harness mounts the lab's bundle in its place (lab.BUNDLE_BUILDS).
BUNDLE = "/opt/knight/cacert.pem"
# The path form of a signed token check (src/knight/scope.py OBTAIN_PATH, which token_checks entries take): plain segments
# with no query and no dot segment.
PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
MAX_PATH = 256
# The host form of a target-bound token slot (src/knight/toolkey.py HOST), with a letter in the last label. A call to an
# IPv4 address target names that address instead, which must be --address itself (_host_named).
HOST = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)*")
CANARY = re.compile(r"[A-Za-z0-9@._+-]{4,64}")  # src/knight/scope.py TOKEN_CHECK_CANARY, a signed token check's canary
SEGMENT = re.compile(rb"[A-Za-z0-9_-]*")
DEFAULT_PORT = {"http": 80, "https": 443}
# The offline mode's form and its one word list, jwt-common.txt of the archive tool.lock pins, by its SHA-256: the
# Dockerfile checks it at build and the wrapper at each run, so a run never says "not found" of another list.
OFFLINE_FORMAT = "knight-jwt-offline/1"
WORDS = "/opt/jwt_tool/jwt-common.txt"
WORDS_SHA256 = "3f41b54f032bddccbb60d04c5a80d8ece778bb9fbec72afbbfb0c5730f2ee62f"
# How many words that list holds: 130 lines, the first one empty, which is no word. Every text on `found` says this count
# (src/knight/parse.py JWT_OFFLINE_WORDS), so a list of another count is refused, and a new list moves its hash, this count
# and those texts together.
WORDS_COUNT = 129
# The hash each HMAC algorithm of RFC 7518 signs with. Any other alg is "other", or "none" for a token with no signature.
HMAC = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
OFFLINE_LINE = 512  # the bytes of the one line, its line feed counted, whatever word it holds (parse.JWT_OFFLINE_BYTES)
SALT_BYTES = 32


class Stop(Exception):
    """The run ends with one word of JWT_ERRORS. It carries the word alone."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


class _Parser(argparse.ArgumentParser):
    """argparse with its error turned into Stop("bad_argument"), so no usage line and no argument's text is printed."""

    def error(self, message: str) -> NoReturn:
        raise Stop("bad_argument")


def _host_named(host: str, address: str) -> bool:
    """Whether `host` is one the call may name: a hostname of HOST's form with a letter in its last label, or the approved
    `address` itself, when that is an IPv4 address, in its one spelling. Under https the certificate must hold whichever
    is named, as ssl checks an address against the certificate's address entries alone."""
    if HOST.fullmatch(host) and re.search("[a-z]", host.rsplit(".", 1)[-1]):
        return True
    return host == address and ":" not in address


def arguments(argv: list[str]) -> dict[str, Any]:
    """The run's arguments, each held to its form; Stop("bad_argument") for anything else, naming nothing of it."""
    parser = _Parser(add_help=False, allow_abbrev=False, exit_on_error=False)
    parser.add_argument("mode", choices=["live"])
    for flag in ("--attack", "--address", "--host", "--scheme", "--port", "--path", "--canary", "--rate", "--rounds"):
        parser.add_argument(flag, required=True)
    try:
        ns, extra = parser.parse_known_args(argv)
    except argparse.ArgumentError as exc:
        raise Stop("bad_argument") from exc
    if extra:
        raise Stop("bad_argument")
    try:
        address = str(ipaddress.ip_address(ns.address))
        port, rate, rounds = int(ns.port), int(ns.rate), int(ns.rounds)
    except ValueError as exc:
        raise Stop("bad_argument") from exc
    if (ns.attack not in ATTACKS or ns.scheme not in DEFAULT_PORT or not 1 <= port <= 65535 or not 1 <= rate <= 10000 or rounds not in ROUNDS
            or not _host_named(ns.host, address)
            or len(ns.path) > MAX_PATH or not PATH.fullmatch(ns.path) or not CANARY.fullmatch(ns.canary)):
        raise Stop("bad_argument")
    return {"attack": ns.attack, "address": address, "host": ns.host, "scheme": ns.scheme, "port": port,
            "path": ns.path, "canary": ns.canary.encode("ascii"), "rate": rate, "rounds": rounds}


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


def read_frame(stream: Any) -> bytearray:
    """The one frame of `stream`, the token, in a buffer the caller zeroes. Stop("bad_frame") for a short header, a
    length outside MIN_FRAME to MAX_FRAME (refused before any byte of it is read), fewer bytes than the length, any
    byte after them, or a byte outside printable ASCII with no space. Every byte read is zeroed before a refusal."""
    header = bytearray(FRAME_HEADER)
    if _fill(stream, header) != FRAME_HEADER:
        raise Stop("bad_frame")
    length = int.from_bytes(header, "big")
    if not MIN_FRAME <= length <= MAX_FRAME:
        raise Stop("bad_frame")
    data, after = bytearray(length), bytearray(1)
    try:
        if _fill(stream, data) != length or _fill(stream, after):
            raise Stop("bad_frame")
        if any(not 0x21 <= byte <= 0x7E for byte in data):
            raise Stop("bad_frame")
    except BaseException:
        zero(data)
        raise
    finally:
        zero(after)
    return data


def _segment(raw: bytes) -> dict[str, Any]:
    """One base64url segment of a token decoded to its JSON object; Stop("not_a_jwt") for anything else."""
    try:
        decoded = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
        value = json.loads(decoded.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise Stop("not_a_jwt") from exc
    if not isinstance(value, dict):
        raise Stop("not_a_jwt")
    return value


def parts(frame: bytearray) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    """The token's header and payload, each a JSON object, and their two base64url segments as jwt_tool takes them.
    Stop("not_a_jwt") for a token that is not three base64url segments with a header naming its alg as text."""
    segments = bytes(frame).split(b".")
    if len(segments) != 3 or not all(SEGMENT.fullmatch(s) for s in segments) or not segments[0] or not segments[1]:
        raise Stop("not_a_jwt")
    head, payload = _segment(segments[0]), _segment(segments[1])
    if not isinstance(head.get("alg"), str):
        raise Stop("not_a_jwt")
    return head, payload, segments[0].decode("ascii"), segments[1].decode("ascii")


def load_jwt_tool() -> Any:
    """jwt_tool, imported from the image with its own prints sent nowhere, its bare switch on so it prints nothing
    later, and the one config key jwksEmbed reads set in memory, so no config file is read or written."""
    sys.path.insert(0, JWT_TOOL_HOME)
    with contextlib.redirect_stdout(io.StringIO()):
        import jwt_tool  # type: ignore[import-not-found]
    jwt_tool.args = argparse.Namespace(bare=True)
    config = configparser.ConfigParser()
    config["customising"] = {"jwks_kid": "jwt_tool"}
    jwt_tool.config = config
    return jwt_tool


def forge(jt: Any, attack: str, head: dict[str, Any], payload: dict[str, Any], head_b64: str, payload_b64: str) -> list[str]:
    """The attack's forged tokens, made by jwt_tool's own functions, each given its own copy of the header, which they
    change. jwks_inject signs with a key pair made here in memory, handed to jwt_tool in place of the key file its
    getRSAKeyPair reads. Stop("forge_failed") when jwt_tool raises or gives no token."""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            if attack == "alg_none":
                tokens = list(jt.checkAlgNone(dict(head), payload_b64))
            elif attack == "null_sig":
                tokens = [jt.checkNullSig(f"{head_b64}.{payload_b64}".encode("ascii"))]
            elif attack == "psychic_sig":
                tokens = [jt.checkPsySig(dict(head), payload_b64)]
            else:
                private = jt.RSA.generate(2048, e=65537)
                public = private.publickey().exportKey("PEM")
                jt.getRSAKeyPair = lambda: (public, private)
                signature, contents = jt.jwksEmbed(dict(head), dict(payload))
                tokens = [f"{contents}.{signature}"]
    except Exception as exc:  # noqa: BLE001 - any failure of jwt_tool is the one word
        raise Stop("forge_failed") from exc
    if not tokens or not all(isinstance(t, str) and t.isascii() and t.isprintable() and " " not in t for t in tokens):
        raise Stop("forge_failed")
    return tokens


def tls_context() -> ssl.SSLContext:
    """The context of an https request: BUNDLE alone as its trust list, never the machine's store or a setting, TLS 1.2
    or later, and the certificate and the name checked, as PROTOCOL_TLS_CLIENT sets them and nothing here unsets. An
    unreadable BUNDLE raises, and the run ends in fault."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    return context


def _alarm(_signum: int, _frame: Any) -> NoReturn:
    """The whole run's alarm: a status line, a header or a chunk size that comes a byte at a time
    is read inside http.client, where _left is never asked, so the deadline is held by a timer as well."""
    raise Stop("timeout")


def _holds(canary: bytes, part: dict[str, Any], raw: str) -> bool:
    """Whether a token segment holds the canary, in any letters, in its parsed claims or in its decoded text, which keeps a
    key written twice and a number as it was written."""
    decoded = base64.urlsafe_b64decode(raw.encode("ascii") + b"=" * (-len(raw) % 4))
    return any(canary.lower() in text.lower() for text in (json.dumps(part, separators=(",", ":")).encode(), decoded))


def _now() -> float:
    return time.monotonic()


def _left(a: dict[str, Any]) -> float:
    """The seconds the next connect or read may wait: TIMEOUT, or less as the run's deadline nears; Stop("timeout") once
    it has passed."""
    left = a["deadline"] - _now()
    if left <= 0:
        raise Stop("timeout")
    return min(TIMEOUT, left)


def connect(a: dict[str, Any]) -> socket.socket:
    """A socket to the approved address and port, wrapped under https with BUNDLE, the server name and the certificate
    both checked against the call's host. Stop("tls_failed") for any certificate or handshake failure, Stop("timeout")
    for one past TIMEOUT and Stop("connect_failed") for any other."""
    context = tls_context() if a["scheme"] == "https" else None
    try:
        sock = socket.create_connection((a["address"], a["port"]), timeout=_left(a))
    except TimeoutError as exc:
        raise Stop("timeout") from exc
    except OSError as exc:
        raise Stop("connect_failed") from exc
    if context is None:
        return sock
    try:
        return context.wrap_socket(sock, server_hostname=a["host"])
    except TimeoutError as exc:
        sock.close()
        raise Stop("timeout") from exc
    except (ssl.SSLError, ssl.CertificateError, OSError) as exc:
        sock.close()
        raise Stop("tls_failed") from exc


def send(a: dict[str, Any], token: str | None) -> tuple[int, bytes]:
    """One GET of the call's path carrying `token` as a bearer token, or no Authorization header for None (the control):
    the reply's status and body. Stop("bad_reply")
    for a reply that does not parse or a status outside 100 to 599, Stop("reply_too_large") for a body past MAX_REPLY,
    and connect's words. Each request has its own connection, closed after the reply."""
    host = a["host"] if a["port"] == DEFAULT_PORT[a["scheme"]] else f"{a['host']}:{a['port']}"
    bearer = "" if token is None else f"Authorization: Bearer {token}\r\n"
    # Cache-Control asks no store in front to answer for the server: one that kept the control's
    # refusal would hide a real flaw.
    request = (f"GET {a['path']} HTTP/1.1\r\nHost: {host}\r\n{bearer}User-Agent: knight-jwt/1\r\n"
               "Accept: */*\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n").encode("ascii")
    sock = connect(a)
    try:
        sock.sendall(request)
        reply = http.client.HTTPResponse(sock)
        reply.begin()
        # A body read a piece at a time, the deadline asked before each, so a server that sends one byte at a time cannot
        # hold the run past it.
        held = bytearray()
        while len(held) <= MAX_REPLY:
            sock.settimeout(_left(a))
            piece = reply.read1(MAX_REPLY + 1 - len(held))
            if not piece:
                break
            held += piece
        body = bytes(held)
    except TimeoutError as exc:
        raise Stop("timeout") from exc
    except (http.client.HTTPException, OSError, ValueError) as exc:
        raise Stop("bad_reply") from exc
    finally:
        sock.close()
    if len(body) > MAX_REPLY:
        raise Stop("reply_too_large")
    if not 100 <= reply.status <= 599:
        raise Stop("bad_reply")
    return reply.status, body


def authorized(status: int, body: bytes, canary: bytes) -> bool:
    """Whether a reply is an authorized one: a status from 200 to 299 and the canary in its body, since an error page may
    repeat the user it refuses."""
    return 200 <= status <= 299 and canary in body


def line(attack: str, status: int, body: bytes, canary: bytes, token: str) -> str:
    """One knight-jwt/1 line, its keys in parse.JWT_KEYS_IN's order."""
    return json.dumps({"format": FORMAT, "attack": attack, "status": status, "bytes": len(body), "canary_found": authorized(status, body, canary),
                       "response_sha256": hashlib.sha256(body).hexdigest(),
                       "forged_jwt_sha256": hashlib.sha256(token.encode("ascii")).hexdigest()}, separators=(",", ":"))


def live(argv: list[str], stdin: Any, jwt_tool: Any = None) -> int:
    """The live mode: 0 when every forged token was sent and its line printed; 1, with one word on standard error,
    when the run stopped."""
    frame = bytearray()
    try:
        a = arguments(argv)
        a["deadline"] = _now() + DEADLINE
        signal.signal(signal.SIGALRM, _alarm)
        signal.setitimer(signal.ITIMER_REAL, DEADLINE)
        frame = read_frame(stdin)
        head, payload, head_b64, payload_b64 = parts(frame)
        # The forged tokens carry the operator's claims, and an error page may answer 200 and repeat them, so a canary that
        # stands in those claims would read as taken; nothing is sent.
        if any(_holds(a["canary"], part, raw) for part, raw in ((head, head_b64), (payload, payload_b64))):
            raise Stop("canary_in_token")
        answered, baseline = send(a, bytes(frame).decode("ascii"))
        zero(frame)
        if answered in BUSY:
            raise Stop("busy")
        if not authorized(answered, baseline, a["canary"]):
            raise Stop("no_canary")
        # The control: a request with no token must not get the canary, or nothing a forged token gets says anything.
        time.sleep(1 / a["rate"])
        status, body = send(a, None)
        if status in BUSY:
            raise Stop("busy")
        if authorized(status, body, a["canary"]):
            raise Stop("open_page")
        tokens = forge(jwt_tool or load_jwt_tool(), a["attack"], head, payload, head_b64, payload_b64)
        for round_ in range(a["rounds"]):
            if round_:
                time.sleep(ROUND_PAUSE)
            for token in tokens:
                time.sleep(1 / a["rate"])
                status, body = send(a, token)
                sys.stdout.write(line(a["attack"], status, body, a["canary"], token) + "\n")
                sys.stdout.flush()
    except Stop as stop:
        sys.stderr.write(stop.word + "\n")
        return 1
    except Exception:  # noqa: BLE001 - any failure of the wrapper itself is the one word, so no text of it is written
        sys.stderr.write("fault\n")
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        zero(frame)
    return 0


def words() -> list[bytes]:
    """The word list, each line's word with the white space around it taken off, as jwt_tool reads its own. A list that
    is not the pinned one raises, and the run ends in fault: it never says a key is on no list it did not read."""
    with open(WORDS, "rb") as handle:
        data = handle.read()
    if hashlib.sha256(data).hexdigest() != WORDS_SHA256:
        raise ValueError("the word list is not the pinned one")
    found = [word for word in (each.strip() for each in data.splitlines()) if word]
    if len(found) != WORDS_COUNT:
        raise ValueError("the word list does not hold the count of words Knight's texts name")
    # A word the one line cannot say would end in fault only after it had signed the token, and the find would be lost.
    if not all(word.isascii() and word.decode("ascii").isprintable() for word in found):
        raise ValueError("the word list holds a word that is not printable ASCII")
    return found


def signed_by(frame: bytearray, alg: str) -> bytes | None:
    """The word whose HMAC under `alg` is the token's signature, or None: b"" for the empty key, which is tried first since
    no list holds it, or a word of the list. Every one is tried, whichever matches, and each comparison takes the same
    time. Stop("not_a_jwt") for a signature that is no base64url."""
    contents, _, signature = bytes(frame).rpartition(b".")
    try:
        want = base64.urlsafe_b64decode(signature + b"=" * (-len(signature) % 4))
    except (binascii.Error, ValueError) as exc:
        raise Stop("not_a_jwt") from exc
    found = None
    for word in (b"", *words()):
        if hmac.compare_digest(hmac.new(word, contents, HMAC[alg]).digest(), want):
            found = word
    return found


def offline_line(alg: str, word: bytes | None) -> str:
    """The one knight-jwt-offline/1 line, its keys in parse.JWT_OFFLINE_KEYS_IN's order: a fresh salt, so the hash of the
    line cannot be guessed back to the word, and `pad` of zeros up to OFFLINE_LINE bytes with the line feed. `found` is
    null for an algorithm nothing was tried for, which is no answer about its key."""
    row = {"format": OFFLINE_FORMAT, "alg": alg, "found": (word is not None) if alg in HMAC else None,
           "word": None if word is None else word.decode("ascii"), "salt": os.urandom(SALT_BYTES).hex(), "pad": ""}
    row["pad"] = "0" * (OFFLINE_LINE - 1 - len(json.dumps(row, separators=(",", ":"))))
    text = json.dumps(row, separators=(",", ":"))
    if len(text) != OFFLINE_LINE - 1:
        raise ValueError("the line is longer than its one length")
    return text


def offline(argv: list[str], stdin: Any) -> int:
    """The offline mode: 0 when its one line was printed, found or not; 1, with one word on standard error, when the run
    stopped. Not found is said of the empty key and the 129 common words of the one list and never of the key's strength.
    It opens no connection: its container has no network, and its seccomp profile refuses a socket."""
    frame = bytearray()
    try:
        parser = _Parser(add_help=False, allow_abbrev=False, exit_on_error=False)
        parser.add_argument("mode", choices=["offline"])
        parser.add_argument("--list", required=True, choices=["common"])
        try:
            _, extra = parser.parse_known_args(argv)
        except argparse.ArgumentError as exc:
            raise Stop("bad_argument") from exc
        if extra:
            raise Stop("bad_argument")
        frame = read_frame(stdin)
        named = parts(frame)[0]["alg"]
        alg = named if named in HMAC else "none" if named.lower() == "none" else "other"
        word = signed_by(frame, alg) if alg in HMAC else None
        sys.stdout.write(offline_line(alg, word) + "\n")
        sys.stdout.flush()
    except Stop as stop:
        sys.stderr.write(stop.word + "\n")
        return 1
    except Exception:  # noqa: BLE001 - any failure of the wrapper itself is the one word, so no text of it is written
        sys.stderr.write("fault\n")
        return 1
    finally:
        zero(frame)
    return 0


def main(argv: list[str]) -> int:
    run = offline if argv[:1] == ["offline"] else live
    return run(argv, sys.stdin.buffer.raw)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
