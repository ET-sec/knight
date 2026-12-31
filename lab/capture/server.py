#!/usr/local/bin/python
"""The capture lab profile's traffic: what a sensor on the lab network must see, one script in three
roles.

The first argument names the role. All three sit on the one internal lab network, each under its own alias.

- login, at login.lab.test, takes two logins in plain text. On HTTP_PORT it answers 401 until a request carries the
  one user name and password in HTTP Basic form, then 200: the planted plain text credential. On FTP_PORT it speaks
  enough of the File Transfer Protocol (FTP) for an anonymous visit, `USER`, `PASS` and `QUIT`, and refuses every other
  user: the control, since an anonymous visit carries no credential and must not be reported.
- weak-tls, at weak-tls.lab.test, speaks Transport Layer Security (TLS) 1.0 alone, with an anonymous cipher suite that
  proves nobody's identity: the planted weak TLS. An anonymous suite needs no certificate, so there is no key in this
  image, in the repository or on the host.
- login-client, at login-client.lab.test, makes the traffic: every ROUND_SECONDS it logs in over HTTP, visits the FTP
  service as anonymous and opens one TLS session, at the fixed names and ports above and nowhere else. It listens on
  its own loopback address alone, and only once a whole round has succeeded, so its healthcheck says the traffic is on
  the wire.

The user name and the password are made up for this lab and open nothing else. They are constants here, because a test
must know both to show that neither, nor a hash of either, is in what Knight records. lab/answers/capture.yaml names
what the capture lane must report. Every read is bounded in size and time; nothing is kept on disk, and nothing a
client sends is logged or repeated to it. Standard library only.
"""

from __future__ import annotations

import base64
import contextlib
import socket
import socketserver
import ssl
import sys
import threading
import time
import warnings
from typing import BinaryIO, NoReturn

HOSTS = {"login": "login.lab.test", "weak-tls": "weak-tls.lab.test", "login-client": "login-client.lab.test"}
ROLES = tuple(HOSTS)
HTTP_PORT = 80
FTP_PORT = 21
TLS_PORT = 443
# Where login-client says a whole round has succeeded, on its own loopback address.
READY_PORT = 8080
PORTS = {"login": (HTTP_PORT, FTP_PORT), "weak-tls": (TLS_PORT,), "login-client": (READY_PORT,)}
LOGIN_USER = "lab-user"
LOGIN_PASSWORD = "letmein-lab"
# What an anonymous visitor types as its password, by custom an address.
FTP_GUEST = "anonymous"
FTP_VISITOR = "visitor@example.test"
# TLS 1.0 alone with one anonymous suite; OpenSSL allows both only at its security level 0.
WEAK_VERSION = "TLSv1"
WEAK_SUITE = "AECDH-AES128-SHA"
# The findings the capture lane must give, which lab/answers/capture.yaml lists and tests/test_lab.py ties to it.
LOGINS = {HTTP_PORT: "plaintext credential", FTP_PORT: "none"}
ROUND_SECONDS = 2.0
READ_TIMEOUT = 5.0
HEAD_CAP = 8 * 1024
FTP_LINES = 16
FTP_LINE_CAP = 512


def basic(user: str, password: str) -> bytes:
    """The value of an HTTP Basic Authorization header."""
    return b"Basic " + base64.b64encode(f"{user}:{password}".encode())


def read_head(source: BinaryIO) -> list[bytes]:
    """The lines of one request head, or none when it is empty, longer than HEAD_CAP or ends early."""
    lines: list[bytes] = []
    size = 0
    while True:
        line = source.readline(HEAD_CAP + 1)
        size += len(line)
        if size > HEAD_CAP or not line.endswith(b"\n"):
            return []
        line = line.rstrip(b"\r\n")
        if not line:
            return lines
        lines.append(line)


class HttpLogin(socketserver.StreamRequestHandler):
    """One HTTP request: 200 with the login, 401 without it, 400 for a head that is not one."""

    timeout = READ_TIMEOUT

    def handle(self) -> None:
        with contextlib.suppress(OSError):
            lines = read_head(self.rfile)
            if not lines:
                self.reply(b"400 Bad Request", b"not a request\n")
                return
            headers = [line.partition(b":") for line in lines[1:]]
            given = [value.strip() for name, _, value in headers if name.strip().lower() == b"authorization"]
            if given == [basic(LOGIN_USER, LOGIN_PASSWORD)]:
                self.reply(b"200 OK", b"signed in\n")
            else:
                self.reply(b"401 Unauthorized", b"sign in\n", b'WWW-Authenticate: Basic realm="lab"\r\n')

    def reply(self, status: bytes, body: bytes, more: bytes = b"") -> None:
        self.wfile.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: text/plain\r\n" + more
                         + b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


class FtpVisit(socketserver.StreamRequestHandler):
    """One FTP control connection: an anonymous visit alone, and no transfer."""

    timeout = READ_TIMEOUT

    def handle(self) -> None:
        with contextlib.suppress(OSError):
            guest = False
            self.wfile.write(b"220 lab ftp\r\n")
            for _ in range(FTP_LINES):
                line = self.rfile.readline(FTP_LINE_CAP)
                if not line.endswith(b"\n"):
                    return
                word, _, rest = line.strip().partition(b" ")
                word = word.upper()
                if word == b"USER":
                    guest = rest.strip().lower() == FTP_GUEST.encode()
                    self.wfile.write(b"331 any password\r\n" if guest else b"530 anonymous only\r\n")
                elif word == b"PASS":
                    self.wfile.write(b"230 welcome\r\n" if guest else b"530 anonymous only\r\n")
                elif word == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                else:
                    self.wfile.write(b"502 not here\r\n")


def weak_context(protocol: int) -> ssl.SSLContext:
    """A context of TLS 1.0 alone and the one anonymous suite, for either end; neither checks the other."""
    context = ssl.SSLContext(protocol)
    if protocol == ssl.PROTOCOL_TLS_CLIENT:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.set_ciphers(f"{WEAK_SUITE}:@SECLEVEL=0")
    with warnings.catch_warnings():
        # The standard library warns that TLS 1.0 is weak, which is what this service is for.
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1
    return context


class WeakTls(socketserver.BaseRequestHandler):
    """One TLS 1.0 session: a line read and a line answered."""

    def handle(self) -> None:
        with contextlib.suppress(OSError):
            self.request.settimeout(READ_TIMEOUT)
            with weak_context(ssl.PROTOCOL_TLS_SERVER).wrap_socket(self.request, server_side=True) as conn:
                conn.recv(1024)
                conn.sendall(b"weak\n")


class Ready(socketserver.BaseRequestHandler):
    """login-client's own loopback listener: a connection that opens is the whole answer."""

    def handle(self) -> None:
        return


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


HANDLERS: dict[str, tuple[type[socketserver.BaseRequestHandler], ...]] = {
    "login": (HttpLogin, FtpVisit), "weak-tls": (WeakTls,), "login-client": (Ready,)}


def servers(role: str, bind: str, ports: tuple[int, ...]) -> list[Server]:
    """The listening servers of `role` on `bind` at `ports`; none is started."""
    return [Server((bind, port), handler) for port, handler in zip(ports, HANDLERS[role], strict=True)]


def http_login(place: tuple[str, int]) -> bool:
    """Log in over HTTP with the user name and password in plain text."""
    with socket.create_connection(place, READ_TIMEOUT) as conn, conn.makefile("rb") as reply:
        conn.sendall(b"GET / HTTP/1.1\r\nHost: " + HOSTS["login"].encode() + b"\r\nUser-Agent: lab-client/1.0\r\n"
                     b"Authorization: " + basic(LOGIN_USER, LOGIN_PASSWORD) + b"\r\nConnection: close\r\n\r\n")
        return read_head(reply)[:1] == [b"HTTP/1.1 200 OK"]


def ftp_visit(place: tuple[str, int]) -> bool:
    """Visit the FTP service as an anonymous user, one command at a time, as a client waits for each reply."""
    with socket.create_connection(place, READ_TIMEOUT) as conn, conn.makefile("rb") as reply:
        codes = [reply.readline(FTP_LINE_CAP)[:3]]
        for command in (f"USER {FTP_GUEST}", f"PASS {FTP_VISITOR}", "QUIT"):
            conn.sendall(command.encode() + b"\r\n")
            codes.append(reply.readline(FTP_LINE_CAP)[:3])
        return codes == [b"220", b"331", b"230", b"221"]


def tls_session(place: tuple[str, int]) -> bool:
    """Open one TLS session and say whether it is the weak one."""
    with socket.create_connection(place, READ_TIMEOUT) as conn, \
            weak_context(ssl.PROTOCOL_TLS_CLIENT).wrap_socket(conn, server_hostname=HOSTS["weak-tls"]) as weak:
        weak.sendall(b"hello\n")
        return weak.recv(16) == b"weak\n" and weak.version() == WEAK_VERSION


def one_round(http: tuple[str, int], ftp: tuple[str, int], tls: tuple[str, int]) -> bool:
    """One round of the client's traffic; a step that fails ends it, and the next round starts again."""
    try:
        return http_login(http) and ftp_visit(ftp) and tls_session(tls)
    except OSError:
        return False


def run_client() -> NoReturn:
    """The client's rounds for as long as the container runs, its loopback listener opened after the first whole one."""
    ready = False
    while True:
        if one_round((HOSTS["login"], HTTP_PORT), (HOSTS["login"], FTP_PORT), (HOSTS["weak-tls"], TLS_PORT)) and not ready:
            (listener,) = servers("login-client", "127.0.0.1", PORTS["login-client"])
            threading.Thread(target=listener.serve_forever, daemon=True).start()
            ready = True
        time.sleep(ROUND_SECONDS)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ROLES:
        print(f"usage: server.py {'|'.join(ROLES)}", file=sys.stderr)
        return 2
    role = argv[1]
    if role == "login-client":
        run_client()
    threads = [threading.Thread(target=one.serve_forever, daemon=True) for one in servers(role, "0.0.0.0", PORTS[role])]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
