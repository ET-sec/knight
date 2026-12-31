"""Knight's pipe, for a tool that cannot check a certificate the way Knight needs it checked, or hold the signed rate.

The tool speaks plain http to this pipe on the container's own loopback
address, and the pipe speaks http or https to the target. smugglex 0.4.0 checks a
certificate for the address it dials and never for the site's name, and the
Web Cache Vulnerability Scanner checks none at all, so the check is made
here. A wrapper makes one Pipe for its call:

    pipe = Pipe(address, port, name)   the approved address, the call's port
                                       and the call's target; `scheme`, https
                                       unless it says http; `wait`, the
                                       seconds before each dial
    port = pipe.start()                it listens on 127.0.0.1 at this port
    ...                                the tool runs
    pipe.stop()                        after this `fault` and `counts` are final

One connection in is one connection out. For each connection the tool makes,
the pipe waits `wait`, dials the approved address, and over https makes the TLS
handshake and checks the certificate for the call's target against BUNDLE
alone. Only then does a byte the tool wrote go out. After that it copies bytes
both ways as they come. It reads none of them, changes none and keeps none, so a
request that is wrong on purpose reaches the target as the tool wrote it.

A certificate that fails its check ends the call. The pipe sends nothing,
resets the tool's connection, stops listening, and names the reason in `fault`
(FAULTS). `faulted` is set then, so the wrapper can stop the tool.

How a connection ends is passed on, since smugglex reads it: a wait that runs
out is a sign of a hole to it, and a quiet close with no reply is a normal
answer. So where the pipe could not reach the target it resets the tool's
connection at once, which smugglex reads as an error, and never waits for
the target or closes it quietly. A target's own close reaches the tool as a
close, and its reset as a reset. A target that is slow is as slow through the
pipe, and the tool's own timeout ends the wait.

The rate. smugglex 0.4.0 starts its clock before it connects and judges an
answer late by the answers before the attack. So the wait before the dial is
the same for every connection, whatever came before it: it lengthens the
answers it compares by one and the same time, and two dials are never closer
together than the wait. A wait that filled up what was left of a second would
make some answers late and others not. A tool that left before the dial or the
handshake was done sends nothing, whatever it had written.

One connection at a time: a second one while the first is open is reset, and
nothing is dialled for it. A second dial would go out beside the first, which
the scope's rate did not count on, and making it wait would look like a slow
target.

The pipe looks up no name, takes no proxy and reads no setting. It writes no
log; `counts` holds whole numbers alone. Standard library only.
"""

from __future__ import annotations

import errno
import ipaddress
import re
import select
import socket
import ssl
import struct
import threading
import time

# The one list a certificate is checked against: Mozilla's bundle, config/authorization/cacert.pem byte for byte, which
# the image build checks (scripts/check_repo.py check_tool_trust). On the lab network alone the harness mounts the
# lab's bundle in its place (run._lab_bundle).
BUNDLE = "/opt/knight/cacert.pem"
# OpenSSL's verify codes as closed words, the table of containers/mcp-call/mcp_call.py and containers/canary/canary_plant.py.
CERT_FAULTS = {2: "cert_untrusted", 18: "cert_untrusted", 19: "cert_untrusted", 20: "cert_untrusted",
               21: "cert_untrusted", 62: "cert_name", 64: "cert_name", 9: "cert_expired", 10: "cert_expired"}
# Every reason the pipe ends a call for: a certificate that failed its check, or an error of the pipe's own.
PIPE_FAILED = "pipe_failed"
FAULTS = ("cert_untrusted", "cert_name", "cert_expired", "cert_other", PIPE_FAILED)
# connections: the tool's, second ones left out. opened: those that reached the target and, over https, whose certificate passed. left: the tool was gone before
# that. refused: no connection to the target. tls_failed: a handshake that failed for another reason than the
# certificate. second: reset, as another was open. cut: the target closed without the TLS close message.
COUNTS = ("connections", "opened", "left", "refused", "tls_failed", "second", "cut")
# The most bytes held for either side. While that many wait, no more are read.
HELD = 1024 * 1024
CHUNK = 65536
# One TLS record holds at most this much, so what the tool wrote at once goes out as few records.
RECORD = 16384
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
GONE = select.POLLERR | select.POLLHUP


class Refused(Exception):
    """A value the pipe does not take, in fixed words that quote no value."""


class _Left(Exception):
    """The tool closed its connection."""


class _Stopped(Exception):
    """stop() was called."""


class _Failed(Exception):
    """This one connection could not be opened to the target: the count it is kept under."""


class _Fault(Exception):
    """The certificate failed its check: the word the call ends with."""


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return None if "%" in value or (ip.version == 4 and str(ip) != value) else ip


def _name(value: str) -> str:
    """The name the certificate is checked for: a host name in lower case, or an IP address without brackets."""
    ip = _ip(value)
    if ip is not None:
        return ip.compressed
    lowered = value.lower()
    labels = lowered.split(".")
    if (not value.isascii() or len(lowered) > 253 or labels[-1].isdigit()
            or not all(LABEL.fullmatch(label) for label in labels)):
        raise Refused("the target is not a host name or an IP address")
    return lowered


def tls_context() -> ssl.SSLContext:
    """The one TLS context of a call: BUNDLE alone as its trust list, never the machine's store, TLS 1.2 at least,
    HTTP/1.1 as the one protocol it offers, and the certificate and its name both checked, the name by the
    certificate's list of names alone and never by its subject. Raises OSError when BUNDLE cannot be read."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    context.set_alpn_protocols(["http/1.1"])
    context.hostname_checks_common_name = False
    context.options |= ssl.OP_NO_RENEGOTIATION
    return context


def _reset(sock: socket.socket) -> None:
    """Close `sock` so its peer reads a reset, never an end."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    sock.close()


class Pipe:
    """One call's pipe: a listener on 127.0.0.1, one connection at a time, each to one address."""

    def __init__(self, address: str, port: int, name: str, scheme: str = "https", wait: float = 0.0) -> None:
        ip = _ip(address)
        if ip is None:
            raise Refused("the address is not an IP address")
        if type(port) is not int or not 1 <= port <= 65535:
            raise Refused("the port is not a whole number from 1 to 65535")
        self._to = (ip.compressed, port)
        self._family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
        self._name = _name(name)
        if scheme not in ("http", "https"):
            raise Refused("the scheme is not http or https")
        self._context = tls_context() if scheme == "https" else None
        self._before_dial = wait
        self.fault: str | None = None
        self.faulted = threading.Event()
        self.counts = dict.fromkeys(COUNTS, 0)
        self._asked = bytearray()
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._wake, self._woken = socket.socketpair()

    def start(self) -> int:
        """Listen on 127.0.0.1, and the port the tool connects to."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.setblocking(False)
        self._listener = listener
        self._thread = threading.Thread(target=self._serve, args=(listener,), daemon=True)
        self._thread.start()
        return int(listener.getsockname()[1])

    def stop(self) -> None:
        """End the pipe and any connection it has open."""
        if self._thread is not None:
            self._wake.send(b"x")
            self._thread.join()
            self._thread = None
        self._wake.close()
        self._woken.close()

    def _serve(self, listener: socket.socket) -> None:
        # However this ends, the listener closes, so the tool's next connection is refused at once and never waits.
        try:
            while True:
                self._wait(None, 0)
                try:
                    tool, _ = listener.accept()
                except OSError:
                    continue
                self._one(tool)
        except _Stopped:
            pass
        except _Fault as fault:
            self._end(str(fault))
        except Exception:
            self._end(PIPE_FAILED)
        finally:
            listener.close()

    def _end(self, word: str) -> None:
        self.fault = word
        self.faulted.set()

    def _one(self, tool: socket.socket) -> None:
        """Carry one connection of the tool's from its start to its end."""
        self.counts["connections"] += 1
        self._asked.clear()
        target: socket.socket | None = None
        quiet = False
        try:
            tool.setblocking(False)
            tool.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            target = socket.socket(self._family, socket.SOCK_STREAM)
            target.setblocking(False)
            target.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                self._pause(tool)
                self._dial(tool, target)
                if self._context is not None:
                    try:
                        target = tls = self._context.wrap_socket(target, server_hostname=self._name,
                                                                 do_handshake_on_connect=False, suppress_ragged_eofs=False)
                    except OSError:
                        raise _Failed("tls_failed") from None
                    self._shake(tool, tls)
                # The last look before a byte goes out: a tool that has left sends nothing.
                self._hear(tool)
            except _Left:
                # Before a request could go out. A tool that leaves later has sent one and waited, and is counted nowhere.
                self.counts["left"] += 1
                return
            self.counts["opened"] += 1
            quiet = self._copy(tool, target)
        except _Left:
            pass
        except _Failed as failed:
            self.counts[str(failed)] += 1
        finally:
            if target is not None:
                target.close()
            if quiet:
                tool.close()
            else:
                _reset(tool)

    def _pause(self, tool: socket.socket) -> None:
        """The wait before a dial, the same for every connection. A tool that leaves in it is _Left, and nothing is dialled."""
        until = time.monotonic() + self._before_dial
        while (left := until - time.monotonic()) > 0:
            self._wait(tool, select.POLLIN if len(self._asked) < HELD else 0, most=int(left * 1000) + 1)

    def _dial(self, tool: socket.socket, target: socket.socket) -> None:
        """Connect `target` to the approved address, or _Failed."""
        if target.connect_ex(self._to) not in (0, errno.EINPROGRESS):
            raise _Failed("refused")
        while not self._wait(tool, select.POLLIN, target, select.POLLOUT):
            pass
        if target.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
            raise _Failed("refused")

    def _shake(self, tool: socket.socket, tls: ssl.SSLSocket) -> None:
        """The handshake and the certificate's check: _Fault when the check fails, _Failed for any other failure."""
        while True:
            try:
                tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                want = select.POLLIN
            except ssl.SSLWantWriteError:
                want = select.POLLOUT
            except ssl.SSLCertVerificationError as exc:
                raise _Fault(CERT_FAULTS.get(exc.verify_code, "cert_other")) from None
            except OSError:
                raise _Failed("tls_failed") from None
            self._wait(tool, select.POLLIN, tls, want)

    def _copy(self, tool: socket.socket, tls: socket.socket) -> bool:
        """Copy bytes both ways until one side ends: True when the target closed, False when it reset, _Left when the
        tool did either. What the target sent before its end has reached the tool by then."""
        asked, answered = self._asked, bytearray()
        ended: bool | None = None
        deaf = False
        while True:
            moved, want = False, 0
            if ended is None and len(answered) < HELD:
                try:
                    chunk = tls.recv(CHUNK)
                    answered += chunk
                    moved = True
                    if not chunk:
                        ended = True
                except (ssl.SSLWantReadError, BlockingIOError):
                    want |= select.POLLIN
                except ssl.SSLWantWriteError:
                    want |= select.POLLOUT
                except ssl.SSLEOFError as exc:
                    # Python gives this one error for a close with no TLS close message and for a reset. OpenSSL names
                    # a reason for the first alone, so whatever has none is a reset.
                    ended, moved = exc.reason == "UNEXPECTED_EOF_WHILE_READING", True
                    self.counts["cut"] += ended
                except OSError:
                    ended, moved = False, True
            if answered:
                try:
                    del answered[:tool.send(answered)]
                    moved = True
                except BlockingIOError:
                    pass
                except OSError:
                    raise _Left from None
            if ended is not None and not answered:
                return ended
            if asked and ended is None and not deaf:
                try:
                    del asked[:tls.send(bytes(asked[:RECORD]))]
                    moved = True
                except ssl.SSLWantReadError:
                    want |= select.POLLIN
                except (ssl.SSLWantWriteError, BlockingIOError):
                    want |= select.POLLOUT
                except OSError:
                    # The target takes no more, but what it said before that may still be read.
                    deaf = True
            if deaf or ended is not None:
                asked.clear()
            events = (select.POLLIN if len(asked) < HELD else 0) | (select.POLLOUT if answered else 0)
            self._wait(tool, events, tls, want, 0 if moved else None)

    def _wait(self, tool: socket.socket | None, events: int, target: socket.socket | None = None, want: int = 0,
              most: int | None = None) -> bool:
        """Wait until something can be done, `most` milliseconds at most, and whether `target` is what is ready. What
        the tool wrote is read here, and a second connection is turned away here, so both are seen in every state."""
        assert self._listener is not None
        poll = select.poll()
        poll.register(self._woken, select.POLLIN)
        poll.register(self._listener, select.POLLIN)
        if tool is not None:
            poll.register(tool, events)
        if target is not None and want:
            poll.register(target, want)
        ready = dict(poll.poll(most))
        if self._woken.fileno() in ready:
            raise _Stopped
        if tool is None:
            return False
        found = ready.get(tool.fileno(), 0)
        if found & (select.POLLIN | GONE):
            self._hear(tool)
            if found & GONE:
                raise _Left
        if self._listener.fileno() in ready:
            # The tool may have left and come back between the two looks: its end came before its new connection.
            self._hear(tool)
            self._turn_away()
        return target is not None and target.fileno() in ready

    def _hear(self, tool: socket.socket) -> None:
        """Read what the tool wrote, up to HELD bytes, or _Left when it closed its connection."""
        while len(self._asked) < HELD:
            try:
                chunk = tool.recv(CHUNK)
            except BlockingIOError:
                return
            except OSError:
                raise _Left from None
            if not chunk:
                raise _Left
            self._asked += chunk

    def _turn_away(self) -> None:
        assert self._listener is not None
        try:
            second, _ = self._listener.accept()
        except OSError:
            return
        self.counts["second"] += 1
        _reset(second)
