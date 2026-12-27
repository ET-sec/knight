#!/usr/local/bin/python
"""Knight's OSINT fetcher, run inside the hardened osint image (decision 0018).

One run asks one outside source a fixed set of questions about one subject:

- crtsh: names from certificate transparency logs for a domain, from crt.sh's
  JSON output
- rdap: registration data for a domain or an address range, from the
  registry the harness chose from the bundled IANA bootstrap files
- doh: a domain's mail records (MX, SPF, DMARC, the MTA-STS TXT record and
  the DKIM selectors the scope lists) through one DNS over HTTPS resolver
- censys: one address's host record from the Censys Platform API, asked
  through the call's credential broker
- shodan: one IPv4 address's host record from the Shodan API, asked through
  the call's credential broker, which adds the key as the `key` query
  parameter

For crtsh, rdap and doh it connects only to --address, the address the gate
approved for the endpoint, and checks the endpoint's certificate against the
endpoint's name; the egress guard drops traffic to any other address anyway.
For censys and shodan it takes no address and no URL: it asks the call's broker at
--broker, which must be http://127.0.0.1:9480, in plain HTTP on loopback, and
the broker adds the key and asks the source over TLS. It follows no redirect
and sends no cookie, no API key and no User-Agent. Questions are
spaced --interval seconds apart, and after a 403 or 429 answer it asks
nothing more. A watchdog cuts each question off at its deadline however
slowly the source drips bytes, and the whole run stops asking once its time
budget is spent, well before the harness's container timeout, so every
answer that arrived is written out.

Output is JSON Lines on stdout, one line per question: what was asked, when,
the HTTP status, the bytes sent and received, and the reply body in base64.
The harness hashes, parses and redacts the body; nothing here reads it.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import sys
import threading
import time
from datetime import UTC, datetime
from urllib.parse import quote, urlsplit

MAX_BODY = 16 * 1024 * 1024  # bytes read from one reply; a larger reply is cut off and reported
DEADLINE_SECONDS = 60  # one question, however slowly the source answers
RUN_SECONDS = 240  # every question together; the profiles give the container 300
SOCKET_SECONDS = 30  # one socket operation
STOP = (403, 429)
DNS_TYPES = {"MX": 15, "TXT": 16}
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
SELECTOR = re.compile(r"[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?")
# The call's credential broker, in the guard's network namespace the fetcher shares (knight.broker.URL): the one
# --broker value taken, written exactly so, and the only address a brokered source's question goes to.
BROKER = "http://127.0.0.1:9480"
BROKER_ADDRESS, BROKER_PORT = "127.0.0.1", 9480
# The host path and the media type the censys profile's broker map names; the broker forwards that path alone.
CENSYS_PATH = "/v3/global/asset/host/"
CENSYS_ACCEPT = "application/vnd.censys.api.v3.host.v1+json"
# Shodan's host lookup with minify=true, which returns the ports and general host information without banners, and
# history left off. The shodan profile's broker map lists that path, query included, and the broker appends the key.
SHODAN_PATH = "/shodan/host/"
SHODAN_QUERY = "?minify=true"
SHODAN_ACCEPT = "application/json"
BROKERED = ("censys", "shodan")
IPV4_ONLY = ("shodan",)  # Shodan's host lookup takes an IPv4 address


class Loopback(http.client.HTTPConnection):
    """A plain HTTP connection to the call's broker on loopback, which adds the key and asks the source over TLS."""

    def __init__(self, deadline: float | None = None) -> None:
        super().__init__(BROKER_ADDRESS, BROKER_PORT, timeout=SOCKET_SECONDS)
        self._deadline = deadline
        # Kept as Pinned keeps its raw socket, so the watchdog ends a slow connection the same way.
        self.raw: socket.socket | None = None

    def connect(self) -> None:
        wait = SOCKET_SECONDS if self._deadline is None else max(0.01, min(SOCKET_SECONDS, self._deadline - time.monotonic()))
        self.raw = socket.create_connection((BROKER_ADDRESS, BROKER_PORT), wait)
        self.sock = self.raw


class Pinned(http.client.HTTPSConnection):
    """An HTTPS connection to one fixed address that checks the certificate against the endpoint's name."""

    def __init__(self, host: str, address: str, context: ssl.SSLContext, deadline: float | None = None) -> None:
        super().__init__(host, 443, timeout=SOCKET_SECONDS, context=context)
        self._address = address
        self._deadline = deadline
        # The raw TCP socket, kept from the moment it exists, so the watchdog can end a slow handshake too.
        self.raw: socket.socket | None = None

    def connect(self) -> None:
        wait = SOCKET_SECONDS if self._deadline is None else max(0.01, min(SOCKET_SECONDS, self._deadline - time.monotonic()))
        self.raw = socket.create_connection((self._address, 443), wait)
        self.sock = self._context.wrap_socket(self.raw, server_hostname=self.host)


def wire(name: str, qtype: str) -> bytes:
    """A DNS query in wire format (RFC 1035): id 0 as RFC 8484 asks, recursion desired, one question."""
    header = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return header + labels + b"\0" + struct.pack("!HH", DNS_TYPES[qtype], 1)


def questions(source: str, base: str, kind: str, subject: str, selectors: list[str]) -> list[dict]:
    if source == "crtsh":
        return [{"question": f"certificates for %.{subject}", "method": "GET", "path": f"{base}?q={quote('%.' + subject, safe='')}&output=json", "accept": "application/json"}]
    if source == "rdap":
        what = "domain" if kind == "domain" else "ip"
        return [{"question": f"{what} {subject}", "method": "GET", "path": f"{base}{what}/{subject}", "accept": "application/rdap+json"}]
    if source == "censys":
        return [{"question": f"host {subject}", "method": "GET", "path": f"{CENSYS_PATH}{subject}", "accept": CENSYS_ACCEPT}]
    if source == "shodan":
        return [{"question": f"host {subject}", "method": "GET", "path": f"{SHODAN_PATH}{subject}{SHODAN_QUERY}", "accept": SHODAN_ACCEPT}]
    asked = [("MX", subject), ("TXT", subject), ("TXT", f"_dmarc.{subject}"), ("TXT", f"_mta-sts.{subject}")]
    asked += [("TXT", f"{s}._domainkey.{subject}") for s in selectors]
    return [
        {"question": f"{qtype} {name}", "method": "POST", "path": base, "accept": "application/dns-message", "body": wire(name, qtype)}
        for qtype, name in asked
    ]


def ask(host: str, address: str | None, q: dict, context: ssl.SSLContext, until: float | None = None) -> dict:
    """Ask one question. Whatever arrived before the deadline is kept: the status line and the bytes read so far.

    With no address the question goes to the call's broker on loopback (Loopback), and `host` is the broker's own.
    """
    body = q.get("body")
    headers = {"Accept": q["accept"], "Connection": "close"}
    if body is not None:
        headers["Content-Type"] = "application/dns-message"
        headers["Content-Length"] = str(len(body))
    sent = f"{q['method']} {q['path']} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    out = {"question": q["question"], "method": q["method"], "path": q["path"], "started": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "request_bytes": len(sent.encode()) + len(body or b""), "status": None}
    deadline = time.monotonic() + DEADLINE_SECONDS
    # Which bound ends this question, so a cut-off names its real cause.
    why = f"the reply took longer than the {DEADLINE_SECONDS} second deadline for one question and was cut off"
    if until is not None and until < deadline:
        deadline = until
        why = f"the run's {RUN_SECONDS} second budget ran out during this question, which was cut off"
    conn: http.client.HTTPConnection = Loopback(deadline) if address is None else Pinned(host, address, context, deadline)
    cut = threading.Event()

    def watchdog() -> None:
        # A reply that drips one byte at a time never trips the socket timeout; this ends it at the deadline,
        # during the connection and the handshake too, through the raw socket.
        cut.set()
        for sock in (getattr(conn, "raw", None), conn.sock):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    timer = threading.Timer(max(0.0, deadline - time.monotonic()), watchdog)
    timer.daemon = True
    timer.start()
    data = bytearray()
    try:
        conn.connect()
        if cut.is_set():
            # The deadline passed while connecting: nothing is sent.
            raise TimeoutError("cut off before the request was sent")
        conn.request(q["method"], q["path"], body=body, headers=headers)
        resp = conn.getresponse()
        out.update(status=resp.status, location=resp.getheader("Location"), content_type=resp.getheader("Content-Type"))
        while chunk := resp.read1(65536):
            data += chunk
            if len(data) > MAX_BODY:
                out["error"] = f"the reply passed {MAX_BODY} bytes and was cut off"
                break
            if time.monotonic() > deadline:
                break
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
        if not cut.is_set():
            out["error"] = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        timer.cancel()
        conn.close()
    if (cut.is_set() or time.monotonic() > deadline) and "error" not in out:
        out["error"] = why
    data = bytes(data[:MAX_BODY])
    out.update(response_bytes=len(data), body_b64=base64.b64encode(data).decode("ascii"))
    return out


def arguments(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="fetch.py")
    ap.add_argument("--source", required=True, choices=("crtsh", "rdap", "doh", *BROKERED))
    # A brokered source takes --broker and none of --address, --url and --dkim-selectors; every other source takes
    # those three and no --broker.
    ap.add_argument("--broker")
    ap.add_argument("--address")
    ap.add_argument("--url")
    ap.add_argument("--kind", required=True, choices=("domain", "ip_range"))
    ap.add_argument("--subject", required=True)
    ap.add_argument("--interval", required=True, type=float)
    ap.add_argument("--dkim-selectors", help="selectors separated by commas, or . for none")
    a = ap.parse_args(argv)
    direct = [f"--{name.replace('_', '-')}" for name in ("address", "url", "dkim_selectors") if getattr(a, name) is not None]
    if a.source in BROKERED:
        return _brokered(ap, a, direct)
    if len(direct) < 3:
        ap.error(f"{a.source} needs --address, --url and --dkim-selectors")
    if a.broker is not None:
        ap.error(f"{a.source} takes no --broker; only {', '.join(BROKERED)} asks through one")
    ipaddress.ip_address(a.address)
    url = urlsplit(a.url)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.port not in (None, 443) or url.query or url.fragment:
        ap.error("--url must be an https address with no port, user, query or fragment")
    if a.kind == "domain" and not NAME.fullmatch(a.subject):
        ap.error("--subject must be a lower-case domain name")
    if a.kind == "ip_range":
        ipaddress.ip_network(a.subject, strict=True)
    if a.source in ("crtsh", "doh") and a.kind != "domain":
        ap.error(f"{a.source} takes a domain")
    a.selectors = [] if a.dkim_selectors == "." else a.dkim_selectors.split(",")
    if not all(SELECTOR.fullmatch(s) for s in a.selectors) or len(a.selectors) > 16:
        ap.error("--dkim-selectors must be up to 16 DNS labels separated by commas, or .")
    if not 0 <= a.interval <= 120:
        ap.error("--interval must be from 0 to 120 seconds")
    a.host, a.base = url.hostname, url.path or "/"
    return a


def _brokered(ap: argparse.ArgumentParser, a: argparse.Namespace, direct: list[str]) -> argparse.Namespace:
    """A source asked through the call's broker: the one broker address, and one address as the subject, written bare."""
    if a.broker != BROKER:
        ap.error(f"--broker must be {BROKER}, the call's broker on loopback")
    if direct:
        ap.error(f"{a.source} asks only through its broker and takes no {', '.join(direct)}")
    if a.kind != "ip_range":
        ap.error(f"{a.source} takes one address")
    try:
        one = ipaddress.ip_address(a.subject)
    except ValueError:
        ap.error(f"{a.source} takes one address as --subject, written with no prefix length")
    if str(one) != a.subject:
        ap.error("--subject must be the address in its canonical form")
    if a.source in IPV4_ONLY and one.version != 4:
        ap.error(f"{a.source} takes one IPv4 address")
    if not 0 <= a.interval <= 120:
        ap.error("--interval must be from 0 to 120 seconds")
    a.selectors, a.host, a.base = [], f"{BROKER_ADDRESS}:{BROKER_PORT}", "/"
    return a


def main(argv: list[str]) -> int:
    a = arguments(argv)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    stopped = None
    until = time.monotonic() + RUN_SECONDS
    for n, q in enumerate(questions(a.source, a.base, a.kind, a.subject, a.selectors)):
        if stopped is not None:
            print(json.dumps({"question": q["question"], "skipped": f"the source answered HTTP {stopped}, so nothing more is asked"}), flush=True)
            continue
        if n:
            time.sleep(a.interval)
        if time.monotonic() >= until:
            print(json.dumps({"question": q["question"], "skipped": f"the run's {RUN_SECONDS} second budget is spent"}), flush=True)
            continue
        line = ask(a.host, a.address, q, context, until)
        print(json.dumps(line), flush=True)
        if line.get("status") in STOP:
            stopped = line["status"]
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
