#!/usr/local/bin/python -I
"""Knight's dnsx wrapper, the entrypoint of the dnsx image.

Knight's profile (profiles/osint/dnsx.yaml) hands this script four flags, each exactly once and each as two arguments, in any
order:

    --name      the host name to look up
    --resolver  the word for the resolver in its catalog row: cloudflare or google
    --proxy     the call's egress proxy on the loopback address
    --trust     the file that holds the call's own certificate authority, the only one this script trusts

Each value is checked before anything runs, and any other argument ends the run with one fixed line on standard error that
quotes no value.

dnsx asks a resolver by UDP and TCP, and the call's one way out speaks https. So this script listens on the loopback address and
gives dnsx that as its only resolver. It knows four questions, the two kinds about the name and about one made up below it,
writes each as src/knight/dnsnames.py does, and asks it through the proxy once; dnsx asking again gets the same answer. Any other
question is answered "refused" here, and the proxy would not let it out either. Nothing here is trusted by Knight, which reads
the answers from the proxy's own log.

Standard output gets one line: the name, whether dnsx printed a line for it, and the addresses in that line. dnsx prints
nothing for a name that is not there and nothing for one whose answer was lost, and ends with 0 on both.
"""

import base64
import hashlib
import http.client
import json
import os
import re
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

BINARY = "/opt/knight/bin/dnsx"
FLAGS = ("--name", "--resolver", "--proxy", "--trust")
NAME = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
PROXY = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{3,4})")
TRUST = re.compile(r"/[a-z0-9./_-]{1,200}")
RESOLVERS = {"cloudflare": "cloudflare-dns.com", "google": "dns.google"}
KINDS = {"a": 1, "aaaa": 28}
ANSWER_MAX = 65535
UDP_MAX = 4096  # what dnsx says it takes in one packet
OUTPUT_MAX = 1 << 20
REFUSED, FAILED = 5, 2
BAD_ARGUMENTS, NOT_RUN = 2, 3


class Refused(Exception):
    """A fixed line about an argument or the program, with no value in it."""


def parse(argv: list[str]) -> dict[str, str]:
    if len(argv) != 2 * len(FLAGS) or sorted(argv[0::2]) != sorted(FLAGS):
        raise Refused("each of --name, --resolver, --proxy and --trust is given once, with its value after it")
    given = dict(zip(argv[0::2], argv[1::2], strict=True))
    if NAME.fullmatch(given["--name"]) is None or len(below(given["--name"])) > 253:
        raise Refused("--name is no plain host name")
    if given["--resolver"] not in RESOLVERS:
        raise Refused("--resolver is neither cloudflare nor google")
    port = PROXY.fullmatch(given["--proxy"])
    if port is None or TRUST.fullmatch(given["--trust"]) is None:
        raise Refused("--proxy is no port of the loopback address, or --trust no plain path")
    return {"name": given["--name"], "host": RESOLVERS[given["--resolver"]], "port": port.group(1), "trust": given["--trust"]}


def below(name: str) -> str:
    return f"knight-{hashlib.sha256(name.encode('ascii')).hexdigest()[:16]}.{name}"


def asked(name: str, kind: str) -> bytes:
    """The name, the kind and the class of one question, as they stand in a DNS message."""
    return b"".join(bytes([len(label)]) + label for label in name.encode("ascii").split(b".")) + b"\0" + struct.pack("!HH", KINDS[kind], 1)


def path(question: bytes) -> str:
    wire = struct.pack("!6H", 0, 0x0100, 1, 0, 0, 1) + question + b"\0" + struct.pack("!HHIH", 41, 4096, 0, 8) + struct.pack("!HHHBB", 8, 4, 1, 0, 0)
    return "/dns-query?dns=" + base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")


def question_of(packet: bytes) -> bytes | None:
    """The one question of a packet, its name in lower case, or None for a packet that holds no plain one."""
    if len(packet) < 17 or packet[2] & 0xF8 or packet[4:6] != b"\0\1":
        return None
    at = 12
    while at < len(packet) and packet[at]:
        if packet[at] > 63:
            return None
        at += 1 + packet[at]
    end = at + 5
    return packet[12:end].lower() if len(packet) >= end else None


class Mouth:
    """Answers the call's four questions, each asked through the proxy once, one at a time."""

    def __init__(self, call: dict[str, str]) -> None:
        self.call = call
        self.known = {asked(name, kind) for name in (call["name"], below(call["name"])) for kind in KINDS}
        self.answers: dict[bytes, bytes | None] = {}
        self.lock = threading.Lock()
        self.context = ssl.create_default_context(cafile=call["trust"])

    def fetch(self, question: bytes) -> bytes | None:
        conn = http.client.HTTPSConnection("127.0.0.1", int(self.call["port"]), timeout=90, context=self.context)
        conn.set_tunnel(self.call["host"], 443)
        try:
            conn.request("GET", path(question))
            reply = conn.getresponse()
            body = reply.read(ANSWER_MAX + 1)
        except (OSError, http.client.HTTPException):
            return None
        finally:
            conn.close()
        return body if reply.status == 200 and 12 <= len(body) <= ANSWER_MAX else None

    def answer(self, packet: bytes) -> bytes | None:
        question = question_of(packet)
        if question is None:
            return None
        if question not in self.known:
            return self.failure(packet, question, REFUSED)
        with self.lock:
            if question not in self.answers:
                self.answers[question] = self.fetch(question)
        found = self.answers[question]
        return self.failure(packet, question, FAILED) if found is None else packet[:2] + found[2:]

    @staticmethod
    def failure(packet: bytes, question: bytes, code: int, cut: bool = False) -> bytes:
        return packet[:2] + struct.pack("!5H", 0x8180 | (0x0200 if cut else 0) | code, 1, 0, 0, 0) + question


class Packets(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        packet, sock = self.request
        reply = self.server.mouth.answer(packet)
        if reply is not None and len(reply) > UDP_MAX:
            # Too long for a packet: the program asks the same again over TCP.
            reply = Mouth.failure(packet, question_of(packet), 0, cut=True)
        if reply is not None:
            sock.sendto(reply, self.client_address)


class Streams(socketserver.StreamRequestHandler):
    timeout = 90

    def handle(self) -> None:
        try:
            while len(size := self.rfile.read(2)) == 2:
                reply = self.server.mouth.answer(self.rfile.read(int.from_bytes(size, "big")))
                if reply is None:
                    return
                self.wfile.write(len(reply).to_bytes(2, "big") + reply)
        except OSError:
            return


class Udp(socketserver.ThreadingUDPServer):
    daemon_threads = True
    max_packet_size = ANSWER_MAX


class Tcp(socketserver.ThreadingTCPServer):
    daemon_threads = True


def listen(mouth: Mouth) -> tuple[Udp, Tcp]:
    """One port of the loopback address for both, since dnsx asks again over TCP at the port it asked by UDP."""
    for _ in range(20):
        udp = Udp(("127.0.0.1", 0), Packets)
        try:
            tcp = Tcp(udp.server_address, Streams)
        except OSError:
            udp.server_close()
            continue
        udp.mouth = tcp.mouth = mouth
        return udp, tcp
    raise Refused("no port of the loopback address is free")


def run(call: dict[str, str]) -> bytes:
    try:
        udp, tcp = listen(Mouth(call))
    except (OSError, ssl.SSLError):
        raise Refused("the trust file or the loopback address cannot be used") from None
    for server in (udp, tcp):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="dnsx-", dir=os.environ.get("TMPDIR", "/tmp")) as home, open(os.path.join(home, "said"), "w+b") as said:
        # -duc and -auth=false: no look for a newer dnsx and none for an account. The proxy would let neither out.
        flags = ["-l", f"{call['name']},{below(call['name'])}", "-a", "-aaaa", "-r", f"udp:127.0.0.1:{udp.server_address[1]}", "-json", "-or", "-silent", "-nc", "-duc", "-auth=false",
                 "-retry", "2", "-t", "2", "-timeout", "75s"]
        try:
            code = subprocess.run([BINARY, *flags], cwd=home, env={"HOME": home}, stdin=subprocess.DEVNULL, stdout=said, stderr=subprocess.DEVNULL, check=False).returncode
        except OSError:
            raise Refused("the program could not be started") from None
        if code:
            raise Refused("the program ended with an error")
        said.seek(0)
        text = said.read(OUTPUT_MAX + 1)
    if len(text) > OUTPUT_MAX:
        raise Refused("the program wrote more than one result can be")
    return text


def result(text: bytes, name: str) -> dict[str, object]:
    """What the program's one line for the name says: its addresses, and nothing else of it."""
    found = []
    for line in text.splitlines():
        try:
            doc = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(doc, dict) and doc.get("host") == name:
            found.append(doc)
    lists = {kind: found[0].get(kind) or [] for kind in KINDS} if len(found) == 1 else {}
    if not lists or not all(isinstance(held, list) and all(isinstance(a, str) and len(a) <= 45 for a in held) for held in lists.values()):
        return {"name": name, "result": False}
    return {"name": name, "result": True, **lists}


def main(argv: list[str]) -> int:
    try:
        call = parse(argv)
    except Refused as exc:
        print(f"resolve: {exc}", file=sys.stderr)
        return BAD_ARGUMENTS
    try:
        text = run(call)
    except Refused as exc:
        print(f"resolve: {exc}", file=sys.stderr)
        return NOT_RUN
    print(json.dumps(result(text, call["name"]), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
