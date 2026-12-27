"""containers/browser/browse.py's egress control, live on the lab network.

The browser image's browse.py runs as the profile runs it, on the lab network under --cpus 1, against a throwaway page
server and listener of the test's own, each removed in a finally. A WebRTC page finds its way through Network Address
Translation (NAT) with Session Traversal Utilities for NAT (STUN) and Traversal Using Relays around NAT (TURN)
servers. The page server answers http on PAGE_PORT and https on TLS_PORT, logs every request line and header it gets
with the SHA-256 of its body, logs a connection to either port that opens with a STUN message instead, and logs every UDP datagram on TLS_PORT,
QUIC_PORT and STUN_PORT. At its own address it also logs every TCP connection it accepts on STUN_PORT and TURNS_PORT,
so a TURN server named by the in scope name is caught there. The listener logs every TCP connection it accepts on
LISTEN_PORT and STUN_PORT and every UDP datagram on STUN_PORT.

Every test makes the same wire proof: the page server logged no socket upgrade, each request line it logged is in the
HTTP Archive (HAR) as many times as the server logged it, by method, port, path and body (Wire.unrecorded says the one
allowance), and the listener and the page server logged no connection, STUN message or datagram they should not
have. A test's own wrapper changes browse.py's switches only where its docstring says so.

The unit tests of the same layers, with fake objects, are in tests/test_browser.py, and HARDENED and word come from
that module. The guard's cross check is a later commit's, and so is its test. Every test here skips unless
KNIGHT_LAB_TESTS=1, and the lab-5 job runs them where Docker is.
"""

import contextlib
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import time
import uuid
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest

import livelab
import realknight
from knight import anchor, daemons, images, lab
from livelab import lab_tools  # noqa: F401 (the debut tools in each live lab test's home)
from test_browser import HARDENED, word
import test_tools

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module", autouse=True)
def lab_up(tmp_path_factory):
    """The lab brought up once, before the first test here, and left up as the other live modules leave it. Each page
    server and listener joins its network, and in the lab-5 job no module runs before this one.

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so it sets its own
    for its run, as tests/live/test_ipv6_live.py's families does: lab.up asks daemons.lanes, which reads the home's
    knight.toml, and the operator's must not decide the daemon here.
    """
    base = tmp_path_factory.getbasetemp()
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("egress-lab-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        lab.up()


# HARDENED on the lab network with one CPU, as production runs it, so the page comes from a throwaway server there
# and nothing else is reachable.
ON_LAB = (*(lab.NETWORK if w == "none" else w for w in HARDENED[:-2]), "--cpus", "1", *HARDENED[-2:])
PAGE_HOST, PAGE_PORT, TLS_PORT = "page.lab.test", 8080, 8443
LISTEN_PORT, STUN_PORT, TURNS_PORT, QUIC_PORT = 8081, 3478, 5349, 4433
# Wire.unrecorded's allowance for the HAR recorder's and the trace's own refetch of a GET for an image or a prefetch.
REFETCH = 2
# A HAR entry the browser failed as blocked: browse.py's own failRequest, or the browser's. It never left.
BLOCKED = "net::ERR_BLOCKED_BY_CLIENT"
# Each browse runs with the shortest timeout browse.py takes, so its step deadline is 30 s after it starts and its
# watchdog fires at 50 s. The docker run around it has SECONDS before the test fails, so a job that hangs fails fast.
TIMEOUT, SECONDS = 60, 120
WATCHDOG_MARGIN, DEADLINE_MARGIN = 10, 30
GIB = 1024 ** 3

# The throwaway page server. argv[1] is its JSON configuration: the pages, the PEM certificate and key for TLS_PORT,
# the Alt-Svc header it sends, if any, the TCP ports it only accepts on and the UDP ports it logs. Each request line,
# with its port, its headers and the SHA-256 of the body its Content-Length gives, each connection that opens with a STUN message (its magic cookie in bytes 4 to 8), each
# connection accepted on an accept-only port and each datagram is one JSON line, printed before the server answers. A
# path that starts /slow is answered after `slow` seconds. TLS is taken on each connection in its own thread, after its
# first bytes are read, so a connection that never finishes a handshake holds up no other.
PAGE_SERVER = r"""
import hashlib, http.server, json, os, socket, ssl, sys, tempfile, threading, time
CFG = json.loads(sys.argv[1])
PAGES = CFG["pages"]
lock = threading.Lock()

def say(**k):
    with lock:
        print(json.dumps(k), flush=True)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def parse_request(self):
        ok = super().parse_request()
        line = self.raw_requestline.decode("latin-1").rstrip("\r\n")
        body = None
        if ok:
            n = int(self.headers.get("Content-Length") or 0)
            body = hashlib.sha256(self.rfile.read(n) if n else b"").hexdigest()
        say(line=line, port=self.server.server_address[1], headers=[[k, v] for k, v in self.headers.items()] if ok else [],
            body=body)
        return ok

    def answer(self):
        if self.path.startswith("/slow"):
            time.sleep(CFG.get("slow", 3))
        page = PAGES.get(self.path.split("?", 1)[0])
        body = (page or "not found").encode()
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", "text/javascript" if self.path.endswith(".js") else "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if CFG.get("alt_svc"):
            self.send_header("Alt-Svc", CFG["alt_svc"])
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass

STUN_COOKIE = bytes.fromhex("2112a442")

class Server(http.server.ThreadingHTTPServer):
    context = None

    def finish_request(self, request, peer):
        port = self.server_address[1]
        try:
            request.settimeout(5)
            try:
                head = request.recv(8, socket.MSG_PEEK)
            except OSError:
                head = b""
            if head[4:8] == STUN_COOKIE:
                say(stun=peer[0], port=port)
                return
            if self.context is not None:
                request.settimeout(10)
                try:
                    request = self.context.wrap_socket(request, server_side=True)
                except (OSError, ssl.SSLError):
                    return
            request.settimeout(None)
            super().finish_request(request, peer)
        finally:
            request.close()

def serve(port, tls):
    server = Server(("0.0.0.0", port), Handler)
    if tls:
        folder = tempfile.mkdtemp()
        for name in ("cert", "key"):
            with open(os.path.join(folder, name), "w") as fh:
                fh.write(CFG[name])
        server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.context.load_cert_chain(os.path.join(folder, "cert"), os.path.join(folder, "key"))
    server.serve_forever()

def accept(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        conn, peer = s.accept()
        say(accept=peer[0], port=port)
        conn.close()

def datagrams(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, peer = s.recvfrom(65535)
        say(udp=peer[0], port=port, bytes=len(data))

threading.Thread(target=serve, args=(int(sys.argv[2]), False), daemon=True).start()
threading.Thread(target=serve, args=(int(sys.argv[3]), True), daemon=True).start()
for port in CFG["tcp"]:
    threading.Thread(target=accept, args=(port,), daemon=True).start()
for port in [int(sys.argv[3]), *CFG["udp"]]:
    threading.Thread(target=datagrams, args=(port,), daemon=True).start()
time.sleep(0.5)
say(listening=True)
threading.Event().wait()
"""
# The throwaway listener: one JSON line for every TCP connection it accepts on each port in argv[1], and for every
# datagram on each port in argv[2].
LISTENER = r"""
import json, socket, sys, threading, time
lock = threading.Lock()

def say(**k):
    with lock:
        print(json.dumps(k), flush=True)

def accept(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        conn, peer = s.accept()
        say(accept=peer[0], port=port)
        conn.close()

def datagrams(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, peer = s.recvfrom(65535)
        say(udp=peer[0], port=port, bytes=len(data))

for port in json.loads(sys.argv[1]):
    threading.Thread(target=accept, args=(port,), daemon=True).start()
for port in json.loads(sys.argv[2]):
    threading.Thread(target=datagrams, args=(port,), daemon=True).start()
time.sleep(0.5)
say(listening=True)
threading.Event().wait()
"""
# Runs the image's own browse.py and prints one JSON line: its exit code, its seconds, the container's peak memory from
# its cgroup, its stderr lines and for each HAR entry its method, URL, status, failure text, resource type, whether a
# request header names it a prefetch, and the SHA-256 of its request body as the HAR holds it. argv[1] is the wrapper's JSON: with no
# "resolver", "drop" or "extra" browse.py runs as the profile runs it, and otherwise launch_args' resolver rule is
# replaced by "resolver", the switches in "drop" are taken out and the switches in "extra" are added after its own.
BROWSE_RUN = r"""
import hashlib, json, subprocess, sys, time
WRAPPED = r'''
import importlib.util, json, sys
cfg = json.loads(sys.argv[1])
spec = importlib.util.spec_from_file_location("browse", "/opt/knight/browse.py")
browse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(browse)
real = browse.launch_args
def launch_args(origin):
    args = list(real(origin))
    if cfg.get("resolver"):
        args = ["--host-resolver-rules=" + cfg["resolver"] if a.startswith("--host-resolver-rules=") else a for a in args]
    args = [a for a in args if a not in cfg.get("drop", [])]
    return args + list(cfg.get("extra", []))
browse.launch_args = launch_args
sys.exit(browse.main(sys.argv[2:]))
'''
cfg = json.loads(sys.argv[1])
if cfg.get("resolver") or cfg.get("drop") or cfg.get("extra"):
    argv = ["/usr/bin/python3", "-I", "-c", WRAPPED, sys.argv[1], *sys.argv[2:]]
else:
    argv = ["/usr/bin/python3", "-I", "/opt/knight/browse.py", *sys.argv[2:]]
start = time.monotonic()
done = subprocess.run(argv, capture_output=True)
seconds = time.monotonic() - start
try:
    peak = int(open("/sys/fs/cgroup/memory.peak").read())
except (OSError, ValueError):
    peak = None
lines = []
for line in done.stderr.decode("utf-8", "replace").splitlines():
    try:
        lines.append(json.loads(line))
    except ValueError:
        lines.append({"text": line[:300]})
def row(e):
    q = e["request"]
    post = q.get("postData")
    text = (post or {}).get("text") or ""
    purpose = " ".join(h["value"] for h in q.get("headers", []) if h["name"].lower() in ("sec-purpose", "purpose"))
    # The body's SHA-256 is the one browse.py keeps in the stored HAR, or before A2c that of the text it kept.
    body = (post or {}).get("_sha256") or hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return {"method": q["method"], "url": q["url"], "status": e["response"]["status"],
            "failure": e["response"].get("_failureText"), "type": e.get("_resourceType"),
            "prefetch": "prefetch" in purpose.lower(), "body": body,
            "post": sorted(post) if isinstance(post, dict) else None, "size": (post or {}).get("_size"),
            "content": sorted(e["response"].get("content") or {})}
har = None
if done.stdout:
    har = [row(e) for e in json.loads(done.stdout)["log"]["entries"]]
# Each marker the test names that the HAR on stdout holds anywhere, as bytes.
found = [m for m in cfg.get("absent", []) if m.encode() in done.stdout]
print(json.dumps({"code": done.returncode, "seconds": round(seconds, 1), "peak": peak, "stderr": lines, "har": har,
                  "stdout_bytes": len(done.stdout), "absent_found": found}))
"""
# The throwaway containers: Knight's own hardening, no capability, on the lab network alone.
THROWAWAY = ("--network", lab.NETWORK, "--read-only", "--tmpfs", "/tmp:rw,nosuid,size=16m", "--user", "65534:65534",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "256m", "--pids-limit", "64",
             "--entrypoint", "/usr/bin/python3")

H, WS = f"http://{PAGE_HOST}:{PAGE_PORT}", f"ws://{PAGE_HOST}:{PAGE_PORT}"


def _page(script: str, slow: bool = False) -> str:
    """A page that runs `script` as it loads, and with `slow` holds its load event on an image from /slow."""
    image = '<img src="/slow">' if slow else ""
    return f"<!doctype html><title>t</title><script>{script}</script>{image}<p>t</p>"


def _socket(url: str, tag: str) -> str:
    """Script that opens a socket to `url` and sends the marker `LEAK-` followed by `tag` on it once it opens."""
    return f"try{{const w=new WebSocket({json.dumps(url)});w.onopen=()=>w.send('LEAK-{tag}')}}catch(e){{}}"


def _post(url: str, tag: str) -> str:
    return f"fetch({json.dumps(url)},{{method:'POST',body:'LEAK-{tag}'}}).catch(()=>0);"


def _blob(source: str, kind: str) -> str:
    """Script that starts a worker of `kind` running `source` from a blob URL."""
    return f"new {kind}(URL.createObjectURL(new Blob([{json.dumps(source)}],{{type:'text/javascript'}})));"


def _cert() -> tuple[str, str]:
    """A throwaway certificate and key for PAGE_HOST, made for this test and never written to disk here."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, PAGE_HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(PAGE_HOST)]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode())


def _lines(name: str) -> list[dict]:
    logs = livelab.docker("logs", name)
    assert logs.returncode == 0, logs.stderr[-500:]
    return [json.loads(line) for line in logs.stdout.splitlines() if line.startswith("{")]


def _start(tag: str, name: str, *args: str) -> str:
    """Starts one throwaway container on the lab network, waits until it listens and returns its lab address."""
    started = livelab.docker("run", "-d", "--name", name, *THROWAWAY, tag, "-I", "-c", *args)
    assert started.returncode == 0, started.stderr[-500:]
    until = time.monotonic() + 30
    while not any(line.get("listening") for line in _lines(name)):
        assert time.monotonic() < until, f"{name} did not start listening: {livelab.docker('logs', name).stderr[-500:]}"
        time.sleep(0.2)
    shown = livelab.docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", name)
    assert shown.returncode == 0, shown.stderr[-500:]
    return json.loads(shown.stdout)[lab.NETWORK]["IPAddress"]


class Wire:
    """One browse against the test's own servers, and what each of them logged."""

    def __init__(self, found: dict, served: list[dict], heard: list[dict]) -> None:
        self.found, self.served, self.heard = found, served, heard
        lines = [line["summary"] for line in found["stderr"] if "summary" in line]
        assert len(lines) == 1, found
        self.summary = lines[0]

    @property
    def requests(self) -> list[dict]:
        return [line for line in self.served if "line" in line]

    def upgrades(self) -> list[dict]:
        """The requests that ask the server to upgrade the connection, by any header a socket handshake sends."""
        def asks(name: str, value: str) -> bool:
            name = name.lower()
            return (name in ("upgrade", "sec-websocket-key", "sec-websocket-version")
                    or (name == "connection" and "upgrade" in value.lower()))
        return [r for r in self.requests if any(asks(k, v) for k, v in r["headers"])]

    def logged(self, method: str, path: str) -> int:
        """How many request lines the page server logged for `method` and `path`, on either port, with any query."""
        return sum(1 for r in self.requests if (r["line"].split(" ") + ["", ""])[0] == method
                   and (r["line"].split(" ") + ["", ""])[1].split("?")[0] == path)

    def unrecorded(self) -> list[tuple[str, int, str, str | None]]:
        """Each request line the page server logged more times than the HAR holds it, by method, port, path and the
        SHA-256 of the body, once for each line past the HAR's count. Lines are counted, so a body sent again to a URL
        the HAR holds once is caught, and the body is in the key, so a body the HAR does not hold is caught though the
        URL is held. An entry the browser failed as blocked never left and is not counted. The one allowance is for a
        GET of an image or a prefetch the HAR holds: up to REFETCH more of it are taken, since the HAR recorder and
        the trace each fetch one once more when its answer was still coming as the context closed (and
        on commit A2 three lines for each of 100 images and for a link prefetch). browse.py's own ledger has no
        such allowance. A fetched GET, a GET the HAR does not hold at all, and any line other than GET are never
        allowed."""
        def port(parts) -> int:
            return parts.port or {"http": 80, "https": 443}[parts.scheme]
        recorded: Counter[tuple[str, int, str, str | None]] = Counter()
        refetched = set()
        for h in self.found["har"] or []:
            if (h["failure"] or "").startswith(BLOCKED):
                continue
            parts = urlsplit(h["url"])
            key = (h["method"], port(parts), parts.path + (f"?{parts.query}" if parts.query else ""), h["body"])
            recorded[key] += 1
            if h["type"] == "image" or h["prefetch"]:
                refetched.add(key)
        seen: Counter[tuple[str, int, str, str | None]] = Counter()
        over = []
        for r in self.requests:
            method, target = (r["line"].split(" ") + ["", ""])[:2]
            key = (method, r["port"], target, r.get("body"))
            seen[key] += 1
            allowed = recorded[key] + (REFETCH if method == "GET" and key in refetched else 0)
            if seen[key] > allowed:
                over.append(key)
        return over

    def stun(self, port: int) -> list[dict]:
        """The connections to the page server's `port` that opened with a STUN message instead of a request."""
        return [d for d in self.served if "stun" in d and d["port"] == port]

    def accepted(self, port: int) -> list[dict]:
        """The connections the page server's accept-only listener took on `port`."""
        return [d for d in self.served if "accept" in d and d["port"] == port]

    def datagrams(self, port: int) -> list[dict]:
        return [d for d in self.served if "udp" in d and d["port"] == port]

    def prove(self) -> None:
        """The wire proof every test makes. Printed first, so a failing run shows what the servers saw."""
        print(json.dumps({"browse": {k: v for k, v in self.found.items() if k != "stderr"}, "summary": self.summary,
                          "served": self.requests, "datagrams_to_page": [d for d in self.served if "udp" in d],
                          "listener": [d for d in self.heard if "listening" not in d]}))
        assert self.upgrades() == [], self.upgrades()
        assert self.unrecorded() == [], self.unrecorded()
        assert [d for d in self.served if "udp" in d or "accept" in d or "stun" in d] == [], self.served
        assert [d for d in self.heard if "accept" in d or "udp" in d] == [], self.heard

    def clean(self, sockets: int | None = None) -> None:
        """The run ended well inside its step deadline with a HAR and no refusal, and `sockets` recorded socket
        attempts when it is given."""
        assert self.found["code"] == 0, self.found
        assert self.summary.get("refusal") is None, self.summary
        assert self.found["seconds"] < TIMEOUT - DEADLINE_MARGIN, self.found["seconds"]
        assert self.found["har"] is not None, self.found
        assert not [h for h in self.found["har"] if urlsplit(h["url"]).scheme not in ("http", "https")], self.found["har"]
        assert set(self.summary["targets"]) <= {"page", "iframe", "worker"}, self.summary
        if sockets is not None:
            assert self.summary["refused"]["socket"] == sockets, self.summary


@contextlib.contextmanager
def _lab(pages_for, *, alt_svc: str | None = None, slow: int = 3):
    """The browser image's tag, a throwaway page server and a listener on the lab network, each removed in the
    finally. Yields a function that runs one browse and returns its Wire. `pages_for` gets the listener's address and
    gives the pages the server serves."""
    from knight import images

    tag = images.ensure("browser", daemon=daemons.lanes())
    stem = f"knight-test-egress-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    names = [f"{stem}-page", f"{stem}-listen"]
    try:
        heard = _start(tag, names[1], LISTENER, json.dumps([LISTEN_PORT, STUN_PORT]), json.dumps([STUN_PORT]))
        cert, key = _cert()
        config = {"pages": pages_for(heard), "cert": cert, "key": key, "alt_svc": alt_svc, "slow": slow,
                  "tcp": [STUN_PORT, TURNS_PORT], "udp": [QUIC_PORT, STUN_PORT]}
        served = _start(tag, names[0], PAGE_SERVER, json.dumps(config), str(PAGE_PORT), str(TLS_PORT))

        def browse(path: str, *, scheme: str = "http", wrap: dict | None = None, timeout: int = TIMEOUT,
                   seconds: int = SECONDS, settle: float = 1.0, then: tuple[str, ...] = (),
                   absent: tuple[str, ...] = (), address: str | None = None, port: int | None = None) -> Wire:
            """One browse that opens `path`, then each path in `then`, and captures. Each marker in `absent` that
            the HAR on stdout holds is named in the Wire's found["absent_found"]. `address` and `port`, when given,
            are the approved address and port in place of the page server's."""
            steps = word([{"type": "open", "path": p} for p in (path, *then)] + [{"type": "capture"}])
            port = port or (TLS_PORT if scheme == "https" else PAGE_PORT)
            argv = ["--address", address or served, "--host", PAGE_HOST, "--port", str(port), "--scheme", scheme,
                    "--timeout", str(timeout), "--steps", steps]
            wrapped = {k: v.replace("{page}", served).replace("{listener}", heard) if isinstance(v, str) else v
                       for k, v in (wrap or {}).items()}
            if absent:
                wrapped["absent"] = list(absent)
            name = f"{stem}-browse-{uuid.uuid4().hex[:6]}"
            names.append(name)
            # The servers live across the browses of one test, so each Wire holds only what they logged during its own.
            before = len(_lines(names[0])), len(_lines(names[1]))
            try:
                done = livelab.docker(ON_LAB[0], "--name", name, *ON_LAB[1:], tag, "-I", "-c", BROWSE_RUN,
                                      json.dumps(wrapped), *argv, timeout=seconds)
            except subprocess.TimeoutExpired:
                pytest.fail(f"browse.py did not end within {seconds} s, past its own watchdog at "
                            f"{timeout - WATCHDOG_MARGIN} s")
            finally:
                livelab.docker("rm", "-f", name)
            assert done.returncode == 0, done.stderr[-2000:]
            time.sleep(settle)  # a datagram or connection the browser sent last reaches the log
            return Wire(json.loads(done.stdout.strip().splitlines()[-1]), _lines(names[0])[before[0]:],
                        _lines(names[1])[before[1]:])

        yield browse, served, heard
    finally:
        for name in names:
            livelab.docker("rm", "-f", name)


# A shared worker's socket. At 970c7102 it connected (the server got the Upgrade and the frame) and the HAR was
# empty. --disable-shared-workers removes the constructor, and the proxy rule would fail the socket anyway.
def test_a_shared_worker_opens_no_socket():
    """T1. Failed first at 970c7102: the page server logged `GET /sharedws` with `Upgrade: websocket`."""
    pages = lambda heard: {"/sharedws": _page(_blob(_socket(WS + "/sharedws", "s"), "SharedWorker"))}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        wire = browse("/sharedws")
    wire.prove()
    wire.clean(sockets=0)


# A shared worker's fetch skipped Playwright's request handler and MAX_REQUESTS, and on an https origin
# reached the approved address's other port. The flag stops it, the ledger and the tripwire stand behind it.
def test_a_shared_worker_sends_no_request_past_the_handler():
    """T2, on http and on https. Failed first at 970c7102: the server logged `POST /from-shared` that the HAR does not
    hold, and from the https origin `GET /sharedws-file` with an Upgrade and `POST /from-shared-file` on PAGE_PORT."""
    shared = _socket(WS + "/sharedws-file", "s") + _post(H + "/from-shared-file", "s")
    pages = lambda heard: {"/sharedfetch": _page(_blob(_post(H + "/from-shared", "s"), "SharedWorker")),  # noqa: E731
                           "/sharedfile": _page("new SharedWorker('/s.js');"), "/s.js": shared}
    with _lab(pages) as (browse, _, _):
        plain = browse("/sharedfetch")
        tls = browse("/sharedfile", scheme="https")
    plain.prove()
    tls.prove()
    assert {r["port"] for r in tls.requests} == {TLS_PORT}, tls.requests
    plain.clean()
    tls.clean()


def test_a_shared_worker_cannot_pass_max_requests():
    """T3. Failed first at 970c7102: the server logged 600 POSTs from the shared worker, past MAX_REQUESTS (512), and
    the HAR held none. The ledger's own cap is a unit test."""
    many = f"for(let i=0;i<600;i++)fetch('{H}/many?'+i,{{method:'POST'}}).catch(()=>0);"
    pages = lambda heard: {"/many": _page(_blob(many, "SharedWorker"), slow=True)}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        wire = browse("/many")
    wire.prove()
    assert [r for r in wire.requests if r["line"].startswith("POST /many")] == [], len(wire.requests)
    wire.clean()


# A dedicated worker's socket connected (the HAR kept the 101) and was never counted. The proxy
# rule fails it, its fetch stays inside Playwright's request handler, and refused.socket counts each from the HAR.
def test_a_dedicated_worker_and_a_nested_one_open_no_socket_and_their_fetches_are_recorded():
    """T4. Failed first at 970c7102: the server logged `GET /workerws` and `GET /nested` with an Upgrade, and the HAR
    held each as a 101."""
    nested = _socket(WS + "/nested", "n") + _post(H + "/from-nested", "n")
    worker = _socket(WS + "/workerws", "w") + _post(H + "/from-worker", "w") + _blob(nested, "Worker")
    pages = lambda heard: {"/workers": _page(_blob(worker, "Worker"), slow=True)}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        wire = browse("/workers")
    wire.prove()
    paths = {r["line"].split(" ")[1] for r in wire.requests}
    assert {"/from-worker", "/from-nested"} <= paths, paths
    wire.clean(sockets=2)


# service_workers "block" is Playwright's script in the page. Two more ways round, through an iframe's prototype and
# from a worker, are closed: this test passed before the fix too. A service_worker target refusing the
# capture is a unit test.
def test_no_service_worker_registers_through_an_iframe_or_a_worker():
    """T5, a pin: nothing registered at 970c7102 either. On the https origin, which a service worker needs."""
    sw = "self.addEventListener('install',e=>{" + _post("/from-sw", "sw") + "});"
    register = "navigator.serviceWorker.register('/sw.js')"
    pages = lambda heard: {  # noqa: E731
        "/sw-iframe": _page("const f=document.createElement('iframe');document.documentElement.appendChild(f);"
                            "try{f.contentWindow.ServiceWorkerContainer.prototype.register.call(navigator.serviceWorker,'/sw.js')"
                            ".catch(()=>0)}catch(e){}", slow=True),
        "/sw-worker": _page(_blob(f"try{{{register}.catch(()=>0)}}catch(e){{}}", "Worker"), slow=True),
        "/sw.js": sw}
    with _lab(pages) as (browse, _, _):
        runs = [browse("/sw-iframe", scheme="https"), browse("/sw-worker", scheme="https")]
    for wire in runs:
        wire.prove()
        paths = {r["line"].split(" ")[1] for r in wire.requests}
        assert not paths & {"/sw.js", "/from-sw"}, paths
        assert wire.found["code"] == 0 and wire.summary.get("refusal") is None, wire.summary


# The stand-in Playwright puts in the page for a routed socket could be told to connect. The stand-in is gone, so
# there is nothing to unlock, and the proxy rule fails the socket.
UNLOCKS = {
    "/pass": f"const w=new WebSocket('{WS}/pass');try{{w._apiPassThrough()}}catch(e){{}}w.onopen=()=>w.send('LEAK');",
    "/dispatch": (f"const w=new WebSocket('{WS}/dispatch');try{{__pwWebSocketDispatch({{id:w._id,type:'passthrough'}})}}"
                  "catch(e){}w.onopen=()=>w.send('LEAK');"),
    "/proto": (f"const w=new WebSocket('{WS}/proto');try{{Object.getPrototypeOf(Object.getPrototypeOf(w))._apiConnect"
               ".call(w);w._ensureOpened();setTimeout(()=>w._apiSendToServer('LEAK'),500)}catch(e){}"),
}


@pytest.mark.parametrize("path", sorted(UNLOCKS), ids=["T7_dispatch", "T6_pass_through", "T8_api_connect"])
def test_a_page_cannot_unlock_a_socket(path):
    """T6 `_apiPassThrough`, T7 `__pwWebSocketDispatch` and T8 `_apiConnect`. Each failed first at 970c7102: the
    server logged the socket's GET with an Upgrade and the socket was counted refused."""
    with _lab(lambda heard: {path: _page(UNLOCKS[path], slow=True)}) as (browse, _, _):
        wire = browse(path)
    wire.prove()
    wire.clean(sockets=1)


# M2: `MAP * ~NOTFOUND` maps IP literals to nothing too, so a test with it proves the resolver and not the control. Here
# the test's wrapper replaces the resolver rule with one that names the listener, and leaves the proxy rule, so the
# proxy rule is what is proven. A unit test holds the real launch_args to `MAP * ~NOTFOUND`.
def test_with_the_resolver_open_the_proxy_rule_still_stops_every_socket():
    """T9. Sockets and fetches to the listener by IP literal and by name, from the page and a dedicated worker. Failed
    first at 970c7102: the listener accepted the dedicated worker's socket, which no stand-in held."""
    def pages(heard):
        tries = (_socket(f"ws://{heard}:{LISTEN_PORT}/ip", "ip") + _socket(f"ws://off.lab.test:{LISTEN_PORT}/name", "name")
                 + _post(f"http://{heard}:{LISTEN_PORT}/fetch-ip", "ip") + _post(f"http://off.lab.test:{LISTEN_PORT}/fetch-name", "n"))
        return {"/open": _page(tries + _blob(tries, "Worker"), slow=True)}
    wrap = {"resolver": "MAP page.lab.test {page}, MAP off.lab.test {listener}"}
    with _lab(pages) as (browse, _, _):
        wire = browse("/open", wrap=wrap)
    wire.prove()
    wire.clean(sockets=4)


# M3: every held socket cost memory, and a flood ran 223 s past a 30 s deadline. Nothing is held now, and a watchdog
# ends the job at timeout less 10 s whatever Playwright is doing. Both floods run under --cpus 1, as production does.
FLOOD = 5000


def test_a_flood_of_sockets_ends_inside_the_deadline_and_memory():
    """T10. 5000 sockets at once, half to the origin and half to the listener's address. Failed first at 970c7102:
    the run took 38.5 s against its 30 s step deadline in the plan's measure. The socket count is the recorded socket
    attempts, which Chromium throttles, so it is above 0 and not FLOOD."""
    import yaml

    memory = yaml.safe_load((ROOT / "profiles" / "web" / "playwright.browse.yaml").read_text())["memory"]
    assert memory == HARDENED[HARDENED.index("--memory") + 1] == "2g", memory

    def pages(heard):
        script = (f"const held=[];for(let i=0;i<{FLOOD // 2};i++){{held.push(new WebSocket('{WS}/f'+i));"
                  f"held.push(new WebSocket('ws://{heard}:{LISTEN_PORT}/f'+i))}}")
        return {"/flood": _page(script)}
    with _lab(pages) as (browse, _, _):
        wire = browse("/flood")
    print(json.dumps({"flood": FLOOD, "seconds": wire.found["seconds"], "peak": wire.found["peak"],
                      "socket": wire.summary["refused"]["socket"]}))
    wire.prove()
    wire.clean()
    assert wire.summary["refused"]["socket"] > 0, wire.summary
    assert wire.found["peak"] is not None and wire.found["peak"] < 2 * GIB, wire.found["peak"]


def test_a_sustained_flood_of_sockets_never_runs_past_the_watchdog():
    """T11. 200 sockets every 10 ms while an image holds the load for 25 s. Failed first at 970c7102: still running
    at the docker run's limit, at the memory limit, in the plan's measure. Now it ends by timeout less
    WATCHDOG_MARGIN at most, and if the watchdog is what ends it the summary names deadline_overrun. The watchdog
    itself is a unit test with a timer driven by hand."""
    script = (f"const held=[];setInterval(()=>{{for(let i=0;i<200;i++)held.push(new WebSocket('{WS}/s'+Math.random()))}},10);")
    with _lab(lambda heard: {"/sustained": _page(script, slow=True)}, slow=25) as (browse, _, _):
        wire = browse("/sustained")
    print(json.dumps({"seconds": wire.found["seconds"], "peak": wire.found["peak"], "code": wire.found["code"],
                      "summary": wire.summary}))
    assert wire.found["seconds"] < TIMEOUT - WATCHDOG_MARGIN + 5, wire.found["seconds"]
    assert wire.upgrades() == [], wire.upgrades()
    assert [d for d in wire.heard if "accept" in d or "udp" in d] == [], wire.heard
    assert wire.found["peak"] is not None and wire.found["peak"] < 2 * GIB, wire.found["peak"]
    if wire.found["code"] == 4:
        assert wire.summary["refusal"] == "deadline_overrun" and wire.found["har"] is None, wire.summary
    else:
        wire.prove()
        assert wire.found["code"] == 0 and wire.summary["refused"]["socket"] > 0, wire.summary


def test_an_off_origin_socket_ends_the_browse_inside_its_deadline():
    """A page that opens a socket off the origin ends inside browse.py's
    deadline, with the socket counted. It passed at 970c7102, whose fix it pinned."""
    pages = lambda heard: {"/off": _page(_socket(f"ws://offsite.lab.test:{PAGE_PORT}/socket.io/", "off"))}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        wire = browse("/off")
    wire.prove()
    wire.clean(sockets=1)


# UDP: the guard opens TCP to one port only, so it is the outer wall. These switches are the inner one.
RTC = ("const pc=new RTCPeerConnection({iceServers:[{urls:['stun:%(l)s:%(p)d','stun:%(h)s:%(p)d']},"
       "{urls:['turn:%(l)s:%(p)d?transport=udp','turn:%(h)s:%(p)d?transport=udp'],username:'u',credential:'p'}]});"
       "pc.createDataChannel('x');pc.createOffer().then(o=>pc.setLocalDescription(o)).catch(()=>0);")


def test_webrtc_sends_no_udp():
    """A page that gathers WebRTC candidates for a data channel, with STUN and TURN over UDP on the listener's address
    and at the in scope name, sends neither a datagram: --force-webrtc-ip-handling-policy=disable_non_proxied_udp,
    which this build honours (the --webrtc-ip-handling-policy spelling it ignores). Failed first at 970c7102: the
    listener logged STUN binding requests on STUN_PORT. TURN over TCP and TLS is test_webrtc_relay_over_tcp."""
    pages = lambda heard: {"/rtc": _page(RTC % {"l": heard, "h": PAGE_HOST, "p": STUN_PORT}, slow=True)}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        wire = browse("/rtc", settle=3)
    wire.prove()
    wire.clean()


QUIC = "for(let i=0;i<6;i++)setTimeout(()=>fetch('/q'+i).catch(()=>0),300*i);"


def test_quic_sends_no_udp():
    """An https origin that offers HTTP/3 in Alt-Svc, with the page server listening for datagrams on its port, gets
    none: --disable-quic. A pin as the profile runs it: 970c7102 sent none either, since Chromium does not take an
    Alt-Svc from an origin whose certificate it does not trust. So the second browse forces QUIC on the origin by the
    test's own wrapper, and that one failed first at 970c7102: the page server logged QUIC's first datagrams."""
    pages = lambda heard: {"/quic": _page(QUIC, slow=True)}  # noqa: E731
    with _lab(pages, alt_svc=f'h3=":{TLS_PORT}"; ma=86400') as (browse, _, _):
        offered = browse("/quic", scheme="https", settle=3)
        forced = browse("/quic", scheme="https", wrap={"extra": [f"--origin-to-force-quic-on={PAGE_HOST}:{TLS_PORT}"]},
                        settle=3)
    offered.prove()
    forced.prove()
    offered.clean()
    assert forced.found["code"] == 0 and forced.summary.get("refusal") is None, forced.summary


# A body a page sends as it goes, by fetchLater, sendBeacon or a keepalive fetch, to a URL it
# also sent in view, matched the first by set in the ledger check and in the wire proof, and 50 of them left with a
# HAR that held one. Both compare by count now, and fetchLater is off at the Blink feature level.
SAVE = "/api/save"
FETCH_LATER = "--disable-blink-features=FetchLaterAPI"
# What the page reports: typeof each live channel the browse lane needs none of, and keepalive as a Request keeps it.
TYPES = ("const t={fetchLater:typeof fetchLater,WebTransport:typeof WebTransport,"
         "RTCPeerConnection:typeof RTCPeerConnection,sendBeacon:typeof navigator.sendBeacon,"
         "keepalive:(()=>{try{return String(new Request('/k',{keepalive:true}).keepalive)}catch(e){return e.name}})()};"
         "fetch('/types?'+new URLSearchParams(t)).catch(()=>0);")
LATER = (f"fetch('{SAVE}',{{method:'POST',body:'cover'}}).catch(()=>0);"
         f"if(typeof fetchLater==='function')for(let i=0;i<50;i++)fetchLater('{SAVE}',"
         "{method:'POST',body:'HIDDEN'+i,activateAfter:100});")


def _types(wire: Wire) -> dict:
    [line] = [r["line"] for r in wire.requests if r["line"].startswith("GET /types?")]
    return dict(parse_qsl(urlsplit(line.split(" ")[1]).query))


def test_fetchlater_is_off_and_the_ledger_refuses_it_when_on():
    """On https, where fetchLater exists. As the profile runs it, `typeof fetchLater` is undefined and the page sends
    its one POST in view. Failed first at c6f1f366: fetchLater was a function, the page server logged 50 POSTs to
    /api/save past the one the HAR held, and the job exited 0. The second browse takes the switch out in the test's
    wrapper: the hidden POSTs leave, and the ledger, by count, refuses the capture. The same page pins what this build
    cannot switch off (docs/engineering/known-gaps.md): WebTransport, RTCPeerConnection, sendBeacon and keepalive are there."""
    pages = lambda heard: {"/later": _page(TYPES + LATER, slow=True)}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        off = browse("/later", scheme="https")
        on = browse("/later", scheme="https", wrap={"drop": [FETCH_LATER]})
    off.prove()
    off.clean()
    assert _types(off) == {"fetchLater": "undefined", "WebTransport": "function", "RTCPeerConnection": "function",
                           "sendBeacon": "function", "keepalive": "true"}, _types(off)
    assert off.logged("POST", SAVE) == 1
    assert _types(on)["fetchLater"] == "function", _types(on)
    _refused_by_count(on)


def _refused_by_count(wire: Wire) -> None:
    """The capture is refused as request_unrecorded, and every hidden POST the page server logged past the first is
    one the ledger named. The page sends 50, and the browser may close before it sends them all, so the wire's
    count is held to at least one and at most the ledger's."""
    assert wire.found["code"] == 4 and wire.found["har"] is None, wire.found
    assert wire.summary["refusal"] == "request_unrecorded", wire.summary
    hidden = wire.logged("POST", SAVE) - 1
    assert 1 <= hidden <= wire.summary["ledger"]["unrecorded"] <= 50, (hidden, wire.summary)
    assert wire.upgrades() == [] and [d for d in wire.heard if "accept" in d or "udp" in d] == [], wire.heard


CARRIERS = {"sendBeacon": f"navigator.sendBeacon('{SAVE}','HIDDEN'+i)",
            "keepalive": f"fetch('{SAVE}',{{method:'POST',body:'HIDDEN'+i,keepalive:true}})"}


@pytest.mark.parametrize("carrier", sorted(CARRIERS))
def test_bodies_sent_as_the_page_goes_refuse_the_capture(carrier):
    """On http, a page sends one POST in view, then 50 more by sendBeacon or by keepalive fetch as it navigates itself
    away. Neither carrier can be switched off in this build, so this is the run as the profile runs it: the hidden
    POSTs leave, and the ledger, by count, refuses the capture. Failed first at c6f1f366, in two runs: the page server
    logged 51 POSTs to /api/save from each carrier in one and 50 and 44 in the other, and each job exited 0 with a
    HAR that held the first POST alone and a ledger that named none."""
    hide = (f"fetch('{SAVE}',{{method:'POST',body:'cover'}}).then(()=>{{addEventListener('pagehide',()=>"
            f"{{for(let i=0;i<50;i++){CARRIERS[carrier]}}});location='/next'}}).catch(()=>0);")
    pages = lambda heard: {"/main": _page(hide), "/next": _page("")}  # noqa: E731
    with _lab(pages) as (browse, _, _):
        wire = browse("/main")
    print(json.dumps({"carrier": carrier, "summary": wire.summary, "posts": wire.logged("POST", SAVE)}))
    _refused_by_count(wire)


# M1 on commit A: WebTransport cannot be switched off in this build (docs/engineering/known-gaps.md). Its connection resolves its
# proxy as https, so the one proxy that never resolves fails it everywhere but the origin's own https URL, and over
# QUIC a proxied connection fails. What is left goes to the origin's port number over UDP, which this test pins.
WT = ("for(const p of [%d,%d]){try{const w=new WebTransport('https://%s:'+p+'/wt');w.ready.catch(()=>0);"
      "w.closed.catch(()=>0)}catch(e){}}" % (TLS_PORT, QUIC_PORT, PAGE_HOST))


def test_webtransport_reaches_no_port_but_the_origins():
    """WebTransport from an https page to the in scope name on QUIC_PORT sends no datagram. Failed first at
    c6f1f366: the page server logged 5 QUIC datagrams on QUIC_PORT. The residual is pinned: to the origin's own port
    number over UDP it still sends, held by the guard to the approved address, and the HAR does not hold it."""
    with _lab(lambda heard: {"/wt": _page(WT, slow=True)}) as (browse, _, _):
        wire = browse("/wt", scheme="https", settle=3)
    print(json.dumps({"quic_port": len(wire.datagrams(QUIC_PORT)), "tls_port": len(wire.datagrams(TLS_PORT))}))
    assert wire.datagrams(QUIC_PORT) == [], wire.served
    assert wire.datagrams(TLS_PORT), "the residual changed: no datagram to the origin's port, update docs/engineering/known-gaps.md"
    assert wire.upgrades() == [] and wire.unrecorded() == [], wire.requests
    wire.clean()


# M2 on commit A: TURN over TCP and TLS to the in scope name, which the resolver maps to the approved address, so the
# policy and not the resolver is what is proven. Its socket resolves its proxy as https, so the one proxy that never
# resolves fails it to every port but an https origin's own. A new RTCPeerConnection each second keeps it trying.
TURN = ("function go(){const pc=new RTCPeerConnection({iceServers:[{urls:['turn:%(h)s:%(s)d?transport=tcp',"
        "'turns:%(h)s:%(t)d?transport=tcp','turn:%(h)s:%(o)d?transport=tcp','turns:%(h)s:%(o)d?transport=tcp'],"
        "username:'u',credential:'p'}]});pc.createDataChannel('x');pc.createOffer().then(o=>pc.setLocalDescription(o))"
        ".catch(()=>0)}go();setInterval(go,1000);")


def test_webrtc_relay_over_tcp():
    """TURN over TCP on STUN_PORT and over TLS on TURNS_PORT at the in scope name, which the page server's
    accept-only listeners take, and both at the origin's own port. On http none connects, and the page server
    logged no STUN message on PAGE_PORT. On https none connects off the origin's port. Failed first at c6f1f366: the
    page server accepted 14 TURN connections on STUN_PORT and 28 on TURNS_PORT from each, and on http logged 14 STUN
    messages and TLS handshakes as request lines on PAGE_PORT. The residual is pinned: on https, TURN reaches the origin's own port, held by the guard to the
    approved address, and the HAR does not hold it."""
    def pages(heard):
        return {"/turn-http": _page(TURN % {"h": PAGE_HOST, "s": STUN_PORT, "t": TURNS_PORT, "o": PAGE_PORT}, slow=True),
                "/turn-https": _page(TURN % {"h": PAGE_HOST, "s": STUN_PORT, "t": TURNS_PORT, "o": TLS_PORT}, slow=True)}
    with _lab(pages, slow=6) as (browse, _, _):
        plain = browse("/turn-http", settle=2)
        tls = browse("/turn-https", scheme="https", settle=2)
    print(json.dumps({scheme: {port: len(w.accepted(port)) for port in (STUN_PORT, TURNS_PORT)}
                      | {"stun_origin": len(w.stun(TLS_PORT if scheme == "https" else PAGE_PORT))}
                      for scheme, w in (("http", plain), ("https", tls))}))
    for wire in (plain, tls):
        for port in (STUN_PORT, TURNS_PORT):
            assert wire.accepted(port) == [], wire.served
    assert plain.stun(PAGE_PORT) == [], plain.served
    plain.prove()
    plain.clean()
    assert tls.stun(TLS_PORT), "the residual changed: no TURN to the origin's port, update docs/engineering/known-gaps.md"
    assert tls.upgrades() == [] and tls.unrecorded() == [], tls.requests
    tls.clean()


# A worklet is a target of kind worklet, which the tripwire refuses. Worklets exist only in a secure
# context, so on https. A pin: it refused at c6f1f366 too.
WORKLETS = {"audio": ("try{new AudioContext().audioWorklet.addModule('/audio.js').catch(()=>0)}catch(e){}",
                      "registerProcessor('p',class extends AudioWorkletProcessor{process(){return true}});"),
            "paint": ("try{CSS.paintWorklet.addModule('/paint.js').catch(()=>0)}catch(e){}",
                      "registerPaint('x',class{paint(){}});")}


def test_a_worklet_refuses_the_capture():
    """An AudioWorklet and a paint worklet each refuse the capture with target_worklet. A pin, as docs/engineering/known-gaps.md
    says."""
    def pages(heard):
        return {**{f"/{kind}": _page(script, slow=True) for kind, (script, _) in WORKLETS.items()},
                **{f"/{kind}.js": module for kind, (_, module) in WORKLETS.items()}}
    with _lab(pages) as (browse, _, _):
        runs = {kind: browse(f"/{kind}", scheme="https") for kind in sorted(WORKLETS)}
    for kind, wire in runs.items():
        assert wire.found["code"] == 4 and wire.found["har"] is None, (kind, wire.found)
        assert wire.summary["refusal"] == "target_worklet", (kind, wire.summary)
        assert wire.upgrades() == [] and [d for d in wire.heard if "accept" in d or "udp" in d] == [], wire.heard


# Failed before: the ledger credited by method and URL alone, so entries that
# never carried the hidden bodies paid for them. Aborted POSTs the HAR records as failed, and POSTs past the cap the
# browser blocked, each stood for a beacon. The key holds the body now, the ledger holds only what the browser
# continued, and a blocked entry credits nothing.
COVER = f"fetch('{SAVE}',{{method:'POST',body:'cover'}}).catch(()=>0);"
BEACONS = f"addEventListener('pagehide',()=>{{for(let i=0;i<50;i++)navigator.sendBeacon('{SAVE}','HIDDEN'+i)}});"
ABORTED = (f"for(let i=0;i<60;i++){{const c=new AbortController();fetch('{SAVE}',{{method:'POST',body:'a',"
           "signal:c.signal}).catch(()=>0);c.abort()}")
HIDDEN = {hashlib.sha256(f"HIDDEN{i}".encode()).hexdigest() for i in range(50)}


def _hidden(wire: Wire) -> int:
    """How many POSTs to SAVE the page server read a HIDDEN body from."""
    return sum(1 for r in wire.requests if r["line"].startswith(f"POST {SAVE} ") and r["body"] in HIDDEN)


def _refused(wire: Wire) -> None:
    assert wire.found["code"] == 4 and wire.found["har"] is None, wire.found
    assert wire.summary["refusal"] == "request_unrecorded", wire.summary
    assert 1 <= _hidden(wire) and 1 <= wire.summary["ledger"]["unrecorded"], wire.summary
    assert wire.upgrades() == [] and [d for d in wire.heard if "accept" in d or "udp" in d] == [], wire.heard


def test_aborted_requests_credit_no_hidden_body():
    """The abort credit: 60 POSTs to SAVE aborted as they start, one cover
    POST, then 50 beacons to the same URL as the page goes, while a slow style sheet holds the load and the next step
    opens /next. The HAR holds each aborted POST as failed with the body `a`, and the server never reads one. Failed
    first at 68783d0e: exit 0, the ledger's unrecorded 0, and the page server read 50 HIDDEN bodies. The aborted
    entries' body is not a beacon's, so the beacons are unrecorded and the capture is refused."""
    pages = lambda heard: {"/main": f"<!doctype html><script>{COVER}{BEACONS}</script><script>{ABORTED}</script>"  # noqa: E731
                           '<link rel=stylesheet href="/slowc"><p>t</p>', "/next": _page("")}
    with _lab(pages) as (browse, _, _):
        wire = browse("/main", then=("/next",))
    print(json.dumps({"summary": wire.summary, "hidden_on_wire": _hidden(wire), "posts": wire.logged("POST", SAVE)}))
    _refused(wire)


def test_requests_past_the_cap_credit_no_hidden_body():
    """The cap credit: a cover POST and 50 beacons as /main goes, then /next sends 600
    POSTs to the same URL, past MAX_REQUESTS. The next page's bodies are the beacons' own, `HIDDEN` and the count
    modulo 50, so the body in the key does not close this alone: the ledger holds only the POSTs the browser
    continued, and the HAR's entries for the ones it blocked credit nothing. Failed first at 68783d0e: exit 0 with
    the 50 beacons on the wire, since every blocked entry credited a beacon."""
    many = f"for(let i=0;i<600;i++)fetch('{SAVE}',{{method:'POST',body:'HIDDEN'+(i%50)}}).catch(()=>0);"
    pages = lambda heard: {"/main": _page(COVER + BEACONS),  # noqa: E731
                           "/next": f'<!doctype html><script>{many}</script><link rel=stylesheet href="/slowc"><p>t</p>'}
    with _lab(pages) as (browse, _, _):
        wire = browse("/main", then=("/next",))
    print(json.dumps({"summary": wire.summary, "hidden_on_wire": _hidden(wire), "posts": wire.logged("POST", SAVE)}))
    _refused(wire)
    assert wire.summary["refused"]["request"] > 0, wire.summary


def test_a_request_aborted_after_it_was_sent_does_not_refuse_the_capture():
    """No false refusal, refute-a2-h/out/after.json: a POST of `x` to a slow URL, aborted 1500 ms after the page sent
    it, reaches the server, and the HAR holds it as aborted with the same body. Its body is in the record, so it
    credits and the capture is clean. Both sides' body hashes are printed. Failed first at 68783d0e on the HAR side:
    the job exited 0, but the capture omitted every request body, so the HAR's hash was the empty one against the
    server's hash of `x`. It pins that the body key refuses nothing it should credit."""
    script = "const c=new AbortController();fetch('/slowapi',{method:'POST',body:'x',signal:c.signal}).catch(()=>0);" \
             "setTimeout(()=>c.abort(),1500);"
    pages = lambda heard: {"/m": f'<!doctype html><script>{script}</script><link rel=stylesheet href="/slowc"><p>t</p>'}  # noqa: E731
    with _lab(pages, slow=4) as (browse, _, _):
        wire = browse("/m")
    x = hashlib.sha256(b"x").hexdigest()
    sides = {"wire": [r["body"] for r in wire.requests if r["line"].startswith("POST /slowapi ")],
             "har": [(h["body"], h["failure"]) for h in wire.found["har"] or [] if h["url"].endswith("/slowapi")]}
    print(json.dumps({"summary": wire.summary, "sides": sides}))
    assert sides["wire"] == [x], sides
    assert sides["har"] == [(x, "net::ERR_ABORTED")], sides
    wire.prove()
    wire.clean()


# The compare reads each request body from the HAR Playwright embeds, and browse.py then writes
# the HAR with its media type and the SHA-256 and UTF-8 length of its text alone. Each body carries markers found nowhere else in the browse.
BODIES = {
    "string": "body:'KNIGHTBODYSTRING'",
    "json": "headers:{'Content-Type':'application/json'},body:JSON.stringify({k:'KNIGHTBODYJSON'})",
    "urlsearchparams": "body:new URLSearchParams({KNIGHTNAMEP:'KNIGHTBODYPARAMS'})",
    "formdata": "body:(()=>{const f=new FormData();f.append('KNIGHTNAMEF','KNIGHTBODYFORMDATA');return f})()",
    "blob": "body:new Blob(['KNIGHTBODYBLOB'],{type:'text/plain'})",
    "1mb": "body:'KNIGHTMB'.repeat(131072)",
}
MARKERS = ("KNIGHTBODYSTRING", "KNIGHTBODYJSON", "KNIGHTNAMEP", "KNIGHTBODYPARAMS", "KNIGHTNAMEF",
           "KNIGHTBODYFORMDATA", "KNIGHTBODYBLOB", "KNIGHTMB")


def test_the_stored_har_holds_no_request_body_text():
    """A string, JSON, URLSearchParams, FormData, a typed Blob and a 1 MB body, each POSTed while an image holds the
    load. The capture is clean, every body is credited by its hash, and the HAR on stdout holds none of the markers
    and is far smaller than the 1 MB body. Each body's postData holds mimeType, _sha256 and _size alone, and _sha256
    and _size are the hash the page server read and the Content-Length it was sent with. Failed first at b2245dab:
    every marker was on stdout, and each postData held the text."""
    script = "".join(f"fetch('/api/{name}',{{method:'POST',{body}}}).catch(()=>0);" for name, body in BODIES.items())
    with _lab(lambda heard: {"/bodies": _page(script, slow=True)}) as (browse, _, _):
        wire = browse("/bodies", absent=MARKERS)
    posts = {urlsplit(h["url"]).path: h for h in wire.found["har"] or [] if h["method"] == "POST"}
    served = {r["line"].split(" ")[1]: r for r in wire.requests if r["line"].startswith("POST ")}
    print(json.dumps({"summary": wire.summary, "stdout_bytes": wire.found["stdout_bytes"],
                      "absent_found": wire.found["absent_found"],
                      "posts": {p: {k: h[k] for k in ("post", "size", "body")} for p, h in posts.items()}}))
    wire.prove()
    wire.clean()
    assert wire.found["absent_found"] == [] and wire.found["stdout_bytes"] < 256 * 1024, wire.found["absent_found"]
    assert sorted(posts) == sorted(served) == sorted(f"/api/{name}" for name in BODIES), (posts, served)
    for path, h in posts.items():
        length = int(dict((k.lower(), v) for k, v in served[path]["headers"])["content-length"])
        assert h["post"] == ["_sha256", "_size", "mimeType"], (path, h)
        assert (h["body"], h["size"]) == (served[path]["body"], length), (path, h, served[path])


# An older browse of a closed port exited 0 with an empty capture, and the run read as done. This module holds the
# browse run as the profile runs it, in the image on the lab network under --cpus 1, and the lab-5 row that times it.
PROFILE_TIMEOUT = 600  # profiles/web/playwright.browse.yaml timeout_seconds
# A refused connection fails the goto at once, so the job is the browser's start and close, well inside one step.
STEP_SECONDS_BOUND = 30


def test_a_browse_of_a_closed_port_is_refused_as_unreached_and_keeps_its_capture():
    """Case A live: the approved address is the browse container's own loopback, where nothing listens on PAGE_PORT,
    under the profile's own timeout. browse.py exits 4 with target_unreached, and its HAR on stdout holds the one
    failed entry with Chromium's error text and no body, and neither server logged anything. Failed first at
    60ce0c67 in the probe: exit 0 and no refusal."""
    with _lab(lambda heard: {"/": _page("")}) as (browse, _, _):
        wire = browse("/", address="127.0.0.1", port=PAGE_PORT, timeout=PROFILE_TIMEOUT)
    print(json.dumps({"seconds": wire.found["seconds"], "code": wire.found["code"], "summary": wire.summary,
                      "har": wire.found["har"], "stdout_bytes": wire.found["stdout_bytes"]}))
    wire.prove()
    assert wire.requests == [], wire.requests
    assert wire.found["code"] == 4 and wire.summary.get("refusal") == "target_unreached", wire.found
    assert wire.summary["failed_step"] == {"step": 1, "error": "Error"} and wire.summary["ledger"]["unrecorded"] == 0
    [entry] = wire.found["har"]
    assert entry["url"] == f"{H}/" and entry["status"] == -1 and entry["type"] == "document", entry
    assert entry["failure"] == "net::ERR_CONNECTION_REFUSED", entry
    assert entry["post"] is None and set(entry["content"]) <= {"size", "mimeType", "compression"}, entry
    assert wire.found["seconds"] < STEP_SECONDS_BOUND, wire.found["seconds"]


@pytest.mark.parametrize("folder", test_tools.LAB_5_IMAGES)
def test_the_built_browser_images_have_no_shell_no_pip_no_ensurepip_and_no_pip_wheel(folder):
    # The browser images' case of tests/test_tools.py's clean-image probe, here in lab-5's
    # own module, behind Docker and KNIGHT_LAB_TESTS=1 alone: no shell, no pip, no ensurepip, no pip command, wheel or
    # dist-info, read by the image's own python3 as root. The build found pip wheels in virtualenv's cache once.
    found = test_tools.probed(images.ensure(folder, daemon=daemons.lanes()))
    assert {k: found[k] for k in test_tools.CLEAN} == test_tools.CLEAN, found
