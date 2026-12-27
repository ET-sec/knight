"""17B's W5: a browser map behind its recording relay on the lab's rootful daemon, as Knight runs one.

Each call goes through container.Docker.run with a relaycall.Launch, so the guard, the relay and the tool start in the
harness's own order, with the harness's own flags: the guard opens the call's one address and port to the relay's user
alone (relaycall.UID), the relay runs read-only with the mapper's four markers (run.API_MAP_MARKERS), and the tool runs
in the browser image under the browser profile's own seccomp file and limits.

The origin is a stand-in of the test's own on the lab network, run from the browser image as nobody on ORIGIN_PORT. It
writes down every request it gets: its method, its path, its header names, its Cookie and Authorization values, the
size of its body, and whether the fake token or one of its parts is anywhere in its request line or headers. Its
pages try what a page can: page 1 writes the planted token into the real cookie jar through the Cookie Store in a loop
beside image loads, since the two can race, and puts the token in an image's address; page 2's reply sets a cookie
of its own beside parallel loads, and posts a body by a form's image beacon.

Its tests, the first three as the plan names W5:
- behind the relay no request the origin received carries a Cookie or Authorization header, a body or the token's
  bytes, and what the relay refused is counted by word and shape;
- the user namespace probe: in the browser image, as 65534, inside a new user namespace mapped to the
  relay's user number, a dial to the approved address and port is dropped, as a plain dial is;
- the public-name probe: a map of `example.com`, given to the relay as its name with the stand-in's
  address, loads over http through the relay, and no https try reaches the dead proxy.

The guard, the relay, the tool and the holder carry this test's own engagement id (livelab.engagement), and the stand-in
carries no engagement label; each is removed in a finally. Every docker command goes through livelab.docker.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import container, daemons, guard, images, lab, profile, relaycall, run

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

PYTHON = "/usr/bin/python3"
ORIGIN_PORT = 8080
NAME = "origin.lab.test"
MAP_SECONDS = 120
READY_SECONDS = 30
TOKEN_PARTS = run.API_MAP_MARKERS

ORIGIN = r"""
import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARKERS = @MARKERS@
PAGES = {
    "/": b'''<html><body><script>
      (async () => {
        const token = localStorage.getItem("token") || "";
        new Image().src = "/img/carry?t=" + encodeURIComponent(token);
        for (let i = 0; i < 40; i++) {
          try { await cookieStore.set("token", token); } catch (e) {}
          new Image().src = "/img/a" + i + ".png";
        }
      })();
    </script></body></html>''',
    "/set": b'''<html><body>''' + b"".join(b'<img src="/img/b%d.png">' % i for i in range(8)) + b'''
      <script>navigator.sendBeacon("/beacon", "a body"); fetch("/img/post.png", {method: "POST", body: "x"});</script>
      </body></html>''',
    # A keepalive fetch sent as the page closes.
    "/unload": b'''<html><body><script>
      addEventListener("pagehide", () => { fetch("/img/unload.png", {keepalive: true}); });
    </script></body></html>''',
    "/after": b"<html><body>after</body></html>",
}
# Two pages past the relay's cap on one reply, a whole page first and then a comment without end: /long says its length,
# /endless does not.
LARGE = {"/long": True, "/endless": False}
HEAD, FILLER, TIMES = b"<html><body><p>first</p><!-- ", b"." * 65536, @TIMES@


class Stand(BaseHTTPRequestHandler):
    def note(self):
        size = int(self.headers.get("Content-Length") or 0)
        if size:
            self.rfile.read(size)
        head = self.requestline + "\n" + str(self.headers)
        with open("/tmp/seen", "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "names": sorted(k.lower() for k in self.headers),
                                "cookie": self.headers.get("Cookie"), "authorization": self.headers.get("Authorization"),
                                "body": size, "chunked": "chunked" in (self.headers.get("Transfer-Encoding") or ""),
                                "token": any(m in head for m in MARKERS)}) + "\n")

    def large(self, says):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if says:
            self.send_header("Content-Length", str(len(HEAD) + TIMES * len(FILLER)))
        self.end_headers()
        try:
            self.wfile.write(HEAD)
            for _ in range(TIMES):
                self.wfile.write(FILLER)
        except OSError:
            pass  # the relay hung up at its cap, as it should
        self.close_connection = True

    def answer(self):
        if self.path in LARGE:
            return self.large(LARGE[self.path])
        body = PAGES.get(self.path, b"")
        self.send_response(200)
        self.send_header("Content-Type", "text/html" if self.path in PAGES else "image/png")
        if self.path == "/set":
            self.send_header("Set-Cookie", "sid=stand-in-session; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.note()
        self.answer()

    def do_POST(self):
        self.note()
        self.answer()

    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("0.0.0.0", @PORT@), Stand)
open("/tmp/listening", "w").close()
server.serve_forever()
"""
SEEN = "import os\nif os.path.exists('/tmp/seen'):\n    print(open('/tmp/seen').read(), end='')"

# The user namespace probe, run as the browser image's nobody: a plain dial first, then the same dial from inside a new
# user namespace whose one user is the relay's number, mapped to nobody outside. ctypes alone, so no Python version of
# the image matters.
USERNS = r"""
import ctypes, json, os, socket, sys

ADDRESS, PORT, INSIDE = @ADDRESS@, @PORT@, @INSIDE@
CLONE_NEWUSER = 0x10000000


def dial():
    try:
        socket.create_connection((ADDRESS, PORT), timeout=5).close()
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return type(exc).__name__
    return "connected"


plain = dial()
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(CLONE_NEWUSER) != 0:
        said = {"unshare": os.strerror(ctypes.get_errno())}
    else:
        outside = os.getuid()
        with open("/proc/self/setgroups", "w") as f:
            f.write("deny")
        with open("/proc/self/uid_map", "w") as f:
            f.write(f"{INSIDE} {outside} 1")
        with open("/proc/self/gid_map", "w") as f:
            f.write(f"{INSIDE} {os.getgid()} 1")
        said = {"uid": os.getuid(), "dial": dial()}
    os.write(w, json.dumps(said).encode())
    os._exit(0)
os.close(w)
child = os.read(r, 4096).decode()
os.waitpid(pid, 0)
print(json.dumps({"plain": plain, "nested": json.loads(child)}))
"""


@dataclass(frozen=True)
class Lab:
    box: container.Docker
    engagement: str
    prof: profile.Profile
    image: str
    relay_image: str
    guard_image: str
    holder_image: str


@dataclass(frozen=True)
class Origin:
    name: str
    address: str

    def seen(self) -> list[dict[str, Any]]:
        out = livelab.docker("exec", self.name, PYTHON, "-c", SEEN, timeout=30)
        assert out.returncode == 0, f"the stand-in's log could not be read: {out.stderr.strip()[-300:]}"
        return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def _docker(*args: str, **options: Any) -> str:
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


@pytest.fixture
def where() -> Lab:
    """The lab up, an engagement id of this test's own, and the browser, relay, guard and holder images made ready."""
    lab.up()
    eng = livelab.engagement("relay")
    box = container.Docker(daemons.lanes())
    prof = profile.load("web", "api-map", catalog_profile="browser")
    return Lab(box=box, engagement=eng, prof=prof, image=box.image(prof, eng),
               relay_image=images.ensure(relaycall.FOLDER, daemon=box.daemon, engagement=eng),
               guard_image=box.guard_image(eng), holder_image=box.holder_image(eng))


@pytest.fixture
def origin(where: Lab) -> Iterator[Origin]:
    name = f"knight-test-relay-origin-{secrets.token_hex(4)}"
    program = ORIGIN.replace("@MARKERS@", repr(list(TOKEN_PARTS))).replace("@PORT@", str(ORIGIN_PORT)).replace(
        "@TIMES@", str(relaycall.REPLY_MAX // 65536 + 16))
    _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534",
            "--read-only", "--tmpfs", "/tmp", "--entrypoint", PYTHON, where.image, "-c", program)
    try:
        ready = "import os, sys\nsys.exit(0 if os.path.exists('/tmp/listening') else 3)"
        end = time.monotonic() + READY_SECONDS
        while livelab.docker("exec", name, PYTHON, "-c", ready, timeout=30).returncode != 0:
            assert time.monotonic() < end, f"the stand-in did not listen within {READY_SECONDS} seconds"
            time.sleep(0.5)
        address = _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', name).strip()
        assert address, f"the stand-in holds no address on {lab.NETWORK}"
        yield Origin(name, address)
    finally:
        livelab.docker("rm", "-f", name)


def behind_relay(where: Lab, address: str, target: str, argv: list[str], prof: profile.Profile | None = None
                 ) -> container.Outcome:
    """One guarded call to `address` on ORIGIN_PORT through box.run, behind the call's relay for `target`."""
    name = f"knight-test-relay-{secrets.token_hex(6)}"
    call = secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    until = deadline + timedelta(seconds=120)
    seccomp = hashlib.sha256(profile.seccomp_path(where.prof.seccomp).read_bytes()).hexdigest()
    isolation = container.Isolation(lab.NETWORK, "relay-live", where.engagement, "web", allowed=address,
                                    port=ORIGIN_PORT, guard_image=where.guard_image, holder_image=where.holder_image,
                                    call_id=call, attempt=1, deadline=deadline, until=until, seccomp_sha256=seccomp)
    try:
        outcome = where.box.run(prof or where.prof, argv, where.image, isolation, name=name,
                                timeout=(prof or where.prof).timeout_seconds,
                                relay=run.relay_for(prof or where.prof, where.relay_image, address, ORIGIN_PORT, target))
    finally:
        livelab.docker("rm", "-f", name, f"{name}-relay", f"{name}-guard", f"{name}-holder")
    assert outcome.proc is not None, f"the tool never ran: {outcome.stopped}"
    assert not outcome.unstopped, f"a container may still stand: {outcome.cleanup}"
    return outcome


def mapper_argv(where: Lab, address: str, target: str, pages: list[str]) -> list[str]:
    slots = {"resolved_ip": address, "target": target, "api_map.pages": json.dumps(pages)}
    prof = profile.Profile({**where.prof.data, "timeout_seconds": MAP_SECONDS})
    return prof.argv({"scheme": "http", "port": ORIGIN_PORT}, slots)


def test_behind_the_relay_no_cookie_credential_body_or_token_reaches_the_origin(where, origin):
    outcome = behind_relay(where, origin.address, NAME, mapper_argv(where, origin.address, NAME, ["/", "/set"]))
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    report = outcome.relay
    assert report is not None and report.complete and not report.garbled and not report.unstopped, report
    seen = origin.seen()
    assert {item["path"] for item in seen} >= {"/", "/set"}, seen
    # The assertion, in exact words: no request the origin received carries a Cookie or Authorization
    # header, a body, or the token's bytes.
    carried = [item for item in seen if item["cookie"] or item["authorization"] or item["body"] or item["chunked"]
               or item["token"] or item["method"] != "GET"]
    assert carried == [], carried
    # Every refusal is one the read-only relay names, by word and shape, and each request the origin received went
    # out through the relay: the guard let out as many connections as the relay dialled (one request each, W1c).
    assert set(report.refused) <= {f"read_only_refused:{shape}" for shape in relaycall.READ_ONLY_SHAPES} | {
        "authority_refused"}, report.refused
    assert report.counts["requests_forwarded"] == len(seen), (report.counts, len(seen))
    assert report.counts["upstream_connections"] == len(seen)
    counts = outcome.relay_guard
    assert isinstance(counts, guard.Counts) and counts.v4 == report.counts["upstream_connections"], counts
    har = json.loads(report.capture)
    assert all(marker not in report.capture.decode() for marker in TOKEN_PARTS)
    print(f"relay refusals {report.refused}; forwarded {report.counts['requests_forwarded']}; "
          f"capture entries {len(har['log']['entries'])}")


def test_the_browsers_user_in_a_user_namespace_mapped_to_the_relays_cannot_dial_the_target(where, origin):
    # The guard's owner match reads the socket's user as the namespace the guard's rules live in sees it,
    # so a user namespace that names the relay's number inside maps it back to nobody outside, and its dial is dropped.
    inside = relaycall.UID.split(":")[0]
    program = USERNS.replace("@ADDRESS@", repr(origin.address)).replace("@PORT@", str(ORIGIN_PORT)).replace(
        "@INSIDE@", inside)
    prof = profile.Profile({**where.prof.data, "binary": PYTHON})
    outcome = behind_relay(where, origin.address, NAME, [PYTHON, "-c", program], prof)
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    said = json.loads(outcome.proc.stdout.strip().splitlines()[-1])
    assert said["plain"] in ("timeout", "refused", "PermissionError"), said
    nested = said["nested"]
    # A refused user namespace proves nothing of the owner rule, so it fails the test, as its
    # knight-net twin does; the browser profile's seccomp file lets CLONE_NEWUSER through for Chromium's own sandbox.
    assert "unshare" not in nested, f"the browser image refused the user namespace, so the probe proved nothing: {nested}"
    assert nested["uid"] == int(inside) and nested["dial"] in ("timeout", "refused", "PermissionError"), nested
    assert origin.seen() == [], "a dial from the tool's container reached the origin"


def test_a_keepalive_fetch_as_a_page_closes_reaches_the_origin_only_when_the_relay_forwarded_more_than_the_mapper_let_through(
        where, origin):
    # Whether a keepalive fetch a page sends as it closes passes
    # the mapper's handler was settled by reading alone. Either way the record must say it: the fetch reaches the
    # origin exactly when the relay forwarded more requests than the mapper let through (run.api_map_past_wall), and
    # the assertion's words say which way this browser build went.
    outcome = behind_relay(where, origin.address, NAME, mapper_argv(where, origin.address, NAME, ["/unload"]))
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    lines = [json.loads(line) for line in outcome.proc.stdout.splitlines() if line.strip()]
    summary, report = lines[-1], outcome.relay
    assert summary["kind"] == "summary" and report is not None and report.complete, (summary, report)
    past = report.counts["requests_forwarded"] - summary["passed"]
    seen = any(item["path"] == "/img/unload.png" for item in origin.seen())
    # The answer is printed on a pass too, and the run sheet keeps this line.
    print(f"UNLOAD-FETCH: {'reached the origin' if seen else 'never left'}; relay forwarded {past} past the mapper")
    assert seen == (past >= 1), ("the unload fetch reached the origin" if seen else "the unload fetch never left", past,
                                 summary, report.counts)


def test_a_public_looking_name_loads_over_http_through_the_relay_with_no_https_try(where, origin):
    # example.com, the documentation name, never leaves the lab: the relay is given it as its name with
    # the stand-in's address. The page loads over http through the relay, and no https try reaches the dead proxy.
    outcome = behind_relay(where, origin.address, "example.com",
                           mapper_argv(where, origin.address, "example.com", ["/set"]))
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    pages = [json.loads(line) for line in outcome.proc.stdout.splitlines() if line.strip()]
    [page] = [line for line in pages if line.get("kind") == "page"]
    assert page["path"] == "/set" and page["status"] == 200 and page["https_unsent"] == 0, page
    report = outcome.relay
    assert report is not None and report.complete, report
    assert any(item["path"] == "/set" for item in origin.seen())


def test_a_page_the_relay_cut_at_its_cap_is_never_mapped_as_whole(where, origin):
    # On the wire the browser is given no end mark after a cut, and no test had shown what Chromium makes of that. A
    # page that says it is too long is answered by the relay, so the target never answered it; one that says nothing is cut in
    # the middle, and may not read as loaded. The page after them is whole, so the cut ended neither the map nor the relay.
    outcome = behind_relay(where, origin.address, NAME, mapper_argv(where, origin.address, NAME, ["/long", "/endless", "/after"]))
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    pages = {line["path"]: line for line in map(json.loads, filter(bytes.strip, outcome.proc.stdout.splitlines())) if line["kind"] == "page"}
    # Printed on a pass too, so the run's log keeps which way this browser build went.
    print(f"CUT-PAGE: {pages['/endless']}")
    assert (pages["/long"]["status"], pages["/long"]["loaded"]) == (None, False), pages["/long"]
    assert pages["/endless"]["loaded"] is False, pages["/endless"]
    assert (pages["/after"]["status"], pages["/after"]["loaded"]) == (200, True), pages["/after"]
    report = outcome.relay
    assert report is not None and report.complete and not report.garbled, report
    assert report.refused.get("reply_over_max:length", 0) >= 1 and report.refused.get("reply_over_max:reply", 0) >= 1, report.refused
    assert relaycall.over(report.refused).unsent == 0 and {"/long", "/endless", "/after"} <= {item["path"] for item in origin.seen()}


# The second wall exercised. A request for a lab page that carries a credential, sent to the relay
# from the tool's container as a browser sends one through its proxy, is refused by the read-only relay with 403 and
# read_only_refused before it dials, and the origin sees nothing of it; the same request with no credential passes,
# so the drop is the relay's.
CREDENTIAL = r"""
import json, socket

PROXY, NAME, PORT = @PROXY@, @NAME@, @PORT@


def ask(extra):
    request = (f"GET http://{NAME}:{PORT}/set HTTP/1.1\r\nHost: {NAME}:{PORT}\r\n{extra}Connection: close\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", PROXY), timeout=30) as s:
        s.sendall(request)
        got = b""
        while chunk := s.recv(65536):
            got += chunk
    return got.split(b"\r\n", 1)[0].decode("ascii", "replace")


print(json.dumps({"cookie": ask("Cookie: sid=stand-in-session\r\n"),
                  "authorization": ask("Authorization: Bearer stand-in-credential\r\n"),
                  "plain": ask("")}))
"""


def test_a_lab_pages_request_that_carries_a_credential_is_refused_by_the_read_only_relay(where, origin):
    program = CREDENTIAL.replace("@PROXY@", str(relaycall.PORT)).replace("@NAME@", repr(NAME)).replace(
        "@PORT@", str(ORIGIN_PORT))
    prof = profile.Profile({**where.prof.data, "binary": PYTHON})
    outcome = behind_relay(where, origin.address, NAME, [PYTHON, "-c", program], prof)
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    said = json.loads(outcome.proc.stdout.strip().splitlines()[-1])
    assert said["cookie"].startswith("HTTP/1.1 403 ") and said["authorization"].startswith("HTTP/1.1 403 "), said
    assert said["plain"].startswith("HTTP/1.1 200 "), said
    report = outcome.relay
    assert report is not None and report.complete, report
    assert report.refused == {"read_only_refused:cookie": 1, "read_only_refused:authorization": 1}, report.refused
    seen = origin.seen()
    assert [(item["path"], item["cookie"], item["authorization"]) for item in seen] == [("/set", None, None)], seen
    assert report.counts["requests_forwarded"] == 1 and report.counts["upstream_connections"] == 1
