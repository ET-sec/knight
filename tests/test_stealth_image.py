"""The disguised crawl's image (containers/stealth/), run in the built image: three reads of part 9 that a stand-in cannot settle.

Three questions only the built image answers, each in a test that is able to fail:

- page.title() has no bound of its own, so a page whose script holds the main thread could cost the whole job.
  The driver reads it from the browser and gives up the tab of a page it cannot leave. The proofs run the driver's own
  crawl (stealth.Crawl, loaded from /opt/knight/stealth.py): over a page whose script holds its thread, then a plain
  page, and over a page whose tab crashes, then a plain page. The lost page's line must say held, with its title read
  from the browser, and the next page must load with its title, within about one step after launch.
  A third goes over a page that closes its own tab, then a plain page. Two more proofs, the close
  first: that page.close() of a held page ends within a few seconds, and
  that Page.getNavigationHistory, which the crawl reads the title from, answers at once on a held page and gives a page
  with no title the empty title.
- Playwright blocks service workers by replacing ServiceWorkerContainer.prototype.register with a script it adds
  to each page. The page's own script, in the page's own world, reports what it sees: on a plain http name, the only
  kind of origin the crawl reaches, the interface must not exist, so there is nothing to read; on a secure origin
  (127.0.0.1) what it says is printed and not held.
- Browserforge's draw under a seed was shown on a stand-in alone. The proof draws twice under one seed and once
  under another from the image's own pinned data, and the user agent must carry the version the driver writes,
  Chrome/<major>.0.0.0.

Each runs the image's own Python (/usr/bin/python3, as stealth.py's first line names it) with no network, on the daemon
Knight's lanes use, when KNIGHT_STEALTH_IMAGE names the built image's tag. No workflow builds the stealth image, so
nothing sets the switch yet: known-gaps.md says so, and the debut proof sheet that builds containers/stealth/ runs this file with it
set. The proof starts Chromium with its sandbox off, since this container is started by plain docker run with no
seccomp file of Knight's; what it reads is the page and the fingerprint, not the sandbox, which the crawl's own
read-back checks on every call. A failure here confirms the Low and is owed a fix in code; none is assumed.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

import livelab

IMAGE = os.environ.get("KNIGHT_STEALTH_IMAGE", "")
image = pytest.mark.skipif(not IMAGE, reason="KNIGHT_STEALTH_IMAGE names no built stealth image to run")
REPO = Path(__file__).resolve().parents[1]
# One step of the crawl (containers/browser/browse.py STEP_SECONDS): the bound a title read is held to.
STEP_SECONDS = int((REPO / "containers/browser" / "browse.py").read_text(encoding="utf-8").split("STEP_SECONDS = ", 1)[1].split()[0])
# The browser version the proofs hand stealth.fingerprint, as Chromium's own build would give it.
VERSION = "140.0.7339.80"
PYTHON = (REPO / "containers/stealth" / "stealth.py").read_text(encoding="utf-8").split("\n", 1)[0].removeprefix("#!").split()[0]

PRELUDE = r'''
import importlib.util, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "/opt/knight")
spec = importlib.util.spec_from_file_location("stealth", "/opt/knight/stealth.py")
st = importlib.util.module_from_spec(spec)
spec.loader.exec_module(st)
PAGES = {}
SEEN = []
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/said":
            SEEN.append(query)
        body = PAGES.get(path, b"")
        self.send_response(200 if body or path == "/said" else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
PORT = server.server_address[1]
ORIGIN = f"http://127.0.0.1:{PORT}"
'''


def in_image(tmp_path: Path, script: str, seconds: int) -> subprocess.CompletedProcess[str]:
    """The proof in the built image, under the container's own limit of `seconds`: a proof that runs past it fails."""
    folder = tmp_path / "proof"
    folder.mkdir()
    (folder / "proof.py").write_text(PRELUDE + script, encoding="utf-8")
    folder.chmod(0o755)
    (folder / "proof.py").chmod(0o644)
    return livelab.docker("run", "--rm", "--network", "none", "--user", "65534:65534", "--shm-size", "512m",
                          "-v", f"{folder}:/proof:ro", "--entrypoint", "/usr/bin/timeout", IMAGE, "--signal=KILL",
                          str(seconds), PYTHON, "-I", "-B", "/proof/proof.py", timeout=seconds + 120)


def proof(out: subprocess.CompletedProcess[str]) -> dict:
    assert out.returncode == 0, f"exit {out.returncode}: {out.stderr[-2000:]}"
    [line] = [line for line in out.stdout.splitlines() if line.startswith("PROOF ")]
    return json.loads(line.removeprefix("PROOF "))


CRAWL = r"""
import os
from patchright.sync_api import sync_playwright
origin = st.browse.Origin(scheme="http", host="127.0.0.1", address="127.0.0.1", port=PORT)
job = Kind(origin, st.browse.clock() + 600, 50)
with sync_playwright() as driver:
    job.loop = driver._loop
    browser = driver.chromium.launch(headless=True, chromium_sandbox=False)
    values = st.fingerprint(st._browserforge_values(7), str(browser.version))
    job.watch(browser)
    context = browser.new_context(**st.context_options(values))
    job.disguise(context, values)
    start = time.monotonic()
    lines = job.counted(job.crawl(TYPED))
    seconds = time.monotonic() - start
    print("PROOF " + json.dumps({"lines": lines, "seconds": seconds, "stopped": job.stopped}), flush=True)
    os._exit(0)
"""


HOLDING = b"<title>busy</title><script>setTimeout(function () { for (;;) {} }, 50)</script>"


@image
def test_the_close_of_a_held_page_ends_within_a_few_seconds(tmp_path, real_lanes):
    # The page's script holds its thread once it has loaded; its title is read from the browser, as the crawl
    # reads it, and then page.close() is timed, as renew() closes it. It must end within a few seconds. If it does not
    # end, the container's limit ends the proof and no proof line comes: the driver would then be held until
    # browse.overrun, and the mend is the browser's own close, Target.closeTarget on a browser-level session.
    said = proof(in_image(tmp_path, r"""
import os
PAGES["/busy"] = %r
from patchright.sync_api import sync_playwright
with sync_playwright() as driver:
    browser = driver.chromium.launch(headless=True, chromium_sandbox=False)
    context = browser.new_context()
    page = context.new_page()
    page.goto(ORIGIN + "/busy", wait_until="load")
    time.sleep(1)
    cdp = context.new_cdp_session(page)
    history = cdp.send("Page.getNavigationHistory", {})
    got = {"title": history["entries"][history["currentIndex"]]["title"]}
    start = time.monotonic()
    page.close()
    got["seconds"] = time.monotonic() - start
    print("PROOF " + json.dumps(got), flush=True)
    os._exit(0)
""" % HOLDING, seconds=STEP_SECONDS + 60))
    assert said["title"] == "busy" and said["seconds"] <= 5, said


@image
def test_the_navigation_history_answers_on_a_held_page_and_gives_an_untitled_page_no_title(tmp_path, real_lanes):
    # The crawl reads the title from the current entry of Page.getNavigationHistory, the title as
    # the page set it, empty when none, where the tab's title (Target.getTargetInfo) is the address. It must answer at
    # once on a held page. Failed before: the crawl read the tab's title alone and hashed a bare host's address.
    said = proof(in_image(tmp_path, r"""
import os
PAGES["/busy"] = %r
PAGES["/"] = b"<p>no title here</p>"
from patchright.sync_api import sync_playwright
got = {}
with sync_playwright() as driver:
    browser = driver.chromium.launch(headless=True, chromium_sandbox=False)
    context = browser.new_context()
    for path in ("/", "/busy"):
        page = context.new_page()
        page.goto(ORIGIN + path, wait_until="load")
        time.sleep(1)
        cdp = context.new_cdp_session(page)
        start = time.monotonic()
        history = cdp.send("Page.getNavigationHistory", {})
        seconds = time.monotonic() - start
        tab = cdp.send("Target.getTargetInfo", {})["targetInfo"]["title"]
        got[path] = {"title": history["entries"][history["currentIndex"]]["title"], "tab": tab, "seconds": seconds}
    print("PROOF " + json.dumps(got), flush=True)
    os._exit(0)
""" % HOLDING, seconds=STEP_SECONDS + 60))
    assert said["/busy"]["title"] == "busy" and said["/busy"]["seconds"] <= 2, said
    assert said["/"]["title"] == "" and said["/"]["tab"] != "", said


@image
def test_the_driver_closes_a_page_whose_script_holds_the_thread_and_opens_the_next_within_one_step(tmp_path, real_lanes):
    # The crawl's own code, in the image. Chromium's sandbox is off and no relay stands beside the
    # browser here, as in the other proofs; what is read is how the crawl meets a held page. The clock starts after
    # launch: the held page costs its one step (leave's navigation to about:blank runs out), then it is closed and the
    # next path opens on a fresh page. Failed before: the title read never ended, so no proof line came.
    said = proof(in_image(tmp_path, r"""
PAGES["/busy"] = %r
PAGES["/next"] = b"<title>next</title>"
Kind, TYPED = st.Crawl, ["/busy", "/next"]
""" % HOLDING + CRAWL, seconds=2 * STEP_SECONDS + 120))
    sha = {name: hashlib.sha256(name.encode()).hexdigest() for name in ("busy", "next")}
    busy, after = said["lines"]
    assert (busy["path"], busy["status"], busy["held"], busy["title_sha256"]) == ("/busy", 200, True, sha["busy"]), said
    assert (after["path"], after["status"], after["loaded"], after["held"], after["title_sha256"]) == (
        "/next", 200, True, False, sha["next"]), said
    assert said["stopped"] is None, said
    # One step for the held page, the next page's settle and a few seconds of loads, closes and reads.
    assert said["seconds"] <= STEP_SECONDS + 15, said


@image
@pytest.mark.parametrize("silent", ["goto", "close"])
def test_a_driver_call_that_never_returns_is_ended_by_the_crawls_own_limit(tmp_path, real_lanes, silent):
    # A call on /silent's page waits in the driver's real loop for an answer that never comes, as the close of a tab did
    # when the relay's answer met the end of the page's own time. The limit must end the wait in the greenlet that waits, give up the tab
    # and open /next on a fresh page, with the driver still sound; once with a close that never returns either. Failed
    # before: the wait had no end, so no proof line came.
    said = proof(in_image(tmp_path, r"""
import asyncio
PAGES["/silent"] = b"<title>silent</title>"
PAGES["/next"] = b"<title>next</title>"
st.ANSWER_SECONDS = 3

class Silent(st.Crawl):
    def open(self, path):
        if path == "/silent":
            page = self.page
            never = lambda *args, **kwargs: page._sync(asyncio.sleep(100000))
            page.goto = never
            if %r == "close":
                page.close = never
        return super().open(path)

Kind, TYPED = Silent, ["/silent", "/next"]
""" % silent + CRAWL, seconds=STEP_SECONDS + 120))
    lost, after = said["lines"]
    assert (lost["path"], lost["status"], lost["loaded"], lost["held"]) == ("/silent", None, False, True), said
    assert (after["path"], after["status"], after["loaded"], after["held"], after["title_sha256"]) == (
        "/next", 200, True, False, hashlib.sha256(b"next").hexdigest()), said
    assert said["stopped"] is None and STEP_SECONDS + 3 <= said["seconds"] <= STEP_SECONDS + 20, said


@image
def test_a_request_names_its_pages_own_tab_and_a_frames_request_does_not(tmp_path, real_lanes):
    # The crawl knows what a tab left behind asks for by one thing alone: Chromium gives a tab's own frame the tab's id,
    # and a paused request names its frame. The driver's source says so, and here the browser does: the page's load and
    # its image name the tab, on the first tab and on the fresh one after it, and a frame inside the page does not.
    said = proof(in_image(tmp_path, r"""
from urllib.parse import urlsplit
PAGES["/one"] = b"<title>one</title><img src=/one.png><iframe src=/inner></iframe>"
PAGES["/two"] = b"<title>two</title><img src=/two.png>"

class Naming(st.Crawl):
    seen, tabs = [], []

    def paused(self, session, params):
        Naming.seen.append([urlsplit(params["request"]["url"]).path, params["frameId"] == self.tab])
        super().paused(session, params)

    def leave(self):
        Naming.tabs.append(self.tab)
        super().leave()
        return True  # each page gives up its tab, so /two opens on a fresh one

Kind, TYPED = Naming, ["/one", "/two"]
""" + CRAWL.replace('"stopped": job.stopped', '"stopped": job.stopped, "seen": Kind.seen, "tabs": Kind.tabs'), seconds=STEP_SECONDS + 120))
    named = {path: [own for at, own in said["seen"] if at == path] for path in ("/one", "/one.png", "/inner", "/two", "/two.png")}
    assert named == {"/one": [True], "/one.png": [True], "/inner": [False], "/two": [True], "/two.png": [True]}, said
    first, second = said["tabs"]
    assert first and second and first != second and said["stopped"] is None, said


@image
def test_a_page_whose_tab_crashes_is_replaced_and_the_next_path_opens(tmp_path, real_lanes):
    # The tab of /crash is crashed as the crawl begins to read its title, as a page that
    # fills its memory while the crawl waits for it would crash it, without filling the box's; the title is then asked
    # of a dead tab, by the driver's own read. The crawl must find it, say held on its line,
    # and open /next on a fresh page. Failed before: /next read as unanswered, with no held key. The crash is asked by
    # a navigation to chrome://crash under a short bound, which cannot itself wait: DevTools' Page.crash, sent and
    # waited for, never answers, as its session dies with the tab, and the
    # page's own crash event says the tab truly crashed.
    said = proof(in_image(tmp_path, r"""
PAGES["/crash"] = b"<title>crash</title>"
PAGES["/next"] = b"<title>next</title>"

class Crashing(st.Crawl):
    crashed = []

    def title_sha256(self):
        if self.current == "/crash":
            self.page.once("crash", lambda *_: Crashing.crashed.append(True))
            try:
                self.page.goto("chrome://crash", timeout=5000)
            except Exception:
                pass
        return super().title_sha256()

Kind, TYPED = Crashing, ["/crash", "/next"]
""" + CRAWL.replace('"stopped": job.stopped', '"stopped": job.stopped, "crashed": bool(Kind.crashed)'), seconds=STEP_SECONDS + 120))
    assert said["crashed"] is True, said
    sha = {name: hashlib.sha256(name.encode()).hexdigest() for name in ("crash", "next")}
    crashed, after = said["lines"]
    # The dead tab's title: the history the browser keeps, or none when it cannot be read.
    assert (crashed["path"], crashed["status"], crashed["held"]) == ("/crash", 200, True), said
    assert crashed["title_sha256"] in (sha["crash"], None), said
    assert (after["path"], after["status"], after["loaded"], after["held"], after["title_sha256"]) == (
        "/next", 200, True, False, sha["next"]), said
    assert said["stopped"] is None and said["seconds"] <= STEP_SECONDS, said


@image
def test_a_page_that_closes_its_own_tab_gives_it_up_and_the_next_path_opens(tmp_path, real_lanes):
    # A page calls window.close() on itself once it has loaded. Chromium lets a script close its tab
    # when the tab's history holds one entry; the driver's tab opens on about:blank first, and in the image
    # Chromium refused the close: `closed` was false and /closer kept its tab. `closed` is read after the way out
    # so a close in between is seen. The crawl's way out then fails at once, so it gives up the tab: the line
    # is held, and /next opens on a fresh page. Failed before: the failure said neither "crash" nor a timeout, so /next
    # ran on the closed tab and read as unanswered. If Chromium refuses the close, the tab stays and the crawl leaves it
    # as any page: so /closer's held is what `closed` is, either way. So that
    # the rule is shown in either case, /shut's tab is closed by the proof itself once it is read, as the crash test
    # crashes its tab: there held must be true.
    said = proof(in_image(tmp_path, r"""
PAGES["/closer"] = b"<title>closer</title><script>setTimeout(function () { window.close(); }, 50)</script>"
PAGES["/shut"] = b"<title>shut</title>"
PAGES["/next"] = b"<title>next</title>"

class Watching(st.Crawl):
    closed = None

    def open(self, path):
        got = super().open(path)
        if path == "/shut":
            try:
                self.page.close()
            except Exception:
                pass
        return got

    def leave(self):
        got = super().leave()
        if self.current == "/closer":
            Watching.closed = self.page.is_closed()
        return got

Kind, TYPED = Watching, ["/closer", "/shut", "/next"]
""" + CRAWL.replace('"stopped": job.stopped', '"stopped": job.stopped, "closed": Kind.closed'), seconds=STEP_SECONDS + 120))
    closer, shut, after = said["lines"]
    assert said["closed"] in (True, False), said
    assert (closer["path"], closer["status"], closer["held"]) == ("/closer", 200, said["closed"]), said
    assert (shut["path"], shut["status"], shut["held"]) == ("/shut", 200, True), said
    assert (after["path"], after["status"], after["loaded"], after["held"], after["title_sha256"]) == (
        "/next", 200, True, False, hashlib.sha256(b"next").hexdigest()), said
    # A closed tab fails at once and costs no step, so the whole is within one step; a goto that ran out its step on a
    # closed tab would also read held, and only this bound shows it.
    assert said["stopped"] is None and said["seconds"] <= STEP_SECONDS, said


@image
def test_patchright_asks_for_the_build_the_stage_gives_and_runs_node_24_24_0(tmp_path, real_lanes):
    # The image is built on Playwright 1.66.1's base, which carries Chromium build
    # 1260, and patchright 1.64.4 drives 1248 alone. Its own driver/package/browsers.json must ask for the build the
    # Chromium stage gave, the browsers folder must hold that build and no other Chromium, and the node beside the driver
    # must be the one Node's image gave. Failed before: the image was the old base's whole, with patchright's node
    # 24.22.1.
    said = proof(in_image(tmp_path, r"""
import os, subprocess, sysconfig
driver = os.path.join(sysconfig.get_path("purelib"), "patchright", "driver")
with open(os.path.join(driver, "package", "browsers.json"), encoding="utf-8") as f:
    asked = {b["name"]: b["revision"] for b in json.load(f)["browsers"]}
node = subprocess.run([os.path.join(driver, "node"), "--version"], capture_output=True, text=True, timeout=30)
print("PROOF " + json.dumps({"asked": asked, "node": node.stdout.strip(), "held": sorted(os.listdir("/ms-playwright"))}))
""", seconds=120))
    assert (said["asked"]["chromium"], said["asked"]["chromium-headless-shell"]) == ("1248", "1248"), said
    assert [n for n in said["held"] if n.startswith("chromium")] == ["chromium-1248", "chromium_headless_shell-1248"], said
    assert not [n for n in said["held"] if n.startswith(("firefox", "webkit"))], said
    assert said["node"] == "v24.24.0", said


@image
def test_the_worker_block_leaves_no_trace_the_pages_own_script_can_read(tmp_path, real_lanes):
    said = proof(in_image(tmp_path, r'''
SCRIPT = b"""<title>probe</title><script>
var has = typeof ServiceWorkerContainer !== "undefined";
var own = has && /\\[native code\\]/.test(Function.prototype.toString.call(ServiceWorkerContainer.prototype.register));
var same = has && navigator.serviceWorker !== undefined && navigator.serviceWorker.register === ServiceWorkerContainer.prototype.register;
fetch("/said?has=" + has + "&own=" + own + "&same=" + same);
</script>"""
PAGES["/"] = SCRIPT
values = st.fingerprint(st._browserforge_values(7), "140.0.7339.80")
from patchright.sync_api import sync_playwright
got = {}
with sync_playwright() as driver:
    # plain.test reads as 127.0.0.1 here, and is no secure origin, as an ordinary http host is not.
    browser = driver.chromium.launch(headless=True, chromium_sandbox=False,
                                     args=["--host-resolver-rules=MAP plain.test 127.0.0.1"])
    context = browser.new_context(**st.context_options(values))
    for name, origin in (("secure", ORIGIN), ("plain", f"http://plain.test:{PORT}")):
        before = len(SEEN)
        page = context.new_page()
        page.goto(origin + "/", wait_until="load")
        for _ in range(50):
            if len(SEEN) > before:
                break
            time.sleep(0.1)
        got[name] = SEEN[before] if len(SEEN) > before else None
        page.close()
    browser.close()
print("PROOF " + json.dumps(got))
''', seconds=180))
    # The crawl is http alone, so the plain http name is the test: there the interface does not exist, so the block can
    # leave nothing a page reads. The secure origin, which the crawl meets only on a target named localhost, is shown,
    # not held: Playwright 1.64 replaces register there.
    print(f"L13 on a secure origin: {said['secure']}")
    # Where the interface is there, the navigator's register is the prototype's own, with no copy laid over it.
    if said["secure"] and "has=true" in said["secure"]:
        assert said["secure"].endswith("&same=true"), said
    assert said["plain"] == "has=false&own=false&same=false", said


@image
def test_browserforges_draw_under_a_seed_is_the_same_twice_and_another_under_another(tmp_path, real_lanes):
    said = proof(in_image(tmp_path, r'''
one, again, other = st._browserforge_values(11), st._browserforge_values(11), st._browserforge_values(12)
taken = st.fingerprint(one, %r)
print("PROOF " + json.dumps({"same": one == again, "differs": one != other,
                             "agent": taken["user_agent"], "sha": st.fingerprint_sha256(taken)}))
''' % VERSION, seconds=120))
    assert said["same"] and said["differs"], said
    # The version stealth.fingerprint writes: the browser's major, then .0.0.0, as a real Chrome reduces it.
    major, full = VERSION.split(".", 1)[0], VERSION
    assert f"Chrome/{major}{'.0' * 3}" in said["agent"] and f"Chrome/{full}" not in said["agent"], said
    assert len(said["sha"]) == 64, said
