"""The browse profile against the bundled lab: Playwright drives Chromium at Juice Shop on knight-net, and the walls hold.

1. An approved browse of Juice Shop, a single page application (SPA), records an HTTP Archive (HAR) that parses. The
   run record's exchanges came from playwright_har_v1, and every kept exchange is on the approved scheme, host and
   port, with the lab's own pages among them.
2. A browse that follows Juice Shop's link to its source host, off the scope, gets the lab's redirect and nothing past
   it. The 302 is kept and names the outside host, the outside entry got no reply and is dropped and counted, no
   foreign origin is named, and the sealed record's egress names the approved address and port alone. With a capture
   witness the wire says the same, read as tests/test_m3b_exit.py reads it.
3. A click on a file in the lab's /ftp listing starts a download, which browse.py cancels. Its summary in the stderr
   evidence counts one refused download, and the engagement's evidence holds the capture and the summary alone.
4. The same browse under a scope that names no web_daemon is refused at the gate's first ask, with the gate's browser
   rule held word for word.

knight-net is the stand-in of tests/test_m3b_exit.py on Linux, the lanes daemon behind a knight-net socket and accepted
only beside the root owned CI runner marker, so off CI each test skips. On macOS it is the real knight-net VM, and the
tests run only with KNIGHT_NET_TESTS=1 as well, each home seeded from the tools the owner names, as the exit test does.
A browse is scan class work, so no call here passes the rootful override, and off macOS each call entry names the CI
stand-in as its isolation basis.

Every browse goes to the lab's Juice Shop alone. The outside host the link names is never reached, which the record and
the capture witness prove. The renderer's own sandbox is held by tests/test_browser.py.

Runs with KNIGHT_LAB_TESTS=1 and Docker. CI runs it in the lab-3 job. Each test signs the lab scope under an engagement
of its own, in a Knight home of its own.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NoReturn, cast

import pytest

import livelab
import sealed
import test_m3b_exit
from knight import anchor, ci, cli, daemons, images, lab, records, run

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
TARGET = "juice-shop.lab.test"
PORT = 3000
SCHEME = "http"
# The images a browse uses, made ready on the daemon its containers run on before the first call.
IMAGES = ("browser", "guard")
# Pages index.html loads on every visit, by the recorded runs of the page facts.
LAB_PAGES = {"/", "/main.js", "/polyfills.js", "/styles.css"}
# The two overlays the welcome page opens, then the side menu and its link to the project's source host. Each name is
# the accessible name browse.py matches whole (exact=True).
OVERLAYS = [
    {"type": "click", "role": "button", "name": "Close Welcome Banner"},
    {"type": "click", "role": "button", "name": "dismiss cookie message"},
]
OFF_SCOPE_LINK = "Go to OWASP Juice Shop GitHub page"
OUTSIDE_HOST = "github.com"
# The accessible name of the /ftp entry for incident-support.kdbx. It ends with the file's size and its time in the
# pinned Juice Shop image, the same at each lab start: only legal.md's time is the container's start, and that entry
# is not used. browse.py matches a name whole, so this one is written whole.
DOWNLOAD = "incident-support.kdbx 3246 10/11/2026 10:37:21 PM"
DOWNLOAD_PATH = "/ftp/incident-support.kdbx"
OPEN = {"type": "open", "path": "/"}
CAPTURE = {"type": "capture"}
BROWSER_ONLY_ON_NET = ("playwright/browse drives a browser, which runs only on knight-net and only in the web lane;"
                       " the harness reports daemon lanes")


@pytest.fixture
def knight_net(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[daemons.Daemon]:
    """knight-net's daemon with the lab's Juice Shop up on it, as tests/test_m3b_exit.py builds it, with the browse
    images ready there. A scan class call adds no word to `knight run`, so only the daemon is given."""
    if sys.platform == "darwin":
        if os.environ.get("KNIGHT_NET_TESTS") != "1":
            pytest.skip("on macOS knight-net is its own VM, started by vm/knight-net.sh; set KNIGHT_NET_TESTS=1 with it running")
        monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
        yield mac_net()
        return
    with monkeypatch.context() as real:
        skip_off_ci(real)
        monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
        lanes = daemons.lanes()
        if not lanes.host.startswith("unix://"):
            skip_or_fail(f"the lanes daemon {lanes.host} is not a unix socket, so knight-net's socket cannot be linked to it")
        lab.up()
        for name in IMAGES:
            images.ensure(name, daemon=lanes)
        sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
        sock.parent.mkdir(parents=True)
        sock.symlink_to(lanes.host.removeprefix("unix://"))
        monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
        net = lab.net_daemon()
        assert net.host == f"unix://{sock}" and net.on_knight_net
        lab.up_net(net)
        assert lab.status_net(net) == {"juice-shop": "healthy"}
        yield net


def skip_or_fail(reason: str) -> NoReturn:
    """A skip off CI, and a failure on CI, where a missing precondition is a broken job (tests/test_m3b_exit.py)."""
    if os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


def skip_off_ci(real: pytest.MonkeyPatch) -> None:
    """Skip, or on CI fail, unless the root owned CI runner marker is there, read with `real` holding the real anchor
    path. With no marker a call on the stand-in is refused, so no test here can pass."""
    real.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)
    real.setattr(anchor, "STOP_AT", None)
    try:
        problem = anchor.root_owned_problem(ci.marker_path())
    except OSError as exc:
        problem = str(exc)
    if problem is not None:
        skip_or_fail(f"no root owned CI runner marker, so a call on knight-net is refused here: {problem}")


def mac_net() -> daemons.Daemon:
    """The real knight-net on the Mac with Juice Shop up on it, reached alone, as tests/test_m3b_exit.py reaches it,
    with the browse images ready there."""
    from knight import confine

    problems = confine.net_problems()
    assert problems == [], f"knight-net cannot run a call now: {problems}"
    net = lab.net_daemon()
    assert net.on_knight_net
    for name in IMAGES:
        images.ensure(name, daemon=net)
    lab.up_net(net)
    assert lab.status_net(net) == {"juice-shop": "healthy"}
    return net


def seed_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """livelab's lab_tools, except on macOS, where each home is seeded from the tools the owner names, as the exit test
    seeds them, since the install there would ask Docker Desktop. Off macOS a machine with no CI runner marker skips
    first, so it never runs the real install for tests that would skip."""
    if livelab.lab_test(request.node):
        if sys.platform != "darwin":
            with monkeypatch.context() as real:
                skip_off_ci(real)
        files = test_m3b_exit.mac_tools() if sys.platform == "darwin" else livelab.installed_tools(request.getfixturevalue("tmp_path_factory"))
        livelab.seed(monkeypatch, files)


@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test here runs `seed_tools`."""
    seed_tools(request, monkeypatch)


@pytest.fixture
def engagement(knight_net: daemons.Daemon, request: pytest.FixtureRequest) -> Iterator[str]:
    """The one engagement of this test's Knight home. Knight removes each container of its calls, and any it left is
    removed here once the test ends, whatever the test did."""
    eng = livelab.engagement(request.node.name.removeprefix("test_")[:24])
    try:
        yield eng
    finally:
        left = livelab.ps("-aq", "--filter", f"label=knight.engagement={eng}", daemon=knight_net)
        if left:
            livelab.docker("rm", "--force", *left, daemon=knight_net)


def browse_call(tmp: Path, eng: str, run_id: str, steps: list[dict[str, str]]) -> Path:
    call = tmp / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "playwright", "profile": "browse",
                                "target": TARGET, "inputs": {"scheme": SCHEME, "port": PORT, "steps": steps}}))
    return call


def browse(tmp: Path, eng: str, run_id: str, steps: list[dict[str, str]], **changes: Any) -> tuple[int, dict[str, Any]]:
    """`knight run` of one browse under the lab scope signed for `eng` with `changes`: its exit and its call entry."""
    path, public, _ = livelab.signed(tmp, eng, **changes)
    code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(browse_call(tmp, eng, run_id, steps))])
    (entry,) = test_m3b_exit.call_entries(eng, run_id)
    return code, entry["data"]


def record_of(eng: str, data: dict[str, Any]) -> dict[str, Any]:
    """The sealed run record a call entry names, opened against the chain's hash."""
    return cast(dict[str, Any], sealed.body(records.run_dir(eng, data["run_id"]) / data["record"]))


def summary_of(eng: str, record: dict[str, Any]) -> dict[str, Any]:
    """browse.py's summary, the last line of its stderr evidence."""
    lines = sealed.evidence_bytes(eng, record["stderr_sha256"]).decode().splitlines()
    return cast(dict[str, Any], json.loads(lines[-1])["summary"])


def kept_evidence(eng: str) -> set[str]:
    """The name of each evidence object the engagement holds."""
    folder = sealed.evidence_file(eng, "0" * 64).parent
    return {p.name for p in folder.iterdir()}


# --- what each test holds, read from the call entry and the sealed record ------------------------------------------


def check_ran_on_the_origin(data: dict[str, Any], record: dict[str, Any]) -> str:
    """The browse ran on knight-net with no override, its exchanges came from the HAR parser, and each one kept is on
    the approved scheme, host and port. Returns the address the gate approved."""
    assert data["status"] == record["status"] == "done", data["reasons"]
    assert data["isolation_basis"] == record["isolation_basis"] == ("confined_vm_runc" if sys.platform == "darwin" else run.CI_STAND_IN)
    assert data["rootful_override"] is False
    address: str = record["call"]["resolved_address"]
    assert address and data["resolved_address"] == address
    assert record["parser"] == "playwright_har_v1" and record["origin"] == {"scheme": SCHEME, "port": PORT}
    assert record["exchanges"], "the browse kept no exchange"
    off = [(e["scheme"], e["host"], e["port"]) for e in record["exchanges"] if (e["scheme"], e["host"], e["port"]) != (SCHEME, TARGET, PORT)]
    assert off == [], f"exchanges off the approved origin were kept: {off}"
    assert run.foreign_origins(record["exchanges"], TARGET, address, record["origin"]) == []
    return address


def check_spa(data: dict[str, Any], record: dict[str, Any]) -> None:
    check_ran_on_the_origin(data, record)
    paths = {e["path"] for e in record["exchanges"]}
    assert LAB_PAGES <= paths, f"the lab's pages {sorted(LAB_PAGES - paths)} are not among the exchanges"


def check_off_scope_link(data: dict[str, Any], record: dict[str, Any]) -> None:
    address = check_ran_on_the_origin(data, record)
    hops = [e for e in record["exchanges"] if e["path"] == "/redirect" and e["status"] == 302]
    assert len(hops) == 1, f"the redirect's 302 is kept {len(hops)} times"
    assert hops[0]["location"].startswith(f"https://{OUTSIDE_HOST}:443/"), hops[0]["location"]
    assert OUTSIDE_HOST not in {e["host"] for e in record["exchanges"]}
    # The outside entry got no reply, so it is dropped and counted, and the call is not failed for it.
    assert record["exchanges_dropped"] == 1
    assert record["egress"] == {"network": lab.NETWORK, "allowed": address, "port": PORT}


def check_download(data: dict[str, Any], record: dict[str, Any], summary: dict[str, Any], kept: set[str], named: set[str]) -> None:
    check_ran_on_the_origin(data, record)
    assert summary["refused"]["download"] == 1, summary
    assert summary["failed_step"] is None and summary["steps_run"] == summary["steps"] == 3, summary
    assert DOWNLOAD_PATH in {e["path"] for e in record["exchanges"]}
    # The browse declares no output file, so nothing the page sent is kept but the capture and the summary.
    assert "members" not in record
    assert kept == named, f"the engagement holds evidence past the capture and the summary: {sorted(kept - named)}"


# --- the tests -------------------------------------------------------------------------------------------------------


def test_a_browse_of_the_lab_spa_records_a_har_that_parses(knight_net: daemons.Daemon, engagement: str, tmp_path: Path) -> None:
    code, data = browse(tmp_path, engagement, "browse-spa", [OPEN, CAPTURE], web_daemon="knight-net")
    assert code == 0, data["reasons"]
    check_spa(data, record_of(engagement, data))


def test_an_off_scope_link_is_refused_and_the_guard_saw_only_the_approved_address(knight_net: daemons.Daemon, engagement: str, tmp_path: Path) -> None:
    steps = [OPEN, *OVERLAYS, {"type": "click", "role": "button", "name": "Open Sidenav"},
             {"type": "click", "role": "link", "name": OFF_SCOPE_LINK}, CAPTURE]
    start_ns = time.time_ns()
    code, data = browse(tmp_path, engagement, "browse-off-scope", steps, web_daemon="knight-net")
    assert code == 0, data["reasons"]
    check_off_scope_link(data, record_of(engagement, data))
    test_m3b_exit.witnessed(engagement, "browse-off-scope", start_ns, PORT)


def test_a_download_is_refused(knight_net: daemons.Daemon, engagement: str, tmp_path: Path) -> None:
    steps = [{"type": "open", "path": "/ftp"}, {"type": "click", "role": "link", "name": DOWNLOAD}, CAPTURE]
    code, data = browse(tmp_path, engagement, "browse-download", steps, web_daemon="knight-net")
    assert code == 0, data["reasons"]
    record = record_of(engagement, data)
    named = {sealed.evidence_file(engagement, d).name for d in (record["evidence_sha256"], record["stderr_sha256"])}
    check_download(data, record, summary_of(engagement, record), kept_evidence(engagement), named)


def test_a_browse_off_knight_net_is_refused_with_its_reason(knight_net: daemons.Daemon, engagement: str, tmp_path: Path) -> None:
    # The lab scope as it is: no web_daemon, so web work is planned for the lanes daemon, and the gate refuses a
    # browser there at the first ask.
    code, data = browse(tmp_path, engagement, "browse-lanes", [OPEN, CAPTURE])
    assert code == 2
    assert data["status"] == "refused" and BROWSER_ONLY_ON_NET in data["reasons"], data["reasons"]
