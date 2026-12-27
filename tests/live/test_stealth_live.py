"""The disguised crawl passes the lab's bot check page, which a plain fetch and a headless
browse do not, and its relay holds every request to the call's share of the rate.

The bot check page (lab/botcheck/server.py, lab/answers/botcheck.yaml) starts with its compose profile, `botcheck`,
which this module names and removes again. It refuses a page, 403, when the request names a headless browser or no
browser at all, and its script sets the human title only for a browser that shows no client sign. Each call goes
through run.execute and the real gate under a scope signed for this test's engagement, whose one target is the page:

- Scrapling's fetch runs no script, so no page it reads is human;
- Playwright's browse names HeadlessChrome, so the server refuses its page;
- the disguised crawl, under an approval signed for that one call, reads the human title on each typed page, behind
  its recording relay, which says it is done whole and read-only with its one marker, and the server saw the crawl's
  requests no closer together than the call's share of the signed rate allows.

The browse and crawl cases go through the gate, which runs a browser only on knight-net, so they run on knight-net's
daemon by the path the gate allows: the M3b exit test's knight_net fixture and a scope signed with web_daemon
knight-net. On macOS they skip while the run loop holds a relay call on knight-net. The fetch
case runs on the lanes daemon anywhere.

Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-5 job.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_m3b_exit import knight_net  # noqa: F401 - fixture: knight-net's daemon, as the gate allows a browser call
from knight import approval, audit, container, daemons, images, lab, run

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

ROOT = Path(__file__).resolve().parents[2]
KEY = yaml.safe_load((ROOT / "lab" / "answers" / "botcheck.yaml").read_text(encoding="utf-8"))
PROFILE = "botcheck"
TARGET, PORT = KEY["host"], KEY["port"]
SERVICE = f"{lab.PROJECT}-botcheck-1"
# The signed rate and per_target 1, so the crawl's share is the rate: its requests come at least 1/RATE s apart.
RATE = 5
# The pacer holds each request to its slot; a server timestamp may read a little early for the clocks and the socket.
SLACK = 0.05
HUMAN = hashlib.sha256(KEY["titles"]["human"].encode("utf-8")).hexdigest()
# The browse and crawl cases go through the real gate, which runs a browser only on knight-net,
# so they take the M3b exit test's knight_net fixture (CI's stand-in on Linux, the Mac's VM with KNIGHT_NET_TESTS=1),
# sign the scope with web_daemon knight-net and start the page on that daemon. daemons.lanes() refuses a knight-net
# socket, so nothing here asks it once the stand-in links one. On macOS the run loop still holds every call behind the
# relay on knight-net until its daemon is measured (run.RELAY_KNIGHT_NET_UNMEASURED), so the cases skip there in its
# words until that hold is lifted; the fetch case needs no browser and runs on the lanes daemon anywhere.
MAC_RELAY_HOLD = "the run loop holds a call behind the relay on a Mac's knight-net until its daemon is measured"


def _compose(daemon: daemons.Daemon, *args: str) -> None:
    six = any(net.version == 6 for net in container.backend(daemon).lab_subnets())
    files = ["-f", str(lab.compose_file()), *(["-f", str(lab.ipv6_file())] if six else [])]
    out = livelab.docker("compose", "-p", lab.PROJECT, *files, "--profile", PROFILE, *args, daemon=daemon,
                         timeout=lab.WAIT_SECONDS + 60)
    assert out.returncode == 0, f"docker compose {' '.join(args[:1])} failed: {out.stderr.strip()[-500:]}"


def _lines(daemon: daemons.Daemon) -> list[dict[str, Any]]:
    out = livelab.docker("logs", SERVICE, daemon=daemon)
    assert out.returncode == 0, out.stderr[-500:]
    return [json.loads(line) for line in out.stdout.splitlines() if line.startswith("{")]


@contextmanager
def botcheck(daemon: daemons.Daemon) -> Iterator[None]:
    """The bot check page, up and healthy on `daemon` for one test, and removed after it."""
    _compose(daemon, "up", "--detach", "--wait", "--wait-timeout", str(lab.WAIT_SECONDS), "botcheck")
    try:
        yield
    finally:
        _compose(daemon, "rm", "--stop", "--force", "botcheck")


def _world(tmp_path: Path, daemon: daemons.Daemon, rootful: bool, **scope: Any) -> dict[str, Any]:
    eng = livelab.engagement("stealth")
    _, public, verified = livelab.signed(tmp_path, eng, targets=[TARGET], limits={"requests_per_second_per_target": RATE}, **scope)
    return {"eng": eng, "public": public, "verified": verified, "key": tmp_path / f"{eng}.key", "daemon": daemon,
            "rootful": rootful, "seen": len(_lines(daemon))}


@pytest.fixture
def lanes_world(tmp_path):
    """The page on the lanes daemon, for the fetch case, which needs no browser."""
    daemon = daemons.lanes()
    with botcheck(daemon):
        yield _world(tmp_path, daemon, False)


@contextmanager
def botcheck_net(daemon: daemons.Daemon) -> Iterator[None]:
    """The bot check page on knight-net's daemon, started with plain docker words, since its client has no compose
    plugin, from the image the knight-net export carries; removed after the test."""
    try:
        # Inside the try, so a page that started but never read healthy is still removed.
        lab.up_botcheck_net(daemon)
        yield
    finally:
        lab.down_botcheck_net(daemon)


@pytest.fixture
def world(knight_net, tmp_path):
    """The page on knight-net's daemon and a scope signed to run its web calls there (web_daemon knight-net)."""
    if sys.platform == "darwin":
        pytest.skip(MAC_RELAY_HOLD)
    net, words, lanes = knight_net
    if lanes is not None:
        # CI's stand-in: the knight-net socket names the lanes daemon, so the export's lab image is built there first.
        images.build_lab_image(images.NET_LAB_PAGE, daemon=lanes)
    with botcheck_net(net):
        # The gate runs the disguised crawl only on a target the signed scope's disguise_accepted
        # names, so the scope names the page, as a client that accepted the disguise would.
        yield _world(tmp_path, net, "--allow-rootful" in words, web_daemon="knight-net", disguise_accepted=[TARGET])


def call(w: dict[str, Any], tool: str, prof: str, run_id: str, **inputs: Any) -> dict[str, Any]:
    return {"engagement": w["eng"], "run_id": run_id, "lane": "web", "tool": tool, "profile": prof, "target": TARGET,
            "inputs": {"scheme": "http", "port": PORT, **inputs}}


def approved(w: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
    dry = run.execute(dict(c), w["verified"], w["public"], dry_run=True, allow_rootful=w["rootful"])
    assert dry.status == "dry_run", dry.reasons
    doc: dict[str, Any] = approval.sign(dry.call, w["verified"]["operator"], w["key"])
    return doc


def since(w: dict[str, Any]) -> list[dict[str, Any]]:
    return _lines(w["daemon"])[w["seen"]:]


def test_a_plain_fetch_reads_no_human_page(lanes_world):
    w = lanes_world
    result = run.execute(call(w, "scrapling", "fetch", "fetch-1", max_pages=5), w["verified"], w["public"])
    assert result.status == "done", result.reasons
    seen = since(w)
    # A fetch runs no script, so the page's script never reports: no /verdict line at all.
    assert seen and not [line for line in seen if line["path"] == "/verdict"], seen


def test_a_headless_browse_is_refused_by_the_server(world):
    c = call(world, "playwright", "browse", "browse-1", steps=[{"type": "open", "path": "/"}])
    result = run.execute(dict(c), world["verified"], world["public"], allow_rootful=world["rootful"])
    assert result.status in ("done", "failed"), result.reasons
    pages = [line for line in since(world) if line["path"] in KEY["pages"]]
    assert pages and all(line["status"] == 403 and "headless_agent" in line["server_signs"] for line in pages), pages
    assert not any(line.get("client_signs") == [] for line in since(world))


def test_the_disguised_crawl_reads_human_behind_its_relay_at_its_share(world):
    c = call(world, "stealth", "crawl", "crawl-1", pages=list(KEY["pages"]))
    # Signed only: the gate refuses the call with no approval typed for it.
    refused = run.execute(dict(c, run_id="crawl-0"), world["verified"], world["public"], allow_rootful=world["rootful"])
    # Refused for want of its own signature, not for any other reason.
    assert refused.status == "refused" and any("approv" in reason for reason in refused.reasons), refused.reasons
    result = run.execute(dict(c), world["verified"], world["public"], approval_doc=approved(world, c), allow_rootful=world["rootful"])
    assert result.status == "done", result.reasons
    assert [p["path"] for p in result.disguised_pages] == KEY["pages"]
    for p in result.disguised_pages:
        assert (p["status"], p["loaded"], p["title_sha256"], p["disguised"]) == (200, True, HUMAN, True), p
    entry = [e["data"] for e in audit.read(world["eng"]) if e["kind"] == "call" and e["data"]["run_id"] == "crawl-1"][-1]
    relay = entry["relay"]
    assert (relay["read_only"], relay["markers"], relay["complete"], relay["garbled"]) == (True, 1, True, False), relay
    seen = since(world)
    verdicts = [line for line in seen if line["path"] == "/verdict"]
    assert sorted(v["page"] for v in verdicts) == sorted(KEY["pages"]) and all(v["client_signs"] == [] for v in verdicts)
    assert all(line["server_signs"] == [] for line in seen), seen
    times = [datetime.fromisoformat(line["time"].replace("Z", "+00:00")).timestamp() for line in seen]
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    assert all(g >= 1 / RATE - SLACK for g in gaps), gaps


# --- The cap, a page that sets a cookie, a page that hangs ---------------------------


def crawled(w: dict[str, Any], run_id: str, pages: list[str]) -> Any:
    c = call(w, "stealth", "crawl", run_id, pages=pages)
    result = run.execute(dict(c), w["verified"], w["public"], approval_doc=approved(w, c), allow_rootful=w["rootful"])
    assert result.status == "done", result.reasons
    return result


def test_a_page_past_the_cap_stops_the_crawl_in_its_word_and_keeps_what_it_read(world):
    many, home = KEY["cases"]["cap"], KEY["pages"][0]
    result = crawled(world, "cap-1", [many, home])
    first, second = result.disguised_pages
    # Whichever handler saw the 513th request first, the crawl stopped in its own word (M1), and the page read before
    # the cap is kept (reach 2); the page after it was never asked for.
    assert {p["stopped"] for p in result.disguised_pages} == {"request_cap"}
    assert first["path"] == many and first["status"] == 200, first
    assert second["status"] is None and not [line for line in since(world) if line["path"] == home]


def test_a_page_that_sets_a_cookie_does_not_end_the_crawl_and_no_cookie_leaves(world):
    cookie = KEY["cases"]["cookie"]
    result = crawled(world, "cookie-1", [cookie, *KEY["pages"]])
    assert [p["status"] for p in result.disguised_pages] == [200, 200, 200], result.disguised_pages
    assert {p["stopped"] for p in result.disguised_pages} == {None}
    seen = since(world)
    assert [line["path"] for line in seen if line["path"] in KEY["pages"]] == KEY["pages"]
    assert not [line for line in seen if line["cookie"]], seen
    # The relay refused no request for a cookie: the jar was cleared before each one, so none reached the wall.
    # The target never sees a cookie either way, since the wall refuses one first; this is what shows the clearing.
    entry = [e["data"] for e in audit.read(world["eng"]) if e["kind"] == "call" and e["data"]["run_id"] == "cookie-1"][-1]
    refused = entry["relay"]["refused"]
    assert refused is not None and not [word for word in refused if str(word).startswith("read_only_refused")], refused


def test_a_page_that_hangs_costs_its_own_line_and_the_next_page_still_opens(world):
    hung, home = KEY["cases"]["hung"], KEY["pages"][0]
    result = crawled(world, "hung-1", [hung, home])
    stuck, after = result.disguised_pages
    assert (stuck["status"], stuck["loaded"], stuck["title_sha256"]) == (None, False, None), stuck
    assert (after["status"], after["loaded"], after["title_sha256"]) == (200, True, HUMAN), after


def test_a_page_the_relay_cut_at_its_cap_is_never_read_as_whole(world):
    # The relay's cut was read on the wire alone: no browser had shown what it makes of a reply that stops with no end mark. A page that
    # says it is too long is answered by the relay, and one that says nothing is cut; neither may read as a page that loaded.
    long, endless, home = KEY["cases"]["long"], KEY["cases"]["endless"], KEY["pages"][0]
    result = crawled(world, "large-1", [long, endless, home])
    said, cut, after = result.disguised_pages
    assert (said["status"], said["relay_shape"], said["title_sha256"]) == (None, 502, None), said
    assert cut["loaded"] is not True, cut
    assert (after["status"], after["loaded"], after["title_sha256"]) == (200, True, HUMAN), after
    entry = [e["data"] for e in audit.read(world["eng"]) if e["kind"] == "call" and e["data"]["run_id"] == "large-1"][-1]
    refused = entry["relay"]["refused"]
    assert refused.get("reply_over_max:length", 0) >= 1 and refused.get("reply_over_max:reply", 0) >= 1, refused
