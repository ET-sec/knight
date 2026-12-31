"""The disguised crawl on a Mac's knight-net, driven past the run loop, which holds every such crawl there until a run has shown
it (run.RELAY_CRAWL_UNSHOWN).

Runs on a Mac with knight-net started by `sandbox/vm/knight-net.sh start`. Opt in with KNIGHT_NET_TESTS=1, and name the tools
folder `knight tools install` wrote with KNIGHT_NET_TOOLS, such as ~/.knight/tools: its export carried the crawl's and the
relay's images to knight-net. The second case takes the listener of tests/live/test_net_egress_live.py,
KNIGHT_NET_EGRESS_TARGET and KNIGHT_NET_EGRESS_BANNER. With the switch set nothing here is skipped: what is missing fails in words.

Each case is one container.Docker.run on knight-net's daemon with a relaycall.Launch, so the guard, the real relay, read-only
with one marker drawn for the call, and the crawl start in the harness's own order, under the profile's own command line, seccomp
file and limits. Run it after test_net_isolation_live.py's owner rule has passed on the same knight-net.

- In the lab: three typed paths of Juice Shop, its front page, robots.txt and one file that is not there. One line for each, in
  order, with the lab's statuses, none held, the front page's title by its hash, the relay's counts within the crawl's own
  (run.stealth_relay_check), no request for another origin, no connection past the guard but the relay's, no container left.
- Off the lab: one page of the listener, through the net relay and the turn (daemons.open_route), on the approved address and
  port alone. Its banner by the hash of the body the relay recorded, the route's connections equal to the relay's dials, the
  route closed whole, and the listener not reached from knight-net afterwards.

It says nothing of a page that hangs. test_both_cases_command_lines_are_the_profiles builds both command lines with a stand-in
that starts nothing, so it runs on any machine.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

import livelab
from test_m3b_exit import knight_net, mac_tools  # noqa: F401 - fixture: knight-net's daemon with Juice Shop up on it
from knight import confine, container, daemons, guard, images, lab, netrelay, parse, parsers, profile, relaycall, run

# Each live case carries this marker; the test of the command lines carries none.
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_NET_TESTS") != "1" or sys.platform != "darwin",
    reason="set KNIGHT_NET_TESTS=1 on a Mac with knight-net running",
)

TARGET, PORT = "juice-shop.lab.test", 3000
# The front page, a page Juice Shop serves as text, and a file of /ftp it does not hold, by the extension its file
# route allows, so the lab answers 404 and not its 403 for a refused extension.
PAGES = ["/", "/robots.txt", "/ftp/knight-not-here.md"]
STATUSES = {"/": 200, "/robots.txt": 200, "/ftp/knight-not-here.md": 404}
# The crawl's share of a signed rate, as run.stealth_slots fills it: ten requests a second.
RATE = 10
# The lab's front page sets this title (the lab's recordings of Juice Shop v20.4.0).
JUICE_TITLE = "OWASP Juice Shop"
# The owner's listener off the lab: KNIGHT_NET_EGRESS_TARGET=<IPv4 address>:<port> and its one line,
# KNIGHT_NET_EGRESS_BANNER, which it answers every GET with.
LISTENER, BANNER = "KNIGHT_NET_EGRESS_TARGET", "KNIGHT_NET_EGRESS_BANNER"
# The pinned alpine sandbox/vm/provision-net.sh pulls, for the one check that the listener is not reached after.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
# The crawl's own --timeout and its container's limit: short, so the run ends in a few minutes.
TIMEOUT = 300


@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each live case's home seeded from the tools folder the owner names, as tests/test_m3b_exit.py seeds it on a Mac."""
    if any("KNIGHT_NET_TESTS=1" in str(mark.kwargs.get("reason", "")) for mark in request.node.iter_markers("skipif")):
        livelab.seed(monkeypatch, mac_tools())


NOT_LOADED = ("knight-net holds no stealth or relay image ({}); run `knight net images export`, then sandbox/vm/knight-net.sh "
              "build, and start again")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.fixture
def where(request: pytest.FixtureRequest) -> dict[str, Any]:
    """knight-net's daemon with Juice Shop up on it, an engagement of this test's own, the four images the call needs, and Juice
    Shop's address on the lab network. An image knight-net does not hold fails here in words, since a skip would read green."""
    try:
        net, _words, _lanes = request.getfixturevalue("knight_net")
    except images.NotInstalled as exc:
        pytest.fail(NOT_LOADED.format(exc), pytrace=False)
    eng = livelab.engagement("stealth-net")
    box = container.backend(net)
    prof = profile.load("web", "stealth", catalog_profile="crawl")
    try:
        image = box.image(prof, eng)
        relay_image = images.ensure(relaycall.FOLDER, daemon=net, engagement=eng)
    except images.NotInstalled as exc:
        pytest.fail(NOT_LOADED.format(exc), pytrace=False)
    out = livelab.docker("inspect", "--format",
                         f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', lab.NET_CONTAINER,
                         daemon=net, timeout=60)
    address = out.stdout.strip()
    assert out.returncode == 0 and address, f"Juice Shop holds no address on {lab.NETWORK}: {out.stderr.strip()[-300:]}"
    return world(net, eng, box, image, relay_image, box.guard_image(eng), box.holder_image(eng), address)


def world(net: Any, eng: str, box: Any, image: str, relay_image: str, guard_image: str, holder_image: str,
          address: str) -> dict[str, Any]:
    """What both cases run with: the daemon, the engagement, the backend, the stealth profile at the module's short
    timeout, the four images and Juice Shop's address. `where` makes it on knight-net; the preparation test makes it
    with stand-ins."""
    prof = profile.load("web", "stealth", catalog_profile="crawl")
    return {"net": net, "eng": eng, "box": box, "prof": profile.Profile({**prof.data, "timeout_seconds": TIMEOUT}),
            "image": image, "relay_image": relay_image, "guard_image": guard_image, "holder_image": holder_image,
            "address": address}


@dataclass(frozen=True)
class Prepared:
    """One crawl's call, up to the container's start: the profile, its command line, the isolation spec, the relay
    launch, and the names the test removes after."""

    prof: profile.Profile
    argv: list[str]
    isolation: container.Isolation
    relay: relaycall.Launch
    name: str


def prepare(w: dict[str, Any], pages: list[str], *, network: str = lab.NETWORK, address: str | None = None,
            port: int = PORT, target: str = TARGET) -> Prepared:
    """One crawl of `pages` behind its relay for `target` at `address` and `port`, prepared as the run loop prepares
    it: the profile's own argv from the inputs as typed, never from the checked values, which hold the page list as one word
    already; the seed as
    run.stealth_slots makes it, the rate, the profile's seccomp file by hash, and one random relay marker."""
    prof, address = w["prof"], address or w["address"]
    seed = hashlib.sha256(f"{w['eng']}\0crawl-1\0{target}".encode()).hexdigest()
    argv = prof.argv({"scheme": "http", "port": port, "pages": pages},
                     {"resolved_ip": address, "target": target, profile.STEALTH_SEED_SLOT: seed,
                      profile.STEALTH_RATE_SLOT: str(RATE)})
    deadline = datetime.now(UTC) + timedelta(seconds=TIMEOUT + 60)
    seccomp = hashlib.sha256(profile.seccomp_path(prof.seccomp).read_bytes()).hexdigest()
    isolation = container.Isolation(network, "stealth-net-live", w["eng"], "web", allowed=address, port=port,
                                    guard_image=w["guard_image"], holder_image=w["holder_image"],
                                    call_id=secrets.token_hex(16), attempt=1, deadline=deadline,
                                    until=deadline + timedelta(seconds=120), seccomp_sha256=seccomp)
    relay = run.relay_for(prof, w["relay_image"], address, port, target, (secrets.token_hex(16),))
    return Prepared(prof, argv, isolation, relay, f"knight-test-stealth-net-{secrets.token_hex(6)}")


def start(w: dict[str, Any], call: Prepared) -> container.Outcome:
    """The container backend's run of a prepared crawl, as Knight starts a call behind its relay."""
    return w["box"].run(call.prof, call.argv, w["image"], call.isolation, name=call.name, timeout=TIMEOUT,
                        relay=call.relay)


def crawl(w: dict[str, Any], pages: list[str], **where_to: Any) -> tuple[container.Outcome, str]:
    """One crawl of `pages`, prepared (prepare) and started (start). Returns the outcome and what `docker ps` found of
    the call's engagement once it was over, read before the test's own removal, so a container the harness left is seen."""
    call = prepare(w, pages, **where_to)
    name = call.name
    left = "unread"
    try:
        outcome = start(w, call)
        found = livelab.docker("ps", "-a", "-q", "--filter", f"label=knight.engagement={w['eng']}", daemon=w["net"],
                               timeout=60)
        left = found.stdout.strip() if found.returncode == 0 else f"unread: {found.stderr.strip()[-300:]}"
    finally:
        livelab.docker("rm", "-f", name, f"{name}-relay", f"{name}-guard", f"{name}-holder", daemon=w["net"])
    return outcome, left


def read_crawl(outcome: container.Outcome, pages: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The tool ran whole; its records by the real parser, one per typed path in order; the driver's own summary."""
    assert outcome.proc is not None, f"the crawl never ran: {outcome.stopped}"
    assert not outcome.unstopped, f"a container of the call may still stand: {outcome.cleanup}"
    assert outcome.proc.returncode == 0, f"the crawl did not end whole: {outcome.proc.stderr[-1500:]!r}"
    records = parsers.parse("stealth_crawl_v1", outcome.proc.stdout)
    parse.stealth_check(records, pages)
    assert [r["held"] for r in records] == [False] * len(pages), "an honest page read as held"
    assert {r["stopped"] for r in records} == {None}, "the crawl stopped before its last page"
    assert all(r["disguised"] for r in records), "a record is not marked disguised by the parser"
    agent = records[0]["user_agent"]
    assert parse.STEALTH_UA.fullmatch(agent) and "Chrome/" in agent and "Headless" not in agent, agent
    summary = json.loads(outcome.proc.stderr.decode().strip().splitlines()[-1])["summary"]
    assert "refusal" not in summary and summary["read_back"] == [] and summary["jar_failed"] == 0, summary
    return records, summary


def relay_held_to_the_crawl(outcome: container.Outcome, records: list[dict[str, Any]]) -> relaycall.Report:
    """The relay done whole, read-only, its counts held as the run loop holds a crawl's (run.stealth_relay_check), no
    request for another origin at it, and nothing past the guard but its own dials."""
    report = outcome.relay
    assert report is not None and report.complete and not report.garbled and not report.unstopped, report
    run.stealth_relay_check(records, {"counts": dict(report.counts), "refused": dict(report.refused)})
    at_relay = report.counts["requests_forwarded"] + report.counts["requests_refused"]
    job = records[0]["job_requests"]
    assert 0 < at_relay <= job, f"the relay counted {at_relay} requests and the crawl {job}"
    assert not [word for word in report.refused if str(word).startswith("authority_refused")], report.refused
    counts = outcome.relay_guard
    assert isinstance(counts, guard.Counts) and counts.v4 == report.counts["upstream_connections"], counts
    print(f"stealth on knight-net: crawl requests {job}, relay forwarded {report.counts['requests_forwarded']}, "
          f"refused {dict(report.refused)}")
    return report


@live
def test_the_disguised_crawl_reads_the_lab_behind_its_relay_on_knight_net(where):
    w = where
    # The crawl runs on knight-net's daemon, never the lanes daemon, as the gate allows a browser call.
    assert w["net"].on_knight_net, w["net"]
    outcome, left = crawl(w, PAGES)
    # The real parser reads the driver's lines: one per typed path, in order, none held, none stopped, the user agent
    # in a browser's shape, the driver's own summary clean (read_crawl).
    records, summary = read_crawl(outcome, PAGES)
    by_path = {r["path"]: r for r in records}
    assert {path: r["status"] for path, r in by_path.items()} == STATUSES, "the statuses are not the lab's"
    assert all(r["loaded"] for r in records), f"a page of the lab did not load in time (the VM's speed, run once more): {records}"
    # The front page is the lab's own: its title, read from the browser, by hash.
    assert by_path["/"]["title_sha256"] == sha(JUICE_TITLE), "the front page's title is not Juice Shop's"
    # The relay held to the crawl's own counts, nothing for another origin, nothing past the guard but its dials.
    relay_held_to_the_crawl(outcome, records)
    print(f"pages refused off the origin before they left: {summary['refused']}")
    # Nothing of the call was left on knight-net by the harness: read before the test's own removal.
    assert left == "", f"a container of the call was left: {left!r}"


@pytest.fixture
def listener() -> tuple[str, int, str]:
    """The owner's listener off the lab: its address, port and banner."""
    named, banner = os.environ.get(LISTENER, ""), os.environ.get(BANNER, "")
    if not named or not banner:
        pytest.fail(f"set {LISTENER}=<IPv4>:<port> and {BANNER} to the owner's listener", pytrace=False)
    address, _, port = named.rpartition(":")
    approved, to = netrelay.approved(address, int(port))
    assert to >= 1024, "the listener's port is a high port of its own, never a service the host already runs"
    return approved, to, banner


def reached(net: daemons.Daemon, address: str, port: int) -> str:
    """What one GET of the listener, sent by a container on knight-net's daemon, got: its body, or "" for a request that
    did not connect within five seconds."""
    script = f"wget -q -T 5 -O /tmp/0 http://{address}:{port}/ || : > /tmp/0; cat /tmp/0"
    out = livelab.docker("run", "--rm", "--label", f"knight.engagement={livelab.engagement('stealth-net-after')}",
                         ALPINE, "sh", "-c", script, daemon=net, timeout=120)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


@live
def test_the_disguised_crawl_reads_the_owners_listener_through_the_route_off_the_lab(listener, where):
    w = where
    address, port, banner = listener
    assert w["net"].on_knight_net, w["net"]
    # No call is open: nothing holds the net relay's port, and no turn stands.
    assert confine.relay_port_problems() == ([], []), "something holds the net relay's port; no call may run now"
    # Off the lab, a call's network is the egress bridge (run.network_for), made where the run loop makes it.
    guard.ensure_egress_network(daemon=w["net"])
    route = daemons.open_route(address, port)
    try:
        outcome, left = crawl(w, ["/"], network=guard.EGRESS_NETWORK, address=address, port=port, target=address)
    finally:
        route_counts, problems = daemons.close_route(route)
    assert problems == [], f"the route did not close whole: {problems}"

    # One line: the listener's answer, loaded, not held. Its page is the banner alone and sets no title, so the title
    # read from the browser is the empty title's hash.
    [record], _ = read_crawl(outcome, ["/"])
    assert (record["status"], record["loaded"], record["held"]) == (200, True, False), record
    assert record["title_sha256"] == sha(""), "the listener's page is the banner alone, with no title"
    # The banner, by hash: the body the relay recorded for the listener's page is the banner's line.
    report = relay_held_to_the_crawl(outcome, [record])
    entries = json.loads(report.capture)["log"]["entries"]
    bodies = {e["response"]["content"]["_sha256"] for e in entries
              if str(e["request"]["url"]).rstrip("/").endswith(f"{address}:{port}")}
    assert bodies & {sha(banner + "\n"), sha(banner)}, "the relay recorded no answer of the listener that is its banner"

    # The road: every connection the route carried was one of the relay's dials, and the listener answered.
    assert route_counts.get("connections", 0) == report.counts["upstream_connections"] >= 1, (route_counts, report.counts)
    assert route_counts.get("from_target", 0) > 0, route_counts
    # The route is gone after: no relay port held, no turn, and the listener is not reached from knight-net.
    assert confine.relay_port_problems() == ([], []) and confine.turn_problems() == []
    assert reached(w["net"], address, port) == "", "the listener is reached from knight-net with the route closed"
    assert left == "", f"a container of the call was left: {left!r}"


# --- both cases' command lines, with no docker and no lab ---------------------------------------------------------------


class RecordingBox:
    """A stand-in for the container backend: its run records what it is handed and starts nothing."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def run(self, *args: Any, **options: Any) -> None:
        self.calls.append((args, options))


@pytest.mark.parametrize("case", ["lab", "listener"])
def test_both_cases_command_lines_are_the_profiles(case):
    # Each case's call as the live test prepares and starts it, up to the container's start. The page list once went through the
    # profile twice, and the second time it was refused, so neither case could have begun.
    box = RecordingBox()
    w = world("net", "stealth-net-unit", box, "knight-stealth:stand-in", "knight-proxy:stand-in", "knight-guard:stand-in",
              "knight-holder:stand-in", "10.20.0.5")
    if case == "lab":
        pages, network, address, port, target = PAGES, lab.NETWORK, "10.20.0.5", PORT, TARGET
        call = prepare(w, pages)
    else:
        pages, network, address, port, target = ["/"], guard.EGRESS_NETWORK, "198.51.100.7", 8765, "198.51.100.7"
        call = prepare(w, pages, network=network, address=address, port=port, target=target)
    start(w, call)
    [(args, options)] = box.calls
    prof, argv, image, isolation = args
    seed = hashlib.sha256(f"stealth-net-unit\0crawl-1\0{target}".encode()).hexdigest()
    # The stealth profile's own command line, word for word: its tool, the address and name, the port, http, the short
    # timeout, the rate, the seed and the typed paths as one compact JSON array.
    assert prof.data["id"] == "stealth.crawl" and prof.timeout_seconds == TIMEOUT
    assert argv == ["stealth", "--address", address, "--host", target, "--port", str(port), "--scheme", "http",
                    "--timeout", str(TIMEOUT), "--rate", str(RATE), "--seed", seed,
                    "--pages", json.dumps(pages, separators=(",", ":"))], argv
    assert json.loads(argv[argv.index("--pages") + 1]) == pages
    # The image, the network, the one address and port the guard opens, the lane and the profile's seccomp file by hash.
    browser = hashlib.sha256(profile.seccomp_path("browser").read_bytes()).hexdigest()
    assert image == "knight-stealth:stand-in" and prof.seccomp == "browser"
    assert (isolation.network, isolation.allowed, isolation.port, isolation.lane, isolation.engagement) == (
        network, address, port, "web", "stealth-net-unit")
    assert isolation.seccomp_sha256 == browser and isolation.guard_image == "knight-guard:stand-in"
    # Started as Knight starts a call behind its relay: the module's timeout, its own name, and the relay for the one
    # address, port and name, read-only with one marker of its own.
    assert options["timeout"] == TIMEOUT and options["name"] == call.name
    relay = options["relay"]
    assert (relay.image, relay.spec.address, relay.spec.port, relay.spec.name) == (
        "knight-proxy:stand-in", address, port, target)
    assert len(relay.spec.markers) == 1 and relaycall.MARKER.fullmatch(relay.spec.markers[0])
