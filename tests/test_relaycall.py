"""src/knight/relaycall.py, Knight's side of the recording relay (17B's relay wiring, W2).

The relay's container beside a browser map call's tool: its spec held at its make, its command line, the ready event it
must give in read-only mode with the call's markers, the refusals and the capture it says on its standard output, and
its stop. A fake docker command line stands in for the daemon and the relay (sandbox/proxy/relay.py's frames are W1b's, which
waits for the owner's yes on h11); files in its folder change what it says. Each test failed first: no module."""

from __future__ import annotations

import ast
import json
import os
import struct
import sys
import types
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

import pytest

import conftest
from knight import egress, guard, relaycall
from knight import broker as kbroker

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "knight/proxy@sha256:" + "0" * 64
FIELDS = {"address": "172.18.0.2", "port": 3000, "name": "juice-shop.lab.test",
          "markers": ("knight-canary-a1", "knight-canary-b2")}
SPEC = relaycall.Spec(**FIELDS)
LAUNCH = relaycall.Launch(SPEC, IMAGE)

FAKE_CLI = """#!@PYTHON@
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
while args and args[0] == "--host":
    args = args[2:]
def log(event):
    with open(os.path.join(HERE, "log.jsonl"), "a") as f:
        f.write(json.dumps({"event": event, "argv": sys.argv}) + "\\n")
def flag(name):
    return os.path.exists(os.path.join(HERE, name))
def said(name):
    with open(os.path.join(HERE, name), "rb") as f:
        return f.read()
def frame(kind, body):
    os.write(1, (1 + len(body)).to_bytes(4, "big") + kind + body)
def event(**fields):
    frame(b"E", json.dumps(fields, separators=(",", ":")).encode())
if args[0] == "kill":
    log("kill")
    sys.exit(1 if flag("kill_fails") or flag("created") else 0)
if args[0] == "ps":
    if flag("created" if "status=created" in args else "kill_fails"):
        print("0123456789ab")
    sys.exit(0)
if args[0] != "run" or "knight.role=relay" not in args:
    sys.exit(125)
log("relay_run")
if flag("before_ready.bin"):
    os.write(1, said("before_ready.bin"))
    while flag("hang"):
        time.sleep(0.05)
    sys.exit(0)
if not flag("no_ready"):
    markers = args.count("--marker") + (1 if flag("markers_off") else 0)
    cap = int(args[args.index("--max-requests") + 1]) + (1 if flag("cap_off") else 0)
    event(ready=True, mode=said("mode").decode() if flag("mode") else "read_only", markers=markers, max_requests=cap, call_max=int(args[args.index("--call-max") + 1]))
    while flag("after_ready.bin") and not flag("go"):
        time.sleep(0.01)
    if flag("after_ready.bin"):
        os.write(1, said("after_ready.bin"))
while os.read(0, 65536):
    pass
log("relay_eof")
while flag("stay"):
    time.sleep(0.05)
if flag("error"):
    event(error=said("error").decode())
elif not flag("no_ready"):
    capture = b"" if flag("no_capture") else said("capture.bin") if flag("capture.bin") else b'{"log":{"entries":[]}}'
    if capture:
        frame(b"C", capture)
    event(done=True, capture_bytes=len(capture) + (1 if flag("capture_lies") else 0), upstream_connections=1,
          bytes_to_target=10, bytes_from_target=20, requests_forwarded=1, requests_refused=2, tunnels=0,
          tunnels_refused=0, socket_channels=0)
sys.exit(int(said("exit_code")) if flag("exit_code") else 0)
"""


class Cli:
    def __init__(self, folder):
        self.folder = folder

    def names(self):
        path = self.folder / "log.jsonl"
        return [json.loads(line)["event"] for line in path.read_text().splitlines()] if path.exists() else []

    def set(self, name, data=b""):
        (self.folder / name).write_bytes(data)


@pytest.fixture
def cli(tmp_path, monkeypatch):
    folder = tmp_path / "cli"
    folder.mkdir()
    script = folder / "docker"
    script.write_text(FAKE_CLI.replace("@PYTHON@", sys.executable))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")
    return Cli(folder)


def out(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 1 + len(body)) + kind + body


def said(**fields) -> bytes:
    return out(b"E", json.dumps(fields, separators=(",", ":")).encode())


def start(**over) -> relaycall.Handle:
    return relaycall.start(over.pop("launch", LAUNCH), daemon=conftest.TEST_DAEMON, name="knight-abc",
                           guard_name="knight-abc-guard", run_id="r1", engagement="lab-001", lane="web", **over)


def start_then_say(cli) -> relaycall.Report:
    """Start the relay, and only then let it say after_ready.bin, so what it says comes once start() has returned and is
    its close's to judge; a relay that garbles before start returns is refused there."""
    (cli.folder / "go").unlink(missing_ok=True)
    handle = start()
    cli.set("go")
    return handle.close()


def assigned(tree: ast.Module, name: str) -> ast.expr:
    for node in tree.body:
        if isinstance(node, ast.Assign) and [t.id for t in node.targets if isinstance(t, ast.Name)] == [name]:
            return node.value
    raise AssertionError(f"sandbox/proxy/relay.py assigns no {name}")


def test_the_relays_port_counts_and_patterns_are_the_relays_own_and_its_user_is_no_other_images():
    """The port's copies are held equal by a test, as the markers' are; the relay's user is one no other
    image takes, since the guard opens the call's address to that user alone."""
    tree = ast.parse((ROOT / "sandbox/proxy" / "relay.py").read_text(encoding="utf-8"))
    assert ast.literal_eval(assigned(tree, "DEFAULT_LISTEN_PORT")) == relaycall.PORT
    assert ast.literal_eval(assigned(tree, "COUNTS")) == relaycall.COUNTS
    for name, ours in (("NAME_RE", relaycall.NAME), ("MARKER_RE", relaycall.MARKER)):
        compiled = assigned(tree, name)
        assert isinstance(compiled, ast.Call) and ast.literal_eval(compiled.args[0]) == ours.pattern
    # Each image's user by its number alone, so a `USER` line that names no group is read too.
    users = {egress.UID.split(":")[0], kbroker.UID.split(":")[0]}
    dockerfiles = [p for p in ROOT.rglob("Dockerfile") if not any(part.startswith(".") for part in p.relative_to(ROOT).parts)]
    for dockerfile in dockerfiles:
        if dockerfile.parent.name != "proxy":
            words = (line.split() for line in dockerfile.read_text(encoding="utf-8").splitlines())
            users |= {said[1].split(":")[0] for said in words if len(said) > 1 and said[0] == "USER"}
    assert len(dockerfiles) >= 30 and relaycall.UID.split(":")[0] not in users


@pytest.mark.parametrize("field, value", [
    ("address", "127.0.0.1"), ("address", "::1"), ("address", "0.0.0.0"), ("address", "224.0.0.1"),
    ("address", "::ffff:172.18.0.2"), ("address", "172.18.0.02"), ("address", "juice-shop.lab.test"),
    ("port", 0), ("port", 65536), ("port", True), ("port", "3000"),
    ("name", "Juice-Shop.lab.test"), ("name", "a..b"), ("name", ""),
    ("scheme", "https"),
    ("markers", ()), ("markers", ["knight-canary-a1"]), ("markers", ("short",)),
    ("markers", ("knight-canary-a1", "knight-canary-a1")),
    ("markers", tuple(f"knight-canary-{i:03}" for i in range(relaycall.MAX_MARKERS + 1))),
])
def test_a_spec_the_relay_would_not_take_is_refused_at_its_make(field, value):
    """The spec takes http alone, and an address the egress proxy's spec would refuse."""
    with pytest.raises(relaycall.RelayError, match="the relay's spec is refused"):
        relaycall.Spec(**{**FIELDS, field: value})


def test_the_relays_command_line_holds_its_flags_labels_user_and_each_marker_once():
    """Egress's flags, the call's labels with knight.role=relay, its own user, and words
    that name no mode, so it runs read-only, with each of the call's markers once."""
    cmd = relaycall.argv(SPEC, daemon=conftest.TEST_DAEMON, name="knight-abc", image=IMAGE, guard_name="knight-abc-guard",
                         run_id="r1", engagement="lab-001", lane="web", call_id=None, attempt=None, deadline=None)
    words = cmd[cmd.index("run") + 1:]
    head = words[:words.index(IMAGE)]
    for pair in (("--log-driver", "none"), ("--name", "knight-abc-relay"), ("--label", "knight.run=r1"),
                 ("--label", "knight.engagement=lab-001"), ("--label", "knight.role=relay"), ("--label", "knight.lane=web"),
                 ("--network", "container:knight-abc-guard"), ("--cap-drop", "ALL"),
                 ("--security-opt", "no-new-privileges:true"), ("--tmpfs", relaycall.TMP), ("--user", relaycall.UID),
                 ("--memory", relaycall.MEMORY), ("--memory-swap", relaycall.MEMORY), ("--pids-limit", relaycall.PIDS),
                 ("--cpus", "1"), ("--ulimit", "core=0")):
        assert pair in pairwise(head), pair
    assert {"-i", "--rm", "--read-only"} <= set(head)
    assert not {"-d", "--detach", "-p", "--publish", "-P", "-v", "--volume", "--mount", "--privileged", "--cap-add"} & set(head)
    tail = words[words.index(IMAGE) + 1:]
    assert tail == relaycall.relay_args(SPEC)
    assert not {"--pass-credentials", "--read-only", "--capture"} & set(tail)
    assert [tail[i + 1] for i, word in enumerate(tail) if word == "--marker"] == list(SPEC.markers)
    assert ("--listen-port", str(relaycall.PORT)) in pairwise(tail) and ("--scheme", "http") in pairwise(tail)


def test_the_relay_says_ready_and_at_its_stop_hands_its_capture_and_its_counts(cli):
    """Ready before the tool; stopped by its closed standard input, no kill; the capture
    kept whole as bytes; the report the same however often it is asked."""
    handle = start()
    assert handle.ready and cli.names() == ["relay_run"]
    report = handle.close()
    assert (report.complete, report.unstopped, report.garbled, report.error) == (True, False, False, None)
    assert report.capture == b'{"log":{"entries":[]}}' and report.refused == {}
    assert report.counts == {"upstream_connections": 1, "bytes_to_target": 10, "bytes_from_target": 20, "requests_forwarded": 1,
                             "requests_refused": 2, "tunnels": 0, "tunnels_refused": 0, "socket_channels": 0}
    assert cli.names() == ["relay_run", "relay_eof"] and handle.close() is report


def test_its_refusals_are_counted_by_word_and_a_read_only_refusal_by_its_shape_too(cli):
    """The shape beside the word, since a cookie is the known race and every other shape says wall 1 let
    through what it should have answered itself. Every refusal names a shape, and one
    that is not read-only's, such as an upstream dial that failed, is counted by its word, never garbled."""
    cli.set("after_ready.bin", said(refused="read_only_refused", shape="cookie") * 2
            + said(refused="read_only_refused", shape="marker") + said(refused="authority_refused", shape="host")
            + said(refused="upstream_failed", shape="dial") + said(refused="connect_in_tunnel", shape="connect"))
    report = start_then_say(cli)
    assert report.complete
    assert report.refused == {"read_only_refused:cookie": 2, "read_only_refused:marker": 1, "authority_refused": 1,
                              "upstream_failed": 1, "connect_in_tunnel": 1}


@pytest.mark.parametrize("bad", [
    said(refused="read_only_refused", shape=None), said(refused="authority_refused", shape="Not a word"),
    said(refused="unheard_of", shape="dial"), said(refused="read_only_refused", shape="teapot"),
    said(ready=True, mode="read_only", markers=2), said(refused="not_http"), out(b"Q", b"x"),
    out(b"C", b"x") + said(refused="not_http", shape="first_byte"), b"\x00\x00\x00\x00",
    # A word that is a list or an object, which no lookup may hash.
    said(refused=[], shape="dial"), said(refused={}, shape="dial"), said(refused="not_http", shape=["first_byte"]),
])
def test_a_relay_that_says_what_it_never_writes_after_ready_is_killed_and_its_report_garbled(cli, bad):
    cli.set("after_ready.bin", bad)
    report = start_then_say(cli)
    assert report.garbled and not report.complete and report.capture == b"" and report.counts == {}
    assert "kill" in cli.names()


@pytest.mark.parametrize("case", ["another mode", "other markers", "silent", "garbage", "ends", "error"])
def test_a_relay_that_is_not_ready_as_it_was_launched_is_killed_and_refused_before_the_tool(cli, monkeypatch, case):
    """The ready event names the mode and the markers, and a relay that names others runs as no call asked:
    killed, and the call refused before its tool starts."""
    monkeypatch.setattr(relaycall, "READY_SECONDS", 0.5)
    if case == "another mode":
        cli.set("mode", b"pass_credentials")
    elif case == "other markers":
        cli.set("markers_off")
    elif case == "silent":
        cli.set("no_ready")
    elif case == "garbage":
        cli.set("before_ready.bin", b"\x00\x00\x00\x02Zx")
        cli.set("hang")
    elif case == "ends":
        cli.set("before_ready.bin")
    else:
        cli.set("before_ready.bin", said(error="thread_refused"))
    with pytest.raises(relaycall.RelayError) as raised:
        start()
    # A relay that said an error ended by itself: only the others are killed by name.
    assert raised.value.left is None and ("kill" in cli.names()) is (case != "error")
    assert ("thread_refused" in str(raised.value)) is (case == "error")


# A done that says capture_bytes 0 after no C frame matched the
# empty capture it counted, so the call read as complete with no capture, and could end done. sandbox/proxy/relay.py hands on an
# HTTP Archive (HAR) document, never empty, before its done, so a done with no capture is a frame it never writes. Failed before: complete.
@pytest.mark.parametrize("case", ["past its cap", "a count that is not its own", "an error", "no capture"])
def test_a_capture_past_its_cap_or_count_and_an_error_in_place_of_done_leave_the_call_not_complete(cli, monkeypatch, case):
    if case == "no capture":
        cli.set("no_capture")
    elif case == "past its cap":
        monkeypatch.setattr(relaycall, "CAPTURE_MAX", 8)
        cli.set("capture.bin", b"x" * 9)
    elif case == "a count that is not its own":
        cli.set("capture_lies")
    else:
        cli.set("error", b"call_failed")
    report = start().close()
    assert not report.complete and report.counts == {}
    assert report.garbled is (case != "an error") and report.error == ("call_failed" if case == "an error" else None)


def test_a_relay_that_stays_past_its_stop_is_killed_and_a_kill_the_daemon_does_not_confirm_is_unstopped(cli):
    """A relay whose stop is not confirmed is named as left, so the guard can be told to drop first."""
    cli.set("stay")
    cli.set("kill_fails")
    report = start().close(seconds=0.5)
    assert report.unstopped and not report.complete and "kill" in cli.names()


def test_a_launch_that_is_no_relay_launch_starts_nothing(cli):
    for launch in (object(), relaycall.Launch(SPEC, ""), relaycall.Launch("spec", IMAGE)):
        with pytest.raises(relaycall.RelayError, match="a relaycall.Spec and the name of its image"):
            start(launch=launch)
    assert cli.names() == []


def test_the_refusal_words_and_read_only_shapes_are_the_relays_own():
    """The words sandbox/proxy/relay.py refuses a request with (each Refused it builds, and
    not_http's two), and the shapes of its read_only check, read from its source, as the port and counts are."""
    tree = ast.parse((ROOT / "sandbox/proxy" / "relay.py").read_text(encoding="utf-8"))
    words, shapes = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Refused" and node.args:
            if isinstance(node.args[0], ast.Constant):
                words.add(node.args[0].value)
        if isinstance(node, ast.FunctionDef) and node.name == "not_http":
            words |= {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        if isinstance(node, ast.FunctionDef) and node.name == "read_only":
            shapes |= {n.value.value for n in ast.walk(node) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant)
                       and [t.id for t in n.targets if isinstance(t, ast.Name)] == ["shape"] and isinstance(n.value.value, str)}
    assert words == set(relaycall.REFUSALS) and len(relaycall.REFUSALS) == len(words)
    assert shapes == set(relaycall.READ_ONLY_SHAPES) and len(relaycall.READ_ONLY_SHAPES) == len(shapes)


def test_a_capture_of_exactly_its_cap_is_whole_and_a_refusal_past_the_request_cap_garbles(cli, monkeypatch):
    """Each cap at its edge."""
    monkeypatch.setattr(relaycall, "CAPTURE_MAX", 8)
    cli.set("capture.bin", b"x" * 8)
    report = start().close()
    assert report.complete and report.capture == b"x" * 8
    monkeypatch.setattr(relaycall, "MAX_REQUESTS", 2)
    cli.set("after_ready.bin", said(refused="not_http", shape="first_byte") * 2)
    assert start_then_say(cli).refused == {"not_http": 2}
    cli.set("after_ready.bin", said(refused="not_http", shape="first_byte") * 3)
    assert start_then_say(cli).garbled


def test_a_relay_created_and_not_yet_started_at_a_ready_timeout_is_named_as_left(cli, monkeypatch):
    """docker run makes a container, then starts it; a kill between the two fails, and a
    docker ps of running containers alone would read the relay as gone just before it starts."""
    monkeypatch.setattr(relaycall, "READY_SECONDS", 0.5)
    cli.set("no_ready")
    cli.set("created")
    with pytest.raises(relaycall.RelayError) as raised:
        start()
    assert raised.value.left == "docker kill exited with 1, and docker ps lists it created, about to start"


def test_a_relay_whose_command_line_exits_other_than_0_after_done_is_killed_by_name_and_checked(cli):
    """A docker command line that ended any other way may have lost the daemon while the
    container lives, so the relay is gone only once a kill by name, or its check, says so."""
    cli.set("exit_code", b"3")
    report = start().close()
    assert report.complete and not report.unstopped and "kill" in cli.names()


def test_a_start_that_fails_any_other_way_kills_the_relay_by_name(cli, monkeypatch):
    """Whatever goes wrong once the relay's docker command line runs, it is killed by
    name before the error goes up, as a RelayError that carries the kill's answer."""
    def broken(handle, shown):
        raise ValueError("no ready")

    monkeypatch.setattr(relaycall, "_await_ready", broken)
    with pytest.raises(relaycall.RelayError, match=r"failed as it started \(ValueError\) and was killed$") as raised:
        start()
    assert raised.value.left is None and "kill" in cli.names()


class Unstarted:
    """A docker command line that never ran, for a Handle whose frames a test hands it itself."""

    stdin = stdout = stderr = None

    def kill(self):
        pass


@pytest.mark.parametrize("after", [out(b"Q", b"x"), said(error="call_failed"), None])
def test_a_relay_that_garbles_errs_or_ends_after_its_ready_is_not_ready(cli, after):
    """Ready holds only while the relay has said nothing since that ended it, so a start
    that wakes after a garble, an error or the end of the output refuses the relay instead of starting the tool."""
    handle = relaycall.Handle(Unstarted(), "knight-abc-relay", conftest.TEST_DAEMON, SPEC)
    handle._take(b"E", said(ready=True, mode="read_only", markers=2, max_requests=SPEC.max_requests, call_max=SPEC.call_max)[5:])
    assert handle.ready
    if after is None:
        with handle._lock:
            handle._eof = True
    else:
        handle._take(after[4:5], after[5:])
    assert not handle.ready


def test_the_relays_labels_name_its_call_so_a_sweep_by_call_finds_it():
    """The call's id, attempt and deadline, as guard.call_labels gives them."""
    deadline = datetime(2030, 1, 1, tzinfo=UTC)
    cmd = relaycall.argv(SPEC, daemon=conftest.TEST_DAEMON, name="knight-abc", image=IMAGE, guard_name="knight-abc-guard",
                         run_id="r1", engagement="lab-001", lane="web", call_id="0123456789abcdef", attempt=2, deadline=deadline)
    head = cmd[:cmd.index(IMAGE)]
    labels = guard.call_labels("0123456789abcdef", 2, deadline)
    assert labels and all(pair in pairwise(head) for pair in zip(labels[::2], labels[1::2], strict=True))


# Two more edges of the relay's end. The relay took MAX_REQUESTS whatever the call; the
# spec now carries the cap the harness hands it, on the relay's command line, held to 1 to MAX_REQUESTS, and a browser
# map's is the mapper's own cap and room for refusals. Failed before: Spec had no max_requests and the words no
# --max-requests.
def test_the_spec_carries_the_request_cap_onto_the_relays_command_line():
    assert SPEC.max_requests == relaycall.MAX_REQUESTS
    capped = relaycall.Spec(**{**FIELDS, "max_requests": relaycall.MAP_MAX_REQUESTS})
    words = relaycall.relay_args(capped)
    assert ("--max-requests", str(relaycall.MAP_MAX_REQUESTS)) in pairwise(words) and words.count("--max-requests") == 1
    for bad in (0, relaycall.MAX_REQUESTS + 1, True, "576"):
        with pytest.raises(relaycall.RelayError, match="request cap"):
            relaycall.Spec(**{**FIELDS, "max_requests": bad})
    # The mapper's own cap, containers/browser/browse.py's MAX_REQUESTS, is the one the harness counts on.
    browse = (Path(__file__).resolve().parents[1] / "containers/browser" / "browse.py").read_text()
    assert f"MAX_REQUESTS = {relaycall.MAP_REQUESTS}  #" in browse
    assert relaycall.MAP_MAX_REQUESTS == relaycall.MAP_REQUESTS + relaycall.MAP_REFUSAL_ROOM < relaycall.MAX_REQUESTS


# A kill that failed named the daemon's own words in `left`, which reaches the audit chain. It names what failed in
# fixed words now. Failed before: the daemon's line was in it.
def test_a_failed_kill_names_what_failed_in_fixed_words_never_the_daemons_own(monkeypatch):
    from knight import daemons

    said = "THE DAEMON'S OWN LINE"

    def run(*args, **kwargs):
        raise OSError(said)

    def ps(*args, **kwargs):
        raise daemons.DaemonError(said)

    monkeypatch.setattr(relaycall.subprocess, "run", run)
    monkeypatch.setattr(relaycall.daemons, "running", ps)
    left = relaycall._kill(conftest.TEST_DAEMON, "knight-abc-relay")
    assert left == "docker kill could not run (OSError), and docker ps could not say whether it still runs"
    assert said not in left



# The relay's ready event names its request cap, held to the spec's, so a relay that runs another
# cap than the one the exec hash binds is refused before the tool. Failed before: a ready event naming no cap was
# taken, and one naming another cap was taken too.
def test_a_relay_whose_ready_names_another_request_cap_is_refused_before_the_tool(cli):
    cli.set("cap_off")
    with pytest.raises(relaycall.RelayError):
        start()
    assert "kill" in cli.names()


# Handle._begin's branch for a host that gives no reader thread: the relay is killed, a reader that
# started is told to stop, and the start is refused in fixed words. Failed before: no test reached the branch.
def test_a_relay_whose_reader_thread_cannot_start_is_killed_and_refused(cli, monkeypatch):
    import threading

    real = threading.Thread.start

    def start_thread(self):
        if self.name == "knight-relay-err":
            raise RuntimeError("can't start new thread")
        real(self)

    monkeypatch.setattr(threading.Thread, "start", start_thread)
    with pytest.raises(relaycall.RelayError, match="could not start a reader thread") as raised:
        start()
    assert "kill" in cli.names() and raised.value.left is None


# The harness kept the relay's word and dropped its shape, so a request never sent was told as a reply cut.
# A variant's two runs share one relay. Each failed before.
def test_a_cut_is_counted_by_its_shape_and_a_request_never_sent_apart(cli):
    handle = relaycall.Handle(types.SimpleNamespace(stdout=None, stderr=None), "call-relay", None, SPEC)
    ready = {"ready": True, "mode": "read_only", "markers": len(SPEC.markers), "max_requests": SPEC.max_requests, "call_max": SPEC.call_max}
    said = lambda **e: json.dumps(e, separators=(",", ":")).encode()  # noqa: E731
    assert handle._count(b"E", said(**ready))
    for shape in ("length", "reply", "call", "unsent", "unsent"):
        assert handle._count(b"E", said(refused="reply_over_max", shape=shape)), shape
    assert not handle._count(b"E", said(refused="reply_over_max", shape="bytes"))
    assert handle._refused == {"reply_over_max:length": 1, "reply_over_max:reply": 1, "reply_over_max:call": 1, "reply_over_max:unsent": 2}
    assert relaycall.over(dict(handle._refused)) == relaycall.Over(3, 2)
    for none in ({}, None, "x", {"upstream_failed": 3}, {"reply_over_max": 4}, {"reply_over_max:reply": "3", "reply_over_max:unsent": True, 7: 1}):
        assert relaycall.over(none) == relaycall.Over(0, 0) and not any(relaycall.over(none)), none


def test_the_spec_carries_the_calls_cap_on_bytes_and_a_relay_that_names_another_is_not_ready():
    assert SPEC.call_max == relaycall.CALL_MAX and ("--call-max", str(relaycall.CALL_MAX)) in pairwise(relaycall.relay_args(SPEC))
    for bad in (0, relaycall.CALL_MOST + 1, True, "9"):
        with pytest.raises(relaycall.RelayError, match="cap on bytes"):
            relaycall.Spec(**{**FIELDS, "call_max": bad})
    for change in ({"call_max": SPEC.call_max + 1}, {}):
        handle = relaycall.Handle(types.SimpleNamespace(stdout=None, stderr=None), "call-relay", None, SPEC)
        event = {"ready": True, "mode": "read_only", "markers": len(SPEC.markers), "max_requests": SPEC.max_requests, **change}
        assert not handle._count(b"E", json.dumps(event, separators=(",", ":")).encode()), change
