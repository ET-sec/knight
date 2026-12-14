"""src/knight/relaycall.py, Knight's side of the recording relay (17B's relay wiring, W2).

The relay's container beside a browser map call's tool: its spec held at its make, its command line, the ready event it
must give in read-only mode with the call's markers, the refusals and the capture it says on its standard output, and
its stop. A fake docker command line stands in for the daemon and the relay (proxy/relay.py's frames are W1b's, which
waits for the owner's yes on h11); files in its folder change what it says. Each test failed first: no module."""

from __future__ import annotations

import ast
import json
import os
import struct
import sys
from itertools import pairwise
from pathlib import Path

import pytest

import conftest
from knight import egress, relaycall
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
    sys.exit(1 if flag("kill_fails") else 0)
if args[0] == "ps":
    if flag("kill_fails"):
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
    event(ready=True, mode=said("mode").decode() if flag("mode") else "read_only", markers=markers)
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
    capture = said("capture.bin") if flag("capture.bin") else b'{"log":{"entries":[]}}'
    frame(b"C", capture)
    event(done=True, capture_bytes=len(capture) + (1 if flag("capture_lies") else 0), upstream_connections=1,
          bytes_to_target=10, bytes_from_target=20, requests_forwarded=1, requests_refused=2, tunnels=0,
          tunnels_refused=0, socket_channels=0)
sys.exit(0)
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


def assigned(tree: ast.Module, name: str) -> ast.expr:
    for node in tree.body:
        if isinstance(node, ast.Assign) and [t.id for t in node.targets if isinstance(t, ast.Name)] == [name]:
            return node.value
    raise AssertionError(f"proxy/relay.py assigns no {name}")


def test_the_relays_port_counts_and_patterns_are_the_relays_own_and_its_user_is_no_other_images():
    """The port's copies are held equal by a test, as the markers' are; the relay's user is one no other
    image takes, since the guard opens the call's address to that user alone."""
    tree = ast.parse((ROOT / "proxy" / "relay.py").read_text(encoding="utf-8"))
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
    through what it should have answered itself."""
    cli.set("after_ready.bin", said(refused="read_only_refused", shape="cookie") * 2
            + said(refused="read_only_refused", shape="marker") + said(refused="authority_refused", shape=None))
    report = start().close()
    assert report.complete
    assert report.refused == {"read_only_refused:cookie": 2, "read_only_refused:marker": 1, "authority_refused": 1}


@pytest.mark.parametrize("bad", [
    said(refused="read_only_refused", shape=None), said(refused="authority_refused", shape="cookie"),
    said(refused="unheard_of", shape=None), said(refused="read_only_refused", shape="teapot"),
    said(ready=True, mode="read_only", markers=2), said(refused="not_http"), out(b"Q", b"x"),
    out(b"C", b"x") + said(refused="not_http", shape=None), b"\x00\x00\x00\x00",
])
def test_a_relay_that_says_what_it_never_writes_after_ready_is_killed_and_its_report_garbled(cli, bad):
    cli.set("after_ready.bin", bad)
    report = start().close()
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


@pytest.mark.parametrize("case", ["past its cap", "a count that is not its own", "an error"])
def test_a_capture_past_its_cap_or_count_and_an_error_in_place_of_done_leave_the_call_not_complete(cli, monkeypatch, case):
    if case == "past its cap":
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
