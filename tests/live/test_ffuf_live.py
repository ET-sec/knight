"""ffuf's two profiles, `dir` and `params`, against the bundled lab's Juice Shop on the CI runner's stand-in for knight-net.

Each call is real `knight run` work: exploit class, so it runs on knight-net alone and under its own signed approval,
which `knight approve --call` writes here with the test's own operator key. The fixture and the capture's reader are
those of tests/test_m3b_exit.py.

Juice Shop answers a name it does not have with its start page and status 200. So every word of a list gets an answer
that looks like a find, and the wrapper (containers/ffuf/guess.py) may report only what differs from that page. The
tests hold what must be true of a run whatever the site answers: a run that says it is whole left out no word, a run
that is not says so, no call sends more than the number its approval names, and with a capture the requests counted on
the wire are the wrapper's own count, all to the one address and port the gate approved. A call the wrapper refuses
sends nothing, and still counts as a call that was started and failed: the gate had allowed it.

Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-5 job. The counting on the wire has a test of its own that needs no lab.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import livelab
import sealed
import witness
from knight import cli, records
from test_m3b_exit import approve, call_entries, flushed, gateways, knight_net, lab_hosts, mac_tools, witnessed  # noqa: F401 - a fixture and what it needs

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

TARGET, PORT = "juice-shop.lab.test", 3000
SITE = f"http://{TARGET}:{PORT}"
# What a scope that names no rate gives as well, so the longest call here takes minutes at most.
LIMITS = {"requests_per_second_per_target": 50}


@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """As tests/test_m3b_exit.py seeds its homes: livelab's install on Linux, the owner's tools folder on macOS."""
    if livelab.lab_test(request.node):
        files = mac_tools() if sys.platform == "darwin" else livelab.installed_tools(request.getfixturevalue("tmp_path_factory"))
        livelab.seed(monkeypatch, files)


@dataclass(frozen=True)
class Ran:
    """One finished `knight run`: its exit code, its chain entry's data, its sealed record and what the tool wrote on
    standard error, and the GET requests the capture shows, None without a capture."""

    code: int
    said: dict[str, Any]
    body: dict[str, Any]
    stderr: str
    on_the_wire: int | None


def asked(packets: Iterable[witness.Packet], address: str, port: int, not_ours: set[str]) -> int:
    """How many GET requests Knight's side sent to `address` on `port`. The capture listens on every interface, so one
    packet stands in it once for each it crosses: the same source port with the same bytes is one request. Every request
    is a connection of its own and its head goes out in one write, so the first packet that carries data begins it."""
    return len({(p.src, p.sport, p.payload) for p in packets
                if p.src not in not_ours and (p.proto, p.dst, p.dport) == (witness.TCP, address, port) and p.payload.startswith(b"GET ")})


def ran(knight_net: Any, tmp_path: Path, profile: str, **inputs: Any) -> Ran:  # noqa: F811 - the fixture's value
    _net, flags, lanes = knight_net
    eng = run_id = livelab.engagement(f"ffuf-{profile}")
    path, public, _ = livelab.signed(tmp_path, eng, web_daemon="knight-net", limits=LIMITS)
    call = tmp_path / f"{run_id}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": "ffuf", "profile": profile, "target": TARGET,
                                "inputs": {"scheme": "http", "port": PORT, **inputs}}))
    signed = approve(path, public, call, tmp_path / f"{run_id}-approval.json")
    start_ns = time.time_ns()
    code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), "--approval", str(signed), *flags])
    (entry,) = call_entries(eng, run_id)
    said = entry["data"]
    _head, vouched = records.open(eng).vouched_records(statuses=("done", "failed"), run_id=run_id)
    bodies = [body for _entry, _data, body in vouched]
    assert len(bodies) == 1, f"the call left {len(bodies)} finished records: status {said['status']}, {said['reasons']}"
    (body,) = bodies
    digest = body.get("stderr_sha256")
    stderr = sealed.evidence_bytes(eng, digest).decode("utf-8", "replace") if isinstance(digest, str) else ""
    pcap = witness.capture_path(os.environ)
    count = None
    if pcap is not None:
        address = said["resolved_address"]
        window = [p for p in flushed(pcap, address, lanes) if p.ns >= start_ns]
        not_ours = lab_hosts(lanes) | gateways(lanes)
        count = asked(window, address, PORT, not_ours)
        if count:
            # Everything Knight's side sent went to the address and port the gate approved.
            witnessed(eng, run_id, start_ns, PORT, lanes, window)
        else:
            # No request means no connection either.
            assert [p for p in window if p.dst == address and p.src not in not_ours] == []
    return Ran(code, said, body, stderr, count)


def whole_or_says_why(done: Ran) -> dict[str, Any]:
    """The summary of a run that finished, after what must hold for each: it never passes its own bound, the capture
    shows the requests it counted, and it gives a reason exactly when words are missing."""
    assert (done.code, done.said["status"], done.body["exit_code"]) == (0, "done", 0), (done.said["reasons"], done.stderr)
    guess = done.body["path_guess"]
    assert 0 < guess["requests_sent"] <= guess["requests_at_most"], guess
    assert done.on_the_wire in (None, guess["requests_sent"]), (done.on_the_wire, guess)
    assert (guess["cut"] == 0) is (guess["why"] is None), guess
    return guess


@live
def test_dir_with_the_common_list_finds_juice_shops_own_pages_and_leaves_out_no_word(knight_net, tmp_path):  # noqa: F811
    done = ran(knight_net, tmp_path, "dir")
    guess = whole_or_says_why(done)
    assert (guess["cut"], guess["why"], guess["folders"]) == (0, None, 1), guess
    found = {record["url"]: record for record in done.body["paths"]}
    # Two pages Juice Shop serves by name; tests/fixtures/ffuf/ac.of-json.json is a run by hand that found both.
    assert {f"{SITE}/robots.txt", f"{SITE}/metrics"} <= set(found), sorted(found)
    # Nearly every word gets the start page with status 200, so a run that told nothing apart would name nearly all.
    assert len(found) < guess["words"] / 2, sorted(found)


@live
def test_a_call_that_could_pass_its_max_requests_is_refused_by_the_wrapper_and_sends_nothing(knight_net, tmp_path):  # noqa: F811
    refused = ran(knight_net, tmp_path, "dir", max_requests=100)
    assert (refused.code, refused.said["status"], refused.body["exit_code"]) == (1, "failed", 2), (refused.said["reasons"], refused.stderr)
    assert refused.stderr.startswith("guess: this call could send ") and " requests, more than the 100 it may; " in refused.stderr, refused.stderr
    assert not refused.body.get("paths") and "path_guess" not in refused.body
    assert refused.on_the_wire in (None, 0)


@live
def test_a_recursion_goes_into_a_folder_that_is_there_and_stays_under_its_number(knight_net, tmp_path):  # noqa: F811
    most = 9000
    done = ran(knight_net, tmp_path, "dir", recursion="default", depth=2, max_requests=most)
    guess = whole_or_says_why(done)
    assert guess["requests_at_most"] <= most and 2 <= guess["folders"] <= 21, guess
    # assets is a folder of Juice Shop's own files: the server redirects to it with a slash behind it, and it holds public.
    assert f"{SITE}/assets/public" in {record["url"] for record in done.body["paths"]}, sorted(record["url"] for record in done.body["paths"])


@live
def test_params_on_the_product_search_ends_calibrated_or_says_it_is_not(knight_net, tmp_path):  # noqa: F811
    done = ran(knight_net, tmp_path, "params", page="/rest/products/search")
    if done.said["status"] == "failed":
        # The one failure that may stand: the site's answers could not be told apart. It holds no find and no summary.
        assert (done.code, done.body["exit_code"]) == (1, 2) and done.stderr.startswith("not calibrated: "), (done.said["reasons"], done.stderr)
        assert not done.body.get("paths") and "path_guess" not in done.body
        return
    guess = whole_or_says_why(done)
    # The search takes its term in q. A run that says it is whole has asked for it and so has found it.
    if guess["cut"] == 0:
        assert "q" in {record["word"] for record in done.body["paths"]}, done.body["paths"]


def test_a_request_is_counted_once_however_often_the_capture_shows_it():
    def packet(src: str, sport: int, payload: bytes, dst: str = "192.0.2.9", dport: int = PORT, proto: int = witness.TCP) -> witness.Packet:
        return witness.Packet(1, src, dst, proto, sport, dport, 1, payload)

    first = packet("192.0.2.7", 40000, b"GET /one HTTP/1.1\r\n")
    # The same packet on two interfaces, another request, and the same page asked for again from another port.
    ours = [first, first, packet("192.0.2.7", 40001, b"GET /two HTTP/1.1\r\n"), packet("192.0.2.7", 40002, b"GET /one HTTP/1.1\r\n")]
    others = [packet("192.0.2.7", 40000, b""), packet("192.0.2.9", 40003, b"GET /one HTTP/1.1\r\n"), packet("192.0.2.1", 40004, b"GET /one HTTP/1.1\r\n"),
              packet("192.0.2.7", 40005, b"GET /one HTTP/1.1\r\n", dst="192.0.2.8"), packet("192.0.2.7", 40006, b"GET /one HTTP/1.1\r\n", dport=80)]
    assert asked(ours + others, "192.0.2.9", PORT, {"192.0.2.9", "192.0.2.1"}) == 3
    assert asked(others, "192.0.2.9", PORT, {"192.0.2.9", "192.0.2.1"}) == 0
