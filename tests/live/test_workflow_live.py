"""The signed-in workflow browser on the practice API's checkout: the flow mapped as one test
account, the weak flow's skipped payment shown, and the held flow's not.

lab.up(api=True, accounts=True) brings the lab up with apishop and seeds its test accounts, whose passwords it hands back
in memory. Each call goes through container.Docker.run on the lab's rootful daemon, as tests/live/test_relay_live.py's do,
with the harness's own pieces: the guard, the recording relay in its workflow mode (run.relay_for with a key made for the
call), the profile's own command line, and the two frames on the tool's standard input (run.stdin_frames). What the
browser prints is read by the profile's parser and judged by verify/workflow.py against lab/answers/workflow.yaml.

It does not go through run.execute: a workflow call is a browser call, which the gate holds to knight-net, and no CI lab job
has one (the disguised crawl met the same wall). The gate, the plan, the record and the verdict
entry are tests/test_web3_chain.py's, over hand-built output; no single test joins the two halves.

What it shows of the password: it is in no output, relay capture or command line. The session cookie's value is the
target's and is never handed to this test, so the browser's own refusal (session_in_record) is what speaks for it. CI runs it in lab-5 with --tb=short: a long
traceback prints a fixture's locals, and these hold a seeded account.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import shutil
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import broker, container, daemons, findings, guard, images, lab, parse, profile, relaycall, run
from knight.verify import workflow

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

ROOT = Path(__file__).resolve().parents[2]
KEY = yaml.safe_load((ROOT / "lab" / "answers" / "workflow.yaml").read_text(encoding="utf-8"))
FLOWS = {flow["name"]: flow for flow in KEY["flows"]}
SKIPS = [(name, skip) for name, flow in FLOWS.items() for skip in flow["skips"]]
PYTHON = "/usr/bin/python3"


@dataclass(frozen=True)
class Shop:
    box: container.Docker
    engagement: str
    address: str
    image: str
    relay_image: str
    guard_image: str
    holder_image: str
    secret: bytearray = field(repr=False)


@pytest.fixture
def shop() -> Iterator[Shop]:
    """The lab up with apishop and its accounts, an engagement id of this test's own, and the images made ready."""
    eng = livelab.engagement("flow")
    _, made = lab.up(api=True, accounts=True)
    try:
        secret = bytearray(made.secret(KEY["role"]))
    finally:
        made.zero()
    try:
        box = container.Docker(daemons.lanes())
        image = box.image(profile.load("web", "playwright", catalog_profile="workflow"), eng)
        found = livelab.docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
                               "--entrypoint", PYTHON, image, "-c", f"import socket; print(socket.gethostbyname({KEY['host']!r}))", timeout=60)
        assert found.returncode == 0, found.stderr.strip()[-300:]
        yield Shop(box=box, engagement=eng, address=found.stdout.strip(), image=image,
                   relay_image=images.ensure(relaycall.FOLDER, daemon=box.daemon, engagement=eng),
                   guard_image=box.guard_image(eng), holder_image=box.holder_image(eng), secret=secret)
    finally:
        secret[:] = bytes(len(secret))


def walk(shop: Shop, name: str, inputs: dict[str, Any]) -> tuple[container.Outcome, list[str]]:
    """One call of playwright's profile `name` behind the call's relay: what box.run gave, and the tool's command line."""
    prof = profile.load("web", "playwright", catalog_profile=name)
    step, port = KEY["signin"], KEY["port"]
    slots = {"resolved_ip": shop.address, "target": KEY["host"], "account.kind": step["kind"],
             "account.path": step["path"], "account.check_path": step["check_path"], "account.username_field": step["username_field"],
             "account.pass_field": step["password_field"], "account.session_kind": step["session"]["kind"],
             "account.session_name": step["session"]["name"]}
    argv = prof.argv({"scheme": KEY["scheme"], "port": port, "marker": KEY["marker"], **inputs}, slots)
    called = f"knight-test-flow-{secrets.token_hex(6)}"
    deadline = datetime.now(UTC) + timedelta(minutes=15)
    isolation = container.Isolation(lab.NETWORK, "flow-live", shop.engagement, "web", allowed=shop.address, port=port,
                                    guard_image=shop.guard_image, holder_image=shop.holder_image, call_id=secrets.token_hex(16), attempt=1,
                                    deadline=deadline, until=deadline + timedelta(seconds=120),
                                    seccomp_sha256=hashlib.sha256(profile.seccomp_path(prof.seccomp).read_bytes()).hexdigest())
    with contextlib.ExitStack() as kept:
        key = run.workflow_key(prof, kept)
        password = broker.Credential("0" * 16, bytearray(shop.secret))
        kept.callback(password.zero)
        try:
            outcome = shop.box.run(prof, argv, shop.image, isolation, name=called, timeout=prof.timeout_seconds,
                                   credential=run.stdin_frames(password, None, key, kept),
                                   relay=run.relay_for(prof, shop.relay_image, shop.address, port, KEY["host"], run.call_markers(prof), step["path"], key))
        finally:
            livelab.docker("rm", "-f", called, f"{called}-relay", f"{called}-guard", f"{called}-holder")
    assert outcome.proc is not None, f"the tool never ran: {outcome.stopped}"
    assert not outcome.unstopped, f"a container may still stand: {outcome.cleanup}"
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    return outcome, argv


def held(shop: Shop, outcome: container.Outcome, argv: list[str], runs: int) -> None:
    """The relay ran whole in its workflow mode, forwarded each run's sign-in and wrote no length for it, and the password
    is in nothing the call left."""
    report = outcome.relay
    assert report is not None and report.complete and report.workflow and not report.garbled and not report.unstopped, report
    counts = outcome.relay_guard
    assert isinstance(counts, guard.Counts) and counts.v4 == report.counts["upstream_connections"], counts
    entries = json.loads(report.capture)["log"]["entries"]
    signins = [e["request"] for e in entries if e["request"]["method"] == "POST" and e["request"]["url"].endswith(KEY["signin"]["path"])]
    assert len(signins) == runs and all(r["bodySize"] is None and r["postData"]["_size"] is None for r in signins), signins
    secret = bytes(shop.secret)
    for value in (secret, secret.split(b":", 1)[1]):
        forms = (value, urllib.parse.quote_from_bytes(value, safe="").encode(), json.dumps(value.decode())[1:-1].encode())
        for where, text in (("stdout", outcome.proc.stdout), ("stderr", outcome.proc.stderr), ("the capture", report.capture),
                            ("the command line", " ".join(argv))):
            raw = text if isinstance(text, bytes) else text.encode()
            assert not any(form in raw for form in forms), f"the password is in {where}"


def printed(outcome: container.Outcome) -> bytes:
    out = outcome.proc.stdout
    return out if isinstance(out, bytes) else out.encode()


def test_the_weak_flow_mapped_signed_in_reaches_its_marker_and_names_the_steps_that_change_something(shop: Shop) -> None:
    flow = FLOWS["weak"]
    outcome, argv = walk(shop, "workflow", {"steps": flow["steps"]})
    held(shop, outcome, argv, 1)
    rows = parse.workflow_v1(printed(outcome))
    steps = [r for r in rows if r["kind"] == "step"]
    assert [s["type"] for s in steps] == [s["type"] for s in flow["steps"]] and all(s["ran"] and s["reached"] for s in steps), steps
    assert steps[-1]["marker_seen"] is True
    # The steps the answer key says change the shop are the ones the map's requests show, which web-3 reads.
    assert sorted({r["step"] for r in rows if r["kind"] == "request" and r["state_changing"]}) == flow["state_changing"], rows


@pytest.mark.parametrize("name, skip", SKIPS, ids=[f"{name}-without-{skip['skip']}" for name, skip in SKIPS])
def test_each_step_skip_ends_as_the_answer_key_says(shop: Shop, name: str, skip: dict[str, Any]) -> None:
    outcome, argv = walk(shop, "variant", {"steps": FLOWS[name]["steps"], "skip": skip["skip"]})
    held(shop, outcome, argv, 2)
    rows = parse.workflow_variant_v1(printed(outcome))
    assert {r["run"]: r["final_status"] for r in rows if r["kind"] == "run"} == {"full": 200, "skipped": skip["final_status"]}, rows
    result, reason = workflow.judge(rows, skip["skip"])
    # The kept flow pays on the account, so its skip of the pay step reads as the weak one's: a person tells them apart.
    assert (result, reason) == (skip["verdict"], getattr(workflow, skip["reason"].upper()))
    # The script flow's last step loads no page and its page's status stays 200: its refusal is the order's own answer.
    heads = {r["run"]: r for r in rows if r["kind"] == "run"}
    assert [heads[name_]["final_page"] for name_ in ("full", "skipped")] == [name != "script"] * 2 and not heads["full"]["marker_before"]
    # The session is asked for again only after a second run whose page did not hold the marker, and the lab ends none.
    assert (heads["full"]["check_status"], heads["skipped"]["check_status"]) == (None, None if reason == workflow.REACHED else 200)
    # The record is one knight findings files a candidate from, for the call that made it.
    call = {"tool": "playwright", "profile": "variant", "account": KEY["role"], "target": KEY["host"],
            "inputs": {"scheme": KEY["scheme"], "port": KEY["port"], "steps": FLOWS[name]["steps"], "marker": KEY["marker"], "skip": skip["skip"]}}
    named = [{"target": KEY["host"], **r} for r in rows]
    assert findings.workflow_unread({"status": "done", "call": call, "workflow_variants": named}) is None
