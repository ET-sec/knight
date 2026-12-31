"""The seeded read on the practice API: the canary written through the owner's session is read by the other account on the
note, refused on the order, and never planted on the news, which nobody owns.

lab.up(api=True, accounts=True) brings the lab up with apishop and seeds its two test accounts, whose passwords it hands
back in memory. Each object of lab/answers/access.yaml is one call of the sign-in tool's seed profile through
container.Docker.run on the lab's rootful daemon, with the harness's own pieces: the guard, the slots the run loop makes
from the signed scope (run.account_slots), the profile's own command line, and the owner's and the actor's frames on the
tool's standard input (run.stdin_frames). What the tool prints is read by the profile's parser and judged by
verify/access.py against the key's `seed` column.

It does not go through run.execute, so it shows what the tool writes and what its record says, and nothing of the gate, of the
signed approval or of knight-net: exploit class web work runs there alone, and this test runs on the lab's own daemon.
CI runs it in lab-5 with --tb=short: a long traceback prints a fixture's locals, and these hold two seeded accounts.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_swap_live import ACCESS_CONTROL, ACCOUNTS, KEY, TARGET
from knight import broker, container, daemons, lab, profile, run, parse
from knight.verify import access

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

FIELD = "knight_note"
# Run by apishop's own Python inside its container, so what the shop holds is read with no part of Knight's tool: sign in with
# the `<name>:<password>` on standard input, read one object and print it whole. The password is in no argument.
READER = """
import json, sys, urllib.request
login, path = sys.argv[1:]
name, _, word = sys.stdin.buffer.read().decode().partition(":")
def ask(at, body=None, token=None):
    head = {"Content-Type": "application/json"} | ({"Authorization": "Bearer " + token} if token else {})
    with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8080" + at, body, head), timeout=10) as reply:
        return json.load(reply)
token = ask(login, json.dumps({"name": name, "password": word}).encode())["token"]
print(json.dumps(ask(path, token=token)))
"""
# The key's `seed` column in the judge's words: what a finding ends as, and the reason it rests on.
VERDICTS = {"verified": ("reproduced", access.CANARY_READS), "dropped": ("not_reproduced", access.CANARY_REFUSED),
            "candidate": ("inconclusive", access.CANARY_NOT_PLANTED)}


@dataclass(frozen=True)
class Shop:
    box: container.Docker
    engagement: str
    scope: dict[str, Any]
    address: str
    image: str
    guard_image: str
    holder_image: str
    passwords: dict[str, bytearray] = field(repr=False)


@pytest.fixture
def shop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Shop]:
    """The lab up with apishop and its two accounts, a signed scope that lists both and each object, and the images."""
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    eng = livelab.engagement("seed")
    _, _, scope = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", TARGET], accounts=ACCOUNTS,
                                 knowledge={"level": "gray_box"}, access_control=ACCESS_CONTROL)
    _, made = lab.up(api=True, accounts=True)
    try:
        passwords = {role: bytearray(made.secret(role)) for role in (KEY["owner"], KEY["actor"])}
    finally:
        made.zero()
    try:
        box = container.Docker(daemons.lanes())
        image = box.image(profile.load("web", "signin", catalog_profile="seed"), eng)
        found = livelab.docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
                               "--entrypoint", "python3", image, "-c", f"import socket; print(socket.gethostbyname({TARGET!r}))", timeout=60)
        assert found.returncode == 0, found.stderr.strip()[-300:]
        yield Shop(box=box, engagement=eng, scope=scope, address=found.stdout.strip(), image=image,
                   guard_image=box.guard_image(eng), holder_image=box.holder_image(eng), passwords=passwords)
    finally:
        for secret in passwords.values():
            secret[:] = bytes(len(secret))


def in_the_shop(shop: Shop, path: str) -> dict[str, Any]:
    """The whole object at `path` as apishop itself keeps it, read by its owner."""
    out = livelab.docker("exec", "-i", f"{lab.PROJECT}-apishop-1", "/usr/local/bin/python", "-c", READER, KEY["signin"]["path"], path,
                         text=False, input=bytes(shop.passwords[KEY["owner"]]))
    assert out.returncode == 0, f"the reader inside apishop exited {out.returncode}"
    kept = json.loads(out.stdout)
    assert isinstance(kept, dict) and kept.get("path") == path
    return kept


def seeded(shop: Shop, path: str) -> tuple[dict[str, Any], list[str], container.Outcome]:
    """One seed call on the object at `path`: its record, the tool's command line and what box.run gave."""
    prof, port = profile.load("web", "signin", catalog_profile="seed"), KEY["port"]
    call = {"engagement": shop.engagement, "run_id": "seed", "lane": "web", "tool": "signin", "profile": "seed", "target": TARGET,
            "account": KEY["actor"], "owner_account": KEY["owner"],
            "inputs": {"scheme": KEY["scheme"], "port": port, "object": path, "seed_field": FIELD}}
    argv = prof.argv(call["inputs"], {"resolved_ip": shop.address, "target": TARGET, **run.account_slots(prof, call, port, shop.scope)})
    called = f"knight-test-seed-{secrets.token_hex(6)}"
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    isolation = container.Isolation(lab.NETWORK, "seed-live", shop.engagement, "web", allowed=shop.address, port=port,
                                    guard_image=shop.guard_image, holder_image=shop.holder_image, call_id=secrets.token_hex(16), attempt=1,
                                    deadline=deadline, until=deadline + timedelta(seconds=120),
                                    seccomp_sha256=hashlib.sha256(profile.seccomp_path(prof.seccomp).read_bytes()).hexdigest())
    with contextlib.ExitStack() as kept:
        frames = {role: broker.Credential(str(n) * 16, bytearray(shop.passwords[role])) for n, role in enumerate((KEY["owner"], KEY["actor"]))}
        for frame in frames.values():
            kept.callback(frame.zero)
        try:
            outcome = shop.box.run(prof, argv, shop.image, isolation, name=called, timeout=prof.timeout_seconds,
                                   credential=run.stdin_frames(frames[KEY["actor"]], frames[KEY["owner"]], None, kept))
        finally:
            livelab.docker("rm", "-f", called, f"{called}-guard", f"{called}-holder")
    assert outcome.proc is not None, f"the tool never ran: {outcome.stopped}"
    assert not outcome.unstopped, f"a container may still stand: {outcome.cleanup}"
    assert outcome.proc.returncode == 0, outcome.proc.stderr[-1500:]
    out = outcome.proc.stdout
    [record] = parse.seed_v1(out if isinstance(out, bytes) else out.encode())
    return record, argv, outcome


def test_each_object_ends_as_the_answer_keys_seed_column_says(shop: Shop) -> None:
    assert {row["seed"] for row in KEY["objects"]} == set(VERDICTS), "the key no longer holds a row for each verdict"
    planted: dict[str, str] = {}
    left: dict[str, dict[str, Any]] = {}
    for row in KEY["objects"]:
        before = in_the_shop(shop, row["path"])
        record, argv, outcome = seeded(shop, row["path"])
        assert access.judge_seed(record) == VERDICTS[row["seed"]], (row["path"], record)
        # The write went through where an account owns the object, and was refused where nobody does.
        assert (200 <= record["seed_status"] <= 299) is (row["owner"] is not None), (row["path"], record["seed_status"])
        assert (record["owner_signin_status"], record["actor_signin_status"], record["error"]) == (200, 200, None), row["path"]
        # The shop itself says what the call wrote: one member of the owner's object, whose hash the record names, and nothing
        # else. The news, which nobody owns, is what it was.
        left[row["path"]] = in_the_shop(shop, row["path"])
        held = left[row["path"]].get(FIELD)
        if row["owner"] is None:
            assert left[row["path"]] == before, row["path"]
        else:
            assert left[row["path"]] == before | {FIELD: held}, row["path"]
            assert isinstance(held, str) and re.fullmatch(r"[0-9a-f]{32}", held), row["path"]
            assert hashlib.sha256(held.encode("ascii")).hexdigest() == record["canary_sha256"], row["path"]
            planted[row["path"]] = held
            # The canary stands in no output either: the record keeps its hash alone.
            for text in (outcome.proc.stdout, outcome.proc.stderr):
                assert held.encode("ascii") not in (text if isinstance(text, bytes) else text.encode()), row["path"]
        # Neither password is in what the call left.
        for secret in map(bytes, shop.passwords.values()):
            value = secret.split(b":", 1)[1]
            forms = (value, urllib.parse.quote_from_bytes(value, safe="").encode(), json.dumps(value.decode())[1:-1].encode())
            for where, text in (("stdout", outcome.proc.stdout), ("stderr", outcome.proc.stderr), ("the command line", " ".join(argv))):
                raw = text if isinstance(text, bytes) else text.encode()
                assert not any(form in raw for form in forms), f"a password is in {where}"
    assert len(planted) == 2 and len(set(planted.values())) == 2
    # No call wrote late, and none wrote to an object an earlier call had finished with.
    assert {path: in_the_shop(shop, path) for path in left} == left
