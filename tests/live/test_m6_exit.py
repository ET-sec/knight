"""The M6 exit test, core: one adversary profile runs its two steps on the lab's emulate host under a signed plan batch,
is cleaned up, and is scored by what the lab's Falco saw.

The first profile is actors/lab-discovery.yaml, which names no threat group, so its tests are the rehearsal of the
milestone's sentence. The proof is the named profile at the end of the live tests:
actors/cl0p.yaml goes from its plan to its score under rule set actor-1, in one engagement, each step of that by the
knight command and the signature by the very line knight plan prints. The score reads an alert file that a person brings
from their own sensor, as at a client: Knight starts no sensor for them, so the lab's Falco is a test's alone
(docs/joust.md) and this module brings its file. The scope is signed from the very lines `knight lab up --emulate` printed,
and the key the host lets in is stored by the command it printed. The plan accounts for all 41 techniques, the unsigned run is refused, the signed one runs its one step
and cleans up, and the score names every technique: one with a verdict, each other step with none, and each technique
Knight never runs with its reason. To be said beside any pass: that is 1 technique of 41, by a Linux test for a step the
group does on Windows. The Akira profile walks the same road in process alone, since its live test would take the lab
job over its warning line by the projection of scripts/lab-minutes.toml. Its three steps are in two lanes, a port scan and
two Atomic tests, one of them standing in for a technique that wants a domain, which the lab has not.

The fixture starts the lab's SSH host by `knight lab up --emulate` and then Falco by lab.up(joust=True), after the
walls canary, once for the module, and removes both and the volume of the host's keys. The live tests, each under an
engagement, a scope and a throwaway operator key of its own, and each through the knight command:

- the planned steps with no signature are refused, no key is opened, no container of a call starts, and Falco saw no
  connection to the host while it was asked;
- the steps run once their plan is signed in one batch, each test's file is gone from the host afterwards, the Joust reads
  `alerted` for each, and the profile's score names all seven of its techniques, two of them with a verdict;
- the Joust gives each of its three verdicts on this host and this sensor, so `alerted` is no accident: a scan of port
  22 reads `alerted` at a threshold of Notice and `logged_silent` at Warning, and a scan of a port the sensor's rule
  does not name reads `invisible`;
- a step whose session never opened, since the scope names another host key, is not judged and not scored, though Falco
  saw its connection.

What `alerted` means here: the sensor saw the SSH connection that carries the test. The lab's Falco loads no process
rule, so it says nothing of the technique itself (docs/engineering/known-gaps.md, docs/joust.md).

The step's class is exploit, which needs a rootless runtime or the operator's override, and Falco needs a rootful one, so
each run here takes --allow-rootful. The host is named by its Internet Protocol version 4 (IPv4) address, which docker
inspect gives after the lab is up, since a plan takes no emulation host written as a name.

A step Caldera ran is scored beside them as `derived`, in process alone: its event logs are written from Caldera's
source and no live Caldera server has given Knight any (docs/tools/emulate.md).

The infrastructure finding is a live test of its own, on the lab's grafana-kev: nuclei's signed kev-verify
call names one template, knight verify names it again in three signed calls, and lab/answers/infra.yaml says what each call finds and what
Falco makes of it. It waits for nuclei's install, which waits for the maintainer, and it has never run. The answer key's CouchDB row is
Metasploit's check, which no nuclei set covers.

The tests at the end rehearse the same roads in process, on the real gate, planner and run loop with Docker stood in, so a
fault in these helpers is found with no lab. The named profile's road is also broken there in nine ways, one at a time, and
each is stopped by the check that is there for it.

Opt in with KNIGHT_LAB_TESTS=1 and KNIGHT_JOUST_TESTS=1, on a rootful Linux daemon on amd64; CI's lab-6 job sets both.
Its step prints short tracebacks (scripts/check_repo.py SHORT_TRACEBACK_MODULES), since pytest's long form prints each
frame's arguments and accounts.add takes the lab's client key as one.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import io
import itertools
import json
import os
import re
import secrets
import shlex
import shutil
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from opabin import needs_opa

import fakebackend
import livelab
import realknight
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_joust_live import (BUSYBOX, EMULATE_CONTAINER, EMULATE_RULE, FALCO_SECONDS, KEPT, POLL_SECONDS, SWITCH, UNSET, _at, _compose,
                             _emulate_addresses, _same, remove_falco, walls_hold)
from test_joust_match import line, shifted
from test_report import render_sign_lint, section, text_of
from test_run import NMAP_XML, home  # noqa: F401 - a recorded scan and a fixture
from test_run_signin import _keep_a_lab_authority as lab_authority
from knight import accounts, actors, anchor, audit, campaign, cli, decision, findings, joust, lab, nuclei_list, parse, records, run, supply
from knight import plan as planner

ROOT = Path(__file__).resolve().parents[2]
ACTOR = "lab-discovery"
RUN = "m6-exit"
ACCOUNT = "atomic"
# The profile's first steps, the ones the image holds a test for: the technique, its Atomic test, and the file that test writes
# on its host (its output_file default in the pinned technique file), which its cleanup removes.
STEPS = (("T1082", "cccb070c-df86-4216-a5bc-9fb60c74e27c", "/tmp/T1082.txt"),
         ("T1087.001", "f8aab3dd-5990-4bf8-b8ab-2226c951696f", "/tmp/T1087.001.txt"))
# A port nothing on the emulate host listens on and no rule of the lab's Falco names.
CLOSED_PORT = 2222

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running to start the lab with the emulate host and Falco",
)


# The infrastructure finding's service in lab/answers/infra.yaml, its set, and the set that finds nothing there.
KEV, KEV_SET, CONTROL_SET = "grafana-kev", "kev-verify", "default-logins"
# Why the install leaves nuclei out, or None once the maintainer's yes stands in supply.py: the live test opens with that commit.
NUCLEI_WAITS = supply.unfetchable({row.tool: row for row in supply.trust_rows()}["nuclei"])
nuclei_installs = pytest.mark.skipif(NUCLEI_WAITS is not None, reason=f"{NUCLEI_WAITS}; then set KNIGHT_LAB_TESTS=1 with Docker running")


@dataclass
class Host:
    """The emulate host: its IPv4 address, its SSH host key's base64 body, and the one client key it lets in, which the
    repr leaves out, since a failing test's traceback can print a fixture's value."""

    address: str
    body: str
    client_key: bytes = field(repr=False)
    # What `knight lab up --emulate` printed: the scope's lines and the command that stores the key. It holds no secret.
    said: str = ""


@dataclass
class World:
    """One engagement of one test: its scope, signed by a throwaway operator key, on one emulate host."""

    tmp: Path
    eng: str
    path: Path
    public: Path
    host: Host

    @property
    def keys(self) -> list[str]:
        return ["--scope", str(self.path), "--pub", str(self.public)]


# --- the road, by the knight command ----------------------------------------------------------------------------------


CALDERA, CALDERA_PORT, OPERATION = "172.18.0.5", 8443, "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d"
CALDERA_LOGS = ROOT / "tests" / "fixtures" / "caldera-import" / "event-logs.json"


def engage(tmp_path: Path, host: Host, threshold: str = "Notice", body: str | None = None, caldera: bool = False) -> World:
    """A fresh engagement whose signed scope lists the host by its address, one SSH key account that is its start state,
    and the Joust's `threshold`, with the account's key sealed. `body` is a host key other than the host's own. With `caldera`, it
    also lists a Caldera server on the lab network, with its key."""
    eng = livelab.engagement("m6")
    path, public, verified = livelab.signed(
        tmp_path, eng, targets=[host.address, *([CALDERA] if caldera else [])], knowledge={"level": "gray_box", "provided": ["accounts"]},
        authorization={"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                       "owned": [{"range": host.address, "statement": "The lab's emulation host, on the lab's own network."},
                                 *([{"range": CALDERA, "statement": "The lab's Caldera server, on the lab's own network."}] if caldera else [])]},
        accounts=[{"id": ACCOUNT, "target": host.address, "role": "tester", "credential_ref": "lab-atomic",
                   "credential_kind": "ssh_key", "ssh_user": lab.EMULATE_USER},
                  *([{"id": "red-key", "target": CALDERA, "role": "reader", "credential_ref": "lab-caldera", "credential_kind": "caldera_key"}] if caldera else [])],
        **({"caldera_servers": [{"id": "red-team", "target": CALDERA, "port": CALDERA_PORT, "scheme": "https", "account": "red-key"}]} if caldera else {}),
        start_state={"kind": "assumed_breach", "identities": [ACCOUNT]},
        emulation_hosts=[{"host": host.address, "ssh_ed25519": body or host.body}],
        joust={"alert_priority": threshold})
    secret = f"{lab.EMULATE_USER}:".encode("ascii") + base64.urlsafe_b64encode(host.client_key).rstrip(b"=")
    accounts.add(eng, ACCOUNT, bytearray(secret), verified, kind=accounts.SSH_KEY)
    if caldera:
        accounts.add(eng, "red-key", bytearray(b"lab-canary-" + secrets.token_hex(16).encode()), verified, kind=accounts.CALDERA_KEY)
    return World(tmp_path, eng, path, public, host)


def plan(w: World, capsys: pytest.CaptureFixture[str], actor: str = ACTOR, *rules: str) -> tuple[Path, Path, str]:
    """Plan the profile's steps: the plan's record, the file of its calls, and what the command said."""
    calls = w.tmp / f"{w.eng}.calls.json"
    capsys.readouterr()
    code = cli.main(["plan", w.eng, *w.keys, "--emulate", actor, *rules, "--calls-out", str(calls), "--run-id", RUN])
    said = capsys.readouterr().out
    assert code == campaign.PLAN_MADE, said
    [record] = [one.removeprefix("record: ") for one in said.splitlines() if one.startswith("record: ")]
    return Path(record), calls, said


def sign(w: World, record: Path) -> Path:
    """One signature over the whole plan, by the engagement's throwaway operator key."""
    batch = w.tmp / f"{w.eng}.batch.json"
    assert cli.main(["approve", *w.keys, "--key", str(w.tmp / f"{w.eng}.key"), "--plan", str(record), "--run-id", RUN,
                     "--out", str(batch)]) == 0
    return batch


def carry(w: World, calls: Path, batch: Path | None = None) -> int:
    """Run the planned calls, under the signed batch when one is given; the command's exit code."""
    signed = ["--batch", str(batch)] if batch is not None else []
    return cli.main(["run", *w.keys, "--calls", str(calls), *signed, "--allow-rootful"])


def ingest(w: World, alerts: Path) -> None:
    assert cli.main(["joust", "ingest", w.eng, "--falco", str(alerts), *w.keys]) == 0


def shown(w: World, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    """What `knight joust show` lists, as data."""
    capsys.readouterr()
    assert cli.main(["joust", "show", w.eng, "--json"]) == 0
    doc: dict[str, Any] = json.loads(capsys.readouterr().out)
    return doc


def score(w: World, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    """The profile's score as data, over every technique the profile's file lists, in its order."""
    words = [word for technique in techniques() for word in ("--technique", technique)]
    capsys.readouterr()
    assert cli.main(["joust", "score", w.eng, *words, "--json"]) == 0
    doc: dict[str, Any] = json.loads(capsys.readouterr().out)
    return doc


def techniques() -> list[str]:
    doc = yaml.safe_load((ROOT / "actors" / f"{ACTOR}.yaml").read_text(encoding="utf-8"))
    return [step["technique"] for step in doc["steps"]]


# --- what the chain must hold, asked by the live tests and by their rehearsals -----------------------------------------


def the_calls(w: World) -> list[dict[str, Any]]:
    """The `call` entries of the profile's run, one for each step, in the profile's order."""
    found: list[dict[str, Any]] = [e["data"] for e in audit.entries(w.eng) if e["kind"] == "call" and e["data"].get("run_id") == RUN]
    assert [data["attack_ids"] for data in found] == [[technique] for technique, _guid, _left in STEPS], found
    return found


def check_plan(w: World, calls: Path, said: str) -> None:
    """The plan holds each step the image has a test for, in the profile's order, and names each of the others as unknown."""
    asked = [(call["lane"], call["tool"], call["target"], call["account"], call["inputs"]["test"])
             for call in json.loads(calls.read_text(encoding="utf-8"))]
    assert asked == [("emulate", "invoke-atomic", w.host.address, ACCOUNT, f"{technique}/{guid}") for technique, guid, _left in STEPS]
    assert techniques()[:len(STEPS)] == [technique for technique, _guid, _left in STEPS]
    others = techniques()[len(STEPS):]
    assert len(others) == 5
    for n, technique in enumerate(others, start=len(STEPS) + 1):
        assert f"unknown: step {n} ({technique}) names no Atomic test" in said, technique


def check_refused(w: World, said: str) -> None:
    """Each unsigned step was refused in its plan's words, which say how to sign it, and nothing was committed. The plan stops it
    (decision.awaiting_signature) before the gate is asked; what the gate says of an emulate call with no plan and no
    signature is tests/test_run_signin.py's."""
    for rank in range(1, len(STEPS) + 1):
        assert f"rank {rank} waits for your signature: sign it with knight approve --plan and run it with --batch" in said, said
    entries = audit.entries(w.eng)
    assert [e for e in entries if e["kind"] == audit.CALL_STARTED] == []
    assert [e["data"]["status"] for e in entries if e["kind"] == "call"] == ["refused"] * len(STEPS)


def check_ran(w: World) -> None:
    """Each step finished under the batch's signature, and its record holds the row of the one test it ran, exit code 0:
    run.ps1 gives a call no `done` unless the test and its cleanup both exited 0."""
    assert [(data["status"], data["approval_basis"]) for data in the_calls(w)] == [("done", "batch")] * len(STEPS)
    _head, vouched = records.open(w.eng).vouched_records(run_id=RUN)
    rows = [body["atomic_runs"] for _entry, _data, body in vouched]
    assert [[(row["technique"], row["guid"], row["exit_code"]) for row in held] for held in rows] == [
        [(technique, guid, 0)] for technique, guid, _left in STEPS]


def check_scored(w: World, capsys: pytest.CaptureFixture[str]) -> None:
    """One verdict for each step, the one the lab's answer key and the profile's own prediction name, and a score that names
    every technique of the profile and says which of them were tested."""
    key = yaml.safe_load((ROOT / "lab" / "answers" / "emulate.yaml").read_text(encoding="utf-8"))["emulate"]
    expected = {(test["technique"], test["guid"]): test["verdict"] for test in key["tests"]}
    wanted = [expected[(technique, guid)] for technique, guid, _left in STEPS]
    first = yaml.safe_load((ROOT / "actors" / f"{ACTOR}.yaml").read_text(encoding="utf-8"))["steps"][:len(STEPS)]
    assert [step["prediction"] for step in first] == wanted == ["alerted"] * len(STEPS)
    doc = shown(w, capsys)
    assert doc["not_judged"] == []
    assert [e["data"]["status"] for e in doc["verdicts"]] == wanted
    built = score(w, capsys)
    assert (built["listed"], built["with_verdict"], built["alerted"], built["steps"], built["outside"]) == (7, 2, 2, 2, 0)
    assert [(row["technique"], row["status"]) for row in built["techniques"]] == [
        *((technique, "alerted") for technique, _guid, _left in STEPS),
        *((technique, "no_verdict") for technique in techniques()[len(STEPS):])]


def check_not_scored(w: World, capsys: pytest.CaptureFixture[str]) -> None:
    """No step's test ever ran, each entry says so, and neither the Joust nor the score holds a verdict on one."""
    assert [(data["status"], data["test_ran"]) for data in the_calls(w)] == [("failed", False)] * len(STEPS)
    doc = shown(w, capsys)
    assert doc["verdicts"] == [] and [row["reason"] for row in doc["not_judged"]] == [joust.TEST_NEVER_RAN] * len(STEPS)
    built = score(w, capsys)
    assert (built["listed"], built["with_verdict"], built["steps"]) == (7, 0, 0)
    assert {row["status"] for row in built["techniques"]} == {"no_verdict"}


# --- the live tests ---------------------------------------------------------------------------------------------------


def _clear(kept: Path) -> None:
    """Remove Falco, its alert file kept at `kept`, then the emulate host, then the volume that holds its key. Each is
    tried whatever became of the one before it, and one failure names every one that may still be there."""

    def volume() -> None:
        gone = livelab.docker("volume", "rm", "--force", lab.EMULATE_VOLUME_NAME)
        assert gone.returncode == 0, gone.stderr.strip()[-300:]

    left = []
    for what, remove in (("Falco", lambda: remove_falco(kept)),
                         ("the emulate host", lambda: _compose("rm", "--stop", "--force", lab.EMULATE_SERVICE, profile=lab.EMULATE)),
                         (f"the volume {lab.EMULATE_VOLUME_NAME}", volume)):
        try:
            remove()
        except Exception as exc:  # noqa: BLE001 - whatever stopped one removal, the next is still tried
            left.append(f"{what}: {exc}")
    assert left == [], f"not removed: {'; '.join(left)}"


@pytest.fixture(scope="module")
def emulate_host(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Host]:
    """The walls canary, then the lab with the emulate host and Falco up for this module's live tests; afterwards the
    alert file kept in the fixture's folder, and Falco, the host and the volume of its keys removed.

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so it sets its own
    for its run, as tests/live/test_crash_points_live.py's counter does.
    """
    if os.environ.get(SWITCH) != "1":
        pytest.skip(UNSET)
    base, kept = tmp_path_factory.getbasetemp(), tmp_path_factory.mktemp("m6-exit") / KEPT
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("m6-exit-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        walls_hold()
        try:
            try:
                with contextlib.redirect_stdout(io.StringIO()) as printed:
                    code = cli.main(["lab", "up", "--emulate"])
                if code != 0:
                    pytest.fail(f"knight lab up --emulate ended in {code}")
                # A start that does not name the emulate host leaves it and its keys as they are.
                lab.up(joust=True)
                states = lab.status()
            except lab.LabError as exc:
                pytest.fail(f"the emulate host and Falco did not come up: {exc}")
            for service in (lab.EMULATE_SERVICE, lab.FALCO):
                if states.get(service) != "healthy":
                    pytest.fail(f"{service} did not come up: its container is {states.get(service) or 'not there'}")
            folder = lab.emulate_folder()
            # The first address is the host's IPv4 one; the image takes no other.
            host = Host(_emulate_addresses()[0], (folder / lab.EMULATE_HOST_KEY).read_text(encoding="ascii").split()[1],
                        (folder / lab.EMULATE_CLIENT_KEY).read_bytes(), printed.getvalue())
            if host.address not in host.said or host.body not in host.said:
                pytest.fail("knight lab up --emulate did not print this host's address and host key")
            yield host
        finally:
            _clear(kept)


def _knock(address: str, port: int = lab.EMULATE_PORT) -> None:
    """One known connection to the host's port 22, or to `port`, from a container on the lab network with no capability, which says
    nothing and closes. It carries no knight.engagement label, so no halt and no matcher reads it as a call."""
    out = livelab.docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                         "--pids-limit", "16", "--memory", "32m", "--user", "65534:65534", "--read-only",
                         "--entrypoint", "nc", BUSYBOX, "-z", "-w", "10", address, str(port), timeout=90)
    assert out.returncode == 0, f"the known connection to {address} failed: {out.stderr.strip()[-300:]}"


def _seen(path: Path, address: str, after: datetime, port: int = lab.EMULATE_PORT, rule: str = EMULATE_RULE) -> list[dict[str, Any]]:
    """Knock until Falco's alert file, copied to `path`, holds an alert of `rule`, the emulate rule by default, to the host
    dated at or after `after`; the file's alerts of that rule to the host then, in its order. Falco writes in order, so every connection
    before that one is in the file too. Fails when that takes longer than FALCO_SECONDS."""
    deadline = time.monotonic() + FALCO_SECONDS
    while True:
        _knock(address, port)
        # Falco makes its file at its first alert, so a copy that finds none yet is one more try.
        try:
            read, why = parse.falco_json_v1(lab.alerts(path).read_bytes()), ""
        except lab.LabError as exc:
            read, why = [], f" ({exc})"
        found = [r for r in read if r.get("rule") == rule and _same(r.get("dest_ip"), address)]
        if any(after <= _at(r["time"]) for r in found):
            return found
        assert time.monotonic() < deadline, f"Falco wrote no alert for a known connection to {address} in {FALCO_SECONDS} seconds{why}"
        time.sleep(POLL_SECONDS)


def _judge(w: World, alerts: Path, **where: Any) -> list[dict[str, Any]]:
    """One known connection after the engagement's last call, then the alert file ingested; its alerts to the host."""
    last = max(_at(e["time"]) for e in audit.entries(w.eng) if e["kind"] == "call")
    found = _seen(alerts, w.host.address, last, **where)
    ingest(w, alerts)
    return found


def _on_host(script: str) -> str:
    out = livelab.docker("exec", EMULATE_CONTAINER, "/bin/sh", "-c", script)
    assert out.returncode == 0, f"{script!r} on the emulate host failed: {out.stderr.strip()[-300:]}"
    text: str = out.stdout.strip()
    return text


@live
@needs_opa
def test_an_unsigned_step_is_refused_and_no_session_reaches_the_host(emulate_host, tmp_path, capsys, monkeypatch):
    w = engage(tmp_path, emulate_host)
    _record, calls, said = plan(w, capsys)
    check_plan(w, calls, said)
    opened: list[str] = []
    monkeypatch.setattr(accounts, "resolve", lambda _eng, account, *_a, **_k: opened.append(account))
    _seen(tmp_path / "alerts.json", w.host.address, datetime.now(UTC))
    asked = datetime.now(UTC)
    assert carry(w, calls) == campaign.RUN_REFUSED
    answered = datetime.now(UTC)
    check_refused(w, capsys.readouterr().out)
    assert opened == []
    assert livelab.ps("-a", "-q", "--filter", f"label=knight.engagement={w.eng}") == []
    # The sensor was watching: it reported the known connection before the call was asked for and reports the one made after
    # the refusal, and none in between.
    found = _seen(tmp_path / "alerts.json", w.host.address, answered)
    assert [r["time"] for r in found if asked <= _at(r["time"]) <= answered] == []


@live
@needs_opa
def test_lab_discovery_runs_its_two_steps_signed_is_cleaned_up_and_is_scored(emulate_host, tmp_path, capsys):
    w, alerts = engage(tmp_path, emulate_host), tmp_path / "alerts.json"
    record, calls, said = plan(w, capsys)
    check_plan(w, calls, said)
    # Each test writes to its file and its cleanup removes it. It is there before the call, so its absence afterwards is the
    # cleanup's work on the host, and not a test that never wrote.
    for _technique, _guid, left in STEPS:
        assert _on_host(f"echo planted > {left} && cat {left}") == "planted"
    _seen(alerts, w.host.address, datetime.now(UTC))
    code = carry(w, calls, sign(w, record))
    assert code == campaign.RUN_DONE, capsys.readouterr().out
    check_ran(w)
    for _technique, _guid, left in STEPS:
        assert _on_host(f"if [ -e {left} ]; then echo left; else echo gone; fi") == "gone", left
    _judge(w, alerts)
    check_scored(w, capsys)


def _scan(w: World, run_id: str, port: int) -> None:
    call = {"engagement": w.eng, "run_id": run_id, "lane": "scout", "tool": "nmap", "target": w.host.address,
            "inputs": {"port_profile": "listed", "ports": [port]}}
    file = w.tmp / f"{w.eng}.{run_id}.json"
    file.write_text(json.dumps(call), encoding="utf-8")
    assert cli.main(["run", *w.keys, "--call", str(file)]) == 0


def _verdicts(w: World, capsys: pytest.CaptureFixture[str]) -> dict[str, str]:
    """The newest verdict of each call, by its run id; every call must have one."""
    runs = {e["seq"]: e["data"]["run_id"] for e in audit.entries(w.eng) if e["kind"] == "call"}
    doc = shown(w, capsys)
    assert doc["not_judged"] == [], doc["not_judged"]
    return {runs[e["data"]["call_entry"]]: e["data"]["status"] for e in doc["verdicts"]}


@live
@needs_opa
def test_the_joust_can_give_each_of_its_three_verdicts(emulate_host, tmp_path, capsys):
    # The same host, sensor and rule as the step above. The rule fires at Notice, so one scan of port 22 is at the
    # threshold of the first engagement and below the threshold of the second.
    w, alerts = engage(tmp_path, emulate_host), tmp_path / "alerts.json"
    _seen(alerts, w.host.address, datetime.now(UTC))
    _scan(w, "seen", lab.EMULATE_PORT)
    _scan(w, "unseen", CLOSED_PORT)
    _judge(w, alerts)
    assert _verdicts(w, capsys) == {"seen": "alerted", "unseen": "invisible"}

    quiet, alerts = engage(tmp_path, emulate_host, threshold="Warning"), tmp_path / "quiet.json"
    _seen(alerts, quiet.host.address, datetime.now(UTC))
    _scan(quiet, "quiet", lab.EMULATE_PORT)
    _judge(quiet, alerts)
    assert _verdicts(quiet, capsys) == {"quiet": "logged_silent"}


@live
@needs_opa
def test_a_step_whose_test_never_ran_is_not_scored(emulate_host, tmp_path, capsys):
    # The scope names the host key of another host, so the image's SSH client refuses the session after it connected.
    w = engage(tmp_path, emulate_host, body=lab.make_ssh_keys()[1].decode("ascii").split()[1])
    alerts = tmp_path / "alerts.json"
    record, calls, _said = plan(w, capsys)
    _seen(alerts, w.host.address, datetime.now(UTC))
    assert carry(w, calls, sign(w, record)) == campaign.RUN_FAILED, capsys.readouterr().out
    # Its own refusal, by a real ssh against a real host: the self-test of the image only stands one in.
    assert [data["reasons"] for data in the_calls(w)] == [["tool exited with 8" + run.TOOL_EXIT_WORDS[("invoke-atomic", 8)]]] * len(STEPS)
    found = _judge(w, alerts)
    # The sensor saw each call's own connection, so a verdict would have read `alerted` for a test that never began.
    for data in the_calls(w):
        assert any(_same(r.get("source_ip"), data["source_address"]) for r in found), data["source_address"]
    check_not_scored(w, capsys)


# --- a named profile, end to end ---------------------------------------------------------
# One engagement, from the plan to the score, each step a command. The live test and its rehearsals walk the same function:
# what touches the host and the sensor goes through _on_host and _seen, which the rehearsals stand in for. _seen brings the
# alert file, as a person brings one from their own sensor.

# The one Atomic test that the named profiles run, which is the lab profile's first.
TECHNIQUE, GUID, LEFT = STEPS[0]
UNLISTED = "batch does not approve rank"
PLANT, LOOK = f"echo planted > {LEFT} && cat {LEFT}", f"if [ -e {LEFT} ]; then echo left; else echo gone; fi"


# How each profile's plan divides: calls, steps the scope's assumed start stands in for, steps with no test the image holds,
# and techniques Knight never runs.
SPLIT = {"cl0p": (1, 1, 24, 15), "akira": (3, 5, 39, 13)}


def engage_as_printed(tmp_path: Path, host: Host) -> World:
    """A fresh engagement made as a person makes one from what `knight lab up --emulate` printed: its keys of the scope put in the
    file as they stand there, and the client key stored by its command, with the places a person fills in and nothing else changed.
    The Joust's threshold is the test's own. A test has a Knight home of its own, so the two files the start kept in the module's
    home are laid in this one first, where the command reads them."""
    eng, said = livelab.engagement("m6"), host.said.splitlines()
    [head] = [n for n, one in enumerate(said) if one.startswith("in the scope file, under scope:, put these ")]
    printed = list(itertools.takewhile(lambda one: one.startswith("  "), said[head + 1:]))
    entry = yaml.safe_load("\n".join(printed))
    assert f"put these {len(entry)} keys in place of its own {', '.join(entry)};" in said[head], said[head]
    assert entry["targets"] == [host.address] and entry["emulation_hosts"] == [{"host": host.address, "ssh_ed25519": host.body}]
    path, public, _verified = livelab.signed(tmp_path, eng, **entry, joust={"alert_priority": "Notice"})
    [command] = [one.removeprefix("  knight ") for one in said if one.startswith("  knight account key add ")]
    for place, value in (("<signed scope>", path), ("<your public key>", public)):
        assert command.count(place) == 1, command
        command = command.replace(place, shlex.quote(str(value)))
    keep_keys(host)
    assert cli.main(shlex.split(command)) == 0
    assert host.client_key.decode("ascii").splitlines()[1] not in host.said, "the client key was printed"
    return World(tmp_path, eng, path, public, host)


def keep_keys(host: Host) -> None:
    """The two files a start with the emulate host keeps, in this home."""
    folder = lab.emulate_folder()
    lab.paths.private_dir(folder)
    lab.paths.replace_private(folder / lab.EMULATE_CLIENT_KEY, host.client_key)
    lab.paths.replace_private(folder / lab.EMULATE_HOST_KEY, f"ssh-ed25519 {host.body} {lab.EMULATE_COMMENT}\n".encode("ascii"))


def profile_of(actor: str) -> tuple[list[str], dict[str, str]]:
    """The techniques a profile's file lists: those of its steps, and those Knight never runs, each with its reason."""
    doc, _sha256 = actors.load(actor, ROOT / planner.ACTORS, formats=actors.FORMATS)
    return [step["technique"] for step in doc["steps"]], {entry["technique"]: entry["reason"] for entry in doc["not_run"]}


def named_in(text: str) -> list[str]:
    return re.findall(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b", text)


def technique_of(why: str) -> str:
    """The profile's technique a line of the plan is about: the one a call's test stands in for, or else the first it names."""
    return named_in(why.rsplit(", standing in for ", 1)[-1])[0]


def check_every_technique_planned(doc: dict[str, Any], said: str, steps: list[str], never: dict[str, str], split: tuple[int, ...]) -> None:
    """The plan names each technique of the profile once, as a call or with why it is none, and prints it; it divides as `split`
    says; and the ranks that wait for a signature are the emulate lane's."""
    named = [technique_of(row["why"]) for row in [*doc["candidates"], *doc["skipped"]]]
    assert sorted(named) == sorted([*steps, *never]), "the plan does not name each technique of the profile once"
    assert all(row["why"] in said for row in [*doc["candidates"], *doc["skipped"]]), "knight plan does not print each of them"
    whys = [row["why"] for row in doc["skipped"]]
    assert (len(doc["candidates"]), sum("is stood in for by the signed scope's assumed-breach start" in why for why in whys),
            sum(why.startswith("unknown: ") for why in whys), sum(why.startswith("refused: ") for why in whys)) == split
    waiting = doc["recorded"]["gate_preflight"]["needs_signature"]
    assert waiting == [c["rank"] for c in doc["candidates"] if c["lane"] == "emulate"] != [], waiting


def sign_as_printed(w: World, said: str) -> Path:
    """Sign by the line `knight plan` prints, with the three places a person fills in and nothing else changed."""
    [command] = re.findall(r"^needs your signature: ranks [0-9,]+; sign them in one batch with:\n  knight (approve .+)$", said, re.M)
    batch = w.tmp / f"{w.eng}.batch.json"
    for place, value in (("<your key>", w.tmp / f"{w.eng}.key"), ("<run id>", RUN), ("<batch file>", batch)):
        assert command.count(place) == 1, command
        command = command.replace(place, shlex.quote(str(value)))
    assert cli.main(shlex.split(command)) == 0
    return batch


def check_every_technique_scored(w: World, capsys: pytest.CaptureFixture[str], actor: str, steps: list[str], never: dict[str, str],
                                 stand_ins: int) -> dict[str, Any]:
    """`knight joust score --actor` names each technique of the profile once, as data and in print, from the chain's head, and
    each one Knight never runs with its reason. `stand_ins` calls have a verdict under their own test's technique, which the
    profile does not list, so the score counts them outside and gives the technique each stands in for none."""
    asked = ["joust", "score", w.eng, "--actor", actor]
    capsys.readouterr()
    assert cli.main([*asked, "--json"]) == 0
    doc: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert cli.main(asked) == 0
    said = capsys.readouterr().out
    assert doc["head"]["seq"] == len(audit.entries(w.eng)) - 1 and doc["actor"]["id"] == actor
    assert [row["technique"] for row in doc["techniques"]] == steps
    assert {row["technique"]: row["reason"] for row in doc["actor"]["not_run"]} == never
    assert all(f"{technique:<10} {'not_run':<13} {actors.NOT_RUN[reason]}" in said for technique, reason in never.items())
    printed = [one.split()[0] for one in said.splitlines() if named_in(one[:12])]
    assert printed == [*steps, *never], "the printed score does not hold one line for each technique"
    assert (doc["elsewhere"], doc["outside"]) == (0, stand_ins), doc
    # The line a person quotes: of all the profile names, how many have a verdict, how many have none and how many never run.
    every, tested = len(steps) + len(never), doc["with_verdict"]
    assert doc["actor"]["named"] == every
    assert f"  with a verdict: {tested} of the {every} techniques the profile names; {len(steps) - tested} have none and {len(never)} are never run" in said, said
    return doc


def end_to_end(w: World, capsys: pytest.CaptureFixture[str], actor: str) -> dict[str, Any]:
    """Walk the whole road for one named profile, with each check on the way; returns the score."""
    steps, never = profile_of(actor)
    alerts = w.tmp / "alerts.json"
    # The test appends to this file and its cleanup alone removes it, so it says on the host itself what each run did.
    assert _on_host(PLANT) == "planted"
    record, calls, said = plan(w, capsys, actor, "--rules", planner.ACTOR_RULES)
    listed = records.read_plan(record)
    check_every_technique_planned(listed, said, steps, never, SPLIT[actor])
    # What the run and the score must hold, from the plan's own list of calls: those that wait for a signature, those that need
    # none, and those whose test stands in for a technique of the profile.
    tests = [call["inputs"]["test"] for call in listed["candidates"] if call["lane"] == "emulate"]
    signed = len(tests)
    again = len(listed["candidates"]) - signed
    stand_ins = sum(", standing in for " in call["why"] for call in listed["candidates"])
    printed = said
    _seen(alerts, w.host.address, datetime.now(UTC))

    # With no signature, the emulate step is refused and nothing of it reaches the host.
    asked = datetime.now(UTC)
    assert carry(w, calls) == campaign.RUN_REFUSED
    answered = datetime.now(UTC)
    assert "waits for your signature: sign it with knight approve --plan" in capsys.readouterr().out
    assert "emulate" not in {e["data"].get("lane") for e in audit.entries(w.eng) if e["kind"] == audit.CALL_STARTED}
    assert _on_host(LOOK) == "left", "the refused run changed the host"

    # Signed by the line the plan printed, it runs once, from the same file of calls. That line lists the ranks that wait for a
    # signature alone, and a run under a batch refuses each planned call the batch does not list, one that needs no signature
    # among them. So Akira's scan runs in the run above and in no other, and here it is refused in those words.
    batch = sign_as_printed(w, printed)
    said = capsys.readouterr().out
    assert f"{TECHNIQUE}/{GUID}" in tests and all(f"test {test}" in said for test in tests) and f"over SSH as {lab.EMULATE_USER}" in said, said
    code, said = carry(w, calls, batch), capsys.readouterr().out
    assert code == (campaign.RUN_REFUSED if again else campaign.RUN_DONE) and f"{signed} done, {again} refused, 0 failed, 0 halted" in said, (
        f"the signed run did not end well: {said}")
    assert said.count(UNLISTED) == again, said
    judged, _unjudged = joust.steps(audit.entries(w.eng))
    [step] = [s for s in judged if s["attack_ids"] == [TECHNIQUE]]
    # Each test the plan's signature names ran once, under that signature, and left its own row with exit code 0.
    ran: dict[str, int] = {}
    for entry in (s["call_entry"] for s in judged):
        data = audit.entries(w.eng)[entry]["data"]
        if data["lane"] == "emulate":
            assert (data["status"], data["approval_basis"]) == ("done", "batch"), data
            [row] = records.open(w.eng).read_record(data)["atomic_runs"]
            assert row["exit_code"] == 0, row
            ran[f"{row['technique']}/{row['guid']}"] = entry
    assert sorted(ran) == sorted(tests) and ran[f"{TECHNIQUE}/{GUID}"] == step["call_entry"], ran
    assert _on_host(LOOK) == "gone", "the test's cleanup did not work on the host"
    # A run alone gives no technique a verdict; the sensor's own file does.
    assert check_every_technique_scored(w, capsys, actor, steps, never, 0)["with_verdict"] == 0

    found = _judge(w, alerts)
    assert [r for r in found if _same(r.get("source_ip"), step["source_address"]) and _at(step["start"]) <= _at(r["time"]) <= _at(step["end"])], (
        "the sensor's file holds no alert of the signed step's own session")
    # A session of that time counts whatever address it came from, but for one inside the window of a call that had that
    # address: Docker gives a freed address to the next container, so the signed call's own address excuses nothing earlier.
    assert [r["time"] for r in found if asked <= _at(r["time"]) <= answered and not any(
        _same(r.get("source_ip"), s["source_address"]) and _at(s["start"]) <= _at(r["time"]) <= _at(s["end"]) for s in judged)] == [], (
        "a session reached the host while the unsigned call was tried")
    doc = shown(w, capsys)
    # Each call that ran has a verdict. Those with none never started: each unsigned step, and each call the batch did not list.
    assert [row["reason"] for row in doc["not_judged"]] == [joust.NOT_COMMITTED] * (signed + again), doc["not_judged"]
    assert len(doc["verdicts"]) == len(judged)
    read = {e["data"]["call_entry"]: e["data"]["status"] for e in doc["verdicts"]}
    key = yaml.safe_load((ROOT / "lab" / "answers" / "emulate.yaml").read_text(encoding="utf-8"))["emulate"]
    expected = {f"{test['technique']}/{test['guid']}": test["verdict"] for test in key["tests"]}
    for test, entry in ran.items():
        assert read[entry] == expected[test], f"the step reads {read[entry]}, and the lab's answer key says {expected[test]} of {test}"
    return check_every_technique_scored(w, capsys, actor, steps, never, stand_ins)


def check_cl0p(doc: dict[str, Any]) -> None:
    """One technique of 41 was tested, and the score says so of each."""
    assert (doc["with_verdict"], doc["alerted"], doc["steps"]) == (1, 1, 1)
    assert doc["listed"] + len(doc["actor"]["not_run"]) == 41
    assert {row["technique"]: row["status"] for row in doc["techniques"] if row["status"] != "no_verdict"} == {TECHNIQUE: "alerted"}


def check_akira(doc: dict[str, Any]) -> str:
    """Two techniques of 60 were tested, one in each lane; the third call stands in for one that has no verdict. Returns the
    sensor's word on the scan."""
    assert doc["listed"] + len(doc["actor"]["not_run"]) == 60
    tested = {row["technique"]: row["status"] for row in doc["techniques"] if row["status"] != "no_verdict"}
    assert set(tested) == {TECHNIQUE, "T1046"} and tested[TECHNIQUE] == "alerted"
    assert [(row["lane"], row["steps"]) for row in doc["lanes"]] == [("emulate", 1), ("scout", 1)]
    return str(tested["T1046"])


@live
@needs_opa
def test_the_cl0p_profile_runs_end_to_end_and_its_score_names_every_technique(emulate_host, tmp_path, capsys):
    check_cl0p(end_to_end(engage_as_printed(tmp_path, emulate_host), capsys, "cl0p"))


# --- an infrastructure finding, from nuclei's match to the sensor's verdict ----------------
# The live test and its rehearsals walk one function, and lab/answers/infra.yaml says what each call finds and what the Joust makes of it.

INFRA_RUN, CONTROL_RUN, INFRA_VERIFY = "m6-infra", "m6-control", "m6-verify"


def infra_key() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load((ROOT / "lab" / "answers" / "infra.yaml").read_text(encoding="utf-8"))
    return doc


def engage_infra(tmp_path: Path, host: Host) -> World:
    """A fresh engagement whose signed scope lists the vulnerable Grafana by its lab name alone, at the answer key's threshold."""
    key, eng = infra_key(), livelab.engagement("m6")
    path, public, _verified = livelab.signed(tmp_path, eng, targets=[key["lab"][KEV]["host"]], joust={"alert_priority": key["alert_priority"]})
    return World(tmp_path, eng, path, public, host)


def sign_call(w: World, call: Path, out: Path) -> None:
    """The operator signs the one call in the file `call`, with this test's own throwaway key."""
    assert cli.main(["approve", *w.keys, "--key", str(w.tmp / f"{w.eng}.key"), "--call", str(call), "--out", str(out)]) == 0


def signed_nuclei(w: World, capsys: pytest.CaptureFixture[str], run_id: str, name: str) -> int:
    """One call of the set `name` at the vulnerable Grafana, under a signature of its own; the command's exit code."""
    service = infra_key()["lab"][KEV]
    call = w.tmp / f"{w.eng}.{run_id}.json"
    call.write_text(json.dumps({"engagement": w.eng, "run_id": run_id, "lane": "infra", "tool": "nuclei", "profile": name, "target": service["host"],
                                "inputs": {"scheme": "http", "port": service["port"]}}), encoding="utf-8")
    # What is signed is the call as a dry run gives it back, its two hashes in it.
    capsys.readouterr()
    assert cli.main(["run", *w.keys, "--call", str(call), "--dry-run", "--allow-rootful"]) == 0, capsys.readouterr().out
    call.write_text(capsys.readouterr().out, encoding="utf-8")
    approval = w.tmp / f"{w.eng}.{run_id}.approval.json"
    sign_call(w, call, approval)
    return cli.main(["run", *w.keys, "--call", str(call), "--approval", str(approval), "--allow-rootful"])


def check_infra_reported(w: World, found: dict[str, Any], row: dict[str, Any]) -> None:
    """The finding stands on the page a client gets, verified, in both tiers, each rendered, signed and linted by the command."""
    notes = w.tmp / "notes.yaml"
    notes.write_text(yaml.safe_dump({
        "tester": {"name": "Avery Example", "organization": "Example Testing Ltd", "qualifications": "Ten years of testing web services",
                   "independence": "Independent of the people who run the tested systems"},
        "summary": "One service of the lab was asked for one known weakness, and three fresh calls asked again.",
        "findings": {found["id"]: {"why": "Anyone who reaches the service reads its files.", "fix": "Update the service to a version its maker mended."}},
        "not_tested": [{"area": "Every other service", "reason": "The scope named one."}]}), encoding="utf-8")
    full, clean = render_sign_lint(w.eng, w.path, w.tmp / f"{w.eng}.key", w.public, w.tmp / "report", notes=notes)
    for page in (full, clean):
        four = text_of(section(page.read_bytes(), 4).encode()).replace("`", "")
        assert f"nuclei template {row['template']}, severity {row['severity']} by the template's own word" in four, four
        assert four.count("\nFinding F-") == 1 and four.count("\nVerified: result reproduced by knight verify at audit chain entry") == 1, four
        assert "3 of the 3 fresh calls named the template" in four, four
    # The client's own names stand in the full copy alone.
    assert found["target"].encode() in full.read_bytes().replace(b"\\", b"") and found["target"].encode() not in clean.read_bytes().replace(b"\\", b"")


def infra_road(w: World, capsys: pytest.CaptureFixture[str], judge: Callable[[], Any]) -> None:
    """From two signed calls to one verified finding and a verdict of the sensor on every call. `judge` brings the alert file in."""
    key = infra_key()
    service, rows = key["lab"][KEV], {row["set"]: row for row in key["nuclei"] if row["service"] == KEV}
    for run_id, name in ((INFRA_RUN, KEV_SET), (CONTROL_RUN, CONTROL_SET)):
        code = signed_nuclei(w, capsys, run_id, name)
        assert code == 0, capsys.readouterr().out

    # One finding, the one the answer key names; the control set found nothing, as the key says.
    assert rows[CONTROL_SET]["template"] == "none"
    held = findings.collect(w.eng)
    assert [(f["lane"], f["standards"]["template"]) for f in held] == [("infra", rows[KEV_SET]["template"])], held
    [found] = held
    assert (found["status"], found["severity"]) == ("candidate", {"scale": "nuclei", "level": rows[KEV_SET]["severity"]})
    assert (found["target"], found["location"]["port"], found["found_by"]["profile"]) == (service["host"], service["port"], KEV_SET)

    # knight verify writes the three fresh calls, the operator signs each, and all three name the template again.
    fresh, signed = w.tmp / f"{w.eng}.fresh", w.tmp / f"{w.eng}.approvals"
    argv = ["verify", w.eng, *w.keys, "--run-id", INFRA_VERIFY, "--finding", found["id"], "--workers", "1"]
    assert cli.main([*argv, "--emit-calls", str(fresh)]) == 0, capsys.readouterr().out
    signed.mkdir()
    files = sorted(fresh.iterdir())
    assert len(files) == 3
    for path in files:
        sign_call(w, path, signed / path.name)
    capsys.readouterr()
    code = cli.main([*argv, "--approvals", str(signed), "--allow-rootful"])
    said = capsys.readouterr().out
    assert code == 0 and "1 reproduced, 0 not reproduced, 0 inconclusive" in said, said
    [now] = findings.collect(w.eng)
    assert (now["id"], now["status"]) == (found["id"], "verified") and findings.problems(now) == []

    # The sensor's side: each of the five calls reads what the key says a connection to this service reads.
    judge()
    runs = {e["seq"]: e["data"]["run_id"] for e in audit.entries(w.eng) if e["kind"] == "call"}
    doc = shown(w, capsys)
    assert doc["not_judged"] == [], doc["not_judged"]
    assert sorted((runs[e["data"]["call_entry"]], e["data"]["status"]) for e in doc["verdicts"]) == sorted(
        [(INFRA_RUN, rows[KEV_SET]["verdict"]), (CONTROL_RUN, rows[CONTROL_SET]["verdict"]), *[(INFRA_VERIFY, rows[KEV_SET]["verdict"])] * 3])
    check_infra_reported(w, now, rows[KEV_SET])
    # The place for CouchDB: the answer key's third service is checked by Metasploit's module, never by nuclei. Its step goes here
    # once the lab can run it.


@pytest.fixture
def infra_host(emulate_host: Host) -> Iterator[Host]:
    """The infra profile's three services up beside the module's Falco, and the vulnerable Grafana's address; the three are removed after."""
    try:
        try:
            lab.up(infra=True)
            states = lab.status()
        except lab.LabError as exc:
            pytest.fail(f"the infra services did not come up: {exc}")
        for service in (*lab.INFRA_SERVICES, lab.FALCO):
            if states.get(service) != "healthy":
                pytest.fail(f"{service} did not come up: its container is {states.get(service) or 'not there'}")
        container = f"{lab.PROJECT}-{KEV}-1"
        out = livelab.docker("inspect", "--format", "{{ json .NetworkSettings.Networks }}", container)
        assert out.returncode == 0, f"docker inspect {container} failed: {out.stderr.strip()[-300:]}"
        address = json.loads(out.stdout)[lab.NETWORK].get("IPAddress")
        assert address, f"{container} has no IPv4 address on {lab.NETWORK}"
        yield Host(address, "", b"")
    finally:
        livelab.remove_services(lab.INFRA)


@live
@nuclei_installs
@needs_opa
def test_a_nuclei_match_becomes_one_verified_finding_that_the_sensor_scored(infra_host, tmp_path, capsys):
    w, alerts, service = engage_infra(tmp_path, infra_host), tmp_path / "alerts.json", infra_key()["lab"][KEV]
    where = {"port": service["port"], "rule": service["rule"]}
    _seen(alerts, w.host.address, datetime.now(UTC), **where)
    infra_road(w, capsys, lambda: _judge(w, alerts, **where))


# --- the same road in process: the real gate, planner and run loop, with Docker stood in -------------------------------

STAND_IN = "172.18.0.2"


def _row(run: Any) -> bytes:
    """The log's one row for the test the call's own arguments name, as run.ps1 prints it."""
    named = {flag: run.argv[run.argv.index(flag) + 1] for flag in ("-Technique", "-TestGuid")}
    return json.dumps({"format": "knight-atomic-log/1", "technique": named["-Technique"], "guid": named["-TestGuid"],
                       "started": "2026-12-24T09:00:00Z", "stopped": "2026-12-24T09:00:01Z", "exit_code": 0,
                       "process_id": 32}).encode("ascii") + b"\n"


@pytest.fixture
def stand_in(home, monkeypatch):  # noqa: F811 - the fixture test_run defines
    """An emulate host that is an address on a stand-in daemon's lab network, rootful as the live one is, with keys made
    here; the test sets what the image answers."""
    _host_key, host_line, client_key, _authorized = lab.make_ssh_keys()
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(subnets=["172.18.0.0/16"]))
    return Host(STAND_IN, host_line.decode("ascii").split()[1], client_key), fake


def _alert_file(w: World, seen: tuple[str, ...] = (RUN,)) -> Path:
    """What Falco would write around the engagement's calls: a connection from elsewhere before the first and after the
    last, and one of its own in each call whose run id is in `seen`, all to the host under the emulate rule at Notice."""
    entries = audit.entries(w.eng)
    at = {e["seq"]: e["time"] for e in entries}
    calls = [e for e in entries if e["kind"] == "call"]
    begun = [at[e["data"]["start_entry"]] for e in calls]
    rows = [line(shifted(begun[0], -1), "Notice", cip="172.18.0.99", sip=w.host.address),
            *(line(shifted(start, 1), "Notice", cip=e["data"]["source_address"], sip=w.host.address)
              for start, e in zip(begun, calls, strict=True) if e["data"]["run_id"] in seen),
            line(shifted(calls[-1]["time"], 1), "Notice", cip="172.18.0.99", sip=w.host.address)]
    path = w.tmp / f"{w.eng}.alerts.json"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


@needs_opa
def test_the_road_to_the_score_holds_with_docker_stood_in(stand_in, tmp_path, capsys):
    host, fake = stand_in
    fake.answers["invoke-atomic.run"] = _row
    # Unsigned, and then signed, each in an engagement of its own, as the live tests are.
    w = engage(tmp_path, host)
    _record, calls, said = plan(w, capsys)
    check_plan(w, calls, said)
    assert carry(w, calls) == campaign.RUN_REFUSED
    check_refused(w, capsys.readouterr().out)
    assert fake.tools == []

    w = engage(tmp_path, host)
    record, calls, _said = plan(w, capsys)
    code = carry(w, calls, sign(w, record))
    assert code == campaign.RUN_DONE, capsys.readouterr().out
    check_ran(w)
    ingest(w, _alert_file(w))
    check_scored(w, capsys)


@needs_opa
def test_a_step_caldera_ran_is_scored_derived_beside_the_profiles_own_verdicts_with_docker_stood_in(stand_in, tmp_path, capsys):
    # The profile's own two steps get verdicts, and the operation's T1033, which the profile names and Knight has no test
    # for, is told as Caldera's word. Failed before: the score said that imported steps are not scored.
    host, fake = stand_in
    fake.answers["invoke-atomic.run"], fake.answers["caldera-import.import"] = _row, lambda run: CALDERA_LOGS.read_bytes()
    lab_authority()
    w = engage(tmp_path, host, caldera=True)
    record, calls, _said = plan(w, capsys)
    assert carry(w, calls, sign(w, record)) == campaign.RUN_DONE, capsys.readouterr().out
    ingest(w, _alert_file(w))
    file = w.tmp / "import.json"
    file.write_text(json.dumps({"engagement": w.eng, "run_id": "import", "lane": "emulate", "tool": "caldera-import", "profile": "import", "target": CALDERA,
                                "account": "red-key", "inputs": {"port": CALDERA_PORT, "operation": OPERATION}}), encoding="utf-8")
    capsys.readouterr()
    # The import signs in to Caldera, so nothing but a signed approval lets it through.
    assert cli.main(["run", *w.keys, "--call", str(file), "--allow-rootful"]) == 2 and "needs a signed approval: knight approve --call for that call" in capsys.readouterr().out
    # What is signed is the call as a dry run gives it back, its two hashes in it.
    assert cli.main(["run", *w.keys, "--call", str(file), "--dry-run", "--allow-rootful"]) == 0
    file.write_text(capsys.readouterr().out, encoding="utf-8")
    approval = w.tmp / "import.approval.json"
    assert cli.main(["approve", *w.keys, "--key", str(w.tmp / f"{w.eng}.key"), "--call", str(file), "--out", str(approval)]) == 0
    assert cli.main(["run", *w.keys, "--call", str(file), "--approval", str(approval), "--allow-rootful"]) == 0, capsys.readouterr()
    check_scored(w, capsys)
    built = score(w, capsys)
    assert built["imported"] == {"basis": "derived", "operations": 1, "steps": 4, "outside": 1, "unnamed": 2, "left_out": 0, "unread": 0,
                                 "techniques": [{"technique": "T1033", "steps": 1, "succeeded": 1}]}
    assert {row["technique"]: row["status"] for row in built["techniques"]}["T1033"] == "no_verdict"
    assert cli.main(["joust", "score", w.eng, "--actor", ACTOR]) == 0
    said = capsys.readouterr().out
    assert "Caldera's word" in said and re.search(r"^  T1033 +derived +1 step Caldera reports, 1 of them a success$", said, re.M), said


@needs_opa
def test_a_session_that_never_opened_is_not_scored_with_docker_stood_in(stand_in, tmp_path, capsys):
    # Exit 4 is run.ps1's own for a session that did not open, before it starts the test.
    host, fake = stand_in
    fake.answers["invoke-atomic.run"] = lambda run: (4, b"", b"invoke-atomic: the SSH session could not be opened\n")
    w = engage(tmp_path, host)
    record, calls, _said = plan(w, capsys)
    assert carry(w, calls, sign(w, record)) == campaign.RUN_FAILED, capsys.readouterr().out
    ingest(w, _alert_file(w))
    check_not_scored(w, capsys)


@needs_opa
def test_the_three_verdicts_come_out_with_docker_stood_in(stand_in, tmp_path, capsys):
    host, fake = stand_in
    fake.answers["nmap.service_scan"] = lambda run: (
        f'<nmaprun><host><address addr="{STAND_IN}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{CLOSED_PORT}">'
        '<state state="closed"/></port></ports></host></nmaprun>').encode("ascii")
    w = engage(tmp_path, host)
    _scan(w, "seen", lab.EMULATE_PORT)
    _scan(w, "unseen", CLOSED_PORT)
    ingest(w, _alert_file(w, seen=("seen",)))
    assert _verdicts(w, capsys) == {"seen": "alerted", "unseen": "invisible"}
    quiet = engage(tmp_path, host, threshold="Warning")
    _scan(quiet, "quiet", lab.EMULATE_PORT)
    ingest(quiet, _alert_file(quiet, seen=("quiet",)))
    assert _verdicts(quiet, capsys) == {"quiet": "logged_silent"}


def test_a_removal_that_fails_does_not_keep_the_next_one_from_being_tried(monkeypatch, tmp_path):
    tried: list[str] = []

    def falco(_kept: Path) -> None:
        tried.append("falco")
        raise AssertionError("docker compose rm failed")

    def docker(*args: str, **_options: Any) -> SimpleNamespace:
        tried.append(args[0])
        return SimpleNamespace(returncode=1, stderr="volume is in use")

    monkeypatch.setitem(globals(), "remove_falco", falco)
    monkeypatch.setitem(globals(), "_compose", lambda *_args, **_options: tried.append("host"))
    monkeypatch.setattr(livelab, "docker", docker)
    with pytest.raises(AssertionError) as failed:
        _clear(tmp_path / KEPT)
    assert tried == ["falco", "host", "volume"]
    assert "Falco: docker compose rm failed" in str(failed.value) and "volume is in use" in str(failed.value)
    assert "the emulate host" not in str(failed.value)


ROW = _row(SimpleNamespace(argv=["-Technique", TECHNIQUE, "-TestGuid", GUID]))


@pytest.fixture
def named(stand_in, tmp_path, capsys, monkeypatch):
    """The named profile's road on stand-ins. The host is one flag, the file on it, which the image's answer clears as the
    test's cleanup does. The sensor is a list of what it saw: each connection to the host as the tool makes it, at the
    sensor's own reading of the clock, from the address the daemon gave the tool's container to the address on the tool's
    command line. Nothing of it is read from Knight's chain, so the matcher has two accounts to hold together.
    `broken` takes one thing away."""
    host, fake = stand_in
    keep_keys(host)
    monkeypatch.setattr(lab, "_emulate_address", lambda: host.address)
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        cli._emulate_said(lab.emulate_scope())
    w = engage_as_printed(tmp_path, dataclasses.replace(host, said=printed.getvalue()))
    there, saw = [False], []

    def walk(actor: str, **broken: Any) -> dict[str, Any]:
        def connects(source: str, address: str, priority: str = "Notice") -> None:
            saw.append((datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), source, address, priority))

        def answer(run: Any) -> Any:
            given = fakebackend.SOURCE_ADDRESSES[4]
            if "answer" not in broken or broken["answer"][0] != 4:
                connects(broken.get("source", given), broken.get("elsewhere", run.argv[run.argv.index("-HostName") + 1]), broken.get("priority", "Notice"))
            there[0] = "file_left" in broken
            return broken["answer"] if "answer" in broken else _row(run)

        def on_host(script: str) -> str:
            if script == PLANT:
                there[0] = True
                return "planted"
            assert script == LOOK
            return "left" if there[0] else "gone"

        def seen(path: Path, address: str, after: datetime) -> list[dict[str, Any]]:
            if "late" in broken:
                # A sensor whose clock runs behind: what it saw of the tool stands an hour before the call.
                saw[:] = [(shifted(at, -3_600_000_000)[:-4] + "Z" if source == fakebackend.SOURCE_ADDRESSES[4] else at, source, to, priority)
                          for at, source, to, priority in saw]
            connects("172.18.0.99", address)
            path.write_text("".join(json.dumps(line(shifted(at), priority, cip=source, sip=to, rule=EMULATE_RULE)) + "\n"
                                    for at, source, to, priority in sorted(saw)), encoding="utf-8")
            return [r for r in parse.falco_json_v1(path.read_bytes()) if _same(r.get("dest_ip"), address)]

        def carries(world: World, calls: Path, batch: Path | None = None) -> int:
            code = carry_(world, calls, batch)
            if batch is None and "early" in broken:
                # A session made while the unsigned call was tried: from another address, or from the very one the daemon
                # gives the signed call's container afterwards.
                connects(broken["early"] or fakebackend.SOURCE_ADDRESSES[4], host.address)
            return code

        carry_ = carry
        monkeypatch.setitem(globals(), "carry", carries)
        fake.answers["invoke-atomic.run"], fake.answers["nmap.service_scan"] = answer, lambda _run: NMAP_XML
        monkeypatch.setitem(globals(), "_on_host", on_host)
        monkeypatch.setitem(globals(), "_seen", seen)
        return end_to_end(w, capsys, actor)

    return walk


@needs_opa
def test_the_cl0p_road_holds_with_docker_stood_in(named):
    check_cl0p(named("cl0p"))


@needs_opa
def test_the_akira_road_holds_in_its_two_lanes_with_docker_stood_in(named):
    assert check_akira(named("akira")) in joust.STATUSES


@needs_opa
@pytest.mark.parametrize("broken, words", [
    ({"answer": (6, ROW, b"")}, "the signed run did not end well"),
    ({"answer": (4, b"", b"")}, "the signed run did not end well"),
    ({"file_left": True}, "the test's cleanup did not work on the host"),
    ({"source": "172.18.0.98"}, "no alert of the signed step's own session"),
    ({"elsewhere": "172.18.0.3"}, "no alert of the signed step's own session"),
    ({"late": True}, "no alert of the signed step's own session"),
    ({"early": "172.18.0.77"}, "a session reached the host while the unsigned call was tried"),
    ({"early": None}, "a session reached the host while the unsigned call was tried"),
    ({"priority": "Debug"}, "the step reads logged_silent"),
], ids=["cleanup-failed", "no-session", "file-left", "another-session", "another-host", "a-clock-behind", "session-unsigned", "session-unsigned-same-address", "below-the-threshold"])
def test_the_named_road_stops_at_the_one_thing_that_is_broken(named, broken, words):
    with pytest.raises(AssertionError, match=words):
        named("cl0p", **broken)


@needs_opa
@pytest.mark.parametrize("names_a_test", [True, False], ids=["with-its-test", "with-no-test"])
def test_a_denied_step_never_becomes_a_call_and_refuses_the_plan_when_it_names_its_test(stand_in, tmp_path, capsys, monkeypatch, names_a_test):
    # Cl0p's own file, with one technique it never runs, a cleared event log, ordered as a step. One that names its test would run it,
    # so nothing is planned; one that names none runs nothing, so it is listed and the rest is planned.
    folder = tmp_path / "actors"
    folder.mkdir()
    doc = yaml.safe_load((ROOT / planner.ACTORS / "cl0p.yaml").read_text(encoding="utf-8"))
    doc["not_run"] = [entry for entry in doc["not_run"] if entry["technique"] != "T1070.001"]
    doc["steps"].append({"technique": "T1070.001", "lane": "emulate", "tool": "invoke-atomic", "prediction": "invisible",
                         **({"test": f"T1070.001/{GUID}"} if names_a_test else {})})
    (folder / "cl0p.yaml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    host, fake = stand_in
    w, calls = engage(tmp_path, host), tmp_path / "calls.json"
    monkeypatch.setattr(planner, "ACTORS", str(folder))
    before = audit.read_text(w.eng)
    capsys.readouterr()
    code = cli.main(["plan", w.eng, *w.keys, "--emulate", "cl0p", "--rules", planner.ACTOR_RULES, "--calls-out", str(calls), "--run-id", RUN])
    said = capsys.readouterr()
    assert fake.tools == []
    if not names_a_test:
        assert code == campaign.PLAN_MADE, said
        assert re.search(r"never run: step [0-9]+ \(T1070\.001\) is a technique the emulate lane denies", said.out), said
        [one] = json.loads(calls.read_text(encoding="utf-8"))
        assert one["inputs"]["test"] == f"{TECHNIQUE}/{GUID}", one
        return
    assert code not in (campaign.PLAN_MADE, campaign.PLAN_EMPTY)
    assert "T1070.001" in said.err and "no step of the actor is planned" in said.err, said
    # No plan entry, no file of calls and no other word on the chain: nothing a signature or a run could take up.
    assert audit.read_text(w.eng) == before and not calls.exists() and fake.tools == []
    assert not any(e["kind"] == decision.PLAN for e in audit.entries(w.eng))


# --- the infrastructure finding's road in process, and what breaks it ----------------------------------------------------


NUCLEI_FIXTURES = ROOT / "tests" / "fixtures" / "nuclei"


def _printed(name: str, matched: str | None) -> bytes:
    """What the nuclei image prints for the set `name`: a recorded match, or none, then its summary and its count of requests."""
    lines = [] if matched is None else (NUCLEI_FIXTURES / f"{matched}.jsonl").read_text(encoding="utf-8").splitlines()
    picks = nuclei_list.picked(name, "all")
    asked = nuclei_list.requests(picks)
    said = {"picked": len(picks), "reached": len(picks), "lost": 0, "short": 0, "over": False, "stopped": None, "firewall": False, "codes": {"404": asked}}
    return "".join(f"{one}\n" for one in (*lines, json.dumps({"knight-summary": said}, separators=(",", ":")),
                                          f'{{"knight-requests":{{"asked":{asked},"unanswered":0}}}}') if one.strip()).encode()


@pytest.fixture
def infra_walk(stand_in, tmp_path, capsys):
    """The infrastructure finding's road on stand-ins: `kev` is what kev-verify prints on each of its four runs, `control` what the
    control set prints, and `seen` the run ids the sensor saw."""
    host, fake = stand_in

    def walk(kev: tuple[str | None, ...] = ("kev-verify-grafana",) * 4, control: str | None = None,
             seen: tuple[str, ...] = (INFRA_RUN, CONTROL_RUN, INFRA_VERIFY)) -> None:
        fake.names[infra_key()["lab"][KEV]["host"]] = host.address
        prints = iter(kev)
        fake.answers["nuclei.kev-verify"] = lambda _run: _printed(KEV_SET, next(prints))
        fake.answers["nuclei.default-logins"] = lambda _run: _printed(CONTROL_SET, control)
        w = engage_infra(tmp_path, host)
        infra_road(w, capsys, lambda: ingest(w, _alert_file(w, seen)))

    return walk


@needs_opa
def test_the_infrastructure_findings_road_holds_with_docker_stood_in(infra_walk):
    infra_walk()


@needs_opa
@pytest.mark.parametrize(("broken", "words"), [
    ({"kev": (None,) * 4}, r"^\[\]"),
    ({"control": "default-logins-grafana"}, "grafana-default-login"),
    ({"kev": ("kev-verify-grafana", "kev-verify-grafana", None, "kev-verify-grafana")}, "0 reproduced"),
    ({"seen": (INFRA_RUN, CONTROL_RUN)}, "invisible"),
], ids=["no match", "the control matched", "one fresh call named nothing", "the sensor missed the fresh calls"])
def test_the_infrastructure_road_stops_at_the_one_thing_that_is_broken(infra_walk, broken, words):
    with pytest.raises(AssertionError, match=words):
        infra_walk(**broken)


def test_the_live_infrastructure_test_opens_when_the_install_takes_nuclei():
    """The skip reads the install's own refusal, so the commit that writes the maintainer's yes for nuclei opens the live test."""
    row = {one.tool: one for one in supply.trust_rows()}["nuclei"]
    assert supply.unasked(row) == (NUCLEI_WAITS is not None)


# --- a recorded cluster file, read by kubescape's own image with no network -------------------------------------------------


@live
@needs_opa
def test_a_recorded_cluster_file_gives_the_verdicts_the_recorded_run_gave_and_another_clusters_file_none(home, tmp_path, capsys):  # noqa: F811
    """The made-up cluster of tests/fixtures/kubescape, by the framework nsa, held control by control to what the same image printed when the sample
    was recorded. The control: the same file under a signed row of another cluster fails and files nothing."""
    fixtures = Path(__file__).resolve().parents[1] / "fixtures" / "kubescape"
    file = fixtures / "cluster.json"
    pin = hashlib.sha256(file.read_bytes()).hexdigest()
    wanted = parse.PARSERS["kubescape_json_v1"]((fixtures / "nsa.jsonl").read_bytes())
    (uid,) = {row["system_uid"] for row in wanted}
    assert cli.main(["input", "add", str(file)]) == 0

    def read(name: str, named: str) -> tuple[int, dict]:
        eng = livelab.engagement(f"m6-{name}")
        path, public, _verified = livelab.signed(tmp_path, eng, targets=[], cluster_files=[
            {"sha256": pin, "cluster": "shop-cluster.example.test", "owner_consent_ref": "own cluster", "recorded": "2026-12-29", "system_uid": named}])
        call = tmp_path / f"{name}.json"
        call.write_text(json.dumps({"engagement": eng, "run_id": name, "lane": "cluster-audit", "tool": "kubescape", "cluster_file": pin,
                                    "inputs": {"framework": "nsa", "cluster": pin}}))
        code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call)])
        ((entry, body),) = [(data, body) for _entry, data, body in records.open(eng).vouched_records(statuses=("done", "failed"), run_id=name)[1]]
        return code, {**body, "entry_status": entry["status"]}

    code, body = read("cluster", uid)
    assert code == 0 and body["entry_status"] == "done", capsys.readouterr().out
    kept = {row["control_id"]: (row["state"], row["why"]) for row in body["cluster_controls"]}
    assert kept == {row["control_id"]: (row["state"], row["why"]) for row in wanted} and len(kept) == 26
    other = "11111111-2222-3333-aaaa-555555555555"
    assert other != uid
    code, body = read("cluster-other", other)
    assert code != 0 and body["entry_status"] == "failed" and not body.get("cluster_controls")
