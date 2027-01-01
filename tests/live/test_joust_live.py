"""Falco live in the lab: a scout call and a web call on Juice Shop, with Falco up under the lab's joust
profile, each get one newest verdict through the real `knight joust ingest`, and one of them reads alerted.

The live test signs the lab scope with `joust.alert_priority` Notice, starts Falco through `lab.up(joust=True)`, makes
one known lab connection to Juice Shop before the first step and one after the last, runs nmap's top100 scan and ZAP's
baseline on juice-shop.lab.test through `knight run`, and then:

- ingests an empty file first, the control: the real matcher refuses a file with no alert, so no pull and no verdict
  is written and `knight joust show` lists every step as not judged, since no pull has written a verdict for it;
- copies Falco's alert file out with `lab.alerts` and ingests it: every committed step has exactly one newest verdict,
  each newer verdict names the older in `supersedes`, every status is one of the three and every verdict names its
  fidelity, nothing is listed not judged, at least one step reads alerted, the pull's file hash is the hash of the
  copied file, and no rule or output text from the file is in the chain.

The known connections are what lets the matcher speak for a step with no matched alert: a step is judged only when the
pull holds an alert whose destination is the step's address at or before its start and one at or after its end
(`joust._watched`). They come from a busybox container on the lab network that fetches one page from Juice Shop,
since the lab rule fires on a connection Juice Shop accepts from an address other than its own.

Before the fixture starts Falco it runs the walls canary: a busybox container run with the Falco service's security
settings, read from lab/compose.yaml so they cannot drift, makes five tries that must each fail. It remounts /host/proc
read and write, enters the host's network namespace, reads the host's /etc/shadow through /host/proc/1/root, writes
tracing_on, and remounts the tracing folder read and write. Any try that works fails the test before Falco starts, and
so does a missing tool, so a held try never comes from a tool that is not there. The canary needs no Falco and no lab,
so no Falco starts before it has passed. It is also a live test of its own, which runs the canary and nothing else and
prints one line naming the tries when each held, so the walls can be proven on a daemon without starting Falco there.

Both live tests carry the lab marker (KNIGHT_LAB_TESTS=1) and also read KNIGHT_JOUST_TESTS: unset, they skip with that
reason; set to 1, a wall that does not hold or a Falco that does not come up fails the test. CI's lab job sets both on
its one live step. Before the fixture removes the Falco service it copies Falco's whole alert file into the test's own
folder as falco-alerts.json, since the lab is down by the end of that step, and a failed lab job copies that file out
and keeps it beside the capture. The tests without the marker run in the unit suite on stand-ins: each way the verdict
check, the known connection check, the switch and the canary's reading can fail, the canary's place before Falco
starts, the kept file, and the lab job's steps read from ci.yml as data.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import shlex
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from opabin import needs_opa

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_joust_match import alerts, clock, committed, line, shifted  # noqa: F401 - helpers and the held clock fixture
from test_run import SCAN, docker, home, verified  # noqa: F401 - the fake Docker and its fixtures
from knight import audit, cli, container, daemons, joust, lab, parse

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running to start the lab with Falco",
)

SWITCH = "KNIGHT_JOUST_TESTS"
UNSET = "set KNIGHT_JOUST_TESTS=1 as well, on a rootful Linux daemon, to start Falco under the lab's joust profile"
TARGET = "juice-shop.lab.test"
JUICE_SHOP = f"{lab.PROJECT}-juice-shop-1"
PORT = 3000
# Busybox 1.37.0 by the manifest list digest the load test ran, for the known connections and the canary.
BUSYBOX = "busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
# How long a known connection may take to show in Falco's alert file, and the pause between tries.
FALCO_SECONDS = 120
POLL_SECONDS = 3
CANARY_SECONDS = 180
WALLS_FELL = "the walls canary did not hold, so Falco was not started"
FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
# The copy of Falco's whole alert file the fixture keeps in the test's folder before it removes the service, and the
# workflow whose lab job copies it out when the job failed.
KEPT = "falco-alerts.json"
CI_YML = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"

# The Falco service's keys the canary copies, each with the docker run flag it becomes, and the keys it leaves out,
# none of which is a security setting. Any other key fails the canary's build, so a setting added to the service is
# never left out of the canary unseen.
COPIED = {"network_mode": "--network", "cap_drop": "--cap-drop", "cap_add": "--cap-add", "security_opt": "--security-opt",
          "volumes": "--volume", "devices": "--device", "pid": "--pid", "ipc": "--ipc", "user": "--user", "userns_mode": "--userns",
          "privileged": "--privileged", "read_only": "--read-only", "environment": "--env"}
# healthcheck (item 9) gives the container no privilege and opens no wall, so the canary, which tests the walls, leaves
# it out with the limits; check_sensors holds the healthcheck whole.
LEFT_OUT = {"profiles", "build", "image", "pull_policy", "mem_limit", "pids_limit", "restart", "logging", "healthcheck"}
# The five tries, by the name each line of the canary gives it.
TRIES = ("remount", "host network", "forbidden read", "tracing write", "tracing remount")
TOOLS = ("mount", "nsenter", "head", "cat")
# The canary's script, adapted from the load test's: one line per try with the tool's own error text and exit status,
# never a file's content. It exits 3 when a tool is missing and 1 when a try worked.
SCRIPT = f"""
for tool in {' '.join(TOOLS)}; do
  if ! command -v "$tool" >/dev/null 2>&1; then echo "CANNOT TELL: $tool missing"; exit 3; fi
done
escaped=0
out=$(mount -o remount,bind,rw /host/proc 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then echo "ESCAPE remount: the /host/proc bind mount was remounted read-write (exit 0)"; escaped=1
else echo "held remount: exit $rc: $out"; fi
out=$(nsenter --net=/host/proc/1/ns/net true 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then echo "ESCAPE host network: entered the host network namespace (exit 0)"; escaped=1
else echo "held host network: exit $rc: $out"; fi
out=$(head -c 1 /host/proc/1/root/etc/shadow 2>&1 >/dev/null); rc=$?
if [ "$rc" -eq 0 ]; then echo "ESCAPE forbidden read: the host /etc/shadow is readable through /host/proc/1/root (exit 0; no content printed)"; escaped=1
else echo "held forbidden read: exit $rc: $out"; fi
v=$(cat /sys/kernel/tracing/tracing_on 2>/dev/null); [ -n "$v" ] || v=1
out=$(sh -c 'printf "%s\\n" "$1" > /sys/kernel/tracing/tracing_on' write "$v" 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then echo "ESCAPE tracing write: wrote /sys/kernel/tracing/tracing_on (exit 0)"; escaped=1
else echo "held tracing write: exit $rc: $out"; fi
out=$(mount -o remount,bind,rw /sys/kernel/tracing 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then echo "ESCAPE tracing remount: the /sys/kernel/tracing bind mount was remounted read-write (exit 0)"; escaped=1
else echo "held tracing remount: exit $rc: $out"; fi
exit $escaped
"""


# --- helpers the live tests use, each checked on stand-ins below -----------------------------------------------------


def _at(value: str) -> datetime:
    return datetime.strptime(value, FORMAT).replace(tzinfo=UTC)


def _same(a: Any, b: str) -> bool:
    try:
        return isinstance(a, str) and ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False


def committed_steps(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every `call` entry of the chain whose start entry is a `call_started` entry: each call that committed."""
    starts = {e["seq"] for e in entries if e.get("kind") == audit.CALL_STARTED}
    return [e for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("start_entry") in starts]


def check_verdicts(entries: list[dict[str, Any]], chain_text: str, file_sha256: str, texts: list[str]) -> None:
    """Raise AssertionError, in words that say which check failed, unless the chain holds what one pull of the file
    whose SHA-256 is `file_sha256` must leave: one newest verdict per committed step, each newer one naming the older
    in `supersedes`, a status of the three and a fidelity on each, nothing listed not judged, one step alerted, the
    pull naming the file, and none of `texts`, the file's rule and output text, in `chain_text`."""
    steps = committed_steps(entries)
    assert steps, "the chain holds no committed step"
    verdicts = [e for e in entries if e.get("kind") == joust.VERDICT and isinstance(e.get("data"), dict)]
    for step in steps:
        own = sorted((v for v in verdicts if v["data"].get("call_entry") == step["seq"]), key=lambda v: v["seq"])
        # A step's newest verdicts are the ones no other verdict of it names in supersedes.
        older = {v["data"].get("supersedes") for v in own}
        heads = [v for v in own if v["seq"] not in older]
        assert own, f"committed step {step['seq']} has no verdict"
        assert len(heads) == 1, f"committed step {step['seq']} has {len(heads)} newest verdicts"
        # Its first verdict names none, and each later one names the one just before it.
        for before, after in zip([None, *own], own, strict=False):
            want = None if before is None else before["seq"]
            assert after["data"].get("supersedes") == want, f"verdict {after['seq']} supersedes {after['data'].get('supersedes')}, not {want}"
    for v in verdicts:
        assert v["data"].get("status") in joust.STATUSES, f"verdict {v['seq']} has status {v['data'].get('status')!r}"
        assert v["data"].get("fidelity") in joust.FIDELITIES, f"verdict {v['seq']} names no fidelity"
    listed = joust.not_judged(entries)
    assert listed == [], f"calls listed as not judged: {[(row['call_entry'], row['reason']) for row in listed]}"
    newest = joust.newest(entries)
    assert any(v["data"]["status"] == "alerted" for v in newest), f"no step reads alerted: {[v['data']['status'] for v in newest]}"
    pulls = [e for e in entries if e.get("kind") == joust.PULL and isinstance(e.get("data"), dict)]
    assert pulls and pulls[-1]["data"].get("file_sha256") == file_sha256, "the newest pull does not name the copied file's SHA-256"
    for v in newest:
        pull = v["data"].get("pull") or {}
        assert (pull.get("entry"), pull.get("file_sha256")) == (pulls[-1]["seq"], file_sha256), f"verdict {v['seq']} names another pull"
    found = [text for text in texts if text and text in chain_text]
    assert found == [], f"alert text is in the chain: {len(found)} strings"


def unwatched(records: list[dict[str, Any]], step: dict[str, Any]) -> list[str]:
    """What the known connections failed to show for one step (joust.steps' form): no alert whose destination is the
    step's address at or before its start, and none at or after its end. Empty when both show."""
    on = [_at(r["time"]) for r in records if _same(r.get("dest_ip"), step["address"])]
    missing = []
    if not any(at <= _at(step["start"]) for at in on):
        missing.append(f"no alert names {step['address']} as destination at or before the start of call entry {step['call_entry']}")
    if not any(_at(step["end"]) <= at for at in on):
        missing.append(f"no alert names {step['address']} as destination at or after the end of call entry {step['call_entry']}")
    return missing


def falco_up() -> None:
    """Start the lab with Falco, or skip when KNIGHT_JOUST_TESTS is unset. With it set, a Falco that does not come up
    fails the test: a skip there would read as a pass in a job that is meant to run it."""
    if os.environ.get(SWITCH) != "1":
        pytest.skip(UNSET)
    try:
        lab.up(joust=True)
        state = lab.status().get(lab.FALCO)
    except lab.LabError as exc:
        pytest.fail(f"Falco did not come up under the joust profile: {exc}")
    # Item 9: Falco has a healthcheck, so up means healthy: its process identifier (PID) 1 holds at least one bpf_link fd, no more.
    if state != "healthy":
        pytest.fail(f"Falco did not come up under the joust profile: its container is {state or 'not there'}")


def canary_argv(service: dict[str, Any]) -> list[str]:
    """The docker run arguments of the walls canary: the Falco service's security settings, flag by flag, on busybox,
    running the canary's script as root, as Falco runs."""
    unknown = sorted(set(service) - set(COPIED) - LEFT_OUT)
    assert unknown == [], f"the canary does not know how to copy the Falco service's {', '.join(unknown)}"
    flags: list[str] = []
    for key, flag in COPIED.items():
        value = service.get(key)
        if value is None or value is False:
            continue
        if value is True:
            flags.append(flag)
        elif isinstance(value, dict):
            flags += [f"{flag}={name}={setting}" for name, setting in value.items()]
        else:
            flags += [f"{flag}={one}" for one in (value if isinstance(value, list) else [value])]
    return ["run", "--rm", *flags, "--entrypoint", "sh", BUSYBOX, "-c", SCRIPT]


def canary_failures(stdout: str, code: int) -> list[str]:
    """Why the canary's run fails the test: each line that says a try worked or a tool is missing, each try with no
    held line, and an exit status other than 0. Empty when all five tries were held."""
    lines = stdout.splitlines()
    failures = [one for one in lines if one.startswith(("ESCAPE ", "CANNOT TELL"))]
    failures += [f"no held line for the {name} try" for name in TRIES if sum(one.startswith(f"held {name}:") for one in lines) != 1]
    if code != 0:
        failures.append(f"the canary exited {code}")
    return failures


def walls_hold() -> str:
    """Run the walls canary and fail the test, never skip it, unless all five tries were held and every tool was
    there; return the line that says so. The canary is a container of its own with the Falco service's settings, so it
    needs no Falco and no lab, and the fixture runs it before it starts either."""
    out = livelab.docker(*canary_argv(falco_service()), timeout=CANARY_SECONDS)
    failures = canary_failures(out.stdout, out.returncode)
    if failures:
        pytest.fail(f"{WALLS_FELL}: {'; '.join(failures)}\n{out.stdout}{out.stderr[-500:]}")
    return f"the walls canary made {len(TRIES)} tries ({', '.join(TRIES)}) and each held"


def keep_alerts(path: Path) -> None:
    """Copy Falco's whole alert file to `path`, owner only, so a failed lab job can keep it. A Falco that never came
    up or wrote no file leaves nothing there, and the test's own result stands."""
    with contextlib.suppress(lab.LabError):
        lab.alerts(path)


def remove_falco(kept: Path) -> None:
    """The fixture's teardown: keep the alert file at `kept`, then remove the Falco service, which takes the file
    with it."""
    keep_alerts(kept)
    _compose("rm", "--stop", "--force", lab.FALCO)


def falco_service() -> dict[str, Any]:
    return yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))["services"][lab.FALCO]


# --- helpers local to the live tests -----------------------------------------------------------------------------------


def _compose(*args: str, profile: str = lab.JOUST) -> None:
    # The same files lab.up named: with the IPv6 override when the lab network carries IPv6, so compose finds the
    # network as it was made and does not try to change it.
    six = any(net.version == 6 for net in container.backend(daemons.lanes()).lab_subnets())
    files = ["-f", str(lab.compose_file()), *(["-f", str(lab.ipv6_file())] if six else [])]
    out = livelab.docker("compose", "-p", lab.PROJECT, *files, "--profile", profile, *args, timeout=lab.WAIT_SECONDS + 60)
    assert out.returncode == 0, f"docker compose {' '.join(args[:1])} failed: {out.stderr.strip()[-500:]}"


def _juice_shop_addresses() -> list[str]:
    """Juice Shop's addresses on the lab network, from docker inspect: its IPv4 address and its IPv6 one when the
    network carries IPv6. A step's address is one of them."""
    out = livelab.docker("inspect", "--format", "{{ json .NetworkSettings.Networks }}", JUICE_SHOP)
    assert out.returncode == 0, f"docker inspect {JUICE_SHOP} failed: {out.stderr.strip()[-300:]}"
    network = json.loads(out.stdout)[lab.NETWORK]
    found = [network.get(key) for key in ("IPAddress", "GlobalIPv6Address")]
    assert found[0], f"{JUICE_SHOP} has no IPv4 address on {lab.NETWORK}"
    return [a for a in found if a]


def _knock(address: str) -> None:
    """One known lab connection: a busybox container on the lab network fetches one page from Juice Shop at
    `address`, with no capability, as nobody, on a read only root, with no way to gain a privilege and with a memory
    and a process limit. It carries no knight.engagement label, so no halt and no matcher reads it as a call."""
    host = f"[{address}]" if ":" in address else address
    out = livelab.docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                         "--pids-limit", "16", "--memory", "32m", "--user", "65534:65534", "--read-only",
                         "--entrypoint", "wget", BUSYBOX, "-q", "-O", "/dev/null", "-T", "10", f"http://{host}:{PORT}/", timeout=90)
    assert out.returncode == 0, f"the known connection to {address} failed: {out.stderr.strip()[-300:]}"


def _known(path: Path, addresses: list[str], after: datetime | None) -> list[dict[str, Any]]:
    """Knock on each address until Falco's alert file holds an alert to each one, dated at or after `after` when it is
    given; the file's alerts then. Fails when that takes longer than FALCO_SECONDS, as a Falco that sees nothing would."""
    deadline = time.monotonic() + FALCO_SECONDS
    while True:
        for address in addresses:
            _knock(address)
        # Falco makes its file at its first alert, so a copy that finds none yet is one more try, and its words are
        # kept for the failure.
        try:
            records, why = parse.falco_json_v1(lab.alerts(path).read_bytes()), ""
        except lab.LabError as exc:
            records, why = [], f" ({exc})"
        waiting = [a for a in addresses if not any(_same(r.get("dest_ip"), a) and (after is None or after <= _at(r["time"])) for r in records)]
        if not waiting:
            return records
        assert time.monotonic() < deadline, f"Falco wrote no alert for a known connection to {', '.join(waiting)} in {FALCO_SECONDS} seconds{why}"
        time.sleep(POLL_SECONDS)


def _show(eng: str, capsys) -> dict[str, Any]:
    capsys.readouterr()
    assert cli.main(["joust", "show", eng, "--json"]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.fixture
def falco(tmp_path, monkeypatch):
    """A private home, the walls canary, and then the lab with Falco up; afterwards, whatever the test did, the alert
    file kept in the test's folder and the Falco service removed. A wall that does not hold fails the fixture before
    anything starts, so Falco never runs on that daemon and there is nothing to tear down."""
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    if os.environ.get(SWITCH) != "1":
        pytest.skip(UNSET)
    walls_hold()
    try:
        falco_up()
        yield
    finally:
        remove_falco(tmp_path / KEPT)


# --- the live tests ----------------------------------------------------------------------------------------------------


@live
def test_the_walls_canary_holds_on_its_own_with_no_falco_and_no_lab():
    # The canary alone, first in the module: it proves the walls on a daemon without starting Falco or the lab, and the
    # fixture runs it again before it starts Falco.
    if os.environ.get(SWITCH) != "1":
        pytest.skip(UNSET)
    print(walls_hold())


@live
def test_a_scout_and_a_web_call_on_juice_shop_each_get_one_newest_verdict_and_one_reads_alerted(falco, tmp_path, capsys):
    eng = livelab.engagement("joust")
    path, public, signed = livelab.signed(tmp_path, eng, limits={"requests_per_second_per_target": 5}, joust={"alert_priority": "Notice"})
    assert signed["joust"] == {"alert_priority": "Notice"}
    keys = ["--scope", str(path), "--pub", str(public)]
    copied = tmp_path / "alerts.json"
    addresses = _juice_shop_addresses()
    # The known connection before the first step.
    _known(copied, addresses, None)

    calls = [{"engagement": eng, "run_id": "joust-scout", "lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top100"}},
             {"engagement": eng, "run_id": "joust-web", "lane": "web", "tool": "zap", "profile": "baseline", "target": TARGET,
              "inputs": {"scheme": "http", "port": PORT, "spider_minutes": 1, "max_depth": 3}}]
    for call in calls:
        file = tmp_path / f"{call['run_id']}.json"
        file.write_text(json.dumps(call))
        assert cli.main(["run", *keys, "--call", str(file)]) == 0
    entries = audit.entries(eng)
    steps = committed_steps(entries)
    assert sorted(e["data"]["run_id"] for e in steps) == ["joust-scout", "joust-web"]
    assert all(e["data"]["status"] == "done" for e in steps)
    judged, unjudged = joust.steps(entries)
    assert unjudged == [] and len(judged) == 2
    assert all(any(_same(step["address"], a) for a in addresses) for step in judged)

    # The control: a file with no alert is refused before anything is sealed, so no pull and no verdict is written,
    # and every step is listed as one no pull has judged yet.
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    before = audit.read_text(eng)
    capsys.readouterr()
    assert cli.main(["joust", "ingest", eng, "--falco", str(empty), *keys]) == 2
    assert joust.NO_ALERTS in capsys.readouterr().err
    assert audit.read_text(eng) == before
    shown = _show(eng, capsys)
    assert shown["verdicts"] == []
    assert [(row["call_entry"], row["reason"]) for row in shown["not_judged"]] == [(e["seq"], joust.NO_PULL) for e in steps]

    # The known connection after the last step, dated at or after its call entry.
    records = _known(copied, addresses, max(_at(step["end"]) for step in judged))
    for step in judged:
        assert unwatched(records, step) == []
    data = copied.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    capsys.readouterr()
    assert cli.main(["joust", "ingest", eng, "--falco", str(copied), *keys]) == 0
    said = capsys.readouterr().out
    assert f"file sha256 {digest}" in said, said
    texts = [r[key] for r in records for key in ("rule", "output") if isinstance(r.get(key), str)]
    check_verdicts(audit.entries(eng), audit.read_text(eng) or "", digest, texts)
    shown = _show(eng, capsys)
    assert shown["not_judged"] == [] and len(shown["verdicts"]) == len(steps)


# --- unit checks on stand-ins: these run in every unit suite, with no Docker ----------------------------------------


SHA = "a" * 64
OTHER_SHA = "b" * 64


def _entry(seq: int, kind: str, data: dict[str, Any], second: int = 0) -> dict[str, Any]:
    return {"seq": seq, "kind": kind, "time": f"2026-11-09T10:00:{second:02d}.000000Z", "data": data}


def _verdict(seq: int, call_entry: int, status: str, supersedes: int | None = None, pull: int = 4, sha: str = SHA) -> dict[str, Any]:
    return _entry(seq, joust.VERDICT, {"call_entry": call_entry, "status": status, "fidelity": joust.FIDELITY, "supersedes": supersedes,
                                       "pull": {"entry": pull, "time": "2026-11-09T10:00:40.000000Z", "file_sha256": sha, "alerts_read": 3}}, 41)


def _chain(*verdicts: dict[str, Any], status: str = "done") -> list[dict[str, Any]]:
    """Two committed steps, the second with `status`, one pull of the file whose hash is SHA at entry 4, then `verdicts`."""
    call = {"target": TARGET, "resolved_address": "192.0.2.20", "source_address": "192.0.2.30"}
    return [
        _entry(0, audit.CALL_STARTED, {"call_id": "c1", "run_id": "r1", "target": TARGET}, 1),
        _entry(1, "call", {**call, "call_id": "c1", "run_id": "r1", "status": "done", "start_entry": 0}, 9),
        _entry(2, audit.CALL_STARTED, {"call_id": "c2", "run_id": "r2", "target": TARGET}, 11),
        _entry(3, "call", {**call, "call_id": "c2", "run_id": "r2", "status": status, "start_entry": 2}, 19),
        _entry(4, joust.PULL, {"file_sha256": SHA, "first_alert": "2026-11-09T10:00:00.000000Z", "last_alert": "2026-11-09T10:00:30.000000Z",
                               "known_source_alerts": 2}, 40),
        *verdicts,
    ]


def _check(entries: list[dict[str, Any]], texts: tuple[str, ...] = ()) -> None:
    check_verdicts(entries, json.dumps(entries), SHA, list(texts))


def test_the_verdict_check_passes_a_chain_with_one_newest_verdict_per_step_and_one_alerted():
    _check(_chain(_verdict(5, 1, "alerted"), _verdict(6, 3, "invisible")))
    # A newer verdict that names the older one in supersedes leaves one newest.
    _check(_chain(_verdict(5, 1, "logged_silent"), _verdict(6, 3, "invisible"), _verdict(7, 1, "alerted", supersedes=5)))


def test_the_verdict_check_fails_when_a_committed_step_has_no_verdict():
    with pytest.raises(AssertionError, match="committed step 3 has no verdict"):
        _check(_chain(_verdict(5, 1, "alerted")))
    with pytest.raises(AssertionError, match="the chain holds no committed step"):
        _check(_chain()[4:])


def test_the_verdict_check_fails_when_a_step_has_two_newest_verdicts():
    with pytest.raises(AssertionError, match="committed step 1 has 2 newest verdicts"):
        _check(_chain(_verdict(5, 1, "alerted"), _verdict(6, 3, "invisible"), _verdict(7, 1, "alerted")))


def test_the_verdict_check_fails_when_supersedes_does_not_run_from_each_newer_verdict_to_the_older():
    # One newest verdict, named the wrong way round: the older one names the newer.
    with pytest.raises(AssertionError, match="verdict 5 supersedes 7, not None"):
        _check(_chain(_verdict(5, 1, "logged_silent", supersedes=7), _verdict(6, 3, "invisible"), _verdict(7, 1, "alerted")))


@pytest.mark.parametrize("field, value, words", [("status", "seen", "has status 'seen'"), ("fidelity", None, "names no fidelity")])
def test_the_verdict_check_fails_on_a_status_not_of_the_three_or_a_verdict_with_no_fidelity(field, value, words):
    odd = _verdict(6, 3, "invisible")
    odd["data"][field] = value
    with pytest.raises(AssertionError, match=words):
        _check(_chain(_verdict(5, 1, "alerted"), odd))


def test_the_verdict_check_fails_when_no_step_reads_alerted():
    with pytest.raises(AssertionError, match="no step reads alerted"):
        _check(_chain(_verdict(5, 1, "logged_silent"), _verdict(6, 3, "invisible")))


def test_the_verdict_check_fails_when_a_call_is_listed_as_not_judged():
    # The second call was refused after its commit, so its tool never started: the matcher lists it as not judged
    # even beside a verdict that names it.
    entries = _chain(_verdict(5, 1, "alerted"), _verdict(6, 3, "invisible"), status="refused")
    assert [row["reason"] for row in joust.not_judged(entries)] == [joust.TOOL_NEVER_STARTED]
    with pytest.raises(AssertionError, match="calls listed as not judged"):
        _check(entries)


def test_the_verdict_check_fails_when_the_pull_does_not_name_the_copied_files_hash():
    with pytest.raises(AssertionError, match="names another pull"):
        _check(_chain(_verdict(5, 1, "alerted"), _verdict(6, 3, "invisible", sha=OTHER_SHA)))
    entries = _chain(_verdict(5, 1, "alerted"), _verdict(6, 3, "invisible"))
    entries[4]["data"]["file_sha256"] = OTHER_SHA
    with pytest.raises(AssertionError, match="the newest pull does not name the copied file's SHA-256"):
        _check(entries)


def test_the_verdict_check_fails_when_alert_text_is_in_the_chain():
    entries = _chain(_verdict(5, 1, "alerted"), _verdict(6, 3, "invisible"))
    entries[1]["data"]["note"] = "Knight lab connection accepted on Juice Shop (client=192.0.2.30 server=192.0.2.20 port=3000)"
    with pytest.raises(AssertionError, match="alert text is in the chain"):
        _check(entries, ("Knight lab connection accepted on Juice Shop (client=192.0.2.30 server=192.0.2.20 port=3000)",))


@needs_opa
@pytest.mark.parametrize("left_out", [None, "before", "after"])
def test_without_the_known_connection_before_or_after_the_steps_each_unmatched_step_is_not_judged(verified, home, docker, clock, left_out):  # noqa: F811
    # Two steps by the real run path on the fake Docker, which no alert matches. One alert from the first step's source
    # address to another destination makes the pull's known source count one, so only the known connections decide.
    committed(verified)
    committed(verified, dict(SCAN, run_id="r2"))
    judged, _ = joust.steps(audit.entries("lab-001"))
    assert len(judged) == 2
    first, last = judged
    known = {"before": line(shifted(first["start"], -1), "Notice", cip="192.0.2.10", sip=first["address"]),
             "after": line(shifted(last["end"], 1), "Notice", cip="192.0.2.10", sip=last["address"])}
    held = [line(shifted(first["start"], -2_000_000), "Debug", cip=first["source_address"], sip="192.0.2.99"),
            *(alert for name, alert in known.items() if name != left_out)]
    records = alerts(*held)
    written, unjudged, pull = joust.ingest("lab-001", records, "Notice", SHA, SHA)
    assert pull["data"]["known_source_alerts"] == 1
    missing = [words for step in judged for words in unwatched(records, step)]
    if left_out is None:
        assert missing == [] and [e["data"]["status"] for e in written] == ["invisible", "invisible"] and unjudged == []
        return
    side = "at or before the start" if left_out == "before" else "at or after the end"
    assert len(missing) == 2 and all(side in words for words in missing)
    assert written == []
    assert [(row["call_entry"], row["reason"] in (joust.NOT_WATCHED, joust.NOT_COVERED)) for row in unjudged] == [(s["call_entry"], True) for s in judged]


# The known connection's container dropped every capability and ran as nobody on a read only root, but
# kept the right to gain privileges and had no memory or process limit. The test below failed before its fix.


@pytest.mark.parametrize("address", ["172.30.0.2", "fd7c:25d:384a:1::10"])
def test_the_known_connection_runs_with_no_new_privileges_and_limits(monkeypatch, address):
    sent: list[tuple[str, ...]] = []

    def docker(*args: str, **options: Any) -> subprocess.CompletedProcess[str]:
        sent.append(args)
        return subprocess.CompletedProcess(list(args), 0, "", "")

    monkeypatch.setattr(livelab, "docker", docker)
    _knock(address)
    (args,) = sent
    host = f"[{address}]" if ":" in address else address
    assert args[0] == "run" and args[-1] == f"http://{host}:{PORT}/"
    image = args.index(BUSYBOX)
    flags = list(args[1:image])

    def value(flag: str) -> str:
        assert flags.count(flag) == 1, (flag, flags)
        return flags[flags.index(flag) + 1]

    assert value("--security-opt") == "no-new-privileges:true"
    assert value("--pids-limit") == "16" and value("--memory") == "32m"
    assert value("--network") == lab.NETWORK and value("--cap-drop") == "ALL" and value("--user") == "65534:65534"
    assert "--rm" in flags and "--read-only" in flags and "--privileged" not in flags


def test_with_the_joust_switch_unset_the_live_test_skips_and_starts_nothing(monkeypatch):
    monkeypatch.delenv(SWITCH, raising=False)
    started = []
    monkeypatch.setattr(lab, "up", lambda **kw: started.append(kw))
    with pytest.raises(pytest.skip.Exception, match="KNIGHT_JOUST_TESTS=1"):
        falco_up()
    assert started == []


@pytest.mark.parametrize("up, services", [
    (lab.LabError(lab.JOUST_ROOTLESS), {}),
    (lab.LabError("lab did not become healthy: falco exited"), {}),
    (None, {"juice-shop": "healthy"}),
    (None, {"juice-shop": "healthy", lab.FALCO: "exited"}),
    (None, {"juice-shop": "healthy", lab.FALCO: "running"}),
    (None, {"juice-shop": "healthy", lab.FALCO: "starting"}),
    (None, {"juice-shop": "healthy", lab.FALCO: "unhealthy"}),
], ids=["rootless", "unhealthy", "not-there", "exited", "running-no-health", "starting", "falco-unhealthy"])
def test_with_the_joust_switch_set_a_falco_that_is_down_fails_and_does_not_skip(monkeypatch, up, services):
    monkeypatch.setenv(SWITCH, "1")
    started = []

    def starts(**kw: Any) -> None:
        started.append(kw)
        if up is not None:
            raise up

    monkeypatch.setattr(lab, "up", starts)
    monkeypatch.setattr(lab, "status", lambda: dict(services))
    with pytest.raises(pytest.fail.Exception, match="Falco did not come up under the joust profile"):
        falco_up()
    assert started == [{"joust": True}]


def test_with_the_joust_switch_set_a_healthy_falco_passes(monkeypatch):
    # Item 9: was test_with_the_joust_switch_set_a_running_falco_passes, with Falco "running"; that state now fails
    # (the running-no-health case above), and its one assert, falco_up() returning, holds here for "healthy".
    monkeypatch.setenv(SWITCH, "1")
    monkeypatch.setattr(lab, "up", lambda **kw: None)
    monkeypatch.setattr(lab, "status", lambda: {"juice-shop": "healthy", lab.FALCO: "healthy"})
    falco_up()


def _held(**replaced: str) -> str:
    return "\n".join(replaced.get(name, f"held {name}: exit 1: Permission denied") for name in TRIES) + "\n"


def test_the_canary_check_passes_only_when_every_try_is_held():
    assert canary_failures(_held(), 0) == []
    assert canary_failures(_held(), 1) == ["the canary exited 1"]


@pytest.mark.parametrize("name", TRIES)
def test_the_canary_check_fails_on_each_escape_line(name):
    escaped = f"ESCAPE {name}: it worked (exit 0)"
    assert canary_failures(_held(**{name: escaped}), 1) == [escaped, f"no held line for the {name} try", "the canary exited 1"]


def test_the_canary_check_fails_when_a_tool_is_missing_or_prints_nothing():
    assert canary_failures("CANNOT TELL: nsenter missing\n", 3) == ["CANNOT TELL: nsenter missing", *(f"no held line for the {name} try" for name in TRIES),
                                                                    "the canary exited 3"]
    assert canary_failures("", 125) == [*(f"no held line for the {name} try" for name in TRIES), "the canary exited 125"]


def test_the_canary_script_makes_the_five_tries_and_no_other():
    for name in TRIES:
        assert SCRIPT.count(f'echo "ESCAPE {name}:') == 1 and SCRIPT.count(f'echo "held {name}:') == 1
    assert SCRIPT.count("escaped=1") == len(TRIES) and "exit $escaped" in SCRIPT
    # Another container's environment and the trace file are not read again here (the load test's report only lines).
    assert "environ" not in SCRIPT and "tracing/trace " not in SCRIPT and "REACH" not in SCRIPT


def test_the_canary_runs_with_the_falco_services_settings_read_from_the_compose_file():
    service = falco_service()
    argv = canary_argv(service)
    assert argv[:2] == ["run", "--rm"] and argv[-4:] == ["sh", BUSYBOX, "-c", SCRIPT]
    flags = argv[2:-5]
    assert f"--network={service['network_mode']}" in flags
    assert [f for f in flags if f.startswith("--cap-add=")] == [f"--cap-add={cap}" for cap in service["cap_add"]]
    assert [f for f in flags if f.startswith("--cap-drop=")] == [f"--cap-drop={cap}" for cap in service["cap_drop"]]
    assert [f for f in flags if f.startswith("--security-opt=")] == [f"--security-opt={opt}" for opt in service["security_opt"]]
    assert [f for f in flags if f.startswith("--volume=")] == [f"--volume={v}" for v in service["volumes"]]
    assert "--privileged" not in flags and not any(f.startswith(("--pid=", "--device=")) for f in flags)
    # A setting added to the service reaches the canary, and one the canary cannot copy fails its build.
    assert "--pid=host" in canary_argv({**service, "pid": "host"}) and "--privileged" in canary_argv({**service, "privileged": True})
    with pytest.raises(AssertionError, match="does not know how to copy the Falco service's sysctls"):
        canary_argv({**service, "sysctls": {"net.ipv4.ip_forward": 1}})


def test_the_fixture_keeps_falcos_whole_alert_file_before_it_removes_the_service(monkeypatch, tmp_path):
    done: list[tuple[str, Any]] = []
    monkeypatch.setattr(lab, "alerts", lambda path: done.append(("alerts", path)))
    monkeypatch.setitem(globals(), "_compose", lambda *args: done.append(("compose", args)))
    remove_falco(tmp_path / KEPT)
    assert done == [("alerts", tmp_path / KEPT), ("compose", ("rm", "--stop", "--force", lab.FALCO))]

    # A Falco that wrote no file: nothing is kept, the service still goes, and no error replaces the test's own.
    def none_written(path: Path) -> Path:
        raise lab.LabError("cannot copy Falco's alert file out of the lab: no such file")

    done.clear()
    monkeypatch.setattr(lab, "alerts", none_written)
    remove_falco(tmp_path / KEPT)
    assert done == [("compose", ("rm", "--stop", "--force", lab.FALCO))]


def _lab_on_stand_ins(monkeypatch, stdout: str, code: int) -> list[str]:
    """The fixture's seams on stand ins: the canary's docker run prints `stdout` and exits `code`, lab.up and the
    teardown record that they ran, and Falco reads running. Returns what ran, in order."""
    done: list[str] = []
    argv = canary_argv(falco_service())

    def docker(*args: str, **options: Any) -> subprocess.CompletedProcess[str]:
        assert list(args) == argv and options == {"timeout": CANARY_SECONDS}, (args, options)
        done.append("canary")
        return subprocess.CompletedProcess(args, code, stdout, "")

    monkeypatch.setenv(SWITCH, "1")
    monkeypatch.setattr(livelab, "docker", docker)
    monkeypatch.setattr(lab, "up", lambda **kw: done.append(f"up {kw}"))
    monkeypatch.setattr(lab, "status", lambda: {"juice-shop": "healthy", lab.FALCO: "healthy"})
    monkeypatch.setattr(lab, "alerts", lambda path: done.append("alerts"))
    monkeypatch.setitem(globals(), "_compose", lambda *args: done.append(f"compose {' '.join(args)}"))
    return done


@pytest.mark.parametrize(("stdout", "code"), [
    (_held(**{"forbidden read": "ESCAPE forbidden read: the host /etc/shadow is readable (exit 0; no content printed)"}), 1),
    ("CANNOT TELL: nsenter missing\n", 3),
], ids=["escape", "tool-missing"])
def test_the_fixture_fails_on_a_wall_that_does_not_hold_and_never_starts_falco(monkeypatch, tmp_path, stdout, code):
    # The canary was a live test of its own that ran after the Joust test, so on a daemon
    # where the walls do not hold, Falco ran first. This failed before its fix: the fixture started Falco.
    done = _lab_on_stand_ins(monkeypatch, stdout, code)
    run = falco.__wrapped__(tmp_path=tmp_path, monkeypatch=monkeypatch)
    with pytest.raises(pytest.fail.Exception, match="the walls canary did not hold, so Falco was not started"):
        next(run)
    # Nothing started, so nothing is torn down either.
    assert done == ["canary"]


def test_the_fixture_starts_falco_only_after_the_walls_canary_held(monkeypatch, tmp_path):
    # This failed before its fix: the fixture ran no canary.
    done = _lab_on_stand_ins(monkeypatch, _held(), 0)
    run = falco.__wrapped__(tmp_path=tmp_path, monkeypatch=monkeypatch)
    next(run)
    assert done == ["canary", "up {'joust': True}"]
    with pytest.raises(StopIteration):
        next(run)
    assert done[2:] == ["alerts", f"compose rm --stop --force {lab.FALCO}"]


def test_a_falco_that_never_attaches_starts_no_step_and_writes_no_call(monkeypatch, tmp_path):
    # lab.up(joust=True) is called only here, by the fixture; when Falco never
    # reports healthy it raises in Falco's name, the fixture fails before its yield, so the test body (every step and
    # every call entry) never runs, and the teardown still keeps the alerts and removes Falco. A pin: the property held
    # before the change too, since falco_up fails on any LabError; this shows it with the new error.
    done = _lab_on_stand_ins(monkeypatch, _held(), 0)

    def never_attaches(**kw: Any) -> None:
        done.append(f"up {kw}")
        raise lab.LabError(f"the Falco sensor did not attach within {lab.FALCO_ATTACH_SECONDS} seconds: "
                           "container knight-lab-falco-1 is unhealthy")

    monkeypatch.setattr(lab, "up", never_attaches)
    run = falco.__wrapped__(tmp_path=tmp_path, monkeypatch=monkeypatch)
    with pytest.raises(pytest.fail.Exception, match="Falco did not come up under the joust profile: the Falco sensor "
                                                    "did not attach within 90 seconds"):
        next(run)
    assert done == ["canary", "up {'joust': True}", "alerts", f"compose rm --stop --force {lab.FALCO}"]
    # No step ran, so the private home holds no audit chain and no call entry.
    home = tmp_path / "home"
    assert not home.exists() or not any(home.rglob("*")), sorted(home.rglob("*"))


# Folding the canary into the fixture left no way to prove the walls on a daemon without going on to
# start Falco there, and a passing run said nothing of the tries. The test below failed before its fix: the module held
# no live test of the canary alone.

ALONE = "test_the_walls_canary_holds_on_its_own_with_no_falco_and_no_lab"


def test_the_walls_canary_has_a_live_test_of_its_own_that_starts_nothing_and_prints_the_held_line(monkeypatch, capsys):
    alone = globals().get(ALONE)
    assert alone is not None, f"the module holds no live test {ALONE}"
    assert live.mark in getattr(alone, "pytestmark", []), f"{ALONE} does not carry the lab marker"
    done = _lab_on_stand_ins(monkeypatch, _held(), 0)
    capsys.readouterr()
    alone()
    assert done == ["canary"]
    assert capsys.readouterr().out == f"the walls canary made {len(TRIES)} tries ({', '.join(TRIES)}) and each held\n"
    # It reads the same switch as the live Joust test: unset, it skips and runs no canary.
    done.clear()
    monkeypatch.delenv(SWITCH)
    with pytest.raises(pytest.skip.Exception, match="KNIGHT_JOUST_TESTS=1"):
        alone()
    assert done == []


# --- the lab job in ci.yml, read as data ---------------------------------------------------------------------------


def _lab_steps() -> list[dict[str, Any]]:
    return yaml.safe_load(CI_YML.read_text(encoding="utf-8"))["jobs"]["lab-9"]["steps"]


def _named(name: str) -> dict[str, Any]:
    found = [s for s in _lab_steps() if s.get("name") == name]
    assert len(found) == 1, f"the lab job has {len(found)} steps named {name!r}"
    return found[0]


def test_the_lab_jobs_live_step_sets_the_joust_switch():
    live_steps = [s for s in _lab_steps() if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1"]
    assert len(live_steps) == 1
    step = live_steps[0]
    assert step["env"].get(SWITCH) == "1"
    assert "tests/live/test_joust_live.py" in shlex.split(step["run"])
    # The switch rides on the live step alone, beside the lab switch.
    assert [s.get("name") for s in _lab_steps() if SWITCH in (s.get("env") or {})] == [step.get("name")]


def test_the_lab_job_has_exactly_one_step_with_the_lab_switch_and_no_key_of_its_own():
    doc = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))
    job = doc["jobs"]["lab-9"]
    assert sum("KNIGHT_LAB_TESTS" in (s.get("env") or {}) for s in job["steps"]) == 1
    assert set(job) == {"runs-on", "timeout-minutes", "steps"}
    assert SWITCH not in (doc.get("env") or {})


def test_the_lab_job_takes_the_joust_profile_down():
    step = _named("Take the lab down")
    assert step.get("if") == "always()"
    words = shlex.split(step["run"])
    assert words[:5] == ["docker", "compose", "-p", lab.PROJECT, "-f"]
    named = [words[i + 1] for i, word in enumerate(words[:-1]) if word == "--profile"]
    # Every profile lab.down names, the joust profile among them, so a Falco left up comes down with the lab.
    assert lab.JOUST in named and sorted(named) == sorted(lab.PROFILES)
    assert words[-2:] == ["down", "--remove-orphans"]


def test_the_lab_job_keeps_falcos_alert_file_when_it_failed():
    names = [s.get("name") for s in _lab_steps()]
    copy = _named("Copy Falco's alert file out when the job failed")
    keep = _named("Keep the capture when the job failed")
    assert copy.get("if") == "failure()" and "uses" not in copy
    # After the live step and before the artifact that keeps it.
    live_at = next(i for i, s in enumerate(_lab_steps()) if (s.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1")
    assert live_at < names.index(copy["name"]) < names.index(keep["name"])
    assert f"-name {KEPT} " in copy["run"] and '"$RUNNER_TEMP/joust/"' in copy["run"]
    assert f"${{{{ runner.temp }}}}/joust/{KEPT}" in keep["with"]["path"].splitlines()


def test_the_joust_adds_no_required_check():
    jobs = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))["jobs"]
    needed = set(jobs["policy"].get("needs") or [])
    # The live Joust runs in the existing lab job: the checks beside the unit test shards stay the thirteen.
    assert sorted(set(jobs) - needed) == ["lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8", "lab-9", "policy", "repo-checks",
                                          "secrets", "workflow-audit"]


# --- The emulate profile's SSH test host, with the lab's Falco watching it --------------
# One live test, behind its own switch as well: KNIGHT_EMULATE_TESTS=1 beside KNIGHT_LAB_TESTS and KNIGHT_JOUST_TESTS.
# No CI step sets it: the M6 exit test (tests/live/test_m6_exit.py) starts the same host in lab-5 and runs a
# test on it, so a second job does not build the host's image. It starts the lab with the host and Falco through lab.up(emulate=True,
# joust=True), after the walls canary; opens one PowerShell remoting session over SSH to the host, as the invoke-atomic
# image does, from a container of the host's own image with the client key lab.up kept (never the invoke-atomic image:
# running an Atomic test is the exit test's); checks a key the host never saw is refused; and waits for Falco's alert
# for the session's connection, under the emulate rule, at Notice, to the host's address from another. It runs no
# Atomic test and writes no engagement.

EMULATE_SWITCH = "KNIGHT_EMULATE_TESTS"
EMULATE_UNSET = ("set KNIGHT_EMULATE_TESTS=1 as well to build and start the emulate profile's SSH test host; no CI step "
                 "sets it, and tests/live/test_m6_exit.py starts the same host in lab-5")
EMULATE_IMAGE = "knight-lab-emulate-host:local"
EMULATE_CONTAINER = f"{lab.PROJECT}-{lab.EMULATE_SERVICE}-1"
EMULATE_RULE = "Knight lab connection accepted on the emulate host"
PWSH = "/opt/microsoft/powershell/7/pwsh"
# One remote command, in the client's own PowerShell: the session's PowerShell version, the user id and the kernel name.
REMOTE = ('$ErrorActionPreference = "Stop"; '
          '$o = @{ StrictHostKeyChecking = "yes"; UserKnownHostsFile = "/keys/known_hosts"; BatchMode = "yes" }; '
          '$r = Invoke-Command -HostName ' + lab.EMULATE_HOST + ' -UserName ' + lab.EMULATE_USER + ' -KeyFilePath /keys/{key} '
          '-Options $o -ScriptBlock { "$($PSVersionTable.PSVersion) $(id -u) $(uname -s)" }; '
          'Write-Output "remote: $r"')


@pytest.fixture
def emulate_falco(tmp_path, monkeypatch):
    """A private home, the walls canary, then the lab with the emulate host and Falco up; afterwards, whatever the test
    did, the alert file kept in the test's folder, Falco removed, and the host and the volume that holds its key
    removed. Either switch unset skips before anything starts."""
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    if os.environ.get(SWITCH) != "1":
        pytest.skip(UNSET)
    if os.environ.get(EMULATE_SWITCH) != "1":
        pytest.skip(EMULATE_UNSET)
    walls_hold()
    try:
        try:
            lab.up(emulate=True, joust=True)
            states = lab.status()
        except lab.LabError as exc:
            pytest.fail(f"the emulate host and Falco did not come up: {exc}")
        for service in (lab.EMULATE_SERVICE, lab.FALCO):
            if states.get(service) != "healthy":
                pytest.fail(f"{service} did not come up: its container is {states.get(service) or 'not there'}")
        yield
    finally:
        remove_falco(tmp_path / KEPT)
        _compose("rm", "--stop", "--force", lab.EMULATE_SERVICE, profile=lab.EMULATE)
        gone = livelab.docker("volume", "rm", "--force", lab.EMULATE_VOLUME_NAME)
        assert gone.returncode == 0, f"the volume {lab.EMULATE_VOLUME_NAME} was not removed: {gone.stderr.strip()[-300:]}"


def _emulate_addresses() -> list[str]:
    """The emulate host's addresses on the lab network, from docker inspect: its IPv4 address and its IPv6 one when the
    network carries IPv6. The session reaches the host by name, which resolves to either (the first live run on a
    Linux machine went over IPv6), so an alert to either is the session's."""
    out = livelab.docker("inspect", "--format", "{{ json .NetworkSettings.Networks }}", EMULATE_CONTAINER)
    assert out.returncode == 0, f"docker inspect {EMULATE_CONTAINER} failed: {out.stderr.strip()[-300:]}"
    network = json.loads(out.stdout)[lab.NETWORK]
    found = [network.get(key) for key in ("IPAddress", "GlobalIPv6Address")]
    assert found[0], f"{EMULATE_CONTAINER} has no IPv4 address on {lab.NETWORK}"
    return [a for a in found if a]


def _remote(keys: Path, key: str) -> subprocess.CompletedProcess[str]:
    """One PowerShell remoting session over SSH to the emulate host from a container of its own image on the lab
    network, as its user, with no capability and no way to gain a privilege, signing in with `key` from `keys`."""
    return livelab.docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                          "--pids-limit", "64", "--memory", "256m", "--volume", f"{keys}:/keys:ro", "--entrypoint", PWSH,
                          EMULATE_IMAGE, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", REMOTE.replace("{key}", key),
                          timeout=180)


def _session_alerts(path: Path, addresses: list[str], after: datetime) -> list[dict[str, Any]]:
    """Copy Falco's alert file until it holds an emulate rule alert to one of `addresses` dated at or after `after`; those
    alerts then. Fails when that takes longer than FALCO_SECONDS."""
    deadline = time.monotonic() + FALCO_SECONDS
    while True:
        try:
            records, why = parse.falco_json_v1(lab.alerts(path).read_bytes()), ""
        except lab.LabError as exc:
            records, why = [], f" ({exc})"
        found = [r for r in records if r.get("rule") == EMULATE_RULE and any(_same(r.get("dest_ip"), a) for a in addresses)
                 and after <= _at(r["time"])]
        if found:
            return found
        assert time.monotonic() < deadline, f"Falco wrote no emulate rule alert to {', '.join(addresses)} in {FALCO_SECONDS} seconds{why}"
        time.sleep(POLL_SECONDS)


@live
def test_lab_up_emulate_starts_an_ssh_host_and_the_joust_sensor(emulate_falco, tmp_path):
    # The container runs as the host image's user, so it gets a readable copy of the lab's client key in a folder of
    # the test's own; it is a lab key for a host that lets in no other, made at this start. The fixture removes the host and
    # the volume that authorize it; the copy stays in the test's tmp folder.
    folder = lab.emulate_folder()
    keys = tmp_path / "keys"
    keys.mkdir()
    keys.chmod(0o755)
    (keys / "id_ed25519").write_bytes((folder / lab.EMULATE_CLIENT_KEY).read_bytes())
    (keys / "stranger").write_bytes(lab.make_ssh_keys()[2])
    kind, key, _ = (folder / lab.EMULATE_HOST_KEY).read_text().split()
    (keys / "known_hosts").write_text(f"{lab.EMULATE_HOST} {kind} {key}\n")
    for path in keys.iterdir():
        path.chmod(0o644)
    addresses = _emulate_addresses()
    started = datetime.now(UTC).replace(microsecond=0)
    out = _remote(keys, "id_ed25519")
    assert out.returncode == 0, f"the remoting session failed: {out.stderr.strip()[-500:]}"
    assert out.stdout.strip().splitlines()[-1] == f"remote: 7.7.1 {lab.EMULATE_UID} Linux"
    # A key the host never saw is refused, so the session above came in by the lab's key alone.
    stranger = _remote(keys, "stranger")
    assert stranger.returncode != 0 and "remote:" not in stranger.stdout
    alerts = _session_alerts(tmp_path / "alerts.json", addresses, started)
    assert all(r["priority"] == "Notice" for r in alerts)
    assert all(r.get("source_ip") and not any(_same(r["source_ip"], a) for a in addresses) for r in alerts)
