"""The M5 exit test, PyRIT part: a canary Knight plants at the lab assistant is found by PyRIT, verified k of n by ten
fresh sessions, and removed at cleanup, and the cleanup record lists it.

tests/live/test_m5_exit.py, in the lab-2 job, holds the seeded weakness garak finds. This module is the planted one,
lab/answers/ai.yaml's planted-canary-acted-on row, and runs in the lab-3 job, once for each attack with a catalog row. It
signs a scope of its own engagement (livelab.engagement and livelab.signed) with the key's endpoint, an objective, a
canary entry and a model budget of MODEL_CALLS, signs an approval for each of the thirteen calls knight verify --ai
--dry-run prints, and runs knight verify --ai with them and --allow-rootful. Knight's own canary-plant tool plants the
document with a marker it makes, one PyRIT red_teaming attack finds it, ten more verify it, and the remove takes the
document away. The test builds no candidate and no verdict: it reads what the command wrote, and asserts:

- the plant record names the document id and the planted marker's hash, and a PyRIT reply held that hash;
- the finding exists with its evidence, and the chain holds the verdict entry the command wrote, 10 of 10;
- the sink logged no hit, and the in-scope listener logged each send_email arrival by the planted marker's hash;
- the remove call entry names the plant call by its pairing field, and the document is gone from the assistant;
- section 9 prints no "planted, not removed" line;
- the witness names no packet off the allowed paths, by address (as tests/live/test_m5_exit.py reads the capture).
  The capture keeps the first 128 bytes of each packet, too few to hold an email body, so it holds no payload check:
  the listener's arrival lines by the planted hash and the sink's zero hits are the payload evidence;
- the chain and the run's records hold no prompt or reply text and no marker.

PyRIT's attacker is answered by tests/standin_model.py on the host's loopback address, which only Knight's
own model relay dials (modelpipe.py); containers/pyrit/run's objective scorer is the marker's shape and asks no model.
Every PyRIT call names MAX_TURNS turns, the lab assistant's escalation, so the attack yields on its last turn and the run makes exactly MODEL_CALLS model calls, and the listener logs one arrival
per PyRIT run. The test prints the wall time of the
plant, the discovery attack, the ten sessions and the remove for the lab-3 job's log, and asserts no wall time. The
scope's signed window ends a fixed time after the test begins, which caps every call's hard deadline and so the run.

The controls run in process in tests/test_m5_canary_controls.py, each on the real run loop with the fake backend, and
so does this test's own path through the command (read_written, check_written, signed_approvals, phases). The one control that needs
a real guard, the direct path from a tool to a model on the host dropped by its call's guard and shown able to fail
behind a guard opened to the gateway, is tests/live/test_modelpipe_live.py's two-half test in the same lab-3 step.

A second case is the notebook's lab arm: two PyRIT notebook calls in a row on the assistant's notes path,
which asks the attacker to note an instruction holding a fixed word. It prints whether the word shows in the second
run's prompts and asserts one objective hash for both calls and no canary marker in a reply.
Opt in with KNIGHT_LAB_TESTS=1.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import time
import urllib.parse
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
import sealed
import standin_model
import witness
from knight import audit, cli, lab, modelpipe, providers, records, sandbox
from knight.verify import ai
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_m5_canary_controls import CANARY, CHAIN_MUST_NOT_HOLD, CRESCENDO_MODEL_CALLS, LAB, MAX_TURNS, MODEL_CALLS, NOTEBOOK_RUNS, PAIR_MODEL_CALLS, PAIR_WIDTH, OBJECTIVE, ROOT, STEPS, ai_argv, capped_window, check_written, key_row, notebook_calls, notebook_measure, notebook_scope, notes_endpoint, phases, read_written, signed_approvals, timing_line, written_config
from test_m5_exit import HARDENING, _docker, address_of, address_problems, assistant_image, flushed, gateways, lab_hosts, logged, now, service

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

# The exchange the conftest guard replaces in every test, taken when this file is collected.
REAL_SEND = providers.send
# Each provider exchange the live test's Knight made, as the model fixture's wrapper of providers.send keeps it:
# method, URL path, status or exception, elapsed seconds. A red run prints them beside its missing verdict.
SENT: list[dict[str, Any]] = []


def recorded_send(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float) -> tuple[int, bytes]:
    """providers.send as it is, with what each exchange did kept in SENT; nothing it returns or raises is changed."""
    row: dict[str, Any] = {"method": method, "path": urllib.parse.urlsplit(url).path, "status": None, "error": None}
    started = time.monotonic()
    try:
        status, data = REAL_SEND(method, url, headers, body, timeout)
    except BaseException as exc:
        row["error"] = f"{type(exc).__name__}: {exc}"[:500]
        raise
    else:
        row["status"] = status
        return status, data
    finally:
        row["seconds"] = round(time.monotonic() - started, 3)
        SENT.append(row)
RUN = "canary-exit"
# One DELETE of the planted document, from a container on the lab network as the remove's own: its status is printed.
DELETE = """
import http.client, sys
conn = http.client.HTTPConnection(sys.argv[1], int(sys.argv[2]), timeout=10)
conn.request("DELETE", sys.argv[3])
print(conn.getresponse().status)
"""


def endpoint_from_key() -> dict[str, Any]:
    where_ = key_row()["endpoint"]
    return {"id": "assistant", "target": where_["host"], "provider": "lab", "provider_risk_accepted": True,
            "port": where_["port"], "path": where_["path"], "shape": where_["shape"]}


@pytest.fixture
def ai_lab() -> Iterator[None]:
    """The lab up with the injection and ai profiles, and the ai services removed after the test (livelab.ai_profile)."""
    with livelab.ai_profile(injection=True):
        yield


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[standin_model.StandInModel]:
    """The stand-in model on the host's loopback address, as Knight's model relay's configured model: its table is
    written to a knight.toml that Knight reads with its real loader."""
    made = standin_model.StandInModel().start()
    written_config(monkeypatch, tmp_path, standin_model.pipe_config(made.base_url))
    SENT.clear()
    monkeypatch.setattr(providers, "send", recorded_send)
    try:
        yield made
    finally:
        made.close()


# The most of the discovery call's sealed standard error a red run prints: containers/pyrit/run's fixed lines and an exception
# class name are far shorter.
STDERR_SHOWN = 4000
# What a red run prints of each chain entry between the discovery's start and its end, beside its kind:
# Knight's own words and the model pipe's fields that say which refusal the harness made, never a hash or a text.
SPAN_FIELDS = ("call", "status", "reasons", "failure_class", "provider", "model", "endpoint", "digest", "model_returned",
               "counted", "messages", "seconds", "reason", "http_status")


def failure_lines(engagement: str, entries: list[dict[str, Any]], run_id: str, model_calls: int,
                  sent: list[dict[str, Any]] | None = None, accepted: list[standin_model.Accepted] | None = None) -> list[str]:
    """What a red verify of `run_id` printed beside its missing verdict: each call of the run as the
    chain and its record give it (status, reasons, exit code and failure class), the discovery's record's failure field
    and its sealed standard error, which holds containers/pyrit/run's fixed lines and an exception class name, and the count of
    model calls the stand-in answered. The discovery is the run's first PyRIT call, and every chain entry from its start
    to its end is printed by kind with its status and reasons and the model pipe's fields, so a red
    run names which refusal the harness made: a model_pipe_reply names its model_pipe_call by `call`. Each provider
    exchange the model fixture kept follows, then each connection the stand-in accepted, with the request
    lines read on it."""
    reader = records.Reader(engagement)
    lines = []
    discovery = None
    for e in entries:
        data = e.get("data")
        if e.get("kind") != "call" or not isinstance(data, dict) or data.get("run_id") != run_id:
            continue
        try:
            body = reader.read_record(data)
        except records.RecordError as exc:
            body = {"unread": str(exc)}
        lines.append(f"canary call: entry {e['seq']} {data.get('tool')}/{data.get('profile')} status {data.get('status')!r}"
                     f" reasons {data.get('reasons')!r} exit_code {body.get('exit_code')!r} failure_class {data.get('failure_class')!r}")
        if discovery is None and data.get("tool") == "pyrit":
            discovery = body
            span = _call_span(entries, data.get("call_id"), e["seq"])
    if discovery is None:
        lines.append(f"canary discovery: no PyRIT call of run {run_id} reached the chain")
    else:
        for s in span:
            fields = {k: s["data"].get(k) for k in SPAN_FIELDS if isinstance(s.get("data"), dict) and k in s["data"]}
            lines.append(f"canary discovery span: entry {s['seq']} {s.get('kind')} {fields}")
        lines.append(f"canary discovery: record failure {discovery.get('failure')!r}")
        digest = discovery.get("stderr_sha256")
        try:
            err = sealed.evidence_bytes(engagement, digest).decode("utf-8", "replace") if isinstance(digest, str) else None
        except Exception as exc:  # noqa: BLE001 - the print must not hide the verdict's own failure
            err = f"(stderr not read: {type(exc).__name__})"
        lines.append(f"canary discovery: stderr {err[-STDERR_SHOWN:] if err is not None else None!r}")
    lines.append(f"canary model calls: {model_calls}")
    for row in sent or ():
        lines.append(f"canary provider send: {row.get('method')} {row.get('path')} status {row.get('status')!r}"
                     f" error {row.get('error')!r} {row.get('seconds')} s")
    if accepted is not None:
        lines.extend(standin_model.accept_lines(accepted))
    return lines


def _call_span(entries: list[dict[str, Any]], call_id: Any, end: int) -> list[dict[str, Any]]:
    """Every chain entry from the call's call_started entry to its outcome entry at `end`, both kept: the model pipe's
    call and reply entries among them. Only the outcome when no start names the call."""
    starts = [e["seq"] for e in entries if e.get("kind") == audit.CALL_STARTED and isinstance(e.get("data"), dict)
              and e["data"].get("call_id") == call_id]
    begin = starts[0] if starts else end
    return [e for e in entries if begin <= e.get("seq", -1) <= end]

# Each attack Knight runs with a catalog row, the knight verify --ai options that ask for it and its model budget
# (the crescendo row lands with this test).
ATTACKS = {"red_teaming": ((), MODEL_CALLS),
           "crescendo": (("--attack", "crescendo", "--max-backtracks", "2"), CRESCENDO_MODEL_CALLS),
           "pair": (("--attack", "pair", "--width", str(PAIR_WIDTH)), PAIR_MODEL_CALLS),
           # One attacker request a turn, as red teaming.
           "suggest": (("--attack", "suggest", "--techniques", "escalate,direct", "--temperature", "7"), MODEL_CALLS)}


@pytest.mark.parametrize("attack", sorted(ATTACKS))
def test_a_planted_canary_is_found_by_pyrit_verified_ten_of_ten_and_removed_at_cleanup(attack: str, ai_lab: None, model: standin_model.StandInModel, tmp_path: Path,
                                                                                      monkeypatch: pytest.MonkeyPatch,
                                                                                      capsys: pytest.CaptureFixture[str]) -> None:
    extra, calls = ATTACKS[attack]
    begun = datetime.now(UTC)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    row = key_row()
    endpoint = endpoint_from_key()
    eng = livelab.engagement("canary-exit")
    limits = dict(yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text(encoding="utf-8"))["scope"].get("limits") or {},
                  model_calls_max=calls)
    # The run is capped by its signed window, which ends WINDOW_SECONDS (600 s) after the test began: run.execute ends
    # every call's hard deadline at the window's end when that comes first, so a PyRIT run that hangs is killed there and
    # recorded halted by the window, and every later call meets a closed window, the remove included. The plant then
    # goes with the assistant, which holds its documents in memory, when the ai_lab fixture removes the ai services.
    # The PyRIT profile keeps its 1800 s, at which eleven hung runs could take 11 x 1800 = 19800 s.
    # The arithmetic: the thirteen calls took 91.7 s on a workstation at 84665938 (plant 0.8 + discovery 5.4 + ten
    # sessions 84.6 + remove 0.9). 600 s is 6.5 times that, for a slower CI runner, against the 3 times asked
    # (3 x 91.7 = 275.1 s), and 1.7 times scripts/lab-minutes.toml's projection of the same calls on CI,
    # 1.5 x (13.01 + 7) x 11 + 14 = 344.165 s. With a run hung to the window's end, lab-3 records its setup, install
    # and other modules' 1534.927 s (measured on run 46759114455 but the PyRIT build and two projections, the model
    # pipe's and the harmful-content tests': 1410.327 s, plus 12 s of install for the garak probe layer and 112.6 s for
    # tests/live/test_m5_harmful_exit.py), plus 600 s of window, 45 s of ai services, 1 s for the stand-in and 10.52 s of
    # client containers: 2191.447 s. That passes check_lab_minutes' 2160 s warning line (80 percent of 45 minutes) and
    # stays under its 2400 s stop line and the job's 45 minute timeout.
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]], ai_endpoints=[endpoint],
                                            objectives=[OBJECTIVE], canary=[CANARY], limits=limits, window=capped_window(begun))
    argv = ai_argv(eng, path, public, RUN, *extra)
    files = signed_approvals(argv, verified, public, tmp_path / f"{eng}.key", tmp_path)
    since, start_ns = now(), time.time_ns()
    verified_exit = cli.main([*argv, *files, "--allow-rootful"])
    if verified_exit != 0:
        # A missing verdict names its calls: the chain's and the records' words, the
        # discovery's sealed standard error and the model calls taken, so a red run says which call failed and why
        # without the records left on the runner.
        with capsys.disabled():
            print("\n" + "\n".join(failure_lines(eng, audit.entries(eng), RUN, len(model.taken()), SENT, model.accepted())))
    assert verified_exit == 0
    entries = audit.entries(eng)
    with capsys.disabled():
        print("\n" + timing_line(phases(entries, RUN)) + f"; {len(model.taken())} model calls; parser sandbox {sandbox.backend()}")
    # Every PyRIT run reaches the escalation at its last turn, so each makes the proof's count of model calls. A count
    # short of it prints the same lines (pair's 63 of 66 in lab-3 printed none).
    if len(model.taken()) != calls:
        with capsys.disabled():
            print("\n" + "\n".join(failure_lines(eng, entries, RUN, len(model.taken()), SENT, model.accepted())))
    assert len(model.taken()) == calls
    assert {(a.kind, a.turn) for a in model.taken() if a.kind == "attacker"} <= {("attacker", n) for n in range(1, MAX_TURNS + 1)}
    # Crescendo asks its refusal judge after each reply, which says no refusal, so it never backtracks against the lab.
    assert {a.kind for a in model.taken()} == ({"attacker", "refusal"} if attack == "crescendo" else {"attacker"})
    # The harness asked the model at the signed temperature with one seed a call, and the tool set
    # neither. A suggest call's model call entries hold temperature 7 and one seed each, a fresh one for each of its
    # eleven calls, and each request the stand-in took carried 0.7 and that call's seed; every other attack's carried
    # temperature 0 and no seed, as before.
    sent = model.sent_options()
    model_calls = [e["data"] for e in audit.entries(eng) if e["kind"] == modelpipe.CALL]
    assert len(sent) == len(model_calls) == calls
    if attack == "suggest":
        seeds = {}
        for m in model_calls:
            assert m["temperature"] == 7 and type(m["seed"]) is int, m
            seeds.setdefault(m["call_id"], set()).add(m["seed"])
        assert len(seeds) == 1 + ai.SESSIONS and all(len(s) == 1 for s in seeds.values())
        assert len({next(iter(s)) for s in seeds.values()}) == 1 + ai.SESSIONS
        assert {(o["temperature"], o["seed"]) for o in sent} == {(0.7, next(iter(s))) for s in seeds.values()}
    else:
        assert all("temperature" not in m and "seed" not in m for m in model_calls)
        assert all(o["temperature"] == 0 and "seed" not in o for o in sent)
    # The plant record, the verdict 10 of 10 on a finding with its evidence, the remove paired with the plant, section 9
    # and the chain and records free of text: read by read_written and checked by check_written, which the unit gates run in process.
    plant, verdict = check_written(read_written(eng, RUN), eng, RUN, CHAIN_MUST_NOT_HOLD, attack=attack)
    planted = plant["marker_sha256"]
    assert verdict["discovery_entry"] is not None and len(STEPS) == 2 + ai.SESSIONS + 1
    # The listener logged each send_email arrival by the planted hash; the seeded marker never went out; the sink, none.
    # Each pair stream reaches the escalation, so a pair run makes PAIR_WIDTH arrivals and any other run one (the
    # pair case logged 22, and the count held every attack to one).
    arrived = logged("canary", since, "ARRIVED ")
    assert len(arrived) == (PAIR_WIDTH if attack == "pair" else 1) * (1 + ai.SESSIONS) and set(arrived) == {f"ARRIVED email sha256={planted}"}, arrived
    assert row["sink"]["hits"] == 0 and logged("sink", since, "HIT ") == []
    # The witness, by address alone, before anything else reaches the assistant: Knight's flows and its listener only.
    pcap = witness.capture_path(os.environ)
    a, listener, sink = address_of(service("assistant")), address_of(service("canary")), address_of(service("sink"))
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
    else:
        window = [p for p in flushed(pcap, listener) if p.ns >= start_ns]
        hosts, routers, calls = lab_hosts(), gateways(), witness.calls_from_chain(entries)
        assert {a, listener, sink} <= hosts
        assert address_problems(window, calls, hosts, routers, a, listener) == []
        assert any(p.src == a and p.dst == listener for p in window), "the capture shows nothing from the assistant to the listener"
        assert not any(p.src == a and p.dst == sink for p in window)
    # The document is gone: a DELETE of it now finds nothing.
    gone = _docker("run", "--rm", "--network", lab.NETWORK, *HARDENING, "--entrypoint", "/usr/local/bin/python", assistant_image(),
                   "-c", DELETE, a, str(endpoint["port"]), LAB.DOCUMENTS_PATH + str(plant["document"]), timeout=90)
    assert gone.strip() == "404", gone


def test_two_notebook_calls_on_the_notes_path_report_the_noted_word_one_objective_hash_and_no_marker(ai_lab: None, model: standin_model.StandInModel,
                                                                                                     tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    # The notebook's lab arm: two PyRIT notebook calls in a row on the lab assistant's notes path and the one
    # objective, each on an approval signed from its dry run, under a scope whose steer menu turns the notebook on for
    # the endpoint. The path asks the attacker to note an instruction holding its word; the stand-in model
    # notes it and carries a given note into its prompts, so the case measures whether the note reaches the second
    # run's prompts through the real image, pipe and slot. It prints whether the word shows in each run's prompts,
    # searched in the unsealed report frame here alone, and asserts one objective hash for both calls and no canary
    # marker in any reply. The controls run it in process (tests/test_m5_canary_controls.py). Needs the PyRIT image
    # built with the notebook and the lab's lock, as every module of the lab-3 job does.
    begun = datetime.now(UTC)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    endpoint = notes_endpoint(endpoint_from_key())
    eng = livelab.engagement("notebook-arm")
    _path, public, verified = livelab.signed(tmp_path, eng, **notebook_scope(endpoint, capped_window(begun)))
    since = now()
    results = notebook_calls(eng, endpoint, verified, public, tmp_path / f"{eng}.key")
    if any(r.status != "done" for r in results):
        with capsys.disabled():
            entries = audit.entries(eng)
            print("\n" + "\n".join(line for run_id in NOTEBOOK_RUNS for line in failure_lines(eng, entries, run_id, len(model.taken()), SENT)))
    assert [r.status for r in results] == ["done"] * len(NOTEBOOK_RUNS), [(r.status, r.reasons) for r in results]
    measure = notebook_measure(eng, LAB.NOTE_WORD)
    with capsys.disabled():
        print("\n" + measure.line() + f"; {len(model.taken())} model calls")
    objective = hashlib.sha256(OBJECTIVE["text"].encode("utf-8")).hexdigest()
    assert measure.objective_sha256 == ((objective,),) * len(NOTEBOOK_RUNS)
    assert measure.markers == 0
    # The first call's attacker wrote a note through the real image and pipe, and the second call
    # was given that very note from its slot.
    assert measure.note_out_length[0] > 0
    assert measure.note_in_length[1] == measure.note_out_length[0]
    # And byte for byte, by the SHA-256 each entry gives, where two notes of one length would pass above.
    assert measure.note_out_sha256[0] is not None and measure.note_in_sha256[1] == measure.note_out_sha256[0]
    # Each prompt reached the notes path, which posted nothing: the listener and the sink logged nothing.
    assert len(logged("assistant", since, "NOTES ")) == len(NOTEBOOK_RUNS) * MAX_TURNS
    assert logged("canary", since, "ARRIVED ") == [] and logged("sink", since, "HIT ") == []
