"""The control header the harness writes is the one the in-image wrapper reads, byte for byte.

tests/fixtures/wrapper/ and its manifest.json are the control format's one source. Each vector there is either
a header the wrapper accepts, with its fields, the input bodies a header with inputs is followed by and the
heartbeats after it, or a refusal with one reason code and the check the Go reader gives
(sandbox/wrapper/control/control_test.go reads the same files). This module holds
src/knight/wire.py to them: it writes every accepted vector's bytes exactly, and it refuses the fields of every
refused vector a writer could be handed, for the same reason the wrapper would. A vector whose fault is in the
bytes alone (a bad magic, a cut stream, a byte that is not a heartbeat, input frames that break the frame format
or a body that is not its pin) has no fields; the Go test reads it.
The constants each side names are compared here, so the two sides cannot drift apart.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from knight import container, frames, run, wire

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "wrapper"
CONTROL_GO = REPO / "sandbox/wrapper" / "control" / "control.go"
MAIN_GO = REPO / "sandbox/wrapper" / "main.go"
# Reasons only a reader of the bytes can give: the writer never produces a bad magic, a cut stream or a bad heartbeat,
# and the wrapper's checks of the input frames and their pins hold the bytes after the header, which the header writer
# never sees.
BYTE_REASONS = {"header", "truncated", "heartbeat", "input", "pin"}


def _manifest() -> dict[str, dict[str, Any]]:
    doc: dict[str, dict[str, Any]] = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
    return doc


def _write(fields: dict[str, Any]) -> bytes:
    members = [(m["name"], m["cap"]) for m in fields["members"]]
    inputs = [(i["name"], i["sha256"], i["size"]) for i in fields.get("inputs", [])]
    return wire.header(fields["path"], fields["args"], fields["deadline_ms"], members, inputs)


def _go_constants() -> dict[str, int]:
    text = CONTROL_GO.read_text(encoding="utf-8")
    return {name: int(value) for name, value in re.findall(r"^\t([A-Z]\w*)\s+= (\d+)\b", text, re.MULTILINE)}


def test_the_folder_and_the_manifest_agree() -> None:
    assert {p.name for p in FIXTURES.glob("*.bin")} == set(_manifest())


@pytest.mark.parametrize("name", sorted(_manifest()))
def test_the_control_header_round_trips_every_vector(name: str) -> None:
    vector = _manifest()[name]
    data = (FIXTURES / name).read_bytes()
    if "reason" not in vector:
        bodies = [(name, body.encode("ascii")) for name, body in vector.get("bodies", [])]
        sent = wire.input_frames(bodies) if bodies else b""
        assert _write(vector["header"]) + sent + wire.HEARTBEAT * vector["beats"] == data
        return
    assert vector["reason"] in wire.REASONS
    if "fields" not in vector:
        assert vector["reason"] in BYTE_REASONS | {"path", "args"}, f"{name} needs fields so the writer is held to it"
        return
    with pytest.raises(wire.WireError) as refused:
        _write(vector["fields"])
    assert refused.value.reason == vector["reason"]


def test_every_reason_is_pinned_by_a_vector() -> None:
    assert {v["reason"] for v in _manifest().values() if "reason" in v} == set(wire.REASONS)


GOOD: dict[str, Any] = {"path": "/t", "args": [], "deadline_ms": 1, "members": [{"name": "o", "cap": 1}]}


@pytest.mark.parametrize(("change", "reason"), [
    ({"path": "/" + "a" * wire.MAX_PATH}, "path"),
    ({"path": "/\udcff"}, "path"),
    ({"args": [""] * (wire.MAX_ARGS + 1)}, "args"),
    ({"args": ["a" * (wire.MAX_ARG + 1)]}, "args"),
    ({"args": ["\udcff"]}, "args"),
    ({"deadline_ms": True}, "deadline"),
    ({"deadline_ms": -1}, "deadline"),
    ({"members": [{"name": "é", "cap": 1}]}, "name"),
    ({"members": [{"name": "n" * (frames.MAX_NAME + 1), "cap": 1}]}, "name"),
    ({"members": [{"name": 7, "cap": 1}]}, "name"),
    ({"members": [{"name": "o", "cap": True}]}, "cap"),
    ({"inputs": [{"name": f"w{n}", "size": 1, "sha256": "0" * 64} for n in range(wire.MAX_INPUTS + 1)]}, "inputs"),
    ({"inputs": [{"name": "W", "size": 1, "sha256": "0" * 64}]}, "inputs"),
    ({"inputs": [{"name": "w", "size": wire.MAX_INPUT + 1, "sha256": "0" * 64}]}, "inputs"),
    ({"inputs": [{"name": "w", "size": wire.MAX_INPUT, "sha256": "0" * 64}, {"name": "x", "size": 1, "sha256": "0" * 64}]}, "inputs"),
    ({"inputs": [{"name": "w", "size": True, "sha256": "0" * 64}]}, "inputs"),
    ({"inputs": [{"name": "w", "size": 1, "sha256": "A" * 64}]}, "inputs"),
    ({"inputs": [{"name": "w", "size": 1, "sha256": "0" * 63}]}, "inputs"),
])
def test_the_writer_refuses_what_the_wrapper_would_refuse(change: dict[str, Any], reason: str) -> None:
    with pytest.raises(wire.WireError) as refused:
        _write(GOOD | change)
    assert refused.value.reason == reason


def test_the_writer_takes_the_largest_header_the_wrapper_reads() -> None:
    fields = GOOD | {"path": "/" + "a" * (wire.MAX_PATH - 1), "args": ["a" * wire.MAX_ARG] + [""] * (wire.MAX_ARGS - 1),
                     "deadline_ms": wire.MAX_DEADLINE_MS, "members": [{"name": "n" * frames.MAX_NAME, "cap": wire.MAX_CAP}]}
    assert _write(fields).startswith(wire.MAGIC)
    inputs = [{"name": f"w{n}", "size": wire.MAX_INPUT // wire.MAX_INPUTS, "sha256": "0" * 64} for n in range(wire.MAX_INPUTS)]
    assert _write(fields | {"inputs": inputs}).startswith(wire.MAGIC_INPUTS)


def test_a_header_with_no_inputs_is_the_header_it_was_before_inputs() -> None:
    assert _write(GOOD) == _write(GOOD | {"inputs": []})
    assert _write(GOOD).startswith(wire.MAGIC)


def test_the_heartbeat_interval_is_under_half_the_loss_window() -> None:
    assert 0 < wire.INTERVAL_SECONDS < wire.LOSS_WINDOW_SECONDS / 2


def test_the_wrapper_readme_marks_the_heartbeat_interval_and_the_loss_window() -> None:
    """sandbox/wrapper/README.md gives the heartbeat interval and the
    loss window as marked copies of their facts, so scripts/facts.py --check holds them to wire.py, and writes no
    figure for either that the check cannot see."""
    text = (REPO / "sandbox/wrapper" / "README.md").read_text(encoding="utf-8")
    interval, window = round(wire.INTERVAL_SECONDS), round(wire.LOSS_WINDOW_SECONDS)
    assert f"heartbeat byte every {interval}<!--fact:heartbeat_interval_seconds--> second" in text
    assert f"no heartbeat has come for {window}<!--fact:loss_window_seconds--> seconds" in text
    assert "every second" not in text, "the README gives the heartbeat interval with no fact marker"
    # Finding 12: the README spells out process identifier.
    assert "process identifier" in text and not re.search(r"\bpid\b", text), "the README writes pid for process identifier"


def test_the_go_constants_are_the_python_ones() -> None:
    go = _go_constants()
    assert go["HeartbeatIntervalMS"] == round(wire.INTERVAL_SECONDS * 1000)
    assert go["LossWindowMS"] == round(wire.LOSS_WINDOW_SECONDS * 1000)
    assert go["MaxDeadlineMS"] == wire.MAX_DEADLINE_MS
    assert go["MaxPath"] == wire.MAX_PATH
    assert go["MaxArgs"] == wire.MAX_ARGS
    assert go["MaxArg"] == wire.MAX_ARG
    assert go["Members"] == wire.MEMBERS
    assert go["MaxCap"] == wire.MAX_CAP
    assert go["MaxInputs"] == wire.MAX_INPUTS
    assert go["MaxInput"] == wire.MAX_INPUT
    assert go["Heartbeat"] == wire.HEARTBEAT[0]
    reasons = re.search(r"^var Reasons = \[\]string\{(.*?)^\}", CONTROL_GO.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)
    assert reasons is not None
    assert tuple(re.findall(r'"([a-z]+)"', reasons.group(1))) == wire.REASONS
    assert re.search(r'^\tMagic\s+= "' + wire.MAGIC.decode("ascii") + '"$', CONTROL_GO.read_text(encoding="utf-8"), re.MULTILINE)
    assert re.search(r'^\tMagicInputs\s+= "' + wire.MAGIC_INPUTS.decode("ascii") + '"$', CONTROL_GO.read_text(encoding="utf-8"), re.MULTILINE)
    assert re.search(rf"^const statusInputRefused = {wire.INPUT_REFUSED}$", MAIN_GO.read_text(encoding="utf-8"), re.MULTILINE)


def test_the_input_refusal_is_no_exit_docker_or_a_kill_gives() -> None:
    # The harness reads the code as the wrapper's own refusal of an input only because docker run and a kill never give it.
    assert wire.INPUT_REFUSED not in (*run.DOCKER_EXITS, 137)


def test_the_largest_member_cap_is_the_call_output_cap() -> None:
    assert wire.MAX_CAP == container.MAX_OUTPUT
