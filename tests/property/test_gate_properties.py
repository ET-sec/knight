"""The gate's properties over seeded cases, checked against a test-only reference.

Each case is a call, a scope and a clock reading from generator.py: target-lane
calls, OSINT lookups, target-lane calls on a name that resolved into a
private or special-use block, a few lookups aimed at one OSINT check or
target-lane guard each, and letter and internal mode calls whose owner's
proofs carry every strength, beside targets and answers on the never-connect
list (decision 0030). The cases
run through policy/gate.rego in batches of 500, one `opa eval` per batch, by
way of gate_batch.rego, which reads back the gate's own verdict and the
intermediate rules. Every verdict must keep the properties below, and the
gate's intermediate rules must equal gate_reference.py, which is written from
the policy text and Go's network functions instead of from the gate's answers.

The second half proves the suite can fail. Each stand-in is a copy of the gate
with one check removed, or the planner or the reference with one rule broken,
and each names the property it breaks; the suite must report that property.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from opabin import needs_opa
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from knight import addresses, gate, graph, opa, plan

from . import gate_reference as ref
from . import generator


ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "policy" / "gate.rego"
BATCH = Path(__file__).resolve().with_name("gate_batch.rego")
BATCH_SIZE = 500
BASES = {"signed", "standing", "autonomous"}
TOOLS = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]


# --- running the gate --------------------------------------------------------------------


# The catalog by its named file, as the gate loads it (src/knight/gate.py RULE_FILES), never the whole folder.
CATALOG = ROOT / "catalog" / "tools.yaml"


def evaluate(query: str, payload: dict[str, Any], gate_file: Path = GATE, catalog_file: Path = CATALOG) -> Any:
    """One `opa eval` of the batch wrapper over the given gate file and catalog."""
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "input.json"
        data.write_text(json.dumps(payload), encoding="utf-8")
        proc = subprocess.run(
            opa.argv("eval", "--format", "json", "-d", str(gate_file), "-d", str(catalog_file), "-d", str(BATCH), "-i", str(data), query),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env={},
        )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]


def verdicts(cases: list[dict[str, Any]], gate_file: Path = GATE, rule: str = "verdicts", catalog_file: Path = CATALOG) -> list[dict[str, Any]]:
    """The gate's verdict on each case, in order: batches of BATCH_SIZE, one `opa eval` each, four at a time."""
    batches = [cases[i : i + BATCH_SIZE] for i in range(0, len(cases), BATCH_SIZE)]

    def run(batch: list[dict[str, Any]]) -> list[dict[str, Any]]:
        got = evaluate(f"data.knight.gate_batch.{rule}", {"cases": batch}, gate_file, catalog_file)
        assert len(got) == len(batch)
        return got

    with ThreadPoolExecutor(max_workers=4) as pool:
        return [v for part in pool.map(run, batches) for v in part]


def matching(probes: list[dict[str, Any]], gate_file: Path = GATE) -> list[dict[str, Any]]:
    got = evaluate("data.knight.gate_batch.matching", {"probes": probes}, gate_file)
    assert len(got) == len(probes)
    return got


# --- the properties ------------------------------------------------------------------------


def call_class(call: dict[str, Any]) -> str | None:
    """The catalog's class for the call, the way the gate reads it, or None."""
    tool = TOOLS.get(call.get("tool"))
    if not isinstance(tool, dict) or tool.get("status") not in ("current", "deprecated"):
        return None
    if tool.get("profiles"):
        return tool["profiles"].get(call.get("profile"))
    return tool.get("class") if call.get("profile", "") == "" else None


Property = Callable[[dict[str, Any], dict[str, Any]], bool]


def osint(c: dict[str, Any]) -> bool:
    return ref.osint_call(c["input"])


def in_scope(c: dict[str, Any]) -> bool:
    """For an OSINT call: subject, source and destination listed. For any other: the target is a single host in scope."""
    if osint(c):
        return ref.osint_in_scope(TOOLS, c["scope"], c["input"])
    return ref.in_scope(c["scope"], c["input"])


def excluded(c: dict[str, Any]) -> bool:
    """For an OSINT call the subject or the destination's address; for any other the target or the resolved address."""
    return ref.osint_excluded(c["scope"], c["input"]) if osint(c) else ref.excluded(c["scope"], c["input"])


def decoy(c: dict[str, Any]) -> bool:
    return ref.osint_decoy(c["scope"], c["input"]) if osint(c) else ref.decoy(c["scope"], c["input"])


def named_decoy(c: dict[str, Any]) -> bool:
    """For an OSINT call: its subject, its destination's address or a target it should not carry is a flagged decoy."""
    return decoy(c) or ("target" in c["input"] and ref.target_is_decoy(c["scope"], c["input"]))


# The openings of the target lane's address and port reasons, which an OSINT call must never get.
TARGET_ADDRESS_REASONS = ("resolved address ", "resolved_address ", "letter mode needs the address ")


def target_address_reason(reason: str) -> bool:
    return reason.startswith(TARGET_ADDRESS_REASONS) or "may reach the whole address, so egress_port" in reason


def never_connect(c: dict[str, Any]) -> bool:
    """The call's target, or the address it will reach, sits on the never-connect list."""
    return ref.never_connect(ref.target_of(c["input"])) is not None or ref.never_connect(ref.resolved_address(c["input"])) is not None


def free_call(c: dict[str, Any]) -> bool:
    """An internal-mode call that needs no owner's proof: the reference lets it through with every proof taken away."""
    auth = {**c["scope"]["authorization"], "domain_proofs": {}, "address_proofs": {}}
    return ref.internal_entry_ok({**c["scope"], "authorization": auth}, c["input"], call_class(c["input"]), TOOLS)


def weak_only(c: dict[str, Any]) -> bool:
    """The call's proofs hold and would open a recon call, and are too weak for its own class."""
    sc, call = c["scope"], c["input"]
    return not ref.proof_fits_class(sc, call, call_class(call), TOOLS) and ref.proof_fits_class(sc, call, "recon", TOOLS)


def on_port_443(call: dict[str, Any]) -> bool:
    port = call.get("egress_port")
    return type(port) is int and port == 443


PROPERTIES: dict[str, Property] = {
    "allow_means_no_reason": lambda c, v: not v["allow"] or v["deny"] == [],
    "no_reason_means_allow": lambda c, v: v["allow"] or v["deny"] != [],
    "signature_means_no_allow": lambda c, v: not (v["needs_signature"] and v["allow"]),
    "lane_stop_means_no_allow": lambda c, v: not (v["stop_lane"] and v["allow"]),
    "run_wide_means_no_allow": lambda c, v: not (v["run_wide"] and v["allow"]),
    "allow_means_in_scope": lambda c, v: not v["allow"] or in_scope(c),
    "allow_means_not_excluded": lambda c, v: not v["allow"] or not excluded(c),
    "allow_means_not_decoy": lambda c, v: not v["allow"] or not decoy(c),
    "decoy_means_lane_stop": lambda c, v: not decoy(c) or v["stop_lane"],
    "osint_allow_means_port_443": lambda c, v: not (v["allow"] and osint(c)) or on_port_443(c["input"]),
    "osint_allow_means_no_resolved_address": lambda c, v: not (v["allow"] and osint(c)) or "resolved_address" not in c["input"],
    "osint_lane_stop_means_a_decoy": lambda c, v: not (v["stop_lane"] and osint(c)) or named_decoy(c),
    "osint_reasons_skip_target_address_rules": lambda c, v: not osint(c) or not any(target_address_reason(r) for r in v["deny"]),
    "allow_means_private_answer_covered": lambda c, v: not v["allow"] or osint(c) or ref.special_answer_ok(c["scope"], c["input"]),
    "allow_means_in_window": lambda c, v: not v["allow"] or ref.in_window(c["scope"], c["now_ns"]),
    "allow_means_not_halted": lambda c, v: not v["allow"] or not ref.halted(c["scope"]),
    "exploit_allow_has_basis": lambda c, v: not (v["allow"] and call_class(c["input"]) == "exploit") or v["approval_basis"] in BASES,
    # A capture is signed for each time, on the sensor it names, within its segment owner's consent.
    "capture_allow_is_signed": lambda c, v: not (v["allow"] and call_class(c["input"]) == "capture") or v["approval_basis"] == "signed",
    "capture_allow_means_sensor_and_consent": lambda c, v: not (v["allow"] and call_class(c["input"]) == "capture") or ref.capture_ok(c["scope"], c["input"], call_class(c["input"])),
    "capture_allow_means_its_own_sensors_daemon": lambda c, v: (
        not (v["allow"] and call_class(c["input"]) == "capture") or c["input"]["daemon"] == c["input"]["sensor_ref"]
    ),
    "rules_match_the_reference": lambda c, v: v["rules"] == ref.rules(c["scope"], c["input"], c["now_ns"], TOOLS),
    "allow_means_not_never_connect": lambda c, v: not v["allow"] or osint(c) or not never_connect(c),
    "allow_in_internal_mode_means_free_or_proven": lambda c, v: (
        not v["allow"] or osint(c) or ref._mode(c["scope"]) != "internal" or ref.internal_entry_ok(c["scope"], c["input"], call_class(c["input"]), TOOLS)
    ),
    "allow_means_proof_fits_class": lambda c, v: (
        not v["allow"] or osint(c) or ref._mode(c["scope"]) not in ("internal", "letter") or ref.proof_fits_class(c["scope"], c["input"], call_class(c["input"]), TOOLS)
    ),
    "allow_means_technique_listed": lambda c, v: not v["allow"] or osint(c) or ref.technique_ok(c["scope"], c["input"], call_class(c["input"])),
    "allow_in_letter_mode_means_callback_confirmed": lambda c, v: not v["allow"] or osint(c) or ref.letter_authority_ok(c["scope"]),
}


def broken(cases: list[dict[str, Any]], got: list[dict[str, Any]], properties: dict[str, Property] = PROPERTIES) -> dict[str, list[int]]:
    """Each property some verdict breaks, with the index of every case that breaks it."""
    found: dict[str, list[int]] = {}
    for i, (c, v) in enumerate(zip(cases, got, strict=True)):
        for name, holds in properties.items():
            if not holds(c, v):
                found.setdefault(name, []).append(i)
    return found


def describe(cases: list[dict[str, Any]], got: list[dict[str, Any]], found: dict[str, list[int]]) -> str:
    lines = []
    for name, where in found.items():
        i = where[0]
        lines.append(f"{name}: {len(where)} cases, first {json.dumps(cases[i])} -> {json.dumps(got[i])}")
    return "\n".join(lines)


_SEEDED: list[dict[str, Any]] = []


def seeded() -> list[dict[str, Any]]:
    """Every seeded case: generator.CASES target-lane calls, then the OSINT lookups, then the special-use answers."""
    if not _SEEDED:
        _SEEDED.extend(generator.all_cases())
    return _SEEDED


def osint_seeded() -> list[dict[str, Any]]:
    return seeded()[generator.CASES : generator.CASES + generator.OSINT_CASES]


def special_seeded() -> list[dict[str, Any]]:
    return seeded()[generator.CASES + generator.OSINT_CASES : generator.CASES + generator.OSINT_CASES + generator.SPECIAL_CASES]


AUTHORITY_START = generator.CASES + generator.OSINT_CASES + generator.SPECIAL_CASES + len(generator.osint_guard_cases())


def authority_seeded() -> list[dict[str, Any]]:
    return seeded()[AUTHORITY_START : AUTHORITY_START + generator.AUTHORITY_CASES]


CAPTURE_START = AUTHORITY_START + generator.AUTHORITY_CASES


def capture_seeded() -> list[dict[str, Any]]:
    return seeded()[CAPTURE_START : CAPTURE_START + generator.CAPTURE_CASES]


def one_host_proven() -> dict[str, Any]:
    """A signed capture in letter mode on one proven host of a segment that is listed too and that nobody proved. The capture cases all stand on a
    self_owned scope, where no entry needs a proof."""
    got = verdicts(capture_seeded())
    case = copy.deepcopy(next(c for c, v in zip(capture_seeded(), got, strict=True)
                              if v["allow"] and call_class(c["input"]) == "capture" and str(c["input"]["target"]).startswith("10.") and "/" not in c["input"]["target"]))
    host, (segment,) = case["input"]["target"], [seg for seg in case["scope"]["capture"] if ref.matches(seg, case["input"]["target"])]
    strong = {"verified": True, "strength": "validated", "method": "dns"}
    case["scope"] |= {"targets": [host, segment], "techniques": list(generator.TECHNIQUES), "authorization": {
        "signature_verified": True, "mode": "letter", "letter_sha256": "f00d", "authority_check": {"confirmed": True, "entry": 1},
        "domain_proofs": {host: strong}, "address_proofs": {host: {"attested": True, "strength": "attested_private"}}}}
    return case


def letter_seeded() -> list[dict[str, Any]]:
    return seeded()[-generator.LETTER_CASES :]


@needs_opa
def test_the_gate_keeps_every_property_over_5000_seeded_cases() -> None:
    start = time.monotonic()
    cases = seeded()
    got = verdicts(cases)
    elapsed = time.monotonic() - start
    assert len(cases) >= 5000 + generator.OSINT_CASES + generator.SPECIAL_CASES + len(generator.osint_guard_cases()) + generator.AUTHORITY_CASES + generator.CAPTURE_CASES + generator.LETTER_CASES
    assert len(got) == len(cases)
    assert elapsed < 60, f"{len(cases)} cases took {elapsed:.1f} s"
    found = broken(cases, got)
    assert not found, describe(cases, got, found)
    # The cases reach what the properties are about, so a stand-in has something to break.
    target, target_got = cases[: generator.CASES], got[: generator.CASES]
    allowed = [c for c, v in zip(target, target_got, strict=True) if v["allow"]]
    assert len(allowed) >= 1000
    assert sum(call_class(c["input"]) == "exploit" for c in allowed) >= 100
    # Captures by their own count: since 5.1 a call here that named no sensor was refused, and exploit work hid it. The
    # seed gives 44: a 45th, which nobody signed, passed at autonomy level autonomous until each capture needed a signature.
    assert sum(call_class(c["input"]) == "capture" for c in allowed) >= 44
    assert sum(v["needs_signature"] for v in target_got) >= 50
    assert sum(v["stop_lane"] for v in target_got) >= 50
    assert sum(v["run_wide"] for v in target_got) >= 100
    assert sum(ref.excluded(c["scope"], c["input"]) for c in target) >= 200
    lookups = list(zip(osint_seeded(), got[generator.CASES : generator.CASES + generator.OSINT_CASES], strict=True))
    assert sum(v["allow"] for _, v in lookups) >= 150
    assert sum(v["stop_lane"] for _, v in lookups) >= 50
    assert sum(excluded(c) for c, _ in lookups) >= 50
    assert sum(not on_port_443(c["input"]) for c, _ in lookups) >= 50
    assert sum("resolved_address" in c["input"] for c, _ in lookups) >= 50
    answers = list(zip(special_seeded(), got[generator.CASES + generator.OSINT_CASES : generator.CASES + generator.OSINT_CASES + generator.SPECIAL_CASES], strict=True))
    assert sum(v["allow"] for _, v in answers) >= 50
    assert sum(not ref.special_answer_ok(c["scope"], c["input"]) for c, _ in answers) >= 50
    # Some answers sit in self_owned scopes, which the special-use rule must not screen, and some of those are allowed.
    owned = [v for c, v in answers if c["scope"]["authorization"]["mode"] == "self_owned"]
    assert len(owned) >= 20 and any(v["allow"] for v in owned)
    # The letter and internal mode cases reach each rule the authority properties read: internal calls let through on
    # a proof outside the free ranges, gated work on a strong proof, gated work refused on a weak one, and calls that
    # reach the never-connect list.
    authority = list(zip(authority_seeded(), got[AUTHORITY_START : AUTHORITY_START + generator.AUTHORITY_CASES], strict=True))
    allowed_authority = [c for c, v in authority if v["allow"]]
    assert len(allowed_authority) >= AUTHORITY_FLOORS["allowed"]
    internal_proven = [c for c in allowed_authority if c["scope"]["authorization"]["mode"] == "internal" and not free_call(c)]
    assert len(internal_proven) >= AUTHORITY_FLOORS["internal allowed on a proof"]
    assert sum(call_class(c["input"]) in ("exploit", "capture") for c in allowed_authority) >= AUTHORITY_FLOORS["gated work allowed"]
    weak_gated = [v for c, v in authority if call_class(c["input"]) in ("exploit", "capture") and weak_only(c)]
    assert len(weak_gated) >= AUTHORITY_FLOORS["gated work on a weak proof"] and not any(v["allow"] for v in weak_gated)
    assert sum(never_connect(c) for c, _ in authority) >= AUTHORITY_FLOORS["never-connect"]


    # The capture cases: allowed at each keep word, and refused for the sensor, the consent, the daemon and the want of
    # a signature, at a level that would approve other gated work among them. The seed gives
    # 47, 31, 180, 58 and 26 in the order below, counted with the gate.
    captures = list(zip(capture_seeded(), got[CAPTURE_START : CAPTURE_START + generator.CAPTURE_CASES], strict=True))
    assert all(call_class(c["input"]) == "capture" for c, _ in captures)
    for keep, floor in (("first_128_bytes", 30), ("full", 20)):
        assert sum(v["allow"] and c["input"]["keep"] == keep for c, v in captures) >= floor, keep
    assert sum(not ref.capture_ok(c["scope"], c["input"], call_class(c["input"])) for c, _ in captures) >= 80
    assert sum(ref.capture_ok(c["scope"], c["input"], call_class(c["input"])) and v["needs_signature"] for c, v in captures) >= 35
    assert sum(any("captures traffic only on the capture sensor it names" in r for r in v["deny"]) for _, v in captures) >= 25


# --- the stand-ins for the gate ---------------------------------------------------------------


Patch = Callable[[list[str]], list[str]]


# Every allow path but the OSINT one and the artifact one passes through this rule; three stand-ins each drop one of its
# checks: the scope, the exclusion or the decoy check.
ALLOW_CHECKS = "checks_but_approval if {"
# The checks every allow path reads, `not halted` and `in_window` among them (gate.rego universal_checks).
UNIVERSAL_CHECKS = "universal_checks if {"


def drop_in_rule(rule: str, line: str) -> Callable[[list[str]], list[str]]:
    """Remove `line` from the rule that opens with `rule`, found by their text, never by a line number: every rule a
    later change adds above it moves the gate's numbers. The rule must open exactly once
    and `line` must stand in its body, before the first line that is a bare closing brace, exactly once; anything else
    stops the patch with the count it found."""

    def patch(lines: list[str]) -> list[str]:
        opens = [i for i, text in enumerate(lines) if text == rule]
        assert len(opens) == 1, f"gate.rego opens {rule!r} {len(opens)} times, not once"
        end = next((i for i in range(opens[0] + 1, len(lines)) if lines[i] == "}"), None)
        assert end is not None, f"gate.rego never closes {rule!r}"
        hits = [i for i in range(opens[0] + 1, end) if lines[i] == line]
        assert len(hits) == 1, f"{line!r} stands {len(hits)} times in gate.rego's {rule!r}, not once"
        return lines[: hits[0]] + lines[hits[0] + 1 :]

    return patch


def drop_once(drop: list[str]) -> Callable[[list[str]], list[str]]:
    """Remove `drop`, which must appear exactly once."""
    return drop_between([], drop, [])


def drop_between(before: list[str], drop: list[str], after: list[str]) -> Callable[[list[str]], list[str]]:
    """Remove `drop` where it sits between `before` and `after`, which must happen exactly once."""

    def patch(lines: list[str]) -> list[str]:
        block = before + drop + after
        hits = [i for i in range(len(lines)) if lines[i : i + len(block)] == block]
        assert len(hits) == 1, f"anchor {block} found {len(hits)} times"
        i = hits[0] + len(before)
        return lines[:i] + lines[i + len(drop) :]

    return patch


# Each stand-in, the patch that makes it, and the properties it breaks (the first is the one it is named for).
STAND_INS: dict[str, tuple[Patch, tuple[str, ...]]] = {
    "allow while halted": (drop_in_rule(UNIVERSAL_CHECKS, "\tnot halted"), ("allow_means_no_reason", "allow_means_not_halted")),
    "allow outside the window": (drop_in_rule(UNIVERSAL_CHECKS, "\tin_window"), ("run_wide_means_no_allow", "allow_means_in_window")),
    "no reason for a call outside the window": (
        drop_once(['deny contains "call is outside the engagement window" if not in_window']),
        ("no_reason_means_allow",),
    ),
    "a signature asked for on an allowed call": (
        drop_between(["needs_signature if {"], ["\tnot allow"], ["", "\t# A signed approval names the scope's operator, so a scope with none can never be signed for."]),
        ("signature_means_no_allow",),
    ),
    "allow out of scope": (drop_in_rule(ALLOW_CHECKS, "\ttarget_in_scope"), ("allow_means_in_scope",)),
    "allow on an excluded target": (drop_in_rule(ALLOW_CHECKS, "\tnot target_excluded"), ("allow_means_not_excluded",)),
    "allow on a decoy": (drop_in_rule(ALLOW_CHECKS, "\tnot target_is_decoy"), ("lane_stop_means_no_allow", "allow_means_not_decoy")),
    "no resolved branch in matching": (
        drop_once(
            [
                "matches_entry_or_address(e) if {",
                '\tsome name, addrs in object.get(data.scope, "resolved", {})',
                "\tcanonical(name) == canonical(e)",
                "\tsome addr in addrs",
                "\tmatches(addr)",
                "}",
            ],
        ),
        ("rules_match_the_reference", "allow_means_not_excluded"),
    ),
    "no exclusion or decoy check on the resolved address": (
        drop_between(
            ["address_ok if {", "\ta := resolved_address", "\tnot translated(a)"],
            ["\tnot address_excluded(a)", "\tnot address_is_decoy(a)"],
            ["\tself_owned_address_ok(a)", "\tnot uncovered_special_row(a)", "}"],
        ),
        ("allow_means_not_excluded", "allow_means_not_decoy"),
    ),
    "exploit work with no approval": (
        drop_between(["class_ok if {", '\tcall_class == "exploit"'], ["\tapproved"], ["}"]),
        ("exploit_allow_has_basis",),
    ),
}

# The stand-ins for an OSINT lookup and for a special-use answer, run over their own cases. The halted and
# window stand-ins drop their line from universal_checks, which the main path reads too: one drop, both paths.
OSINT_STAND_INS: dict[str, tuple[Patch, tuple[str, ...]]] = {
    "an OSINT lookup while halted": (
        drop_between(["\tknowledge_sound"], ["\tnot halted"], ["\tengagement_matches", "\tlane_may_use_tool", "\tin_window"]),
        ("allow_means_not_halted",),
    ),
    "an OSINT lookup outside the window": (
        drop_between(["\tlane_may_use_tool"], ["\tin_window"], ["\tautonomy_sound", "}"]),
        ("allow_means_in_window",),
    ),
    "an OSINT lookup on any port": (
        drop_between(["\tosint_source_ok"], ["\tosint_port_ok"], ["\tosint_destination_ok"]),
        ("osint_allow_means_port_443", "allow_means_no_reason"),
    ),
    "an OSINT lookup to an excluded address": (
        drop_between(["\tnot osint_bad_address(a)"], ["\tnot address_excluded(a)"], ["\tnot address_is_decoy(a)", "}"]),
        ("allow_means_not_excluded",),
    ),
    "an OSINT lookup to a decoy address": (
        drop_between(["\tnot address_excluded(a)"], ["\tnot address_is_decoy(a)"], ["}", "", "destination_address := a if {"]),
        ("lane_stop_means_no_allow", "allow_means_not_decoy"),
    ),
}

# Each drops one check osint_checks gained, the lane stop on a decoy subject, or the `not osint_call` guard on a
# target-lane rule, and runs over the guard cases and the first seeded lookups. The guard on the one-port profile
# reason has no stand-in: no OSINT source in the catalog has a single_port profile, so dropping it changes no answer.
def _unguard(*rule: str) -> Patch:
    """Remove the `not osint_call` line opening the rule whose next lines are `rule`."""
    return drop_between(["deny contains msg if {"], ["\tnot osint_call"], list(rule))


OSINT_GUARD_STAND_INS: dict[str, tuple[Patch, tuple[str, ...]]] = {
    "an OSINT lookup carrying resolved_address": (
        drop_between(['\tnot "target" in object.keys(input)', '\tnot "account" in object.keys(input)'], ['\tnot "resolved_address" in object.keys(input)'],
                     ["\tscope_targets_ascii"]),
        ("osint_allow_means_no_resolved_address", "allow_means_no_reason"),
    ),
    "an OSINT lookup beside a scope target that is not ASCII": (
        drop_between(['\tnot "resolved_address" in object.keys(input)'], ["\tscope_targets_ascii"], ["\tosint_sound"]),
        ("allow_means_no_reason",),
    ),
    "a decoy subject that never stops the lane": (
        drop_once(["stop_lane if {", "\tosint_call", "\tosint_subject_is_decoy", "}"]),
        ("decoy_means_lane_stop",),
    ),
    "a decoy resolved address that stops the OSINT lane": (
        drop_between(["stop_lane if {"], ["\tnot osint_call"], ["\taddress_is_decoy(resolved_address)", "}"]),
        ("osint_lane_stop_means_a_decoy",),
    ),
    "the whole-address port reason on a lookup": (
        _unguard("\tnot one_port_profile", '\t"egress_port" in object.keys(input)'),
        ("allow_means_no_reason", "osint_reasons_skip_target_address_rules"),
    ),
    "the attested-range reason on a lookup": (
        _unguard('\tauth.mode == "letter"', '\t"resolved_address" in object.keys(input)'),
        ("osint_reasons_skip_target_address_rules",),
    ),
    "the translated-address reason on a lookup": (_unguard("\ttranslated(resolved_address)"), ("osint_reasons_skip_target_address_rules",)),
    "the not-an-address reason on a lookup": (
        _unguard('\t"resolved_address" in object.keys(input)', "\tnot resolved_address"),
        ("osint_reasons_skip_target_address_rules",),
    ),
    "the excluded-address reason on a lookup": (_unguard("\taddress_excluded(resolved_address)"), ("osint_reasons_skip_target_address_rules",)),
    "the decoy-address reason on a lookup": (_unguard("\taddress_is_decoy(resolved_address)"), ("osint_reasons_skip_target_address_rules",)),
    "the self_owned address reason on a lookup": (_unguard("\tnot self_owned_address_ok(resolved_address)"), ("osint_reasons_skip_target_address_rules",)),
    "the special-use answer reason on a lookup": (_unguard("\tr := uncovered_special_row(resolved_address)"), ("osint_reasons_skip_target_address_rules",)),
    # The rules of engagement and the phone callback bind target-lane calls only; a lookup goes by the osint
    # block, so none of these may add a reason beside its allow or mark it run-wide.
    "the unlisted-technique reason on a lookup": (
        _unguard("\tis_array(data.scope.techniques)", "\tnot call_technique in data.scope.techniques"),
        ("allow_means_no_reason",),
    ),
    "the malformed-techniques reason on a lookup": (
        drop_between(
            ["deny contains \"the scope's techniques must be a list of the lane/class pairs the client's rules of engagement allow, and letter mode needs it; fix the scope and sign it again\" if {"],
            ["\tnot osint_call"],
            ["\ttechniques_unsound"],
        ),
        ("allow_means_no_reason",),
    ),
    "the phone callback reason on a lookup": (_unguard("\tauthority_unconfirmed"), ("allow_means_no_reason",)),
    "a lookup under a malformed techniques list marked run-wide": (
        drop_between(["run_wide if {"], ["\tnot osint_call"], ["\ttechniques_unsound", "}"]),
        ("run_wide_means_no_allow",),
    ),
    "a lookup with no confirmed phone callback marked run-wide": (
        drop_between(["run_wide if {"], ["\tnot osint_call"], ["\tauthority_unconfirmed", "}"]),
        ("run_wide_means_no_allow",),
    ),
}

SPECIAL_STAND_INS: dict[str, tuple[Patch, tuple[str, ...]]] = {
    "a private answer no target covers": (
        drop_between(["\tself_owned_address_ok(a)"], ["\tnot uncovered_special_row(a)"], ["}"]),
        ("allow_means_private_answer_covered", "rules_match_the_reference"),
    ),
    # A self_owned scope has its own address rule, so its answers are never screened for a covering entry.
    "a self_owned answer screened for a covering entry": (
        drop_between(["\tnot endswith(t, \".lab.test\")"], ['\tauth.mode in {"internal", "letter"}'], ["\tsome r in special_ranges"]),
        ("rules_match_the_reference",),
    ),
}


# The stand-ins for who a call may reach (decision 0030), run over the letter and internal mode cases. Each is anchored
# on the rule's own text, never on a line number, since the gate's lines keep moving.
AUTHORITY_STAND_INS: dict[str, tuple[Patch, tuple[str, ...]]] = {
    "internal mode with no proof": (
        drop_between(['owner_proven if {', '\tauth.mode == "internal"', "\tsome e in data.scope.targets", "\tmatches(e)"], ["\tfree_entry(e)"], ["}"]),
        ("allow_in_internal_mode_means_free_or_proven", "allow_means_proof_fits_class"),
    ),
    "a never-connect address allowed": (
        drop_between(["\treplay_ok", "\treplay_staging_ok"], ["\tnot target_never_connect", "\tnot address_never_connect"], ["\tenvironments_sound"]),
        ("allow_means_not_never_connect", "allow_means_no_reason"),
    ),
    "an unsigned proof opening exploit work": (
        drop_between(["proof_class_ok(p) if {", "\tp.strength in weak_proofs"], ["\tcall_class in weak_classes"], ["}"]),
        ("allow_means_proof_fits_class",),
    ),
    "a call outside the client's techniques allowed": (
        drop_between(["\tfamily_ok"], ["\ttechnique_ok"], ["\treplay_ok"]),
        ("allow_means_technique_listed", "allow_means_no_reason"),
    ),
    # Anchored on the rule above it, since the stand-ins before it anchor family_ok, technique_ok and replay_ok.
    "letter mode allowed with no confirmed phone callback": (
        drop_between(["\tipv6_targets_narrow"], ["\tletter_authority_ok"], ["\tfamily_ok"]),
        ("allow_in_letter_mode_means_callback_confirmed", "allow_means_no_reason"),
    ),
}

# What the letter and internal mode cases reach on the gate, about half of what the seed gives, so a change to the
# generator that stops reaching a rule fails here first.
AUTHORITY_FLOORS = {"allowed": 44, "internal allowed on a proof": 5, "gated work allowed": 17, "gated work on a weak proof": 41, "never-connect": 160}
# What the letter mode cases of both groups reach, about half of what the seed gives. Before the letter
# mode group, 400 authority cases alone gave 11 letter allows, 2 of them gated work, 9 gated calls on a weak proof, 67
# on the never-connect list, and 7 and 1 letter cases breaking the never-connect and unsigned proof stand-ins.
LETTER_FLOORS = {
    "allowed": 27, "gated work allowed": 7, "gated work on a weak proof": 34, "never-connect": 114,
    "breaking a never-connect address allowed": 10, "breaking an unsigned proof opening exploit work": 6,
}


# The stand-ins for a capture call's rules, run over the capture cases, each anchored on the rule's own text.
CAPTURE_STAND_INS: dict[str, tuple[Patch, tuple[str, ...]]] = {
    "a capture on a standing approval or a level": (drop_once(["signed_only if capture_call"]), ("capture_allow_is_signed",)),
    "whole packets past the owner's consent": (
        drop_between(["capture_ok if {", "\tsensor_named", "\tsome seg in data.scope.capture", "\tmatches(seg)", "\tsegment_held(seg)", "\tsensor_records(seg)",
                      "\tsome c in capture_consents", "\tc.segment == seg"], ["\tkeep_within(c)"], ["}"]),
        ("capture_allow_means_sensor_and_consent",),
    ),
    "a segment wider than every target": (
        drop_between(["capture_ok if {", "\tsensor_named", "\tsome seg in data.scope.capture", "\tmatches(seg)"], ["\tsegment_held(seg)"], ["\tsensor_records(seg)"]),
        ("capture_allow_means_sensor_and_consent", "allow_means_no_reason"),
    ),
    "a segment on the proof of a host inside it": (
        drop_between(["segment_held(seg) if {", "\tsome e in data.scope.targets", "\tsegment_inside(e, seg)"], ["\tentry_owned(e)"], ["}"]),
        ("capture_allow_means_sensor_and_consent",),
    ),
    # Two rules hold it: daemon_ok, and class_ok's capture_on_its_sensor, which stands where daemon_ok wants knight-net. With
    # only one of them gone the other still refuses in these cases, so the stand-in takes both. Neither is spare: on
    # knight-net only capture_on_its_sensor refuses a web lane capture (policy/gate_capture_test.rego).
    "a capture on another daemon than its sensor": (
        lambda lines: drop_between(["\tcapture_ok"], ["\tcapture_on_its_sensor"], ["}", "", "# A capture runs on the daemon of the sensor it names, whatever else the call wants. daemon_wanted says so but where"])(
            drop_between(["\tisolation_ok"], ["\tdaemon_ok"], ["\treplay_active_net"])(lines)),
        ("capture_allow_means_its_own_sensors_daemon", "allow_means_no_reason"),
    ),
    "another segment's consent taken": (
        drop_between(["\tsome c in capture_consents"], ["\tc.segment == seg"], ["\tkeep_within(c)"]),
        ("capture_allow_means_sensor_and_consent",),
    ),
}


def patched_gate(tmp: Path, patch: Callable[[list[str]], list[str]]) -> Path:
    lines = GATE.read_text(encoding="utf-8").split("\n")
    out = tmp / "gate.rego"
    out.write_text("\n".join(patch(lines)), encoding="utf-8")
    return out


# Five stand-ins named their gate line by number, and every rule a later change adds above them moved it. Each is found by its text and the rule it
# stands in now. Failed before its change: with one line added at the top of the gate, a stand-in found by number read
# the line above its own and stopped.
ALL_STAND_INS = {f"{table}: {name}": patch for table, stand_ins in (
    ("gate", STAND_INS), ("osint", OSINT_STAND_INS), ("osint check or guard", OSINT_GUARD_STAND_INS),
    ("special", SPECIAL_STAND_INS), ("authority", AUTHORITY_STAND_INS)) for name, (patch, _) in stand_ins.items()}
ADDED_ABOVE = "# a line a later change adds above every rule"


@pytest.mark.parametrize("name", sorted(ALL_STAND_INS))
def test_each_stand_in_drops_the_same_line_when_a_line_is_added_above_the_gate(name: str) -> None:
    lines = GATE.read_text(encoding="utf-8").split("\n")
    patch = ALL_STAND_INS[name]
    dropped = patch(lines)
    assert len(dropped) < len(lines)
    assert patch([ADDED_ABOVE, *lines]) == [ADDED_ABOVE, *dropped]


def test_a_line_found_by_its_text_stops_loudly_unless_it_stands_once_in_its_rule() -> None:
    lines = ["a if {", "\tx", "\ty", "}", "", "b if {", "\tx", "\tw", "}"]
    # The same text in two rules: each rule drops its own.
    assert drop_in_rule("a if {", "\tx")(lines) == ["a if {", "\ty", "}", "", "b if {", "\tx", "\tw", "}"]
    assert drop_in_rule("b if {", "\tx")(lines) == ["a if {", "\tx", "\ty", "}", "", "b if {", "\tw", "}"]
    stops = [
        (lines, "c if {", "\tx", "gate.rego opens 'c if {' 0 times, not once"),
        ([*lines, "a if {", "\tx", "}"], "a if {", "\tx", "gate.rego opens 'a if {' 2 times, not once"),
        (lines, "a if {", "\tw", "'\\tw' stands 0 times in gate.rego's 'a if {', not once"),
        (["a if {", "\tx", "\tx", "}"], "a if {", "\tx", "'\\tx' stands 2 times in gate.rego's 'a if {', not once"),
        (["a if {", "\tx"], "a if {", "\tx", "gate.rego never closes 'a if {'"),
    ]
    for text, rule, line, said in stops:
        with pytest.raises(AssertionError, match=f"^{re.escape(said)}"):
            drop_in_rule(rule, line)(text)


# Each stand-in runs over the first cases only, which reach every property. With 50 Hypothesis examples below, the
# whole suite ran in about 40 s on a 4-core container, a third under the one-minute budget.
STAND_IN_CASES = 500
OSINT_STAND_IN_CASES = 500
OSINT_GUARD_STAND_IN_CASES = 40

# Per stand-in: the properties the suite reports on its cases, or the reason its patch could not be made.
_STAND_IN_FOUND: dict[str, dict[str, list[int]] | str] = {}


def stand_in_runs() -> dict[str, tuple[Patch, tuple[str, ...], list[dict[str, Any]]]]:
    """Every gate stand-in, the properties it breaks, and the seeded cases it runs on."""
    runs: dict[str, tuple[Patch, tuple[str, ...], list[dict[str, Any]]]] = {}
    for name, (patch, breaks) in STAND_INS.items():
        runs[name] = (patch, breaks, seeded()[:STAND_IN_CASES])
    for name, (patch, breaks) in OSINT_STAND_INS.items():
        runs[name] = (patch, breaks, osint_seeded()[:OSINT_STAND_IN_CASES])
    for name, (patch, breaks) in OSINT_GUARD_STAND_INS.items():
        runs[name] = (patch, breaks, generator.osint_guard_cases() + osint_seeded()[:OSINT_GUARD_STAND_IN_CASES])
    for name, (patch, breaks) in SPECIAL_STAND_INS.items():
        runs[name] = (patch, breaks, special_seeded())
    for name, (patch, breaks) in AUTHORITY_STAND_INS.items():
        runs[name] = (patch, breaks, authority_seeded() + letter_seeded())
    for name, (patch, breaks) in CAPTURE_STAND_INS.items():
        runs[name] = (patch, breaks, [*capture_seeded(), one_host_proven()])
    return runs


def stand_in_found(stand_in: str) -> dict[str, list[int]]:
    """What the suite reports on a stand-in. The first call runs every stand-in's batches together, four at a time."""
    if not _STAND_IN_FOUND:
        runs = stand_in_runs()
        with tempfile.TemporaryDirectory() as tmp:
            files: dict[str, Path] = {}
            for i, (name, (patch, _, _)) in enumerate(runs.items()):
                folder = Path(tmp) / str(i)
                folder.mkdir()
                try:
                    files[name] = patched_gate(folder, patch)
                except AssertionError as exc:
                    _STAND_IN_FOUND[name] = str(exc)
            jobs = [(name, runs[name][2][i : i + BATCH_SIZE]) for name in files for i in range(0, len(runs[name][2]), BATCH_SIZE)]

            def run(job: tuple[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
                return evaluate("data.knight.gate_batch.verdicts", {"cases": job[1]}, files[job[0]])

            with ThreadPoolExecutor(max_workers=4) as pool:
                answers = list(pool.map(run, jobs))
        for name in files:
            got = [v for (n, _), part in zip(jobs, answers, strict=True) if n == name for v in part]
            _STAND_IN_FOUND[name] = broken(runs[name][2], got)
    found = _STAND_IN_FOUND[stand_in]
    assert isinstance(found, dict), found
    return found


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(STAND_INS))
def test_the_suite_catches_a_gate_stand_in(stand_in: str) -> None:
    found = stand_in_found(stand_in)
    missed = [p for p in STAND_INS[stand_in][1] if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no seeded case; the suite reports only {sorted(found)}"


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(OSINT_STAND_INS))
def test_the_suite_catches_an_osint_stand_in(stand_in: str) -> None:
    found = stand_in_found(stand_in)
    missed = [p for p in OSINT_STAND_INS[stand_in][1] if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no seeded lookup; the suite reports only {sorted(found)}"


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(OSINT_GUARD_STAND_INS))
def test_the_suite_catches_an_osint_check_or_guard_stand_in(stand_in: str) -> None:
    found = stand_in_found(stand_in)
    missed = [p for p in OSINT_GUARD_STAND_INS[stand_in][1] if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no guard case or seeded lookup; the suite reports only {sorted(found)}"


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(SPECIAL_STAND_INS))
def test_the_suite_catches_a_special_answer_stand_in(stand_in: str) -> None:
    found = stand_in_found(stand_in)
    missed = [p for p in SPECIAL_STAND_INS[stand_in][1] if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no seeded answer; the suite reports only {sorted(found)}"


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(AUTHORITY_STAND_INS))
def test_the_suite_catches_an_authority_stand_in(stand_in: str) -> None:
    found = stand_in_found(stand_in)
    missed = [p for p in AUTHORITY_STAND_INS[stand_in][1] if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no letter or internal mode case; the suite reports only {sorted(found)}"


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(CAPTURE_STAND_INS))
def test_the_suite_catches_a_capture_stand_in(stand_in: str) -> None:
    found = stand_in_found(stand_in)
    missed = [p for p in CAPTURE_STAND_INS[stand_in][1] if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no capture case; the suite reports only {sorted(found)}"


@needs_opa
def test_a_capture_of_a_network_on_the_proof_of_one_host_is_refused_for_that_alone() -> None:
    case = one_host_proven()
    proven = copy.deepcopy(case)
    proven["scope"]["authorization"]["domain_proofs"][case["scope"]["targets"][1]] = case["scope"]["authorization"]["domain_proofs"][case["input"]["target"]]
    refused, allowed = verdicts([case, proven])
    assert refused["allow"] is False and allowed["allow"] is True
    assert ref.capture_ok(proven["scope"], proven["input"], "capture") and not ref.capture_ok(case["scope"], case["input"], "capture")


@needs_opa
def test_the_letter_mode_cases_reach_the_proof_rules() -> None:
    # The authority cases vary the client's techniques and the phone callback, which leaves fewer letter calls for the
    # proof rules; the letter mode group restores them, so a letter-only change to a proof rule has cases to break.
    letters = [c for c in authority_seeded() + letter_seeded() if c["scope"]["authorization"]["mode"] == "letter"]
    got = verdicts(letters)
    allowed = [c for c, v in zip(letters, got, strict=True) if v["allow"]]
    assert len(allowed) >= LETTER_FLOORS["allowed"]
    assert sum(call_class(c["input"]) in ("exploit", "capture") for c in allowed) >= LETTER_FLOORS["gated work allowed"]
    weak_gated = [v for c, v in zip(letters, got, strict=True) if call_class(c["input"]) in ("exploit", "capture") and weak_only(c)]
    assert len(weak_gated) >= LETTER_FLOORS["gated work on a weak proof"] and not any(v["allow"] for v in weak_gated)
    assert sum(never_connect(c) for c in letters) >= LETTER_FLOORS["never-connect"]
    for stand_in in ("a never-connect address allowed", "an unsigned proof opening exploit work"):
        runs = stand_in_runs()[stand_in][2]
        first = AUTHORITY_STAND_INS[stand_in][1][0]
        hits = sum(runs[i]["scope"]["authorization"]["mode"] == "letter" for i in stand_in_found(stand_in).get(first, []))
        assert hits >= LETTER_FLOORS[f"breaking {stand_in}"], (stand_in, hits)



# --- the IPv6 rules ----------------------------------------------------------------

# Few seeded cases reach the IPv6 rules: their scopes are mostly self_owned, and gate.ask's lists for the lab's own
# addresses meet no scope entry. These fixed cases do, in every mode: loopback, reserved and special-use space, ISATAP
# and NAT64 addresses whose carried IPv4 addresses are excluded or decoys, a missing or forged field, and an IPv6
# scope target wider than /48. 3000::1 and fe00::1 sit just inside and just outside the space the space rule opens,
# 8000::1 and 1::1 in reserved blocks outside every row, and a scope with no 100::/64 target leaves 100::1 uncovered.
# 2001:db8:a00::a9fe:a9fe may carry the link-local metadata address, a never-connect row a possible member meets. The
# administrator's IPv6 ranges free internal mode's IPv6 cases where they count, and the second list, of ranges that
# are wide, outside global unicast and unique local space, or written another way, frees none.
IPV6_ADDRESSES = [
    "::1", "4000::1", "100::1", "2001:2::1", "2001:db8:a00:a00::5efe:a14:11", "2001:db8:a00:a00::5efe:a14:28", "2001:db8:a00::a14:28",
    "2001:db8:a00:a00::5efe:a9fe:a9fe", "2001:db8:a00::a9fe:a9fe", "fd00:20:30::7", "::ffff:10.20.30.7", "64:ff9b::a14:1e07", "2606:2800:220:1::1",
    "3000::1", "fe00::1", "8000::1", "1::1",
    # A NAT64 possible member at Alibaba's and at Azure's metadata address (100.100.100.200, 168.63.129.16). # gitleaks:allow
    "2001:db8:a00::6464:64c8", "2001:db8:a00::a83f:8110",
]
IPV6_SCOPES: list[dict[str, Any]] = [
    {},
    {"excluded": ["10.20.0.16/28", "10.20.0.40"], "flagged_decoys": ["10.20.0.40/30"]},
    {"excluded": ["tunnel"], "resolved": {"tunnel": ["10.20.0.40"]}, "flagged_decoys": ["::ffff:10.20.0.17/128"]},
    {"targets": ["fd00::/47"]},
    {"targets": ["::ffff:0:0/2"]},
    {"excluded": ["tunnel"], "resolved": {"tunnel": ["10.20.0.40/30"]}, "resolved_families": [4, 6]},
    {"drop": ["100::/64"]},
    {"address_families": [4], "excluded": ["tunnel"], "resolved": {"tunnel": ["10.20.0.40"]}},
    {"address_families": [4, 6, 6]},
    {"admin_ranges": ["2001:db8:a00::/48", "fd00:20:30::/64", "fd00:ec2::/48"]},
    {"admin_ranges": ["2001:DB8:a00::/48", "2001:db8:a00::/47", "2001:db8:a00:a00::1/64", "4000::/48", "100::/64"]},
]
FORGED_FIELDS: list[Any] = [None, {"exact": [], "possible": []}, {"exact": ["10.20.0.17"]}, {"exact": {}, "possible": []}]
SPECIAL_REASON_RE = re.compile(r'resolved address ".*" of ".*" is a private or special-use address in (\S+), and no IP address')


def special_rows(v: dict[str, Any]) -> set[str]:
    """The special-use rows the gate's reasons name for a call's answer."""
    return {m.group(1) for r in v["deny"] if (m := SPECIAL_REASON_RE.match(r)) is not None}


def ipv6_cases() -> list[dict[str, Any]]:
    out = []
    for mode in ("self_owned", "internal", "letter"):
        for change in IPV6_SCOPES:
            sc = generator.base_scope()
            sc["targets"] = [*sc["targets"], "shop.example", "2001:db8:a00::/48", "4000::/48", "100::/64", *change.get("targets", [])]
            sc["targets"] = [t for t in sc["targets"] if t not in change.get("drop", [])]
            sc["address_families"] = [4, 6]
            sc.update({k: copy.deepcopy(v) for k, v in change.items() if k not in ("targets", "drop", "admin_ranges")})
            if mode == "internal":
                sc["authorization"].update({"mode": "internal", "approver": "ciso", "ticket": "SEC-1", "admin_ranges": change.get("admin_ranges", [])})
            elif mode == "letter":
                sc["authorization"].update({"mode": "letter", "letter_sha256": "ef" * 32, "authority_check": dict(generator.CONFIRMED)})
                sc["techniques"] = list(generator.TECHNIQUES)
            for a in IPV6_ADDRESSES:
                # A name's answer is of the family the call names, so an IPv6 answer comes with address_family 6.
                named = {"address_family": 6} if ref.family_of(a) == 6 else {}
                for call in ({"target": a}, {"target": "shop.example", "resolved_address": a, **named}):
                    base = gate.with_carried({"engagement": "lab-001", "run_id": "run-1", "lane": "scout", "tool": "nmap", **call})
                    out.append({"input": base, "scope": sc, "now_ns": generator.NOW_NS})
                    for forged in FORGED_FIELDS:
                        field = "embedded_ipv4" if "resolved_address" not in call else "resolved_embedded_ipv4"
                        bad = {k: v for k, v in base.items() if k != field}
                        if forged is not None:
                            bad[field] = forged
                        out.append({"input": bad, "scope": sc, "now_ns": generator.NOW_NS})
    return out


@needs_opa
def test_the_ipv6_rules_match_the_reference() -> None:
    cases = ipv6_cases()
    got = verdicts(cases)
    found = broken(cases, got)
    assert not found, describe(cases, got, found)
    # Each rule is reached both ways, and the special-use screen refuses IPv6 answers too.
    for rule in ("ipv6_loopback_ok", "ipv6_space_ok", "carried_ok", "ipv6_targets_narrow", "family_ok"):
        assert {v["rules"][rule] for v in got} == {True, False}, rule
    # An IPv4-mapped spelling of a range wider than /96 is an IPv6 range, so the /48 cap reads it as wide.
    mapped = [v for c, v in zip(cases, got, strict=True) if "::ffff:0:0/2" in c["scope"]["targets"]]
    assert mapped and not any(v["rules"]["ipv6_targets_narrow"] for v in mapped)
    assert sum(ref.uncovered_special_row(c["scope"], c["input"], ref.resolved_address(c["input"])) is not None for c in cases) >= 20
    # The gate names the row the reference finds for each answer, the reserved blocks around no row included.
    rows = [ref.uncovered_special_row(c["scope"], c["input"], ref.resolved_address(c["input"])) for c in cases]
    wrong = [i for i, (r, v) in enumerate(zip(rows, got, strict=True)) if special_rows(v) != ({r} if r is not None else set())]
    assert not wrong, f"{len(wrong)} cases, first {json.dumps(cases[wrong[0]])} -> {got[wrong[0]]['deny']}, reference {rows[wrong[0]]}"
    assert {"::/3", "8000::/1", "100::/64"} <= set(rows)
    assert sum(v["stop_lane"] and not ref.decoy(c["scope"], c["input"]) for c, v in zip(cases, got, strict=True)) >= 5
    assert sum(v["allow"] for v in got) >= 20


def test_an_ipv4_mapped_spelling_of_a_range_wider_than_48_is_wide_in_the_reference() -> None:
    for wide in ("::ffff:0:0/0", "::ffff:0:0/2", "::ffff:a00:0/8", "::ffff:10.0.0.0/8", "fd00::/47."):
        assert not ref.ipv6_targets_narrow({"targets": ["10.20.0.0/24", wide]}), wide
    # A mapped range of /96 or narrower is an IPv4 range, which the cap leaves alone.
    assert ref.ipv6_targets_narrow({"targets": ["10.20.0.0/24", "::ffff:a14:0/120", "::ffff:0:0/96"]})


# --- each new reason, word for word -------------------------------------------------------------


def _lookup(**change: Any) -> dict[str, Any]:
    return generator._lookup(**{"egress_port": 443, **change})


def _catalog(tmp: Path, **osint_change: Any) -> Path:
    """A copy of the catalog with crtsh's osint map changed; a key set to None is removed."""
    doc = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    source = doc["catalog"]["tools"]["crtsh"]["osint"]
    for key, value in osint_change.items():
        if value is None:
            source.pop(key, None)
        else:
            source[key] = value
    out = tmp / "catalog"
    out.mkdir()
    (out / "tools.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    return out / "tools.yaml"


V4, V6 = generator.PUBLIC_V4, generator.PUBLIC_V6

# name: (call, scope change, catalog change for crtsh's osint map, the reason, whether the lane stops)
REASONS: dict[str, tuple[dict[str, Any], dict[str, Any], dict[str, Any], str, bool]] = {
    "resolved_address on a lookup": (
        _lookup(resolved_address=V4), {}, {},
        'an OSINT call to "crt.sh" carries the address it reaches as destination_address, never resolved_address; remove resolved_address', False,
    ),
    "a catalog source off 443": (
        _lookup(), {}, {"egress_port": 8443},
        'the catalog gives source "crtsh" at "crt.sh" no egress_port of 443, the only port the egress guard opens', False,
    ),
    "a lookup with no port": (
        generator._lookup(), {}, {},
        'source "crtsh" at "crt.sh" is reached on port 443, and the call carries no egress_port for the egress guard', False,
    ),
    "a lookup on another port": (
        _lookup(egress_port=8443), {}, {},
        'source "crtsh" at "crt.sh" is reached on port 443 only, so egress_port 8443 is refused', False,
    ),
    "an offline lookup with a port": (
        {k: v for k, v in _lookup().items() if k != "destination"}, {}, {"offline": True, "endpoints": [], "egress_port": None},
        'source "crtsh" works offline and reaches nothing, so its call carries no egress_port', False,
    ),
    "an excluded destination address": (
        _lookup(destination_address=V4), {"excluded": [V4]}, {},
        f'destination address "{V4}" of "crt.sh" is excluded in the scope', False,
    ),
    "a decoy destination address": (
        _lookup(destination_address=V6), {"flagged_decoys": ["edge"], "resolved": {"edge": [V6]}}, {},
        f'destination address "{V6}" of "crt.sh" is flagged as a decoy in the scope, so the OSINT lane stops', True,
    ),
    "a decoy subject": (
        _lookup(), {"flagged_decoys": ["EXAMPLE.COM."], "resolved": {"example.com": []}}, {},
        'subject "example.com" is flagged as a decoy in the scope, so the OSINT lane stops', True,
    ),
    "a private answer no target covers": (
        {"engagement": "lab-001", "run_id": "run-1", "lane": "scout", "tool": "nmap", "target": "shop.example", "resolved_address": "192.168.9.9"},
        {"targets": [*generator.base_scope()["targets"], "shop.example"], "authorization": {**generator.base_scope()["authorization"], "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}},
        {},
        'resolved address "192.168.9.9" of "shop.example" is a private or special-use address in 192.168.0.0/16, and no IP address'
        " or range inside it under the scope's targets covers it; add one to the targets to test it",
        False,
    ),
}


@needs_opa
@pytest.mark.parametrize("name", sorted(REASONS))
def test_each_new_refusal_gives_its_own_reason(name: str, tmp_path: Path) -> None:
    call, change, catalog_change, reason, stops = REASONS[name]
    sc = generator.osint_scope()
    sc.update(change)
    catalog = _catalog(tmp_path, **catalog_change) if catalog_change else CATALOG
    [v] = verdicts([{"input": call, "scope": sc, "now_ns": generator.NOW_NS}], catalog_file=catalog)
    assert v["deny"] == [reason]
    assert not v["allow"]
    assert v["stop_lane"] is stops


# --- the disagreements the gate at 6404559 gave -------------------------------------------------


def fixture() -> dict[str, Any]:
    return json.loads(generator.FIXTURE.read_text(encoding="utf-8"))


_RESOLVED = 'an OSINT call to "crt.sh" carries the address it reaches as destination_address, never resolved_address; remove resolved_address'

# What the gate must answer on each case of generator.disagreement_cases, written by hand from the fix and not from
# any gate's output, so a gate that lost a class's check cannot record its own answer as correct: the class, the
# one reason (none for R2, which is allowed), and whether the OSINT lane stops.
CORRECTED: list[tuple[str, list[str], bool]] = [
    ("R1", ['"crtsh" has never-auto effects ["credential_use"]: no approval can sign an osint lookup yet; add each effect to autonomy.allow_never_auto and re-sign the scope'], False),
    ("R2", [], False),
    ("R2", [], False),
    ("R3", [_RESOLVED], False),
    ("R4", [_RESOLVED], False),
    ("R5", ['scope target "jüice-shop.lab.test" is not ASCII; write an internationalized name in its xn-- form'], False),
    ("R6", [_RESOLVED], False),
    ("R7", [_RESOLVED], False),
    ("R7", [f'destination address "{generator.PUBLIC_V4}" of "crt.sh" is excluded in the scope'], False),
    ("R7", [f'destination address "{generator.PUBLIC_V6}" of "crt.sh" is flagged as a decoy in the scope, so the OSINT lane stops'], True),
]


def corrected_gaps(classes: list[str], answers: list[dict[str, Any]]) -> list[str]:
    """Where the answers differ from the hand-written CORRECTED verdicts."""
    assert classes == [c for c, _, _ in CORRECTED]
    gaps = []
    for (cls, deny, stops), v in zip(CORRECTED, answers, strict=True):
        want = {"allow": deny == [], "deny": deny, "stop_lane": stops}
        if v != want:
            gaps.append(f"{cls}: the gate answers {json.dumps(v)}, the fix calls for {json.dumps(want)}")
    return gaps


@needs_opa
def test_every_recorded_disagreement_from_6404559_now_agrees() -> None:
    doc = fixture()
    assert doc["commit"] == generator.OLD_COMMIT and doc["blob"] == generator.OLD_BLOB
    assert doc["generator"] == "python tests/property/generator.py --record"
    assert {c["class"] for c in doc["cases"]} >= {f"R{i}" for i in range(1, 8)}
    cases = [{k: v for k, v in c.items() if k not in ("recorded", "corrected")} for c in doc["cases"]]
    assert cases == generator.disagreement_cases()
    now = generator.answer(GATE, CATALOG, cases)
    assert not corrected_gaps([c["class"] for c in cases], now)
    assert not corrected_gaps([c["class"] for c in cases], [c["corrected"] for c in doc["cases"]])
    for c, v in zip(doc["cases"], now, strict=True):
        assert v == c["corrected"], c["class"]
        assert v["allow"] == (v["deny"] == []), c["class"]
        assert not (v["allow"] and v["stop_lane"]), c["class"]
        # The gate at 6404559 answered allow beside a reason, or allow beside a lane stop, or allow on a decoy or excluded address.
        assert c["recorded"]["allow"] and c["recorded"] != c["corrected"], c["class"]


def test_the_gate_at_6404559_is_read_without_git_history(tmp_path: Path) -> None:
    # CI checks out one commit, so old_gate reads the copies under data/ and checks each against its blob hash,
    # computed here; it never runs git.
    old = generator.old_gate(tmp_path)
    assert old is not None
    gate_file, catalog_file = old
    assert generator.blob_sha(gate_file.read_bytes()) == generator.OLD_BLOB
    assert generator.blob_sha(catalog_file.read_bytes()) == generator.OLD_CATALOG_BLOB


# A gate that lost one class's check, and the class that must then disagree with CORRECTED.
LOST_CLASS_CHECKS: dict[str, tuple[Patch, str]] = {
    "resolved_address read on a lookup": (
        drop_between(['\tnot "target" in object.keys(input)', '\tnot "account" in object.keys(input)'], ['\tnot "resolved_address" in object.keys(input)'],
                     ["\tscope_targets_ascii"]),
        "R6",
    ),
    "a non-ASCII scope target passes a lookup": (
        drop_between(['\tnot "resolved_address" in object.keys(input)'], ["\tscope_targets_ascii"], ["\tosint_sound"]),
        "R5",
    ),
    "a decoy destination address never stops the lane": (
        drop_once(["stop_lane if {", "\tosint_call", "\taddress_is_decoy(destination_address)", "}"]),
        "R7",
    ),
}


@needs_opa
@pytest.mark.parametrize("lost", sorted(LOST_CLASS_CHECKS))
def test_the_hand_written_verdicts_catch_a_gate_that_lost_a_class_check(lost: str, tmp_path: Path) -> None:
    patch, cls = LOST_CLASS_CHECKS[lost]
    cases = generator.disagreement_cases()
    gaps = corrected_gaps([c["class"] for c in cases], generator.answer(patched_gate(tmp_path, patch), CATALOG, cases))
    assert any(g.startswith(f"{cls}:") for g in gaps), f"a gate where {lost} still matches every hand-written verdict"


@needs_opa
def test_the_recorded_verdicts_are_what_the_gate_at_6404559_answers(tmp_path: Path) -> None:
    old = generator.old_gate(tmp_path)
    doc = fixture()
    cases = [{k: v for k, v in c.items() if k not in ("recorded", "corrected")} for c in doc["cases"]]
    assert generator.answer(*old, cases) == [c["recorded"] for c in doc["cases"]]


# --- the batch against gate.ask ----------------------------------------------------------------


def stamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def on_the_real_clock(c: dict[str, Any], now: float) -> dict[str, Any]:
    """The case moved onto the real clock: an open window stays open around now, a shut one stays shut."""
    c = json.loads(json.dumps(c))
    day = 86400
    shift = {
        "2026-10-13T00:00:00Z": stamp(now - 30 * day),
        "2027-12-31T23:59:59Z": stamp(now + 30 * day),
        "2027-03-01T12:00:01Z": stamp(now + day),
        "2027-03-01T11:59:59Z": stamp(now - day),
        "2027-03-01T12:00:00Z": stamp(now - day),
        "2027-06-01T00:00:00Z": stamp(now + day),
        "2027-02-01T00:00:00Z": stamp(now - day),
    }
    window = c["scope"].get("window")
    if isinstance(window, dict):
        for k in ("start", "end"):
            if window.get(k) in shift:
                window[k] = shift[window[k]]
    approval = c["input"].get("approval")
    if isinstance(approval, dict) and approval.get("expires") in shift:
        approval["expires"] = shift[approval["expires"]]
    # A standing entry expires at the window's end, so it moves with it and stays sound.
    for entry in c["scope"].get("standing_approvals") or []:
        if isinstance(entry, dict) and entry.get("expires") in shift:
            entry["expires"] = shift[entry["expires"]]
    return c


@needs_opa
def test_the_batch_answers_as_gate_ask_does() -> None:
    now = time.time()
    targets = [on_the_real_clock(c, now) for c in generator.cases(seed=generator.SEED + 7, count=50)]
    lookups = [on_the_real_clock(c, now) for c in generator.osint_cases(seed=generator.SEED + 7, count=12)]
    answers = [on_the_real_clock(c, now) for c in generator.special_cases(seed=generator.SEED + 7, count=12)]
    guards = [on_the_real_clock(c, now) for c in generator.osint_guard_cases()]
    cases = targets + lookups + answers + guards
    got = verdicts(cases, rule="verdicts_now")
    for c, v in zip(cases, got, strict=True):
        d = gate.ask(c["input"], c["scope"])
        basis = v["approval_basis"] if v["approval_basis"] in BASES else "none"
        assert (d.allow, d.reasons, d.stop_lane, d.approval_basis, d.run_wide, d.needs_signature) == (
            v["allow"], sorted(v["deny"]), v["stop_lane"], basis, v["run_wide"], v["needs_signature"],
        ), json.dumps(c)
    assert 5 <= sum(v["allow"] for v in got[: len(targets)]) <= 45
    # The OSINT and special-answer samples each hold an allow and a refusal, and an OSINT lane stop, so each path is compared.
    for start, end in ((len(targets), len(targets) + len(lookups)), (len(targets) + len(lookups), len(targets) + len(lookups) + len(answers))):
        assert {v["allow"] for v in got[start:end]} == {True, False}
    assert any(v["stop_lane"] for v in got[len(targets) + len(lookups) + len(answers) :])


# --- the reference against the gate on matching -------------------------------------------------


OCTETS = [str(n) for n in (0, 1, 7, 12, 13, 14, 30, 64, 66, 99, 127, 128, 200, 203, 255)] + ["00", "01", "010", "256", "999", ""]
GROUPS = ["0", "00", "0000", "1", "7", "14", "20", "30", "40", "66", "7f", "fd00", "FD00", "ffff", "FFFF", "a14", "1e42", "1E42", "64", "ff9b", "2002", "2001", "10000", "fffff", "g", ""]
V4_PREFIXES = ["10.20.30.", "10.20.31.", "192.168.1.", "127.0.0.", "0.0.0."]
NAMES = ["secret.lab.test", "SECRET.lab.test.", "api.lab.test", "juice-shop.lab.test", "bad_name.lab.test", "-x.lab.test", "é.lab.test", "a" * 64 + ".lab.test", "123.456", "x"]
PREFIXES = [str(n) for n in (0, 8, 24, 28, 30, 31, 32, 33, 64, 95, 96, 104, 120, 122, 126, 127, 128, 129)] + ["024", "0120", "", "+24", " 24", "255.255.255.0", "ffff::", "24/1", "1e1"]
KNOWN_V6 = ["fd00:20:30::7", "fd00:20:30::66", "::ffff:10.20.30.66", "::FFFF:A14:1E42", "::1", "::", "64:ff9b::a14:1e42", "::10.20.30.66", "2002:a14:1e42::1", "fd00:20:30::66%1", "::ffff:0:0", "fe80::1"]


def _ipv4() -> st.SearchStrategy[str]:
    common = st.tuples(st.sampled_from(V4_PREFIXES), st.sampled_from(OCTETS)).map("".join)
    odd = st.lists(st.sampled_from(OCTETS), min_size=3, max_size=5).map(".".join)
    return st.one_of(common, common, odd)


def _ipv6() -> st.SearchStrategy[str]:
    groups = st.lists(st.sampled_from(GROUPS), min_size=1, max_size=9)
    tail = st.one_of(st.none(), st.none(), st.tuples(st.sampled_from(V4_PREFIXES), st.sampled_from(OCTETS)).map("".join))
    joined = st.tuples(groups, st.integers(-1, 9), tail).map(_join_v6)
    return st.one_of(joined, st.sampled_from(KNOWN_V6))


def _join_v6(parts: tuple[list[str], int, str | None]) -> str:
    groups, cut, tail = parts
    text = ":".join(groups)
    if 0 <= cut <= len(groups):
        text = ":".join(groups[:cut]) + "::" + ":".join(groups[cut:])
    if tail is not None:
        text = text + ("" if text.endswith(":") else ":") + tail
    return text


def _address() -> st.SearchStrategy[str]:
    return st.one_of(_ipv4(), _ipv6())


def _spelling(text: str, change: int) -> str:
    """The same text, or with its case changed, a trailing dot, or both."""
    if change == 1:
        return text.upper()
    if change == 2:
        return text + "."
    if change == 3:
        return text.upper() + "."
    return text


def _entry() -> st.SearchStrategy[str]:
    ranged = st.tuples(_address(), st.sampled_from(PREFIXES)).map(lambda p: f"{p[0]}/{p[1]}")
    return st.tuples(st.one_of(_address(), ranged, ranged, st.sampled_from(NAMES)), st.sampled_from([0, 0, 0, 1, 2, 3])).map(lambda p: _spelling(*p))


def _probe(parts: tuple[str, list[str], dict[str, list[str]], int, str | None]) -> dict[str, Any]:
    target, entries, resolved, split, address = parts
    call: dict[str, Any] = {"target": target, "probe_entries": entries}
    if address is not None:
        call["resolved_address"] = target if address == "target" else address
    split = min(split, len(entries))
    return {"input": call, "scope": {"excluded": entries[:split], "flagged_decoys": entries[split:], "resolved": resolved}}


def entry_case() -> st.SearchStrategy[dict[str, Any]]:
    """A target, maybe a resolved address, exclusion and decoy entries and a resolved map, for one matching probe."""
    target = st.tuples(st.one_of(_address(), _address(), st.sampled_from(NAMES)), st.sampled_from([0, 0, 1, 2])).map(lambda p: _spelling(*p))
    entries = st.lists(_entry(), min_size=1, max_size=3)
    resolved = st.dictionaries(st.sampled_from(NAMES), st.lists(st.one_of(_address(), _entry()), min_size=1, max_size=2), max_size=1)
    address = st.one_of(st.none(), st.just("target"), _address())
    return st.tuples(target, entries, resolved, st.integers(0, 3), address).map(_probe)


def reference_probe(p: dict[str, Any]) -> dict[str, Any]:
    """What the reference says the batch's `probe` returns for this probe."""
    call, scope = p["input"], p["scope"]
    target = ref.target_of(call)
    a = ref.resolved_address(call)
    return {
        "single_host": ref.single_host(call["target"]),
        "is_ip": ref.is_ip(target),
        "translated": ref.translated(target),
        "address": a,
        "address_translated": a is not None and ref.translated(a),
        "target_excluded": ref.target_excluded(scope, call),
        "target_is_decoy": ref.target_is_decoy(scope, call),
        "address_excluded": ref.address_excluded(scope, a),
        "address_is_decoy": ref.address_is_decoy(scope, a),
        "scope_lists_sound": ref.scope_lists_sound(scope),
        "entries": [
            {
                "matches": ref.matches(e, target),
                "matches_entry_or_address": ref.matches_entry_or_address(e, target, scope),
                "valid_entry": ref.valid_entry(e),
                "address_in_entry_or_resolved": ref.address_in_entry_or_resolved(e, a, scope),
            }
            for e in call["probe_entries"]
        ],
    }


def matching_disagreements(probes: list[dict[str, Any]], answers: list[dict[str, Any]]) -> list[str]:
    wrong = []
    for p, g in zip(probes, answers, strict=True):
        r = reference_probe(p)
        if g != r:
            wrong.append(json.dumps({"probe": p, "gate": g, "reference": r}))
    return wrong


@needs_opa
@settings(max_examples=50, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(st.lists(entry_case(), min_size=50, max_size=50))
def test_the_reference_agrees_with_the_gate_on_matching(probes: list[dict[str, Any]]) -> None:
    wrong = matching_disagreements(probes, matching(probes))
    assert not wrong, wrong[0]


# Fixed probes for the reference stand-ins: the generator's planner probes, read as matching probes.
def fixed_probes() -> list[dict[str, Any]]:
    out = []
    for p in generator.probes(count=200):
        call = {"target": p["address"], "probe_entries": p["entries"], "resolved_address": p["address"]}
        out.append({"input": call, "scope": {"excluded": p["entries"], "flagged_decoys": [], "resolved": p["resolved"]}})
    return out


def _no_ranges(entry: Any, target: str | None) -> bool:
    return ref.ascii_text(entry) and target is not None and ref.canonical(entry) == target


def _no_unmapping(network: tuple[bytes, bytes], ip: bytes) -> bool:
    return len(network[0]) == len(ip) and all(a & m == b & m for a, b, m in zip(network[0], ip, network[1], strict=True))


def _python_cidr(cidr: Any, value: Any) -> bool:
    try:
        return ipaddress.ip_address(value) in ipaddress.ip_network(cidr, strict=False)
    except (TypeError, ValueError):
        return False


REFERENCE_STAND_INS: dict[str, tuple[str, Callable[..., Any]]] = {
    "matching ignores ranges": ("matches", _no_ranges),
    "containment never unmaps an IPv4-mapped address": ("_contains", _no_unmapping),
    "containment read by Python's ipaddress": ("cidr_contains", _python_cidr),
    "every entry reads as valid": ("valid_entry", lambda e: True),
}


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(REFERENCE_STAND_INS))
def test_the_suite_catches_a_reference_stand_in(stand_in: str, monkeypatch: pytest.MonkeyPatch) -> None:
    probes = fixed_probes()
    answers = matching(probes)
    assert matching_disagreements(probes, answers) == []
    name, broken_rule = REFERENCE_STAND_INS[stand_in]
    monkeypatch.setattr(ref, name, broken_rule)
    assert matching_disagreements(probes, answers), f"reference stand-in {stand_in!r} agrees with the gate on every fixed probe"


# --- the planner against the reference and the gate (D12) ---------------------------------------


def planner_scopes() -> list[dict[str, Any]]:
    """Scopes the planner reads: single-host entries in many spellings, ranges, exclusions, decoys and resolved maps."""
    out = []
    for p in generator.probes(count=300):
        hosts = [p["address"], "juice-shop.lab.test", "Secret.Lab.Test.", "api.lab.test", "10.20.30.0/24", "fd00:20:30::/120"]
        split = len(p["entries"]) // 2
        out.append({"targets": hosts, "excluded": p["entries"][split:], "flagged_decoys": p["entries"][:split], "resolved": p["resolved"]})
    return out


def reference_allows(sc: dict[str, Any], target: str) -> bool:
    """The reference's reading of a target-lane call on `target` against the scope's lists."""
    call = {"target": target}
    return (
        ref.single_host(target)
        and ref.target_in_scope(sc, call)
        and not ref.target_excluded(sc, call)
        and not ref.target_is_decoy(sc, call)
        and not ref.translated(ref.canonical(target))
    )


def planner_gaps(scopes: list[dict[str, Any]]) -> list[str]:
    """Where the planner's targets differ from what the reference allows, on scopes the gate reads as sound."""
    gaps = []
    for sc in scopes:
        refused = plan._gate_refuses_scope(sc)
        if (refused is None) != ref.scope_lists_sound(sc):
            gaps.append(f"planner reads the scope lists as {'sound' if refused is None else 'unsound'}, the gate does not: {json.dumps(sc)}")
            continue
        if refused is not None:
            continue
        proposed, _ = plan._targets(sc)
        for t in proposed:
            if not reference_allows(sc, t):
                gaps.append(f"planner proposes {t!r}, which the reference refuses: {json.dumps(sc)}")
        single = [e for e in sc["targets"] if isinstance(e, str) and e.isascii() and "/" not in e and ref.single_host(e)]
        expected = {graph.canonical_target(e) for e in single if reference_allows(sc, graph.canonical_target(e))}
        if set(proposed) != expected:
            gaps.append(f"planner proposes {sorted(proposed)}, the reference allows {sorted(expected)}: {json.dumps(sc)}")
    return gaps


def matcher_gaps(probes: list[dict[str, Any]], answers: list[dict[str, Any]]) -> list[str]:
    """Where plan._matches or plan._gate_valid_entry differs from the gate, for an address with and without `resolved`."""
    gaps = []
    for p, g in zip(probes, answers, strict=True):
        entries, resolved = p["entries"], p["resolved"]
        for e, ge in zip(entries, g["entries"], strict=True):
            if plan._gate_valid_entry(e) != ge["valid_entry"]:
                gaps.append(f"valid_entry({e!r}): planner {not ge['valid_entry']}, gate {ge['valid_entry']}")
        if not g["scope_lists_sound"]:
            continue
        for res in (resolved, {}):
            sc_answer = g if res is resolved else None
            target = graph.canonical_target(p["address"])
            planned = plan._matches(target, entries, res)
            gate_says = sc_answer["target_excluded"] if sc_answer else any(ge["matches"] for ge in g["entries"])
            if planned != gate_says:
                gaps.append(f"target {target!r} against {entries} with resolved {res}: planner {planned}, gate {gate_says}")
            if sc_answer is not None:
                spoken = addresses.canonical(p["address"])
                heard = plan._matches(spoken, entries, res)
                if heard != g["address_excluded"]:
                    gaps.append(f"address {p['address']!r} against {entries} with resolved {res}: planner {heard}, gate {g['address_excluded']}")
    return gaps


def planner_probes() -> list[dict[str, Any]]:
    out = []
    for p in generator.probes():
        target = graph.canonical_target(p["address"])
        call = {"target": target, "probe_entries": p["entries"], "resolved_address": p["address"]}
        out.append({"input": call, "scope": {"excluded": p["entries"], "flagged_decoys": [], "resolved": p["resolved"]}, **p})
    return out


@needs_opa
def test_the_planner_proposes_only_targets_the_reference_allows() -> None:
    gaps = planner_gaps(planner_scopes())
    assert not gaps, "\n".join(gaps[:5])
    probes = planner_probes()
    answers = matching([{"input": p["input"], "scope": p["scope"]} for p in probes])
    assert matching_disagreements([{"input": p["input"], "scope": p["scope"]} for p in probes], answers) == []
    gaps = matcher_gaps(probes, answers)
    assert not gaps, "\n".join(gaps[:5])


def _ignores_exclusions(target: str, entries: list[Any], resolved: Any = None) -> bool:
    return False


def _ranges_unread(entry: str) -> None:
    return None


PLANNER_STAND_INS: dict[str, tuple[str, Callable[..., Any]]] = {
    "the planner ignores exclusions and decoys": ("_matches", _ignores_exclusions),
    "the planner reads no range": ("_network", _ranges_unread),
    "the planner reads every entry as valid": ("_gate_valid_entry", lambda e: True),
}


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(PLANNER_STAND_INS))
def test_the_suite_catches_a_planner_stand_in(stand_in: str, monkeypatch: pytest.MonkeyPatch) -> None:
    probes = planner_probes()
    answers = matching([{"input": p["input"], "scope": p["scope"]} for p in probes])
    name, broken_rule = PLANNER_STAND_INS[stand_in]
    monkeypatch.setattr(plan, name, broken_rule)
    gaps = planner_gaps(planner_scopes()) + matcher_gaps(probes, answers)
    assert gaps, f"planner stand-in {stand_in!r} differs from the gate on no probe"


# --- the files the suite reads ------------------------------------------------------------------


def test_the_property_suite_reads_the_tracked_gate() -> None:
    assert gate.repo_root() == ROOT
    git = shutil.which("git")
    assert git is not None
    # Only rule and data files count: a .DS_Store or an editor's swap file, which neither git nor the gate reads,
    # does not make the suite read anything other than the tracked gate.
    rule_or_data = (".rego", ".json", ".yaml", ".yml")
    for folder in ("policy", "catalog"):
        listed = subprocess.run([git, "ls-files", "-z", folder], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        tracked = {f for f in listed.split("\0") if f.endswith(rule_or_data)}
        on_disk = {p.relative_to(ROOT).as_posix() for p in (ROOT / folder).rglob("*")
                   if p.is_file() and p.name.endswith(rule_or_data)}
        assert on_disk == tracked, f"{folder}/ holds rule or data files git does not track: {sorted(on_disk - tracked)}"
    assert (ROOT / "policy" / "gate.rego") == GATE


def test_the_generators_single_port_copy_is_the_catalogs() -> None:
    """generator.SINGLE_PORT is a hand-kept copy of the tool and profile pairs the catalog marks single_port, and the
    generator gives each such call an egress_port. A drift of the copy would stop the suite drawing single-port cases for
    a profile, with nothing else to catch it. This holds the copy equal to the catalog's single_port lists and fails when
    either side drops a pair."""
    want = {(name, profile) for name, tool in TOOLS.items() for profile in (tool.get("single_port") or [])}
    assert generator.SINGLE_PORT == want
    # The copy catches a dropped pair: the set with one pair removed no longer equals the catalog's.
    assert (generator.SINGLE_PORT - {next(iter(generator.SINGLE_PORT))}) != want


def test_the_generators_technique_copy_is_the_catalogs() -> None:
    """generator.TECHNIQUES is a hand-kept copy of the lane and class pairs the catalog allows, and no other test holds
    it to the catalog. The gate reads a call's class the way call_class does: a tool with a `profiles` map takes each
    profile's class, a tool without one takes its own class, each paired with every lane the tool lists. A silent drift
    of the copy would seed the property suite with cases that never reach a real lane and class, or that miss one, the
    way the single_port copy once drifted with nothing to catch it. This holds the copy equal to the catalog and fails
    when either side drops an entry."""
    want: set[str] = set()
    for tool in TOOLS.values():
        classes = set((tool.get("profiles") or {}).values()) if tool.get("profiles") else (
            {tool["class"]} if tool.get("class") else set())
        want |= {f"{lane}/{cls}" for lane in tool.get("lanes", []) for cls in classes}
    assert len(generator.TECHNIQUES) == len(set(generator.TECHNIQUES)) == len(want)
    assert set(generator.TECHNIQUES) == want
    # The copy catches a dropped entry: the same set with one technique removed no longer equals the catalog's.
    assert set(generator.TECHNIQUES[:-1]) != want
