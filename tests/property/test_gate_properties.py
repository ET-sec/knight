"""The gate's properties over seeded target-lane cases, checked against a test-only reference.

Each case is a call, a scope and a clock reading from generator.py. The cases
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

import ipaddress
import json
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
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from knight import addresses, gate, graph, plan

from . import gate_reference as ref
from . import generator

needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "policy" / "gate.rego"
BATCH = Path(__file__).resolve().with_name("gate_batch.rego")
BATCH_SIZE = 500
BASES = {"signed", "standing", "autonomous"}
TOOLS = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]


# --- running the gate --------------------------------------------------------------------


def evaluate(query: str, payload: dict[str, Any], gate_file: Path = GATE) -> Any:
    """One `opa eval` of the batch wrapper over the given gate file."""
    opa = shutil.which("opa")
    assert opa is not None
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "input.json"
        data.write_text(json.dumps(payload), encoding="utf-8")
        proc = subprocess.run(
            [opa, "eval", "--format", "json", "-d", str(gate_file), "-d", str(ROOT / "catalog"), "-d", str(BATCH), "-i", str(data), query],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]


def verdicts(cases: list[dict[str, Any]], gate_file: Path = GATE, rule: str = "verdicts") -> list[dict[str, Any]]:
    """The gate's verdict on each case, in order: batches of BATCH_SIZE, one `opa eval` each, four at a time."""
    batches = [cases[i : i + BATCH_SIZE] for i in range(0, len(cases), BATCH_SIZE)]

    def run(batch: list[dict[str, Any]]) -> list[dict[str, Any]]:
        got = evaluate(f"data.knight.gate_batch.{rule}", {"cases": batch}, gate_file)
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

PROPERTIES: dict[str, Property] = {
    "allow_means_no_reason": lambda c, v: not v["allow"] or v["deny"] == [],
    "no_reason_means_allow": lambda c, v: v["allow"] or v["deny"] != [],
    "signature_means_no_allow": lambda c, v: not (v["needs_signature"] and v["allow"]),
    "lane_stop_means_no_allow": lambda c, v: not (v["stop_lane"] and v["allow"]),
    "run_wide_means_no_allow": lambda c, v: not (v["run_wide"] and v["allow"]),
    "allow_means_in_scope": lambda c, v: not v["allow"] or ref.in_scope(c["scope"], c["input"]),
    "allow_means_not_excluded": lambda c, v: not v["allow"] or not ref.excluded(c["scope"], c["input"]),
    "allow_means_not_decoy": lambda c, v: not v["allow"] or not ref.decoy(c["scope"], c["input"]),
    "allow_means_in_window": lambda c, v: not v["allow"] or ref.in_window(c["scope"], c["now_ns"]),
    "allow_means_not_halted": lambda c, v: not v["allow"] or not ref.halted(c["scope"]),
    "exploit_allow_has_basis": lambda c, v: not (v["allow"] and call_class(c["input"]) == "exploit") or v["approval_basis"] in BASES,
    "rules_match_the_reference": lambda c, v: v["rules"] == ref.rules(c["scope"], c["input"], c["now_ns"]),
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
    if not _SEEDED:
        _SEEDED.extend(generator.cases())
    return _SEEDED


@needs_opa
def test_the_gate_keeps_every_property_over_5000_seeded_cases() -> None:
    start = time.monotonic()
    cases = seeded()
    got = verdicts(cases)
    elapsed = time.monotonic() - start
    assert len(cases) >= 5000
    assert len(got) == len(cases)
    assert elapsed < 60, f"{len(cases)} cases took {elapsed:.1f} s"
    found = broken(cases, got)
    assert not found, describe(cases, got, found)
    # The cases reach what the properties are about, so a stand-in has something to break.
    allowed = [c for c, v in zip(cases, got, strict=True) if v["allow"]]
    assert len(allowed) >= 1000
    assert sum(call_class(c["input"]) == "exploit" for c in allowed) >= 100
    assert sum(v["needs_signature"] for v in got) >= 50
    assert sum(v["stop_lane"] for v in got) >= 50
    assert sum(v["run_wide"] for v in got) >= 100
    assert sum(ref.excluded(c["scope"], c["input"]) for c in cases) >= 200


# --- the stand-ins for the gate ---------------------------------------------------------------


def drop_lines(first: int, expected: list[str]) -> Callable[[list[str]], list[str]]:
    """Remove the lines starting at `first` (1-based), after checking each one's text."""

    def patch(lines: list[str]) -> list[str]:
        here = lines[first - 1 : first - 1 + len(expected)]
        assert here == expected, f"gate.rego:{first} reads {here}, not {expected}"
        return lines[: first - 1] + lines[first - 1 + len(expected) :]

    return patch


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
STAND_INS: dict[str, tuple[Callable[[list[str]], list[str]], tuple[str, ...]]] = {
    "allow while halted": (drop_lines(40, ["\tnot halted"]), ("allow_means_no_reason", "allow_means_not_halted")),
    "allow outside the window": (drop_lines(51, ["\tin_window"]), ("run_wide_means_no_allow", "allow_means_in_window")),
    "no reason for a call outside the window": (
        drop_lines(1002, ['deny contains "call is outside the engagement window" if not in_window']),
        ("no_reason_means_allow",),
    ),
    "a signature asked for on an allowed call": (
        drop_between(["needs_signature if {"], ["\tnot allow"], ["", "\t# A signed approval names the scope's operator, so a scope with none can never be signed for."]),
        ("signature_means_no_allow",),
    ),
    "allow out of scope": (drop_lines(45, ["\ttarget_in_scope"]), ("allow_means_in_scope",)),
    "allow on an excluded target": (drop_lines(46, ["\tnot target_excluded"]), ("allow_means_not_excluded",)),
    "allow on a decoy": (drop_lines(47, ["\tnot target_is_decoy"]), ("lane_stop_means_no_allow", "allow_means_not_decoy")),
    "no resolved branch in matching": (
        drop_lines(
            408,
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
            ["\tself_owned_address_ok(a)", "}"],
        ),
        ("allow_means_not_excluded", "allow_means_not_decoy"),
    ),
    "exploit work with no approval": (
        drop_between(["class_ok if {", '\tcall_class == "exploit"'], ["\tapproved"], ["}"]),
        ("exploit_allow_has_basis",),
    ),
}


def patched_gate(tmp: Path, patch: Callable[[list[str]], list[str]]) -> Path:
    lines = GATE.read_text(encoding="utf-8").split("\n")
    out = tmp / "gate.rego"
    out.write_text("\n".join(patch(lines)), encoding="utf-8")
    return out


# Each stand-in runs over the first cases only, which reach every property, so the suite stays under a minute.
STAND_IN_CASES = 1000


@needs_opa
@pytest.mark.parametrize("stand_in", sorted(STAND_INS))
def test_the_suite_catches_a_gate_stand_in(stand_in: str, tmp_path: Path) -> None:
    patch, breaks = STAND_INS[stand_in]
    cases = seeded()[:STAND_IN_CASES]
    got = verdicts(cases, patched_gate(tmp_path, patch))
    found = broken(cases, got)
    missed = [p for p in breaks if p not in found]
    assert not missed, f"stand-in {stand_in!r} breaks {missed} on no seeded case; the suite reports only {sorted(found)}"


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
    return c


@needs_opa
def test_the_batch_answers_as_gate_ask_does() -> None:
    now = time.time()
    cases = [on_the_real_clock(c, now) for c in generator.cases(seed=generator.SEED + 7, count=50)]
    got = verdicts(cases, rule="verdicts_now")
    for c, v in zip(cases, got, strict=True):
        d = gate.ask(c["input"], c["scope"])
        basis = v["approval_basis"] if v["approval_basis"] in BASES else "none"
        assert (d.allow, d.reasons, d.stop_lane, d.approval_basis, d.run_wide, d.needs_signature) == (
            v["allow"], sorted(v["deny"]), v["stop_lane"], basis, v["run_wide"], v["needs_signature"],
        ), json.dumps(c)
    assert 5 <= sum(v["allow"] for v in got) <= 45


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
@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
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
    for folder in ("policy", "catalog"):
        listed = subprocess.run([git, "ls-files", "-z", folder], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        tracked = {f for f in listed.split("\0") if f}
        on_disk = {p.relative_to(ROOT).as_posix() for p in (ROOT / folder).rglob("*") if p.is_file()}
        assert on_disk == tracked, f"{folder}/ holds files git does not track: {sorted(on_disk - tracked)}"
    assert (ROOT / "policy" / "gate.rego") == GATE
