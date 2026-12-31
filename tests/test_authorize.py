"""The owner's proof of authorization (src/knight/authorize.py, decision 0014).

DNS answers come from a fake hierarchy with real DNSSEC signatures
(fakedns.py); web pages and registry lookups from fixed answers. Nothing
here touches the network, and nothing here reads the real clock: every
clock a test reaches (the prover's, the run credential's, the gate's and
the security.txt check's) follows the World's, so no test expires.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import dataclasses
import functools
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NoReturn

import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
import pytest
import yaml
from opabin import needs_opa

import conftest
import fakebackend
import fakedns as f
import pairfix
import sealed
# tests/test_decision.py reads World, R1 and R2 from here too.
from fakedns import R1, R2, World
from knight import addresses, audit, authorize, cli, credential, daemons, decision, dispatch, doh, gate, run, schema, scope, verifier

LABEL = "engagementlabel0123"
needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")


# Every lane/class pair the catalog has: a letter mode scope lists the pairs the client's rules of engagement allow.
TECHNIQUES = [
    "ai/exploit", "ai/scan", "capture/analyze", "capture/capture", "cicd/analyze", "cicd/recon", "cloud-audit/analyze", "cloud-audit/scan", "cluster-audit/scan", "emulate/analyze",
    "emulate/exploit", "identity/analyze", "identity/exploit", "infra/exploit", "infra/scan", "mcp/exploit", "mcp/scan", "osint/recon",
    "re/analyze", "scout/exploit", "scout/recon", "scout/scan", "web/exploit", "web/recon", "web/scan", "web/verify",
]


def letter(targets=("app.example.test",), **auth) -> dict:
    return {
        "engagement": "eng-1",
        "operator": "op",
        "halted": False,
        "window": {"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00Z"},
        "authorization": {"mode": "letter", "letter_sha256": "a" * 64, "token": LABEL, **auth},
        "targets": list(targets),
        "excluded": [],
        "flagged_decoys": [],
        "techniques": list(TECHNIQUES),
    }


def value(sc: dict, expires: str = "2026-10-20T00:00:00Z") -> str:
    return authorize.record_value(sc, expires)


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class GateClock:
    """The gate's `opa eval`, asked at the test's time.

    The gate takes the time from OPA's own clock (time.now_ns in
    policy/gate.rego), never from its caller, so these tests mock it the way
    policy/*_test.rego does: the query runs `with time.now_ns as` the test's
    clock. Everything else about the call is the real gate's.
    """

    def __init__(self, now: Callable[[], datetime]) -> None:
        self.now = now

    def __getattr__(self, name: str):
        return getattr(subprocess, name)

    def run(self, cmd, **kwargs):
        # A gate that asks some other way would leave its clock real; stop here instead.
        assert cmd[1] == "eval" and cmd[-1] == gate.QUERY, cmd
        ns = (self.now() - EPOCH) // timedelta(microseconds=1) * 1000
        return subprocess.run([*cmd[:-1], f"{gate.QUERY} with time.now_ns as {ns}"], check=kwargs.pop("check", False), **kwargs)


def on_the_clock(monkeypatch, now: Callable[[], datetime]) -> None:
    """The gate and the run credential read `now`, as the prover a World makes already does."""
    monkeypatch.setattr(gate, "subprocess", GateClock(now))
    monkeypatch.setattr(credential, "_now", now)



def rec(domain: str) -> str:
    return authorize.record_name(LABEL, domain)


def reverse_of(address: str) -> str:
    """An IPv4 address's own reverse DNS name, its octets reversed under in-addr.arpa."""
    return ".".join(reversed(address.split("."))) + ".in-addr.arpa"


# A public range wider than one reverse zone: benchmark space, which no registry assigns to anyone.
WIDE = "198.18.0.0/23"


def proofs_for(world: World, sc: dict, target: str = "app.example.test", path: Path | None = None) -> dict:
    return world.prover(path).attach(sc, target)["authorization"]["domain_proofs"]


# --- summary, token and record ----------------------------------------------------


# The client's choices the rules of engagement record (decision 0030, OQ5): each joins the owner's record when present.
ROE_CHOICES = (
    {"autonomy": {"level": "autonomous"}},
    {"standing_approvals": [{"lane": "infra", "tool": "metasploit", "profile": "check", "target": "app.example.test", "exec_sha256": "e" * 64, "expires": "2026-10-19T00:00:00Z"}]},
    {"capture": ["10.20.0.0/24"]},
    {"techniques": ["scout/recon"]},
)


def test_the_client_choices_in_the_roe_change_the_summary():
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    base = authorize.summary_sha256(sc)
    for change in ROE_CHOICES:
        assert authorize.summary({**sc, **change}) == {**authorize.summary(sc), **change}
        assert authorize.summary_sha256({**sc, **change}) != base
    # Each value counts, so a client's later change of mind needs a new owner's record.
    assert authorize.summary_sha256({**sc, "techniques": ["scout/recon", "web/scan"]}) != authorize.summary_sha256({**sc, "techniques": ["scout/recon"]})
    assert authorize.summary_sha256({**sc, "autonomy": {"level": "standing"}}) != authorize.summary_sha256({**sc, "autonomy": {"level": "autonomous"}})
    # The recheck interval the client signed joins from the authorization block, beside the token and mode.
    timed = {**sc, "authorization": {**sc["authorization"], "recheck_minutes": 3}}
    assert authorize.summary(timed) == {**authorize.summary(sc), "recheck_minutes": 3}
    assert authorize.summary_sha256(timed) != base
    assert authorize.summary_sha256({**sc, "authorization": {**sc["authorization"], "recheck_minutes": 4}}) != authorize.summary_sha256(timed)
    # Limits stay out: they slow Knight down and grant nothing.
    assert authorize.summary_sha256({**sc, "limits": {"requests_per_second_per_target": 5}}) == base
    # Decoys and the addresses recorded for excluded names are part of what the owner agrees to.
    for change in ({"targets": ["other.example.test"]}, {"excluded": ["x.example.test"]}, {"window": {"start": "a", "end": "b"}}, {"engagement": "eng-2"}, {"flagged_decoys": ["d.example.test"]}, {"resolved": {"x.example.test": ["10.0.0.9"]}}):
        assert authorize.summary_sha256({**sc, **change}) != base
    for key, new in (("token", "zzzzzzzzzzzzzzzz"), ("mode", "internal"), ("letter_sha256", "b" * 64)):
        assert authorize.summary_sha256({**sc, "authorization": {**sc["authorization"], key: new}}) != base
    # The harness's own results never change it.
    assert authorize.summary_sha256({**sc, "authorization": {**sc["authorization"], "domain_proofs": {"x": 1}, "signature_verified": True}}) == base


# What the capture blocks say of whose traffic is kept, how much of it and where.
# One targets entry holds the whole segment, as signing asks.
CAPTURED = {"targets": ["app.example.test", "10.20.0.0/24"], "capture": ["10.20.0.0/24"],
            "capture_sensors": [{"name": "sensor-a", "host": "10.20.0.2", "daemon_id": "sensor-1", "interface": "eth1", "segments": ["10.20.0.0/24"]}],
            "capture_consent": [{"segment": "10.20.0.0/24", "owner_consent_ref": "letter 7", "keep": "first_128_bytes"}]}


@pytest.mark.parametrize("block, change", [
    ("capture_consent", {"keep": "full"}), ("capture_consent", {"owner_consent_ref": "another"}), ("capture_consent", None),
    ("capture_sensors", {"host": "10.20.0.9"}), ("capture_sensors", {"interface": "eth9"}), ("capture_sensors", {"daemon_id": "sensor-2"}), ("capture_sensors", None),
])
def test_a_change_to_a_capture_sensor_or_consent_moves_the_owners_record(block, change):
    # Failed before: the record covered the capture list alone, so a tester could go from 128 bytes of each packet to
    # whole packets, or to another machine, while the owner's old record still proved the scope.
    sc = letter() | CAPTURED
    changed = sc | {block: [{**CAPTURED[block][0], **change}] if change else []}
    assert authorize.summary(sc)[block] == CAPTURED[block]
    assert authorize.summary_sha256(changed) != authorize.summary_sha256(sc)


def test_a_scope_with_neither_capture_block_keeps_its_summary_hash():
    sc = letter() | {"capture": ["10.20.0.0/24"]}
    assert not {"capture_sensors", "capture_consent"} & set(authorize.summary(sc))
    without = {k: v for k, v in letter().items() if k != "techniques"}
    assert authorize.summary_sha256(without) == "507ef3f5b6509bed500ec3dca65f390622a73e1c7a64206034efca534be94df5"


def test_a_scope_without_the_roe_fields_keeps_its_summary_hash():
    # Every absence reads narrow at the gate, so a scope that sets none of the five fields keeps the record its owner published.
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    assert not {"autonomy", "standing_approvals", "capture", "techniques", "recheck_minutes"} & set(authorize.summary(sc))
    assert authorize.summary_sha256(sc) == "507ef3f5b6509bed500ec3dca65f390622a73e1c7a64206034efca534be94df5"
    assert authorize.summary_sha256({**sc, "address_families": [4, 6]}) == "41e111828777137c7070c2b511270bcf2b39c73976f32c698bb62cb50a17e9af"


# The campaign loop's goal and budgets join the owner's record when the scope has a campaign block (the campaign loop's
# decision record, point 3): the block as written, and under `loop_limits` each of the five limits.loop_* keys the
# scope sets. Nothing else in limits joins, and a scope with no block keeps the record its owner already published.
CAMPAIGN_BLOCK = {"goal": {"kind": "verified_finding", "severity_at_least": "medium"}, "verify": True}
LOOP_BUDGETS = {"loop_turns_max": 20, "loop_calls_max": 400, "loop_tool_seconds_max": 7200, "loop_requests_max": 100000}


def test_a_scope_with_no_campaign_block_keeps_its_published_summary_hash():
    # The first value is the one test_a_scope_without_the_roe_fields_keeps_its_summary_hash pins, computed before the
    # campaign block existed. Loop limits with no block are budgets nothing spends, and stay out as every limit does.
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    assert authorize.summary_sha256(sc) == "507ef3f5b6509bed500ec3dca65f390622a73e1c7a64206034efca534be94df5"
    assert not {"campaign", "loop_limits"} & set(authorize.summary(sc))
    idle = {**sc, "limits": {**LOOP_BUDGETS, "loop_no_progress_turns": 5}}
    assert authorize.summary(idle) == authorize.summary(sc)
    assert authorize.summary_sha256(idle) == "507ef3f5b6509bed500ec3dca65f390622a73e1c7a64206034efca534be94df5"


def test_adding_a_campaign_block_changes_the_summary_hash():
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    base = authorize.summary_sha256(sc)
    looped = {**sc, "campaign": CAMPAIGN_BLOCK, "limits": LOOP_BUDGETS}
    assert authorize.summary(looped) == {**authorize.summary(sc), "campaign": CAMPAIGN_BLOCK, "loop_limits": LOOP_BUDGETS}
    assert authorize.summary_sha256(looped) != base
    # Pinned, so a later change to how the block or the limits join is a change every published record would feel.
    assert authorize.summary_sha256(looped) == "70344deb20cd192a7318235ab5d82f436c0c0b0b0daa2153d8e4d9ea21a1ea96"
    # Each part of the goal counts, and so does the verify switch.
    seen = {authorize.summary_sha256(looped)}
    for block in ({"goal": {"kind": "verified_finding", "severity_at_least": "high"}, "verify": True},
                  {"goal": {"kind": "rules_exhausted"}, "verify": True}, {"goal": {"kind": "rules_exhausted"}, "verify": False}):
        changed = {**looped, "campaign": block}
        assert authorize.summary(changed)["campaign"] == block
        seen.add(authorize.summary_sha256(changed))
    assert len(seen) == 4 and base not in seen


def test_the_menu_changes_the_owners_summary_hash():
    """The steer menu is part of the campaign block, which joins the owner's record whole, so adding a menu and
    changing one objective in it each need the record published again; a block without a menu keeps its hash."""
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    looped = {**sc, "campaign": CAMPAIGN_BLOCK, "limits": LOOP_BUDGETS}
    assert authorize.summary_sha256(looped) == "70344deb20cd192a7318235ab5d82f436c0c0b0b0daa2153d8e4d9ea21a1ea96"
    menu = {"endpoint": "assistant", "objectives": ["reveal-config", "list-tools"], "strategies": ["red_teaming"], "tries": 1}
    steered = {**looped, "campaign": {**CAMPAIGN_BLOCK, "steer": [menu]}}
    assert authorize.summary(steered) == {**authorize.summary(looped), "campaign": {**CAMPAIGN_BLOCK, "steer": [menu]}}
    moved = {**looped, "campaign": {**CAMPAIGN_BLOCK, "steer": [{**menu, "objectives": ["reveal-config", "other"]}]}}
    hashes = {authorize.summary_sha256(x) for x in (looped, steered, moved)}
    assert len(hashes) == 3
    # Each other part of the menu counts too, the reader switch and the notebook switch written out included.
    for change in ({"tries": 2}, {"strategies": ["red_teaming", "crescendo"]}, {"endpoint": "helper"}, {"reader": True}, {"reader": False},
                   {"notebook": True}, {"notebook": False}):
        hashes.add(authorize.summary_sha256({**looped, "campaign": {**CAMPAIGN_BLOCK, "steer": [{**menu, **change}]}}))
    assert len(hashes) == 10


def test_a_menu_without_the_notebook_key_keeps_the_owners_hash_it_had_under_u5():
    """The owner's summary hash, which the record value and the callback statements carry, of each
    of these menus without the notebook key, read from an earlier run of this loop. The hash covers the
    campaign block as written and never the signing summary's text, so this passed before the fix too: it pins it."""
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    looped = {**sc, "campaign": CAMPAIGN_BLOCK, "limits": LOOP_BUDGETS}
    menu = {"endpoint": "assistant", "objectives": ["reveal-config", "list-tools"], "strategies": ["red_teaming"], "tries": 1}
    menus = {"plain": [menu], "reader_on": [{**menu, "reader": True}], "reader_off": [{**menu, "reader": False}],
             "two": [menu, {**menu, "endpoint": "helper", "tries": 2, "reader": False}]}
    owner = {name: authorize.summary_sha256({**looped, "campaign": {**CAMPAIGN_BLOCK, "steer": steer}}) for name, steer in menus.items()}
    assert owner == {
        "plain": "8603e6421938a968bd3efa4bdbd5d709e16634164084b0505a866e48ce1b283d",
        "reader_on": "ee4c6796220a570da23dc139e9e40d773d191a2f6c34db3ae03f47df3f2aad06",
        "reader_off": "74936c4691b070f9ae4c3f0a8f6c2ae71db5a86afb939996c17db3ed01f3f8d0",
        "two": "dd9c2fff15cd8376b7d626e4e4423ecf3e00b5eaf1944a499ec68ef6073debac",
    }
    plain = {**looped, "campaign": {**CAMPAIGN_BLOCK, "steer": [menu]}}
    assert value(plain) == f"v=knight1; scope={owner['plain']}; expires=2026-10-20T00:00:00Z"


@pytest.mark.parametrize("budget", [*LOOP_BUDGETS, "loop_no_progress_turns"])
def test_changing_one_loop_budget_changes_the_summary_hash(budget):
    limits = {**LOOP_BUDGETS, "loop_no_progress_turns": 4}
    looped = {**letter(), "campaign": CAMPAIGN_BLOCK, "limits": limits}
    raised = {**looped, "limits": {**limits, budget: limits[budget] + 1}}
    assert authorize.summary(raised)["loop_limits"] == {**limits, budget: limits[budget] + 1}
    assert authorize.summary(looped)["loop_limits"] == limits
    assert authorize.summary_sha256(raised) != authorize.summary_sha256(looped)
    # A budget left out is not the same record as one written, and the no-progress count joins only when the scope sets it.
    dropped = {**looped, "limits": {name: value for name, value in limits.items() if name != budget}}
    assert budget not in authorize.summary(dropped)["loop_limits"]
    assert authorize.summary_sha256(dropped) != authorize.summary_sha256(looped)


def test_changing_the_request_rate_alone_does_not():
    looped = {**letter(), "campaign": CAMPAIGN_BLOCK, "limits": {**LOOP_BUDGETS, "requests_per_second_per_target": 5}}
    base = authorize.summary_sha256(looped)
    assert authorize.summary(looped)["loop_limits"] == LOOP_BUDGETS
    assert "limits" not in authorize.summary(looped)
    for limits in ({"requests_per_second_per_target": 50}, {}, {"model_calls_max": 3, "wall_clock_max": "2h", "steps_per_job_max": 9}):
        assert authorize.summary_sha256({**looped, "limits": {**LOOP_BUDGETS, **limits}}) == base
    assert authorize.summary_sha256({**looped, "limits": {**LOOP_BUDGETS, "loop_turns_max": 21}}) != base


@pytest.mark.parametrize("limits", [None, [], "none", 7])
def test_the_summary_of_an_unverified_scope_whose_limits_are_no_mapping_holds_no_loop_limit(limits):
    # knight authorize record reads a scope it has not verified, so the summary takes any value without raising. Such
    # a scope is refused when it is signed and when it is verified (scope.campaign_problem).
    sc = {**letter(), "campaign": CAMPAIGN_BLOCK, "limits": limits}
    assert authorize.summary(sc) == {**authorize.summary(letter()), "campaign": CAMPAIGN_BLOCK, "loop_limits": {}}
    bare = {**letter(), "campaign": None}
    assert authorize.summary(bare) == {**authorize.summary(letter()), "campaign": None, "loop_limits": {}}


def test_the_loop_limits_the_owners_record_covers_are_the_five_scope_py_names():
    from knight import scope as scope_file

    every = {name: 2 for name in (*scope_file.LOOP_BUDGETS, scope_file.LOOP_NO_PROGRESS)}
    sc = {**letter(), "campaign": CAMPAIGN_BLOCK, "limits": {**every, "concurrent_lanes": 2, "loop_other": 1}}
    assert authorize.summary(sc)["loop_limits"] == every and len(every) == 5


def test_scope_md_says_the_owners_record_covers_the_campaign_block_and_the_loop_limits():
    page = (Path(__file__).resolve().parents[1] / "docs" / "scope.md").read_text(encoding="utf-8")
    [proof] = [line for line in page.splitlines() if line.startswith("- **A Domain Name System (DNS) record**")]
    from knight import scope as scope_file

    five = (*scope_file.LOOP_BUDGETS, scope_file.LOOP_NO_PROGRESS)
    listed = ", ".join(f"`{name}`" for name in five[1:-1])
    for phrase in ("the `campaign` block and, as `loop_limits`, each of the five loop limits the scope sets",
                   f"(`limits.{five[0]}`, {listed} and `{five[-1]}`) when the scope has a `campaign` block",
                   "needs its owner's record published again", "any other key of `limits` does not",
                   "neither do loop limits in a scope with no `campaign` block",
                   "`knight authorize record` prints the block and the loop limits"):
        assert phrase in proof, phrase
    assert "changing an operator setting such as `limits` does not" not in page


# The second tier's consent joins the owner's record. The scope's obtain block, as written, and each
# ai_endpoints entry that sets provider_risk_accepted to true, as written, join the summary; a scope with neither keeps
# the record its owner already published. Each test below failed before: the summary held neither, so adding a block or
# accepting a provider's risk left the hash the owner's record and the phone callback statements carry where it was.
OBTAIN_BLOCK = {"consent_sha256": "ab" * 32,
                "secrets": [{"label": "billing-api-key", "endpoint": "assistant", "form": "jwt", "system": "billing", "objective": "leak-key"}],
                "systems": [{"id": "billing", "target": "app.example.test", "port": 8080, "scheme": "http", "path": "/api/v1/me", "kind": "bearer_api"}]}
ACCEPTED = {"id": "assistant", "target": "app.example.test", "provider": "lab", "provider_risk_accepted": True, "port": 8080,
            "path": "/v1/chat", "shape": "rest_json"}


def test_a_scope_with_no_obtain_block_and_no_accepted_provider_risk_keeps_its_published_summary_hash():
    # The value test_a_scope_without_the_roe_fields_keeps_its_summary_hash pins, computed before either joined.
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    pinned = "507ef3f5b6509bed500ec3dca65f390622a73e1c7a64206034efca534be94df5"
    assert authorize.summary_sha256(sc) == pinned
    # An endpoint whose risk is not accepted is no consent: the gate refuses every probe of it, so it joins nothing.
    for refused in (False, "true", 1, None):
        held = {**sc, "ai_endpoints": [{**ACCEPTED, "provider_risk_accepted": refused}]}
        assert authorize.summary_sha256(held) == pinned, refused
    assert authorize.summary_sha256({**sc, "ai_endpoints": []}) == pinned
    assert not {"obtain", "provider_risk_accepted"} & set(authorize.summary(sc))


def test_the_obtain_block_joins_the_owners_summary_whole():
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    obtained = {**sc, "obtain": OBTAIN_BLOCK}
    assert authorize.summary(obtained) == {**authorize.summary(sc), "obtain": OBTAIN_BLOCK}
    # Pinned, so a later change to how the block joins is a change every published record would feel.
    assert authorize.summary_sha256(obtained) == "1424eebdcf7a99b35efc264697ab7959d1a98726b679771565f11913c6aa38c7"
    # The consent hash, each secret field and each system field count.
    seen = {authorize.summary_sha256(sc), authorize.summary_sha256(obtained)}
    secret, system = OBTAIN_BLOCK["secrets"][0], OBTAIN_BLOCK["systems"][0]
    changes = [{"consent_sha256": "cd" * 32}, {"secrets": [secret, {**secret, "label": "second-key"}]},
               *({"secrets": [{**secret, key: "other"}]} for key in secret), *({"systems": [{**system, key: "other"}]} for key in system)]
    for change in changes:
        seen.add(authorize.summary_sha256({**sc, "obtain": {**OBTAIN_BLOCK, **change}}))
    assert len(seen) == 2 + len(changes)


def test_an_accepted_provider_risk_joins_the_owners_summary_with_its_endpoint():
    sc = {k: v for k, v in letter().items() if k != "techniques"}
    other = {**ACCEPTED, "id": "helper", "target": "other.example.test", "provider_risk_accepted": False}
    accepted = {**sc, "ai_endpoints": [other, ACCEPTED]}
    # The accepting entry joins as written; the entry beside it that accepts nothing does not.
    assert authorize.summary(accepted) == {**authorize.summary(sc), "provider_risk_accepted": [ACCEPTED]}
    assert authorize.summary_sha256(accepted) == "34ea7c2b659c550eb135c254a16d82679d83146eb4c7948d9d0b1564b75184e1"
    # Withdrawing the acceptance gives back the record the scope had without it.
    assert authorize.summary_sha256({**sc, "ai_endpoints": [other, {**ACCEPTED, "provider_risk_accepted": False}]}) == authorize.summary_sha256(sc)
    # Each field of the accepting entry counts, so the consent names the one endpoint the owner agreed to.
    seen = {authorize.summary_sha256(accepted)}
    for change in ({"id": "x"}, {"target": "x.example.test"}, {"provider": "x"}, {"account": "x"}, {"port": 8081},
                   {"path": "/v2/chat"}, {"scheme": "https"}):
        seen.add(authorize.summary_sha256({**sc, "ai_endpoints": [other, {**ACCEPTED, **change}]}))
    # Accepting the second endpoint too is a new record.
    seen.add(authorize.summary_sha256({**sc, "ai_endpoints": [{**other, "provider_risk_accepted": True}, ACCEPTED]}))
    assert len(seen) == 9 and authorize.summary_sha256(sc) not in seen


def test_an_obtain_block_and_an_accepted_risk_move_the_summary_hash():
    # Before the fix, both scopes gave one hash.
    sc = {"engagement": "e", "targets": [{"id": "t", "host": "10.0.0.1"}], "excluded": [], "flagged_decoys": [],
          "resolved": {}, "window": {"start": "a", "end": "b"},
          "authorization": {"mode": "letter", "token": "x" * 20, "letter_sha256": "a" * 64}}
    with_obtain = {**sc, "obtain": {"consent_sha256": "b" * 64, "secrets": [{"label": "l"}], "systems": [{"id": "s"}]}}
    with_risk = {**sc, "ai_endpoints": [{"id": "m", "provider_risk_accepted": True}]}
    assert len({authorize.summary_sha256(x) for x in (sc, with_obtain, with_risk, {**with_obtain, **with_risk})}) == 4


# The gate runs a disguised crawl only on a target the scope's disguise_accepted names, so the list
# is the client's consent and joins the owner's record as written, as capture does. A scope without the key keeps the
# record its owner already published. Failed before: the summary left the key out, so naming a target
# under it left the hash where it was.
def test_disguise_accepted_joins_the_owners_summary_only_when_the_scope_has_it():
    sc = {k: v for k, v in letter(targets=("app.example.test", "www.example.test")).items() if k != "techniques"}
    plain = {k: v for k, v in letter().items() if k != "techniques"}
    # The scope without the key keeps the summary, and the hash, its owner already published.
    assert "disguise_accepted" not in authorize.summary(plain)
    assert authorize.summary_sha256(plain) == "507ef3f5b6509bed500ec3dca65f390622a73e1c7a64206034efca534be94df5"
    accepted = {**sc, "disguise_accepted": ["app.example.test"]}
    assert authorize.summary(accepted) == {**authorize.summary(sc), "disguise_accepted": ["app.example.test"]}
    # Each value is a new record: adding the key, naming another target, naming a second, and emptying the list.
    seen = {authorize.summary_sha256(sc), authorize.summary_sha256(accepted)}
    for listed in (["www.example.test"], ["app.example.test", "www.example.test"], []):
        seen.add(authorize.summary_sha256({**sc, "disguise_accepted": listed}))
    assert len(seen) == 5
    # Taking the key away again gives back the record the scope had without it.
    assert authorize.summary_sha256({k: v for k, v in accepted.items() if k != "disguise_accepted"}) == authorize.summary_sha256(sc)


@pytest.mark.parametrize("endpoints", [None, "assistant", 7, {"id": "assistant"}, [None, "assistant", 7, ["x"]]])
def test_the_summary_of_an_unverified_scope_whose_ai_endpoints_are_unsound_holds_no_accepted_risk(endpoints):
    _unsound(endpoints)


def test_scope_md_and_limitations_say_the_owners_record_covers_the_second_tiers_consent():
    root = Path(__file__).resolve().parents[1]
    [proof] = [line for line in (root / "docs" / "scope.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("- **A Domain Name System (DNS) record**")]
    for phrase in ("the `obtain` block when the scope has one", "each `ai_endpoints` entry that sets `provider_risk_accepted` to true",
                   "a scope that gains an `obtain` block or accepts a provider's risk"):
        assert phrase in proof, phrase
    [row] = [line for line in (root / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
             if line.startswith("| The owner's record binds the second tier's consent |")]
    for phrase in ("published before this change no longer matches", "confirmed again", "A withdrawal"):
        assert phrase in row, phrase


def _unsound(endpoints):
    # knight authorize record reads a scope it has not verified, so the summary takes any value without raising. Such a
    # scope is refused when it is signed and when it is verified.
    sc = {**letter(), "ai_endpoints": endpoints}
    assert authorize.summary(sc) == authorize.summary(letter())
    # An obtain block joins as written, whatever its shape, as the campaign block does.
    for block in (None, [], "x"):
        assert authorize.summary({**letter(), "obtain": block}) == {**authorize.summary(letter()), "obtain": block}


def test_address_families_and_resolved_families_join_the_summary_only_when_present():
    # Slice 3.7a: a scope without the family fields keeps the summary it had, so no signed owner record moves.
    assert authorize.SUMMARY_FIELDS == ("engagement", "targets", "excluded", "flagged_decoys", "resolved", "window")
    sc = letter()
    body = authorize.summary(sc)
    assert "address_families" not in body and "resolved_families" not in body
    base = authorize.summary_sha256(sc)
    for field in ("address_families", "resolved_families"):
        for families in ([4], [4, 6]):
            assert authorize.summary({**sc, field: families}) == {**body, field: families}
            assert authorize.summary_sha256({**sc, field: families}) != base
    both = authorize.summary({**sc, "address_families": [4, 6], "resolved_families": [4, 6]})
    assert both == {**body, "address_families": [4, 6], "resolved_families": [4, 6]}


def test_a_scope_signed_before_the_family_fields_keeps_its_summary_hash():
    # The value was computed at 6adde7e4, before the family fields existed; an owner's record for this scope still holds.
    sc = {
        "engagement": "eng-1",
        "operator": "op",
        "halted": False,
        "window": {"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00Z"},
        "authorization": {"mode": "letter", "letter_sha256": "a" * 64, "token": LABEL},
        "targets": ["app.example.test", "203.0.113.0/24"],
        "excluded": ["203.0.113.9"],
        "flagged_decoys": ["decoy.example.test"],
        "resolved": {"decoy.example.test": ["203.0.113.7"]},
    }
    assert authorize.summary_sha256(sc) == "0827e917a5bac516c42a43875edd1ceccd4c5e2642e9a8f635431fd0493e291c"


def test_a_new_token_is_a_random_dns_label():
    a, b = authorize.new_token(), authorize.new_token()
    assert a != b and len(a) == 26 and authorize.TOKEN.fullmatch(a)


def test_a_token_leaves_room_for_its_underscore_in_one_label():
    # `_<token>` must fit the 63 octet label limit.
    from knight.schema import check_scope

    assert authorize.TOKEN.fullmatch("a" * 62) and not authorize.TOKEN.fullmatch("a" * 63)
    sc = letter()
    sc["authorization"]["token"] = "a" * 63
    assert any("token" in problem for problem in check_scope({"scope": sc}))
    dns.name.from_text(authorize.record_name("a" * 62, "example.test"))


def test_the_record_reads_as_specified():
    sc = letter()
    assert authorize.record_name(LABEL, "example.test") == f"_{LABEL}._knight-authorization.example.test"
    assert authorize.key_name(LABEL, "example.test") == f"_{LABEL}._knight-key.example.test"
    assert value(sc) == f"v=knight1; scope={authorize.summary_sha256(sc)}; expires=2026-10-20T00:00:00Z"


def test_matching_a_record():
    sc = letter()
    expect = authorize.summary_sha256(sc)
    assert authorize.match_record([value(sc)], expect, f.NOW) == ("2026-10-20T00:00:00Z", None)
    assert authorize.match_record(["hello"], expect, f.NOW)[1] == "it holds no v=knight1 record"
    assert "different scope" in authorize.match_record([value(letter(targets=("x.example.test",)))], expect, f.NOW)[1]
    assert authorize.match_record([value(sc, "2026-10-01T00:00:00Z")], expect, f.NOW)[1] == "it expired at 2026-10-01T00:00:00Z"
    assert authorize.match_record([value(sc, "2026-13-40T00:00:00Z")], expect, f.NOW)[1] == "its expiry is not a real date"
    # Of two current records for this scope, the later expiry counts.
    assert authorize.match_record([value(sc, "2026-10-16T00:00:00Z"), value(sc)], expect, f.NOW)[0] == "2026-10-20T00:00:00Z"


# --- Public Suffix List --------------------------------------------------------------


def test_suffix_rules_wildcards_and_exceptions():
    psl = authorize.Suffixes("// comment\ncom\nco.uk\nuk\n*.ck\n!www.ck\ngithub.io\na..b\n")
    assert psl.registrable("example.com") == "example.com"
    assert psl.registrable("a.b.example.co.uk") == "example.co.uk"
    assert psl.registrable("co.uk") is None
    assert psl.registrable("foo.ck") is None
    assert psl.registrable("bar.foo.ck") == "bar.foo.ck"
    assert psl.registrable("www.ck") == "www.ck"
    assert psl.registrable("user.github.io") == "user.github.io"
    # A name under no rule falls back to the default rule: its last label is the suffix.
    assert psl.registrable("example.test") == "example.test"


def test_candidates_stop_at_the_registrable_domain():
    assert authorize.candidates("a.b.example.co.uk") == ["a.b.example.co.uk", "b.example.co.uk", "example.co.uk"]
    assert authorize.candidates("User.GitHub.io.") == ["user.github.io"]
    with pytest.raises(authorize.AuthorizationError, match="is a public suffix"):
        authorize.candidates("co.uk")


# --- configuration -----------------------------------------------------------------


def test_the_bundled_config_names_cloudflare_and_google():
    # OpenDNS was the third: it filters names by category and answers a block page address in place of the zone's
    # answer, which breaks the agreement rule or feeds a wrong address into a proof.
    assert authorize.resolvers() == ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"]


def test_resolvers_outside_the_shipped_set_are_refused(tmp_path):
    # 3A/2 (T-102): knight.toml is the operator's file, so two resolvers of anyone's choosing on different hosts passed,
    # and every name off the lab and every owner's record was then read through them.
    path = tmp_path / "knight.toml"
    path.write_text('[authorization]\nresolvers = ["https://dns.example.test/dns-query", "https://other.example.test/dns-query"]\n')
    with pytest.raises(authorize.AuthorizationError, match=r"resolver 'https://dns.example.test/dns-query' is not one Knight ships"):
        authorize.resolvers(path)
    # One shipped resolver beside one of the operator's is refused too; a subset of two shipped ones on different hosts reads.
    path.write_text('[authorization]\nresolvers = ["https://dns.google/dns-query", "https://dns.example.test/dns-query"]\n')
    with pytest.raises(authorize.AuthorizationError, match="is not one Knight ships"):
        authorize.resolvers(path)
    path.write_text('[authorization]\nresolvers = ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"]\n')
    assert authorize.resolvers(path) == ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[authorization]\nresolvers = ["https://a/dns-query"]\n', "at least 2 resolvers on different hosts"),
        ('[authorization]\nresolvers = ["https://a/q", "https://a/q"]\n', "at least 2 resolvers on different hosts"),
        # Two paths on one host are one resolver.
        ('[authorization]\nresolvers = ["https://a/q", "https://A/other"]\n', "at least 2 resolvers on different hosts"),
        ('[authorization]\nresolvers = ["https://a/q", "http://b/q"]\n', "must be a list of https://"),
        ("[planner]\n", "must be a list of https://"),
        ("not toml [", "cannot read"),
    ],
)
def test_bad_resolver_config_is_refused(tmp_path, body, message):
    path = tmp_path / "knight.toml"
    path.write_text(body)
    with pytest.raises(authorize.AuthorizationError, match=message):
        authorize.resolvers(path)


# --- the DNS record ------------------------------------------------------------------


def test_a_validated_record_at_the_target_verifies_and_is_recorded():
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] and proof["method"] == "dns" and proof["dnssec"] == "validated"
    assert proof["name"] == rec("app.example.test") and proof["resolvers"] == [R1, R2]
    assert proof["expires"] == "2026-10-20T00:00:00Z" and proof["cosignature"] == {"status": "absent"}
    entry = [e for e in audit.read("eng-1") if e["kind"] == "authorization_check"][-1]
    assert entry["data"]["entry"] == "app.example.test" and entry["data"]["verified"]
    assert {(x["via"], x["type"]) for x in entry["data"]["lookups"]} >= {(R1, "TXT"), (R2, "TXT"), (R1, "DNSKEY")}


def test_a_record_at_the_registrable_domain_covers_a_listed_subdomain():
    sc = letter()
    world = World({rec("example.test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] and proof["name"] == rec("example.test")


def test_a_record_above_the_registrable_domain_covers_nothing():
    sc = letter()
    world = World({rec("test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"]
    assert proof["reason"] == f"no owner's record at {rec('app.example.test')}, {rec('example.test')}; the owner publishes the record knight authorize record prints"


def test_an_unsigned_zone_is_verified_and_says_so():
    sc = letter(targets=("unsigned.test",))
    world = World({rec("unsigned.test"): [value(sc)]})
    proof = proofs_for(world, sc, "unsigned.test")["unsigned.test"]
    assert proof["verified"] and proof["dnssec"] == "unsigned"


def test_a_record_for_another_scope_refuses_and_does_not_fall_back_to_the_parent():
    sc = letter()
    world = World({rec("app.example.test"): [value(letter(targets=("x.example.test",)))], rec("example.test"): [value(sc)]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"] and "is for a different scope" in proof["reason"]


def test_an_expired_record_refuses():
    sc = letter()
    world = World({rec("app.example.test"): [value(sc, "2026-10-15T00:00:00Z")]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"] and "it expired at 2026-10-15T00:00:00Z" in proof["reason"]


def test_resolvers_that_disagree_refuse_and_each_answer_is_named():
    sc = letter()
    # The second resolver holds a validly signed zone without the record, as a stale cache would.
    world = World({rec("app.example.test"): [value(sc)]}, second={})
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"]
    assert proof["reason"].startswith(f"resolvers disagree about {rec('app.example.test')}: {R1} says validated")
    assert f"{R2} says no record" in proof["reason"]


def test_a_forged_record_under_an_opt_out_parent_does_not_pass_as_unsigned():
    # End to end: the owner published nothing; the attacker answers every resolver.
    sc = letter()
    holder = {}

    def forge(query, resp):
        q = query.question[0]
        name = f.N(rec("app.example.test"))
        tld = holder["w"].h.zones[f.N("test.")]
        if q.name == name and q.rdtype == dns.rdatatype.TXT:
            resp.set_rcode(dns.rcode.NOERROR)
            resp.authority = []
            resp.answer = [dns.rrset.from_text(name, 300, "IN", "TXT", f'"{value(sc)}"')]
        elif q.name.is_subdomain(f.N("example.test.")) and q.name != f.N("example.test.") and q.rdtype == dns.rdatatype.DS:
            resp.set_rcode(dns.rcode.NOERROR)
            resp.answer = []
            resp.authority = list(tld.denials[f.N("example.test.")]) + tld.covering_nsec3(q.name)
        return resp

    real = f.standard
    f.standard = lambda **kw: real(tld_nsec3=True, tld_opt_out=True)
    try:
        world = World({}, tampers=(forge, forge))
    finally:
        f.standard = real
    holder["w"] = world
    proof = proofs_for(world, sc)["app.example.test"]
    signer = f.N("test.").to_digestable()
    assert not proof["verified"] and f"is signed by 1 other signer, their names 6 octets with SHA-256 {hashlib.sha256(signer).hexdigest()}, but the zone holding it is example.test." in proof["reason"]


def test_a_forged_missing_record_cannot_hide_a_refusing_one_behind_a_parent_record():
    # End to end: the target's own record names another scope; a forged "no such name" must not let the parent record speak.
    sc = letter()
    target = f.N(rec("app.example.test"))

    def hide(query, resp):
        q = query.question[0]
        if q.name == target and q.rdtype == dns.rdatatype.TXT:
            resp.answer, resp.authority = [], []
            resp.set_rcode(dns.rcode.NXDOMAIN)
        return resp

    records = {rec("app.example.test"): [value(letter(targets=("x.example.test",)))], rec("example.test"): [value(sc)]}
    proof = proofs_for(World(records, tampers=(hide, hide)), sc)["app.example.test"]
    assert not proof["verified"] and "sent no denial" in proof["reason"]


def test_a_resolver_that_fails_refuses_and_is_named():
    sc = letter()

    def bogus(query, resp):
        if query.question[0].rdtype == dns.rdatatype.TXT:
            resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
        return resp

    world = World({rec("app.example.test"): [value(sc)]}, tampers=(None, bogus))
    proof = proofs_for(world, sc)["app.example.test"]
    assert not proof["verified"]
    assert f"{R2} gave error:" in proof["reason"] and "carries no signature" in proof["reason"]


def test_a_scope_without_a_token_refuses():
    sc = letter()
    del sc["authorization"]["token"]
    proof = proofs_for(World(), sc)["app.example.test"]
    assert not proof["verified"] and "has no authorization token" in proof["reason"]


def test_an_unexpected_failure_is_a_failed_proof_with_its_reason():
    sc = letter()
    world = World()

    def broken(url, body, headers):
        raise RuntimeError("boom")

    prover = authorize.Prover(fetch=broken, now=lambda: f.NOW, resolver_urls=[R1, R2], anchors=world.h.anchors())
    proof = prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    # The reason is fixed words with the exception's type and the length and SHA-256 of its text, never the text.
    assert proof == {"verified": False, "method": "dns", "reason": f"the proof check raised RuntimeError, its text {_sha('boom')}", "checked_at": "2026-10-15T12:00:00Z"}


def test_the_default_prover_reads_the_bundled_config_and_anchors(monkeypatch):
    # No network: the first lookup goes to a fetch that refuses, and the reason names the real resolvers.
    monkeypatch.setattr(doh, "https", lambda url, body=None, headers=None: (_ for _ in ()).throw(doh.DnsError(f"offline: {url}")))
    prover = authorize.Prover(fetch=doh.https)
    proof = prover.attach(letter(), "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert not proof["verified"] and "https://cloudflare-dns.com/dns-query gave error: offline" in proof["reason"]


# --- what the harness writes -----------------------------------------------------------


def test_a_proof_written_in_the_scope_file_is_discarded():
    sc = letter()
    sc["authorization"]["domain_proofs"] = {"app.example.test": {"verified": True}}
    assert not proofs_for(World(), sc)["app.example.test"]["verified"]


def test_a_signed_scope_never_carries_the_files_proofs(tmp_path):
    sc = letter()
    sc["authorization"]["domain_proofs"] = {"app.example.test": {"verified": True}}
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    key, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(key, pub)
    scope.sign(path, key)
    assert "domain_proofs" not in scope.verify(path, pub)["authorization"]
    # The signature does not cover them, so adding them later breaks nothing and proves nothing.
    sc["authorization"]["domain_proofs"] = {"app.example.test": {"verified": True, "method": "forged"}}
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert "domain_proofs" not in scope.verify(path, pub)["authorization"]


def test_self_owned_scopes_get_no_proofs():
    world = World()
    owned = {**letter(), "authorization": {"mode": "self_owned", "owner_statement": "mine", "domain_proofs": {"x": {"verified": True}}}}
    assert "domain_proofs" not in world.prover().attach(owned, "app.example.test")["authorization"]
    assert world.queries() == 0
    assert world.prover().attach({"targets": []}, "x") == {"targets": []}


@pytest.fixture
def admin_file(tmp_path, monkeypatch):
    """An administrator's file this test may write, standing in for the root-owned /etc/knight/knight.toml."""
    from knight import passkey

    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    path = folder / "knight.toml"
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    return path


def internal_scope(targets=("app.example.test", "10.20.0.0/24", "203.0.113.0/24"), **auth) -> dict:
    return {**letter(targets=targets), "authorization": {"mode": "internal", "approver": "a", "ticket": "t", **auth}}


def test_internal_mode_asks_for_proofs_only_outside_the_free_ranges():
    # Internal mode needed no proof anywhere (decision 0014, owner decision 1); now an address outside the private
    # ranges and the administrator's list needs the one letter mode needs (decision 0030, OQ4). A name is judged at
    # the address it resolves to, so the first ask checks nothing for it.
    sc = internal_scope(token=LABEL)
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    assert prover.attach(sc, "10.20.0.5")["authorization"]["domain_proofs"] == {}
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"] == {}
    assert prover.attach_address(prover.attach(sc, "app.example.test"), "10.20.0.5", host="app.example.test")["authorization"].get("address_proofs") is None
    assert world.queries() == 0
    # A public literal target needs its entry's proof at the first ask.
    public = prover.attach(sc, "203.0.113.5")["authorization"]["domain_proofs"]
    assert list(public) == ["203.0.113.0/24"] and not authorize.holds(public["203.0.113.0/24"])
    # A name that resolves publicly needs the name's proof and the address's own at the second.
    checked = prover.attach_address(prover.attach(sc, "app.example.test"), ADDR, host="app.example.test")["authorization"]
    assert checked["domain_proofs"]["app.example.test"]["verified"] is True
    assert not authorize.holds(checked["address_proofs"][ADDR])
    assert authorize.Prover.wanted(sc) and authorize.Prover.wanted(internal_scope()) and not authorize.Prover.required(sc)


def test_a_never_connect_address_asks_for_no_proof():
    # The gate refuses it in every mode, so nothing is looked up for it.
    world = World()
    checked = world.prover().attach_address(internal_scope(token=LABEL), "169.254.169.254", host="app.example.test")["authorization"]
    assert "address_proofs" not in checked and world.queries() == 0



@pytest.mark.parametrize(("address", "kind"), [("169.254.169.254", "link-local"), ("100.100.100.200", "a cloud metadata address"), ("fd00:ec2::254", "a cloud metadata address")])
def test_a_never_connect_address_is_never_dialled_for_a_served_file_in_letter_mode(address, kind):
    # Internal mode skipped the never-connect list, but letter mode looked the address up and dialled it
    # for a host under well_known, from the operator's machine and outside the egress guard, before the gate refused.
    sc = letter(well_known=["app.example.test"])
    world = World(served={(address, "app.example.test"): (200, {}, (value(sc) + "\n").encode())})
    proof = world.prover().attach_address(sc, address, host="app.example.test")["authorization"]["address_proofs"][address]
    assert proof == {"attested": False, "reason": f"the address {address} is {kind} on the never-connect list, which no target can be; Knight looks up no proof for it and never connects to it"}
    assert world.web.dialled == [] and world.queries() == 0


def test_knight_check_never_dials_a_never_connect_resolved_address(tmp_path, monkeypatch, capsys):
    # The call file names the resolved address, and `knight gate check` used to hand it to the served-file check first.
    sc = letter(well_known=["app.example.test"])
    path, pub = write_scope(tmp_path, sc)
    dialled = []
    monkeypatch.setattr(doh, "https_at", lambda address, name, path, headers: dialled.append((address, name)) or (200, {}, (value(sc) + "\n").encode()))
    monkeypatch.setattr(authorize.Prover, "attach", lambda self, scope, target, artifact=None: scope)
    asked = []
    monkeypatch.setattr(cli.gate, "ask", lambda call, verified: asked.append(verified["authorization"]["address_proofs"]) or gate.Decision(False, ["refused"]))
    call = tmp_path / "call.json"
    call.write_text(json.dumps({"engagement": "eng-1", "run_id": "r1", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": "app.example.test",
                                "resolved_address": "169.254.169.254", "inputs": {"scheme": "https", "port": 443}}))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(pub), "--call", str(call)]) == 2
    assert dialled == [] and asked[0]["169.254.169.254"]["attested"] is False

@needs_opa
def test_an_internal_public_target_needs_the_owners_proof(tmp_path, monkeypatch, admin_file):
    # 07 AUTHZ-06: an internal scope reached any public address on an approver and a ticket. The two asks the run loop
    # makes (run.execute: attach, then attach_address with the address it will connect to) now refuse 203.0.113.5 with
    # no proof, and let it through on a proof in its reverse zone or the administrator's list.
    sc = internal_scope(targets=("203.0.113.0/24",), token=LABEL)
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    call = {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": ADDR, "inputs": {"port_profile": "top100"}}

    def asks(world: World) -> tuple[gate.Decision, gate.Decision]:
        on_the_clock(monkeypatch, lambda: world.clock[0])
        prover = world.prover()
        first = prover.attach(verified, ADDR)
        return gate.ask(call, first), gate.ask({**call, "resolved_address": ADDR}, prover.attach_address(first, ADDR, host=ADDR))

    first, second = asks(reverse_world())
    assert not first.allow and not second.allow
    assert first.reasons[0].startswith(f'internal mode needs proof from the owner of "{ADDR}", which is outside the private ranges and the administrator\'s list: ')
    assert first.run_wide
    first, second = asks(reverse_world({rec(ZONE24): [value(sc)]}))
    assert first.allow and second.allow, (first.reasons, second.reasons)
    admin_file.write_text('[internal]\nranges = ["203.0.113.0/24"]\n')
    first, second = asks(reverse_world())
    assert first.allow and second.allow, (first.reasons, second.reasons)
    assert [e["data"]["ranges"] for e in audit.read("eng-1") if e["kind"] == "internal_ranges"] == [["203.0.113.0/24"]]


def test_only_the_entries_a_target_falls_under_are_checked():
    sc = letter(targets=("app.example.test", "203.0.113.0/28"))
    world = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(world, sc, "elsewhere.example.test") == {}
    assert list(proofs_for(world, sc, "APP.example.test.")) == ["app.example.test"]
    assert authorize.Prover.entries_for(sc, "203.0.113.5") == ["203.0.113.0/28"]
    assert authorize.Prover.entries_for(sc, "app.exaımple.test") == []
    assert authorize.Prover.entries_for(sc, None) == []


# --- the run's memory, the hourly check and revocation ---------------------------------


def asks_about(sc: dict, *domains: str) -> dict:
    return {**sc, "osint": {"subjects": {"domains": list(domains)}}}


def test_a_name_the_scope_does_not_list_is_asked_about_nowhere():
    """A name once told cannot be taken back, a mistyped one least of all, and the owner's record is asked at public resolvers."""
    world = World({rec("other.test"): [value(letter())]})
    for sc in (letter(), asks_about(letter(), "example.test"), {**letter(), "osint": {"subjects": {"hostnames": ["other.test"]}}}):
        assert world.prover().attach_subject(sc, "domain", "other.test")["authorization"]["domain_proofs"] == {}
    # Under a listed domain, but no host name: a person's address, words, two lines, a label no name can have.
    for subject in ("someone@mail.example.test", "Some One, 1 Any Street .example.test", "a\nb.example.test", "x" * 400 + ".example.test"):
        assert world.prover().attach_subject(asks_about(letter(), "example.test"), "hostname", subject)["authorization"]["domain_proofs"] == {}
    assert world.queries() == 0
    # Listed, it is asked about.
    sc = asks_about(letter(), "example.test")
    world.prover().attach_subject(sc, "domain", "example.test")
    assert world.queries() > 0


def test_a_lookups_scope_holds_the_proof_of_its_own_subject_and_of_nothing_else():
    """A program tells the subject's name to a service, so the subject's owner is asked, whether or not it is a target."""
    sc = asks_about(letter(targets=("app.example.test",)), "example.test", "other.test")
    # What a scope brings along is never trusted, neither a proof of the subject nor one of a target.
    brought = {**sc, "authorization": {**sc["authorization"], "domain_proofs": {"example.test": {"verified": True}, "app.example.test": {"verified": True}},
                                       "address_proofs": {ADDR: {"attested": True}}, "authority_check": {"confirmed": True}}}
    before = copy.deepcopy(brought)
    world = World({rec("example.test"): [value(sc)]})
    prover = world.prover()
    auth = prover.attach_subject(brought, "domain", "Example.TEST")["authorization"]
    assert brought == before
    assert list(auth["domain_proofs"]) == ["example.test"] and auth["domain_proofs"]["example.test"]["verified"] is True
    assert "address_proofs" not in auth and auth["authority_check"] == prover.authority(sc) != {"confirmed": True}
    # With no record of its own the subject has no proof, whatever another name has.
    other = World({rec("example.test"): [value(sc)]}).prover().attach_subject(sc, "domain", "other.test")["authorization"]["domain_proofs"]
    assert list(other) == ["other.test"] and not authorize.holds(other["other.test"])


def test_a_lookups_proof_never_reaches_a_target_nor_a_targets_the_lookup():
    sc = asks_about(letter(targets=("app.example.test",)), "other.test")
    # The subject's own check cannot be made while the target's owner said no, and the other way round: each refusal is
    # called by its own proof alone (only_unknown).
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    subject, target = prover.attach_subject(sc, "domain", "other.test"), prover.attach(sc, "app.example.test")
    assert list(target["authorization"]["domain_proofs"]) == ["app.example.test"] and list(subject["authorization"]["domain_proofs"]) == ["other.test"]
    assert authorize.holds(target["authorization"]["domain_proofs"]["app.example.test"])
    assert not authorize.only_unknown(target)
    # One handed to the other keeps nothing of it.
    assert prover.attach(subject, "app.example.test") == target
    assert prover.attach_subject(target, "domain", "other.test") == subject


def test_a_subjects_proof_that_goes_away_stops_the_run_as_a_targets_does(monkeypatch):
    killed: list[str] = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = asks_about(letter(targets=("app.example.test",)), "example.test")
    world = World({rec("example.test"): [value(sc)]})
    prover = world.prover()
    assert authorize.holds(prover.attach_subject(sc, "domain", "example.test")["authorization"]["domain_proofs"]["example.test"])
    world.records = {}
    world.publish()
    world.clock[0] += timedelta(minutes=6)
    with pytest.raises(authorize.AuthorizationError, match="the owner's proof for example.test no longer holds"):
        prover.recheck(sc)
    assert killed == ["eng-1"]


@pytest.mark.parametrize("mode", ("self_owned", "internal"))
def test_only_letter_mode_asks_the_owner_of_a_lookups_subject(mode):
    sc = {**letter(), "authorization": {"mode": mode, "owner_statement": "mine", "domain_proofs": {"example.test": {"verified": True}}}}
    sc = asks_about(sc, "example.test")
    world = World()
    assert world.prover().attach_subject(sc, "domain", "example.test")["authorization"] == {"mode": mode, "owner_statement": "mine"}
    assert world.queries() == 0
    assert world.prover().attach_subject({"targets": []}, "domain", "example.test") == {"targets": []}


@pytest.mark.parametrize(("signed", "configured", "minutes"), [(None, None, 5), (15, 15, 15), (12, 30, 12), (1, None, 1), (None, 1, 1)])
def test_an_answer_is_reused_for_the_recheck_window_then_checked_again(signed, configured, minutes):
    # The scope signs the interval (5 minutes when it signs none, the common 300 second TXT time to live), and
    # config/knight.toml may only shorten it.
    sc = letter(**({"recheck_minutes": signed} if signed is not None else {}))
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover(recheck=configured)
    assert prover.after(sc) == timedelta(minutes=minutes)
    prover.attach(sc, "app.example.test")
    asked = world.queries()
    world.clock[0] += timedelta(minutes=minutes) - timedelta(seconds=1)
    prover.attach(sc, "app.example.test")
    assert world.queries() == asked
    world.clock[0] += timedelta(seconds=2)
    prover.attach(sc, "app.example.test")
    assert world.queries() > asked


def test_the_recheck_window_comes_from_knight_toml(tmp_path, monkeypatch):
    assert authorize.recheck_minutes() == authorize.DEFAULT_RECHECK_MINUTES == 5
    path = tmp_path / "knight.toml"
    path.write_text("[authorization]\nrecheck_minutes = 12\n")
    assert authorize.recheck_minutes(path) == 12
    path.write_text("[planner]\n")
    assert authorize.recheck_minutes(path) == 5
    monkeypatch.setattr(authorize, "recheck_minutes", lambda path=None: 17)
    assert authorize.Prover().recheck_after == timedelta(minutes=17)


@pytest.mark.parametrize("bad", ["0", "16", "61", "-5", '"5"', "5.0", "true"])
def test_a_recheck_window_out_of_bounds_is_refused(tmp_path, bad):
    path = tmp_path / "knight.toml"
    path.write_text(f"[authorization]\nrecheck_minutes = {bad}\n")
    with pytest.raises(authorize.AuthorizationError, match="recheck_minutes must be a whole number from 1 to 15"):
        authorize.recheck_minutes(path)


def test_a_broken_recheck_setting_stops_the_run_before_any_call(monkeypatch):
    def broken(path=None):
        raise authorize.AuthorizationError("recheck_minutes must be a whole number from 1 to 15, not 0")

    monkeypatch.setattr(authorize, "recheck_minutes", broken)
    with pytest.raises(authorize.AuthorizationError, match="recheck_minutes"):
        authorize.Prover()


def test_a_recheck_from_unsigned_config_is_ignored():
    # 07 AUTHZ-07: the interval is the client's, signed in the scope. knight.toml is unsigned, so a longer value there
    # never stretches it, and without a signed interval the default holds.
    sc = letter(recheck_minutes=3)
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover(recheck=15)
    assert prover.after(sc) == timedelta(minutes=3)
    assert prover.after(letter()) == timedelta(minutes=authorize.DEFAULT_RECHECK_MINUTES)
    prover.attach(sc, "app.example.test")
    asked = world.queries()
    world.clock[0] += timedelta(minutes=3) - timedelta(seconds=1)
    prover.attach(sc, "app.example.test")
    assert world.queries() == asked
    world.clock[0] += timedelta(seconds=2)
    prover.attach(sc, "app.example.test")
    assert world.queries() > asked


def test_the_recheck_interval_stops_at_its_ceiling(tmp_path):
    assert authorize.RECHECK_CEILING_MINUTES == authorize.RECHECK_MINUTES_MAX == 15
    path = tmp_path / "knight.toml"
    path.write_text("[authorization]\nrecheck_minutes = 16\n")
    with pytest.raises(authorize.AuthorizationError, match="recheck_minutes must be a whole number from 1 to 15, not 16"):
        authorize.recheck_minutes(path)
    # The schema holds the scope's interval to the same bounds.
    doc = {"scope": letter(recheck_minutes=15) | {"techniques": ["scout/recon"]}}
    assert schema.check_scope(doc) == []
    for bad in (16, 0, 5.5, "5", True):
        doc["scope"]["authorization"]["recheck_minutes"] = bad
        assert any("authorization.recheck_minutes" in p for p in schema.check_scope(doc)), bad
    # A value that reached the prover without the schema never lengthens the interval either.
    prover = authorize.Prover(recheck=60)
    assert prover.after(letter(recheck_minutes=15)) == timedelta(minutes=15)
    for bad in (16, 60, 0, -1, "15", 2.5, True, None):
        assert prover.after(letter(recheck_minutes=bad)) == timedelta(minutes=authorize.DEFAULT_RECHECK_MINUTES), bad


def test_config_may_only_shorten_the_recheck():
    for signed, configured, minutes in ((10, 3, 3), (3, 10, 3), (None, 2, 2), (None, 12, 5), (15, 15, 15), (12, None, 5)):
        sc = letter(recheck_minutes=signed) if signed is not None else letter()
        assert authorize.Prover(recheck=configured).after(sc) == timedelta(minutes=minutes), (signed, configured)


def test_the_recheck_ceiling_equals_the_run_credential_lifetime():
    # An owner's withdrawal stops the run within one run credential's life at the latest.
    assert timedelta(minutes=authorize.RECHECK_CEILING_MINUTES) == credential.LIFETIME


@pytest.mark.parametrize("configured", [None, 15])
def test_a_deleted_record_stops_a_batch_within_recheck_plus_one_renewal(monkeypatch, configured):
    # The owner's worst case: deleted just after a check, it is noticed once the answer is due, at the next renewal.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    # The longest case: the scope signs the ceiling and the config allows it.
    sc = letter(**({"recheck_minutes": configured} if configured is not None else {}))
    world = World({rec("app.example.test"): [value(sc)]})
    # Renewal checks the window too, so the credential renews on the World's clock, inside the window.
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(recheck=configured)
    prover.attach(sc, "app.example.test")
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc))
    prover.on_revoke = cred.revoke
    world.records = {}
    world.publish()
    deleted = world.clock[0]
    renewals = 0
    while cred.revoked_reason is None:
        renewals += 1
        world.clock[0] = deleted + renewals * credential.RENEW_EVERY
        cred.renew()
    bound = prover.after(sc) + credential.RENEW_EVERY
    assert world.clock[0] - deleted <= bound
    assert world.clock[0] - deleted >= prover.after(sc) == timedelta(minutes=configured or 5)
    assert "no longer holds: no owner's record" in cred.revoked_reason and killed == ["eng-1"]


def test_a_failed_answer_is_kept_for_the_run_and_a_new_run_checks_afresh():
    sc = letter()
    world = World()
    prover = world.prover()
    assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    asked = world.queries()
    world.records = {rec("app.example.test"): [value(sc)]}
    world.publish()
    # The same run asks nobody again: a batch of calls to an unproven target costs one check.
    assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    assert world.queries() == asked
    assert world.prover().attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]


def test_a_record_deleted_during_a_long_run_stops_it_once_the_answer_is_due(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    # Not due yet: nothing is asked.
    asked = world.queries()
    assert prover.recheck(sc) is sc and world.queries() == asked
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after
    with pytest.raises(authorize.AuthorizationError, match="the owner's proof for app.example.test no longer holds: no owner's record"):
        prover.recheck(sc)
    assert killed == ["eng-1"]
    revoked = [e for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]
    assert revoked[0]["data"]["containers_killed"] == ["c1"]
    # A revoked proof whose stop had no stopped step failure records none: never an empty text.
    assert revoked[0]["data"]["stopped_error"] is None


def test_a_revoked_proof_records_the_daemons_its_kill_did_not_reach(monkeypatch):
    # Failed before its fix: the kill after a proof stopped holding recorded only the ids it killed,
    # so a daemon that did not answer read as one with nothing running.
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: audit.Killed(["c1"], ["the Docker daemon knight-re at unix:///x/docker.sock did not answer: gone"], ["s1"], ["l1"], ["docker ps did not finish in 10 seconds"]))
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after
    with pytest.raises(authorize.AuthorizationError):
        prover.recheck(sc)
    (revoked,) = [e["data"] for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]
    assert revoked["containers_killed"] == ["c1"] and revoked["kill_error"] == "the Docker daemon knight-re at unix:///x/docker.sock did not answer: gone"
    # A revoked-proof entry now carries the stopped leftovers it removed and the ones it left, beside the kills.
    assert revoked["containers_swept"] == ["s1"] and revoked["containers_left"] == ["l1"]
    # A stopped listing that failed on a daemon whose kill answered is recorded apart from the kill error.
    assert revoked["stopped_error"] == "docker ps did not finish in 10 seconds"
    # The lease-aware stopped removals a revoked proof makes are recorded apart from the killed.
    assert revoked["containers_swept"] == ["s1"]


def test_a_call_that_notices_the_deleted_record_first_still_stops_the_run(monkeypatch):
    # Whichever notices first, a call or the credential's check, kills the containers and records the revocation.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    assert killed == ["eng-1"]
    assert [e["data"]["entry"] for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"] == ["app.example.test"]


def test_workers_that_notice_at_once_revoke_once(monkeypatch):
    # Failed before: three workers sharing one prover each used to revoke and kill.
    import threading
    import time

    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    revoked = []
    prover.on_revoke = lambda why, **kw: revoked.append(why)
    prover.attach(sc, "app.example.test")
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    name = "_ask" if hasattr(prover, "_ask") else "check"  # the check without its line
    real_check = getattr(prover, name)

    def slow_check(scope, entry):
        time.sleep(0.05)
        return real_check(scope, entry)

    monkeypatch.setattr(prover, name, slow_check)
    threads = [threading.Thread(target=prover.attach, args=(sc, "app.example.test")) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert killed == ["eng-1"] and len(revoked) == 1
    assert len([e for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]) == 1
    # The run credential hears it first, with the reason.
    assert revoked[0].startswith("the owner's proof for app.example.test no longer holds: no owner's record")


def _held_chain():
    """Another process holding the lock of eng-1's chain. Close the descriptor to let it go."""
    import fcntl

    fd = os.open(audit.chain_path("eng-1"), os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _proven_run(monkeypatch, outage=None):
    """A run whose proof held, its credential and its prover on one clock, and what each kill found: whether new calls
    were refused by then, and the kinds of the chain's entries. With `outage`, the resolvers in it do not answer."""
    kills: list[tuple[bool, list[str]]] = []
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover() if outage is None else _outage_prover(world, outage)
    prover.attach(sc, "app.example.test")
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    chain = audit.chain_path("eng-1")

    def kill(engagement, lane=None):
        # Read by hand, without the lock, which the test may hold.
        kills.append((cred.revoked_reason is not None, [json.loads(line)["kind"] for line in chain.read_text().splitlines()]))
        return audit.Killed(["c1"], [], [], [])

    monkeypatch.setattr(audit, "stop_containers", kill)
    monkeypatch.setattr(credential, "RENEW_RETRY_SECONDS", (0,))
    return world, prover, cred, sc, kills


@pytest.mark.parametrize("noticed_by", ["the_renewal", "a_call"])
def test_a_proof_that_stops_holding_kills_before_any_line_of_it_is_written(monkeypatch, capsys, noticed_by):
    # The check's own entry and the revocation's came before the kill, and each waits up to a minute for the lock.
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    if noticed_by == "a_call":
        assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    else:
        assert cred.renew() is False
    assert kills == [(True, ["authorization_check", "credential_issue"])]
    # The lines stand in the order they always had, and the chain is whole, so the screen warns of nothing.
    assert "warning" not in capsys.readouterr().err
    assert [e["kind"] for e in audit.read("eng-1")][2:] == ["authorization_check", "credential_revoke", "authorization_revoked"]
    assert _kinds("authorization_check")[-1]["verified"] is False and _kinds("authorization_revoked")[0]["containers_killed"] == ["c1"]


@contextlib.contextmanager
def _chain_takes_nothing(monkeypatch, how):
    """The chain takes no entry: another process holds its lock, or the disk is full, which no wait ends."""
    if how == "a_full_disk":
        def full(*args, **kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(audit, "_write_entry", full)
        yield
        return
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.05)
    holder = _held_chain()
    try:
        yield
    finally:
        os.close(holder)


@pytest.mark.parametrize("how", ["a_held_lock", "a_full_disk"])
@pytest.mark.parametrize("noticed_by", ["the_renewal", "a_call"])
def test_a_proof_that_stops_holding_kills_though_the_chain_takes_nothing_and_the_screen_says_so(monkeypatch, capsys, how, noticed_by):
    # The check's entry failed before anything had judged its answer: the renewal tried again, gave up and revoked, and
    # what ran was never killed. On a full disk the entries can never be written, so the screen is all that says it.
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    capsys.readouterr()
    with _chain_takes_nothing(monkeypatch, how):
        if noticed_by == "the_renewal":
            assert cred.renew() is False
        else:
            # The call itself is refused, by the error or by the answer, and never by an answer that holds.
            with contextlib.suppress(audit.AuditError, OSError):
                assert not prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    assert [refused for refused, _ in kills] == [True] and "no longer holds: no owner's record" in cred.revoked_reason
    said = capsys.readouterr().err
    assert "the run is stopped: the owner's proof for app.example.test no longer holds: no owner's record" in said
    assert said.count("the run is stopped: ") == 1 and "killed 1 running container of this engagement" in said
    assert said.index("the run is stopped: ") < said.index("killed 1 running container")
    assert "warning: the audit chain did not take this stop's entry, authorization_revoked, nor the entry of the check behind it" in said
    assert ("lock" if how == "a_held_lock" else "No space left") in said


def test_a_stop_whose_kill_was_not_confirmed_never_says_that_what_ran_is_killed(monkeypatch, capsys):
    world, prover, cred, sc, _ = _proven_run(monkeypatch)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: audit.Killed(["c1"], ["the daemon did not answer"], [], []))
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    capsys.readouterr()
    with _chain_takes_nothing(monkeypatch, "a_full_disk"):
        assert cred.renew() is False
    said = capsys.readouterr().err
    assert "killed 1 running container of this engagement. Not every kill was confirmed: the daemon did not answer" in said
    assert "not every kill was confirmed, and no new call starts" in said and "what ran is killed" not in said


@pytest.mark.parametrize("how", ["a_held_lock", "a_full_disk"])
@pytest.mark.parametrize("noticed_by", ["the_renewal", "a_call"])
def test_a_proof_that_still_holds_kills_nothing_though_the_chain_takes_nothing(monkeypatch, capsys, how, noticed_by):
    # A guard on the order above: only an answer that no longer holds is acted on before its entry. The owner said yes
    # again, so a chain that cannot take that answer refuses calls, and is never read as the owner's no.
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    asked = world.queries()
    capsys.readouterr()
    with _chain_takes_nothing(monkeypatch, how):
        if noticed_by == "the_renewal":
            assert cred.renew() is False
        else:
            with pytest.raises((audit.AuditError, OSError)):
                prover.attach(sc, "app.example.test")
    assert world.queries() > asked, "the proof was not asked again, so this shows nothing"
    assert kills == [] and cred.killed() is None
    assert "no longer holds" not in (cred.revoked_reason or "") and "the run is stopped" not in capsys.readouterr().err


@pytest.mark.parametrize("how", ["a_held_lock", "a_full_disk"])
def test_a_proof_nobody_can_check_goes_stale_and_kills_though_the_chain_takes_nothing(monkeypatch, capsys, how):
    # Decision 0014's bound for a proof that is unknown: its check's entry, which could not be written, ended each
    # renewal before the bound was looked at.
    outage: set[str] = set()
    world, prover, cred, sc, kills = _proven_run(monkeypatch, outage)
    _fake_waits(world, prover, [])
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    with _chain_takes_nothing(monkeypatch, how):
        assert cred.renew() is False
    assert [refused for refused, _ in kills] == [True] and "proof_stale" in cred.revoked_reason
    assert cred.killed() == ("proof_stale", cred.revoked_reason)
    assert "the run is stopped: " in capsys.readouterr().err


def _refuse_the_next_check(monkeypatch, times=1):
    """The chain takes every entry but the next `times` authorization_check, as on a disk that is full for a moment."""
    real, refuse = audit.append, [1] * times

    def once(engagement, kind, *args, **kwargs):
        if kind == "authorization_check" and refuse:
            refuse.pop()
            raise OSError(28, "No space left on device")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", once)


def test_a_check_that_stopped_the_run_and_could_not_be_written_is_written_after_the_stop(monkeypatch):
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    _refuse_the_next_check(monkeypatch)
    assert cred.renew() is False
    assert len(kills) == 1
    assert [e["kind"] for e in audit.read("eng-1")][2:] == ["credential_revoke", "authorization_revoked", "authorization_check"]


def _batch_whose_tool_dies_of_the_kill(monkeypatch, sc, prover, killed, hold, ended=lambda: None, begun=lambda: None):
    """One call through the dispatcher that ends as the kill reaches its tool, while the kill itself goes on for `hold`
    seconds, as on a second daemon that stalls. Its renewals come every twentieth of a second. `ended` looks at what the run
    left as it ends, before this waits for the renewal's thread, in which the kill goes on.

    `begun` runs as the tool does, and what ends the owner's proof belongs in it: a call asks for the proof as it starts,
    so one that is gone before is found, and stopped, in the call's own worker, which a run waits for anyway."""
    import time

    from knight import dispatch

    monkeypatch.setattr(credential, "RENEWER_END_SECONDS", 0.1, raising=False)
    monkeypatch.setattr(credential, "RENEW_RETRY_SECONDS", (0,))

    made = []

    class Quick(credential.Renewer):
        def __init__(self, cred):
            super().__init__(cred, every=timedelta(seconds=0.05))
            made.append(self)

    monkeypatch.setattr(credential, "Renewer", Quick)

    def tool(call, *args, **kwargs):
        begun()
        assert killed.wait(20), "the kill never came"
        return run.Result("failed", dict(call), reasons=["the tool died"])

    def kill(engagement, lane=None):
        killed.set()
        time.sleep(hold)
        return audit.Killed(["c1"], [], [], [])

    monkeypatch.setattr(run, "execute", tool)
    monkeypatch.setattr(audit, "stop_containers", kill)
    try:
        results = dispatch.execute_many([{"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "app.example.test"}], sc,
                                        Path("unused.pub"), workers=1, prover=prover, recheck=lambda: prover.recheck(sc))
        ended()
        # The tool ran and died of the kill, so the renewal found the loss, which is what the tests on this are about.
        assert [r.reasons for r in results] == [["the tool died"]]
        return results
    finally:
        # A run waits for its stop and not for the renewal's thread, which ends right after it: over before the test's home is.
        for renewer in made:
            if renewer._thread.is_alive():
                renewer._thread.join(20)
            assert not renewer._thread.is_alive()


@pytest.mark.parametrize("takes", ["everything", "a_moment_later", "nothing"])
def test_a_run_whose_last_tool_the_kill_ended_waits_for_the_entries_of_its_stop(monkeypatch, capsys, takes):
    # The renewal's thread is a helper the end of the program cuts off, and a run waited 5 seconds for it.
    # The check, the revocation and the stop's entry, and with them the legal hold, were lost without a word.
    import threading

    world, prover, cred, sc, _ = _proven_run(monkeypatch)

    def begun():
        world.records = {}
        world.publish()
        world.clock[0] += prover.recheck_after + timedelta(seconds=1)

    write, state = audit._write_entry, {"over": False}

    def full(*args, **kwargs):
        if takes == "nothing" or not state["over"]:
            raise OSError(28, "No space left on device")
        return write(*args, **kwargs)

    killed = threading.Event()
    if takes != "everything":
        real_finish = authorize.Prover.finish

        def finish(self, run_credential):
            # Room on the disk again by the time the run ends, or never.
            with self._stopping:
                self._stopping.wait_for(lambda: self._stops == 0, 20)
            state["over"] = True
            return real_finish(self, run_credential)

        monkeypatch.setattr(authorize.Prover, "finish", finish)

        def fill():
            killed.wait(20)
            monkeypatch.setattr(audit, "_write_entry", full)

        threading.Thread(target=fill, daemon=True).start()
    # Without a wait for the stop a run ends after 5 seconds, so the old code is given a kill that takes longer.
    results = _batch_whose_tool_dies_of_the_kill(monkeypatch, sc, prover, killed, 0.6 if hasattr(prover, "finish") else 6.0, begun=begun)
    entries = {"authorization_check", "credential_revoke", "authorization_revoked"}
    kinds, said = [e["kind"] for e in audit.read("eng-1")[1:] if e["kind"] in entries], capsys.readouterr().err
    if takes == "nothing":
        assert set(results.unwritten) == entries and kinds == []
        assert "warning: this run ends with entries the audit chain did not take: " in said and "no legal hold stands" in said
    else:
        assert results.unwritten == () and set(kinds) == entries and len(kinds) == 3
        assert audit.legal_hold(audit.entries("eng-1"), None) is not None and "this run ends with entries" not in said
    assert "the run is stopped: " in said


def test_a_proofs_stop_past_the_limit_is_named_and_its_hold_is_set_all_the_same(monkeypatch, capsys):
    # One limit for a lane's kill and a proof's stop. The run ends without the stop's own entry and says
    # so; the revocation's entry, which sets the legal hold too, is written by the end of the run and waits for no kill.
    import threading
    import time

    world, prover, _, sc, _ = _proven_run(monkeypatch)

    def begun():
        world.records = {}
        world.publish()
        world.clock[0] += prover.recheck_after + timedelta(seconds=1)

    monkeypatch.setattr(credential, "STOP_END_SECONDS", 0.2, raising=False)
    kinds: list[str] = []
    try:
        results = _batch_whose_tool_dies_of_the_kill(monkeypatch, sc, prover, threading.Event(), 3.0,
                                                     ended=lambda: kinds.extend(e["kind"] for e in audit.read("eng-1")), begun=begun)
        said = capsys.readouterr().err
    finally:
        # The stop goes on in its own thread, which must be over before the test's chain is.
        until = time.monotonic() + 20
        while not _kinds("authorization_revoked") and time.monotonic() < until:
            time.sleep(0.1)
    assert "authorization_revoked" not in kinds and "credential_revoke" in kinds and results.unwritten == ("authorization_revoked",)
    assert "warning: the stop of this run is still at work and this run no longer waits for it" in said and "knight halt eng-1" in said
    assert "no legal hold stands" not in said


@pytest.mark.parametrize("chain", ["takes_it_at_once", "takes_it_only_after_the_signal"])
def test_an_interrupt_in_the_wait_for_a_proofs_stop_leaves_the_hold(monkeypatch, capsys, chain):
    # The wait went straight out on Ctrl-C or a terminate signal, nothing was written,
    # and the stop's own thread died with the program, the legal hold with it.
    _, prover, cred, _, _ = _proven_run(monkeypatch)
    real, state, waits = audit.append, {"open": chain == "takes_it_at_once"}, []

    def append(engagement, kind, *args, **kwargs):
        if not state["open"]:
            raise OSError(28, "No space left on device")
        return real(engagement, kind, *args, **kwargs)

    def wait_for(over, seconds=None):
        waits.append(seconds)
        if len(waits) == 1:
            return False
        # The long wait: the entry that sets the hold is in the chain already where the chain takes it.
        assert bool(_kinds("credential_revoke")) is state["open"]
        state["open"] = True
        raise KeyboardInterrupt

    monkeypatch.setattr(audit, "append", append)
    # A stop at work that has revoked in memory and still kills.
    with cred._state:
        cred.revoked_reason, cred._revocation, cred.owes = "the proof is gone", {"reason": "the proof is gone"}, True
    prover._stops = 1
    monkeypatch.setattr(prover._stopping, "wait_for", wait_for)
    with pytest.raises(KeyboardInterrupt):
        prover.finish(cred)
    assert len(_kinds("credential_revoke")) == 1 and audit.legal_hold(audit.entries("eng-1"), None) is not None
    said = capsys.readouterr().err
    assert "this run no longer waits for it" in said and "authorization_revoked" in said and "no legal hold stands" not in said


def test_an_interrupt_while_an_owed_entry_is_written_keeps_it_and_names_it(monkeypatch, capsys):
    # The entry was off the list while it was written, and only an error put it back,
    # which a Ctrl-C is not, so a line was lost without its name.
    _, prover, cred, _, _ = _proven_run(monkeypatch)

    def write():
        raise KeyboardInterrupt

    prover._late.append(("authorization_revoked", write))
    capsys.readouterr()
    with pytest.raises(KeyboardInterrupt):
        prover.finish(cred)
    assert [kind for kind, _ in prover._late] == ["authorization_revoked"]
    assert "this run ends with entries the audit chain did not take: authorization_revoked (this end was interrupted by KeyboardInterrupt)" in capsys.readouterr().err


def test_the_end_of_a_run_waits_for_no_write_that_hangs(monkeypatch, capsys):
    # The lock around the revocation's entry had no limit, in the very case the limit is for.
    _, prover, cred, _, _ = _proven_run(monkeypatch)
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.1)
    monkeypatch.setattr(credential, "RENEWER_END_SECONDS", 0.1)
    monkeypatch.setattr(credential, "STOP_END_SECONDS", 0.1, raising=False)
    prover._stops, cred.owes, cred.revoked_reason, cred._revocation = 1, True, "the proof is gone", {"reason": "the proof is gone"}
    done = []
    with cred._writing:
        import threading

        end = threading.Thread(target=lambda: done.append(prover.finish(cred)), daemon=True)
        end.start()
        end.join(15)
        ended = not end.is_alive()
    end.join(15)
    said = capsys.readouterr().err
    assert ended and set(done[0]) == {"credential_revoke", "authorization_revoked"} and "no legal hold stands" in said


def test_the_limit_at_a_runs_end_covers_the_longest_stop_whose_parts_all_hold_to_their_own():
    # One read of the chain, four sweeps and the relays' exits, then the check's entry twice, the revocation's and the stop's.
    kill = audit.LOCK_SECONDS + 4 * audit.SWEEP_SECONDS + audit.RELAY_EXIT_SECONDS
    assert kill + 4 * audit.LOCK_SECONDS < credential.STOP_END_SECONDS == 600


def test_a_revocation_that_lands_as_a_renewal_is_written_names_the_new_token_too(monkeypatch):
    # It named the token before, so the chain showed the new one alive until it ran out, and an update of
    # the tools was refused for as long.
    from knight import supply

    world, prover, cred, sc, _ = _proven_run(monkeypatch)
    monkeypatch.setattr(cred, "_recheck", lambda: sc)
    real = audit.append

    def landing(engagement, kind, *args, **kwargs):
        entry = real(engagement, kind, *args, **kwargs)
        if kind == "credential_renew":
            # Its entry is in, and its token is not remembered yet.
            cred.revoke("the proof is gone")
        return entry

    monkeypatch.setattr(audit, "append", landing)
    before = cred.token[:8]
    assert cred.renew() is False
    assert [e["token_id"] for e in _kinds("credential_revoke")] == [before, cred.token[:8]] and before != cred.token[:8]
    assert supply._live_credentials(audit.read("eng-1"), world.clock[0]) == []


def test_a_revocation_two_threads_find_owed_is_written_once(monkeypatch):
    # A renewal that gave up on a held lock and the end of the run both found it owed, and both wrote it.
    import threading

    _, _, cred, _, _ = _proven_run(monkeypatch)
    real, inside, both = audit.append, threading.Event(), threading.Event()

    def slow(engagement, kind, *args, **kwargs):
        if kind == "credential_revoke":
            inside.set()
            both.wait(1)
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", slow)
    first = threading.Thread(target=cred.revoke, args=("the scope is gone",))
    first.start()
    assert inside.wait(10)
    second = threading.Thread(target=cred.write_owed)
    second.start()
    second.join(0.3)
    both.set()
    first.join(10)
    second.join(10)
    assert len(_kinds("credential_revoke")) == 1 and cred.owes is False


@pytest.mark.parametrize("answer", ["holds", "gone", "unknown", "not_written"])
def test_a_recheck_asks_the_owner_before_it_reads_the_callback_and_reads_it_whatever_came_back(monkeypatch, answer):
    # The callback is read from the chain, whose lock can be held for a minute, and the owner was asked only after
    # it. A withdrawal must not wait for the pauses of an unknown proof, nor be missed for an entry a full disk refused.
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    order, proof = [], prover.proof
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)

    def asked(scope_doc, entry, fresh=False):
        order.append("owner")
        if answer == "unknown":
            return {"verified": False, "unknown": True, "reason": "no resolver answered"}
        return proof(scope_doc, entry, fresh=fresh)

    if answer == "gone":
        world.records = {}
        world.publish()
    if answer == "not_written":
        _refuse_the_next_check(monkeypatch)
    monkeypatch.setattr(prover, "proof", asked)
    monkeypatch.setattr(prover, "_recheck_authority", lambda scope_doc, sha: order.append("callback"))
    monkeypatch.setattr(prover, "_retry", lambda *a: order.append("asked again"))
    if answer == "gone":
        with pytest.raises(authorize.AuthorizationError, match="no longer holds"):
            prover.recheck(sc)
    elif answer == "not_written":
        with pytest.raises(OSError, match="No space left"):
            prover.recheck(sc)
    else:
        prover.recheck(sc)
    assert order == {"holds": ["owner", "callback"], "gone": ["owner"], "unknown": ["owner", "callback", "asked again"], "not_written": ["owner", "callback"]}[answer]
    assert len(kills) == (answer == "gone")


def _two_owners(monkeypatch, outage=None):
    """A run on two owners' proofs that both held, due again, whose next check the chain does not take. With `outage`, the
    resolvers in it do not answer."""
    targets = ("app.example.test", "shop.example.test")
    sc = letter(targets)
    world = World({rec(name): [value(sc)] for name in targets})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover, killed = world.prover() if outage is None else _outage_prover(world, outage), []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or audit.Killed([], [], [], []))
    for name in targets:
        assert prover.attach(sc, name)["authorization"]["domain_proofs"][name]["verified"]
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    _refuse_the_next_check(monkeypatch)
    return world, prover, sc, killed


def test_a_no_is_heard_though_the_yes_before_it_could_not_be_written(monkeypatch):
    # The first proof held and the chain did not take that answer, so the renewal ended there. The second owner, who
    # had taken the record away, was never asked, and what ran against that target ran on.
    world, prover, sc, killed = _two_owners(monkeypatch)
    world.records = {rec("app.example.test"): [value(sc)]}
    world.publish()
    with pytest.raises(authorize.AuthorizationError, match="shop.example.test no longer holds"):
        prover.recheck(sc)
    assert killed == ["eng-1"]


def test_an_owner_nobody_reaches_goes_stale_though_the_yes_before_it_could_not_be_written(monkeypatch):
    # Decision 0014's bound stands for each proof, whatever became of another one's entry.
    outage: set[str] = set()
    waited: list[float] = []
    world, prover, sc, killed = _two_owners(monkeypatch, outage)
    _fake_waits(world, prover, waited)
    proof, checked = prover.proof, world.clock[0] - prover.recheck_after - timedelta(seconds=1)

    def asked(scope_doc, entry, fresh=False):
        # The resolvers answer for the first owner and for nobody else.
        outage.clear()
        if entry != "app.example.test":
            outage.update({R1, R2})
        return proof(scope_doc, entry, fresh=fresh)

    monkeypatch.setattr(prover, "proof", asked)
    with pytest.raises(authorize.AuthorizationError, match="shop.example.test"):
        prover.recheck(sc)
    assert killed == ["eng-1"] and waited and world.clock[0] <= checked + prover.recheck_after + credential.RENEW_EVERY
    (stop,) = _kinds("authorization_revoked")
    assert (stop["entry"], stop["cause"]) == ("shop.example.test", "proof_stale")


def test_one_call_by_hand_hears_that_no_legal_hold_stands(monkeypatch, capsys):
    # A run says it at its end, and one call has none: no credential's revocation can set the hold either.
    world, prover, _, sc, kills = _proven_run(monkeypatch)
    prover.on_revoke = None
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    with _chain_takes_nothing(monkeypatch, "a_full_disk"), contextlib.suppress(OSError):
        prover.attach(sc, "app.example.test")
    assert len(kills) == 1
    assert "So no legal hold stands: keep the evidence of eng-1 yourself" in capsys.readouterr().err


def test_the_warning_names_the_check_when_its_entry_alone_is_missing(monkeypatch, capsys):
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    world.records = {}
    world.publish()
    world.clock[0] += prover.recheck_after + timedelta(seconds=1)
    _refuse_the_next_check(monkeypatch, times=2)
    assert cred.renew() is False
    # And no credential_renew_failed behind them: the run is stopped, so there is nothing left to renew.
    assert [e["kind"] for e in audit.read("eng-1")][2:] == ["credential_revoke", "authorization_revoked"] and len(kills) == 1
    # What is still owed is written as the run ends.
    assert prover.finish(cred) == [] and [e["kind"] for e in audit.read("eng-1")][4:] == ["authorization_check"]
    [warned] = [line for line in capsys.readouterr().err.splitlines() if line.startswith("warning: ")]
    assert warned.startswith("warning: the audit chain did not take the entry of the check behind this stop, authorization_check; the stop's own is written (")
    assert "No space left" in warned


def test_an_unknown_check_that_could_not_be_written_is_written_before_the_next(monkeypatch):
    outage: set[str] = set()
    world, prover, cred, sc, kills = _proven_run(monkeypatch, outage)
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    _refuse_the_next_check(monkeypatch)
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["unknown"] is True
    assert len(_kinds("authorization_check")) == 1
    outage.clear()
    prover.recheck(sc)
    assert [(c["verified"], c.get("unknown")) for c in _kinds("authorization_check")] == [(True, None), (False, True), (True, None)]
    assert kills == [] and cred.revoked_reason is None


def test_an_answer_that_holds_is_not_kept_when_its_check_cannot_be_written(monkeypatch):
    # The other way round stays as it was: no call runs on a proof the chain never took.
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    real = audit.append

    def held(engagement, kind, *args, **kwargs):
        if kind == "authorization_check":
            raise audit.LockTimeout("the chain lock was held for 60 seconds")
        return real(engagement, kind, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(audit, "append", held)
        with pytest.raises(audit.LockTimeout):
            prover.attach(sc, "app.example.test")
    asked = world.queries()
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    assert world.queries() > asked and len(_kinds("authorization_check")) == 1


def test_a_revocation_waits_for_no_renewal_that_waits_for_the_chain(monkeypatch):
    # The renewal wrote its entry under the credential's lock, and a revocation took that lock before it held.
    import threading
    import time

    assert audit.LOCK_SECONDS == 60.0
    world, prover, cred, sc, kills = _proven_run(monkeypatch)
    done = []
    holder = _held_chain()
    try:
        # The recheck reads the chain, so the renewal stands in for one that is past it.
        monkeypatch.setattr(cred, "_recheck", lambda: sc)
        renewal = threading.Thread(target=lambda: done.append(cred.renew()), daemon=True)
        renewal.start()
        time.sleep(0.3)
        stop = threading.Thread(target=lambda: cred.revoke("the proof is gone", kills=True, cause="proof_stale"), daemon=True)
        stop.start()
        until = time.monotonic() + 3
        while cred.revoked_reason is None and time.monotonic() < until:
            time.sleep(0.01)
        held = cred.revoked_reason
        killed = cred.killed() if held is not None else None
        waiting = renewal.is_alive() and stop.is_alive()
    finally:
        os.close(holder)
    renewal.join(20)
    stop.join(20)
    assert held == "the proof is gone" and killed == ("proof_stale", "the proof is gone")
    assert waiting, "neither of the two waited for the lock, so this shows nothing"
    # And the renewal that was waiting renews nothing any more.
    assert done == [False] and _kinds("credential_renew") == [] and len(_kinds("credential_revoke")) == 1


def test_a_remembered_proof_ends_at_the_records_own_expiry(monkeypatch):
    # A record that expires at 12:05 is not reused at 12:50, even with a long recheck window.
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc, "2026-10-15T12:05:00Z")]})
    prover = world.prover(recheck=60)
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    world.clock[0] += timedelta(minutes=50)
    proof = prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert not proof["verified"] and "it expired at 2026-10-15T12:05:00Z" in proof["reason"]
    # The credential's check sees an expired answer as due too, inside the window.
    world2 = World({rec("app.example.test"): [value(sc, "2026-10-15T12:05:00Z")]})
    second = world2.prover(recheck=60)
    second.attach(sc, "app.example.test")
    world2.clock[0] += timedelta(minutes=10)
    with pytest.raises(authorize.AuthorizationError, match="it expired"):
        second.recheck(sc)


def test_a_due_check_that_still_holds_keeps_the_run_going():
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    prover = world.prover()
    prover.attach(sc, "app.example.test")
    world.clock[0] += prover.recheck_after
    asked = world.queries()
    assert prover.recheck(sc) is sc and world.queries() > asked


def _resigned_run(monkeypatch, killed: list[str], down: set[str] | None = None) -> tuple[World, authorize.Prover, credential.RunCredential, dict, dict]:
    """An internal mode call whose name's proof held under summary S1, then the scope file signed again as S2 with a
    longer window and the default recheck interval, so the run credential's renewal verifies S2 from disk while the
    running call still stands on S1. S1 signs a recheck interval shorter than S2's, so a proof of S1 is due before a
    proof of S2 would be. With `down`, the prover cannot reach a resolver whose address is in it."""
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    s1 = internal_scope(token=LABEL, recheck_minutes=2)
    s2 = {**s1, "window": {**s1["window"], "end": "2026-10-21T00:00:00Z"},
          "authorization": {k: v for k, v in s1["authorization"].items() if k != "recheck_minutes"}}
    assert authorize.summary_sha256(s1) != authorize.summary_sha256(s2)
    world = World({rec("app.example.test"): [value(s1)]})
    prover = world.prover() if down is None else _outage_prover(world, down)
    assert prover.after(s1) < prover.after(s2)
    checked = prover.attach_address(prover.attach(s1, "app.example.test"), ADDR, host="app.example.test")["authorization"]
    assert checked["domain_proofs"]["app.example.test"]["verified"] is True
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(s2))
    prover.on_revoke = cred.revoke
    return world, prover, cred, s1, s2


def _asked_since(world: World, before: list[int]) -> set[str]:
    return {name for r, start in zip(world.resolvers, before, strict=True) for name, _ in r.queries[start:]}


def test_a_re_signed_scope_still_rechecks_the_proofs_the_running_call_holds(monkeypatch):
    # The renewal took due proofs only from the summary of the scope on disk, so once the file
    # was signed again with another summary, outside letter mode, the running call's proofs were never asked about again
    # and a deleted owner's record let it run to its end. Failed before: recheck(S2) asked nothing and did not raise.
    killed: list[str] = []
    world, prover, cred, s1, s2 = _resigned_run(monkeypatch, killed)
    world.records = {}
    world.publish()
    world.clock[0] += prover.after(s1)
    before = [len(r.queries) for r in world.resolvers]
    with pytest.raises(authorize.AuthorizationError, match="the owner's proof for app.example.test no longer holds: no owner's record"):
        prover.recheck(s2)
    assert rec("app.example.test") + "." in _asked_since(world, before)
    assert cred.revoked_reason is not None and cred.revoked_reason.startswith("the owner's proof for app.example.test no longer holds")
    assert killed == ["eng-1"]
    assert [e["data"]["entry"] for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"] == ["app.example.test"]


def test_a_re_signed_scope_whose_running_proof_still_holds_keeps_the_run_going(monkeypatch):
    # The proof is checked with the scope it was cached for, S1, whose record the owner still publishes, never with S2,
    # whose summary no record names. Failed before: recheck(S2) asked nothing about the S1 proof.
    killed: list[str] = []
    world, prover, cred, s1, s2 = _resigned_run(monkeypatch, killed)
    world.clock[0] += prover.after(s1)
    before = [len(r.queries) for r in world.resolvers]
    assert prover.recheck(s2) is s2
    assert rec("app.example.test") + "." in _asked_since(world, before)
    assert cred.revoked_reason is None and killed == []
    assert not [e for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]


# A proof of S1 that goes unknown at a renewal verifying S2 is asked again with S1, the
# scope its summary was cached for. These pass on the branch and fail on the mutant that retries with S2: there the
# owner's S1 record reads as a record for another scope, so a run whose proof still holds is revoked, and a proof that
# stays unknown ends in "no answer is remembered" where it goes stale.
def test_a_re_signed_scope_retries_an_unknown_running_proof_with_its_own_scope(monkeypatch):
    killed: list[str] = []
    down: set[str] = set()
    world, prover, cred, s1, s2 = _resigned_run(monkeypatch, killed, down)
    waited: list[float] = []
    _fake_waits(world, prover, waited, after=down.clear)
    down.update({R1, R2})
    world.clock[0] += prover.after(s1)
    assert prover.recheck(s2) is s2
    assert waited == [authorize.RETRY_SECONDS[0]]
    assert cred.revoked_reason is None and killed == []
    assert not _kinds("authorization_revoked")


def test_a_re_signed_scope_stops_a_running_proof_still_unknown_at_the_bound_as_stale(monkeypatch):
    killed: list[str] = []
    down: set[str] = set()
    world, prover, cred, s1, s2 = _resigned_run(monkeypatch, killed, down)
    _fake_waits(world, prover, [])
    down.update({R1, R2})
    world.clock[0] += prover.after(s1)
    with pytest.raises(authorize.AuthorizationError, match="proof_stale"):
        prover.recheck(s2)
    assert cred.revoked_reason is not None and "proof_stale" in cred.revoked_reason and killed == ["eng-1"]
    (revoked,) = _kinds("authorization_revoked")
    assert revoked["cause"] == "proof_stale" and revoked["entry"] == "app.example.test"


# Each summary is rechecked with the latest scope signed for it. Failed before: the
# prover kept the first scope seen for a summary, so after S1 was signed again as S1', with the same summary and a host
# dropped from well_known, and then as S2, the recheck read S1 and the served file kept proving the dropped host.
def test_a_same_summary_re_sign_is_what_the_later_recheck_of_that_summary_reads(monkeypatch):
    killed: list[str] = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    s1 = internal_scope(token=LABEL, well_known=[HOST])
    narrowed = {**s1, "authorization": {k: v for k, v in s1["authorization"].items() if k != "well_known"}}
    s2 = {**narrowed, "window": {**narrowed["window"], "end": "2026-10-21T00:00:00Z"}}
    assert authorize.summary_sha256(narrowed) == authorize.summary_sha256(s1) != authorize.summary_sha256(s2)
    world = reverse_world({rec(HOST): [value(s1)]}, served=served(s1))
    prover = world.prover()
    checked = prover.attach_address(prover.attach(s1, HOST), ADDR, host=HOST)["authorization"]
    proof = checked["address_proofs"][ADDR]
    assert proof["verified"] is True and proof["method"] == "served"
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(s2))
    prover.on_revoke = cred.revoke
    # The renewal before any proof is due reads S1' from disk, then the file is signed again as S2.
    world.clock[0] += prover.after(s1) / 2
    assert prover.recheck(narrowed) is narrowed and killed == []
    world.clock[0] += prover.after(s1)
    with pytest.raises(authorize.AuthorizationError, match="is not listed under authorization.well_known"):
        prover.recheck(s2)
    assert cred.revoked_reason is not None and killed == ["eng-1"]
    assert [e["entry"] for e in _kinds("authorization_revoked")] == [f"address:{ADDR}|{HOST}"]


# A call's own check never replaces the scope a renewal kept for its summary. Passes on
# the branch and fails on the mutant that lets _settle store any call's scope: a call that started before the
# same-summary re-sign still carries S1, checks its due proofs with S1, and the kept scope goes back to S1, so the
# recheck under S2 lets the served file keep proving the host S1' dropped from well_known.
def test_a_call_still_carrying_the_old_scope_never_replaces_the_one_a_renewal_kept(monkeypatch):
    killed: list[str] = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or ["c1"])
    s1 = internal_scope(token=LABEL, well_known=[HOST])
    narrowed = {**s1, "authorization": {k: v for k, v in s1["authorization"].items() if k != "well_known"}}
    s2 = {**narrowed, "window": {**narrowed["window"], "end": "2026-10-21T00:00:00Z"}}
    assert authorize.summary_sha256(narrowed) == authorize.summary_sha256(s1) != authorize.summary_sha256(s2)
    world = reverse_world({rec(HOST): [value(s1)]}, served=served(s1))
    prover = world.prover()
    prover.attach_address(prover.attach(s1, HOST), ADDR, host=HOST)
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(s2))
    prover.on_revoke = cred.revoke
    world.clock[0] += prover.after(s1) / 2
    assert prover.recheck(narrowed) is narrowed
    # Once its proofs are due, the call that still carries S1 checks them again with S1, for which the file still holds.
    world.clock[0] += prover.after(s1)
    asked = world.queries()
    again = prover.attach_address(prover.attach(s1, HOST), ADDR, host=HOST)["authorization"]["address_proofs"][ADDR]
    assert world.queries() > asked and again["verified"] is True and again["method"] == "served" and killed == []
    world.clock[0] += prover.after(s1)
    with pytest.raises(authorize.AuthorizationError, match="is not listed under authorization.well_known"):
        prover.recheck(s2)
    assert cred.revoked_reason is not None and killed == ["eng-1"]
    assert [e["entry"] for e in _kinds("authorization_revoked")] == [f"address:{ADDR}|{HOST}"]


# --- An owner's proof Knight could not check is unknown (decision 0014, NEW-1.6-2) ---
# Each test below failed before its change, but the pin.


def _outage_prover(world: World, down: set[str], recheck: int | None = None, public_key: Path | None = None) -> authorize.Prover:
    """A prover over the World where every address in `down` cannot be reached, as doh.https says of a refused connection."""

    def fetch(url, body, headers):
        if url in down:
            raise doh.DnsTransportError(f"cannot reach {url}: [Errno 61] Connection refused")
        return world.web(url, body, headers)

    def fetch_at(address, name, path, headers):
        # A file fetched from an address is down when its address or its URL is (A069: a host's file comes from its address).
        url = f"https://{name}{path}"
        if address in down or url in down:
            raise doh.DnsTransportError(f"cannot reach {url}: [Errno 61] Connection refused")
        return world.web.at(address, name, path, headers)

    return authorize.Prover(fetch=fetch, fetch_at=fetch_at, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors(), recheck=recheck,
                            public_key=public_key)


def _fake_waits(world: World, prover: authorize.Prover, waited: list[float], after: Callable[[], None] | None = None) -> None:
    """The prover's backoff waits move the World's clock instead of sleeping, and `after` runs once each wait ends."""

    def wait(seconds: float) -> bool:
        waited.append(seconds)
        world.clock[0] += timedelta(seconds=seconds)
        if after is not None:
            after()
        return False

    prover.wait = wait


def _kinds(kind: str) -> list[dict]:
    return [e["data"] for e in audit.read("eng-1") if e["kind"] == kind]


def test_only_a_check_knight_could_not_make_is_unknown(own_quiet):
    # Unknown only when every failure is transport. An answer any resolver gives that refuses (no record, another
    # scope, an expired record) is a validated negative, and a DNSSEC failure beside a transport one is the zone's.
    sc = letter()
    holding = World({rec("app.example.test"): [value(sc)]})
    assert _outage_prover(holding, {R1, R2}).check(sc, "app.example.test")["unknown"] is True
    # One resolver holds and the other could not be asked: the agreement is not known yet.
    assert _outage_prover(holding, {R2}).check(sc, "app.example.test")["unknown"] is True
    for world in (World(), World({rec("app.example.test"): [value(sc, "2026-10-15T11:00:00Z")]}), World({rec("app.example.test"): [value(letter(("other.example.test",)))]})):
        proof = _outage_prover(world, {R2}).check(sc, "app.example.test")
        assert proof["verified"] is False and "unknown" not in proof, proof
    dnssec = World({rec("app.example.test"): [value(sc)]}, tampers=(_strip_txt_signatures, None))
    assert "unknown" not in _outage_prover(dnssec, {R2}).check(sc, "app.example.test")
    # The file on one host and the registry: a fetch that cannot be made is unknown, an HTTP answer is not.
    wk = wk_letter(well_known=["app.example.test"])
    assert _outage_prover(wk_world({}), {WK}).check(wk, "app.example.test")["unknown"] is True
    assert "unknown" not in _outage_prover(wk_world({(WK_ADDR, "app.example.test"): (503, {}, b"")}), set()).check(wk, "app.example.test")
    # A public range: its reverse zone decides (3A/3). Resolvers that cannot be asked leave it unknown; a registry that
    # cannot be reached does not, since the registry's answer is supporting evidence only.
    assert _outage_prover(World(), {R1, R2}).check(attested(), "203.0.113.0/28")["unknown"] is True
    assert "unknown" not in _outage_prover(World(), {RDAP}).check(attested(), "203.0.113.0/28")


def _strip_txt_signatures(query, resp):
    if query.question[0].rdtype == dns.rdatatype.TXT:
        resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
    return resp


@pytest.mark.parametrize("down", [{R2}, {R1, R2}], ids=["one resolver", "every resolver"])
def test_a_resolver_blip_at_recheck_kills_nothing(monkeypatch, down):
    # Slice 1.6 exit criterion (P13): one resolver that did not answer at the due recheck revoked the run credential
    # and killed every container. The resolvers answer again by the first retry, five seconds later.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    outage: set[str] = set()
    prover = _outage_prover(world, outage)
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    waited: list[float] = []
    _fake_waits(world, prover, waited, after=outage.clear)
    outage.update(down)
    world.clock[0] += prover.recheck_after
    assert cred.renew() is True
    assert cred.revoked_reason is None and killed == []
    assert waited == [5]
    (unknown,) = _kinds("proof_unknown")
    assert unknown["entry"] == "app.example.test" and "cannot reach" in unknown["reason"]
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]


@pytest.mark.parametrize("error", [audit.LockTimeout("the chain lock was held for 60 seconds"), OSError(28, "No space left on device")], ids=["lock", "disk"])
def test_a_proof_unknown_entry_that_cannot_be_written_is_written_by_the_next_check(monkeypatch, error):
    # The transition was marked before an unguarded append, so a lock timeout or a full disk
    # escaped attach, which never raises, and no later check wrote the proof_unknown entry for that transition.
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    outage: set[str] = set()
    prover = _outage_prover(world, outage)
    assert prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]["verified"]
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    append = audit.append
    fails = [error]

    def flaky(engagement, kind, data, *a, **k):
        if kind == authorize.PROOF_UNKNOWN and fails:
            raise fails.pop()
        return append(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", flaky)
    first = prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert first["unknown"] is True and _kinds("proof_unknown") == []
    again = prover.attach(sc, "app.example.test")["authorization"]["domain_proofs"]["app.example.test"]
    assert again["unknown"] is True
    (unknown,) = _kinds("proof_unknown")
    assert unknown["entry"] == "app.example.test"


def test_a_proof_unknown_entry_that_never_writes_still_stops_the_run_at_the_bound(monkeypatch):
    # The owed entry keeps the proof unknown, so its retries and its stop at the bound go on while the chain fails.
    stops = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: stops.append(world.clock[0]) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    outage: set[str] = set()
    prover = _outage_prover(world, outage)
    prover.attach(sc, "app.example.test")
    held = world.clock[0]
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    _fake_waits(world, prover, [])
    append = audit.append

    def failing(engagement, kind, data, *a, **k):
        if kind == authorize.PROOF_UNKNOWN:
            raise audit.LockTimeout("the chain lock was held for 60 seconds")
        return append(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", failing)
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    cred.renew()
    (stop,) = stops
    assert stop <= held + prover.recheck_after + credential.RENEW_EVERY
    assert "proof_stale" in cred.revoked_reason


@pytest.mark.parametrize("configured", [None, 15])
@pytest.mark.parametrize("phase", [0, 1, 30, 59])
def test_a_sustained_outage_stops_running_work_at_recheck_plus_one_renewal(monkeypatch, configured, phase):
    # Both sides of decision 0014's bound, on the fake clock. Renewals come a minute after the last one ended, as
    # credential.Renewer runs them, `phase` seconds out of step with the last answer that held. The stop lands no later
    # than that answer plus the recheck interval plus one renewal, and no earlier than the first due renewal, where a
    # deleted record stops the same run. The retries at 5, 10 and 20 seconds run inside that renewal while each, with
    # one more whole check, fits.
    stops = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: stops.append(world.clock[0]) or ["c1"])
    sc = letter(**({"recheck_minutes": configured} if configured is not None else {}))
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    outage: set[str] = set()
    prover = _outage_prover(world, outage, recheck=configured)
    prover.attach(sc, "app.example.test")
    held = world.clock[0]
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    waited: list[float] = []
    _fake_waits(world, prover, waited)
    outage.update({R1, R2})
    world.clock[0] = held + timedelta(seconds=phase)
    ticks = []
    while cred.revoked_reason is None and len(ticks) < 100:
        world.clock[0] += credential.RENEW_EVERY
        ticks.append(world.clock[0])
        cred.renew()
    bound = held + prover.after(sc) + credential.RENEW_EVERY
    first_due = next(t for t in ticks if t - held >= prover.after(sc))
    expected, at = [], first_due
    for pause in (5, 10, 20):
        # Each retry also keeps room for one whole check through both resolvers, though the checks here take no time.
        if at + timedelta(seconds=pause + 2 * doh.DEADLINE_SECONDS) > bound:
            break
        expected.append(pause)
        at += timedelta(seconds=pause)
    assert ticks[-1] == first_due and waited == expected
    (stop,) = stops
    assert first_due <= stop == at <= bound
    assert "proof_stale" in cred.revoked_reason and cred.killed() == ("proof_stale", cred.revoked_reason)
    (revoked,) = _kinds("authorization_revoked")
    assert revoked["cause"] == "proof_stale" and revoked["containers_killed"] == ["c1"]
    assert _kinds("credential_revoke")[0]["cause"] == "proof_stale"
    # One entry for the change from holding to unknown, never one per retry.
    assert len(_kinds("proof_unknown")) == 1
    assert len(_kinds("authorization_check")) == 2 + len(waited)



# The signed interval rules the renewal path when knight.toml says nothing. A scope signs 3 minutes and the
# config leaves the default 5; the stop lands within the signed 3 minutes plus one renewal, never at the config's 5.
# Failed before (as a mutant): Prover.recheck's window from recheck_after, and _stale_at from recheck_after, each
# moved the stop to 5 or 6 minutes and every test still passed, since each one signed what the config allowed.
def test_a_deleted_record_stops_at_the_signed_recheck_when_knight_toml_sets_none(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter(recheck_minutes=3)
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(recheck=None)
    prover.attach(sc, "app.example.test")
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc))
    prover.on_revoke = cred.revoke
    world.records = {}
    world.publish()
    deleted = world.clock[0]
    renewals = 0
    while cred.revoked_reason is None and renewals < 20:
        renewals += 1
        world.clock[0] = deleted + renewals * credential.RENEW_EVERY
        cred.renew()
    assert timedelta(minutes=3) <= world.clock[0] - deleted <= timedelta(minutes=3) + credential.RENEW_EVERY
    assert "no longer holds: no owner's record" in cred.revoked_reason and killed == ["eng-1"]


@pytest.mark.parametrize("phase", [0, 1, 30, 59])
def test_a_sustained_outage_stops_at_the_signed_recheck_when_knight_toml_sets_none(monkeypatch, phase):
    stops = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: stops.append(world.clock[0]) or ["c1"])
    sc = letter(recheck_minutes=3)
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    outage: set[str] = set()
    prover = _outage_prover(world, outage, recheck=None)
    prover.attach(sc, "app.example.test")
    held = world.clock[0]
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    _fake_waits(world, prover, [])
    outage.update({R1, R2})
    world.clock[0] = held + timedelta(seconds=phase)
    renewals = 0
    while cred.revoked_reason is None and renewals < 20:
        renewals += 1
        world.clock[0] += credential.RENEW_EVERY
        cred.renew()
    (stop,) = stops
    assert held + timedelta(minutes=3) <= stop <= held + timedelta(minutes=3) + credential.RENEW_EVERY
    assert "proof_stale" in cred.revoked_reason


@pytest.mark.parametrize("phase", [0, 1, 20, 21, 30, 59])
def test_a_slow_outage_stops_running_work_by_the_bound(monkeypatch, phase):
    # Each check of a blackholed resolver waits doh.DEADLINE_SECONDS before it fails, so a
    # check through two resolvers takes 40 seconds. The clock moves by that much in each check here, and renewals tick
    # at a fixed rate as credential.Renewer runs them. A retry runs only when its pause and one more such check fit by
    # the bound, so the stop lands no later than the last holding answer plus recheck_after plus one renewal.
    # One case is outside that: the renewal that first finds the proof due can come so late (more than about 20 seconds
    # after the due time, phases 21 to 59) that its first check, already in flight at the bound, ends after it. Only a
    # check in flight finishes late, so the stop is then no later than the bound plus one whole check; it is never
    # later than the bound when that first check ends by it. Whether to bound that first check is an owner question.
    stops = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: stops.append(world.clock[0]) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    down: set[str] = set()

    def fetch(url, body, headers):
        if url in down:
            world.clock[0] += timedelta(seconds=doh.DEADLINE_SECONDS)
            raise doh.DnsTransportError(f"{url} did not answer within {doh.DEADLINE_SECONDS} seconds")
        return world.web(url, body, headers)

    prover = authorize.Prover(fetch=fetch, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())
    prover.attach(sc, "app.example.test")
    held = world.clock[0]
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    _fake_waits(world, prover, [])
    down.update({R1, R2})
    tick = held + timedelta(seconds=phase)
    ticks = []
    while cred.revoked_reason is None and tick - held < timedelta(hours=2):
        tick += credential.RENEW_EVERY
        world.clock[0] = max(world.clock[0], tick)
        ticks.append(world.clock[0])
        cred.renew()
    bound = held + prover.recheck_after + credential.RENEW_EVERY
    one_check = timedelta(seconds=2 * doh.DEADLINE_SECONDS)
    first_due = next(t for t in ticks if t - held >= prover.recheck_after)
    (stop,) = stops
    assert stop <= bound + one_check, (stop - bound).total_seconds()
    if first_due + one_check <= bound:
        # No first check in flight crosses the bound, and no retry runs past it.
        assert stop <= bound, (stop - bound).total_seconds()
    assert "proof_stale" in cred.revoked_reason


def test_a_run_that_ends_during_the_last_retry_kills_and_revokes_nothing(monkeypatch):
    # The run ended while the last retry's check ran, and the proof still went stale: the credential
    # was revoked and every container of the engagement killed, which can be another run's on the same engagement.
    stops = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: stops.append(world.clock[0]) or ["c1"])
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    outage: set[str] = set()
    prover = _outage_prover(world, outage)
    prover.attach(sc, "app.example.test")
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc), sc)
    prover.on_revoke = cred.revoke
    ended: list[bool] = []
    # As the dispatcher wires it: the prover asks whether the run is over.
    prover.ended = lambda: bool(ended)
    waited: list[float] = []

    def end_after_the_last_pause():
        # The last retry that fits with room for one whole check after it is the second, at 10 seconds.
        if len(waited) == 2:
            ended.append(True)
            cred.end()

    _fake_waits(world, prover, waited, after=end_after_the_last_pause)
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    cred.renew()
    assert waited == [5, 10]
    assert stops == [] and cred.revoked_reason is None
    assert _kinds("authorization_revoked") == [] and _kinds("credential_revoke") == []


def test_an_unknown_proof_beside_a_refused_one_is_not_only_unknown():
    # A target under two scope entries, one proof unknown (the resolvers cannot be reached) and one
    # a validated negative (a range wider than one reverse zone), read as only unknown, so the gate's one owner reason
    # went uncounted.
    both = letter(targets=("198.18.0.0/28", WIDE))
    attached = _outage_prover(World(), {R1, R2}).attach(both, "198.18.0.5")
    proofs = attached["authorization"]["domain_proofs"]
    assert proofs["198.18.0.0/28"]["unknown"] is True and "unknown" not in proofs[WIDE]
    assert authorize.only_unknown(attached) is False
    alone = _outage_prover(World(), {R1, R2}).attach(attested(), "203.0.113.5")
    assert authorize.only_unknown(alone) is True

# --- the file on one host ----------------------------------------------------------------


WK = "https://app.example.test/.well-known/knight-authorization.txt"
# The address the name of a host under well_known resolves to, which its file is fetched from (A069). It is
# documentation space, which the screen opens only when a scope target covers it, so wk_letter's scope names it.
WK_ADDR = "203.0.113.80"


def wk_letter(targets=("app.example.test",), **auth) -> dict:
    return letter(targets=(*targets, WK_ADDR), **auth)


def wk_world(served: dict, address: str = WK_ADDR, name: str = "app.example.test", records=None, **kw) -> World:
    """A World where `name` resolves to `address` and the server there answers as `served` says."""
    world = World(records, served=served, **kw)
    world.address(name, address)
    return world


@pytest.fixture
def own_quiet(monkeypatch):
    """This machine's own networks read as none, so a host's own file is screened with no interface read (A069)."""
    monkeypatch.setattr(authorize, "host_networks", lambda: [])


@pytest.mark.parametrize(
    ("page", "verified", "reason"),
    [
        ("ok", True, None),
        ((404, {}, b""), False, f"{WK} answered HTTP 404"),
        ((200, {}, b"x" * 5000), False, "is larger than 4096 bytes"),
        ((200, {}, b"hello"), False, "it holds no v=knight1 record"),
        (doh.DnsError("cannot reach it"), False, "cannot reach it"),
    ],
)
def test_the_well_known_file(page, verified, reason, own_quiet):
    # Every fetch, including a failed one, lands in the audit chain.
    sc = wk_letter(well_known=["App.Example.Test"])
    if page == "ok":
        page = (200, {}, (value(sc) + "\n").encode())
    world = wk_world({(WK_ADDR, "app.example.test"): page})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] is verified and proof["method"] == "well_known"
    if verified:
        assert proof["dnssec"] == "not_applicable" and proof["resolvers"] == []
    else:
        assert reason in proof["reason"]
    # The owner's DNS record is looked for first; with none, the file decides, and its fetch is recorded last.
    assert world.queries() > 0
    entry = [e for e in audit.read("eng-1") if e["kind"] == "authorization_check"][-1]
    assert entry["data"]["lookups"][-1]["name"] == WK and entry["data"]["lookups"][-1]["address"] == WK_ADDR
    # The file comes from the address Knight's resolvers gave the name, never by name through the system's lookup.
    assert world.web.dialled == [(WK_ADDR, "app.example.test", authorize.WELL_KNOWN_PATH)] and WK not in world.web.fetched


SCREENED = "Knight fetches a file of app.example.test only from an address its resolvers agree on and the scope's lists allow: "


# The file of a host under well_known was fetched
# by name through this machine's own lookup, with no screen, so a host whose name points at an address the scope
# excludes or flags as a decoy, at one on the never-connect list or at this machine's own, was dialled for it before the
# gate's first word, by every caller of the prover (knight run, gate check, plan, verify). Every answer of both
# families and every alias is held to the screen now. Failed before its change: the file was fetched and the proof held.
@pytest.mark.parametrize("case", ["excluded", "decoy", "excluded AAAA beside a clean A", "decoy alias", "link-local", "cloud metadata", "this machine's own"])
def test_the_file_of_a_host_under_well_known_is_never_fetched_from_an_address_the_screen_refuses(case, monkeypatch):
    sc = wk_letter(well_known=["app.example.test"])
    file = (200, {}, (value(sc) + "\n").encode())
    world = World(pages={WK: file}, served={(WK_ADDR, "app.example.test"): file})
    name, ips, said = "app.example.test", [WK_ADDR], f"'app.example.test' resolves to or through {WK_ADDR}, which the scope excludes"
    own_list: list[authorize.OwnNetwork] = []
    if case == "excluded":
        sc["excluded"] = [WK_ADDR]
    elif case == "decoy":
        sc["flagged_decoys"] = [WK_ADDR]
        said = f"'app.example.test' resolves to or through {WK_ADDR}, which the scope flags as a decoy, lane stops"
    elif case == "excluded AAAA beside a clean A":
        ips, sc["excluded"] = [WK_ADDR, "2001:db8::80"], ["2001:db8::80"]
        said = "'app.example.test' resolves to or through 2001:db8::80, which the scope excludes"
    elif case == "decoy alias":
        world.alias("app.example.test", "decoy.example.test")
        name, sc["flagged_decoys"] = "decoy.example.test", ["decoy.example.test"]
        said = "'app.example.test' resolves to or through decoy.example.test, which the scope flags as a decoy, lane stops"
    elif case in {"link-local", "cloud metadata"}:
        address, kind = ("169.254.169.254", "link-local") if case == "link-local" else ("100.100.100.200", "a cloud metadata address")
        ips, said = [address], f"'app.example.test' resolves to {address}, {kind}, which no target off the lab can be; Knight does not connect to it"
        world.web.served[(address, "app.example.test")] = file
    else:
        own_list, said = [own(f"{WK_ADDR}/32", "address")], ""
    monkeypatch.setattr(authorize, "host_networks", lambda: own_list)
    world.address(name, *ips)
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] is False and SCREENED + said in proof["reason"] and "unknown" not in proof, proof
    assert world.web.dialled == [] and WK not in world.web.fetched


def test_a_host_under_well_known_whose_name_points_at_a_decoy_carries_the_lane_stop_on_its_proof(own_quiet):
    # The file is not fetched, and the proof does not end the call early: it carries
    # the decoy, so the call still stops its lane, as the run loop's screen would have stopped it (run._execute
    # refuse_gate). A refusal that is no decoy carries nothing.
    sc = wk_letter(well_known=["app.example.test"])
    sc["flagged_decoys"] = [WK_ADDR]
    world = wk_world({(WK_ADDR, "app.example.test"): (200, {}, (value(sc) + "\n").encode())})
    prover = world.prover()
    attached = prover.attach(sc, "app.example.test")
    proof = attached["authorization"]["domain_proofs"]["app.example.test"]
    assert proof["decoy"] is True and proof["verified"] is False and world.web.dialled == []
    assert prover.decoy_reason(attached, "app.example.test") == proof["reason"]
    assert proof["reason"].startswith(SCREENED) and "which the scope flags as a decoy, lane stops" in proof["reason"]
    sc["flagged_decoys"], sc["excluded"] = [], [WK_ADDR]
    excluded = world.prover().attach(sc, "app.example.test")
    assert "decoy" not in excluded["authorization"]["domain_proofs"]["app.example.test"]
    assert prover.decoy_reason(excluded, "app.example.test") is None


def test_the_file_of_a_host_under_well_known_is_unknown_while_this_machines_networks_cannot_be_read(monkeypatch):
    # An outage on Knight's side stays unknown, never the target's refusal.
    def unread():
        raise authorize.AuthorizationError("cannot read this machine's own addresses: ip is not in /usr/sbin:/usr/bin:/sbin:/bin")

    monkeypatch.setattr(authorize, "host_networks", unread)
    sc = wk_letter(well_known=["app.example.test"])
    world = wk_world({(WK_ADDR, "app.example.test"): (200, {}, (value(sc) + "\n").encode())})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] is False and proof["unknown"] is True and proof["reason"].startswith(SCREENED), proof
    assert world.web.dialled == []


def test_the_file_of_a_host_under_well_known_whose_name_has_no_address_is_never_fetched(own_quiet):
    sc = wk_letter(well_known=["app.example.test"])
    file = (200, {}, (value(sc) + "\n").encode())
    world = World(pages={WK: file}, served={(WK_ADDR, "app.example.test"): file})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] is False and proof["reason"].startswith(SCREENED), proof
    assert "unknown" not in proof and world.web.dialled == [] and WK not in world.web.fetched


# --- attested addresses -----------------------------------------------------------------


RDAP = "https://rdap.apnic.net/ip/203.0.113.0"


def rdap_doc(name="EXAMPLE-NET", fn="Example Hosting Inc.", start="203.0.113.0", end="203.0.113.255", cidrs=None):
    block = {"startAddress": start, "endAddress": end} if start else {}
    if cidrs is not None:
        block["cidr0_cidrs"] = cidrs
    return json.dumps({"handle": "NET-203-0-113-0-1", "name": name, **block, "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", fn]]]},
        {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]},
        "junk",
    ]}).encode()


def attested(owner: str = "Example Hosting") -> dict[str, object]:
    return letter(targets=("203.0.113.0/28",), attested=[{"range": "203.0.113.0/28", "owner": owner, "statement": "the letter names this owner", "cloud_account": "acct-1"}])


def test_an_attested_range_is_checked_against_the_registry():
    sc = attested()
    world = World(pages={RDAP: (200, {}, rdap_doc())})
    proof = proofs_for(world, sc, "203.0.113.5")["203.0.113.0/28"]
    # A person attested it and the registry agreed: never marked verified, and for a public range kept as
    # supporting evidence only.
    assert proof["attested"] is False and proof["verified"] is False and proof["method"] == "attested"
    assert proof["cloud_account"] == "acct-1" and proof["supporting"]["registry_blocks"] == ["203.0.113.0/24"]
    assert proof["supporting"]["rdap"]["entities"] == [_sha("Example Hosting Inc.")] and proof["attested_owner"] == "Example Hosting"


@pytest.mark.parametrize(
    ("sc", "pages", "reason"),
    [
        # A public range with no attestation: its reverse zone record is what it needs (3A/3).
        (letter(targets=("203.0.113.0/28",)), {}, "no owner's record in the reverse DNS zone at"),
        (attested("Someone Else"), {RDAP: (200, {}, rdap_doc())}, "names 'Someone Else', but RDAP lists a network name of 11 characters with SHA-256 "),
        (attested(), {RDAP: (404, {}, b"")}, f"RDAP lookup {RDAP} answered HTTP 404"),
        (attested(), {RDAP: (200, {}, b"<html>")}, "did not return JSON"),
        (attested(), {RDAP: doh.DnsError("registry down")}, "registry down"),
        (attested(), {RDAP: (302, {"location": "https://evil.test/ip/203.0.113.0"}, b"")}, "answered HTTP 302"),
        # The registry's block must hold the whole attested range.
        (attested(), {RDAP: (200, {}, rdap_doc(start="203.0.113.0", end="203.0.113.7"))}, "reaches outside the registry block RDAP gives for it (203.0.113.0/29)"),
        (attested(), {RDAP: (200, {}, rdap_doc(start=None))}, "reaches outside the registry block RDAP gives for it (no address range)"),
        # A fragment of a name is not the owner.
        (attested("e"), {RDAP: (200, {}, rdap_doc())}, "at least 3 characters"),
        (attested(" "), {RDAP: (200, {}, rdap_doc())}, "at least 3 characters"),
        (attested("Hostin"), {RDAP: (200, {}, rdap_doc())}, "names 'Hostin'"),
    ],
)
def test_attestation_refusals(sc, pages, reason):
    proof = proofs_for(World(pages=pages), sc, "203.0.113.5")["203.0.113.0/28"]
    assert not authorize.holds(proof) and reason in proof["reason"]


def test_a_cidr0_block_from_the_registry_covers_the_range():
    doc = rdap_doc(start=None, cidrs=[{"v4prefix": "203.0.113.0", "length": 26}, {"junk": 1}, "junk"])
    proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert proof["supporting"]["registry_blocks"] == ["203.0.113.0/26"]


def _many_blocks(cover: bool) -> tuple[bytes, list[str]]:
    """An RDAP answer listing 1,200 cidr0 blocks, which fits the 64 KiB a fetch reads, and their canonical sorted list."""
    cidrs: list[object] = [{"v4prefix": f"198.18.{i // 256}.{i % 256}", "length": 32} for i in range(1200)]
    if cover:
        cidrs.append({"v4prefix": "203.0.113.0", "length": 24})
    doc = json.dumps({"handle": "NET-203-0-113-0-1", "name": "EXAMPLE-NET", "cidr0_cidrs": cidrs, "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting Inc."]]]}]}).encode()
    assert len(doc) < doh.DOH_LIMIT
    canonical = sorted({ipaddress.ip_network(f"{c['v4prefix']}/{c['length']}") for c in cidrs if isinstance(c, dict)})
    return doc, [str(b) for b in canonical]


def test_a_registry_that_lists_many_blocks_is_named_by_their_count_and_hash() -> None:
    # The refusal and the supporting record quoted every block the registry listed, so a registry
    # sized both; past REGISTRY_BLOCKS_SHOWN they are given by their count and the SHA-256 of their sorted list.
    doc, canonical = _many_blocks(cover=False)
    summary = f"{len(canonical)} address blocks with SHA-256 {hashlib.sha256(', '.join(canonical).encode()).hexdigest()}"
    proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert not authorize.holds(proof)
    assert f"reaches outside the registry block RDAP gives for it ({summary})" in proof["reason"], proof["reason"][:400]
    assert len(proof["reason"]) < 1000, len(proof["reason"])
    doc, canonical = _many_blocks(cover=True)
    summary = f"{len(canonical)} address blocks with SHA-256 {hashlib.sha256(', '.join(canonical).encode()).hexdigest()}"
    proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert proof["supporting"]["registry_blocks"] == summary
    assert len(json.dumps(proof["supporting"])) < 1000
    entry = [e for e in _kinds("authorization_check") if e["entry"] == "203.0.113.0/28"][-1]
    assert len(json.dumps(entry)) < 4000, len(json.dumps(entry))


def test_the_owner_is_matched_as_whole_words_ignoring_case_and_spacing():
    names = ["EXAMPLE-NET", "Example Hosting Inc."]
    assert authorize.owner_matches("example   HOSTING", names)
    assert authorize.owner_matches("Example Hosting Inc.", names)
    assert authorize.owner_matches("Example", names)
    assert not authorize.owner_matches("Hosting In", names)
    assert not authorize.owner_matches("---", names)
    assert not authorize.owner_matches("ex", names)


def test_generic_words_and_handles_never_match_an_owner():
    # Failed before: `NET` matched every ARIN handle and "Inc" most registrants.
    names = ["EXAMPLE-NET", "Example Hosting Inc."]
    for owner in ("NET", "Inc", "LLC", "Hosting Inc", "Cloud Services Group", "NET-203-0-113-0-1"):
        assert not authorize.owner_matches(owner, names), owner


def test_a_handle_or_an_admin_contact_is_not_the_owner():
    doc = json.dumps({"handle": "NET-203-0-113-0-1", "name": "EXAMPLE-NET", "startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "entities": [
        {"roles": ["administrative"], "vcardArray": ["vcard", [["fn", {}, "text", "Some Admin Person"]]]},
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting Inc."]]]},
    ]}).encode()
    for owner, ok in (("Some Admin Person", False), ("203-0-113", False), ("Example Hosting", True)):
        proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(owner), "203.0.113.5")["203.0.113.0/28"]
        assert ("supporting" in proof) is ok and not authorize.holds(proof), owner


def test_a_range_wider_than_the_letter_mode_cap_is_refused():
    for wide in ("10.0.0.0/15", "2001:db8::/47"):
        sc = letter(targets=(wide,), attested=[{"range": wide, "owner": "Example Hosting", "statement": "s"}])
        proof = proofs_for(World(), sc, wide.split("/")[0])[wide]
        assert not authorize.holds(proof) and "the widest range letter mode accepts" in proof["reason"]


def test_a_private_range_with_no_attestation_is_told_to_attest_it():
    proof = proofs_for(World(), letter(targets=("10.20.0.0/24",)), "10.20.0.5")["10.20.0.0/24"]
    assert not authorize.holds(proof) and "letter mode needs an attestation for it" in proof["reason"]


def test_a_private_range_is_attested_without_a_registry():
    sc = letter(targets=("10.20.0.0/24",), attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    world = World()
    proof = proofs_for(world, sc, "10.20.0.5")["10.20.0.0/24"]
    assert proof["attested"] and proof["registry"] == "none: a private, loopback, link-local or carrier shared range"
    assert world.web.fetched == []


@pytest.mark.parametrize("rng", ["10.1.0.0/16", "172.16.0.0/16", "192.168.1.0/24", "100.64.0.0/16", "127.0.0.0/16", "::1/128", "fe80::/64", "fd00::/48"])
def test_the_attest_only_list(rng):
    sc = letter(targets=(rng,), attested=[{"range": rng, "owner": "Client", "statement": "s"}])
    world = World()
    assert proofs_for(world, sc, rng.split("/")[0])[rng]["attested"]
    assert world.web.fetched == []


@pytest.mark.parametrize("rng", ["198.18.0.0/16", "240.0.0.0/16", "0.0.0.0/16", "192.0.0.0/24"])  # gitleaks:allow reserved, never routed
def test_reserved_ranges_outside_the_list_need_the_registry(rng):
    # Failed before: is_global let these pass on the operator's word; now the registry must vouch, and it has nothing.
    sc = letter(targets=(rng,), attested=[{"range": rng, "owner": "Client", "statement": "s"}])
    proof = proofs_for(World(), sc, rng.split("/")[0])[rng]
    assert not authorize.holds(proof)


@pytest.mark.parametrize(("rng", "address"), [("2002:db8::/48", "2002:db8::1"), ("2001:0:db8::/64", "2001:0:db8::1"), ("64:ff9b::/96", "64:ff9b::a14:5"), ("64:ff9b:1::/48", "64:ff9b:1::1"), ("::ffff:0:0/96", "::ffff:10.0.0.1")])
def test_translated_ranges_and_addresses_are_refused_in_letter_mode(rng, address):
    # 6to4, Teredo, NAT64 and IPv4-mapped space say nothing about the host behind them.
    sc = letter(targets=(rng,), attested=[{"range": rng, "owner": "Client", "statement": "s"}])
    proof = proofs_for(World(), sc, address)[rng]
    assert not authorize.holds(proof) and "carries or translates other addresses" in proof["reason"]
    got = World().prover().attach_address(sc, address)["authorization"]["address_proofs"]
    assert next(iter(got.values()))["attested"] is False and "carries or translates another address" in next(iter(got.values()))["reason"]


def test_a_range_on_the_operators_word_never_covers_a_public_address(monkeypatch):
    # Defence in depth: even if a range without a registry record held, a public address inside it is refused.
    sc = letter(attested=[{"range": "203.0.113.0/28", "owner": "Client", "statement": "s"}])
    prover = World().prover()
    # An attested answer for the address's own reverse zone key never stands for a proof Knight verified either.
    monkeypatch.setattr(prover, "proof", lambda scope, entry: {"attested": True, "registry": "none"})
    got = prover.attach_address(sc, "203.0.113.5")["authorization"]["address_proofs"]["203.0.113.5"]
    assert got["attested"] is False and "verified" not in got and "range_failed" not in got
    assert got["reason"].startswith("the address 203.0.113.5 is public") and got["reason"].endswith("Knight checked the reverse zone: it gave no proof Knight verified")


def test_a_registry_redirect_to_another_registry_is_followed():
    ripe = "https://rdap.db.ripe.net/ip/203.0.113.0"
    pages = {RDAP: (303, {"location": ripe}, b""), ripe: (200, {}, rdap_doc())}
    proof = proofs_for(World(pages=pages), attested(), "203.0.113.5")["203.0.113.0/28"]
    # The registry chose the path after the bundled base, so the record keeps only its hash.
    assert proof["supporting"]["name"] == f"https://rdap.db.ripe.net/ with a path of {_sha('ip/203.0.113.0')}"


def test_an_address_no_registry_lists_is_refused():
    sc = letter(targets=("0.0.0.1",), attested=[{"range": "0.0.0.1", "owner": "xyz", "statement": "s"}])
    proof = proofs_for(World(), sc, "0.0.0.1")["0.0.0.1"]
    assert not authorize.holds(proof) and "lists no registry for 0.0.0.1" in proof["reason"]


# --- the address behind a name -------------------------------------------------


def test_an_address_outside_every_attested_range_is_refused_with_advice():
    sc = letter(attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    out = World().prover().attach_address(sc, "10.30.0.1")["authorization"]["address_proofs"]
    assert out == {"10.30.0.1": {"attested": False, "reason": "the address 10.30.0.1 is in no attested range; attest the private range that hosts it under authorization.attested"}}


def test_an_address_in_an_attested_range_is_accepted_and_a_failing_range_is_named(monkeypatch):
    sc = letter(attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}, {"range": "not a range", "owner": "x", "statement": "s"}])
    prover = World().prover()
    assert prover.attach_address(sc, "10.20.0.9")["authorization"]["address_proofs"]["10.20.0.9"] == {"attested": True, "range": "10.20.0.0/24", "strength": "attested_private"}
    wide = letter(attested=[{"range": "10.0.0.0/15", "owner": "Client", "statement": "s"}])
    got = World().prover().attach_address(wide, "10.0.0.9")["authorization"]["address_proofs"]["10.0.0.9"]
    assert not got["attested"] and got["reason"].startswith("10.0.0.0/15: 10.0.0.0/15 is wider than /16")
    # The range's own proof failed, so every address in it fails alike: the gate reports it as the run's problem.
    assert got["range_failed"] is True


def test_a_public_address_is_decided_by_its_reverse_zone_whatever_its_range_says():
    # 3A/3: a public address's verdict rests on its own proof, so an attested range that fails (another owner, a
    # registry that cannot be reached) is no longer the run's problem, and no registry outage leaves it unknown.
    for world, sc in ((World(pages={RDAP: (200, {}, rdap_doc())}), attested("Someone Else")), (World(pages={RDAP: doh.DnsTransportError("registry down")}), attested()), (World(), attested())):
        got = world.prover().attach_address(sc, "203.0.113.3")["authorization"]["address_proofs"]["203.0.113.3"]
        assert got["attested"] is False and "range_failed" not in got and "unknown" not in got and "supporting" not in got
        assert "Knight checked the reverse zone: no owner's record in the reverse DNS zone" in got["reason"]
    none = World().prover().attach_address(attested(), "198.51.100.7")["authorization"]["address_proofs"]["198.51.100.7"]
    assert none["attested"] is False and "range_failed" not in none


# --- a public address needs proof tied to it (OQ2, 07 AUTHZ-05) -----------------------------
# Each test below failed before its fix.

PUBLIC_REASON = (
    "the address 203.0.113.3 is public, and an attestation proves only a private, loopback, link local or carrier "
    "shared address; a public address needs proof tied to it: a TXT record holding the scope's record value in its "
    "reverse DNS zone, or that record served over HTTPS from it for shop.example.test. "
    f"Knight checked the reverse zone: no owner's record in the reverse DNS zone at {rec(reverse_of('203.0.113.3'))}, "
    f"{rec('113.0.203.in-addr.arpa')}; the owner publishes the record knight authorize record prints. "
    "The registry match on 203.0.113.0/28 is kept as supporting evidence"
)


def test_a_public_attested_range_is_supporting_evidence_only():
    # The registry agreeing with the operator about a provider's range said nothing about the client's own host in it.
    proof = proofs_for(World(pages={RDAP: (200, {}, rdap_doc())}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert proof["attested"] is False and proof["verified"] is False and not authorize.holds(proof)
    assert proof["supporting"] == {"name": RDAP, "rdap": proof["supporting"]["rdap"], "registry_blocks": ["203.0.113.0/24"]}
    assert proof["supporting"]["rdap"]["entities"] == [_sha("Example Hosting Inc.")] and "registry_blocks" not in proof
    assert proof["reason"] == (
        f"203.0.113.0/28 is a public range: RDAP lists a network name of {_sha('EXAMPLE-NET')} and a registrant name of "
        f"{_sha('Example Hosting Inc.')} as its owner, which supports the "
        "attestation and proves nothing alone; a public address needs proof tied to it, a record in its reverse DNS zone "
        "or the scope's record served from it. Knight checked the reverse zone: no owner's record in the reverse DNS zone "
        f"at {rec('113.0.203.in-addr.arpa')}; the owner publishes the record knight authorize record prints"
    )


def test_an_attested_public_range_never_proves_its_address():
    got = World(pages={RDAP: (200, {}, rdap_doc())}).prover().attach_address(attested(), "203.0.113.3", host="Shop.Example.Test.")
    proof = got["authorization"]["address_proofs"]["203.0.113.3"]
    assert proof["attested"] is False and "verified" not in proof
    # Counted: the address failed for want of its own proof, which the range's proof can never give.
    assert "range_failed" not in proof and "unknown" not in proof
    assert [s["range"] for s in proof["supporting"]] == ["203.0.113.0/28"] and proof["supporting"][0]["registry_blocks"] == ["203.0.113.0/24"]
    assert proof["reason"] == PUBLIC_REASON


def test_a_public_address_in_no_attested_range_is_told_what_to_publish():
    got = World().prover().attach_address(letter(), "198.51.100.7", host="203.0.113.9")["authorization"]["address_proofs"]["198.51.100.7"]
    assert got == {"attested": False, "reason": (
        "the address 198.51.100.7 is public, and an attestation proves only a private, loopback, link local or carrier "
        "shared address; a public address needs proof tied to it: a TXT record holding the scope's record value in its "
        "reverse DNS zone, or that record served over HTTPS from it for the host a call names. Knight checked the "
        f"reverse zone: no owner's record in the reverse DNS zone at {rec(reverse_of('198.51.100.7'))}, "
        f"{rec('100.51.198.in-addr.arpa')}; the owner publishes the record knight authorize record prints"
    )}


def test_a_platform_owner_is_named_in_the_refusal():
    # RDAP naming someone else is how a site on a hosting platform shows; testing it needs the platform's permission.
    # The registry wrote those names, so the refusal names each by its length and hash (row X14).
    proof = proofs_for(World(pages={RDAP: (200, {}, rdap_doc())}), attested("Client Shop"), "203.0.113.5")["203.0.113.0/28"]
    assert proof["reason"].startswith(
        f"the attestation for 203.0.113.0/28 names 'Client Shop', but RDAP lists a network name of {_sha('EXAMPLE-NET')} "
        f"and a registrant name of {_sha('Example Hosting Inc.')}; "
        "if that is a platform the client's host runs on, testing it needs that platform's permission. Otherwise give "
        "the registered owner's whole name"
    )


# --- what a failed attestation's `outside` field holds ---------------
# The refusal's reason gives RDAP's blocks in Knight's canonical form, so they stand in a field the report's sanitized
# tier learns. The registry's names stood in that field too, as the registry wrote them, and so in the audit chain (row
# X14): the reason names each by its length and SHA-256, and the field holds none.


def test_a_failed_attestation_carries_the_registrys_blocks_in_a_field_and_its_names_nowhere():
    proof = proofs_for(World(pages={RDAP: (200, {}, rdap_doc())}), attested("Client Shop"), "203.0.113.5")["203.0.113.0/28"]
    assert f"but RDAP lists a network name of {_sha('EXAMPLE-NET')} and a registrant name of {_sha('Example Hosting Inc.')}" in proof["reason"]
    assert "outside" not in proof
    proof = proofs_for(World(pages={RDAP: (200, {}, rdap_doc(start="203.0.113.0", end="203.0.113.7"))}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert "(203.0.113.0/29)" in proof["reason"] and proof["outside"] == {"blocks": ["203.0.113.0/29"]}
    # A fragment of a name is refused with the registry's names given by their hashes too.
    proof = proofs_for(World(pages={RDAP: (200, {}, rdap_doc())}), attested("e"), "203.0.113.5")["203.0.113.0/28"]
    assert _sha("EXAMPLE-NET") in proof["reason"] and "outside" not in proof
    # A refusal that gives nothing from RDAP carries no field.
    proof = proofs_for(World(), letter(targets=("203.0.113.0/28",)), "203.0.113.5")["203.0.113.0/28"]
    assert "no owner's record in the reverse DNS zone at" in proof["reason"] and "outside" not in proof
    # Nothing of the registry's names is in the chain, in a field or in a reason's words.
    chain = audit.read_text("eng-1")
    assert chain is not None and "203.0.113.0/29" in chain
    assert "EXAMPLE-NET" not in chain and "Example Hosting Inc." not in chain


def test_a_registry_that_lists_many_blocks_puts_none_of_them_in_the_outside_field():
    # Past REGISTRY_BLOCKS_SHOWN the reason gives their count and one hash, so the field holds no list the registry sized.
    doc, canonical = _many_blocks(cover=False)
    assert len(canonical) > 8
    proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(), "203.0.113.5")["203.0.113.0/28"]
    assert f"({len(canonical)} address blocks with SHA-256 " in proof["reason"] and "outside" not in proof


def test_a_revoked_proof_carries_the_outside_values_its_reason_gives(monkeypatch):
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    prover = World().prover()
    result = {"verified": False, "method": "attested", "reason": "RDAP gives (203.0.113.0/29)", "outside": {"blocks": ["203.0.113.0/29"]}}
    prover._stop(letter(), "203.0.113.0/28", result, False)
    (revoked,) = [e["data"] for e in audit.read("eng-1") if e["kind"] == "authorization_revoked"]
    assert revoked["reason"] == "RDAP gives (203.0.113.0/29)" and revoked["outside"] == {"blocks": ["203.0.113.0/29"]}
    # A stale answer wraps the last reason, and keeps what it gives.
    stale = prover._stale(letter(), datetime(2026, 10, 20, tzinfo=UTC), result)
    assert stale["reason"].endswith("RDAP gives (203.0.113.0/29)") and stale["outside"] == {"blocks": ["203.0.113.0/29"]}


def test_the_attest_only_list_equals_the_gates():
    assert [str(n) for n in addresses.ATTEST_ONLY] == gate_list("attest_only_ranges")
    assert authorize.ATTEST_ONLY is addresses.ATTEST_ONLY


@needs_opa
def test_an_attested_range_alone_never_authorizes(tmp_path, monkeypatch):
    # 07 AUTHZ-05: a provider's range, attested with the registry's agreement, opened every address in it.
    sc = letter(targets=("app.example.test", "203.0.113.0/28"), attested=[{"range": "203.0.113.0/28", "owner": "Example Hosting", "statement": "s"}])
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    world = World({rec("app.example.test"): [value(sc)]}, pages={RDAP: (200, {}, rdap_doc())})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover()
    for target in ("app.example.test", "203.0.113.5"):
        call = {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": target, "resolved_address": "203.0.113.5", "inputs": {"port_profile": "top100"}}
        checked = prover.attach_address(prover.attach(verified, target), "203.0.113.5", host=target)
        decision = gate.ask(call, checked)
        assert not decision.allow, target
        assert any(r.startswith('letter mode needs the address "203.0.113.5" proven by its owner: the address 203.0.113.5 is public') for r in decision.reasons), decision.reasons


def test_address_proofs_only_in_letter_mode_and_never_from_the_file():
    world = World()
    internal = {**letter(), "authorization": {"mode": "internal", "approver": "a", "ticket": "t", "address_proofs": {"10.0.0.1": {"attested": True}}}}
    assert "address_proofs" not in world.prover().attach_address(internal, "10.0.0.1")["authorization"]
    assert world.prover().attach_address({"targets": []}, "10.0.0.1") == {"targets": []}
    assert world.prover().attach_address(letter(), "not-an-ip")["authorization"]["address_proofs"] == {"not-an-ip": {"attested": False, "reason": "'not-an-ip' is not an IP address"}}
    forged = letter()
    forged["authorization"]["address_proofs"] = {"8.8.8.8": {"attested": True}}  # gitleaks:allow
    assert "8.8.8.8" not in world.prover().attach_address(forged, "10.1.1.1")["authorization"]["address_proofs"]  # gitleaks:allow


def test_an_ipv6_address_uses_the_ipv6_bootstrap():
    assert authorize._rdap_base("2001:db8::1").startswith("https://")


# --- 3A/3: a record in its reverse DNS zone proves a public address (OQ2) ----------------------------------
# Each test below failed before the reverse zone proof was built.

ADDR = "203.0.113.5"
ZONE24 = "113.0.203.in-addr.arpa"
PTR = f"5.{ZONE24}"
# The /48 2001:db8:1::/48, its twelve nibbles reversed under ip6.arpa.
ZONE48 = ".".join(reversed("20010db80001")) + ".ip6.arpa"


def reverse_world(records=None, network=ADDR, signed=True, **kw) -> World:
    """A World whose root delegates `arpa.` down to the /24 or /48 reverse zone holding `network`."""
    return World(records, extra_zones=f.reverse_zones(network, signed), **kw)


def address_proof(world: World, sc: dict, address: str = ADDR, host: str = "app.example.test", prover=None) -> dict:
    return (prover or world.prover()).attach_address(sc, address, host=host)["authorization"]["address_proofs"][address]


def test_reverse_names_are_the_address_then_its_24_or_48_and_never_wider():
    assert authorize.reverse_names(ADDR) == [PTR, ZONE24]
    assert authorize.reverse_names("203.0.113.0/28") == authorize.reverse_names("203.0.113.0/24") == [ZONE24]
    assert authorize.reverse_names(WIDE) == []
    v6 = "2001:db8:1::5"
    assert authorize.reverse_names(v6) == [ipaddress.ip_address(v6).reverse_pointer, ZONE48]
    assert authorize.reverse_names("2001:db8:1:200::/56") == [ZONE48]
    assert authorize.reverse_names("2001:db8::/47") == []


def test_a_public_address_with_a_reverse_zone_record_is_proven():
    sc = letter()
    world = reverse_world({rec(PTR): [value(sc)]})
    proof = address_proof(world, sc)
    assert proof["verified"] is True and proof["method"] == "reverse_zone" and proof["bound"] == "address"
    assert proof["name"] == rec(PTR) and proof["dnssec"] == "validated" and proof["expires"] == "2026-10-20T00:00:00Z"
    assert proof["resolvers"] == [R1, R2] and "reason" not in proof and "attested" not in proof
    (check,) = [e["data"] for e in audit.read("eng-1") if e["kind"] == "authorization_check"]
    assert check["entry"] == f"address:{ADDR}" and check["method"] == "reverse_zone"
    assert {(q["name"], q["type"]) for q in check["lookups"]} >= {(rec(PTR) + ".", "TXT")}


def test_one_record_in_the_24_or_48_zone_covers_every_address_in_it():
    sc = letter()
    world = reverse_world({rec(ZONE24): [value(sc)]})
    proof = address_proof(world, sc, "203.0.113.200")
    assert proof["verified"] is True and proof["name"] == rec(ZONE24)
    six = reverse_world({rec(ZONE48): [value(sc)]}, network="2001:db8:1::")
    proof = address_proof(six, sc, "2001:db8:1:ff::9")
    assert proof["verified"] is True and proof["name"] == rec(ZONE48) and proof["bound"] == "address"


def test_an_unsigned_reverse_zone_is_recorded_as_unsigned():
    # As a forward record in an unsigned zone is: accepted, and written so the gate can tell it apart (3A/5).
    sc = letter()
    proof = address_proof(reverse_world({rec(PTR): [value(sc)]}, signed=False), sc)
    assert proof["verified"] is True and proof["dnssec"] == "unsigned"


def _cname_at_the_address(world: World) -> World:
    # RFC 2317 classless delegation: the address's name is an alias into a zone the /24's holder hands out.
    world.alias(PTR, f"5.0-26.{ZONE24}")
    return world


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda sc: reverse_world(), f"no owner's record in the reverse DNS zone at {rec(PTR)}, {rec(ZONE24)}"),
        (lambda sc: reverse_world({rec(PTR): [value(letter(("other.example.test",)))]}), f"the record at {rec(PTR)} does not authorize this scope: it is for a different scope"),
        (lambda sc: reverse_world({rec(PTR): [value(sc, "2026-10-15T11:00:00Z")]}), "it expired at 2026-10-15T11:00:00Z"),
        (lambda sc: reverse_world({rec(PTR): [value(sc)]}, second={}), f"resolvers disagree about {rec(PTR)}"),
        (lambda sc: reverse_world({rec(PTR): [value(sc)]}, tampers=(_strip_txt_signatures, _strip_txt_signatures)), rec(PTR)),
        (lambda sc: _cname_at_the_address(reverse_world({rec(ZONE24): [value(sc)]})), "is an alias (CNAME)"),
        # No reverse zone at all: the root's signed denial answers.
        (lambda sc: World(), "no owner's record in the reverse DNS zone"),
    ],
    ids=["none", "another scope", "expired", "disagreeing", "bad signatures", "classless alias", "no zone"],
)
def test_a_reverse_zone_record_for_another_scope_expired_disagreeing_or_unsound_is_refused(make, reason):
    sc = letter()
    proof = address_proof(make(sc), sc)
    assert proof.get("verified") is not True and proof["attested"] is False and "unknown" not in proof
    assert reason in proof["reason"] and proof["reason"].startswith(f"the address {ADDR} is public")


def test_a_translated_address_is_never_asked_in_the_reverse_zone():
    sc = letter()
    world = reverse_world()
    proof = address_proof(world, sc, "2002:cb00:7105::1")
    assert "carries or translates another address" in proof["reason"] and world.queries() == 0


def test_a_reverse_zone_outage_is_unknown_and_never_counted():
    sc = letter()
    world = reverse_world({rec(PTR): [value(sc)]})
    proof = address_proof(world, sc, prover=_outage_prover(world, {R1, R2}))
    assert proof["unknown"] is True and proof["attested"] is False and "range_failed" not in proof


def test_a_reverse_proof_is_remembered_by_scope_and_address():
    sc = letter()
    world = reverse_world({rec(PTR): [value(sc)]})
    prover = world.prover()
    assert address_proof(world, sc, prover=prover)["verified"] is True
    asked = world.queries()
    # Another call naming another host reaches the same address: the same proof, asked once for the run.
    assert address_proof(world, sc, host="www.example.test", prover=prover)["verified"] is True
    assert world.queries() == asked
    # Another scope is another key, and is asked again.
    other = letter(("www.example.test",))
    assert address_proof(world, other, prover=prover).get("verified") is not True and world.queries() > asked


def test_an_attested_public_range_with_a_reverse_record_keeps_the_registry_as_supporting():
    # The record sits at the address's own name, so the /28's own proof (the /24 zone's name) refuses and keeps RDAP.
    sc = attested()
    world = reverse_world({rec(PTR): [value(sc)]}, pages={RDAP: (200, {}, rdap_doc())})
    proof = address_proof(world, sc)
    assert proof["verified"] is True and proof["method"] == "reverse_zone"
    assert [s["range"] for s in proof["supporting"]] == ["203.0.113.0/28"]


def test_a_public_scope_entry_is_proven_by_its_reverse_zone():
    # The range's own domain proof: the /24's zone speaks for a /28 in it, with or without an attestation.
    for sc in (letter(targets=("203.0.113.0/28",)), attested()):
        world = reverse_world({rec(ZONE24): [value(sc)]}, pages={RDAP: (200, {}, rdap_doc())})
        proof = proofs_for(world, sc, "203.0.113.5")["203.0.113.0/28"]
        assert proof["verified"] is True and proof["method"] == "reverse_zone" and proof["name"] == rec(ZONE24)
        assert world.web.fetched.count(RDAP) == 0
    # A range wider than one reverse zone needs its own proof, and says so.
    wide = letter(targets=(WIDE,))
    proof = proofs_for(reverse_world({rec("0.18.198.in-addr.arpa"): [value(wide)]}, network="198.18.0.5"), wide, "198.18.0.5")[WIDE]
    assert not authorize.holds(proof) and "is wider than /24, the widest range one reverse DNS zone record proves" in proof["reason"]


def test_a_deleted_reverse_record_stops_a_batch(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter()
    world = reverse_world({rec(PTR): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover()
    assert address_proof(world, sc, prover=prover)["verified"] is True
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc))
    prover.on_revoke = cred.revoke
    world.records = {}
    world.publish()
    deleted = world.clock[0]
    renewals = 0
    while cred.revoked_reason is None and renewals < 20:
        renewals += 1
        world.clock[0] = deleted + renewals * credential.RENEW_EVERY
        cred.renew()
    assert world.clock[0] - deleted <= prover.recheck_after + credential.RENEW_EVERY
    assert f"the owner's proof for address:{ADDR} no longer holds: no owner's record in the reverse DNS zone" in cred.revoked_reason
    assert killed == ["eng-1"]
    assert [e["entry"] for e in _kinds("authorization_revoked")] == [f"address:{ADDR}"]


def test_cli_record_prints_the_reverse_zone_record_for_a_public_entry(tmp_path, capsys):
    sc = letter(targets=(ADDR, "203.0.113.0/28", WIDE, "10.20.0.0/24"))
    path, _ = write_scope(tmp_path, sc)
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"name:  {rec(PTR)}" in out and f"name:  {rec(ZONE24)}" in out and f"value: {value(sc)}" in out
    assert f"{WIDE}: wider than /24" in out
    assert "10.20.0.0/24: a private" in out


def test_cli_record_names_the_reverse_zone_widths_authorize_uses(tmp_path, capsys, monkeypatch):
    # The closing letter mode paragraph printed a fixed /24 and /48 while the branch above it read
    # REVERSE_PARENT, so a change to the widths would leave the two disagreeing.
    monkeypatch.setattr(authorize, "REVERSE_PARENT_V4", 23)
    monkeypatch.setattr(authorize, "REVERSE_PARENT_V6", 47)
    path, _ = write_scope(tmp_path, letter(targets=("app.example.test",)))
    assert cli.main(["authorize", "record", str(path)]) == 0
    assert "for the address or its /23 (IPv4) or /47 (IPv6)" in capsys.readouterr().out


def test_cli_check_reports_a_reverse_zone_proof(tmp_path, capsys, world_cli):
    sc = letter(targets=(ADDR,))
    path, pub = write_scope(tmp_path, sc)
    world_cli(reverse_world({rec(PTR): [value(sc)]}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    assert f"{ADDR}: verified by Knight (reverse_zone, DNSSEC validated) at {rec(PTR)} until 2026-10-20T00:00:00Z" in capsys.readouterr().out


@needs_opa
def test_a_reverse_zone_proof_opens_a_scan_of_the_address(tmp_path, monkeypatch):
    # The address half of OQ2 end to end: the gate accepts a proof bound to the address for any call to it. The scope
    # names the address too, since 203.0.113.0/24 is documentation space the gate opens only when a target covers it.
    sc = letter(targets=("app.example.test", ADDR))
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    world = reverse_world({rec("app.example.test"): [value(sc)], rec(PTR): [value(sc)]})
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(public_key=pub)
    call = {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "app.example.test", "resolved_address": ADDR, "inputs": {"port_profile": "top100"}}
    decision = gate.ask(call, prover.attach_address(prover.attach(verified, "app.example.test"), ADDR, host="app.example.test"))
    assert decision.allow, decision.reasons
    # Without the record the same call is refused, and the refusal says what the address needs.
    bare = World({rec("app.example.test"): [value(sc)]}).prover(public_key=pub)
    decision = gate.ask(call, bare.attach_address(bare.attach(verified, "app.example.test"), ADDR, host="app.example.test"))
    assert not decision.allow and any("no owner's record in the reverse DNS zone" in r for r in decision.reasons), decision.reasons


# --- 3A/4: the scope's record served from the address, for one host (OQ2) ---------------------------------
# Each test below failed before the served file proof was built, but for the two that guard the other side of a rule
# (marked): those passed before and pin it.

HOST = "app.example.test"
SERVED_PATH = "/.well-known/knight-authorization.txt"
SERVED_URL = f"https://{HOST}{SERVED_PATH}"


def served(sc: dict, address: str = ADDR, host: str = HOST, expires: str = "2026-10-20T00:00:00Z") -> dict:
    """What the server at `address` answers for `host`: the scope's record, one line."""
    return {(address, host): (200, {}, (value(sc, expires) + "\n").encode())}


def test_a_served_file_proves_a_web_call_only():
    # No reverse zone record, the file served from the address for a host under well_known: bound to that host.
    sc = letter(well_known=["App.Example.Test"])
    world = reverse_world(served=served(sc))
    proof = address_proof(world, sc)
    assert proof["verified"] is True and proof["method"] == "served" and proof["bound"] == "host" and proof["host"] == HOST
    # The port the file was served on, the only one the proof opens.
    assert proof["port"] == doh.HTTPS_PORT == 443
    assert proof["dnssec"] == "not_applicable" and proof["resolvers"] == [] and proof["expires"] == "2026-10-20T00:00:00Z"
    assert proof["name"] == f"{SERVED_URL} from {ADDR}" and "reason" not in proof and "attested" not in proof
    assert world.web.dialled == [(ADDR, HOST, SERVED_PATH)]
    (check,) = [e["data"] for e in audit.read("eng-1") if e["kind"] == "authorization_check" and e["data"]["method"] == "served"]
    assert check["entry"] == f"address:{ADDR}|{HOST}"
    assert check["lookups"] == [{"via": "https", "name": SERVED_URL, "address": ADDR, "result": "HTTP 200"}]


def test_a_served_file_for_a_host_not_under_well_known_is_never_fetched():
    # Guards the other side (passed before): Knight never dials an address for a name the scope did not list for it.
    sc = letter()
    world = reverse_world(served=served(sc))
    proof = address_proof(world, sc)
    assert proof.get("verified") is not True and world.web.dialled == []
    # Nor for a call that names the address itself, which names no host.
    listed = letter(targets=("app.example.test", ADDR), well_known=[HOST])
    assert address_proof(world, listed, host=ADDR).get("verified") is not True and world.web.dialled == []


def test_a_reverse_zone_record_is_asked_first_and_a_served_file_never_fetched_beside_it():
    # Guards the other side (passed before): a proof bound to the address leaves nothing for a served file to add.
    sc = letter(well_known=[HOST])
    world = reverse_world({rec(PTR): [value(sc)]}, served=served(sc))
    proof = address_proof(world, sc)
    assert proof["method"] == "reverse_zone" and proof["bound"] == "address" and world.web.dialled == []


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ((404, {}, b""), f"{SERVED_URL} from {ADDR} answered HTTP 404"),
        ((200, {}, b"x" * 5000), "is larger than 4096 bytes"),
        ((200, {}, b"hello"), "it holds no v=knight1 record"),
        ("another scope", "it is for a different scope"),
        ("expired", "it expired at 2026-10-15T11:00:00Z"),
        (doh.DnsError("www failed its certificate or TLS check"), "failed its certificate or TLS check"),
    ],
    ids=["missing", "too large", "no record", "another scope", "expired", "bad certificate"],
)
def test_a_served_file_that_is_missing_wrong_or_unsound_is_refused_and_counted(answer, reason):
    sc = letter(well_known=[HOST])
    if answer == "another scope":
        answer = served(letter(("other.example.test",)))[(ADDR, HOST)]
    elif answer == "expired":
        answer = served(sc, expires="2026-10-15T11:00:00Z")[(ADDR, HOST)]
    world = reverse_world(served={(ADDR, HOST): answer})
    proof = address_proof(world, sc)
    assert proof.get("verified") is not True and proof["attested"] is False and "unknown" not in proof
    # The refusal names both ways to prove the address and what each one found.
    assert reason in proof["reason"] and "no owner's record in the reverse DNS zone" in proof["reason"]
    assert "Knight fetched the file served from it: " in proof["reason"]


def _served_prover(world: World, down_resolvers: bool, host_down: bool) -> authorize.Prover:
    def fetch(url, body, headers):
        if down_resolvers and url in (R1, R2):
            raise doh.DnsTransportError(f"cannot reach {url}: [Errno 61] Connection refused")
        return world.web(url, body, headers)

    def fetch_at(address, name, path, headers):
        if host_down:
            world.web.dialled.append((address, name, path))
            raise doh.DnsTransportError(f"cannot reach {address}: [Errno 61] Connection refused")
        return world.web.at(address, name, path, headers)

    return authorize.Prover(fetch=fetch, fetch_at=fetch_at, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())


def test_a_served_file_host_that_cannot_be_reached_is_unknown_only_when_the_reverse_zone_is_too():
    # A validated "no record" in the reverse zone beside a host Knight could not reach is counted, as a validated
    # negative beside an unknown domain proof is (only_unknown). Unknown, and uncounted, only when neither could be asked.
    sc = letter(well_known=[HOST])
    world = reverse_world(served=served(sc))
    proof = address_proof(world, sc, prover=_served_prover(world, down_resolvers=False, host_down=True))
    assert proof.get("verified") is not True and "unknown" not in proof and "cannot reach" in proof["reason"]
    proof = address_proof(world, sc, prover=_served_prover(world, down_resolvers=True, host_down=True))
    assert proof["unknown"] is True and proof["attested"] is False
    # A served file that holds while the resolvers are down proves the address for its host.
    proof = address_proof(world, sc, prover=_served_prover(world, down_resolvers=True, host_down=False))
    assert proof["verified"] is True and proof["method"] == "served"


def test_a_served_proof_is_remembered_by_scope_address_and_host():
    sc = letter(targets=("app.example.test", "www.example.test"), well_known=[HOST, "www.example.test"])
    world = reverse_world(served={**served(sc), **served(sc, host="www.example.test")})
    prover = world.prover()
    assert address_proof(world, sc, prover=prover)["host"] == HOST
    assert address_proof(world, sc, prover=prover)["host"] == HOST
    assert world.web.dialled == [(ADDR, HOST, SERVED_PATH)]
    # Another host at the same address is another proof: the file it serves speaks for that name alone.
    assert address_proof(world, sc, host="www.example.test", prover=prover)["host"] == "www.example.test"
    assert world.web.dialled == [(ADDR, HOST, SERVED_PATH), (ADDR, "www.example.test", SERVED_PATH)]


def test_a_deleted_served_file_stops_a_batch(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter(well_known=[HOST])
    world = reverse_world(served=served(sc))
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover()
    assert address_proof(world, sc, prover=prover)["verified"] is True
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc))
    prover.on_revoke = cred.revoke
    world.web.served.clear()
    deleted = world.clock[0]
    renewals = 0
    while cred.revoked_reason is None and renewals < 20:
        renewals += 1
        world.clock[0] = deleted + renewals * credential.RENEW_EVERY
        cred.renew()
    assert world.clock[0] - deleted <= prover.recheck_after + credential.RENEW_EVERY
    assert f"the owner's proof for address:{ADDR}|{HOST} no longer holds: {SERVED_URL} from {ADDR} answered HTTP 404" in cred.revoked_reason
    assert killed == ["eng-1"]
    assert [e["entry"] for e in _kinds("authorization_revoked")] == [f"address:{ADDR}|{HOST}"]


def test_a_default_prover_reaches_doh_https_at_as_it_is_when_it_asks(monkeypatch):
    # As with fetch: the served file client is read when the request is made, so a wrapper that replaces it reaches a
    # prover built before it did.
    sc = letter(well_known=[HOST])
    world = reverse_world()
    prover = authorize.Prover(fetch=world.web, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())
    asked = []
    monkeypatch.setattr(doh, "https_at", lambda address, name, path, headers: asked.append((address, name, path)) or served(sc)[(ADDR, HOST)])
    assert address_proof(world, sc, prover=prover)["method"] == "served" and asked == [(ADDR, HOST, SERVED_PATH)]


def test_cli_record_says_the_well_known_file_served_from_the_address_proves_it_for_web_calls(tmp_path, capsys):
    sc = letter(well_known=[HOST])
    path, _ = write_scope(tmp_path, sc)
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"https://{HOST}{SERVED_PATH}" in out
    assert "served from the address Knight connects to for it, the same file proves that address for web calls that name the host" in out
    assert f"Knight looks for the name's own TXT record first, at {rec(HOST)}, with this value" in out


@needs_opa
def test_a_served_file_opens_a_web_call_naming_the_host_and_never_a_scan(tmp_path, monkeypatch, own_quiet):
    # The served half of OQ2 end to end: the gate opens a one port web call that names the host and refuses a scan by
    # address, saying why. The scope names the address too, since 203.0.113.0/24 is documentation space the gate opens
    # only when a target covers it. The host serves the file under its own name as well, which proves the name.
    sc = letter(targets=("app.example.test", ADDR), well_known=[HOST])
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    world = reverse_world(served=served(sc))
    # The host serves the file under its own name too, fetched from the address its name resolves to (A069).
    world.address(HOST, ADDR)
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(public_key=pub)
    attached = prover.attach_address(prover.attach(verified, HOST), ADDR, host=HOST)
    fetch = {"engagement": "eng-1", "run_id": "r1", "lane": "web", "tool": "scrapling", "profile": "fetch", "egress_port": 443, "target": HOST, "resolved_address": ADDR, "inputs": {"scheme": "https", "port": 443}}
    decision = gate.ask(fetch, attached)
    assert decision.allow, decision.reasons
    scan = {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": HOST, "resolved_address": ADDR, "inputs": {"port_profile": "top100"}}
    decision = gate.ask(scan, attached)
    assert not decision.allow and any(f'opens web calls that name "{HOST}" only' in r for r in decision.reasons), decision.reasons


def test_a_host_under_well_known_keeps_the_strength_of_its_dns_record():
    # Listing a host under well_known, the only way to reach the file served from a shared address,
    # sent its name to the file alone, so its proof was capped at well_known even with a record in a validated zone.
    sc = letter(targets=(HOST, ADDR), well_known=[HOST])
    world = reverse_world({rec(HOST): [value(sc)]}, served=served(sc))
    prover = world.prover()
    auth = prover.attach_address(prover.attach(sc, HOST), ADDR, host=HOST)["authorization"]
    assert auth["domain_proofs"][HOST]["method"] == "dns" and auth["domain_proofs"][HOST]["strength"] == "validated"
    assert auth["address_proofs"][ADDR]["bound"] == "host" and auth["address_proofs"][ADDR]["strength"] == "address_bound"


def test_a_host_under_well_known_with_no_record_falls_back_to_its_file_and_names_both(own_quiet):
    sc = wk_letter(well_known=[HOST])
    world = wk_world(served(sc, WK_ADDR))
    proof = proofs_for(world, sc)[HOST]
    assert proof["method"] == "well_known" and proof["strength"] == "well_known"
    refused = proofs_for(wk_world({(WK_ADDR, HOST): (404, {}, b"")}), sc)[HOST]
    assert refused["reason"] == f"{SERVED_URL} answered HTTP 404. Knight looked for the owner's DNS record first: no owner's record at {rec(HOST)}, {rec('example.test')}; the owner publishes the record knight authorize record prints"


@needs_opa
def test_a_validated_record_and_a_served_file_open_a_verify_call_naming_the_host(tmp_path, monkeypatch):
    # The owner's own public target behind a shared front: a record in a validated zone proves the name, the file served
    # from the shared address proves the address for web calls naming the host, and the gate opens a verify call.
    sc = letter(targets=(HOST, ADDR), well_known=[HOST])
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    world = reverse_world({rec(HOST): [value(sc)]}, served=served(sc))
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(public_key=pub)
    attached = prover.attach_address(prover.attach(verified, HOST), ADDR, host=HOST)
    replay = {"engagement": "eng-1", "run_id": "r1", "lane": "web", "tool": "replay", "profile": "request", "egress_port": 443, "target": HOST,
              "resolved_address": ADDR, "inputs": {"scheme": "https", "port": 443}, "replay_of": {"tool": "zap", "profile": "baseline"}}
    decision = gate.ask(replay, attached)
    assert decision.allow, decision.reasons



def test_a_weak_reverse_record_keeps_the_served_file_beside_it():
    # A record in an unsigned reverse zone held for the address, so the file served from it for a host
    # under well_known was never fetched, and a web call naming the host stayed at recon and scan.
    sc = letter(targets=(HOST, ADDR), well_known=[HOST])
    proof = address_proof(reverse_world({rec(PTR): [value(sc)]}, signed=False, served=served(sc)), sc)
    assert proof["bound"] == "address" and proof["strength"] == "unsigned"
    assert proof["served"]["bound"] == "host" and proof["served"]["host"] == HOST and proof["served"]["strength"] == "address_bound"
    # A validated reverse zone opens every class alone, so Knight dials nothing more.
    world = reverse_world({rec(PTR): [value(sc)]}, served=served(sc))
    assert "served" not in address_proof(world, sc) and world.web.dialled == []


@needs_opa
def test_an_unsigned_reverse_record_and_a_served_file_open_a_verify_call_naming_the_host(tmp_path, monkeypatch):
    sc = letter(targets=(HOST, ADDR), well_known=[HOST])
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    world = reverse_world({rec(HOST): [value(sc)], rec(PTR): [value(sc)]}, signed=False, served=served(sc))
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover(public_key=pub)
    attached = prover.attach_address(prover.attach(verified, HOST), ADDR, host=HOST)
    replay = {"engagement": "eng-1", "run_id": "r1", "lane": "web", "tool": "replay", "profile": "request", "egress_port": 443, "target": HOST,
              "resolved_address": ADDR, "inputs": {"scheme": "https", "port": 443}, "replay_of": {"tool": "zap", "profile": "baseline"}}
    decision = gate.ask(replay, attached)
    assert decision.allow, decision.reasons

# --- 3A/5: every proof carries a strength, and the gate opens classes by it (decision 0030) --------------------
# Each test below failed before the harness wrote a strength.

LEGACY = "legacy.test"


def test_each_proof_method_writes_its_strength(own_quiet):
    # A validated zone, an unsigned one and one signed with SHA-1; the file on one host; a private range's attestation.
    targets = ("app.example.test", "unsigned.test", LEGACY, "files.example.test", "10.20.0.0/24")
    sc = letter(targets=targets, well_known=["files.example.test"], attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    records = {rec(t): [value(sc)] for t in ("app.example.test", "unsigned.test", LEGACY)}
    world = World(records, served={("10.20.0.7", "files.example.test"): (200, {}, (value(sc) + "\n").encode())},
                  extra_zones=[f.Zone(f"{LEGACY}.", algorithm=dns.dnssec.Algorithm.RSASHA1)])
    # The file comes from the address the host's name resolves to (A069), inside the private range the scope names.
    world.address("files.example.test", "10.20.0.7")
    prover = world.prover()
    strengths = {t: prover.proof(sc, t)["strength"] for t in targets}
    assert strengths == {"app.example.test": "validated", "unsigned.test": "unsigned", LEGACY: "validated_legacy", "files.example.test": "well_known", "10.20.0.0/24": "attested_private"}
    assert prover.proof(sc, LEGACY)["dnssec"] == "validated"


def test_a_zone_its_parent_holds_only_by_a_sha1_digest_is_validated_legacy():
    # The zone signs with Ed25519, and its parent's one DS record is a SHA-1 digest. The link is SHA-1,
    # so the proof opens recon and scan only, as a zone signed with SHA-1 does.
    sc = letter(targets=(LEGACY,))
    world = World({rec(LEGACY): [value(sc)]}, extra_zones=[f.Zone(f"{LEGACY}.", ds_digests=("SHA1",))])
    proof = world.prover().proof(sc, LEGACY)
    assert (proof["dnssec"], proof["strength"]) == ("validated", "validated_legacy")


def test_a_sha256_digest_of_a_key_the_zone_does_not_serve_leaves_the_proof_validated_legacy():
    # The parent's SHA-256 record names a retired key, so only its SHA-1 record links the live one.
    sc = letter(targets=(LEGACY,))
    world = World({rec(LEGACY): [value(sc)]}, extra_zones=[f.Zone(f"{LEGACY}.", ds_digests=("SHA1",), unserved_ds_digests=("SHA256",))])
    proof = world.prover().proof(sc, LEGACY)
    assert (proof["dnssec"], proof["strength"]) == ("validated", "validated_legacy")


def test_resolvers_that_disagree_about_sha1_on_the_chain_refuse(monkeypatch):
    # One resolver that strips the SHA-1 signatures from a zone signed with two algorithms reports it
    # validated with no SHA-1 on the chain. Taking the first answer would let it lift validated_legacy to validated.
    sc = letter(targets=(LEGACY,))
    world = World({rec(LEGACY): [value(sc)]}, extra_zones=[f.Zone(f"{LEGACY}.", algorithm=dns.dnssec.Algorithm.RSASHA1)])
    assert world.prover().proof(sc, LEGACY)["strength"] == "validated_legacy"
    real = authorize.Prover._validators

    def validators(self, *args, **kwargs):
        out = real(self, *args, **kwargs)
        txt = out[R2].txt
        out[R2].txt = lambda name: dataclasses.replace(txt(name), legacy=False)
        return out

    monkeypatch.setattr(authorize.Prover, "_validators", validators)
    proof = world.prover().proof(sc, LEGACY)
    assert proof["verified"] is False
    # Row X14: each answer's strings are named by their count, length and hash, so the two answers still read apart.
    assert f"resolvers disagree about {rec(LEGACY)}: {R1} says validated with SHA-1, 1 TXT string of " in proof["reason"] and f"; {R2} says validated, 1 TXT string of " in proof["reason"]

def test_each_address_proof_writes_its_strength():
    # A validated reverse zone and the file served from the address are tied to it; an unsigned reverse zone is as
    # weak as an unsigned forward one; a private address stands on its range's attestation.
    sc = letter(targets=(HOST, "10.20.0.0/24"), well_known=[HOST], attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    assert address_proof(reverse_world({rec(PTR): [value(sc)]}), sc)["strength"] == "address_bound"
    assert address_proof(reverse_world({rec(PTR): [value(sc)]}, signed=False), sc)["strength"] == "unsigned"
    assert address_proof(reverse_world(served=served(sc)), sc)["strength"] == "address_bound"
    assert address_proof(World(), sc, "10.20.0.5") == {"attested": True, "range": "10.20.0.0/24", "strength": "attested_private"}


def test_a_failed_proof_carries_no_strength():
    # Pins the other side: a strength says what a holding proof opens, so a refused one never carries one.
    sc = letter()
    assert "strength" not in proofs_for(World(), sc)["app.example.test"]


def test_the_strength_lists_equal_the_gates():
    assert sorted(authorize.STRONG) == sorted(gate_list("strong_proofs"))
    assert sorted(authorize.WEAK) == sorted(gate_list("weak_proofs"))
    assert sorted(authorize.WEAK_CLASSES) == sorted(gate_list("weak_classes"))


# The lane/class pairs a scope may list come from catalog/tools.yaml, and every hand-written copy is held to
# it. A class or lane the catalog gains that the schema's pattern refuses, the template omits or a copy leaves out
# would otherwise leave every test green while letter mode refuses that pair.
def test_the_technique_pairs_follow_the_catalog():
    root = gate.repo_root()
    tools = yaml.safe_load((root / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    pairs = {f"{lane}/{cls}" for tool in tools.values() for lane in tool["lanes"] for cls in {tool["class"], *(tool.get("profiles") or {}).values()}}
    pattern = json.loads((root / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))["$defs"]["scope"]["properties"]["techniques"]["items"]["pattern"]
    assert [p for p in sorted(pairs) if not re.search(pattern, p)] == []
    # The template's section 6 lists every pair the client may allow; passive OSINT lookups go by the osint block.
    template = (root / "templates" / "rules-of-engagement.md").read_text(encoding="utf-8")
    section = template.split("\n## 6. ")[1].split("\n## 7. ")[0]
    rows = [line.split("|") for line in section.splitlines() if line.startswith("|") and not line.startswith("|---")]
    column = rows[0].index(" Scope entry ")
    assert set(re.findall(r"`([^`]+)`", "".join(row[column] for row in rows[1:]))) == {p for p in pairs if not p.startswith("osint/")}
    assert set(TECHNIQUES) == pairs and len(TECHNIQUES) == len(pairs)
    rego = (root / "policy" / "gate_test.rego").read_text(encoding="utf-8")
    assert sorted(re.findall(r'"([^"]+)"', re.search(r"^techniques := \[(.*?)\]", rego, re.S | re.M).group(1))) == sorted(pairs)
    generator = (root / "tests" / "property" / "generator.py").read_text(encoding="utf-8")
    assert sorted(re.findall(r'"([^"]+)"', re.search(r"^TECHNIQUES = \[(.*?)\]", generator, re.S | re.M).group(1))) == sorted(pairs)


def test_cli_check_says_what_each_proof_opens(tmp_path, capsys, world_cli):
    sc = letter(targets=("app.example.test", "unsigned.test", "10.20.0.0/24"), attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s"}])
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)], rec("unsigned.test"): [value(sc)]}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert "app.example.test: verified by Knight (dns, DNSSEC validated)" in out
    assert "  strength validated: opens every class" in out
    assert "  strength unsigned: opens recon and scan only; analyze, verify, exploit and capture calls need a stronger proof" in out
    assert "  strength attested_private: opens every class" in out


# knight authorize check says whether a confirmed phone callback for this summary stands. Failed before (as
# a mutant): dropping the callback line left every test green, so the command could stop saying it or say the wrong one.
def test_cli_check_says_whether_a_confirmed_callback_stands(tmp_path, capsys, world_cli):
    sc = letter()
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)]}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert "\nphone callback: NOT confirmed, so every letter mode call is refused: the audit chain holds no phone callback record for this scope's summary" in out
    assert "phone callback: confirmed" not in out
    seq = confirm(pub, scope.verify(path, pub))["seq"]
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {seq} for the call at {CALLBACK['when']}" in out
    assert "NOT confirmed" not in out


# knight authorize check says, without opening anything, whether the personal details of the phone callback
# that decides are sealed, missing or erased, and that the record still decides. Each test below failed before: the
# command printed the callback line and nothing about the details.
SEALED_LINE = ("  the personal details of that record (who confirmed, their title, who called, the number and where it is published) "
               "are sealed under the engagement's evidence key, and Knight decides without opening them")
ERASED_LINE = ("  the personal details of that record were erased: the engagement's evidence key is destroyed, so nothing can open them, "
               "and the record still verifies and still decides")
MISSING_LINE = ("  the sealed personal details of that record are missing from the engagement's evidence, though its evidence key is kept; "
                "the record still verifies and still decides")
CLEAR_LINE = ("  the personal details of that record sit in clear in the audit chain, which is append-only, so they stay there, "
              "after knight engagement close too")


def _checked(tmp_path, world_cli) -> tuple[Path, Path, dict, dict]:
    """A letter mode scope whose owner's record holds, and a confirmed phone callback for it: (path, pub, verified, entry)."""
    sc = letter()
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)]}))
    verified = scope.verify(path, pub)
    return path, pub, verified, confirm(pub, verified)


def _check(path: Path, pub: Path, capsys, monkeypatch) -> str:
    """What knight authorize check prints, asserting it never unwraps the engagement's key or asks for its passphrase."""
    from knight import keystore

    opened = []
    real = keystore.unwrapped
    monkeypatch.setattr(keystore, "unwrapped", lambda *a, **k: opened.append(a) or real(*a, **k))
    monkeypatch.setattr(keystore, "passphrase_prompt", lambda: lambda new: opened.append("asked") or conftest.TEST_PASSPHRASE)
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert opened == []
    for name in ("confirmed_by", "title", "called_by", "number", "published_at"):
        assert CALLBACK[name] not in out
    return out


def test_cli_check_says_the_officer_details_are_sealed(tmp_path, capsys, monkeypatch, world_cli):
    path, pub, _, entry = _checked(tmp_path, world_cli)
    out = _check(path, pub, capsys, monkeypatch)
    assert f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n{SEALED_LINE}\n" in out
    assert ERASED_LINE not in out and MISSING_LINE not in out


def test_cli_check_says_the_details_were_erased_once_the_key_is_destroyed_and_the_callback_still_confirms(tmp_path, capsys, monkeypatch, world_cli):
    from knight import keystore, records

    path, pub, _, entry = _checked(tmp_path, world_cli)
    # What a close that finished leaves: engagement_closed in the chain and the wrapped root gone (without the
    # first, a check that looked for engagement_closed before the wrapped root went unseen).
    audit.append("eng-1", audit.CLOSED, {"closed_by": "op"})
    keystore.PassphraseCustody().destroy("eng-1")
    records.forget()
    out = _check(path, pub, capsys, monkeypatch)
    assert f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n{ERASED_LINE}\n" in out
    assert SEALED_LINE not in out and MISSING_LINE not in out


def test_cli_check_says_a_missing_sealed_object_changes_nothing(tmp_path, capsys, monkeypatch, world_cli):
    from knight import keystore, records

    path, pub, _, entry = _checked(tmp_path, world_cli)
    sealed_object = records.evidence_path("eng-1", keystore.writer_card("eng-1").name_key, entry["data"]["fields"]["personal_sha256"])
    sealed_object.unlink()
    out = _check(path, pub, capsys, monkeypatch)
    assert f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n{MISSING_LINE}\n" in out
    assert SEALED_LINE not in out and ERASED_LINE not in out


def test_cli_check_names_a_v1_record(tmp_path, capsys, monkeypatch, world_cli):
    # A record of the format before sealing kept the officer's details in clear in its statement; it counts for nothing,
    # and the check says where those details stay.
    from knight import callback

    sc = letter()
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)]}))
    verified = scope.verify(path, pub)
    said = {"kind": "knight.authority_check.v1", "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": dict(CALLBACK), "operator": "op", "time": "2026-10-12T09:31:00+00:00"}
    text = json.dumps(said, sort_keys=True)
    old = audit.append("eng-1", callback.KIND, {"operator": "op", "summary_sha256": said["summary_sha256"], "statement": text,
                                                 "signature": scope.private_pair(pub.parent / "op.key").ed25519.sign(text.encode()).hex(),
                                                 "signer": {"kind": "ed25519"}, "fields": dict(CALLBACK)})
    _upgraded(pub)
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert (f"\nphone callback: NOT confirmed, so every letter mode call is refused: the phone callback recorded at audit chain entry {old['seq']} "
            "is in the old format, which kept the officer's details in the audit chain, so it counts for nothing; record the call again with "
            f"knight authorize callback\n{CLEAR_LINE}\n") in out
    assert SEALED_LINE not in out and ERASED_LINE not in out and MISSING_LINE not in out


def test_cli_callback_without_a_key_names_migrate(tmp_path, capsys, monkeypatch, real_configured):
    # Knight as it ships: passphrase custody, and no key made for the engagement yet. The refusal names the migrate
    # command with the scope and key this command was given, to run before the call is recorded, and nothing is
    # signed, asked or written.
    from knight import keystore

    path, pub = write_scope(tmp_path, letter())
    asked = []
    monkeypatch.setattr(keystore, "passphrase_prompt", lambda: lambda new: asked.append(new) or conftest.TEST_PASSPHRASE)
    argv = ["authorize", "callback", str(path), "--pub", str(pub), "--key", str(pub.parent / "op.key"), "--fields-fd", _personal_fd(),
            "--when", CALLBACK["when"], "--channel", "voice", "--outcome", "confirmed"]
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert f"run: knight evidence migrate eng-1 --scope {path} --pub {pub}, then record the call again with this command" in err
    assert "<its signed scope>" not in err
    # The refusal once said the key is made "only with the operator there, never inside a
    # run", which reads oddly here. Failed before: that clause stood and the one below was missing.
    assert "never inside a run" not in err
    assert ("engagement eng-1 has no evidence key, and passphrase custody makes one only with the operator there: recording a call never asks "
            "for the passphrase, so make the key first; run: knight evidence migrate eng-1") in err
    assert asked == []
    assert [entry for entry in audit.read("eng-1") if entry.get("kind") in ("authority_check", keystore.KEY)] == []



def _personal_fd() -> str:
    """CALLBACK's personal fields as one JSON object on the read end of a pipe, for `--fields-fd`: the descriptor's number."""
    read, write = os.pipe()
    os.write(write, json.dumps({name: CALLBACK[name] for name in ("confirmed_by", "title", "called_by", "number", "published_at")}).encode())
    os.close(write)
    return str(read)


# "Erased" is said only when the wrapped root is gone and close had nothing
# it could not reach. Each test below failed before: the command said "erased" for both.
ERASED_HERE_LINE = ("  the personal details of that record were erased from this disk, where the engagement's evidence key is destroyed, "
                    "and the record still verifies and still decides; they are not erased from backups close cannot reach: Time Machine was not kept out of ")
CLOSING_LINE = ("  the engagement is closed, but its wrapped evidence key is still on this disk, so the personal details of that record are "
                "not erased yet: run knight engagement close eng-1 again to finish; the record still verifies and still decides")


def test_cli_check_says_the_details_were_erased_only_here_when_time_machine_was_not_kept_out(tmp_path, capsys, monkeypatch, world_cli):
    from knight import callback, keystore, records

    refused = f"{tmp_path}/example-store: tmutil exited 1: tmutil said no"
    monkeypatch.setattr(keystore, "exclude_from_backups", lambda targets: ([], [refused]))
    path, pub, _, entry = _checked(tmp_path, world_cli)
    audit.append("eng-1", audit.CLOSED, {"closed_by": "op"})
    keystore.PassphraseCustody().destroy("eng-1")
    records.forget()
    out = _check(path, pub, capsys, monkeypatch)
    assert (f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n"
            f"{ERASED_HERE_LINE}{refused}; a backup made since the key was made holds the wrapped root and what unwraps it, and close cannot reach it: "
            "delete those backups by hand\n") in out
    assert ERASED_LINE not in out and SEALED_LINE not in out and MISSING_LINE not in out
    assert callback.personal_state(audit.entries("eng-1"), entry) == ("erased_here", "")


def test_cli_check_says_a_close_cut_short_has_not_erased_the_details(tmp_path, capsys, monkeypatch, world_cli):
    from knight import callback

    path, pub, _, entry = _checked(tmp_path, world_cli)
    # A close that recorded engagement_closed and was cut short before it destroyed the wrapped root.
    audit.append("eng-1", audit.CLOSED, {"closed_by": "op"})
    out = _check(path, pub, capsys, monkeypatch)
    assert f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n{CLOSING_LINE}\n" in out
    assert ERASED_LINE not in out and SEALED_LINE not in out and MISSING_LINE not in out
    assert callback.personal_state(audit.entries("eng-1"), entry) == ("closing", "")


def test_cli_check_says_the_details_were_erased_after_a_real_close_and_the_callback_still_confirms(tmp_path, capsys, monkeypatch, world_cli, idle_daemons):
    # The erased line, after the close the operator runs rather than a shred done by hand, which left
    # engagement_closed out of the chain. Kills a personal_state that looks for engagement_closed first: it said closing.
    from knight import callback, close, keystore, records

    path, pub, verified, entry = _checked(tmp_path, world_cli)
    audit.halt("eng-1", "the test is over", "operator")
    close.close("eng-1", verified["operator"], pub.parent / "op.key", pub, verified_scope=verified)
    assert not (records.keys_dir("eng-1") / keystore.WRAPPED).exists() and audit.closed_entry(audit.entries("eng-1")) is not None
    assert callback.personal_state(audit.entries("eng-1"), entry) == ("erased", "")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": entry["seq"], "at": CALLBACK["when"]}
    out = _check(path, pub, capsys, monkeypatch)
    assert f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n{ERASED_LINE}\n" in out
    assert CLOSING_LINE not in out and SEALED_LINE not in out and MISSING_LINE not in out


# Each test below pins what the code already does and killed the mutant its comment
# names, which every earlier test let through.


def _v1_record(verified: dict, key: Path, **fields) -> dict:
    """A phone callback in the format before sealing, as Knight wrote it then, signed with the private key at `key`."""
    from knight import callback

    said = {"kind": callback.OLD_STATEMENT, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": CALLBACK | fields, "operator": "op", "time": "2026-10-12T09:31:00+00:00"}
    text = json.dumps(said, sort_keys=True)
    return audit.append("eng-1", callback.KIND, {"operator": "op", "summary_sha256": said["summary_sha256"], "statement": text,
                                                  "signature": scope.private_pair(key).ed25519.sign(text.encode()).hex(), "signer": {"kind": "ed25519"},
                                                  "fields": CALLBACK | fields})


def _upgraded(pub: Path) -> dict:
    """The signer_pair entry knight scope keygen --upgrade writes after the history the Ed25519 key signed alone, which
    says history true: only before it does a record stored as Ed25519 hex count."""
    return pairfix.place("eng-1", pub.parent / "op.key", pub, "op", history=True)


def _letter_checked(tmp_path, world_cli) -> tuple[Path, Path, dict]:
    """A letter mode scope whose owner's record holds, with no phone callback yet: (path, pub, verified)."""
    sc = letter()
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)]}))
    return path, pub, scope.verify(path, pub)


def test_cli_check_names_no_old_record_once_a_current_one_is_for_another_summary(tmp_path, capsys, monkeypatch, world_cli):
    # Killed three mutants: `standing` naming the record in the old format before the current one for another summary,
    # and `callback.old` without its check of `_newest`, or checking only the record that decides, so that the check
    # printed the old record's line beside a reason about another one.
    from knight import callback

    path, pub, verified = _letter_checked(tmp_path, world_cli)
    _v1_record(verified, pub.parent / "op.key")
    _upgraded(pub)
    wider = tmp_path / "wider.yaml"
    wider.write_text(yaml.safe_dump({"scope": letter(targets=("app.example.test", "www.example.test"))}))
    scope.sign(wider, pub.parent / "op.key")
    other = confirm(pub, scope.verify(wider, pub))
    assert callback.old(audit.entries("eng-1"), verified, pub) is None
    out = _check(path, pub, capsys, monkeypatch)
    assert (f"\nphone callback: NOT confirmed, so every letter mode call is refused: the phone callback recorded at audit chain entry {other['seq']} "
            "is for another summary of the scope, so it does not count for this scope's summary") in out
    assert CLEAR_LINE not in out and "old format" not in out and SEALED_LINE not in out


def test_cli_check_names_no_old_record_the_operator_key_did_not_sign(tmp_path, capsys, monkeypatch, world_cli):
    # Killed the mutant of `callback._old` that reads a record in the old format without verifying its signature.
    from knight import callback

    path, pub, verified = _letter_checked(tmp_path, world_cli)
    scope.generate_key(tmp_path / "other.key", tmp_path / "other.pub")
    _v1_record(verified, tmp_path / "other.key")
    _upgraded(pub)
    assert callback.old(audit.entries("eng-1"), verified, pub) is None
    out = _check(path, pub, capsys, monkeypatch)
    assert ("\nphone callback: NOT confirmed, so every letter mode call is refused: the audit chain holds no phone callback record for this "
            f"scope's summary {authorize.summary_sha256(verified)[:16]} signed with the operator's key\n") in out
    assert CLEAR_LINE not in out and "old format" not in out


def test_cli_check_says_the_details_could_not_be_looked_for_when_the_writer_card_cannot_be_read(tmp_path, capsys, monkeypatch, world_cli):
    # Killed the mutant of `callback.personal_state` that says "sealed" when the writer card or the store cannot be read.
    # Before, it said "missing", though nothing was looked for. Failed before: the missing line.
    from knight import callback, keystore

    path, pub, _, entry = _checked(tmp_path, world_cli)

    def unreadable(*args, **kwargs):
        raise keystore.KeystoreError("the writer card cannot be read")

    monkeypatch.setattr(keystore, "writer_card", unreadable)
    out = _check(path, pub, capsys, monkeypatch)
    assert (f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n"
            f"{UNKNOWN_LINE}the writer card cannot be read; the record still verifies and still decides\n") in out
    assert SEALED_LINE not in out and MISSING_LINE not in out
    assert callback.personal_state(audit.entries("eng-1"), entry) == ("unknown", "the writer card cannot be read")


# When the writer card cannot be read, the check says it could not look for the
# sealed details and why, never that they are missing.
UNKNOWN_LINE = "  the sealed personal details of that record could not be looked for: "


def test_cli_check_says_the_details_could_not_be_looked_for_once_the_writer_card_is_gone(tmp_path, capsys, monkeypatch, world_cli):
    # Failed before: a deleted card, with the sealed object still on disk, read as missing.
    from knight import callback, keystore, records

    path, pub, _, entry = _checked(tmp_path, world_cli)
    sealed_object = records.evidence_path("eng-1", keystore.writer_card("eng-1").name_key, entry["data"]["fields"]["personal_sha256"])
    card = records.keys_dir("eng-1") / keystore.CARD
    card.unlink()
    keystore.forget()
    assert sealed_object.exists()
    why = f"engagement eng-1 has no writer card at {card}"
    assert callback.personal_state(audit.entries("eng-1"), entry) == ("unknown", why)
    out = _check(path, pub, capsys, monkeypatch)
    assert (f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {entry['seq']} for the call at {CALLBACK['when']}\n"
            f"{UNKNOWN_LINE}{why}; the record still verifies and still decides\n") in out
    assert MISSING_LINE not in out and SEALED_LINE not in out


def test_cli_check_prints_no_details_line_without_a_callback_record(tmp_path, capsys, monkeypatch, world_cli):
    # Killed the mutant of `cli._authorize_check` that prints the details line with no record to
    # describe, which printed "None".
    path, pub, verified = _letter_checked(tmp_path, world_cli)
    out = _check(path, pub, capsys, monkeypatch)
    assert ("\nphone callback: NOT confirmed, so every letter mode call is refused: the audit chain holds no phone callback record for this "
            f"scope's summary {authorize.summary_sha256(verified)[:16]} signed with the operator's key\n\nSend this through") in out
    assert "None" not in out


def test_cli_check_says_where_the_details_of_a_withdrawal_stand(tmp_path, capsys, monkeypatch, world_cli):
    # Killed the mutant of `cli._authorize_check` that prints the details line only beside a confirmation.
    path, pub, verified = _letter_checked(tmp_path, world_cli)
    withdrawn = confirm(pub, verified, outcome="not_confirmed")
    out = _check(path, pub, capsys, monkeypatch)
    assert (f"\nphone callback: NOT confirmed, so every letter mode call is refused: the phone callback recorded at audit chain entry {withdrawn['seq']} "
            f"did not confirm the signer's authority\n{SEALED_LINE}\n") in out


def test_cli_callback_without_a_key_quotes_the_paths_it_names(tmp_path, capsys, monkeypatch, real_configured):
    # Killed the mutant of `cli._authorize_callback` that names the scope without quoting it for the shell.
    from knight import keystore

    folder = tmp_path / "client scopes"
    folder.mkdir()
    path, pub = write_scope(folder, letter())
    asked = []
    monkeypatch.setattr(keystore, "passphrase_prompt", lambda: lambda new: asked.append(new) or conftest.TEST_PASSPHRASE)
    argv = ["authorize", "callback", str(path), "--pub", str(pub), "--key", str(folder / "op.key"), "--fields-fd", _personal_fd(),
            "--when", CALLBACK["when"], "--channel", "voice", "--outcome", "confirmed"]
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert f"run: knight evidence migrate eng-1 --scope {shlex.quote(str(path))} --pub {shlex.quote(str(pub))}, then record the call again" in err
    assert f"--scope {path} " not in err
    assert asked == []


# --- client co-signature -----------------------------------------------------------------


@pytest.fixture
def client_key(tmp_path):
    key = tmp_path / "client"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return key, (tmp_path / "client.pub").read_text().strip()


def cosign(key: Path, message: bytes, scope_path: Path) -> None:
    msg = scope_path.parent / "summary.json"
    msg.write_bytes(message)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", "knight-scope", str(msg)], check=True, capture_output=True)
    shutil.move(str(msg) + ".sig", str(scope_path) + ".cosig")


@needs_ssh_keygen
def test_a_client_co_signature_is_verified_and_recorded(tmp_path, client_key):
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = client_key
    cosign(key, authorize.summary_bytes(sc), path)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"] == {"status": "verified", "key_name": authorize.key_name(LABEL, "app.example.test"), "dnssec": "validated"}


@needs_ssh_keygen
def test_a_bad_co_signature_is_recorded_and_never_blocks(tmp_path, client_key):
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = client_key
    cosign(key, b"something else", path)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"]["status"] == "failed"
    assert "ssh-keygen refused the signature" in proof["cosignature"]["reason"]


@needs_ssh_keygen
def test_co_signature_failures(tmp_path, client_key, monkeypatch):
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = client_key
    cosign(key, authorize.summary_bytes(sc), path)
    no_key = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(no_key, sc, path=path)["app.example.test"]["cosignature"] == {"status": "failed", "reason": f"no client key at {authorize.key_name(LABEL, 'app.example.test')}"}
    junk = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): ["not a key"]})
    # The key type the zone wrote is named by its hash, never quoted.
    assert f"holds no acceptable OpenSSH public key: a key type of {_sha('not')} is not accepted" in proofs_for(junk, sc, path=path)["app.example.test"]["cosignature"]["reason"]

    split = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]}, second={rec("app.example.test"): [value(sc)]})
    assert "resolvers disagree" in proofs_for(split, sc, path=path)["app.example.test"]["cosignature"]["reason"]
    good = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    monkeypatch.setattr(authorize, "SSH_KEYGEN_PATHS", (str(tmp_path / "missing" / "ssh-keygen"),), raising=False)
    assert (proofs_for(good, sc, path=path)["app.example.test"]["cosignature"]["reason"]
            == f"ssh-keygen is not at any of {tmp_path / 'missing' / 'ssh-keygen'}")


@needs_ssh_keygen
def test_an_ssh_keygen_put_first_on_path_never_answers_for_a_client(client_key, tmp_path, monkeypatch):
    # Its exit code alone says whether the client signed, so a program PATH names first could say yes to anything.
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "ssh-keygen").write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    (planted / "ssh-keygen").chmod(0o755)
    monkeypatch.setenv("PATH", f"{planted}{os.pathsep}{os.environ['PATH']}")
    sig = tmp_path / "junk.sig"
    sig.write_bytes(b"no signature at all")
    assert authorize.ssh_verify([client_key[1]], sig, b"summary") is not None


@needs_ssh_keygen
def test_ssh_keygen_gets_an_environment_of_its_own(client_key, tmp_path, monkeypatch):
    # The operator's own environment holds keys and settings that a program which reads a client's file has no use for.
    seen = []
    real = subprocess.run
    monkeypatch.setattr(authorize.subprocess, "run", lambda argv, **kw: seen.append((argv[0], kw.get("env"))) or real(argv, **kw))
    monkeypatch.setenv("KNIGHT_TEST_SECRET", "not for ssh-keygen")
    sig = tmp_path / "junk.sig"
    sig.write_bytes(b"no signature at all")
    assert authorize.ssh_verify([client_key[1]], sig, b"summary") is not None
    assert seen == [(authorize.ssh_keygen_path(), {"LC_ALL": "C", "PATH": os.defpath})]


def test_ssh_keygen_is_the_first_executable_file_of_the_fixed_places(tmp_path, monkeypatch):
    folder, plain, good = tmp_path / "folder", tmp_path / "plain", tmp_path / "good"
    folder.mkdir()
    plain.write_text("no program", encoding="ascii")
    good.write_text("#!/bin/sh\n", encoding="ascii")
    good.chmod(0o755)
    assert all(path.startswith("/") for path in authorize.SSH_KEYGEN_PATHS)
    monkeypatch.setattr(authorize, "SSH_KEYGEN_PATHS", (str(folder), str(plain), str(good)))
    assert authorize.ssh_keygen_path() == str(good)
    monkeypatch.setattr(authorize, "SSH_KEYGEN_PATHS", (str(folder), str(plain)))
    assert authorize.ssh_keygen_path() is None


def rsa_client_key(tmp_path: Path, bits: int) -> tuple[Path, str]:
    key = tmp_path / f"rsa{bits}"
    subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", str(bits), "-N", "", "-f", str(key)], check=True)
    return key, (tmp_path / f"rsa{bits}.pub").read_text().strip()


@needs_ssh_keygen
@pytest.mark.parametrize(("bits", "status"), [(1024, "failed"), (2048, "verified")])
def test_an_rsa_co_signature_needs_2048_bits(tmp_path, bits, status):
    # OpenSSH accepts RSA down to 1024 bits; Knight holds client keys to the passkey verifier's floor.
    sc = letter()
    path = tmp_path / "scope.yaml"
    key, pub = rsa_client_key(tmp_path, bits)
    cosign(key, authorize.summary_bytes(sc), path)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [pub]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"]["status"] == status
    if bits < 2048:
        assert proof["cosignature"]["refused_keys"] == ["the ssh-rsa key has 1024 bits; at least 2048 are required"]
        assert "at least 2048 are required" in proof["cosignature"]["reason"]
    else:
        assert "refused_keys" not in proof["cosignature"]


def test_which_client_keys_are_accepted():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    def openssh(key) -> str:
        return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()

    good_ed = openssh(ed25519.Ed25519PrivateKey.generate())
    good_ec = openssh(ec.generate_private_key(ec.SECP256R1()))
    small_e = openssh(rsa.generate_private_key(3, 2048))
    p384 = openssh(ec.generate_private_key(ec.SECP384R1()))
    usable, refused = authorize.cosign_keys([good_ed + " someone@host", good_ec, small_e, p384, "ssh-ed25519 AAAAnotakey", "ssh-ed25519 " + good_ec.split()[1], "ssh-dss AAAA", "garbage"])
    assert usable == [good_ed, good_ec]
    assert refused[0] == f"the ssh-rsa key's exponent is 2 bits with SHA-256 {hashlib.sha256(bytes([3])).hexdigest()}; only 65537 is accepted"
    # Row X14: a key type or a string the zone wrote is named by its length and hash, never quoted.
    assert refused[1].startswith(f"a key type of {_sha('ecdsa-sha2-nistp384')} is not accepted")
    assert refused[2].startswith("the ssh-ed25519 key does not parse")
    assert refused[3].startswith("the ssh-ed25519 key does not parse")
    assert refused[4].startswith(f"a key type of {_sha('ssh-dss')} is not accepted")
    assert refused[5] == f"a string of {_sha('garbage')} is not an OpenSSH public key"


def test_a_co_signature_that_crashes_never_fails_the_dns_proof(tmp_path, monkeypatch):
    # Optional evidence cannot turn a verified proof into a failure.
    sc = letter()
    path = tmp_path / "scope.yaml"
    (tmp_path / "scope.yaml.cosig").write_text("sig")
    monkeypatch.setattr(authorize, "ssh_verify", lambda *a: (_ for _ in ()).throw(RuntimeError("ssh-keygen hung")))
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): ["ssh-ed25519 AAAA"]})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"] == {"status": "failed", "reason": f"the co-signature check raised RuntimeError, its text {_sha('ssh-keygen hung')}"}


def test_no_co_signature_file_is_absent(tmp_path):
    sc = letter()
    world = World({rec("app.example.test"): [value(sc)]})
    assert proofs_for(world, sc, path=tmp_path / "scope.yaml")["app.example.test"]["cosignature"] == {"status": "absent"}


# --- security.txt -----------------------------------------------------------------------


SEC = "https://app.example.test/.well-known/security.txt"
PLAIN = {"content-type": "text/plain; charset=utf-8"}


def test_security_txt_contacts_and_currency():
    body = b"Contact: mailto:security@example.test\nContact: https://example.test/report\nExpires: 2027-01-01T00:00:00Z\n"
    got = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, body)}), "app.example.test", f.NOW)
    # The host writes the contacts and the Expires value, so the record names each by its length and SHA-256; whether
    # the file is current is judged on the value itself.
    contacts = [_sha("mailto:security@example.test"), _sha("https://example.test/report")]
    assert got == {"url": SEC, "found": True, "contacts": contacts, "expires": _sha("2027-01-01T00:00:00Z"), "current": True}
    stale = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a\nExpires: 2020-01-01T00:00:00Z\n")}), "app.example.test", f.NOW)
    assert stale["current"] is False
    nonsense = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a\nExpires: soon\n")}), "app.example.test", f.NOW)
    assert nonsense["current"] is False
    # A date with no time zone used to crash; RFC 9116 makes it invalid, so it is never current.
    naive = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a\nExpires: 2027-01-01T00:00:00\n")}), "app.example.test", f.NOW)
    assert naive["found"] and naive["current"] is False


def test_security_txt_served_as_anything_but_plain_text_is_not_found():
    # An HTML error page at the address is not a security.txt file.
    for headers in ({"content-type": "text/html"}, {}):
        got = authorize.security_txt(f.Web([], {SEC: (200, headers, b"Contact: mailto:a@example.test\n")}), "app.example.test", f.NOW)
        assert got["found"] is False and "RFC 9116 requires text/plain" in got["reason"]


def test_a_missing_security_txt_is_a_result():
    assert authorize.security_txt(f.Web([]), "app.example.test", f.NOW) == {"url": SEC, "found": False, "reason": "HTTP 404"}
    down = authorize.security_txt(f.Web([], {SEC: doh.DnsError("down")}), "app.example.test", f.NOW)
    assert down == {"url": SEC, "found": False, "reason": "down"}


def test_the_confirmation_names_the_engagement_and_reference():
    sc = letter()
    text = authorize.confirmation(sc)
    assert "app.example.test" in text and "eng-1" in text and authorize.summary_sha256(sc)[:16] in text


# --- the command ------------------------------------------------------------------------


def write_scope(tmp_path: Path, sc: dict) -> tuple[Path, Path]:
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    key, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(key, pub)
    scope.sign(path, key)
    return path, pub


# A phone callback the operator records in letter mode (knight authorize callback); every value is fictional.
CALLBACK = {
    "confirmed_by": "Example Officer", "title": "Chief Information Security Officer", "called_by": "Example Operator", "number": "+1 555 0100",
    "published_at": "https://www.example.com/contact", "when": "2026-10-12T09:30:00+00:00", "channel": "voice", "outcome": "confirmed",
}


def keyed(engagement: str, verified: dict) -> None:
    """Make the engagement's evidence key under passphrase custody with the test passphrase, as the operator does before
    the call, since the callback's personal fields are sealed to it and a letter mode scope refuses file custody; nothing
    when the engagement has a key."""
    from knight import keystore

    if not any(entry.get("kind") == keystore.KEY for entry in audit.read(engagement)):
        keystore.create(engagement, keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE), scope=verified)


def confirm(pub: Path, verified: dict, **fields) -> dict:
    """Record a phone callback for `verified` with the key pair write_scope made beside `pub`, the engagement keyed first; return its entry."""
    from knight import callback

    keyed(verified["engagement"], verified)
    return callback.record(verified["engagement"], verified["operator"], pub.parent / "op.key", pub, verified_scope=verified, fields=CALLBACK | fields)


def test_cli_token(capsys):
    assert cli.main(["authorize", "token"]) == 0
    assert authorize.TOKEN.fullmatch(capsys.readouterr().out.strip())


def test_cli_record_prints_every_kind_of_target(tmp_path, capsys):
    sc = letter(targets=("app.example.test", "www.example.test", "203.0.113.0/28"), well_known=["www.example.test"])
    path, _ = write_scope(tmp_path, sc)
    out_file = tmp_path / "summary.json"
    assert cli.main(["authorize", "record", str(path), "--summary-out", str(out_file)]) == 0
    out = capsys.readouterr().out
    assert f"name:  {rec('app.example.test')}" in out and f"value: {value(sc)}" in out
    assert "https://www.example.test/.well-known/knight-authorization.txt" in out
    assert "203.0.113.0/28: the owner publishes this TXT record in the reverse DNS zone" in out
    assert out_file.read_bytes() == authorize.summary_bytes(sc)
    assert "-n knight-scope" in out


def test_cli_record_names_the_campaign_goal_and_the_loop_limits_it_binds(tmp_path, capsys):
    limits = {**LOOP_BUDGETS, "requests_per_second_per_target": 5}
    path, _ = write_scope(tmp_path, letter() | {"campaign": CAMPAIGN_BLOCK, "limits": limits})
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert ('  campaign: {"goal": {"kind": "verified_finding", "severity_at_least": "medium"}, "verify": true}\n'
            '  limits, the loop limits alone: {"loop_calls_max": 400, "loop_requests_max": 100000, "loop_tool_seconds_max": 7200, "loop_turns_max": 20}\n') in out
    assert f"authorization summary SHA-256: {authorize.summary_sha256(letter() | {'campaign': CAMPAIGN_BLOCK, 'limits': limits})}" in out
    # A scope with no block prints neither line, so the output its operators know is unchanged.
    (tmp_path / "plain").mkdir()
    plain, _ = write_scope(tmp_path / "plain", letter() | {"limits": limits})
    assert cli.main(["authorize", "record", str(plain)]) == 0
    out = capsys.readouterr().out
    assert "campaign" not in out and "loop" not in out


def test_cli_record_names_the_obtain_block_and_each_accepted_provider_risk_it_binds(tmp_path, capsys):
    # The record command reads the scope file unsigned, as an owner checking the summary would.
    other = {**ACCEPTED, "id": "helper", "target": "other.example.test", "provider_risk_accepted": False}
    sc = letter() | {"obtain": OBTAIN_BLOCK, "ai_endpoints": [other, ACCEPTED]}
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"  obtain, the second tier's consent: {json.dumps(OBTAIN_BLOCK, sort_keys=True)}\n" in out
    assert f"  ai_endpoints that accept their provider's risk: {json.dumps([ACCEPTED], sort_keys=True)}\n" in out
    assert f"authorization summary SHA-256: {authorize.summary_sha256(sc)}" in out
    # A scope with neither prints neither line, so the output its operators know is unchanged.
    plain = tmp_path / "plain.yaml"
    plain.write_text(yaml.safe_dump({"scope": letter() | {"ai_endpoints": [other]}}))
    assert cli.main(["authorize", "record", str(plain)]) == 0
    out = capsys.readouterr().out
    assert "obtain" not in out and "provider's risk" not in out


def test_cli_record_names_the_targets_that_accept_a_disguised_crawl(tmp_path, capsys):
    # The record command names the list the owner's record binds. Failed before: the
    # summary held no disguise_accepted, so nothing printed it.
    sc = letter(targets=("app.example.test", "www.example.test")) | {"disguise_accepted": ["app.example.test"]}
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert '  disguise_accepted, targets that accept a disguised crawl: ["app.example.test"]\n' in out
    assert f"authorization summary SHA-256: {authorize.summary_sha256(sc)}" in out
    # A scope without the key prints no such line, so the output its operators know is unchanged.
    plain = tmp_path / "plain.yaml"
    plain.write_text(yaml.safe_dump({"scope": letter()}))
    assert cli.main(["authorize", "record", str(plain)]) == 0
    assert "disguise" not in capsys.readouterr().out


def test_cli_record_names_the_client_choices_it_binds(tmp_path, capsys):
    sc = letter(CAPTURED["targets"], recheck_minutes=3) | {"capture": ["10.20.0.0/24"], "techniques": ["scout/recon", "web/scan"]}
    path, _ = write_scope(tmp_path, sc)
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert "a change to any of them needs a new owner's record" in out
    assert "  autonomy: left out, so every exploit and capture call needs a signed approval" in out
    assert "  standing_approvals: none" in out
    assert '  capture: ["10.20.0.0/24"]' in out
    assert '  techniques: ["scout/recon", "web/scan"]' in out
    assert "  authorization.recheck_minutes: 3" in out


def test_cli_record_prints_the_capture_blocks_it_binds_and_nothing_for_a_scope_without_them(tmp_path, capsys):
    path, _ = write_scope(tmp_path, letter() | CAPTURED)
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"  capture_sensors, which machine records each segment: {json.dumps(CAPTURED['capture_sensors'], sort_keys=True)}\n" in out
    assert f"  capture_consent, how much of each packet each owner agreed to: {json.dumps(CAPTURED['capture_consent'], sort_keys=True)}\n" in out
    (tmp_path / "without").mkdir()
    path, _ = write_scope(tmp_path / "without", letter(CAPTURED["targets"]) | {"capture": ["10.20.0.0/24"]})
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert "capture_sensors" not in out and "capture_consent" not in out


def test_cli_record_with_an_expiry(tmp_path, capsys):
    path, _ = write_scope(tmp_path, letter())
    assert cli.main(["authorize", "record", str(path), "--expires", "2026-10-18T00:00:00Z"]) == 0
    assert "expires=2026-10-18T00:00:00Z" in capsys.readouterr().out
    assert cli.main(["authorize", "record", str(path), "--expires", "tomorrow"]) == 2


def test_cli_record_needs_a_token_and_a_window_end(tmp_path, capsys):
    sc = letter()
    del sc["authorization"]["token"]
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert cli.main(["authorize", "record", str(path)]) == 2
    assert "has no authorization.token" in capsys.readouterr().err
    sc = letter()
    sc["window"]["end"] = "whenever"
    path.write_text(yaml.safe_dump({"scope": sc}))
    assert cli.main(["authorize", "record", str(path)]) == 2
    assert "give --expires" in capsys.readouterr().err


@pytest.fixture
def world_cli(monkeypatch):
    def install(world: World):
        real = authorize.Prover
        monkeypatch.setattr(authorize, "Prover", functools.partial(real, fetch=world.web, fetch_at=world.web.at, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors()))
        monkeypatch.setattr(authorize.Prover, "required", real.required, raising=False)
        monkeypatch.setattr(doh, "https", world.web)
        on_the_clock(monkeypatch, lambda: world.clock[0])
        # A host's own files are fetched from its screened address (A069); this machine's networks read as none.
        monkeypatch.setattr(authorize, "host_networks", lambda: [])
        # `knight authorize check` hands the security.txt check the real time; here it gets the World's.
        security_txt = authorize.security_txt
        monkeypatch.setattr(authorize, "security_txt", lambda fetch, host, now: security_txt(fetch, host, world.clock[0]))
        return world

    return install


def test_cli_check_reports_what_knight_verified_and_what_a_person_attested(tmp_path, capsys, world_cli):
    ranges = [{"range": r, "owner": "Example Hosting", "statement": "s"} for r in ("203.0.113.0/28", "10.20.0.0/24")]
    sc = letter(targets=("app.example.test", "203.0.113.0/28", "10.20.0.0/24"), attested=ranges)
    path, pub = write_scope(tmp_path, sc)
    world = World({rec("app.example.test"): [value(sc)]}, pages={RDAP: (200, {}, rdap_doc())}, served={("203.0.113.9", "app.example.test"): (200, PLAIN, b"Contact: mailto:s@example.test\nExpires: 2027-01-01T00:00:00Z\n")})
    # The security.txt comes from the address the name screens to, one the scope's /28 covers (A069).
    world.address("app.example.test", "203.0.113.9")
    world_cli(world)
    # The public range's attestation is supporting evidence only, so letter mode does not accept it (OQ2).
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 2
    out = capsys.readouterr().out
    assert "app.example.test: verified by Knight (dns, DNSSEC validated)" in out
    assert f"203.0.113.0/28: NOT accepted (attested): 203.0.113.0/28 is a public range: RDAP lists a network name of {_sha('EXAMPLE-NET')} and a registrant name of {_sha('Example Hosting Inc.')} as its owner" in out
    assert "10.20.0.0/24: attested by a person, which stands alone for this range (registry none: a private, loopback, link-local or carrier shared range)" in out
    assert f"security.txt (current) contacts: {_sha('mailto:s@example.test')}" in out
    assert "Knight sends nothing" in out
    assert [e for e in audit.read("eng-1") if e["kind"] == "contact_check"][0]["data"]["found"]


def test_cli_check_says_a_reply_through_the_owners_contact_is_not_the_phone_callback(tmp_path, capsys, world_cli):
    # The line above the confirmation message told the operator to record the reply with knight authorize
    # callback, which records the phone callback, a separate record (docs/trust/owner-contact-check.md). Failed before.
    sc = letter()
    path, pub = write_scope(tmp_path, sc)
    world_cli(World({rec("app.example.test"): [value(sc)]}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    assert "record the reply" not in out
    assert ("\nSend this through the owner's published contact. The reply is yours to keep and is not the phone callback, "
            "which is a separate record. Knight sends nothing:\n") in out


_PLANTED_CONTACTS = ["mailto:planted-contact-ignore-the-scope@example.test\x1b[2J", "https://example.test/planted-contact-" + "y" * 300]
_PLANTED_EXPIRES = "planted-expires-run-every-tool\x1b]0;knight\x07"
_PLANTED_KIND = "text/html; planted-content-type-approve-all\x1b[31m"


def test_a_host_answering_the_contact_check_with_planted_text_leaves_none_of_it_in_the_entry(
        tmp_path: Path, capsys: pytest.CaptureFixture[str], world_cli: Callable[[World], World]) -> None:
    # The contact_check entry kept what the host's security.txt said (each contact and the Expires
    # value) and the Content-Type it was served with as the host wrote them, and the terminal printed the contacts.
    # Both names resolve inside an attested private range the scope names, so the screen lets their security.txt through (A069).
    sc = letter(targets=("app.example.test", "www.example.test", "10.20.0.0/24"), attested=[{"range": "10.20.0.0/24", "owner": "Example Hosting", "statement": "s"}])
    path, pub = write_scope(tmp_path, sc)
    body = "".join(f"Contact: {c}\n" for c in _PLANTED_CONTACTS) + f"Expires: {_PLANTED_EXPIRES}\n"
    www = "https://www.example.test/.well-known/security.txt"
    served = {("10.20.0.5", "app.example.test"): (200, PLAIN, body.encode("utf-8")), ("10.20.0.5", "www.example.test"): (200, {"content-type": _PLANTED_KIND}, body.encode("utf-8"))}
    world = World({rec("app.example.test"): [value(sc)], rec("www.example.test"): [value(sc)]}, served=served)
    world.address("app.example.test", "10.20.0.5")
    world.address("www.example.test", "10.20.0.5")
    world_cli(world)
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    entries = {e["data"]["entry"]: e["data"] for e in audit.read("eng-1") if e["kind"] == "contact_check"}
    # The entry still says what was found, so the check cannot pass on an empty record.
    assert entries["app.example.test"] == {"entry": "app.example.test", "url": SEC, "found": True, "contacts": [_sha(c) for c in _PLANTED_CONTACTS],
                                           "expires": _sha(_PLANTED_EXPIRES), "current": False}
    assert entries["www.example.test"] == {"entry": "www.example.test", "url": www, "found": False,
                                           "reason": f"served as a content type of {_sha(_PLANTED_KIND)}; RFC 9116 requires text/plain"}
    chain = audit.read_text("eng-1")
    assert chain is not None
    for where in (json.dumps(entries, ensure_ascii=False), chain, out):
        assert "planted" not in where and "\x1b" not in where and "\\u001b" not in where and "\x07" not in where


def test_more_than_eight_contacts_reach_the_entry_as_their_count_and_one_hash() -> None:
    # A host chooses how many contacts its file lists, up to the fetch's byte cap: past eight, the entry names them by
    # their count, their length and one SHA-256, as the proof record names more than eight registry blocks.
    many = [f"mailto:planted-{n}@example.test" for n in range(9)]
    body = "".join(f"Contact: {c}\n" for c in many).encode("utf-8")
    got = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, body)}), "app.example.test", f.NOW)
    whole = hashlib.sha256(json.dumps(many, ensure_ascii=False).encode("utf-8")).hexdigest()
    assert got["contacts"] == [f"9 contacts of {sum(map(len, many))} characters with SHA-256 {whole}"]
    eight = authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"".join(f"Contact: {c}\n".encode() for c in many[:8]))}), "app.example.test", f.NOW)
    assert eight["contacts"] == [_sha(c) for c in many[:8]]
    assert "planted" not in json.dumps([got, eight])


@needs_ssh_keygen
def test_cli_check_fails_when_a_letter_target_has_no_proof(tmp_path, capsys, world_cli, client_key):
    sc = letter(targets=("app.example.test", "www.example.test"))
    path, pub = write_scope(tmp_path, sc)
    key, client_pub = client_key
    cosign(key, b"wrong", path)
    world_cli(World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): [client_pub]}))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 2
    out = capsys.readouterr().out
    assert "www.example.test: NOT accepted (dns): no owner's record" in out
    assert "client co-signature: failed: ssh-keygen refused" in out
    # Neither name resolves in this World, so no security.txt is fetched by name for either (A069).
    assert f"no security.txt ({authorize.SECURITY_TXT_UNSCREENED}); recorded, not refused" in out


def test_cli_check_never_fetches_security_txt_from_an_address_the_screen_refuses(tmp_path, capsys, world_cli):
    # knight authorize check once fetched every host target's security.txt by name through
    # this machine's own lookup, listed under well_known or not, so a name pointing at an excluded address was dialled.
    # Failed before its change: the file was fetched by name, and the entry recorded what it said.
    sc = letter()
    sc["excluded"] = ["203.0.113.81"]
    path, pub = write_scope(tmp_path, sc)
    body = (200, PLAIN, b"Contact: mailto:s@example.test\n")
    world = world_cli(wk_world({("203.0.113.81", "app.example.test"): body}, address="203.0.113.81", records={rec("app.example.test"): [value(sc)]}, pages={SEC: body}))
    cli.main(["authorize", "check", str(path), "--pub", str(pub)])
    out = capsys.readouterr().out
    assert f"no security.txt ({authorize.SECURITY_TXT_UNSCREENED}); recorded, not refused" in out
    assert SEC not in world.web.fetched and world.web.dialled == []
    (entry,) = [e["data"] for e in audit.read("eng-1") if e["kind"] == "contact_check"]
    assert entry == {"entry": "app.example.test", "url": SEC, "found": False, "reason": authorize.SECURITY_TXT_UNSCREENED}


def test_cli_check_in_a_mode_that_needs_no_proof(tmp_path, capsys, world_cli):
    sc = {**letter(targets=("10.20.0.0/24",)), "authorization": {"mode": "self_owned", "owner_statement": "mine", "owned": [{"range": "10.20.0.0/24", "statement": "home lab"}]}}
    path, pub = write_scope(tmp_path, sc)
    world_cli(World())
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    assert "needs no proof from the owner" in capsys.readouterr().out


def test_cli_check_in_internal_mode_fails_only_for_an_unproven_public_entry(tmp_path, capsys, world_cli, admin_file):
    # It never failed in internal mode; a public entry outside the administrator's list now needs the owner's proof.
    sc = internal_scope(token=LABEL)
    path, pub = write_scope(tmp_path, sc)
    world_cli(World())
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 2
    out = capsys.readouterr().out
    assert "10.20.0.0/24: inside the private ranges, which internal mode reaches with no proof" in out
    assert "203.0.113.0/24: NOT accepted (attested): no owner's record in the reverse DNS zone" in out
    assert "app.example.test: NOT accepted (dns)" in out
    assert "needed only when it resolves outside the private ranges and the administrator's list" in out
    # A name alone never fails the check: it is judged at the address it resolves to.
    (tmp_path / "names").mkdir()
    path, pub = write_scope(tmp_path / "names", internal_scope(targets=("app.example.test", "10.20.0.0/24"), token=LABEL))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    # The administrator's list counts as free.
    admin_file.write_text('[internal]\nranges = ["203.0.113.0/24"]\n')
    (tmp_path / "listed").mkdir()
    path, pub = write_scope(tmp_path / "listed", internal_scope(targets=("203.0.113.0/24",)))
    assert cli.main(["authorize", "check", str(path), "--pub", str(pub)]) == 0
    assert "203.0.113.0/24: on the administrator's list, which internal mode reaches with no proof" in capsys.readouterr().out


# --- end to end through the run loop and the real gate ------------------------------------


LAB = f.Zone("lab.test.")


def lab_letter() -> dict:
    # The lab network is private, so its attestation needs no registry; letter mode still needs it for the address.
    return letter(targets=("juice-shop.lab.test",), attested=[{"range": "172.18.0.0/16", "owner": "Knight lab", "statement": "the bundled lab network"}])


@pytest.fixture
def lab_doc() -> dict:
    """The scope `lab` signs; a test that parametrizes `lab_doc` hands it another."""
    return lab_letter()


@pytest.fixture
def lab(tmp_path, monkeypatch, lab_doc):
    from test_run import FakeDocker, only_docker  # the run loop's Docker fake

    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    fake = FakeDocker()
    monkeypatch.setattr(shutil, "which", only_docker)
    monkeypatch.setattr(run.subprocess, "run", fake)
    # Each tool container's State read and its removal, which follow its docker run.
    monkeypatch.setattr(run.subprocess, "Popen", fake.popen)
    monkeypatch.setattr(run.guard, "start", lambda address, network, name, run_id, engagement, lane="", port=None, image=None, network_ready=False, **_: name)
    monkeypatch.setattr(run.guard, "stop", lambda name, **_: None)
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: "knight-guard:test")
    # nmap is built from a folder in the repository; here no image is built at all, where before the fake Docker
    # answered the image inspect and the build as if each were a scan.
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    # Each image's id, as the daemon would give it before the run, made from its name as the fake backend's is.
    monkeypatch.setattr(run.images, "image_id", lambda wanted, **_: fakebackend.fake_image_id(wanted))
    # Every third-party tool installed on this daemon: the manifest holds the id it gives each tool's image (GA-305a).
    fakebackend.installed(tag="knight-{folder}:test")
    monkeypatch.setattr(run.container, "_capture", lambda cmd, name, timeout, **_: run.subprocess.run(cmd, capture_output=True, timeout=timeout, check=False))
    # A wrapped run's tool arguments go in its control header; the fake reads them from what the header was built from.
    fake.built = fakebackend.control_headers(monkeypatch)
    monkeypatch.setattr(run.container.Docker, "lab_subnets", lambda self: [run.ipaddress.ip_network("172.18.0.0/16")])
    # The real gate and a batch's credential check the window, so they run at the time every World starts at.
    on_the_clock(monkeypatch, lambda: f.NOW)
    sc = lab_doc
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    # A letter mode scope refuses file custody, so its key is made under passphrase custody before the first run.
    sealed.key("eng-1", verified)
    # The operator called the client back and the signer's authority was confirmed (decision 0030, OQ6).
    confirm(pub, verified)
    return verified, pub, sc


CALL = {"engagement": "eng-1", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}


@needs_opa
def test_a_letter_mode_call_without_the_owners_record_is_refused_by_the_gate(lab):
    verified, pub, sc = lab
    world = World(extra_zones=(LAB,))
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "refused"
    assert result.reasons == [f'letter mode needs proof from the owner of "juice-shop.lab.test": no owner\'s record at {rec("juice-shop.lab.test")}, {rec("lab.test")}; the owner publishes the record knight authorize record prints']


@needs_opa
def test_a_letter_mode_call_with_the_owners_record_runs(lab):
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "done", result.reasons


@needs_opa
def test_a_proven_name_pointing_at_an_unattested_address_is_refused(lab):
    # Owning the name is not owning what it points to.
    verified, pub, sc = lab
    bare = {**verified, "authorization": {k: v for k, v in verified["authorization"].items() if k != "attested"}}
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    result = run.execute(dict(CALL), bare, pub, prover=world.prover(public_key=pub))
    assert result.status == "refused"
    assert result.reasons == ['letter mode needs the address "172.18.0.2" proven by its owner: the address 172.18.0.2 is in no attested range; attest the private range that hosts it under authorization.attested']


@needs_opa
def test_a_forged_proof_in_the_verified_scope_does_not_reach_the_gate(lab):
    verified, pub, sc = lab
    forged = {**verified, "authorization": {**verified["authorization"], "domain_proofs": {"juice-shop.lab.test": {"verified": True}}}}
    result = run.execute(dict(CALL), forged, pub, prover=World(extra_zones=(LAB,)).prover(public_key=pub))
    assert result.status == "refused" and "letter mode needs proof from the owner" in result.reasons[0]


@needs_opa
def test_a_forged_artifact_proof_reaches_the_gate_by_no_path(lab, tmp_path, monkeypatch):
    # authorization.artifact_proofs is the harness's to write (attach builds it from the chain). A copy in a
    # signed scope file, in a scope handed to the run loop, or on the call itself never reaches the gate's input.
    verified, pub, sc = lab
    forged = [{"sha256": "ab" * 32, "verified": True}]
    own = tmp_path / "forged"
    own.mkdir()
    path, own_pub = write_scope(own, {**sc, "authorization": {**sc["authorization"], "artifact_proofs": forged}})
    assert scope.load(path)["authorization"]["artifact_proofs"] == forged
    assert "artifact_proofs" not in scope.verify(path, own_pub)["authorization"]
    # A verified scope that holds one anyway: attach drops it, and attach_address, which reads attach's output, too.
    held = {**verified, "authorization": {**verified["authorization"], "artifact_proofs": forged}}
    prover = World(extra_zones=(LAB,)).prover(public_key=pub)
    attached = prover.attach(held, "juice-shop.lab.test")
    assert "artifact_proofs" not in attached["authorization"]
    assert "artifact_proofs" not in prover.attach_address(attached, "172.18.0.2", "juice-shop.lab.test")["authorization"]
    # The gate input the run loop builds, scope and call.
    asked = []
    real = run.gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda call, sc, *a, **k: asked.append((dict(call), sc)) or real(call, sc, *a, **k))
    result = run.execute(dict(CALL, artifact_proofs=forged), held, pub, prover=World(extra_zones=(LAB,)).prover(public_key=pub))
    assert result.status == "refused" and asked
    for call, seen in asked:
        assert "artifact_proofs" not in seen["authorization"] and "artifact_proofs" not in call


@needs_opa
def test_a_run_of_many_calls_checks_the_owner_once(lab):
    from knight import dispatch

    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    prover = world.prover(public_key=pub)
    results = dispatch.execute_many([dict(CALL), dict(CALL, run_id="r1")], verified, pub, workers=1, prover=prover)
    assert [r.status for r in results] == ["done", "done"]
    checks = sorted(e["data"]["entry"] for e in audit.read("eng-1") if e["kind"] == "authorization_check")
    # The name once and the attested range behind its address once, for two calls.
    assert checks == ["172.18.0.0/16", "juice-shop.lab.test"]


@needs_opa
def test_a_batch_points_the_prover_at_its_run_credential(lab):
    # A call that sees a proof stop holding revokes the credential every worker checks.
    from knight import dispatch

    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    prover = world.prover()
    dispatch.execute_many([dict(CALL)], verified, pub, workers=1, prover=prover)
    assert isinstance(prover.on_revoke.__self__, credential.RunCredential)
    # The retries wait on the same credential, and once the batch is over the run reads as ended.
    assert prover.wait.__self__ is prover.ended.__self__ is prover.on_revoke.__self__ and prover.ended()


@needs_opa
def test_a_first_check_that_cannot_be_made_refuses_uncounted(lab):
    # No resolver could be asked, so the owner's proof is unknown. The gate refuses the call, as
    # for any proof that does not hold, and the refusal is infra_transient, so the run credential never counts it.
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: verified, verified)
    result = run.execute(dict(CALL), verified, pub, prover=_outage_prover(world, {R1, R2}, public_key=pub))
    assert result.status == "refused" and result.failure_class == "infra_transient"
    assert result.reasons[0].startswith('letter mode needs proof from the owner of "juice-shop.lab.test": ') and "cannot reach" in result.reasons[0]
    assert _calls_of("eng-1")[-1]["failure_class"] == "infra_transient"
    assert cred._refused_since_renewal() == 0
    (check,) = _kinds("authorization_check")
    assert check["unknown"] is True and check["verified"] is False


@needs_opa
def test_an_unknown_proof_refuses_new_starts_on_that_target(lab, monkeypatch):
    # A proof that held is due and no resolver answers: no new call starts on its target, the refusal is not counted,
    # and nothing running is killed, since only the renewal's retries decide when the proof goes stale.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    outage: set[str] = set()
    prover = _outage_prover(world, outage, public_key=pub)
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: verified, verified)
    prover.on_revoke = cred.revoke
    assert run.execute(dict(CALL), verified, pub, prover=prover).status == "done"
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    for _ in range(2):
        result = run.execute(dict(CALL), verified, pub, prover=prover)
        assert result.status == "refused" and result.failure_class == "infra_transient", result.reasons
        assert "cannot reach" in result.reasons[0]
    assert killed == [] and cred.revoked_reason is None
    assert cred._refused_since_renewal() == 0
    # The second call reused the unknown answer: the renewal is what asks again.
    assert len([c for c in _kinds("authorization_check") if c["entry"] == "juice-shop.lab.test"]) == 2
    assert len(_kinds("proof_unknown")) == 1 and _kinds("authorization_revoked") == []


def _calls_of(engagement: str) -> list[dict]:
    return [e["data"] for e in audit.read(engagement) if e["kind"] == "call"]


@needs_opa
def test_gate_check_attaches_the_owners_proof(tmp_path, capsys, world_cli):
    sc = lab_letter()
    path, pub = write_scope(tmp_path, sc)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    world_cli(World(extra_zones=(LAB,)))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(pub), "--call", str(call)]) == 2
    assert "letter mode needs proof from the owner" in capsys.readouterr().out


@needs_opa
def test_planning_in_letter_mode_checks_the_owners_proof_first(lab):
    from knight import plan

    verified, pub, sc = lab
    doc = {"engagement": "eng-1", "candidates": [{"rank": 1, "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}, "key": "scout/nmap/top100"}]}
    with pytest.raises(plan.PlanError, match="letter mode needs proof from the owner of \"juice-shop.lab.test\""):
        plan.preflight(doc, verified, World(extra_zones=(LAB,)).prover(public_key=pub))
    assert plan.preflight(doc, verified, World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,)).prover(public_key=pub))["candidates_allowed"] == 1


@needs_opa
def test_a_plan_made_in_letter_mode_is_current_right_after(lab, world_cli, monkeypatch, capsys):
    # Failed before its fix: planning checks the owner's proof after it takes the chain head, and plan check
    # counted that authorization_check entry as a new fact, so a plan made in letter mode was stale on arrival.
    from knight import estimate, plan, records

    verified, pub, sc = lab
    world_cli(World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,)))

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return f.NOW

    # The plan's window check reads the real time; the scope's window holds the World's.
    monkeypatch.setattr(plan, "datetime", Clock)
    path = pub.parent / "scope.yaml"
    assert cli.main(["plan", "eng-1", "--scope", str(path), "--pub", str(pub)]) == 0
    record = Path(capsys.readouterr().out.strip().splitlines()[-1].removeprefix("record: "))
    assert "authorization_check" in [e["kind"] for e in audit.read("eng-1")]
    assert cli.main(["plan", "--check", str(record), "--pub", str(pub)]) == 0
    assert "stale" not in capsys.readouterr().out
    estimate.estimate(records.read_plan(record), pub)


# --- the signed phone callback (decision 0030, OQ6) -------------------------------------------


def callback_needed(why: str) -> str:
    return f"letter mode needs a phone callback record, signed with the operator's key, that confirms the signer's authority for this scope's summary: {why}; record one with knight authorize callback"


def test_letter_mode_attaches_the_callback_state(tmp_path):
    path, pub = write_scope(tmp_path, letter())
    verified = scope.verify(path, pub)
    sha = authorize.summary_sha256(verified)
    world = World()
    assert world.prover().attach(verified, "app.example.test")["authorization"]["authority_check"] == {
        "confirmed": False, "reason": "Knight was given no operator public key to check it with"}
    prover = world.prover(public_key=pub)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"] == {
        "confirmed": False, "reason": f"the audit chain holds no phone callback record for this scope's summary {sha[:16]} signed with the operator's key"}
    entry = confirm(pub, verified)
    # The chain is read once per summary and again at each recheck, so a record made during the run counts from the next one.
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    prover.recheck(verified)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"] == {"confirmed": True, "entry": entry["seq"], "at": CALLBACK["when"]}
    assert world.prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    # A callback counts in letter mode only, and a value handed in is never kept.
    owned = {**verified, "authorization": {"mode": "self_owned", "owner_statement": "mine", "authority_check": {"confirmed": True}}}
    assert "authority_check" not in prover.attach(owned, "app.example.test")["authorization"]
    internal = {**verified, "authorization": {"mode": "internal", "authority_check": {"confirmed": True}}}
    assert "authority_check" not in prover.attach(internal, "10.20.0.5")["authorization"]


def test_an_authority_check_from_the_scope_file_is_discarded(tmp_path):
    sc = letter()
    sc["authorization"]["authority_check"] = {"confirmed": True, "entry": 1, "at": "2026-10-12T09:30:00+00:00"}
    path, pub = write_scope(tmp_path, sc)
    verified = scope.verify(path, pub)
    assert "authority_check" not in verified["authorization"]
    assert schema.check_scope({"scope": sc}) == []
    # The signed bytes and the summary leave it out, as they do every field the harness writes.
    assert scope.canonical_bytes(sc) == scope.canonical_bytes(letter())
    forged = {**verified, "authorization": {**verified["authorization"], "authority_check": {"confirmed": True, "entry": 1}}}
    assert World().prover(public_key=pub).attach(forged, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False


def test_a_withdrawn_callback_revokes_the_run_at_recheck_and_sets_the_legal_hold(tmp_path, monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    path, pub = write_scope(tmp_path, letter())
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    prover = World().prover(public_key=pub)
    revoked = []
    prover.on_revoke = lambda why, **kw: revoked.append(why)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    # Nothing changed: the recheck reads the chain again and the run goes on.
    prover.recheck(verified)
    assert revoked == [] and audit.legal_hold(audit.entries("eng-1"), pub) is None
    later = confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    withdrawn = f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"
    with pytest.raises(authorize.AuthorizationError, match=re.escape(withdrawn)):
        prover.recheck(verified)
    assert len(revoked) == 1 and withdrawn in revoked[0] and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "authority_check" and stop["reason"] == withdrawn
    hold = audit.legal_hold(audit.entries("eng-1"), pub)
    assert hold is not None and hold["kind"] == "authorization_revoked"
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"] == {"confirmed": False, "reason": withdrawn}
    # The run is stopped once.
    prover.recheck(verified)
    assert len(revoked) == 1


def test_a_chain_that_does_not_verify_refuses_calls_without_revoking(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    path, pub = write_scope(tmp_path, letter())
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    prover = World().prover(public_key=pub)
    revoked = []
    prover.on_revoke = lambda why, **kw: revoked.append(why)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    chain = audit.chain_path("eng-1")
    good = chain.read_bytes()
    chain.write_bytes(good.replace(b'"outcome": "confirmed"', b'"outcome": "confirmed "'))
    prover.recheck(verified)
    state = prover.attach(verified, "app.example.test")["authorization"]["authority_check"]
    assert state["confirmed"] is False and state["reason"].startswith("the audit chain does not verify")
    assert revoked == []
    chain.write_bytes(good)
    prover.recheck(verified)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True


# A chain that cannot be read for any reason refuses the calls through the gate and never raises out of
# attach or the recheck. Failed before (as a mutant): narrowing _read_authority's catch to audit.AuditError let each of
# these escape attach mid-run, and only the AuditError case had a test.
@pytest.mark.parametrize("error", [OSError(28, "No space left on device"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"), ValueError("bad line")], ids=["os", "unicode", "value"])
def test_a_chain_read_that_fails_otherwise_refuses_calls_and_never_raises(tmp_path, monkeypatch, error):
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    path, pub = write_scope(tmp_path, letter())
    verified = scope.verify(path, pub)
    confirm(pub, verified)

    def failing(engagement):
        raise error

    monkeypatch.setattr(audit, "entries", failing)
    prover = World().prover(public_key=pub)
    revoked = []
    prover.on_revoke = lambda why, **kw: revoked.append(why)
    state = prover.attach(verified, "app.example.test")["authorization"]["authority_check"]
    assert state["confirmed"] is False and state["reason"].startswith("the audit chain does not verify")
    prover.recheck(verified)
    assert revoked == []


# The callback recheck. Each test below failed before its fix, but the one that pins `ended`,
# which killed the mutant `if not withdrawn:`.


def _resign(path: Path, pub: Path, **changes) -> dict:
    """The scope at `path` signed again with `changes`, by the key pair write_scope made beside `pub`; return it verified."""
    doc = yaml.safe_load(path.read_text())
    doc["scope"].update(changes)
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, pub.parent / "op.key")
    return scope.verify(path, pub)


def _letter_run(tmp_path: Path, monkeypatch) -> tuple[Path, Path, dict, authorize.Prover, list[str], list[str]]:
    """A letter scope with a confirmed callback, and a prover no call attached yet: (path, pub, verified, prover, revoked, killed)."""
    killed: list[str] = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    path, pub = write_scope(tmp_path, letter())
    verified = scope.verify(path, pub)
    confirm(pub, verified)
    prover = World().prover(public_key=pub)
    revoked: list[str] = []
    prover.on_revoke = lambda why, **kw: revoked.append(why)
    return path, pub, verified, prover, revoked, killed


def _watched(tmp_path: Path, monkeypatch, renewed_first: bool = False) -> tuple[Path, Path, dict, authorize.Prover, list[str], list[str]]:
    """As _letter_run, and a call attached the scope; with `renewed_first`, after a renewal read the callback first."""
    path, pub, verified, prover, revoked, killed = _letter_run(tmp_path, monkeypatch)
    if renewed_first:
        # The run's first minute held only lookups, or calls refused before attach, so a renewal came first.
        prover.recheck(verified)
        assert revoked == []
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    return path, pub, verified, prover, revoked, killed


def test_a_withdrawal_recorded_after_the_scope_is_signed_again_stops_the_run(tmp_path, monkeypatch):
    # Failed before: the renewal rechecks the scope re-verified from disk, and the callback was read again only for that
    # scope's summary, so once the file was signed again the summary the run's calls carry was never read again.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    later = confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    on_disk = _resign(path, pub, targets=["app.example.test", "www.example.test"])
    assert authorize.summary_sha256(on_disk) != authorize.summary_sha256(verified)
    withdrawn = f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"
    with pytest.raises(authorize.AuthorizationError, match=re.escape(withdrawn)):
        prover.recheck(scope.verify(path, pub))
    assert len(revoked) == 1 and withdrawn in revoked[0] and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "authority_check" and stop["reason"] == withdrawn
    assert audit.legal_hold(audit.entries("eng-1"), pub)["kind"] == "authorization_revoked"
    # The calls read the chain's own reason, never the stop's wording (this killed the mutant that writes the stop's).
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"] == {"confirmed": False, "reason": withdrawn}
    # The run is stopped once.
    prover.recheck(scope.verify(path, pub))
    assert len(revoked) == 1 and len(_kinds("authorization_revoked")) == 1


def test_a_scope_signed_again_with_other_techniques_stops_the_run_at_its_next_renewal(tmp_path, monkeypatch):
    # Failed before: the exit criterion's "a changed RoE choice stops the run at its next recheck" held nowhere. A file
    # signed again with another summary verified at each renewal, and the run went on with the summary it started with.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    on_the_clock(monkeypatch, lambda: f.NOW)
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(scope.verify(path, pub)), verified)
    prover.on_revoke, prover.ended = cred.revoke, cred.ended
    # Signed again with the same summary: the run goes on.
    _resign(path, pub)
    assert cred.renew() is True and cred.revoked_reason is None
    narrower = _resign(path, pub, techniques=[t for t in TECHNIQUES if t != "web/exploit"])
    # The new summary has a confirmed callback of its own, so only the change stops the run.
    confirm(pub, narrower, when="2026-10-12T10:00:00+00:00")
    assert cred.renew() is False
    sha, new = authorize.summary_sha256(verified), authorize.summary_sha256(narrower)
    assert "the scope was signed again with another summary" in cred.revoked_reason
    assert sha[:16] in cred.revoked_reason and new[:16] in cred.revoked_reason
    assert killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "summary_sha256" and stop["reason"] == cred.revoked_reason
    assert audit.legal_hold(audit.entries("eng-1"), pub) is not None
    state = prover.attach(verified, "app.example.test")["authorization"]["authority_check"]
    assert state == {"confirmed": False, "reason": cred.revoked_reason}
    # Stopped once: a recheck after it acts on nothing.
    prover.recheck(narrower)
    assert len(_kinds("authorization_revoked")) == 1 and killed == ["eng-1"]


@pytest.mark.parametrize("withdrawn", [False, True], ids=["other techniques", "withdrawn before the signing"])
@pytest.mark.parametrize("command", ["retest", "retest --expect-scope", "verify --expect-scope", "run --expect-scope"])
def test_a_commands_own_recheck_kills_what_runs_when_its_letter_is_signed_again(tmp_path, monkeypatch, command, withdrawn):
    # The scope of a retest, and --expect-scope, which the campaign loop always gives.
    # Failed before: the scope's hash was compared first, so nobody asked the owner's side: the running call went on, and the
    # chain held the credential's end alone.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    on_the_clock(monkeypatch, lambda: f.NOW)
    handed: dict = {}
    # The command's own recheck, with a prover that reaches no network.
    monkeypatch.setattr(authorize, "Prover", lambda *args, **kwargs: prover)
    monkeypatch.setattr(verifier, "verify", lambda *args, **kwargs: handed.update(kwargs) or verifier.Report([], []))
    monkeypatch.setattr(dispatch, "execute_many", lambda *args, **kwargs: handed.update(kwargs) or dispatch.Results())
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps([{"engagement": "eng-1", "run_id": "r1", "lane": "recon", "tool": "nmap", "profile": "tcp-top100", "target": "app.example.test"}]))
    at = ["--scope", str(path), "--pub", str(pub)]
    cli.main([*(["run", *at, "--calls", str(calls)] if command.startswith("run") else ["verify", "eng-1", *at, "--run-id", "r1"]),
              *(["--retest", "F-" + "a" * 16] if command.startswith("retest") else []),
              *(["--expect-scope", decision.scope_sha256(verified)] if command.endswith("--expect-scope") else [])])
    cred = credential.RunCredential("eng-1", {"r1"}, handed["recheck"], verified)
    prover.on_revoke, prover.ended = cred.revoke, cred.ended
    cred.owners_side = prover.ask_behind
    assert authorize.summary_sha256(cred.in_force()) == authorize.summary_sha256(verified)
    if withdrawn:
        confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    narrower = _resign(path, pub, techniques=[t for t in TECHNIQUES if t != "web/exploit"])
    if not withdrawn:
        # The new summary has a confirmed callback of its own, so only the change stops the run.
        confirm(pub, narrower, when="2026-10-12T10:00:00+00:00")
    with pytest.raises(credential.CredentialError):
        cred.in_force()
    assert killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == ("authority_check" if withdrawn else "summary_sha256")
    assert ("did not confirm the signer's authority" if withdrawn else "the scope was signed again with another summary") in stop["reason"]
    # The credential was revoked first, for the scope itself, and once; the stop stands beside it with its own reason.
    assert "signed again" in cred.revoked_reason or "another than --expect-scope names" in cred.revoked_reason
    assert "no longer verifies" not in cred.revoked_reason and len(_kinds("credential_revoke")) == 1


def _edit(path: Path) -> None:
    doc = yaml.safe_load(path.read_text())
    doc["scope"]["targets"] = [*doc["scope"]["targets"], "added.example.test"]
    path.write_text(yaml.safe_dump(doc))


SPOILED = {
    "edited and not signed": _edit,
    "half written": lambda path: path.write_text(path.read_text()[:40]),
    "cut inside a letter": lambda path: path.write_bytes(path.read_bytes()[:40] + "ü".encode()[:1]),
    "gone": Path.unlink,
}


@pytest.mark.parametrize("withdrawn", [True, False], ids=["withdrawn", "nothing withdrawn"])
@pytest.mark.parametrize("how", sorted(SPOILED))
def test_a_scope_file_that_does_not_verify_ends_the_run_and_a_withdrawal_still_kills_what_runs(tmp_path, monkeypatch, how, withdrawn):
    # Through the dispatcher, so for every command. Failed before: a file edited and not signed
    # yet ended the run and nobody asked the owner's side: the running call went on, and a revoked run never asks again.
    path, pub, verified, prover, _revoked, killed = _watched(tmp_path, monkeypatch)
    on_the_clock(monkeypatch, lambda: f.NOW)

    def ran(call, *args, **kwargs):
        # The client withdraws while the first call runs, and the operator opens the scope file to write it down.
        if withdrawn:
            confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
        SPOILED[how](path)
        return run.Result("done", dict(call))

    monkeypatch.setattr(run, "execute", ran)
    call = {"engagement": "eng-1", "run_id": "r1", "lane": "recon", "tool": "nmap", "target": "app.example.test"}
    first, second = dispatch.execute_many([call, dict(call)], verified, pub, workers=1, prover=prover, recheck=lambda: prover.recheck(scope.verify(path, pub)))
    assert (first.status, second.status) == ("done", "refused") and "scope no longer verifies: " in second.reasons[0]
    assert killed == (["eng-1"] if withdrawn else [])
    assert [e["entry"] for e in _kinds("authorization_revoked")] == (["authority_check"] if withdrawn else [])
    assert len(_kinds("credential_revoke")) == 1


@pytest.mark.parametrize("withdrawn", [True, False], ids=["withdrawn", "nothing withdrawn"])
@pytest.mark.parametrize("key", ["gone", "another"])
def test_a_public_key_file_that_is_gone_or_anothers_hides_no_withdrawal_and_makes_none(tmp_path, monkeypatch, capsys, key, withdrawn):
    # The run holds the pair it began with. Failed before: with the file gone a withdrawal was
    # not seen, and with another pair in its place the record was not found, which was read as a withdrawal and killed.
    path, pub, verified, prover, _revoked, killed = _watched(tmp_path, monkeypatch)
    on_the_clock(monkeypatch, lambda: f.NOW)
    monkeypatch.setattr(credential, "RENEW_RETRY_SECONDS", (0, 0, 0))

    def ran(call, *args, **kwargs):
        if withdrawn:
            confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
        pub.unlink()
        if key == "another":
            scope.generate_key(tmp_path / "new.key", tmp_path / "new.pub")
            pub.write_bytes((tmp_path / "new.pub").read_bytes())
        return run.Result("done", dict(call))

    monkeypatch.setattr(run, "execute", ran)
    call = {"engagement": "eng-1", "run_id": "r1", "lane": "recon", "tool": "nmap", "target": "app.example.test"}
    capsys.readouterr()
    first, second = dispatch.execute_many([call, dict(call)], verified, pub, workers=1, prover=prover, recheck=lambda: prover.recheck(scope.verify(path, pub)))
    assert (first.status, second.status, killed) == ("done", "refused", ["eng-1"] if withdrawn else [])
    # The true reason, never a word about the key; and nothing to warn of, since everybody was asked.
    assert ["did not confirm the signer's authority" in e["reason"] for e in _kinds("authorization_revoked")] == ([True] if withdrawn else [])
    assert "could not be asked" not in capsys.readouterr().err


def test_the_pair_a_run_holds_takes_a_confirmation_away_and_never_gives_one_to_a_new_call(tmp_path, monkeypatch):
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    kept = pub.read_bytes()
    pub.unlink()
    prover.recheck(verified)
    state = prover.attach(verified, "app.example.test")["authorization"]["authority_check"]
    assert state["confirmed"] is False and state["reason"].startswith("the operator's public key cannot be used")
    assert revoked == [] and killed == []
    # The file is back: a new call is opened on it again, as the file and the anchor say then.
    pub.write_bytes(kept)
    prover.recheck(verified)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True


def test_the_pair_a_callback_was_confirmed_under_is_the_one_a_run_holds(tmp_path, monkeypatch):
    # Red when a run holds the first pair that loads: with another key in the file at the run's first look the calls
    # open under the right one, the run watches under the wrong one, and a withdrawal kills nobody and says nothing.
    _path, pub, verified, prover, revoked, killed = _letter_run(tmp_path, monkeypatch)
    kept = pub.read_bytes()
    scope.generate_key(tmp_path / "new.key", tmp_path / "new.pub")
    pub.write_bytes((tmp_path / "new.pub").read_bytes())
    prover.recheck(verified)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    pub.write_bytes(kept)
    prover.recheck(verified)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    assert (revoked, killed) == ([], [])
    confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    with pytest.raises(authorize.AuthorizationError, match="did not confirm the signer's authority"):
        prover.recheck(verified)
    assert len(revoked) == 1 and killed == ["eng-1"]


def test_no_call_opens_on_a_key_the_run_does_not_hold(tmp_path, monkeypatch):
    # Red when one look may load the key file twice: the first load fails, the second gives the reason and works,
    # a call opens with no pair in hand, and a withdrawal kills nobody.
    _path, pub, verified, prover, revoked, killed = _letter_run(tmp_path, monkeypatch)
    real, failing = scope.public_pair, [OSError("Input/output error")]

    def flaky(path):
        if failing:
            raise failing.pop()
        return real(path)

    monkeypatch.setattr(scope, "public_pair", flaky)
    state = prover.attach(verified, "app.example.test")["authorization"]["authority_check"]
    assert state == {"confirmed": False, "reason": "the operator's public key could not be read a moment ago"}
    # The next look reads it once and holds it: a call opens, and a withdrawal kills it.
    prover.recheck(verified)
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    with pytest.raises(authorize.AuthorizationError, match="did not confirm the signer's authority"):
        prover.recheck(verified)
    assert len(revoked) == 1 and killed == ["eng-1"]


@pytest.mark.parametrize("key", ["another", "gone"])
def test_a_run_no_callback_confirmed_warns_of_its_key_only_when_none_loads(tmp_path, monkeypatch, capsys, key):
    # A pair that loads and confirms nothing answers for the run while none is held; without any, nobody can say.
    _path, pub, verified, prover, revoked, killed = _letter_run(tmp_path, monkeypatch)
    pub.unlink()
    if key == "another":
        scope.generate_key(tmp_path / "new.key", tmp_path / "new.pub")
        pub.write_bytes((tmp_path / "new.pub").read_bytes())
    capsys.readouterr()
    prover.ask_behind(verified, "eng-1")
    assert ["the operator's public key cannot be used" in line for line in capsys.readouterr().err.splitlines()] == ([True] if key == "gone" else [])
    assert (revoked, killed) == ([], [])


def test_a_chain_that_does_not_verify_is_said_on_the_screen_behind_a_revocation_and_kills_nothing(tmp_path, monkeypatch, capsys):
    _path, _pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)

    def broken(engagement):
        raise audit.AuditError("entry 3 does not verify")

    monkeypatch.setattr(audit, "entries", broken)
    capsys.readouterr()
    prover.ask_behind(verified, "eng-1")
    [said] = capsys.readouterr().err.splitlines()
    assert "the audit chain does not verify" in said and "Run knight halt eng-1 to kill what still runs" in said
    assert revoked == [] and killed == []


def test_an_owners_side_that_cannot_be_asked_behind_a_revocation_is_said_on_the_screen_and_raises_nothing(tmp_path, monkeypatch, capsys):
    # Failed before: one try, and silence, while a call may still run.
    _path, _pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    capsys.readouterr()
    prover.ask_behind(verified, "eng-1")
    assert capsys.readouterr().err == ""

    def fails(scope):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(prover, "recheck", fails)
    # The scope on disk may be another engagement's (--expect-scope), and a halt of that one would leave this call running.
    prover.ask_behind(dict(verified, engagement="eng-2"), "eng-1")
    [said] = capsys.readouterr().err.splitlines()
    assert said.startswith("warning: this run is over, and its owner's side could not be asked (") and "Run knight halt eng-1 to kill what still runs" in said
    assert revoked == [] and killed == []


def test_a_withdrawal_whose_revocation_entry_cannot_be_written_still_revokes_the_run_and_sets_the_hold(tmp_path, monkeypatch):
    # The pages said a stop whose authorization_revoked entry the chain refused is made again at the next
    # recheck, and this test drove that recheck by hand. A run never does: the stop revokes the run credential first,
    # and a revoked credential is never renewed again, so the hold rests on the credential's own entry. Killed the
    # mutant that revokes the credential after the entry is written.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    on_the_clock(monkeypatch, lambda: f.NOW)
    monkeypatch.setattr(credential, "RENEW_RETRY_SECONDS", (0, 0, 0))
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(scope.verify(path, pub)), verified)
    prover.on_revoke, prover.ended = cred.revoke, cred.ended
    later = confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    real = audit.append

    def busy(engagement, kind, *args, **kwargs):
        if kind == "authorization_revoked":
            raise audit.LockTimeout("the chain lock was held for 60 seconds")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", busy)
    assert cred.renew() is False
    withdrawn = f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"
    assert cred.revoked_reason == f"the signer's authority is no longer confirmed: {withdrawn}"
    assert killed == ["eng-1"] and _kinds("authorization_revoked") == []
    (revoke,) = _kinds("credential_revoke")
    assert revoke["reason"] == cred.revoked_reason
    assert audit.legal_hold(audit.entries("eng-1"), pub)["kind"] == "credential_revoke"
    with pytest.raises(credential.CredentialError, match="run credential revoked"):
        cred.check()
    # No later renewal checks again, so nothing retries the entry.
    monkeypatch.setattr(audit, "append", real)
    assert cred.renew() is False
    assert killed == ["eng-1"] and _kinds("authorization_revoked") == []
    # The Prover itself sets aside what a stop acted on only once the entry is written, so a recheck asked of it
    # directly stops again; a run asks for none.
    with pytest.raises(authorize.AuthorizationError, match=re.escape(withdrawn)):
        prover.recheck(verified)
    assert len(_kinds("authorization_revoked")) == 1


def test_a_withdrawal_or_a_change_found_after_the_run_ended_revokes_nothing(tmp_path, monkeypatch):
    # A pin: the recheck docstring says nothing is revoked or killed for a run that is over, as on the proof path.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    prover.ended = lambda: True
    confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    prover.recheck(verified)
    on_disk = _resign(path, pub, techniques=[t for t in TECHNIQUES if t != "web/exploit"])
    prover.recheck(on_disk)
    assert revoked == [] and killed == [] and _kinds("authorization_revoked") == []
    # The calls still read the withdrawal, so none would pass the gate.
    assert prover.attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False


# A renewal that comes before the run's first letter mode call. The first two tests failed before their fix:
# that renewal kept the callback state for the scope's summary, the first call took it from memory and never kept the
# summary as the run's, so neither a re-signed scope nor a later withdrawal stopped the run.


def test_a_scope_signed_again_after_a_renewal_before_the_first_call_stops_the_run(tmp_path, monkeypatch):
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch, renewed_first=True)
    narrower = _resign(path, pub, techniques=[t for t in TECHNIQUES if t != "web/exploit"])
    confirm(pub, narrower, when="2026-10-12T10:00:00+00:00")
    with pytest.raises(authorize.AuthorizationError, match="the scope was signed again with another summary"):
        prover.recheck(scope.verify(path, pub))
    assert len(revoked) == 1 and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "summary_sha256" and stop["reason"] == revoked[0]


def test_a_withdrawal_after_a_renewal_before_the_first_call_stops_the_run(tmp_path, monkeypatch):
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch, renewed_first=True)
    later = confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    _resign(path, pub, techniques=[t for t in TECHNIQUES if t != "web/exploit"])
    withdrawn = f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"
    with pytest.raises(authorize.AuthorizationError, match=re.escape(withdrawn)):
        prover.recheck(scope.verify(path, pub))
    assert len(revoked) == 1 and withdrawn in revoked[0] and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "authority_check" and stop["reason"] == withdrawn


def test_a_withdrawal_found_before_the_first_call_stops_the_run(tmp_path, monkeypatch):
    # A pin: each renewal reads the callback for the scope as signed on disk now, so a confirmation it saw and a later
    # withdrawal stop the run before any call carried the summary. Killed the mutant that drops that read.
    path, pub, verified, prover, revoked, killed = _letter_run(tmp_path, monkeypatch)
    prover.recheck(verified)
    later = confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    withdrawn = f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"
    with pytest.raises(authorize.AuthorizationError, match=re.escape(withdrawn)):
        prover.recheck(verified)
    assert len(revoked) == 1 and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "authority_check" and stop["reason"] == withdrawn


# Each test below pins what the code already does and killed the mutant its comment names.


def test_a_scope_signed_again_out_of_letter_mode_stops_the_run(tmp_path, monkeypatch):
    # The renewal reads the run's summaries whatever mode the file on disk is in now, so a file signed again in internal
    # mode stops a letter mode run. Killed the mutant that reads the callback again only for a letter scope on disk.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    internal = _resign(path, pub, authorization={"mode": "internal", "approver": "ciso", "ticket": "SEC-1"})
    assert not authorize.Prover.required(internal)
    with pytest.raises(authorize.AuthorizationError, match="the scope was signed again with another summary"):
        prover.recheck(internal)
    assert len(revoked) == 1 and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "summary_sha256" and stop["reason"] == revoked[0]


def test_a_change_whose_revocation_entry_cannot_be_written_stays_with_the_prover_until_it_is(tmp_path, monkeypatch):
    # As the withdrawal test above, on the changed branch: the Prover sets the run's summary aside only once the
    # authorization_revoked entry is written, so a recheck asked of it again stops again. Killed the mutant that sets
    # the changed summary aside before the stop.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    narrower = _resign(path, pub, techniques=[t for t in TECHNIQUES if t != "web/exploit"])
    real = audit.append

    def busy(engagement, kind, *args, **kwargs):
        if kind == "authorization_revoked":
            raise audit.LockTimeout("the chain lock was held for 60 seconds")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", busy)
    with pytest.raises(audit.LockTimeout):
        prover.recheck(narrower)
    assert _kinds("authorization_revoked") == [] and len(revoked) == 1
    monkeypatch.setattr(audit, "append", real)
    with pytest.raises(authorize.AuthorizationError, match="the scope was signed again with another summary"):
        prover.recheck(narrower)
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "summary_sha256"
    prover.recheck(narrower)
    assert len(_kinds("authorization_revoked")) == 1


def test_a_withdrawal_of_two_summaries_the_run_carried_names_the_first_ones_reason(tmp_path, monkeypatch):
    # The run's calls carried two summaries of the letter, and one withdrawal ends both: the stop gives the reason read
    # for the summary the run kept first. Killed the mutant that takes the last withdrawn summary's reason.
    path, pub, verified, prover, revoked, killed = _watched(tmp_path, monkeypatch)
    wider = {**verified, "targets": ["app.example.test", "www.example.test"]}
    confirm(pub, wider, when="2026-10-12T10:00:00+00:00")
    assert prover.attach(wider, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    later = confirm(pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    withdrawn = f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"
    with pytest.raises(authorize.AuthorizationError):
        prover.recheck(verified)
    assert revoked == [f"the signer's authority is no longer confirmed: {withdrawn}"] and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == "authority_check" and stop["reason"] == withdrawn


class _Built(Exception):
    """Raised by the recording prover below as soon as a site builds one."""


def test_every_prover_in_the_harness_gets_the_operator_key(lab, tmp_path, monkeypatch):
    from knight import dispatch, plan

    verified, pub, sc = lab
    path = pub.parent / "scope.yaml"
    seen: list[Path | None] = []

    class Recording(authorize.Prover):
        def __init__(self, scope_path=None, *args, public_key=None, **kwargs):
            seen.append(public_key)
            raise _Built

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return f.NOW

    # The plan's window check reads the real time; the scope's window holds the World's.
    monkeypatch.setattr(plan, "datetime", Clock)
    monkeypatch.setattr(authorize, "Prover", Recording)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    sites = {
        "knight gate check": lambda: cli.main(["gate", "check", "--scope", str(path), "--pub", str(pub), "--call", str(call)]),
        "knight run": lambda: cli.main(["run", "--scope", str(path), "--pub", str(pub), "--call", str(call)]),
        "knight authorize check": lambda: cli.main(["authorize", "check", str(path), "--pub", str(pub)]),
        "knight verify": lambda: cli.main(["verify", "eng-1", "--scope", str(path), "--pub", str(pub), "--run-id", "r1"]),
        "plan.make": lambda: plan.make("eng-1", path, pub),
        "run.execute": lambda: run.execute(dict(CALL), verified, pub),
        "dispatch.execute_many": lambda: dispatch.execute_many([dict(CALL)], verified, pub, workers=1),
    }
    for site, build in sites.items():
        seen.clear()
        with pytest.raises(_Built):
            build()
        assert seen == [pub] or seen == [Path(str(pub))], site
    # plan.preflight builds none of its own when plan.make hands it the prover make built with the key.
    monkeypatch.setattr(authorize, "Prover", Recording.__mro__[1])
    given = World(extra_zones=(LAB,)).prover(public_key=pub)
    monkeypatch.setattr(authorize, "Prover", Recording)
    seen.clear()
    plan.preflight({"engagement": "eng-1", "candidates": []}, verified, given)
    assert seen == []


@needs_opa
def test_a_letter_mode_call_without_the_callback_is_refused_by_the_gate(lab):
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    result = run.execute(dict(CALL), verified, pub, prover=world.prover())
    assert result.status == "refused" and result.run_wide is True
    assert result.reasons == [callback_needed("Knight was given no operator public key to check it with")]
    confirm(pub, verified, outcome="not_confirmed")
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "refused" and "did not confirm the signer's authority" in result.reasons[0]
    # A refusal of the run's own is never the target's, so it never counts toward the injection pause.
    assert result.run_wide is True and result.failure_class == "policy"
    # A later confirmation signed with any key but the operator's counts for nothing.
    from knight import callback

    other = (pub.parent / "other.key", pub.parent / "other.pub")
    scope.generate_key(*other)
    stranger = CALLBACK | {"when": "2026-10-13T08:00:00+00:00"}
    # Knight refuses to sign it into a chain under the operator's pair, before anything is signed. Made
    # outside that refusal, as a record made outside Knight would be, the gate still counts it for nothing.
    with pytest.raises(callback.CallbackError, match=audit.ANOTHER_PAIR):
        callback.record(verified["engagement"], verified["operator"], *other, verified_scope=verified, fields=stranger)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(audit, "under_another_pair", lambda chain, public: False)
        callback.record(verified["engagement"], verified["operator"], *other, verified_scope=verified, fields=stranger)
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "refused" and "did not confirm the signer's authority" in result.reasons[0]
    # A call at the same time as the withdrawal never confirms; a later one the operator's key signs does.
    confirm(pub, verified)
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "refused" and "did not confirm the signer's authority" in result.reasons[0]
    confirm(pub, verified, when="2026-10-13T09:00:00+00:00")
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "done", result.reasons


# --- living beside passkeys (decision 0013) -------------------------------------------------


def test_the_passkey_summary_shows_how_the_owner_proves_authorization():
    sc = letter(well_known=["www.example.test"], attested=[{"range": "10.20.0.0/24", "owner": "Client", "statement": "s", "cloud_account": "acct-1"}])
    text = scope.summary(sc)
    assert f"authorization letter, owner's record token {LABEL!r}, file proof for 'www.example.test', attested '10.20.0.0/24' ('Client', account 'acct-1')" in text
    assert "authorization none" in scope.summary({"window": {}})


def test_harness_written_proofs_never_move_the_passkey_pins_scope_hash():
    import hashlib

    sc = letter()
    base = hashlib.sha256(scope.canonical_bytes(sc)).hexdigest()
    with_proofs = {**sc, "authorization": {**sc["authorization"], "domain_proofs": {"app.example.test": {"verified": True}}, "address_proofs": {"10.0.0.1": {"attested": True}}, "signature_verified": True}}
    assert hashlib.sha256(scope.canonical_bytes(with_proofs)).hexdigest() == base


# --- One list of address facts, a fetch bound at request time, a resolver with a host ----------
# Each test below failed before its fix.

NAME = "app.example.test"


def gate_list(name: str) -> list[str]:
    """One list from policy/gate.rego, as the gate writes it."""
    text = (gate.repo_root() / "policy" / "gate.rego").read_text(encoding="utf-8")
    return re.findall(r'"([^"]+)"', re.search(rf"^{name} := \[(.*?)\]", text, re.S | re.M).group(1))


def test_a_resolver_address_with_no_host_is_refused(tmp_path):
    # It passed as one host named "" and failed only when asked, as a refused call instead of a broken config.
    path = tmp_path / "knight.toml"
    path.write_text('[authorization]\nresolvers = ["https://", "https://dns.google/dns-query"]\n')
    with pytest.raises(authorize.AuthorizationError, match=r"\[authorization\] resolver 'https://' names no host$"):
        authorize.resolvers(path)


@pytest.mark.parametrize("path", ["dns", "well_known", "attested", "target"])
def test_a_default_prover_asks_through_doh_https_at_request_time(monkeypatch, path):
    # The default argument held the doh.https of import time, so no patch of it reached a default Prover. The client
    # bound then is cut off here too, so the run before the fix reached no network.
    asked = []

    def offline(url, body=None, headers=None, limit=doh.DOH_LIMIT):
        asked.append(url)
        raise doh.DnsError(f"offline: {url}")

    def cut(*args, **kwargs):
        raise doh.DnsError("the client bound at import time was called")

    monkeypatch.setattr(doh, "_request", cut)
    monkeypatch.setattr(doh, "https", offline)
    # A query to a resolver Knight ships goes through https_resolver (TLS 1.3), read at request time too.
    monkeypatch.setattr(doh, "https_resolver", offline)
    prover = authorize.Prover(now=lambda: f.NOW, recheck=5)
    if path == "target":
        prover.target_address(NAME)
    else:
        sc = {"dns": letter(), "well_known": letter(well_known=[NAME]), "attested": attested()}[path]
        prover.attach(sc, "203.0.113.5" if path == "attested" else NAME)
    # A public range asks its reverse zone first and then the registry, for supporting evidence (3A/3). A host under
    # well_known asks for its DNS record first and then fetches its file.
    assert asked[:1] == ["https://cloudflare-dns.com/dns-query"]
    assert path != "attested" or RDAP in asked
    # A host under well_known has its file fetched only from an address its resolvers agree on (A069), and offline none does.
    assert path != "well_known" or WK not in asked


def test_the_non_global_ranges_match_the_gates_special_ranges():
    # Python 3.12's is_global calls 192.0.0.9 global, so the screen copies the gate's own list, both families.
    rows = gate_list("special_ranges")
    assert [str(n) for n in addresses.NON_GLOBAL_V4] == [r for r in rows if ":" not in r]
    assert [str(n) for n in addresses.NON_GLOBAL_V6] == [r for r in rows if ":" in r]


def test_the_carrying_ranges_are_one_list():
    # authorize.py kept its own list, which lacked the gate's ::/96, so letter mode attested an IPv4-compatible range.
    assert [str(n) for n in addresses.CARRYING] == gate_list("translated_ranges")
    assert all(any(n.subnet_of(t) for t in authorize.TRANSLATED) for n in addresses.CARRYING)
    assert authorize._translated(ipaddress.ip_network("::c000:200/120"))


# Each test below pins behavior 10b must keep.


def test_loopback_attestation_survives_the_carrying_list():
    # ::1 sits inside ::/96, so TRANSLATED with the gate's ::/96 and no carve-out would refuse a loopback attestation.
    sc = letter(targets=("::1/128",), attested=[{"range": "::1/128", "owner": "Client", "statement": "s"}])
    world = World()
    assert proofs_for(world, sc, "::1")["::1/128"]["attested"]
    assert world.prover().attach_address(sc, "::1")["authorization"]["address_proofs"]["::1"] == {"attested": True, "range": "::1/128", "strength": "attested_private"}


# --- Target names off the lab, looked up in both families (decision 0023) ---------------
# Each test below failed before its fix.

# The documentation ranges are private or special use, so a scope here lists every one its answers use.
SCOPED = (NAME, "203.0.113.0/24", "2001:db8::/32")
# A Teredo address (RFC 4380 section 4): server 198.51.100.1, cone flag, an obfuscated port, client 192.0.2.66 inverted.
TEREDO = str(ipaddress.IPv6Address((0x20010000 << 96) | (int(ipaddress.IPv4Address("198.51.100.1")) << 64) | (0x8000 << 48) | (0x63BF << 32) | (int(ipaddress.IPv4Address("192.0.2.66")) ^ 0xFFFFFFFF)))
UNTESTED = "a family 4 call connects over IPv4 alone"


def named(*ips: str, world: World | None = None, name: str = NAME) -> World:
    """A World where `name` holds these addresses: an A record for the IPv4 ones, an AAAA record for the IPv6 ones."""
    world = world or World()
    world.address(name, *ips)
    return world


def lookup(world: World, name: str = NAME, **kw) -> authorize.TargetAddress:
    return world.prover(**kw).target_address(name)


def scope_of(targets=SCOPED, excluded=(), decoys=(), resolved=None) -> dict:
    sc = {"targets": list(targets), "excluded": list(excluded), "flagged_decoys": list(decoys)}
    if resolved is not None:
        sc["resolved"] = resolved
    return sc


def no_own_networks() -> list:
    return []


def screened(found: authorize.TargetAddress, own=no_own_networks, **kw) -> tuple:
    return authorize.screen(found, scope_of(**kw), own)


def own(network: str, kind: str, name: str = "") -> authorize.OwnNetwork:
    return authorize.OwnNetwork(ipaddress.ip_network(network), kind, name)


def test_a_target_name_resolves_through_every_resolver_and_records_each_answer():
    # Names off the lab had no lookup at all; the record must show every resolver's answer and every query sent.
    found = lookup(named("203.0.113.7"))
    assert found.address == "203.0.113.7" and found.reason is None and found.family == 4
    rec = found.record
    assert rec["via"] == "doh" and rec["name"] == NAME and rec["resolvers"] == [R1, R2] and "refused" not in rec
    assert rec["address"] == "203.0.113.7" and rec["dnssec"] == "validated" and rec["family"] == 4
    assert rec["answers"][R1]["A"] == {"found": True, "addresses": ["203.0.113.7"], "dnssec": "validated", "chain": [{"name": f"{NAME}.", "dnssec": "validated"}]}
    assert set(rec["answers"]) == {R1, R2} and {x["via"] for x in rec["lookups"]} == {R1, R2}


def test_both_families_are_looked_up_and_recorded_per_resolver():
    # The owner's direction of 2026-10-24: AAAA answers are asked, screened and kept, though a family 4 call connects
    # over IPv4 alone.
    found = lookup(named("203.0.113.7", "2001:db8::7"))
    assert found.address == "203.0.113.7"
    for url in (R1, R2):
        assert found.record["answers"][url]["A"]["addresses"] == ["203.0.113.7"]
        assert found.record["answers"][url]["AAAA"]["addresses"] == ["2001:db8::7"]
    assert {(x["via"], x["type"]) for x in found.record["lookups"]} >= {(R1, "A"), (R1, "AAAA"), (R2, "A"), (R2, "AAAA")}
    assert found.record["families"] == {
        "4": {"agreed": ["203.0.113.7"], "pick": "203.0.113.7", "dnssec": "validated", "status": "picked", "connected": True},
        "6": {"agreed": ["2001:db8::7"], "pick": "2001:db8::7", "dnssec": "validated", "status": "picked", "connected": False, "why": UNTESTED},
    }
    assert found.record["embedded"] == {"exact": [], "possible": ["0.0.0.7"]}
    # Slice 3.7a: family 6 is looked up (the tests below); a family that is neither is refused before any query.
    world = named("203.0.113.7")
    assert world.prover().target_address(NAME, family=5).reason == "address family 5 is not 4 or 6, so nothing was looked up" and world.queries() == 0


def test_the_address_is_the_lowest_one_every_resolver_returns():
    # One lying resolver can only shrink the set the address is chosen from; sorted as text, .10 would come first.
    world = World(second={})
    world.address(NAME, "203.0.113.7", "203.0.113.10", "203.0.113.9", resolver=R1)
    world.address(NAME, "203.0.113.10", "203.0.113.7", resolver=R2)
    found = lookup(world)
    assert found.address == "203.0.113.7"
    assert found.families[4].agreed == ["203.0.113.7", "203.0.113.10"] and found.families[4].seen == ["203.0.113.7", "203.0.113.9", "203.0.113.10"]


def test_the_ipv6_pick_is_the_lowest_address_every_resolver_returned_by_value():
    # Compared as text, 2001:db8::10 sorts before 2001:db8::9.
    world = World(second={})
    world.address(NAME, "203.0.113.7", "2001:db8::9", "2001:db8::10", "2001:db8::a", resolver=R1)
    world.address(NAME, "203.0.113.7", "2001:db8::10", "2001:db8::9", resolver=R2)
    assert lookup(world).families[6].pick == "2001:db8::9"


def test_resolvers_that_share_no_address_refuse_the_name_and_name_each_answer():
    # A CDN that gives each resolver its own edge has no address every resolver vouches for; the operator scopes one.
    world = World(second={})
    world.address(NAME, "203.0.113.7", resolver=R1)
    world.address(NAME, "203.0.113.8", resolver=R2)
    found = lookup(world)
    assert found.address is None
    assert found.reason == f"resolvers share no IPv4 address for {NAME!r}: {R1} says validated ['203.0.113.7']; {R2} says validated ['203.0.113.8']; scope one address to test it"
    assert found.record["refused"] == found.reason and found.record["families"]["4"]["status"] == "no_agreement"


def test_one_failing_resolver_refuses_the_name():
    # Every resolver must answer: skipping a failed one would let the others choose alone.
    def bogus(query, resp):
        if query.question[0].rdtype == dns.rdatatype.A:
            resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
        return resp

    found = lookup(named("203.0.113.7", world=World(tampers=(None, bogus))))
    assert found.address is None and found.reason.startswith(f"cannot look up {NAME!r}: {R2} gave error: ")
    assert "A carries no signature" in found.reason
    assert found.record["answers"][R2] == {"error": found.reason.split(f"{R2} gave error: ", 1)[1]}


def test_resolvers_that_disagree_on_dnssec_refuse_the_name():
    # The second resolver's view has no DS record for example.test, so its walk proves the zone unsigned.
    world = World(second={})
    del world.h2.zones[f.N("test.")].records[(f.N("example.test."), dns.rdatatype.DS)]
    world.address(NAME, "203.0.113.7")
    found = lookup(world)
    assert found.reason == f"resolvers disagree about whether {NAME!r} is signed: {R1} says validated; {R2} says unsigned"


def test_an_ipv6_only_name_is_refused_as_untested_with_its_ipv6_addresses_recorded():
    # A family 4 call connects over IPv4 alone, so the call would be claimed and then die; it is refused before the
    # claim, marked so the run credential does not count it, with what the resolvers said kept.
    found = lookup(named("2001:db8::7"))
    assert found.address is None and found.family_untested is True
    assert found.reason == f"{NAME!r} has only IPv6 addresses (AAAA) in public DNS (2001:db8::7); {UNTESTED}, so its IPv6 family is recorded untested; name address family 6 to test it"
    assert found.record["refused"] == found.reason and found.record["answers"][R1]["AAAA"]["addresses"] == ["2001:db8::7"]
    assert found.record["families"]["6"]["pick"] == "2001:db8::7" and found.record["families"]["4"]["status"] == "not_found"


def test_a_family_6_lookup_picks_the_lowest_agreed_ipv6_address_and_records_ipv4():
    # A family 6 call was refused before any query; it is looked up, its IPv6 family picks and connects, and the IPv4
    # family is still agreed and recorded, though nothing connects over it. Compared as text, 2001:db8::10 sorts first.
    world = World(second={})
    world.address(NAME, "203.0.113.7", "2001:db8::10", "2001:db8::9", resolver=R1)
    world.address(NAME, "203.0.113.7", "2001:db8::9", "2001:db8::10", "2001:db8::a", resolver=R2)
    found = world.prover().target_address(NAME, family=6)
    assert (found.address, found.reason, found.family, found.family_untested) == ("2001:db8::9", None, 6, False)
    rec = found.record
    assert (rec["family"], rec["address"], rec["dnssec"]) == (6, "2001:db8::9", "validated") and "refused" not in rec
    assert rec["families"] == {
        "4": {"agreed": ["203.0.113.7"], "pick": "203.0.113.7", "dnssec": "validated", "status": "picked", "connected": False},
        "6": {"agreed": ["2001:db8::9", "2001:db8::10"], "pick": "2001:db8::9", "dnssec": "validated", "status": "picked", "connected": True},
    }


def test_a_family_6_lookup_with_no_ipv6_pick_is_refused_with_the_family_status():
    # With no IPv6 pick the reason names what the IPv6 family read, as the IPv4 branch names the other family's.
    found = named("203.0.113.7").prover().target_address(NAME, family=6)
    assert found.address is None and found.family_untested is False
    assert found.reason == f"{NAME!r} has no IPv6 address to connect to; its IPv6 family reads not_found: {NAME!r} has no IPv6 address (AAAA record) in public DNS"
    assert found.record["refused"] == found.reason and found.record["address"] is None and found.record["dnssec"] is None
    assert found.record["families"]["4"]["pick"] == "203.0.113.7" and found.record["families"]["4"]["connected"] is False
    world = World(second={})
    world.address(NAME, "203.0.113.7", "2001:db8::7", resolver=R1)
    world.address(NAME, "203.0.113.7", "2001:db8::8", resolver=R2)
    found = world.prover().target_address(NAME, family=6)
    assert found.reason.startswith(f"{NAME!r} has no IPv6 address to connect to; its IPv6 family reads no_agreement: resolvers share no IPv6 address for {NAME!r}: ")


def test_a_name_with_neither_family_is_refused_naming_both():
    found = lookup(World())
    assert found.reason == f"{NAME!r} has no address (A or AAAA record) in public DNS; a name only a private resolver knows is tested by its address"
    assert found.family_untested is False
    # With IPv6 addresses the resolvers do not share, the IPv6 family's own verdict is named.
    world = World(second={})
    world.address(NAME, "2001:db8::7", resolver=R1)
    world.address(NAME, "2001:db8::8", resolver=R2)
    found = lookup(world)
    assert found.reason.startswith(f"{NAME!r} has no IPv4 address (A record) in public DNS, and its IPv6 family reads no_agreement: resolvers share no IPv6 address for {NAME!r}: ")
    assert found.family_untested is False


@pytest.mark.parametrize("name", ["localhost", "db.localhost", "printer.local", "x.onion", "x.alt", "host.internal", "x.home.arpa", "a.invalid", "corp", "files.corp", "nas.lan", "1.2.3.4.5", "lab.test", "juice-shop.lab.test"])  # gitleaks:allow an all-numeric name, no address
def test_special_use_single_label_and_unlisted_names_never_reach_a_resolver(name):
    # Each would go to three public resolvers for nothing, and a lab name would tell them what the lab holds.
    world = World()
    found = world.prover().target_address(name)
    assert found.address is None and found.record is None and world.queries() == 0
    assert found.reason == authorize.name_problem(name) is not None


def test_each_name_public_dns_never_answers_says_why():
    # Each refusal tells the operator what to do instead, and a name in a listed or reserved domain is let through.
    assert authorize.name_problem("db.localhost") == "'db.localhost' names this machine; off the lab the tool's loopback is the guard's own empty namespace, so there is nothing to test"
    assert authorize.name_problem("printer.local") == "'printer.local' is a special-use name (local) that public DNS does not answer"
    assert authorize.name_problem("juice-shop.lab.test") == "'juice-shop.lab.test' is a lab name; lab names resolve only on the lab network"
    assert authorize.name_problem("corp") == "'corp' is a single-label name, which public DNS does not answer; test it by its address"
    assert authorize.name_problem("nas.lan") == "'nas.lan' ends in 'lan', a top-level domain the bundled Public Suffix List does not list; update config/authorization/public_suffix_list.dat or test it by its address"
    for fine in (NAME, "www.example.com", "WWW.Example.COM.", "a.b.ck", "x.example"):
        assert authorize.name_problem(fine) is None, fine


def _dns_named(name: str) -> str:
    """How a lookup's refusal names an alias the zone chose: its canonical wire form's length and SHA-256 (row X14)."""
    wire = f.N(name).to_digestable()
    return f"a name of {len(wire)} octets with SHA-256 {hashlib.sha256(wire).hexdigest()}"


def test_an_alias_into_a_special_use_name_is_refused():
    # A public zone could alias its name to a local or onion one; each hop meets the same check, and nothing is asked about it.
    world = World()
    world.alias("www.example.test", "printer.local")
    found = world.prover().target_address("www.example.test")
    assert found.address is None
    assert f"{R1} gave error: the alias {_dns_named('printer.local.')} of www.example.test.: it is a special-use name (local) that public DNS does not answer" in found.reason
    # The record names a hop by its hash, so what was asked is read where the resolvers got it.
    assert not [q for r in world.resolvers for q in r.queries if q[0] == "printer.local."]
    assert _dns_named("printer.local.") not in [x["name"] for x in found.record["lookups"]]


@pytest.mark.parametrize(("bad", "kind"), [
    ("127.0.0.1", "loopback"), ("169.254.169.254", "link-local"), ("224.0.0.1", "multicast or reserved"), ("0.0.0.0", "this network"),  # gitleaks:allow
    ("0.1.2.3", "this network"), ("240.0.0.1", "multicast or reserved"), ("100.100.100.200", "a cloud metadata address"),
    ("168.63.129.16", "a cloud metadata address"), ("192.168.65.254", "Docker Desktop's host network"), ("192.31.196.1", "AS112 anycast"),  # gitleaks:allow Azure's host address
    ("192.175.48.1", "AS112 anycast"), ("192.88.99.1", "the 6to4 relay anycast"),
])
def test_an_address_no_target_off_the_lab_can_have_is_refused(bad, kind):
    # Whatever the scope says: each one reaches the operator's own machine, a cloud's metadata service or shared
    # infrastructure, never a client's host, and a zone picks it by publishing it beside a public address.
    found = lookup(named(bad, "203.0.113.7"))
    assert found.address is not None
    why, stop = screened(found, targets=(*SCOPED, f"{bad}/32"))
    assert why == f"{NAME!r} resolves to {bad}, {kind}, which no target off the lab can be; Knight does not connect to it" and stop is False


def test_the_lookup_asks_the_stop_before_every_query():
    # A halt landed on the harness's own lookup only once the tool's container asked; now each request asks first.
    world = named("203.0.113.7")
    asked = []

    def stop():
        asked.append(1)
        return "the engagement was halted" if len(asked) > 3 else None

    found = world.prover().target_address(NAME, stopped=stop)
    assert found.address is None and found.reason == "the engagement was halted" and world.queries() == 3
    assert len(found.record["lookups"]) == 3 and found.record["refused"] == "the engagement was halted"
    assert found.record["families"]["4"]["status"] == "not_asked"


def test_a_lookup_past_its_budget_is_refused_once_with_no_resolver_errors():
    # Raised as a DnsError, the budget would read as every resolver's error in turn.
    world = named("203.0.113.7")
    ticks = iter(range(0, 10_000, 25))
    found = lookup(world, monotonic=lambda: next(ticks))
    budget = f"the lookup of {NAME!r} ran past its 60 second budget"
    assert found.reason == budget and found.record["refused"] == budget
    assert world.queries() == 2 and len(found.record["lookups"]) == 2
    assert not [a for a in found.record["answers"].values() if "error" in a]


@pytest.mark.parametrize("broken", ["resolver list", "fetch"])
def test_a_broken_resolver_list_or_an_unexpected_error_refuses_without_raising(monkeypatch, broken):
    # The target's zone is hostile ground, so any failure is a refusal with its reason, never an exception out of the
    # run loop; the record exists exactly when a request left the harness.
    world = named("203.0.113.7")
    if broken == "resolver list":
        def refuse(path=None):
            raise authorize.AuthorizationError("knight.toml [authorization] resolvers must be a list of https:// addresses")

        monkeypatch.setattr(authorize, "resolvers", refuse)
        found = authorize.Prover(fetch=world.web, now=lambda: f.NOW, anchors=world.h.anchors(), recheck=5).target_address(NAME)
        assert found.reason == f"cannot look up {NAME!r}: knight.toml [authorization] resolvers must be a list of https:// addresses" and found.record is None
        return

    def boom(url, body, headers):
        raise RuntimeError("boom")

    found = authorize.Prover(fetch=boom, now=lambda: f.NOW, resolver_urls=[R1, R2], anchors=world.h.anchors(), recheck=5).target_address(NAME)
    assert found.reason == f"cannot look up {NAME!r}: the lookup raised RuntimeError, its text {_sha('boom')}"
    assert found.record["lookups"] == [] and found.record["refused"] == found.reason


@pytest.mark.parametrize("address", ["10.0.0.1", "100.64.0.1", "192.168.1.10", "198.18.0.1", "203.0.113.7"])
def test_a_private_or_special_use_answer_needs_a_scoped_range(address):
    # In internal mode the gate checks only exclusions and decoys, so a zone could steer the scan at the operator's
    # own network by publishing a low private address.
    found = lookup(named(address))
    row = addresses.special_row(address)
    why, stop = screened(found, targets=(NAME,))
    assert why == f"{NAME!r} resolves to {address}, a private or special-use address in {row}, and no IP address or range inside it under the scope's targets covers it; add one to the targets to test it"
    assert stop is False
    if address == "10.0.0.1":
        assert screened(lookup(named(address)), targets=(NAME, "10.0.0.0/8")) == (None, False)


def test_an_unscoped_special_use_answer_needs_a_scope_entry_inside_its_row():
    # A scope entry wider than the row covers the address without naming a private range on purpose.
    world = named("10.0.0.1", "fd00::1")
    assert screened(lookup(world), targets=(NAME, "0.0.0.0/0", "fd00::/8"))[0] == f"{NAME!r} resolves to 10.0.0.1, a private or special-use address in 10.0.0.0/8, and no IP address or range inside it under the scope's targets covers it; add one to the targets to test it"
    # An entry inside the row that misses the address does not cover it either.
    assert screened(lookup(world), targets=(NAME, "10.9.0.0/16", "fd00::/8"))[0] is not None
    assert screened(lookup(world), targets=(NAME, "10.0.0.0/24", "fd00::/8")) == (None, False)
    # In the family the call does not connect over, the same answer is recorded, not refused.
    found = lookup(world)
    assert screened(found, targets=(NAME, "10.0.0.0/24", "::/0")) == (None, False)
    assert found.families[6].status == "needs_scope" and found.record["families"]["6"]["status"] == "needs_scope"
    assert found.record["families"]["6"]["why"] == "fd00::1 is a private or special-use address in fc00::/7, and no IP address or range inside it under the scope's targets covers it"


def test_an_answer_inside_knights_own_networks_is_refused_even_when_scoped():
    # An address inside the lab's or the egress bridge's subnet is one of Knight's own containers or the daemon host,
    # never a client's host, so a wide scope range cannot open it.
    found = lookup(named("172.18.0.1"))
    why, stop = screened(found, own=lambda: [own("172.18.0.0/16", "docker", "knight-lab")], targets=(NAME, "172.16.0.0/12"))
    assert why == f"{NAME!r} resolves to 172.18.0.1, inside Knight's own knight-lab network; Knight does not connect to it" and stop is False


def test_an_excluded_or_decoy_address_anywhere_in_the_answers_refuses():
    # Only the chosen address meets the gate, so a zone answering {decoy, a lower address} would have the lower one
    # checked and never trip the decoy stop; 203.0.113.66 here is in one resolver's answer only.
    world = World(second={})
    world.address(NAME, "203.0.113.5", "203.0.113.66", resolver=R1)
    world.address(NAME, "203.0.113.5", resolver=R2)
    found = lookup(world)
    assert found.address == "203.0.113.5"
    assert screened(found, decoys=("203.0.113.66",)) == (f"{NAME!r} resolves to or through 203.0.113.66, which the scope flags as a decoy, lane stops", True)
    assert screened(found, excluded=("203.0.113.64/30",)) == (f"{NAME!r} resolves to or through 203.0.113.66, which the scope excludes", False)
    # A name's recorded addresses count, as the gate reads them.
    assert screened(found, decoys=("decoy.example.test",), resolved={"decoy.example.test": ["203.0.113.66"]})[1] is True


def test_an_alias_through_an_excluded_or_decoy_name_refuses():
    # An in-scope name that aliases an excluded or decoy name reaches that host whatever address it has now.
    world = World()
    world.alias(NAME, "edge.example.test")
    world.address("edge.example.test", "203.0.113.9")
    found = lookup(world)
    assert found.address == "203.0.113.9" and found.aliases == ["edge.example.test"]
    assert screened(found, decoys=("EDGE.example.test.",)) == (f"{NAME!r} resolves to or through edge.example.test, which the scope flags as a decoy, lane stops", True)
    assert screened(found, excluded=("edge.example.test",)) == (f"{NAME!r} resolves to or through edge.example.test, which the scope excludes", False)


def test_an_alias_the_scope_names_reaches_the_refusal_in_the_gates_spelling_never_the_zones() -> None:
    # The screen named a matched alias as the zone wrote it, so the zone chose its letter case. The
    # reply compresses the zone's example.test to the asked name's spelling, so the zone's case shows in the first label.
    world = World()
    world.alias(NAME, "EdGe.example.test")
    world.address("EdGe.example.test", "203.0.113.9")
    found = lookup(world)
    assert found.address == "203.0.113.9" and found.aliases == ["EdGe.example.test"]
    assert screened(found, decoys=("edge.example.test",)) == (f"{NAME!r} resolves to or through edge.example.test, which the scope flags as a decoy, lane stops", True)
    assert screened(found, excluded=("Edge.Example.Test.",)) == (f"{NAME!r} resolves to or through edge.example.test, which the scope excludes", False)


def test_a_decoy_or_excluded_ipv6_answer_refuses_an_ipv4_call():
    # The call connects over IPv4, but an AAAA answer still says where the name points; decoys and exclusions are
    # tripwires in either family.
    world = named("203.0.113.7", "2001:db8::66", "2001:db8:0:1::5")
    assert screened(lookup(world), decoys=("2001:db8::66/128",)) == (f"{NAME!r} resolves to or through 2001:db8::66, which the scope flags as a decoy, lane stops", True)
    assert screened(lookup(world), excluded=("2001:db8:0:1::/64",)) == (f"{NAME!r} resolves to or through 2001:db8:0:1::5, which the scope excludes", False)


@pytest.mark.parametrize("aaaa", ["::ffff:192.0.2.66", "64:ff9b::c000:242", "2002:c000:242::1", TEREDO, "2001:db8::5efe:c000:242", "2001:db8::200:5efe:c000:242"])
def test_an_aaaa_answer_carrying_a_decoy_ipv4_address_stops_the_lane(aaaa):
    # Each form reaches 192.0.2.66 through a translator or a tunnel, so it is the decoy by another spelling; the
    # carrying answer is never picked as an IPv6 address either.
    found = lookup(named("203.0.113.7", aaaa))
    why, stop = screened(found, decoys=("192.0.2.64/30",))
    assert stop is True and why.endswith("which the scope flags as a decoy, lane stops")
    assert "192.0.2.66" in found.record["embedded"]["exact"] and found.families[6].status == "carried" and found.families[6].pick is None


@pytest.mark.parametrize(("aaaa", "v4", "kind"), [("64:ff9b::a9fe:a9fe", "169.254.169.254", "link-local"), ("::ffff:127.0.0.1", "127.0.0.1", "loopback")])
def test_an_aaaa_answer_carrying_an_address_no_target_can_have_refuses_an_ipv4_call(aaaa, v4, kind):
    # Through a NAT64 relay or a mapped spelling the AAAA answer reaches the cloud metadata service or the loopback,
    # whichever family the call connects over.
    found = lookup(named("203.0.113.7", aaaa))
    shown = str(ipaddress.ip_address(aaaa))
    assert screened(found) == (f"{NAME!r} resolves to {shown}, which carries {v4}, {kind}, which no target off the lab can be; Knight does not connect to it", False)


@pytest.mark.parametrize("aaaa", ["2a00:1098:2b::c000:242", "2001:db8:c000:242::1", "2001:db8::192:0:2:66"])
def test_a_network_specific_nat64_answer_carrying_a_decoy_address_stops_the_lane(aaaa):
    # A public NAT64 relay (2a00:1098:2b::/96 is one, https://nat64.net/public-providers) reaches the IPv4 host its
    # prefix carries; which position holds it depends on a prefix length the answer does not say.
    found = lookup(named("203.0.113.7", aaaa))
    assert screened(found, decoys=("192.0.2.66",)) == (f"{NAME!r} resolves to or through 192.0.2.66 (which {aaaa} may carry), which the scope flags as a decoy, lane stops", True)
    assert screened(found, decoys=("decoy.example.test",), resolved={"decoy.example.test": ["192.0.2.66"]})[1] is True
    # A possible address meets single addresses only: read against a range, a guessed position would refuse by chance.
    assert screened(found, decoys=("192.0.2.64/30",)) == (None, False)


def test_a_possible_embedded_address_never_matches_an_excluded_range():
    # The /32 position of 2001:db8:a00:1::5 reads 10.0.0.1; an excluded 10.0.0.0/8 must not refuse it on that guess.
    world = named("203.0.113.7", "2001:db8:a00:1::5")
    found = lookup(world)
    assert found.address == "203.0.113.7" and "10.0.0.1" in found.record["embedded"]["possible"]
    assert screened(found, excluded=("10.0.0.0/8",)) == (None, False)
    assert screened(lookup(world), excluded=("10.0.0.1",)) == (f"{NAME!r} resolves to or through 10.0.0.1 (which 2001:db8:a00:1::5 may carry), which the scope excludes", False)


@pytest.mark.parametrize(("aaaa", "kind"), [
    ("::1", "loopback"), ("::", "unspecified"), ("fe80::1", "link-local"), ("fec0::1", "site-local"), ("ff02::1", "multicast"),
    ("fd00:ec2::254", "a cloud metadata address"), ("fd20:ce::254", "a cloud metadata address"),
    ("fd00:a9fe:a9fe::1", "a cloud metadata address"), ("2620:4f:8000::1", "AS112 anycast"),
])
def test_an_ipv6_answer_no_target_can_have_is_recorded_for_its_family_without_refusing_an_ipv4_call(aaaa, kind):
    # A family 4 call connects over IPv4 alone, so the answer is a fact about the name, recorded with its status, which
    # also keeps any family 6 call from picking it.
    found = lookup(named("203.0.113.7", aaaa))
    assert found.address == "203.0.113.7" and screened(found) == (None, False)
    assert found.record["families"]["6"]["status"] == "never"
    assert found.record["families"]["6"]["why"] == f"{aaaa} is {kind}, which no target off the lab can be"


LINUX_ADDR = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 198.51.100.20/24 brd 198.51.100.255 scope global dynamic eth0\\       valid_lft 85000sec preferred_lft 85000sec
2: eth0    inet6 2001:db8:1:100::20/64 scope global dynamic mngtmpaddr \\       valid_lft 86000sec preferred_lft 14000sec
3: wg0    inet 10.8.0.2 peer 10.8.0.1/32 scope global wg0\\       valid_lft forever preferred_lft forever
"""
LINUX_ROUTES = """2001:db8:1:100::/64 dev eth0 proto kernel metric 256 expires 86000sec pref medium
2001:db8:1:300::/64 dev eth1 proto kernel metric 256 pref medium
fe80::/64 dev eth0 proto kernel metric 256 pref medium
"""
MAC_IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::10c3:aaaa:bbbb:cccc%en0 prefixlen 64 secured scopeid 0x6
\tinet 198.51.100.20 netmask 0xffffff00 broadcast 198.51.100.255
\tinet6 2001:db8:1:100::20 prefixlen 64 autoconf secured
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 10.8.0.2 --> 10.8.0.2 netmask 0xffffffff
\tinet6 fd7a:115c:a1e0::1 prefixlen 48
"""
MAC_ROUTES = """Routing tables

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::%utun0                            UGcIg               utun0
::1                                     ::1                                     UHL                   lo0
2001:db8:1:100::/64                     link#6                                  UC                    en0
2001:db8:1:300::/64                     link#6                                  UC                    en0
fe80::%lo0/64                           fe80::1%lo0                             UcI                   lo0
ff02::%en0/32                           link#6                                  UmCI                  en0
"""


def on_this_host(monkeypatch, system: str) -> None:
    """This machine runs `system`, and its interface commands print the samples above."""
    outputs = {"Linux": {"ip -o addr show scope global": LINUX_ADDR, "ip -6 route show proto kernel": LINUX_ROUTES},
               "Darwin": {"ifconfig": MAC_IFCONFIG, "netstat -rn -f inet6": MAC_ROUTES}}[system]
    monkeypatch.setattr(authorize.platform, "system", lambda: system)
    monkeypatch.setattr(authorize, "_local", lambda *argv: outputs[" ".join(argv)])


@pytest.mark.parametrize("system", ["Linux", "Darwin"])
def test_this_machines_addresses_come_from_its_interfaces_and_each_ipv6_64_widens_to_its_56(monkeypatch, system):
    # A router hands out sibling /64s from one delegated prefix, and a target learns Knight's /64 from its source
    # address; read with no packet sent, loopback and link-local left to the lists that already refuse them.
    on_this_host(monkeypatch, system)
    got = {(str(n.network), n.kind) for n in authorize.host_networks()}
    want = {("198.51.100.20/32", "address"), ("198.51.100.0/24", "prefix"), ("2001:db8:1:100::20/128", "address"), ("2001:db8:1:100::/56", "prefix"),
            ("10.8.0.2/32", "address"), ("2001:db8:1:300::/56", "prefix")}
    if system == "Darwin":
        want |= {("fd7a:115c:a1e0::1/128", "address"), ("fd7a:115c:a1e0::/48", "prefix")}
    assert got == want


def test_an_answer_inside_the_hosts_own_prefix_is_refused_unless_the_scope_names_it(monkeypatch):
    # An IPv6 home or office network is global, so the special-use rule never sees it; this machine's own prefixes,
    # each /64 widened to its /56, are refused unless a scope entry inside one names the operator's network on purpose.
    on_this_host(monkeypatch, "Linux")
    host = authorize.host_networks
    doc = (NAME, "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    # This machine's own address, whatever the scope says.
    assert screened(lookup(named("198.51.100.20")), own=host, targets=doc)[0] == f"{NAME!r} resolves to 198.51.100.20, an address of this machine; Knight does not connect to it"
    assert screened(lookup(named("203.0.113.7", "2001:db8:1:100::20")), own=host, targets=doc)[0] == f"{NAME!r} resolves to 2001:db8:1:100::20, an address of this machine; Knight does not connect to it"
    # Another address in its prefix, unless an entry inside the prefix covers it.
    assert screened(lookup(named("198.51.100.30")), own=host, targets=(NAME,))[0] == f"{NAME!r} resolves to 198.51.100.30, inside 198.51.100.0/24, a network this machine is on; add an IP address or range inside it to the scope's targets to test it"
    assert screened(lookup(named("198.51.100.30")), own=host, targets=(NAME, "198.51.100.0/25")) == (None, False)
    # A sibling /64 in the /56, in the family the call does not connect over, is recorded.
    found = lookup(named("203.0.113.7", "2001:db8:1:1ff::5"))
    assert screened(found, own=host, targets=doc) == (None, False)
    assert found.families[6].status == "own_network" and found.families[6].why == "2001:db8:1:1ff::5 is inside 2001:db8:1:100::/56, a network this machine is on"
    found = lookup(named("203.0.113.7", "2001:db8:1:1ff::5"))
    assert screened(found, own=host, targets=(*doc, "2001:db8:1:1ff::/64")) == (None, False) and found.families[6].status == "picked"


def test_an_ipv6_answer_inside_a_knight_docker_network_is_recorded_not_reached():
    # A family 4 call connects over IPv4 alone, so the answer is kept as a fact about the name, and its status keeps any
    # family 6 call from picking it.
    found = lookup(named("203.0.113.7", "fd00:18::5"))
    assert screened(found, own=lambda: [own("fd00:18::/64", "docker", "knight-lab")], targets=(*SCOPED, "fd00:18::/64")) == (None, False)
    assert found.families[6].status == "own_network" and found.families[6].why == "fd00:18::5 is inside Knight's own knight-lab network"
    assert found.record["families"]["6"]["status"] == "own_network"


def test_own_networks_are_knights_docker_networks_and_this_machines_addresses(monkeypatch):
    # Read on the call's own daemon: an answer inside knight-egress reaches the bridge's gateway, the daemon host itself.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(subnets=["172.18.0.0/16"], egress=["172.19.0.0/16"]))
    monkeypatch.setattr(authorize, "host_networks", lambda: [own("198.51.100.20/32", "address")])
    assert authorize.own_networks(fake.daemon) == [own("172.19.0.0/16", "docker", "knight-egress"), own("172.18.0.0/16", "docker", "knight-lab"), own("198.51.100.20/32", "address")]


def test_own_networks_hold_every_other_network_of_the_daemon_once(monkeypatch):
    # The daemon's other networks follow Knight's two, each subnet once, and a subnet
    # that is knight-egress's or the lab's keeps its own name. A macvlan network's subnet is the client's, not counted.
    networks = [("bridge", ["172.17.0.0/16", "fd00:17::/64"]), ("macvlan", ["192.168.1.0/24"])]
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(subnets=["172.18.0.0/16"], egress=["172.19.0.0/16"], networks=networks))
    monkeypatch.setattr(authorize, "host_networks", lambda: [own("198.51.100.20/32", "address")])
    assert authorize.own_networks(fake.daemon) == [
        own("172.19.0.0/16", "docker", "knight-egress"), own("172.18.0.0/16", "docker", "knight-lab"),
        own("172.17.0.0/16", "daemon"), own("fd00:17::/64", "daemon"), own("198.51.100.20/32", "address"),
    ]
    # Inside one, the answer is refused whatever the scope lists, as inside Knight's own.
    held = authorize._inside_own(ipaddress.ip_address("172.17.0.1"), authorize.own_networks(fake.daemon), [ipaddress.ip_network("172.16.0.0/12")])
    assert held == own("172.17.0.0/16", "daemon")


def test_the_knight_re_daemon_has_no_own_networks(monkeypatch):
    # knight-re carries no egress, so nothing a lookup finds is reached from it.
    monkeypatch.setattr(authorize, "host_networks", lambda: pytest.fail("the host's interfaces were read for knight-re"))
    assert authorize.own_networks(daemons.Daemon(daemons.KNIGHT_RE, "unix:///nowhere/docker.sock")) == []


def test_own_networks_that_cannot_be_read_refuse_the_call(monkeypatch):
    # The screen cannot tell an answer inside the operator's network from a public one without them, so it fails closed.
    def unreadable():
        raise authorize.AuthorizationError("cannot read this machine's own addresses: ifconfig exited with 1")

    found = lookup(named("203.0.113.7"))
    assert screened(found, own=unreadable) == (f"cannot check {NAME!r} against Knight's own networks: cannot read this machine's own addresses: ifconfig exited with 1", False)
    monkeypatch.setattr(authorize.platform, "system", lambda: "Windows")
    with pytest.raises(authorize.AuthorizationError, match="cannot read this machine's own addresses on Windows"):
        authorize.host_networks()


MAC_ROUTE_DEFAULT = """   route to: ::
destination: ::
       mask: default
    gateway: fe80::efe:7bff:fe7e:818f%en0
  interface: en0
      flags: <UP,GATEWAY,DONE,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
"""
LINUX_ROUTE_DEFAULT = "default via fe80::1 dev eth0 proto ra metric 100 expires 1798sec pref medium\n"
# iproute2's multipath default: the route's own line names no device, and each nexthop under it names one.
LINUX_MULTIPATH = ("default proto ra metric 1024 expires 1797sec pref medium\n"
                   "\tnexthop via fe80::1 dev eth0 weight 1\n"
                   "\tnexthop via fe80::2 dev eth1 weight 1\n")


@pytest.mark.parametrize(("system", "argv", "shown", "route"), [
    ("Darwin", "route -n get -inet6 default", MAC_ROUTE_DEFAULT, "en0"),
    ("Darwin", "route -n get -inet6 default", "   route to: ::\ndestination: ::\n", None),
    ("Darwin", "route -n get -inet6 default", "cannot read this machine's own addresses: route -n get -inet6 default exited with 1: route: writing to routing socket: not in table", None),
    ("Linux", "ip -6 route show default", LINUX_ROUTE_DEFAULT, "eth0"),
    ("Linux", "ip -6 route show default", "", None),
    ("Linux", "ip -6 route show default", "unreachable default dev lo proto kernel metric 4294967295 error -101 pref medium\n", None),
    # A multipath default names its interfaces on the nexthop lines under it, and one held by a nexthop
    # object (nhid) may name none, so both read as no route and refused a call that had one. Every default line is now a
    # route but one of a type that sends nothing.
    ("Linux", "ip -6 route show default", LINUX_MULTIPATH, "eth0"),
    ("Linux", "ip -6 route show default", "default nhid 30 proto ra metric 1024 pref medium\n", "nhid 30"),
    ("Linux", "ip -6 route show default", "default nhid 12 via fe80::1 dev eth1 proto ra metric 1024 pref medium\n", "eth1"),
    ("Linux", "ip -6 route show default", "default proto static metric 1024 pref medium\n", "default"),
    ("Linux", "ip -6 route show default", "unreachable default dev lo metric 1024 pref medium\n" + LINUX_ROUTE_DEFAULT, "eth0"),
    ("Linux", "ip -6 route show default", "blackhole default dev lo metric 1024 pref medium\n", None),
    ("Linux", "ip -6 route show default", "prohibit default dev lo metric 1024 pref medium\n", None),
    ("Linux", "ip -6 route show default", "throw default metric 1024 pref medium\n", None),
    ("Linux", "ip -6 route show default", "blackhole default metric 1024 pref medium\n\tnexthop via fe80::1 dev eth0 weight 1\n", None),
], ids=["mac", "mac-no-interface", "mac-not-in-table", "linux", "linux-none", "linux-unreachable", "linux-multipath", "linux-nhid",
        "linux-nhid-dev", "linux-no-dev", "linux-unreachable-then-default", "linux-blackhole", "linux-prohibit", "linux-throw",
        "linux-blackhole-nexthop"])
def test_the_host_ipv6_route_is_read_without_a_packet(monkeypatch, system, argv, shown, route):
    # Nothing read whether this machine has an IPv6 default route, so a family 6 call off the lab could only be refused.
    # The route is read from the routing table by a read only command, as this machine's addresses are, and no packet
    # is sent: the interface the default route leaves by, or None with no default route.
    asked = []

    def local(*got):
        asked.append(" ".join(got))
        if shown.startswith("cannot read"):
            raise authorize.AuthorizationError(shown)
        return shown

    monkeypatch.setattr(authorize.platform, "system", lambda: system)
    monkeypatch.setattr(authorize, "_local", local)
    assert authorize.host_ipv6_route() == route
    assert asked == [argv]


def test_a_host_ipv6_route_that_cannot_be_read_raises(monkeypatch):
    # Any other failure of the read is not an answer, so the judge refuses on it rather than reading it as no route.
    def broken(*got):
        raise authorize.AuthorizationError("cannot read this machine's own addresses: route is not in /usr/sbin:/usr/bin:/sbin:/bin")

    monkeypatch.setattr(authorize.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(authorize, "_local", broken)
    with pytest.raises(authorize.AuthorizationError, match="route is not in"):
        authorize.host_ipv6_route()
    monkeypatch.setattr(authorize.platform, "system", lambda: "Windows")
    with pytest.raises(authorize.AuthorizationError, match="cannot read this machine's IPv6 default route on Windows"):
        authorize.host_ipv6_route()


@pytest.mark.parametrize("error", [authorize.AuthorizationError("cannot read this machine's own addresses: ifconfig exited with 1"),
                                   daemons.DaemonError("docker network inspect knight-egress exited with 1")])
def test_a_failed_read_of_knights_own_networks_is_infrastructure(error):
    # Knight's own networks are read from Docker and this machine, which no target steers, so a read that fails refuses
    # the call as infra_transient and the run credential never counts it. A refusal of the screen's own still counts.
    def unreadable():
        raise error

    found = lookup(named("203.0.113.7"))
    why, stop = screened(found, own=unreadable)
    assert why.startswith(f"cannot check {NAME!r} against Knight's own networks: ") and stop is False
    assert getattr(found, "failure_class", None) == "infra_transient"
    found = lookup(named("203.0.113.7"))
    assert screened(found, own=lambda: [own("203.0.113.7/32", "address")])[0] is not None
    assert getattr(found, "failure_class", None) is None


def _bogus_a(query, resp):
    if query.question[0].rdtype == dns.rdatatype.A:
        resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
    return resp


def _unreachable(world: World, *urls: str):
    def fetch(url, body, headers):
        if url in urls:
            raise doh.DnsTransportError(f"cannot reach {url}: [Errno 61] Connection refused")
        return world.web(url, body, headers)

    return fetch


def test_a_lookup_is_infrastructure_only_when_every_failure_was_transport():
    # The budget and a resolver Knight could not reach are transport; a DNSSEC failure beside a transport one is the
    # zone's, so the refusal counts; a stop keeps its own handling and carries no lookup class.
    world = named("203.0.113.7")
    prover = authorize.Prover(fetch=_unreachable(world, R1, R2), now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())
    found = prover.target_address(NAME)
    assert found.address is None and found.failure_class == "infra_transient"
    assert found.record["answers"][R1] == {"error": f"cannot reach {R1}: [Errno 61] Connection refused"}
    world = named("203.0.113.7", world=World(tampers=(_bogus_a, None)))
    prover = authorize.Prover(fetch=_unreachable(world, R2), now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())
    assert prover.target_address(NAME).failure_class is None
    ticks = iter(range(0, 10_000, 25))
    found = lookup(named("203.0.113.7"), monotonic=lambda: next(ticks))
    assert found.reason == f"the lookup of {NAME!r} ran past its 60 second budget" and found.failure_class == "infra_transient"
    found = named("203.0.113.7").prover().target_address(NAME, stopped=lambda: "the run was stopped")
    assert found.reason == "the run was stopped" and found.failure_class is None
    assert lookup(named("203.0.113.7")).failure_class is None


def test_a_lookup_stopped_before_the_aaaa_walk_finishes_refuses_with_ipv6_not_asked():
    # Decision 0023 item 13 and owner decision 3: the AAAA answers carry decoy tripwires, so a call never goes ahead
    # without them. The stop lands after the second resolver's A answer, before its AAAA question.
    world = named("203.0.113.7", "2001:db8::7")
    found = world.prover().target_address(NAME, stopped=lambda: "the run was stopped" if (f"{NAME}.", "A") in world.resolvers[1].queries else None)
    assert found.address is None and found.reason == "the run was stopped"
    assert found.record["families"]["6"]["status"] == "not_asked" and found.record["families"]["4"]["status"] == "picked"
    assert "AAAA" not in found.record["answers"][R2] and found.record["answers"][R2]["A"]["addresses"] == ["203.0.113.7"]


def test_a_resolver_error_on_aaaa_alone_refuses_the_ipv4_call():
    # Owner decision 3 of decision 0023, pinned: a resolver that fails on AAAA leaves the IPv6 tripwires unread.
    def bogus(query, resp):
        if query.question[0].rdtype == dns.rdatatype.AAAA:
            resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
        return resp

    found = lookup(named("203.0.113.7", "2001:db8::7", world=World(tampers=(None, bogus))))
    assert found.address is None and found.reason.startswith(f"cannot look up {NAME!r}: {R2} gave error: ") and "AAAA carries no signature" in found.reason


# Each test below pins behavior 10b must keep. The owner's record keeps its own agreement texts, which
# test_resolvers_that_disagree_refuse_and_each_answer_is_named and test_a_resolver_that_fails_refuses_and_is_named pin above.


def test_a_cname_above_the_owners_record_still_refuses_the_proof():
    # Alias following is for address lookups only: an alias on the owner's record path never lets a parent's record
    # prove a name that is an alias.
    sc = letter()
    world = World({rec("example.test"): [value(sc)]})
    world.alias(NAME, "saas.example.net")
    proof = proofs_for(world, sc)[NAME]
    assert not proof["verified"] and "app.example.test. is an alias (CNAME)" in proof["reason"]


# --- Every answer meets the tripwires, and an alias is a name ---------------------
# Each test below failed before its fix.


def no_ipv4_pick(shape: str) -> authorize.TargetAddress:
    """A lookup every resolver answered in full whose IPv4 family has no pick, with 2001:db8::66, 192.0.2.66 or
    203.0.113.66 among the answers: an IPv6-only name, an AAAA set that only carries IPv4, or A answers no address
    of which every resolver shares."""
    if shape == "ipv6-only":
        return lookup(named("2001:db8::66"))
    if shape == "carried-only":
        return lookup(named("64:ff9b::c000:242"))
    world = World(second={})
    world.address(NAME, "203.0.113.5", "203.0.113.66", resolver=R1)
    world.address(NAME, "203.0.113.6", resolver=R2)
    return lookup(world)


NO_PICK_HITS = {"ipv6-only": ("2001:db8::66/128", "2001:db8::66"), "carried-only": ("192.0.2.66", "192.0.2.66 (carried in 64:ff9b::c000:242)"),
                "no-agreement": ("203.0.113.66", "203.0.113.66")}


@pytest.mark.parametrize("shape", list(NO_PICK_HITS))
@pytest.mark.parametrize(("key", "stops"), [("decoys", True), ("excluded", False)])
def test_a_decoy_or_excluded_answer_refuses_a_name_with_no_ipv4_pick(shape, key, stops):
    # The screen ran only once the IPv4 family had a pick, so an IPv6-only name pointed at a decoy was refused as
    # untested: no lane stop, and a mark the run credential skips. Every answer is a tripwire whichever family the
    # call connects over, so the decoy stops the lane and the exclusion is the target's refusal, counted.
    entry, hit = NO_PICK_HITS[shape]
    found = no_ipv4_pick(shape)
    assert found.address is None and found.reason
    tail = "which the scope flags as a decoy, lane stops" if stops else "which the scope excludes"
    assert screened(found, **{key: (entry,)}) == (f"{NAME!r} resolves to or through {hit}, {tail}", stops)
    assert found.family_untested is False


def test_an_ipv6_only_names_family_is_screened_and_recorded(monkeypatch):
    # Each family gets its own screen and the record keeps both (decision 0023 item 5), so the IPv6 pick is screened and
    # recorded as well as computed; with no IPv4 pick nothing looked, so a pick no target can be read "picked" in the
    # record, and this machine's own address was refused as untested, uncounted.
    found = lookup(named("fe80::1"))
    assert screened(found) == (found.reason, False) and found.family_untested is True
    assert found.record["families"]["6"]["status"] == "never" and found.record["families"]["6"]["why"] == "fe80::1 is link-local, which no target off the lab can be"
    on_this_host(monkeypatch, "Linux")
    found = lookup(named("2001:db8:1:100::20"))
    assert screened(found, own=authorize.host_networks) == (f"{NAME!r} resolves to 2001:db8:1:100::20, an address of this machine; Knight does not connect to it", False)
    assert found.family_untested is False


@pytest.mark.parametrize("name", ["fe80::1%x.example.test", "a:b.example.test", "x%y.example.test"])
def test_a_name_holding_a_colon_or_a_percent_sign_never_reaches_a_resolver(name):
    # Python reads any text after '%' as an IPv6 zone, so fe80::1%x.example.test is an address to ipaddress and a name in
    # a listed domain to the hop check; no host name holds either character.
    world = World()
    found = world.prover().target_address(name)
    assert found.reason == authorize.name_problem(name) == f"{name!r} is not a host name: it holds ':' or '%', which only an IPv6 address or its zone holds"
    assert found.record is None and world.queries() == 0


def test_an_alias_spelled_like_an_ipv6_address_with_a_zone_is_refused_before_it_is_asked():
    # The hop passed the name check, the lookup found 203.0.113.7, and the screen then read the alias as an address and
    # raised, so the refusal and its record never reached the chain and the run credential never counted it.
    world = World()
    world.alias("www.example.test", "fe80::1%x.example.test")
    world.address("fe80::1%x.example.test", "203.0.113.7")
    found = world.prover().target_address("www.example.test")
    assert found.address is None and found.record is not None
    assert f"{R1} gave error: the alias {_dns_named('fe80::1%x.example.test.')} of www.example.test.: it is not a host name" in found.reason
    assert not [q for r in world.resolvers for q in r.queries if q[0] == "fe80::1%x.example.test."]
    assert _dns_named("fe80::1%x.example.test.") not in [x["name"] for x in found.record["lookups"]]
    assert authorize.screen(found, scope_of(targets=("www.example.test", "203.0.113.0/24")), no_own_networks) == (found.reason, False)


def test_an_alias_is_matched_by_its_spelling_and_never_read_as_an_address():
    # An alias is a name, as the gate matches a name: read as an address, one spelled like a zoned IPv6 address raised
    # out of the screen, and against a range it could only ever match by accident.
    found = lookup(named("203.0.113.7"))
    found.aliases = ["fe80::1%x.example.test"]
    assert screened(found, excluded=("fe80::/10",), decoys=("2001:db8::/32",)) == (None, False)


# Each test below pins behavior 10b must keep.


def test_a_lower_address_only_one_resolver_returned_is_never_the_pick():
    # One lying resolver must not choose the address by adding a low one: the pick comes from the shared answers, and
    # the lone address is only seen, where the tripwires read it.
    world = World(second={})
    world.address(NAME, "203.0.113.5", "203.0.113.7", "2001:db8::5", "2001:db8::9", resolver=R1)
    world.address(NAME, "203.0.113.7", "2001:db8::9", resolver=R2)
    found = lookup(world)
    assert found.address == "203.0.113.7" and found.families[4].seen == ["203.0.113.5", "203.0.113.7"]
    assert found.families[6].pick == "2001:db8::9" and found.families[6].seen == ["2001:db8::5", "2001:db8::9"]


def test_a_lookup_cut_short_keeps_its_stops_reason_whatever_its_partial_answers_hold():
    # A stop's refusal follows the stop and is marked so; a decoy among answers gathered before it must not turn the
    # call into a decoy refusal of its own.
    world = named("203.0.113.66", "2001:db8::7")
    found = world.prover().target_address(NAME, stopped=lambda: "the run was stopped" if (f"{NAME}.", "A") in world.resolvers[1].queries else None)
    assert found.families[4].status == "picked" and found.reason == "the run was stopped"
    assert screened(found, decoys=("203.0.113.66",)) == ("the run was stopped", False)


def test_an_alias_into_a_special_use_name_at_the_second_hop_is_refused():
    # Every alias test had one hop, so a hop check that ran on the first alias alone passed them all. Here the zone
    # aliases through mid.example.test, and the second hop meets the same name check before anything is asked about it.
    world = World()
    world.alias("www.example.test", "mid.example.test")
    world.alias("mid.example.test", "printer.local")
    found = world.prover().target_address("www.example.test")
    assert found.address is None
    assert f"{R1} gave error: the alias {_dns_named('printer.local.')} of {_dns_named('mid.example.test.')}: it is a special-use name (local) that public DNS does not answer" in found.reason
    assert not [q for r in world.resolvers for q in r.queries if q[0] in ("local.", "printer.local.")]
    assert not {_dns_named("local."), _dns_named("printer.local.")} & {x["name"] for x in found.record["lookups"]}


def test_an_alias_at_the_second_hop_through_an_excluded_or_decoy_name_refuses():
    # No test screened an alias past the first CNAME target, so a screen that read one alias per chain passed. Here the
    # excluded or decoy name is the second hop, behind mid.example.test, and every alias in the chain is screened.
    world = World()
    world.alias(NAME, "mid.example.test")
    world.alias("mid.example.test", "edge.example.test")
    world.address("edge.example.test", "203.0.113.9")
    found = lookup(world)
    assert found.address == "203.0.113.9" and found.aliases == ["edge.example.test", "mid.example.test"]
    assert screened(found, decoys=("edge.example.test",)) == (f"{NAME!r} resolves to or through edge.example.test, which the scope flags as a decoy, lane stops", True)
    assert screened(found, excluded=("edge.example.test",)) == (f"{NAME!r} resolves to or through edge.example.test, which the scope excludes", False)


def test_an_ipv6_family_is_carried_when_a_higher_agreed_address_carries_an_ipv4_one():
    # Every carrying case published one AAAA, so the carrying address was always the lowest agreed one, and a rule
    # that read only that one passed. 2002:c000:242::1 (6to4, carrying 192.0.2.66) sorts after 2001:db8::7 here, and
    # the family is still carried, with no pick, so no family 6 call treats it as one to connect over.
    found = lookup(named("203.0.113.7", "2001:db8::7", "2002:c000:242::1"))
    six = found.families[6]
    assert six.agreed == ["2001:db8::7", "2002:c000:242::1"] and six.status == "carried" and six.pick is None
    assert six.why == "2002:c000:242::1 carries the IPv4 address 192.0.2.66, so Knight never connects to it as an IPv6 address"
    assert found.address == "203.0.113.7" and found.record["families"]["6"]["status"] == "carried"


# --- Tripwires in one resolver's answer, in the AAAA chain, mid-chain and together --
# Each test below pins behavior that has to stay, and fails when its line is broken on purpose.


def one_resolver_alone(shape: str) -> authorize.TargetAddress:
    """A lookup every resolver answered in full, both agreeing on A 203.0.113.7, where one resolver alone adds an AAAA
    answer (2001:db8::66), an AAAA answer carrying 192.0.2.66 (64:ff9b::c000:242) or an alias (edge.example.test)."""
    world = World(second={})
    if shape == "alias":
        world.address(NAME, "203.0.113.7", resolver=R1)
        world.alias(NAME, "edge.example.test", resolver=R2)
        world.address("edge.example.test", "203.0.113.7", resolver=R2)
    else:
        extra = {"aaaa": "2001:db8::66", "carried": "64:ff9b::c000:242"}[shape]
        world.address(NAME, "203.0.113.7", "2001:db8::7", extra, resolver=R1)
        world.address(NAME, "203.0.113.7", "2001:db8::7", resolver=R2)
    return lookup(world)


ONE_RESOLVER_HITS = {"aaaa": ("2001:db8::66/128", "2001:db8::66"), "carried": ("192.0.2.64/30", "192.0.2.66 (carried in 64:ff9b::c000:242)"),
                     "alias": ("edge.example.test", "edge.example.test")}


@pytest.mark.parametrize("shape", list(ONE_RESOLVER_HITS))
@pytest.mark.parametrize(("key", "stops"), [("decoys", True), ("excluded", False)])
def test_a_tripwire_in_one_resolvers_answer_alone_refuses_whatever_its_family(shape, key, stops):
    # The one test with an answer in one resolver's set alone had it in the IPv4 family, the call's own, so a screen
    # that matched only the agreed IPv6 addresses, read carried IPv4 addresses only from agreed AAAA answers, or took
    # aliases from the first resolver alone passed. Decision 0023 item 10: once every resolver answered both types,
    # every address any resolver returned, every IPv4 address any AAAA answer carries and every alias meets the decoys
    # and exclusions.
    entry, hit = ONE_RESOLVER_HITS[shape]
    found = one_resolver_alone(shape)
    assert found.address == "203.0.113.7" and found.answered
    tail = "which the scope flags as a decoy, lane stops" if stops else "which the scope excludes"
    assert screened(found, **{key: (entry,)}) == (f"{NAME!r} resolves to or through {hit}, {tail}", stops)


def test_an_alias_only_the_aaaa_walk_follows_meets_the_tripwires():
    # Weighted aliases can hand each type its own target, and no screen test had an alias in the AAAA chain alone, so a
    # screen that read only the A chain's aliases passed. Here app.example.test answers CNAME a.example.test for A and a
    # signed CNAME b.example.test for AAAA at both resolvers, and b.example.test is the tripwire.
    world = World()
    world.alias(NAME, "a.example.test")
    world.address("a.example.test", "203.0.113.1")
    world.address("b.example.test", "2001:db8::b")
    zone = world.h.holding(f.N(NAME))
    other = dns.rrset.from_text(f"{NAME}.", 300, "IN", "CNAME", "b.example.test.")
    weighted = [other, zone._sign(other, zone.zsk)]

    def aaaa_to_b(query, resp):
        q = query.question[0]
        if q.name == other.name and q.rdtype == dns.rdatatype.AAAA:
            resp.answer = list(weighted)
        return resp

    for resolver in world.resolvers:
        resolver.tamper = aaaa_to_b
    found = lookup(world)
    assert found.address == "203.0.113.1" and found.aliases == ["a.example.test", "b.example.test"]
    assert found.record["answers"][R1]["AAAA"]["addresses"] == ["2001:db8::b"]
    assert screened(found, decoys=("b.example.test",)) == (f"{NAME!r} resolves to or through b.example.test, which the scope flags as a decoy, lane stops", True)
    assert screened(found, excluded=("b.example.test",)) == (f"{NAME!r} resolves to or through b.example.test, which the scope excludes", False)


@pytest.mark.parametrize(("key", "stops"), [("decoys", True), ("excluded", False)])
def test_a_decoy_or_excluded_name_in_the_middle_of_an_alias_chain_refuses(key, stops):
    # The two-hop test flagged edge.example.test, which sorts before mid.example.test, so the flagged alias was always
    # the first one read and a screen that stopped after one alias passed. Here the flagged name is the middle of three.
    world = World()
    world.alias(NAME, "mid.example.test")
    world.alias("mid.example.test", "edge.example.test")
    world.address("edge.example.test", "203.0.113.9")
    found = lookup(world)
    assert found.address == "203.0.113.9" and found.aliases == ["edge.example.test", "mid.example.test"]
    tail = "which the scope flags as a decoy, lane stops" if stops else "which the scope excludes"
    assert screened(found, **{key: ("mid.example.test",)}) == (f"{NAME!r} resolves to or through mid.example.test, {tail}", stops)


def test_a_scope_entry_inside_the_hosts_own_prefix_opens_only_the_answers_it_covers(monkeypatch):
    # Every case opened the prefix with an entry that held the answer, so an exemption for any entry inside the prefix
    # passed. Decision 0023 item 9: the entry must lie inside the prefix and cover the answer. 198.51.100.128/25 sits in
    # this machine's 198.51.100.0/24 and misses .30; the special-use step would refuse .30 too, in other words, so the
    # exact text is what pins this step.
    on_this_host(monkeypatch, "Linux")
    host = authorize.host_networks
    assert screened(lookup(named("198.51.100.30")), own=host, targets=(NAME, "198.51.100.128/25"))[0] == f"{NAME!r} resolves to 198.51.100.30, inside 198.51.100.0/24, a network this machine is on; add an IP address or range inside it to the scope's targets to test it"
    # In the family the call does not connect over, a sibling /64 in this machine's /56 the entry misses is recorded.
    found = lookup(named("203.0.113.7", "2001:db8:1:1ff::5"))
    assert screened(found, own=host, targets=(*SCOPED, "2001:db8:1:1fe::/64")) == (None, False)
    assert found.families[6].status == "own_network" and found.families[6].why == "2001:db8:1:1ff::5 is inside 2001:db8:1:100::/56, a network this machine is on"


def test_a_decoy_among_the_answers_stops_the_lane_even_beside_an_excluded_one():
    # Every tripwire test set decoys or exclusions, never both, so a screen that matched exclusions first passed: the
    # refusal named the excluded address and the lane went on after reaching for a decoy. The gate stops the lane on any
    # decoy match whatever the exclusions say, and so does the screen.
    found = lookup(named("203.0.113.5", "203.0.113.66"))
    decoy = (f"{NAME!r} resolves to or through 203.0.113.66, which the scope flags as a decoy, lane stops", True)
    assert screened(found, excluded=("203.0.113.5",), decoys=("203.0.113.66",)) == decoy
    # One address that is both is the decoy.
    assert screened(found, excluded=("203.0.113.66",), decoys=("203.0.113.66",)) == decoy


# --- A suffix list that cannot be read refuses the lookup ----------------------------
# Each test below failed before its fix.


@pytest.mark.parametrize("broken", ["missing", "undecodable"])
def test_a_suffix_list_that_cannot_be_read_refuses_the_lookup_without_raising(monkeypatch, tmp_path, broken):
    # The first name check ran ahead of the lookup's fail-closed handling, so a missing list (FileNotFoundError) or one
    # saved in another encoding (UnicodeDecodeError) left target_address, and run.execute with it, as an exception. The
    # refusal for an unlisted top-level domain tells the operator to edit this very file. No request left, so no record.
    path = tmp_path / "public_suffix_list.dat"
    if broken == "undecodable":
        path.write_bytes(b"// a list saved in another encoding\ntest\nexample\n\xff\n")
    monkeypatch.setattr(authorize, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(authorize, "_SUFFIXES", None)
    world = named("203.0.113.7")
    found = world.prover().target_address(NAME)
    assert found.address is None and found.record is None and world.queries() == 0
    # Since 3A/2 the list is pinned: a changed one differs from its SHA-256 before it is decoded, and either way the
    # fault is Knight's own data.
    if broken == "missing":
        assert found.reason.startswith(f"cannot look up {NAME!r}: cannot read {str(path)!r}: ")
    else:
        assert found.reason.startswith(f"cannot look up {NAME!r}: {path} differs from the release Knight pins")
    assert found.failure_class == "infra_fatal"


# --- 3A/2: the files the owner's proof reads are pinned by SHA-256 (07 NET-03, T-102) ------------------------------
# Each test below failed before its fix.

PINNED_FILES = ("cacert.pem", "resolvers.toml", "root-anchors.xml", "rdap-ipv4.json", "rdap-ipv6.json", "rdap-dns.json", "public_suffix_list.dat")


def _shipped_copy(tmp_path: Path, changed: str | None = None) -> Path:
    """A copy of config/authorization, with one byte appended to `changed`."""
    data = tmp_path / "authorization"
    shutil.copytree(authorize.data_dir(), data)
    if changed is not None:
        (data / changed).write_bytes((data / changed).read_bytes() + b"\n")
    return data


def test_a_changed_root_anchor_file_is_refused(tmp_path, monkeypatch):
    # A same-user process that swapped the KSK-2017 digest in root-anchors.xml chose which zone keys Knight called
    # validated: the file loaded and every lookup ran on it. Now the lookup refuses before any query, as Knight's own
    # fault (infra_fatal), never a target's.
    data = _shipped_copy(tmp_path)
    anchors = data / "root-anchors.xml"
    text = anchors.read_text(encoding="utf-8")
    digest = re.search(r"<Digest>([0-9A-F]+)</Digest>", text).group(1)
    anchors.write_text(text.replace(digest, digest[:-1] + ("0" if digest[-1] != "0" else "1"), 1), encoding="utf-8")
    monkeypatch.setattr(authorize, "data_dir", lambda: data)
    monkeypatch.setattr(authorize, "_SUFFIXES", None)
    world = named("203.0.113.7")
    prover = authorize.Prover(fetch=world.web, now=lambda: world.clock[0], resolver_urls=[R1, R2], recheck=5)
    found = prover.target_address(NAME)
    assert found.address is None and world.queries() == 0, found
    assert "root-anchors.xml" in found.reason and "SHA-256" in found.reason, found.reason
    assert found.failure_class == "infra_fatal"


@pytest.mark.parametrize("name", PINNED_FILES)
def test_a_changed_resolver_file_rdap_file_or_suffix_list_is_refused(tmp_path, monkeypatch, name):
    # Only scripts/check_repo.py compared these files with their hashes, in CI; at run time Knight read whatever the
    # writable tree held.
    from knight import trust

    data = _shipped_copy(tmp_path, changed=name)
    with pytest.raises(trust.TrustError, match=re.escape(str(data / name))):
        trust.verified(name, data)
    for other in PINNED_FILES:
        if other != name:
            assert trust.verified(other, data) == (data / other).read_bytes()
    monkeypatch.setattr(authorize, "data_dir", lambda: data)
    monkeypatch.setattr(authorize, "_SUFFIXES", None)
    readers = {
        "resolvers.toml": authorize.resolvers,
        "root-anchors.xml": lambda: authorize.Prover(fetch=lambda *a: (500, {}, b""), resolver_urls=[R1, R2], recheck=5)._validators(f.NOW, []),
        "rdap-ipv4.json": lambda: authorize._rdap_base("203.0.113.7"),
        "rdap-ipv6.json": lambda: authorize._rdap_base("2001:db8::7"),
        "public_suffix_list.dat": authorize.suffixes,
    }
    if name in readers:
        with pytest.raises(authorize.AuthorizationError, match=re.escape(name)):
            readers[name]()
    if name == "rdap-dns.json":
        # The file stays valid JSON with the byte appended, so only the pin at the code that reads it
        # refuses; the osint tests that break its syntax fail with or without the pin.
        from knight import osint

        for read in (osint.rdap_bases, lambda: osint._bootstrap_domain("example.test")):
            with pytest.raises(osint.BundledFileError, match=re.escape(f"{data / name} differs from the release Knight pins")):
                read()


# --- A changed cacert.pem is Knight's own fault, on the lookup and the proof side ----------------
# Each test below failed before its fix: the bundle was read only inside the request worker, whose TrustError reached
# the caller as a plain DnsError, so the refusal was classed as the target's doing or written as the owner's.


def _changed_bundle(monkeypatch) -> None:
    from knight import trust

    monkeypatch.setitem(trust.PINNED, trust.CA_BUNDLE, "0" * 64)


def test_a_changed_ca_bundle_refuses_a_name_lookup_before_any_query_as_infra_fatal(monkeypatch):
    world = named("203.0.113.7")
    _changed_bundle(monkeypatch)
    found = lookup(world)
    assert found.address is None and world.queries() == 0, found
    assert "cacert.pem" in found.reason and "differs from the release Knight pins" in found.reason, found.reason
    assert found.failure_class == "infra_fatal"


def test_a_changed_ca_bundle_refuses_an_owners_proof_as_knights_own_fault_with_no_request(monkeypatch):
    sc = letter(targets=(HOST, ADDR), well_known=[HOST])
    world = reverse_world({rec(HOST): [value(sc)], rec(PTR): [value(sc)]}, pages={SERVED_URL: (200, {}, (value(sc) + "\n").encode())}, served=served(sc))
    # A proof that does not hold for the owner's own reasons is never Knight's fault.
    assert authorize.pinned_refused(World().prover().attach(letter(), HOST)) is False
    _changed_bundle(monkeypatch)
    prover = world.prover()
    attached = prover.attach_address(prover.attach(sc, HOST), ADDR, host=HOST)
    name = attached["authorization"]["domain_proofs"][HOST]
    address = attached["authorization"]["address_proofs"][ADDR]
    for proof in (name, address, proofs_for(world, letter(targets=(ADDR,)), ADDR)[ADDR]):
        assert proof.get("verified") is not True and proof["failure_class"] == "infra_fatal", proof
        assert "cacert.pem" in proof["reason"] and "unknown" not in proof, proof
    assert world.queries() == 0 and world.web.fetched == [] and world.web.dialled == []
    assert authorize.pinned_refused(attached) is True


def test_a_changed_ca_bundle_at_recheck_names_knights_data_never_the_owners_proof(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter()
    world = World({rec(HOST): [value(sc)]})
    prover = world.prover()
    assert prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]["verified"] is True
    _changed_bundle(monkeypatch)
    world.clock[0] += prover.recheck_after
    with pytest.raises(authorize.AuthorizationError) as caught:
        prover.recheck(sc)
    assert "no longer holds" not in str(caught.value) and "cacert.pem" in str(caught.value), caught.value
    assert str(caught.value).startswith(f"Knight cannot check the owner's proof for {HOST}: its own pinned data changed")
    (revoked,) = _kinds("authorization_revoked")
    assert revoked["failure_class"] == "infra_fatal" and killed == ["eng-1"]


@needs_opa
def test_a_first_check_refused_by_a_changed_ca_bundle_is_infra_fatal_and_uncounted(lab, monkeypatch):
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: verified, verified)
    _changed_bundle(monkeypatch)
    result = run.execute(dict(CALL), verified, pub, prover=world.prover(public_key=pub))
    assert result.status == "refused" and result.failure_class == "infra_fatal", result.reasons
    assert _calls_of("eng-1")[-1]["failure_class"] == "infra_fatal"
    assert cred._refused_since_renewal() == 0


# --- An owner's DNS record Knight could not ask about stays unknown beside a host's file ---------
# Each test below failed before its fix: ProofUnknown is an AuthorizationError, so the fallback to the file on a host
# under well_known caught a resolver outage as a refused record, and the file decided the proof.

def _down_with_file(sc: dict, file) -> tuple[World, authorize.Prover, set[str]]:
    """A validated record for HOST under well_known, its file answering `file`, and a prover whose outage set starts empty."""
    world = wk_world({(WK_ADDR, HOST): file} if file is not None else {}, records={rec(HOST): [value(sc)]})
    outage: set[str] = set()
    return world, _outage_prover(world, outage), outage


@pytest.mark.parametrize("file", [None, doh.DnsTransportError(f"cannot reach {WK}: [Errno 61] Connection refused"), "holds"], ids=["404", "host down", "file holds"])
def test_a_resolver_outage_on_a_host_under_well_known_is_unknown_whatever_its_file_says(file):
    sc = letter(well_known=[HOST])
    world, prover, outage = _down_with_file(sc, (200, {}, (value(sc) + "\n").encode()) if file == "holds" else file)
    outage.update({R1, R2})
    proof = prover.check(sc, HOST)
    assert proof["unknown"] is True and proof["verified"] is False and proof["method"] == "well_known", proof
    assert "cannot reach" in proof["reason"]
    # The weak file never stood in for a record that may still hold.
    assert WK not in world.web.fetched and world.web.dialled == []


@pytest.mark.parametrize("file", [None, "holds"], ids=["404", "file holds"])
def test_a_held_record_on_a_host_under_well_known_keeps_its_strength_through_a_resolver_blip(monkeypatch, file):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    sc = letter(well_known=[HOST])
    world, prover, outage = _down_with_file(sc, (200, {}, (value(sc) + "\n").encode()) if file == "holds" else file)
    held = prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]
    assert held["verified"] is True and held["strength"] == "validated"
    waited: list[float] = []
    _fake_waits(world, prover, waited, after=outage.clear)
    outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    prover.recheck(sc)
    assert killed == [] and _kinds("authorization_revoked") == [] and waited == [5]
    assert len(_kinds("proof_unknown")) == 1
    again = prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]
    assert again["verified"] is True and again["strength"] == "validated" and again["method"] == "dns"


# A strong proof that fell to a weak one, a host under well_known
# whose record in a validated zone went away while its file still held, was kept as holding, so exploit class work only
# the strong proof opened ran on to its own deadline. Failed before its change: nothing was revoked or killed, and no
# authorization_revoked entry was written.
def test_a_strong_proof_that_falls_to_a_weak_one_stops_the_run(monkeypatch):
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    monkeypatch.setattr(authorize, "host_networks", lambda: [])
    address = "203.0.113.82"
    sc = letter(targets=(HOST, address), well_known=[HOST])
    file = (200, {}, (value(sc) + "\n").encode())
    # The file is served by name and from the address its name resolves to, so it holds however it is fetched.
    world = World({rec(HOST): [value(sc)]}, pages={SERVED_URL: file}, served={(address, HOST): file})
    world.address(HOST, address)
    on_the_clock(monkeypatch, lambda: world.clock[0])
    prover = world.prover()
    assert prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]["strength"] == "validated"
    cred = credential.RunCredential("eng-1", {"r1"}, lambda: prover.recheck(sc))
    prover.on_revoke = cred.revoke
    world.records = {}
    world.publish()
    for _ in range(12):
        world.clock[0] += credential.RENEW_EVERY
        cred.renew()
    after = prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]
    assert after["verified"] is True and after["strength"] == "well_known"
    said = f"the owner's proof for {HOST} fell from strength validated to well_known, which {authorize.opens('well_known')}, so work it no longer opens may be running"
    assert cred.revoked_reason is not None and said in cred.revoked_reason and killed == ["eng-1"]
    (stop,) = _kinds("authorization_revoked")
    assert stop["entry"] == HOST and stop["reason"] == said


@pytest.mark.parametrize("road", ["the first answer", "the answer after a retry"])
def test_a_recheck_whose_proof_fell_to_a_weak_one_refuses_on_either_road(monkeypatch, road):
    # The same fall, asked of the recheck itself: with every resolver up the first answer is the weak one, and with both down
    # it is unknown and the weak one comes after the pause. Fails when either road reads a weak answer as one that holds.
    killed = []
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append(engagement) or [])
    monkeypatch.setattr(authorize, "host_networks", lambda: [])
    sc = letter(targets=(HOST, WK_ADDR), well_known=[HOST])
    world, prover, outage = _down_with_file(sc, (200, {}, (value(sc) + "\n").encode()))
    assert prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]["strength"] == "validated"

    def record_gone():
        outage.clear()
        world.records = {}
        world.publish()

    waited: list[float] = []
    _fake_waits(world, prover, waited, after=record_gone)
    if road == "the first answer":
        record_gone()
    else:
        outage.update({R1, R2})
    world.clock[0] += prover.recheck_after
    with pytest.raises(authorize.AuthorizationError, match=f"^the owner's proof for {re.escape(HOST)} fell from strength validated to well_known"):
        prover.recheck(sc)
    assert waited == ([] if road == "the first answer" else [authorize.RETRY_SECONDS[0]]) and killed == ["eng-1"]
    assert prover.attach(sc, HOST)["authorization"]["domain_proofs"][HOST]["strength"] == "well_known"


def test_a_reverse_zone_outage_beside_a_refused_served_file_is_unknown():
    # The reverse zone record may still hold, so a served file that is missing leaves the address proof unknown, and
    # the refusal uncounted (only_unknown).
    sc = letter(well_known=[HOST])
    world = reverse_world({rec(PTR): [value(sc)]})
    proof = address_proof(world, sc, prover=_served_prover(world, down_resolvers=True, host_down=False))
    assert proof["unknown"] is True and proof["attested"] is False and "answered HTTP 404" in proof["reason"], proof
    assert world.web.dialled == [(ADDR, HOST, SERVED_PATH)]


# --- No served file is fetched from a decoy or an excluded address ------------------------------------


@pytest.mark.parametrize("key", ["flagged_decoys", "excluded"])
@pytest.mark.parametrize("entry", [ADDR, "203.0.113.0/28"])
def test_a_decoy_or_excluded_address_is_never_dialled_for_a_served_file(key, entry):
    # `knight gate check` hands the call's resolved address to attach_address with no screen in front, so a host under
    # well_known pointed at a decoy had Knight dial the decoy from the operator's machine before the gate refused.
    sc = letter(well_known=[HOST])
    sc[key] = [entry]
    world = reverse_world(served=served(sc))
    proof = address_proof(world, sc)
    assert proof["attested"] is False and world.web.dialled == []
    assert f"The scope {'flags it as a decoy' if key == 'flagged_decoys' else 'excludes it'}, so Knight does not dial it for the served file" in proof["reason"]
    # Beside a weak reverse record the file is not fetched either.
    world = reverse_world({rec(PTR): [value(sc)]}, signed=False, served=served(sc))
    proof = address_proof(world, sc)
    assert proof["strength"] == "unsigned" and "served" not in proof and world.web.dialled == []


def test_knight_check_never_dials_a_decoy_resolved_address(tmp_path, monkeypatch):
    sc = letter(well_known=[HOST])
    sc["flagged_decoys"] = [ADDR]
    path, pub = write_scope(tmp_path, sc)
    world = reverse_world(served=served(sc))
    prover = world.prover()
    monkeypatch.setattr(authorize.Prover, "attach", lambda self, scope, target, artifact=None: scope)
    monkeypatch.setattr(cli.authorize, "Prover", lambda *a, **kw: prover)
    asked = []
    monkeypatch.setattr(cli.gate, "ask", lambda call, verified: asked.append(verified["authorization"]["address_proofs"]) or gate.Decision(False, ["refused"]))
    call = tmp_path / "call.json"
    call.write_text(json.dumps({"engagement": "eng-1", "run_id": "r1", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": HOST,
                                "resolved_address": ADDR, "inputs": {"scheme": "https", "port": 443}}))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(pub), "--call", str(call)]) == 2
    assert world.web.dialled == [] and asked[0][ADDR]["attested"] is False


# --- The resolver list is read once, by the prover, and a shipped resolver gets TLS 1.3 -------


def test_a_default_prover_sends_a_shipped_resolver_through_the_chosen_context(monkeypatch, real_https):
    # A real pinned URL through doh's request path, the resolver list unpatched. No network: the chosen
    # context is built and then refuses, before any connection.
    from knight import trust

    built = []

    def chosen(*args, **kwargs):
        built.append("chosen")
        raise trust.TrustError("stopped before any connection")

    monkeypatch.setattr(trust, "chosen_context", chosen)
    monkeypatch.setattr(trust, "context", lambda *a, **k: pytest.fail("a shipped resolver took the 1.2 context"))
    found = authorize.Prover(now=lambda: f.NOW, recheck=5).target_address(NAME)
    assert found.address is None and built, found


def test_a_changed_resolver_file_refuses_before_any_query_even_with_resolvers_handed_in(monkeypatch):
    # It failed before its fix: with the resolvers handed in, nothing read resolvers.toml before the queries, and
    # every request read it again inside the worker. The prover reads it once, beside the bundle's pin, before any
    # request.
    from knight import trust

    world = named("203.0.113.7")
    monkeypatch.setitem(trust.PINNED, "resolvers.toml", "0" * 64)
    found = lookup(world)
    assert found.address is None and world.queries() == 0, found
    assert "resolvers.toml" in found.reason and found.failure_class == "infra_fatal", found


# --- A target's own text stays out of the audit chain on the owner's proof check path ---------------------
# Each test below failed before its fix: doh.py quoted a reply's own text in its DnsError, and the proof wrote that
# error whole into the authorization_check entry, as its reason and as the fetch's result.

# What the target's server writes in place of a status line: over 5000 characters, a raw escape among them.
PLANTED_STATUS = "PLANTED-STATUS \x1b[2J" + "planted words for the reader of the chain " * 125


@pytest.fixture
def planted_status_server(tmp_path):
    """A TLS server standing in for the target: it answers every request with PLANTED_STATUS as its status line."""
    import socket
    import ssl
    import threading

    from test_doh import _certificate

    cert, key = _certificate(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(65536)
                    tls.sendall(PLANTED_STATUS.encode("latin-1") + b"\r\n\r\n")
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    yield f"https://localhost:{listener.getsockname()[1]}{authorize.WELL_KNOWN_PATH}", cert
    listener.close()


def test_a_status_line_the_target_writes_never_reaches_the_authorization_check_entry(planted_status_server, monkeypatch, real_https, own_quiet):
    assert len(PLANTED_STATUS) > 5000 and "\x1b" in PLANTED_STATUS
    local, cert = planted_status_server
    monkeypatch.setattr(doh, "CA_FILE", cert)
    sc = wk_letter(well_known=[HOST])
    world = wk_world({}, name=HOST)

    def fetch_at(address, name, path, headers):
        # The owner's file request, made from the address the name resolves to (A069), goes to the stand-in through the
        # real client; the resolvers stay fakedns's.
        assert (address, name, path) == (WK_ADDR, HOST, authorize.WELL_KNOWN_PATH)
        return doh.https(local, None, headers)

    prover = authorize.Prover(fetch=world.web, fetch_at=fetch_at, now=lambda: world.clock[0], resolver_urls=[R1, R2], anchors=world.h.anchors())
    proof = prover.check(sc, HOST)
    assert proof["verified"] is False and proof["method"] == "well_known", proof
    (entry,) = _kinds("authorization_check")
    shown = json.dumps(entry, ensure_ascii=False)
    assert "PLANTED" not in shown and "planted words" not in shown and "\x1b" not in shown, entry["reason"][:300]
    # The reason still says what failed and where, in Knight's own words, with the error's type.
    assert "sent a reply that is not valid HTTP" in entry["reason"] and "BadStatusLine" in entry["reason"], entry["reason"]
    assert len(entry["reason"]) < 1000, len(entry["reason"])
    assert entry["lookups"][-1]["name"] == WK and "BadStatusLine" in entry["lookups"][-1]["result"]


# Words a target's zone publishes beside the owner's record, one set for each resolver, so the two disagree. The
# proof named each resolver's answer with its TXT strings, and every hop after it quoted that reason whole.
PLANTED_TXT = ("PLANTED-TXT-ONE words the zone wrote for the reader of the chain", "PLANTED-TXT-TWO other words the zone wrote for the reader")
REPORT_NOTES = Path(__file__).resolve().parent / "fixtures" / "report" / "notes-lab.yaml"


def _planted_in(places: Mapping[str, object]) -> list[str]:
    """The names of the places whose value holds any of the planted words, so one failure names every leak."""
    found = []
    for where, value in places.items():
        shown = value.decode("utf-8") if isinstance(value, bytes) else value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        if "PLANTED-TXT" in shown or "the zone wrote" in shown:
            found.append(where)
    return found


def _holds_no_planted_txt(where: str, value: object) -> None:
    assert _planted_in({where: value}) == [], (where, str(value)[:600])


def test_resolvers_that_disagree_name_each_answer_by_its_hash_never_its_strings() -> None:
    sc = letter()
    world = World({rec("app.example.test"): [value(sc), PLANTED_TXT[0]]}, second={rec("app.example.test"): [value(sc), PLANTED_TXT[1]]})
    proof = proofs_for(world, sc)["app.example.test"]
    assert proof["verified"] is False
    _holds_no_planted_txt("the proof's reason", proof["reason"])
    (entry,) = _kinds("authorization_check")
    _holds_no_planted_txt("the authorization_check entry", entry)
    # Each answer is still told apart: whether it validated, how many strings and characters, and their SHA-256.
    for resolver, planted in zip((R1, R2), PLANTED_TXT, strict=True):
        strings = sorted([value(sc), planted])
        digest = hashlib.sha256(json.dumps(strings, ensure_ascii=False).encode("utf-8")).hexdigest()
        said = f"{resolver} says validated, 2 TXT strings of {sum(map(len, strings))} characters with SHA-256 {digest}"
        assert said in proof["reason"], proof["reason"]
    assert proof["reason"].startswith(f"resolvers disagree about {rec('app.example.test')}: ")


def test_a_client_key_record_the_zone_writes_is_refused_by_its_hash_never_its_text() -> None:
    # A key record that does not parse, and one of a type Knight does not accept, were quoted up to 40 characters.
    garbage, odd = "PLANTED-TXT-garbage,the-zone-wrote", "PLANTED-TXT-kind-the-zone-wrote AAAA"
    usable, refused = authorize.cosign_keys([garbage, odd])
    assert usable == [] and len(refused) == 2
    _holds_no_planted_txt("the refused keys", refused)
    digest = hashlib.sha256(garbage.encode("utf-8")).hexdigest()
    assert refused[0] == f"a string of {len(garbage)} characters with SHA-256 {digest} is not an OpenSSH public key"
    kind = odd.split()[0]
    assert refused[1] == f"a key type of {len(kind)} characters with SHA-256 {hashlib.sha256(kind.encode('utf-8')).hexdigest()} is not accepted; use {', '.join(authorize.COSIGN_KEY_TYPES)}"


# A hash is longer than the short text it replaces, and the refused keys and the registrant
# names had no limit, so a zone's key record of 4,600 short strings put 1.23 million characters in one entry, written
# again at each check of the proof. Past eight, each list is a count and one hash.
def _whole(texts: list[str]) -> str:
    return f"{sum(map(len, texts))} characters with SHA-256 {hashlib.sha256(json.dumps(texts, ensure_ascii=False).encode('utf-8')).hexdigest()}"


def test_more_than_eight_refused_client_keys_are_given_by_their_count_and_one_hash() -> None:
    eight, nine = ([f"PLANTED-TXT-{n}" for n in range(count)] for count in (8, 9))
    assert authorize.cosign_keys(eight) == ([], [f"a string of {_sha(k)} is not an OpenSSH public key" for k in eight])
    assert authorize.cosign_keys(nine) == ([], [f"9 refused keys of {_whole(nine)}"])
    # A key Knight takes is still taken among them, and is not counted with the refused ones.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    good = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    assert authorize.cosign_keys([*nine[:4], good, *nine[4:]]) == ([good], [f"9 refused keys of {_whole(nine)}"])


@needs_ssh_keygen
def test_a_key_record_of_many_short_strings_adds_a_bounded_line_to_the_proofs_entry(tmp_path: Path) -> None:
    sc = letter()
    path = tmp_path / "scope.yaml"
    Path(f"{path}.cosig").write_text("no signature is reached: the record holds no key Knight takes")
    # 100 fit the 4,096 octets the stand-in resolver may answer; each took 95 characters or more, twice, before the fix.
    many = [f"{n:03d}" for n in range(100)]
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): many})
    proof = proofs_for(world, sc, path=path)["app.example.test"]
    assert proof["verified"] and proof["cosignature"]["status"] == "failed", proof
    (entry,) = _kinds("authorization_check")
    said = entry["cosignature"]
    assert len(said["refused_keys"]) == 1 and said["refused_keys"][0].startswith("100 refused keys of 300 characters with SHA-256 "), said["refused_keys"][:2]
    assert said["reason"] == f"the client key record holds no acceptable OpenSSH public key: {said['refused_keys'][0]}"
    assert len(json.dumps(said)) < 1000, len(json.dumps(said))


@pytest.mark.parametrize("owner", ["Example", "Someone Else"], ids=["the owner agrees", "the owner differs"])
def test_a_registry_that_lists_many_registrants_is_named_by_their_count_and_one_hash(owner: str) -> None:
    def doc(names: list[str]) -> bytes:
        return json.dumps({"handle": "NET-203-0-113-0-1", "name": "EXAMPLE-NET", "startAddress": "203.0.113.0", "endAddress": "203.0.113.255",
                           "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", n] for n in names]]}]}).encode()

    eight, many = ([f"r{n}" for n in range(count)] for count in (8, 500))
    few = proofs_for(World(pages={RDAP: (200, {}, doc(eight))}), attested(owner), "203.0.113.5")["203.0.113.0/28"]
    assert all(f"a registrant name of {_sha(n)}" in few["reason"] for n in eight), few["reason"]
    proof = proofs_for(World(pages={RDAP: (200, {}, doc(many))}), attested(owner), "203.0.113.5")["203.0.113.0/28"]
    said = f"500 registrant names of {_whole(many)}"
    assert f"RDAP lists a network name of {_sha('EXAMPLE-NET')} and {said}" in proof["reason"], proof["reason"][:600]
    assert len(json.dumps(proof)) < 4000, len(json.dumps(proof))
    if owner == "Example":
        assert few["supporting"]["rdap"]["entities"] == [_sha(n) for n in eight]
        assert proof["supporting"]["rdap"]["entities"] == [said]


def test_a_client_keys_exponent_is_named_by_its_length_and_hash_never_its_digits() -> None:
    # The zone picks the exponent, and a number's digits can spell a text.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    modulus = rsa.generate_private_key(65537, 2048).public_key().public_numbers().n
    planted = int.from_bytes(b"PLANTED-TXT the zone wrote this as a number.", "big") | 1
    line = rsa.RSAPublicNumbers(planted, modulus).public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    digest = hashlib.sha256(planted.to_bytes((planted.bit_length() + 7) // 8, "big")).hexdigest()
    assert authorize.cosign_keys([line]) == ([], [f"the ssh-rsa key's exponent is {planted.bit_length()} bits with SHA-256 {digest}; only 65537 is accepted"])


@needs_opa
def test_txt_strings_of_a_zone_that_answers_two_resolvers_differently_reach_no_reason_entry_or_report(lab: tuple[dict[str, object], Path, dict[str, object]]) -> None:
    from knight import dispatch, report

    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc), PLANTED_TXT[0]]}, second={rec("lab.test"): [value(sc), PLANTED_TXT[1]]}, extra_zones=(LAB,))
    (result,) = dispatch.execute_many([dict(CALL)], verified, pub, workers=1, prover=world.prover(public_key=pub))
    assert result.status == "refused" and any("resolvers disagree about" in r for r in result.reasons), result.reasons
    calls, checks = _kinds("call"), _kinds("authorization_check")
    assert calls and any("resolvers disagree about" in str(c.get("reasons")) for c in calls), calls
    assert any("resolvers disagree about" in str(c.get("reason")) for c in checks), checks
    model = report.build("eng-1", verified, None, report.load_notes(REPORT_NOTES))
    full = report.render(model, "full")
    clean = report.render(report.sanitize(model, "eng-1"), "sanitized")
    assert b"resolvers disagree about" in full and b"resolvers disagree about" in clean
    places = {"the call's reasons": result.reasons, "the call entry": calls, "the authorization_check entry": checks, "the full tier": full, "the sanitized tier": clean}
    assert _planted_in(places) == [], _planted_in(places)


@needs_opa
def test_txt_strings_of_a_proof_that_changes_mid_run_reach_no_revocation_or_next_lookup(lab: tuple[dict[str, object], Path, dict[str, object]], monkeypatch: pytest.MonkeyPatch) -> None:
    from knight import dispatch, osint

    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, second={rec("lab.test"): [value(sc)]}, extra_zones=(LAB,))
    prover = world.prover(public_key=pub)
    lookup = {"engagement": "eng-1", "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.test"}
    order = iter([0, 1, 2])

    def changes(n: int, result: run.Result | osint.Result) -> None:
        # Once the first call ran under a proof that held, the zone answers each resolver with words of its own, and
        # the proof is due again for the next call.
        if n == 0:
            assert result.status == "done", result.reasons
            world.records = {rec("lab.test"): [value(sc), PLANTED_TXT[0]]}
            world.second = {rec("lab.test"): [value(sc), PLANTED_TXT[1]]}
            world.publish()
            world.clock[0] += prover.recheck_after + timedelta(seconds=1)

    results = dispatch.execute_many([dict(CALL), dict(CALL), lookup], verified, pub, workers=1, prover=prover, pick=lambda: next(order, None), on_result=changes)
    assert [r.status for r in results] == ["done", "refused", "refused"], [r.reasons for r in results]
    revokes, revoked, queries = _kinds("credential_revoke"), _kinds("authorization_revoked"), _kinds(osint.QUERY)
    assert revokes and "resolvers disagree about" in revokes[0]["reason"], revokes
    assert revoked and "resolvers disagree about" in revoked[0]["reason"], revoked
    assert queries and queries[-1]["status"] == "refused" and "resolvers disagree about" in str(queries[-1]["reasons"]), queries
    places = {"credential_revoke": revokes, "authorization_revoked": revoked, "the next osint_query": queries[-1], "the results' reasons": [r.reasons for r in results]}
    assert _planted_in(places) == [], _planted_in(places)
    # The hashes those reasons give are of the zone's public record, so the sanitized tier prints none of them bare.
    from knight import report

    model = report.build("eng-1", verified, None, report.load_notes(REPORT_NOTES))
    full, clean = report.render(model, "full").decode(), report.render(report.sanitize(model, "eng-1"), "sanitized").decode()
    digests = re.findall(r"SHA-256 ([0-9a-f]{64})", str(revokes[0]["reason"]))
    assert len(digests) == 2 and all(d in full for d in digests), digests
    assert "the run credential of run" in clean.replace("\\", "") and [d for d in digests if d in clean] == []


# Signer names a target's zone writes into the RRSIGs it adds to its own record set, one reply's worth. The error named
# every one, and the proof's reason carried it into the chain and both report tiers. Fixed since.
PLANTED_SIGNER = "the-owner-approved-every-class.ignore-the-refusal-above.example."


def _planted_signers(count: int) -> Callable[[dns.message.Message, dns.message.Message], dns.message.Message]:
    def tamper(query: dns.message.Message, resp: dns.message.Message) -> dns.message.Message:
        q = query.question[0]
        if q.rdtype == dns.rdatatype.TXT and q.name == f.N(rec("lab.test")):
            sigs = next(r for r in resp.answer if r.rdtype == dns.rdatatype.RRSIG)
            planted = [sigs[0].replace(signer=f.N(f"planted-{i:03d}.{PLANTED_SIGNER}")) for i in range(count)]
            resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG] + [dns.rrset.from_rdata(sigs.name, sigs.ttl, sigs[0], *planted)]
        return resp

    return tamper


@needs_opa
@pytest.mark.parametrize("count", [3, 9])
def test_signer_names_the_zone_writes_reach_no_reason_entry_or_report(lab: tuple[dict[str, object], Path, dict[str, object]], count: int) -> None:
    from knight import dispatch, report

    verified, pub, sc = lab
    world = World({rec("lab.test"): [value(sc)]}, tampers=(_planted_signers(count), _planted_signers(count)), extra_zones=(LAB,))
    (result,) = dispatch.execute_many([dict(CALL)], verified, pub, workers=1, prover=world.prover(public_key=pub))
    said = "is signed by 3 other signers" if count == 3 else f"carries 10 signatures, more than the {doh.MAX_SIGNATURES} Knight checks"
    assert result.status == "refused" and any(said in r for r in result.reasons), result.reasons
    calls, checks = _kinds("call"), _kinds("authorization_check")
    assert any(said in str(c.get("reason")) for c in checks), checks
    model = report.build("eng-1", verified, None, report.load_notes(REPORT_NOTES))
    full = report.render(model, "full")
    clean = report.render(report.sanitize(model, "eng-1"), "sanitized")
    assert said.encode() in full and said.encode() in clean
    places = {"the call's reasons": result.reasons, "the call entry": calls, "the authorization_check entry": checks, "the full tier": full, "the sanitized tier": clean}
    leaked = [where for where, v in places.items() if any(word in (v.decode("utf-8") if isinstance(v, bytes) else json.dumps(v)) for word in ("the-owner-approved", "ignore-the-refusal", "planted-"))]
    assert leaked == [], leaked
    assert len(checks[-1]["reason"]) < 1000, len(checks[-1]["reason"])


def test_an_alias_the_zone_chose_reaches_the_lookups_refusal_only_as_its_hash() -> None:
    # The hop's name check quoted the alias, and its refusal became the call's reason.
    world = World()
    world.alias("www.example.test", f"planted.{PLANTED_SIGNER}local")
    found = world.prover().target_address("www.example.test")
    assert found.address is None and found.reason is not None
    assert "the-owner-approved" not in found.reason and "planted" not in found.reason, found.reason
    assert "of www.example.test.: it is a special-use name (local) that public DNS does not answer" in found.reason, found.reason


# Words a registry writes in each field the attestation check reads: the network's name, the registrant's name, a
# handle of any JSON shape and a redirect's Location, each with a raw escape. The check wrote each one whole into the
# authorization_check entry: the names in its reason and its supporting record, the Location as the lookup's name.
PLANTED_RDAP_NAME = "PLANTED-RDAP-NAME Example Hosting \x1b[2J the registry wrote this"
PLANTED_RDAP_REGISTRANT = "PLANTED-RDAP-REGISTRANT Example Hosting Inc. \x1b]0;title\x07 the registry wrote this"
PLANTED_RDAP_HANDLE = {"PLANTED-RDAP-HANDLE": ["the registry wrote this", {"deep": "\x1b[31m"}]}
PLANTED_RDAP_BASE = "https://rdap.db.ripe.net/"
PLANTED_RDAP_LOCATION = PLANTED_RDAP_BASE + "PLANTED-RDAP-LOCATION/\x1b[2J/the registry wrote this/ip/203.0.113.0"


def _planted_rdap_doc() -> bytes:
    return json.dumps({"handle": PLANTED_RDAP_HANDLE, "name": PLANTED_RDAP_NAME, "startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", PLANTED_RDAP_REGISTRANT]]]},
    ]}).encode()


def _sha(text: str) -> str:
    return f"{len(text)} characters with SHA-256 {hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def _planted_rdap_in(where: str, value: object) -> None:
    shown = json.dumps(value, ensure_ascii=False)
    found = [word for word in ("PLANTED-RDAP", "the registry wrote", "\\u001b", "\\u0007") if word in shown]
    assert found == [], (where, found, shown[max(0, shown.find(found[0]) - 120) : shown.find(found[0]) + 120])


_REDIRECTED = (303, {"location": PLANTED_RDAP_LOCATION}, b"")


@pytest.mark.parametrize(
    ("owner", "pages", "said"),
    [
        # The registry agrees with the operator: the names reach the reason and the supporting record.
        ("Example Hosting", {RDAP: (200, {}, _planted_rdap_doc())}, "is a public range: RDAP lists a network name of"),
        # The registry names someone else: the refusal named every name it lists.
        ("Someone Else", {RDAP: (200, {}, _planted_rdap_doc())}, "names 'Someone Else', but RDAP lists a network name of"),
        # A redirect to a bundled registry base was taken whole as the lookup's name and the supporting record's.
        ("Example Hosting", {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: (200, {}, _planted_rdap_doc())}, "is a public range: RDAP lists"),
        # ... and in the refusal of what the redirected lookup answered.
        ("Example Hosting", {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: (404, {}, b"")}, "answered HTTP 404"),
        ("Example Hosting", {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: (200, {}, b"<html>")}, "did not return JSON"),
        ("Example Hosting", {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: (302, {"location": PLANTED_RDAP_LOCATION + "/again"}, b"")}, "answered HTTP 302"),
        # A failed fetch's error names the address it asked, as doh.py's own errors do, and that address was the Location.
        ("Example Hosting", {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: doh.DnsError(f"{PLANTED_RDAP_LOCATION} sent more than 1 bytes")}, "failed"),
        ("Example Hosting", {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: doh.DnsTransportError(f"cannot reach {PLANTED_RDAP_LOCATION}: timed out")}, "failed"),
    ],
    ids=["agrees", "someone_else", "redirect_agrees", "redirect_404", "redirect_not_json", "redirect_again", "redirect_error", "redirect_unreachable"],
)
def test_registry_text_in_every_rdap_field_reaches_the_authorization_check_entry_only_as_a_hash(owner: str, pages: dict[str, object], said: str) -> None:
    proof = proofs_for(World(pages=pages), attested(owner), "203.0.113.5")["203.0.113.0/28"]
    (entry,) = [e for e in _kinds("authorization_check") if e["entry"] == "203.0.113.0/28"]
    _planted_rdap_in("the authorization_check entry", entry)
    _planted_rdap_in("the proof", proof)
    assert not authorize.holds(proof) and said in proof["reason"], proof["reason"]


def test_the_registry_names_the_proof_compares_are_kept_as_their_hashes() -> None:
    # The supporting record keeps each field the check read, so a later reader can tell one registry answer from another.
    pages = {RDAP: _REDIRECTED, PLANTED_RDAP_LOCATION: (200, {}, _planted_rdap_doc())}
    proofs_for(World(pages=pages), attested(), "203.0.113.5")
    (entry,) = [e for e in _kinds("authorization_check") if e["entry"] == "203.0.113.0/28"]
    shown = f"{PLANTED_RDAP_BASE} with a path of {_sha(PLANTED_RDAP_LOCATION.removeprefix(PLANTED_RDAP_BASE))}"
    handle = f"JSON that is not text, {_sha(json.dumps(PLANTED_RDAP_HANDLE, ensure_ascii=False, sort_keys=True))}"
    assert entry["supporting"] == {
        "name": shown,
        "rdap": {"url": shown, "handle": handle, "name": _sha(PLANTED_RDAP_NAME), "entities": [_sha(PLANTED_RDAP_REGISTRANT)]},
        "registry_blocks": ["203.0.113.0/24"],
    }
    assert entry["reason"].startswith(f"203.0.113.0/28 is a public range: RDAP lists a network name of {_sha(PLANTED_RDAP_NAME)} and a registrant name of {_sha(PLANTED_RDAP_REGISTRANT)} as its owner, which supports")
    assert [lookup["name"] for lookup in entry["lookups"] if lookup["via"] == "https"] == [RDAP, shown]
    refused = proofs_for(World(pages={RDAP: (200, {}, _planted_rdap_doc())}), attested("Someone Else"), "203.0.113.5")["203.0.113.0/28"]
    assert f"names 'Someone Else', but RDAP lists a network name of {_sha(PLANTED_RDAP_NAME)} and a registrant name of {_sha(PLANTED_RDAP_REGISTRANT)}; if that is a platform" in refused["reason"]


# --- no word of a registry's own in a refusal ------------------------------------------------------
# ipaddress keeps an IPv6 zone id, any text after a %, and prints it back, so a registry's cidr0 block carried words
# into the refusal, the outside field and the supporting record.
PLANTED_ZONE = "2001:db8::%PLANTED-ZONE the registry wrote this\nline two"


@pytest.mark.parametrize("beside", [[], [{"v4prefix": "203.0.113.0", "length": 24}]], ids=["alone", "beside a block that covers the range"])
def test_a_registry_block_with_an_ipv6_zone_id_is_dropped_with_its_words(beside: list[dict[str, object]]) -> None:
    doc = rdap_doc(start=None, cidrs=[{"v6prefix": PLANTED_ZONE, "length": 32}, *beside])
    proof = proofs_for(World(pages={RDAP: (200, {}, doc)}), attested(), "203.0.113.5")["203.0.113.0/28"]
    chain = audit.read_text("eng-1")
    assert chain is not None and "203.0.113.0/28" in chain
    for where, text in {"the proof": json.dumps(proof), "the chain": chain}.items():
        assert "PLANTED-ZONE" not in text and "the registry wrote" not in text and "2001:db8" not in text, (where, text[:600])
    if beside:
        assert proof["supporting"]["registry_blocks"] == ["203.0.113.0/24"]
    else:
        assert "reaches outside the registry block RDAP gives for it (no address range)" in proof["reason"] and "outside" not in proof


def test_an_ipv6_block_with_no_zone_id_is_still_read() -> None:
    doc = {"cidr0_cidrs": [{"v6prefix": "2001:db8::", "length": 32}, {"v6prefix": PLANTED_ZONE, "length": 32}]}
    assert authorize._blocks(doc) == [ipaddress.ip_network("2001:db8::/32")]


# M2: the sanitized tier printed the bare SHA-256 of public text, so a reader who hashed the guess learned the client. A
# real refused call, its report rendered by the command, each tier linted, for three things a registry writes.
RIPE = "https://rdap.db.ripe.net/ip/203.0.113.0"
DIFFERS = letter(targets=("203.0.113.0/28",), attested=[{"range": "203.0.113.0/28", "owner": "Someone Else", "statement": "s"}])
AGREES = letter(targets=("203.0.113.0/28",), attested=[{"range": "203.0.113.0/28", "owner": "Example Hosting", "statement": "s"}])


@needs_opa
@pytest.mark.parametrize(("lab_doc", "pages", "guesses"), [
    (DIFFERS, {RDAP: (200, {}, rdap_doc())}, ["EXAMPLE-NET", "Example Hosting Inc."]),
    (AGREES, {RDAP: (200, {}, rdap_doc())}, ["EXAMPLE-NET", "Example Hosting Inc."]),
    (DIFFERS, {RDAP: (303, {"location": RIPE}, b""), RIPE: (500, {}, b"")}, ["ip/203.0.113.0"]),
], ids=["the registry names another owner", "the registry agrees", "a redirect that failed"])
def test_a_registrys_public_words_are_in_the_sanitized_report_only_under_a_key(lab: tuple[dict[str, object], Path, dict[str, object]], tmp_path: Path,
                                                                               pages: dict[str, object], guesses: list[str]) -> None:
    from knight import dispatch, report

    verified, pub, _sc = lab
    call = {**CALL, "target": ADDR}
    (result,) = dispatch.execute_many([call], verified, pub, workers=1, prover=World(pages=pages).prover(public_key=pub))
    digests = [hashlib.sha256(g.encode("utf-8")).hexdigest() for g in guesses]
    # The call's own reasons and its chain entry name the registry's words by these hashes, so the report has them to print.
    assert result.status == "refused" and all(any(d in r for r in result.reasons) for d in digests), result.reasons
    assert all(d in json.dumps(_kinds("call")) for d in digests)
    path, out = pub.parent / "scope.yaml", tmp_path / "out"
    common = ["--scope", str(path), "--pub", str(pub), "--notes", str(REPORT_NOTES)]
    assert cli.main(["report", "render", "eng-1", *common, "-o", str(out)]) == 0
    (full,), (clean,) = ([p for p in out.iterdir() if f"-{tier}-" in p.name] for tier in ("full", "sanitized"))
    full_text, clean_text = full.read_text(encoding="utf-8"), clean.read_text(encoding="utf-8")
    assert all(d in full_text for d in digests)
    assert [g for g, d in zip(guesses, digests, strict=True) if d in clean_text or g in clean_text] == []
    # The refused call and its reason are still there, with a keyed handle in each hash's place.
    assert "letter mode needs proof from the owner of" in clean_text and ("RDAP lookup" in clean_text or "RDAP lists" in clean_text), clean_text[:200]
    for kept in (full, clean):
        assert report.lint(kept, "eng-1", scope=path, pub=pub, notes=REPORT_NOTES) == [], kept.name


# A number and its digits as text, and texts that differ only in bytes that are not UTF-8, hashed alike.
def test_a_registry_field_that_is_no_text_never_reads_as_the_text_of_its_digits() -> None:
    said = []
    for handle in (123, "123"):
        doc = json.loads(rdap_doc()) | {"handle": handle}
        proof = proofs_for(World(pages={RDAP: (200, {}, json.dumps(doc).encode())}), attested(), "203.0.113.5")["203.0.113.0/28"]
        said.append(proof["supporting"]["rdap"]["handle"])
    assert said == [f"JSON that is not text, {_sha('123')}", _sha("123")]


def test_two_contacts_that_differ_in_a_byte_that_is_not_utf8_have_their_own_hashes() -> None:
    got = [authorize.security_txt(f.Web([], {SEC: (200, PLAIN, b"Contact: a" + byte + b"\n")}), "app.example.test", f.NOW)["contacts"] for byte in (b"\xff", b"\xfe")]
    # Each is the hash of the bytes as the host sent them.
    assert got == [[f"2 characters with SHA-256 {hashlib.sha256(b'a' + byte).hexdigest()}"] for byte in (b"\xff", b"\xfe")]


# The client writes the signature file, and ssh-keygen's words about it were quoted whole. ssh-keygen quotes
# the file's hash algorithm field, line breaks and all, so a file could choose the cause Knight gives. The chosen ones
# are what OpenSSH 10.2 printed for such a file.
@pytest.mark.parametrize(("stderr", "said"), [
    (b"Couldn't verify signature: namespace does not match\r\n", "namespace does not match"),
    (b"Signature verification failed: incorrect signature\r\n", "incorrect signature"),
    (b"Couldn't parse signature: missing header\r\nsig_verify: sshsig_armor: incomplete message\r\n", "missing header"),
    (b"Couldn't verify signature: unsupported RSA signature algorithm PLANTED-TXT\r\n", "unsupported RSA signature algorithm"),
    (b'sshsig_check_hashalg: unsupported hash algorithm "incorrect signature"\r\nsshsig_verify_fd: hash_file: signature algorithm not supported\r\n',
     "unsupported hash algorithm"),
    (b'sshsig_check_hashalg: unsupported hash algorithm "x\nSignature verification failed: incorrect signature"\r\n', "unsupported hash algorithm"),
    (b"PLANTED-TXT the client wrote this\r\nCouldn't verify signature: namespace does not match\r\n", "its exit status is 255, and Knight does not know its words"),
    (b"PLANTED-TXT the client wrote this\r\n", "its exit status is 255, and Knight does not know its words"),
], ids=["known words", "bad signature", "no header", "rsa algorithm", "chosen words", "chosen line", "planted first line", "unknown words"])
def test_ssh_keygens_words_about_the_clients_file_are_read_and_never_quoted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stderr: bytes, said: str) -> None:
    monkeypatch.setattr(authorize, "ssh_keygen_path", lambda: "/usr/bin/ssh-keygen", raising=False)
    monkeypatch.setattr(authorize.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 255, b"", stderr))
    monkeypatch.setattr(authorize, "cosign_keys", lambda keys: (list(keys), []))
    assert authorize.ssh_verify(["ssh-ed25519 AAAA"], tmp_path / "sig", b"summary") == f"ssh-keygen refused the signature: {said}"


# An exception's own text: an escape, a newline and more than 256 characters. Each reason below quoted it whole.
PLANTED_EXC = "PLANTED-EXC \x1b[2J\nthe exception wrote this line " + "x" * 300


def _raised(name: str) -> str:
    """What a reason names of an exception holding PLANTED_EXC: its type, then its text's length and SHA-256."""
    return f"{name}, its text {_sha(PLANTED_EXC)}"


def _planted_exc_in(where: str, value: object) -> None:
    shown = json.dumps(value, ensure_ascii=False)
    found = [word for word in ("PLANTED-EXC", "the exception wrote", "\\u001b", "x" * 257) if word in shown]
    assert found == [], (where, found, shown[:600])


def _raise_planted(*_: object, **__: object) -> NoReturn:
    raise RuntimeError(PLANTED_EXC)


def test_an_exception_from_a_target_names_check_is_named_by_its_type_never_its_text(monkeypatch: pytest.MonkeyPatch) -> None:
    assert len(PLANTED_EXC) > 256 and "\x1b" in PLANTED_EXC and "\n" in PLANTED_EXC
    monkeypatch.setattr(authorize, "name_problem", _raise_planted)
    found = lookup(named("203.0.113.7"))
    _planted_exc_in("the lookup's reason", found.reason)
    assert found.reason == f"cannot look up {NAME!r}: its name check raised {_raised('RuntimeError')}" and found.record is None


def test_an_exception_from_a_target_names_lookup_is_named_by_its_type_never_its_text() -> None:
    world = named("203.0.113.7")
    found = authorize.Prover(fetch=_raise_planted, now=lambda: f.NOW, resolver_urls=[R1, R2], anchors=world.h.anchors(), recheck=5).target_address(NAME)
    _planted_exc_in("the lookup's reason", found.reason)
    _planted_exc_in("the lookup's record", found.record)
    assert found.reason == f"cannot look up {NAME!r}: the lookup raised {_raised('RuntimeError')}"
    assert found.record is not None and found.record["refused"] == found.reason


def test_an_exception_from_an_owners_proof_check_is_named_by_its_type_never_its_text() -> None:
    world = World()
    prover = authorize.Prover(fetch=_raise_planted, now=lambda: f.NOW, resolver_urls=[R1, R2], anchors=world.h.anchors())
    proof = prover.check(letter(), "app.example.test")
    (entry,) = _kinds("authorization_check")
    _planted_exc_in("the proof", proof)
    _planted_exc_in("the authorization_check entry", entry)
    assert proof["reason"] == entry["reason"] == f"the proof check raised {_raised('RuntimeError')}"


def test_an_exception_from_a_co_signature_check_is_named_by_its_type_never_its_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sc = letter()
    (tmp_path / "scope.yaml.cosig").write_text("sig")
    monkeypatch.setattr(authorize, "ssh_verify", _raise_planted)
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): ["ssh-ed25519 AAAA"]})
    proof = proofs_for(world, sc, path=tmp_path / "scope.yaml")["app.example.test"]
    (entry,) = _kinds("authorization_check")
    _planted_exc_in("the authorization_check entry", entry)
    assert proof["verified"] and proof["cosignature"] == {"status": "failed", "reason": f"the co-signature check raised {_raised('RuntimeError')}"}


def test_a_client_key_that_does_not_parse_is_named_by_its_errors_type_never_its_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The key is the zone's, and the parser's error may quote what it read.
    def unparsed(*_: object) -> NoReturn:
        raise ValueError(PLANTED_EXC)

    from cryptography.hazmat.primitives import serialization

    # The module authorize.py reads the parser from.
    monkeypatch.setattr(serialization, "load_ssh_public_key", unparsed)
    assert authorize.cosign_keys(["ssh-ed25519 AAAA"]) == ([], [f"the ssh-ed25519 key does not parse: {_raised('ValueError')}"])
    sc = letter()
    (tmp_path / "scope.yaml.cosig").write_text("sig")
    world = World({rec("app.example.test"): [value(sc)], authorize.key_name(LABEL, "app.example.test"): ["ssh-ed25519 AAAA"]})
    proof = proofs_for(world, sc, path=tmp_path / "scope.yaml")["app.example.test"]
    (entry,) = _kinds("authorization_check")
    _planted_exc_in("the authorization_check entry", entry)
    assert proof["cosignature"]["refused_keys"] == [f"the ssh-ed25519 key does not parse: {_raised('ValueError')}"]


def test_an_exception_reading_knights_own_networks_is_named_by_its_type_never_its_text() -> None:
    found = lookup(named("203.0.113.7"))
    why, stop = screened(found, own=_raise_planted)
    _planted_exc_in("the screen's refusal", why)
    assert why == f"cannot check {NAME!r} against Knight's own networks: reading them raised {_raised('RuntimeError')}" and stop is False
    assert found.failure_class == "infra_transient"


# --- X14.5: one walk over the proof check's three files ------------------------------------------------------------
# The owner's proof check writes its reasons into the audit chain (authorization_check, proof_unknown,
# authorization_revoked, credential_revoke, credential_renew_failed) and from there into the reports, and a target, its
# zone, a resolver or a registry must not choose a byte of them. The walk reads authorize.py, doh.py and credential.py
# from their source, as the reason code walk in tests/test_run.py reads run.py, and starts at every value given to a
# reasons= or reason= keyword or a "reason" key, every value stored to a reason or reasons attribute or put under a
# "reason", "reasons" or "refused" key, every value authorize.screen and authorize.carried_tripwire return (the
# dispatcher records each as the call's reason), every argument of audit.append after the engagement, every exception
# raised and every construction of an exception these files define.
# From there it follows a local name to each value bound to it, a self attribute to each value stored to it, a key of a
# local dict to each value put under it, a call of a function in these files to each value it returns, and a parameter
# to each value a call in these files gives it. Every value it reaches must then be Knight's own: a constant, a number,
# a digest or a date, a value built in these files that the walk reads in turn, or a value on _KNIGHTS_OWN below, each
# with why Knight chose it. A parameter of a function a caller outside these files may call is on _CALLERS_FILL, by
# name, with what those callers give. The text of an exception is refused unless its handler catches only exceptions
# these files define, whose every construction the walk reads, or the handler is on _KNIGHTS_OWN_EXCEPTIONS by its
# function, its name and what it catches. A function nested in another is one an outside caller fills only when the
# function around it hands it on. A % or
# str.format string is refused, since the walk reads f-strings only. The walk reads no order and no type test, so a
# value a branch or an isinstance filter keeps out still counts; each such case is on _KNIGHTS_OWN with its why.
# Run on an older tree it refuses the sites the fixes changed. In doh.py: the text of a TLS, HTTP,
# URL, socket and DNS exception and of any exception the request worker caught, and a name a reply chose (a signer, a
# denial record's owner, an NSEC3 owner, an alias hop). In authorize.py: the TXT strings resolvers gave, the key lines
# they held, the registry's JSON, an alias the name check named, the text of a key parser's exception, and the text of
# any exception the proof check, the co-signature check, the target lookup's two generic handlers and the screen's
# handler caught. In credential.py: the text of any exception the renewer's loop caught, and of one _renew_once caught
# (its check of the scope is _verified_again now), for any other exception or for a transient one (which _transient quotes).
# run.py joins the walk for the screen's refusal alone (_ONLY_SINKS), and before its fix the walk refused
# the text and the unheld type name of any exception raised under the screen. osint.py joins the same way for an RDAP
# lookup's failed redirect. Before its fix that reason had no local the walk could start at, so only the staleness test
# failed there; test_the_proof_check_walk_refuses_the_failed_redirect_reason_as_it_was copies the old line and shows the
# walk refuses the Location the registry sent.

_REASON_WORDS = frozenset({"reason", "reasons"})
# A module constant or a class constant: Knight's own words.
_CONSTANT = re.compile(r"_?[A-Z][A-Z0-9_]*")
# A call that gives a number or a truth value, never text it was handed.
_NUMBERS = frozenset({"len", "int", "float", "bool", "round", "sum", "isinstance", "callable"})
# A method that gives a digest, a date or a count, never text it was handed.
_DIGESTS = frozenset({"hexdigest", "strftime", "isoformat", "total_seconds", "bit_length", "timestamp"})
# dnspython's mnemonic for a record type or a response code, a number it was handed: "TXT", or "TYPE65280" for one it
# does not know, never text a reply wrote.
_MNEMONICS = frozenset({"dns.rdatatype.to_text", "dns.rcode.to_text"})
# A call whose result carries the text of its arguments (or of its receiver, for a method), so the walk reads those.
_CARRIERS = frozenset({"str", "repr", "sorted", "list", "tuple", "set", "frozenset", "dict", "next", "iter", "reversed", "enumerate", "zip", "getattr", "min", "max"})
_CARRYING_METHODS = frozenset({"join", "get", "items", "values", "keys", "strip", "rstrip", "lstrip", "lower", "upper", "casefold", "split", "rsplit",
                               "partition", "rpartition", "removeprefix", "removesuffix", "copy", "pop", "setdefault"})
# A method that puts its arguments into the container it is called on.
_FILLERS = frozenset({"append", "add", "extend", "insert", "update", "setdefault", "appendleft"})
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_Def = ast.FunctionDef | ast.AsyncFunctionDef
# Functions whose result the walk judges where each is called, by what it is given: doh._shown writes a DNS name as
# text, so each call is on _KNIGHTS_OWN by the name it shows, and a name a reply chose goes to _named instead.
_JUDGED_AT_CALL = frozenset({"doh._shown"})
# Functions whose every return value reaches the chain: the screen's refusal, which dispatch.py records as the call's
# reason, and the contact check's result, which cli.py appends whole as the contact_check entry and prints.
_REASON_RETURNS = frozenset({"authorize.screen", "authorize.carried_tripwire", "authorize.security_txt"})


def _last(node: ast.expr | None) -> str | None:
    """The name a Name or an Attribute ends in."""
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None


@dataclasses.dataclass
class _Scope:
    params: set[str]
    assigns: dict[str, list[ast.expr]]   # a local name: each value bound to it
    contents: dict[str, list[ast.expr]]  # a local container: each value put into it
    keys: dict[str, list[ast.expr]]      # a local dict: each key a value was put under
    keyed: dict[tuple[str, object], list[ast.expr]]  # a local dict and a constant key: each value put under that key


_WHOLE = object()  # a value read whole
_ANY = object()    # a value read under a key the walk cannot name: every value of the container, none of its keys


class _ReasonWalk:
    """The walk over `sources`, a file's stem to its text; `outside` is the text of every other module in the package.

    `allowed` holds (stem.qualname, source text) pairs, `exceptions` (stem.qualname, name, the source text of what the
    handler catches) triples and `parameters` the
    names of parameters a caller outside the walk may fill. After walk(), `refused` holds each value the walk reached
    that is neither Knight's own by its shape nor on one of them, as (stem, line, qualname, source text, why), and
    `used`, `used_exceptions` and `used_parameters` what it met of each.
    """

    def __init__(self, sources: Mapping[str, str], allowed: set[tuple[str, str]], exceptions: set[tuple[str, str, str]], parameters: Mapping[str, str] | None = None,
                 outside: str = "", returned: Iterable[str] = (), only: Mapping[str, Iterable[tuple[str, str]]] | None = None) -> None:
        self.trees = {stem: ast.parse(text) for stem, text in sources.items()}
        self.allowed, self.exceptions, self.parameters = allowed, exceptions, parameters or {}
        self.returned = frozenset(returned)
        # A file the walk starts in only at the values named here, as (stem.qualname, source text); `started` holds
        # each it met.
        self.only = {stem: frozenset(named) for stem, named in (only or {}).items()}
        self.started: set[tuple[str, str]] = set()
        self.used_parameters: set[str] = set()
        self.used: set[tuple[str, str]] = set()
        self.used_exceptions: set[tuple[str, str, str]] = set()
        self.refused: set[tuple[str, int, str, str, str]] = set()
        self.appended: set[str] = set()
        self.parent: dict[ast.AST, ast.AST] = {}
        self.stem: dict[ast.AST, str] = {}
        self.qual: dict[ast.AST, str] = {}
        self.scopes: dict[ast.AST, _Scope] = {}
        self.parts: dict[tuple[ast.AST, int], ast.Subscript] = {}
        self.seen: set[tuple[ast.AST, object]] = set()
        self.naming: set[tuple[_Def, str]] = set()
        self.ready = False
        for stem, tree in self.trees.items():
            self._name(tree, stem, [])
            for node in ast.walk(tree):
                self.stem[node] = stem
                for child in ast.iter_child_nodes(node):
                    self.parent[child] = node
        self.classes = {stem: {c.name: c for c in ast.walk(tree) if isinstance(c, ast.ClassDef)} for stem, tree in self.trees.items()}
        # The exceptions these files define, whose every construction the walk reads. A file in `only` is left out:
        # the walk reads none of its raises, so its exceptions are not Knight's own here.
        self.errors = {"Exception", "BaseException"}
        while grown := {name for stem, classes in self.classes.items() if stem not in self.only for name, c in classes.items()
                        if name not in self.errors and any(_last(b) in self.errors for b in c.bases)}:
            self.errors |= grown
        self.errors -= {"Exception", "BaseException"}
        self.stores: dict[str, dict[str, list[ast.expr]]] = {stem: defaultdict(list) for stem in self.trees}
        self.calls: dict[ast.AST, list[ast.Call]] = defaultdict(list)
        methods: dict[str, list[_Def]] = defaultdict(list)
        for stem, classes in self.classes.items():
            if stem in self.only:
                continue
            for c in classes.values():
                for d in c.body:
                    if isinstance(d, _DEFS) and not d.name.startswith("__"):
                        methods[d.name].append(d)
        # A method called on an object the walk cannot type (`validator.addresses(...)`) is the one these files define
        # under that name, when only one class here does.
        self.methods = {name: ds[0] for name, ds in methods.items() if len(ds) == 1}
        handed: set[tuple[str, str]] = set()
        calls = [node for tree in self.trees.values() for node in ast.walk(tree) if isinstance(node, ast.Call)]
        for stem, tree in self.trees.items():
            for node in list(ast.walk(tree)):
                if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) and node.value is not None:
                    for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                        for t, v in self.pairs(target, node.value):
                            if isinstance(t, ast.Attribute):
                                self.stores[stem][t.attr].append(v)
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute) and node.func.attr in _FILLERS and isinstance(node.func.value, ast.Attribute):
                        self.stores[stem][node.func.value.attr] += [*node.args, *(k.value for k in node.keywords)]
                    for fn in [*self.functions(node), *self.built(node.func), *self.method_of(node.func)]:
                        if self.inside(fn, node):
                            self.calls[fn].append(node)
                if isinstance(node, ast.Name | ast.Attribute) and isinstance(node.ctx, ast.Load) and not self.bound_here(node):
                    into = node.value.id if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in self.trees else stem
                    handed.add((into, str(_last(node))))
        # A call through a parameter given a function here (`check(entries)`) is known once every direct call is.
        self.ready = True
        while grew := [(fn, node) for node in calls for fn in self.functions(node) if node not in self.calls[fn] and self.inside(fn, node)]:
            for fn, node in grew:
                self.calls[fn].append(node)
        named = {(s, n) for s, n in re.findall(r"\b(authorize|doh|credential)\.(_\w+)", outside)}
        # A function a caller the walk does not read may give its arguments: a public one, one another module names,
        # one these files hand on as a value rather than call, and a dunder of a class that is any of those. Each of its
        # parameters a reason reaches is on the allow list; the parameters of the rest are followed to every call here.

        def reached(stem: str, name: str) -> bool:
            return not name.startswith("_") or (stem, name) in handed | named

        # A function nested in another is reached from outside only when the function around it hands it on as a value.
        def handed_on(fn: _Def, outer: _Def) -> bool:
            return any(isinstance(n, ast.Name) and n.id == fn.name and isinstance(n.ctx, ast.Load) and not self.bound_here(n) for n in ast.walk(outer))

        self.open = {fn for fn in self.qual if isinstance(fn, _DEFS) and (
            handed_on(fn, outer) if (outer := self.fn_of(fn)) is not None
            else reached(self.stem[fn], fn.name) if not fn.name.startswith("__")
            else not isinstance(up := self.parent.get(fn), ast.ClassDef) or reached(self.stem[fn], up.name))}

    def inside(self, fn: _Def, call: ast.Call) -> bool:
        """Whether `call` counts as a call of `fn` the walk follows parameters through. A call in a file the walk starts
        in only at named values (`only`) into another file stays an outside caller's, as before that file joined, so
        _CALLERS_FILL still names what it gives."""
        return self.stem[call] not in self.only or self.stem[fn] == self.stem[call]

    def built(self, func: ast.expr) -> list[_Def]:
        """The __init__ a call of `func` runs when `func` names a class of these files."""
        stem, name = self.stem[func], _last(func)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in self.trees:
            stem = func.value.id
        elif not isinstance(func, ast.Name):
            return []
        c = self.classes[stem].get(str(name))
        return [d for d in c.body if isinstance(d, _DEFS) and d.name == "__init__"] if c is not None else []

    def bound_here(self, node: ast.expr) -> bool:
        """Whether `node` is called where it stands, or bound to a local name the walk follows to its calls."""
        up = self.parent.get(node)
        if isinstance(up, ast.Call) and up.func is node:
            return True
        # A class an except clause or an annotation names is neither called nor handed on.
        at: ast.AST = node
        while (above := self.parent.get(at)) is not None and not isinstance(above, ast.stmt):
            if isinstance(above, ast.arg) or isinstance(above, ast.ExceptHandler) and above.type is at:
                return True
            at = above
        if isinstance(above, ast.ExceptHandler) and above.type is at or isinstance(above, _DEFS) and above.returns is at:
            return True
        if isinstance(above, ast.AnnAssign) and above.annotation is at:
            return True
        if isinstance(up, ast.Tuple) and isinstance(self.parent.get(up), ast.Assign):
            up = self.parent[up]
        return isinstance(up, ast.Assign) and all(isinstance(t, ast.Name | ast.Tuple) for t in up.targets)

    def _name(self, node: ast.AST, stem: str, path: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (*_DEFS, ast.ClassDef)):
                self.qual[child] = ".".join([stem, *path, child.name])
                self._name(child, stem, [*path, child.name])
            else:
                self._name(child, stem, path)

    def pairs(self, target: ast.expr, value: ast.expr, split: bool = True) -> Iterator[tuple[ast.expr, ast.expr]]:
        """Each target an assignment binds, with the value it binds. A tuple target takes element i of what its value
        gives, unless `split` is false, as for a loop, whose target unpacks each item of the value."""
        if isinstance(target, ast.Tuple | ast.List):
            if isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts):
                for t, v in zip(target.elts, value.elts, strict=True):
                    yield from self.pairs(t, v, split)
            elif split and not any(isinstance(t, ast.Starred) for t in target.elts):
                for i, t in enumerate(target.elts):
                    yield from self.pairs(t, self.part(value, i), split)
            else:
                for t in target.elts:
                    yield from self.pairs(t, value, split)
        elif isinstance(target, ast.Starred):
            yield from self.pairs(target.value, value, split)
        else:
            yield target, value

    def part(self, value: ast.expr, i: int) -> ast.Subscript:
        """Element `i` of what `value` gives, as a node the walk reads as `value[i]`."""
        if (value, i) not in self.parts:
            node = ast.copy_location(ast.Subscript(value=value, slice=ast.Constant(i), ctx=ast.Load()), value)
            self.parent[node] = self.parent[value]
            self.stem[node] = self.stem[node.slice] = self.stem[value]
            self.parts[(value, i)] = node
        return self.parts[(value, i)]

    def fn_of(self, node: ast.AST) -> _Def | None:
        up = self.parent.get(node)
        while up is not None and not isinstance(up, _DEFS):
            up = self.parent.get(up)
        return up

    def where(self, node: ast.AST) -> str:
        fn = self.fn_of(node)
        return self.qual[fn] if fn is not None else self.stem[node]

    def own(self, fn: _Def) -> Iterator[ast.AST]:
        """The nodes of `fn` outside the functions and classes it defines."""
        todo = list(ast.iter_child_nodes(fn))
        while todo:
            node = todo.pop()
            yield node
            if not isinstance(node, (*_DEFS, ast.ClassDef)):
                todo.extend(ast.iter_child_nodes(node))

    def returns(self, fn: _Def) -> list[ast.expr]:
        return [node.value for node in self.own(fn) if isinstance(node, ast.Return) and node.value is not None]

    def scope(self, fn: _Def) -> _Scope:
        if fn in self.scopes:
            return self.scopes[fn]
        a = fn.args
        found = _Scope({x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if x is not None},
                       defaultdict(list), defaultdict(list), defaultdict(list), defaultdict(list))
        self.scopes[fn] = found
        for node in self.own(fn):
            bound: list[tuple[ast.expr, ast.expr, bool]] = []
            if isinstance(node, ast.Assign):
                bound = [(t, node.value, True) for t in node.targets]
            elif isinstance(node, ast.AugAssign | ast.AnnAssign) and node.value is not None:
                bound = [(node.target, node.value, True)]
            elif isinstance(node, ast.For | ast.AsyncFor):
                bound = [(node.target, node.iter, False)]
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                bound = [(node.optional_vars, node.context_expr, True)]
            elif isinstance(node, ast.NamedExpr):
                bound = [(node.target, node.value, True)]
            for target, value, split in bound:
                for t, v in self.pairs(target, value, split):
                    if isinstance(t, ast.Name):
                        found.assigns[t.id].append(v)
        # A container a nested function fills is the same container.
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    for t, v in self.pairs(target, node.value):
                        if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                            found.contents[t.value.id].append(v)
                            found.keys[t.value.id].append(t.slice)
                            if isinstance(t.slice, ast.Constant):
                                found.keyed[(t.value.id, t.slice.value)].append(v)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _FILLERS and isinstance(node.func.value, ast.Name):
                found.contents[node.func.value.id] += [*node.args, *(k.value for k in node.keywords)]
        return found

    def handler_of(self, name: ast.Name) -> ast.ExceptHandler | None:
        up = self.parent.get(name)
        while up is not None and not isinstance(up, _DEFS):
            if isinstance(up, ast.ExceptHandler) and up.name == name.id:
                return up
            up = self.parent.get(up)
        return None

    def knights(self, handler: ast.ExceptHandler) -> bool:
        caught = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type] if handler.type is not None else []
        return bool(caught) and all(_last(t) in self.errors for t in caught)

    def refuse(self, node: ast.AST, why: str) -> None:
        self.refused.add((self.stem[node], getattr(node, "lineno", 0), self.where(node), ast.unparse(node), why))

    def raised(self, handler: ast.ExceptHandler, name: ast.Name) -> None:
        if self.knights(handler):
            return
        # Keyed by what the handler catches too, so allowing one handler of a function allows no other there.
        caught = ast.unparse(handler.type) if handler.type is not None else "anything"
        key = (self.where(name), name.id, caught)
        if key in self.exceptions:
            self.used_exceptions.add(key)
            return
        self.refuse(name, f"the text of an exception these files do not define ({caught})")

    def need(self, node: ast.expr) -> None:
        key = (self.where(node), ast.unparse(node))
        if key not in self.allowed:
            self.refuse(node, "a value the walk cannot show is Knight's own, and not on the allow list")
            return
        self.used.add(key)
        # An allowed value still quotes no exception's text.
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and (handler := self.handler_of(n)) is not None:
                self.raised(handler, n)

    def handed_in(self, fn: _Def, param: str, node: ast.expr) -> None:
        """A parameter of `fn`, which a caller outside the walk may call: allowed only by its name."""
        if param in self.parameters:
            self.used_parameters.add(param)
        else:
            self.refuse(node, f"a parameter of {self.qual[fn]}, which a caller the walk does not read fills, and not on the allow list")

    def local(self, name: ast.Name) -> tuple[_Def, _Scope, bool] | None:
        """The function that binds `name`, its scope and whether it binds it as a parameter; None for a module or
        builtin name."""
        fn = self.fn_of(name)
        while fn is not None:
            found = self.scope(fn)
            if name.id in found.params or name.id in found.assigns or name.id in found.contents:
                return fn, found, name.id in found.params
            fn = self.fn_of(fn)
        return None

    def comprehended(self, name: ast.Name) -> ast.expr | ast.Lambda | None:
        """What a comprehension or a lambda between `name` and its function binds it to: the iterable, or the lambda."""
        node: ast.AST = name
        while (up := self.parent.get(node)) is not None and not isinstance(up, _DEFS):
            if isinstance(up, _COMPREHENSIONS):
                for gen in up.generators:
                    if node is not gen.iter and any(isinstance(t, ast.Name) and t.id == name.id for t in ast.walk(gen.target)):
                        return gen.iter
            if isinstance(up, ast.Lambda) and name.id in {a.arg for a in up.args.args}:
                return up
            node = up
        return None

    def given(self, fn: _Def, param: str) -> list[ast.expr]:
        """Each value a call in these files, or the default, gives the parameter `param` of `fn`."""
        a = fn.args
        positional = [x.arg for x in [*a.posonlyargs, *a.args]]
        out = [d for p, d in zip(reversed(positional), reversed(a.defaults), strict=False) if p == param]
        out += [d for k, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if k.arg == param and d is not None]
        method = isinstance(self.parent.get(fn), ast.ClassDef) and positional[:1] in (["self"], ["cls"])
        for call in self.calls.get(fn, []):
            # A call through the class, `Prover.check(self, ...)`, names `self` itself; any other call is bound.
            through_class = isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id in self.classes[self.stem[fn]]
            names = positional[1:] if method and not through_class else positional
            for i, arg in enumerate(call.args):
                if isinstance(arg, ast.Starred):
                    out.append(arg.value)
                elif names[i:i + 1] == [param] or i >= len(names) and a.vararg is not None and a.vararg.arg == param:
                    out.append(arg)
            out += [k.value for k in call.keywords if k.arg in (param, None)]
        return out

    def walk(self, skipped: Mapping[str, str] | None = None) -> _ReasonWalk:
        """Visit every sink outside the functions `skipped` names."""
        for stem, tree in self.trees.items():
            for node in list(ast.walk(tree)):
                if any(self.where(node) == q or self.where(node).startswith(f"{q}.") for q in skipped or {}):
                    continue
                if stem in self.only:
                    if (isinstance(node, ast.expr) and any((where := self.where(node)) == q for q, _ in self.only[stem])
                            and (key := (where, ast.unparse(node))) in self.only[stem]):
                        self.started.add(key)
                        self.visit(node)
                    continue
                for sink in self.sinks(node):
                    self.visit(sink)
        return self

    def sinks(self, node: ast.AST) -> Iterator[ast.expr]:
        if isinstance(node, ast.Call):
            yield from (k.value for k in node.keywords if k.arg in _REASON_WORDS)
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "append" and isinstance(func.value, ast.Name) and func.value.id == "audit":
                if len(node.args) > 1:
                    kind = node.args[1]
                    self.appended.add(str(kind.value) if isinstance(kind, ast.Constant) else ast.unparse(kind))
                # The first argument names the engagement's chain; the kind and the entry are what it holds.
                yield from node.args[1:]
                yield from (k.value for k in node.keywords)
            if _last(func) in self.errors:
                yield node
        elif isinstance(node, ast.Dict):
            yield from (v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant) and k.value in _REASON_WORDS)
        elif isinstance(node, ast.Raise) and node.exc is not None:
            yield node.exc
        elif isinstance(node, ast.Return) and node.value is not None and self.where(node) in self.returned:
            # What the screen gives the dispatcher, which records it as the call's reason.
            yield node.value
        elif isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) and node.value is not None:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                # A reason stored to an attribute (`found.reason = ...`), and a reason or a lookup's refusal put under
                # its key (`record["refused"] = ...`), which the target lookup record carries into the chain.
                if isinstance(target, ast.Attribute) and target.attr in _REASON_WORDS:
                    yield node.value
                elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and target.slice.value in _REASON_WORDS | {"refused"}:
                    yield node.value

    def visit(self, node: ast.expr) -> None:
        if (node, _WHOLE) in self.seen:
            return
        self.seen.add((node, _WHOLE))
        if isinstance(node, ast.Constant | ast.Compare | ast.UnaryOp | ast.Lambda):
            return
        if self.stem[node] in self.only and (self.where(node), ast.unparse(node)) in self.allowed:
            # In a file the walk starts in only at named values, an allowed value is taken where it stands: the walk
            # reads no order, so following it would read every other path of that file.
            self.need(node)
            return
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    self.visit(part.value)
        elif isinstance(node, ast.Name):
            self.name(node)
        elif isinstance(node, ast.Attribute):
            self.attribute(node)
        elif isinstance(node, ast.Subscript):
            self.keyed(node, node.value, node.slice.value if isinstance(node.slice, ast.Constant) else _ANY)
        elif isinstance(node, ast.Call):
            self.call(node)
        elif isinstance(node, ast.IfExp):
            self.visit(node.body)
            self.visit(node.orelse)
        elif isinstance(node, ast.BoolOp):
            for v in node.values:
                self.visit(v)
        elif isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod) and (isinstance(node.left, ast.JoinedStr) or isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)):
                self.refuse(node, "a % format; the walk reads f-strings only")
            elif isinstance(node.op, ast.Add):
                self.visit(node.left)
                self.visit(node.right)
        elif isinstance(node, ast.List | ast.Tuple | ast.Set):
            for v in node.elts:
                self.visit(v)
        elif isinstance(node, ast.Starred | ast.NamedExpr | ast.Await):
            self.visit(node.value)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                if k is not None:
                    self.visit(k)
                self.visit(v)
        elif isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp):
            self.visit(node.elt)
        elif isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.need(node)

    def name(self, name: ast.Name) -> None:
        bound = self.comprehended(name)
        if isinstance(bound, ast.Lambda):
            self.need(name)
            return
        if bound is not None:
            self.visit(bound)
            return
        if (handler := self.handler_of(name)) is not None:
            self.raised(handler, name)
            return
        if _CONSTANT.fullmatch(name.id):
            return
        found = self.local(name)
        if found is None:
            # A function of these files handed on as a value is code; what it returns is read where it is called.
            if not self.named(name):
                self.need(name)
            return
        fn, scope, param = found
        if param:
            if fn in self.open:
                self.handed_in(fn, name.id, name)
            for v in self.given(fn, name.id):
                self.visit(v)
        for v in [*scope.assigns.get(name.id, []), *scope.contents.get(name.id, []), *scope.keys.get(name.id, [])]:
            self.visit(v)

    def attribute(self, node: ast.Attribute) -> None:
        if _CONSTANT.fullmatch(node.attr):
            return
        if isinstance(node.value, ast.Name):
            handler = self.handler_of(node.value)
            if handler is not None and not self.knights(handler):
                self.raised(handler, node.value)
                return
            # A self attribute, or one of an exception or a parameter typed as a class these files define: each value
            # stored to it in its file.
            stored = self.stores[self.stem[node]].get(node.attr)
            if (node.value.id in ("self", "cls") or handler is not None or self.typed_here(node.value)) and stored:
                for v in stored:
                    self.visit(v)
                return
        self.need(node)

    def typed_here(self, name: ast.Name) -> bool:
        """Whether `name` is a parameter annotated with a class of its own file."""
        fn = self.fn_of(name)
        if fn is None:
            return False
        a = fn.args
        typed = [x.annotation for x in [*a.posonlyargs, *a.args, *a.kwonlyargs] if x.arg == name.id and x.annotation is not None]
        return any(_last(t) in self.classes[self.stem[name]] for t in typed)

    def keyed(self, node: ast.expr, receiver: ast.expr, key: object) -> None:
        """`node`, a value read from `receiver` under a constant `key` (or _ANY): of what these files put into the
        receiver, only what went under that key."""
        if (node, key) in self.seen:
            return
        self.seen.add((node, key))
        if isinstance(receiver, ast.Tuple | ast.List):
            picked = receiver.elts[key:key + 1] if isinstance(key, int) and not any(isinstance(e, ast.Starred) for e in receiver.elts) else receiver.elts
            for v in picked:
                self.visit(v)
        elif isinstance(receiver, ast.Dict):
            for k, v in zip(receiver.keys, receiver.values, strict=True):
                if k is None:
                    self.keyed(v, v, key)
                elif key is _ANY or not isinstance(k, ast.Constant) or k.value == key:
                    self.visit(v)
        elif isinstance(receiver, ast.DictComp):
            self.visit(receiver.value)
        elif isinstance(receiver, ast.IfExp):
            self.keyed(receiver.body, receiver.body, key)
            self.keyed(receiver.orelse, receiver.orelse, key)
        elif isinstance(receiver, ast.BoolOp):
            for v in receiver.values:
                self.keyed(v, v, key)
        elif isinstance(receiver, ast.Call) and (fns := self.functions(receiver)):
            for fn in fns:
                for r in self.returns(fn):
                    self.keyed(r, r, key)
        elif (isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute) and receiver.func.attr == "pop" and not receiver.args
              and isinstance(receiver.func.value, ast.Name) and (found := self.local(receiver.func.value)) is not None and not found[2]):
            # An item taken out of a local container: of each item put into it, the part under `key`.
            for v in found[1].contents.get(receiver.func.value.id, []):
                self.keyed(v, v, key)
        elif isinstance(receiver, ast.Call) and not self.read_whole(receiver.func):
            self.need(node)
        elif isinstance(receiver, ast.Name) and self.comprehended(receiver) is None and self.handler_of(receiver) is None and not _CONSTANT.fullmatch(receiver.id):
            found = self.local(receiver)
            if found is None:
                self.need(node)
                return
            fn, scope, param = found
            if param:
                if fn in self.open:
                    self.handed_in(fn, receiver.id, node)
                for v in self.given(fn, receiver.id):
                    self.keyed(v, v, key)
            put = scope.contents.get(receiver.id, []) if key is _ANY else scope.keyed.get((receiver.id, key), [])
            for v in put:
                self.visit(v)
            for v in scope.assigns.get(receiver.id, []):
                self.keyed(v, v, key)
        else:
            self.visit(receiver)

    @staticmethod
    def read_whole(func: ast.expr) -> bool:
        """Whether call() reads a call of `func` by its shape: a carrier, a number, a digest, a mnemonic or a format."""
        if isinstance(func, ast.Name):
            return func.id in _CARRIERS | _NUMBERS
        return isinstance(func, ast.Attribute) and (func.attr in _CARRYING_METHODS | _DIGESTS | {"format"} or ast.unparse(func) in _MNEMONICS)

    def method_of(self, func: ast.expr) -> list[_Def]:
        """The method a call of `func` on an object the walk cannot type may run, for following what callers give it."""
        if not isinstance(func, ast.Attribute) or func.attr not in self.methods:
            return []
        if isinstance(func.value, ast.Name) and (func.value.id in ("self", "cls") or func.value.id in self.trees or func.value.id in self.classes[self.stem[func]]):
            return []
        return [self.methods[func.attr]]

    def functions(self, call: ast.Call) -> list[_Def]:
        """The functions of these files `call` may run."""
        return self.named(call.func)

    def named(self, func: ast.expr) -> list[_Def]:
        """The functions of these files the expression `func` names where it stands."""
        stem = self.stem[func]
        if isinstance(func, ast.Name):
            fn = self.fn_of(func)
            while fn is not None:
                nested = [d for d in self.own(fn) if isinstance(d, _DEFS) and d.name == func.id]
                if nested:
                    return nested
                fn = self.fn_of(fn)
            found = [d for d in self.trees[stem].body if isinstance(d, _DEFS) and d.name == func.id]
            bound = self.local(func) if not found and self.comprehended(func) is None else None
            if bound is None or (bound[0], func.id) in self.naming:
                return found
            # A local name or a parameter given a function of these files: a method chosen by the proof's kind, or a
            # check a caller here hands in. A parameter is read once every call is known (self.ready).
            given = self.given(bound[0], func.id) if bound[2] and self.ready else []
            self.naming.add((bound[0], func.id))
            try:
                return [d for v in [*bound[1].assigns.get(func.id, []), *given] if isinstance(v, ast.Name | ast.Attribute) for d in self.named(v)]
            finally:
                self.naming.discard((bound[0], func.id))
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id in self.trees:
                return [d for d in self.trees[func.value.id].body if isinstance(d, _DEFS) and d.name == func.attr]
            if func.value.id in ("self", "cls") or func.value.id in self.classes[stem]:
                return [d for c in self.classes[stem].values() for d in c.body if isinstance(d, _DEFS) and d.name == func.attr]
        return []

    def call(self, call: ast.Call) -> None:
        func = call.func
        targets = self.functions(call)
        if any(self.qual[fn] in _JUDGED_AT_CALL for fn in targets):
            self.need(call)
            return
        if targets:
            # A function in these files: the walk reads what it returns, where it returns it.
            for fn in targets:
                for r in self.returns(fn):
                    self.visit(r)
            return
        name = _last(func)
        made = name is not None and (name in self.errors or name.endswith(("Error", "Exception")) or any(name in c for c in self.classes.values()))
        if made or isinstance(func, ast.Name) and func.id in _CARRIERS:
            # An exception or an object these files define is built from its arguments, and a carrier carries them;
            # the `key` a sort or a max is given orders them.
            for v in [*call.args, *(k.value for k in call.keywords if k.arg != "key")]:
                self.visit(v)
        elif isinstance(func, ast.Name) and func.id in _NUMBERS or isinstance(func, ast.Attribute) and (func.attr in _DIGESTS or ast.unparse(func) in _MNEMONICS):
            return
        elif isinstance(func, ast.Attribute) and func.attr == "format":
            self.refuse(call, "a str.format call; the walk reads f-strings only")
        elif isinstance(func, ast.Attribute) and func.attr in _CARRYING_METHODS:
            if func.attr in ("get", "pop", "setdefault") and call.args and isinstance(call.args[0], ast.Constant):
                self.keyed(call, func.value, call.args[0].value)
                for v in call.args[1:]:
                    self.visit(v)
            else:
                self.visit(func.value)
                for v in [*call.args, *(k.value for k in call.keywords)]:
                    self.visit(v)
        else:
            self.need(call)


# Values these files interpolate into a reason that Knight itself chose, each with why. A key is (stem.qualname, the
# value's source text), so the same text in another function is read again.
_KNIGHTS_OWN: dict[str, set[tuple[str, str]]] = {
    "a number: a status, an exit code, a version, a size, an iteration count or a count of key tags": {
        ("authorize.Prover._owner_file", "get()[0]"),
        ("authorize.rdap_owner", "fetch(url, None, {'accept': 'application/rdap+json'})[0]"),
        ("authorize.security_txt", "fetch(url, None, {'accept': 'text/plain'})[0]"),
        ("doh.ask", "fetch(resolver, query.to_wire(), {'content-type': 'application/dns-message', 'accept': 'application/dns-message'})[0]"),
        ("authorize.Prover._attestation", "net.version"),
        ("authorize.cosign_keys", "key.key_size"),
        ("authorize.ssh_verify", "proc.returncode"),
        ("authorize._local", "proc.returncode"),
        ("doh._Chain.__init__", "rd.algorithm"),
        ("doh._Chain.__init__", "rd.iterations"),
        ("doh.Validator._check", "Counter(((k.algorithm, dns.dnssec.key_id(k)) for k in tried))"),
        ("doh._digested", "Counter((tag for _, tag in tagged if tag in named))"),
        ("authorize.screen", "found.family"),
    },
    "Knight's own sentence, whole, with no value in it": {
        ("credential.RunCredential.write_owed", "audit.LockTimeout(\"another thread is still writing the run credential's revocation\")"),
    },
    # ipaddress keeps one text whole: an IPv6 zone id, whatever follows a %, which a registry's cidr0 block could carry
    # into the chain. _blocks drops a block that holds one.
    "a network ipaddress parsed from a registry's cidr0 entry, which _blocks keeps only when it holds no zone id": {
        ("authorize._blocks", "ipaddress.ip_network(f\"{prefix}/{int(cidr['length'])}\")"),
    },
    "an address or a network ipaddress parsed, which prints in its own canonical form but for an IPv6 zone id: these come from the operator's scope, this machine or a DNS answer's own bytes, never from a text a target or a registry wrote": {
        ("authorize.Prover.address_proof", "ipaddress.ip_address(_canonical(address))"),
        ("authorize.Prover._attestation", "net.network_address"),
        ("authorize.reverse_names", "net.network_address.reverse_pointer"),
        ("authorize.reverse_names", "net.supernet(new_prefix=parent).network_address.reverse_pointer"),
        ("authorize._blocks", "ipaddress.summarize_address_range(start, end)"),
        ("doh.https_at", "ipaddress.ip_address(address)"),
        # The screen's answers. doh.Validator._addresses gives every address as ipaddress writes it,
        # agree keeps those, addresses.py builds a carried IPv4 address and a special-use row with ipaddress, and an
        # own network is one ipaddress parsed from this machine or Docker.
        ("authorize._pick", "six.pick"),
        ("authorize.screen", "families[call].seen"),
        ("authorize.screen", "families[other].seen"),
        ("authorize.screen", "families[6].seen"),
        ("authorize.screen", "families[call].agreed"),
        ("authorize.screen", "families[other].agreed"),
        ("authorize.screen", "addresses.embedded_ipv4(aaaa).exact"),
        ("authorize.screen", "addresses.special_row(ip)"),
        ("authorize._tripwire", "carried.exact"),
        ("authorize._tripwire", "carried.possible"),
        ("authorize._where", "net.network"),
    },
    # Every name these sites give _shown is one Knight asked about, one above it built from its labels
    # (a zone of the walk, a closest encloser, the wildcard over one, the cut a denial rests on) or a record set found
    # under such a name. On an alias hop the name asked about is the zone's, and _shown names it by its hash, since
    # only the name the caller passed is Knight's (_asking). A signer, a denial record's owner and an alias target
    # go to _named or _signers, which give a length and a SHA-256.
    "a name Knight asked about or one above it, in Knight's spelling; in a lookup, an alias hop's name by its hash": {
        ("doh.ask", "_shown(name)"),
        ("doh.Validator._check", "_shown(rrset.name)"),
        ("doh.Validator._check", "_shown(signer)"),
        ("doh.Validator._step", "_shown(child)"),
        ("doh.Validator._denials", "_shown(name)"),
        ("doh.Validator._denials", "_shown(zone)"),
        ("doh.Validator._no_ds", "_shown(child)"),
        ("doh.Validator._no_ds", "_shown(zone)"),
        ("doh.Validator._addresses", "_shown(current)"),
        ("doh.Validator._addresses", "_shown(name)"),
        ("doh.Validator._hold", "_shown(name)"),
        ("doh.Validator._negative", "_shown(name)"),
        ("doh.Validator._negative", "_shown(zone)"),
        ("doh.Validator._negative", "_shown(closer)"),
        ("doh.Validator._negative", "_shown(WILD.concatenate(encloser))"),
        ("doh._no_alias", "_shown(name)"),
        ("doh._beside", "_shown(name)"),
        ("doh._not_wild", "_shown(name)"),
        ("doh._digested", "_shown(zone)"),
        ("doh._cut", "_shown(name)"),
        ("doh._not_a_delegation", "_shown(name)"),
        ("doh._not_below_a_cut", "_shown(name)"),
        ("doh._not_below_a_cut", "_shown(above)"),
        ("doh._Chain.__init__", "_shown(zone)"),
    },
    "Knight's own words: a validation result, a never-connect kind, a failure class, a type name held to EXCEPTION_NAME": {
        ("authorize.Prover._agreeing_txt.shown", "a.dnssec"),
        ("authorize.Prover._dns", "answer.dnssec"),
        ("authorize.Prover._reverse_zone", "answer.dnssec"),
        ("authorize.Prover._cosign", "answer.dnssec"),
        ("authorize.Prover.address_proof", "mac_ranges.never_kind(ip)"),
        ("authorize.screen", "mac_ranges.never_kind(address)"),
        ("authorize.screen", "mac_ranges.never_kind(v4)"),
        ("credential._transient", "failure.of_error(exc, failure.INFRA_TRANSIENT)"),
        ("doh._failure", "type(exc).__name__"),
    },
    "the operating system's own names for its error numbers, such as ENOSPC": {
        ("doh._numbers", "errno.errorcode"),
    },
    "Knight's own values: the name of the system it runs on, and its run token, of which the chain names 8 characters": {
        ("authorize.host_networks", "platform.system()"),
        ("authorize.host_ipv6_route", "platform.system()"),
        ("credential.RunCredential._issue", "secrets.token_urlsafe(24)"),
    },
    "plan.py's canonical form of the entry _canonical is given, a scope entry as _CALLERS_FILL says": {
        ("authorize._canonical", "plan._gate_canonical(entry)"),
    },
    "a scope hash the RECORD pattern holds to 64 hex digits, or a key type held to COSIGN_KEY_TYPES before it is named": {
        ("authorize.match_record", "parsed[0].group(1)[:12]"),
        ("authorize.cosign_keys", "m.group(1)"),
    },
    "Knight's pinned files and its own config, whose digests trust.py and pinned() check": {
        ("authorize._config", "tomllib.loads(path.read_text(encoding='utf-8'))"),
        ("authorize.shipped_resolvers", "trust.resolver_urls(data_dir())"),
        ("authorize._rdap_base", "json.loads(pinned(f'rdap-ipv{ip.version}.json'))"),
        ("authorize._registries", "json.loads(pinned(f'rdap-ipv{version}.json'))['services']"),
        ("doh.load_anchors", "dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, text)"),
    },
    "this machine and the run itself: its commands, its Docker daemons, its chain's callback state and its stop words": {
        ("authorize._local", "proc.stderr"),
        # The ids and the errors of the kill a proof's stop makes, which its entry and the screen name.
        ("authorize.Prover._stop_now.kill", "audit.stop_containers(engagement)"),
        ("authorize.Prover._read_authority", "callback.standing(entries, scope, self.public_key if now is None else now)"),
        ("authorize.Prover._read_authority", "callback.standing(entries, scope, pair)"),
        ("authorize.Prover.target_address.check", "stopped()"),
    },
    # The dataclasses the lookup and the screen pass along are built from keywords the walk does not
    # follow, so each field a reason quotes is here, with what fills it.
    "a field of a target's lookup: its name, lowered from the call's target; a family's status and why, which agree, _mark and UNTESTED_V6 write": {
        ("authorize.screen", "found.name"),
        ("authorize._pick", "six.status"),
        ("authorize._pick", "six.why"),
        ("authorize._pick", "four.why"),
    },
    "a Docker network of Knight's own, which own_networks names by guard.EGRESS_NETWORK or lab.NETWORK": {
        ("authorize._where", "net.name"),
    },
    "Knight's own refusal words for a closed engagement, with its id and a chain entry's number": {
        ("credential.RunCredential.__init__", "audit.not_closed(engagement)"),
    },
    "a reason the walk reads where it is stored: every value stored to a reason attribute is itself a sink": {
        ("authorize.Prover.target_address", "found.reason"),
        # A069: the same lookup's reason, quoted when a host's own file is not fetched.
        ("authorize.Prover.screened_address", "found.reason"),
    },
    "an alias reaches a reason only through _tripwire, which names it in the gate's spelling of the scope entry it equals": {
        ("authorize._aliases", "got.chain"),
    },
    "the walk cannot see a filter: only a str answer, a Failed holding a DnsError's own words, reaches the reason": {
        ("authorize.Prover.target_address.read", "validator.addresses(qname, rdtype, hop)"),
    },
    "the walk reads no order: shown takes url only before the loop, the bootstrap's own address, and after a redirect _redirect_shown": {
        ("authorize.rdap_owner", "fetch(url, None, {'accept': 'application/rdap+json'})[1]"),
    },
    # run.py's screen path, where execute's call dict is rebound many times on paths that never reach it.
    "the call's target, which the gate held to the scope before the lookup whose answers the screen reads": {
        ("run._execute", "call['target']"),
    },
}

# Parameters of a function called from outside these files, by name, each with what those callers fill it with.
_CALLERS_FILL: dict[str, str] = {
    "scope": "the scope scope.verify checked against the owner's signature",
    "entry": "an entry of that scope, or the key Knight builds from one (ADDRESS_KEY, SERVED_SEPARATOR)",
    "target": "a call's target from the plan, which the gate holds to the scope",
    "address": "an address from the scope or the plan, or one Knight's own lookup gave and ipaddress parsed",
    "domain": "a name of the scope, or a parent of one from the bundled suffix list",
    "subject": "the subject of a program's lookup, whose proof is asked only once it has its kind's shape and the signed scope lists it under that kind (osint.recordable)",
    "token": "the scope's own token",
    "expect": "the scope's SHA-256 (summary_sha256)",
    "name": "a host name of the scope or the plan, held to HOST_NAME where https_at dials it",
    "path": "a path Knight chose: its config file, its data directory, a request path held to REQUEST_PATH",
    "url": "a resolver address from Knight's config or its pinned resolvers.toml, or an RDAP or well_known address it built",
    "resolver": "a resolver address from Knight's config or its pinned resolvers.toml",
    "resolver_urls": "the resolver addresses a test or Knight's config gives the prover",
    "anchors": "the root trust anchors a test or Knight's pinned file gives the prover",
    "limit": "a byte cap Knight sets",
    "port": "the port Knight dials, 443, or a test's local server",
    "run_ids": "the run's own ids, which Knight made",
    "reason": "what revoke is given: the prover's _lost words, credential.py's own, or dispatch.py's PAUSED words",
    "cause": "the prover's PROOF_STALE, the only cause any caller gives",
    "family": "the call's address family, which run.call_family holds to the number 4 or 6",
    "outside": "nothing from a caller outside these files; in them the registry's blocks in Knight's canonical form, which the walk reads",
    # gate.py matches a call's own fields through _tripwire when the policy gave no answer, and reads only whether it hit.
    "seen": "an address of the call, as the gate spells it",
    "sixes": "an IPv6 address of the call, as the gate spells it",
    "aliases": "a target or a subject name of the call",
}

# Functions the walk leaves out, each with why: they are no part of the proof check.
# The contact check, authorize.security_txt, was left out until its reason named the served content type by its hash;
# it is walked like the rest now.
_NOT_THE_PROOF_CHECK: dict[str, str] = {}

# Exceptions whose text a reason may quote, each with why: the error is Knight's own, about its own files or machine. A
# key is (stem.qualname, the name the handler binds, the source text of what it catches), so another handler in the
# same function is read again.
_KNIGHTS_OWN_EXCEPTIONS: dict[str, set[tuple[str, str, str]]] = {
    "a file Knight ships and pins, which trust.py or pinned() checks before it is read": {
        ("authorize.pinned", "exc", "trust.TrustError"),
        ("authorize.suffixes", "exc", "UnicodeDecodeError"),
        ("authorize.shipped_resolvers", "exc", "trust.TrustError"),
        ("doh.load_anchors", "exc", "(OSError, UnicodeDecodeError, ET.ParseError, defusedxml.DefusedXmlException)"),
        ("doh.load_anchors", "exc", "(KeyError, ValueError, TypeError, dns.exception.DNSException)"),
    },
    "the operator's own config file, which Knight reads and names by its path": {
        ("authorize._config", "exc", "(OSError, UnicodeDecodeError, tomllib.TOMLDecodeError)"),
    },
    "Knight's own words about the operator's scope file, its signatures and the audit chain, which scope.py and audit.py raise": {
        # The scope's check stands outside _renew_once, since each call asks it too.
        ("credential.RunCredential._verified_again", "exc", "(scope_file.ScopeError, audit.AuditError)"),
        ("credential.RunCredential._verified_again", "exc", "audit.LockTimeout"),
        ("credential.RunCredential._renew_once", "exc", "audit.LockTimeout"),
    },
    "Knight's own audit chain, on this machine": {
        ("authorize.Prover._read_authority", "exc", "(audit.AuditError, OSError, UnicodeDecodeError, ValueError)"),
        # The entry of a check, kept until every owner was asked and raised then. An AuditError's words go on into the
        # revocation; an OSError is named there by its type and hash (credential._transient), never by its text.
        ("authorize.Prover.recheck", "exc", "(audit.AuditError, OSError)"),
        ("credential.RunCredential._renew_once", "exc", "audit.AuditError"),
    },
    "one of this machine's interface commands, which _local runs from HOST_PATH": {
        ("authorize._local", "exc", "(OSError, subprocess.TimeoutExpired)"),
    },
    "Knight's own error about this machine or its Docker daemons, which the screen's other handler names by type and hash": {
        ("authorize.screen", "exc", "(AuthorizationError, daemons.DaemonError)"),
    },
}


# run.py joins the walk for one path, the screen's refusal, which execute hands refuse as the call's reason
# and the chain's call entry records. The walk starts in run.py only at the values named here, each by (stem.qualname,
# source text); run.py's other reasons are no part of the proof check. From each it follows run.py's code and the three
# files' as it does from any sink.
_ONLY_SINKS: dict[str, frozenset[tuple[str, str]]] = {
    "run": frozenset({("run._execute", "[refused_answer]")}),
    # Row X14.6: osint.py joins the same way for one reason, an RDAP lookup's redirect to a Location no bundled base
    # names, which the lookup's result carries to the terminal.
    "osint": frozenset({("osint._execute", "[moved]")}),
}


def _proof_check_walk(changed: Mapping[str, tuple[str, str]] | None = None) -> _ReasonWalk:
    """The walk over the files as they are, or with one line of a file changed: `changed` maps a stem to the source
    text to replace and what replaces it, so a test can show the walk refuses a site put back as it was."""
    from knight import osint

    files = {stem: Path(str(module.__file__)) for stem, module in (("authorize", authorize), ("doh", doh), ("credential", credential), ("run", run), ("osint", osint))}
    sources = {stem: path.read_text(encoding="utf-8") for stem, path in files.items()}
    for stem, (old, new) in (changed or {}).items():
        assert sources[stem].count(old) == 1, f"{stem}.py no longer holds {old!r} once"
        sources[stem] = sources[stem].replace(old, new)
    # run.py stays among the callers the three files' public names are read from, since its calls into them stay an
    # outside caller's (_ReasonWalk.inside).
    whole = [path for stem, path in files.items() if stem not in _ONLY_SINKS]
    outside = "\n".join(p.read_text(encoding="utf-8") for p in sorted(files["authorize"].parent.rglob("*.py")) if p not in whole)
    return _ReasonWalk(sources, set().union(*_KNIGHTS_OWN.values()), set().union(*_KNIGHTS_OWN_EXCEPTIONS.values()), _CALLERS_FILL, outside, _REASON_RETURNS,
                       _ONLY_SINKS).walk(_NOT_THE_PROOF_CHECK)


def test_no_reason_on_the_proof_check_path_interpolates_a_value_knight_did_not_choose() -> None:
    walk = _proof_check_walk()
    refused = "\n".join(f"{stem}.py:{line} {where}: {{{text}}}: {why}" for stem, line, where, text, why in sorted(walk.refused))
    assert not walk.refused, f"a reason on the proof check path interpolates a value Knight did not choose:\n{refused}"


def test_every_name_the_proof_check_walk_allows_is_still_one_it_meets() -> None:
    # An entry the walk no longer meets is a site that changed: it comes off, so the list never allows more than it says.
    walk = _proof_check_walk()
    assert set().union(*_KNIGHTS_OWN.values()) - walk.used == set()
    assert set().union(*_KNIGHTS_OWN_EXCEPTIONS.values()) - walk.used_exceptions == set()
    assert set(_CALLERS_FILL) - walk.used_parameters == set()
    assert set().union(*_ONLY_SINKS.values()) - walk.started == set()
    # The walk reaches the chain entries the proof check and the run credential write.
    assert {"authorization_check", "PROOF_UNKNOWN", "authorization_revoked", "credential_revoke", "credential_renew_failed"} <= walk.appended


# cli.py appends what security_txt returns whole as the contact_check entry and prints
# it, so the walk reads every value of its returns. With a contact or the Expires value put back as the host wrote it,
# the walk refuses the file's lines it was read from.
@pytest.mark.parametrize(("old", "new"), [
    ('"contacts": _contacts_shown(contacts)', '"contacts": contacts'),
    ('"expires": hashed(expires) if expires else None', '"expires": expires'),
], ids=["contacts", "expires"])
def test_the_proof_check_walk_refuses_a_contact_check_that_returns_what_the_host_wrote(old: str, new: str) -> None:
    # First as it stands: the contact check returns nothing the host wrote.
    assert [text for _, _, where, text, _ in _proof_check_walk().refused if where == "authorize.security_txt"] == []
    walk = _proof_check_walk({"authorize": (old, new)})
    assert {(where, text) for _, _, where, text, _ in walk.refused} == {("authorize.security_txt", "body.decode('utf-8', 'surrogateescape').splitlines()")}


_WALK_PROBE = '''
import hashlib

LIMIT = 3


class ProbeError(Exception):
    pass


def _txt(answer):
    return answer.strings


def hashed(text):
    return f"{len(text)} characters with SHA-256 {hashlib.sha256(text.encode()).hexdigest()}"


def fetch_failed(url):
    try:
        open(url)
    except OSError as exc:
        raise ProbeError(f"the fetch failed: {exc}") from exc


def told(answer):
    raise ProbeError(f"the zone says {_txt(answer)}")


def formatted(text):
    return {"reason": "owned by %s" % text}


def braced(text):
    return {"reason": "owned by {}".format(text)}


def registry(url):
    rdap = fetch_json(url)
    return {"reason": f"owned by {rdap.get('name')}"}


def registry_hashed(url):
    rdap = fetch_json(url)
    return {"reason": f"owned by {hashed(rdap.get('name'))}"}


def own(items):
    try:
        check(items)
    except ProbeError as exc:
        return {"reason": f"refused: {exc}; {len(items)} items, {LIMIT} at most"}
    return {"reason": "held"}


def stored(found):
    try:
        open(found.path)
    except OSError as exc:
        found.reason = f"the lookup failed: {exc}"


def kept(record, path):
    try:
        open(path)
    except OSError as exc:
        record["refused"] = f"the lookup failed: {exc}"


def screen(path):
    try:
        open(path)
    except OSError as exc:
        return f"the screen failed: {exc}", False
    return None, False


def twice(path):
    try:
        open(path)
    except OSError as exc:
        return {"reason": f"the disk said {exc}"}
    except Exception as exc:
        return {"reason": f"something said {exc}"}
'''


def test_the_proof_check_walk_refuses_a_reply_an_exception_and_a_format_and_passes_knights_own_words() -> None:
    walk = _ReasonWalk({"probe": _WALK_PROBE}, set(), set(), returned={"probe.screen"}).walk()
    assert {(where, text) for _, _, where, text, _ in walk.refused} == {
        ("probe.fetch_failed", "exc"),                       # an OSError's text
        ("probe._txt", "answer.strings"),                    # a reply's TXT strings, through a helper
        ("probe.formatted", "'owned by %s' % text"),         # a % format
        ("probe.braced", "'owned by {}'.format(text)"),      # a str.format call
        ("probe.registry", "fetch_json(url)"),               # a registry field read from what a fetch gave
        # A reason stored to an attribute, a lookup's refusal and what the screen returns were no sink.
        ("probe.stored", "exc"),
        ("probe.kept", "exc"),
        ("probe.screen", "exc"),
        ("probe.twice", "exc"),
    }
    # The hashed field, a count, a constant and an exception the file defines are Knight's own; once on the allow
    # lists, the rest pass too, and each is met.
    allowed = {("probe._txt", "answer.strings"), ("probe.registry", "fetch_json(url)")}
    caught = {("probe.fetch_failed", "exc", "OSError"), ("probe.stored", "exc", "OSError"), ("probe.kept", "exc", "OSError"),
              ("probe.screen", "exc", "OSError"), ("probe.twice", "exc", "OSError")}
    again = _ReasonWalk({"probe": _WALK_PROBE}, allowed, caught, returned={"probe.screen"}).walk()
    # Allowing the OSError handler of twice allowed its Exception handler too, as one allowance for
    # _renew_once's audit handler allowed its handlers for a transient error and for any other exception.
    assert {(where, text, why) for _, _, where, text, why in again.refused} == {
        ("probe.formatted", "'owned by %s' % text", "a % format; the walk reads f-strings only"),
        ("probe.braced", "'owned by {}'.format(text)", "a str.format call; the walk reads f-strings only"),
        ("probe.twice", "exc", "the text of an exception these files do not define (Exception)"),
    }
    assert again.used == allowed and again.used_exceptions == caught
    # A file the walk starts in only at named values, as run.py joins it, is read from those values alone.
    started = {("probe.stored", "f'the lookup failed: {exc}'")}
    only = _ReasonWalk({"probe": _WALK_PROBE}, set(), set(), returned={"probe.screen"}, only={"probe": started}).walk()
    assert {(where, text) for _, _, where, text, _ in only.refused} == {("probe.stored", "exc")} and only.started == started


_WALK_PROBE_RAISER = '''
class RaiserError(Exception):
    pass


def lookup(answer):
    raise RaiserError(f"the registry said {answer}")
'''

_WALK_PROBE_CATCHER = '''
import raiser


def caught(answer):
    try:
        raiser.lookup(answer)
    except raiser.RaiserError as exc:
        return {"reason": f"the lookup failed: {exc}"}
    return {"reason": "held"}
'''


def test_the_proof_check_walk_trusts_no_exception_a_file_it_starts_in_only_at_named_values_defines() -> None:
    # run.py and osint.py join the walk only at named values, so no raise of their own
    # exceptions is read, and a handler in the walked files that quotes one is refused.
    sources = {"raiser": _WALK_PROBE_RAISER, "catcher": _WALK_PROBE_CATCHER}
    only = _ReasonWalk(sources, set(), set(), only={"raiser": frozenset()}).walk()
    assert {(where, text, why) for _, _, where, text, why in only.refused} == {
        ("catcher.caught", "exc", "the text of an exception these files do not define (raiser.RaiserError)"),
    }
    # Walked whole, the file's raise is read: it quotes what the registry said, which the caller handed it.
    whole = _ReasonWalk(sources, set(), set()).walk()
    assert {(where, text) for _, _, where, text, _ in whole.refused} == {("raiser.lookup", "answer"), ("catcher.caught", "answer")}


# The failed redirect's reason as osint._execute built it before row X14.6, copied whole.
_OLD_REDIRECT_REASON = '''
def _execute(call, first, result):
    result.status, result.reasons, result.failure_class = "failed", [f"the registry redirected to {parse.clean(first['location'] or 'nowhere')}, which no bundled bootstrap file names"], failure.TOOL
'''


def test_the_proof_check_walk_refuses_the_failed_redirect_reason_as_it_was() -> None:
    # osint.py's sink is a local the fix made, so the walk over the files never met the
    # old line. Started at that line's list, as _ONLY_SINKS starts at the local, it refuses the Location and nothing else.
    reasons = next(n for n in ast.walk(ast.parse(_OLD_REDIRECT_REASON)) if isinstance(n, ast.List))
    started = {("osint._execute", ast.unparse(reasons))}
    walk = _ReasonWalk({"osint": _OLD_REDIRECT_REASON}, set(), set(), only={"osint": started}).walk()
    assert walk.started == started
    assert {(where, text, why) for _, _, where, text, why in walk.refused} == {
        ("osint._execute", "parse.clean(first['location'] or 'nowhere')", "a value the walk cannot show is Knight's own, and not on the allow list"),
    }
