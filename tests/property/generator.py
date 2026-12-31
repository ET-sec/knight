"""Seeded cases for the gate property suite: target-lane calls against self_owned and internal scopes.

Every case starts from a call the gate allows and takes up to three changes,
each from a list of ways a call or a scope goes wrong or nearly wrong: the
halt, the window, the engagement, the target and the address it resolves to,
exclusions and decoys (by name, by range and through `resolved`), the tool,
lane and profile, the approval and the autonomy block. The same seed always
gives the same cases, so a failure names a case that can be run again.

Addresses: self_owned cases use private ranges, which the self_owned address
rule requires; the few public answers that must be refused use 9.9.9.9 and
2606:2800:220:1::1.

Two more groups follow the target-lane cases, each from its own seed so the
first group never changes: OSINT lookups (a subject, a source, its destination
and the port the guard opens), and answers in a private or special-use block
for a name off the lab in internal and letter mode, and in self_owned mode,
which that rule must not screen. A short fixed list of lookups, each aimed at
one OSINT check, comes next, and a last seeded group of letter and internal
mode calls closes the set: owner's proofs of every strength, the
administrator's ranges, targets and answers on the never-connect list
(decision 0030), the lane/class pairs a letter scope allows and whether a
phone callback confirmed the letter's signer. Before that group comes one of
capture calls alone, which vary the sensor, the keep word, the owner's consent,
the daemon and the approval. Run as a
script with --record, this module writes
data/osint-disagreements-6404559.json: the cases of each class R1 to R7 the
gate at 6404559 answered with allow and a reason side by side, the verdict
that gate gave, read again from the copy of it under data/, and the verdict
the gate in this tree gives.
"""

from __future__ import annotations

import calendar
import copy
import hashlib
import ipaddress
import json
import random
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from knight import daemons, gate, opa

SEED = 20261026
CASES = 5000
NOW = "2027-03-01T12:00:00Z"
ARGS = "ab" * 32
EXEC = "ef" * 32


def ns(stamp: str) -> int:
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")) * 1_000_000_000


NOW_NS = ns(NOW)

# A lab segment the operator owns, in each family.
LAB_V4 = "10.20.30."
LAB_V6 = "fd00:20:30::"

IN_SCOPE_TARGETS = [
    "juice-shop.lab.test", "JUICE-SHOP.LAB.TEST.", "api.lab.test", "secret.lab.test", "honey.lab.test",
    "localhost", "127.0.0.1", "::1",
    "10.20.30.7", "10.20.30.66", "10.20.30.99", "10.20.30.13", "10.20.30.14", "10.20.30.130", "10.20.30.201",
    "fd00:20:30::7", "FD00:20:30::66", "fd00:20:30::14", "fd00:20:30::99", "fd00:20:30:0:0:0:0:7",
    "::ffff:10.20.30.7", "::ffff:10.20.30.66", "::ffff:a14:1e0e",
]
OTHER_TARGETS = [
    "other.lab.test", "10.20.31.5", "192.168.9.9", "fd00:20:31::5", "172.16.0.1",
    "10.20.30.0/28", "juice-shop.lab.test/x", "juice_shop.lab.test", "", "10.20.30.256", "10.020.30.7",
    "jüice-shop.lab.test", "juice-shop.lab.test:80", "10.20.30.7.", "64:ff9b::a14:1e07", "::10.20.30.7",
    "2002:a14:1e07::1", "fd00:20:30::7%eth0", "10.20.30.7\n", " 10.20.30.7", "fd00:20:30:::7",
]
ADDRESSES = [
    "10.20.30.7", "10.20.30.66", "10.20.30.99", "10.20.30.13", "10.20.30.14", "10.20.30.130", "10.20.30.201",
    "fd00:20:30::7", "fd00:20:30::66", "fd00:20:30::99", "fd00:20:30::14", "::ffff:10.20.30.66", "::FFFF:10.20.30.7",
    "127.0.0.1", "::1", "9.9.9.9", "2606:2800:220:1::1", "64:ff9b::a14:1e07", "::10.20.30.7", "not-an-address",
    "10.20.30.7.", "10.20.30.0/24", 7, None,
]
EXCLUDED = [
    "api.lab.test", "API.LAB.TEST.", "10.20.30.66", "fd00:20:30::66", "secret.lab.test", "10.20.30.128/28",
    "10.20.30.200/30.", "::ffff:10.20.30.200/126", "fd00:20:30::40/122", "::ffff:a14:1e42",
]
DECOYS = ["honey.lab.test", "10.20.30.14", "fd00:20:30::14", "HONEY.lab.test.", "::ffff:10.20.30.14/128", "10.20.30.12/31"]
RESOLVED = {
    "secret.lab.test": ["10.20.30.99", "fd00:20:30::99"],
    "honey.lab.test": ["10.20.30.13", "::ffff:10.20.30.12/127"],
    "Juice-Shop.lab.test.": ["10.20.30.7"],
}
# Targets and addresses each exclusion or decoy entry names, by spelling, by range or through RESOLVED.
HITS = {
    "api.lab.test": ["api.lab.test", "API.lab.test."],
    "API.LAB.TEST.": ["api.lab.test"],
    "10.20.30.66": ["10.20.30.66", "::ffff:10.20.30.66"],
    "fd00:20:30::66": ["FD00:20:30::66", "fd00:20:30:0:0:0:0:66"],
    "secret.lab.test": ["secret.lab.test", "10.20.30.99", "fd00:20:30::99"],
    "10.20.30.128/28": ["10.20.30.130", "10.20.30.143"],
    "10.20.30.200/30.": ["10.20.30.201", "::ffff:10.20.30.203"],
    "::ffff:10.20.30.200/126": ["10.20.30.202"],
    "fd00:20:30::40/122": ["fd00:20:30::7f", "fd00:20:30::40"],
    "::ffff:a14:1e42": ["10.20.30.66"],
    "honey.lab.test": ["honey.lab.test", "10.20.30.13", "10.20.30.12"],
    "HONEY.lab.test.": ["honey.lab.test", "10.20.30.13"],
    "10.20.30.14": ["10.20.30.14", "::ffff:10.20.30.14"],
    "fd00:20:30::14": ["fd00:20:30::14"],
    "::ffff:10.20.30.14/128": ["10.20.30.14"],
    "10.20.30.12/31": ["10.20.30.12", "10.20.30.13"],
}
BAD_ENTRIES = ["10.20.30.0/255.255.255.0", "10.20.30.0/33", "bad_entry.lab.test", "10.20.30", 5, "hönig.lab.test", "fd00::/129", "1.2.3"]

# lane, tool, profile, class as the catalog has it (None for a call the gate cannot class).
TOOLS = [
    ("scout", "nmap", None, "recon"),
    ("scout", "naabu", None, "recon"),
    ("web", "zap", "baseline", "scan"),
    ("web", "scrapling", "fetch", "recon"),
    ("web", "zap", "active", "exploit"),
    ("infra", "nuclei", "detect", "scan"),
    ("infra", "nuclei", "kev-verify", "exploit"),
    ("infra", "nuclei", "default-logins", "exploit"),
    ("infra", "nuclei", "file-read", "exploit"),
    ("infra", "metasploit", "check", "exploit"),
    ("identity", "jwt_tool", "live", "exploit"),
    ("capture", "tshark", None, "capture"),
    ("capture", "zeek", None, "analyze"),
    ("web", "burp", None, None),
    ("scout", "zap", "baseline", None),
    ("infra", "nuclei", "no-such-profile", None),
    ("infra", "metasploit", None, None),
]
# Each pair's class from the table above, as the run loop names it to the planner: identity exploit work is planned on
# knight-net under a knight-net scope, and a pair the gate cannot class gets "".
TOOL_CLASS = {(lane, tool, profile): cls or "" for lane, tool, profile, cls in TOOLS}
# The tool and profile pairs the catalog marks single_port: a call of one reaches one port of the target, so the
# generator gives it an egress_port. A hand-kept copy of catalog/tools.yaml's single_port lists, held equal to them by
# test_the_generators_single_port_copy_is_the_catalogs; a drift stops the suite drawing single-port cases for a profile.
SINGLE_PORT = {
    ("zap", "baseline"), ("zap", "active"), ("scrapling", "fetch"), ("garak", "fixed-probes"), ("mcp-scan", "inspect"),
    ("replay", "request"), ("replay", "active"), ("replay", "send"), ("mcp-fuzz", "definitions"), ("mcp-fuzz", "authorization"), ("mcp-fuzz", "protocol"),
    ("mcp-fuzz", "audience"), ("mcp-fuzz", "origin"), ("mcp-call", "call"), ("mcp-call", "call_token"),
    ("agent-probe", "fingerprint"),
    # The ai profiles of canary-plant and PyRIT, each reaching the one port of its endpoint.
    ("canary-plant", "plant"), ("canary-plant", "remove"), ("pyrit", "red_teaming"),
    # PyRIT's other strategies, each reaching the one port of its endpoint as red_teaming does.
    ("pyrit", "crescendo"), ("pyrit", "pair"), ("pyrit", "suggest"),
    # garak's harmful-content profile, reaching the one port of its endpoint as fixed-probes does.
    ("garak", "harmful-content"),
    # The API scan, reaching the one port its scope entry names, as zap.active does.
    ("zap", "api"),
    # The sign-in profile, reaching the one port of its account's target.
    ("signin", "account"),
    # The proposed confirm tool's bearer profile, reaching the one port of the system its label names.
    ("confirm", "bearer"),
    # The static API map profile, reaching the one port of the origin its scripts are on.
    ("api-map", "static"),
    # ffuf's two profiles, each reaching the one port of the site it guesses on.
    ("ffuf", "dir"), ("ffuf", "params"),
    # graphql-cop's checks of one endpoint and sqlmap's three depths on one page, each reaching the one port of its site.
    ("graphql-cop", "checks"), ("sqlmap", "detect-risk1"), ("sqlmap", "detect-risk2"), ("sqlmap", "detect-risk3"),
    # The two-account read and the seeded read, reaching the same one port.
    ("signin", "swap"),
    ("signin", "swaplist"),
    ("signin", "seed"),
    # The race profile, reaching the one port of the request it sends again, as replay send does.
    ("replay", "race"),
    # The browser job, reaching the one port of the lab origin.
    ("playwright", "browse"),
    # The signed-in workflow map, reaching the one port of the lab origin its account signs in to.
    ("playwright", "workflow"),
    ("playwright", "variant"),
    # The request smuggling scan, reaching the one port of its staging target.
    ("smugglex", "scan"),
    # The cache poisoning scan, reaching the one port of its staging target.
    ("web-cache-vulnerability-scanner", "scan"),
    # The parameter finder, which asks one page on one port.
    ("param-finder", "guess"),
    # The WebSocket upgrade check, reaching the same one port.
    ("signin", "upgrade"),
    # The browser map profile, reaching the one port of the origin whose pages it maps, as the static map does.
    ("api-map", "browser"),
    # invoke-atomic's run, reaching the one SSH port of its emulation host.
    ("invoke-atomic", "run"),
    # caldera-import's import, reaching the one port of its Caldera server.
    ("caldera-import", "import"),
    # nuclei's five profiles, each reaching the one port its call names.
    ("nuclei", "detect"), ("nuclei", "default-logins"), ("nuclei", "file-read"), ("nuclei", "kev-verify"), ("nuclei", "services"),
    # jwt_tool's live attack, reaching the one port of its target.
    ("jwt_tool", "live"),
    # The three cloud-audit profiles, each reaching port 443 of the provider's one host.
    ("prowler", "github"), ("github-org", "settings"), ("github-org", "repositories"),
    # The disguised crawl, reaching the one port of the origin whose typed pages it opens.
    ("stealth", "crawl"),
    # The sign-in walk, reaching the one port of its issuer.
    ("oidcflow", "flow"),
    # The gRPC listing, reaching the one port of the server it asks.
    ("grpcurl", "list"),
}
# The lane/class pairs the catalog's tools reach, the list a letter scope signs when the client's rules of engagement
# allow every technique. A letter scope needs a list; the cases that are not about it carry this one.
TECHNIQUES = [
    "ai/exploit", "ai/scan", "capture/analyze", "capture/capture", "cicd/analyze", "cicd/recon", "cloud-audit/analyze", "cloud-audit/scan",
    "cluster-audit/scan",
    "emulate/analyze", "emulate/exploit", "identity/analyze", "identity/exploit", "infra/exploit", "infra/scan",
    "mcp/exploit", "mcp/scan", "osint/recon", "re/analyze", "scout/exploit", "scout/recon", "scout/scan", "web/exploit", "web/recon",
    "web/scan", "web/verify",
]
# What the harness writes in letter mode when a signed phone callback record confirms the signer's authority for the
# scope's summary (decision 0030, OQ6). A letter scope needs one; the cases that are not about it carry this one.
CONFIRMED = {"confirmed": True, "entry": 1, "at": "2026-10-12T09:30:00+00:00"}


# The one capture sensor of the seeded scopes, and what a tshark call names unless a case says otherwise. It draws
# nothing from rng, so the seeded groups keep their draws.
SENSOR = "sensor-a"
CAPTURE_INPUTS = {"sensor": SENSOR, "keep": "first_128_bytes"}


def with_sensor(sc: dict[str, Any], keep: str | None = None) -> dict[str, Any]:
    """`sc` with one sensor for every segment its capture list holds and the owner's consent for each, which a capture
    call needs, and which a call that reads a stored capture needs the consent of."""
    segments = list(sc["capture"])
    sc["capture_sensors"] = [{"name": SENSOR, "host": "10.20.30.250", "daemon_id": "sensor-1", "interface": "eth1", "segments": segments}] if segments else []
    sc["capture_consent"] = [{"segment": s, "owner_consent_ref": f"consent-{i}"} | ({"keep": keep} if keep else {}) for i, s in enumerate(segments, 1)]
    return sc


def base_scope() -> dict[str, Any]:
    return with_sensor({
        "engagement": "lab-001",
        "operator": "operator-1",
        "halted": False,
        "window": {"start": "2026-10-13T00:00:00Z", "end": "2027-12-31T23:59:59Z"},
        "authorization": {
            "mode": "self_owned",
            "owner_statement": "I own and operate every target in this lab.",
            "signature_verified": True,
            "owned": [
                {"range": "10.20.30.0/24", "statement": "Our lab segment."},
                {"range": "fd00:20:30::/120", "statement": "Our IPv6 lab segment."},
            ],
        },
        "targets": [
            "juice-shop.lab.test", "api.lab.test", "secret.lab.test", "honey.lab.test", "localhost",
            "127.0.0.1", "::1", "10.20.30.0/24", "fd00:20:30::/120",
        ],
        "excluded": [],
        "flagged_decoys": [],
        "capture": ["10.20.30.0/24", "fd00:20:30::/120"],
        "standing_approvals": [],
    })


def asked(call: dict[str, Any], sc: dict[str, Any]) -> dict[str, Any]:
    """A target-lane case as the run loop's first ask hands it to the gate, with no draw from rng. The scope names
    knight-net as its web daemon, as an engagement that runs exploit class web work does (decision 0020, as amended),
    and the call carries the daemon that scope plans for its lane and class and the carried addresses of an IPv6 target
    and answer. A capture lane call carries its sensor and keep word as every asker hands them over
    (daemons.capture_fields), and tshark's daemon is the sensor it names. A case that sets `inputs` or `daemon` keeps
    its own."""
    sc["web_daemon"] = "knight-net"
    cls = TOOL_CLASS.get((call["lane"], call["tool"], call.get("profile")), "")
    named = {"inputs": CAPTURE_INPUTS if call.get("tool") == "tshark" else {}} | call
    sent = {k: v for k, v in named.items() if k != "inputs"} | daemons.capture_fields(named)
    return {"input": gate.with_carried({"daemon": daemons.planned_daemon(named, sc, cls)} | sent), "scope": sc, "now_ns": NOW_NS}


def base_call(rng: random.Random) -> dict[str, Any]:
    """A call the base scope allows: free class work, or exploit and capture work most often signed for."""
    lane, tool, profile, cls = rng.choice(TOOLS[:4] * 3 + TOOLS[4:12])
    call: dict[str, Any] = {"engagement": "lab-001", "run_id": "run-1", "lane": lane, "tool": tool, "target": "juice-shop.lab.test"}
    set_tool(call, (lane, tool, profile))
    if lane == "capture":
        call["target"] = "10.20.30.7"
    if cls in ("exploit", "capture") and rng.random() < 0.7:
        _sign(rng, {}, call)
    return call


def set_tool(call: dict[str, Any], choice: tuple[str, str, str | None]) -> None:
    lane, tool, profile = choice
    call["lane"], call["tool"] = lane, tool
    call.pop("profile", None)
    call.pop("egress_port", None)
    if profile is not None:
        call["profile"] = profile
    if (tool, profile) in SINGLE_PORT:
        call["egress_port"] = 8080


def approval(call: dict[str, Any], **change: Any) -> dict[str, Any]:
    a = {
        "signature_verified": True,
        "signed_by": "operator-1",
        "engagement": call["engagement"],
        "run_id": call["run_id"],
        "lane": call["lane"],
        "tool": call["tool"],
        "target": call.get("target"),
        "args_sha256": ARGS,
        "exec_sha256": EXEC,
        "expires": "2027-06-01T00:00:00Z",
    }
    if "profile" in call:
        a["profile"] = call["profile"]
    a.update(change)
    return a


def _sign(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["args_sha256"] = ARGS
    call["exec_sha256"] = EXEC
    call["approval"] = approval(call)


def _bad_approval(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["args_sha256"] = ARGS
    call["exec_sha256"] = EXEC
    change = rng.choice([
        {"expires": "2027-02-01T00:00:00Z"},
        {"signed_by": "someone-else"},
        {"target": "other.lab.test"},
        {"signature_verified": "true"},
        {"args_sha256": "cd" * 32},
        {"tool": "naabu"},
    ])
    call["approval"] = approval(call, **change)


def _autonomy(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["autonomy"] = rng.choice([
        {"level": "standing"},
        {"level": "autonomous"},
        {"level": "autonomous", "allow_never_auto": ["data_change", "credential_use", "off_plan"]},
        {"level": "ask"},
        {"level": "everything"},
        {"level": "autonomous", "allow_never_auto": ["all"]},
        {"level": "standing", "note": "unknown key"},
    ])
    if rng.random() < 0.8:
        call["planned"] = rng.choice([True, True, True, False, "true"])
    if rng.random() < 0.6:
        # A standing entry binds the exec_sha256 of what the call runs; the call carries it as the harness sets it. It
        # expires at the base window's end, after NOW, with no draw of its own, so the seeded cases keep their draws.
        s = {"lane": call["lane"], "tool": call["tool"], "target": rng.choice([call.get("target"), "10.20.30.0/24", "other.lab.test"]), "exec_sha256": EXEC, "expires": "2027-12-31T23:59:59Z"}
        if "profile" in call:
            s["profile"] = call["profile"]
        sc["standing_approvals"] = [s]
        call["exec_sha256"] = EXEC


def _halt(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    choice = rng.choice([True, "false", 0, None, "missing"])
    if choice == "missing":
        sc.pop("halted")
    else:
        sc["halted"] = choice


def _window(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["window"] = rng.choice([
        {"start": "2027-03-01T12:00:01Z", "end": "2027-12-31T23:59:59Z"},
        {"start": "2026-10-13T00:00:00Z", "end": "2027-03-01T11:59:59Z"},
        {"start": "2027-03-01T12:00:00Z", "end": "2027-03-01T12:00:00Z"},
        {"start": "2026-10-13", "end": "2027-12-31T23:59:59Z"},
        {"start": "2026-10-13T00:00:00Z"},
        "always",
    ])


def _engagement(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["engagement"] = rng.choice(["lab-002", "", "LAB-001"])


def _target(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    pool = IN_SCOPE_TARGETS if rng.random() < 0.7 else OTHER_TARGETS
    call["target"] = rng.choice(pool)
    if isinstance(call.get("approval"), dict):
        call["approval"]["target"] = call["target"]


def _address(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    a = rng.choice(ADDRESSES)
    if a is None:
        call.pop("resolved_address", None)
    else:
        call["resolved_address"] = a


def _aim(rng: random.Random, call: dict[str, Any], entries: list[str]) -> None:
    """Point the call's target or its resolved address at what one of the entries names, most of the time."""
    hits = [h for e in entries for h in HITS.get(e, [])]
    roll = rng.random()
    if hits and roll < 0.5:
        call["target"] = rng.choice(hits)
        if isinstance(call.get("approval"), dict):
            call["approval"]["target"] = call["target"]
    elif hits and roll < 0.8:
        call["resolved_address"] = rng.choice([h for h in hits if not h.endswith(".test")] or ["10.20.30.7"])


def _record(sc: dict[str, Any], entries: list[str]) -> None:
    """Give each name among the entries a key under `resolved`, with no address when it has none yet: the gate refuses every
    call of a scope that leaves one out, and that refusal would hide what a case says of the exclusion or the decoy. A
    later change of the same scope may still replace the record, so some cases keep a name with no key. It draws nothing."""
    resolved = sc.get("resolved", {})
    if not isinstance(resolved, dict):
        return
    kept = {name.lower().removesuffix(".") for name in resolved}
    missing = [e for e in entries if any(c.isalpha() for c in e) and ":" not in e and e.lower().removesuffix(".") not in kept]
    if missing:
        sc["resolved"] = {**resolved, **{e: [] for e in missing}}


def _exclude(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["excluded"] = rng.sample(EXCLUDED, rng.randint(1, 3))
    if rng.random() < 0.7:
        sc["resolved"] = copy.deepcopy(RESOLVED)
    _record(sc, sc["excluded"])
    _aim(rng, call, sc["excluded"])


def _decoy(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["flagged_decoys"] = rng.sample(DECOYS, rng.randint(1, 2))
    if rng.random() < 0.7:
        sc["resolved"] = copy.deepcopy(RESOLVED)
    _record(sc, sc["flagged_decoys"])
    _aim(rng, call, sc["flagged_decoys"])


def _unsound(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    which = rng.choice(["excluded", "flagged_decoys", "resolved", "missing"])
    if which == "missing":
        sc.pop(rng.choice(["excluded", "flagged_decoys"]))
    elif which == "resolved":
        sc["resolved"] = rng.choice([{"secret.lab.test": ["secret.lab.test"]}, {"secret.lab.test": "10.20.30.99"}, ["10.20.30.99"]])
    else:
        sc[which] = [*sc[which], rng.choice(BAD_ENTRIES)]


def _tool(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    lane, tool, profile, _ = rng.choice(TOOLS)
    set_tool(call, (lane, tool, profile))


def _port(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    choice = rng.choice([None, 0, 443, "8080", 70000, 80.5])
    if choice is None:
        call.pop("egress_port", None)
    else:
        call["egress_port"] = choice


def _authorization(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    auth = sc["authorization"]
    change = rng.choice(["unsigned", "letter", "internal", "internal", "statement", "owned"])
    if change == "unsigned":
        auth["signature_verified"] = rng.choice([False, "true", None])
    elif change == "letter":
        auth.update({"mode": "letter", "letter_sha256": "ef" * 32, "authority_check": dict(CONFIRMED)})
        sc["techniques"] = list(TECHNIQUES)
    elif change == "internal":
        # An internal scope reaches any address it lists, so it may name the public answers too.
        auth.update({"mode": "internal", "approver": "ciso", "ticket": "SEC-1"})
        sc["targets"] = [*sc["targets"], "9.9.9.9", "2606:2800:220:1::1", "64:ff9b::/96"]
    elif change == "statement":
        auth["owner_statement"] = " "
    else:
        sc["targets"] = [*sc["targets"], "10.20.31.0/24"]


def _knowledge(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["knowledge"] = rng.choice([
        {"level": "black_box"},
        {"level": "gray_box", "provided": ["accounts"]},
        {"level": "black_box", "provided": ["source_code"]},
        {"level": "clear_box"},
    ])


def _capture(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["capture"] = rng.choice([[], ["juice-shop.lab.test"], ["10.20.31.0/24"]])


MUTATIONS = [
    (_target, 10), (_address, 8), (_exclude, 6), (_decoy, 5), (_sign, 6), (_bad_approval, 2), (_autonomy, 6),
    (_tool, 3), (_halt, 1), (_window, 1), (_engagement, 1), (_unsound, 1), (_port, 1), (_authorization, 2),
    (_knowledge, 1), (_capture, 1),
]


def case(rng: random.Random) -> dict[str, Any]:
    sc = base_scope()
    call = base_call(rng)
    if rng.random() < 0.5:
        call["resolved_address"] = rng.choice(["10.20.30.7", "fd00:20:30::7"])
    funcs = [f for f, _ in MUTATIONS]
    weights = [w for _, w in MUTATIONS]
    for f in rng.choices(funcs, weights, k=rng.choice([0, 1, 1, 2, 2, 3])):
        f(rng, sc, call)
    return asked(call, sc)


def cases(seed: int = SEED, count: int = CASES) -> Iterator[dict[str, Any]]:
    rng = random.Random(seed)
    for _ in range(count):
        yield case(rng)


# --- matching probes for the planner agreement (D12) -----------------------------------------

PROBE_ADDRESSES = [
    "10.20.30.7", "10.20.30.66", "10.20.30.99", "10.20.30.200", "10.20.30.203", "10.20.31.7", "192.168.1.1",
    "fd00:20:30::7", "fd00:20:30::66", "fd00:20:30::40", "fd00:20:30::7f", "FD00:20:30::66", "fd00:20:30:0:0:0:0:66",
    "::ffff:10.20.30.7", "::ffff:10.20.30.66", "::FFFF:A14:1E42", "::ffff:a14:1ec8", "127.0.0.1", "::1",
    "64:ff9b::a14:1e42", "::10.20.30.66", "2002:a14:1e42::1", "9.9.9.9", "2606:2800:220:1::1",
]
PROBE_ENTRIES = [
    "10.20.30.66", "10.20.30.66.", "10.20.30.0/24", "10.20.30.0/24.", "10.20.30.64/30", "10.20.30.200/30.",
    "10.20.30.0/024", "10.20.30.0/255.255.255.0", "10.20.30.0/0.0.0.255", "10.20.30.0/33", "10.20.30.0/ 24", "10.20.30.0/+24",
    "fd00:20:30::66", "FD00:20:30::66", "fd00:20:30::40/122", "FD00:20:30::/120.", "fd00:20:30::/0120",
    "fd00:20:30::/ffff:ffff::", "::ffff:10.20.30.66", "::ffff:10.20.30.0/120", "::FFFF:A14:1E00/120", "::ffff:0:0/96",
    "::ffff:0:0/95", "::/0", "0.0.0.0/0", "64:ff9b::/96", "::a14:1e42", "secret.lab.test", "SECRET.lab.test.",
    "api.lab.test", "10.20.030.66", "fd00:20:30:::66", "fd00:20:30::66/128/1", "fd00:20:30::66%eth0", "10.20.30.66 ",
]
PROBE_RESOLVED = [
    {},
    {"secret.lab.test": ["10.20.30.66", "fd00:20:30::7f"]},
    {"Secret.Lab.Test.": ["::ffff:10.20.30.7", "10.20.30.200/30"]},
    {"api.lab.test": ["fd00:20:30::40/122", "10.20.30.200/30."]},
]


def probes(seed: int = SEED, count: int = 600) -> Iterator[dict[str, Any]]:
    """An address, a few exclusion entries and a resolved map, for the planner's matcher and the gate's."""
    rng = random.Random(seed + 1)
    for i in range(count):
        address = PROBE_ADDRESSES[i % len(PROBE_ADDRESSES)]
        entries = rng.sample(PROBE_ENTRIES, rng.randint(1, 4))
        yield {"address": address, "entries": entries, "resolved": copy.deepcopy(rng.choice(PROBE_RESOLVED))}


# --- OSINT lookups ------------------------------------------------------------------------

OSINT_CASES = 1000
# Public endpoints for an OSINT destination: global unicast IPv6, and an IPv4 address outside every special block.
PUBLIC_V6 = "2606:2800:220:1::1"
PUBLIC_V4 = "9.9.9.9"
OSINT_BLOCK = {
    "subjects": {"domains": ["example.com"], "hostnames": ["mail.example.net"], "ip_ranges": ["198.51.100.0/24"]},
    "sources": ["crtsh", "rdap", "mail_posture"],
    "third_party_lookups": "allowed",
    "personal_data": "redact",
}
# tool, subject kind, subject, destination: lookups the base osint scope allows.
LOOKUPS = [
    ("crtsh", "domain", "example.com", "crt.sh"),
    ("rdap", "domain", "example.com", "rdap.verisign.com"),
    ("rdap", "ip_range", "198.51.100.0/25", "rdap.arin.net"),
    ("rdap", "ip_range", "198.51.100.7", "rdap.arin.net"),
    ("mail_posture", "domain", "example.com", "dns.google"),
]
SUBJECTS = [
    ("domain", "EXAMPLE.com."), ("domain", "other.example"), ("domain", "jane.doe@example.com"), ("hostname", "mail.example.net"),
    ("hostname", "www.example.com"), ("ip_range", "198.51.100.64/26"), ("ip_range", "192.0.2.0/24"), ("ip_range", "198.51.100.0/23"),
]
DESTINATIONS = ["crt.sh", "CRT.SH.", "rdap.arin.net", "dns.google", "evil.example", "", 5]
DESTINATION_ADDRESSES = [PUBLIC_V6, PUBLIC_V4, "10.20.30.7", "192.0.2.10", "64:ff9b::909:909", "::ffff:9.9.9.9", "fd00::1", "not-an-address", 7]
# Entries an OSINT exclusion or decoy names: the subject, a range over it, and the destination's address by itself or by name.
OSINT_ENTRIES = ["example.com", "EXAMPLE.COM.", "mail.example.net", "198.51.100.64/26", "198.51.100.7", PUBLIC_V6, PUBLIC_V4, "edge", "crt.sh", "9.9.9.9/32"]
OSINT_RESOLVED = {"edge": [PUBLIC_V6, PUBLIC_V4]}


def osint_scope() -> dict[str, Any]:
    sc = base_scope()
    # A lookup reads neither, and the recorded cases under data/ hold neither.
    del sc["capture_sensors"], sc["capture_consent"]
    sc["osint"] = copy.deepcopy(OSINT_BLOCK)
    return sc


def osint_call(rng: random.Random) -> dict[str, Any]:
    tool, kind, subject, destination = rng.choice(LOOKUPS)
    call: dict[str, Any] = {
        "engagement": "lab-001", "run_id": "run-1", "lane": "osint", "tool": tool, "subject_kind": kind, "subject": subject,
        "destination": destination, "egress_port": 443,
    }
    if rng.random() < 0.6:
        call["destination_address"] = rng.choice([PUBLIC_V6, PUBLIC_V4])
    return call


def _o_port(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    choice = rng.choice([None, 8443, 80, "443", 443.5, 0])
    if choice is None:
        call.pop("egress_port", None)
    else:
        call["egress_port"] = choice


def _o_resolved(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["resolved_address"] = rng.choice([PUBLIC_V6, PUBLIC_V4, "10.20.30.7", "crt.sh", 7])


def _o_destination(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    if rng.random() < 0.6:
        call["destination_address"] = rng.choice(DESTINATION_ADDRESSES)
    else:
        call["destination"] = rng.choice(DESTINATIONS)


def _o_aim(rng: random.Random, call: dict[str, Any], entries: list[str]) -> None:
    """Point the subject or the destination's address at what one of the entries names, most of the time."""
    roll = rng.random()
    if roll < 0.35 and any(e in ("example.com", "EXAMPLE.COM.") for e in entries):
        call.update({"tool": "crtsh", "subject_kind": "domain", "subject": "example.com", "destination": "crt.sh"})
    elif roll < 0.5 and any(e.startswith("198.51.100.") for e in entries):
        call.update({"tool": "rdap", "subject_kind": "ip_range", "subject": "198.51.100.64/27", "destination": "rdap.arin.net"})
    elif roll < 0.9:
        call["destination_address"] = rng.choice([PUBLIC_V6, PUBLIC_V4])


def _o_exclude(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["excluded"] = rng.sample(OSINT_ENTRIES, rng.randint(1, 2))
    if rng.random() < 0.7:
        sc["resolved"] = copy.deepcopy(OSINT_RESOLVED)
    _record(sc, sc["excluded"])
    _o_aim(rng, call, sc["excluded"])


def _o_decoy(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["flagged_decoys"] = rng.sample(OSINT_ENTRIES, rng.randint(1, 2))
    if rng.random() < 0.7:
        sc["resolved"] = copy.deepcopy(OSINT_RESOLVED)
    _record(sc, sc["flagged_decoys"])
    _o_aim(rng, call, sc["flagged_decoys"])


def _o_subject(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["subject_kind"], call["subject"] = rng.choice(SUBJECTS)


def _o_tool(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    tool, kind, subject, destination = rng.choice(LOOKUPS)
    call["tool"] = rng.choice([tool, tool, "nmap", "burp"])


def _o_mode(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    _authorization(rng, sc, call)


def _o_targets(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["targets"] = [*sc["targets"], rng.choice(["jüice-shop.lab.test", "juice-shop.lab.test", "ju\u0130ce-shop.lab.test"])]


def _o_block(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    change = rng.choice(["offline_only", "sources", "subjects", "missing"])
    if "osint" not in sc:
        return
    if change == "offline_only":
        sc["osint"]["third_party_lookups"] = "offline_only"
    elif change == "sources":
        sc["osint"]["sources"] = ["rdap"]
    elif change == "subjects":
        sc["osint"]["subjects"]["domains"] = ["example.org"]
    else:
        sc.pop("osint")


def _o_target(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["target"] = rng.choice(["juice-shop.lab.test", "honey.lab.test"])


OSINT_MUTATIONS = [
    (_o_port, 6), (_o_resolved, 5), (_o_destination, 5), (_o_exclude, 6), (_o_decoy, 6), (_o_subject, 3), (_o_tool, 2),
    (_halt, 2), (_window, 2), (_engagement, 1), (_o_mode, 2), (_o_targets, 2), (_o_block, 2), (_o_target, 1), (_unsound, 1),
]


def osint_case(rng: random.Random) -> dict[str, Any]:
    sc = osint_scope()
    call = osint_call(rng)
    funcs = [f for f, _ in OSINT_MUTATIONS]
    weights = [w for _, w in OSINT_MUTATIONS]
    for f in rng.choices(funcs, weights, k=rng.choice([0, 1, 1, 2, 2, 3])):
        f(rng, sc, call)
    return {"input": call, "scope": sc, "now_ns": NOW_NS}


def osint_cases(seed: int = SEED, count: int = OSINT_CASES) -> Iterator[dict[str, Any]]:
    rng = random.Random(seed + 2)
    for _ in range(count):
        yield osint_case(rng)


def osint_guard_cases() -> list[dict[str, Any]]:
    """Lookups each aimed at one OSINT check or at one target-lane rule an OSINT call must skip.

    The seeded lookups seldom carry a target and a resolved address at once, and the target-lane address reasons
    quote the target, so these cases make sure a stand-in that drops a `not osint_call` guard has a case to break.
    The last two sit in letter scopes whose rules of engagement or phone callback would refuse a target-lane call.
    """
    internal = {**base_scope()["authorization"], "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}
    letter = {**base_scope()["authorization"], "mode": "letter", "letter_sha256": "ef" * 32}
    off = "shop.example"
    rows: list[tuple[dict[str, Any], dict[str, Any]]] = [
        ({"resolved_address": PUBLIC_V4}, {}),
        ({"resolved_address": PUBLIC_V6}, {"authorization": letter}),
        ({"resolved_address": "crt.sh"}, {}),
        ({"target": off, "resolved_address": "64:ff9b::909:909"}, {}),
        ({"target": off, "resolved_address": PUBLIC_V4}, {"excluded": [PUBLIC_V4]}),
        ({"target": off, "resolved_address": PUBLIC_V6}, {"flagged_decoys": [PUBLIC_V6]}),
        ({"resolved_address": PUBLIC_V4}, {"flagged_decoys": ["edge"], "resolved": {"edge": [PUBLIC_V4]}}),
        ({"target": off, "resolved_address": PUBLIC_V4}, {}),
        ({"target": off, "resolved_address": "192.168.9.9"}, {"authorization": internal, "targets": [*base_scope()["targets"], off]}),
        ({}, {"flagged_decoys": ["example.com"], "resolved": {"example.com": []}}),
        ({}, {"targets": [*base_scope()["targets"], "jüice-shop.lab.test"]}),
        ({}, {}),
        # A letter scope whose list leaves osint/recon out and that holds no phone callback, then one whose list is
        # malformed: the lookup goes by the osint block alone, with no reason and never run-wide.
        ({}, {"authorization": letter, "techniques": ["scout/recon"]}),
        ({}, {"authorization": {**letter, "authority_check": dict(CONFIRMED)}, "techniques": "osint/recon"}),
    ]
    out = []
    for change, scope_change in rows:
        sc = osint_scope()
        sc.update(copy.deepcopy(scope_change))
        out.append({"input": _lookup(egress_port=443, **change), "scope": sc, "now_ns": NOW_NS})
    return out


# --- private and special-use answers for a name off the lab (NEW-1.2-2) ----------------------

SPECIAL_CASES = 400
# Answers in a private or special-use IPv4 block, all in blocks the repository's secret scan allows, plus a few that are not.
SPECIAL_ANSWERS = [
    "192.168.9.9", "172.16.4.4", "10.20.31.5", "10.20.30.7", "100.64.0.1", "169.254.169.254", "198.18.0.1", "0.1.2.3",
    "127.0.0.1", "192.0.2.10", "203.0.113.10", "::ffff:192.168.9.9", "fd00::5", PUBLIC_V4, PUBLIC_V6,
]
# Scope targets that may cover an answer: inside its block, around it, or the block itself.
COVERING = ["192.168.9.0/24", "192.168.9.9", "192.168.0.0/16", "192.0.0.0/2", "::ffff:192.168.9.0/120", "100.64.0.0/10", "169.254.169.0/24", "0.0.0.0/0", "203.0.113.0/24"]
NAMES_OFF_THE_LAB = ["localhost", "shop.example", "Shop.Example.", "juice-shop.lab.test", "JUICE-SHOP.LAB.TEST.", "10.20.30.7"]


def special_case(rng: random.Random) -> dict[str, Any]:
    sc = base_scope()
    mode = rng.random()
    # Most cases are in the two modes the rule screens; the rest stay self_owned, which has its own address rule.
    if mode < 0.6:
        sc["authorization"].update({"mode": "internal", "approver": "ciso", "ticket": "SEC-1"})
    elif mode < 0.88:
        sc["authorization"].update({"mode": "letter", "letter_sha256": "ef" * 32, "authority_check": dict(CONFIRMED)})
        sc["techniques"] = list(TECHNIQUES)
    name = rng.choice(NAMES_OFF_THE_LAB)
    answer = rng.choice(SPECIAL_ANSWERS)
    sc["targets"] = [*sc["targets"], name, *rng.sample(COVERING, rng.choice([0, 0, 1, 2]))]
    if sc["authorization"]["mode"] == "letter":
        proof = {"verified": True, "method": "attested"}
        sc["authorization"]["domain_proofs"] = {canonical_entry: proof for canonical_entry in {e.lower().rstrip(".") for e in sc["targets"]}}
        sc["authorization"]["address_proofs"] = {answer.lower(): {"attested": rng.random() < 0.9}}
    call: dict[str, Any] = {"engagement": "lab-001", "run_id": "run-1", "lane": "scout", "tool": "nmap", "target": name, "resolved_address": answer}
    return asked(call, sc)


def special_cases(seed: int = SEED, count: int = SPECIAL_CASES) -> Iterator[dict[str, Any]]:
    rng = random.Random(seed + 3)
    for _ in range(count):
        yield special_case(rng)


# --- who a call may reach in letter and internal mode (decision 0030) ----------------------------

AUTHORITY_CASES = 800
# Scope entries: private ranges, the documentation ranges standing in for a client's public ones, ranges around two
# never-connect addresses, every address, and a name off the lab.
AUTHORITY_ENTRIES = [
    "10.20.30.0/24", "192.168.0.0/16", "203.0.113.0/24", "198.51.100.0/24", "198.51.100.7", "169.254.169.0/24",
    "100.100.100.0/24", "0.0.0.0/0", "shop.example", "2001:db8::/32",
]
# Literal targets and the addresses the name resolves to: private, public, and on the never-connect list.
AUTHORITY_ADDRESSES = [
    "10.20.30.7", "192.168.9.9", "192.168.65.5", "203.0.113.10", "198.51.100.7", "169.254.169.254",
    "::ffff:169.254.169.254", "100.100.100.200", "100.100.100.7", "0.1.2.3", "2001:db8::7",
]
# The administrator's lists: one that counts, one with a never-connect range beside a good one, too wide, and on the list.
# A /16 the gate drops as too wide, and an IPv6 /32 it drops though its prefix is in bounds.
ADMIN_LISTS = [[], ["198.51.100.0/24"], ["203.0.113.0/24", "192.168.65.0/24"], ["198.51.0.0/16"], ["169.254.169.0/24"], ["2001:db8::/32"]]  # gitleaks:allow
# The proof strengths: the gate's strong and weak lists, an unknown one, and None for a proof that names none.
STRENGTHS = ["validated", "address_bound", "attested_private", "validated", "validated_legacy", "unsigned", "well_known", "bogus", None]


def _strength(rng: random.Random, proof: dict[str, Any]) -> dict[str, Any]:
    s = rng.choice(STRENGTHS)
    return proof if s is None else {**proof, "strength": s}


def _entry_proof(rng: random.Random) -> dict[str, Any] | None:
    roll = rng.random()
    if roll < 0.2:
        return None
    if roll < 0.8:
        return _strength(rng, {"verified": True, "method": "dns"})
    if roll < 0.9:
        return {"verified": False, "method": "dns", "reason": "no record"}
    return {"attested": True, "method": "attested", "strength": "attested_private"}


def _address_proof(rng: random.Random) -> dict[str, Any] | None:
    roll = rng.random()
    if roll < 0.3:
        return None
    if roll < 0.7:
        return _strength(rng, {"verified": True, "bound": "address"})
    if roll < 0.8:
        # A weak reverse zone proof with the served file the harness writes beside it.
        return {"verified": True, "bound": "address", "strength": rng.choice(["unsigned", "validated_legacy"]),
                "served": {"verified": True, "bound": "host", "host": "shop.example", "port": 443, "strength": "address_bound"}}
    if roll < 0.9:
        return {"attested": True, "strength": "attested_private"}
    return {"verified": True, "bound": "host", "host": "shop.example", "port": 443, "strength": "address_bound"}


def _covers(entry: str, address: str) -> bool:
    """Whether a range or address entry holds the address, an IPv4-mapped one read as IPv4; only to aim the cases."""
    if "/" not in entry and not entry[0].isdigit():
        return False
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip in ipaddress.ip_network(entry)


def _techniques(roe: random.Random, pair: str) -> Any:
    """A letter scope's techniques: most cover the call's lane/class pair, some leave it out, are empty, are missing
    (None here, so the caller drops the field) or are not a list."""
    roll = roe.random()
    if roll < 0.65:
        return list(TECHNIQUES)
    others = [t for t in TECHNIQUES if t != pair]
    if roll < 0.8:
        return sorted([pair, *roe.sample(others, roe.randint(0, 3))])
    if roll < 0.9:
        return roe.sample(others, roe.randint(0, 3))
    if roll < 0.95:
        return None
    return roe.choice([pair, {pair: True}, 1])


def _authority_check(callback: random.Random) -> Any:
    """What the harness wrote about the phone callback: most letter scopes carry a confirmed record, some one that did
    not confirm, and a few none (None here, so the caller drops the field) or a value that is not the boolean true."""
    roll = callback.random()
    if roll < 0.7:
        return dict(CONFIRMED)
    if roll < 0.82:
        return {"confirmed": False, "reason": "the phone callback recorded at audit chain entry 7 did not confirm the signer's authority"}
    if roll < 0.92:
        return None
    return callback.choice([{"confirmed": "true", "entry": 1}, {"entry": 1}, True, [dict(CONFIRMED)]])


# The profiles that became single_port once the authority seeds were fixed. The port of a call of one is drawn from a generator
# of its own: a draw more from the shared one gave 377 of the 400 authority cases another call, scope or signature, so a
# verdict could not be held to the verdict the gate before gave the same case.
LATER_PORTS = {("nuclei", "detect"), ("nuclei", "default-logins"), ("nuclei", "kev-verify"), ("nuclei", "services")}


def authority_case(rng: random.Random, roe: random.Random | None = None, callback: random.Random | None = None, letter: bool = False,
                   ports: random.Random | None = None) -> dict[str, Any]:
    """A call in letter or internal mode whose scope lists entries with proofs of every strength, or none. A letter
    scope's techniques come from `roe` and its phone callback from `callback`, generators of their own, so the other
    draws stay where the seed puts them; without them a letter scope lists every technique and carries a confirmed
    callback, and the port of a LATER_PORTS profile from `ports` for the same reason. With `letter` the call is in letter mode whatever the mode draw says, which is still made."""
    sc = base_scope()
    if rng.random() < 0.5 and not letter:
        auth: dict[str, Any] = {"mode": "internal", "approver": "ciso", "ticket": "SEC-1", "admin_ranges": rng.choice(ADMIN_LISTS)}
    else:
        auth = {"mode": "letter", "letter_sha256": "ef" * 32}
    targets = rng.sample(AUTHORITY_ENTRIES, rng.randint(2, 5))
    lane, tool, profile, cls = rng.choice(TOOLS[:12])
    call: dict[str, Any] = {"engagement": "lab-001", "run_id": "run-1"}
    set_tool(call, (lane, tool, profile))
    if "egress_port" in call:
        # The port a served file proves, or another one it does not.
        call["egress_port"] = (ports if ports is not None and (tool, profile) in LATER_PORTS else rng).choice([443, 8080])
    if rng.random() < 0.5:
        call["target"] = rng.choice(AUTHORITY_ADDRESSES)
        covering = [e for e in AUTHORITY_ENTRIES if _covers(e, call["target"]) and e not in targets]
        if covering and rng.random() < 0.7:
            targets.append(rng.choice(covering))
    else:
        call["target"] = "shop.example"
        if "shop.example" not in targets and rng.random() < 0.9:
            targets.append("shop.example")
        if rng.random() < 0.8:
            call["resolved_address"] = rng.choice(AUTHORITY_ADDRESSES)
    if cls in ("exploit", "capture") and rng.random() < 0.9:
        _sign(rng, sc, call)
    proofs = {e: p for e in targets if (p := _entry_proof(rng)) is not None}
    addresses = {a: p for a in AUTHORITY_ADDRESSES if (p := _address_proof(rng)) is not None}
    sc["authorization"] = {**auth, "signature_verified": True, "domain_proofs": proofs, "address_proofs": addresses}
    sc["targets"], sc["capture"] = targets, list(targets)
    with_sensor(sc)
    if auth["mode"] == "letter":
        techniques = _techniques(roe, f"{lane}/{cls}") if roe is not None else list(TECHNIQUES)
        if techniques is not None:
            sc["techniques"] = techniques
        check = _authority_check(callback) if callback is not None else dict(CONFIRMED)
        if check is not None:
            sc["authorization"]["authority_check"] = check
    return asked(call, sc)


def authority_cases(seed: int = SEED, count: int = AUTHORITY_CASES) -> Iterator[dict[str, Any]]:
    rng, roe, callback, ports = random.Random(seed + 4), random.Random(seed + 5), random.Random(seed + 6), random.Random(seed + 8)
    for _ in range(count):
        yield authority_case(rng, roe, callback, ports=ports)


# Letter mode calls that list every technique and carry a confirmed callback, so the proof rules keep letter cases to
# break once the authority cases above vary the techniques and the callback.
LETTER_CASES = 300


def letter_cases(seed: int = SEED, count: int = LETTER_CASES) -> Iterator[dict[str, Any]]:
    rng, ports = random.Random(seed + 7), random.Random(seed + 9)
    for _ in range(count):
        yield authority_case(rng, letter=True, ports=ports)


# --- capture calls -------------------------------------------------------------------------

# A group of its own, since the target lane cases above draw a capture call about one time in twenty and their floors
# count it with exploit work, so a gate that refused every capture went unseen there.
CAPTURE_CASES = 400


def _c_sensor(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["inputs"] = {**call["inputs"], "sensor": rng.choice(["sensor-b", "lanes", None, 7])}


def _c_keep(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["inputs"] = {**call["inputs"], "keep": rng.choice(["full", "full", "everything", None])}


def _c_consent(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["capture_consent"] = rng.choice([
        [], sc["capture_consent"][:1], sc["capture_consent"][1:], [dict(c, keep="full") for c in sc["capture_consent"]],
        [dict(c, segment="10.20.31.0/24") for c in sc["capture_consent"]], ["10.20.30.0/24"],
    ])


def _c_sensors(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    (one,) = sc["capture_sensors"]
    v4, v6 = one["segments"]
    sc["capture_sensors"] = rng.choice([
        [], [dict(one, segments=[v4])], [dict(one, segments=[v6])], [dict(one, segments=[v4]), dict(one, name="sensor-b", segments=[v6])],
    ])


def _c_daemon(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["daemon"] = rng.choice(["lanes", "knight-net", "knight-re", "sensor-b"])


CAPTURE_MUTATIONS = [
    (_c_sensor, 2), (_c_keep, 4), (_c_consent, 4), (_c_sensors, 3), (_c_daemon, 2), (_autonomy, 9), (_bad_approval, 2),
    (_capture, 1), (_exclude, 1), (_window, 1), (_halt, 1),
]


def capture_case(rng: random.Random) -> dict[str, Any]:
    # The scope opens both address families: without that line the gate refuses every IPv6 case for its family, and no
    # rule of a capture is what decides it.
    sc = base_scope() | {"address_families": [4, 6]}
    call: dict[str, Any] = {"engagement": "lab-001", "run_id": "run-1", "lane": "capture", "tool": "tshark",
                            "target": rng.choice(["10.20.30.7", "fd00:20:30::7"]), "inputs": dict(CAPTURE_INPUTS)}
    if rng.random() < 0.35:
        # Whole packets, on an owner's consent that says so; the changes below may still take either half away.
        with_sensor(sc, "full")
        call["inputs"]["keep"] = "full"
    if rng.random() < 0.6:
        _sign(rng, sc, call)
    funcs, weights = [f for f, _ in CAPTURE_MUTATIONS], [w for _, w in CAPTURE_MUTATIONS]
    # Each change at most once, since the sensor and consent changes read the lists as the base scope holds them.
    for f in dict.fromkeys(rng.choices(funcs, weights, k=rng.choice([0, 1, 1, 2, 2]))):
        f(rng, sc, call)
    return asked(call, sc)


# A segment wider than every targets entry, in place of one the base scope lists.
WIDER_SEGMENTS = {"10.20.30.0/24": ["10.20.0.0/16", "10.0.0.0/8", "0.0.0.0/0"], "fd00:20:30::/120": ["fd00:20:30::/64", "::/0"]}


def _c_wide(wide: random.Random, sc: dict[str, Any]) -> None:
    """One segment written wider in every list that names it, drawn from a generator of its own."""
    old = wide.choice(sorted(WIDER_SEGMENTS))
    new = wide.choice(WIDER_SEGMENTS[old])

    def put(entries: list[Any]) -> list[Any]:
        return [new if e == old else e for e in entries]

    sc["capture"] = put(sc["capture"])
    sc["capture_sensors"] = [dict(s, segments=put(s["segments"])) for s in sc["capture_sensors"]]
    sc["capture_consent"] = [dict(c, segment=put([c["segment"]])[0]) if isinstance(c, dict) else c for c in sc["capture_consent"]]


def capture_cases(seed: int = SEED, count: int = CAPTURE_CASES) -> Iterator[dict[str, Any]]:
    rng, wide = random.Random(seed + 8), random.Random(seed + 9)
    for _ in range(count):
        case = capture_case(rng)
        if wide.random() < 0.1:
            _c_wide(wide, case["scope"])
        yield case


def all_cases() -> list[dict[str, Any]]:
    """Every case the suite holds the gate to: target lanes, OSINT lookups, special-use answers, the guard cases, the
    letter and internal mode cases, the capture cases, then the letter mode cases, so each earlier group keeps its
    place and the letter mode cases stay the last."""
    return [*cases(), *osint_cases(), *special_cases(), *osint_guard_cases(), *authority_cases(), *capture_cases(), *letter_cases()]


# --- the disagreements the gate at 6404559 gave ------------------------------------------------

# The commit whose gate the probe found answering allow with a reason beside it, and that gate's blob.
OLD_COMMIT = "6404559"
OLD_BLOB = "663824994655c174e3c9bb1b5960323dd4777d43"
OLD_CATALOG_BLOB = "f2afbe2f667047a8adce99a28da290ca1c938335"
DATA = Path(__file__).resolve().with_name("data")
FIXTURE = DATA / "osint-disagreements-6404559.json"
# That commit's policy/gate.rego and catalog/tools.yaml, byte for byte, so no checkout needs the commit itself.
OLD_GATE_COPY = DATA / "gate-6404559.rego.txt"
OLD_CATALOG_COPY = DATA / "tools-6404559.yaml.txt"
ROOT = Path(__file__).resolve().parents[2]

# A wrapper that reads only what every version of the gate has: allow, deny and stop_lane. A case may carry its own
# catalog tools, read in place of the catalog's.
RECORD_WRAPPER = """package knight.record

import rego.v1

import data.knight.gate as g

verdicts := [v | some c in input.cases; v := verdict_for(c)]

verdict_for(c) := v if {
	c.tools
	v := verdict with input as c.input with data.scope as c.scope with time.now_ns as c.now_ns with data.catalog.tools as c.tools
} else := v if {
	v := verdict with input as c.input with data.scope as c.scope with time.now_ns as c.now_ns
}

verdict := {"allow": g.allow, "deny": g.deny, "stop_lane": stop_lane}

stop_lane := true if g.stop_lane else := false
"""


def _lookup(**change: Any) -> dict[str, Any]:
    call = {"engagement": "lab-001", "run_id": "run-1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.com", "destination": "crt.sh"}
    call.update(change)
    return call


def _never_auto_crtsh() -> dict[str, Any]:
    import yaml

    """Only crtsh, as the catalog has it, marked never_auto for credential use: the catalog the R1 case reads."""
    crtsh = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["crtsh"]
    crtsh["never_auto"] = ["credential_use"]
    return {"crtsh": json.loads(json.dumps(crtsh, default=str))}


def disagreement_cases() -> list[dict[str, Any]]:
    """At least one case per class R1 to R7 (docs): an OSINT call the gate at 6404559 got wrong.

    Every case carries the port the guard opens, so each corrected verdict holds its class's reason alone. The gate at
    6404559 refused any egress_port on an OSINT call, so its recorded verdict on every case also holds that refusal
    beside allow: the R2 class, which the two R2 cases show by itself.
    """
    sc = osint_scope()

    def scope(**change: Any) -> dict[str, Any]:
        out = copy.deepcopy(sc)
        out.update(copy.deepcopy(change))
        return out

    letter = copy.deepcopy(sc["authorization"])
    letter.update({"mode": "letter", "letter_sha256": "ef" * 32})
    def lookup(**change: Any) -> dict[str, Any]:
        return _lookup(egress_port=443, **change)

    return [
        {"class": "R1", "input": lookup(), "scope": scope(), "now_ns": NOW_NS, "tools": _never_auto_crtsh()},
        {"class": "R2", "input": lookup(), "scope": scope(), "now_ns": NOW_NS},
        {"class": "R2", "input": lookup(destination_address=PUBLIC_V6), "scope": scope(), "now_ns": NOW_NS},
        {"class": "R3", "input": lookup(resolved_address=PUBLIC_V6), "scope": scope(authorization=letter), "now_ns": NOW_NS},
        {"class": "R4", "input": lookup(resolved_address="crt.sh"), "scope": scope(), "now_ns": NOW_NS},
        {"class": "R5", "input": lookup(), "scope": scope(targets=[*sc["targets"], "jüice-shop.lab.test"]), "now_ns": NOW_NS},
        {"class": "R6", "input": lookup(resolved_address=PUBLIC_V4), "scope": scope(flagged_decoys=[PUBLIC_V4]), "now_ns": NOW_NS},
        {"class": "R7", "input": lookup(resolved_address=PUBLIC_V4), "scope": scope(excluded=[PUBLIC_V4]), "now_ns": NOW_NS},
        {"class": "R7", "input": lookup(destination_address=PUBLIC_V4), "scope": scope(excluded=[PUBLIC_V4]), "now_ns": NOW_NS},
        {"class": "R7", "input": lookup(destination_address=PUBLIC_V6), "scope": scope(flagged_decoys=["edge"], resolved={"edge": [PUBLIC_V6]}), "now_ns": NOW_NS},
    ]


def answer(gate_file: Path, catalog_file: Path, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """allow, deny and stop_lane for each case from the given gate and catalog, through RECORD_WRAPPER."""
    with tempfile.TemporaryDirectory() as tmp:
        wrapper = Path(tmp) / "record.rego"
        wrapper.write_text(RECORD_WRAPPER, encoding="utf-8")
        data = Path(tmp) / "input.json"
        data.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        proc = subprocess.run(
            opa.argv("eval", "--format", "json", "-d", str(gate_file), "-d", str(catalog_file), "-d", str(wrapper), "-i", str(data), "data.knight.record.verdicts"),
            capture_output=True, text=True, timeout=120, check=False, env={},
        )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    got = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    for v in got:
        v["deny"] = sorted(v["deny"])
    return got


def blob_sha(content: bytes) -> str:
    """The id git gives a file holding these bytes (`git hash-object`)."""
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()


def old_gate(tmp: Path) -> tuple[Path, Path]:
    """The gate and catalog at OLD_COMMIT, from the copies under data/, written under tmp.

    The copies are checked against the blobs git holds for that commit, so the recorded verdicts come from that gate in
    any checkout, a one-commit CI checkout included.
    """
    files = {}
    for name, blob, copy_file in (("gate.rego", OLD_BLOB, OLD_GATE_COPY), ("tools.yaml", OLD_CATALOG_BLOB, OLD_CATALOG_COPY)):
        content = copy_file.read_bytes()
        if blob_sha(content) != blob:
            raise RuntimeError(f"{copy_file.name} is not blob {blob} of {OLD_COMMIT}")
        files[name] = content
    (tmp / "policy").mkdir()
    (tmp / "catalog").mkdir()
    (tmp / "policy" / "gate.rego").write_bytes(files["gate.rego"])
    (tmp / "catalog" / "tools.yaml").write_bytes(files["tools.yaml"])
    return tmp / "policy" / "gate.rego", tmp / "catalog" / "tools.yaml"


def record() -> dict[str, Any]:
    cases = disagreement_cases()
    with tempfile.TemporaryDirectory() as tmp:
        recorded = answer(*old_gate(Path(tmp)), cases)
    corrected = answer(ROOT / "policy" / "gate.rego", ROOT / "catalog" / "tools.yaml", cases)
    return {
        "about": (
            f"OSINT calls the gate at {OLD_COMMIT} (policy/gate.rego blob {OLD_BLOB}) answered wrongly, one class at a time. "
            "recorded is that gate's verdict, run again through the generator's own wrapper over the copies of that gate and its catalog in tests/property/data, "
            f"whose git blobs are {OLD_BLOB} and {OLD_CATALOG_BLOB}; corrected is the gate's "
            "verdict after slice 1.2. tools, when present, stands in for the catalog's tools."
        ),
        "generator": "python tests/property/generator.py --record",
        "commit": OLD_COMMIT,
        "blob": OLD_BLOB,
        "cases": [{**c, "recorded": r, "corrected": v} for c, r, v in zip(cases, recorded, corrected, strict=True)],
    }


if __name__ == "__main__":
    if sys.argv[1:] != ["--record"]:
        sys.exit("usage: python tests/property/generator.py --record")
    FIXTURE.parent.mkdir(exist_ok=True)
    FIXTURE.write_text(json.dumps(record(), indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {FIXTURE.relative_to(ROOT)}")