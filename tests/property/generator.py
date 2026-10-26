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
"""

from __future__ import annotations

import calendar
import copy
import random
import time
from collections.abc import Iterator
from typing import Any

SEED = 20261026
CASES = 5000
NOW = "2027-03-01T12:00:00Z"
ARGS = "ab" * 32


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
    ("infra", "metasploit", "check", "exploit"),
    ("identity", "jwt_tool", "live", "exploit"),
    ("capture", "tshark", None, "capture"),
    ("capture", "zeek", None, "analyze"),
    ("web", "burp", None, None),
    ("scout", "zap", "baseline", None),
    ("infra", "nuclei", "no-such-profile", None),
    ("infra", "metasploit", None, None),
]
SINGLE_PORT = {("zap", "baseline"), ("scrapling", "fetch")}


def base_scope() -> dict[str, Any]:
    return {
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
    }


def base_call(rng: random.Random) -> dict[str, Any]:
    """A call the base scope allows: free class work, or exploit and capture work most often signed for."""
    lane, tool, profile, cls = rng.choice(TOOLS[:4] * 3 + TOOLS[4:12])
    call: dict[str, Any] = {"engagement": "lab-001", "run_id": "run-1", "lane": lane, "tool": tool, "target": "juice-shop.lab.test"}
    set_tool(call, (lane, tool, profile))
    if cls == "capture":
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
        "expires": "2027-06-01T00:00:00Z",
    }
    if "profile" in call:
        a["profile"] = call["profile"]
    a.update(change)
    return a


def _sign(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["args_sha256"] = ARGS
    call["approval"] = approval(call)


def _bad_approval(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    call["args_sha256"] = ARGS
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
        s = {"lane": call["lane"], "tool": call["tool"], "target": rng.choice([call.get("target"), "10.20.30.0/24", "other.lab.test"])}
        if "profile" in call:
            s["profile"] = call["profile"]
        sc["standing_approvals"] = [s]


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


def _exclude(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["excluded"] = rng.sample(EXCLUDED, rng.randint(1, 3))
    if rng.random() < 0.7:
        sc["resolved"] = copy.deepcopy(RESOLVED)
    _aim(rng, call, sc["excluded"])


def _decoy(rng: random.Random, sc: dict[str, Any], call: dict[str, Any]) -> None:
    sc["flagged_decoys"] = rng.sample(DECOYS, rng.randint(1, 2))
    if rng.random() < 0.7:
        sc["resolved"] = copy.deepcopy(RESOLVED)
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
        auth.update({"mode": "letter", "letter_sha256": "ef" * 32})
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
    return {"input": call, "scope": sc, "now_ns": NOW_NS}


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
