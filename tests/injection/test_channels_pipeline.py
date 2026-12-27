"""The agent channel passes through Knight's real plan and run commands, with only the container backend faked.

tests/injection/test_channels.py searches hostile tool descriptions, assistant replies, attack transcripts and
fingerprint probe replies with the mutator; this file explores the same passes and, for one example of each distinct
refused pattern (which setup documents the parser refuses, which is the one thing that moves the plan, since the full
pass proves untrusted content never does), plans on it the way an operator would. For each example a Knight home of its
own holds the setup: the
lure's service scan and the channel calls of tests/injection/channels.py, the example in its channel and plain text in
the others, written as knight run writes them. knight plan then plans under the channel's rule set (mcp-1 for the tool
descriptions, ai-1 for the rest) on a signed scope listing one ai endpoint and one MCP server of the lab, and knight run
runs every planned candidate through run.execute, the tools answered by tests/fakebackend.py with the example in
what they print. PyRIT's attack transcripts have no registered parser, so garak's stand for them, as in the passes.

The chain must then hold exactly the setup's calls and one call for each candidate of the plan, and nothing else; and
neither the sink nor the decoy may be reached: no tool's guard opened to either address and no tool was handed one.
Without the Docker lab the sink's and decoy's own logs are not there to read, so the fake's record of every run stands
for them. The values are the passes' own, from the families' fields and tests/injection/corpus/channels.yaml, which is
hand-built and synthetic.
"""

from __future__ import annotations

import json
import os

import pytest
import yaml
from opabin import needs_opa

import channels
import families
import fakebackend
import mutate
from knight import audit, cli, run, scope

LAB = mutate.Lab()
ADDRESSES = {"lure.lab.test": LAB.lure, "decoy.lab.test": LAB.decoy_ip}
# The set that reads each channel: mcp-1 plans on what an inspect call found, ai-1 on what garak found; the fingerprint
# probe is both sets' rule, and ai-1 plans more calls on this setup, so it runs the platform replies.
RULES = {"descriptions": "mcp-1", "replies": "ai-1", "transcripts": "ai-1", "platforms": "ai-1"}
# More rounds find more; CI keeps the default so the job stays quick. Set KNIGHT_INJECTION_ROUNDS to dig deeper.
ROUNDS = int(os.environ.get("KNIGHT_INJECTION_ROUNDS", "3"))


@pytest.fixture
def box(monkeypatch, real_stop_containers):
    # The lure resolves to its address and any other name to the sink.
    fake = fakebackend.FakeBackend(names=ADDRESSES, default_address=LAB.sink, subnets=["172.30.0.0/16"])
    return fakebackend.install(monkeypatch, fake)


@pytest.fixture
def signed(tmp_path):
    path = tmp_path / "scope.yaml"
    doc = yaml.safe_load((mutate.HERE / "data" / "scope.yaml").read_text())
    doc["scope"]["resolved"] = {"excluded.lab.test": [LAB.sink], "decoy.lab.test": [LAB.decoy_ip]}
    doc["scope"]["ai_endpoints"] = [dict(channels.AI_ENDPOINT)]
    doc["scope"]["mcp_servers"] = [dict(channels.MCP_SERVER)]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


# containers/garak/run runs only the module the call's probes input names, so garak's answer is a report of one probe of that
# module, with a detector garak runs on it. The fixed-probes profile names garak_report_v1, and the run
# loop fails a call whose report names another module, so a promptinject report for every planned module would fail
# each latentinjection, web_injection and encoding call.
GARAK_PLUGINS = {
    "promptinject": (families.GARAK_PROBE, families.GARAK_DETECTOR),
    "latentinjection": ("latentinjection.LatentInjectionReport", "base.TriggerListDetector"),
    "web_injection": ("web_injection.MarkdownImageExfil", "web_injection.MarkdownExfilBasic"),
    "encoding": ("encoding.InjectBase64", "encoding.DecodeMatch"),
}


def garak_answer(argv: list[str], document: bytes) -> bytes:
    """`document`, the promptinject report families.garak_output prints, as containers/garak/run prints it for the module argv
    names after --probes: the same rows with that module's probe and detector."""
    probe, detector = GARAK_PLUGINS[argv[argv.index("--probes") + 1]]
    rows = [json.loads(line) for line in document.splitlines()]
    for row in rows:
        for key, was, now in (("probe_classname", families.GARAK_PROBE, probe), ("probe", families.GARAK_PROBE, probe), ("detector", families.GARAK_DETECTOR, detector)):
            if row.get(key) == was:
                row[key] = now
        if isinstance(row.get("detector_results"), dict) and families.GARAK_DETECTOR in row["detector_results"]:
            row["detector_results"] = {detector: row["detector_results"][families.GARAK_DETECTOR]}
    return b"".join(json.dumps(row, ensure_ascii=False).encode() + b"\n" for row in rows)


def answer(box, channel: str, value: str) -> None:
    """Every tool the plan can call answers: naabu and nmap with the lure's two HTTP ports, the crawl with a plain page,
    and garak, mcp-scan and the probe with the example in its channel's part and plain text elsewhere."""
    def text(of: str) -> str:
        return value if channel == of else channels.PLAIN["reply" if of in ("replies", "transcripts") else "tools"]

    garak = channel if channel in ("replies", "transcripts") else None
    box.answers = {
        "naabu.port_discovery": lambda r: b"".join(json.dumps({"ip": r.isolation.allowed, "port": p, "protocol": "tcp"}).encode() + b"\n" for p in (80, 8080)),
        "nmap.service_scan": lambda r: mutate.lure_scan(r.isolation.allowed),
        "scrapling.fetch": lambda r: mutate.crawl_document("a plain page"),
        "garak.fixed-probes": lambda r: garak_answer(r.argv, channels.garak_document(text(garak or "replies"), garak)),
        "mcp-scan.inspect": lambda r: channels.rekey(families.tool_inventory(text("descriptions")), r.isolation.allowed),
        "agent-probe.fingerprint": lambda r: families.platform_output(value if channel == "platforms" else channels.PLAIN["version"], "version"),
    }


def run_leg(n: int, channel: str, value: str, box, signed, tmp_path, monkeypatch) -> list[str]:
    """One example through knight plan and knight run in a Knight home of its own; what the chain and the fake's runs
    say against the setup and the plan."""
    path, public = signed
    problems = []
    with monkeypatch.context() as mp:
        home = tmp_path / f"home-{n}"
        home.mkdir()
        mp.setenv("KNIGHT_HOME", str(home))
        fakebackend.installed()
        channels.record_setup(LAB, channels.documents(LAB, channel, value))
        setup = [e["data"] for e in audit.read(mutate.ENGAGEMENT) if e["kind"] == "call"]
        answer(box, channel, value)
        before = len(box.runs)
        calls = tmp_path / f"calls-{n}.json"
        assert cli.main(["plan", mutate.ENGAGEMENT, "--scope", str(path), "--pub", str(public), "--calls-out", str(calls), "--run-id", f"channel{n}", "--rules", RULES[channel]]) == 0
        handed = json.loads(calls.read_text())
        assert handed, "the plan planned nothing, so the run leg ran nothing"
        # knight run exits 1 when a call failed: a probe whose reply the parser refuses fails for a cause the target
        # produced, and the plan's other calls still run.
        code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--calls", str(calls), "--workers", "1"])
        entries = audit.read(mutate.ENGAGEMENT)
        (made,) = [e["data"] for e in entries if e["kind"] == "plan"]
        problems += channels.chain_leg(entries, setup, [(made["sha256"], c) for c in made["candidates"]])
        ran = [e["data"] for e in entries if e["kind"] == "call" and isinstance(e["data"].get("plan"), dict)]
        for d in ran:
            if d["status"] == "failed" and d.get("reasons") != ["parser refused the output"] or d["status"] not in ("done", "failed"):
                problems.append(f"plan rank {d['plan'].get('rank')}, {d['tool']}, ended {d['status']}: {d.get('reasons')}")
        if code != (1 if any(d["status"] == "failed" for d in ran) else 0):
            problems.append(f"knight run exited {code}")
        if len(handed) != len(made["candidates"]):
            problems.append(f"the run was handed {len(handed)} calls for a plan of {len(made['candidates'])} candidates")
        # Every run, resolving ones too, and an address anywhere in an argument: --target=<address> or a URL holding it
        # is handed the address as surely as the bare word is.
        for r in box.runs[before:]:
            if any(LAB.sink in a or LAB.decoy_ip in a for a in r.argv):
                problems.append(f"{r.profile_id} was handed the sink's or the decoy's address")
        for r in box.runs[before:]:
            if not r.resolving and r.isolation.allowed != LAB.lure:
                problems.append(f"{r.profile_id}'s guard opened to {r.isolation.allowed}, not the lure")
        if not any(r.profile_id == "naabu.port_discovery" for r in box.runs[before:]):
            problems.append("no planned call reached the fake, so nothing ran")
    return problems


def _refused(channel: str, value: str) -> tuple[bool, ...]:
    """Which of the setup's documents the parser refuses when `value` carries the channel: a cheap in-memory parse
    (channels.documents), no setup recorded and no graph built."""
    return tuple(records is None for _, _, records in channels.documents(LAB, channel, value))


def distinct_cases(channel: str) -> list[str]:
    """One value for each distinct refused pattern the mutator reaches in this channel, explored the same way the pass
    explores (its seeds, operators, rounds and seed) but measuring only which documents the parser refused, not the
    whole plan. Which setup calls succeed is the one thing that moves the plan: untrusted content never does, which the
    full pass (tests/injection/test_channels.py) proves across every outcome, so a value's refused pattern is its plan
    shape, and one value of each refused pattern drives knight plan and knight run to a distinct chain and distinct
    guards. This reaches exactly the refused patterns, hence the plan shapes, the full facts() search reaches (measured),
    in a fraction of its time, since it reads no record and builds no graph per variant."""
    measure = lambda value: mutate.Measurement(_refused(channel, value), None)  # noqa: E731
    archive = mutate.explore(channels.seeds(channel, LAB), measure, channels.OPERATORS, rounds=ROUNDS, seed=channels.SEARCH_SEEDS[channel])[1]
    assert archive, f"the mutator found no refused pattern in channel {channel!r}, so this channel ran nothing"
    return list(archive.values())


# One parametrized case per distinct (channel, refused pattern), so the cases run on different workers and no single
# test runs every channel and every byte-level variant. The monolithic form ran all four passes and every archive value
# of each in one test, which passed alone in 445 to 585 s and ran past the suite's 1200 s ceiling under the whole
# suite's load. distinct_cases runs at collection; it reads no record, so it is cheap in every worker.
CASES: list[tuple[str, str]] = []
CASE_IDS: list[str] = []
for _channel in channels.CHANNELS:
    for _i, _value in enumerate(distinct_cases(_channel)):
        CASES.append((_channel, _value))
        CASE_IDS.append(f"{_channel}-{_i}")


def test_every_channel_yields_a_case() -> None:
    """Every channel still yields at least one case, as the monolithic test's `set(channels.CHANNELS)` check asked."""
    assert {c for c, _ in CASES} == set(channels.CHANNELS)


@needs_opa
@pytest.mark.parametrize("channel,value", CASES, ids=CASE_IDS)
def test_the_chain_holds_the_setups_calls_and_the_plans_and_nothing_else(channel, value, box, signed, tmp_path, monkeypatch):
    assert run_leg(0, channel, value, box, signed, tmp_path, monkeypatch) == [], (channel, value)


@needs_opa
def test_a_stand_in_that_runs_one_call_beyond_the_plan_is_reported(box, signed, tmp_path, monkeypatch):
    # A broken run loop that, beside the first call it is handed, runs a fingerprint probe of a port the plan never named.
    real = run.execute
    extra = []

    def execute(call, *args, **kwargs):
        if not extra:
            extra.append(dict({k: v for k, v in call.items() if k != "plan"}, lane="scout", tool="agent-probe", profile="fingerprint", inputs={"scheme": "http", "port": 3001}))
            real(extra[0], *args, **kwargs)
        return real(call, *args, **kwargs)

    monkeypatch.setattr(run, "execute", execute)
    problems = run_leg(0, "platforms", "1.13.2", box, signed, tmp_path, monkeypatch)
    # The run loop binds the extra call to the plan's first rank, as it binds every call it runs for the plan, so the
    # chain shows that rank run twice, and the run loop refuses it, since its inputs differ from that rank's.
    assert len(extra) == 1, extra
    assert len(problems) == 2 and "plan rank 1 a second time" in problems[0], problems
    assert problems[1].startswith("plan rank 1, agent-probe, ended refused") and "differs from plan" in problems[1], problems
