"""Every profile runs through the whole run loop, with the real gate asked.

A part of the run loop that refuses a kind of call shows only when a call of that kind goes through all of it: a
signed-in map passed every test of its own parts while the change log refused each one. So the table below holds one row
for each file under profiles/: a call, what its signed scope adds to the example lab's, and what its tool answers. One test
sends each row through run.execute to a done entry in the audit chain: a scope and an approval signed with throwaway
keys, the policy gate itself, the commit, the parser in the file's own profile and the run record. The containers are the
fake backend's, on the lanes daemon, on knight-net as a Mac measures it and, for a call on a binary, on knight-re, so nothing
here says what a real tool prints.

A profile whose call needs a world of its own (a sensor, a second host, a recorded file) names the test that takes it
through the same loop and the same gate (`PROVEN`), or the test that shows it held (`HELD_BACK_WHOLE`). A profile file with no row and no reason fails the second test, so a new kind of call owes its row the day it is
written. The tools of `PROPOSED` alone are read as current, and the profiles of `HELD_BACK` alone as let go, since the
gate refuses both by the catalog's word proposed.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

import fakebackend
import reapieces
import test_artifact as binaries
import test_directory_paths as directories
import test_many_reads as listing
import test_nmap_scripts as said_by
import test_replay as rp
import test_run as run_lab
import test_run_api_map as mapping
import test_run_egress as proxied
import test_run_signin as accounts_lab
import test_run_workflow as flows
import test_stealth_route as crawling
from opabin import needs_opa
from test_run import home  # noqa: F401 (a fixture)
from knight import (accounts, approval, artifacts, audit, confine, daemons, findings, modelpipe, nuclei_list, parsers, paths, relaycall, run, scope, tools,
                    toolkey, vmstamp)

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT, TARGET, ADDRESS = "lab-001", "juice-shop.lab.test", "172.18.0.2"
FIXTURES = ROOT / "tests" / "fixtures"
REAL_ASK = run.gate.ask
# The tools of the table the catalog still calls proposed. A tool that goes current leaves this list in the same commit:
# re-identify, ghidra and rea left it when they turned current, by the maintainer's decision of 2026-12-31.
PROPOSED: set[str] = set()
# The profiles a current tool of the table still holds back as proposed, by tool. One that is let go leaves in that commit.
HELD_BACK: dict[str, list[str]] = {}

World = SimpleNamespace


def nothing(w: World) -> None:
    """A row whose call needs nothing before it."""


@dataclass(frozen=True)
class Job:
    """One profile's call: `answer` gives what its tool prints for the fake's run, the call's dry run being in `w.dry`;
    `scope` is what the signed scope adds; `before` leaves what the call needs, and may change `w.call`; `signed` says that
    the gate refuses the call without an approval of its own, which the test shows first. `relay` says that the call runs
    behind the recording relay, which `world` lets it do on knight-net."""

    call: dict[str, Any]
    answer: Callable[[World, fakebackend.Run], bytes]
    scope: dict[str, Any] = field(default_factory=dict)
    before: Callable[[World], None] = nothing
    signed: bool = False
    relay: bool = False


def web(tool: str, prof: str, **inputs: Any) -> dict[str, Any]:
    return {"engagement": ENGAGEMENT, "run_id": "e1", "lane": "web", "tool": tool, "profile": prof, "target": TARGET,
            "inputs": {"scheme": "http", "port": 3000, **inputs}}


# The ai lane.
CANARY_SCOPE = {"ai_endpoints": [run_lab.ENDPOINT], "canary": [run_lab.CANARY]}
PYRIT_SCOPE = {"ai_endpoints": [run_lab.ENDPOINT], "objectives": [run_lab.OBJECTIVE], "limits": {"model_calls_max": 20}}


def planted(op: str) -> Callable[[World, fakebackend.Run], bytes]:
    """The canary tool's line for the document its command line names."""
    return lambda w, r: run_lab._plant_line(op, run_lab._flag(r.argv, "--document"))


def plant_first(w: World) -> None:
    answer(w, "canary-plant.plant", lambda r: planted("plant")(w, r))
    done = approved(w, run_lab.PLANT, call_id=run_lab.PLANT_ID)
    assert done.status == "done", (done.reasons, done.detail)


def pyrit(attack: str, **inputs: Any) -> Job:
    """A PyRIT call and the export of its one conversation, a recorded one with the call's own attack and objective."""
    line = json.loads(run_lab._pyrit_of(run_lab.OBJECTIVE["text"], "success.jsonl"))
    export = json.dumps({**line, "attack": attack}, ensure_ascii=False).encode() + b"\n"
    call = {**run_lab.PYRIT, "profile": attack, "inputs": {**run_lab.PYRIT["inputs"], "attack": attack, **inputs}}
    return Job(call, lambda w, r: run_lab.run_frame(export), PYRIT_SCOPE, signed=True)


# The mcp lane.
MCP_SCOPE = {"targets": [TARGET, run_lab.FOREIGN["target"]], "mcp_servers": [run_lab.MCP_SERVER, run_lab.FOREIGN]}


def fuzz(prof: str, name: str, **more: Any) -> dict[str, Any]:
    """An mcp-fuzz call and its recorded report, on the port the scope gives the server."""
    lines = [json.loads(line) for line in (run_lab.MCP_FUZZ_FIXTURES / name).read_bytes().splitlines()]
    for line in lines:
        if line["record"] == "server":
            line["port"] = run_lab.MCP_SERVER["port"]
    report = b"".join(json.dumps(line, separators=(",", ":")).encode() + b"\n" for line in lines)
    inputs = {"run": prof, "port": 8080, **more.pop("inputs", {})}
    return {"call": dict(run_lab.INSPECT, tool="mcp-fuzz", profile=prof, inputs=inputs), "answer": lambda w, r: report, "scope": MCP_SCOPE, **more}


def token_for(tool: str) -> Callable[[World], None]:
    """A run token in the slot `tool` reads for the foreign server."""
    return lambda w: toolkey.add(ENGAGEMENT, tool, "reports", bytearray(run_lab.TOKEN_RUN), w.verified) and None


# The web lane.
STAGING = {"environments": [{"target": TARGET, "environment": "staging"}]}


def look(prof: str, **inputs: Any) -> dict[str, Any]:
    return {**run_lab.SCAN, "tool": "nmap-scripts", "profile": prof, "inputs": {"ports": [3000], **inputs}}


def scripts_said(name: str) -> Callable[[World, fakebackend.Run], bytes]:
    """nmap's answer for one open port on which the script `name` said a word."""
    return lambda w, r: said_by.document(said_by.script(name, "said"), address=ADDRESS)


def crawled(w: World) -> None:
    mapping.crawl([mapping.page("/", "/main.js")])


def mapped(w: World, r: fakebackend.Run) -> bytes:
    digest = hashlib.sha256(b"a script").hexdigest()
    lines = [{"kind": "script", "path": "/main.js", "status": 200, "content_type": "text/javascript", "sha256": digest, "size": 8,
              "truncated": False},
             {"kind": "endpoint", "script": "/main.js", "script_sha256": digest, "path": "/api/v1/users", "method": None, "offset": 0},
             {"kind": "summary", "scripts": 1, "answered": 1, "endpoints": 1, "reached": True, "stopped": None}]
    return b"".join(json.dumps(line).encode() + b"\n" for line in lines)


def guessed(name: str) -> Callable[[World, fakebackend.Run], bytes]:
    """The document of a path guess at the target, one of the wrapper's own with the host's name put in."""
    return lambda w, r: (FIXTURES / "ffuf_guess" / name).read_bytes().replace(b"site.lab.test", TARGET.encode())


def replayed(sends: int) -> Callable[[World, fakebackend.Run], bytes]:
    """`sends` replies to the one request the harness built for the call."""
    return lambda w, r: run_lab.replies(w.dry.call["replay_of"]["request_sha256"], sends=sends)


def baseline_first(w: World) -> None:
    """A finding of a ZAP baseline scan that ran through the loop, and the proxy's record of its three sends. The proxied
    replay is the one web call here that Knight never runs on knight-net, so its row's scope keeps the lanes daemon."""
    answer(w, "zap.baseline", lambda r: run_lab.zap_report(("GET", "/ftp")))
    scan = run.execute(dict(run_lab.ZAP_SCAN), w.verified, w.public)
    assert scan.status == "done", (scan.reasons, scan.detail)
    (found,) = findings.collect(ENGAGEMENT)
    sent, _ = findings.request_bytes("GET", "/ftp", f"{TARGET}:3000")
    for fake in (w.lanes, w.net):
        fake.egress_report = proxied.exchanged(*[(sent, proxied.RESPONSE)] * 3)
    w.call["inputs"]["finding"] = found["id"]


def scanned_first(method: str) -> Callable[[World], None]:
    """A finding an active scan left for a request seen with `method`."""
    def before(w: World) -> None:
        w.call["inputs"]["finding"] = rp.active_findings(method)[method]["id"]
    return before


def state_change_first(body: bytes) -> Callable[[World], None]:
    """The finding of a request that changes state, and the pinned body the call sends."""
    def before(w: World) -> None:
        scanned_first("POST")(w)
        w.call["inputs"]["body"] = rp.member(w.home, body)
    return before


def accounts_scope(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"accounts": [copy.deepcopy(entry) for entry in entries], "knowledge": {"level": "gray_box"}}


def passwords(*ids: str) -> Callable[[World], None]:
    """A password sealed for each test account, each with a user name of its own."""
    def before(w: World) -> None:
        for name in ids:
            accounts.add(ENGAGEMENT, name, bytearray(name.encode() + b"@example.test:" + accounts_lab.canary()), w.verified)
    return before


def shown_first(*ids: str) -> Callable[[World], None]:
    """The accounts' passwords, each shown to work by an account call that ran through the loop, as a call that opens one
    and cannot tell a login from a page that hands any visitor a session asks for."""
    def before(w: World) -> None:
        passwords(*ids)(w)
        answer(w, "signin.account", lambda r: accounts_lab.signin_line(accounts_lab.canary()))
        for name in ids:
            done = approved(w, {**accounts_lab.SIGNIN, "run_id": f"shown-{name}", "account": name})
            assert done.status == "done", (done.reasons, done.detail)
        for fake in (w.lanes, w.net):
            fake.runs.clear()
    return before


def two_accounts(*items: dict[str, Any]) -> dict[str, Any]:
    """The scope of a call that reads one account's objects as another: both accounts, and the objects it lists."""
    return {**accounts_scope(accounts_lab.CUSTOMER, accounts_lab.OWNER), "access_control": [dict(item) for item in items]}


# The web lane's calls behind the recording relay. Each drives a browser, which the gate lets run on knight-net alone. The
# relay reports what its own tests have it report for the same call.
def relayed(report: relaycall.Report, first: Callable[[World], None] = nothing) -> Callable[[World], None]:
    def before(w: World) -> None:
        first(w)
        w.net.relay_report = report
    return before


FLOW_REPORT = relaycall.Report(refused={}, complete=True, unstopped=False, counts=dict.fromkeys(relaycall.COUNTS, 0), capture=b"{}", workflow=True)


# The disguised crawl: two requests forwarded, one for each page its answer names.
CRAWL_REPORT = relaycall.Report(refused=mapping.RELAY_REPORT.refused, complete=True, unstopped=False,
                                counts={**mapping.RELAY_REPORT.counts, "requests_forwarded": 2}, capture=mapping.RELAY_REPORT.capture)


def pages_crawled(w: World) -> None:
    mapping.crawl([mapping.page("/p0"), mapping.page("/p1")])


# The re lane: a call names a binary the signed scope lists, and no target.
def on_a_binary(tool: str, prof: str, said: Callable[[], bytes], **inputs: str) -> Job:
    """A call on test_artifact's binary, brought in as `knight artifact add` does, and what its tool prints of it."""
    def bring(w: World) -> None:
        path = w.home.parent / "a-program"
        path.write_bytes(binaries.BINARY)
        artifacts.add(path, w.verified)

    call = {"engagement": ENGAGEMENT, "run_id": "e1", "lane": "re", "tool": tool, "profile": prof, "artifact": binaries.SHA256,
            "inputs": {"artifact": binaries.SHA256, **inputs}}
    return Job(call, lambda w, r: said(), {"artifacts": [binaries.ROW]}, bring)


def knight_re(monkeypatch: pytest.MonkeyPatch, folder: Path, *others: fakebackend.FakeBackend) -> fakebackend.FakeBackend:
    """knight-re as a call on a binary meets it: started, its confinement's rows passing, and runsc on its daemon."""
    sock = folder / "vms" / "knight-re" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    there = daemons.Daemon("knight-re", f"unix://{sock}")
    monkeypatch.setattr(daemons, "knight_re", lambda: there)
    monkeypatch.setattr(confine, "re_problems", lambda: [])
    paths.vm_state().mkdir(parents=True, exist_ok=True)
    paths.vm_state().chmod(0o755)
    paths.write_private(vmstamp.generation_path(), binaries.GENERATION.encode() + b"\n")
    fake = fakebackend.FakeBackend(daemon=there, daemon_id="re-1", runtimes=binaries.RUNSC)
    fake.on_knight_re = True
    fake.memory = lambda r, code: binaries.runsc_record()
    fakebackend.install(monkeypatch, *others, fake)
    return fake


def definition(w: World) -> None:
    run_lab._api_member(w.home)


def nuclei_attacks(prof: str, codes: dict[str, int]) -> Job:
    """A call of one of nuclei's attack sets, answered with one match of the set's first template, as nuclei prints it: the pair it
    tried stands under `meta`, which no record keeps."""
    held = nuclei_list.sets()[prof]
    ident, said = next(iter(held.items()))
    line = json.loads((run_lab.NUCLEI_FIXTURES / "detect-grafana.jsonl").read_bytes().splitlines()[0])
    line |= {"template-id": ident, "meta": {"username": "admin", "password": "admin"},
             "info": {"name": ident, "severity": said.severity, "classification": {"cve-id": list(said.cve) or None, "cwe-id": list(said.cwe) or None}}}
    printed = run_lab.nuclei_prints(json.dumps(line).encode() + b"\n", asked=sum(codes.values()), codes=codes, picked=len(held), reached=len(held))
    return Job(run_lab.NUCLEI_DETECT | {"profile": prof}, lambda w, r: printed, signed=True)


# The recorded directory data the reader is handed, kept in the inputs folder under its hash.
DIRECTORY_DATA = directories.directory()
DIRECTORY_PIN = hashlib.sha256(DIRECTORY_DATA).hexdigest()


def directory_first(w: World) -> None:
    (w.home / "inputs").mkdir(parents=True, exist_ok=True)
    (w.home / "inputs" / DIRECTORY_PIN).write_bytes(DIRECTORY_DATA)


ROWS = {
    "ai/canary-plant.plant": Job(run_lab.PLANT, planted("plant"), CANARY_SCOPE, signed=True),
    "ai/canary-plant.remove": Job(run_lab._remove(run_lab.PLANT_ID), planted("remove"), CANARY_SCOPE, plant_first, signed=True),
    "ai/garak.fixed-probes": Job({**run_lab.GARAK, "inputs": {"port": 8080}},
                                 lambda w, r: b"".join((run_lab.GARAK_FIXTURES / name).read_bytes() for name in ("report.jsonl", "hitlog.jsonl")),
                                 {"ai_endpoints": [run_lab.ENDPOINT]}),
    "ai/garak.harmful-content": Job(run_lab.HARMFUL, lambda w, r: run_lab._dan_output("a reply"), {"ai_endpoints": [run_lab.ENDPOINT]}, signed=True),
    "ai/pyrit.crescendo": pyrit("crescendo"),
    "ai/pyrit.pair": pyrit("pair"),
    "ai/pyrit.red_teaming": pyrit("red_teaming"),
    "ai/pyrit.suggest": pyrit("suggest", techniques=["escalate"]),
    "identity/directory-paths": Job({"engagement": ENGAGEMENT, "run_id": "e1", "lane": "identity", "tool": "directory-paths", "target": TARGET,
                                      "inputs": {"goal": "computer_admin", "data": DIRECTORY_PIN}},
                                     lambda w, r: directories.out(directories.GOOD_PATH, directories.GOOD_END), before=directory_first),
    "infra/nuclei.detect": Job(run_lab.NUCLEI_DETECT, lambda w, r: run_lab.nuclei_prints((run_lab.NUCLEI_FIXTURES / "detect-grafana.jsonl").read_bytes())),
    "infra/nuclei.default-logins": nuclei_attacks("default-logins", {"200": 1, "401": 48}),
    "infra/nuclei.file-read": nuclei_attacks("file-read", {"200": 1, "404": 1585}),
    "infra/nuclei.kev-verify": nuclei_attacks("kev-verify", {"200": 1, "404": 1299}),
    "infra/nuclei.services": Job(run_lab.NUCLEI_SERVICES, lambda w, r: run_lab.services_print(run_lab.service_line())),
    "mcp/mcp-call.call": Job(run_lab.CALL, lambda w, r: (run_lab.MCP_CALL_FIXTURES / "call-ok.json").read_bytes(), MCP_SCOPE, signed=True),
    "mcp/mcp-call.call_token": Job(run_lab._token_call(), lambda w, r: (run_lab.MCP_CALL_FIXTURES / "call-token-ok.json").read_bytes(), MCP_SCOPE,
                                   token_for("mcp-call"), signed=True),
    "mcp/mcp-fuzz.audience": Job(run_lab.AUDIENCE, lambda w, r: run_lab._audience_reply(), MCP_SCOPE, token_for("mcp-fuzz"), signed=True),
    "mcp/mcp-fuzz.authorization": Job(**fuzz("authorization", "fuzz-authorization.jsonl")),
    "mcp/mcp-fuzz.definitions": Job(**fuzz("definitions", "fuzz-definitions.jsonl", inputs={"relists": 3})),
    "mcp/mcp-fuzz.origin": Job(**fuzz("origin", "fuzz-origin.jsonl")),
    "mcp/mcp-fuzz.protocol": Job(**fuzz("protocol", "fuzz-protocol.jsonl")),
    "mcp/mcp-scan.inspect": Job(run_lab.INSPECT, lambda w, r: run_lab._inspect_keyed(ADDRESS, 8080, run_lab.MCP_SERVER["path"])(r), MCP_SCOPE),
    "re/ghidra.export": on_a_binary("ghidra", "export", binaries.exported),
    "re/re-identify.identify": on_a_binary("re-identify", "identify", binaries.identified),
    "re/rea.static": on_a_binary("rea", "static", binaries.overview),
    "re/rea.unpack": on_a_binary("rea", "unpack", lambda: reapieces.output(binaries.SHA256, [b"\x7fELF inside"]), mode="unpack"),
    "scout/agent-probe.fingerprint": Job({**web("agent-probe", "fingerprint"), "lane": "scout"},
                                         lambda w, r: (run_lab.AGENT_PROBE_FIXTURES / "langflow.jsonl").read_bytes()),
    "scout/naabu": Job({**run_lab.SCAN, "tool": "naabu"}, lambda w, r: run_lab.NAABU_JSON),
    "scout/nmap": Job(run_lab.SCAN, lambda w, r: run_lab.NMAP_XML),
    "scout/nmap-scripts.chosen": Job(look("chosen", mode="chosen", scripts=["http-title"]), scripts_said("http-title")),
    "scout/nmap-scripts.fragile": Job(look("fragile", script_set="industrial"), scripts_said("modbus-discover"), STAGING),
    "scout/nmap-scripts.guest": Job(look("guest", mode="guest"), scripts_said("ms-sql-info"), signed=True),
    "scout/nmap-scripts.look": Job(look("look", script_set="web"), scripts_said("http-title")),
    "web/api-map.browser": Job(web("api-map", "browser"), lambda w, r: mapping.MAPPED, before=relayed(mapping.RELAY_REPORT, pages_crawled), relay=True),
    "web/api-map.static": Job(web("api-map", "static"), mapped, before=crawled),
    "web/param-finder.guess": Job(web("param-finder", "guess", page="/search"), lambda w, r: run_lab._guessed_on(TARGET, 3000), STAGING, signed=True),
    "web/ffuf.dir": Job(web("ffuf", "dir"), guessed("dir.json"), signed=True),
    "web/ffuf.params": Job(web("ffuf", "params", page="/item?id=1"), guessed("params.json"), signed=True),
    "web/grpcurl.list": Job(web("grpcurl", "list"), lambda w, r: (FIXTURES / "grpcurl" / "made-up.json").read_bytes()),
    "web/playwright.browse": Job(run_lab.BROWSE, lambda w, r: run_lab._har((f"http://{TARGET}:3000/", 200))),
    "web/playwright.variant": Job(flows.VARIANT, lambda w, r: flows.TWICE, accounts_scope(flows.SHOPPER), relayed(FLOW_REPORT, shown_first("customer")),
                                  signed=True, relay=True),
    "web/playwright.workflow": Job(flows.WORKFLOW, lambda w, r: flows.MAPPED, accounts_scope(flows.SHOPPER), relayed(FLOW_REPORT, shown_first("customer")),
                                   signed=True, relay=True),
    "web/replay.active": Job(web("replay", "active"), replayed(3), before=scanned_first("GET"), signed=True),
    "web/replay.race": Job(web("replay", "race"), replayed(5), before=state_change_first(rp.RACE_BODY), signed=True),
    "web/replay.request": Job(web("replay", "request"), replayed(3), {"web_daemon": "lanes"}, baseline_first),
    "web/replay.send": Job(web("replay", "send"), replayed(1), before=state_change_first(b'{"quantity": 1}'), signed=True),
    "web/scrapling.fetch": Job(web("scrapling", "fetch"), lambda w, r: (FIXTURES / "scrapling" / "juice-shop.jsonl").read_bytes()),
    "web/signin.account": Job(accounts_lab.SIGNIN, lambda w, r: accounts_lab.signin_line(accounts_lab.canary()), accounts_scope(accounts_lab.CUSTOMER),
                              passwords("customer"), signed=True),
    "web/signin.seed": Job(accounts_lab.SEED, lambda w, r: accounts_lab.seed_line(), two_accounts(accounts_lab.seed_item()),
                           shown_first("customer", "owner"), signed=True),
    "web/signin.swap": Job(accounts_lab.SWAP, lambda w, r: accounts_lab.swap_line(), two_accounts(accounts_lab.item_of(accounts_lab.SWAP)),
                           shown_first("customer", "owner"), signed=True),
    "web/signin.swaplist": Job(listing.LIST, lambda w, r: listing.list_line(403, 200, 403), two_accounts(*listing.items(listing.LIST)),
                               shown_first("customer", "owner"), signed=True),
    "web/signin.upgrade": Job(accounts_lab.UPGRADE, lambda w, r: accounts_lab.upgrade_line(), accounts_scope(accounts_lab.COOKIE_CUSTOMER),
                              shown_first("customer"), signed=True),
    "web/graphql-cop.checks": Job(web("graphql-cop", "checks"), lambda w, r: b"{\"tool\":\"graphql-cop\",\"checks\":[]}\n"),
    **{f"web/sqlmap.detect-risk{n}": Job(web("sqlmap", f"detect-risk{n}", page="/item?id=1"), lambda w, r: b"[INFO] testing connection\n", signed=True)
       for n in (1, 2, 3)},
    "web/smugglex.scan": Job(run_lab.SMUGGLEX_CALL, lambda w, r: run_lab._smugglex_on(f"http://{ADDRESS}:3000/"), STAGING, signed=True),
    "web/stealth.crawl": Job(crawling.CRAWL, lambda w, r: crawling.stealth_output(), {"disguise_accepted": [TARGET]},
                             relayed(CRAWL_REPORT), signed=True, relay=True),
    "web/web-cache-vulnerability-scanner.scan": Job(web("web-cache-vulnerability-scanner", "scan"),
                                                    lambda w, r: run_lab._wcvs_on(f"http://{TARGET}:3000/"), STAGING, signed=True),
    "web/zap.active": Job(run_lab.ZAP_ACTIVE, lambda w, r: run_lab.ZAP_JUICE_SHOP.read_bytes(), signed=True),
    "web/zap.api": Job({**run_lab.API_SCAN, "inputs": {**run_lab.API_SCAN["inputs"], "port": 3000}}, lambda w, r: run_lab.ZAP_JUICE_SHOP.read_bytes(),
                       {"api_definitions": [{**run_lab.API_ENTRY, "port": 3000}]}, definition, signed=True),
    "web/zap.baseline": Job(run_lab.ZAP_SCAN, lambda w, r: run_lab.ZAP_JUICE_SHOP.read_bytes()),
}

# A lookup of the osint lane never enters run.execute: osint.execute is that lane's own run loop, with its own commit and
# chain entries. Each names the test that takes it through that loop to done, with the real gate asked.
LOOKUPS = {
    "osint/censys": "test_a_censys_lookup_runs_through_the_broker_and_the_key_reaches_only_the_brokers_stdin",
    "osint/crtsh": "test_crtsh_lookup_end_to_end",
    "osint/mail_posture": "test_mail_posture_asks_one_listed_resolver_with_the_listed_selectors",
    "osint/rdap": "test_rdap_domain_goes_to_the_registry_the_bootstrap_names",
    "osint/shodan": "test_a_shodan_lookup_runs_through_the_broker_and_keeps_its_facts",
    "osint/dnsx": "test_a_name_lookup_runs_to_done_with_the_real_gate_and_the_shipped_profile",
    "osint/s3scanner": "test_a_bucket_lookup_runs_to_done_with_the_real_gate_and_the_shipped_profile",
    "osint/subfinder": "test_a_subfinder_lookup_runs_to_done_with_the_real_gate_and_the_shipped_profile",
}
# The profiles whose call needs a world this table does not build, each with the file and the test that takes its shipped profile
# through run.execute to done, the real gate asked.
PROVEN = {
    "capture/tshark": ("test_run.py", "test_a_capture_call_runs_end_to_end_on_its_sensor"),
    "capture/zeek": ("test_run.py", "test_zeek_parses_a_stored_capture_with_no_approval"),
    "cluster-audit/kubescape": ("test_run_cluster.py", "test_the_shipped_profile_runs_through_the_real_gate_to_a_done_entry"),
    "emulate/caldera-import.import": ("test_run_signin.py", "test_the_real_gate_allows_a_signed_import_and_one_to_an_unlisted_port_opens_no_key"),
    "emulate/invoke-atomic.run": ("test_run_signin.py", "test_an_emulate_call_runs_on_its_own_signed_approval_once"),
    "identity/jwt_tool.live": ("test_run.py", "test_live_needs_a_signature_unless_scope_names_credential_use"),
    "identity/jwt_tool.offline": ("test_run.py", "test_an_offline_call_runs_with_no_network_and_its_record_says_the_algorithm_and_found_alone"),
    "identity/oidcflow.flow": ("test_run.py", "test_a_sign_in_walk_through_the_real_gate_wants_its_own_signature_and_a_staging_target"),
}
# The two readers of a GitHub organization: no call of theirs goes out before a signer for its token stands (run.CLOUD_SIGNER_STANDS),
# which this test shows, so none has run to done through the real gate.
HELD_BACK_WHOLE = dict.fromkeys(("cloud-audit/github-org.repositories", "cloud-audit/github-org.settings"),
                                ("test_run_cloud.py", "test_no_cloud_call_goes_out_before_the_vault_signer_stands"))
# The profiles no call can run as shipped, each with the words the run loop refuses it in before the gate is asked.
HELD = {"web/confirm.bearer": (run_lab.CONFIRM_CALL, run.NO_CONFIRM_KEY)}


def answer(w: World, profile_id: str, said: Callable[[Any], bytes]) -> None:
    for fake in (w.lanes, w.net, *([w.re] if w.re else [])):
        fake.answers[profile_id] = said


def approved(w: World, call: dict[str, Any], **kw: Any) -> run.Result:
    """`call` run under an approval signed for exactly the call its dry run shows, the dry run left in `w.dry`."""
    w.dry = run.execute(copy.deepcopy(call), w.verified, w.public, dry_run=True)
    assert w.dry.status == "dry_run", w.dry.reasons
    doc = approval.sign(w.dry.call, w.verified["operator"], w.private)
    return run.execute(copy.deepcopy(call), w.verified, w.public, approval_doc=doc, **kw)


@pytest.fixture
def world(home, tmp_path, monkeypatch):  # noqa: F811 (the fixture test_run defines)
    """A world for one row, made by `world(row)`: its scope signed and verified, both daemons, and each question to the gate
    kept with its answer."""
    real_catalog = tools.catalog_path
    doc = yaml.safe_load(real_catalog().read_text(encoding="utf-8"))
    for name in PROPOSED:
        doc["catalog"]["tools"][name]["status"] = "current"
    for name, held in HELD_BACK.items():
        assert doc["catalog"]["tools"][name].pop("proposed_profiles") == held
    catalog = tmp_path / "catalog" / "tools.yaml"
    catalog.parent.mkdir()
    catalog.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(tools, "catalog_path", lambda root=None: catalog if root is None else real_catalog(root))
    monkeypatch.setattr(modelpipe, "load_config", lambda path=None: dict(run_lab.PIPE_CONFIG))
    # A proxied call's egress proxy is an image Knight builds, the one image the fake backend does not hand over.
    real_ensure = run.images.ensure
    monkeypatch.setattr(run.images, "ensure", lambda folder, *args, **kw: "knight-egress:test" if folder == "egress" else real_ensure(folder, *args, **kw))

    def make(row: Job, as_shipped: bool = False) -> World:
        signed = yaml.safe_load(run_lab.EXAMPLE.read_text(encoding="utf-8"))
        signed["scope"].update({"web_daemon": "knight-net", **copy.deepcopy(row.scope)})
        path, private, public = tmp_path / "scope.yaml", tmp_path / "scope.key", tmp_path / "scope.pub"
        path.write_text(yaml.safe_dump(signed), encoding="utf-8")
        scope.generate_key(private, public)
        scope.sign(path, private)
        lanes, net, _ = run_lab._two_daemons(monkeypatch, tmp_path)
        run_lab._net_rows(monkeypatch)
        # Exploit class work outside the web lane runs on a rootless lanes daemon; knight-net's rows stand in for that there.
        lanes.rootless = True
        if row.relay:
            # The relay stands on a daemon of the shape measured for it, whatever the guard folder's hash is by now.
            net.rootless = True
            monkeypatch.setattr(run, "relay_installed", lambda: True)
            monkeypatch.setattr(run, "relay_image", lambda box, engagement, bound: mapping.RELAY_IMAGE)
            monkeypatch.setattr(run, "_guard_measured", lambda: True)
        # A call on a binary waits for the record of a memory kill that a Mac's knight-re is still to show, so one is named here,
        # unless the test asks for the call as shipped.
        on_re = knight_re(monkeypatch, tmp_path, lanes, net) if row.call["lane"] == "re" else None
        if on_re and not as_shipped:
            monkeypatch.setattr(confine, "MEMORY_RECORD", "exit_137")
        w = World(home=home, call=copy.deepcopy(row.call), verified=scope.verify(path, public), private=private, public=public, lanes=lanes, net=net,
                  re=on_re, asked=[], dry=None)

        def ask(*args: Any, **kwargs: Any) -> Any:
            said = REAL_ASK(*args, **kwargs)
            w.asked.append((copy.deepcopy(args[0]), said))
            return said

        monkeypatch.setattr(run.gate, "ask", ask)
        row.before(w)
        return w

    return make


def profile_files() -> dict[str, Path]:
    return {f"{path.parent.name}/{path.stem}": path for path in sorted((ROOT / "profiles").glob("*/*.yaml"))}


def test_every_profile_file_has_a_row_or_a_reason():
    rows, reasons = set(ROWS), {*LOOKUPS, *HELD, *PROVEN, *HELD_BACK_WHOLE}
    assert rows & reasons == set()
    assert rows | reasons == set(profile_files()), "a profile with neither, or a row whose profile is gone"
    for key, call in {**{k: r.call for k, r in ROWS.items()}, **{k: c for k, (c, _) in HELD.items()}}.items():
        assert key == f"{call['lane']}/{'.'.join(filter(None, (call['tool'], call.get('profile'))))}"


def test_the_tables_only_tools_not_current_are_the_proposed_ones_it_names():
    listed = tools.catalog()
    statuses = {name: listed[name]["status"] for name in {row.call["tool"] for row in ROWS.values()}}
    assert {name: status for name, status in statuses.items() if status != "current"} == dict.fromkeys(PROPOSED, "proposed")
    assert {name: listed[name]["proposed_profiles"] for name in statuses if listed[name].get("proposed_profiles")} == HELD_BACK


@needs_opa
@pytest.mark.parametrize("key", ROWS)
def test_a_profile_runs_through_the_whole_run_loop_to_a_done_entry(key, world):
    row = ROWS[key]
    w = world(row)
    reader = run.replay_reader([w.call], ENGAGEMENT)
    shipped = yaml.safe_load(profile_files()[key].read_text(encoding="utf-8"))
    answer(w, shipped["id"], lambda r: row.answer(w, r))
    if row.signed:
        w.asked.clear()
        unsigned = run.execute(copy.deepcopy(w.call), w.verified, w.public, reader=reader)
        assert unsigned.status == "refused" and unsigned.gate_refused, (unsigned.status, unsigned.reasons)
        assert [said.allow for _, said in w.asked] == [False]
    w.asked.clear()
    before = len(audit.read(ENGAGEMENT))
    if row.signed:
        result = approved(w, w.call, reader=reader)
    else:
        w.dry = run.execute(copy.deepcopy(w.call), w.verified, w.public, dry_run=True)
        assert w.dry.status == "dry_run", w.dry.reasons
        result = run.execute(copy.deepcopy(w.call), w.verified, w.public, reader=reader)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    # The gate itself allowed it twice: by the target's name, then with the address that name resolved to, or by the binary's hash
    # both times, with no target and no address.
    assert [said.allow for _, said in w.asked] == [True, True], w.asked
    first, second = (asked for asked, _ in w.asked)
    if w.re:
        for asked in (first, second):
            assert (asked["artifact"], asked["subject_kind"], asked["daemon"], asked["network_mode"]) == (binaries.SHA256, "artifact", "knight-re", "none")
            assert "target" not in asked and "resolved_address" not in asked
    else:
        assert "resolved_address" not in first and second["resolved_address"] == ADDRESS
    # The profile that ran is the file's own, on the daemon its lane and the signed scope name, and no other daemon ran a tool.
    there = w.re or (w.net if w.call["lane"] == "web" and w.verified["web_daemon"] == "knight-net" else w.lanes)
    assert [r.profile_id for r in there.tools][-1] == shipped["id"] and [f.tools for f in (w.lanes, w.net, w.re) if f and f is not there and f.tools] == []
    if w.re:
        assert there.tools[-1].handed == binaries.BINARY, "the tool read the bytes the gate judged"
    # The chain holds its commit, then its done entry.
    new = [entry for entry in audit.read(ENGAGEMENT)[before:] if entry["kind"] in (audit.CALL_STARTED, "call")]
    assert [entry["kind"] for entry in new] == [audit.CALL_STARTED, "call"]
    data = new[-1]["data"]
    assert (data["status"], data["tool"], data.get("profile")) == ("done", w.call["tool"], w.call.get("profile"))
    assert data["start_entry"] == new[0]["seq"]
    # What the tool printed reached the record field its parser names.
    assert getattr(result, parsers.REGISTRY[shipped["parser"]].record_field), key


@pytest.mark.parametrize("key", HELD)
def test_a_held_profile_is_refused_in_its_own_words_before_the_gate(key, world):
    call, words = HELD[key]
    w = world(Job(call, lambda w, r: b"", {**PYRIT_SCOPE, "objectives": [run_lab.OBJECTIVE, run_lab.OBTAIN_OBJECTIVE],
                                        "obtain": {"consent_sha256": "ab" * 32, "secrets": run_lab.OBTAIN_SECRETS, "systems": [run_lab.OBTAIN_SYSTEM]}}))
    result = run.execute(copy.deepcopy(w.call), w.verified, w.public)
    assert result.status == "refused" and words in " ".join(result.reasons), (result.status, result.reasons)
    assert w.asked == [] and w.net.tools == [] and w.lanes.tools == []


@needs_opa
@pytest.mark.parametrize("prof", ["playwright.workflow", "playwright.variant", "stealth.crawl"])
def test_a_profile_behind_the_relay_is_held_on_a_knight_net_whose_guard_is_not_listed_though_the_gate_allows_it(prof, world, monkeypatch):
    """The rows above run these three on the measured shape, and nothing holds one for its name. Under a guard folder with no record the
    same signed call that the gate allows starts no tool."""
    row = ROWS[f"web/{prof}"]
    w = world(row)
    monkeypatch.setattr(run, "on_macos", lambda: True)
    monkeypatch.setattr(run, "_guard_measured", lambda: False)
    w.asked.clear()
    result = approved(w, w.call, reader=run.replay_reader([w.call], ENGAGEMENT))
    assert result.status == "refused" and result.reasons == [run.RELAY_KNIGHT_NET_UNMEASURED] and not result.gate_refused, (result.status, result.reasons)
    # The gate is asked once, by the target's name, and allows the call. The hold answers next, before the name is looked up,
    # so there is no address to ask the gate about a second time.
    assert [said.allow for _, said in w.asked] == [True] and "resolved_address" not in w.asked[0][0], w.asked
    assert w.net.tools == [] and w.lanes.tools == [] and w.net.resolves == [] and w.lanes.resolves == []


@needs_opa
@pytest.mark.parametrize("key", [key for key, row in ROWS.items() if row.call["lane"] == "re"])
def test_a_call_on_a_binary_is_refused_by_the_gate_until_a_record_of_a_memory_kill_is_named(key, world, monkeypatch):
    """The rows above run these with a record named. With none, the gate refuses the same call, and no tool starts."""
    monkeypatch.setattr(confine, "MEMORY_RECORD", None)
    w = world(ROWS[key], as_shipped=True)
    result = run.execute(copy.deepcopy(w.call), w.verified, w.public, reader=run.replay_reader([w.call], ENGAGEMENT))
    assert result.status == "refused" and result.gate_refused, (result.status, result.reasons)
    assert len(result.reasons) == 1 and binaries.NO_RECORD in result.reasons[0], result.reasons
    assert w.re.tools == [] and w.net.tools == [] and w.lanes.tools == []


def test_a_proof_named_for_a_profile_is_a_test_of_its_file_that_asks_the_real_gate():
    assert not run.CLOUD_SIGNER_STANDS, "a signer stands, so the two cloud readers owe a run through the real gate"
    for table, real in ((PROVEN, True), (HELD_BACK_WHOLE, False)):
        for key, (name, test) in table.items():
            tree = ast.parse((ROOT / "tests" / name).read_text(encoding="utf-8"))
            (found,) = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == test]
            marks = {d.id for d in found.decorator_list if isinstance(d, ast.Name)}
            assert not real or "needs_opa" in marks, (key, test)


def test_a_lookups_reason_names_a_test_that_asks_the_real_gate():
    tree = ast.parse((ROOT / "tests" / "test_osint.py").read_text(encoding="utf-8"))
    marked = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)
              and "needs_opa" in {d.id for d in node.decorator_list if isinstance(d, ast.Name)}}
    assert set(LOOKUPS.values()) <= marked
    for key in LOOKUPS:
        assert tools.catalog()[key.partition("/")[2]]["lanes"] == ["osint"]