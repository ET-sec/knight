"""The live test of smugglex and the Web Cache Vulnerability Scanner (WCVS) on the staging lab.

The lab comes up with its staging profile (livelab.staging_profile), which starts the edge, the cache and the origin of
lab/staging/server.py and removes those three, and only those, when the module ends. lab/answers/staging.yaml is the
answer key: smugglex reports CL.TE on the edge's weak port, 8080, and nothing on its clean port, 8081; WCVS passes its
key check on 8080 and reports the unkeyed header on /, the one URL its profile reaches. On 8082, whose front page changes with
each answer and is never kept, Knight's own cache deception check finds that the cache keeps the page under a file's name, and on
8080 it says that the front page itself is kept.

Each tool runs in its real built image, installed by the one real install of this process (livelab.installed_tools) and
found with images.ensure, in the network namespace of Knight's egress guard, open to the edge's address and the one
port of the call alone, with the limits its profile names, as tests/live/test_zap_api_live.py runs the active image, in
two ways:

- By hand, with the flags its profile's template gives, at the scope's default rate, on any machine with Docker. The
  edge is named by its address, read with docker inspect, never by a name, so the guard is what is tested and not the
  name lookup.
- smugglex, and the cache scanner on 8082, through `knight run`, from the signed approval to the finding (through_a_signed_run), on knight-net, where alone the
  gate lets either tool run. On Linux knight-net is CI's stand-in, the lanes daemon beside the root-owned runner marker
  (tests/test_m3b_exit.py `knight_net`). On a Mac the real knight-net starts Juice Shop alone and no staging service, so
  these tests skip there: they show the run path and say nothing of a Mac. The same function runs in every unit shard on
  the fake container backend, which answers with the reports recorded in the lab.

How each case is asserted:

- smugglex: its report goes through parse.smugglex_json_v1, and every check ran. On 8080 the key's CL.TE is read by the
  probe, not by smugglex's word for it: a vulnerable check whose payload has Transfer-Encoding: chunked
  and a Content-Length shorter than its chunked body that ends inside a chunk, the CL.TE timing probe,
  which smugglex 0.4.0 names te-cl; its cl-te check, the TE.CL probe, is not vulnerable. On 8081 no record is
  vulnerable. Each check's verdict and confidence, cl-edge's low-confidence report among them, goes in the run's
  record and is asserted no further.
- WCVS: the wrapper (containers/wcvs/cache.py) exits 0 only when its key check passed and WCVS left a finished report, or when
  Knight's own deception check asked for its paths, so on 8080, where it asks for none, exit 0 and
  the proxy's counts line are the key check. Its report goes through parse.wcvs_json_v1. The wrapper hands WCVS one URL,
  the edge's root, with no crawl, and a record keeps no path, only the technique, so the case is read by the technique
  WCVS reports it under: the unkeyed header as a vulnerable forwarding or headers record that counts a reflection. On 8082 the
  scanner itself never runs, since the cache does not keep the front page, and the one record is Knight's own check's.
- The guard's own address sends nothing to cache.lab.test or origin.lab.test: while each tool runs, the guard's `OUTPUT` `DROP`
  policy takes no IPv4 packet, the guard lets out no IPv6 connection, and it lets out at least one IPv4 connection to
  the edge (guard.counts). The IPv6 packets the policy drops, the container's own neighbour and router traffic, go in
  each run's record and are not held to 0. Where a capture witness
  runs (each of CI's lab jobs), it must show no packet from the guard's address to the cache's or the origin's.
- The order: the cache scanner first, then smugglex on the clean port, then on the weak
  port at the profile's longest timeout, 10 seconds. After the weak port's smuggling probes comes nothing but the
  same probes again through `knight run`.
- The proxy's counts show every request WCVS sent carried a knightcb: each forwarded request is counted as one whose
  knightcb was kept or added, and no request was refused for its buster.

A run's record, each smugglex check's verdict and confidence and each tool's guard counts, IPv6 drops among them, is
written as lines to the job's log through pytest's terminal reporter, which a green CI run keeps, and to
reports/ as smugglex-<port>.checks.json and <run>.counts.json.

Each raw report is written to the test's own temporary folder, reports/, so a run on a workstation leaves the bytes the
fixtures tests/fixtures/smugglex/lab.json and tests/fixtures/wcvs/lab.json are recorded from. tests/fixtures/wcvs/lab-deception-six.json
is the output of the built image on 8082, by hand on a network with no way out, and lab-deception.json beside it that of the image
before, which asked for no path a third time.

The same two runs over https, and the two certificates that end a call, are tests/live/test_smuggle_cache_https_live.py, which
runs in lab-7 too and takes through_a_signed_run and the checks of a run from here.

Opt in with KNIGHT_LAB_TESTS=1; the capture test also needs KNIGHT_WITNESS_PCAP, which each of CI's lab jobs records
(this module runs in lab-7, and ran in lab-6, lab-5 and lab-3 before).
"""

from __future__ import annotations

import contextlib
import hashlib
import html
import json
import os
import re
import shutil
import sys
import types
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

import conftest
import fakebackend
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import witness
from knight import audit, changelog, cli, daemons, findings, guard, images, lab, parse, profile, records, report, scope
from knight import run as run_loop
from knight.verify import web_checks
from opabin import needs_opa
from test_m3b_exit import approve, call_entries, knight_net  # noqa: F401 - staged_net asks for knight_net by name
# The capture witness's fixtures and its flush through a canary, from the module that holds them.
from test_witness_live import canary, flush, pcap  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
# The unit shards never set KNIGHT_LAB_TESTS, so they never reach capture_path, which raises on CI when no capture is named.
captured = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP); CI's lab jobs record one, a workstation does not",
)

ANSWERS = yaml.safe_load((ROOT / "lab" / "answers" / "staging.yaml").read_text(encoding="utf-8"))
EDGE = ANSWERS["host"]
# The two ports this module runs smugglex on; the ports with one more fault each are tests/live/test_staging_faults_live.py's.
SMUGGLING = {case["port"]: case["finding"] for case in ANSWERS["smuggling"]["cases"] if case["port"] in (8080, 8081)}
CACHE = {case["path"]: case["finding"] for case in ANSWERS["cache"]["cases"]}
CACHE_PORT = ANSWERS["cache"]["port"]
DECEPTION = {case["port"]: case["finding"] for case in ANSWERS["deception"]["cases"]}
(CHANGING_PORT,) = (port for port, finding in DECEPTION.items() if finding == "found")
# The techniques a record of the cache finding is reported under, and the count it adds to (parse.WCVS_REASONS).
CACHE_FINDINGS = {"unkeyed header": ({"forwarding", "headers"}, "reflected")}
COUNTS = re.compile(r"cache: proxy own_checks=\d+ key_checks=(\d+) looks=\d+ connects=(\d+) forwarded=(\d+) buster_added=(\d+) buster_kept=(\d+) "
                    r"refused=(\d+) upstream_failed=(\d+)((?: refused_[a-z_]+=\d+)*)")
# The scope's default rate: livelab's scopes set no limits.
RATE = profile.DEFAULT_RATE


def _profile(name: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / "profiles" / "web" / f"{name}.scan.yaml").read_text(encoding="utf-8"))


SMUGGLEX = _profile("smugglex")
WCVS = _profile("web-cache-vulnerability-scanner")


@dataclass(frozen=True)
class Staging:
    """The three staging services' IPv4 addresses on the lab network, read with docker inspect."""
    edge: str
    cache: str
    origin: str


@dataclass(frozen=True)
class Run:
    """One tool run behind the guard: its exit code, standard output and error, the guard's counts before and after,
    the guard's address and the run's window on the test's clock."""
    rc: int
    stdout: bytes
    stderr: str
    before: guard.Counts
    after: guard.Counts
    guard_address: str
    start_ns: int
    end_ns: int


# Each tool runs once per process and port; every test of it reads the same run.
_RUNS: dict[str, Run] = {}


def address_of(container: str) -> str:
    """The container's IPv4 address on the lab network, from docker inspect; never a name."""
    out = livelab.docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container)
    assert out.returncode == 0 and out.stdout.strip(), f"docker inspect {container} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


@pytest.fixture(scope="module")
def staging(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Staging]:
    """The staging profile up once for the module, and its services removed after it. The start and the removal each run
    under a home of their own (livelab.module_home), since pytest sets this fixture up before tests/conftest.py's
    private home, and the tests run under theirs."""
    started = contextlib.ExitStack()
    with livelab.module_home(tmp_path_factory, "staging"):
        started.enter_context(livelab.staging_profile())
        try:
            found = Staging(*(address_of(f"{lab.PROJECT}-{role}-1") for role in ("edge", "cache", "origin")))
        except BaseException:
            started.close()
            raise
    try:
        yield found
    finally:
        with livelab.module_home(tmp_path_factory, "staging-down"):
            started.close()


@pytest.fixture(scope="module")
def reports(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("reports")


def run_tool(key: str, folder: str, prof: dict[str, Any], address: str, port: int, flags: list[str], reports: Path) -> Run:
    """The image of `folder` run once for `key`, by hand, behind a guard open to `address` on `port` alone."""
    if key in _RUNS:
        return _RUNS[key]
    eng = livelab.engagement("staging")
    tag = images.ensure(folder, daemon=daemons.lanes())
    name = guard.start(address, lab.NETWORK, f"knight-test-staging-guard-{eng}", "staging", eng, "web", port=port, daemon=daemons.lanes())
    tool = f"knight-test-staging-{folder}-{eng}"
    start_ns = time.time_ns()
    try:
        guard_address = address_of(name)
        before = guard.counts(name, daemon=daemons.lanes())
        out = livelab.docker(
            "run", "--rm", "--name", tool, "--network", f"container:{name}", "--read-only",
            "--tmpfs", f"/tmp:rw,noexec,nosuid,size={prof['tmp_mb']}m", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={ROOT / 'sandbox/seccomp' / (prof['seccomp'] + '.json')}",
            "--memory", prof["memory"], "--pids-limit", str(prof["pids"]), "--cpus", "1", tag, *flags,
            text=False, timeout=prof["timeout_seconds"] + 60,
        )
        after = guard.counts(name, daemon=daemons.lanes())
    finally:
        livelab.docker("rm", "-f", tool)
        guard.stop(name, daemon=daemons.lanes())
    end_ns = time.time_ns()
    (reports / f"{key}.json").write_bytes(out.stdout)
    _RUNS[key] = Run(out.returncode, out.stdout, out.stderr.decode("utf-8", "replace"), before, after, guard_address, start_ns, end_ns)
    return _RUNS[key]


# --- through knight run, from the signature to the finding ---------------------------------------------------------------

# smugglex sends up to 28 requests one after another with no pause at the profile's 20 payloads (run.smugglex_rate_refusal),
# so the scope that lets it run signs a rate above that.
SIGNED_LIMITS = {"requests_per_second_per_target": 30}


@dataclass(frozen=True)
class Signed:
    """One tool run that `knight run` made under its own signed approval: its sealed record, the findings its engagement
    holds after it and the changes the change log says it may have made."""
    body: dict[str, Any]
    findings: list[dict[str, Any]]
    changes: list[dict[str, Any]]
    engagement: str
    scope: tuple[Path, Path]  # the signed scope and the public key it is verified with


@pytest.fixture
def staged_net(request: pytest.FixtureRequest) -> list[str]:
    """knight-net with the staging services up on its daemon: the words a call on it adds to `knight run`. The services come
    up first, since lab.up resolves the lanes daemon, and after knight_net's link a fresh daemons.lanes() refuses."""
    if sys.platform == "darwin":
        pytest.skip("the real knight-net starts Juice Shop alone, with no staging service; CI's stand-in runs this")
    request.getfixturevalue("staging")
    _net, flags, _lanes = request.getfixturevalue("knight_net")
    return flags


def through_a_signed_run(tmp_path: Path, flags: list[str], tool: str, port: int, timeout: int, scheme: str = "http",
                         limits: dict[str, int] | None = None, ends: str = "done") -> Signed:
    """`knight run` of `tool` on the edge's `port` over `scheme`: refused with nothing started while no approval is given, then run
    under one signed for this very call, which `ends` done or failed. The scope names the edge alone and marks it staging."""
    eng = livelab.engagement("staged")
    path, public, _ = livelab.staging_signed(tmp_path, eng, targets=[EDGE], web_daemon="knight-net", limits=limits or SIGNED_LIMITS)
    keys = ["--scope", str(path), "--pub", str(public)]

    def call(run_id: str) -> Path:
        file = tmp_path / f"{run_id}.json"
        file.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "web", "tool": tool, "profile": "scan", "target": EDGE,
                                    "inputs": {"scheme": scheme, "port": port, "timeout": timeout}}), encoding="utf-8")
        return file

    def started(run_id: str) -> int:
        return sum(e["kind"] == audit.CALL_STARTED and e["data"].get("run_id") == run_id for e in audit.entries(eng))

    assert cli.main(["run", *keys, "--call", str(call("unsigned")), *flags]) != 0
    (refused,) = call_entries(eng, "unsigned")
    assert refused["data"]["status"] == "refused" and any("needs a signed approval" in r for r in refused["data"]["reasons"]), refused["data"]
    assert started("unsigned") == 0
    file = call("signed")
    approval = approve(path, public, file, tmp_path / "approval.json")
    code = cli.main(["run", *keys, "--call", str(file), "--approval", str(approval), *flags])
    (entry,) = call_entries(eng, "signed")
    assert (code == 0, entry["data"]["status"], started("signed")) == (ends == "done", ends, 1), entry["data"]["reasons"]
    _head, vouched = records.open(eng).vouched_records(statuses=("done", "failed"), run_id="signed")
    ((_entry, _data, body),) = vouched
    changes = [row["change"] for row in changelog.entries(audit.entries(eng))]
    return Signed(body, findings.collect(eng), changes, eng, (path, public))


def in_both_reports(ran: Signed) -> None:
    """Every finding of the run stands in section 6 of the report, in the full tier and in the sanitized one, by its title, as one no fresh
    scan has looked at yet; and the sanitized tier does not hold the target's name."""
    notes = report.load_notes(ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml")
    model = report.build(ran.engagement, scope.verify(*ran.scope), None, notes)
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ran.engagement), "sanitized")
    for tier in (full, clean):
        text = html.unescape(tier.decode("utf-8")).replace("\\", "")
        six = text.split("\n## 6. ", 1)[1].split("\n## 7. ", 1)[0]
        for f in ran.findings:
            assert f["title"] in six, (f["title"], six[:3000])
        assert six.count("reported by the tool and not scanned again") == len(ran.findings), six[:3000]
    assert EDGE.encode() in full and EDGE.encode() not in clean


def holds(ran: Signed, kind: str, port: int, words: set[str]) -> None:
    """The findings are candidates of `kind` at the edge's `port`, one for each of `words`, each vouched for by the run's record,
    and the change log holds the one scan."""
    field = web_checks.KINDS[kind].field
    assert {f["standards"].get(field) for f in ran.findings} == words and len(ran.findings) == len(words), ran.findings
    assert ran.body["origin"] == {"scheme": ran.body["call"]["inputs"]["scheme"], "port": port}, ran.body["origin"]
    for f in ran.findings:
        assert (f["standards"]["type"], f["status"], f["location"]["host"], f["location"]["port"]) == (kind, "candidate", EDGE, port), f
        assert f["location"]["scheme"] == ran.body["origin"]["scheme"], f
        assert findings.problems(f) == [], f
    assert [c["kind"] for c in ran.changes] == ["scan"], ran.changes


def cache_run_holds(ran: Signed, port: int = CACHE_PORT) -> None:
    """Every vulnerable technique of the run's record is a finding, and the answer key's is one of them."""
    words = {r["technique"] for r in ran.body["web_checks"] if r["vulnerable"]}
    holds(ran, web_checks.POISONING, port, words)
    for finding in set(CACHE.values()) - {"none"}:
        assert words & CACHE_FINDINGS[finding][0], (finding, words)


def deception_run_holds(ran: Signed) -> None:
    """The scanner itself never ran and the run says so; Knight's own check asked for every ending, found the page kept under each whose
    path ends like a file before any query, and called every other one clean; and that is the one finding."""
    note = ran.body["scan_run"]
    own = note["deception"]
    assert note["no_key"] is True and own["page"] == "asked" and DECEPTION[CHANGING_PORT] == "found", note
    assert len(own["forms"]["found"]) == 22 and len(own["forms"]["not_kept"]) == 12 and not any(own["signs"].values()), own
    assert note["proxy_forwarded"] == 75 and note["proxy_upstream_failed"] == 0, note
    assert [r["technique"] for r in ran.body["web_checks"]] == ["deception"], ran.body["web_checks"]
    holds(ran, web_checks.POISONING, CHANGING_PORT, {"deception"})


def smuggling_run_holds(ran: Signed, port: int, finding: str | None = None) -> None:
    """All four checks ran. On the clean port none is a finding. On the weak port each vulnerable check is one, smugglex's te-cl
    among them, the name it gives the CL.TE probe the lab plants, and its cl-te, the probe the lab does not plant, is none.
    `finding` is the answer key's word for the port, its row for the http one when not given."""
    assert [r["run"] for r in ran.body["web_checks"]] == ["ran"] * 4, ran.body["web_checks"]
    words = {r["check"] for r in ran.body["web_checks"] if r["vulnerable"]}
    holds(ran, web_checks.SMUGGLING, port, words)
    assert words == set() if (finding or SMUGGLING[port]) == "none" else ("te-cl" in words and "cl-te" not in words), words


# --- the runs by hand -------------------------------------------------------------------------------------------------------

# The order the tools run in: the cache scanner first, then smugglex on the clean port, then on the weak
# port, so neither the scanner nor the clean port runs after the weak port's smuggling probes.
PORT_ORDER = (8081, 8080)
# Seconds smugglex waits on one request: the profile's default on the clean port, and the profile's most, 10, on the
# weak port, where the cache reads a cut-short chunk for up to its READ_TIMEOUT.
SMUGGLEX_TIMEOUT = {8081: SMUGGLEX["inputs"]["timeout"]["default"], 8080: SMUGGLEX["inputs"]["timeout"]["max"]}


def smugglex(staging: Staging, port: int, reports: Path) -> Run:
    inputs = {name: row.get("default") for name, row in SMUGGLEX["inputs"].items()}
    flags = ["--address", staging.edge, "--host-header", EDGE, "--port", str(port), "--scheme", "http", "--every-ms", str(-(-1000 // RATE)),
             "--max-payloads", str(inputs["max_payloads"]), "--timeout", str(SMUGGLEX_TIMEOUT[port])]
    return run_tool(f"smugglex-{port}", "smugglex", SMUGGLEX, staging.edge, port, flags, reports)


def wcvs(staging: Staging, reports: Path) -> Run:
    flags = ["--address", staging.edge, "--target", EDGE, "--port", str(CACHE_PORT), "--scheme", "http", "--rate", str(RATE),
             "--timeout", str(WCVS["inputs"]["timeout"]["default"])]
    return run_tool(f"wcvs-{CACHE_PORT}", "wcvs", WCVS, staging.edge, CACHE_PORT, flags, reports)


def recorder(config: Any) -> Callable[[str], None]:
    """Write one line of a run's record to the job's log through pytest's terminal reporter, as
    tests/live/test_guard_counts_live.py and tests/live/test_ipv6_live.py write theirs: CI runs the live step with no -s,
    so a passing test's print is captured and dropped, and it keeps no reports folder.
    Where pytest has no terminal reporter, as on an xdist worker, the line is not written."""
    reporter = config.pluginmanager.get_plugin("terminalreporter")

    def write(line: str) -> None:
        if reporter is not None:
            reporter.write_line(f"staging live: {line}")

    return write


@pytest.fixture
def record(request: pytest.FixtureRequest) -> Callable[[str], None]:
    return recorder(request.config)


def sent_nowhere_else(run: Run, key: str, reports: Path, record: Callable[[str], None]) -> None:
    """The guard's IPv4 `DROP` policy took no packet while the tool ran, it let no IPv6 connection out, and it let at
    least one IPv4 connection out to the edge: the tool tried no other address, the cache's and the origin's among
    them. The IPv6 packets the policy dropped go in the run's record, the job log through `record` and
    reports/<key>.counts.json, and are not held to 0: the container's own neighbour and router traffic
    lands there whatever the tool does, and the guard's counts cannot tell it from a tool's."""
    moved = {field: getattr(run.after, field) - getattr(run.before, field) for field in ("v4", "v6", "dropped4", "dropped6", "cb4", "cb6")}
    (reports / f"{key}.counts.json").write_text(json.dumps(moved, sort_keys=True) + "\n", encoding="utf-8")
    record(f"{key} guard counts moved: {json.dumps(moved, sort_keys=True)}")
    assert (moved["dropped4"], moved["v6"], moved["cb6"]) == (0, 0, 0), moved
    assert moved["v4"] > 0, moved


def record_verdicts(port: int, verdicts: dict[str, dict[str, Any]], reports: Path, record: Callable[[str], None]) -> None:
    """Every check's verdict and confidence, a low-confidence one such as cl-edge's included, in the run's
    record: the job log through `record`, and reports/smugglex-<port>.checks.json."""
    line = json.dumps(verdicts, sort_keys=True)
    (reports / f"smugglex-{port}.checks.json").write_text(line + "\n", encoding="utf-8")
    record(f"smugglex-{port} checks: {line}")


@live
def test_wcvs_passes_its_key_check_and_reports_the_answer_keys_findings(staging, reports):
    run = wcvs(staging, reports)
    assert run.rc == 0, run.stderr[-2000:]
    cache_records(run.stdout)
    # The front page here is one everybody's cache keeps, so Knight's own deception check ends after its first two requests.
    assert parse.wcvs_summarized_v1(run.stdout)["summary"]["deception"]["page"] == DECEPTION[CACHE_PORT] == "page_kept"
    assert "own_checks=2 key_checks=12 looks=" in run.stderr, run.stderr[-2000:]


@live
def test_a_signed_run_of_the_cache_scanner_finds_the_page_kept_under_a_files_name(staged_net, tmp_path):
    deception_run_holds(through_a_signed_run(tmp_path, staged_net, "web-cache-vulnerability-scanner", CHANGING_PORT, 10))


# The cache scanner's own signed run is live over https alone (tests/live/test_smuggle_cache_https_live.py): it sends some 9,500
# requests, and that run takes this path and the certificate's check as well.


def cache_records(report: bytes) -> list[dict[str, Any]]:
    """Hold the Web Cache Vulnerability Scanner's report to the answer key's cache cases, and give its records: every
    record is of the edge's cache port, and each case's finding is a vulnerable record of one of the techniques it is
    reported under that counts it (CACHE_FINDINGS)."""
    records = parse.wcvs_json_v1(report)
    assert {(r["host"], r["port"]) for r in records} == {(EDGE, CACHE_PORT)}, records
    for path, finding in CACHE.items():
        if finding == "none":
            continue
        techniques, count = CACHE_FINDINGS[finding]
        assert any(r["technique"] in techniques and r["vulnerable"] and r[count] > 0 for r in records), (path, finding, records)
    return records


@live
def test_wcvs_sends_to_the_edge_alone_and_every_forwarded_request_carried_a_knightcb(staging, reports, record):
    run = wcvs(staging, reports)
    sent_nowhere_else(run, f"wcvs-{CACHE_PORT}", reports, record)
    found = COUNTS.search(run.stderr)
    assert found is not None, run.stderr[-2000:]
    key_checks, _, forwarded, added, kept = (int(n) for n in found.groups()[:5])
    refused = dict(item.removeprefix("refused_").split("=") for item in found[8].split())
    assert key_checks == 12 and forwarded > 0, found[0]
    assert forwarded <= added + kept and "buster" not in refused, found[0]


@live
@pytest.mark.parametrize("port", PORT_ORDER)
def test_smugglex_reports_the_answer_keys_finding_on_each_edge_port(staging, reports, record, port):
    run = smugglex(staging, port, reports)
    assert run.rc == 0, run.stderr[-2000:]
    assert {r["host"] for r in parse.smugglex_json_v1(run.stdout)} == {staging.edge}
    # What went on the wire names the edge with its port. A report holds a payload for a vulnerable check alone, so the weak
    # port shows it. The recorded report below is older than the wrapper's port and holds the bare name.
    sent = [c["payload"] for c in json.loads(run.stdout)["results"][0]["checks"] if isinstance(c.get("payload"), str)]
    assert all(f"\r\nHost: {EDGE}:{port}\r\n" in payload for payload in sent) and (sent or port != 8080), sent
    record_verdicts(port, smuggling_verdicts(port, run.stdout), reports, record)


def smuggling_verdicts(port: int, report: bytes) -> dict[str, dict[str, Any]]:
    """Hold smugglex's raw report of the edge's `port` to the answer key's case for that port, and give each check's
    verdict and confidence, by smugglex's own name for the check.

    Every check ran, on `port`. On the clean port none is vulnerable. On the weak port the key's CL.TE is read by the
    probe, not by smugglex's word for it: at least one vulnerable check sent the CL.TE timing probe
    (cl_te_probes), each such check's record holds that payload's hash, and the check smugglex calls cl-te, which sends
    the TE.CL probe this lab does not plant, is not vulnerable. smugglex 0.4.0 names the CL.TE probe te-cl, and Knight
    keeps its words. Any other check's verdict, cl-edge's low-confidence one among them, is given back for the run's
    record and held to nothing."""
    records = parse.smugglex_json_v1(report)
    assert {r["port"] for r in records} == {port}, records
    assert [r["run"] for r in records] == ["ran"] * 4, records
    verdicts = {r["check"]: {"vulnerable": r["vulnerable"], "confidence": r["confidence"]} for r in records}
    vulnerable = {r["check"] for r in records if r["vulnerable"]}
    if SMUGGLING[port] == "none":
        assert vulnerable == set(), verdicts
        return verdicts
    assert SMUGGLING[port] == "CL.TE", SMUGGLING
    probes = cl_te_probes(report)
    assert probes, f"no vulnerable check sent a Content-Length shorter than its chunked body that ends inside a chunk: {verdicts}"
    by_check = {r["check"]: r for r in records}
    for check, payload in probes.items():
        assert by_check[check]["payload_sha256"] == hashlib.sha256(payload).hexdigest(), (check, by_check[check])
    assert "cl-te" not in vulnerable, verdicts
    return verdicts


def cl_te_probes(report: bytes) -> dict[str, bytes]:
    """Each vulnerable check of a smugglex report, by smugglex's name for it, whose payload is the CL.TE timing probe:
    one Transfer-Encoding header, exactly chunked, and one Content-Length, shorter than the body, whose bytes end inside
    a chunk (cut_inside_a_chunk), so a front end that reads Content-Length sends the back end, which reads chunked, less
    than the chunk it waits for. Read from the raw report, since a record keeps the payload's hash alone."""
    found = {}
    for check in json.loads(report)["results"][0]["checks"]:
        if check["vulnerable"] is not True or not isinstance(check.get("payload"), str):
            continue
        payload = check["payload"].encode("utf-8")
        head, _, body = payload.partition(b"\r\n\r\n")
        fields = [line.split(b":", 1) for line in head.split(b"\r\n")[1:] if b":" in line]
        lengths = [value.strip() for name, value in fields if name.strip().lower() == b"content-length"]
        codings = [value.strip().lower() for name, value in fields if name.strip().lower() == b"transfer-encoding"]
        if codings != [b"chunked"] or len(lengths) != 1 or not lengths[0].isdigit():
            continue
        if int(lengths[0]) < len(body) and cut_inside_a_chunk(body[:int(lengths[0])]):
            found[check["check_type"]] = payload
    return found


# A chunk's size line, its line end aside: hex digits, then white space only before a ; extension (RFC 9112, 7.1).
SIZE_LINE = re.compile(rb"([0-9A-Fa-f]+)(?:[ \t]*;[^\r\n]*)?")
# The bytes of a size line cut short, line end included: what a back end still reads as the start of one and waits on.
SIZE_LINE_CUT = re.compile(rb"(?:[0-9A-Fa-f]+(?:[ \t]+|[ \t]*;[^\r\n]*\r?|\r)?)?")


def cut_inside_a_chunk(sent: bytes) -> bool:
    """Whether `sent`, the bytes a front end that reads Content-Length passes on, read as a chunked body, ends before its
    last chunk and the blank line after it, so a back end that reads chunked waits for more.
    A cut waits only while its unfinished bytes can still be what the back end reads next:
    the start of a size line (SIZE_LINE_CUT), the chunk's data, or the start of the line
    end after it. A whole chunked body, or one a back end refuses at once for a size line or a chunk end it cannot read,
    is not inside a chunk."""
    at = 0
    while True:
        end = sent.find(b"\r\n", at)
        if end < 0:
            return SIZE_LINE_CUT.fullmatch(sent, at) is not None
        line = SIZE_LINE.fullmatch(sent, at, end)
        if line is None:
            return False
        size = int(line.group(1), 16)
        at = end + 2
        if size == 0:
            rest = sent[at:]
            return not (rest.startswith(b"\r\n") or b"\r\n\r\n" in rest)
        chunk_end = at + size
        if len(sent) < chunk_end + 2:
            return b"\r\n".startswith(sent[chunk_end:])
        if sent[chunk_end:chunk_end + 2] != b"\r\n":
            return False
        at = chunk_end + 2


@live
@pytest.mark.parametrize("port", PORT_ORDER)
def test_smugglex_sends_to_the_edge_alone(staging, reports, record, port):
    sent_nowhere_else(smugglex(staging, port, reports), f"smugglex-{port}", reports, record)


@live
@pytest.mark.parametrize("port", PORT_ORDER)
def test_a_signed_run_of_smugglex_files_the_answer_keys_finding_and_none_on_the_clean_port(staged_net, tmp_path, port):
    smuggling_run_holds(through_a_signed_run(tmp_path, staged_net, "smugglex", port, SMUGGLEX_TIMEOUT[port]), port)


@captured
def test_the_capture_shows_nothing_from_the_guard_to_the_cache_or_the_origin(staging, reports, canary, pcap):
    runs = [wcvs(staging, reports)] + [smugglex(staging, port, reports) for port in PORT_ORDER]
    _, before = flush(pcap, canary)
    for run in runs:
        window = [p for p in before if run.start_ns <= p.ns <= run.end_ns]
        touched = [p for p in window if p.src == run.guard_address and p.dst in (staging.cache, staging.origin)]
        assert touched == [], f"packets from the guard at {run.guard_address} to the cache or the origin: {touched[:5]}"
        stray = [p for p in window if p.src == run.guard_address and p.dst != staging.edge]
        assert stray == [], f"packets left the guard for an address it does not open: {stray[:5]}"
        witness.require_traffic(window, staging.edge, run.start_ns, run.end_ns)


def test_the_answer_key_holds_the_cases_this_module_asserts():
    assert ANSWERS["smuggling"]["tool"] == "smugglex" and ANSWERS["cache"]["tool"] == "web-cache-vulnerability-scanner"
    assert SMUGGLING == {8080: "CL.TE", 8081: "none"} and sorted(PORT_ORDER) == sorted(SMUGGLING)
    assert SMUGGLEX_TIMEOUT == {8081: 5, 8080: 10}
    assert CACHE == {"/": "unkeyed header"}
    assert ANSWERS["deception"]["tool"] == ANSWERS["cache"]["tool"] and DECEPTION == {port: "found" if port == CHANGING_PORT else "page_kept" for port in range(8080, 8087)}
    assert set(CACHE.values()) - {"none"} == set(CACHE_FINDINGS)
    assert ANSWERS["not_targets"] == ["cache.lab.test", "origin.lab.test"]


# Two live runs, each report recorded byte for byte: smugglex's report of the weak
# port from run A, and the Web Cache Vulnerability Scanner's report of the edge from run B,
# the cache scanner case alone with the wrapper as it is now. The tests below hold them to the key as the
# live tests hold a run, in every unit shard, and show the checks refuse a report that does not hold the case.
RECORDED = ROOT / "tests" / "fixtures"


def _recorded(tool: str) -> dict[str, Any]:
    return json.loads((RECORDED / tool / "lab.json").read_text(encoding="utf-8"))


def _bytes(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


def test_the_recorded_lab_reports_hold_the_answer_key():
    report = (RECORDED / "smugglex" / "lab.json").read_bytes()
    # smugglex 0.4.0 calls the CL.TE timing probe te-cl and the same body under Content-Length: 0 cl-edge, both at low
    # confidence; its cl-te sends the TE.CL probe and finds nothing. Knight keeps the tool's words.
    assert smuggling_verdicts(8080, report) == {
        "cl-te": {"vulnerable": False, "confidence": None},
        "te-cl": {"vulnerable": True, "confidence": "low"},
        "te-te": {"vulnerable": False, "confidence": None},
        "cl-edge": {"vulnerable": True, "confidence": "low"},
    }
    assert sorted(cl_te_probes(report)) == ["cl-edge", "te-cl"]
    records = cache_records((RECORDED / "wcvs" / "lab.json").read_bytes())
    assert sorted(r["technique"] for r in records if r["vulnerable"]) == ["forwarding", "headers"]


def _smugglex_changed(*changes: Callable[[dict[str, dict[str, Any]], dict[str, Any]], None]) -> bytes:
    """The recorded smugglex report with each change made to its checks, by smugglex's name, and to the report, and its
    summary counted again, as the parser holds it to the checks."""
    doc = _recorded("smugglex")
    checks = {check["check_type"]: check for check in doc["results"][0]["checks"]}
    for change in changes:
        change(checks, doc)
    found = sum(check["vulnerable"] is True for check in checks.values())
    doc["summary"].update(vulnerable_targets=int(found > 0), vulnerable_checks=found)
    return _bytes(doc)


def _cleared(checks: dict[str, dict[str, Any]], doc: dict[str, Any]) -> None:
    # te-cl and cl-edge as the recorded cl-te: ran, nothing found, no payload.
    for name in ("te-cl", "cl-edge"):
        checks[name].clear()
        checks[name].update({**checks["cl-te"], "check_type": name})


def _no_cl_te_probe(checks: dict[str, dict[str, Any]], doc: dict[str, Any]) -> None:
    # The same two findings, each Content-Length now covering its whole chunked body: no probe a CL.TE edge holds.
    for name in ("te-cl", "cl-edge"):
        head, _, body = checks[name]["payload"].partition("\r\n\r\n")
        checks[name]["payload"] = re.sub(r"Content-Length: \d+", f"Content-Length: {len(body)}", head) + "\r\n\r\n" + body


def _found_by_cl_te(checks: dict[str, dict[str, Any]], doc: dict[str, Any]) -> None:
    # smugglex's cl-te, the TE.CL probe this lab does not plant, reported found.
    checks["cl-te"].update({key: value for key, value in checks["te-cl"].items() if key != "check_type"})


def _on_8081(checks: dict[str, dict[str, Any]], doc: dict[str, Any]) -> None:
    doc["results"][0]["target"] = doc["results"][0]["target"].replace(":8080/", ":8081/")


def _whole_chunked_body_inside_its_length(checks: dict[str, dict[str, Any]], doc: dict[str, Any]) -> None:
    # Each finding's Content-Length, 5, is shorter than its body,
    # `0\r\n\r\nX`, but its first five bytes are a whole chunked body, so a back end that reads chunked waits on nothing.
    for name in ("te-cl", "cl-edge"):
        head = checks[name]["payload"].partition("\r\n\r\n")[0]
        checks[name]["payload"] = re.sub(r"Content-Length: \d+", "Content-Length: 5", head) + "\r\n\r\n0\r\n\r\nX"


def _sent_as(sent: str, after: str) -> Callable[[dict[str, dict[str, Any]], dict[str, Any]], None]:
    """Each finding's payload with `sent` as the bytes its Content-Length covers and `after` past them."""
    def change(checks: dict[str, dict[str, Any]], doc: dict[str, Any]) -> None:
        for name in ("te-cl", "cl-edge"):
            head = checks[name]["payload"].partition("\r\n\r\n")[0]
            checks[name]["payload"] = re.sub(r"Content-Length: \d+", f"Content-Length: {len(sent)}", head) + "\r\n\r\n" + sent + after
    return change


@pytest.mark.parametrize(("port", "changes", "said"), [
    (8080, [_no_cl_te_probe], "no vulnerable check sent a Content-Length shorter than its chunked body"),
    (8080, [_found_by_cl_te], "'cl-te': {'vulnerable': True"),
    (8080, [_cleared], "no vulnerable check sent a Content-Length shorter than its chunked body"),
    (8081, [_on_8081], "'te-cl': {'vulnerable': True"),
    (8081, [], "'port': 8080"),
    (8080, [_whole_chunked_body_inside_its_length],
     "no vulnerable check sent a Content-Length shorter than its chunked body that ends inside a chunk"),
    # A cut a back end refuses at once is no probe either.
    (8080, [_sent_as("zz", "\r\nA\r\n0\r\n\r\n")],
     "no vulnerable check sent a Content-Length shorter than its chunked body that ends inside a chunk"),
    (8080, [_sent_as("1\r\nAX", "\r\n0\r\n\r\n")],
     "no vulnerable check sent a Content-Length shorter than its chunked body that ends inside a chunk"),
], ids=["the probe's length covers its body", "cl-te found", "nothing found", "a finding on the clean port",
        "the report of another port", "a whole chunked body inside its length", "a size line that is not hex",
        "a chunk end that is not a line end"])
def test_the_smuggling_check_holds_the_probe_not_the_label(port, changes, said):
    with pytest.raises(AssertionError, match=re.escape(said)):
        smuggling_verdicts(port, _smugglex_changed(*changes))


def test_the_smuggling_check_takes_a_clean_report_of_the_clean_port():
    verdicts = smuggling_verdicts(8081, _smugglex_changed(_cleared, _on_8081))
    assert sorted(verdicts) == ["cl-edge", "cl-te", "te-cl", "te-te"]
    assert {verdict["vulnerable"] for verdict in verdicts.values()} == {False}


def test_the_cache_check_refuses_a_report_without_the_unkeyed_header():
    doc = _recorded("wcvs")
    site = doc["websites"][0]
    for result in site["results"]:
        result.update(isVulnerable=False, checks=None)
    site["isVulnerable"] = False
    doc["foundVulnerabilities"] = False
    assert not any(r["vulnerable"] for r in parse.wcvs_json_v1(_bytes(doc)))
    with pytest.raises(AssertionError, match="unkeyed header"):
        cache_records(_bytes(doc))


# The run path with no Docker: through_a_signed_run as the live tests call it, on the fake container backend, with the reports
# recorded in the lab as what each image prints. So a refusal of the gate, a scope that does not let the call through or a
# finding that is not filed shows in every unit shard, and the live tests add the real images and the real edge.
RECORDED_ADDRESS = "172.24.1.13"  # the edge's address when smugglex's report was recorded


@pytest.fixture
def staged_stand_in(tmp_path, monkeypatch) -> dict[str, bytes]:
    """knight-net's fake daemon, which knows the edge by its recorded address. What each profile's image prints goes in the
    mapping it gives."""
    from knight import confine

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    monkeypatch.setattr(daemons, "knight_net", conftest.REAL_KNIGHT_NET)
    monkeypatch.setattr(run_loop, "on_macos", lambda: True)
    monkeypatch.setattr(confine, "net_problems", lambda: [])
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    names, printed = {EDGE: RECORDED_ADDRESS}, dict[str, bytes]()
    net = fakebackend.FakeBackend(names=names, daemon=daemons.Daemon("knight-net", f"unix://{sock}"), daemon_id="net-1")
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(names=names), net)
    net.answers = {f"{tool}.scan": lambda r, tool=tool: printed[tool] for tool in ("smugglex", "web-cache-vulnerability-scanner")}
    return printed


@needs_opa
def test_the_recorded_cache_scan_goes_from_the_signature_to_the_finding(staged_stand_in, tmp_path):
    staged_stand_in["web-cache-vulnerability-scanner"] = (RECORDED / "wcvs" / "lab.json").read_bytes()
    ran = through_a_signed_run(tmp_path, [], "web-cache-vulnerability-scanner", CACHE_PORT, 10)
    cache_run_holds(ran)
    assert sorted(f["standards"]["technique"] for f in ran.findings) == ["forwarding", "headers"]


def deception_printed(found: bool) -> bytes:
    """What the built image printed for the edge's changing port, by hand (2026-12-30), or, not `found`, the same with every path clean."""
    printed = (RECORDED / "wcvs" / "lab-deception-six.json").read_bytes()
    if found:
        return printed
    doc = json.loads(printed)
    doc["knight_deception"]["forms"].update(found=[], not_kept=list(range(1, 35)))
    return json.dumps(doc).encode()


@needs_opa
@pytest.mark.parametrize("found", [True, False])
def test_what_the_deception_check_prints_goes_from_the_signature_to_the_finding(staged_stand_in, tmp_path, found):
    staged_stand_in["web-cache-vulnerability-scanner"] = deception_printed(found)
    ran = through_a_signed_run(tmp_path, [], "web-cache-vulnerability-scanner", CHANGING_PORT, 10)
    if found:
        deception_run_holds(ran)
    else:
        assert ran.findings == []
        with pytest.raises(AssertionError):
            deception_run_holds(ran)


@needs_opa
@pytest.mark.parametrize("port", PORT_ORDER)
def test_the_recorded_smuggling_scan_goes_from_the_signature_to_the_finding(staged_stand_in, tmp_path, port):
    staged_stand_in["smugglex"] = (RECORDED / "smugglex" / "lab.json").read_bytes() if port == 8080 else _smugglex_changed(_cleared, _on_8081)
    ran = through_a_signed_run(tmp_path, [], "smugglex", port, SMUGGLEX_TIMEOUT[port])
    smuggling_run_holds(ran, port)
    assert sorted(f["standards"]["check"] for f in ran.findings) == (["cl-edge", "te-cl"] if port == 8080 else [])


@needs_opa
@pytest.mark.parametrize("report", [
    lambda: _smugglex_changed(_cleared),
    lambda: _smugglex_changed(_found_by_cl_te),
], ids=["nothing found on the weak port", "the probe the lab does not plant"])
def test_the_run_check_refuses_a_run_that_does_not_hold_the_answer_key(staged_stand_in, tmp_path, report):
    staged_stand_in["smugglex"] = report()
    ran = through_a_signed_run(tmp_path, [], "smugglex", 8080, 10)  # the run itself is whole: only what it found is wrong
    with pytest.raises(AssertionError):
        smuggling_run_holds(ran, 8080)


class _Reporter:
    """A stand-in for pytest's terminal reporter, which a run's record lines go through."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def write_line(self, line: str, **_: Any) -> None:
        self.lines.append(line)


def _config(reporter: _Reporter | None) -> Any:
    return types.SimpleNamespace(pluginmanager=types.SimpleNamespace(
        get_plugin=lambda name: reporter if name == "terminalreporter" else None))


def test_each_checks_verdict_and_the_guard_counts_go_to_the_job_log(tmp_path):
    # A passing test's print is captured and dropped, and CI keeps no
    # reports folder, so no green run's verdicts, cl-edge's among them, or IPv6 drop count reached anything a reader can
    # see. Each now goes through pytest's terminal reporter, as tests/live/test_guard_counts_live.py and
    # tests/live/test_ipv6_live.py write theirs. This test failed before the fix: the module had no recorder.
    reporter = _Reporter()
    write = recorder(_config(reporter))
    verdicts = smuggling_verdicts(8080, (RECORDED / "smugglex" / "lab.json").read_bytes())
    record_verdicts(8080, verdicts, tmp_path, write)
    before = guard.Counts(v4=3, v6=0, dropped4=0, dropped6=2, cb4=0, cb6=0)
    after = guard.Counts(v4=91, v6=0, dropped4=0, dropped6=12, cb4=0, cb6=0)
    sent_nowhere_else(Run(0, b"", "", before, after, "172.24.1.20", 0, 1), "smugglex-8080", tmp_path, write)
    checks_line, counts_line = reporter.lines
    assert checks_line.startswith("staging live: smugglex-8080 checks: ")
    assert json.loads(checks_line.split("checks: ", 1)[1]) == verdicts
    assert verdicts["cl-edge"] == {"vulnerable": True, "confidence": "low"}
    assert counts_line.startswith("staging live: smugglex-8080 guard counts moved: ")
    assert json.loads(counts_line.split("moved: ", 1)[1]) == {"v4": 88, "v6": 0, "dropped4": 0, "dropped6": 10, "cb4": 0, "cb6": 0}
    # The same records stay in the run's reports folder, for a run on a workstation.
    assert json.loads((tmp_path / "smugglex-8080.checks.json").read_text(encoding="utf-8")) == verdicts
    assert json.loads((tmp_path / "smugglex-8080.counts.json").read_text(encoding="utf-8"))["dropped6"] == 10
    # Where pytest has no terminal reporter, as on an xdist worker, a record writes nothing and raises nothing.
    recorder(_config(None))("nothing")


@pytest.mark.parametrize(("sent", "waits"), [
    # The table, then the cuts it names and the size line's own grammar.
    (b"0\r\n\r\n", False), (b"0\r\nX: y\r\n\r\n", False), (b"1\r\nA\r\n0\r\n\r\n", False),
    (b"", True), (b"1\r\nA", True), (b"1\r\nA\r\n0\r\n", True),
    (b"zz", False), (b"1\r\nAX", False),
    # An unfinished size line waits only while it can still be one: hex digits, then white space and a ; extension.
    (b"1", True), (b"1f", True), (b"1;", True), (b"1 ;x=y", True), (b"1 ", True), (b"1\r", True), (b"1;x\r", True),
    (b"1 \r", False), (b";x", False), (b"\r", False), (b" 1", False), (b"1x", False),
    # A chunk's end waits only while it is still the start of a line end.
    (b"1\r\nA\r", True), (b"1\r\nA\n", False), (b"2\r\nAB\rX", False),
    # A whole size line follows the same grammar: white space only before a ; extension.
    (b"1 ;x=y\r\nA", True), (b" 1\r\nA", False), (b"1 \r\nA", False),
])
def test_a_cut_waits_only_while_it_can_still_be_a_chunked_body(sent, waits):
    assert cut_inside_a_chunk(sent) is waits
