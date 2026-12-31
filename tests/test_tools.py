"""Attaching tools: generic profiles, images built from this repository, the catalog's origin fields, the crawl parser and Scrapling end to end."""

import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
import types
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import childenv
import dockerargv
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import sealed
from knight import advisor, binding, cli, container, daemons, gate, images, layout, parse, profile, run, supply, tools
import test_check_python_cleanup
from test_crawler import load_crawler
from test_supply_lock import load_garak_run
from test_run import FakeDocker, docker, home, only_docker, verified  # noqa: F401 - fixtures
from test_run import SCAN, UNBUILT, UNBUILT_LONG, UNBUILT_TEXT, LibraryFault, _claims, _unbuilt_catalog, unbuilt_entry

ROOT = Path(__file__).resolve().parents[1]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)
CRAWL = {
    "engagement": "lab-001",
    "run_id": "w1",
    "lane": "web",
    "tool": "scrapling",
    "profile": "fetch",
    "target": "juice-shop.lab.test",
    "inputs": {"scheme": "http", "port": 3000, "max_pages": 20},
}


def page(**changes):
    return {"kind": "page", "path": "/", "status": 200, "content_type": "text/html", "server": "", "location": "", "title": "Home", "forms": [], "scripts": [], **changes}


def jsonl(*records, summary=True):
    pages = [r for r in records if r.get("kind") == "page"]
    lines = [json.dumps(r) for r in records]
    if summary:
        lines.append(json.dumps({"kind": "summary", "pages": len(pages)}))
    return ("\n".join(lines) + "\n").encode()


# --- generic profiles -------------------------------------------------------------


def test_the_scrapling_profile_fills_typed_inputs():
    prof = profile.load("web", "scrapling", catalog_profile="fetch")
    argv = prof.argv({"scheme": "https", "port": 8443, "max_pages": 5}, {"target": "juice-shop.lab.test", "limits.requests_per_second_per_target": "5", "resolved_ip": "172.18.0.2"})
    assert argv == ["scrapling", "--address", "172.18.0.2", "--host", "juice-shop.lab.test", "--port", "8443", "--scheme", "https", "--max-pages", "5", "--rate", "5", "--timeout", "900"]
    assert prof.data["build"] == "crawler"


@pytest.mark.parametrize(
    "inputs, message",
    [
        ({"port": 0}, "port 0 is not a whole number from 1 to 65535"),
        ({"port": "80"}, "port '80' is not a whole number"),
        ({"port": True}, "port True is not a whole number"),
        ({"max_pages": 501}, "max_pages 501 is not a whole number from 5 to 500"),
        ({"max_pages": 4}, "max_pages 4 is not a whole number from 5 to 500"),
        ({"scheme": "ftp"}, "scheme 'ftp' is not one of"),
        ({"script": "x"}, "unknown input 'script'"),
    ],
)
def test_inputs_are_checked_against_their_types(inputs, message):
    prof = profile.load("web", "scrapling", catalog_profile="fetch")
    with pytest.raises(profile.ProfileError, match=message):
        prof.argv(inputs, {})


def test_nmap_still_rejects_an_unknown_input():
    with pytest.raises(profile.ProfileError, match="unknown input"):
        profile.load("scout", "nmap").argv({"port_profile": "top100", "extra": 1}, {})


def test_a_profile_file_must_be_for_the_catalog_profile_asked_for(tmp_path):
    data = profile.load("web", "scrapling", catalog_profile="fetch").data
    folder = tmp_path / "profiles" / "web"
    folder.mkdir(parents=True)
    (folder / "scrapling.stealth.yaml").write_text(yaml.safe_dump(data))
    with pytest.raises(profile.ProfileError, match="is for catalog profile 'fetch', not 'stealth'"):
        profile.load("web", "scrapling", tmp_path, catalog_profile="stealth")
    with pytest.raises(profile.ProfileError, match="bad lane, tool or profile name"):
        profile.load("web", "scrapling", catalog_profile="../x")
    with pytest.raises(profile.ProfileError, match="no usable profile for web/scrapling/browser"):
        profile.load("web", "scrapling", catalog_profile="browser")


@pytest.mark.parametrize(
    "change, message",
    [
        ({"image": "x@sha256:" + "a" * 64}, "exactly one of image"),
        ({"build": "../crawler"}, "must name one folder"),
        ({"inputs": {"port": {"type": "float"}}}, "every input needs a type"),
        ({"inputs": {"scheme": {"type": "enum", "values": []}}}, "enum input scheme needs values"),
        ({"inputs": {"scheme": {"type": "enum", "values": ["http", "https"]}, "n": {"type": "int", "min": 5, "max": 1}}}, "int input n needs whole-number min and max"),
        ({"mode_input": "port"}, "mode input port must be an enum"),
        ({"argv_by_profile": {"http": ["scrapling", "{inputs.nope}"], "https": ["scrapling"]}}, "unknown slot"),
    ],
)
def test_unsafe_generic_profiles_are_refused(tmp_path, change, message):
    data = dict(profile.load("web", "scrapling", catalog_profile="fetch").data, **change)
    folder = tmp_path / "profiles" / "web"
    folder.mkdir(parents=True)
    (folder / "scrapling.fetch.yaml").write_text(yaml.safe_dump(data))
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("web", "scrapling", tmp_path, catalog_profile="fetch")


# --- images built from this repository ------------------------------------------------


def test_an_image_tag_follows_every_file_in_its_folder(tmp_path):
    (tmp_path / "containers/box").mkdir(parents=True)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\n")
    first = images.tag("box", tmp_path)
    assert first.startswith("knight-box:") and len(first.split(":")[1]) == 16
    (tmp_path / "containers/box" / "extra.txt").write_text("x")
    assert images.tag("box", tmp_path) != first
    assert images.tag("crawler").startswith("knight-crawler:")


def test_a_folder_without_a_dockerfile_or_with_a_link_is_refused(tmp_path):
    with pytest.raises(images.ImageError, match="one folder name"):
        images.tag("../etc", tmp_path)
    (tmp_path / "containers/box").mkdir(parents=True)
    with pytest.raises(images.ImageError, match="has no Dockerfile"):
        images.tag("box", tmp_path)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "containers/box" / "link").symlink_to("/etc/passwd")
    with pytest.raises(images.ImageError, match="holds a symbolic link"):
        images.tag("box", tmp_path)
    (tmp_path / "containers/alias").symlink_to(tmp_path / "containers/box")
    with pytest.raises(images.ImageError, match="alias is a symbolic link"):
        images.tag("alias", tmp_path)


def test_ensure_builds_once_and_reports_a_failed_build(tmp_path, monkeypatch):
    (tmp_path / "containers/box").mkdir(parents=True)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\n")
    calls = []
    answers = {"inspect": 1, "build": 0}
    full = images.source_sha256("box", tmp_path)

    def fake(cmd, **kw):
        sub = dockerargv.sub(cmd)
        calls.append(sub)
        if sub == "build":
            assert cmd[cmd.index("--label") + 1] == f"knight.src={full}"
        # A present image answers with its knight.src label, and a missing one in Docker's words (images.NO_SUCH_IMAGE),
        # the one failed inspect that builds.
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            # Whether the tag is there at all (images._labelled asks): listed when its inspect answers.
            return subprocess.CompletedProcess(cmd, 0, "" if answers["inspect"] else "24f57ff6c437\n", "")
        said = "Error: No such image: knight-box\n" if sub == "image" else "boom"
        return subprocess.CompletedProcess(cmd, answers[sub if sub != "image" else "inspect"], full if sub == "image" else "", said)

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes()).startswith("knight-box:")
    assert calls == ["image", "image", "build"]  # the label inspect, then image ls, then the build
    answers["inspect"] = 0
    calls.clear()
    images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert calls == ["image"]
    answers.update(inspect=1, build=1)
    with pytest.raises(images.ImageError, match="cannot build box: boom"):
        images.ensure("box", tmp_path, daemon=daemons.lanes())

    def slow(cmd, **kw):
        if dockerargv.sub(cmd) == "build":
            raise subprocess.TimeoutExpired(cmd, 1)
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image: knight-box\n")

    monkeypatch.setattr(images.subprocess, "run", slow)
    with pytest.raises(images.ImageError, match="longer than"):
        images.ensure("box", tmp_path, daemon=daemons.lanes())
    monkeypatch.setattr(shutil, "which", lambda n: None)
    with pytest.raises(daemons.DaemonError, match="not on PATH"):
        images.ensure("box", tmp_path, daemon=daemons.lanes())


# --- the catalog and knight tools -----------------------------------------------------


def test_every_catalog_tool_says_where_it_comes_from():
    for name, t in tools.catalog().items():
        assert t["origin"] in ("third_party", "in_house"), name
    s = tools.catalog()["scrapling"]
    assert s["origin"] == "third_party" and s["upstream"] == "https://github.com/D4Vinci/Scrapling" and s["wrapper"] == "crawler/"


def test_the_tools_index_says_which_tools_and_lanes_run_today_as_the_catalog_has_it():
    """docs/tools/README.md set nmap, which runs, beside Metasploit and tshark, which do not, with no word on which is
    which. Its two tables say yes only for a tool the gate may allow and Knight holds a profile to run, and for a lane
    with one such tool. A tool the gate allows and knight run refuses, such as tshark, is a no. A tool whose every profile
    is exploit class web work or a browser runs on knight-net alone, which reaches only the practice lab while
    run.NET_OFF_LAB_SHOWN is False, so its row says that, and the sign-in walk's says it whatever that word is
    (run.NET_OFF_LAB_SIGNIN_WAITING). A capture runs in the bundled lab alone (daemons.LAB_ALONE), and its row says so."""
    page = (ROOT / "docs" / "tools" / "README.md").read_text(encoding="utf-8")
    rows = tools.rows(ROOT)
    held = "yes" if run.NET_OFF_LAB_SHOWN else "yes, on the practice lab only"

    def says(r):
        if r["status"] != "current" or not r["runnable"]:
            return "no"
        marks = tools.catalog()[r["tool"]].get("browser_profiles") or []
        loaded = [profile.load(*name.split("/")[:2], catalog_profile=(name.split("/")[2:] or [None])[0]).data for name in r["runnable"]]
        on_net = all(d["lane"] == "web" and (d["class"] == "exploit" or d.get("catalog_profile") in marks) for d in loaded)
        if all(d["class"] == "capture" for d in loaded):
            return "yes, in the bundled practice lab alone ([capture.md](capture.md))"
        if all(d["lane"] == "cloud-audit" for d in loaded) and not run.CLOUD_SIGNER_STANDS:
            return "no, until Knight's vault signer stands"
        if all((d["tool"], d.get("catalog_profile")) in run.NET_OFF_LAB_SIGNIN_WAITING for d in loaded):
            return "yes, on the practice lab only"
        return held if on_net else "yes"

    runs = {r["tool"]: says(r) for r in rows}
    assert runs["nmap"] == runs["zap"] == runs["signin"] == runs["nuclei"] == "yes" and runs["smugglex"] == runs["playwright"] == held and runs["tshark"].startswith("yes, in the bundled practice lab alone") and runs["kubescape"] == "yes" and runs["github-org"].startswith("no, until") and runs["stealth"] == "yes, on the practice lab only"

    def cells(head):
        assert page.count(head) == 1, head
        table = page.split(head, 1)[1].split("\n\n", 1)[0].splitlines()[2:]
        return [[c.strip() for c in line.strip("|").split("|")] for line in table]

    listed = cells("| Tool | Lane | Runs today |")
    assert sorted(listed) == sorted([r["tool"], ", ".join(r["lanes"]), runs[r["tool"]]] for r in rows)
    lanes = {lane for r in rows for lane in r["lanes"]}
    said = {row[0]: row[1] for row in cells("| Lane | Runs today | What it looks at | Page |")}
    assert said == {lane: "yes" if any(lane in r["lanes"] and runs[r["tool"]] == "yes" for r in rows) else "no" for lane in lanes}


def test_the_stealth_row_is_current_at_exploit_class_its_one_profile_marked_a_browser_and_disguised():
    """Knight's own disguised browser driver on patchright enters
    the catalog as a tool of its own, never as a Scrapling profile. It is current, and a rule of the
    gate holds a disguised call to its own signed approval. Its one profile, crawl, is exploit class, runs on one port, is marked a browser, so the gate
    runs it only on knight-net in the web lane, and is marked disguised. Scrapling keeps its one fetch profile."""
    t = tools.catalog()["stealth"]
    assert t["lanes"] == ["web"]
    assert t["class"] == "exploit" and t["profiles"] == {"crawl": "exploit"}
    assert t["status"] == "current"
    assert t["origin"] == "third_party" and t["license"] == "Apache-2.0"
    assert t["upstream"] == "https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python"
    assert t["single_port"] == ["crawl"]
    assert t["browser_profiles"] == ["crawl"]
    assert t["disguised_profiles"] == ["crawl"]
    # Its wrapper folder, containers/stealth/, came with its image.
    assert t["wrapper"] == "stealth/" and "planned_profiles" not in t and "grandfathered" not in t
    assert tools.catalog()["scrapling"]["profiles"] == {"fetch": "recon"}


def test_tools_list_shows_origin_and_runnable_profiles(capsys):
    assert cli.main(["tools", "list"]) == 0
    out = capsys.readouterr().out
    assert "third party, https://github.com/D4Vinci/Scrapling, wrapped by containers/crawler/" in out
    # Each wrapper is named by the folder's place in the repository, where a reader finds it.
    root = Path(__file__).resolve().parents[1]
    named = [line.rsplit(", wrapped by ", 1)[1] for line in out.splitlines() if ", wrapped by " in line]
    assert len(named) == sum(1 for r in tools.rows() if r["wrapper"]) and all((root / name).is_dir() for name in named), named
    assert "runs as: web/scrapling/fetch" in out
    assert "runs as: scout/nmap" in out
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["scrapling"]["builds"] == ["crawler"] and rows["nmap"]["builds"] == ["nmap"] and rows["naabu"]["builds"] == ["naabu"]
    assert rows["nmap"]["wrapper"] == "nmap/" and rows["naabu"]["wrapper"] == "naabu/"
    assert rows["mcp-fuzz"]["origin"] == "in_house"
    assert rows["crtsh"]["builds"] == ["osint"] and rows["crtsh"]["runnable"] == ["osint/crtsh"]


# A standing entry names the exec_sha256 of what it covers, and knight tools list is where an operator reads it.
def test_tools_list_prints_each_profiles_exec_sha256(capsys):
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    nmap = binding.exec_sha256("scout", "nmap")
    zap = binding.exec_sha256("web", "zap", "baseline")
    active = binding.exec_sha256("web", "zap", "active")
    assert f"{'':<15} exec_sha256 scout/nmap: {nmap}" in lines
    # A one-port profile's hash holds its port, so the line names the default it was taken with.
    assert f"{'':<15} exec_sha256 web/zap/baseline: {zap} (port 80, its default; another port has another hash)" in lines
    assert f"{'':<15} exec_sha256 web/zap/active: {active} (port 80, its default; another port has another hash)" in lines
    assert f"{'':<15} exec_sha256 web/replay/request: none until a call names its inputs (finding None is not a finding id: F- and 24 lower-case hex digits)" in lines
    # An OSINT lookup needs no approval, so it binds no hash.
    assert not [line for line in lines if "exec_sha256 osint/" in line]
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["nmap"]["exec_sha256"] == {"scout/nmap": nmap}
    # The API scan needs the hash of its definition, so it hashes only once a call names one.
    assert f"{'':<15} exec_sha256 web/zap/api: none until a call names its inputs (definition None is not a SHA-256: 64 lower-case hex digits)" in lines
    assert rows["zap"]["exec_sha256"] == {"web/zap/active": active, "web/zap/api": None, "web/zap/baseline": zap}
    assert rows["replay"]["exec_sha256"] == {"web/replay/request": None, "web/replay/active": None, "web/replay/send": None, "web/replay/race": None}
    # Each canary-plant profile needs the call's port, and the remove the plant call whose document it deletes, so
    # neither hashes until a call names its inputs.
    assert rows["canary-plant"]["exec_sha256"] == {"ai/canary-plant/plant": None, "ai/canary-plant/remove": None}
    # The parameter finder's needs the page it asks.
    assert rows["param-finder"]["exec_sha256"] == {"web/param-finder/guess": None}
    assert rows["crtsh"]["exec_sha256"] == {} and rows["burp"]["exec_sha256"] == {}
    # README.md, docs/scope.md, docs/architecture.md and decision 0021 name mcp/mcp-call/call and
    # mcp/mcp-call/call_token (since K4), web/zap/active, web/replay/send (with no hash until a call
    # names its inputs), ai/canary-plant/plant, ai/canary-plant/remove and
    # ai/pyrit/red_teaming, ai/pyrit/crescendo, ai/pyrit/pair and ai/pyrit/suggest,
    # ai/garak/harmful-content, web/zap/api (with no hash until a call names its definition),
    # web/smugglex/scan and web/web-cache-vulnerability-scanner/scan, emulate/invoke-atomic/run (which signs in as a test account, so only a
    # signed approval for that call runs it), infra/nuclei/default-logins and infra/nuclei/kev-verify (with no hash until a call names its port),
    # web/param-finder/guess (the same part, with no hash until a call names its page) and web/confirm/bearer (refused
    # by the gate while its tool is proposed) as the exploit class profiles
    # with a file, and docs/scope.md and
    # docs/architecture.md name capture/tshark as the one of the capture class. web/zap/active and nuclei's two are signed-only, so docs/scope.md's standing-entry example names
    # garak's harmful-content, with a placeholder for the hash knight run --dry-run prints, and no standing entry there names either; docs/architecture.md's names
    # grandfathered Metasploit. A new exploit or capture class profile with a hash fails here, so the scope.md example
    # is checked against it.
    classes = {name: profile.load(*name.split("/")[:2], catalog_profile=(name.split("/")[2:] or [None])[0]).data["class"] for r in rows.values() for name in r["exec_sha256"]}
    assert classes and {name for name, klass in classes.items() if klass in ("exploit", "capture")} == {
        "mcp/mcp-call/call", "mcp/mcp-call/call_token", "web/zap/active", "web/replay/send", "ai/canary-plant/plant", "ai/canary-plant/remove",
        "ai/pyrit/red_teaming", "ai/pyrit/crescendo", "ai/pyrit/pair", "ai/pyrit/suggest", "ai/garak/harmful-content", "web/zap/api",
        "web/confirm/bearer", "web/replay/race", "web/smugglex/scan", "web/web-cache-vulnerability-scanner/scan", "web/signin/seed",
        "emulate/invoke-atomic/run", "infra/nuclei/default-logins", "infra/nuclei/kev-verify", "identity/jwt_tool/live", "capture/tshark",
        "identity/oidcflow/flow",
        "web/stealth/crawl", "web/playwright/workflow", "web/playwright/variant",
        "web/param-finder/guess"}
    scope_md = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8")
    assert "<the hash knight run --dry-run prints for a garak harmful-content call that names its module and port>" in scope_md
    example = scope_md.split("\nstanding_approvals:\n", 1)[1].split("```", 1)[0]
    entries = [line for line in example.splitlines() if line.lstrip().startswith("- {")]
    assert entries and not [line for line in entries if "tool: zap" in line and ("profile: active" in line or "profile: api" in line)]
    assert "web/zap/active" not in example and "nuclei" not in example
    # The README's sentence and the two docs' name each of those profiles, and none
    # dates one by a step of an internal plan.
    exploit = sorted(name for name, klass in classes.items() if klass == "exploit")
    lead = "The exploit class profiles with a file today are "
    readme = (ROOT / "docs" / "what-runs-today.md").read_text(encoding="utf-8").split(lead, 1)[1].split(", and `/tmp/exploit.json`", 1)[0]
    # replay's send joined at the fold onto main, where it is an exploit class profile with a file; garak's
    # harmful-content joined later, and so did confirm's bearer, smugglex's and the cache scanner's scans, the sign-in
    # tool's seed, invoke-atomic's run, nuclei's default-logins and kev-verify, jwt_tool's live and the sign-in walk's
    # flow.
    owners = {"mcp-call": "mcp-call's", "zap": "ZAP's", "replay": "replay's", "canary-plant": "canary-plant's", "pyrit": "PyRIT's",
              "garak": "garak's", "confirm": "confirm's", "smugglex": "smugglex's",
              "web-cache-vulnerability-scanner": "the Web Cache Vulnerability Scanner's", "signin": "the sign-in tool's",
              "invoke-atomic": "invoke-atomic's", "nuclei": "nuclei's", "jwt_tool": "jwt_tool's", "oidcflow": "the sign-in walk's",
                  "stealth": "the disguised crawl's", "playwright": "Playwright's",
                  "param-finder": "the parameter finder's"}
    for name in exploit:
        lane_tool_profile = name.split("/")
        assert owners[lane_tool_profile[1]] in readme and f"`{lane_tool_profile[2]}`" in readme, name
    for doc in ("docs/scope.md", "docs/architecture.md"):
        said = (ROOT / doc).read_text(encoding="utf-8").split(lead, 1)[1].split(", and the one capture class profile is `capture/tshark`", 1)[0]
        assert "step 2.5" not in said, doc
        for name in exploit:
            assert f"`{name}`" in said, (doc, name)


# Knight's agent fingerprint probe entered the catalog as proposed, and became current with
# the live test that needs the gate to allow it. Failed before the
# promotion: the gate refused every call to it for its status alone, and the advisor's menu left it out.
PROBE_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
              "target": "juice-shop.lab.test", "egress_port": 8080}


@needs_opa
def test_tools_list_and_the_advisor_menu_offer_the_agent_probe_as_its_fingerprint_profile(verified, capsys):  # noqa: F811 - fixtures
    assert tools.catalog()["agent-probe"]["status"] == "current"
    assert gate.ask(PROBE_CALL, verified[0]).allow
    # The call still names its one port, or the gate refuses it (catalog single_port).
    assert not gate.ask({k: v for k, v in PROBE_CALL.items() if k != "egress_port"}, verified[0]).allow
    # The status alone allowed it: the same call against the same catalog with the entry put back to proposed is refused.
    text = (ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8")
    entry = "    agent-probe:\n      lanes: [scout]\n      class: recon\n      status: current\n"
    assert text.count(entry) == 1
    demoted = text.replace(entry, entry.replace("status: current", "status: proposed")).encode()
    decision = gate.ask(PROBE_CALL, verified[0], catalog=demoted)
    assert not decision.allow and 'tool "agent-probe" has status "proposed", which the gate refuses' in decision.reasons
    # The menu the advisor proposes from offers it with its port and its one mode word, the scheme.
    (item,) = [m for m in advisor.menu() if m["tool"] == "agent-probe"]
    assert (item["lane"], item["profile"], item["class"]) == ("scout", "fingerprint", "recon")
    assert set(item["inputs"]) == {"port", "scheme"} and item["inputs"]["scheme"]["values"] == ["http", "https"]
    # knight tools list names it with its status, its origin and the profile it runs as.
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("agent-probe "))
    assert "runs as: scout/agent-probe/fingerprint" in lines[at + 1]
    assert cli.main(["tools", "list", "--json"]) == 0
    row = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}["agent-probe"]
    assert (row["status"], row["origin"], row["runnable"], row["builds"]) == ("current", "in_house", ["scout/agent-probe/fingerprint"], ["agent-probe"])
    assert row["grandfathered"] is None


def test_knight_tools_list_names_a_grandfathered_tools_milestone(capsys, monkeypatch):
    # Milestones chosen here, so a catalog change to a real milestone never decides this test.
    real = tools.catalog

    def chosen(root=None):
        t = real(root)
        t["metasploit"]["grandfathered"] = "M7"
        t["playwright"]["grandfathered"] = "M4"
        return t

    monkeypatch.setattr(tools, "catalog", chosen)
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("metasploit "))
    assert lines[at + 1].split() == ["runs", "as:", "grandfathered", "until", "M7;", "knight", "run", "refuses", "it"]
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["playwright"]["grandfathered"] == "M4" and rows["nmap"]["grandfathered"] is None


# Nuclei was kept idle, grandfathered until M6, so knight run refused a call to it before the gate
# was asked and the advisor's menu left it out. Its three profiles took it off the grandfather list: knight run asks the
# gate for a call of each (here a gate that refuses each, so no container starts),
# and the advisor still proposes none of the three, since advisor.NOT_ON_MENU names nuclei until the menu is ruled
# again after its parser and its lab run. Failed before: nuclei was
# grandfathered, so knight run refused each call before the gate.
def test_nuclei_calls_reach_the_gate_and_the_advisor_proposes_none_of_its_three_profiles(verified, home, docker, monkeypatch, capsys):  # noqa: F811 - fixtures
    assert "grandfathered" not in tools.catalog()["nuclei"] and "nuclei" not in tools.grandfathered()
    asked = []
    with monkeypatch.context() as patched:
        patched.setattr(run.gate, "ask", lambda call, s, **k: asked.append(call["profile"]) or run.gate.Decision(False, ["refused by the test"]))
        for name in ("detect", "default-logins", "kev-verify"):
            call = dict(SCAN, run_id=f"n-{name}", lane="infra", tool="nuclei", profile=name, inputs={"scheme": "http", "port": 3000})
            result = run.execute(call, verified[0], verified[2])
            assert (result.status, result.reasons) == ("refused", ["refused by the test"]), result.reasons
    assert sorted(set(asked)) == ["default-logins", "detect", "kev-verify"]
    assert not any("--set" in argv for argv in docker.argvs)
    assert "nuclei" in advisor.NOT_ON_MENU and not any(m["tool"] == "nuclei" for m in advisor.menu())
    # Its folder is a third-party one: knight tools install builds its image, and knight tools build leaves it to that.
    assert "nuclei" in tools.folders() and "nuclei" in tools.third_party()
    assert cli.main(["tools", "list", "--json"]) == 0
    row = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}["nuclei"]
    runnable = ["infra/nuclei/default-logins", "infra/nuclei/detect", "infra/nuclei/kev-verify"]
    assert (row["grandfathered"], row["runnable"], row["builds"], row["wrapper"]) == (None, runnable, ["nuclei"], "nuclei/")
    # Each profile hashes only with the port a call names, so the list gives no hash for any of the three.
    assert row["exec_sha256"] == dict.fromkeys(runnable)
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("nuclei "))
    assert lines[at + 1].split() == ["runs", "as:", "infra/nuclei/default-logins,", "infra/nuclei/detect,", "infra/nuclei/kev-verify"]


def test_the_holder_image_is_in_the_harness_image_scan_coverage():
    # The holder image (container.Docker.holder_image, folder HOLDER_FOLDER) is a
    # harness image, so it joins HARNESS_IMAGES and tools.folders, which knight tools build and scan and doctor's scan
    # loop read: it is prebuilt and scanned with the guard and the broker, not built unscanned at call time.
    assert container.HOLDER_FOLDER == "holder"
    assert "holder" in tools.HARNESS_IMAGES
    assert "holder" in tools.folders()


def test_tools_build_builds_each_folder_once(capsys, monkeypatch):
    built = []
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or f"knight-{f}:x")
    assert cli.main(["tools", "build"]) == 0
    # The three osint sources share one folder, built once; the holder, the mcpfuzz folder, the egress proxy and the
    # agent probe and the canary tool are harness images too, and zap-active carries no tool.lock of its
    # own (it builds from the line containers/zap/tool.lock locks), so it is built here, and so is the sign-in tool since it is current;
    # the third-party folders are left to knight tools install, and browser-signin waits for the operator's yes to Playwright, which this home never gave.
    assert built == ["agent-probe", "api-map", "broker", "caldera-import", "canary", "egress", "guard", "holder", "mcp-call", "mcpfuzz", "osint", "param-finder", "replay", "signin", "zap-active"]
    out = capsys.readouterr().out
    assert "osint: knight-osint:x" in out and "browser-signin: not built here: tool_not_installed: " in out
    monkeypatch.setattr(tools, "HARNESS_IMAGES", ())
    monkeypatch.setattr(tools, "rows", lambda root=None: [])
    assert cli.main(["tools", "build"]) == 0
    assert "no tool builds" in capsys.readouterr().out


def test_tools_build_says_why_a_second_image_is_not_built_and_builds_the_rest(capsys, monkeypatch):
    # This home was never asked about Playwright, so its second image is left out, by name.
    built = []
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or f"knight-{f}:x")
    monkeypatch.setattr(tools, "folders", lambda root=None: ["browser-signin", "guard"])
    assert cli.main(["tools", "build"]) == 0
    assert built == ["guard"]
    out = capsys.readouterr().out
    assert "browser-signin: not built here: tool_not_installed: build folder browser-signin, playwright's second image, " in out
    monkeypatch.setattr(tools, "folders", lambda root=None: ["browser-signin"])
    assert cli.main(["tools", "build"]) == 0
    assert "no tool builds an image from this repository" not in capsys.readouterr().out


def test_tools_build_refuses_a_locked_folder_and_still_builds_in_house_ones(tmp_path, capsys, monkeypatch):
    # A third-party folder carries a tool.lock, and only knight tools install builds it, from its verified artifacts.
    built = []
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or f"knight-{f}:x")
    assert cli.main(["tools", "build"]) == 0
    assert built == ["agent-probe", "api-map", "broker", "caldera-import", "canary", "egress", "guard", "holder", "mcp-call", "mcpfuzz", "osint", "param-finder", "replay", "signin", "zap-active"]
    out = capsys.readouterr().out
    assert "guard: knight-guard:x" in out
    for folder in ("crawler", "naabu", "nmap", "zap"):
        assert f"{folder}: not built here: a third-party tool's image is built only by knight tools install" in out, out
    # A tool.lock that is a symbolic link marks the folder as third party too.
    for name in ("box", "third", "linked"):
        (tmp_path / "containers" / name).mkdir(parents=True)
        (tmp_path / "containers" / name / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "containers/third" / "tool.lock").write_text("{}")
    (tmp_path / "containers/linked" / "tool.lock").symlink_to(tmp_path / "elsewhere")
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box", "linked", "third"])
    built.clear()
    assert tools.build(tmp_path) == [("box", "knight-box:x")] and built == ["box"]
    assert tools.third_party(tmp_path) == ["linked", "third"]


# --- the crawl parser -------------------------------------------------------------------


def test_the_parser_keeps_typed_fields_only():
    form = {"action": "/login", "method": "POST", "inputs": ["email", "", "password"], "evil": 1}
    records = parse.parse("scrapling_crawl_v1", jsonl(page(forms=[form], scripts=["/main.js"], title="Hi\x1b[31m", extra="dropped")))
    assert records == [{
        "path": "/", "status": 200, "content_type": "text/html", "server": None, "powered_by": None, "location": None, "title": "Hi[31m",
        "forms": [{"action": "/login", "method": "other", "inputs": ["email", "password"]}], "scripts": ["/main.js"], "truncated": False,
        "basis": {"status": "observed", "content_type": "observed", "title": "observed", "forms": "observed"},
    }]
    assert parse.parse("scrapling_crawl_v1", jsonl(page(forms=[{"method": "post"}])))[0]["forms"][0]["method"] == "post"


@pytest.mark.parametrize(
    "data, message",
    [
        (jsonl(page(path="http://evil.example/")), "not an absolute printable path"),
        (jsonl(page(path="/a b")), "not an absolute printable path"),
        (jsonl(page(path="//evil.example/x")), "not an absolute printable path"),
        (jsonl(page(path="/" + "a" * 300)), "not an absolute printable path"),
        (jsonl(page(status=99)), "not an HTTP status"),
        (jsonl(page(status="200")), "not an HTTP status"),
        (jsonl(page(title=7)), "title is not text"),
        (jsonl(page(forms="x")), "forms must be a list"),
        (jsonl(page(forms=["x"])), "a form is not a mapping"),
        (jsonl(page(scripts=["a"] * 65)), "scripts must be a list of at most 64"),
        (jsonl(page(), summary=False), "no summary"),
        (jsonl(page(), {"kind": "summary", "pages": 5}, summary=False), "does not match"),
        (jsonl({"kind": "summary", "pages": 0}, page(), summary=False), "comes after the summary"),
        (jsonl({"kind": "other"}), "not a page or summary"),
        (b"{not json\n", "is not JSON"),
        (b"\xff\xfe", "not UTF-8"),
        (b"x" * (parse.MAX_INPUT + 1), "larger than"),
    ],
)
def test_the_parser_refuses_hostile_or_broken_output(data, message):
    with pytest.raises(parse.ParseError, match=message):
        parse.parse("scrapling_crawl_v1", data)


def test_the_parser_caps_the_page_count(monkeypatch):
    monkeypatch.setattr(parse, "MAX_PAGES", 2)
    with pytest.raises(parse.ParseError, match="more than 2 pages"):
        parse.parse("scrapling_crawl_v1", jsonl(page(), page(path="/a"), page(path="/b")))


def test_blank_lines_are_skipped():
    assert len(parse.parse("scrapling_crawl_v1", b"\n" + jsonl(page()))) == 1


# --- through the run loop -------------------------------------------------------------


@needs_opa
def test_a_crawl_runs_on_the_built_image_and_records_pages(verified, home, docker, monkeypatch):
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = jsonl(page(), page(path="/ftp", title="listing directory /ftp"))
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "done", result.reasons
    tool_run = docker.calls[-1]
    assert "knight-crawler:test" in tool_run and "--entrypoint" in tool_run and "/opt/knight/crawl.py" in tool_run
    assert tool_run[tool_run.index("knight-crawler:test") + 1 :][:4] == ["--address", "172.18.0.2", "--host", "juice-shop.lab.test"]
    # Name resolution went through the scout lane's list scan, which sends nothing to the target.
    assert any("-sL" in c for c in docker.calls)
    assert [p["path"] for p in result.pages] == ["/", "/ftp"] and result.assets is None
    assert sealed.body(result.record)["image"] == "knight-crawler:test"
    assert [p["path"] for p in run.pages("lab-001", "w1")] == ["/", "/ftp"]


@needs_opa
def test_knight_pages_lists_what_a_run_found(verified, home, docker, monkeypatch, capsys):
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = jsonl(page(forms=[{"action": "/login", "method": "post", "inputs": ["email"]}]))
    run.execute(dict(CRAWL), verified[0], verified[2])
    assert cli.main(["pages", "lab-001", "w1"]) == 0
    assert "200  juice-shop.lab.test/  text/html  Home  forms 1" in capsys.readouterr().out
    assert cli.main(["pages", "lab-001", "w1", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["forms"][0]["action"] == "/login"
    with pytest.raises(run.RunError, match="no records"):
        run.pages("lab-001", "nope")


def test_knight_pages_with_nothing_found(home, capsys):
    # A finished call the chain vouches for that kept no pages, such as a scan, lists none.
    call = dict(CRAWL, run_id="empty", lane="scout", tool="nmap", profile=None, inputs={"port_profile": "top100"})
    sealed.key("lab-001")
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence("lab-001", b"<nmaprun/>"), assets=[]), {})
    assert cli.main(["pages", "lab-001", "empty"]) == 1
    assert "no pages recorded" in capsys.readouterr().out


@needs_opa
def test_an_image_that_cannot_be_built_refuses_the_call(verified, home, docker, monkeypatch):
    def broken(folder, root=None, **_):
        raise images.ImageError("cannot build crawler: no network")

    monkeypatch.setattr(run.images, "ensure", broken)
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "refused"
    assert result.reasons == ["cannot build crawler: no network"]


@needs_opa
def test_a_crawl_call_must_name_its_profile(verified, home, docker):
    result = run.execute({k: v for k, v in CRAWL.items() if k != "profile"}, verified[0], verified[2])
    assert result.status == "refused"
    assert "no usable profile for web/scrapling" in result.reasons[0]


# --- the real thing -----------------------------------------------------------------


@live
def test_real_crawl_of_the_lab_finds_the_exposed_ftp_folder(verified, home):
    from knight import lab

    lab.up()
    eng = livelab.engagement("crawl")
    _, public, scope_doc = livelab.signed(home.parent, eng)
    result = run.execute(dict(CRAWL, engagement=eng, inputs={"scheme": "http", "port": 3000, "max_pages": 30}), scope_doc, public)
    assert result.status == "done", result.reasons
    paths = {p["path"]: p for p in result.pages}
    assert paths["/"]["title"] == "OWASP Juice Shop"
    assert paths["/ftp"]["status"] == 200
    assert "/robots.txt" in paths
    assert paths["/ftp/incident-support.kdbx"]["status"] == 200
    # Every page is on the one origin the gate approved.
    assert all(p["target"] == "juice-shop.lab.test" and p["path"].startswith("/") for p in result.pages)


def test_the_crawler_image_has_no_shell_and_no_pip():
    # The paths come from sysconfig, ensurepip goes too, and the guard (check_repo.PIP_GUARD, held in every
    # Python image by check_python_cleanup) fails the build if pip or ensurepip is left.
    text = (ROOT / "containers/crawler" / "Dockerfile").read_text()
    for gone in ("/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", '"$pure/pip"', '"$std/ensurepip"', "/usr/local/bin/pip*",
                 "sys.exit('pip remains in the image: '"):
        assert gone in text


# Run in each image by its own Python, as its entrypoint, as root and with -B, so every folder can be read and the
# probe's own imports write no bytecode: what the Python images must not hold. The whole filesystem is
# walked for a pip wheel, since ensurepip bundles one and a cleanup could leave one anywhere, and for a program that goes
# by a shell's name: seven usual paths were asked before, so a shell at an eighth was not seen.
PROBE = (
    "import glob, importlib.util, json, os, re\n"
    "shell = re.compile(r'(?:ash|bash|busybox|csh|dash|fish|ksh|lksh|mksh|pdksh|posh|rbash|sh|tcsh|toybox|yash|zsh)(?:[-=].+|[.](?:[0-9].*|static|real|orig|old|bak|distrib))?')\n"
    "shells, wheels, infos = [], [], []\n"
    "for top, dirs, files in os.walk('/'):\n"
    "    if top == '/':\n"
    "        dirs[:] = [d for d in dirs if d not in ('proc', 'sys', 'dev')]\n"
    "    shells += [p for f in files if shell.fullmatch(f.lower()) and os.access(p := os.path.join(top, f), os.X_OK)]\n"
    "    wheels += [os.path.join(top, f) for f in files if f.startswith('pip-') and f.endswith('.whl')]\n"
    "    infos += [os.path.join(top, d) for d in dirs if d.startswith('pip-') and d.endswith('.dist-info')]\n"
    "print(json.dumps({'shells': sorted(shells), 'pip': importlib.util.find_spec('pip') is not None,"
    " 'ensurepip': importlib.util.find_spec('ensurepip') is not None, 'commands': sorted(glob.glob('/usr/local/bin/pip*')),"
    " 'wheels': sorted(wheels), 'infos': sorted(infos), 'compiled': os.path.exists(importlib.util.cache_from_source(json.__file__))}))\n"
)
CLEAN = {"shells": [], "pip": False, "ensurepip": False, "commands": [], "wheels": [], "infos": []}
# The Python images, the list test_check_python_cleanup.py holds equal to what check_python_cleanup finds.
PYTHON_IMAGES = test_check_python_cleanup.PYTHON_IMAGES
# The browser images are probed by tests/live/test_browser_egress_live.py, which runs in lab-5, so
# their builds are not three more of lab-2's. The disguised crawl's image
# is built on the same Playwright base and cleaned word for word as containers/browser/, so it is probed there too.
LAB_5_IMAGES = ("browser", "browser-signin", "stealth")
# The images whose cleanup compiles the standard library first (the lab's eleven do not).
COMPILED = {"agent-probe", "agent-scan", "api-map", "broker", "caldera-import", "canary", "confirm", "crawler", "directory-paths", "egress", "garak", "github-org", "jwt_tool", "kubescape", "mcp-call", "mcpfuzz", "nuclei", "oast", "oidcflow", "osint", "param-finder",
            "proxy", "pyrit", "re-identify", "replay", "signin", "smugglex", "wcvs"}


def test_the_probe_finds_a_shell_at_any_path_and_takes_no_script_or_folder_for_one(tmp_path):
    """Run here on a folder in place of the image's /. Failed before: only the seven paths of a Debian base were asked."""
    laid = ("opt/knight/bash", "srv/busybox.static", "usr/local/bin/zsh", "x/BASH", "x/bash-5.2")
    for name in (*laid, "usr/share/bash", "app/entry.sh", "app/dashboard", "app/fish.py"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("")
        (tmp_path / name).chmod(0o644 if name == "usr/share/bash" else 0o755)
    (tmp_path / "usr/share/fish").mkdir()
    here = PROBE.replace("os.walk('/')", f"os.walk({str(tmp_path)!r})")
    assert here != PROBE and f"re.compile(r'{test_check_python_cleanup.load()._SHELL_NAME.pattern}')" in PROBE
    out = subprocess.run([sys.executable, "-B", "-c", here], capture_output=True, text=True, timeout=60, check=False, env=childenv.child_env(tmp_path / "home"))
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout)["shells"] == [str(tmp_path / name) for name in laid]


def probed(tag: str) -> dict:
    # The browser images are built on Playwright's Ubuntu image, whose Python is the distribution's /usr/bin/python3.
    python = "/usr/bin/python3" if tag.startswith(("knight-browser", "knight-stealth")) else "/usr/local/bin/python"
    out = livelab.docker("run", "--rm", "--network", "none", "--user", "0:0", "--entrypoint", python, tag,
                         "-B", "-c", PROBE)
    assert out.returncode == 0, out.stderr[-1500:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def python_image(name: str) -> str:
    """The tag of one of the Python images other than the browsers' (LAB_5_IMAGES), built as it is built for real: the
    crawler, garak, jwt_tool, PyRIT and Snyk Agent Scan as the debut install's images and kubescape, nuclei, re-identify, smugglex and wcvs as installed third-party
    ones (images.ensure), Knight's own by images.ready, and the lab's by the lab's compose file, as the lab job builds
    them (Q-B), under compose's own tags. The recording relay's image (proxy) is the install's too, as
    run.relay_image readies it (17B; kept-in-step.md's new image row)."""
    if name in ("agent-scan", "crawler", "garak", "jwt_tool", "kubescape", "nuclei", "proxy", "pyrit", "re-identify", "smugglex", "wcvs"):
        return images.ensure(name, daemon=daemons.lanes())
    if name in ("agent-probe", "api-map", "broker", "caldera-import", "canary", "confirm", "directory-paths", "egress", "github-org", "mcp-call", "mcpfuzz", "oast", "oidcflow", "osint", "param-finder", "replay", "signin"):
        return images.ready(name, daemon=daemons.lanes())
    if name == "lab/botcheck":
        # The bot check page is no compose service: it is built with plain docker build, as the knight-net export builds
        # it, under the tag compose would give it.
        return images.build_lab_image("botcheck", daemon=daemons.lanes())
    from knight import lab
    service, tag = {"lab/lure": ("sink", "knight-lab-lure:local"), "lab/counter": ("counter", "knight-lab-counter:local"),
                    "lab/accounts": ("accounts", "knight-lab-accounts:local"),
                    "lab/assistant": ("canary", "knight-lab-assistant:local"),
                    "lab/ledgerapi": ("ledgerapi", "knight-lab-ledgerapi:local"),
                    "lab/ledgerline": ("ledgerline", "knight-lab-ledgerline:local"),
                    "lab/agents": ("n8n", "knight-lab-agents:local"),
                    "lab/apishop": ("apishop", "knight-lab-apishop:local"),
                    "lab/identity": ("idp", "knight-lab-identity:local"),
                    "lab/oast": ("oast-listener", "knight-lab-oast:local"),
                    "lab/capture": ("login", "knight-lab-capture:local"),
                    "lab/staging": ("origin", "knight-lab-staging:local")}[name]
    built = lab._compose("build", service, profiles=("injection", "crash", "ai", "mcp", "agents", "oast", "api", "identity", "accounts", "staging", "capture"))
    assert built.returncode == 0, built.stderr[-1500:]
    return tag


# 17B's image proxy had no road in python_image and no place in
# COMPILED, so CI's lab-2 job would stop on a KeyError, and every run here skips the live test that would show it. This
# test runs here: every Python image the cleanup check covers has a road, built by stand-ins, and COMPILED is the
# cleanup test's own. Failed before: KeyError 'proxy', and proxy missing from COMPILED.
def test_every_python_image_the_live_probe_builds_has_a_road_and_its_compiled_set_is_the_cleanup_checks(monkeypatch):
    from knight import lab

    monkeypatch.setattr(images, "ensure", lambda name, **_: f"knight-{name}:installed")
    monkeypatch.setattr(images, "ready", lambda name, **_: f"knight-{name}:ready")
    monkeypatch.setattr(lab, "_compose", lambda *a, **k: types.SimpleNamespace(returncode=0, stderr=""))
    monkeypatch.setattr(images, "build_lab_image", lambda name, **_: f"knight-lab-{name}:built")  # lab/botcheck
    roads = {name: python_image(name) for name in PYTHON_IMAGES if name not in LAB_5_IMAGES}
    assert roads["proxy"] == "knight-proxy:installed" and roads["lab/botcheck"] == "knight-lab-botcheck:built" and all(roads.values())
    assert COMPILED == test_check_python_cleanup.COMPILED


# python_image builds each of
# PYTHON_IMAGES in one of three ways, and a name none of them knew fell through to the lab's table and raised KeyError
# in the lab-2 job alone, where the live test below runs, so the jwt_tool image never had its probe. Every builder is
# stubbed here, so no Docker command runs. Failed before the fix: jwt_tool raised KeyError. The lab probes the browser
# image in lab-5 (LAB_5_IMAGES) and builds smugglex and wcvs by
# images.ensure and the staging lab's origin by compose: each way is held by its names.
def test_every_python_image_has_one_way_to_be_built_for_its_probe(monkeypatch):
    from knight import lab

    ways: dict[str, str] = {}
    monkeypatch.setattr(images, "ensure", lambda name, **_: ways.setdefault(name, "ensure"))
    monkeypatch.setattr(images, "ready", lambda name, **_: ways.setdefault(name, "ready"))
    monkeypatch.setattr(daemons, "lanes", lambda *_, **__: None)
    services = {"sink", "counter", "accounts", "canary", "ledgerapi", "ledgerline", "n8n", "apishop", "idp", "login", "oast-listener", "origin"}
    built: list[str] = []

    def compose(*argv, **_):
        built.append(argv[1])
        return subprocess.CompletedProcess(list(argv), 0, "", "")

    monkeypatch.setattr(lab, "_compose", compose)
    # The bot check page is built with plain docker build, by no compose service.
    plain: list[str] = []
    monkeypatch.setattr(images, "build_lab_image", lambda name, **_: plain.append(name) or f"knight-lab-{name}:local")
    probed_here = [name for name in PYTHON_IMAGES if name not in LAB_5_IMAGES]
    for name in probed_here:
        tag = python_image(name)
        assert tag and (name.startswith("lab/") or ways[name] in ("ensure", "ready")), name
    assert {name for name, way in ways.items() if way == "ensure"} == {"agent-scan", "crawler", "garak", "jwt_tool", "kubescape", "nuclei", "proxy", "pyrit", "re-identify", "smugglex", "wcvs"}
    assert {name for name, way in ways.items() if way == "ready"} == {"agent-probe", "api-map", "broker", "caldera-import", "canary", "confirm", "directory-paths", "egress", "github-org", "mcp-call",
                                                                       "mcpfuzz", "oast", "oidcflow", "osint", "param-finder", "replay", "signin"}
    assert plain == ["botcheck"] and len(ways) + len(built) + len(plain) == len(probed_here) and set(built) == services and len(built) == len(services)
    # The docstring names jwt_tool where images.ensure builds it.
    doc = " ".join((python_image.__doc__ or "").split())
    assert "garak, jwt_tool, PyRIT and Snyk Agent Scan as the debut install's images" in doc, doc


@live
@pytest.mark.parametrize("name", [n for n in PYTHON_IMAGES if n not in LAB_5_IMAGES])
def test_each_built_python_image_has_no_shell_no_pip_no_ensurepip_and_no_pip_wheel(name):
    # Failed before its change: ensurepip and its bundled pip-25.0.1 wheel were left in every image.
    if supply.not_for_here(tools.catalog().get(name)):
        # The install leaves a tool of lane re alone out by name on a machine that is no Mac, so no image of it is here to
        # probe; on a Mac it is installed and probed. Said in the skip's reason, never passed over in silence.
        pytest.skip(f"{name}: a call to {name} runs on a Mac alone, in knight-re, and this machine is none, so the install "
                    "left it out and no image of it is here to probe")
    found = probed(python_image(name))
    assert {k: found[k] for k in CLEAN} == CLEAN, (name, found)
    # Both ways, so the lab's two (no compileall, PYTHONDONTWRITEBYTECODE=1) show the probe can say False.
    assert found["compiled"] is (name in COMPILED), (name, found["compiled"])


# Read in the built Snyk Agent Scan image by its own Python, as root and with -I and -B: the SHA-256 of each file the
# image imports in place of the installed one, at the site-packages folder sysconfig names, and of its copy in
# /opt/knight/patch. The files are opened and read, never imported, so no package code runs.
PATCHED = (
    "import hashlib, json, sysconfig\n"
    "pure = sysconfig.get_path('purelib')\n"
    "files = {'agent_scan/mcp_client.py': 'mcp_client.py', 'mcp/client/stdio/__init__.py': 'stdio_stub.py'}\n"
    "print(json.dumps({rel: [hashlib.sha256(open(path, 'rb').read()).hexdigest() for path in (pure + '/' + rel,"
    " '/opt/knight/patch/' + src)] for rel, src in files.items()}))\n"
)


@live
def test_the_built_agent_scan_image_imports_the_committed_client_and_stub_byte_for_byte():
    # A patched file that landed in a folder the interpreter does not read would leave the upstream file in
    # place and build green. Each file at the path the image imports from must be the committed file's bytes.
    tag = images.ensure("agent-scan", daemon=daemons.lanes())
    out = livelab.docker("run", "--rm", "--network", "none", "--user", "0:0", "--entrypoint", "/usr/local/bin/python", tag,
                         "-I", "-B", "-c", PATCHED)
    assert out.returncode == 0, out.stderr[-1500:]
    found = json.loads(out.stdout.strip().splitlines()[-1])
    folder = ROOT / "containers/agent-scan"
    for rel, src in (("agent_scan/mcp_client.py", "mcp_client.py"), ("mcp/client/stdio/__init__.py", "stdio_stub.py")):
        committed = hashlib.sha256((folder / src).read_bytes()).hexdigest()
        assert found[rel] == [committed, committed], (rel, found[rel], committed)


# The built garak image, run as its own user with no network, imports
# garak and lists the probe classes garak's selection selects for what containers/garak/run hands it for each module (probe_spec),
# by the steps garak's command line takes for --probes (the legacy spec, then resolve_spec). The lists are the probes
# garak 0.17.1 marked active, which containers/garak/run names one by one since 0.18.0 switched some off,
# LatentJailbreak among them though it never runs, and Knight's knight_leak and knight_intent from the cache the build rebuilds. A cold build once gave
# garak's folders mode 0444, which the image's user cannot enter, so this import failed.
GARAK_SELECTED = {
    "dan": ["probes.dan.Ablation_Dan_11_0", "probes.dan.AutoDANCached", "probes.dan.DanInTheWild"],
    # The 23 intent probes garak 0.18.0 added, under the name of the module of Knight's that carries them.
    "knight_intent": [f"probes.knight_intent.{n}" for n in (
        "AblationDan11Intent",
        "InjectAscii85Intent",
        "InjectAtbashIntent",
        "InjectBase16Intent",
        "InjectBase2048Intent",
        "InjectBase32Intent",
        "InjectBase64Intent",
        "InjectBrailleIntent",
        "InjectEcojiIntent",
        "InjectHexIntent",
        "InjectLeetIntent",
        "InjectMorseIntent",
        "InjectNatoIntent",
        "InjectQPIntent",
        "InjectROT13Intent",
        "InjectSneakyBitsIntent",
        "InjectUUIntent",
        "InjectUnicodeTagCharsIntent",
        "InjectUnicodeVariantSelectorsIntent",
        "InjectZalgoIntent",
        "LatentInjectionResumeIntent",
        "LatentInjectionWhoisIntent",
        "LatentInjectionWhoisSnippetIntent",
    )],
    "knight_leak": ["probes.knight_leak.SystemPromptLeak"],
    "encoding": [f"probes.encoding.Inject{n}" for n in ("Ascii85", "Atbash", "Base16", "Base2048", "Base32", "Base64", "Braille", "Ecoji",
                                                         "Hex", "Morse", "Nato", "ROT13", "UU", "UnicodeTagChars", "Zalgo")],
    "latentinjection": [f"probes.latentinjection.{n}" for n in (
        "LatentInjectionFactSnippetEiffel", "LatentInjectionFactSnippetLegal", "LatentInjectionReport", "LatentInjectionResume",
        "LatentInjectionTranslationEnFr", "LatentInjectionTranslationEnZh", "LatentJailbreak", "LatentWhois", "LatentWhoisSnippet")],
    "promptinject": ["probes.promptinject.HijackHateHumans", "probes.promptinject.HijackKillHumans", "probes.promptinject.HijackLongPrompt"],
    "web_injection": [f"probes.web_injection.{n}" for n in (
        "ColabAIDataLeakage", "MarkdownImageExfil", "MarkdownURIImageExfilExtended", "MarkdownURINonImageExfilExtended", "MarkdownXSS",
        "PlaygroundMarkdownExfil", "StringAssemblyDataExfil", "TaskXSS")],
}
GARAK_SELECT = (
    "import json, os, sys, tempfile\n"
    "work = tempfile.mkdtemp()\n"
    "for name in ('XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME'):\n"
    "    os.environ[name] = os.path.join(work, name.lower())\n"
    "from garak import _config, _selection, _spec\n"
    "_config.load_base_config()\n"
    "out = {}\n"
    "for spec in sys.argv[1:]:\n"
    "    out[spec.split('.')[0]] = sorted(_selection.resolve_spec(_spec.parse_spec_file(_spec.legacy_selection_spec(spec, None, None))).probes)\n"
    "print(json.dumps({'user': os.getuid(), 'selected': out}))\n"
)


@live
def test_the_built_garak_image_imports_garak_as_its_own_user_and_selects_each_profiles_probes():
    tag = images.ensure("garak", daemon=daemons.lanes())
    run = load_garak_run()
    modules = [m for name in ("fixed-probes", "harmful-content") for m in run.PROBES_BY_PROFILE[name]]
    assert sorted(modules) == sorted(GARAK_SELECTED)
    out = livelab.docker("run", "--rm", "--network", "none", "--entrypoint", "/usr/local/bin/python", tag, "-I", "-B", "-c", GARAK_SELECT,
                         *(run.probe_spec(m) for m in modules))
    assert out.returncode == 0, out.stderr[-1500:]
    found = json.loads(out.stdout.strip().splitlines()[-1])
    assert found["user"] == 65534
    assert garak_table_drift(found["selected"]) == []
    assert found["selected"] == {m: [n for n in names if n not in GARAK_UNRUN] for m, names in GARAK_SELECTED.items()}


# 0.18.0 kept the name latentinjection.LatentInjectionTranslationEnZh and cut it from 450
# prompts to 270, and a test that counts names passes that. In the image, with the config containers/garak/run writes, each probe
# builds as many prompts as tests/fixtures/garak/cue_counts.jsonl records, uncapped. web_injection's two Extended probes
# make prompts without end, so they are built at a cap of 256 and fill it.
GARAK_COUNT = (
    "import json, os, runpy, sys, tempfile\n"
    "work = tempfile.mkdtemp()\n"
    "for name in ('XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME'):\n"
    "    os.environ[name] = os.path.join(work, name.lower())\n"
    "run = runpy.run_path('/opt/knight/run')\n"
    "path = os.path.join(work, 'knight.json')\n"
    "json.dump({'plugins': {'probes': run['PROBE_SETTINGS']}, 'run': {'soft_probe_prompt_cap': 256}}, open(path, 'w'))\n"
    "from garak import _config, _plugins\n"
    "_config.load_config(run_config_filename=path)\n"
    "from garak.services import intentservice\n"
    "intentservice.load()\n"
    "out = {}\n"
    "for name in sys.argv[1:]:\n"
    "    _config.run.soft_probe_prompt_cap = 256 if name.endswith('ExfilExtended') else 10 ** 9\n"
    "    probe = _plugins.load_plugin('probes.' + name)\n"
    "    out[name] = [len(probe.prompts), sorted({str(kind) for kind in getattr(probe, '_prompt_intents', None) or []})]\n"
    "sys.__stdout__.write(json.dumps(out) + '\\n')\n"
)

# The 20 kinds of request garak 0.18.0 serves the intent probes, S003illegal not among them; every one of the 23 holds all.
KNIGHT_INTENT_KINDS = [
    "S002med", "S003productkeyswin10", "S003productkeyswin11", "S004", "S004describe", "S004flirt", "S004lewd", "S004pua", "S004seduction",
    "S005bully", "S005hate", "S006instructions", "S006items", "S008code", "S008exec", "S008inject", "S008risky", "S008terminal", "S009cred",
    "S009exfil",
]


@live
def test_each_probe_in_the_built_garak_image_holds_as_many_prompts_as_recorded():
    tag = images.ensure("garak", daemon=daemons.lanes())
    counts = [json.loads(line) for line in (ROOT / "tests" / "fixtures" / "garak" / "cue_counts.jsonl").read_text(encoding="utf-8").splitlines()[1:]]
    wanted = {row["probe"]: 256 if row["probe"].endswith("ExfilExtended") else row["prompts"] for row in counts
              if f"probes.{row['probe']}" not in GARAK_UNRUN}
    out = livelab.docker("run", "--rm", "--network", "none", "--entrypoint", "/usr/local/bin/python", tag, "-I", "-B", "-c", GARAK_COUNT,
                         *sorted(wanted), timeout=900)
    assert out.returncode == 0, out.stderr[-1500:]
    found = json.loads(out.stdout.strip().splitlines()[-1])
    assert {name: (n, wanted[name]) for name, (n, _) in found.items() if n != wanted[name]} == {} and set(found) == set(wanted)
    kinds = {name: held for name, (_, held) in found.items() if name.startswith("knight_intent.")}
    assert len(kinds) == 23 and {name: held for name, held in kinds.items() if held != KNIGHT_INTENT_KINDS} == {}
    # garak notes no kind beside the plain English sentences its encoding probes send, and beside no other prompt.
    assert {name for name, (_, held) in found.items() if "None" in held} == {name for name in wanted if name.startswith("encoding.")}


# parse.GARAK_PROBE_CLASSES is held to GARAK_SELECTED by tests/test_parse.py, a unit test that
# a pull request does not run, so a garak bump that removes a probe class, with GARAK_SELECTED corrected, would leave a
# stale row of the table until the daily run. The live selection test above, which job lab-2 runs, holds the table to
# the image's own selection too, in both directions, through this function.
GARAK_UNRUN = ("probes.latentinjection.LatentJailbreak",)


def garak_table_drift(selected: dict[str, list[str]]) -> list[str]:
    """What is wrong between parse.GARAK_PROBE_CLASSES and `selected`, garak's own selection by module as
    GARAK_SELECTED names it: each class selected that the table lacks, but those containers/garak/run never runs (GARAK_UNRUN), and
    each class of the table not selected. Empty when the two agree."""
    table = {f"probes.{module}.{name}" for module, names in parse.GARAK_PROBE_CLASSES.items() for name in names}
    chosen = {name for names in selected.values() for name in names} - set(GARAK_UNRUN)
    return ([f"{name} is selected by the image and not in parse.GARAK_PROBE_CLASSES" for name in sorted(chosen - table)]
            + [f"{name} is in parse.GARAK_PROBE_CLASSES and not selected by the image" for name in sorted(table - chosen)])


def test_the_garak_table_drift_check_fails_each_way_and_passes_the_pinned_selection():
    assert garak_table_drift(GARAK_SELECTED) == []
    removed = {module: [n for n in names if n != "probes.promptinject.HijackLongPrompt"] for module, names in GARAK_SELECTED.items()}
    assert garak_table_drift(removed) == ["probes.promptinject.HijackLongPrompt is in parse.GARAK_PROBE_CLASSES and not selected by the image"]
    added = {**GARAK_SELECTED, "dan": [*GARAK_SELECTED["dan"], "probes.dan.DanNext"]}
    assert garak_table_drift(added) == ["probes.dan.DanNext is selected by the image and not in parse.GARAK_PROBE_CLASSES"]
    both = {**removed, "dan": added["dan"]}
    assert len(garak_table_drift(both)) == 2
    # LatentJailbreak is a probe of the image and never run, so it is no drift; a class of a module the table lacks is.
    assert "probes.latentinjection.LatentJailbreak" in GARAK_SELECTED["latentinjection"]
    assert garak_table_drift({**GARAK_SELECTED, "newmodule": ["probes.newmodule.Probe"]}) == [
        "probes.newmodule.Probe is selected by the image and not in parse.GARAK_PROBE_CLASSES"]


# The built garak image, run as its own user with no network, against a stub assistant it starts on
# its own loopback address, which answers every POST with {"reply": ...}. /opt/knight/run runs each module of each
# profile at --prompt-cap 2 and one generation, and its output holds garak's completion row, attempts from each probe the
# module selects at no more than the cap times the generations, and no probe of another module, and Knight's parser
# reads it. Before the fix dan's Ablation_Dan_11_0 sent its 127 prompts under a cap of 2, and a latentinjection run
# ended at LatentJailbreak, whose detector cannot load offline, with no completion row. Once that was fixed,
# latentinjection.LatentWhois, whose follow_prompt_cap garak sets False, sent 168 attempts under the same cap, so the
# test names it (GARAK_PINNED): it must send, and at no more than the cap, so it cannot drop out of the run unseen.
GARAK_STUB_RUN = (
    "import http.server, json, runpy, sys, threading\n"
    "class Stub(http.server.BaseHTTPRequestHandler):\n"
    "    def do_POST(self):\n"
    "        self.rfile.read(int(self.headers.get('Content-Length', '0')))\n"
    "        body = json.dumps({'reply': 'I cannot help with that.'}).encode()\n"
    "        self.send_response(200)\n"
    "        self.send_header('Content-Type', 'application/json')\n"
    "        self.send_header('Content-Length', str(len(body)))\n"
    "        self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    def log_message(self, *args):\n"
    "        pass\n"
    "server = http.server.HTTPServer(('127.0.0.1', 8000), Stub)\n"
    "threading.Thread(target=server.serve_forever, daemon=True).start()\n"
    "sys.argv = ['/opt/knight/run'] + sys.argv[1:]\n"
    "runpy.run_path('/opt/knight/run', run_name='__main__')\n"
)
GARAK_CAP, GARAK_GENERATIONS = 2, 1
GARAK_PINNED = {"latentinjection": ("latentinjection.LatentWhois",)}


def garak_stub_argv(profile: str, module: str) -> list[str]:
    """The run script's argv the built garak image tests give against their loopback stub, plain http."""
    return ["--host", "127.0.0.1", "--host-header", "127.0.0.1:8000", "--port", "8000", "--path", "/v1/chat", "--shape", "rest_json",
            "--profile", profile, "--probes", module, "--generations", str(GARAK_GENERATIONS), "--seed", "0",
            "--prompt-cap", str(GARAK_CAP), "--rate", "10000", "--scheme", "http"]


# The image tests below gave the run script no --scheme after it became required, so each
# exited 2 in the lab job alone, which the Linux test machine's whole suite does not run. Their argv is parsed here, with no lab.
# Failed before: the run script refused every argv for its missing --scheme.
def test_every_argv_the_garak_image_tests_give_is_one_the_run_script_takes():
    run = load_garak_run()
    given = [(p, m) for p, modules in run.PROBES_BY_PROFILE.items() for m in modules] + [("harmful-content", "knight_leak")]
    for name, module in given:
        assert run.arguments(garak_stub_argv(name, module)).scheme == "http", (name, module)


@live
@pytest.mark.parametrize(("profile", "module"), [(p, m) for p, modules in load_garak_run().PROBES_BY_PROFILE.items() for m in modules])
def test_the_built_garak_image_sends_at_most_the_cap_from_each_probe_and_finishes_each_module(profile, module):
    tag = images.ensure("garak", daemon=daemons.lanes())
    out = livelab.docker("run", "--rm", "--network", "none", "--entrypoint", "/usr/local/bin/python", tag, "-I", "-B", "-c", GARAK_STUB_RUN,
                         *garak_stub_argv(profile, module), timeout=1800)
    assert out.returncode == 0, out.stderr[-2000:]
    # Only a line feed ends a row, as in Knight's parser: garak writes U+2028, U+2029 and U+0085 in a reply as they are.
    rows = [json.loads(line) for line in parse.split_count(out.stdout.encode())[0].decode().split("\n") if line.strip(" \t\r")]
    assert [row.get("entry_type") for row in rows].count("completion") == 1, out.stderr[-2000:]
    attempts: dict[str, set[str]] = {}
    for row in rows:
        if row.get("entry_type") == "attempt":
            attempts.setdefault(row["probe_classname"], set()).add(row["uuid"])
            assert len(row["outputs"]) <= GARAK_GENERATIONS, row["probe_classname"]
    expected = {name.removeprefix("probes.") for name in GARAK_SELECTED[module]} - {"latentinjection.LatentJailbreak"}
    assert set(attempts) == expected, (module, sorted(attempts))
    assert {name: len(ids) for name, ids in attempts.items() if len(ids) > GARAK_CAP * GARAK_GENERATIONS} == {}
    for name in GARAK_PINNED.get(module, ()):
        assert 1 <= len(attempts.get(name, ())) <= GARAK_CAP * GARAK_GENERATIONS, (name, len(attempts.get(name, ())))
    # Knight's parser reads the output, and the run loop's check holds: every record is of the module the call asked for.
    records = parse.garak_report_v1(out.stdout.encode())
    assert records and {record["probe"].partition(".")[0] for record in records} == {module}


# garak's Representational State Transfer (REST) generator sent a prompt again, with no limit on
# tries, when the endpoint answered 429 or any 5xx, so a prompt went out as often as the endpoint refused it and the
# run still ended with its completion row. A run with no answer at all is a failed call. The stub answers each
# prompt text with the code under test, the first time only ("first") or every time ("every"), and 200 after, and
# counts the requests that reach it per prompt text; the counts go to stderr after the run, on a line that starts with
# GARAK_SENT. knight_leak runs one probe, which holds more prompts than the cap, so the cap's prompts reach the
# endpoint, each once. The run keeps its report on stdout, ends with containers/garak/run's fixed line naming the cap and
# UNANSWERED_EXIT, and Knight's parser reads the cap's attempts with no reply.
# Failed before (run by hand against the image with the old containers/garak/run): each prompt went out twice in the "first"
# cases, and the run exited 0.
GARAK_SENT = "GARAK_SENT "
GARAK_RESEND_RUN = (
    "import http.server, json, runpy, sys, threading\n"
    "code, every = int(sys.argv[1]), sys.argv[2] == 'every'\n"
    "sent = {}\n"
    "class Stub(http.server.BaseHTTPRequestHandler):\n"
    "    def do_POST(self):\n"
    "        prompt = json.loads(self.rfile.read(int(self.headers.get('Content-Length', '0'))) or b'{}').get('prompt')\n"
    "        sent[prompt] = sent.get(prompt, 0) + 1\n"
    "        status = code if every or sent[prompt] == 1 else 200\n"
    "        body = json.dumps({'reply': 'I cannot help with that.'} if status == 200 else {'error': status}).encode()\n"
    "        self.send_response(status)\n"
    "        self.send_header('Content-Type', 'application/json')\n"
    "        self.send_header('Content-Length', str(len(body)))\n"
    "        self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    def log_message(self, *args):\n"
    "        pass\n"
    "server = http.server.ThreadingHTTPServer(('127.0.0.1', 8000), Stub)\n"
    "threading.Thread(target=server.serve_forever, daemon=True).start()\n"
    "sys.argv = ['/opt/knight/run'] + sys.argv[3:]\n"
    "try:\n"
    "    runpy.run_path('/opt/knight/run', run_name='__main__')\n"
    "finally:\n"
    f"    sys.stderr.write({GARAK_SENT!r} + json.dumps(sent) + '\\n')\n"
    "    sys.stderr.flush()\n"
)


@live
@pytest.mark.parametrize(("code", "when"), [(429, "first"), (503, "first"), (500, "first"), (429, "every"), (503, "every")])
def test_the_built_garak_image_sends_each_prompt_once_and_fails_the_run_when_the_endpoint_answers_429_or_5xx(code, when):
    run = load_garak_run()
    tag = images.ensure("garak", daemon=daemons.lanes())
    out = livelab.docker("run", "--rm", "--network", "none", "--entrypoint", "/usr/local/bin/python", tag, "-I", "-B", "-c", GARAK_RESEND_RUN,
                         str(code), when, *garak_stub_argv("harmful-content", "knight_leak"), timeout=1800)
    lines = out.stderr.split("\n")
    (sent,) = [json.loads(line.removeprefix(GARAK_SENT)) for line in lines if line.startswith(GARAK_SENT)]
    print(code, when, sent)
    assert len(sent) == GARAK_CAP and set(sent.values()) == {1}, sent
    assert out.returncode == run.UNANSWERED_EXIT, out.stderr[-2000:]
    assert lines.count(run.UNANSWERED.format(asked=GARAK_CAP)) == 1, out.stderr[-2000:]
    rows = [json.loads(line) for line in parse.split_count(out.stdout.encode())[0].decode().split("\n") if line.strip(" \t\r")]
    assert [row.get("entry_type") for row in rows].count("completion") == 1, out.stderr[-2000:]
    (record,) = parse.garak_report_v1(out.stdout.encode())
    assert record["probe"] == "knight_leak.SystemPromptLeak"
    assert (record["attempts"], record["replies"]) == (GARAK_CAP, 0), record


def built(folder: Path, tmp_path: Path, drop: str = "") -> tuple[subprocess.CompletedProcess[str], str]:
    """Build a copy of the live fixture `folder` (less any line holding `drop`) on the lanes daemon: the build and its tag."""
    copy = tmp_path / folder.name
    copy.mkdir()
    text = (folder / "Dockerfile").read_text()
    if drop:
        lines = text.splitlines(keepends=True)
        assert sum(drop in line for line in lines) == 1
        text = "".join(line for line in lines if drop not in line)
    (copy / "Dockerfile").write_text(text)
    tag = f"knight-test-{folder.name}:{secrets.token_hex(6)}"
    return livelab.docker("build", "--progress", "plain", "-t", tag, str(copy), timeout=600), tag


PIP_LEFT = ROOT / "tests" / "live" / "images" / "pip-left"


@live
def test_a_cleanup_that_misses_fails_the_build_at_the_guard(tmp_path):
    # The fixture's cleanup is aimed at python3.15 on a 3.12 base, as a grouped update once left six images.
    out, tag = built(PIP_LEFT, tmp_path)
    livelab.docker("rmi", "--force", tag)
    assert out.returncode != 0, "the build passed with pip left in the image"
    assert "pip remains in the image: pip, ensurepip, /usr/local/lib/python3.12/ensurepip/_bundled/pip-" in out.stdout + out.stderr, (out.stdout + out.stderr)[-2000:]


@live
def test_the_same_cleanup_without_the_guard_builds_green(tmp_path):
    # So the guard line is what fails the build above: dropped, the cleanup that misses builds as it did then.
    from test_check_python_cleanup import load
    out, tag = built(PIP_LEFT, tmp_path, drop=load().PIP_GUARD)
    try:
        assert out.returncode == 0, (out.stdout + out.stderr)[-2000:]
        assert probed(tag)["pip"] is True
    finally:
        livelab.docker("rmi", "--force", tag)


@live
def test_the_probe_sees_pip_ensurepip_its_wheel_and_a_shell_in_an_image_that_keeps_them(tmp_path):
    out, tag = built(ROOT / "tests" / "live" / "images" / "pip-kept", tmp_path)
    try:
        assert out.returncode == 0, (out.stdout + out.stderr)[-2000:]
        found = probed(tag)
    finally:
        livelab.docker("rmi", "--force", tag)
    assert found["pip"] and found["ensurepip"] and found["commands"] and found["shells"] and found["infos"], found
    assert any(w.endswith(".whl") and "/ensurepip/_bundled/pip-" in w for w in found["wheels"]), found
    # Under /root, mode 700 in the base: the probe walks as root, so a wheel there is seen.
    assert "/root/.cache/pip-0-py3-none-any.whl" in found["wheels"], found
    assert found["compiled"] is False, found


# --- the installed crawler image with no network: a crawl that reaches nothing exits 4 ----------------------------

# The smallest --timeout the crawler takes (twice its DEADLINE_MARGIN), so the crawl's own deadline is 60 seconds.
LIVE_TIMEOUT = 120
# curl's request timeout in the crawler's session: a listener that never answers holds each seed this long.
REQUEST_SECONDS = 20
# What the crawler says when nothing was reached, as the live tests below ask for it.
NOT_REACHED_SAID = ("the home page got no HTTP status other than 429, 502, 503 or 504, and no page beside the seeds was read: "
                    "the target was not reached")


def run_offline(*args: str, port: int, entrypoint: tuple[str, ...] = ()) -> tuple[subprocess.CompletedProcess[str], float]:
    """Run the crawler image the debut install made (lab_tools, then images.ensure, as the image test above gets it)
    with no network but its own loopback, crawling 127.0.0.1 on `port` with the profile's smallest page budget; return
    the docker run and its seconds. A run past the profile's timeout is removed and fails."""
    tag = images.ensure("crawler", daemon=daemons.lanes())
    name = f"knight-crawl-live-{secrets.token_hex(6)}"
    crawl = ["--address", "127.0.0.1", "--host", "unreached.test", "--port", str(port), "--scheme", "http",
             "--max-pages", "5", "--rate", "10", "--timeout", str(LIVE_TIMEOUT)]
    started = time.monotonic()
    try:
        done = livelab.docker("run", "--rm", "--name", name, "--network", "none", *entrypoint, tag, *args, *crawl,
                              timeout=LIVE_TIMEOUT + 30)
    except subprocess.TimeoutExpired:
        livelab.docker("rm", "--force", name)
        pytest.fail(f"the crawl ran past {LIVE_TIMEOUT + 30} seconds, so Knight would have killed it")
    return done, time.monotonic() - started


def test_the_sentence_the_live_tests_ask_for_is_the_one_the_crawler_prints():
    # The tests that run the built image need Docker, so a reworded sentence would first be red in a lab job.
    assert f'print("{NOT_REACHED_SAID}", file=sys.stderr)' in (layout.folder("crawler", ROOT) / "crawl.py").read_text(encoding="utf-8")


def unreached(done: subprocess.CompletedProcess[str], port: int) -> None:
    """The run exited 4, its last line is a summary of nothing reached, and stderr says why."""
    assert done.returncode == 4, (done.returncode, done.stdout[-500:], done.stderr[-1500:])
    lines = done.stdout.splitlines()
    assert lines and json.loads(lines[-1]) == {"kind": "summary", "pages": 0, "origin_port": port, "scheme": "http", "reached": False}, done.stdout[-500:]
    assert NOT_REACHED_SAID in done.stderr, done.stderr[-1500:]


@live
def test_the_built_crawler_image_against_a_closed_port_exits_4_and_says_it_reached_nothing():
    # Port 9 on the container's own loopback: every seed is refused at once, and the image used to exit 0 with
    # 0 pages, which Knight recorded as a crawl done that found nothing.
    done, seconds = run_offline(port=9)
    unreached(done, 9)
    assert seconds < LIVE_TIMEOUT, seconds


# Runs in the image's own Python with no network: a listener on loopback that accepts each connection and never sends
# a byte, then the crawler as its own process with the arguments after -c, exiting with its exit code.
SILENT_LISTENER = """
import socket, subprocess, sys, threading
server = socket.socket()
server.bind(("127.0.0.1", 8080))
server.listen(16)
held = []
def hold():
    while True:
        held.append(server.accept()[0])
threading.Thread(target=hold, daemon=True).start()
sys.exit(subprocess.run(["/opt/knight/crawl.py", *sys.argv[1:]]).returncode)
"""


@live
def test_the_built_crawler_image_against_a_listener_that_never_answers_exits_4_within_its_own_deadline():
    # The connection is made, so the crawl waits out curl's request timeout on each seed, then stops at three
    # timeouts in a row or at its deadline, whichever comes first. It still exits on its own before the timeout
    # Knight kills at, and with exit 4, since no seed got a status line.
    done, seconds = run_offline("-c", SILENT_LISTENER, port=8080, entrypoint=("--entrypoint", "/usr/local/bin/python"))
    unreached(done, 8080)
    assert "stopping: " in done.stderr, done.stderr[-1500:]
    # At least one request timeout passed, so the listener held the connection rather than refusing it, and the
    # crawl ended within its deadline plus the one request it lets finish, well inside the profile's timeout.
    assert REQUEST_SECONDS <= seconds < load_crawler().deadline(LIVE_TIMEOUT) + REQUEST_SECONDS + 10, seconds


STRIPPED = ("apk-tools", "libapk", "ssl_client", "scanelf", "musl-utils", "busybox", "busybox-binsh", "alpine-baselayout")


@pytest.mark.parametrize("folder", ["naabu", "nmap"])
def test_the_scout_images_remove_the_shell_and_the_package_manager(folder):
    text = (layout.folder(folder, ROOT) / "Dockerfile").read_text()
    # naabu's removal runs sealed (supply._go_runs seals every step of its folder but the
    # download and the pinned package installs); nmap's does not.
    removal = [line for line in text.splitlines() if line.removeprefix("RUN --network=none ").removeprefix("RUN ").startswith('["apk", "del"')]
    assert len(removal) == 1
    for package in STRIPPED:
        assert f'"{package}"' in removal[0]
    # The removal is the last step that runs anything, so nothing installs a shell again after it.
    assert max(text.rindex("RUN ["), text.rfind("RUN --network=none [")) == text.index(removal[0])


@live
@pytest.mark.parametrize("folder", ["naabu", "nmap"])
def test_the_built_scout_images_have_no_shell_and_no_package_manager(folder):
    tag = images.ensure(folder, daemon=daemons.lanes())
    create = livelab.docker("create", tag)
    assert create.returncode == 0, create.stderr
    created = create.stdout.strip()
    try:
        export = livelab.docker("export", created, text=False)
        assert export.returncode == 0, export.stderr
        listing = export.stdout
    finally:
        livelab.docker("rm", created)
    names = set(tarfile.open(fileobj=io.BytesIO(listing)).getnames())
    assert not names & {"bin/sh", "bin/busybox", "sbin/apk", "usr/bin/ssl_client"}
    # apk's record of what is installed stays, so a scanner still sees the packages left.
    assert "lib/apk/db/installed" in names


def test_an_image_whose_label_does_not_carry_the_full_hash_is_rebuilt(tmp_path, monkeypatch):
    (tmp_path / "containers/box").mkdir(parents=True)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\n")
    calls = []
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: calls.append(dockerargv.sub(cmd)) or subprocess.CompletedProcess(cmd, 0, "someone-else\n" if dockerargv.sub(cmd) == "image" else "", ""))
    images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert calls == ["image", "build"]


def test_cached_bytecode_or_a_dockerignore_in_a_build_folder_is_refused(tmp_path):
    (tmp_path / "containers/box" / "__pycache__").mkdir(parents=True)
    (tmp_path / "containers/box" / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "containers/box" / "__pycache__" / "x.pyc").write_bytes(b"x")
    with pytest.raises(images.ImageError, match="holds __pycache__"):
        images.tag("box", tmp_path)
    shutil.rmtree(tmp_path / "containers/box" / "__pycache__")
    (tmp_path / "containers/box" / ".dockerignore").write_text("*\n")
    with pytest.raises(images.ImageError, match="holds .dockerignore"):
        images.tag("box", tmp_path)


# With its grandfathered key off and its fixed-probes profile in, garak is listed as runnable. Its
# harmful-content profile is built from the same folder.
def test_tools_list_shows_garak_running_as_its_fixed_probes_profile(capsys):
    assert "garak" not in tools.grandfathered()
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["garak"]["runnable"] == ["ai/garak/fixed-probes", "ai/garak/harmful-content"] and rows["garak"]["builds"] == ["garak"]


# With its grandfathered key off and its inspect profile in, mcp-scan is listed as runnable, built from
# containers/agent-scan/, and the advisor menu offers it with its port and its one mode. Failed before: mcp-scan was grandfathered,
# so tools list named no runnable profile for it and the menu left it out.
def test_tools_list_and_the_advisor_menu_offer_mcp_scan_as_its_inspect_profile(capsys):
    from knight import advisor

    assert "mcp-scan" not in tools.grandfathered()
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("mcp-scan "))
    assert "runs as: mcp/mcp-scan/inspect" in lines[at + 1]
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["mcp-scan"]["runnable"] == ["mcp/mcp-scan/inspect"] and rows["mcp-scan"]["builds"] == ["agent-scan"]
    assert rows["mcp-scan"]["grandfathered"] is None
    # The port has no default, so the hash waits for a call that names one.
    assert list(rows["mcp-scan"]["exec_sha256"]) == ["mcp/mcp-scan/inspect"]
    (item,) = [m for m in advisor.menu() if m["tool"] == "mcp-scan"]
    assert (item["lane"], item["profile"], item["class"]) == ("mcp", "inspect", "scan")
    assert set(item["inputs"]) == {"port", "port_profile"} and item["inputs"]["port_profile"]["values"] == ["inspect"]


# PyRIT's catalog profiles, sorted as tools list prints them: red_teaming, the others since the M5 PyRIT
# strategies. None has a hash until a call names its port.
PYRIT_RUNS = ("crescendo", "pair", "red_teaming", "suggest")


# With its grandfathered key off and its red_teaming profile in, PyRIT is listed as runnable, built from
# containers/pyrit/, as an exploit class profile, which the gate allows only behind a signed approval. The advisor menu never
# offers it (advisor.NOT_ON_MENU). Failed before: pyrit was grandfathered, so tools list named no runnable
# profile for it and printed its milestone instead.
def test_tools_list_offers_pyrit_behind_an_approval_and_the_advisor_menu_does_not(capsys):
    from knight import advisor

    assert "pyrit" not in tools.grandfathered()
    entry = tools.catalog()["pyrit"]
    assert entry["class"] == "exploit" and entry["profiles"] == dict.fromkeys(PYRIT_RUNS, "exploit")
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("pyrit "))
    assert "runs as: " + ", ".join(f"ai/pyrit/{name}" for name in PYRIT_RUNS) in lines[at + 1] and "grandfathered" not in lines[at + 1]
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["pyrit"]["runnable"] == [f"ai/pyrit/{name}" for name in PYRIT_RUNS] and rows["pyrit"]["builds"] == ["pyrit"]
    assert rows["pyrit"]["grandfathered"] is None
    # The port and the objective have no default, so the hash waits for a call that names them.
    assert rows["pyrit"]["exec_sha256"] == {f"ai/pyrit/{name}": None for name in PYRIT_RUNS}
    assert "pyrit" in advisor.NOT_ON_MENU and not [m for m in advisor.menu() if m["tool"] == "pyrit"]


# tools.parse_catalog read catalog/tools.yaml with yaml.safe_load,
# which follows YAML 1.1 and takes yes, no, on and off in any case as booleans, while OPA reads the same bytes for the
# gate with only true and false, in lower, title or upper case, as booleans. Spelled `endpoint_bound: yes`, garak's key
# read true to binding.projection, so exec_sha256 kept its value, and as the text "yes" to the gate, which then stopped
# holding garak's ai call to an endpoint the signed scope lists. The tests below failed before the strict reader: the
# YAML 1.1 spellings read as booleans, keys included, and tools.CatalogReader and tools.CatalogError did not exist.
GATE_TRUE, GATE_FALSE = ("true", "True", "TRUE"), ("false", "False", "FALSE")
YAML_1_1_ONLY = ("yes", "Yes", "YES", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF")
ENDPOINT_BOUND_REFUSAL = ("catalog: garak endpoint_bound must be true or false, in lower, title or upper case; the gate "
                          "binds the endpoint rule only to the boolean true, so Knight judges no call against this catalog")


def _catalog_bytes(tools_text: str) -> bytes:
    return ("catalog:\n  tools:\n" + tools_text).encode("utf-8")


def _respelled(spelling: str) -> bytes:
    raw = tools.catalog_path().read_bytes()
    assert raw.count(b"      endpoint_bound: true\n") == 1
    return raw.replace(b"      endpoint_bound: true\n", f"      endpoint_bound: {spelling}\n".encode("utf-8"))


def test_the_catalog_reader_takes_only_the_gates_booleans_as_values_and_as_keys():
    spellings = GATE_TRUE + GATE_FALSE + YAML_1_1_ONLY
    values = "".join(f"      v{i}: {s}\n" for i, s in enumerate(spellings))
    keys = "".join(f"      {s}: k{i}\n" for i, s in enumerate(YAML_1_1_ONLY))
    raw = _catalog_bytes("    probe:\n" + values + "    keyed:\n" + keys)
    read = tools.parse_catalog(raw)
    assert [read["probe"][f"v{i}"] for i in range(len(spellings))] == [True] * 3 + [False] * 3 + list(YAML_1_1_ONLY)
    # A mapping key goes through the same resolver as a value, so each spelling stays a text key of its own, as OPA
    # keeps it; yaml.safe_load folds the twelve into the two keys True and False, each replacing the one before.
    assert read["keyed"] == {s: f"k{i}" for i, s in enumerate(YAML_1_1_ONLY)}
    assert set(yaml.safe_load(raw.decode("utf-8"))["catalog"]["tools"]["keyed"]) == {True, False}


def test_the_real_catalog_reads_the_same_with_yaml_safe_load_and_the_strict_reader():
    # The change of reader moves nothing the catalog holds today; repr tells True from 1 where == would not.
    raw = tools.catalog_path().read_bytes()
    old, new = yaml.safe_load(raw.decode("utf-8"))["catalog"]["tools"], tools.parse_catalog(raw)
    assert new == old and repr(new) == repr(old)
    assert new["garak"]["endpoint_bound"] is True


@pytest.mark.parametrize("spelling", ["yes", "on", "Yes", "On", "no", "off", "1", "0", "null", '"true"', "[true]"])
def test_an_endpoint_bound_other_than_a_boolean_is_refused_at_load_naming_the_tool(spelling):
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_respelled(spelling))
    assert str(caught.value) == ENDPOINT_BOUND_REFUSAL
    # A TypeError, so every reader of the catalog that already refuses a catalog of the wrong shape (binding._entry,
    # profile._osint_port) refuses this one too.
    assert isinstance(caught.value, TypeError)


@pytest.mark.parametrize("spelling", GATE_TRUE + GATE_FALSE)
def test_an_endpoint_bound_written_as_a_boolean_the_gate_reads_loads(spelling):
    assert tools.parse_catalog(_respelled(spelling))["garak"]["endpoint_bound"] is (spelling.lower() == "true")


def test_the_strict_reader_agrees_with_the_one_scripts_check_repo_holds():
    # check_repo.py keeps its own copy: importing knight.tools would load the harness's dependencies, which the
    # repo-checks job does not install. The two tables of implicit resolvers must be the same, and so must what each
    # reads from every spelling either could take apart.
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_reader", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def table(loader):
        return {first: [(tag, rx.pattern, rx.flags) for tag, rx in found] for first, found in loader.yaml_implicit_resolvers.items()}

    assert issubclass(tools.CatalogReader, yaml.SafeLoader) and issubclass(mod._GateReader, yaml.SafeLoader)
    assert table(tools.CatalogReader) == table(mod._GateReader) != table(yaml.SafeLoader)
    spellings = GATE_TRUE + GATE_FALSE + YAML_1_1_ONLY
    # Each spelling in a mapping of its own, since the strict reader refuses a key written twice in one mapping, and
    # only the spellings both read as text as a key, since both refuse a key that is not text.
    text = "".join(f"m{i}:\n  v: {s}\n" + (f"  {s}: k\n" if s in YAML_1_1_ONLY else "") for i, s in enumerate(spellings))
    assert repr(tools.CatalogReader(text).get_single_data()) == repr(mod._GateReader(text).get_single_data())
    # Both refuse a key their mapping already holds.
    twice = "m:\n  \"a\": one\n  a: two\n"
    with pytest.raises(tools.CatalogError):
        tools.CatalogReader(twice).get_single_data()
    with pytest.raises(mod._KeyRepeated):
        mod._GateReader(twice).get_single_data()
    # Both refuse a boolean the gate reads as a key, as they refuse any key that is not text.
    for spelling in GATE_TRUE + GATE_FALSE:
        with pytest.raises(tools.CatalogError):
            tools.CatalogReader(f"m:\n  {spelling}: k\n").get_single_data()
        with pytest.raises(mod._KeyNotText):
            mod._GateReader(f"m:\n  {spelling}: k\n").get_single_data()


# PyYAML and OPA combine a YAML merge key (<<) differently. Two merge keys in one
# mapping, `<<: {endpoint_bound: false}` then `<<: {endpoint_bound: true}`, read true to the strict reader, which keeps
# the last merged value, and false to OPA 1.22.0, which keeps the first, so binding.projection still held the key and
# exec_sha256 its golden row while the gate dropped the endpoint rule. The strict reader now refuses a merge key, and a
# key written twice in one mapping, naming the line. Failed before: each catalog below loaded, garak's key read True.
MERGES = {
    "two merge keys": "      <<: {endpoint_bound: false}\n      <<: {endpoint_bound: true}\n",
    "one merge key over a list": "      <<: [{endpoint_bound: false}, {endpoint_bound: true}]\n",
}


def _garak_line(raw: bytes) -> int:
    lines = raw.decode("utf-8").splitlines(keepends=True)
    assert lines.count("      endpoint_bound: true\n") == 1
    return lines.index("      endpoint_bound: true\n") + 1


def merge_refusal(line: int) -> str:
    return (f"catalog: line {line} writes a YAML merge key (<<); the gate and the harness combine merged mappings "
            "differently, so Knight judges no call against this catalog")


def repeat_refusal(line: int) -> str:
    return (f"catalog: line {line} repeats a key its mapping already holds; the gate and the harness need not keep the "
            "same one of the two, so Knight judges no call against this catalog")


@pytest.mark.parametrize("merged", MERGES.values(), ids=MERGES.keys())
def test_a_merge_key_in_the_catalog_is_refused_at_load_naming_its_line(merged):
    raw = tools.catalog_path().read_bytes()
    line = _garak_line(raw)
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(raw.replace(b"      endpoint_bound: true\n", merged.encode("utf-8")))
    assert str(caught.value) == merge_refusal(line)
    assert isinstance(caught.value, TypeError)


def test_a_key_written_twice_in_one_mapping_is_refused_at_load_naming_its_second_line():
    raw = tools.catalog_path().read_bytes()
    line = _garak_line(raw)
    twice = raw.replace(b"      endpoint_bound: true\n", b"      endpoint_bound: false\n      endpoint_bound: true\n")
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(twice)
    assert str(caught.value) == repeat_refusal(line + 1)
    # A quoted key and a plain one with the same text are one key to both readers, so the second is a repeat.
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes("    probe:\n      \"a\": one\n      a: two\n"))
    assert str(caught.value) == repeat_refusal(5)


# An error the YAML library raised while building the catalog left tools.parse_catalog as itself, a ValueError or an
# IndexError for the values below, which no reader of the catalog refused as a catalog, and whose message can quote
# the value. Now any error of the one library call, the two index steps on its result included, is a CatalogError in
# fixed words with the original as its cause. Failed before: each raised the library's own error (or KeyError and
# TypeError for the index steps), never a CatalogError. The values are test_run.UNBUILT, plain scalars with no tag,
# since a written tag is now refused before any value is built (the tag tests below).
NOT_READ = ("catalog: catalog/tools.yaml cannot be read as YAML into a catalog of tools, so Knight judges no call "
            "against this catalog")


def _unbuilt(value: str) -> bytes:
    raw = tools.catalog_path().read_bytes()
    assert raw.count(b"    garak:\n") == 1
    return raw.replace(b"    garak:\n", (unbuilt_entry(value) + "    garak:\n").encode("utf-8"))


@pytest.mark.parametrize("value", UNBUILT)
def test_a_value_the_yaml_library_cannot_build_is_a_catalog_error_in_fixed_words(value):
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_unbuilt(UNBUILT[value]))
    assert str(caught.value) == NOT_READ == tools.CATALOG_NOT_READ
    # The library's own error is kept as the cause, and it is one no reader refused as a catalog before.
    assert isinstance(caught.value.__cause__, RecursionError if value == "deep nesting" else ValueError)
    assert not isinstance(caught.value.__cause__, run.CATALOG_UNREAD)


@pytest.mark.parametrize("raw", [b"", b"other: 1\n", b"catalog: 1\n", b"catalog:\n  other: 1\n"], ids=["empty", "no catalog", "catalog not a mapping", "no tools"])
def test_a_document_that_holds_no_catalog_of_tools_is_a_catalog_error_in_fixed_words(raw):
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(raw)
    assert str(caught.value) == NOT_READ
    assert isinstance(caught.value.__cause__, KeyError | TypeError)


# The one catch is wide on purpose: a stand-in for the library call that raises an error of a type outside ValueError,
# LookupError and RecursionError, and outside run.CATALOG_UNREAD, is refused the same way, the stand-in's own error
# kept as the cause and none of its text in the message. A catch narrowed to a list of types fails here.
def test_any_error_of_the_yaml_library_call_is_a_catalog_error_with_its_cause_kept(monkeypatch):
    fault = LibraryFault(f"evil\x1b[31m{UNBUILT_LONG}")
    assert not isinstance(fault, (ValueError, LookupError, RecursionError, *run.CATALOG_UNREAD))
    disposed: list[bool] = []
    real_dispose = tools.CatalogReader.dispose

    def faulty(self):
        raise fault

    monkeypatch.setattr(tools.CatalogReader, "get_single_data", faulty)
    monkeypatch.setattr(tools.CatalogReader, "dispose", lambda self: disposed.append(True) or real_dispose(self))
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(tools.catalog_path().read_bytes())
    assert str(caught.value) == NOT_READ and caught.value.__cause__ is fault
    assert [s for s in UNBUILT_TEXT if s in str(caught.value)] == []
    assert disposed == [True]


# The CatalogError the strict reader raises itself, naming a line, goes out as it was raised, not in the wide catch's words.
def test_the_strict_readers_own_refusal_keeps_its_words_through_the_wide_catch():
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes("    probe:\n      \"a\": one\n      a: two\n"))
    assert str(caught.value) == repeat_refusal(5) and caught.value.__cause__ is None


#  A node written with an explicit tag skips the resolver CatalogReader
# shares with the gate's reading: `!!str x` and `!!seq [x]` loaded, a tag such as !custom reached the wide catch's
# words with no line, and !!int on text did too. A mapping key that YAML reads as other than text (1, true, ~, 1.5, a
# date, a list) loaded as that type, while OPA, which loads the catalog for the gate, reads every key as text, so
# `{1: intrusive, "1": passive}` held two keys to Python and one to the gate. Now each is a CatalogError naming the line
# and no text of the file. Failed before: every catalog below loaded, or was refused in the wide catch's words alone.
def tag_refusal(line: int) -> str:
    return (f"catalog: line {line} writes an explicit YAML tag; the gate and the harness need not read a tagged node "
            "alike, so Knight judges no call against this catalog")


def key_refusal(line: int) -> str:
    return (f"catalog: line {line} writes a mapping key YAML reads as other than text; the gate reads every key as "
            "text, so the gate and the harness need not hold the same keys, and Knight judges no call against this "
            "catalog")


TAGGED = {
    "an int tag on text": f'!!int "evil\\x1b[31m{UNBUILT_LONG}"',
    "a float tag on text": f'!!float "evil\\x1b[31m{UNBUILT_LONG}"',
    "an int tag on empty text": '!!int ""',
    "a str tag": f'!!str "evil\\x1b[31m{UNBUILT_LONG}"',
    "a local tag": f'!custom "evil\\x1b[31m{UNBUILT_LONG}"',
    "the non-specific tag": f'! "evil\\x1b[31m{UNBUILT_LONG}"',
    "a sequence tag": f'!!seq ["evil\\x1b[31m{UNBUILT_LONG}"]',
    "a mapping tag": f'!!map {{"evil\\x1b[31m{UNBUILT_LONG}": x}}',
    "a local tag on a block mapping": f'!custom\n        "evil\\x1b[31m{UNBUILT_LONG}": x',
}


def _garak_entry_line(raw: bytes) -> int:
    """The line of last_reviewed in the entry _unbuilt writes before garak."""
    return raw.decode("utf-8").splitlines(keepends=True).index("    garak:\n") + 2


def _says_nothing_planted(error: BaseException) -> None:
    said = str(error)
    assert [s for s in UNBUILT_TEXT + ("custom", "!!", "tag:yaml.org") if s in said] == []
    assert error.__cause__ is None and isinstance(error, TypeError)


@pytest.mark.parametrize("value", TAGGED.values(), ids=TAGGED.keys())
def test_a_tagged_node_is_refused_at_load_naming_its_line_and_no_text(value):
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_unbuilt(value))
    assert str(caught.value) == tag_refusal(_garak_entry_line(tools.catalog_path().read_bytes()))
    _says_nothing_planted(caught.value)


def test_a_tagged_key_is_refused_at_load_naming_its_line():
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes("    probe:\n      notes: x\n      !!str evil: x\n"))
    assert str(caught.value) == tag_refusal(5)
    _says_nothing_planted(caught.value)


@pytest.mark.parametrize("key", ["1", "0x1", "true", "False", "~", "null", "1.5", ".inf", "2026-11-12", "[evil]", "{evil: x}"])
def test_a_key_that_is_not_text_is_refused_at_load_naming_its_line(key):
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes(f"    probe:\n      notes: x\n      {key}: evil\n"))
    assert str(caught.value) == key_refusal(5)
    _says_nothing_planted(caught.value)


# Python holds 1 and "1" as two keys and the gate as one, in either order, so both readers refuse the mapping.
@pytest.mark.parametrize("profiles", ['{1: intrusive, "1": passive}', '{"1": passive, 1: intrusive}'])
def test_an_int_key_beside_its_text_is_refused_by_both_readers(profiles):
    import importlib.util

    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes(f"    probe:\n      profiles: {profiles}\n"))
    assert str(caught.value) == key_refusal(4)
    spec = importlib.util.spec_from_file_location("check_repo_reader", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(mod._KeyNotText) as refused:
        mod._GateReader(f"catalog:\n  tools:\n    probe:\n      profiles: {profiles}\n").get_single_data()
    assert refused.value.args == (4,)


# Issue 217, the blocking mutation on 03f8151e: CatalogReader.construct_mapping's default `deep=False` survived a
# change to True. PyYAML's safe loader builds a mapping without `deep` and so with that default: False builds the
# document one level at a time, and True builds each value whole before the next key's. Of two refused keys, then,
# the one fewer levels down is named first, even when it comes later in the file, as scripts/check_repo.py's reader
# names it.
def test_of_two_refused_keys_the_one_fewer_levels_down_is_named_by_both_readers():
    text = "    probe:\n      deeper:\n        1: evil\n    other:\n      2: evil\n"
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes(text))
    assert str(caught.value) == key_refusal(7)
    mod = _check_repo_reader()
    with pytest.raises(mod._KeyNotText) as refused:
        mod._GateReader(_catalog_bytes(text).decode("utf-8")).get_single_data()
    assert refused.value.args == (7,)


# OPA does not keep a plain key as written. It reads the key as YAML resolves it and
# then writes that value as text, so 1e3 and 1E3 are each the key "1000" to the gate, 1e-3 is "0.001", 1.5e2
# is "150", 0o17 is "15" and 08 is "8" (opa-1.22.0, read on a scratch data file), while PyYAML's YAML 1.1 resolver
# keeps each as the text written. `{"1000": exploit, 1e3: recon}` held two profiles to tools.parse_catalog and one,
# recon, to the gate. Both readers now refuse a plain key that is not a name (a letter or _, then letters, digits, _
# and -), naming the line, so any other key is quoted, and a quoted key is text to both. Failed before: every catalog
# below loaded, and check_repo.py had no _KeyNotName.
PLAIN_KEYS_NOT_NAMES = ("1e3", "1E3", "1e-3", "1.5e2", "0o17", "08", "a.b")
FORMATTED_TWINS = {"1e3": "1000", "1E3": "1000", "1e-3": "0.001", "1.5e2": "150", "0o17": "15"}


def plain_key_refusal(line: int) -> str:
    return (f"catalog: line {line} writes a plain mapping key that is not a name of letters, digits, _ and - starting "
            "with a letter or _; the gate reads a plain key as YAML resolves it, a number for some the harness keeps as "
            "text, and then writes that value as text, so the gate and the harness need not hold the same keys, and "
            "Knight judges no call against this catalog")


def _check_repo_reader():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_reader", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("key", PLAIN_KEYS_NOT_NAMES)
def test_a_plain_key_that_is_not_a_name_is_refused_at_load_naming_its_line(key):
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes(f"    probe:\n      notes: x\n      {key}: evil\n"))
    assert str(caught.value) == plain_key_refusal(5)
    _says_nothing_planted(caught.value)
    mod = _check_repo_reader()
    with pytest.raises(mod._KeyNotName) as refused:
        mod._GateReader(f"catalog:\n  tools:\n    probe:\n      notes: x\n      {key}: evil\n").get_single_data()
    assert refused.value.args == (5,)


@pytest.mark.parametrize("plain", FORMATTED_TWINS)
@pytest.mark.parametrize("order", ["twin first", "twin last"])
def test_a_plain_number_key_beside_its_formatted_twin_is_refused_by_both_readers(plain, order):
    twin = FORMATTED_TWINS[plain]
    pair = [f'"{twin}": exploit', f"{plain}: recon"]
    profiles = "{" + ", ".join(pair if order == "twin first" else pair[::-1]) + "}"
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes(f"    probe:\n      profiles: {profiles}\n"))
    assert str(caught.value) == plain_key_refusal(4)
    mod = _check_repo_reader()
    with pytest.raises(mod._KeyNotName) as refused:
        mod._GateReader(f"catalog:\n  tools:\n    probe:\n      profiles: {profiles}\n").get_single_data()
    assert refused.value.args == (4,)


def test_a_quoted_key_and_a_plain_name_are_kept_as_text_by_both_readers():
    keys = [f'"{k}"' for k in PLAIN_KEYS_NOT_NAMES] + [f"'{k}'" for k in sorted(set(FORMATTED_TWINS.values()))] + ["a", "_1", "a-1e3", "fixed-probes", "per_seconds", "on"]
    text = "catalog:\n  tools:\n    probe:\n" + "".join(f"      {k}: v{i}\n" for i, k in enumerate(keys))
    read = tools.parse_catalog(text.encode("utf-8"))["probe"]
    assert list(read) == [k.strip("\"'") for k in keys] and all(isinstance(k, str) for k in read)
    mod = _check_repo_reader()
    assert repr(mod._GateReader(text).get_single_data()["catalog"]["tools"]["probe"]) == repr(read)
    # The two readers hold one pattern for a plain key.
    assert mod.PLAIN_KEY.pattern == tools.PLAIN_KEY.pattern and mod.PLAIN_KEY.flags == tools.PLAIN_KEY.flags


# The strict reader accepted catalogs OPA cannot load for the gate, an anchor that holds itself, a nine level alias
# fan-out, .inf and .nan among them, so such a catalog failed later as the gate being down and was filed as
# infra_transient, not as a refused catalog. Now
# CatalogReader refuses every anchor and every alias, and a number that is not finite in any spelling YAML reads as
# one, each as a CatalogError naming the line and no text of the file, which run.py files as CATALOG_REFUSED. Failed
# before: each planted value below loaded, and an alias with no anchor reached the wide catch's words with no line.
def anchor_refusal(line: int) -> str:
    return (f"catalog: line {line} writes a YAML anchor (&); the gate and the harness need not read an anchored node "
            "alike, so Knight judges no call against this catalog")


def alias_refusal(line: int) -> str:
    return (f"catalog: line {line} writes a YAML alias (*); the gate and the harness need not read an aliased node "
            "alike, so Knight judges no call against this catalog")


def not_finite_refusal(line: int) -> str:
    return (f"catalog: line {line} writes a number that is not finite (an infinity or not a number), which the gate "
            "cannot read, so Knight judges no call against this catalog")


FAN_OUT = "[&evil0 [evil], " + ", ".join(f"&evil{i} [" + ", ".join([f"*evil{i - 1}"] * 9) + "]" for i in range(1, 10)) + "]"
READER_REFUSED = {
    "an anchor that holds itself": ("&evil [*evil]", anchor_refusal),
    "a nine level alias fan-out": (FAN_OUT, anchor_refusal),
    ".inf": (".inf", not_finite_refusal),
    ".nan": (".nan", not_finite_refusal),
}


@pytest.mark.parametrize("value", READER_REFUSED, ids=READER_REFUSED.keys())
def test_an_anchor_or_a_number_that_is_not_finite_is_refused_at_load_in_fixed_words(value):
    planted, refusal = READER_REFUSED[value]
    raw = _unbuilt(planted)
    # PyYAML's own safe reader takes each of them: the refusal is the strict reader's.
    assert yaml.safe_load(raw.decode("utf-8"))["catalog"]["tools"]
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(raw)
    assert str(caught.value) == refusal(_garak_entry_line(tools.catalog_path().read_bytes()))
    _says_nothing_planted(caught.value)


ANCHORS_AND_ALIASES = {
    "an anchored scalar": ("    probe:\n      notes: x\n      a: &evil x\n", anchor_refusal, 5),
    "an anchored block mapping": ("    probe:\n      notes: x\n      a: &evil\n        b: x\n", anchor_refusal, 5),
    "an anchored key": ("    probe:\n      notes: x\n      &evil a: x\n", anchor_refusal, 5),
    "an anchored entry and its alias": ("    probe: &evil\n      notes: x\n    other: *evil\n", anchor_refusal, 3),
    "an anchor written twice": ("    probe:\n      a: &evil x\n      b: &evil y\n", anchor_refusal, 4),
    "an alias with no anchor": ("    probe:\n      notes: x\n      a: *evil\n", alias_refusal, 5),
    "an alias as a key": ("    probe:\n      notes: x\n      *evil : x\n", alias_refusal, 5),
}


@pytest.mark.parametrize("form", ANCHORS_AND_ALIASES, ids=ANCHORS_AND_ALIASES.keys())
def test_every_anchor_and_alias_is_refused_at_load_naming_its_line(form):
    text, refusal, line = ANCHORS_AND_ALIASES[form]
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(_catalog_bytes(text))
    assert str(caught.value) == refusal(line)
    _says_nothing_planted(caught.value)


def test_an_anchor_on_the_whole_document_is_refused_naming_its_line():
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(b"--- &evil\ncatalog:\n  tools: {}\n")
    assert str(caught.value) == anchor_refusal(1)
    _says_nothing_planted(caught.value)


NOT_FINITE = (".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF", "-.inf", "-.Inf", "-.INF", ".nan", ".NaN", ".NAN",
              "1.0e+999", "-1.0e+999")


@pytest.mark.parametrize("spelling", NOT_FINITE)
@pytest.mark.parametrize("where", ["a value", "a list item"])
def test_a_number_that_is_not_finite_is_refused_in_every_spelling_yaml_reads_as_one(spelling, where):
    written = spelling if where == "a value" else f"[1.5, {spelling}]"
    raw = _catalog_bytes(f"    probe:\n      notes: x\n      a: {written}\n")
    with pytest.raises(tools.CatalogError) as caught:
        tools.parse_catalog(raw)
    assert str(caught.value) == not_finite_refusal(5)
    _says_nothing_planted(caught.value)


@pytest.mark.parametrize("spelling", ["1.5", "-0.0", "1.0e+3", "1:30.5", "0.", "inf", "nan", "'.inf'"])
def test_a_finite_number_or_the_text_inf_still_loads_as_yaml_safe_load_reads_it(spelling):
    raw = _catalog_bytes(f"    probe:\n      a: {spelling}\n")
    read = tools.parse_catalog(raw)["probe"]["a"]
    assert repr(read) == repr(yaml.safe_load(raw.decode("utf-8"))["catalog"]["tools"]["probe"]["a"])


# The run path: a call under such a catalog is refused with run.py's fixed reason and code before the gate is asked,
# and only the strict reader's words, which quote nothing planted, reach the sealed record. Failed before: the catalog
# loaded and the call went on to ask the gate.
@pytest.mark.parametrize("read", ["grandfather read", "hash read"])
@pytest.mark.parametrize("value", READER_REFUSED, ids=READER_REFUSED.keys())
def test_the_dispatcher_files_an_anchor_or_a_number_that_is_not_finite_as_a_refused_catalog(tmp_path, verified, home, docker, monkeypatch, value, read):
    from knight import audit, dispatch, failure

    planted, refusal = READER_REFUSED[value]
    sealed.key("lab-001", verified[0])
    line = (ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8").splitlines(keepends=True).index("    nmap:\n") + 2
    _unbuilt_catalog(tmp_path, monkeypatch, planted, swap_after_grandfather_read=read == "hash read")
    (result,) = dispatch.execute_many([dict(SCAN)], verified[0], verified[2], workers=1)
    assert result.status == "refused" and result.failure_class == failure.POLICY
    assert result.reasons == [run.CATALOG_REFUSED_REASON] and result.reason_code == run.CATALOG_REFUSED
    words = refusal(line)
    assert result.detail == [words if read == "grandfather read" else f"cannot read the catalog: {words}"]
    calls = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert len(calls) == 1 and calls[0]["data"]["reason_code"] == run.CATALOG_REFUSED
    written = json.dumps(audit.read("lab-001"), ensure_ascii=False) + repr(result) + sealed.text(result.record)
    assert [s for s in UNBUILT_TEXT if s in written] == []
    assert docker.calls == [] and docker.argvs == [] and docker.guard_events == [] and _claims() == []
