"""Attaching tools: generic profiles, images built from this repository, the catalog's origin fields, the crawl parser and Scrapling end to end."""

import io
import json
import os
import secrets
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import dockerargv
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import sealed
from knight import binding, cli, daemons, images, parse, profile, run, tools
import test_check_python_cleanup
from test_crawler import load_crawler
from test_run import FakeDocker, docker, home, only_docker, verified  # noqa: F401 - fixtures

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
    (tmp_path / "box").mkdir()
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")
    first = images.tag("box", tmp_path)
    assert first.startswith("knight-box:") and len(first.split(":")[1]) == 16
    (tmp_path / "box" / "extra.txt").write_text("x")
    assert images.tag("box", tmp_path) != first
    assert images.tag("crawler").startswith("knight-crawler:")


def test_a_folder_without_a_dockerfile_or_with_a_link_is_refused(tmp_path):
    with pytest.raises(images.ImageError, match="one folder name"):
        images.tag("../etc", tmp_path)
    (tmp_path / "box").mkdir()
    with pytest.raises(images.ImageError, match="has no Dockerfile"):
        images.tag("box", tmp_path)
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "box" / "link").symlink_to("/etc/passwd")
    with pytest.raises(images.ImageError, match="holds a symbolic link"):
        images.tag("box", tmp_path)
    (tmp_path / "alias").symlink_to(tmp_path / "box")
    with pytest.raises(images.ImageError, match="alias is a symbolic link"):
        images.tag("alias", tmp_path)


def test_ensure_builds_once_and_reports_a_failed_build(tmp_path, monkeypatch):
    (tmp_path / "box").mkdir()
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")
    calls = []
    answers = {"inspect": 1, "build": 0}
    full = images.source_sha256("box", tmp_path)

    def fake(cmd, **kw):
        sub = dockerargv.sub(cmd)
        calls.append(sub)
        if sub == "build":
            assert cmd[cmd.index("--label") + 1] == f"knight.src={full}"
        # A present image answers with its knight.src label.
        return subprocess.CompletedProcess(cmd, answers[sub if sub != "image" else "inspect"], full if sub == "image" else "", "boom")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes()).startswith("knight-box:")
    assert calls == ["image", "build"]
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
        return subprocess.CompletedProcess(cmd, 1, "", "")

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


def test_tools_list_shows_origin_and_runnable_profiles(capsys):
    assert cli.main(["tools", "list"]) == 0
    out = capsys.readouterr().out
    assert "third party, https://github.com/D4Vinci/Scrapling, wrapped by crawler/" in out
    assert "runs as: web/scrapling/fetch" in out
    assert "runs as: scout/nmap" in out
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["scrapling"]["builds"] == ["crawler"] and rows["nmap"]["builds"] == ["nmap"] and rows["naabu"]["builds"] == ["naabu"]
    assert rows["nmap"]["wrapper"] == "nmap/" and rows["naabu"]["wrapper"] == "naabu/"
    assert rows["mcp-fuzz"]["origin"] == "in_house"
    assert rows["crtsh"]["builds"] == ["osint"] and rows["crtsh"]["runnable"] == ["osint/crtsh"]


# Slice 3.4/6: a standing entry names the exec_sha256 of what it covers, and knight tools list is where an operator reads it.
def test_tools_list_prints_each_profiles_exec_sha256(capsys):
    assert cli.main(["tools", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    nmap = binding.exec_sha256("scout", "nmap")
    zap = binding.exec_sha256("web", "zap", "baseline")
    assert f"{'':<15} exec_sha256 scout/nmap: {nmap}" in lines
    # A one-port profile's hash holds its port, so the line names the default it was taken with.
    assert f"{'':<15} exec_sha256 web/zap/baseline: {zap} (port 80, its default; another port has another hash)" in lines
    assert f"{'':<15} exec_sha256 web/replay/request: none until a call names its inputs (finding None is not a finding id: F- and 24 lower-case hex digits)" in lines
    # An OSINT lookup needs no approval, so it binds no hash.
    assert not [line for line in lines if "exec_sha256 osint/" in line]
    assert cli.main(["tools", "list", "--json"]) == 0
    rows = {r["tool"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["nmap"]["exec_sha256"] == {"scout/nmap": nmap}
    assert rows["zap"]["exec_sha256"] == {"web/zap/baseline": zap}
    assert rows["replay"]["exec_sha256"] == {"web/replay/request": None}
    assert rows["crtsh"]["exec_sha256"] == {} and rows["burp"]["exec_sha256"] == {}
    # docs/scope.md, docs/architecture.md and decision 0021 mark their standing-entry hashes as placeholders because
    # no profile tools list hashes is exploit or capture class; the first one that is should replace them.
    classes = {name: profile.load(*name.split("/")[:2], catalog_profile=(name.split("/")[2:] or [None])[0]).data["class"] for r in rows.values() for name in r["exec_sha256"]}
    assert classes and not {"exploit", "capture"} & set(classes.values())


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


def test_tools_build_builds_each_folder_once(capsys, monkeypatch):
    built = []
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or f"knight-{f}:x")
    assert cli.main(["tools", "build"]) == 0
    # The three osint sources share one folder, built once; the third-party folders are left to knight tools install.
    assert built == ["broker", "guard", "osint", "replay"]
    assert "osint: knight-osint:x" in capsys.readouterr().out
    monkeypatch.setattr(tools, "HARNESS_IMAGES", ())
    monkeypatch.setattr(tools, "rows", lambda root=None: [])
    assert cli.main(["tools", "build"]) == 0
    assert "no tool builds" in capsys.readouterr().out


def test_tools_build_refuses_a_locked_folder_and_still_builds_in_house_ones(tmp_path, capsys, monkeypatch):
    # A third-party folder carries a tool.lock, and only knight tools install builds it, from its verified artifacts.
    built = []
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or f"knight-{f}:x")
    assert cli.main(["tools", "build"]) == 0
    assert built == ["broker", "guard", "osint", "replay"]
    out = capsys.readouterr().out
    assert "guard: knight-guard:x" in out
    for folder in ("crawler", "naabu", "nmap", "zap"):
        assert f"{folder}: not built here: a third-party tool's image is built only by knight tools install" in out, out
    # A tool.lock that is a symbolic link marks the folder as third party too.
    for name in ("box", "third", "linked"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "third" / "tool.lock").write_text("{}")
    (tmp_path / "linked" / "tool.lock").symlink_to(tmp_path / "elsewhere")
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
    text = (ROOT / "crawler" / "Dockerfile").read_text()
    for gone in ("/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", '"$pure/pip"', '"$std/ensurepip"', "/usr/local/bin/pip*",
                 "sys.exit('pip remains in the image: '"):
        assert gone in text


# Run in each image by its own Python, as its entrypoint, as root and with -B, so every folder can be read and the
# probe's own imports write no bytecode: what the six Python images must not hold. The whole filesystem is
# walked for a pip wheel, since ensurepip bundles one and a cleanup could leave one anywhere.
PROBE = (
    "import glob, importlib.util, json, os\n"
    "shells = [p for p in ('/bin/sh', '/usr/bin/sh', '/usr/bin/bash', '/usr/bin/dash', '/usr/bin/rbash', '/bin/bash',"
    " '/bin/dash') if os.path.exists(p)]\n"
    "wheels, infos = [], []\n"
    "for top, dirs, files in os.walk('/'):\n"
    "    if top == '/':\n"
    "        dirs[:] = [d for d in dirs if d not in ('proc', 'sys', 'dev')]\n"
    "    wheels += [os.path.join(top, f) for f in files if f.startswith('pip-') and f.endswith('.whl')]\n"
    "    infos += [os.path.join(top, d) for d in dirs if d.startswith('pip-') and d.endswith('.dist-info')]\n"
    "print(json.dumps({'shells': shells, 'pip': importlib.util.find_spec('pip') is not None,"
    " 'ensurepip': importlib.util.find_spec('ensurepip') is not None, 'commands': sorted(glob.glob('/usr/local/bin/pip*')),"
    " 'wheels': sorted(wheels), 'infos': sorted(infos), 'compiled': os.path.exists(importlib.util.cache_from_source(json.__file__))}))\n"
)
CLEAN = {"shells": [], "pip": False, "ensurepip": False, "commands": [], "wheels": [], "infos": []}
# The six Python images, the list test_check_python_cleanup.py holds equal to what check_python_cleanup finds.
PYTHON_IMAGES = test_check_python_cleanup.PYTHON_IMAGES
# The images whose cleanup compiles the standard library first (the lab's two do not).
COMPILED = {"broker", "crawler", "osint", "replay"}


def probed(tag: str) -> dict:
    out = livelab.docker("run", "--rm", "--network", "none", "--user", "0:0", "--entrypoint", "/usr/local/bin/python", tag,
                         "-B", "-c", PROBE)
    assert out.returncode == 0, out.stderr[-1500:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def python_image(name: str) -> str:
    """The tag of one of the six Python images, built as it is built for real: the crawler as the debut install's
    image (images.ensure), Knight's own three by images.ready, and the lab's two by the lab's compose file, as the lab
    job builds them (Q-B), under compose's own tags."""
    if name == "crawler":
        return images.ensure("crawler", daemon=daemons.lanes())
    if name in ("broker", "osint", "replay"):
        return images.ready(name, daemon=daemons.lanes())
    from knight import lab
    service, tag = {"lab/lure": ("sink", "knight-lab-lure:local"), "lab/counter": ("counter", "knight-lab-counter:local")}[name]
    built = lab._compose("build", service, profiles=("injection", "crash"))
    assert built.returncode == 0, built.stderr[-1500:]
    return tag


@live
@pytest.mark.parametrize("name", PYTHON_IMAGES)
def test_each_built_python_image_has_no_shell_no_pip_no_ensurepip_and_no_pip_wheel(name):
    # Failed before its change: ensurepip and its bundled pip-25.0.1 wheel were left in every image.
    found = probed(python_image(name))
    assert {k: found[k] for k in CLEAN} == CLEAN, (name, found)
    # Both ways, so the lab's two (no compileall, PYTHONDONTWRITEBYTECODE=1) show the probe can say False.
    assert found["compiled"] is (name in COMPILED), (name, found["compiled"])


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


def unreached(done: subprocess.CompletedProcess[str], port: int) -> None:
    """The run exited 4, its last line is a summary of nothing reached, and stderr says why."""
    assert done.returncode == 4, (done.returncode, done.stdout[-500:], done.stderr[-1500:])
    lines = done.stdout.splitlines()
    assert lines and json.loads(lines[-1]) == {"kind": "summary", "pages": 0, "origin_port": port, "scheme": "http", "reached": False}, done.stdout[-500:]
    assert "no seed got an HTTP status: the target was not reached" in done.stderr, done.stderr[-1500:]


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
    text = (ROOT / folder / "Dockerfile").read_text()
    removal = [line for line in text.splitlines() if line.startswith('RUN ["apk", "del"')]
    assert len(removal) == 1
    for package in STRIPPED:
        assert f'"{package}"' in removal[0]
    # The removal is the last step that runs anything, so nothing installs a shell again after it.
    assert text.rindex("RUN [") == text.index(removal[0])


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
    (tmp_path / "box").mkdir()
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")
    calls = []
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: calls.append(dockerargv.sub(cmd)) or subprocess.CompletedProcess(cmd, 0, "someone-else\n" if dockerargv.sub(cmd) == "image" else "", ""))
    images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert calls == ["image", "build"]


def test_cached_bytecode_or_a_dockerignore_in_a_build_folder_is_refused(tmp_path):
    (tmp_path / "box" / "__pycache__").mkdir(parents=True)
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "box" / "__pycache__" / "x.pyc").write_bytes(b"x")
    with pytest.raises(images.ImageError, match="holds __pycache__"):
        images.tag("box", tmp_path)
    shutil.rmtree(tmp_path / "box" / "__pycache__")
    (tmp_path / "box" / ".dockerignore").write_text("*\n")
    with pytest.raises(images.ImageError, match="holds .dockerignore"):
        images.tag("box", tmp_path)
