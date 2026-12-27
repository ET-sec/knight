"""Edges of attaching a tool: profile bounds, image builds and labels, tools build, the pages view, the crawl parser's
refusals, and the call order in run.py (the image is ready before any approval is spent or the gate is asked)."""

import json
import pathlib
import shutil
import subprocess

import pytest
import yaml
from opabin import needs_opa

import dockerargv
import fakebackend
import sealed
from knight import approval, audit, binding, cli, daemons, images, layout, parse, profile, run, tools, records
from knight.gate import repo_root
from test_binding import read_from
from test_run import SCAN, FakeDocker, _approve, docker, exploit_profile, home, moved_after_the_gate, only_docker, verified  # noqa: F401 - fixtures
from test_tools import CRAWL, jsonl, page

ROOT = repo_root()


def scrapling_data():
    return dict(profile.load("web", "scrapling", catalog_profile="fetch").data)


def write_profile(tmp_path, data):
    folder = tmp_path / "profiles" / "web"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "scrapling.fetch.yaml").write_text(yaml.safe_dump(data))


# --- profile.py ---------------------------------------------------------------------


def test_port_and_int_bounds_are_inclusive():
    prof = profile.load("web", "scrapling", catalog_profile="fetch")
    argv = prof.argv({"port": 65535, "max_pages": 500}, {"resolved_ip": "192.168.50.4", "target": "t", "limits.requests_per_second_per_target": "1"})
    assert "65535" in argv and "500" in argv
    with pytest.raises(profile.ProfileError, match="from 1 to 65535"):
        prof.argv({"port": 65536}, {})


def test_lane_and_profile_names_cannot_hold_dots():
    with pytest.raises(profile.ProfileError, match="bad lane"):
        profile.load("..", "nmap")
    with pytest.raises(profile.ProfileError, match="bad lane"):
        profile.load("scout", "nmap", catalog_profile="..")


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d.pop("build"), "exactly one of image"),
        (lambda d: d.update(build=5), "must name one folder"),
        (lambda d: d["inputs"].update({"Bad.Name": {"type": "int", "min": 1, "max": 2}}), "every input needs a type"),
        (lambda d: d.update(inputs=[{"type": "port"}]), "every input needs a type"),
        (lambda d: d["inputs"].update({"n": {"type": "int", "min": "1", "max": 5}}), "needs whole-number min and max"),
        (lambda d: d["inputs"].update({"n": {"type": "int", "min": True, "max": 5}}), "needs whole-number min and max"),
        (lambda d: d["argv_by_profile"].pop("https"), "values match argv_by_profile"),
        (lambda d: d.update(resolve_argv=["other", "-sL", "{target}"]), "must start with scrapling"),
    ],
)
def test_more_unsafe_profiles_are_refused(tmp_path, mutate, message):
    data = scrapling_data()
    data["inputs"] = dict(data["inputs"])
    data["argv_by_profile"] = dict(data["argv_by_profile"])
    mutate(data)
    write_profile(tmp_path, data)
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("web", "scrapling", tmp_path, catalog_profile="fetch")


# --- images.py ----------------------------------------------------------------------


def box(tmp_path, name="box", files=None):
    d = layout.folder(name, tmp_path)
    d.mkdir(parents=True)
    (d / "Dockerfile").write_text("FROM scratch\n")
    for k, v in (files or {}).items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def test_the_tag_follows_names_and_boundaries_not_listing_order(tmp_path, monkeypatch):
    d = box(tmp_path, files={"a": "bc", "sub/x.py": "1"})
    first = images.tag("box", tmp_path)
    (d / "a").rename(d / "a2")
    assert images.tag("box", tmp_path) != first
    box(tmp_path, "one", {"a": "bc"})
    box(tmp_path, "two", {"ab": "c"})
    assert images.tag("one", tmp_path).split(":")[1] != images.tag("two", tmp_path).split(":")[1]
    real = pathlib.Path.rglob
    monkeypatch.setattr(pathlib.Path, "rglob", lambda self, pat: list(reversed(list(real(self, pat)))))
    (d / "a2").rename(d / "a")
    assert images.tag("box", tmp_path) == first
    assert images.tag("box", tmp_path) == "knight-box:" + images.source_sha256("box", tmp_path)[:16]


def test_ensure_builds_the_folder_under_its_tag_with_a_timeout(tmp_path, monkeypatch):
    d = box(tmp_path)
    seen = []

    def fake(cmd, **kw):
        seen.append((cmd, kw))
        # A missing image: its label inspect fails, and image ls lists no such tag (images._labelled).
        if dockerargv.args(cmd)[:2] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        missing = dockerargv.sub(cmd) == "image"
        return subprocess.CompletedProcess(cmd, 1 if missing else 0, "", "Error: No such image\n" if missing else "")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    tag = images.ensure("box", tmp_path, daemon=daemons.lanes())
    full = images.source_sha256("box", tmp_path)
    assert dockerargv.args(seen[0][0])[:2] == ["image", "inspect"] and seen[0][0][-1] == tag and "knight.src" in seen[0][0][-2]
    # Then whether the tag is there at all (images._labelled), and the build.
    assert dockerargv.args(seen[1][0])[:2] == ["image", "ls"] and seen[1][0][-1] == f"reference={tag}"
    cmd, kw = seen[2]
    # Docker builds a private copy of the folder, the one whose hash was checked (images.ready), never the folder itself.
    context = pathlib.Path(dockerargv.args(cmd)[-1])
    assert dockerargv.args(cmd)[:-1] == ["build", "-q", "--label", f"knight.src={full}", "-t", tag]
    assert context.name == d.name and context.parent.name.startswith("knight-build-") and context != d
    assert kw["timeout"] == 1800


def test_a_failed_build_reports_the_end_of_stderr(tmp_path, monkeypatch):
    box(tmp_path)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    # The inspect says the image is missing, in Docker's words, so the build runs and fails with its own long stderr.
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "") if dockerargv.args(cmd)[:2] == ["image", "ls"]
                        else subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n" if dockerargv.sub(cmd) == "image" else "x" * 1000 + "END"))
    with pytest.raises(images.ImageError, match="cannot build box: x{297}END; run docker build"):
        images.ensure("box", tmp_path, daemon=daemons.lanes())


# --- tools.py and cli.py ------------------------------------------------------------------


def test_build_makes_the_guard_and_each_current_tool_folder_once(monkeypatch):
    built = []
    rows = [
        {"status": "current", "builds": ["osint"]},
        {"status": "current", "builds": ["osint"]},
        {"status": "deprecated", "builds": ["old"]},
        {"status": "planned", "builds": ["next"]},
    ]
    monkeypatch.setattr(tools, "rows", lambda root=None: rows)
    monkeypatch.setattr(tools.images, "ready", lambda f, root=None, **_: built.append(f) or "t")
    assert tools.build() == [("broker", "t"), ("egress", "t"), ("guard", "t"), ("holder", "t"), ("osint", "t")]
    assert built == ["broker", "egress", "guard", "holder", "osint"]
    monkeypatch.setattr(tools, "rows", lambda root=None: [])
    assert tools.build() == [("broker", "t"), ("egress", "t"), ("guard", "t"), ("holder", "t")]


def test_runnable_looks_in_every_lane(monkeypatch):
    asked = []

    def load(lane, name, root=None, catalog_profile=None):
        asked.append((lane, catalog_profile))
        raise profile.ProfileError("x")

    monkeypatch.setattr(tools.profile, "load", load)
    tools.runnable("x", {"lanes": ["a", "b"], "profiles": {"p": "recon"}})
    assert asked == [("a", "p"), ("b", "p")]


def test_tools_list_text_for_unwrapped_and_profileless_tools(capsys):
    cli.main(["tools", "list"])
    lines = capsys.readouterr().out.splitlines()
    # The catalog names containers/browser/ as Playwright's wrapper, so Burp is the unwrapped one.
    playwright = next(i for i, line in enumerate(lines) if line.startswith("playwright "))
    assert "wrapped by containers/browser/" in lines[playwright]
    nmap = next(i for i, line in enumerate(lines) if line.startswith("nmap "))
    assert "wrapped by containers/nmap/" in lines[nmap]
    burp = next(i for i, line in enumerate(lines) if line.startswith("burp "))
    assert "wrapped by" not in lines[burp]
    assert lines[burp + 1].strip() == "runs as: nothing yet (no profile file)"


def test_tools_build_failure_is_a_refusal(monkeypatch, capsys):
    def broken(f, root=None, **_):
        raise images.ImageError("cannot build crawler: boom")

    monkeypatch.setattr(tools.images, "ready", broken)
    assert cli.main(["tools", "build"]) == 2
    assert "refuse: cannot build crawler: boom" in capsys.readouterr().err


def write_done(run_id, status, pages, engagement="lab-001"):
    """A crawl written as run.execute writes one: its evidence kept, its record written and named in the chain."""
    call = dict(CRAWL, run_id=run_id, engagement=engagement)
    sealed.key(engagement)
    result = run.Result(status, call, evidence_sha256=run.store_evidence(engagement, jsonl(page())), pages=pages)
    return run.write_record(result, {})


def pg(target, path, **kw):
    return {"target": target, "path": path, "status": 200, "content_type": None, "title": None, "forms": [], **kw}


def test_pages_merge_by_target_and_path_latest_wins_done_only(home, capsys):
    write_done("r", "done", [pg("b", "/z"), pg("a", "/x", status=500)])
    write_done("r", "done", [pg("a", "/x", status=200), pg("b", "/x")])
    write_done("r", "refused", [pg("c", "/q")])
    rows = run.pages("lab-001", "r")
    assert [(p["target"], p["path"]) for p in rows] == [("a", "/x"), ("b", "/x"), ("b", "/z")]
    assert rows[0]["status"] == 200
    assert cli.main(["pages", "lab-001", "r"]) == 0
    out = capsys.readouterr().out
    assert "forms" not in out


def test_pages_output_is_escaped(home, capsys):
    write_done("e", "done", [pg("a\x1b[2J", "/\x1b[31m")])
    cli.main(["pages", "lab-001", "e"])
    assert "\x1b" not in capsys.readouterr().out


# Each test below failed before its fix: knight pages globbed runs/<run_id>/*-done.json and listed any file there.


def test_a_planted_done_record_never_appears_in_knight_pages(home, capsys):
    write_done("r", "done", [pg("a", "/x")])
    sealed.write(records.run_dir("lab-001", "r") / "20990101T000000000000Z-scrapling-done.json", json.dumps({"pages": [pg("a", "/planted")]}))
    assert [p["path"] for p in run.pages("lab-001", "r")] == ["/x"]
    assert cli.main(["pages", "lab-001", "r"]) == 0
    assert "/planted" not in capsys.readouterr().out


# --- parse.py -----------------------------------------------------------------------


def one(**changes):
    return parse.parse("scrapling_crawl_v1", jsonl(page(**changes)))[0]


def test_status_bounds_and_path_bytes():
    assert one(status=100)["status"] == 100 and one(status=599)["status"] == 599
    with pytest.raises(parse.ParseError, match="not an HTTP status"):
        one(status=600)
    with pytest.raises(parse.ParseError, match="not an absolute printable path"):
        one(path="/a\x7f")


def test_form_methods():
    assert one(forms=[{}])["forms"][0]["method"] == "get"
    assert one(forms=[{"method": "delete"}])["forms"][0]["method"] == "delete"


def test_lists_of_exactly_the_cap_and_pages_at_the_cap_are_kept(monkeypatch):
    assert len(one(scripts=["/a.js"] * 64)["scripts"]) == 64
    monkeypatch.setattr(parse, "MAX_PAGES", 2)
    assert len(parse.parse("scrapling_crawl_v1", jsonl(page(), page(path="/a")))) == 2


def test_server_and_location_are_cleaned_and_typed():
    r = one(server="nginx\x1b[2J", location="/x\x1b")
    assert r["server"] == "nginx[2J" and r["location"] == "/x"
    with pytest.raises(parse.ParseError, match="server is not text"):
        one(server=5)


def test_deep_nesting_is_a_parse_error():
    with pytest.raises(parse.ParseError, match="not JSON"):
        parse.parse("scrapling_crawl_v1", b"[" * 100000 + b"\n")


def test_output_of_exactly_the_input_cap_is_read():
    data = jsonl(page())
    data = data + b"\n" * (parse.MAX_INPUT - len(data))
    assert len(parse.parse("scrapling_crawl_v1", data)) == 1


# --- run.py -------------------------------------------------------------------------


@needs_opa
def test_the_image_is_built_once_per_call_and_a_refusal_names_the_build(verified, home, docker, monkeypatch):
    calls = []
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: calls.append(folder) or f"knight-{folder}:{len(calls)}")
    # The manifest holds the id the daemon gives each image under the tag it is readied as (GA-305a).
    fakebackend.installed("nmap", tag="knight-{folder}:1")
    fakebackend.installed("crawler", tag="knight-{folder}:2")
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "done", result.reasons
    # nmap's image, whose list scan resolves the crawl's hostname, then the crawler's own: each once. The resolver's
    # comes first, so a third-party image is held against the manifest before an in-house one is built.
    assert calls == ["nmap", "crawler"] and "knight-crawler:2" in docker.calls[-1]
    assert "-sL" in docker.calls[0] and "knight-nmap:1" in docker.calls[0]

    def broken(folder, root=None, **_):
        raise images.ImageError("no")

    monkeypatch.setattr(run.images, "ensure", broken)
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert sealed.body(result.record)["image"] == "build:crawler"


REAL_ENSURE = images.ensure


@needs_opa
def test_a_tool_image_its_scan_flags_refuses_the_call_before_any_container_starts(verified, home, docker, monkeypatch):
    # Pins behavior: the refusal in images.vet reaches a real call through the backend, and nothing runs.
    monkeypatch.setattr(run.images, "ensure", REAL_ENSURE)
    monkeypatch.setattr(images, "ready", lambda folder, root=None, **_: f"knight-{folder}:test")
    image_id = "sha256:" + "c" * 64
    monkeypatch.setattr(images, "image_id", lambda wanted, **_: image_id)
    record = home / "freshness" / f"{image_id.removeprefix('sha256:')}.json"
    record.parent.mkdir(parents=True)
    record.write_text(json.dumps({"image_id": image_id, "image": "knight-nmap:test", "scanned": "2026-10-25T08:00:00+00:00",
                                  "findings": [{"id": "CVE-2026-1", "severity": "Critical"}]}))
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused"
    assert result.reasons[0].startswith(f"knight-nmap:test ({image_id[:19]}) is refused: its scan of 2026-10-25T08:00:00+00:00 lists 1 fixable")
    assert docker.calls == [] and docker.guard_events == []


# --- parse.py: format characters, paths and links that leave the origin ---------------------


@pytest.mark.parametrize("char", [" ", " ", "​", "‏", "﻿", "؜", "‮", "⁦"])
def test_format_and_separator_characters_are_stripped(char):
    assert parse.clean(f"a{char}b") == "ab"
    assert one(title=f"Ho{char}me")["title"] == "Home"


@pytest.mark.parametrize("path", ["//x", "//evil.example/a", "/a\\b", "\\\\host\\x", "/a\x7f"])
def test_a_path_with_two_leading_slashes_a_backslash_or_del_is_refused(path):
    with pytest.raises(parse.ParseError, match="not an absolute printable path"):
        one(path=path)


def test_a_path_with_one_leading_slash_and_a_query_is_kept():
    assert one(path="/a/b?x=1&y=%2F")["path"] == "/a/b?x=1&y=%2F"


OFF_ORIGIN = ["http://evil.example/x", "https://10.0.0.5:3000/x", "//evil.example/x", "/a\\b", "javascript:alert(1)", "data:text/html,x", "JavaScript:x", "mailto:a@b.test"]
ON_ORIGIN = ["/abs/path?x=1", "rel/path", "../up", "?q=1", "x.js"]


@pytest.mark.parametrize("value", OFF_ORIGIN)
def test_a_link_off_the_origin_is_dropped_from_location_forms_and_scripts(value):
    r = one(location=value, forms=[{"action": value, "method": "post"}], scripts=[value, "/kept.js"])
    assert r["location"] is None
    assert r["forms"][0]["action"] is None and r["forms"][0]["method"] == "post"
    assert r["scripts"] == ["/kept.js"]


@pytest.mark.parametrize("value", ON_ORIGIN)
def test_a_relative_or_absolute_path_link_is_kept(value):
    r = one(location=value, forms=[{"action": value}], scripts=[value])
    assert r["location"] == value and r["forms"][0]["action"] == value and r["scripts"] == [value]


@pytest.mark.parametrize("pages", [True, 1.0, "1", None])
def test_the_summary_page_count_must_be_an_int(pages):
    data = (json.dumps(page()) + "\n" + json.dumps({"kind": "summary", "pages": pages}) + "\n").encode()
    with pytest.raises(parse.ParseError, match="summary's page count"):
        parse.parse("scrapling_crawl_v1", data)


# --- run.py: the image is ready before any approval or gate ------------------------------------


@pytest.fixture
def allow_all(monkeypatch, rootless_daemon, idle_daemons):
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(dict(call)) or run.gate.Decision(True, []))
    return asked


def test_a_failing_build_refuses_after_the_gate_and_before_any_claim_or_spend(verified, home, docker, exploit_profile, allow_all, monkeypatch):
    signed = _approve(verified, SCAN)
    verified_approvals = []
    real_verify = approval.verify
    monkeypatch.setattr(approval, "verify", lambda *a, **k: verified_approvals.append(1) or real_verify(*a, **k))

    def broken(folder, root=None, **_):
        raise images.ImageError("cannot build crawler: no network")

    real_ensure = run.images.ensure
    monkeypatch.setattr(run.images, "ensure", broken)
    result = run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed)
    assert result.status == "refused" and result.reasons == ["cannot build crawler: no network"]
    # The gate said yes by name first, so a refused call never builds; nothing was resolved, started or spent.
    assert verified_approvals == [1] and len(allow_all) == 1 and docker.calls == [] and docker.guards == []
    ledger = approval.Ledger(approval.default_ledger())
    assert not ledger.is_spent(signed["nonce"])
    ledger.close()
    # The same approval still works once the image builds. (Never monkeypatch.undo() here: it would drop the
    # fake Docker and the temporary KNIGHT_HOME too, and the call would run for real.)
    monkeypatch.setattr(run.images, "ensure", real_ensure)
    assert run.execute(dict(SCAN), verified[0], verified[2], approval_doc=signed).status == "done"


def test_the_image_is_built_only_after_the_gate_says_yes(verified, home, docker, allow_all, monkeypatch):
    order = []
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: order.append(f"build {folder}") or f"knight-{folder}:x")
    fakebackend.installed(tag="knight-{folder}:x")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: order.append("gate") or run.gate.Decision(True, []))
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert order[:3] == ["gate", "build nmap", "build crawler"] and len(order) == 4  # the second gate check, after resolving


def test_a_failing_resolver_build_refuses_before_any_claim_or_container(verified, home, docker, allow_all, monkeypatch):
    # A crawl of a hostname resolves it with nmap's list scan, and nmap is built from containers/nmap/ too: that build
    # happens with the crawler's, before any claim, and a failure starts nothing.
    claims = []
    monkeypatch.setattr(run.decision, "claim", lambda *a, **k: claims.append(a))

    def nmap_breaks(folder, root=None, **_):
        if folder == "nmap":
            raise images.ImageError("cannot build nmap: no network")
        return f"knight-{folder}:x"

    monkeypatch.setattr(run.images, "ensure", nmap_breaks)
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["cannot build nmap: no network"]
    assert docker.calls == [] and docker.guards == [] and claims == []
    assert sealed.body(result.record)["image"] == "build:crawler"


def test_a_call_to_an_address_builds_no_resolver(verified, home, docker, allow_all, monkeypatch):
    built = []
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: built.append(folder) or f"knight-{folder}:x")
    fakebackend.installed(tag="knight-{folder}:x")
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL, target="172.18.0.2"), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert built == ["crawler"] and not any("-sL" in c for c in docker.calls)


def test_a_resolver_folder_edited_after_the_hash_is_never_built_or_run(verified, home, docker, allow_all, monkeypatch):
    # A crawl of a lab name is looked up in nmap's image, and containers/nmap/ is part of the call's exec_sha256: a folder that
    # moved after the hash is refused before the build, as the tool's own folder is.
    moved_after_the_gate(monkeypatch, "nmap")
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "refused" and not result.gate_refused, result.reasons
    assert result.failure_class == "policy"
    assert "build folder nmap changed after the call's exec_sha256 was taken" in result.reasons[0]
    assert docker.calls == [] and docker.guards == []


def test_the_lookup_runs_the_resolver_profile_the_hash_covers(verified, home, docker, allow_all, tmp_path, monkeypatch):
    # The scout lane's nmap profile is read once, before the hash: an edit to its resolve step after the gate is not
    # what the lookup runs.
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "sandbox/guard", "sandbox/holder", "containers/nmap", "sandbox/wrapper", "containers/crawler"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    hashed = binding.exec_sha256("web", "scrapling", "fetch", CRAWL["inputs"])
    nmap_yaml = root / "profiles" / "scout" / "nmap.yaml"
    real_ask = run.gate.ask

    def ask_then_edit(call, s, **k):
        nmap_yaml.write_text(nmap_yaml.read_text(encoding="utf-8").replace("resolve_argv: [nmap, -sL, -n,", "resolve_argv: [nmap, -sL, -n, -v,"), encoding="utf-8")
        return real_ask(call, s, **k)

    monkeypatch.setattr(run.gate, "ask", ask_then_edit)
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:x")
    fakebackend.installed(tag="knight-{folder}:x")
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert result.call["exec_sha256"] == hashed
    lookup = next(c for c in docker.calls if "-sL" in c)
    assert "-v" not in lookup


def test_a_halt_during_the_build_stops_the_tool_before_the_guard_starts(verified, home, docker, allow_all, monkeypatch):
    def build_then_halt(folder, root=None, **_):
        audit.halt("lab-001", "drill", "tester")
        return "knight-crawler:x"

    monkeypatch.setattr(run.images, "ensure", build_then_halt)
    # Each image is readied as knight-crawler:x, and the manifest holds the id the daemon gives it (GA-305a).
    fakebackend.installed(tag="knight-crawler:x")
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "refused"
    assert result.reasons == ["engagement halted by kill switch before the tool started"]
    assert docker.guards == [] and all("-sL" in c for c in docker.calls)


def test_a_lane_stop_during_the_build_stops_the_tool_before_the_guard_starts(verified, home, docker, allow_all, monkeypatch):
    stopped = []
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: stopped.append("lane web stopped: drill") or "knight-crawler:x")
    fakebackend.installed(tag="knight-crawler:x")
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL), verified[0], verified[2], lane_stopped=lambda: stopped[0] if stopped else None)
    assert result.status == "refused" and result.reasons == ["lane web stopped: drill"]
    assert docker.guards == [] and all("-sL" in c for c in docker.calls)


# --- second security round ------------------------------------------------------------


def test_the_bounded_reader_kills_through_the_daemon_it_was_given(monkeypatch):
    # Failed before its fix: the reader killed with `[cmd[0], "kill", name]`, which drops the daemon flag
    # from the run's command, so a flooding tool on another daemon kept running while the kill went to the shell's.
    # The caller now hands the reader the kill for the daemon the container runs on.
    import subprocess as sp
    import sys

    # A local process stands in for the container; the kill stops it the way Docker would.
    procs, killed = [], []
    real_popen = sp.Popen
    monkeypatch.setattr(run.subprocess, "Popen", lambda *a, **k: procs.append(real_popen(*a, **k)) or procs[-1])
    monkeypatch.setattr(run.subprocess, "run", lambda *a, **k: pytest.fail(f"the reader ran a command of its own: {a!r}"))
    monkeypatch.setattr(run.container, "MAX_OUTPUT", 1000)
    flood = [sys.executable, "-c", "import sys\nwhile True: sys.stdout.write('x' * 4096)"]
    result = run.container._capture(flood, "knight-flood", 30, kill=lambda name: killed.append(name) or procs[0].kill())
    assert len(result.stdout) == 1001  # the cap plus one byte, so the caller sees it went over
    assert killed == ["knight-flood"]


def test_the_bounded_reader_caps_stderr_and_returns_normal_output_whole():
    import sys

    result = run.container._capture([sys.executable, "-c", "import sys; sys.stdout.write('ok'); sys.stderr.write('e' * (2 * 1024 * 1024))"], "knight-x", 30, kill=lambda name: None)
    assert result.returncode == 0 and result.stdout == b"ok"
    assert len(result.stderr) == run.container.MAX_STDERR


def test_the_bounded_reader_times_out():
    import subprocess as sp
    import sys

    with pytest.raises(sp.TimeoutExpired):
        run.container._capture([sys.executable, "-c", "import time; time.sleep(30)"], "knight-x", 1, kill=lambda name: None)


@needs_opa
def test_an_out_of_scope_call_never_builds_an_image(verified, home, docker, monkeypatch):
    built = []
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: built.append(folder) or "knight-crawler:x")
    monkeypatch.setattr(run.guard, "ensure_image", lambda **_: built.append("guard") or "knight-guard:x")
    result = run.execute(dict(CRAWL, target="evil.example.com"), verified[0], verified[2])
    assert result.status == "refused" and built == []


def test_a_halt_while_the_guard_starts_stops_the_tool(verified, home, docker, allow_all, monkeypatch):
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: "knight-crawler:x")
    fakebackend.installed(tag="knight-crawler:x")
    stopped = []
    monkeypatch.setattr(run.guard, "start", lambda *a, **k: audit.halt("lab-001", "drill", "tester") or a[2])
    monkeypatch.setattr(run.guard, "stop", lambda name, **_: stopped.append(name))
    docker.stdout = jsonl(page())
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["engagement halted by kill switch before the tool started"]
    assert stopped and all("-sL" in c for c in docker.calls)  # the guard came down and the tool never started


@needs_opa
def test_a_killed_tool_names_the_likely_cause(verified, home, docker, monkeypatch):
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: "knight-crawler:x")
    fakebackend.installed(tag="knight-crawler:x")
    docker.returncode = 137
    result = run.execute(dict(CRAWL), verified[0], verified[2])
    assert result.status == "failed"
    assert result.reasons == ["tool exited with 137 (killed: usually its memory limit, or output over the cap)"]
