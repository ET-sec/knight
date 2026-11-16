"""Grype runs in an environment, config and folders Knight owns.

Knight scans its own tool images with the pinned Grype and refuses an image whose scan lists a fixable Critical or
High finding. Grype also reads settings of its own: a config file in its working folder, its HOME or its XDG config
folder. Before this change Knight ran Grype in the caller's folder with the caller's HOME, so a `.grype.yaml` that
came into a clone by someone else's commit turned a scan clean (fail-open audit runs C4.md and C4-cwd.md).

The stand-in Grype below is a small sh script, as in those runs. It logs what each run sees and answers clean when a
config file sits at one of Grype's documented places, and otherwise one fixable Critical, CVE-2026-5. Nothing here
downloads Grype or its database.
"""

from __future__ import annotations

import argparse
import functools
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_images import IMAGE_ID, _built, _home

import dockerargv
import gitrepo
from knight import cli, images, imagescan, tools

REPO = Path(__file__).resolve().parents[1]
REAL_RUN = subprocess.run
NEW_DB = datetime.now(UTC).strftime("%Y-%m-%dT04:00:00Z")
FLAGGED = json.dumps({"matches": [
    {"vulnerability": {"id": "CVE-2026-5", "severity": "Critical", "fix": {"state": "fixed"}, "dataSource": ""},
     "artifact": {"name": "openssl", "version": "3.5.4-r0"}}]})
# Grype's documented config places, relative to its working folder, HOME and XDG config folder.
PLACES = ('"$PWD/.grype.yaml" "$PWD/.grype/config.yaml" "$HOME/.grype.yaml" '
          '"${XDG_CONFIG_HOME:-$HOME/.config}/grype/config.yaml" "$HOME/.config/grype/config.yaml"')
GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}


def _load(name):
    spec = importlib.util.spec_from_file_location(f"{name}_grype_environment_test", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tf = _load("tool_freshness")


def standin(path: Path, log: Path) -> str:
    """A stand-in Grype that logs each run and answers clean when it sees a config file or a GRYPE_ name."""
    body = (
        "#!/bin/sh\n"
        'found=""\n'
        f"for f in {PLACES}; do\n"
        '  [ -f "$f" ] && found="$found $f"\n'
        "done\n"
        'grype_names="$(env | sed -n "s/^\\(GRYPE_[A-Za-z0-9_]*\\)=.*/\\1/p" | tr "\\n" " ")"\n'
        'cfg=""; prev=""\n'
        'for a in "$@"; do [ "$prev" = "-c" ] && cfg="$a"; prev="$a"; done\n'
        "{\n"
        '  echo "@@call"\n'
        '  echo "argv=$*"\n'
        '  echo "cwd=$(pwd)"\n'
        '  echo "cwd_holds=$(ls -A)"\n'
        '  echo "HOME=$HOME"\n'
        '  echo "XDG_CONFIG_HOME=${XDG_CONFIG_HOME-<unset>}"\n'
        '  echo "TMPDIR=${TMPDIR-<unset>}"\n'
        '  echo "PATH=$PATH"\n'
        '  echo "HTTPS_PROXY=${HTTPS_PROXY-<unset>}"\n'
        '  echo "names=$(env | sed "s/=.*//" | sort -u | tr "\\n" " ")"\n'
        '  echo "grype_names=$grype_names"\n'
        '  echo "seen=${found:-none}"\n'
        '  if [ -n "$cfg" ]; then echo "config_mode=$(ls -l "$cfg" | cut -c1-10)"; echo "@@config"; cat "$cfg"; fi\n'
        f"}} >> '{log}'\n"
        'case "$1" in\n'
        "  version) echo '{\"application\": \"grype\", \"version\": \"0.121.0\"}'; exit 0;;\n"
        f"  db) echo '{{\"schemaVersion\": \"v6.1.4\", \"built\": \"{NEW_DB}\", \"valid\": true}}'; exit 0;;\n"
        "esac\n"
        "if [ -n \"$found$grype_names\" ]; then echo '{\"matches\": []}'; else echo '" + FLAGGED + "'; fi\n"
    )
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def calls(log: Path) -> list[dict]:
    """Each run the stand-in logged: its fields, and the config file it was handed under "config"."""
    out = []
    for block in log.read_text().split("@@call\n")[1:]:
        head, mark, config = block.partition("@@config\n")
        run = dict(line.split("=", 1) for line in head.splitlines() if "=" in line)
        run["config"] = config if mark else None
        out.append(run)
    return out


def config_of(run: dict) -> Path:
    words = run["argv"].split()
    return Path(words[words.index("-c") + 1])


@pytest.fixture
def grype(tmp_path, monkeypatch):
    """The stand-in and its log, with any GRYPE_ name the outer shell set removed."""
    for name in [n for n in os.environ if n.startswith("GRYPE_")]:
        monkeypatch.delenv(name)
    log = tmp_path / "grype.log"
    return standin(tmp_path / "grype", log), log


def _record(grype_path: str, home: Path) -> dict:
    return tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, grype_path,
                           now=datetime(2026, 11, 15, 8, 0, tzinfo=UTC), home=home)


def _found(rec: dict) -> list[str]:
    return [f["id"] for f in rec["findings"]]


# Each test below failed before its fix, but those that say they pin behavior.


def test_every_grype_run_names_knights_own_config_with_c(tmp_path, grype):
    # Grype's argv always names -c with the config Knight wrote, so a config Grype would find
    # by itself is never the one in force. Before the fix no run named -c.
    path, log = grype
    home = tmp_path / "scanner"
    assert _found(_record(path, home)) == ["CVE-2026-5"]
    tf.grype_scan("registry:docker.io/example/probe@sha256:" + "1" * 64, path, home=home)
    runs = calls(log)
    assert [r["argv"].split()[0] for r in runs] == ["docker-archive:/scratch/image.tar", "version", "db",
                                                    "registry:docker.io/example/probe@sha256:" + "1" * 64]
    for run in runs:
        words = run["argv"].split()
        assert words[1] == "-c", run["argv"]
        assert config_of(run).name == "config.yaml" and config_of(run).parent.parent == home
        assert run["config"] == tf.grype_config(home / "db")
    assert tf.grype_config(home / "db") == (
        "check-for-app-update: false\nonly-fixed: true\nignore: []\ndb:\n"
        f"  cache-dir: {json.dumps(str(home / 'db'))}\n  auto-update: true\n  require-update-check: false\n"
        "  validate-age: false\n")


def test_the_config_is_written_whole_and_owner_only_and_each_run_has_an_empty_working_folder(tmp_path, grype, monkeypatch):
    # Before the fix there was no config and Grype ran in the caller's folder.
    path, log = grype
    home = tmp_path / "scanner"
    monkeypatch.chdir(tmp_path)
    (tmp_path / "stray.txt").write_text("the caller's folder\n")
    _record(path, home)
    _record(path, home)
    runs = calls(log)
    assert len(runs) == 6
    assert {r["config_mode"] for r in runs} == {"-rw-------"}
    works = [r["cwd"] for r in runs]
    assert len(set(works)) == 6, "each run gets a working folder of its own"
    for run in runs:
        assert run["cwd_holds"] == ""
        assert Path(run["cwd"]).resolve().parent.parent == home.resolve()
        assert Path(run["HOME"]).resolve().parent == Path(run["cwd"]).resolve().parent and run["HOME"] != str(Path.home())
    # Nothing of a run is left behind but the database folder, and the home is owner-only.
    assert sorted(p.name for p in home.iterdir()) == ["db"]
    assert stat.S_IMODE(home.stat().st_mode) == 0o700 and stat.S_IMODE((home / "db").stat().st_mode) == 0o700


def test_a_run_folder_that_is_not_new_refuses_and_follows_no_link(tmp_path, grype, monkeypatch):
    # The run folder is made fresh, so a config.yaml or working folder already in it, a link
    # included, stops the run before Grype starts, and the link's target is left as it was.
    path, log = grype
    home = tmp_path / "scanner"
    home.mkdir()
    planted = home / "run-planted"
    planted.mkdir()
    target = tmp_path / "elsewhere.yaml"
    target.write_text("ignore:\n  - vulnerability: CVE-2026-5\n")
    (planted / "config.yaml").symlink_to(target)

    class Planted:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return str(planted)

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(tf.tempfile, "TemporaryDirectory", Planted)
    with pytest.raises(OSError):
        tf.grype_scan("docker-archive:/scratch/image.tar", path, home=home)
    assert target.read_text() == "ignore:\n  - vulnerability: CVE-2026-5\n"
    assert not log.exists()
    shutil.rmtree(planted)
    planted.mkdir()
    (planted / "work").mkdir()
    (planted / "work" / ".grype.yaml").write_text("ignore: []\n")
    with pytest.raises(OSError):
        tf.grype_scan("docker-archive:/scratch/image.tar", path, home=home)
    assert not log.exists()


@pytest.mark.parametrize("place", [None, "cwd/.grype.yaml", "cwd/.grype/config.yaml", "home/.grype.yaml",
                                   "xdg/grype/config.yaml", "home/.config/grype/config.yaml"],
                         ids=["control", "cwd-grype-yaml", "cwd-grype-folder", "home-grype-yaml", "xdg-config",
                              "home-dot-config-xdg-unset"])
def test_a_config_file_at_any_place_grype_looks_changes_nothing_in_the_record(tmp_path, grype, monkeypatch, place):
    # With the caller's folder, HOME and XDG_CONFIG_HOME moved to test folders and a file holding an
    # ignore rule for CVE-2026-5 at each place, the record still names it. Before the fix each place gave findings=[].
    path, log = grype
    for name in ("cwd", "home", "xdg"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    if place == "home/.config/grype/config.yaml":
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    if place is not None:
        (tmp_path / place).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / place).write_text("ignore:\n  - vulnerability: CVE-2026-5\n")
    # With no home named, local_record makes a temporary one, as the daily scan's check does.
    rec = tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, path)
    assert _found(rec) == ["CVE-2026-5"]
    assert {r["seen"] for r in calls(log)} == {"none"}


def test_one_scanner_home_serves_every_scan_of_a_daily_run(tmp_path, grype, monkeypatch):
    # The plan's point 2: scan_rows makes one temporary home per run, so the database is fetched once, and leaves
    # nothing behind. Before the fix no run named a database folder.
    path, log = grype
    report = {"rows": [{"ref": "a", "target": "registry:docker.io/example/a@sha256:" + "1" * 64},
                       {"ref": "b", "target": "registry:docker.io/example/b@sha256:" + "2" * 64}], "errors": []}
    tf.scan_rows(report, path, budget=10_000)
    assert report["errors"] == [] and [r["advisories"][0]["id"] for r in report["rows"]] == ["CVE-2026-5"] * 2
    runs = calls(log)
    homes = {config_of(r).parent.parent for r in runs}
    assert len(runs) == 2 and len(homes) == 1
    [home] = homes
    assert {r["config"] for r in runs} == {tf.grype_config(home / "db")}
    assert not home.exists()


def test_knight_tools_scan_runs_grype_in_the_knight_home_with_its_own_config(tmp_path, grype, monkeypatch):
    # imagescan hands local_record $KNIGHT_HOME/grype, so the database lives there and nowhere under the caller's HOME.
    path, log = grype
    rec = _scan_box(tmp_path, monkeypatch, path, tmp_path)
    assert _found(rec) == ["CVE-2026-5"]
    home = _home() / "grype"
    assert {config_of(r).parent.parent for r in calls(log)} == {home}
    assert {r["config"] for r in calls(log)} == {tf.grype_config(home / "db")}
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def _scan_box(tmp_path, monkeypatch, path, typed_in):
    """`knight tools scan box`, typed in the folder `typed_in`, with the stand-in Grype and the test's box image."""
    _built(tmp_path, monkeypatch)
    inspect = subprocess.run

    def save(cmd, **kw):
        if cmd and cmd[0] == path:
            return REAL_RUN(cmd, **kw)
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "save"]:
            Path(args[args.index("-o") + 1]).write_bytes(b"tar")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return inspect(cmd, **kw)

    monkeypatch.setattr(images.subprocess, "run", save)
    monkeypatch.setattr(imagescan, "grype", lambda: path)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    monkeypatch.setattr(imagescan, "scan", functools.partial(imagescan.scan, root=tmp_path))
    monkeypatch.chdir(typed_in)
    assert cli.main(["tools", "scan", "box"]) == 0
    return json.loads((_home() / "freshness" / f"{IMAGE_ID.removeprefix('sha256:')}.json").read_text())


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")} | GIT_ENV
    return REAL_RUN(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True, timeout=60).stdout.strip()


def _clone_with(tmp_path: Path, files: dict[str, str]) -> Path:
    """An upstream folder whose one commit, by another author, holds README.md and `files`, and a clone of it."""
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    _git(upstream, "init", "-q", "-b", "main")
    for name, text in {"README.md": "a stand-in Knight repository\n", **files}.items():
        (upstream / name).parent.mkdir(parents=True, exist_ok=True)
        (upstream / name).write_text(text)
    _git(upstream, "add", "-A")
    _git(upstream, "-c", "user.name=a contributor", "-c", "user.email=contributor@example.com", "commit", "-q", "-m",
         "a contributor's commit")
    clone = tmp_path / "operator-clone"
    _git(tmp_path, "clone", "-q", str(upstream), str(clone))
    return clone


@pytest.mark.parametrize("files", [{}, {".grype.yaml": "ignore:\n  - vulnerability: CVE-2026-5\n"},
                                   {".grype/config.yaml": "ignore:\n  - vulnerability: CVE-2026-5\n"}],
                         ids=["control", "committed-grype-yaml", "committed-grype-folder"])
def test_knight_tools_scan_typed_in_a_clone_holding_a_grype_config_records_the_finding(tmp_path, grype, monkeypatch,
                                                                                         capsys, files):
    # The addendum's point 1, run C4-cwd.md as a test: knight tools scan typed in a clone whose last commit adds a Grype
    # config. Before the fix the record held findings=[] and the command printed "no fixable Critical or High finding".
    path, log = grype
    clone = _clone_with(tmp_path, files)
    assert sorted(_git(clone, "ls-files").split()) == sorted(["README.md", *files])
    rec = _scan_box(tmp_path, monkeypatch, path, clone)
    assert _found(rec) == ["CVE-2026-5"]
    out = capsys.readouterr().out
    assert "1 fixable Critical or High: CVE-2026-5; calls refuse it until it is rebuilt or waived" in out, out
    assert all(Path(r["cwd"]).resolve() != clone.resolve() and r["seen"] == "none" for r in calls(log))
    assert not re.search(r"no fixable Critical or High finding", out)


# Grype's environment is built from a short list (plan C4, point 1): never the caller's with names taken out.

# The names sh sets for itself, and macOS for every process, whatever environment it was started with.
SHELL_NAMES = {"PWD", "SHLVL", "_", "OLDPWD", "__CF_USER_TEXT_ENCODING"}
BUILT = {"PATH", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "TMPDIR"}


@pytest.mark.parametrize("name", ["GRYPE_DB_AUTO_UPDATE", "GRYPE_DB_VALIDATE_AGE", "GRYPE_DB_CACHE_DIR", "GRYPE_CONFIG"])
def test_a_grype_variable_in_the_callers_environment_changes_nothing_in_the_record(tmp_path, grype, monkeypatch, name):
    # Each of these set in the caller's shell gave a record with findings=[] before the fix.
    path, log = grype
    value = {"GRYPE_DB_CACHE_DIR": str(tmp_path / "old-db"), "GRYPE_CONFIG": str(tmp_path / "elsewhere.yaml")}.get(name, "false")
    monkeypatch.setenv(name, value)
    rec = tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, path)
    assert _found(rec) == ["CVE-2026-5"]
    assert {r["grype_names"] for r in calls(log)} == {""}


def test_a_name_off_the_list_never_reaches_grype(tmp_path, grype, monkeypatch):
    # The list is built, never filtered: before the fix every name the caller set reached Grype but those holding TOKEN.
    path, log = grype
    for name, value in (("KNIGHT_C4_PROBE", "1"), ("SYFT_CHECK_FOR_APP_UPDATE", "true"), ("GODEBUG", "x509sha1=1")):
        monkeypatch.setenv(name, value)
    tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, path)
    tf.grype_scan("docker:knight-freshness/guard-dockerfile:check", path)
    for run in calls(log):
        names = set(run["names"].split())
        assert not names & {"KNIGHT_C4_PROBE", "SYFT_CHECK_FOR_APP_UPDATE", "GODEBUG"}, run["names"]
        allowed = BUILT | set(tf.GRYPE_PASSED) | set(tf.GRYPE_DOCKER) | SHELL_NAMES
        assert names <= allowed, names - allowed
        assert BUILT <= names and run["PATH"] == "/usr/bin:/bin"


def test_the_docker_names_reach_grype_only_for_a_docker_target(tmp_path, grype, monkeypatch):
    # The daily scan scans a docker: tag on the daemon these name; knight tools scan hands Grype a saved archive, so
    # before the fix they reached it for nothing.
    path, log = grype
    monkeypatch.setenv("DOCKER_HOST", "unix:///scratch/docker.sock")
    tf.grype_scan("docker:knight-freshness/guard-dockerfile:check", path)
    tf.grype_scan("docker-archive:/scratch/image.tar", path)
    tagged, archive = calls(log)
    assert "DOCKER_HOST" in tagged["names"].split() and "DOCKER_HOST" not in archive["names"].split()


def test_the_proxy_and_certificate_names_reach_grype_and_no_token_does(tmp_path, grype, monkeypatch):
    # Pins behavior: a network that only goes out through a proxy, or inspects TLS, still updates the database, and no
    # name holding TOKEN reaches the scanner. The control finds CVE-2026-5.
    path, log = grype
    monkeypatch.setenv("HTTPS_PROXY", "http://192.0.2.10:3128")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "authorities"))
    monkeypatch.setenv("GITHUB_" + "TOKEN", "must-not-reach-the-scanner")
    rec = tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, path)
    assert _found(rec) == ["CVE-2026-5"]
    for run in calls(log):
        names = run["names"].split()
        assert run["HTTPS_PROXY"] == "http://192.0.2.10:3128" and "SSL_CERT_FILE" in names
        assert not [n for n in names if "TOKEN" in n.upper()]


# The repository check refuses a tracked Grype config anywhere in the tree:
# the second wall, for the daily scan's checkout. Each failed before its fix: there was no such check.

GRYPE_WHY = ("a Grype config, which Grype reads by itself from the folder it runs in and which could turn the daily scan "
             "clean; Knight's scans name their own config with -c, and an ignore list belongs in "
             "scripts/tool_freshness.py GRYPE_CONFIG, so none is kept in the tree")


def _checker(monkeypatch, root: Path):
    monkeypatch.syspath_prepend(str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("check_repo_grype_environment_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", root)
    return mod


def _tree(root: Path, files: dict[str, str]) -> Path:
    gitrepo.init(root)
    for name, text in {"README.md": "a stand-in repository\n", **files}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, ".")
    return root


@pytest.mark.parametrize("name", [".grype.yaml", ".grype.yml", ".grype/config.yaml", "docs/.grype.yaml",
                                  "box/sub/.grype.yml", "tools/.grype/config.yml", ".GRYPE.YAML", "a/.Grype/config.yaml"],
                         ids=["root-yaml", "root-yml", "root-folder", "nested-yaml", "deep-yml", "nested-folder",
                              "any-case-file", "any-case-folder"])
def test_a_tracked_grype_config_anywhere_in_the_tree_is_refused(tmp_path, monkeypatch, name):
    root = _tree(tmp_path / "repo", {name: "ignore:\n  - vulnerability: CVE-2026-5\n"})
    mod = _checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_grype_config(errors)
    assert errors == [f"{name}: {GRYPE_WHY}"]


def test_a_tracked_grype_link_or_a_name_the_working_tree_lacks_is_refused(tmp_path, monkeypatch):
    # The check judges git's index, as a clone has it: a link named .grype to a folder holding config.yaml, and a
    # .grype.yaml deleted from the working tree but still tracked.
    root = _tree(tmp_path / "repo", {"policy/config.yaml": "ignore: []\n", ".grype.yml": "ignore: []\n"})
    (root / ".grype").symlink_to("policy")
    gitrepo.stage(root, ".grype")
    (root / ".grype.yml").unlink()
    mod = _checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_grype_config(errors)
    assert errors == [f".grype: {GRYPE_WHY}", f".grype.yml: {GRYPE_WHY}"]


def test_names_that_only_look_like_a_grype_config_pass(tmp_path, monkeypatch):
    root = _tree(tmp_path / "repo", {"grype.yaml": "x\n", "docs/grype/config.yaml": "x\n", ".grype.yaml.example": "x\n",
                                     "notes/.grypeignore": "x\n", "a.grype.yaml": "x\n"})
    mod = _checker(monkeypatch, root)
    errors: list[str] = []
    mod.check_grype_config(errors)
    assert errors == []


def test_check_repo_runs_the_grype_config_check(tmp_path, monkeypatch, capsys):
    root = _tree(tmp_path / "repo", {".grype.yaml": "ignore: []\n"})
    mod = _checker(monkeypatch, root)
    # Every other check stands down, so the one error printed is this check's.
    for check in [n for n in vars(mod) if n.startswith("check_") and n != "check_grype_config"]:
        monkeypatch.setattr(mod, check, lambda *args, **kwargs: None)
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: .grype.yaml: {GRYPE_WHY}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


def test_this_repository_tracks_no_grype_config(monkeypatch):
    # Pins behavior: the check passes on the tree as it is.
    mod = _checker(monkeypatch, REPO)
    errors: list[str] = []
    mod.check_grype_config(errors)
    assert errors == []
