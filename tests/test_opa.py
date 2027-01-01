"""Knight runs only the OPA it installed under $KNIGHT_HOME/bin and checked by hash (src/knight/opa.py).

The binaries here are small shell scripts that answer `version` like OPA
does. Each test pins its script's SHA-256 in a patched table, so the checks
run unchanged without the real release; the last tests run the real binary
tests/conftest.py checked and copied for the session. No test reaches the
network: the download path runs on a patched fetch.
"""

import hashlib
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

import childenv
import conftest
import opabin
import pytest

from knight import cli, opa

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _fresh_checks():
    # Every test starts with no binary checked, so one test's cached result never answers another's.
    opa.forget()
    yield
    opa.forget()


@pytest.fixture
def home(tmp_path, monkeypatch, real_opa_path):
    home = tmp_path / "home"
    monkeypatch.setenv("KNIGHT_HOME", str(home))
    return home


def script(version="1.23.0", log=None):
    """A stand-in binary: it answers `version` as OPA does, and with `log` notes each run in that file."""
    note = f"echo run >> '{log}'\n" if log else ""
    return f"#!/bin/sh\n{note}if [ \"$1\" = version ]; then echo 'Version: {version}'; echo 'Go Version: go1.25'; fi\n".encode()


def pin(monkeypatch, *datas):
    """Put each stand-in's SHA-256 in the table for this machine, as a release asset."""
    table = {f"opa_test_{i}": hashlib.sha256(d).hexdigest() for i, d in enumerate(datas)}
    monkeypatch.setattr(opa, "SHA256", {opa.platform_key(): table})


def installed(home, data, mode=0o700, folder_mode=0o700):
    """Write `data` where Knight looks for its OPA, owner-only unless told otherwise."""
    folder = home / "bin"
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(folder_mode)
    path = folder / f"opa-{opa.VERSION}"
    path.write_bytes(data)
    path.chmod(mode)
    return path


# Each test below failed before its fix: knight.opa did not exist, so no check, no install and no download existed.


def test_the_installed_binary_lives_under_knight_home(home):
    assert opa.path() == home / "bin" / f"opa-{opa.VERSION}"


def test_a_checked_binary_is_the_one_every_opa_command_runs(home, monkeypatch):
    data = script()
    pin(monkeypatch, data)
    path = installed(home, data)
    found = opa.verified()
    assert (found.path, found.version, found.asset, found.sha256) == (path, opa.VERSION, "opa_test_0", hashlib.sha256(data).hexdigest())
    assert found.platform == "_".join(opa.platform_key())
    assert opa.argv("eval", "x") == [str(path), "eval", "x"]
    assert opa.identity() == {"version": opa.VERSION, "platform": found.platform, "sha256": found.sha256}


def test_no_installed_binary_is_a_refusal_that_names_the_install(home):
    with pytest.raises(opa.OpaError, match="knight opa install"):
        opa.argv("eval")
    assert not (home / "bin").exists()  # checking never creates anything


def test_a_binary_whose_hash_is_not_in_the_table_is_refused(home, monkeypatch):
    pin(monkeypatch, b"another binary")
    installed(home, script())
    with pytest.raises(opa.OpaError, match="SHA-256"):
        opa.verified()


def test_a_binary_that_reports_another_version_is_refused(home, monkeypatch):
    data = script(version="1.20.0")
    pin(monkeypatch, data)
    installed(home, data)
    with pytest.raises(opa.OpaError, match="Version: 1.23.0"):
        opa.verified()


@pytest.mark.parametrize("mode", [0o720, 0o702, 0o722])
def test_a_binary_others_can_write_is_refused(home, monkeypatch, mode):
    data = script()
    pin(monkeypatch, data)
    installed(home, data, mode=mode)
    with pytest.raises(opa.OpaError, match="writable"):
        opa.verified()


def test_a_symlinked_binary_is_refused(home, monkeypatch, tmp_path):
    data = script()
    pin(monkeypatch, data)
    real = installed(tmp_path / "elsewhere", data)
    (home / "bin").mkdir(parents=True, mode=0o700)
    opa.path().symlink_to(real)
    with pytest.raises(opa.OpaError, match="symbolic link"):
        opa.verified()


def test_a_binary_that_is_not_a_regular_file_is_refused(home, monkeypatch):
    pin(monkeypatch, script())
    (home / "bin").mkdir(parents=True, mode=0o700)
    opa.path().mkdir(mode=0o700)
    with pytest.raises(opa.OpaError, match="regular file"):
        opa.verified()


def test_a_symlinked_bin_folder_is_refused(home, monkeypatch, tmp_path):
    data = script()
    pin(monkeypatch, data)
    real = installed(tmp_path / "elsewhere", data).parent
    home.mkdir(mode=0o700)
    (home / "bin").symlink_to(real)
    with pytest.raises(opa.OpaError, match="symbolic link"):
        opa.verified()


def test_a_bin_folder_another_user_owns_is_refused(home, monkeypatch):
    data = script()
    pin(monkeypatch, data)
    installed(home, data)
    other = os.getuid() + 1
    monkeypatch.setattr(opa.os, "getuid", lambda: other)
    with pytest.raises(opa.OpaError, match="owned by another user; Knight runs OPA only from a folder you own"):
        opa.verified()


def test_a_binary_another_user_owns_is_refused(home, monkeypatch):
    data = script()
    pin(monkeypatch, data)
    installed(home, data)
    # The folder check asks first and gets this user's uid; the binary check asks next and gets another's.
    me = os.getuid()
    uids = iter([me])
    monkeypatch.setattr(opa.os, "getuid", lambda: next(uids, me + 1))
    with pytest.raises(opa.OpaError, match="owned by another user; run knight opa install"):
        opa.verified()


@pytest.mark.parametrize("folder_mode", [0o770, 0o707, 0o730])
def test_a_bin_folder_others_can_write_is_refused(home, monkeypatch, folder_mode):
    data = script()
    pin(monkeypatch, data)
    installed(home, data, folder_mode=folder_mode)
    with pytest.raises(opa.OpaError, match="writable"):
        opa.verified()


def test_a_bin_path_that_is_not_a_folder_is_refused(home, monkeypatch):
    pin(monkeypatch, script())
    home.mkdir(mode=0o700)
    (home / "bin").write_text("not a folder")
    with pytest.raises(opa.OpaError, match="not a folder"):
        opa.verified()


def test_the_binary_is_checked_again_after_it_changes(home, monkeypatch, tmp_path):
    log = tmp_path / "runs.log"
    data = script(log=log)
    pin(monkeypatch, data)
    path = installed(home, data)
    opa.verified()
    opa.argv("eval")
    assert log.read_text().splitlines() == ["run"]  # checked once, then the stat matches the cached check
    path.chmod(0o700)
    path.write_bytes(data + b"# changed\n")
    with pytest.raises(opa.OpaError, match="SHA-256"):
        opa.argv("eval")
    path.write_bytes(data)  # the same bytes again, at a new change time: checked again from the start
    opa.argv("eval")
    assert log.read_text().splitlines() == ["run", "run"]


def test_same_size_bytes_under_the_old_mtime_are_checked_again(home, monkeypatch):
    # The cache key held size and mtime, which a rewrite can keep: same size, and os.utime puts the mtime back. The
    # change time, which no caller can set, is in the key too, so the rewrite is hashed again and refused.
    data = script()
    pin(monkeypatch, data)
    path = installed(home, data)
    opa.argv("eval")
    before = os.stat(path)
    changed = data.replace(b"go1.25", b"go1.26")
    assert len(changed) == len(data) and changed != data
    path.write_bytes(changed)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(path)
    assert (after.st_ino, after.st_size, after.st_mtime_ns) == (before.st_ino, before.st_size, before.st_mtime_ns)
    with pytest.raises(opa.OpaError, match="SHA-256"):
        opa.argv("eval")


def test_a_binary_swapped_for_a_symbolic_link_after_its_stat_cannot_be_opened(home, monkeypatch, tmp_path):
    # The lstat saw a regular file; a link put in its place before the open must not be followed to another file.
    data = script()
    pin(monkeypatch, data)
    path = installed(home, data)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(data)
    real_check = opa._check_file
    swapped = []

    def check_then_swap(binary):
        st = real_check(binary)
        if not swapped:
            binary.unlink()
            binary.symlink_to(elsewhere)
            swapped.append(binary)
        return st

    monkeypatch.setattr(opa, "_check_file", check_then_swap)
    with pytest.raises(opa.OpaError, match="cannot open"):
        opa.verified()
    assert swapped == [path]


def test_a_binary_changed_while_it_is_hashed_is_refused(home, monkeypatch):
    # The descriptor's fstat must match the lstat taken before it, or the bytes hashed may not be the file checked.
    data = script()
    pin(monkeypatch, data)
    path = installed(home, data)
    real_hash = opa._hash
    monkeypatch.setattr(opa, "_hash", lambda binary: (path.write_bytes(data + b"# changed\n"), real_hash(binary))[1])
    monkeypatch.setattr(opa, "_version_problem", lambda binary: pytest.fail("the version ran on a file that changed"))
    with pytest.raises(opa.OpaError, match="changed while it was checked"):
        opa.verified()


def test_a_binary_changed_while_its_version_runs_is_refused(home, monkeypatch):
    # The file is stat'ed again after the version run, so one swapped in after the hash is never cached as checked.
    data = script()
    pin(monkeypatch, data)
    path = installed(home, data)
    real_version = opa._version_problem

    def version_then_change(binary):
        problem = real_version(binary)
        path.write_bytes(data + b"# changed\n")
        return problem

    monkeypatch.setattr(opa, "_version_problem", version_then_change)
    with pytest.raises(opa.OpaError, match="changed while it was checked"):
        opa.verified()

def test_every_version_run_has_an_empty_environment_and_a_timeout(home, monkeypatch):
    data = script()
    pin(monkeypatch, data)
    installed(home, data)
    seen = []

    def run(argv, **kwargs):
        seen.append(kwargs)
        return subprocess.CompletedProcess(argv, 0, "Version: 1.23.0\n", "")

    monkeypatch.setattr(opa.subprocess, "run", run)
    opa.verified()
    assert seen and all(k["env"] == {} and k["timeout"] > 0 and k.get("shell") is not True for k in seen)


@pytest.mark.parametrize(("machine", "name"), [("x86_64", "amd64"), ("AMD64", "amd64"), ("aarch64", "arm64"), ("arm64", "arm64")])
def test_the_machine_name_is_the_release_name(monkeypatch, machine, name):
    monkeypatch.setattr(platform, "machine", lambda: machine)
    assert opa.platform_key() == (sys.platform, name)


def test_a_platform_with_no_release_in_the_table_is_refused(home, monkeypatch):
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(opa.OpaError, match="riscv64"):
        opa.install()


def test_the_table_holds_every_release_asset_of_the_pinned_version():
    assets = {asset for table in opa.SHA256.values() for asset in table}
    assert assets == {f"opa_{name}" for name in ("darwin_amd64", "darwin_arm64", "darwin_arm64_static", "linux_amd64",
                                                 "linux_amd64_static", "linux_arm64", "linux_arm64_static")}
    assert all(len(h) == 64 and int(h, 16) >= 0 for table in opa.SHA256.values() for h in table.values())


def test_install_copies_a_release_binary_owner_only(home, monkeypatch, tmp_path):
    data = script()
    pin(monkeypatch, data)
    source = tmp_path / "opa"
    source.write_bytes(data)
    source.chmod(0o777)
    found = opa.install(source)
    path = opa.path()
    assert found.path == path and path.read_bytes() == data
    assert (path.stat().st_mode & 0o777) in (0o500, 0o700)
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert opa.verified() == found


def test_install_replaces_an_older_install(home, monkeypatch, tmp_path):
    old, new = script(log=tmp_path / "old.log"), script()
    pin(monkeypatch, old, new)
    installed(home, old, mode=0o500)
    source = tmp_path / "opa"
    source.write_bytes(new)
    assert opa.install(source).sha256 == hashlib.sha256(new).hexdigest()
    assert opa.path().read_bytes() == new


@pytest.mark.parametrize(("data", "pinned", "why"), [
    (script(), b"the real release", "SHA-256"),
    (script(version="1.20.0"), None, "Version: 1.23.0"),
])
def test_install_refuses_a_binary_that_fails_the_hash_or_the_version(home, monkeypatch, tmp_path, data, pinned, why):
    pin(monkeypatch, pinned if pinned is not None else data)
    source = tmp_path / "opa"
    source.write_bytes(data)
    with pytest.raises(opa.OpaError, match=why):
        opa.install(source)
    assert not (home / "bin").exists() or list((home / "bin").iterdir()) == []  # no copy and no temporary file left


def test_install_refuses_a_loose_bin_folder_and_writes_nothing(home, monkeypatch, tmp_path):
    data = script()
    pin(monkeypatch, data)
    (home / "bin").mkdir(parents=True)
    (home / "bin").chmod(0o777)
    source = tmp_path / "opa"
    source.write_bytes(data)
    with pytest.raises(opa.OpaError, match="writable"):
        opa.install(source)
    assert list((home / "bin").iterdir()) == []


def test_install_downloads_the_release_asset_and_checks_it_before_writing(home, monkeypatch):
    data = script()
    asset = opa.download_asset()
    monkeypatch.setattr(opa, "SHA256", {opa.platform_key(): {asset: hashlib.sha256(data).hexdigest()}})
    fetched = []
    monkeypatch.setattr(opa, "_fetch", lambda url: fetched.append(url) or data)
    found = opa.install()
    assert fetched == [f"https://github.com/open-policy-agent/opa/releases/download/v{opa.VERSION}/{asset}"]
    assert found.asset == asset and opa.path().read_bytes() == data


def test_a_download_that_fails_the_hash_writes_nothing(home, monkeypatch):
    asset = opa.download_asset()
    monkeypatch.setattr(opa, "SHA256", {opa.platform_key(): {asset: hashlib.sha256(b"the release").hexdigest()}})
    monkeypatch.setattr(opa, "_fetch", lambda url: b"something else")
    with pytest.raises(opa.OpaError, match="SHA-256"):
        opa.install()
    assert not opa.path().exists()


def test_the_download_verifies_tls_and_has_a_timeout(monkeypatch):
    seen = {}

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, n):
            return b"bytes"

    def urlopen(url, timeout=None, context=None):
        seen.update(url=url, timeout=timeout, context=context)
        return Reply()

    monkeypatch.setattr(opa.urllib.request, "urlopen", urlopen)
    assert opa._fetch("https://github.com/open-policy-agent/opa/releases/download/v1.23.0/opa_linux_amd64") == b"bytes"
    assert seen["timeout"] and seen["timeout"] > 0
    assert seen["context"].verify_mode == opa.ssl.CERT_REQUIRED and seen["context"].check_hostname is True


def test_knight_opa_install_from_a_file(home, monkeypatch, tmp_path, capsys):
    data = script()
    pin(monkeypatch, data)
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_bytes(data)
    bad.write_bytes(b"not opa")
    assert cli.main(["opa", "install", "--from", str(bad)]) == 2
    assert "SHA-256" in capsys.readouterr().err and not opa.path().exists()
    assert cli.main(["opa", "install", "--from", str(good)]) == 0
    out = capsys.readouterr().out
    assert str(opa.path()) in out and hashlib.sha256(data).hexdigest() in out


def test_an_install_the_file_system_refuses_is_a_refusal_without_a_traceback(home, monkeypatch, tmp_path, capsys):
    # The target is a folder, so the final replace raises an OSError after the copy passed its checks.
    data = script()
    pin(monkeypatch, data)
    source = tmp_path / "opa"
    source.write_bytes(data)
    (home / "bin").mkdir(parents=True, mode=0o700)
    opa.path().mkdir(mode=0o700)
    assert cli.main(["opa", "install", "--from", str(source)]) == 2
    err = capsys.readouterr().err
    assert "nothing was installed" in err and str(home / "bin") in err and "Traceback" not in err
    assert opa.path().is_dir() and [p.name for p in (home / "bin").iterdir()] == [opa.path().name]


@opabin.needs_opa
def test_the_session_binary_is_a_release_binary_of_the_pinned_version():
    found = opa.verified()
    assert found.version == opa.VERSION
    assert opa.SHA256[opa.platform_key()][found.asset] == found.sha256
    assert os.stat(found.path).st_mode & 0o022 == 0
    assert Path(opa.argv("version")[0]) == found.path


# --- the session's OPA (tests/conftest.py) ---------------------------------------------------------
# Each test below failed before its fix.


def test_an_empty_knight_test_opa_names_no_candidate(monkeypatch):
    # `if named:` let a set but empty KNIGHT_TEST_OPA fall through to ~/.knight/bin and PATH, which an agent's
    # session must never read. Set, empty included, it alone is the candidate list.
    monkeypatch.setenv("KNIGHT_TEST_OPA", "")
    assert conftest._opa_candidates() == []
    monkeypatch.setenv("KNIGHT_TEST_OPA", "/nowhere/opa")
    assert conftest._opa_candidates() == [("KNIGHT_TEST_OPA", Path("/nowhere/opa"))]


NEEDS_OPA_TEST = "tests/test_opa.py::test_the_session_binary_is_a_release_binary_of_the_pinned_version"


def _child_session(tmp_path, named, *workers):
    """One pytest run, in a child, of a test marked needs_opa, with KNIGHT_TEST_OPA set to `named`."""
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", "-p", "no:randomly", f"--basetemp={tmp_path / 'bt'}",
         *workers, NEEDS_OPA_TEST],
        check=False,
        cwd=ROOT,
        env=childenv.child_env(tmp_path / "home", TMPDIR=str(tmp_path), KNIGHT_TEST_OPA=named),
        capture_output=True,
        text=True,
        timeout=300,
    )


@pytest.mark.parametrize("workers", [[], ["-n", "2"]], ids=["one process", "xdist workers"])
@pytest.mark.parametrize("where", ["missing", "folder"])
def test_a_knight_test_opa_that_names_no_file_stops_the_session_before_any_test(tmp_path, where, workers):
    # A false green: KNIGHT_TEST_OPA named a path with no file there, so the session found no
    # OPA, every needs_opa test skipped and the run read green. A set path that names no file now stops the session
    # at its start with pytest's usage error, in words that name the variable and the path, and no test is counted.
    # With -n the stop must come before any worker starts; CI's shards run with -n auto.
    named = tmp_path / "no-opa-here"
    if where == "folder":
        named.mkdir()
    done = _child_session(tmp_path, str(named), *workers)
    said = (done.stdout + done.stderr)[-3000:]
    assert done.returncode == pytest.ExitCode.USAGE_ERROR, said
    assert "KNIGHT_TEST_OPA" in done.stderr and str(named) in done.stderr, said
    assert " passed" not in done.stdout and " skipped" not in done.stdout, said


@pytest.mark.parametrize("workers", [[], ["-n", "2"]], ids=["one process", "xdist workers"])
def test_a_knight_test_opa_that_names_a_wrong_file_stops_the_session_before_any_test(tmp_path, workers):
    # A second false green: a set KNIGHT_TEST_OPA naming a file the session does not take
    # still skipped every needs_opa test, and the run read green. Here the file has the release's name and answers
    # `version` as OPA 1.23.0 does, and its SHA-256 is no release asset; the session now stops at its start, as for a
    # path with no file, in words that name the variable, the path and the SHA-256 it was refused on.
    named = tmp_path / f"opa-{opa.VERSION}"
    named.write_bytes(script())
    named.chmod(0o700)
    done = _child_session(tmp_path, str(named), *workers)
    said = (done.stdout + done.stderr)[-3000:]
    assert done.returncode == pytest.ExitCode.USAGE_ERROR, said
    assert "KNIGHT_TEST_OPA" in done.stderr and str(named) in done.stderr, said
    assert hashlib.sha256(script()).hexdigest() in done.stderr, said
    assert " passed" not in done.stdout and " skipped" not in done.stdout, said


def test_a_knight_test_opa_whose_file_reports_another_version_stops_the_session(monkeypatch, tmp_path):
    # The session takes a binary by its SHA-256 and by the version it reports, so a file whose hash is
    # pinned and whose version is not OPA 1.23.0 must stop the session too. A child session cannot pin a stand-in, so
    # this asks the session's check itself, with stand-ins pinned here; one that reports the version passes, and the
    # check runs each in a folder of its own that it removes.
    wrong, right = script(version="1.22.0"), script()
    pin(monkeypatch, wrong, right)
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    named = tmp_path / f"opa-{opa.VERSION}"
    named.write_bytes(wrong)
    monkeypatch.setenv("KNIGHT_TEST_OPA", str(named))
    problem = conftest._named_opa_problem()
    assert problem is not None and str(named) in problem and f"does not report Version: {opa.VERSION}" in problem, problem
    named.write_bytes(right)
    assert conftest._named_opa_problem() is None
    assert list(scratch.iterdir()) == []


def test_an_empty_knight_test_opa_still_runs_the_session_with_no_opa(tmp_path):
    # Set but empty, KNIGHT_TEST_OPA names no OPA on purpose (the child sessions of tests/test_conftest_umask.py and
    # its kin), so the session runs and a needs_opa test skips there, as before.
    done = _child_session(tmp_path, "")
    assert done.returncode == 0, (done.stdout + done.stderr)[-3000:]
    assert "1 skipped" in done.stdout and "no OPA" in done.stdout, done.stdout[-3000:]


def test_a_session_candidate_that_cannot_run_moves_on_to_the_next(monkeypatch, tmp_path):
    # The version run caught neither OSError nor TimeoutExpired, so one hash-matching binary that could not run
    # errored every test at setup. Each is now a recorded reason, and the next candidate is tried.
    garbage = b"\x00\x01 not a program"
    sleeper = b"#!/bin/sh\nexec sleep 5\n"
    good = script()
    pin(monkeypatch, garbage, sleeper, good)
    monkeypatch.setattr(opa, "VERSION_SECONDS", 1)
    paths = []
    for name, data in (("garbage", garbage), ("sleeper", sleeper), ("good", good)):
        (tmp_path / name).write_bytes(data)
        paths.append(("test", tmp_path / name))
    made = iter(range(10))

    def folder():
        new = tmp_path / f"copy-{next(made)}"
        new.mkdir()
        return new

    copy, why = conftest._first_release_opa(paths[:2], folder)
    assert copy is None
    assert str(tmp_path / "garbage") in why and str(tmp_path / "sleeper") in why and "did not run" in why
    copy, why = conftest._first_release_opa(paths, folder)
    assert copy is not None and copy.read_bytes() == good and why == ""


# --- CI: the opa setup-opa puts on the path is the release opa.py pins ----------------------------------

CI = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
OPA_PY = Path(opa.__file__)


def _ci_opa_checks():
    """The step after each setup-opa step in ci.yml, by job; every job that runs setup-opa is listed."""
    import yaml

    checks = {}
    for name, job in yaml.safe_load(CI.read_text())["jobs"].items():
        steps = job.get("steps", [])
        for i, step in enumerate(steps):
            if str(step.get("uses", "")).startswith("open-policy-agent/setup-opa@"):
                checks[name] = steps[i + 1] if i + 1 < len(steps) else {}
    return checks


def _run_ci_check(tmp_path, run, opa_py, binary):
    (tmp_path / "src" / "knight").mkdir(parents=True)
    (tmp_path / "src" / "knight" / "opa.py").write_text(opa_py)
    (tmp_path / "bin").mkdir()
    if binary is not None:
        (tmp_path / "bin" / "opa").write_bytes(binary)
        (tmp_path / "bin" / "opa").chmod(0o755)
    env = {"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin:/sbin"}
    return subprocess.run(["bash", "-e", "-c", run], check=False, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)


def test_ci_checks_the_setup_opa_binary_against_the_linux_amd64_hash_in_opa_py(tmp_path):
    # setup-opa downloads opa_linux_amd64 on the x64 runner and checks no hash, so the step after it in each job
    # holds the binary on the path to the hash opa.py pins, read from opa.py itself, and fails the job on a mismatch.
    checks = _ci_opa_checks()
    # The unit test shards run the gate too, so each installs and checks OPA as the policy and lab jobs (lab to lab-9) do.
    assert sorted(checks) == ["lab", "lab-2", "lab-3", "lab-4", "lab-5", "lab-6", "lab-7", "lab-8", "lab-9", "policy", "unit-1", "unit-2", "unit-3",
                              "unit-4", "unit-5", "unit-6"]
    # A name and a run only: an if, a continue-on-error or a shell of its own could skip the check or let it fail.
    assert all(set(step) == {"name", "run"} for step in checks.values()), checks
    runs = {name: step.get("run", "") for name, step in checks.items()}
    assert runs["policy"] and all(run == runs["policy"] for run in runs.values()), checks
    run = runs["policy"]
    real = OPA_PY.read_text()
    pinned = opa.SHA256[("linux", "amd64")]["opa_linux_amd64"]
    assert real.count(pinned) == 1
    binary = b"#!/bin/sh\necho stand-in opa\n"
    mine = hashlib.sha256(binary).hexdigest()

    ok = _run_ci_check(tmp_path / "ok", run, real.replace(pinned, mine), binary)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    # The real table: the stand-in is not the pinned release.
    assert _run_ci_check(tmp_path / "off", run, real, binary).returncode != 0
    # The stand-in's hash under the static asset only: the check reads the plain linux amd64 entry.
    static = opa.SHA256[("linux", "amd64")]["opa_linux_amd64_static"]
    assert _run_ci_check(tmp_path / "static", run, real.replace(static, mine), binary).returncode != 0
    # No opa on the path, and an opa.py with no linux amd64 entry, fail too.
    assert _run_ci_check(tmp_path / "none", run, real.replace(pinned, mine), None).returncode != 0
    missing = real.replace(f'"opa_linux_amd64": "{pinned}",\n', "")
    assert missing != real and _run_ci_check(tmp_path / "missing", run, missing, binary).returncode != 0
