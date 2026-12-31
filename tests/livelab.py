"""What the live lab tests (KNIGHT_LAB_TESTS=1) share, so runs on one Docker host never reach into each other.

A halt or a lane stop kills every container labelled with its engagement on
the whole Docker host, whatever the Knight home (audit.stop_containers). So
every live test runs under an engagement id of its own: two test processes on
one machine, or two tests in one process, can never kill each other's tools.

The lab itself is shared, so a session that runs live tests holds LOCK, an
exclusive file lock at /tmp/knight-lab-tests-<uid>.lock, from its first test
to its end (tests/conftest.py). Another session that uses the lab waits for
it, so no teardown overlaps someone else's tests. The test that takes the lab down
runs last, and skips when another run's tools are still attached.

Every live lab test of a file that imports `lab_tools` from here finds the debut tools its file names installed in its
home. Since a third-party image is built only by `knight tools install` and a call refuses a tool the manifest does not
name, the first such test in a process runs one real install on the lanes daemon (`installed_tools`), which builds what
the session's live files name (tests/labimages.py), and each test's home then receives the manifest, with its own
file's rows, the machine lock and the tools chain that install wrote.

Every docker command a live test's helper or probe sends goes through `docker`
here, built by daemons.Daemon.argv from the lanes daemon Knight itself
resolves, with that daemon's environment. A bare `docker` would reach the
shell's current context, which can be another daemon than the one Knight's
halt reached, and a poll there would see no containers and pass.
"""

from __future__ import annotations

import fcntl
import io
import json
import os
import re
import secrets
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import shutil
import subprocess
from pathlib import Path
from typing import Any

import labimages
import pytest
import yaml

from knight import daemons, lab, scope

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("KNIGHT_LAB_TESTS") == "1" and shutil.which("docker") is not None
# A fixed path per user: TMPDIR differs between shells and tools on one machine, and every session must find one lock.
LOCK = Path(f"/tmp/knight-lab-tests-{os.getuid()}.lock")
# The one live test that removes the lab; conftest.py runs it last.
LAB_DOWN_TEST = "test_real_lab_comes_up_isolated_and_goes_down"
# The default limit on one docker command a helper sends; a probe container that runs a scan passes its own.
DOCKER_SECONDS = 120
# How long `df -h /` may take before the disk line says it did not answer.
DF_SECONDS = 10
# A hosted runner with less free disk than this after a tool installs drops its build cache (make_room). The largest debut
# image is the browser's, about 5 gigabytes, and this leaves room for it and the base image a build pulls beside it.
PRUNE_BELOW = 8 << 30
# The most a prune of the build cache may take, in seconds.
PRUNE_SECONDS = 300


@contextmanager
def hold(lock: Path | None = None):
    """Hold the lab lock exclusively until the block ends, waiting (and saying so) while another session holds it."""
    with open(lock or LOCK, "a+") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"\nwaiting for {lock or LOCK}: another test session is using the lab", file=sys.stderr)
            fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def disk_line(when: str) -> str:
    """What `df -h /` prints, as one line that names `when` in the session. The browser image is the largest a lab job
    builds, and the runner's free disk is what the line shows a reader of the job's log."""
    head = f"df -h / at the session's {when}:"
    try:
        out = subprocess.run(["df", "-h", "/"], capture_output=True, text=True, timeout=DF_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{head} did not run ({type(exc).__name__})"
    rows = [" ".join(line.split()) for line in out.stdout.splitlines() if line.strip()]
    if out.returncode != 0 or not rows:
        return f"{head} exited {out.returncode} with {out.stderr.strip()[-200:]!r}"
    return f"{head} {' | '.join(rows)}"


def report_disk(config: pytest.Config) -> None:
    """With KNIGHT_LAB_TESTS=1, write the disk line once as the session starts, and once more when pytest is done with
    the session, after its summary, with a line before it for each time make_room dropped the build cache and one for each live file with the tools its
    tests asked for (labimages.summary). Called from tests/conftest.py pytest_sessionstart. Under pytest-xdist only the
    process that writes the terminal reports it, and a session with no terminal reporter gets no line."""
    if os.environ.get("KNIGHT_LAB_TESTS") != "1" or hasattr(config, "workerinput"):
        return
    if not config.pluginmanager.has_plugin("terminalreporter"):
        return
    writer = config.get_terminal_writer()
    writer.line(disk_line("start"))

    def end() -> None:
        for said in (*_ROOM, *labimages.summary()):
            writer.line(said)
        writer.line(disk_line("end"))

    config.add_cleanup(end)


def engagement(tag: str = "lab") -> str:
    """An engagement id no other test and no other process uses."""
    return f"{tag}-{os.getpid()}-{secrets.token_hex(4)}"


def signed(tmp_path: Path, engagement_id: str, source: Path | None = None, **changes: Any) -> tuple[Path, Path, dict[str, Any]]:
    """The lab scope (or `source`) under this engagement, with changes, signed by a new operator key: path, public key, verified scope."""
    doc = yaml.safe_load((source or ROOT / "examples" / "scope" / "lab.yaml").read_text())
    doc["scope"].update(changes, engagement=engagement_id)
    path = tmp_path / f"{engagement_id}.yaml"
    # Written from a copy with no object held twice (a caller's changes may share one, as the accounts' sign-in step):
    # safe_dump writes a shared object as an anchor and an alias, which scope.load refuses.
    path.write_text(yaml.safe_dump(json.loads(json.dumps(doc))))
    private, public = tmp_path / f"{engagement_id}.key", tmp_path / f"{engagement_id}.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public)


def docker(*args: str, daemon: daemons.Daemon | None = None, **options: Any) -> subprocess.CompletedProcess[str]:
    """One docker command on the lanes daemon Knight uses (daemons.lanes), with its --host and its environment.

    Text output is captured and the command has a time limit; a caller reads the return code itself.
    """
    daemon = daemon or daemons.lanes()
    options = {"capture_output": True, "text": True, "timeout": DOCKER_SECONDS, **options}
    return subprocess.run(daemon.argv(*args), env=daemon.env(), check=False, **options)


def ps(*args: str, daemon: daemons.Daemon | None = None) -> list[str]:
    """What one docker ps prints, word by word; a docker ps that fails fails the test, since it proves nothing about what runs."""
    out = docker("ps", *args, daemon=daemon)
    if out.returncode != 0:
        raise AssertionError(f"docker ps {' '.join(args)} failed: {out.stderr.strip()[-300:]}")
    return out.stdout.split()


# The name endings of the containers Knight starts beside a tool, each labelled with the engagement as the tool is: a
# name lookup, and the guard, the holder, the egress proxy and the broker of a lookup or a tool.
HELPER_ENDINGS = ("-resolve", "-guard", "-holder", "-egress", "-broker")


def tool_running(engagement_id: str) -> bool:
    """Whether a tool container of this engagement runs on the lanes daemon now: no container named in HELPER_ENDINGS.

    A hostname call starts the lookup's guard, holder and lookup before the tool's guard, holder and tool, so labelled
    containers can be the lookup and helpers alone; a halt test that waits for the tool waits for this.
    """
    return tool_among(ps("--filter", f"label=knight.engagement={engagement_id}", "--format", "{{.Names}}"))


def tool_among(names: list[str]) -> bool:
    """Whether any of these container names is a tool's: a name that ends in none of HELPER_ENDINGS."""
    return any(not name.endswith(HELPER_ENDINGS) for name in names)


def attached() -> list[str]:
    """Engagements whose Knight tool or guard containers are running on the lanes daemon right now."""
    return sorted(set(ps("--filter", "label=knight.engagement", "--format", '{{.Label "knight.engagement"}}')))


def profile_services(name: str) -> list[str]:
    """The services of the lab's `name` profile, in the compose file's order."""
    doc = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    return [service for service, row in doc["services"].items() if name in row.get("profiles", [])]


def remove_services(name: str) -> None:
    """Stop and remove the `name` profile's services, and only those, so the rest of the lab stays up for the live
    tests after this one, as tests/live/test_crash_points_live.py removes the crash profile's counter. A removal touches
    no network, so the IPv6 override is not named, as lab.down names none."""
    out = docker("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", name,
                 "rm", "--stop", "--force", *profile_services(name), timeout=lab.WAIT_SECONDS + 60)
    if out.returncode != 0:
        raise AssertionError(f"the {name} services were not removed: {out.stderr.strip()[-300:]}")


def ai_services() -> list[str]:
    """The services of the lab's ai profile, in the compose file's order."""
    return profile_services(lab.AI)


def remove_ai_services() -> None:
    """Stop and remove the ai profile's services, and only those (`remove_services`)."""
    remove_services(lab.AI)


@contextmanager
def ai_profile(**profiles: bool):
    """The lab up with the ai profile and `profiles` for the block, and the ai services removed after it.

    The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves ai out, as it
    leaves crash out. The removal is in a finally, so it runs when the block raises and when the lab does not come
    up. Every live test that starts the ai profile does it here, through an ai_lab fixture of its module
    (tests/test_livelab.py test_only_livelab_starts_the_ai_profile).
    """
    try:
        lab.up(ai=True, **profiles)
        yield
    finally:
        remove_ai_services()


@contextmanager
def agents_profile(**profiles: bool):
    """The lab up with the agents profile and `profiles` for the block, and the six agent platform responders removed
    after it.

    Main's pinned down line names lab.PROFILES and leaves agents out, as it leaves ai out, so a live module that
    starts the agents profile (tests/live/test_m5_agents_live.py, in its agents_run fixture, and test_nmap_look_live.py)
    does it here, and the removal is in a finally, so it runs when the block raises and when the lab does not come up
    (tests/test_livelab.py test_only_livelab_starts_the_agents_profile).
    """
    try:
        lab.up(agents=True, **profiles)
        yield
    finally:
        remove_services(lab.AGENTS)


@contextmanager
def staging_profile(**profiles: bool):
    """The lab up with the staging profile and `profiles` for the block, and the edge, the cache and the origin removed
    after it, and tlsbad with them when `profiles` asks for https, which starts it.

    Main's pinned down line names lab.PROFILES and leaves staging out, as it leaves agents out, so the live test that
    starts the staging profile does it here, and the removal is in a finally, so it runs when the block raises and when
    the lab does not come up (tests/test_livelab.py test_only_livelab_starts_the_staging_profile).
    """
    try:
        lab.up(staging=True, **profiles)
        yield
    finally:
        try:
            remove_services(lab.STAGING)
        finally:
            if profiles.get("https"):
                remove_services(lab.HTTPS)


@contextmanager
def capture_profile(**profiles: bool):
    """The lab up with the capture profile and `profiles` for the block, and the login, its client and the weak TLS
    service removed after it, by the staging profile's rules above (tests/test_livelab.py
    test_only_livelab_starts_the_capture_profile). It starts no sensor: a live test's own capture call is that."""
    try:
        lab.up(capture=True, **profiles)
        yield
    finally:
        remove_services(lab.CAPTURE)


# The record whose note of 2026-12-22 lets one container, the capture's, join its host's network as root, and the question
# the maintainer answers to put that note in force.
CAPTURE_RECORD = ROOT / "docs" / "decisions" / "0007-rootless-containers.md"
CAPTURE_NOTE = "- Note, 2026-12-22"
# The one opening that puts the note in force; what the yes covers follows it.
CAPTURE_YES = re.compile(re.escape(CAPTURE_NOTE) + r", confirmed by the maintainer on \d{4}-\d{2}-\d{2}\. ")
CAPTURE_QUESTION = "waits for the maintainer's yes: may one container join its host's network as root"


def capture_waits() -> bool:
    """Whether the capture note of decision 0007 is not in force yet, so no test may start a capture and the pages say that
    none is to be run. Only the words of a yes open it (CAPTURE_YES, the whole first sentence): a note that says anything else,
    a no among it, and one that is missing or stands there twice, is not in force. So the commit that writes the
    maintainer's yes there turns the live test and the pages' test together."""
    notes = [line for line in CAPTURE_RECORD.read_text(encoding="utf-8").splitlines() if line.startswith(f"{CAPTURE_NOTE},")]
    return len(notes) != 1 or CAPTURE_YES.match(notes[0]) is None


@contextmanager
def identity_profile(**profiles: bool):
    """The lab up with the identity profile and `profiles` for the block, and the stand-in identity provider removed
    after it.

    Main's pinned down line names lab.PROFILES and leaves identity out, as it leaves staging out, so the live module that
    starts the identity profile (tests/live/test_m6_identity_exit.py) does it here, and the removal is in a finally, so
    it runs when the block raises and when the lab does not come up (tests/test_livelab.py
    test_only_livelab_starts_the_identity_profile).
    """
    try:
        lab.up(identity=True, **profiles)
        yield
    finally:
        remove_services(lab.IDENTITY)


@contextmanager
def identity_https():
    """The lab up with the identity profile over https for the block, the identity provider made new with a pair of an authority of this
    start, whose certificate the Knight home in force keeps (lab.authority). After the block the lab's own clean-up of a failed https start
    takes the provider, tlsbad, the pairs and that certificate away. What it could not remove is left to the lab's end: the volume holds
    keys of a throwaway authority for lab.test names alone, and another profile's service may still mount it.
    """
    try:
        lab.up(identity=True, https=True)
        yield
    finally:
        lab._drop_https((lab.IDENTITY,), ipv6=False)


@contextmanager
def module_home(tmp_path_factory: pytest.TempPathFactory, name: str) -> Iterator[None]:
    """A home of the block's own, made under pytest's temporary root and named from `name`, the anchor at a file that
    does not exist there, and the tripwire armed, for a fixture of a whole module.

    pytest sets such a fixture up before tests/conftest.py's private home, anchor seams and tripwire, and lab.up asks
    daemons.lanes, which reads the home's knight.toml, so a fixture that starts or removes lab services does it in this
    block (tests/test_livelab.py test_a_fixture_of_a_whole_module_that_starts_the_lab_sets_its_own_home_first), as
    tests/live/test_m6_exit.py's emulate_host does by hand. Everything is put back when the block ends.
    """
    # Imported here: conftest imports this module before any test, and these are the tests' own helpers.
    import realknight
    from knight import anchor

    base = tmp_path_factory.getbasetemp()
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp(f"{name}-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        yield


@contextmanager
def grpc_profile(**profiles: bool):
    """The lab up with the grpc profile and `profiles` for the block, and the gRPC server removed after it, by the staging
    profile's rules: main's pinned down line leaves grpc out, so the removal is in a finally here
    (tests/test_livelab.py test_only_livelab_starts_the_grpc_profile).
    """
    try:
        lab.up(grpc=True, **profiles)
        yield
    finally:
        remove_services(lab.GRPC)


# The staging scope's targets: Juice Shop as in the lab scope, and the staging profile's edge, the one target of its
# three services (lab/answers/staging.yaml names the cache and the origin as never targets).
STAGING_TARGETS = ["juice-shop.lab.test", "edge.lab.test"]


def staging_signed(tmp_path: Path, engagement_id: str, **changes: Any) -> tuple[Path, Path, dict[str, Any]]:
    """The lab scope with the staging targets and the edge alone marked staging, under this engagement, with changes,
    signed by a new operator key (`signed`): path, public key, verified scope. examples/scope/lab.yaml marks nothing
    staging; this is the one place a test builds the staging mark."""
    staging = {"targets": list(STAGING_TARGETS), "environments": [{"target": STAGING_TARGETS[1], "environment": "staging"}]}
    return signed(tmp_path, engagement_id, **{**staging, **changes})


def mcp_services() -> list[str]:
    """The services of the lab's mcp profile, in the compose file's order."""
    doc = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    return [name for name, row in doc["services"].items() if lab.MCP in row.get("profiles", [])]


def remove_mcp_services() -> None:
    """Stop and remove the mcp profile's services, and only those, as remove_ai_services removes the ai profile's. A
    removal touches no network, so the IPv6 override is not named."""
    out = docker("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.MCP,
                 "rm", "--stop", "--force", *mcp_services(), timeout=lab.WAIT_SECONDS + 60)
    if out.returncode != 0:
        raise AssertionError(f"the mcp services were not removed: {out.stderr.strip()[-300:]}")


@contextmanager
def mcp_profile(**profiles: bool):
    """The lab up with the mcp profile and `profiles` for the block, and the mcp services removed after it.

    The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves mcp out, as it
    leaves ai out. The removal is in a finally, so it runs when the block raises and when the lab does not come up.
    Every live test that starts the mcp profile does it here, through an mcp_lab fixture of its module
    (tests/test_livelab.py test_only_livelab_starts_the_mcp_profile).
    """
    try:
        lab.up(mcp=True, **profiles)
        yield
    finally:
        remove_mcp_services()


def wait_stopped(engagement_id: str, started: float, seconds: float) -> float:
    """Seconds from `started` (a time.monotonic reading) until no container of this engagement runs on the lanes daemon.

    The wait fails once `seconds` have passed with a container still listed, and when a docker ps fails, so a
    halt that stopped nothing never passes.
    """
    daemon = daemons.lanes()
    while True:
        left = ps("-q", "--filter", f"label=knight.engagement={engagement_id}", daemon=daemon)
        elapsed = time.monotonic() - started
        if not left:
            return elapsed
        if elapsed >= seconds:
            raise AssertionError(f"containers {left} still running {elapsed:.1f} seconds after the halt")
        time.sleep(0.1)


# What installed_tools read from the one real install of this process: file name to bytes, or why it failed.
_INSTALLED: dict[str, bytes] = {}
_INSTALL_FAILED: list[str] = []
# Not empty once that install is done: one that was asked for no tool leaves a tools chain and no manifest.
_INSTALL_DONE: list[bool] = []
# What make_room said during that install, printed at the session's end (report_disk), since the install's own output is
# captured.
_ROOM: list[str] = []


def make_room(tool: str) -> str | None:
    """Drop Docker's build cache once `tool` is installed, on a GitHub-hosted runner whose disk has under PRUNE_BELOW
    free, and say what it freed; None when nothing was done.

    The debut tools' images and the cache their builds leave fill a hosted runner's disk before the last tool builds.
    `docker builder prune --force` removes cache no image uses, such as a Go build stage, and never an image, a container
    or a volume; a later build of the same folder makes again what it finds gone. A developer's machine and a self-hosted
    runner keep their cache. A prune that fails is said and stops nothing: the install it follows has its own result."""
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        return None
    free = shutil.disk_usage("/").free
    if free >= PRUNE_BELOW:
        return None
    try:
        out = docker("builder", "prune", "--force", timeout=PRUNE_SECONDS)
    except (OSError, subprocess.TimeoutExpired, daemons.DaemonError) as exc:
        said = f"did not finish ({type(exc).__name__})"
    else:
        last = " ".join((out.stdout.strip().splitlines() or ["printed nothing"])[-1].split())
        said = last if out.returncode == 0 else f"exited {out.returncode} with {out.stderr.strip()[-200:]!r}"
    now = shutil.disk_usage("/").free
    return f"after {tool}: {free / (1 << 30):.1f} GiB free, docker builder prune: {said}, now {now / (1 << 30):.1f} GiB free"


def lab_test(node: Any) -> bool:
    """Whether this test is a live lab test: the lab is on, and a skipif marker of its own or its module's opts in with
    KNIGHT_LAB_TESTS=1, as tests/conftest.py `live_test` reads it. A unit test in a file that also holds live tests is
    not one."""
    return ENABLED and any("KNIGHT_LAB_TESTS=1" in str(m.kwargs.get("reason", "")) for m in node.iter_markers("skipif"))


def installed_tools(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    """The manifest, machine lock and tools chain one real `knight tools install --accept-lock` wrote on the lanes
    daemon, run the first time a live test asks in this process and read back from memory after that.

    The install consents as tests/live/test_tools_install_live.py does, in a home of its own: a push event with an
    empty payload, the stand-in anchor of tests/anchorfix.py pinning that home with admin mode off, the stand-in CI
    runner marker beside it holding the lock hash the screen shows, and no run credential made here. All of it is
    undone when the install returns. It builds the tools the session's live files name in [images] of
    scripts/lab-minutes.toml: for each other tool `supply._install_one` is answered by labimages.left_out, and nothing
    else of the command changes. An install that fails, or leaves any tool so named out of the manifest, fails this
    test and every later one that asks, with what the command printed, so no live test runs on a half install. After
    each tool, make_room keeps a hosted runner's disk from filling with build cache.
    """
    if _INSTALL_FAILED:
        pytest.fail(_INSTALL_FAILED[0], pytrace=False)
    if _INSTALL_DONE:
        return _INSTALLED
    # Imported here: conftest imports this module before any test, and these are the tests' own helpers.
    import anchorfix
    from knight import cli, credential, paths, supply

    tmp = tmp_path_factory.mktemp("lab-tools")
    home = tmp / "home"
    home.mkdir(mode=0o700)
    event = tmp / "event.json"
    event.write_text("{}", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("KNIGHT_HOME", str(home))
        mp.setenv("GITHUB_EVENT_NAME", "push")
        mp.setenv("GITHUB_EVENT_PATH", str(event))
        anchorfix.install(tmp, mp, anchorfix.text(paths.home(), admin="false"))
        shown = supply.screen()
        # A tool the screen says the install refuses is left out by design, in words (supply.refusal).
        wanted, wrong = labimages.wanted(labimages.LIVE.values(), {row["tool"] for row in shown.tools} - set(shown.refused))
        if wrong:
            _INSTALL_FAILED.append("; ".join(wrong))
            pytest.fail(_INSTALL_FAILED[0], pytrace=False)
        anchorfix.ci_runner(tmp, shown.lock_sha256)
        mp.setattr(credential, "_ISSUED", [])
        mp.setattr(cli, "_at_a_terminal", lambda: False)
        real = supply._install_one

        def install_one(listed: dict[str, str], *rest: Any) -> dict[str, Any]:
            if listed["tool"] not in wanted | set(shown.refused):
                return labimages.left_out(listed)
            row = real(listed, *rest)
            said = make_room(listed["tool"])
            if said is not None:
                _ROOM.append(said)
            return row

        mp.setattr(supply, "_install_one", install_one)
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["tools", "install", "--accept-lock", shown.lock_sha256])
        missing = wanted - set(supply.manifest()) if code == 0 else wanted
        folder = supply.machine_lock_path().parent
        if not missing:
            # With no tool asked for, the install writes neither the manifest nor the machine lock; with one, all three.
            _INSTALLED.update({name: (folder / name).read_bytes() for name in (supply.MANIFEST, supply.MACHINE_LOCK, supply.TOOLS_CHAIN)
                               if wanted or (folder / name).exists()})
            _INSTALL_DONE.append(True)
    if missing:
        _INSTALL_FAILED.append(f"knight tools install for the live tests exited {code} and left {sorted(missing)} out "
                               f"of the manifest:\n{out.getvalue()}{err.getvalue()}")
        pytest.fail(_INSTALL_FAILED[0], pytrace=False)
    labimages.watch({tool: folder for folder, tool in supply.locked_folders().items()}, tmp / "asked")
    return _INSTALLED


@pytest.fixture(autouse=True)
def lab_tools(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Give each live lab test's homes the debut tools `installed_tools` installed (`seed`); a module that holds live
    lab tests imports this fixture, and any other test is left alone."""
    if lab_test(request.node):
        seed(monkeypatch, installed_tools(request.getfixturevalue("tmp_path_factory")))


def seed(monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes]) -> None:
    """Write `files` into each tools folder Knight names for the rest of this test, the first time it names it.

    Every tools file Knight reads or writes sits beside the machine lock (supply.machine_lock_path), so that function
    is wrapped: the first time it names a tools folder holding no manifest and no tools chain, each file is written
    there, owner-only, as the install wrote it. A home a fixture or the test body sets later is reached the same way,
    and so is a forked child. The manifest is written with the rows of the test's own file alone (labimages.own_manifest).
    A folder is written once, so a test that removes a file afterwards keeps it removed.
    """
    from knight import paths, supply

    real = supply.machine_lock_path
    seeded: set[Path] = set()

    def machine_lock_path() -> Path:
        path = real()
        folder = path.parent
        if folder not in seeded:
            seeded.add(folder)
            if not (folder / supply.MANIFEST).exists() and not (folder / supply.TOOLS_CHAIN).exists():
                paths.private_dir(folder)
                for name, data in files.items():
                    paths.replace_private(folder / name, labimages.own_manifest(data) if name == supply.MANIFEST else data)
        return path

    monkeypatch.setattr(supply, "machine_lock_path", machine_lock_path)
