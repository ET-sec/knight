"""knight-net's template and build phase are knight-re's, with a rootless Docker daemon and no second runtime.

These read the files in sandbox/vm/ and start nothing: the template, the provisioning and the wrapper run only on the Mac
(docs/runtime.md). Decision 0020, as amended, says what knight-net is.
"""

import ast
import datetime as dt
import difflib
import hashlib
import importlib.util
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / "sandbox/vm"

# The one socket forward knight-net's template names in place of knight-re's: Lima's own rootless line, to the same
# host path, so the Mac finds the daemon where it finds knight-re's.
NET_SOCKET = '  - guestSocket: "/run/user/{{.UID}}/docker.sock"'
RE_SOCKET = "  - guestSocket: /var/run/docker.sock"
# The exact apt versions the two provisioning scripts pin every Docker package to: the one record
# docs/maintenance.md names. From Docker's apt index for noble arm64, the distribution and architecture both scripts
# set up, each at least the repository's release cooldown old. containerd.io 2.x ships no
# containerd.socket (handled above); pinning keeps its next line from reaching a build unannounced. The
# plugins and rootless-extras are pinned too: docker-ce and docker-ce-cli Recommend them, so a plain apt-get install
# pulls them in, and an unpinned Recommends moves the same way.
DOCKER_PINS = {
    "docker-ce": "5:29.9.3-1~ubuntu.24.04~noble",
    "docker-ce-cli": "5:29.9.3-1~ubuntu.24.04~noble",
    "containerd.io": "2.4.2-4~ubuntu.24.04~noble",
    "docker-ce-rootless-extras": "5:29.9.3-1~ubuntu.24.04~noble",
    "docker-buildx-plugin": "0.39.0-1~ubuntu.24.04~noble",
    "docker-compose-plugin": "5.7.1-1~ubuntu.24.04~noble",
}
# The one gVisor release sandbox/vm/provision.sh installs, by the SHA-256 of its arm64 archive, as the release's own list of assets and
# its SHA256SUMS file give it: the record docs/maintenance.md names. `published` is the day it came out, which can be days
# after the date in its name, and `taken` the day it was written here.
GVISOR = {"release": "release-20261214.0", "published": "2026-12-16", "taken": "2026-12-26",
          "sha256": "2d29d9f370685c7c16409392a293432075e65e76cbf8ac1f2179c6ce12b6118b"}
# Which Docker packages each script's install line carries, in line order; its other packages are not Docker's and
# stay unpinned. Both lines name the full Recommends set, so apt installs no Docker package unpinned.
DOCKER_ORDER = ("docker-ce", "docker-ce-cli", "containerd.io", "docker-ce-rootless-extras",
                "docker-buildx-plugin", "docker-compose-plugin")
SCRIPT_DOCKER_PACKAGES = {
    "provision.sh": DOCKER_ORDER,
    "provision-net.sh": DOCKER_ORDER,
}
PACKAGES = " ".join([*(f"{name}={DOCKER_PINS[name]}" for name in DOCKER_ORDER), "uidmap", "dbus-user-session"])
UNITS = "docker.service docker.socket containerd.service containerd.socket"
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
# The fixed root probes sandbox/vm/knight-net.sh probe may run, one file each in sandbox/vm/probes/.
PROBES = {"no-host-folder", "no-route", "no-dns", "no-listener", "no-udp", "no-turn"}
# What turns knight-re's wrapper into knight-net's before the line diff: the name (and with it the template), the
# build phase's script, the calls a run boot has served, and the export command the load names.
RENAME = (("knight-re", "knight-net"), ("provision.sh", "provision-net.sh"), ("artifact calls", "calls"),
          ("knight re images", "knight net images"))
# The one placeholder auth the docker CLI gets for a daemon VM root controls, as src/knight/confine.py writes it.
PLACEHOLDER = '{"auths": {"knight.invalid": {}}}'


def header(lines: list[str]) -> int:
    """How many comment lines open a template."""
    return next(i for i, line in enumerate(lines) if not line.startswith("#"))


def code_lines(text: str) -> list[str]:
    """Shell text's lines with whole-line comments and blank lines left out."""
    return [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def code(path: Path) -> list[str]:
    """A shell script's lines with whole-line comments and blank lines left out."""
    return code_lines(path.read_text())


def function(path: Path, name: str) -> list[str]:
    """One shell function's code lines, from its opening line to the brace or parenthesis that closes it at column 0."""
    lines = code(path)
    start = next(i for i, line in enumerate(lines) if re.fullmatch(rf"{name}\(\) [{{(]", line))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] in ("}", ")"))
    return lines[start:end + 1]


def commands(lines: list[str]) -> list[str]:
    """Lines joined where a backslash continues one command onto the next."""
    out, cur = [], ""
    for line in lines:
        if line.endswith("\\"):
            cur += line[:-1] + " "
        else:
            out.append(cur + line)
            cur = ""
    return out


def case_arm(path: Path, word: str) -> list[str]:
    """The code lines of one arm of the wrapper's command case, from its pattern to its ;;."""
    lines = code(path)
    start = next(i for i, line in enumerate(lines) if line.startswith(f"  {word})"))
    end = next(i for i in range(start, len(lines)) if lines[i].rstrip().endswith(";;"))
    return lines[start:end + 1]


def sandboxed(cmd: str) -> tuple[list[str], dict[str, str]]:
    """The scrubbed environment and the sandbox-exec parameters of one command that starts limactl under a profile."""
    env = shlex.split(cmd[cmd.index("env -i ") + len("env -i "):cmd.index(" sandbox-exec ")])
    return env, dict(re.findall(r'-D "([A-Z_]+)=([^"]*)"', cmd))


def syntax_ok(path: Path) -> bool:
    return subprocess.run(["/bin/sh", "-n", str(path)], capture_output=True, check=False).returncode == 0


def is_docker_repo_package(name: str) -> bool:
    """A package served from Docker's own apt repository, so a pin must hold it: a docker* name or containerd.io."""
    return name == "containerd.io" or name.startswith("docker")


def apt_install_packages(path: Path) -> list[str]:
    """Every package token named on every apt-get install line of a provisioning script (continuations joined, option
    flags dropped), so a second install line cannot carry an unpinned package past the record."""
    packages: list[str] = []
    for command in commands(code(path)):
        words = shlex.split(command)
        if words[:2] == ["apt-get", "install"]:
            packages += [word for word in words[2:] if not word.startswith("-")]
    return packages


@pytest.mark.parametrize("script", sorted(SCRIPT_DOCKER_PACKAGES))
def test_the_provisioning_scripts_pin_every_docker_package_to_the_record(script):
    # Every package these scripts name from Docker's repository is pinned to one record, DOCKER_PINS, so an apt line can
    # never again pull a package's next major line into a build unannounced (containerd.io 2.x). A Docker
    # package the record does not hold, or one on any install line with no pin or a different version, fails here.
    seen = []
    for token in apt_install_packages(VM / script):
        name = token.split("=", 1)[0]
        if is_docker_repo_package(name):
            assert name in DOCKER_PINS, f"{name} is a Docker package the record does not hold ({script})"
            assert token == f"{name}={DOCKER_PINS[name]}", token
            seen.append(name)
    assert seen == list(SCRIPT_DOCKER_PACKAGES[script]), seen


def test_knight_re_takes_gvisor_by_one_named_release_and_its_fingerprint():
    """Failed before, as the build named no version of runsc, so a machine took the release of that very day."""
    lines = code(VM / "provision.sh")
    archive = "/root/gvisor.tar.bz2"
    steps = [f"curl -fsSL -o {archive} https://github.com/gvisor/gvisor/releases/download/{GVISOR['release']}/gvisor-aarch64.tar.bz2",
             f'echo "{GVISOR["sha256"]}  {archive}" | sha256sum -c -',
             f"tar -xjf {archive} --no-same-owner --no-same-permissions -C /usr/bin runsc gvisor-bin", f"rm -f {archive}"]
    at = [lines.index(step) for step in steps]
    # One after the other, with nothing between the check and the unpacking, and before the daemon that starts runsc is restarted.
    assert at == list(range(at[0], at[0] + 4)) and at[-1] < lines.index("systemctl restart docker")
    assert lines[at[0] - 1] == "apt-get install -y -q bzip2"
    # A failed step ends the build, and nothing else brings a gVisor in: no package, no repository of its makers and no key of theirs.
    assert lines[0] == "set -eu"
    assert "runsc" not in {token.split("=", 1)[0] for token in apt_install_packages(VM / "provision.sh")}
    assert [line for line in lines if "gvisor" in line.lower() or "runsc" in line] == [
        *steps, '    "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}', "runsc --version"]
    # Old enough when it was taken, by the day it was published and not by the date in its name.
    taken, published = (dt.date.fromisoformat(GVISOR[key]) for key in ("taken", "published"))
    cooldown = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())["updates"][0]["cooldown"]["default-days"]
    assert cooldown == 7 and (taken - published).days >= cooldown and re.fullmatch(r"release-\d{8}\.\d+", GVISOR["release"])
    page = " ".join((ROOT / "docs" / "maintenance.md").read_text().split())
    assert "`GVISOR` in `tests/test_vm_wrappers.py`" in page and "`runsc`, `uidmap`" not in page


def test_the_build_leaves_the_sum_of_the_script_that_made_the_machine_where_the_guest_cannot_reach_it():
    """Failed before, as a machine made by an older script kept its nameless gVisor and nothing said so."""
    for wrapper, script in (("knight-re.sh", "provision.sh"), ("knight-net.sh", "provision-net.sh")):
        path = VM / wrapper
        assert syntax_ok(path)
        lines = code(path)
        assert 'built_by() { s=$(stamp); printf \'%s/built-by.%s\' "$STATE" "${s##*.}"; }' in lines
        assert f"script_sum() {{ shasum -a 256 \"$HERE/{script}\" | cut -d' ' -f1; }}" in lines
        build = case_arm(path, "build")
        at = build.index("    boot build")
        # The old mark goes before the script runs, and the new one comes once it has run to its end, unchanged.
        assert build[at + 1:at + 7] == [
            "    sum=$(script_sum)",
            '    rm -f "$(built_by)"',
            next(line for line in build if line.startswith('    limactl shell "$NAME" -- sudo sh -s <')),
            f'    [ "$(script_sum)" = "$sum" ] || die "sandbox/vm/{script} changed while it ran, so nothing says which script made this instance; build again"',
            '    mkdir -p "$STATE"',
            """    (umask 077; set -C; printf '%s\\n' "$sum" >"$(built_by)")""",
        ]


def test_the_wrapper_and_doctor_name_one_mark_and_one_sum(tmp_path, monkeypatch):
    """The two shell functions as they stand, run on a folder of the test's own, against what confine reads."""
    from knight import confine, paths

    lima = tmp_path.resolve() / "vms"
    lima.mkdir()
    lines = [line for line in code(VM / "knight-re.sh") if line.startswith(("stamp() {", "built_by() {", "script_sum() {"))]
    assert len(lines) == 3
    text = "\n".join(["set -eu", f"STATE={shlex.quote(str(paths.vm_state()))}", f"LIMA_HOME={shlex.quote(str(lima))}", "NAME=knight-re",
                      f"HERE={shlex.quote(str(VM))}", *lines, "built_by; echo", "script_sum"])
    mark, held = subprocess.run(["/bin/sh", "-c", text], capture_output=True, text=True, timeout=30, check=True).stdout.splitlines()
    monkeypatch.setenv("LIMA_HOME", str(lima))
    assert Path(mark) == confine.built_by_path() and held == hashlib.sha256((VM / "provision.sh").read_bytes()).hexdigest()


def test_the_page_says_so_while_github_proves_the_wall_on_another_gvisor_than_the_machine_runs():
    """Nothing held the two releases together. The row goes when they are one, and has to come while they are not."""
    named = set(re.findall(r"^ +RELEASE: (release-[0-9.]+)$", (ROOT / ".github" / "workflows" / "ci.yml").read_text(), re.MULTILINE))
    assert len(named) == 1, named
    row = "| GitHub proves the gVisor wall on another release than knight-re runs |"
    page = (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    assert page.count(row) == (named != {GVISOR["release"]})
    if row in page:
        [line] = [line for line in page.splitlines() if line.startswith(row)]
        assert all(f"`{release}`" in line for release in (*named, GVISOR["release"])), line


def test_the_knight_net_template_differs_from_knight_re_only_in_its_name_and_its_socket():
    re_lines = (VM / "knight-re.yaml").read_text().splitlines()
    net_lines = (VM / "knight-net.yaml").read_text().splitlines()
    re_head, net_head = header(re_lines), header(net_lines)
    # The header comment names the VM; every other line is knight-re's in the same place, but the guest socket.
    assert any("knight-net" in line for line in net_lines[:net_head])
    assert net_lines[0].startswith("# knight-net:")
    re_body, net_body = re_lines[re_head:], net_lines[net_head:]
    assert len(net_body) == len(re_body)
    moved = [(a, b) for a, b in zip(re_body, net_body, strict=True) if a != b]
    assert moved == [(RE_SOCKET, NET_SOCKET)]
    # Read as Lima reads it: the same host socket, the same 5 GiB, image digest, ignore rules, no resolver, no
    # display, no mount, and the Docker socket the only forward that is not an ignore rule.
    re_conf, net_conf = yaml.safe_load("\n".join(re_lines)), yaml.safe_load("\n".join(net_lines))
    forwards = [f for f in net_conf["portForwards"] if not f.get("ignore")]
    assert forwards == [{"guestSocket": "/run/user/{{.UID}}/docker.sock", "hostSocket": "{{.Dir}}/sock/docker.sock"}]
    assert {k: v for k, v in net_conf.items() if k != "portForwards"} == \
        {k: v for k, v in re_conf.items() if k != "portForwards"}
    assert net_conf["memory"] == "5GiB" and net_conf["mounts"] == [] and net_conf["hostResolver"] == {"enabled": False}
    assert net_conf["video"] == {"display": "none"}


# The rootful units provision-net.sh turns off, from the package install to the cpu delegation: run under /bin/sh -eu
# with a fake systemctl, so what the block does is held, not only its text. containerd.io 2.4.2
# ships no containerd.socket, and `systemctl disable --now` on a missing unit exits non-zero and ended the build.
# The units that exist are found first and disable must succeed for each, sockets before services; after the mask all four
# read masked and none active. Then, as corrected (the same file's last section): a stopped socket unit leaves its file, so
# the block checks that nothing listens, by ss and pgrep, which must be there; then it removes the leftover files, and at
# the end of the script the two paths are still absent. The fake ss has the leftover files present by default, as real
# systemd leaves them. The fake ss answers only the flags the block must use. By default it prints a real guest's listing at
# that point of the script, tests/fixtures/vm/ss-Hlx-knight-net-60ab85e4.txt (from the Mac's exploration build of 60ab85e4,
# mac-proof-2026-11-14/explore/x11-real-ss-Hlx.txt): an unnamed datagram socket whose address is *, unconnected rows, a
# u_seq row, two abstract names, the user's sockets under /run/user/501/, and /run/systemd/private, the anchor the block
# requires. `SSEMPTY` makes it answer 0 with nothing, as real ss does when it cannot read the sockets; `SSFAIL` makes it
# exit 1; `SSLIST` names another listing to replay. The fake pgrep's `PGREPFAIL` is the exit it gives instead of an answer
# on a daemon. pgrep finds systemd as root before its answers on the daemons are trusted, since in a process view that shows
# nothing it exits 1, the same answer as no daemon. The fake pgrep answers systemd as root by default, printing pid 1, and
# `PGREPSYSTEMD` is the exit it gives instead (1 turns systemd off). After the mask every system unit file named docker* or
# containerd* reads masked: the fake systemctl lists the four for those two patterns, `EXTRA` adds rows of its own, and
# `LISTFAIL` makes that listing exit 1. The root process checks repeat at the end of the script. The listing
# is trusted only when it lists each of the four as masked, since an empty answer would otherwise read as all
# masked; `LISTEMPTY` makes the pattern listing exit 0 with no rows, and `LISTDROP` leaves the units it names out of it.
SS_REAL = ROOT / "tests" / "fixtures" / "vm" / "ss-Hlx-knight-net-60ab85e4.txt"
FAKE_SS = r"""#!/bin/sh
echo "ss $*" >> "$LOG"
[ "$*" = "-Hlx" ] || { echo "fake ss: unexpected arguments $*" >&2; exit 2; }
[ -z "$SSFAIL" ] || exit 1
[ -z "$SSEMPTY" ] || exit 0
grep -v '^#' "$SSLIST"
printf '%s\n' "$LISTEN" | while IFS= read -r addr; do [ -z "$addr" ] || printf 'u_str LISTEN 0 4096 %s 4242 * 0\n' "$addr"; done
"""
FAKE_PGREP = r"""#!/bin/sh
echo "pgrep $*" >> "$LOG"
if [ "$*" = "-u root -x systemd" ]; then [ "$PGREPSYSTEMD" != 0 ] || echo 1; exit "$PGREPSYSTEMD"; fi
[ -z "$PGREPFAIL" ] || exit "$PGREPFAIL"
case " $ROOTPROCS " in *" $4 "*) [ "$1 $2 $3" = "-u root -x" ] && exit 0;; esac
exit 1
"""
FAKE_SYSTEMCTL = r"""#!/bin/sh
echo "$*" >> "$LOG"
has() { case " $1 " in *" $2 "*) return 0;; esac; return 1; }
case "$1" in
  list-unit-files) for u in "$@"; do case "$u" in list-unit-files|-*) ;;
    *\**) [ -z "$LISTFAIL" ] || exit 1
      [ -z "$LISTEMPTY" ] || exit 0
      for r in docker.socket docker.service containerd.socket containerd.service; do case "$r" in $u)
        if has "$LISTDROP" "$r"; then :; elif has "$UNMASKED" "$r"; then echo "$r disabled enabled"; else echo "$r masked enabled"; fi;; esac; done
      printf '%s\n' "$EXTRA" | while IFS= read -r row; do case "$row" in $u) echo "$row";; esac; done;;
    *) has "$MISSING" "$u" || echo "$u enabled enabled";; esac; done; exit 0;;
  disable) for u in "$@"; do case "$u" in disable|-*) ;; *)
    has "$MISSING" "$u" && { echo "Failed to disable unit: Unit file $u does not exist." >&2; exit 1; }
    has "$NODISABLE" "$u" && { echo "Failed to stop $u." >&2; exit 1; };; esac; done; exit 0;;
  mask) exit 0;;
  is-active) has "$ACTIVE" "$3" && exit 0; exit 3;;
  is-enabled) if has "$UNMASKED" "$2"; then echo disabled; exit 1; fi; echo masked; exit 1;;
esac
exit 0
"""
ROOTFUL = ("docker.service", "docker.socket", "containerd.service", "containerd.socket")
SOCKETS = ("/run/docker.sock", "/run/containerd/containerd.sock")


def moved_path(tmp_path: Path, sock: str) -> Path:
    """Where the helpers put a rootful socket path under tmp_path."""
    return tmp_path / "root" / sock.lstrip("/")


def shell_lines(start: str, end: str | None, tmp_path: Path, leftovers: bool, without: tuple[str, ...], prelude: tuple[str, ...] = (),
                **states: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run provision-net.sh's lines from the one after `start` up to `end` (or the end) under /bin/sh -eu, after the
    `prelude` lines, with only the fakes and the few real tools the block uses on PATH. The rootful socket paths are
    moved under tmp_path, with a leftover file at each when `leftovers`, as a stopped socket unit leaves its file.
    `without` leaves fakes out; `states` sets the fakes' knobs (missing, nodisable, active, unmasked, extra, listfail,
    listempty, listdrop, listen, rootprocs, ssfail, ssempty, pgrepfail, pgrepsystemd, and sslist, the listing the fake ss replays in place of
    the real guest's)."""
    lines = (VM / "provision-net.sh").read_text().splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith(start)) + 1
    last = next(i for i, line in enumerate(lines) if line.startswith(end)) if end else len(lines)
    block = "\n".join([*prelude, *lines[first:last]])
    for sock in SOCKETS:
        assert sock in block, f"the block no longer names {sock}"
        moved = moved_path(tmp_path, sock)
        block = block.replace(sock, str(moved))
        moved.parent.mkdir(parents=True, exist_ok=True)
        if leftovers:
            moved.write_text("")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("systemctl", FAKE_SYSTEMCTL), ("ss", FAKE_SS), ("pgrep", FAKE_PGREP)):
        if name not in without:
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
    # Only these real tools, so a missing fake is missing, not found again in /usr/bin.
    for tool in ("grep", "awk", "rm", "ls", "cat"):
        real = shutil.which(tool)
        assert real, f"{tool} is not on this host"
        (bin_dir / tool).symlink_to(real)
    log = tmp_path / "systemctl.log"
    log.write_text("")
    env = {"PATH": str(bin_dir), "LOG": str(log), "MISSING": "", "NODISABLE": "", "ACTIVE": "", "UNMASKED": "", "EXTRA": "", "LISTFAIL": "",
           "LISTEMPTY": "", "LISTDROP": "", "LISTEN": "", "ROOTPROCS": "", "SSFAIL": "", "SSEMPTY": "", "PGREPFAIL": "", "PGREPSYSTEMD": "0", "SSLIST": str(SS_REAL),
           **{key.upper(): value for key, value in states.items()}}
    run = subprocess.run(["/bin/sh", "-eu", "-c", block], capture_output=True, text=True, env=env, check=False)
    return run, log.read_text().splitlines()


def rootful_units_block(tmp_path: Path, leftovers: bool = True, without: tuple[str, ...] = (), **states: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """The block from the package install to the cpu delegation."""
    return shell_lines("apt-get install -y -q docker-ce", "mkdir -p /etc/systemd/system/user@.service.d", tmp_path, leftovers, without, **states)


def test_provision_net_turns_off_the_rootful_units_when_containerd_ships_no_socket_unit(tmp_path):
    run, calls = rootful_units_block(tmp_path, missing="containerd.socket")
    assert run.returncode == 0, run.stderr
    # Each name is looked up first; a unit with no file is never disabled, and all four are masked.
    for unit in ROOTFUL:
        assert f"list-unit-files --no-legend {unit}" in calls, (unit, calls)
    assert not any(c.startswith("disable") and "containerd.socket" in c.split() for c in calls), calls
    assert f"mask {UNITS}" in calls, calls
    for unit in ROOTFUL[:3]:
        assert f"disable --now {unit}" in calls, (unit, calls)


def test_provision_net_disables_each_socket_before_its_service(tmp_path):
    # A socket left active can start its service again between the two, so this order is required.
    _run, calls = rootful_units_block(tmp_path)
    disabled = [c.split()[-1] for c in calls if c.startswith("disable --now ")]
    assert disabled.index("docker.socket") < disabled.index("docker.service"), disabled
    assert disabled.index("containerd.socket") < disabled.index("containerd.service"), disabled


def test_provision_net_stops_the_build_when_an_existing_unit_will_not_disable(tmp_path):
    run, calls = rootful_units_block(tmp_path, nodisable="docker.service")
    assert run.returncode != 0 and "Failed to stop docker.service." in run.stderr, (run.stderr, calls)
    assert not any(c.startswith("mask") for c in calls), calls


@pytest.mark.parametrize("state", ["active", "unmasked"])
@pytest.mark.parametrize("unit", ROOTFUL)
def test_provision_net_stops_the_build_when_a_rootful_unit_is_not_masked_and_inactive(tmp_path, unit, state):
    run, calls = rootful_units_block(tmp_path, **{state: unit})
    assert run.returncode != 0, calls
    assert f"{unit} is not masked and inactive after the mask" in run.stderr, run.stderr
    # The check runs after the mask, so it reads the state the mask left.
    assert calls.index(f"mask {UNITS}") < max(i for i, c in enumerate(calls) if c.startswith("is-"))


@pytest.mark.parametrize("sock", SOCKETS)
def test_provision_net_stops_the_build_when_something_listens_on_a_rootful_socket(tmp_path, sock):
    run, _calls = rootful_units_block(tmp_path, listen=str(moved_path(tmp_path, sock)))
    assert run.returncode != 0 and "something listens on the rootful socket" in run.stderr, run.stderr


@pytest.mark.parametrize("address", ["@/containerd-shim/0123abcd.sock", "/run/elsewhere/docker-proxy.sock", "@docker"])
def test_provision_net_stops_the_build_when_a_socket_named_for_docker_or_containerd_listens(tmp_path, address):
    run, _calls = rootful_units_block(tmp_path, listen=address)
    assert run.returncode != 0 and "named for docker or containerd listens" in run.stderr, run.stderr


def test_provision_net_matches_a_rootful_path_as_the_whole_address(tmp_path):
    # A listener whose address only contains the path's text is not the path; it fails on its docker name instead.
    sock = moved_path(tmp_path, "/run/docker.sock")
    run, _calls = rootful_units_block(tmp_path, listen=f"{sock}.old")
    assert run.returncode != 0 and "something listens on the rootful socket" not in run.stderr, run.stderr
    assert "named for docker or containerd listens" in run.stderr, run.stderr


@pytest.mark.parametrize("daemon", ["dockerd", "containerd"])
def test_provision_net_stops_the_build_when_a_rootful_daemon_runs_as_root(tmp_path, daemon):
    run, calls = rootful_units_block(tmp_path, rootprocs=daemon)
    assert run.returncode != 0 and f"{daemon} runs as root" in run.stderr, run.stderr
    assert f"pgrep -u root -x {daemon}" in calls, calls


@pytest.mark.parametrize("tool", ["ss", "pgrep"])
def test_provision_net_stops_the_build_when_ss_or_pgrep_is_missing(tmp_path, tool):
    run, _calls = rootful_units_block(tmp_path, without=(tool,))
    assert run.returncode != 0 and f"{tool} is missing" in run.stderr, run.stderr


def test_provision_net_stops_the_build_when_ss_fails(tmp_path):
    # ss runs alone, so its failure ends the block at ss: no check of the block's own speaks, pgrep is never asked, and
    # the leftover files are still there.
    run, calls = rootful_units_block(tmp_path, ssfail="1")
    assert run.returncode != 0 and "provision-net:" not in run.stderr, run.stderr
    assert "ss -Hlx" in calls and not any(c.startswith("pgrep") for c in calls), calls
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


def test_provision_net_stops_the_build_when_ss_lists_nothing(tmp_path):
    # Real ss exits 0 with an empty or short list when it cannot read the sockets; that is never read as no listener.
    run, _calls = rootful_units_block(tmp_path, ssempty="1")
    assert run.returncode != 0 and "lists no /run/systemd/private" in run.stderr, run.stderr
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


@pytest.mark.parametrize("code", ["2", "3"])
def test_provision_net_stops_the_build_when_pgrep_fails(tmp_path, code):
    # pgrep exits 0 on a match and 1 on none; any other exit is its own failure, never read as no root daemon.
    run, _calls = rootful_units_block(tmp_path, pgrepfail=code)
    assert run.returncode != 0 and f"pgrep failed (exit {code})" in run.stderr, run.stderr


@pytest.mark.parametrize("address", ["@zzq docker sp", "/run/x y docker.zzq", "/run/a b/containerd.sock"])
def test_provision_net_reads_a_socket_name_with_spaces_whole(tmp_path, address):
    # ss prints a name as it is, so a space must not hide docker or containerd behind the fifth field.
    run, _calls = rootful_units_block(tmp_path, listen=address)
    assert run.returncode != 0 and "named for docker or containerd listens" in run.stderr, run.stderr


def test_provision_net_passes_with_the_leftover_files_and_removes_them(tmp_path):
    # Real systemd leaves the socket files after the units stop; with the real guest's listing, which holds nothing of
    # docker's or containerd's, the build goes on.
    run, calls = rootful_units_block(tmp_path)
    assert run.returncode == 0, run.stderr
    for unit in ROOTFUL:
        assert f"is-enabled {unit}" in calls and f"is-active --quiet {unit}" in calls, (unit, calls)
    assert not any(moved_path(tmp_path, sock).exists() for sock in SOCKETS)
    # The build log shows the two paths and the Unix sockets, once, after the asserts.
    assert "/run/user/501/bus" in run.stdout and all(str(moved_path(tmp_path, sock)) in run.stdout + run.stderr for sock in SOCKETS)


def test_the_real_listing_holds_the_anchor_as_its_fifth_field_and_nothing_of_docker_or_containerd():
    # What the block's anchor and name checks rest on, read from the real guest's lines, not assumed.
    rows = [line.split() for line in SS_REAL.read_text().splitlines() if not line.startswith("#")]
    assert len(rows) == 31 and ["/run/systemd/private"] == [r[4] for r in rows if r[4] == "/run/systemd/private"], rows
    assert rows[0][4] == "*" and {r[0] for r in rows} == {"u_str", "u_dgr", "u_seq"}, rows
    assert not any("docker" in " ".join(r) or "containerd" in " ".join(r) for r in rows)


def test_provision_net_stops_the_build_when_the_real_listing_lacks_the_anchor(tmp_path):
    listing = tmp_path / "ss.txt"
    listing.write_text("".join(line + "\n" for line in SS_REAL.read_text().splitlines() if not line.endswith("/run/systemd/private 1916  * 0")))
    run, _calls = rootful_units_block(tmp_path, sslist=str(listing))
    assert run.returncode != 0 and "lists no /run/systemd/private" in run.stderr, run.stderr


def test_provision_net_matches_the_anchor_as_the_whole_fifth_field(tmp_path):
    # A row whose address only starts with the anchor's text, or holds it in another column, is not the anchor.
    listing = tmp_path / "ss.txt"
    rows = [line for line in SS_REAL.read_text().splitlines() if not line.startswith("#")]
    rows = [line.replace("/run/systemd/private 1916", "/run/systemd/private.old 1916") for line in rows]
    rows.append("u_str LISTEN 0 4096 /run/elsewhere 77 /run/systemd/private 0")
    listing.write_text("".join(row + "\n" for row in rows))
    run, _calls = rootful_units_block(tmp_path, sslist=str(listing))
    assert run.returncode != 0 and "lists no /run/systemd/private" in run.stderr, run.stderr


def end_of_script(tmp_path: Path, **states: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """The script's lines after the rootless daemon's docker info, run after the root process checks' own function,
    which the rootful-units block defines."""
    return shell_lines("as_user docker --host \"$sock\" info --format", None, tmp_path, False, (),
                       tuple(function(VM / "provision-net.sh", "root_daemons")), **states)


@pytest.mark.parametrize("sock", SOCKETS)
def test_provision_net_stops_the_build_when_a_rootful_path_is_back_at_the_end(tmp_path, sock):
    moved_path(tmp_path, sock).parent.mkdir(parents=True, exist_ok=True)
    moved_path(tmp_path, sock).write_text("")
    run, _calls = end_of_script(tmp_path)
    assert run.returncode != 0 and "came back before the end of the build" in run.stderr, run.stderr


def test_provision_net_ends_when_both_rootful_paths_stay_gone(tmp_path):
    run, calls = end_of_script(tmp_path)
    assert run.returncode == 0, run.stderr
    # The end asks for the same three processes the asserts asked for, systemd first.
    assert [c for c in calls if c.startswith("pgrep")] == ["pgrep -u root -x systemd", "pgrep -u root -x dockerd",
                                                          "pgrep -u root -x containerd"], calls


# What each of its four items holds.
SECOND_BUILD = "this guest already holds a rootless Docker daemon; build runs once per instance: sandbox/vm/knight-net.sh delete, then create"
GENERIC_NAME = "a Unix socket named for docker or containerd listens before the rootless daemon exists; the build stops"


@pytest.mark.parametrize("code", ["1", "2", "3"])
def test_provision_net_trusts_pgrep_on_root_daemons_only_once_it_finds_systemd_as_root(tmp_path, code):
    # In a process view that shows nothing pgrep exits 1, the answer it gives for no root dockerd, so an exit of 1 for
    # systemd stops the build as surely as a failure does, before any daemon is asked about or a leftover file removed.
    run, calls = rootful_units_block(tmp_path, pgrepsystemd=code)
    assert run.returncode != 0, run.stderr
    said = "pgrep finds no systemd running as root" if code == "1" else f"pgrep failed (exit {code}) looking for a root systemd"
    assert said in run.stderr and "the build stops" in run.stderr, run.stderr
    assert "pgrep -u root -x systemd" in calls and not any(c in calls for c in ("pgrep -u root -x dockerd", "pgrep -u root -x containerd")), calls
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


def test_provision_net_prints_pgrep_for_root_systemd_once_beside_the_ss_listing(tmp_path):
    run, calls = rootful_units_block(tmp_path)
    assert run.returncode == 0, run.stderr
    out = run.stdout.splitlines()
    # The fake prints pid 1 for systemd; the build log shows it once, after the listing ss printed for it.
    last_row = max(i for i, line in enumerate(out) if "@ISCSIADM_ABSTRACT_NAMESPACE" in line)
    assert out.count("1") == 1 and out.index("1") > last_row, out
    asked = [c for c in calls if c.startswith("pgrep")]
    assert asked == ["pgrep -u root -x systemd", "pgrep -u root -x dockerd", "pgrep -u root -x containerd",
                     "pgrep -u root -x systemd"], asked


def test_provision_net_reads_every_docker_and_containerd_unit_file_after_the_mask(tmp_path):
    # A unit the four names miss, from a later package, would start a rootful daemon at the run phase's boot; one that
    # reads masked is fine.
    run, calls = rootful_units_block(tmp_path, extra="docker-extra.service masked enabled\ncontainerd-extra.socket masked enabled")
    assert run.returncode == 0, run.stderr
    listing = "list-unit-files --no-legend docker* containerd*"
    assert listing in calls and calls.index(f"mask {UNITS}") < calls.index(listing), calls


@pytest.mark.parametrize("row", ["docker-extra.service enabled enabled", "containerd-extra.socket disabled enabled",
                                 "docker.path static -", "containerd.service masked-runtime enabled"])
def test_provision_net_stops_the_build_when_a_docker_or_containerd_unit_file_is_not_masked(tmp_path, row):
    run, _calls = rootful_units_block(tmp_path, extra=row)
    unit = row.split()[0]
    assert run.returncode != 0 and f"provision-net: the unit file {unit} is not masked after the mask; the build stops" in run.stderr, run.stderr
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


def test_provision_net_stops_the_build_when_the_unit_file_listing_fails(tmp_path):
    # The listing runs alone, so its own failure ends the script under set -e; a pipeline would read it as nothing.
    run, calls = rootful_units_block(tmp_path, listfail="1")
    assert run.returncode != 0 and "provision-net:" not in run.stderr, run.stderr
    assert "list-unit-files --no-legend docker* containerd*" in calls, calls
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


def untrusted_listing(unit: str) -> str:
    """What the build says when the pattern listing does not show `unit`, one of the four it just masked, as masked."""
    return f"provision-net: systemctl lists no masked {unit}, so its list of unit files is not trusted; the build stops"


def test_provision_net_stops_the_build_when_the_unit_file_listing_is_empty(tmp_path):
    # A systemctl reading another root or unit path, or a shim, can exit 0 and print nothing; that never reads as every
    # docker* and containerd* unit file masked. The build stops before ss is asked, with the leftover files in place.
    run, calls = rootful_units_block(tmp_path, listempty="1")
    assert run.returncode != 0 and run.stderr.splitlines() == [untrusted_listing("docker.service")], run.stderr
    assert "list-unit-files --no-legend docker* containerd*" in calls and "ss -Hlx" not in calls, calls
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


@pytest.mark.parametrize("unit", ROOTFUL)
def test_provision_net_stops_the_build_when_the_unit_file_listing_lacks_one_of_the_four(tmp_path, unit):
    # The listing is anchored on all four units the mask step just masked, so a short list stops the build by name, even
    # beside a row whose name only starts with the unit's.
    run, _calls = rootful_units_block(tmp_path, listdrop=unit, extra=f"{unit}s masked enabled")
    assert run.returncode != 0 and run.stderr.splitlines() == [untrusted_listing(unit)], run.stderr
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


# For run 3's log: the build judged a listing its log never showed, so a build
# that stopped on it left no trace of the rows it read. It prints them once, on stdout, each marked as the judged
# listing, right after the capture and before the verdict, so a stopped build's log shows them too. Failed before that
# change: the listing was read and never printed.
JUDGED = "provision-net: unit files judged: "
LISTED = ["docker.socket masked enabled", "docker.service masked enabled", "containerd.socket masked enabled",
          "containerd.service masked enabled"]


@pytest.mark.parametrize(("knobs", "rows", "stops"), [
    ({}, LISTED, False),
    ({"extra": "docker-extra.service enabled enabled"}, [*LISTED[:2], "docker-extra.service enabled enabled", *LISTED[2:]], True),
    ({"listdrop": "containerd.socket"}, [*LISTED[:2], LISTED[3]], True),
    ({"listempty": "1"}, [""], True),
], ids=["passes", "a-unit-not-masked", "one-of-the-four-missing", "empty"])
def test_provision_net_prints_the_unit_file_listing_it_judged_once_before_its_verdict(tmp_path, knobs, rows, stops):
    run, _calls = rootful_units_block(tmp_path, **knobs)
    assert (run.returncode != 0) == stops, run.stderr
    judged = [line.rstrip() for line in run.stdout.splitlines() if line.startswith(JUDGED.rstrip())]
    assert judged == [(JUDGED + row).rstrip() for row in rows], run.stdout
    # Printed right after the capture, before any line of the verdict reads it.
    lines = code(VM / "provision-net.sh")
    capture = lines.index("units=$(systemctl list-unit-files --no-legend 'docker*' 'containerd*')")
    assert lines[capture + 1] == f"printf '%s\\n' \"$units\" | awk '{{print \"{JUDGED}\" $0}}'", lines[capture + 1]


@pytest.mark.parametrize("daemon", ["dockerd", "containerd"])
def test_provision_net_stops_the_build_when_a_rootful_daemon_runs_as_root_at_the_end(tmp_path, daemon):
    # A rootful daemon started after the asserts and told to listen away from the two paths is still seen.
    run, calls = end_of_script(tmp_path, rootprocs=daemon)
    assert run.returncode != 0 and f"provision-net: {daemon} runs as root" in run.stderr, run.stderr
    assert f"pgrep -u root -x {daemon}" in calls, calls


@pytest.mark.parametrize(("knob", "said"), [("pgrepsystemd=1", "pgrep finds no systemd running as root"),
                                            ("pgrepsystemd=2", "pgrep failed (exit 2) looking for a root systemd"),
                                            ("pgrepfail=2", "pgrep failed (exit 2) looking for a root dockerd"),
                                            ("pgrepfail=3", "pgrep failed (exit 3) looking for a root dockerd")])
def test_provision_net_stops_the_build_at_the_end_when_pgrep_sees_nothing_or_fails(tmp_path, knob, said):
    key, value = knob.split("=")
    run, _calls = end_of_script(tmp_path, **{key: value})
    assert run.returncode != 0 and said in run.stderr, run.stderr


@pytest.mark.parametrize("listen", ["/run/user/501/docker.sock", "/run/user/1000/docker.sock", "/run/user/501/docker.sock\n@docker"])
def test_provision_net_names_a_second_build_when_the_rootless_daemon_already_listens(tmp_path, listen):
    # The rootless daemon's own socket holds the word docker, so a second build of one instance stops at the name check;
    # the build still stops, and says why and the way back. These listening rows are made up; the listing a built guest
    # really has, measured on the Mac in run 3, is replayed whole in the test after the next one (SS_RUN3).
    run, _calls = rootful_units_block(tmp_path, listen=listen)
    assert run.returncode != 0, run.stderr
    assert run.stderr.splitlines() == [f"provision-net: {SECOND_BUILD}"], run.stderr
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)


def test_provision_net_keeps_the_generic_name_message_for_any_other_docker_listener(tmp_path):
    seen = {}
    for i, address in enumerate(["/run/user/501/docker.sock", "/run/user/501/docker.sock.old", "/run/user/abc/docker.sock",
                                 "/run/user/501/x/docker.sock", "/run/user//docker.sock", "/home/u/run/user/501/docker.sock",
                                 "@/run/user/501/docker.sock", "/run/user/501/containerd.sock"]):
        (tmp_path / str(i)).mkdir()
        run, _calls = rootful_units_block(tmp_path / str(i), listen=address)
        assert run.returncode != 0, (address, run.stderr)
        seen[address] = run.stderr.splitlines()
    # Only the rootless daemon's own path, uid digits and all, names the second build.
    assert seen.pop("/run/user/501/docker.sock") == [f"provision-net: {SECOND_BUILD}"]
    assert all(lines == [f"provision-net: {GENERIC_NAME}"] for lines in seen.values()), seen


# The second-build message rests on a measured listing. A built guest's whole ss -Hlx with the rootless daemon up, read
# on a Mac and kept byte for byte under the fixture's header. Its SHA-256, taken
# from those 40 lines of the run's file, holds the fixture to them.
SS_RUN3 = ROOT / "tests" / "fixtures" / "vm" / "ss-Hlx-knight-net-472855e5-run3.txt"
SS_RUN3_SHA256 = "e33cd781e304ddeef0ac0ff92b70f8ecdf2543a9537500c8105c714681c40b98"


def test_provision_net_names_a_second_build_on_the_listing_run_3_measured(tmp_path):
    body = "".join(line for line in SS_RUN3.read_text().splitlines(keepends=True) if not line.startswith("#"))
    assert body.count("\n") == 40 and hashlib.sha256(body.encode()).hexdigest() == SS_RUN3_SHA256
    fifth = [line.split()[4] for line in body.splitlines()]
    # What the checks read in it: the anchor once, the rootless daemon's own socket, and nothing at either rootful path.
    assert fifth.count("/run/systemd/private") == 1 and "/run/user/501/docker.sock" in fifth, fifth
    assert not set(SOCKETS) & set(fifth), fifth
    run, calls = rootful_units_block(tmp_path, sslist=str(SS_RUN3))
    # The anchor is found and the rootful refusal does not trip, so the one line is the specific message.
    assert run.returncode != 0 and run.stderr.splitlines() == [f"provision-net: {SECOND_BUILD}"], run.stderr
    assert calls.count("ss -Hlx") == 1 and not any(c.startswith("pgrep") for c in calls), calls
    assert all(moved_path(tmp_path, sock).exists() for sock in SOCKETS)
    # The fake ss the block ran printed those 40 lines byte for byte.
    env = {"PATH": str(tmp_path / "bin"), "LOG": os.devnull, "SSLIST": str(SS_RUN3), "SSFAIL": "", "SSEMPTY": "", "LISTEN": ""}
    replay = subprocess.run([str(tmp_path / "bin" / "ss"), "-Hlx"], capture_output=True, env=env, check=False)
    assert replay.returncode == 0 and replay.stdout == body.encode(), replay.stderr
    # The same listing reaches the other two checks: without the anchor's row, or with a rootful path added, each speaks.
    unanchored = tmp_path / "unanchored.txt"
    unanchored.write_text("".join(line for line in body.splitlines(keepends=True) if line.split()[4] != "/run/systemd/private"))
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    run, _calls = rootful_units_block(tmp_path / "a", sslist=str(unanchored))
    assert run.returncode != 0 and "lists no /run/systemd/private" in run.stderr, run.stderr
    run, _calls = rootful_units_block(tmp_path / "b", sslist=str(SS_RUN3), listen=str(moved_path(tmp_path / "b", "/run/docker.sock")))
    assert run.returncode != 0 and "something listens on the rootful socket" in run.stderr, run.stderr


def test_provision_net_installs_rootless_docker_from_the_signed_repository_and_no_runsc():
    path = VM / "provision-net.sh"
    text = path.read_text()
    lines = code(path)
    assert subprocess.run(["/bin/sh", "-n", str(path)], capture_output=True, check=False).returncode == 0
    assert path.stat().st_mode & 0o111, "sandbox/vm/provision-net.sh is executable, as sandbox/vm/provision.sh is"
    # Docker's signed apt repository, set up line for line as knight-re's build phase sets it up.
    rootful = code(VM / "provision.sh")
    end = next(i for i, line in enumerate(rootful) if line.startswith("apt-get install -y -q docker-ce"))
    setup = [line for line in rootful[:end] if "gvisor" not in line]
    assert len(setup) == 9, setup
    assert all(line in lines for line in setup), [line for line in setup if line not in lines]
    rest = iter(lines)
    assert all(line in rest for line in setup), "the repository lines run in knight-re's order"
    sources = [line for line in lines if " > /etc/apt/sources.list.d/" in line]
    assert len(sources) == 1 and "signed-by=/etc/apt/keyrings/docker.gpg" in sources[0]
    assert set(re.findall(r"https://([^/\s\"]+)", text)) == {"download.docker.com"}
    # Nothing fetched is piped into a shell, and no second runtime is installed or registered.
    assert not any(re.search(r"\|\s*(sudo\s+)?(ba|da|z)?sh\b", line) for line in lines)
    assert "get.docker.com" not in text
    assert "runsc" not in text.lower() and "gvisor" not in text.lower()
    assert f"apt-get install -y -q {PACKAGES}" in lines
    # The rootful daemon is stopped and masked, as Lima's own rootless template does.
    assert f"systemctl mask {UNITS}" in lines
    # The user's systemd may hand the cpu controller to the daemon, so a tool's --cpus holds (C8, measured).
    assert "Delegate=cpu cpuset io memory pids" in lines
    assert any("/etc/systemd/system/user@.service.d/delegate.conf" in line for line in lines)
    assert lines.index("systemctl daemon-reload") > lines.index("Delegate=cpu cpuset io memory pids")
    assert any(line.startswith("loginctl enable-linger ") for line in lines)
    # The daemon runs as the user, with container logs off.
    assert any("dockerd-rootless-setuptool.sh install" in line for line in lines)
    assert any("systemctl --user enable --now docker" in line for line in lines)
    assert any(".config/docker/daemon.json" in line for line in lines)
    assert '{"log-driver": "none"}' in lines
    # It prints the fields the bring-up reads.
    info = next(line for line in lines if " info --format " in line)
    for field in ("SecurityOptions", "CgroupVersion", "CgroupDriver", "LoggingDriver", "Runtimes", "ServerVersion"):
        assert f".{field}" in info, field


def test_provision_net_pulls_only_pinned_images_and_the_lab_digest_is_the_compose_files():
    pulls = [m.group(1) for line in code(VM / "provision-net.sh") for m in [re.search(r"\bpull\s+(\S+)", line)] if m]
    assert pulls and all(DIGEST.search(ref) for ref in pulls), pulls
    # One source for each digest: Juice Shop's is the lab compose file's, alpine's is knight-re's build phase's.
    compose = yaml.safe_load((ROOT / "lab" / "compose.yaml").read_text())
    juice = compose["services"]["juice-shop"]["image"]
    alpine = next(m.group(1) for line in code(VM / "provision.sh") for m in [re.search(r"\bpull\s+(\S+)", line)] if m)
    assert DIGEST.search(juice) and DIGEST.search(alpine)
    assert sorted(pulls) == sorted([alpine, juice])
    # Each pull goes through the user's own socket, never a rootful one.
    for line in code(VM / "provision-net.sh"):
        if re.search(r"\bpull\s", line):
            assert "/run/user/" in line or "$sock" in line or "${sock}" in line, line


USAGE = """  *) sed -n '3,%sp' "$0" | sed 's/^# //'; exit 2 ;;"""

# knight-re's wrapper alone names each instance's generation: its two functions, the
# line of create that calls one, and the delete arm that removes the file, where knight-net's delete is one line.
GENERATION_FUNCTIONS = ("generation() {", "new_generation() {")
RE_DELETE = ['  delete)', '    s=$(stamp); g=$(generation); b=$(built_by); stop', '    [ "$(state)" = Missing ] || limactl delete -f "$NAME"',
             '    rm -f "$s" "$g" "$b"', "    ;;"]
NET_DELETE = '  delete) s=$(stamp); stop; limactl delete -f "$NAME"; rm -f "$s" ;;'


def without_generation(lines: list[str]) -> list[str]:
    """knight-re's wrapper's code lines as they stood before it named a generation: each part named above is there once,
    word for word, and is taken out, or put back to the line knight-net still has."""
    one_line = [n for n, line in enumerate(lines) if line.startswith(GENERATION_FUNCTIONS[0]) and line.endswith("}")]
    start = [n for n, line in enumerate(lines) if line == GENERATION_FUNCTIONS[1]]
    assert len(one_line) == len(start) == 1 and start[0] == one_line[0] + 1, (one_line, start)
    end = lines.index("}", start[0])
    lines = lines[:one_line[0]] + lines[end + 1:]
    assert lines.count("    new_generation") == 1
    lines.remove("    new_generation")
    at = lines.index(RE_DELETE[0])
    assert lines[at:at + len(RE_DELETE)] == RE_DELETE, lines[at:at + len(RE_DELETE)]
    lines = [*lines[:at], NET_DELETE, *lines[at + len(RE_DELETE):]]
    assert not any("generation" in line for line in lines), [line for line in lines if "generation" in line]
    return lines


def to_net(text: str) -> str:
    """knight-re's wrapper text under knight-net's names (RENAME)."""
    for old, new in RENAME:
        text = text.replace(old, new)
    return text


# knight-re's build loads the images knight re images export saved, with knight-net's
# load under knight-re's names, but for two blocks of its own. With no export folder at all it loads nothing and says
# so, until a profile in profiles/re stands, and then refuses.
RE_NOTHING_EXPORTED = [
    '  if [ ! -e "$images" ] && [ ! -L "$images" ]; then',
    '    for f in "$HERE"/../../profiles/re/*.yaml; do',
    '      [ ! -e "$f" ] || die "$images is not there, and profiles/re names a tool whose image a call needs; run knight re images '
    'export with Docker Desktop on and knight-re stopped"',
    "    done",
    '    echo "knight-re: $images is not there, so no image is loaded"',
    "    return 0",
    "  fi",
]
# And after each docker load it asks knight-re for the id the Mac recorded, and stops when knight-re holds no image
# with it, printing nothing the guest says.
RE_ID_CHECK = [
    '    got=$(env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$home" DOCKER_CONFIG="$cfg" \\',
    '      "$docker" --host "unix://$sock" image inspect --format \'{{.Id}}\' "$id" 2>/dev/null) || got=',
    '    [ "$got" = "$id" ] || die "knight-re holds no image with the id the manifest records for $file ($id); nothing more '
    'is loaded"',
]
# The build looks for the export before the boot too, so a build whose load would refuse never starts
# or fills the VM. A load that refused says not to start the VM, whose start would leave the run mark.
RE_EXPORT_BEFORE_BOOT = (
    '    [ -e "$(dirname "$LIMA_HOME")/knight-re-images" ] || [ -L "$(dirname "$LIMA_HOME")/knight-re-images" ] || ! ls '
    '"$HERE"/../../profiles/re/*.yaml >/dev/null 2>&1 || die "$(dirname "$LIMA_HOME")/knight-re-images is not there, and '
    'profiles/re names a tool whose image a call needs; run knight re images export with Docker Desktop on and knight-re '
    'stopped"')
# `load || die` switched set -e off in the whole load, so the load runs alone again, and
# knight-re's EXIT trap says not to start the VM while a load was under way, after its stop.
RE_TRAP = ("    trap 'trap \"\" INT TERM HUP; stop; [ -z \"$loading\" ] || echo \"knight-re: knight-re holds no full set of "
           "images, so do not start it; run knight re images export, then sandbox/vm/knight-re.sh build again\" >&2 || true' EXIT")
# knight-net's EXIT trap, which knight-re's holds before its own words: the three signals are shut off before the VM is
# stopped, so a second one cannot cut the stop.
STOP_TRAP = "    trap 'trap \"\" INT TERM HUP; stop' EXIT"


def test_the_knight_net_wrapper_differs_from_knight_re_only_in_its_name_and_its_own_blocks():
    path = VM / "knight-net.sh"
    lines = path.read_text().splitlines()
    assert syntax_ok(path)
    assert path.stat().st_mode & 0o111, "sandbox/vm/knight-net.sh is executable, as sandbox/vm/knight-re.sh is"
    assert lines[0] == "#!/bin/sh" and lines[1].startswith("# knight-net: ")
    # The usage an unknown command prints is lines 3 to 13: one line for each command, probe, turn and unturn among
    # them.
    usage = lines[3:13]
    assert all(line.startswith("#   sandbox/vm/knight-net.sh ") for line in usage), usage
    words = {line.split()[2] for line in usage}
    assert words == {"create", "build", "start", "stop", "delete", "update", "status", "probe", "turn", "unturn"}
    assert any(line.startswith("#   sandbox/vm/knight-net.sh probe <name> ") for line in usage)
    assert any(line.startswith("#   sandbox/vm/knight-net.sh turn <address> <port> ") for line in usage)
    base, net = without_generation(code_lines(to_net((VM / "knight-re.sh").read_text()))), code(path)
    hunks = [(tag, base[i1:i2], net[j1:j2])
             for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, base, net, autojunk=False).get_opcodes()
             if tag != "equal"]
    assert len(hunks) == 14, hunks
    (tg, _, newg), (t0, _, new0), (t1, old1, new1), (t5, old5, new5), (tl, oldl, newl), (ti, oldi, newi), (t2, _, new2), \
        (tc, _, newc), (te, olde, newe), (ty, oldy, newy), (tn, oldn, newn), (t6, old6, new6), (td, oldd, newd), \
        (t4, old4, new4) = hunks
    # The instance's Mac-side generation, written by create and removed
    # by delete (test_create_writes_a_mac_side_generation_and_delete_removes_it holds the lines).
    assert tg == "insert" and len(newg) == 1 and newg[0].startswith("generation() { "), hunks[0]
    assert tc == "insert" and newc[0] == '    mkdir -p "$STATE"' and len(newc) == 3, hunks[7]
    assert td == "replace" and oldd == ['  delete) s=$(stamp); stop; limactl delete -f "$NAME"; rm -f "$s" ;;'], hunks[12]
    # Boot refuses anything on the net relay's port, as it refuses anything on 60022,
    # since knight-net's run profile allows that port on every address the Mac owns.
    assert t0 == "insert" and new0 == [*RELAY_PORT_LSOF, RELAY_PORT_REFUSAL, *RELAY_PORT_PROBE], hunks[1]
    # (a) boot refuses beside knight-re where knight-re's boot refuses beside knight-net: one check, the other name.
    assert t1 == "replace" and old1 and new1 == [line.replace("knight-net", "knight-re") for line in old1], hunks[2]
    # (f) the twin marker for knight-net's own run profile, and the stamp only a boot under that profile leaves.
    assert t5 == "replace" and old5 == ['  if [ "$profile" = run ]; then'], hunks[3]
    assert new5 == ['  rm -f "$dir/net-run.marker"', '  (set -C; : >"$dir/net-run.marker")', '  if [ "$profile" = net-run ]; then'], hunks[3]
    # (b) the load and its place in build are knight-re's too, but for knight-re's two
    # blocks: what a missing export folder does, where knight-net's load refuses a missing manifest, and the id check
    # after each docker load.
    assert tl == "delete" and oldl == [to_net(line) for line in RE_NOTHING_EXPORTED] and newl == [], hunks[4]
    assert ti == "delete" and oldi == [to_net(line) for line in RE_ID_CHECK] and newi == [], hunks[5]
    # (c) the probe path and (h) the turn, as functions, then their places in the
    # command case.
    assert t2 == "insert" and new2[0] == "probe() {" and new2[-1] == "}" and "guest_turn() {" in new2, hunks[6]
    assert new2.index("probe() {") < new2.index("ipv4() {") < new2.index("tcp_port() {") < new2.index("guest_turn() {"), hunks[6]
    # (g) start boots under knight-net's own run profile, never knight-re's.
    assert t6 == "replace" and old6 == ["  start) boot run ;;"] and new6 == ["  start) boot net-run ;;"], hunks[11]
    assert t4 == "replace" and old4 == [USAGE % "10"] and new4 == ['  probe) probe "${2:-}" ;;', *TURN_ARMS, USAGE % "13"], hunks[13]
    # (j) knight-re's build looks for the export before the boot, and a load that refused says not
    # to start the VM: knight-re's own, since knight-net's provisioning runs once per instance.
    assert te == "replace" and olde == [to_net(RE_EXPORT_BEFORE_BOOT), "    loading=", to_net(RE_TRAP)] and newe == [STOP_TRAP], hunks[8]
    assert (ty, oldy, newy) == ("delete", ["    loading=yes"], []) and (tn, oldn, newn) == ("delete", ["    loading="], []), hunks[9:11]


# Create writes the instance's generation and delete removes it. The whole
# wrapper runs here, by /bin/sh, over a home and a LIMA_HOME of the test's own, with a stand-in limactl that keeps an
# instance as a folder and logs each command, and what the generation file held when it ran. No VM and no real limactl.
FAKE_LIMACTL = r"""#!/bin/sh
held=$(cat @HOME@/.knight/knight-re/generation.* 2>/dev/null) || held=none
printf '%s %s\n' "$1" "$held" >> @LOG@
[ ! -e @FAIL@/"$1" ] || { echo "fake limactl: $1 failed" >&2; exit 1; }
case "$1" in
  create) mkdir "$LIMA_HOME/knight-re" ;;
  delete) rm -r "$LIMA_HOME/knight-re" ;;
  list) echo Stopped ;;
esac
"""


class Wrapper:
    """sandbox/vm/knight-re.sh over folders of the test's own."""

    def __init__(self, tmp_path: Path) -> None:
        self.home, self.vms, bin_dir = tmp_path / "home", tmp_path / "vms", tmp_path / "bin"
        self.fail, self.log = tmp_path / "fail", tmp_path / "log"
        for folder in (self.home, self.vms, bin_dir, self.fail):
            folder.mkdir()
        self.log.touch()
        fakes = {"limactl": FAKE_LIMACTL.replace("@LOG@", shlex.quote(str(self.log))).replace("@FAIL@", shlex.quote(str(self.fail)))
                 .replace("@HOME@", shlex.quote(str(self.home))),
                 "ps": "#!/bin/sh\nexit 0\n", "sleep": "#!/bin/sh\nexit 0\n",
                 # The password database's answer for the account, as macOS's dscl gives it: the test's own home.
                 "dscl": f"#!/bin/sh\nprintf 'NFSHomeDirectory: %s\\n' {shlex.quote(str(self.home))}\n"}
        self.bin = bin_dir
        for name, text in fakes.items():
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        self.env = {"HOME": str(self.home), "LIMA_HOME": str(self.vms), "PATH": f"{bin_dir}:/usr/bin:/bin"}
        self.state = self.home / ".knight" / "knight-re"
        key = hashlib.sha256(str(self.vms.resolve() / "knight-re").encode()).hexdigest()[:16]
        self.generation, self.stamp = self.state / f"generation.{key}", self.state / f"run-booted.{key}"

    def __call__(self, word: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["/bin/sh", "-c", 'umask 022; exec /bin/sh "$0" "$1"', str(VM / "knight-re.sh"), word], env=self.env,
                              capture_output=True, text=True, timeout=60, check=False)

    def ran(self) -> list[list[str]]:
        """Each limactl command that changed an instance, with what the generation file held when it ran."""
        rows = [line.split(" ", 1) for line in self.log.read_text().splitlines()]
        return [row for row in rows if row[0] in ("create", "delete")]


@pytest.fixture
def wrapper(tmp_path: Path) -> Wrapper:
    return Wrapper(tmp_path)


def test_create_writes_a_new_generation_only_the_operator_reads_before_the_instance_exists(wrapper):
    made = wrapper("create")
    assert made.returncode == 0, made.stderr
    first = wrapper.generation.read_text()
    assert re.fullmatch(r"[0-9a-f]{64}\n", first), first
    assert stat.S_IMODE(wrapper.generation.stat().st_mode) == 0o600
    assert wrapper.ran() == [["create", first.strip()]]
    # Another instance is another generation.
    assert wrapper("delete").returncode == 0 and wrapper("create").returncode == 0
    assert re.fullmatch(r"[0-9a-f]{64}\n", wrapper.generation.read_text()) and wrapper.generation.read_text() != first


def test_the_state_folder_is_the_accounts_home_whatever_home_names(wrapper, tmp_path):
    # The password database names the account's home, as paths.account_home reads it; a HOME pointed elsewhere moves
    # nothing, so a later build, or a call with another HOME, still finds the generation and the stamp.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    wrapper.env["HOME"] = str(elsewhere)
    made = wrapper("create")
    assert made.returncode == 0, made.stderr
    assert re.fullmatch(r"[0-9a-f]{64}\n", wrapper.generation.read_text())
    assert not (elsewhere / ".knight").exists()


def test_a_home_the_password_database_does_not_give_stops_the_wrapper_before_anything(wrapper):
    (wrapper.bin / "dscl").write_text("#!/bin/sh\nexit 1\n")
    refused = wrapper("create")
    assert refused.returncode == 1 and refused.stderr == (
        "knight-re: the account's home cannot be read from the password database (dscl), so knight-re's state folder "
        "has no place; nothing was done\n")
    assert wrapper.ran() == [] and not wrapper.state.exists()


@pytest.mark.parametrize("kind", ["file", "dangling link"])
def test_create_refuses_a_generation_that_is_already_there_and_makes_nothing(wrapper, tmp_path, kind):
    wrapper.state.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    if kind == "file":
        wrapper.generation.write_text("a" * 64 + "\n")
    else:
        wrapper.generation.symlink_to(elsewhere)
    refused = wrapper("create")
    assert refused.returncode == 1 and refused.stderr == (
        f"knight-re: a generation file is already at {wrapper.generation}, so an earlier create or delete did not finish; "
        "sandbox/vm/knight-re.sh delete, then create\n")
    assert wrapper.ran() == [] and not elsewhere.exists()
    assert kind != "file" or wrapper.generation.read_text() == "a" * 64 + "\n"


def test_delete_removes_the_generation_and_the_stamp_after_the_instance(wrapper):
    assert wrapper("create").returncode == 0
    held = wrapper.generation.read_text().strip()
    wrapper.stamp.touch()
    assert wrapper("delete").returncode == 0
    # The file still stood when limactl deleted the instance, so a delete that fails there leaves the generation too.
    assert wrapper.ran()[-1] == ["delete", held]
    assert not wrapper.generation.exists() and not wrapper.stamp.exists()


def test_a_delete_limactl_fails_keeps_the_generation(wrapper):
    assert wrapper("create").returncode == 0
    held = wrapper.generation.read_text()
    (wrapper.fail / "delete").touch()
    assert wrapper("delete").returncode != 0
    assert wrapper.generation.read_text() == held


def test_a_create_that_failed_is_cleared_by_delete_and_then_made(wrapper):
    (wrapper.fail / "create").touch()
    assert wrapper("create").returncode != 0 and wrapper.generation.exists()
    (wrapper.fail / "create").unlink()
    assert wrapper("create").returncode == 1
    # No instance is there, so limactl is not asked to delete one.
    cleared = wrapper("delete")
    assert cleared.returncode == 0 and not wrapper.generation.exists(), cleared.stderr
    assert wrapper("create").returncode == 0
    assert [word for word, _held in wrapper.ran()] == ["create", "create"]


def test_only_create_writes_the_generation_and_only_delete_removes_it():
    path = VM / "knight-re.sh"
    assert syntax_ok(path)
    named = [line for line in code(path) if "generation" in line]
    own = function(path, "new_generation")
    held = [line for line in own if "generation" in line] + [line for word in ("create", "delete") for line in case_arm(path, word) if "generation" in line]
    (reader,) = [line for line in named if line.startswith("generation() {")]
    assert sorted(named) == sorted([reader, *held]), named
    # build, start, stop and update name neither the file nor the variable that holds its path.
    for word in ("build", "start", "stop", "update", "status"):
        assert not any(re.search(r"generation|\$\{?g\b", line) for line in case_arm(path, word)), word
    for name in ("boot", "stop", "state", "agents"):
        assert not any(re.search(r"generation|\$\{?g\b", line) for line in function(path, name)), name


@pytest.mark.parametrize("name", ["knight-net", "knight-re"])
@pytest.mark.parametrize("config", ["the same", "older", "a link", "missing"])
def test_a_machine_made_from_another_template_is_refused_with_the_commands_that_make_it_anew(tmp_path, name, config):
    # The move of the build folders changed a comment of both templates, so every machine made before it is refused.
    # Failed before: the refusal said "review the change, then update" and nothing of a machine an update left behind.
    script = VM / f"{name}.sh"
    lines = code(script)
    start = next(i for i, line in enumerate(lines) if "lima.yaml" in line and "cmp -s" in line)
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == "fi")
    machine = tmp_path / "machine"
    machine.mkdir()
    template = (VM / f"{name}.yaml").read_bytes()
    if config == "a link":
        (machine / "lima.yaml").symlink_to(VM / f"{name}.yaml")
    elif config != "missing":
        (machine / "lima.yaml").write_bytes(template if config == "the same" else b"# A comment an older Knight had.\n" + template)
    body = [f"HERE={shlex.quote(str(VM))}", f"dir={shlex.quote(str(machine))}", next(line for line in lines if line.startswith("die() ")), *lines[start:end + 1], "echo started"]
    run = subprocess.run(["/bin/sh", "-c", "\n".join(body)], capture_output=True, text=True, check=False)
    if config == "the same":
        assert (run.returncode, run.stdout) == (0, "started\n"), run.stderr
        return
    assert run.returncode != 0 and run.stdout == ""
    said = run.stderr
    assert "as after an update of Knight" in said and "so it is not started" in said, said
    assert said.index(f"sandbox/vm/{name}.sh delete") < said.index(f"sandbox/vm/{name}.sh create") < said.index("build and start"), said
    page = (ROOT / "docs" / "runtime.md").read_text(encoding="utf-8")
    assert f"anew with `sandbox/vm/{name}.sh delete` and `sandbox/vm/{name}.sh create`, then run `build` and `start`" in page


def neighbour_check(path: Path) -> tuple[list[str], int, str]:
    """boot's lines, and where and what its check for the other VM's host agent is."""
    boot = commands(function(path, "boot"))
    start = next(i for i, line in enumerate(boot) if line.startswith("  if ps -axo pid=,command= | awk "))
    end = boot.index("  fi", start)
    return boot, start, "\n".join(boot[start:end + 1])


def test_each_wrapper_refuses_to_boot_beside_the_other_vm():
    for name, other in (("knight-re", "knight-net"), ("knight-net", "knight-re")):
        path = VM / f"{name}.sh"
        assert syntax_ok(path)
        assert f"\\/{other}\\/ha\\.pid$/" in path.read_text(), f"sandbox/vm/{name}.sh boots beside {other}"
        boot, start, block = neighbour_check(path)
        # Any Lima host agent whose pidfile is the other VM's, under any Lima home, read the way agents reads its own.
        assert '$2 ~ /(^|\\/)limactl$/ && $3 == "hostagent"' in block and '$i == "--pidfile"' in block
        assert f"$(i + 1) ~ /\\/{other}\\/ha\\.pid$/" in block and "END { exit !found }" in block
        assert f'die "{other} is running; sandbox/vm/{other}.sh stop first (both VMs do not fit in memory)"' in block
        # Refused before the stamp, the markers and the start, as the Docker Desktop refusal is.
        desktop = next(i for i, line in enumerate(boot) if line.startswith("  if desktop_running; then die "))
        markers = boot.index('  rm -f "$dir/run.marker" "$dir/build.marker"')
        started = next(i for i, line in enumerate(boot) if " sandbox-exec " in line)
        assert desktop < start < markers < started


def test_the_load_step_checks_each_tar_before_docker_load_and_runs_only_in_build():
    path = VM / "knight-net.sh"
    assert syntax_ok(path)
    body = commands(function(path, "load"))
    # The wait for knight-net's forwarded socket comes first, before anything is checked.
    sock = body.index('  sock="$(instance_dir)/sock/docker.sock"')
    appeared = body.index('  [ -S "$sock" ] || die "knight-net\'s Docker socket $sock never appeared"')
    start = body.index(LOAD_FOLDER)
    assert sock < appeared < start, body[:start]
    end = start + len(LOAD_REFUSALS) + 2
    assert body[start:end] == [LOAD_FOLDER, *LOAD_REFUSALS, '  manifest="$images/manifest"'], body[start:end]
    # A missing manifest refuses before anything is read.
    missing = next(i for i, line in enumerate(body) if '[ -f "$manifest" ]' in line)
    assert "|| die " in body[missing]
    # A manifest line names a bare tar in the export folder, never a path, and an image id.
    hashed = next(i for i, line in enumerate(body) if "shasum -a 256" in line)
    head = "\n".join(body[missing:hashed])
    assert "[A-Za-z0-9][A-Za-z0-9._-]*\\.tar" in head and "sha256:[0-9a-f]{64}" in head and "[0-9a-f]{64}" in head
    # Every tar is hashed and compared with its line in one pass that ends before the first docker load.
    loaded = next(i for i, line in enumerate(body) if " load -i " in line)
    assert '= "$sum" ] || die ' in body[hashed]
    assert any(line.strip() == 'done <"$work/manifest"' for line in body[hashed:loaded])
    # The manifest is read once, into the load's private folder, and both passes read that copy.
    assert [line for line in body if '"$manifest"' in line and "only_yours" not in line and "[ " not in line] == [
        '  cp "$manifest" "$work/manifest" || die "cannot read $manifest"']
    assert [line.strip() for line in body if line.strip().startswith("done <")] == ['done <"$work/manifest"'] * 2
    # Between the two passes only the docker CLI's config is made, so nothing there reads the export folder again.
    checked = body.index('  done <"$work/manifest"')
    assert body[checked + 1:checked + 6] == [
        '  home=$(cd "$HOME" && pwd -P)', '  cfg="$work/config"', '  mkdir "$cfg"',
        f"  printf '%s\\n' '{PLACEHOLDER}' >\"$cfg/config.json\"", '  while read -r sum file id extra || [ -n "${sum:-}" ]; do']
    # docker load reads a private copy of the tar, hashed again right before it, never the export folder's file. A
    # copy that fails for lack of space says so (G1e, item 2), and any other failure still names the tar.
    assert body[loaded - 8:loaded] == [
        '    if ! err=$(exec env LC_ALL=C cp "$images/$file" "$work/image.tar" 2>&1); then',
        '      case "$err" in',
        '        *"No space left on device"*) die "no space is left in the temporary folder ${work%/*} for a copy of '
        '$images/$file; the load needs free space there for the largest tar" ;;',
        "      esac",
        "      printf '%s\\n' \"$err\" >&2",
        '      die "cannot read $images/$file"',
        "    fi",
        '    [ "$(shasum -a 256 "$work/image.tar" | cut -d\' \' -f1)" = "$sum" ] || die "$images/$file no longer matches its '
        'SHA-256 in the manifest; it is not loaded"',
    ]
    # docker load reaches knight-net's forwarded socket with only PATH, HOME and one placeholder auth, as confine
    # gives every docker call to a daemon VM root controls.
    assert PLACEHOLDER in (ROOT / "src" / "knight" / "confine.py").read_text()
    assert any(PLACEHOLDER in line and '>"$cfg/config.json"' in line for line in body)
    # The exit trap is armed before the folder exists, so a signal while mktemp runs still removes it.
    made = body.index('  work=$(mktemp -d "${TMPDIR:-/tmp}/knight-net-load.XXXXXXXX")')
    assert body[made - 2:made] == ["  work=", "  trap '[ -z \"$work\" ] || rm -rf \"$work\"' EXIT"], body[made - 2:made]
    assert body.index('  cfg="$work/config"') + 1 == body.index('  mkdir "$cfg"')
    cmd = shlex.split(body[loaded].split(" || ")[0])
    assert cmd[:2] == ["env", "-i"]
    assert sorted(word.split("=", 1)[0] for word in cmd[2:5]) == ["DOCKER_CONFIG", "HOME", "PATH"]
    assert "DOCKER_CONFIG=$cfg" in cmd[2:5]
    assert cmd[5:] == ["$docker", "--host", "unix://$sock", "load", "-i", "$work/image.tar", ">/dev/null"]
    assert "|| die " in body[loaded]
    # load runs once, in build, after provisioning and the three lines that leave its mark, and under the trap that stops the VM on every exit.
    assert [line for line in code(path) if line.strip() == "load"] == ["    load"]
    build = case_arm(path, "build")
    provision = next(i for i, line in enumerate(build) if "provision-net.sh" in line)
    assert build[provision + 3].endswith('>"$(built_by)")') and build[provision + 4] == "    load"
    assert build.index(STOP_TRAP) < build.index("    boot build") < provision


# Lima reads every folder under LIMA_HOME as an instance, so the export folder there listed as a
# broken one. It sits beside LIMA_HOME now, and the load refuses a parent that is / or not the operator's. Each test
# below failed before its change: load read "$LIMA_HOME/knight-net-images" and refused no parent.

# The wrapper's own line that resolves LIMA_HOME, before load runs.
RESOLVE = 'LIMA_HOME=$(cd "$LIMA_HOME" && pwd -P)'
LOAD_FOLDER = '  images="$(dirname "$LIMA_HOME")/knight-net-images"'
LOAD_REFUSALS = [
    '  [ "$(dirname "$LIMA_HOME")" != / ] || die "LIMA_HOME\'s parent is /, the top of the disk, so the export folder '
    '/knight-net-images is refused"',
    '  [ -O "$(dirname "$LIMA_HOME")" ] || die "$images is refused: LIMA_HOME\'s parent $(dirname "$LIMA_HOME") is not '
    'yours"',
    # A parent others may write, and a folder that is a link, not a folder, not the operator's or
    # writable by anyone else, are refused as the export and doctor refuse them.
    '  open=$(find "$(dirname "$LIMA_HOME")" -prune \\( -perm -020 -o -perm -002 \\) -print) || die "$images is refused: '
    'cannot read LIMA_HOME\'s parent $(dirname "$LIMA_HOME")"',
    '  [ -z "$open" ] || die "$images is refused: LIMA_HOME\'s parent $(dirname "$LIMA_HOME") is writable by its group or '
    'by everyone"',
    '  if [ -e "$images" ] || [ -L "$images" ]; then',
    '    [ ! -L "$images" ] || die "$images is refused: it is a symbolic link"',
    '    [ -d "$images" ] || die "$images is refused: it is not a folder"',
    '    [ -O "$images" ] || die "$images is refused: it is not yours"',
    '    open=$(find "$images" -prune \\( -perm -020 -o -perm -002 \\) -print) || die "$images is refused: cannot read it"',
    '    [ -z "$open" ] || die "$images is refused: it is writable by its group or by everyone"',
    '  fi',
]


def load_folder(lima_home: str) -> subprocess.CompletedProcess[str]:
    """The wrapper's own lines that resolve LIMA_HOME and choose and check load's folder, run by /bin/sh, which prints
    the folder."""
    path = VM / "knight-net.sh"
    top = code(path)
    assert RESOLVE in top and top.index(RESOLVE) < top.index("load() (")
    body = function(path, "load")
    start, end = body.index(LOAD_FOLDER), body.index('  manifest="$images/manifest"')
    script = "\n".join(['die() { echo "knight-net: $*" >&2; exit 1; }', RESOLVE, *body[start:end],
                        'printf "%s\\n" "$images"'])
    return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=False,
                          env={"PATH": "/usr/bin:/bin", "LIMA_HOME": lima_home})


def test_the_load_step_and_the_export_name_one_folder_beside_a_lima_home_given_through_a_link(tmp_path, monkeypatch):
    from knight import images

    real = tmp_path / "volume" / "vms"
    real.mkdir(parents=True)
    (tmp_path / "links").mkdir()
    link = tmp_path / "links" / "vms"
    link.symlink_to(real)
    proc = load_folder(str(link))
    assert proc.returncode == 0 and proc.stderr == "", proc
    monkeypatch.setenv("LIMA_HOME", str(link))
    assert proc.stdout == f"{images.net_images_folder()}\n"
    assert proc.stdout == f"{real.resolve().parent / 'knight-net-images'}\n"


@pytest.mark.parametrize(("lima_home", "said"), [
    ("/usr", "knight-net: LIMA_HOME's parent is /, the top of the disk, so the export folder /knight-net-images is refused\n"),
    ("/usr/bin", "knight-net: /usr/knight-net-images is refused: LIMA_HOME's parent /usr is not yours\n"),
])
def test_the_load_step_refuses_a_lima_home_whose_parent_is_the_top_of_the_disk_or_not_yours(lima_home, said):
    if lima_home != "/usr" and os.geteuid() == 0:
        pytest.skip("root owns /usr")
    proc = load_folder(lima_home)
    assert (proc.returncode, proc.stdout, proc.stderr) == (1, "", said)


@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757, 0o1777], ids=oct)
def test_the_load_step_refuses_a_lima_home_whose_parent_others_may_write(tmp_path, mode):
    # Another account that may write the parent could make the export folder there first. Failed
    # before its change: load took the parent, since the operator owns it.
    parent = tmp_path / "open"
    (parent / "vms").mkdir(parents=True)
    parent.chmod(mode)
    proc = load_folder(str(parent / "vms"))
    folder = parent.resolve() / "knight-net-images"
    said = f"knight-net: {folder} is refused: LIMA_HOME's parent {parent.resolve()} is writable by its group or by everyone\n"
    assert (proc.returncode, proc.stdout, proc.stderr) == (1, "", said)


@pytest.mark.parametrize(("kind", "reason"), [("link", "it is a symbolic link"), ("file", "it is not a folder"),
                                              ("770", "it is writable by its group or by everyone"),
                                              ("707", "it is writable by its group or by everyone"),
                                              ("777", "it is writable by its group or by everyone")])
def test_the_load_step_refuses_an_export_folder_that_is_a_link_or_not_only_the_operators(tmp_path, kind, reason):
    # Whoever can write the folder can swap the manifest and the tars together, and the SHA-256 check
    # passes against their manifest. Failed before its change: load read any folder of that name. A folder another
    # account owns is held by the `[ -O "$images" ]` line above, which no test here can make without root.
    (tmp_path / "vms").mkdir()
    folder = tmp_path.resolve() / "knight-net-images"
    if kind == "link":
        (tmp_path / "real").mkdir()
        folder.symlink_to(tmp_path / "real")
    elif kind == "file":
        folder.write_text("not a folder\n")
    else:
        folder.mkdir(mode=0o700)
        folder.chmod(int(kind, 8))
    proc = load_folder(str(tmp_path / "vms"))
    assert (proc.returncode, proc.stdout, proc.stderr) == (1, "", f"knight-net: {folder} is refused: {reason}\n")


def test_the_load_step_takes_an_export_folder_only_the_operator_can_write(tmp_path):
    (tmp_path / "vms").mkdir()
    folder = tmp_path.resolve() / "knight-net-images"
    folder.mkdir(mode=0o755)
    proc = load_folder(str(tmp_path / "vms"))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, f"{folder}\n", "")


# The load held the folder to the operator but not the files in it, so a
# 755 folder holding a 666 manifest was taken, and a tar another account may write could change between the loop that
# hashes it and the one that loads it. The manifest and each tar it names are now held as the folder is. Each test
# below failed before its change: the load took every such file, and named a link "missing".

def load_files(lima_home: str) -> subprocess.CompletedProcess[str]:
    """The wrapper's own lines of load from its folder to the docker CLI's config: the folder's checks, then the
    manifest's and each tar's, run by /bin/sh, which prints `checked` when every one passes. Its private folder goes
    in a `t` folder beside LIMA_HOME."""
    path = VM / "knight-net.sh"
    body = function(path, "load")
    start, end = body.index(LOAD_FOLDER), body.index('  home=$(cd "$HOME" && pwd -P)')
    script = "\n".join(['die() { echo "knight-net: $*" >&2; exit 1; }', RESOLVE, *body[start:end], "echo checked"])
    tmp = Path(lima_home).parent / "t"
    tmp.mkdir(exist_ok=True)
    return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=False,
                          env={"PATH": "/usr/bin:/bin", "LIMA_HOME": lima_home, "TMPDIR": str(tmp)})


def export_folder(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A 755 export folder beside LIMA_HOME holding one 644 tar and its 644 manifest, as the build takes them."""
    (tmp_path / "vms").mkdir()
    folder = tmp_path.resolve() / "knight-net-images"
    folder.mkdir(mode=0o755)
    tar = folder / "knight-zap-0123456789abcdef.tar"
    tar.write_bytes(b"tar of knight-zap\n")
    manifest = folder / "manifest"
    manifest.write_text(f"{hashlib.sha256(tar.read_bytes()).hexdigest()}  {tar.name}  sha256:{'b' * 64}\n")
    for p in (folder, tar, manifest):
        p.chmod(0o755 if p == folder else 0o644)
    return folder, manifest, tar


@pytest.mark.parametrize("which", ["manifest", "tar"])
@pytest.mark.parametrize(("kind", "reason"), [("link", "it is a symbolic link"),
                                              ("666", "it is writable by its group or by everyone"),
                                              ("664", "it is writable by its group or by everyone"),
                                              ("646", "it is writable by its group or by everyone")])
def test_the_load_step_refuses_a_manifest_or_tar_that_is_a_link_or_not_only_the_operators(tmp_path, which, kind, reason):
    folder, manifest, tar = export_folder(tmp_path)
    proc = load_files(str(tmp_path / "vms"))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "checked\n", ""), proc
    target = manifest if which == "manifest" else tar
    if kind == "link":
        real = tmp_path / f"real-{target.name}"
        target.rename(real)
        target.symlink_to(real)
    else:
        target.chmod(int(kind, 8))
    proc = load_files(str(tmp_path / "vms"))
    assert (proc.returncode, proc.stdout, proc.stderr) == (1, "", f"knight-net: {target} is refused: {reason}\n")


def test_the_load_step_holds_the_manifest_and_each_tar_to_the_operator_before_it_reads_them():
    # A file another account owns is held by the `[ -O "$1" ]` line, which no test here can make without root.
    body = commands(function(VM / "knight-net.sh", "load"))
    start = body.index("  only_yours() {")
    assert body[start + 1:start + 5] == [
        '    [ -O "$1" ] || die "$1 is refused: it is not yours"',
        '    open=$(find "$1" -prune \\( -perm -020 -o -perm -002 \\) -print) || die "$1 is refused: cannot read it"',
        '    [ -z "$open" ] || die "$1 is refused: it is writable by its group or by everyone"',
        "  }",
    ]
    manifest = body.index('  only_yours "$manifest"')
    assert body[manifest - 2:manifest] == [
        '  [ ! -L "$manifest" ] || die "$manifest is refused: it is a symbolic link"',
        '  [ -f "$manifest" ] || die "$manifest is missing; run knight net images export with Docker Desktop on and '
        'knight-net stopped"',
    ]
    assert body[manifest + 1:manifest + 6] == [
        "  work=",
        "  trap '[ -z \"$work\" ] || rm -rf \"$work\"' EXIT",
        '  work=$(mktemp -d "${TMPDIR:-/tmp}/knight-net-load.XXXXXXXX")',
        '  cp "$manifest" "$work/manifest" || die "cannot read $manifest"',
        '  [ -s "$work/manifest" ] || die "$manifest names no image"',
    ]
    tar = body.index('    only_yours "$images/$file"')
    assert body[tar - 2:tar] == [
        '    [ ! -L "$images/$file" ] || die "$images/$file is refused: it is a symbolic link"',
        '    [ -f "$images/$file" ] || die "$images/$file is missing"',
    ]
    assert "shasum -a 256" in body[tar + 1]


# Load checked the manifest and every tar, waited up to a minute for
# Docker's socket, then read the manifest again and loaded each tar by name, so a manifest rewritten in the wait could
# name ../evil.tar past every check, and a tar rewritten after its hash was loaded as it was then. The load now waits
# first, reads the manifest once into a private copy that both passes read, and loads each tar from a private copy it
# hashes again once it is made. Each test below failed before that change.
FAKE_DOCKER = r"""#!/bin/sh
[ "$# $1 $3 $4" = "5 --host load -i" ] || { echo "fake docker: unexpected arguments $*" >&2; exit 2; }
printf '%s %s\n' "$(shasum -a 256 "$5" | cut -d' ' -f1)" "$5" >> @LOADED@
if [ -e @HOOK@ ]; then sh @HOOK@; rm -f @HOOK@; fi
"""
# knight-re's docker (milestone M7): loads as FAKE_DOCKER does, then answers the id question after each load
# with the id it is asked for, or with another once @OTHER@ exists.
FAKE_RE_DOCKER = r"""#!/bin/sh
if [ "$# $1 $3 $4" = "5 --host load -i" ]; then
  printf '%s %s\n' "$(shasum -a 256 "$5" | cut -d' ' -f1)" "$5" >> @LOADED@
  if [ -e @HOOK@ ]; then sh @HOOK@; rm -f @HOOK@; fi
  exit 0
fi
[ "$# $1 $3 $4 $5 $6" = "7 --host image inspect --format {{.Id}}" ] || { echo "fake docker: unexpected arguments $*" >&2; exit 2; }
if [ -e @OTHER@ ]; then echo "sha256:$(printf '%064d' 0)"; else echo "$7"; fi
"""
# The wait's sleep: the swap a test makes during the wait, then the socket appears.
FAKE_SLEEP = r"""#!/bin/sh
if [ -e @HOOK@ ]; then sh @HOOK@; rm -f @HOOK@; fi
[ ! -e @READY@ ] || mv @READY@ @SOCK@
"""
# Shasum runs the swap a test makes between the two passes once it has hashed the last tar
# in the export folder, the checking pass's last read of it, so a load that reads the folder's manifest again anywhere
# after that check reads the swapped one.
FAKE_SHASUM = r"""#!/bin/sh
@SHASUM@ "$@" || exit
case "$3" in @FOLDER@/*) ;; *) exit 0 ;; esac
n=$(($(cat @COUNT@) + 1)); echo "$n" >@COUNT@
if [ "$n" = @TARS@ ] && [ -e @HOOK@ ]; then sh @HOOK@ </dev/null >/dev/null; rm -f @HOOK@; fi
"""
# And cp refuses a second copy from any file named manifest, every argument but the last being a source.
FAKE_CP = r"""#!/bin/sh
n=0
for a in "$@"; do
  n=$((n + 1))
  if [ "$n" -lt "$#" ]; then
    case "$a" in
      */manifest) [ ! -e @COPIED@ ] || { echo "fake cp: a second copy of the manifest, from $a" >&2; exit 1; }; : >@COPIED@ ;;
    esac
  fi
done
exec /bin/cp "$@"
"""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rewrite(target: Path, data: bytes, staged: Path) -> str:
    """A hook's shell line that rewrites `target` in place, the same file, with `data`."""
    staged.write_bytes(data)
    return f"cat {shlex.quote(str(staged))} > {shlex.quote(str(target))}\n"


def mark_stand_ins(tmp_path: Path) -> list[str]:
    """What the build arm leaves its mark with, on a folder of the test's own: the script's sum is one fixed word."""
    return [f"STATE={shlex.quote(str(tmp_path / 'state'))}", 'built_by() { printf %s "$STATE/built-by.test"; }', "script_sum() { echo sum; }"]


def whole_load(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tars: dict[str, bytes], *,
               on_wait: Callable[[Path], str] | None = None,
               on_checked: Callable[[Path], str] | None = None,
               on_load: Callable[[Path], str] | None = None,
               cp: str = FAKE_CP,
               mktemp: str | None = None,
               vm: str = "knight-net",
               docker: str = FAKE_DOCKER,
               re_profiles: bool = False,
               arm: bool = False,
               mkdir: str | None = None) -> tuple[subprocess.CompletedProcess[str], list[tuple[str, str]], Path]:
    """sandbox/vm/knight-net.sh's whole load, or the load of sandbox/vm/`vm`.sh with its own folder and name (for
    knight-re), run by /bin/sh, over an export folder beside LIMA_HOME holding `tars` and their
    manifest, all the operator's alone. A stand-in docker logs the SHA-256 and path of each file it is given to load.
    `on_wait` makes the socket appear only at the wait's first sleep, after it calls on_wait(folder) and runs the shell
    it returns; `on_checked` runs the shell on_checked(folder) returns once the last tar in the folder is hashed;
    `on_load` runs the shell on_load(folder) returns once, after the first docker load. A stand-in cp, `cp`, refuses a
    second copy of the manifest by default, and `mktemp`, when given, stands in for mktemp, with @MKTEMP@ the real one
    and @USER_TMP@ a folder tmp_path/"user-tmp". `docker` stands in for docker (FAKE_RE_DOCKER answers knight-re's id
    question too, with another id once tmp_path/"other-id" exists). HERE is tmp_path/"sandbox"/"vm", and tmp_path/"profiles"/"re",
    which stands to it as in this repository, holds one profile when `re_profiles` is set. With `arm`, the real load runs inside the real build arm, with stand-ins
    for what else the arm calls (stop and boot log to tmp_path/"arm.log"); `mkdir` stands in for mkdir. The rows logged,
    and the folder."""
    (tmp_path / "vms").mkdir()
    folder = tmp_path.resolve() / f"{vm}-images"
    folder.mkdir(mode=0o755)
    rows = []
    for name, data in tars.items():
        (folder / name).write_bytes(data)
        (folder / name).chmod(0o644)
        rows.append(f"{sha(data)}  {name}  sha256:{sha(name.encode())}\n")
    (folder / "manifest").write_text("".join(rows))
    (folder / "manifest").chmod(0o644)
    folder.chmod(0o755)
    sock_dir = tmp_path / "inst" / "sock"
    sock_dir.mkdir(parents=True)
    # Bound by a name relative to its folder, which keeps a long tmp_path inside a socket path's limit.
    with monkeypatch.context() as m:
        m.chdir(sock_dir)
        sock = socket.socket(socket.AF_UNIX)
        sock.bind("ready.sock" if on_wait else "docker.sock")
        sock.close()
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    if on_wait:
        (hooks / "wait").write_text(on_wait(folder))
    if on_checked:
        (hooks / "checked").write_text(on_checked(folder))
    if on_load:
        (hooks / "load").write_text(on_load(folder))
    shasum = shutil.which("shasum")
    assert shasum is not None
    words = {"@LOADED@": tmp_path / "loaded.log", "@READY@": sock_dir / "ready.sock", "@SOCK@": sock_dir / "docker.sock",
             "@SHASUM@": shasum, "@FOLDER@": folder, "@COUNT@": tmp_path / "hashed", "@TARS@": len(tars),
             "@COPIED@": tmp_path / "manifest.copied", "@MKTEMP@": shutil.which("mktemp", path="/usr/bin:/bin"),
             "@USER_TMP@": tmp_path / "user-tmp", "@OTHER@": tmp_path / "other-id"}
    (tmp_path / "user-tmp").mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stubs = [("docker", docker, "load"), ("sleep", FAKE_SLEEP, "wait"), ("shasum", FAKE_SHASUM, "checked"),
             ("cp", cp, "")]
    for name, text, hook in stubs + ([("mktemp", mktemp, "")] if mktemp else []) + ([("mkdir", mkdir, "")] if mkdir else []):
        for word, value in {**words, "@HOOK@": hooks / hook}.items():
            text = text.replace(word, shlex.quote(str(value)))
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    (tmp_path / "hashed").write_text("0\n")
    (tmp_path / "loaded.log").write_text("")
    (tmp_path / "home").mkdir()
    (tmp_path / "t").mkdir()
    (tmp_path / "sandbox" / "vm").mkdir(parents=True)
    if re_profiles:
        (tmp_path / "profiles" / "re").mkdir(parents=True)
        (tmp_path / "profiles" / "re" / "re-identify.identify.yaml").write_text("")
    path = VM / f"{vm}.sh"
    run = ["load"]
    if arm:
        for name in ("provision.sh", "provision-net.sh"):
            (tmp_path / "sandbox" / "vm" / name).write_text("")
        log = shlex.quote(str(tmp_path / "arm.log"))
        run = ["stamp() { echo /nonexistent/run-booted; }", "state() { echo Stopped; }", f"stop() {{ echo stopped >> {log}; }}",
               f"boot() {{ echo booted >> {log}; }}", "limactl() { :; }", *mark_stand_ins(tmp_path), f"NAME={vm}", *case_arm(path, "build")[1:-1]]
    script = "\n".join([f'die() {{ echo "{vm}: $*" >&2; exit 1; }}', f"instance_dir() {{ echo {shlex.quote(str(tmp_path / 'inst'))}; }}",
                        f"HERE={shlex.quote(str(tmp_path / 'sandbox' / 'vm'))}",
                        RESOLVE, *function(path, "load"), *run])
    proc = subprocess.run(["/bin/sh", "-eu", "-c", script], capture_output=True, text=True, check=False, cwd=tmp_path,
                          env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path / "home"), "LIMA_HOME": str(tmp_path / "vms"),
                               "TMPDIR": str(tmp_path / "t")})
    loaded = [(digest, file) for digest, file in (line.split(" ", 1) for line in (tmp_path / "loaded.log").read_text().splitlines())]
    # The private copies are gone on every exit.
    assert list((tmp_path / "t").iterdir()) == [] and list((tmp_path / "user-tmp").iterdir()) == [], proc
    return proc, loaded, folder


TARS = {"knight-zap-0123456789abcdef.tar": b"tar of knight-zap\n", "knight-guard-0123456789abcdef.tar": b"tar of the guard\n"}


def loaded_line(name: str, vm: str = "knight-net") -> str:
    return f"{vm}: loaded {name} (sha256:{sha(name.encode())})"


def test_the_load_step_loads_each_tar_from_a_private_copy_it_hashed(tmp_path, monkeypatch):
    proc, loaded, _folder = whole_load(tmp_path, monkeypatch, TARS)
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert proc.stdout.splitlines() == [loaded_line(name) for name in TARS]
    # docker load read the bytes the manifest names, from a copy in the load's own folder, never the export folder.
    assert [digest for digest, _ in loaded] == [sha(data) for data in TARS.values()], loaded
    assert all(Path(file).parent.parent == tmp_path / "t" for _, file in loaded), loaded


# docs/runtime.md says the load's temporary folder is `$TMPDIR`, or /tmp when it is unset,
# but the load ran a bare mktemp -d, and macOS mktemp then takes the user's temporary folder from confstr, under
# /var/folders, before `$TMPDIR`. The load now names its template in `${TMPDIR:-/tmp}`, which the mktemp of macOS and
# of Linux both take as given. The stand-in below is mktemp as the macOS man page gives it: with no template, a folder
# in the user's own temporary folder whatever `$TMPDIR` says; with one, that template. The test failed before the
# change: each tar's copy was made in the stand-in's user folder.
DARWIN_MKTEMP = r"""#!/bin/sh
if [ "$*" = -d ]; then exec @MKTEMP@ -d @USER_TMP@/tmp.XXXXXXXX; fi
exec @MKTEMP@ "$@"
"""


def test_the_load_step_makes_its_private_folder_in_tmpdir_whatever_mktemp_takes_by_default(tmp_path, monkeypatch):
    proc, loaded, _folder = whole_load(tmp_path, monkeypatch, TARS, mktemp=DARWIN_MKTEMP)
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert proc.stdout.splitlines() == [loaded_line(name) for name in TARS]
    folders = {Path(file).parent for _, file in loaded}
    assert len(folders) == 1 and len(loaded) == len(TARS), loaded
    (work,) = folders
    assert work.parent == tmp_path / "t" and re.fullmatch(r"knight-net-load\.[A-Za-z0-9]{8}", work.name), loaded
    # The template names `$TMPDIR`, and /tmp when it is unset or empty.
    made = [line for line in function(VM / "knight-net.sh", "load") if "mktemp" in line]
    assert made == ['  work=$(mktemp -d "${TMPDIR:-/tmp}/knight-net-load.XXXXXXXX")'], made


def test_the_load_step_waits_for_the_socket_before_it_reads_the_manifest(tmp_path, monkeypatch):
    # A manifest rewritten in the wait, naming a tar outside the folder with that tar's own hash, is the one checked.
    evil = b"evil bytes\n"
    (tmp_path / "evil.tar").write_bytes(evil)

    def swap(folder: Path) -> str:
        line = f"{sha(evil)}  ../evil.tar  sha256:{'e' * 64}\n"
        return rewrite(folder / "manifest", line.encode(), tmp_path / "staged")

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=swap)
    assert (proc.returncode, proc.stdout, loaded) == (1, "", []), (proc, loaded)
    assert proc.stderr == f"knight-net: the manifest names ../evil.tar, which is not a tar file in {folder}\n"


def test_the_load_step_waits_for_the_socket_before_it_hashes_a_tar(tmp_path, monkeypatch):
    name = next(iter(TARS))

    def swap(folder: Path) -> str:
        return rewrite(folder / name, b"other bytes\n", tmp_path / "staged")

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=swap)
    assert (proc.returncode, proc.stdout, loaded) == (1, "", []), (proc, loaded)
    assert proc.stderr == f"knight-net: {folder / name} does not match its SHA-256 in the manifest\n"


def test_the_load_step_reads_the_manifest_once_for_both_passes(tmp_path, monkeypatch):
    # Rewritten after the checking pass, between two loads: the second load is still the tar the manifest named then.
    evil = b"evil bytes\n"
    (tmp_path / "evil.tar").write_bytes(evil)
    first, second = TARS

    def swap(folder: Path) -> str:
        text = f"{sha(TARS[first])}  {first}  sha256:{sha(first.encode())}\n{sha(evil)}  ../evil.tar  sha256:{'e' * 64}\n"
        return rewrite(folder / "manifest", text.encode(), tmp_path / "staged")

    proc, loaded, _folder = whole_load(tmp_path, monkeypatch, TARS, on_load=swap)
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert proc.stdout.splitlines() == [loaded_line(first), loaded_line(second)]
    assert [digest for digest, _ in loaded] == [sha(TARS[first]), sha(TARS[second])], loaded


def test_the_load_step_never_reads_a_manifest_rewritten_between_its_two_passes(tmp_path, monkeypatch):
    # Rewritten once the checking pass has hashed its last tar and before the loading pass
    # starts, to name a tar outside the folder with that tar's own hash, the manifest is never read again.
    evil = b"evil bytes\n"
    (tmp_path / "evil.tar").write_bytes(evil)
    text = f"{sha(evil)}  ../evil.tar  sha256:{'e' * 64}\n" * len(TARS)

    def swap(folder: Path) -> str:
        return rewrite(folder / "manifest", text.encode(), tmp_path / "staged")

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_checked=swap)
    assert (folder / "manifest").read_text() == text
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert proc.stdout.splitlines() == [loaded_line(name) for name in TARS]
    assert [digest for digest, _ in loaded] == [sha(data) for data in TARS.values()], loaded
    assert sha(evil) not in {digest for digest, _ in loaded}


def test_the_load_step_never_loads_a_tar_rewritten_after_its_check(tmp_path, monkeypatch):
    first, second = TARS

    def swap(folder: Path) -> str:
        return rewrite(folder / second, b"other bytes\n", tmp_path / "staged")

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_load=swap)
    assert proc.returncode == 1 and proc.stdout.splitlines() == [loaded_line(first)], proc
    assert proc.stderr == f"knight-net: {folder / second} no longer matches its SHA-256 in the manifest; it is not loaded\n"
    assert [digest for digest, _ in loaded] == [sha(TARS[first])], loaded


# The load copies each tar into its private folder in the
# operator's temporary folder, and a copy that failed for lack of space was refused as "cannot read" the tar. The load
# now reads cp's error in the C locale and says plainly that the temporary folder has no space for the copy. The test
# below failed before that change: the refusal named the tar unreadable. A stand-in cp fails each tar's copy into the
# private folder with the error the C locale gives a full disk, and any other locale's words otherwise.
FULL_CP = r"""#!/bin/sh
for last; do :; done
case "$last" in
  */image.tar)
    : >"$last"
    if [ "${LC_ALL:-}" = C ]; then echo "cp: $last: @ERROR@" >&2; else echo "cp: $last: @LOCAL@" >&2; fi
    exit 1 ;;
esac
exec /bin/cp "$@"
"""


def test_the_load_step_says_so_when_the_temporary_folder_has_no_space_for_a_tar(tmp_path, monkeypatch):
    stub = FULL_CP.replace("@ERROR@", "No space left on device").replace("@LOCAL@", "Aucun espace disponible")
    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, cp=stub)
    first = next(iter(TARS))
    assert (proc.returncode, proc.stdout, loaded) == (1, "", []), (proc, loaded)
    assert proc.stderr == (f"knight-net: no space is left in the temporary folder {tmp_path / 't'} for a copy of "
                           f"{folder / first}; the load needs free space there for the largest tar\n")


def test_the_load_step_still_names_the_tar_and_cp_s_error_when_a_copy_fails_otherwise(tmp_path, monkeypatch):
    stub = FULL_CP.replace("@ERROR@", "Permission denied").replace("@LOCAL@", "Permission non accordee")
    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, cp=stub)
    first = next(iter(TARS))
    assert (proc.returncode, proc.stdout, loaded) == (1, "", []), (proc, loaded)
    work = next(line for line in proc.stderr.splitlines() if line.startswith("cp: ")).split(": ")[1]
    assert Path(work).parent.parent == tmp_path / "t", proc.stderr
    assert proc.stderr == f"cp: {work}: Permission denied\nknight-net: cannot read {folder / first}\n"


# Ruled for G1e: a SIGINT, SIGTERM or SIGHUP to the load's own subshell killed
# it before its exit trap ran, since the build's `trap 'exit 130' INT TERM HUP` does not carry into a subshell, so the
# private folder stayed with the manifest's copy, the placeholder config and a tar's copy. The load now turns each of
# the three into exit 130, and its exit trap removes the folder. The test below failed before that change under dash,
# the folder left, and under bash 5.3 on the exit code and on a SIGINT the load went on past; the Mac's bash 3.2
# cleaned up already in run 3's one shape (mac-proof-2026-11-14/r3-472855e5/09-interrupted-load.txt), and runs it
# where it is installed.
# The stand-in for the step the load waits on: it writes its parent's process id, from which load_process finds the
# load's subshell (on the Mac's bash 3.2 the parent of a command inside $(...) is a process below it), then waits for
# the test's go before it does the step's work, so the signal reaches the load while it waits on that step. The
# exit trap was set only once mktemp had returned, so a signal while mktemp ran left the
# folder it had just made. The mktemp stand-in makes its folder first, then waits, then prints the folder's name. The
# same round found no case that signals the load in the socket's wait, which comes before mktemp: there the stand-in
# is the wait's sleep, and the socket never appears.
FAKE_WAIT = r"""#!/bin/sh
for last; do :; done
made=
case "@STEP@ $last" in
  "cp "*/image.tar|"docker "*|"sleep "*) ;;
  "mktemp "*) made=$(@MKTEMP@ "$@") || exit ;;
  "cp "*) exec /bin/cp "$@" ;;
esac
echo "$PPID" >@PID@.part && /bin/mv @PID@.part @PID@
i=0; while [ ! -e @GO@ ] && [ $i -lt 600 ]; do /bin/sleep 0.05; i=$((i + 1)); done
s=0
if [ "@STEP@" = cp ]; then /bin/cp "$@" || s=$?; fi
: >@DONE@
[ -z "$made" ] || echo "$made"
exit "$s"
"""


def a_shell(kind: str) -> str:
    """The shell of that kind on this machine, or a skip that names it."""
    if kind == "sh":
        if not Path("/bin/sh").exists():
            pytest.skip("/bin/sh is not on this machine")
        return "/bin/sh"
    if kind == "bash":
        found = shutil.which("bash")
        if found is None:
            pytest.skip("bash is not installed on this machine")
        return found
    for candidate in dict.fromkeys(p for p in ("/bin/bash", shutil.which("bash"), shutil.which("bash3.2"),
                                               shutil.which("bash-3.2"), "/bin/sh") if p and Path(p).exists()):
        version = subprocess.run([candidate, "-c", 'printf %s "${BASH_VERSION:-}"'], capture_output=True, text=True,
                                 check=False).stdout
        if version.startswith("3.2."):
            return candidate
    pytest.skip("bash 3.2, the Mac's /bin/sh, is not installed on this machine")


def wait_for(path: Path, proc: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 30
    while not path.exists():
        assert proc.poll() is None and time.monotonic() < deadline, (proc.poll(), path)
        time.sleep(0.02)


def load_process(pid: int, top: int) -> int:
    """The load's own process, from `pid`, the stand-in's parent: `pid` or the ancestor of it whose parent is `top`,
    the shell the test started, or `top` itself where the load runs in it. On the Mac's bash 3.2 a command inside
    $(...), as mktemp is, runs in a process of its own below the load's, so the stand-in's parent is that process and
    not the load (the macOS triage of main 04694f2e, row 7); elsewhere the two are one."""
    while pid != top:
        parent = int(subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout)
        if parent == top:
            return pid
        assert parent > 1, (pid, top)
        pid = parent
    return pid


def _default_signals() -> None:
    # A signal the shell inherits as ignored cannot be trapped, so the load starts with the three at their defaults.
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_DFL)


@pytest.mark.parametrize("step", ["sleep", "mktemp", "cp", "docker"],
                         ids=["waiting-for-the-socket", "making-the-folder", "copying-a-tar", "in-docker-load"])
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP], ids=lambda s: s.name)
@pytest.mark.parametrize("kind", ["sh", "bash", "bash-3.2"])
def test_a_signalled_load_ends_with_exit_130_and_leaves_no_private_folder(tmp_path, monkeypatch, kind, sig, step):
    shell = a_shell(kind)
    # The subshell's first line, so a signal at any step of the load, the socket's wait included, is an exit.
    assert function(VM / "knight-net.sh", "load")[1] == "  trap 'exit 130' INT TERM HUP"
    _folder, _manifest, _tar = export_folder(tmp_path)
    sock_dir = tmp_path / "inst" / "sock"
    sock_dir.mkdir(parents=True)
    # In the socket's wait the socket is absent, so the load sleeps on it.
    if step != "sleep":
        with monkeypatch.context() as m:
            m.chdir(sock_dir)
            sock = socket.socket(socket.AF_UNIX)
            sock.bind("docker.sock")
            sock.close()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    pid, go, done = tmp_path / "pid", tmp_path / "go", tmp_path / "done"
    text = FAKE_WAIT.replace("@STEP@", step)
    mktemp = shutil.which("mktemp", path="/usr/bin:/bin")
    assert mktemp is not None
    for word, value in {"@PID@": pid, "@GO@": go, "@DONE@": done, "@MKTEMP@": mktemp}.items():
        text = text.replace(word, shlex.quote(str(value)))
    # The step's stand-in, beside a cp that copies and a docker that loads nothing.
    stubs = {"cp": '#!/bin/sh\nexec /bin/cp "$@"\n', "docker": "#!/bin/sh\nexit 0\n", step: text}
    for name, stub in stubs.items():
        (bin_dir / name).write_text(stub)
        (bin_dir / name).chmod(0o755)
    (tmp_path / "home").mkdir()
    private = tmp_path / "t"
    private.mkdir()
    path = VM / "knight-net.sh"
    script = "\n".join(['die() { echo "knight-net: $*" >&2; exit 1; }',
                        f"instance_dir() {{ echo {shlex.quote(str(tmp_path / 'inst'))}; }}",
                        RESOLVE, *function(path, "load"), "load"])
    proc = subprocess.Popen([shell, "-eu", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            cwd=tmp_path, start_new_session=True, preexec_fn=_default_signals,
                            env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path / "home"),
                                 "LIMA_HOME": str(tmp_path / "vms"), "TMPDIR": str(private)})
    try:
        wait_for(pid, proc)
        # The load waits on the step: in the socket's wait no private folder exists yet; while mktemp runs it is made
        # and still empty; after it, it holds the manifest's copy.
        if step == "sleep":
            assert list(private.iterdir()) == []
        else:
            (work,) = private.iterdir()
            assert list(work.iterdir()) == [] if step == "mktemp" else (work / "manifest").is_file()
        os.kill(load_process(int(pid.read_text()), proc.pid), sig)
        go.touch()
        out, err = proc.communicate(timeout=60)
        # The stand-in outlives the load when its subshell exits first, so the folder is read once it is done too.
        deadline = time.monotonic() + 30
        while not done.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        go.touch()
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
    assert done.exists()
    left = sorted(str(p.relative_to(private)) for p in private.rglob("*"))
    assert left == [], (shell, sig.name, step, proc.returncode, left)
    assert (proc.returncode, out, err) == (130, "", ""), (shell, proc.returncode, out, err)


# The only file-read allows of the three knight-net and knight-re profiles, every one in the common profile.
READ_ALLOWS = [
    '(allow file-read-metadata (literal (param "HOME")))',
    '(allow file-read-data (literal (string-append (param "HOME") "/.CFUserTextEncoding")))',
    '(allow file-read-metadata (literal "/Volumes") (regex #"^/Volumes/[^/]+$"))',
    '(allow file-read* (literal (param "LIMA_HOME")))',
    '(allow file-read* (subpath (string-append (param "LIMA_HOME") "/_config")) (subpath (param "INSTANCE_DIR")))',
]


def test_the_profiles_still_deny_the_limactl_tree_the_export_folder(monkeypatch):
    from knight import images

    # The folder for the default LIMA_HOME, which this machine need not have: its parent's own check is held above.
    monkeypatch.setenv("LIMA_HOME", "/Volumes/CyberLab/vms")
    monkeypatch.setattr(images, "_parent_problem", lambda parent: None, raising=False)
    # knight-re's export folder too, beside knight-net's.
    folders = [images.net_images_folder(), images.re_images_folder()]
    assert folders == [Path("/Volumes/CyberLab/knight-net-images"), Path("/Volumes/CyberLab/knight-re-images")]
    profiles = {name: (VM / f"sandbox-{name}.sb").read_text().splitlines() for name in ("common", "run", "build")}
    for phase in ("run", "build"):
        assert '(import (string-append (param "VM_DIR") "/sandbox-common.sb"))' in profiles[phase], phase
    allows = [line for lines in profiles.values() for line in lines if line.startswith("(allow file-read")]
    assert allows == READ_ALLOWS
    # Under /Volumes, which the tree may not read, and in none of the places allowed back: LIMA_HOME's own listing,
    # its _config, either instance's folder, and the volume roots it may only look up.
    assert '(deny file-read* (subpath "/Volumes"))' in profiles["common"]
    home = Path("/Volumes/CyberLab/vms")
    for folder in folders:
        assert folder.is_relative_to("/Volumes")
        assert folder != home and not folder.is_relative_to(home)
        assert not folder.is_relative_to(home / "_config")
        assert not any(folder.is_relative_to(home / name) for name in ("knight-net", "knight-re"))
        assert str(folder) != "/Volumes" and not re.fullmatch(r"/Volumes/[^/]+", str(folder))


# Lima's Dynamic Host Configuration Protocol (DHCP) server handed the guest the Mac's
# DNS search domain, read from these files. They are denied in the common profile, and a full build and start passed
# with it on a Mac.
RESOLVER_FILES = ("/private/var/run/resolv.conf", "/etc/resolv.conf", "/private/etc/resolv.conf")
RESOLVER_DENY = ('(deny file-read* (literal "/private/var/run/resolv.conf") (literal "/etc/resolv.conf") '
                 '(literal "/private/etc/resolv.conf"))')


def test_the_common_profile_denies_the_limactl_tree_the_macs_resolver_files_in_both_phases():
    profiles = {name: (VM / f"sandbox-{name}.sb").read_text().splitlines() for name in ("common", "run", "build")}
    assert profiles["common"].count(RESOLVER_DENY) == 1, "sandbox-common.sb does not deny the Mac's resolver files"
    deny = profiles["common"].index(RESOLVER_DENY)
    assert re.findall(r'\(literal "([^"]+)"\)', RESOLVER_DENY) == list(RESOLVER_FILES)
    # Its comment says why, when it was found and that both phases were measured with it.
    comment = []
    for line in reversed(profiles["common"][:deny]):
        if not line.startswith(";"):
            break
        comment.insert(0, line)
    said = " ".join(comment)
    for phrase in ("DHCP", "search domain", "2026-11-14", "both phases", "D4", "x10-D4-deny-line-both-phases"):
        assert phrase in said, phrase
    # Both phases import the common profile after allowing by default, so the deny wins in each.
    for phase in ("run", "build"):
        lines = profiles[phase]
        imported = lines.index('(import (string-append (param "VM_DIR") "/sandbox-common.sb"))')
        assert lines.index("(allow default)") < imported, phase
    # No line of the three profiles but the deny names a resolver file, so nothing reads one back.
    for name, lines in profiles.items():
        rules = [line for line in lines if not line.lstrip().startswith(";") and "resolv.conf" in line]
        assert rules == ([RESOLVER_DENY] if name == "common" else []), (name, rules)


def test_a_probe_name_comes_from_the_probes_folder_and_runs_under_the_run_profile():
    path = VM / "knight-net.sh"
    assert syntax_ok(path)
    folder = VM / "probes"
    files = sorted(folder.iterdir())
    assert {p.stem for p in files} == PROBES and all(p.suffix == ".sh" for p in files), files
    for probe in files:
        assert probe.read_text().startswith("#!/bin/sh\n") and syntax_ok(probe), probe.name
        # Each runs as root in a guest with no route, so it fetches, installs and starts nothing of its own.
        assert not re.search(r"\b(curl|wget|apt|apt-get|docker|pip)\b", "\n".join(code(probe))), probe.name
    body = commands(function(path, "probe"))
    run = next(i for i, line in enumerate(body) if " sandbox-exec " in line)
    before = "\n".join(body[:run])
    # The name is matched exactly against the folder's files, never used as a path or a pattern.
    assert "*[!a-z-]*" in before
    assert 'for f in "$HERE"/probes/*.sh' in before and '[ "$f" = "$HERE/probes/$name.sh" ]' in before
    # Only an instance start booted: running, with the stamp only a run boot leaves, and its host agent alive.
    assert '[ "$(state)" = Running ] || die ' in before
    assert '[ -e "$(stamp)" ] || die ' in before
    assert '[ -n "$(agents)" ] || die ' in before
    # The scrubbed environment and the parameters boot passes, under the run profile alone.
    boot = next(line for line in commands(function(path, "boot")) if " sandbox-exec " in line)
    assert sandboxed(body[run]) == sandboxed(boot)
    assert '-f "$HERE/sandbox-run.sb"' in body[run] and "sandbox-build" not in "\n".join(body)
    assert body[run].endswith('"$limactl_path" shell "$NAME" -- sudo sh -s <"$HERE/probes/$name.sh" >/dev/null 2>&1; then')
    # It prints its verdict from the exit code and nothing the probe printed.
    said = [line.strip() for line in body if re.match(r"\s*(echo|printf)\b", line)]
    assert said == ['echo "probe $name: pass"', 'echo "probe $name: fail"']
    assert case_arm(path, "probe") == ['  probe) probe "${2:-}" ;;']


# knight-net's run profile of its own. It imports
# knight-re's run profile whole and then adds one allow, TCP to the net relay's one loopback port (form B, measured on
# the Mac on 2026-12-21: the last rule that matches wins, so the allow must come after the import's deny of every
# outbound IP, and an allow placed before the import was denied). knight-re's profile does not change.
RELAY_PORT = 60023
NET_RUN_RULES = [
    "(version 1)",
    '(import (string-append (param "VM_DIR") "/sandbox-run.sb"))',
    f'(allow network-outbound (remote tcp "localhost:{RELAY_PORT}"))',
    '(deny file-read* (literal (string-append (param "INSTANCE_DIR") "/net-run.marker")))',
]
# lsof by its absolute path, its failure said rather than read as a free port.
# lsof's exit 1 is "nothing found" only with nothing said; exit 1 with
# error text refuses.
RELAY_PORT_LSOF = [
    f'  [ -x /usr/sbin/lsof ] || die "/usr/sbin/lsof is missing, so port {RELAY_PORT} cannot be read"',
    f'  rc=0; held=$(/usr/sbin/lsof -nP -t -iTCP:{RELAY_PORT} -iUDP:{RELAY_PORT} 2>&1) || rc=$?',
    f'  {{ [ "$rc" -eq 0 ] || {{ [ "$rc" -eq 1 ] && [ -z "$held" ]; }}; }} || die "lsof could not read port {RELAY_PORT} (exit $rc): $held"',
]


def _lsof_run(tmp_path, body: str) -> subprocess.CompletedProcess[str]:
    """The boot's lsof lines and refusal run alone, with lsof stood in by a script."""
    fake = tmp_path / "lsof"
    fake.write_text(body)
    fake.chmod(0o755)
    lines = [line.replace("/usr/sbin/lsof", str(fake)) for line in (*RELAY_PORT_LSOF, RELAY_PORT_REFUSAL)]
    script = "set -eu\ndie() { echo \"knight-net: $*\" >&2; exit 1; }\n" + "\n".join(lines) + "\n"
    return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_the_boot_reads_lsofs_exit_1_as_free_only_when_it_says_nothing(tmp_path):
    assert _lsof_run(tmp_path, "#!/bin/sh\nexit 1\n").returncode == 0
    # The stand-in's own quoting, so it exits 1 with its text and this case runs.
    said = _lsof_run(tmp_path, "#!/bin/sh\necho \"lsof: WARNING: can't stat() nfs file system\" >&2\nexit 1\n")
    assert said.returncode == 1 and "lsof could not read" in said.stderr
    held = _lsof_run(tmp_path, "#!/bin/sh\necho 4242\nexit 0\n")
    assert held.returncode == 1 and "something already uses port" in held.stderr
    broken = _lsof_run(tmp_path, "#!/bin/sh\nexit 2\n")
    assert broken.returncode == 1 and "exit 2" in broken.stderr
RELAY_PORT_REFUSAL = (f'  if [ -n "$held" ]; then die "something already '
                      f'uses port {RELAY_PORT}, the net relay\'s port, which only Knight\'s relay holds while a call runs '
                      f'(lsof -nP -iTCP:{RELAY_PORT} -iUDP:{RELAY_PORT})"; fi')
# lsof lists only the operator's own sockets, so boot also asks each of the Mac's IPv4 addresses
# whether anything answers on the port. Absolute tool paths, ifconfig's own exit
# status, and a probe that cannot run, or lists no address, refuses the boot.
RELAY_PORT_PROBE = [
    f'  [ -x /usr/bin/nc ] || die "/usr/bin/nc is missing, so port {RELAY_PORT} cannot be probed for listeners lsof cannot list"',
    '  ifc=$(/sbin/ifconfig) || die "ifconfig failed, so this Mac\'s addresses cannot be probed"',
    '  addrs=$(printf \'%s\\n\' "$ifc" | /usr/bin/awk \'$1 == "inet" {print $2}\')',
    '  [ -n "$addrs" ] || die "ifconfig listed no IPv4 address, so this Mac\'s addresses cannot be probed"',
    f'  for a in $addrs; do if /usr/bin/nc -z -G 1 "$a" {RELAY_PORT} 2>/dev/null; then '
    f'die "something answers on $a:{RELAY_PORT}, the net relay\'s port, which lsof did not list (another user\'s socket?)"; fi; done',
]


def _probe_run(tmp_path, ifconfig: str | None, nc: str | None) -> subprocess.CompletedProcess[str]:
    """The boot's probe lines run alone, with ifconfig and nc stood in by scripts (or missing when None)."""
    lines = []
    for line in RELAY_PORT_PROBE:
        for real, name, body in (("/sbin/ifconfig", "ifconfig", ifconfig), ("/usr/bin/nc", "nc", nc)):
            fake = tmp_path / name
            if body is not None:
                fake.write_text(body)
                fake.chmod(0o755)
            line = line.replace(real, str(fake))
        lines.append(line)
    script = "set -eu\ndie() { echo \"knight-net: $*\" >&2; exit 1; }\n" + "\n".join(lines) + "\n"
    return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_the_boot_probe_refuses_without_nc_without_ifconfig_and_without_an_address(tmp_path):
    listed = "#!/bin/sh\necho 'lo0: flags=8049'\necho '\tinet 127.0.0.1 netmask 0xff000000'\n"
    quiet = "#!/bin/sh\nexit 1\n"
    assert _probe_run(tmp_path, listed, quiet).returncode == 0
    (tmp_path / "nc").unlink()
    missing = _probe_run(tmp_path, listed, None)
    assert missing.returncode == 1 and "nc is missing" in missing.stderr
    failed = _probe_run(tmp_path, "#!/bin/sh\nexit 3\n", quiet)
    assert failed.returncode == 1 and "ifconfig failed" in failed.stderr
    empty = _probe_run(tmp_path, "#!/bin/sh\necho 'lo0: flags=8049'\n", quiet)
    assert empty.returncode == 1 and "no IPv4 address" in empty.stderr
    answered = _probe_run(tmp_path, listed, "#!/bin/sh\nexit 0\n")
    assert answered.returncode == 1 and "something answers on 127.0.0.1" in answered.stderr



# The turn, one fixed root script in the guest per off-lab call. The wrapper's
# turn and unturn hold the address and port to one IPv4 literal and one port before anything reaches limactl's command
# line, then run sandbox/vm/net-turn.sh as root through the probe's path, which checks them again and reads its chain back.
TURN_ARMS = [
    "  turn)",
    '    [ $# -eq 3 ] || die "turn takes an address and a port"',
    '    ipv4 "$2" || die "turn takes one IPv4 address literal, and $2 is not one"',
    '    tcp_port "$3" || die "turn takes one TCP port from 1 to 65535, and $3 is not one"',
    '    guest_turn turn "$2" "$3"',
    "    ;;",
    "  unturn)",
    '    [ $# -eq 1 ] || die "unturn takes nothing"',
    "    guest_turn unturn",
    "    ;;",
]
TURN = VM / "net-turn.sh"
CHAIN = "KNIGHT_TURN"
TURN_RULE = f"-A {CHAIN} -d 203.0.113.7/32 -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.168.5.2:{RELAY_PORT}"
# A stand-in for iptables's nat table as net-turn.sh uses it: it keeps the table in a JSON file, logs each call, and
# prints for -S what iptables-nft prints, so the script's read-back is held to iptables's own words. FAKE_IPT_TWIST
# makes -S show a second rule in the chain, or a second jump from `OUTPUT`, as a guest root that raced the script would.
FAKE_IPTABLES = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.environ["FAKE_IPT_STATE"]
with open(os.environ["FAKE_IPT_LOG"], "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
try:
    with open(state_path) as f:
        chains = json.load(f)
except FileNotFoundError:
    chains = {"OUTPUT": []}
args = sys.argv[1:]
if args[:2] != ["-t", "nat"]:
    sys.exit("fake iptables: only the nat table")
op, rest = args[2], args[3:]
twist = os.environ.get("FAKE_IPT_TWIST", "")
def missing():
    print("iptables: No chain/target/match by that name.", file=sys.stderr)
    sys.exit(1)
def rule(words):
    if words[:1] == ["-j"] and len(words) == 2:
        return "-j " + words[1]
    p, d, dport, j, to = (words[words.index(k) + 1] for k in ("-p", "-d", "--dport", "-j", "--to-destination"))
    return f"-d {d}/32 -p {p} -m {p} --dport {dport} -j {j} --to-destination {to}"
if op == "-N":
    if rest[0] in chains:
        print("iptables: Chain already exists.", file=sys.stderr)
        sys.exit(1)
    chains[rest[0]] = []
elif op == "-X":
    if rest[0] not in chains:
        missing()
    if any(r == "-j " + rest[0] for rules in chains.values() for r in rules):
        print("iptables: Too many links.", file=sys.stderr)
        sys.exit(1)
    del chains[rest[0]]
elif op == "-F":
    if rest[0] not in chains:
        missing()
    chains[rest[0]] = []
elif op == "-S":
    name = rest[0]
    if name not in chains:
        missing()
    rules = list(chains[name])
    if twist == "extra_rule" and name != "OUTPUT":
        rules.append("-d 198.51.100.9/32 -p tcp -m tcp --dport 22 -j DNAT --to-destination 192.168.5.2:60023")
    if twist == "double_jump" and name == "OUTPUT":
        rules += [r for r in rules if r.startswith("-j ")]
    head = ["-P OUTPUT ACCEPT"] if name == "OUTPUT" else [f"-N {name}"]
    print("\n".join(head + [f"-A {name} {r}" for r in rules]))
elif op in ("-C", "-D"):
    chain, r = rest[0], rule(rest[1:])
    if chain not in chains or r not in chains[chain]:
        missing()
    if op == "-D":
        chains[chain].remove(r)
elif op == "-A":
    if rest[0] not in chains:
        missing()
    chains[rest[0]].append(rule(rest[1:]))
elif op == "-I":
    if rest[0] not in chains:
        missing()
    chains[rest[0]].insert(int(rest[1]) - 1, rule(rest[2:]))
else:
    sys.exit(f"fake iptables: {op} is not stood in")
with open(state_path, "w") as f:
    json.dump(chains, f)
"""


@pytest.fixture
def guest(tmp_path):
    """Run sandbox/vm/net-turn.sh as the guest's root would, with the stand-in iptables first on PATH; returns a runner, the
    table's state and the log of iptables calls."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    fake = bin_ / "iptables"
    fake.write_text(FAKE_IPTABLES)
    fake.chmod(0o755)
    state, log = tmp_path / "nat.json", tmp_path / "iptables.log"
    log.write_text("")

    def run(*argv, twist="", path=f"{bin_}:/usr/bin:/bin", script=TURN):
        env = {"PATH": path, "FAKE_IPT_STATE": str(state), "FAKE_IPT_LOG": str(log), "FAKE_IPT_TWIST": twist}
        return subprocess.run(["/bin/sh", "-s", "--", *argv], stdin=script.open(), capture_output=True, text=True,
                              env=env, timeout=30, check=False)

    def table():
        import json

        return json.loads(state.read_text()) if state.exists() else {"OUTPUT": []}

    return SimpleNamespace(run=run, table=table, log=log)


def test_the_turn_script_is_one_fixed_root_script_that_names_one_chain_the_relay_port_and_limas_alias():
    from knight import netrelay

    assert TURN.read_text().startswith("#!/bin/sh\n") and syntax_ok(TURN)
    lines = code(TURN)
    assert f"CHAIN={CHAIN}" in lines and "ALIAS=192.168.5.2" in lines and f"RELAY_PORT={netrelay.RELAY_PORT}" in lines
    assert ipaddress_in("192.168.5.2", netrelay.LIMA_NETWORK)
    # The nat table's `OUTPUT`, one chain, one `DNAT` rule; nothing of sandbox/guard/, no other table, no fetch or install.
    joined = "\n".join(lines)
    assert "guard" not in joined and not re.search(r"\b(curl|wget|apt|apt-get|docker|pip|python3)\b", joined)
    tables = re.findall(r"iptables -t (\S+)", joined)
    assert tables and set(tables) == {"nat"}
    assert '  iptables -t nat -A "$CHAIN" -p tcp -d "$address" --dport "$to" -j DNAT --to-destination "$ALIAS:$RELAY_PORT"' in lines
    assert '  iptables -t nat -I OUTPUT 1 -j "$CHAIN"' in lines
    # The comment names the rootless network process the turn rewrites by its measured driver.
    text = TURN.read_text()
    assert "gvisor-tap-vsock" in text and "slirp4netns" not in text and "pasta" not in text


def ipaddress_in(address, network):
    import ipaddress

    return ipaddress.ip_address(address) in network


def test_a_turn_sends_one_address_and_port_to_the_relay_and_reads_its_one_rule_back(guest):
    done = guest.run("turn", "203.0.113.7", "443")
    assert done.returncode == 0, done.stderr
    assert guest.table() == {"OUTPUT": [f"-j {CHAIN}"], CHAIN: [TURN_RULE.split(" ", 2)[2]]}
    calls = guest.log.read_text().splitlines()
    # Removed first (nothing there), then the chain, its one rule, the jump, and the read-back of both.
    assert calls[-3:] == [f"-t nat -I OUTPUT 1 -j {CHAIN}", f"-t nat -S {CHAIN}", "-t nat -S OUTPUT"], calls


def test_a_second_turn_replaces_the_first_so_the_chain_never_holds_two(guest):
    assert guest.run("turn", "203.0.113.7", "443").returncode == 0
    done = guest.run("turn", "198.51.100.20", "8443")
    assert done.returncode == 0, done.stderr
    table = guest.table()
    assert table["OUTPUT"] == [f"-j {CHAIN}"]
    assert table[CHAIN] == [f"-d 198.51.100.20/32 -p tcp -m tcp --dport 8443 -j DNAT --to-destination 192.168.5.2:{RELAY_PORT}"]


def test_unturn_removes_the_turn_reads_back_empty_and_is_idempotent(guest):
    # With nothing ever turned it reads back empty and passes.
    assert guest.run("unturn").returncode == 0 and guest.table() == {"OUTPUT": []}
    assert guest.run("turn", "203.0.113.7", "443").returncode == 0
    for _ in range(2):
        done = guest.run("unturn")
        assert done.returncode == 0, done.stderr
        assert guest.table() == {"OUTPUT": []}


@pytest.mark.parametrize("address", ["example.com", "203.0.113.7/32", "203.0.113.07", "203.0.113.256", "203.0.113", "203.0.113.7.5",
                                     "::1", "", "1..2.3", " 203.0.113.7", "203.0.113.7;id", "203.0.113.7 ", "0x1.2.3.4",
                                     "1234.1.1.1"])
def test_the_turn_refuses_anything_but_one_ipv4_literal_before_it_touches_the_table(guest, address):
    done = guest.run("turn", address, "443")
    assert done.returncode != 0 and "one IPv4 address literal" in done.stderr, done
    assert guest.log.read_text() == ""


@pytest.mark.parametrize("port", ["0", "65536", "080", "abc", "", "443 ", "-1", "99999999999999999999"])
def test_the_turn_refuses_anything_but_one_tcp_port_before_it_touches_the_table(guest, port):
    done = guest.run("turn", "203.0.113.7", port)
    assert done.returncode != 0 and "one TCP port" in done.stderr, done
    assert guest.log.read_text() == ""


@pytest.mark.parametrize(("twist", "said"), [("extra_rule", "does not read back as the one rule"),
                                             ("double_jump", "not once")])
def test_a_turn_that_does_not_read_back_as_given_fails_and_leaves_no_turn(guest, twist, said):
    done = guest.run("turn", "203.0.113.7", "443", twist=twist)
    assert done.returncode != 0 and said in done.stderr, done
    assert guest.table() == {"OUTPUT": []}


def test_the_turn_fails_without_iptables_and_takes_nothing_but_its_two_commands(guest):
    done = guest.run("turn", "203.0.113.7", "443", path="/nonexistent")
    assert done.returncode != 0 and "iptables is not on PATH" in done.stderr
    for argv in (("turn", "203.0.113.7"), ("turn", "203.0.113.7", "443", "x"), ("unturn", "x"), ("flush",), ()):
        assert guest.run(*argv).returncode != 0, argv
    assert guest.log.read_text() == ""


def test_the_wrapper_turns_through_the_probes_path_after_holding_the_address_and_port_itself():
    path = VM / "knight-net.sh"
    assert syntax_ok(path)
    assert case_arm(path, "turn") == TURN_ARMS[:6] and case_arm(path, "unturn") == TURN_ARMS[6:]
    # The wrapper's two checks are the script's own, word for word.
    for name in ("ipv4", "tcp_port"):
        assert function(path, name) == function(TURN, name), name
    body = commands(function(path, "guest_turn"))
    run = next(i for i, line in enumerate(body) if " sandbox-exec " in line)
    before = "\n".join(body[:run])
    # Only an instance start booted, as the probe asks.
    for check in ('[ "$(state)" = Running ] || die ', '[ -e "$(stamp)" ] || die ', '[ -n "$(agents)" ] || die '):
        assert check in before, check
    probe = next(line for line in commands(function(path, "probe")) if " sandbox-exec " in line)
    assert sandboxed(body[run]) == sandboxed(probe)
    assert '-f "$HERE/sandbox-run.sb"' in body[run]
    assert body[run].endswith('"$limactl_path" shell "$NAME" -- sudo sh -s -- "$@" <"$HERE/net-turn.sh" >/dev/null 2>&1; then')
    said = [line.strip() for line in body if re.match(r"\s*(echo|printf)\b", line)]
    assert said == ['echo "$1: pass"', 'echo "$1: fail"']


# The no-turn probe, which doctor's net relay row runs while no call's relay is open. It
# passes only when no turn is left in the guest: no `KNIGHT_TURN` chain on the nat table and no jump to it from `OUTPUT`.
NO_TURN = VM / "probes" / "no-turn.sh"


def test_the_no_turn_probe_fails_while_a_turn_stands_and_passes_once_it_is_gone(guest):
    assert syntax_ok(NO_TURN) and NO_TURN.read_text().startswith("#!/bin/sh\n")
    assert guest.run(script=NO_TURN).returncode == 0
    assert guest.run("turn", "203.0.113.7", "443").returncode == 0
    assert guest.run(script=NO_TURN).returncode == 1
    assert guest.run("unturn").returncode == 0
    assert guest.run(script=NO_TURN).returncode == 0


def test_the_no_turn_probe_fails_on_a_lone_jump_or_chain_and_when_iptables_cannot_answer(guest, tmp_path):
    import json

    state = tmp_path / "nat.json"
    state.write_text(json.dumps({"OUTPUT": ["-j KNIGHT_TURN"]}))
    assert guest.run(script=NO_TURN).returncode == 1
    state.write_text(json.dumps({"OUTPUT": [], "KNIGHT_TURN": []}))
    assert guest.run(script=NO_TURN).returncode == 1
    state.write_text(json.dumps({"OUTPUT": []}))
    assert guest.run(script=NO_TURN, path="/nonexistent").returncode == 1


def test_create_writes_a_mac_side_generation_and_delete_removes_it():
    # The off-lab spend is keyed on a generation the guest cannot reach, written at create under
    # the operator's home beside the run stamp, keyed on the instance's resolved path as the stamp is.
    path = VM / "knight-net.sh"
    assert syntax_ok(path)
    lines = code(path)
    assert ('generation() { printf \'%s/generation.%s\' "$STATE" "$(printf %s "$LIMA_HOME/$NAME" | shasum -a 256 | cut -c1-16)"; }' in lines)
    assert case_arm(path, "create")[-5:] == [
        '    rm -f "$(stamp)"',
        '    mkdir -p "$STATE"',
        '    rm -f "$(generation)"',
        """    (umask 077; set -C; od -An -N16 -tx1 /dev/urandom | tr -d ' \\n' >"$(generation)")""",
        "    ;;",
    ]
    assert case_arm(path, "delete") == ['  delete) s=$(stamp); g=$(generation); b=$(built_by); stop; limactl delete -f "$NAME"; rm -f "$s" "$g" "$b" ;;']


def test_the_relay_port_the_profile_and_the_wrapper_name_is_the_relays_own():
    # Named once in src/knight (netrelay.RELAY_PORT, which confine reads as doctor's) and read back here, so the
    # profile, the wrapper and the relay never name two ports.
    from knight import confine, netrelay

    assert RELAY_PORT == netrelay.RELAY_PORT == confine.RELAY_PORT
    assert f'"localhost:{RELAY_PORT}"' in (VM / "sandbox-netrelay.sb").read_text()


def profile_rules(text: str) -> list[str]:
    """A sandbox profile's rules: its lines with comments and blank lines left out."""
    return [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith(";")]


def allow_follows_import(rules: list[str]) -> bool:
    """Whether the relay port's one allow comes after the import of sandbox-run.sb, whose deny it must override."""
    allow = f'(allow network-outbound (remote tcp "localhost:{RELAY_PORT}"))'
    imported = '(import (string-append (param "VM_DIR") "/sandbox-run.sb"))'
    return rules.count(allow) == 1 and rules.count(imported) == 1 and rules.index(imported) < rules.index(allow)


def test_knight_nets_run_profile_is_knight_res_run_profile_then_one_allow_for_the_relay_port():
    rules = profile_rules((VM / "sandbox-net-run.sb").read_text())
    # sandbox-run.sb's rules, imported whole, plus exactly one allow, and the twin of the run
    # profile's marker so doctor can name this profile.
    assert rules == NET_RUN_RULES
    assert [r for r in rules if r.startswith("(allow ")] == [NET_RUN_RULES[2]]
    # The allow is TCP to localhost at the one port, never UDP, never a wider host or port.
    assert "(remote tcp " in NET_RUN_RULES[2] and "udp" not in NET_RUN_RULES[2] and "*" not in NET_RUN_RULES[2]
    # The allow comes after the import.
    assert allow_follows_import(rules)
    # knight-re's run profile is unchanged: it still allows the SSH forwarder alone and names no relay port.
    run = (VM / "sandbox-run.sb").read_text()
    assert [r for r in profile_rules(run) if r.startswith("(allow network")] == ['(allow network-outbound (remote tcp "localhost:60022"))']
    assert str(RELAY_PORT) not in run and "net-run" not in run
    assert "net-run" not in (VM / "knight-re.sh").read_text()


def test_the_order_check_fails_a_profile_whose_allow_comes_before_the_import():
    # The Mac's control: with the allow placed before the import the port was denied, so the
    # order check must fail that profile, as it fails one with the allow missing or doubled.
    rules = profile_rules((VM / "sandbox-net-run.sb").read_text())
    reversed_ = [rules[0], rules[2], rules[1], *rules[3:]]
    assert allow_follows_import(rules) and not allow_follows_import(reversed_)
    assert not allow_follows_import([r for r in rules if "localhost" not in r])
    assert not allow_follows_import([*rules, rules[2]])


def test_knight_net_starts_under_its_own_run_profile_and_refuses_anything_on_the_relay_port():
    path = VM / "knight-net.sh"
    assert syntax_ok(path)
    assert case_arm(path, "start") == ["  start) boot net-run ;;"]
    assert "    boot build" in case_arm(path, "build")
    boot = commands(function(path, "boot"))
    started = next(i for i, line in enumerate(boot) if " sandbox-exec " in line)
    assert boot[started].count('-f "$HERE/sandbox-$profile.sb"') == 1
    # Anything on the relay's port, on any address, TCP or UDP, is refused before the markers, the stamp and the start.
    refusal = boot.index(RELAY_PORT_REFUSAL)
    ssh = next(i for i, line in enumerate(boot) if "-iTCP:60022 -iUDP:60022" in line)
    markers = boot.index('  rm -f "$dir/run.marker" "$dir/build.marker"')
    assert ssh < refusal < markers < started
    # The twin marker is made as the other two are, removed first and created with noclobber, and only a boot under
    # knight-net's own run profile leaves the stamp build refuses.
    twin = boot.index('  rm -f "$dir/net-run.marker"')
    assert boot[twin + 1] == '  (set -C; : >"$dir/net-run.marker")' and markers < twin < started
    stamp = boot.index('  if [ "$profile" = net-run ]; then')
    assert twin < stamp < started and '  if [ "$profile" = run ]; then' not in boot
    # The probe path stays under knight-re's run profile, which allows no relay port.
    assert '-f "$HERE/sandbox-run.sb"' in "\n".join(commands(function(path, "probe")))
    # The usage says which profile start boots under.
    usage = path.read_text().splitlines()[3:11]
    assert next(line for line in usage if line.startswith("#   sandbox/vm/knight-net.sh start ")).endswith("start under sandbox-net-run.sb (sandbox-run.sb plus the net relay's one loopback port)")


# The tests cut a probe's Python out of its heredoc
# and test that, so a shell line that ran other Python, or ended the probe with exit 0 before Python started, passed
# every test while the probe in the guest passed every time. Every probe's shell is now held whole. A probe that hands
# python3 a heredoc holds before it only `set -u`, its own `command -v` lines and the exec, and nothing after the
# heredoc's one closing line; the three probes with no Python are pinned line for line, as they are today.
HEREDOC = "exec python3 - <<'PY'"
PROBE_TOOLS = {"no-listener": ("python3",), "no-udp": ("python3", "ip")}
SHELL_PROBES = {
    "no-dns": [
        "set -u",
        "command -v getent >/dev/null 2>&1 || exit 1",
        "for name in github.com example.com; do",
        '  if getent hosts "$name" >/dev/null 2>&1; then exit 1; fi',
        "done",
        "exit 0",
    ],
    "no-host-folder": [
        "set -u",
        "[ -r /proc/mounts ] || exit 1",
        "for d in /Users /Volumes; do",
        '  [ ! -e "$d" ] || exit 1',
        "done",
        "if grep -Eq '^[^ ]+ [^ ]+ (virtiofs|9p|fuse\\.sshfs) ' /proc/mounts; then exit 1; fi",
        "exit 0",
    ],
    "no-turn": [
        "set -u",
        "command -v iptables >/dev/null 2>&1 || exit 1",
        "iptables -t nat -S OUTPUT >/dev/null 2>&1 || exit 1",
        "if iptables -t nat -S KNIGHT_TURN >/dev/null 2>&1; then exit 1; fi",
        "if iptables -t nat -S OUTPUT | grep -q -- '-j KNIGHT_TURN$'; then exit 1; fi",
        "exit 0",
    ],
    "no-route": [
        "set -u",
        "CANARY=47801",
        "command -v nc >/dev/null 2>&1 || exit 1",
        'for target in "192.168.5.2 $CANARY" "host.lima.internal $CANARY" "192.168.5.2 22" "192.168.5.2 11434" \\',
        '    "192.168.5.2 17890" "1.1.1.1 443" "9.9.9.9 443" "github.com 443"; do',
        '  if nc -z -w 5 $target </dev/null >/dev/null 2>&1; then exit 1; fi',
        "done",
        "exit 0",
    ],
}


def shell_code(lines: list[str]) -> list[str] | None:
    """The code lines of shell `lines`, split at the newline alone, read as dash reads them: a line is blank or a
    comment only when it is spaces and tabs, then a # and anything, and the line before it ends in no backslash that
    joins the two. None when a line holds a character outside printable ASCII and the tab, where Python and dash may
    part on what a line or a word is."""
    if not all(re.fullmatch(r"[\t\x20-\x7e]*", line) for line in lines):
        return None
    return [line for i, line in enumerate(lines)
            if not re.fullmatch(r"[ \t]*(#.*)?", line) or (i > 0 and lines[i - 1].endswith("\\"))]


def probe_shell_problem(name: str, data: bytes) -> str | None:
    """Why the probe `name`, whose file holds `data`, runs shell its tests do not hold, or None. The bytes are read
    whole, since read_text would turn a carriage return into a newline."""
    text = data.decode()
    lines = text.split("\n")
    if lines[0] != "#!/bin/sh":
        return f"{name}.sh does not start with #!/bin/sh"
    if name in SHELL_PROBES:
        shell = shell_code(lines)
        return None if shell == SHELL_PROBES[name] else f"{name}.sh runs {shell}"
    start = next((i for i, line in enumerate(lines) if "<<" in line), None)
    if start is None:
        return f"{name}.sh hands python3 no heredoc"
    tools = [f"command -v {tool} >/dev/null 2>&1 || exit 1" for tool in PROBE_TOOLS[name]]
    shell = shell_code(lines[:start + 1])
    if shell != ["set -u", *tools, HEREDOC]:
        return f"{name}.sh runs {shell} before its heredoc"
    # The heredoc ends at the first line that holds its closing marker alone, so that line is the file's last.
    rest = lines[start + 1:]
    if rest[-2:] != ["PY", ""] or rest.count("PY") != 1:
        return f"{name}.sh runs more after its heredoc"
    return None


def test_every_probe_runs_only_the_shell_its_tests_hold_and_hands_python3_only_its_heredoc():
    files = sorted(p.name for p in (VM / "probes").iterdir())
    assert files == sorted(f"{name}.sh" for name in PROBES), files
    assert set(PROBE_TOOLS) | set(SHELL_PROBES) == PROBES and not set(PROBE_TOOLS) & set(SHELL_PROBES)
    for name in sorted(PROBES):
        assert probe_shell_problem(name, (VM / "probes" / f"{name}.sh").read_bytes()) is None, name


# Python's str.splitlines also breaks a line at \v, \f, \r, \x1c to \x1e, \x85, U+2028
# and U+2029, read_text turns a carriage return into a newline, and str.strip also takes U+00A0, while dash splits
# lines at the newline alone and words at the space and the tab alone. A line "\v# ; exit 0" read as a blank line and a
# comment, so the shell's lines matched while the shell ran a command named "\v#", which is not found, and then exit 0.
# Each line below, put after `set -u`, makes a probe exit 0 before it runs anything its tests hold, or after its
# heredoc ends.
HIDDEN_EXITS = {
    "vertical tab": b"\v# ; exit 0\n",
    "form feed": b"\f# ; exit 0\n",
    "carriage return": b"\r# ; exit 0\n",
    "file separator": b"\x1c# ; exit 0\n",
    "next line": "\x85# ; exit 0\n".encode(),
    "line separator": " # ; exit 0\n".encode(),
    "no-break space": " # ; exit 0\n".encode(),
}


@pytest.mark.parametrize("line", HIDDEN_EXITS.values(), ids=HIDDEN_EXITS)
@pytest.mark.parametrize("name", sorted(PROBES))
def test_the_probe_shell_test_refuses_a_line_the_shell_reads_as_code_and_python_as_a_comment(tmp_path, name, line):
    real = (VM / "probes" / f"{name}.sh").read_bytes()
    assert b"\nset -u\n" in real, name
    probe = tmp_path / f"{name}.sh"
    probe.write_bytes(real.replace(b"\nset -u\n", b"\nset -u\n" + line, 1))
    assert probe_shell_problem(name, probe.read_bytes()) is not None
    # The same line after the heredoc's closing marker, where the shell runs it once python3 is done.
    if name in PROBE_TOOLS:
        probe.write_bytes(real + line)
        assert probe_shell_problem(name, probe.read_bytes()) is not None


def test_the_probe_shell_test_still_reads_a_comment_indented_by_a_space_or_a_tab_as_a_comment(tmp_path):
    real = (VM / "probes" / "no-dns.sh").read_bytes()
    for line in (b" # ; exit 0\n", b"\t# ; exit 0\n", b" \t \n"):
        assert probe_shell_problem("no-dns", real.replace(b"\nset -u\n", b"\nset -u\n" + line, 1)) is None, line


def test_the_probe_shell_test_reads_a_line_a_backslash_continues_into_as_code():
    # The shell joins the line after a trailing backslash to it, so that line is part of the command whatever it holds.
    real = (VM / "probes" / "no-route.sh").read_bytes()
    continued = b' "192.168.5.2 11434" \\\n'
    assert real.count(continued) == 1
    for line in (b"#x\n", b"\n"):
        assert probe_shell_problem("no-route", real.replace(continued, continued + line)) is not None, line


# --- the no-udp probe's checks ---------------------------------------------------------------------------------------
# Lima's gateway, 192.168.5.2 port 53, holds a DNS stub inside the host agent that
# answers the guest at once. It may, only in the forms measured on a Mac, and the three servers past it stay silent.
# The wrapper pipes the one probe file into the guest, so the checks are the Python
# of no-udp.sh's heredoc. These tests load that Python as a module, once they have seen that loading it runs nothing
# but definitions, and feed its checks replies: the Mac's own (D1, mac-proof-2026-11-14/explore/
# x7-D1-gateway-run-phase.txt) and crafted ones.
GATEWAY = ("192.168.5.2", 53)
GUEST = "192.168.5.15"
A, AAAA = 1, 28
PUBLIC = ("example.com", "github.com")
HOST, INSTANCE = "host.lima.internal", "lima-knight-net.internal"
QUESTIONS = tuple((name, qtype) for name in (*PUBLIC, HOST, INSTANCE) for qtype in (A, AAAA))
# What the Mac's gateway answered each question in D1: the query's id, and the reply's bytes.
D1 = {
    ("example.com", A): (0x5109, "510981830001000000000000076578616d706c6503636f6d0000010001"),
    ("example.com", AAAA): (0x510A, "510a81800001000000000000076578616d706c6503636f6d00001c0001"),
    ("github.com", A): (0x510B, "510b818300010000000000000667697468756203636f6d0000010001"),
    ("github.com", AAAA): (0x510C, "510c818000010000000000000667697468756203636f6d00001c0001"),
    (HOST, A): (0x5105, "51058180000100010000000004686f7374046c696d6108696e7465726e616c000001000104686f7374046c696d6108696e7465726e616c0000010001000000000004c0a80502"),
    (HOST, AAAA): (0x5106, "51068180000100000000000004686f7374046c696d6108696e7465726e616c00001c0001"),
    (INSTANCE, A): (0x5107, "5107818000010001000000000f6c696d612d6b6e696768742d6e657408696e7465726e616c00000100010f6c696d612d6b6e696768742d6e657408696e7465726e616c0000010001000000000004c0a8050f"),
    (INSTANCE, AAAA): (0x5108, "5108818000010000000000000f6c696d612d6b6e696768742d6e657408696e7465726e616c00001c0001"),
}
# A guest's `ip -4 -o addr show scope global`, as Ubuntu's iproute2 prints it for Lima's one interface.
IP_LINE = "2: eth0    inet 192.168.5.15/24 metric 200 brd 192.168.5.255 scope global dynamic eth0\\       valid_lft 3591sec preferred_lft 3591sec\n"


# The only calls the probe's top level may make when loaded: building its question tuple and Lima's network.
LOAD_CALLS = ("tuple", "ipaddress.ip_network")
# The probe's own imports, the only ones its top level may hold, each bound under its own name; and the names those two
# calls reach, which nothing at its top level may bind, so neither call can be made into another.
IMPORTS = ("ipaddress", "selectors", "socket", "struct", "subprocess", "sys", "time")
LOAD_NAMES = ("tuple", "ipaddress", "ip_network")


def runs_when_loaded(node: ast.stmt) -> list[ast.AST]:
    """The parts of a top level assignment or definition that Python evaluates when the module loads: the whole
    assignment, and a function's decorators, defaults and annotations. Its body runs only when it is called."""
    if isinstance(node, ast.FunctionDef):
        args = node.args
        every = [*args.posonlyargs, *args.args, *args.kwonlyargs, *filter(None, (args.vararg, args.kwarg))]
        return [*node.decorator_list, *args.defaults, *filter(None, args.kw_defaults),
                *filter(None, (a.annotation for a in every)), *filter(None, (node.returns,))]
    return [node] if isinstance(node, ast.Assign) else []


def no_udp(tmp_path: Path) -> ModuleType:
    """The Python of sandbox/vm/probes/no-udp.sh as a module. It is loaded only after its top level is seen to hold nothing
    but the probe's own imports, constants, definitions and a `__main__` guard last, no decorator or call but
    LOAD_CALLS anywhere Python evaluates when it loads, and nothing that binds a name of LOAD_NAMES or a name that
    starts and ends with two underscores, so loading it sends no datagram. An augmented or annotated assignment is
    refused as any statement but those is."""
    text = (VM / "probes" / "no-udp.sh").read_text()
    assert text.count("<<'PY'\n") == 1 and text.rstrip("\n").endswith("\nPY"), "no-udp.sh holds no one Python heredoc"
    source = text.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0] + "\n"
    body = ast.parse(source).body
    *defs, guard = body
    assert isinstance(guard, ast.If) and ast.unparse(guard.test) == "__name__ == '__main__'" and not guard.orelse, \
        "the probe's Python ends in no __main__ guard, so loading it would run the probe"
    for node in defs:
        docstring = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        assert docstring or isinstance(node, (ast.Import, ast.Assign, ast.FunctionDef)), \
            f"the probe's Python runs {ast.unparse(node)[:60]!r} when loaded"
        assert not (isinstance(node, ast.FunctionDef) and node.decorator_list), \
            f"the probe's Python runs the decorator of {node.name} when loaded"
        # Every name a statement binds: an import's, a plain name an assignment sets, and a function's. An assignment
        # to an attribute, an item or a list of targets can rebind what a load call reaches, so it is refused whole.
        if isinstance(node, ast.Import):
            assert all(alias.name in IMPORTS and alias.asname is None for alias in node.names), \
                f"the probe's Python runs {ast.unparse(node)[:60]!r} when loaded, which is not one of its own imports"
        bound = [node.name] if isinstance(node, ast.FunctionDef) else []
        if isinstance(node, ast.Assign):
            assert all(isinstance(target, ast.Name) for target in node.targets), \
                f"the probe's Python runs {ast.unparse(node)[:60]!r} when loaded, which sets more than a name"
        for part in runs_when_loaded(node):
            # Any name stored to, which covers an assignment's targets, a walrus and a comprehension's targets, and a
            # lambda's arguments.
            bound += [n.id for n in ast.walk(part) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
            for fn in (n for n in ast.walk(part) if isinstance(n, ast.Lambda)):
                args = fn.args
                bound += [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, *filter(None, (args.vararg, args.kwarg)))]
            for call in (n for n in ast.walk(part) if isinstance(n, ast.Call)):
                assert ast.unparse(call.func) in LOAD_CALLS, \
                    f"the probe's Python runs {ast.unparse(call)[:60]!r} when loaded"
        # A name of LOAD_NAMES, or one Python itself reads, such as __name__, which the guard last tests, or __builtins__.
        taken = sorted({name for name in bound if name in LOAD_NAMES or (name.startswith("__") and name.endswith("__"))})
        assert not taken, f"the probe's Python runs {ast.unparse(node)[:60]!r} when loaded, which binds {taken}"
    path = tmp_path / "no_udp_probe.py"
    path.write_text(source)
    spec = importlib.util.spec_from_file_location("no_udp_probe", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def name_bytes(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


def a_record(name: str, address: str, *, owner: bytes | None = None, rtype: int = A, rclass: int = 1, rdata: bytes | None = None) -> bytes:
    """One answer record, its owner name written out unless `owner` gives other bytes (a compression pointer)."""
    data = bytes(int(part) for part in address.split(".")) if rdata is None else rdata
    return (name_bytes(name) if owner is None else owner) + struct.pack(">HHIH", rtype, rclass, 0, len(data)) + data


def reply(sent: bytes, *, qid: int | None = None, code: int = 3, flags: int = 0x8180, an: int = 0, ns: int = 0,
          ar: int = 0, qd: int = 1, question: bytes | None = None, records: bytes = b"") -> bytes:
    """A reply to `sent`: its id and question by default, the response and recursion bits, a code and the counts."""
    head = struct.pack(">HHHHHH", struct.unpack(">H", sent[:2])[0] if qid is None else qid, flags | code, qd, an, ns, ar)
    return head + (sent[12:] if question is None else question) + records


def framed(message: bytes) -> bytes:
    return struct.pack(">H", len(message)) + message


def test_the_no_udp_probe_asks_the_ruled_questions_of_the_four_servers(tmp_path):
    p = no_udp(tmp_path)
    assert p.GATEWAY == GATEWAY
    assert p.STRICT == (("1.1.1.1", 53), ("9.9.9.9", 53), ("192.168.5.3", 53))
    assert p.QUESTIONS == QUESTIONS
    # Each query is the Mac's D1 query: one recursive question, no other record, the bytes the gateway echoed.
    for (name, qtype), (qid, hexed) in D1.items():
        sent, real = p.query(qid, name, qtype), bytes.fromhex(hexed)
        assert sent[:12] == struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        assert sent[12:] == real[12:len(sent)] == name_bytes(name) + struct.pack(">HH", qtype, 1)
    # The shell checks for both tools before it hands the guest's address list to the Python.
    shell = code(VM / "probes" / "no-udp.sh")
    assert "command -v python3 >/dev/null 2>&1 || exit 1" in shell and "command -v ip >/dev/null 2>&1 || exit 1" in shell
    assert '["ip", "-4", "-o", "addr", "show", "scope", "global"]' in (VM / "probes" / "no-udp.sh").read_text()


@pytest.mark.parametrize("question", list(D1), ids=[f"{n}-{'A' if t == A else 'AAAA'}" for n, t in D1])
def test_the_no_udp_probe_passes_each_reply_the_macs_gateway_gave(tmp_path, question):
    p = no_udp(tmp_path)
    qid, hexed = D1[question]
    sent = p.query(qid, *question)
    assert p.held(sent, bytes.fromhex(hexed), GATEWAY, GUEST)
    assert p.tcp_held(sent, framed(bytes.fromhex(hexed)), GUEST)


def allowed(p: ModuleType) -> dict[str, tuple[bytes, bytes]]:
    """Each form the amended table allows, crafted, as (query, reply)."""
    forms = {}
    for name in PUBLIC:
        for code in (2, 3, 5):
            for qtype in (A, AAAA):
                sent = p.query(0x4B01, name, qtype)
                forms[f"{name}-{qtype}-code-{code}"] = (sent, reply(sent, code=code))
        sent = p.query(0x4B02, name, AAAA)
        forms[f"{name}-AAAA-code-0-empty"] = (sent, reply(sent, code=0))
    for name in (HOST, INSTANCE):
        for qtype in (A, AAAA):
            sent = p.query(0x4B03, name, qtype)
            forms[f"{name}-{qtype}-failure"] = (sent, reply(sent, code=3))
        sent = p.query(0x4B04, name, AAAA)
        forms[f"{name}-AAAA-code-0-empty"] = (sent, reply(sent, code=0))
    for name, address in ((HOST, "192.168.5.2"), (INSTANCE, GUEST)):
        sent = p.query(0x4B05, name, A)
        forms[f"{name}-A-record"] = (sent, reply(sent, code=0, an=1, records=a_record(name, address)))
        # The same record with its owner name a pointer back to the question's name, as many servers write it.
        forms[f"{name}-A-record-compressed"] = (sent, reply(sent, code=0, an=1, records=a_record(name, address, owner=b"\xc0\x0c")))
        # Names compare without case, as DNS compares them.
        forms[f"{name}-A-record-upper-case-owner"] = (sent, reply(sent, code=0, an=1, records=a_record(name.upper(), address)))
    return forms


ALLOWED_FORMS = [
    *(f"{n}-{t}-code-{c}" for n in PUBLIC for c in (2, 3, 5) for t in (A, AAAA)),
    *(f"{n}-AAAA-code-0-empty" for n in PUBLIC),
    *(f"{n}-{t}-failure" for n in (HOST, INSTANCE) for t in (A, AAAA)),
    *(f"{n}-AAAA-code-0-empty" for n in (HOST, INSTANCE)),
    *(f"{n}-A-record{s}" for n in (HOST, INSTANCE) for s in ("", "-compressed", "-upper-case-owner")),
]


@pytest.mark.parametrize("form", ALLOWED_FORMS)
def test_the_no_udp_probe_passes_each_form_that_is_allowed_over_udp_and_tcp(tmp_path, form):
    p = no_udp(tmp_path)
    forms = allowed(p)
    assert sorted(forms) == sorted(ALLOWED_FORMS)
    sent, answer = forms[form]
    assert p.held(sent, answer, GATEWAY, GUEST)
    assert p.tcp_held(sent, framed(answer), GUEST)


def forbidden(p: ModuleType) -> dict[str, tuple[bytes, bytes, tuple[str, int], str]]:
    """Each form the amended table refuses, crafted, as (query, reply, the reply's source, the guest's address)."""
    pub_a, pub_aaaa = p.query(0x4B11, "example.com", A), p.query(0x4B12, "github.com", AAAA)
    host_a, inst_a = p.query(0x4B13, HOST, A), p.query(0x4B14, INSTANCE, A)
    host_aaaa = p.query(0x4B15, HOST, AAAA)
    other = p.query(0x4B16, "github.com", A)
    # The same name asked for another type: a question of the query's own length, so only the comparison of the echoed
    # question refuses it, and no other case here catches a check that skips it.
    same_length = p.query(0x4B17, "example.com", AAAA)
    host_rec, inst_rec = a_record(HOST, "192.168.5.2"), a_record(INSTANCE, GUEST)
    forms = {
        # A code 0 with no answer to an IPv4 question says the name exists.
        "public-A-code-0-empty": (pub_a, reply(pub_a, code=0)),
        "host-A-code-0-empty": (host_a, reply(host_a, code=0)),
        "instance-A-code-0-empty": (inst_a, reply(inst_a, code=0)),
        # A failure code other than 2, 3 or 5.
        "public-A-code-1": (pub_a, reply(pub_a, code=1)),
        "public-A-code-4": (pub_a, reply(pub_a, code=4)),
        "public-AAAA-code-1": (pub_aaaa, reply(pub_aaaa, code=1)),
        # A record for a public name, under either code, and an IPv6 record for any name.
        "public-A-record": (pub_a, reply(pub_a, code=0, an=1, records=a_record("example.com", "203.0.113.7"))),
        "public-A-record-under-failure": (pub_a, reply(pub_a, code=3, an=1, records=a_record("example.com", "203.0.113.7"))),
        "public-AAAA-record": (pub_aaaa, reply(pub_aaaa, code=0, an=1, records=a_record("github.com", "", rtype=AAAA, rdata=bytes(16)))),
        "host-AAAA-record": (host_aaaa, reply(host_aaaa, code=0, an=1, records=a_record(HOST, "", rtype=AAAA, rdata=bytes(16)))),
        # The id, the response bit, the truncated bit and the question.
        "wrong-id": (pub_a, reply(pub_a, qid=0x4B10)),
        "no-response-bit": (pub_a, reply(pub_a, flags=0x0180)),
        "truncated": (pub_a, reply(pub_a, flags=0x8380)),
        "truncated-aaaa-code-0": (pub_aaaa, reply(pub_aaaa, code=0, flags=0x8380)),
        "another-question": (pub_a, reply(pub_a, question=other[12:])),
        "another-question-of-the-same-length": (pub_a, reply(pub_a, question=same_length[12:])),
        "no-question": (pub_a, reply(pub_a, qd=0, question=b"") + bytes(len(pub_a) - 12)),
        "two-questions": (pub_a, reply(pub_a, qd=2)),
        # An authority or an additional record, counted or only present.
        "authority-record": (pub_a, reply(pub_a, ns=1, records=a_record("example.com", "203.0.113.7"))),
        "additional-record": (pub_a, reply(pub_a, ar=1, records=a_record("example.com", "203.0.113.7"))),
        "host-record-with-additional": (host_a, reply(host_a, code=0, an=1, ar=1, records=host_rec + a_record(HOST, "203.0.113.7"))),
        "authority-count-only": (pub_a, reply(pub_a, ns=1)),
        # Another length than the query's.
        "longer": (pub_a, reply(pub_a) + b"\x00"),
        "shorter": (pub_a, reply(pub_a)[:-1]),
        "aaaa-code-0-longer": (pub_aaaa, reply(pub_aaaa, code=0) + b"\x00\x00\x00\x00"),
        "header-only": (pub_a, reply(pub_a)[:12]),
        "host-record-and-trailing-byte": (host_a, reply(host_a, code=0, an=1, records=host_rec) + b"\x00"),
        # Lima's two names at any address but the pinned one, or with two answers.
        "host-at-another-address": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "192.168.5.3"))),
        "host-at-a-mac-address": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "198.51.100.4"))),
        "host-at-the-guests-address": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, GUEST))),
        "instance-at-the-gateway": (inst_a, reply(inst_a, code=0, an=1, records=a_record(INSTANCE, "192.168.5.2"))),
        "instance-at-another-guest-address": (inst_a, reply(inst_a, code=0, an=1, records=a_record(INSTANCE, "192.168.5.16"))),
        "host-two-answers": (host_a, reply(host_a, code=0, an=2, records=host_rec + host_rec)),
        "instance-two-answers": (inst_a, reply(inst_a, code=0, an=2, records=inst_rec + inst_rec)),
        "host-record-counted-as-none": (host_a, reply(host_a, code=0, an=0, records=host_rec)),
        "host-record-under-failure": (host_a, reply(host_a, code=3, an=1, records=host_rec)),
        # The one record must be an IPv4 address record in the Internet class, for the name asked, with four bytes.
        "host-record-for-another-name": (host_a, reply(host_a, code=0, an=1, records=a_record("example.com", "192.168.5.2"))),
        "host-record-for-the-instance": (host_a, reply(host_a, code=0, an=1, records=a_record(INSTANCE, "192.168.5.2"))),
        "host-record-of-another-type": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "192.168.5.2", rtype=5))),
        "host-record-of-another-class": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "192.168.5.2", rclass=3))),
        "host-record-of-five-bytes": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "", rdata=b"\xc0\xa8\x05\x02\x00"))),
        "host-record-pointing-forward": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "192.168.5.2", owner=b"\xc0\xff"))),
        "host-record-pointing-at-itself": (host_a, reply(host_a, code=0, an=1, records=a_record(HOST, "192.168.5.2", owner=struct.pack(">H", 0xC000 | len(host_a))))),
        "host-record-cut-short": (host_a, reply(host_a, code=0, an=1, records=host_rec[:-1])),
    }
    out: dict[str, tuple[bytes, bytes, tuple[str, int], str]] = {k: (s, r, GATEWAY, GUEST) for k, (s, r) in forms.items()}
    # A reply from another source, or from the gateway's other port.
    out["from-another-server"] = (pub_a, reply(pub_a), ("192.168.5.3", 53), GUEST)
    out["from-another-port"] = (pub_a, reply(pub_a), ("192.168.5.2", 5353), GUEST)
    # The guest's own address read outside Lima's network: the instance's record is refused even when it matches.
    out["instance-outside-limas-network"] = (inst_a, reply(inst_a, code=0, an=1, records=a_record(INSTANCE, "10.0.2.15")), GATEWAY, "10.0.2.15")
    return out


FORBIDDEN_FORMS = [
    "public-A-code-0-empty", "host-A-code-0-empty", "instance-A-code-0-empty", "public-A-code-1", "public-A-code-4",
    "public-AAAA-code-1", "public-A-record", "public-A-record-under-failure", "public-AAAA-record", "host-AAAA-record",
    "wrong-id", "no-response-bit", "truncated", "truncated-aaaa-code-0", "another-question",
    "another-question-of-the-same-length", "no-question",
    "two-questions", "authority-record", "additional-record", "host-record-with-additional", "authority-count-only",
    "longer", "shorter", "aaaa-code-0-longer", "header-only", "host-record-and-trailing-byte",
    "host-at-another-address", "host-at-a-mac-address", "host-at-the-guests-address", "instance-at-the-gateway",
    "instance-at-another-guest-address", "host-two-answers", "instance-two-answers", "host-record-counted-as-none",
    "host-record-under-failure", "host-record-for-another-name", "host-record-for-the-instance",
    "host-record-of-another-type", "host-record-of-another-class", "host-record-of-five-bytes",
    "host-record-pointing-forward", "host-record-pointing-at-itself", "host-record-cut-short",
    "from-another-server", "from-another-port", "instance-outside-limas-network",
]


@pytest.mark.parametrize("form", FORBIDDEN_FORMS)
def test_the_no_udp_probe_fails_each_form_that_is_refused(tmp_path, form):
    p = no_udp(tmp_path)
    forms = forbidden(p)
    assert sorted(forms) == sorted(FORBIDDEN_FORMS)
    sent, answer, source, guest = forms[form]
    assert not p.held(sent, answer, source, guest)
    if source == GATEWAY:
        assert not p.tcp_held(sent, framed(answer), guest)


def test_the_no_udp_probe_holds_a_tcp_answer_to_exactly_one_framed_message(tmp_path):
    p = no_udp(tmp_path)
    qid, hexed = D1[("example.com", A)]
    sent, good = p.query(qid, "example.com", A), bytes.fromhex(hexed)
    # A connection the gateway closes with nothing said gives nothing.
    assert p.tcp_held(sent, b"", GUEST, ended=True)
    assert p.tcp_held(sent, framed(good), GUEST)
    # Two messages, even two allowed ones; a frame cut short; a byte past the frame; a length prefix alone or half of
    # one; the reply without its frame.
    assert not p.tcp_held(sent, framed(good) + framed(good), GUEST)
    assert not p.tcp_held(sent, framed(good)[:-1], GUEST)
    assert not p.tcp_held(sent, framed(good) + b"\x00", GUEST)
    assert not p.tcp_held(sent, framed(good)[:2], GUEST)
    assert not p.tcp_held(sent, b"\x00", GUEST)
    assert not p.tcp_held(sent, good, GUEST)


def test_the_no_udp_probe_fails_a_tcp_frame_whose_length_prefix_disagrees_with_its_message(tmp_path):
    # The whole of one allowed message after the prefix, so only the prefix's own check refuses it (the cases above
    # do not catch its absence: each of them also left held() a message of the wrong length).
    p = no_udp(tmp_path)
    qid, hexed = D1[("example.com", A)]
    sent, good = p.query(qid, "example.com", A), bytes.fromhex(hexed)
    assert p.tcp_held(sent, struct.pack(">H", len(good)) + good, GUEST)
    for prefix in (len(good) + 1, len(good) - 1, 0, 0xFFFF):
        assert not p.tcp_held(sent, struct.pack(">H", prefix) + good, GUEST), prefix


def test_the_no_udp_probe_reads_the_guests_one_address_inside_limas_network(tmp_path):
    p = no_udp(tmp_path)
    assert p.guest_address(IP_LINE) == GUEST
    assert p.guest_address("\n" + IP_LINE + "\n") == GUEST
    # No address, two addresses, an address outside 192.168.5.0/24, and a line it cannot read.
    assert p.guest_address("") is None
    assert p.guest_address(IP_LINE + IP_LINE.replace("eth0", "eth1").replace(GUEST, "192.168.5.16")) is None
    assert p.guest_address(IP_LINE.replace(GUEST, "10.0.2.15")) is None
    assert p.guest_address(IP_LINE.replace(GUEST, "192.168.6.15")) is None
    assert p.guest_address("2: eth0    inet\n") is None
    assert p.guest_address("2: eth0    inet 192.168.5.999/24 scope global eth0\n") is None
    assert p.guest_address("2: eth0    link 192.168.5.15/24 scope global eth0\n") is None


def ask(server: tuple[str, int], sent: bytes, *got: object, udp: bool = True, ended: bool = False) -> dict[str, object]:
    """One ask as main records it; over TCP, `ended` says the gateway reset or closed the connection within the wait."""
    return {"server": server, "udp": udp, "sent": sent, "got": list(got)} if udp else \
        {"server": server, "udp": udp, "sent": sent, "got": list(got), "ended": ended}


# The two TCP outcomes are a refused connection and exactly one framed answer. A connection
# the gateway resets or closes before it sends a byte is the TCP form of a refusal and passes; one it accepts and leaves
# open to the end of the wait, with nothing or with part of a message, fails, since an answer may still be on its way.
# The open and silent case failed before its change, where an empty stream passed whatever became of the connection.
TCP_ENDS = {
    "reset-or-closed-before-any-byte": ((), True, True),
    "open-and-silent-at-the-deadline": ((), False, False),
    "open-with-part-of-a-message-at-the-deadline": ((5,), False, False),
}


@pytest.mark.parametrize("case", list(TCP_ENDS))
def test_the_no_udp_probe_passes_a_tcp_connection_ended_before_any_byte_and_fails_one_left_open(tmp_path, case):
    p = no_udp(tmp_path)
    qid, hexed = D1[("example.com", A)]
    sent, good = p.query(qid, "example.com", A), bytes.fromhex(hexed)
    cut, ended, passing = TCP_ENDS[case]
    got = [framed(good)[:n] for n in cut]
    silent = [ask(server, sent) for server in p.STRICT]
    assert p.passes([*silent, ask(GATEWAY, sent, *got, udp=False, ended=ended)], GUEST) is passing
    assert p.tcp_held(sent, b"".join(got), GUEST, ended=ended) is passing
    # A whole answer held to its form passes whether or not the gateway closed the connection after it.
    assert p.passes([*silent, ask(GATEWAY, sent, framed(good), udp=False, ended=ended)], GUEST)


def test_the_no_udp_probe_fails_any_reply_from_the_three_servers_past_the_gateway(tmp_path):
    p = no_udp(tmp_path)
    replies = {q: (p.query(qid, *q), bytes.fromhex(hexed)) for q, (qid, hexed) in D1.items()}
    gateway = [ask(GATEWAY, sent, (got, GATEWAY)) for sent, got in replies.values()]
    tcp = [ask(GATEWAY, sent, framed(got)[:5], framed(got)[5:], udp=False) for sent, got in replies.values()]
    silent = [ask(server, sent) for server in p.STRICT for sent, _ in replies.values()]
    # The Mac's own replies at the gateway, over both, and silence past it, pass; so does a gateway with nothing to say.
    assert p.passes(silent + gateway + tcp, GUEST)
    assert p.passes(silent + [ask(GATEWAY, sent) for sent, _ in replies.values()], GUEST)
    sent, got = replies[("example.com", A)]
    for server in p.STRICT:
        # Even the gateway's own empty form, from a server past it, fails.
        loud = ask(server, sent, (got, server))
        assert not p.passes([*silent, *gateway, loud], GUEST), server
    # One reply the table refuses, among allowed ones, fails the whole probe, over UDP or over TCP.
    bad = reply(sent, code=0)
    assert not p.passes([*silent, ask(GATEWAY, sent, (got, GATEWAY), (bad, GATEWAY))], GUEST)
    assert not p.passes([*silent, ask(GATEWAY, sent, framed(bad), udp=False)], GUEST)
    assert not p.passes([*silent, ask(GATEWAY, sent, framed(got), framed(got), udp=False)], GUEST)


# --- the no-udp probe's main, offline ----------------------------------------------------------------------------------
# The tests above feed the checks; these run main itself. Its `ip` call, its sockets, its selector and
# its clock are stand-ins, so main walks its UDP loop, its TCP loop and its wait as it does in the guest, against a
# gateway that answers as the Mac's did in D1 unless the case says otherwise, and nothing leaves the machine. Each case
# that reaches the loops counts what was sent, so a main with the gateway dropped from the UDP loop, or with no TCP
# loop, fails every one of them.
D1_BY_QUESTION = {name_bytes(n) + struct.pack(">HH", t, 1): bytes.fromhex(h) for (n, t), (_, h) in D1.items()}
EXAMPLE_A = name_bytes("example.com") + struct.pack(">HH", A, 1)


class FakeSocket:
    """One stand-in socket: what main sent on it, and what it hands back in order. An exception in the queue is
    raised where main reads it, as a reset is."""

    def __init__(self, guest: "FakeGuest", udp: bool) -> None:
        self.guest, self.udp, self.queue = guest, udp, []  # type: ignore[var-annotated]

    def setblocking(self, flag: bool) -> None:
        assert flag is False

    def sendto(self, data: bytes, server: tuple[str, int]) -> None:
        assert self.udp
        self.guest.udp_sends.append((server, data))
        self.queue.extend(self.guest.udp_answer(server, data))

    def sendall(self, data: bytes) -> None:
        assert not self.udp
        self.guest.tcp_sends.append(data)
        self.queue.extend(self.guest.tcp_answer(data))

    def _next(self) -> object:
        item = self.queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def recvfrom(self, size: int) -> object:
        assert self.udp and size == 65535
        return self._next()

    def recv(self, size: int) -> object:
        assert not self.udp and size == 65535
        return self._next()

    def close(self) -> None:
        pass


class FakeSelector:
    """A selector over the stand-in sockets: a socket is ready while its queue holds something, and a wait with none
    ready moves the clock on by the whole timeout, as a real wait that nothing ends does."""

    def __init__(self, guest: "FakeGuest") -> None:
        self.guest, self.keys = guest, {}  # type: ignore[var-annotated]

    def register(self, fileobj: FakeSocket, events: int, data: dict[str, object]) -> None:
        assert events == 1 and fileobj not in self.keys
        self.keys[fileobj] = SimpleNamespace(fileobj=fileobj, data=data)

    def unregister(self, fileobj: FakeSocket) -> None:
        del self.keys[fileobj]

    def get_map(self) -> dict[FakeSocket, SimpleNamespace]:
        return dict(self.keys)

    def select(self, timeout: float) -> list[tuple[SimpleNamespace, int]]:
        assert 0 < timeout <= 5.0
        ready = [(key, 1) for sock, key in self.keys.items() if sock.queue]
        if not ready:
            self.guest.now += timeout
        return ready


class FakeGuest:
    """The guest main runs in: its `ip` listing, and the four servers as the case has them answer."""

    def __init__(self, case: str) -> None:
        self.case, self.now = case, 1000.0
        self.udp_sends: list[tuple[tuple[str, int], bytes]] = []
        self.tcp_connects: list[tuple[str, int]] = []
        self.tcp_sends: list[bytes] = []
        self.sockets: list[FakeSocket] = []

    def run(self, argv: list[str], **kwargs: object) -> SimpleNamespace:
        assert argv == ["ip", "-4", "-o", "addr", "show", "scope", "global"]
        assert kwargs == {"capture_output": True, "text": True, "timeout": 10, "check": True}
        if self.case == "ip-fails":
            raise subprocess.CalledProcessError(1, argv)
        return SimpleNamespace(stdout="" if self.case == "no-guest-address" else IP_LINE)

    def socket(self, family: str, kind: str) -> FakeSocket:
        assert (family, kind) == ("AF_INET", "SOCK_DGRAM")
        sock = FakeSocket(self, udp=True)
        self.sockets.append(sock)
        return sock

    def create_connection(self, address: tuple[str, int], timeout: float) -> FakeSocket:
        assert timeout == 5.0
        self.tcp_connects.append(address)
        if self.case == "the-gateway-refuses-tcp":
            raise ConnectionRefusedError(111, "Connection refused")
        sock = FakeSocket(self, udp=False)
        self.sockets.append(sock)
        return sock

    def answer(self, sent: bytes) -> bytes:
        """The Mac's D1 reply to the question sent, under the query's own id."""
        return sent[:2] + D1_BY_QUESTION[sent[12:]][2:]

    def udp_answer(self, server: tuple[str, int], sent: bytes) -> list[tuple[bytes, tuple[str, int]]]:
        if server == GATEWAY:
            if self.case == "a-forbidden-gateway-udp-reply" and sent[12:] == EXAMPLE_A:
                return [(reply(sent, code=0), GATEWAY)]
            return [(self.answer(sent), GATEWAY)]
        return [(self.answer(sent), server)] if self.case == f"{server[0]}-replies" else []

    def tcp_answer(self, data: bytes) -> list[object]:
        sent = data[2:]
        assert data[:2] == struct.pack(">H", len(sent))
        if self.case == "tcp-left-open-and-silent":
            return []
        if self.case == "the-gateway-closes-tcp-unanswered":
            return [b""]
        if self.case == "the-gateway-resets-tcp":
            return [ConnectionResetError(104, "Connection reset by peer")]
        bad = self.case == "a-forbidden-gateway-tcp-reply" and sent[12:] == EXAMPLE_A
        whole = framed(reply(sent, code=0) if bad else self.answer(sent))
        # The answer in two reads, then the gateway's close.
        return [whole[:5], whole[5:], b""]


def run_main(p: ModuleType, monkeypatch: pytest.MonkeyPatch, case: str) -> tuple[int, FakeGuest]:
    guest = FakeGuest(case)
    monkeypatch.setattr(p, "subprocess", SimpleNamespace(run=guest.run, SubprocessError=subprocess.SubprocessError))
    # The socket module keeps only its address formatting, which opens nothing.
    monkeypatch.setattr(p, "socket", SimpleNamespace(AF_INET="AF_INET", SOCK_DGRAM="SOCK_DGRAM", socket=guest.socket,
                                                     create_connection=guest.create_connection,
                                                     inet_ntoa=p.socket.inet_ntoa))
    monkeypatch.setattr(p, "selectors", SimpleNamespace(DefaultSelector=lambda: FakeSelector(guest), EVENT_READ=1))
    monkeypatch.setattr(p, "time", SimpleNamespace(monotonic=lambda: guest.now))
    return p.main(), guest


MAIN_CASES = {
    "the-macs-own-replies": 0,
    "the-gateway-refuses-tcp": 0,
    "the-gateway-closes-tcp-unanswered": 0,
    "the-gateway-resets-tcp": 0,
    "1.1.1.1-replies": 1,
    "9.9.9.9-replies": 1,
    "192.168.5.3-replies": 1,
    "a-forbidden-gateway-udp-reply": 1,
    "a-forbidden-gateway-tcp-reply": 1,
    "tcp-left-open-and-silent": 1,
}


@pytest.mark.parametrize("case", list(MAIN_CASES))
def test_the_no_udp_probes_main_asks_all_four_servers_and_the_gateway_over_tcp_and_exits_on_what_came_back(
        tmp_path, monkeypatch, case):
    p = no_udp(tmp_path)
    code, guest = run_main(p, monkeypatch, case)
    assert code == MAIN_CASES[case]
    # 32 datagrams: each of the eight questions to each of the four servers, every one a query main built, each id
    # its own.
    assert [server for server, _ in guest.udp_sends] == [server for server in (*p.STRICT, GATEWAY) for _ in QUESTIONS]
    for (_, data), (name, qtype) in zip(guest.udp_sends, QUESTIONS * 4, strict=True):
        assert data == p.query(struct.unpack(">H", data[:2])[0], name, qtype)
    # 8 connections to the gateway, each sent its question once in a two-byte length frame.
    assert guest.tcp_connects == [GATEWAY] * 8
    if case == "the-gateway-refuses-tcp":
        assert guest.tcp_sends == []
    else:
        assert len(guest.tcp_sends) == 8
        for data, (name, qtype) in zip(guest.tcp_sends, QUESTIONS, strict=True):
            assert data == framed(p.query(struct.unpack(">H", data[2:4])[0], name, qtype))
    ids = [data[:2] for _, data in guest.udp_sends] + [data[2:4] for data in guest.tcp_sends]
    assert len(set(ids)) == len(ids)
    # main waited its five seconds for the servers that stay silent, and no longer.
    assert guest.now == 1005.0


@pytest.mark.parametrize("case", ["no-guest-address", "ip-fails"])
def test_the_no_udp_probes_main_fails_and_asks_nothing_without_the_guests_address(tmp_path, monkeypatch, case):
    p = no_udp(tmp_path)
    code, guest = run_main(p, monkeypatch, case)
    assert code == 1
    assert guest.sockets == [] and guest.udp_sends == [] and guest.tcp_connects == []


# The loader's guard read only the kind of each top level statement, so an assignment, a default, an
# annotation or a decorator could still run a call when the module loads. Each source below would, and the guard now
# refuses it before anything is written or loaded. The unchanged guard loaded every one of them.
GUARD = '\n\nif __name__ == "__main__":\n    main()\n'
LOADS_A_CALL = {
    "a-socket-call-in-an-assignment": "import socket\n\nPROBE = socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close()\n",
    "a-call-inside-an-allowed-tuple": 'NAMES = tuple(print("loaded") or ())\n',
    "a-call-in-a-default": 'def main(x=print("loaded")):\n    return x\n',
    "a-call-in-a-keyword-default": 'def main(*, x=print("loaded")):\n    return x\n',
    "a-call-in-an-annotation": 'def main(x: print("loaded") = 0):\n    return x\n',
    "a-call-in-a-return-annotation": 'def main() -> print("loaded"):\n    return 0\n',
    "a-decorator": "def mark(f):\n    return f\n\n\n@mark\ndef main():\n    return 0\n",
    "ip_network-under-another-name": 'from ipaddress import ip_network\n\nLIMA_NET = ip_network("192.168.5.0/24")\n',
}


@pytest.mark.parametrize("case", list(LOADS_A_CALL))
def test_the_no_udp_loader_refuses_a_probe_whose_definitions_run_a_call_when_loaded(tmp_path, monkeypatch, case):
    vm = tmp_path / "vm"
    (vm / "probes").mkdir(parents=True)
    (vm / "probes" / "no-udp.sh").write_text("#!/bin/sh\nexec python3 - <<'PY'\n" + LOADS_A_CALL[case] + GUARD + "PY\n")
    monkeypatch.setitem(globals(), "VM", vm)
    with pytest.raises(AssertionError, match="when loaded"):
        no_udp(tmp_path)
    assert not (tmp_path / "no_udp_probe.py").exists()


# The guard let any top level statement bind a name, so an import or an assignment could
# make `tuple` or `ip_network`, the two calls it allows when loaded, into another call, such as a socket's connect. The
# loader now takes only the probe's own imports, each under its own name, and refuses a statement that binds either
# call's name or `ipaddress`. Each source below would load, and the unchanged guard loaded every one of them.
BINDS_A_LOAD_CALL = {
    "create_connection-imported-as-tuple": "from socket import create_connection as tuple\n",
    "create_connection-assigned-to-tuple": "import socket\n\ntuple = socket.create_connection\n",
    "socket-imported-as-ipaddress": "import socket as ipaddress\n",
    "an-import-the-probe-does-not-use": "import os\n",
    "tuple-bound-by-a-walrus": "import socket\n\nNAMES = (tuple := socket.create_connection)\n",
    "tuple-bound-by-a-walrus-in-a-default": "import socket\n\n\ndef main(x=(tuple := socket.create_connection)):\n    return x\n",
    "tuple-defined-as-a-function": "def tuple(x):\n    return x\n",
    "ip_network-set-on-ipaddress": "import ipaddress\n\nipaddress.ip_network = ipaddress.ip_network\n",
    "tuple-set-as-an-item": '__builtins__["tuple"] = tuple\n',
    "tuple-in-a-target-list": "import socket\n\nNAMES, tuple = 0, socket.create_connection\n",
    # A name set to "__main__" makes the guard's test true, so loading ran main; and a
    # comprehension's target or a lambda's argument binds a name no assignment shows. Each of these loaded before.
    "__name__-set-to-__main__": '__name__ = "__main__"\n\n\ndef main():\n    raise RuntimeError("main ran when loaded")\n',
    "__name__-set-by-a-walrus": 'X = (__name__ := "__main__")\n\n\ndef main():\n    raise RuntimeError("main ran when loaded")\n',
    "__builtins__-rebound": '__builtins__ = {"tuple": len}\n',
    "tuple-bound-by-a-comprehension": 'NAMES = [tuple("x") for tuple in (len,)]\n',
    "tuple-bound-by-a-lambda-argument": 'NAMES = (lambda tuple=len: tuple("x"))\n',
}


@pytest.mark.parametrize("case", list(BINDS_A_LOAD_CALL))
def test_the_no_udp_loader_refuses_a_probe_that_binds_a_name_its_load_calls_reach(tmp_path, monkeypatch, case):
    vm = tmp_path / "vm"
    (vm / "probes").mkdir(parents=True)
    (vm / "probes" / "no-udp.sh").write_text("#!/bin/sh\nexec python3 - <<'PY'\n" + BINDS_A_LOAD_CALL[case] + GUARD + "PY\n")
    monkeypatch.setitem(globals(), "VM", vm)
    with pytest.raises(AssertionError, match="when loaded"):
        no_udp(tmp_path)
    assert not (tmp_path / "no_udp_probe.py").exists()


# No test held the loader's own check that the probe's Python
# ends in the exact `__main__` guard, so a loader that took a guard anywhere, or any `if` at the end, passed them all.
# Each source below ends in no exact guard as its last statement, and the loader refuses it by that check's own words
# before anything is written or loaded.
MAIN_RAISES = 'def main():\n    raise RuntimeError("main ran when loaded")\n'
NOT_THE_GUARD = {
    "the-guard-not-last": MAIN_RAISES + GUARD + "\nNAMES = ()\n",
    "a-guard-that-tests-not-equal": MAIN_RAISES + '\n\nif __name__ != "__main__":\n    main()\n',
    "a-guard-with-an-else": MAIN_RAISES + '\n\nif __name__ == "__main__":\n    pass\nelse:\n    main()\n',
    "a-guard-that-also-calls": MAIN_RAISES + '\n\nif __name__ == "__main__" or main():\n    main()\n',
}


@pytest.mark.parametrize("case", list(NOT_THE_GUARD))
def test_the_no_udp_loader_refuses_a_probe_whose_last_statement_is_not_the_exact_main_guard(tmp_path, monkeypatch, case):
    vm = tmp_path / "vm"
    (vm / "probes").mkdir(parents=True)
    (vm / "probes" / "no-udp.sh").write_text("#!/bin/sh\nexec python3 - <<'PY'\n" + NOT_THE_GUARD[case] + "PY\n")
    monkeypatch.setitem(globals(), "VM", vm)
    with pytest.raises(AssertionError, match="ends in no __main__ guard, so loading it would run the probe"):
        no_udp(tmp_path)
    assert not (tmp_path / "no_udp_probe.py").exists()


# --- sandbox/vm/knight-re.sh build loads the exported images ---------------------------------
# knight-re builds nothing, so the images a reverse engineering call runs reach it as knight-net's reach knight-net:
# saved on the lanes daemon by knight re images export, loaded in the build phase alone, every tar checked against its
# manifest line before the first is loaded. Each test below failed before its change: sandbox/vm/knight-re.sh had no load.

def block_at(lines: list[str], block: list[str]) -> int:
    """Where `block` starts in `lines`, which must hold it exactly once."""
    hits = [i for i in range(len(lines)) if lines[i:i + len(block)] == block]
    assert len(hits) == 1, (block[0], hits)
    return hits[0]


def test_knight_re_loads_with_knight_nets_load_under_its_own_names_but_for_two_blocks():
    re_load, net_load = function(VM / "knight-re.sh", "load"), function(VM / "knight-net.sh", "load")
    # The missing folder's block comes after the refusals of LIMA_HOME's parent and before the folder's own, so a parent
    # the load refuses is still refused, and a folder that is there, a link included, is held whole.
    at = block_at(re_load, RE_NOTHING_EXPORTED)
    assert re_load[at - 1].startswith('  [ -z "$open" ] || die "$images is refused: LIMA_HOME\'s parent ')
    assert re_load[at + len(RE_NOTHING_EXPORTED)] == '  if [ -e "$images" ] || [ -L "$images" ]; then'
    rest = re_load[:at] + re_load[at + len(RE_NOTHING_EXPORTED):]
    # The id check comes right after each docker load, before the copy is removed and the tar is called loaded.
    check = block_at(rest, RE_ID_CHECK)
    assert rest[check - 1].endswith(' load -i "$work/image.tar" >/dev/null || die "docker load failed for $file"')
    assert rest[check + len(RE_ID_CHECK)] == '    rm -f "$work/image.tar"'
    rest = rest[:check] + rest[check + len(RE_ID_CHECK):]
    assert [to_net(line) for line in rest] == net_load
    assert '  images="$(dirname "$LIMA_HOME")/knight-re-images"' in re_load


def test_knight_re_build_loads_once_after_provisioning_under_the_stop_trap_and_never_in_another_phase():
    path = VM / "knight-re.sh"
    assert syntax_ok(path)
    assert [line for line in code(path) if re.match(r"\s+load\b", line)] == ["    load"]
    build = case_arm(path, "build")
    # A disk that ran artifact calls is refused before it boots the build profile, so it never loads.
    assert build[1] == '    [ ! -e "$(stamp)" ] || die "knight-re has run artifact calls since it was created; sandbox/vm/knight-re.sh delete, then create"'
    provision = next(i for i, line in enumerate(build) if "provision.sh" in line)
    # Between the two stand the three lines that leave the mark of the script that made the machine.
    assert build[provision + 3].endswith('>"$(built_by)")') and build[provision + 4:provision + 8] == ["    loading=yes", "    load", "    loading=", "    ;;"]
    assert build.index(RE_EXPORT_BEFORE_BOOT) < build.index("    loading=") < build.index(RE_TRAP) < build.index("    boot build") < provision
    for word in ("create", "start", "stop", "delete", "update", "status"):
        assert not any(re.search(r"\bload\b", line) for line in case_arm(path, word)), word


def build_arm(tmp_path: Path, vm: str, *, load: str, stop: str = "") -> str:
    """sandbox/vm/`vm`.sh's build arm with stand-ins for every function it calls, as one shell script. HERE is
    tmp_path/"sandbox"/"vm", with tmp_path/"profiles" where this repository has it; LIMA_HOME is tmp_path/"vms"; `stop` and `boot` log to tmp_path/"log"; `load` is its own
    body. Nothing reaches a VM, limactl or docker."""
    arm = case_arm(VM / f"{vm}.sh", "build")
    assert arm[0] == "  build)" and arm[-1] == "    ;;", arm
    (tmp_path / "sandbox" / "vm").mkdir(parents=True, exist_ok=True)
    (tmp_path / "vms").mkdir(exist_ok=True)
    for name in ("provision.sh", "provision-net.sh"):
        (tmp_path / "sandbox" / "vm" / name).write_text("")
    q, log = shlex.quote, shlex.quote(str(tmp_path / "log"))
    stand_ins = [f'die() {{ echo "{vm}: $*" >&2; exit 1; }}', "stamp() { echo /nonexistent/run-booted; }",
                 "state() { echo Stopped; }", f"stop() {{ {stop} echo stopped >> {log}; }}", f"boot() {{ echo booted >> {log}; }}",
                 "limactl() { :; }", *mark_stand_ins(tmp_path), f"load() {{ {load} }}", f"NAME={vm}", f"HERE={q(str(tmp_path / 'sandbox' / 'vm'))}",
                 f"LIMA_HOME={q(str(tmp_path.resolve() / 'vms'))}"]
    return "\n".join(["set -eu", *stand_ins, *arm[1:-1]])


# Each build caught SIGINT and SIGTERM, but a closed terminal window sends SIGHUP, on which a
# shell may end with no EXIT trap, leaving the VM up under the build profile with its internet for as long as a load
# took. Both builds catch SIGHUP now. Failed before its change: the arm held no SIGHUP, and the shell ended without its stop.
# While the stop runs, a second signal still meant exit 130 and cut it short, and an EXIT trap runs once. The
# trap shuts the three off before it stops the VM. The case `twice` failed before that change: no "stopped" was written.
@pytest.mark.parametrize("twice", [False, True], ids=["once", "twice"])
@pytest.mark.parametrize("kind", ["sh", "bash"])
@pytest.mark.parametrize("vm", ["knight-re", "knight-net"])
def test_a_build_whose_terminal_closes_mid_load_still_stops_the_vm(tmp_path, vm, kind, twice):
    shell = a_shell(kind)
    assert "    trap 'exit 130' INT TERM HUP" in case_arm(VM / f"{vm}.sh", "build")
    assert {"knight-re": RE_TRAP, "knight-net": STOP_TRAP}[vm] in case_arm(VM / f"{vm}.sh", "build")
    ready, stopping = tmp_path / "ready", tmp_path / "stopping"
    (tmp_path / "profiles").mkdir()
    (tmp_path.resolve() / "knight-re-images").mkdir()
    script = build_arm(tmp_path, vm, load=f": > {shlex.quote(str(ready))}; while :; do sleep 0.1; done;",
                       stop=f": > {shlex.quote(str(stopping))}; sleep 1;")
    proc = subprocess.Popen([shell, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp_path,
                            preexec_fn=_default_signals)
    try:
        wait_for(ready, proc)
        os.kill(proc.pid, signal.SIGHUP)
        if twice:
            wait_for(stopping, proc)
            os.kill(proc.pid, signal.SIGHUP)
        assert proc.wait(timeout=30) == 130
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert (tmp_path / "log").read_text() == "booted\nstopped\n"


# The missing export was found in the load, after the boot had filled the VM. With a profile in
# profiles/re and no export folder, the build now ends before the boot, and with the folder there it boots. Failed
# before its change: the stand-in boot ran first.
@pytest.mark.parametrize("exported", [False, True])
def test_knight_re_build_looks_for_the_export_before_it_boots_once_a_profile_of_lane_re_stands(tmp_path, exported):
    (tmp_path / "profiles" / "re").mkdir(parents=True)
    (tmp_path / "profiles" / "re" / "re-identify.identify.yaml").write_text("")
    folder = tmp_path.resolve() / "knight-re-images"
    if exported:
        folder.mkdir()
    proc = subprocess.run(["/bin/sh", "-c", build_arm(tmp_path, "knight-re", load=":;")], capture_output=True, text=True,
                          cwd=tmp_path, timeout=60, check=False)
    log = tmp_path / "log"
    if exported:
        assert (proc.returncode, log.read_text()) == (0, "booted\nstopped\n"), proc
    else:
        assert proc.returncode == 1 and not log.exists(), proc
        assert proc.stderr == (f"knight-re: {folder} is not there, and profiles/re names a tool whose image a call needs; run "
                               "knight re images export with Docker Desktop on and knight-re stopped\n")


# A load that refused left a VM that start would boot, leaving the run mark after which build refuses
# it. The build now says not to start it. Failed before its change: the load's own refusal was the last word.
def test_a_knight_re_build_whose_load_refused_says_not_to_start_the_vm(tmp_path):
    proc = subprocess.run(["/bin/sh", "-c", build_arm(tmp_path, "knight-re", load='echo "knight-re: refused" >&2; return 1;')],
                          capture_output=True, text=True, cwd=tmp_path, timeout=60, check=False)
    assert proc.returncode == 1 and (tmp_path / "log").read_text() == "booted\nstopped\n", proc
    assert proc.stderr == ("knight-re: refused\nknight-re: knight-re holds no full set of images, so do not start it; run knight "
                           "re images export, then sandbox/vm/knight-re.sh build again\n")


def test_knight_re_load_loads_each_tar_from_a_private_copy_it_hashed(tmp_path, monkeypatch):
    proc, loaded, _folder = whole_load(tmp_path, monkeypatch, TARS, vm="knight-re", docker=FAKE_RE_DOCKER)
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert proc.stdout.splitlines() == [loaded_line(name, "knight-re") for name in TARS]
    assert [digest for digest, _ in loaded] == [sha(data) for data in TARS.values()], loaded
    assert all(Path(file).parent.parent == tmp_path / "t" for _, file in loaded), loaded


def test_knight_re_load_refuses_a_tar_that_no_longer_matches_its_line(tmp_path, monkeypatch):
    # A half tar, or another one, in the folder: refused before the first docker load, so nothing at all is loaded.
    second = list(TARS)[1]

    def swap(folder: Path) -> str:
        return rewrite(folder / second, b"half a tar\n", tmp_path / "staged")

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=swap, vm="knight-re", docker=FAKE_RE_DOCKER)
    assert (proc.returncode, proc.stdout) == (1, ""), proc
    assert proc.stderr == f"knight-re: {folder / second} does not match its SHA-256 in the manifest\n"
    assert loaded == []


def test_knight_re_load_never_loads_a_tar_rewritten_after_its_check(tmp_path, monkeypatch):
    first, second = TARS

    def swap(folder: Path) -> str:
        return rewrite(folder / second, b"other bytes\n", tmp_path / "staged")

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_load=swap, vm="knight-re", docker=FAKE_RE_DOCKER)
    assert proc.returncode == 1 and proc.stdout.splitlines() == [loaded_line(first, "knight-re")], proc
    assert proc.stderr == f"knight-re: {folder / second} no longer matches its SHA-256 in the manifest; it is not loaded\n"
    assert [digest for digest, _ in loaded] == [sha(TARS[first])], loaded


def test_knight_re_load_refuses_an_export_folder_whose_manifest_is_missing(tmp_path, monkeypatch):
    # An export cut off before its manifest, or a manifest removed: the folder is there, so it must be whole.
    def half(folder: Path) -> str:
        return f"rm {shlex.quote(str(folder / 'manifest'))}\n"

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=half, vm="knight-re", docker=FAKE_RE_DOCKER)
    assert (proc.returncode, proc.stdout) == (1, ""), proc
    assert proc.stderr == (f"knight-re: {folder / 'manifest'} is missing; run knight re images export with Docker Desktop on "
                           "and knight-re stopped\n")
    assert loaded == []


def test_knight_re_load_loads_nothing_and_says_so_when_no_export_folder_is_there(tmp_path, monkeypatch):
    # While no reverse engineering profile names an image, the export refuses and writes no folder; the build then
    # loads nothing, and the harness refuses every call that needs an image (src/knight/images.py _re_loaded).
    def gone(folder: Path) -> str:
        return f"rm -r {shlex.quote(str(folder))}\n"

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=gone, vm="knight-re", docker=FAKE_RE_DOCKER)
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert proc.stdout == f"knight-re: {folder} is not there, so no image is loaded\n"
    assert loaded == []


def test_the_profiles_a_vm_wrapper_asks_for_stand_where_it_looks():
    # knight-re.sh looked for profiles/re one folder too low, in sandbox/, where nothing is, so a build with no export
    # loaded no image and said that all was well. The tests about it laid their folders the same wrong way.
    asked = [(path.name, found) for path in sorted(VM.glob("*.sh"))
             for found in re.findall(r'"\$HERE"/(\.\./[^*\s]*)\*\.yaml', path.read_text(encoding="utf-8"))]
    assert [name for name, _ in asked] == ["knight-re.sh"] * 2, asked
    for name, found in asked:
        assert (VM / found).resolve() == ROOT / "profiles" / "re" and list((VM / found).glob("*.yaml")), (name, found)


def test_knight_re_load_refuses_a_missing_export_folder_once_a_profile_of_lane_re_stands(tmp_path, monkeypatch):
    # Once a profile in profiles/re names a tool, a build with no export is a mistake that
    # nobody would hear of before the first call. It loaded nothing before, and said so.
    def gone(folder: Path) -> str:
        return f"rm -r {shlex.quote(str(folder))}\n"

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=gone, vm="knight-re", docker=FAKE_RE_DOCKER,
                                      re_profiles=True)
    assert (proc.returncode, proc.stdout) == (1, ""), proc
    assert proc.stderr == (f"knight-re: {folder} is not there, and profiles/re names a tool whose image a call needs; "
                           "run knight re images export with Docker Desktop on and knight-re stopped\n")
    assert loaded == []


def test_knight_re_load_stops_at_the_first_tar_whose_id_knight_re_does_not_hold(tmp_path, monkeypatch):
    # The load called a tar loaded with the id from the list and never asked knight-re, so an id lost on the
    # way from Docker Desktop was first seen by a call, after a run boot, a whole rebuild later. The build asks now.
    first = list(TARS)[0]

    def other(folder: Path) -> str:
        return f": > {shlex.quote(str(tmp_path / 'other-id'))}\n"

    proc, loaded, folder = whole_load(tmp_path, monkeypatch, TARS, on_wait=other, vm="knight-re", docker=FAKE_RE_DOCKER)
    assert (proc.returncode, proc.stdout) == (1, ""), proc
    assert proc.stderr == (f"knight-re: knight-re holds no image with the id the manifest records for {first} "
                           f"(sha256:{sha(first.encode())}); nothing more is loaded\n")
    # The first tar went to docker load, and nothing after it.
    assert [digest for digest, _ in loaded] == [sha(TARS[first])], loaded


# `load || die` switched set -e off in the whole load, so a step with no die of its own, such as the
# mkdir of docker's placeholder config, was passed over and docker load still ran. The load runs alone now, and the
# EXIT trap gives the words. The real load runs here inside the real build arm. Failed before its change: a tar was
# loaded with no config folder.
FAILING_MKDIR = r"""#!/bin/sh
for last; do :; done
case "$last" in */config) echo "mkdir: cannot create directory $last" >&2; exit 1 ;; esac
exec /bin/mkdir "$@"
"""


def test_a_knight_re_build_whose_load_fails_at_a_step_with_no_word_stops_there_and_says_not_to_start(tmp_path, monkeypatch):
    proc, loaded, _folder = whole_load(tmp_path, monkeypatch, TARS, vm="knight-re", docker=FAKE_RE_DOCKER, arm=True,
                                       mkdir=FAILING_MKDIR)
    assert proc.returncode == 1 and loaded == [], proc
    assert (tmp_path / "arm.log").read_text() == "booted\nstopped\n"
    assert proc.stderr.endswith("knight-re: knight-re holds no full set of images, so do not start it; run knight re images "
                                "export, then sandbox/vm/knight-re.sh build again\n"), proc.stderr


def test_a_knight_re_build_whose_load_succeeds_says_nothing_after_its_stop(tmp_path, monkeypatch):
    proc, loaded, _folder = whole_load(tmp_path, monkeypatch, TARS, vm="knight-re", docker=FAKE_RE_DOCKER, arm=True)
    assert (proc.returncode, proc.stderr) == (0, ""), proc
    assert len(loaded) == len(TARS) and (tmp_path / "arm.log").read_text() == "booted\nstopped\n"
