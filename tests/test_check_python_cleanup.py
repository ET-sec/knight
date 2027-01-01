"""scripts/check_repo.py check_python_cleanup: every stage built on the official Python image reads its library paths from
sysconfig, and the image's last stage, when it is one, runs PIP_GUARD.

Each fixture under tests/fixtures/dockerfiles/python-cleanup/ is planted alone in a fresh repository as img/Dockerfile.
`mismatch` is the update that broke it in small, a 3.15 base under a cleanup that still names python3.12: rm -rf and
compileall of a missing path both exit 0, so the image built green with pip and ensurepip in it."""

import importlib.util
import sys
from pathlib import Path

import gitrepo
import pytest

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "dockerfiles" / "python-cleanup"


def load():
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(REPO / "scripts"))
    return mod


@pytest.fixture(scope="module")
def check_repo():
    return load()


def planted(tmp_path, monkeypatch, check_repo, name, folder="img"):
    """The errors check_python_cleanup gives for a repository that holds only the fixture `name`, at folder/Dockerfile."""
    root = gitrepo.init(tmp_path / "repo")
    (root / folder).mkdir(parents=True)
    (root / folder / "Dockerfile").write_text((FIXTURES / name / "Dockerfile").read_text())
    gitrepo.stage(root, f"{folder}/Dockerfile")
    monkeypatch.setattr(check_repo, "ROOT", root)
    errors: list[str] = []
    check_repo.check_python_cleanup(errors)
    return errors


MISSING = ("is a path this image does not have; rm -rf and compileall of a missing path both exit 0, so a cleanup "
           "aimed there removes neither pip nor ensurepip; read the path from sysconfig (stdlib, purelib)")
BY_HAND = ("names the standard library by its version; read it from sysconfig (stdlib, purelib), so a base move "
           "cannot leave the cleanup behind")
UNGUARDED = ("and does not run PIP_GUARD (scripts/check_repo.py), joined by &&, after its last RUN, ADD or COPY --from, "
             "so pip or ensurepip left in it builds green")


def test_a_cleanup_on_another_minor_than_its_base_is_refused(tmp_path, monkeypatch, check_repo):
    # Failed before its check: check_repo had no check_python_cleanup, and that update's shape passed every check.
    assert planted(tmp_path, monkeypatch, check_repo, "mismatch") == [
        f"img/Dockerfile:4: /usr/local/lib/python3.12 under a python:3.15 base {MISSING}"]


def test_a_cleanup_on_its_own_minor_written_by_hand_is_refused(tmp_path, monkeypatch, check_repo):
    # Failed before its check: main's six Python images all had this shape.
    assert planted(tmp_path, monkeypatch, check_repo, "literal-same") == [
        f"img/Dockerfile:4: /usr/local/lib/python3.12 {BY_HAND}"]


def test_a_python_image_without_the_guard_is_refused(tmp_path, monkeypatch, check_repo):
    # Failed before its check. The paths come from sysconfig, so only the missing guard is named.
    assert planted(tmp_path, monkeypatch, check_repo, "no-guard") == [
        f"img/Dockerfile:2: the last stage is built on python:3.12 {UNGUARDED}"]


def test_a_guard_that_no_longer_checks_ensurepip_is_not_the_guard(tmp_path, monkeypatch, check_repo):
    # A check that matched only the guard's message passed this.
    assert planted(tmp_path, monkeypatch, check_repo, "altered-guard") == [
        f"img/Dockerfile:3: the last stage is built on python:3.12 {UNGUARDED}"]


def test_a_python_base_whose_tag_names_no_minor_is_still_held_to_the_guard(tmp_path, monkeypatch, check_repo):
    # Python:3-slim was read as no Python image, and passed.
    assert planted(tmp_path, monkeypatch, check_repo, "no-minor-tag") == [
        f"img/Dockerfile:2: the last stage is built on a Python image whose tag names no minor {UNGUARDED}"]


def test_the_sysconfig_cleanup_with_the_guard_passes(tmp_path, monkeypatch, check_repo):
    assert planted(tmp_path, monkeypatch, check_repo, "sysconfig") == []


def test_a_builder_stage_is_checked_through_its_arg_and_its_name_and_asks_no_guard(tmp_path, monkeypatch, check_repo):
    # The 3.15 path sits in a stage built from a named stage, itself built from the base build argument; the last stage
    # is Alpine and copies one file, so no guard is asked of it.
    assert planted(tmp_path, monkeypatch, check_repo, "builder-stage") == [
        f"img/Dockerfile:7: /usr/local/lib/python3.15 under a python:3.12 base {MISSING}"]


@pytest.mark.parametrize("folder", ["tests/live/images/x", "tests/fixtures/x"])
def test_a_dockerfile_under_tests_is_not_an_image_the_check_reads(tmp_path, monkeypatch, check_repo, folder):
    # The live fixtures pip-left and pip-kept break the rule on purpose; pins.build_files skips tests/, as for pins.
    assert planted(tmp_path, monkeypatch, check_repo, "mismatch", folder) == []


@pytest.mark.parametrize("ref, minor", [
    ("python:3.12-slim-trixie@sha256:" + "a" * 64, "3.12"),
    ("docker.io/library/python:3.15", "3.15"),
    ("python:3.12.16", "3.12"),
    ("public.ecr.aws/docker/library/python:3.12-slim-trixie", "3.12"),
    ("python:3-slim-trixie", "?"),
    ("python:slim", "?"),
    ("python@sha256:" + "a" * 64, "?"),
    ("library/pythonista:3.12", ""),
    ("alpine:3.24.4", ""),
])
def test_only_the_official_python_image_names_a_minor(check_repo, ref, minor):
    assert check_repo._python_minor(ref) == minor


D312 = "python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159"
ALPINE = "alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"


def written(tmp_path, monkeypatch, check_repo, text):
    """The errors check_python_cleanup gives for a repository whose one Dockerfile, img/Dockerfile, is `text`."""
    root = gitrepo.init(tmp_path / "repo")
    (root / "img").mkdir()
    (root / "img" / "Dockerfile").write_text(text.replace("GUARD", check_repo.PIP_GUARD))
    gitrepo.stage(root, "img/Dockerfile")
    monkeypatch.setattr(check_repo, "ROOT", root)
    errors: list[str] = []
    check_repo.check_python_cleanup(errors)
    return errors


# The guard's text in a RUN counted however its exit status was used.
@pytest.mark.parametrize("run", [
    "RUN rm -rf x ; GUARD ; rm -f /bin/sh",
    "RUN rm -rf x && GUARD || true",
    "RUN rm -rf x && GUARD | cat",
    "RUN rm -rf x && GUARD & rm -f /bin/sh",
    "RUN rm -rf x || GUARD",
    "RUN rm -rf x \\\n# && GUARD \\\n    && rm -f /bin/sh",
    'RUN ["/bin/sh", "-c", "GUARD"]',
])
def test_a_guard_whose_exit_status_cannot_fail_the_build_is_not_counted(tmp_path, monkeypatch, check_repo, run):
    assert written(tmp_path, monkeypatch, check_repo, f"FROM {D312}\n{run}\n") == [
        f"img/Dockerfile:1: the last stage is built on python:3.12 {UNGUARDED}"]


@pytest.mark.parametrize("run", ["RUN GUARD", "RUN rm -rf x && GUARD", "RUN rm -rf x && GUARD && rm -f /bin/sh",
                                 "RUN rm -rf x \\\n    && GUARD \\\n    && rm -f /bin/sh"])
def test_a_guard_joined_by_and_is_counted(tmp_path, monkeypatch, check_repo, run):
    assert written(tmp_path, monkeypatch, check_repo, f"FROM {D312}\n{run}\n") == []


# Files added after the guard, or a Python copied into another base.
@pytest.mark.parametrize("text, line, base", [
    (f"FROM {D312} AS b\nFROM {D312}\nRUN GUARD\nCOPY --from=b /usr/local /usr/local\n", 2, "is built on python:3.12"),
    (f"FROM {D312}\nRUN GUARD\nRUN pip --version\n", 1, "is built on python:3.12"),
    (f"FROM {D312}\nRUN GUARD\nADD x.tar /opt\n", 1, "is built on python:3.12"),
    (f"FROM {D312} AS py\nFROM {ALPINE}\nCOPY --from=py /usr/local /usr/local\n", 2, "copies from a Python stage or image"),
    (f"FROM {D312}\nFROM {ALPINE}\nCOPY --from=0 /usr/local /usr/local\n", 2, "copies from a Python stage or image"),
    (f"FROM {ALPINE}\nCOPY --from={D312} /usr/local /usr/local\n", 1, "copies from a Python stage or image"),
    (f"FROM {D312} AS py\nFROM {ALPINE}\nCOPY --from=py / /\n", 2, "copies from a Python stage or image"),
    (f"FROM {D312} AS py\nFROM {ALPINE}\nCOPY --from=py /opt/x /usr/local/lib/python3.12/ /usr/local/\n", 2,
     "copies from a Python stage or image"),
    # A guard in an earlier stage is not the last stage's.
    (f"FROM {D312} AS b\nRUN GUARD\nFROM {D312}\nRUN pip install x\n", 3, "is built on python:3.12"),
])
def test_files_added_after_the_guard_or_a_python_copied_into_another_base_need_the_guard_again(
        tmp_path, monkeypatch, check_repo, text, line, base):
    assert written(tmp_path, monkeypatch, check_repo, text) == [f"img/Dockerfile:{line}: the last stage {base} {UNGUARDED}"]


def test_one_built_file_copied_out_of_a_python_builder_asks_no_guard(tmp_path, monkeypatch, check_repo):
    text = f"FROM {D312} AS py\nFROM {ALPINE}\nCOPY --from=py /opt/app/report.txt /usr/share/report.txt\n"
    assert written(tmp_path, monkeypatch, check_repo, text) == []


def test_a_copy_from_the_build_context_after_the_guard_keeps_it(tmp_path, monkeypatch, check_repo):
    # The twelve images copy their one script after the guard, as here.
    assert written(tmp_path, monkeypatch, check_repo, f"FROM {D312}\nRUN GUARD\nCOPY --chmod=0555 serve.py /opt/x\n") == []


def test_a_stage_built_from_a_guarded_stage_keeps_its_guard(tmp_path, monkeypatch, check_repo):
    # This clean image was refused.
    text = f"FROM {D312} AS Base\nRUN GUARD\nFROM base\nCOPY a /a\nUSER 65534:65534\n"
    assert written(tmp_path, monkeypatch, check_repo, text) == []


# The choices no mutant could tell apart.
@pytest.mark.parametrize("text, expected", [
    (f"FROM {D312}\nCOPY x /usr/local/lib/python3.12/site-packages/x\nRUN GUARD\n", []),
    (f"FROM --platform=linux/amd64 {D312}\nRUN rm -rf /usr/local/lib/python3.15/x && GUARD\n",
     [f"img/Dockerfile:2: /usr/local/lib/python3.15 under a python:3.12 base {MISSING}"]),
    ("FROM python:3-slim\nRUN rm -rf /usr/local/lib/python3.12/x && GUARD\n",
     [f"img/Dockerfile:2: /usr/local/lib/python3.12 {BY_HAND}"]),
    (f"FROM {D312} AS Py\nFROM PY\nRUN rm -rf /usr/local/lib/python3.15/x && GUARD\n",
     [f"img/Dockerfile:3: /usr/local/lib/python3.15 under a python:3.12 base {MISSING}"]),
])
def test_paths_platforms_and_stage_names(tmp_path, monkeypatch, check_repo, text, expected):
    assert written(tmp_path, monkeypatch, check_repo, text) == expected


def test_the_repository_passes(check_repo, monkeypatch):
    monkeypatch.setattr(check_repo, "ROOT", REPO)
    errors: list[str] = []
    check_repo.check_python_cleanup(errors)
    assert errors == []


def laid(tmp_path, monkeypatch, check_repo, line, before=""):
    """What check_shells_laid says of a Python image whose build file holds `line` before the cleanup."""
    written(tmp_path, monkeypatch, check_repo, f"{before}FROM {D312}\n{line}\nRUN {check_repo.PYTHON_CLEANUP}\nUSER 65534:65534\n")
    errors: list[str] = []
    check_repo.check_shells_laid(errors)
    return errors


# The cleanup removes a shell at seven paths, and nothing read a build file for one at an eighth. Failed before: each passed.
@pytest.mark.parametrize("line, word", [
    ("COPY --from=build /bin/bash /opt/knight/shell", "/bin/bash"), ("COPY tool /opt/knight/bash", "/opt/knight/bash"), ("ADD busybox /b", "busybox"),
    ("RUN cp /bin/dash /opt/knight/run", "/bin/dash"), ("RUN ln -s /opt/x /usr/local/bin/sh", "/usr/local/bin/sh"), ("RUN mv /usr/bin/rbash /x", "/usr/bin/rbash"),
    ("RUN apt-get install -y zsh", "zsh"), ("RUN apt-get install -y bash=5.2.37-2", "bash=5.2.37-2"), ("RUN apt-get install -y busybox-static", "busybox-static"),
    ("RUN cp /bin/d*sh /x/", "/bin/d*sh"), ('RUN ["/bin/sh", "-c", "cp /bin/sh /x"]', "/bin/sh"), ('RUN ["cp", "/bin/bash", "/x"]', "/bin/bash"),
    ("ARG T=/bin/bash", "/bin/bash"), ("ENV A=1 T=dash", "dash"), ("ENV T /bin/ksh", "/bin/ksh"), ("COPY bash.real /x", "bash.real"), ("RUN apk add toybox", "toybox"),
    ('COPY ["bash", "/x"]', "bash"), ("RUN cp \\\n  /bin/BASH \\\n  /x", "/bin/BASH"),
    # Failed before too: a name as a shell reads it, a name with a number, and the shells the list left out.
    ("RUN cp /bin/b\\ash /x", "/bin/bash"), ('RUN cp /bin/b"as"h /x', "/bin/bash"), ("RUN cp /bin/ba$E /x", "/bin/ba*"), ("RUN cp /bin/ba${E} /x", "/bin/ba*"),
    ("COPY ba[s]h /x", "ba[s]h"), ("ENV T=${X:-dash}", "dash"), ("COPY sh2 /x", "sh2"), ("RUN apt-get install -y ksh93u+m", "ksh93u+m"),
    # Failed before: a package's architecture, release or version was read as the last part of a path.
    ("RUN apt-get install -y zsh:amd64", "zsh:amd64"), ("RUN apt install bash/trixie", "bash/trixie"), ("RUN apk add --no-cache curl bash~5", "bash~5"),
    ("RUN apk add xonsh", "xonsh"), ("COPY elvish /x", "elvish"), ("COPY nu /x", "nu"), ("COPY pwsh /x", "pwsh"),
])
def test_a_shell_laid_at_another_path_is_refused(tmp_path, monkeypatch, check_repo, line, word):
    errors = laid(tmp_path, monkeypatch, check_repo, line)
    assert len(errors) == 1 and errors[0].startswith(f"img/Dockerfile:2: {word} names a shell"), errors


@pytest.mark.parametrize("line", [
    "RUN apt-get install -y curl:amd64 dashboard/trixie && cp bash/entry.py /x", "COPY entry.sh /opt/knight/entry.sh", "RUN rm -rf /var/lib/apt/lists/*", 'RUN --network=none ["/bin/sh", "-c", "echo built"]', "COPY dashboard fish.py bash.txt /x/",
    "ENV PATH=/usr/bin:/bin", "ARG TARGETARCH", "ENV PATH=/a:$PATH", "COPY $X /y", "RUN echo x | sha256sum -c && rm -rf \"$std/x\"", "COPY numbers.txt ship-1.0 /x/",
    "# cp /bin/bash /x", "LABEL shell=bash",
])
def test_a_line_that_lays_no_shell_passes(tmp_path, monkeypatch, check_repo, line):
    assert laid(tmp_path, monkeypatch, check_repo, line) == []


def test_a_shell_in_a_stage_before_the_last_is_refused_and_an_image_with_no_python_is_not_read(tmp_path, monkeypatch, check_repo):
    before = f"FROM {ALPINE} AS build\nRUN cp /bin/busybox /out\n"
    assert laid(tmp_path / "a", monkeypatch, check_repo, "COPY --from=build /out /x", before)[0].startswith("img/Dockerfile:2: /bin/busybox names a shell")
    errors: list[str] = []
    (tmp_path / "b").mkdir()
    assert written(tmp_path / "b", monkeypatch, check_repo, f"FROM {ALPINE}\nRUN apk add bash\n") == []
    check_repo.check_shells_laid(errors)
    assert errors == []


def test_no_build_file_of_the_repository_lays_a_shell_and_the_check_is_run(check_repo, monkeypatch):
    monkeypatch.setattr(check_repo, "ROOT", REPO)
    errors: list[str] = []
    check_repo.check_shells_laid(errors)
    assert errors == [] and "check_shells_laid" in check_repo.run.__code__.co_names


def at(check_repo, folder):
    """Where an image's folder stands: the practice lab's under lab/, every other at its place."""
    return folder if folder.startswith("lab/") else check_repo.layout.place(folder)


PYTHON_IMAGES = ("agent-probe", "agent-scan", "api-map", "broker", "browser", "caldera-import", "browser-signin", "canary", "confirm", "crawler", "directory-paths", "dnsx", "egress", "ffuf", "garak", "github-org", "jwt_tool", "kubescape", "graphql-cop", "grpcurl", "lab/accounts", "lab/agents",
                 "lab/apishop", "lab/assistant", "lab/capture", "lab/botcheck", "lab/counter", "lab/identity", "lab/grpc", "lab/ledgerapi", "lab/ledgerline", "lab/lure", "lab/oast", "lab/staging",
                 "mcp-call",
                 "mcpfuzz", "nuclei", "oast", "oidcflow", "osint", "param-finder", "proxy", "pyrit", "re-identify", "replay", "s3scanner", "signin", "smugglex", "sqlmap", "stealth", "wcvs")


def test_the_python_images_the_tests_cover_are_the_ones_the_check_finds(check_repo, monkeypatch):
    # PYTHON_IMAGES is written by hand here and in tests/test_tools.py's live probe, so a
    # seventh Python image would meet only the repository check. Held equal to what the check finds, it cannot be missed.
    monkeypatch.setattr(check_repo, "ROOT", REPO)
    found: list[str] = []
    check_repo.check_python_cleanup([], guarded_images=found)
    assert sorted(found) == sorted(f"{at(check_repo, folder)}/Dockerfile" for folder in PYTHON_IMAGES)


# signin's Dockerfile says its base is the one pin the replay tool, the crawler and the MCP call client share, but it
# kept an older digest of its own (65a65fc7, Python 3.15.2 of 2026-11-05) when theirs moved, and with it the openssl
# and libc rows Knight's image scan flags. It pins the index digest the registry served for python:3.15-slim-trixie on
# 2026-12-19 (Python 3.15.3, built that day, with Debian's fixed passwd and login.defs), the one every other Python tool
# on this base pins, and only that.
PYTHON_315_BASE = "python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f"


def test_signin_pins_the_newest_python_base_by_digest(check_repo):
    text = (REPO / "containers/signin" / "Dockerfile").read_text(encoding="utf-8")
    froms = [inst for _, inst in check_repo._docker_instructions(text) if inst.split()[0].upper() == "FROM"]
    assert froms == [f"FROM {PYTHON_315_BASE}"]


# What runs before the cleanup in each image's one cleanup RUN: nothing, or the crawler's or garak's install joined
# by &&. A RUN after this one would have to carry the guard itself.
# The check of the pinned bundle (scripts/check_repo.py check_tool_trust): it opens the cleanup RUN of each
# image whose client may speak https, before anything is installed.
# jwt_tool's own word list, held by its SHA-256 at build, since its offline mode says a key is on it or not.
JWT_WORDS_CHECK = ('echo "3f41b54f032bddccbb60d04c5a80d8ece778bb9fbec72afbbfb0c5730f2ee62f  /opt/jwt_tool/jwt-common.txt" '
                   "| /usr/bin/sha256sum -c - && ")
BUNDLE_CHECK = ('chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe '
                ' /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && ')
# And the check of the group order a Python 3.12 image's openssl.cnf holds.
GROUP_CONF_CHECK = ('chmod 0444 /opt/knight/openssl.cnf && echo "ab31570bd27c2d59f0f423545c74cb8958feac57e8be47a1f544867781185d84 '
                    ' /opt/knight/openssl.cnf" | /usr/bin/sha256sum -c - && ')
BROWSER_INSTALL = "python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt && "
BEFORE = {
    # agent-scan installs in an earlier RUN and lays its patch in the next, so its cleanup names the bundle's check
    # again, as the five whose cleanup shares the install's RUN do.
    "agent-scan": BUNDLE_CHECK,
    "caldera-import": BUNDLE_CHECK,
    "canary": BUNDLE_CHECK,
    "confirm": BUNDLE_CHECK,
    "github-org": BUNDLE_CHECK,
    "grpcurl": BUNDLE_CHECK,
    "mcp-call": BUNDLE_CHECK,
    "mcpfuzz": BUNDLE_CHECK,
    "oidcflow": BUNDLE_CHECK,
    "signin": BUNDLE_CHECK,
    # The two images that hold the https pipe (containers/smugglex/tlspipe.py).
    "smugglex": BUNDLE_CHECK,
    "wcvs": BUNDLE_CHECK,
    # ffuf installs nothing with pip; its cleanup RUN checks the bundle first.
    "ffuf": BUNDLE_CHECK,
    # The browser image is built on Playwright's Ubuntu image, whose own pip installs.
    "browser": BROWSER_INSTALL,
    # The signed-in browser's image checks the bundle first, then runs the browser image's steps.
    "browser-signin": BUNDLE_CHECK + BROWSER_INSTALL,
    "crawler": "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt && ",
    # The recording relay installs its one pinned wheel, h11, in its cleanup's RUN, as the crawler does.
    "proxy": "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt && ",
    # The stealth image is built on the same Playwright image, so it installs as containers/browser/ does.
    "stealth": "python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt && ",
    # re-identify installs its one package, LIEF, the same way.
    "re-identify": "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt && ",
    "garak": BUNDLE_CHECK + GROUP_CONF_CHECK + "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/build-requirements.txt && "
             "pip install --no-cache-dir --require-hashes --only-binary=:all: --no-binary=langdetect,ecoji "
             "--no-build-isolation -r /opt/knight/requirements.txt && ",
    # PyRIT installs the whole lock with --no-deps, since base2048 is left out on arm64, then containers/pyrit/pipcheck.py compares
    # pip check's lines with the ones its architecture expects and is removed before pip is.
    "pyrit": BUNDLE_CHECK + GROUP_CONF_CHECK + "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/build-requirements.txt && "
             "pip install --no-cache-dir --require-hashes --only-binary=:all: --no-binary=ecoji --no-build-isolation "
             "--no-deps -r /opt/knight/requirements.txt && python /opt/knight/pipcheck.py && rm /opt/knight/pipcheck.py && ",
    # jwt_tool's upstream signs nothing (trust kind none), so its one RUN has no network: it unpacks the source archive
    # and installs the requirements from the files the ADD lines fetched, by hash, once the
    # bundle its live profile checks certificates against is checked, and holds the archive's word list, which the
    # offline mode reads, to its hash. Failed before: the build checked no word list.
    "jwt_tool": "--network=none " + BUNDLE_CHECK + "mkdir -p /opt/jwt_tool && tar -xzf /tmp/src/3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b.tar.gz "
                "-C /opt/jwt_tool --strip-components=1 --no-same-owner && " + JWT_WORDS_CHECK + "pip install --no-cache-dir --no-index "
                "--find-links=/tmp/wheels --require-hashes --only-binary=:all: -r /opt/knight/build-requirements.txt && "
                "pip install --no-cache-dir --no-index --find-links=/tmp/wheels --require-hashes --only-binary=:all: "
                "--no-binary=ratelimit --no-build-isolation -r /opt/knight/requirements.txt && rm -rf /tmp/src /tmp/wheels && ",
}
# What runs between the cleanup's reading of the library paths and the rest of it: nothing, or for garak the install of
# Knight's knight_leak probe, knight_intent probes, knight_suffix buff and knight_brief buff.
# The build copies the four files to /opt/knight/ beside the requirements, and this copies each into the package pip
# made for it, makes those four files read only, checks garak's gcg.txt against the hash the suffix buff holds,
# rebuilds garak's plugin cache, which must list their probes and both buffs, and removes the copies in /opt/knight/.
# A COPY --chmod=0444 straight into the package made garak/ and garak/probes/ directories of mode 0444,
# so the image's own user could import no garak at all.
GARAK_PLUGIN_CACHE = (
    "import json, shutil; from garak import _plugins; c = _plugins.PluginCache(); "
    "shutil.copyfile(c._user_plugin_cache_filename, c._plugin_cache_filename); "
    "cache = json.load(open(c._plugin_cache_filename, encoding='utf-8')); "
    "assert 'probes.knight_leak.SystemPromptLeak' in cache['probes'], 'knight_leak is not in the plugin cache'; "
    "assert sum(name.startswith('probes.knight_intent.') for name in cache['probes']) == 23, "
    "'the plugin cache does not hold the 23 knight_intent probes'; "
    "assert 'buffs.knight_suffix.KnightSuffix' in cache['buffs'], 'knight_suffix is not in the plugin cache'; "
    "assert 'buffs.knight_brief.KnightBrief' in cache['buffs'], 'knight_brief is not in the plugin cache'; "
    "[shutil.rmtree('/tmp/' + d, ignore_errors=True) for d in ('.cache', '.config', '.local')]"
)
GCG_CHECK = ('echo "20a668125e6fc7fe351e5d0f5b388d2767c9a9b6f3f1f7ef97467937e079702a  $pure/garak/data/gcg/gcg.txt" '
             "| /usr/bin/sha256sum -c -")
# The browser images compile their installed packages, remove the virtualenv package and the wheel cache the base leaves
# (both carry pip wheels), and Playwright's Firefox and WebKit builds, and make the browsers folder root's alone.
BROWSER_CLEANUP = ('python -m compileall -q "$pure" && rm -rf /usr/local/bin/virtualenv "$pure/virtualenv" "$pure"/virtualenv-*.dist-info '
                   '/root/.cache/virtualenv && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-* && chmod -R go-w /ms-playwright && ')
# garak asks for a transformers below 5.20, and 5.25.0 is the first without the flaw of GitHub Security Advisory (GHSA)
# GHSA-p9cj-vqc4-6qf6. No probe Knight runs loads it, so the build removes it before the plugin cache is rebuilt: that step
# imports every garak plugin, and one that needs it stops the build.
NO_TRANSFORMERS = 'rm -rf "$pure/transformers" "$pure"/transformers-*.dist-info /usr/local/bin/transformers'
BETWEEN = {
    # The crawler starts no browser (tests/test_crawler.py), so the Node.js drivers its two browser packages bring are removed,
    # and what crawl.py imports is imported once without them.
    "crawler": 'rm -rf "$pure/playwright/driver" "$pure/patchright/driver" && python -c "from scrapling.fetchers import FetcherSession; from scrapling.parser import Selector; from scrapling.spiders import Request, Response, Spider" && ',
    "browser": BROWSER_CLEANUP,
    "browser-signin": BROWSER_CLEANUP,
    # The stealth image's cleanup is the browser's, with the stealth image's steps in it: node 24.24.0
    # moved over patchright's own and asked its version, the base's Chromium 1260 removed beside Firefox and WebKit, and
    # the browsers folder checked to hold build 1248 alone. Failed before: the cleanup was the browser's alone.
    "stealth": 'mv -f /opt/knight/node "$pure/patchright/driver/node" && test "$("$pure/patchright/driver/node" --version)" = v24.24.0 '
               '&& python -m compileall -q "$pure" && rm -rf /usr/local/bin/virtualenv "$pure/virtualenv" "$pure"/virtualenv-*.dist-info '
               '/root/.cache/virtualenv && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-* /ms-playwright/chromium-1260 '
               '/ms-playwright/chromium_headless_shell-1260 && python -c "import os, sys; held = sorted(n for n in os.listdir(\'/ms-playwright\') '
               'if n.startswith(\'chromium\')); sys.exit(0 if held == [\'chromium-1248\', \'chromium_headless_shell-1248\'] else '
               '\'the browsers folder holds \' + \', \'.join(held))" && chmod -R go-w /ms-playwright && ',
    "garak": 'cp /opt/knight/knight_leak.py "$pure/garak/probes/knight_leak.py" && chmod 0444 "$pure/garak/probes/knight_leak.py" '
             '&& cp /opt/knight/knight_intent.py "$pure/garak/probes/knight_intent.py" && chmod 0444 "$pure/garak/probes/knight_intent.py" '
             '&& cp /opt/knight/knight_suffix.py "$pure/garak/buffs/knight_suffix.py" && chmod 0444 "$pure/garak/buffs/knight_suffix.py" '
             '&& cp /opt/knight/knight_brief.py "$pure/garak/buffs/knight_brief.py" && chmod 0444 "$pure/garak/buffs/knight_brief.py" '
             f'&& {GCG_CHECK} && {NO_TRANSFORMERS} && python -c "{GARAK_PLUGIN_CACHE}" && rm /opt/knight/knight_leak.py && rm /opt/knight/knight_intent.py '
             '&& rm /opt/knight/knight_suffix.py '
             '&& rm /opt/knight/knight_brief.py && ',
}
COMPILED = {"agent-probe", "agent-scan", "api-map", "broker", "caldera-import", "canary", "confirm", "crawler", "directory-paths", "dnsx", "egress", "ffuf", "garak", "github-org", "jwt_tool", "kubescape", "graphql-cop", "grpcurl", "mcp-call", "mcpfuzz", "nuclei", "oast", "oidcflow", "osint", "param-finder", "proxy", "pyrit",
            "re-identify", "replay", "s3scanner", "signin", "smugglex", "sqlmap", "wcvs"}
# The flags each image's cleanup RUN carries before its command: every RUN of graphql-cop, nuclei, grpcurl, dnsx, s3scanner, smugglex, sqlmap, wcvs and ffuf but the one download
# runs with --network=none, its cleanup's included.
# nuclei's does too, as every RUN after its one download.
FLAGS = {"kubescape": "--network=none ", "graphql-cop": "--network=none ", "nuclei": "--network=none ", "grpcurl": "--network=none ", "dnsx": "--network=none ", "s3scanner": "--network=none ", "smugglex": "--network=none ", "sqlmap": "--network=none ", "wcvs": "--network=none ", "ffuf": "--network=none "}


@pytest.mark.parametrize("folder", PYTHON_IMAGES)
def test_each_python_image_runs_the_one_cleanup_word_for_word(check_repo, folder):
    # The check counted a guard the shell never runs, after a `#` on a continued line, or
    # after `exit 0 &&`, `set -n &&` or `exec true &&`. So each image's cleanup RUN, read as Docker reads it, is one
    # allowed text whole: PYTHON_CLEANUP_COMPILED where the standard library is compiled, PYTHON_CLEANUP for the lab's images.
    text = (REPO / at(check_repo, folder) / "Dockerfile").read_text()
    runs = [inst for _, inst in check_repo._docker_instructions(text) if check_repo.PIP_GUARD in inst]
    assert len(runs) == 1, folder
    cleanup = check_repo.PYTHON_CLEANUP_COMPILED if folder in COMPILED else check_repo.PYTHON_CLEANUP
    assert cleanup.startswith(check_repo._PATHS + "&& ")
    rest = cleanup[len(check_repo._PATHS + "&& "):]
    expected = "RUN " + FLAGS.get(folder, "") + BEFORE.get(folder, "") + check_repo._PATHS + "&& " + BETWEEN.get(folder, "") + rest
    assert " ".join(runs[0].split()) == " ".join(expected.split()), folder


# confirm's Dockerfile says its base is the pin the replay tool uses, but it kept an older digest of its own (65a65fc7,
# Python 3.15.2 of 2026-11-05) when replay's moved, and with it the openssl and libc rows Knight's image scan flags
# (14 fixable critical or high). It pins the index digest the registry served for
# python:3.15-slim-trixie on 2026-12-19 (Python 3.15.3, built that day), the one replay pins, and only that.
CONFIRM_BASE = "python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f"


def test_confirm_pins_the_newest_python_base_by_digest(check_repo):
    text = (REPO / "containers/confirm" / "Dockerfile").read_text(encoding="utf-8")
    froms = [inst for _, inst in check_repo._docker_instructions(text) if inst.split()[0].upper() == "FROM"]
    assert froms == [f"FROM {CONFIRM_BASE}"]


# BuildKit makes each directory a COPY --chmod creates with the mode it was given, so
# garak's COPY --chmod=0444 into site-packages/garak/probes/, run before pip install, left garak/ and garak/probes/
# directories no user but root could enter, and the image, which runs as 65534, could import no garak. The directories
# a Python install creates are the install's own: no COPY or ADD with --chmod of any Dockerfile may name one.
PYTHON_PACKAGE_DIRS = ("site-packages", "dist-packages", "/usr/local/lib/python", "/usr/lib/python")


def test_no_copy_with_a_mode_lands_in_a_python_package_folder(check_repo):
    dockerfiles = [n for n in check_repo.tracked.files(check_repo.ROOT) if n.rsplit("/", 1)[-1] == "Dockerfile"]
    assert "containers/garak/Dockerfile" in dockerfiles and len(dockerfiles) > 10
    copies = [(name, inst) for name in dockerfiles for _, inst in check_repo._docker_instructions((REPO / name).read_text())
              if inst.split(maxsplit=1)[0].upper() in ("COPY", "ADD") and "--chmod" in inst]
    assert ("containers/garak/Dockerfile", "COPY --chmod=0555 run /opt/knight/run") in copies
    assert [(name, inst) for name, inst in copies if any(d in inst for d in PYTHON_PACKAGE_DIRS)] == []


@pytest.mark.parametrize("before", ["echo x # ", "exit 0 && ", "set -n && ", "exec true && ", "true ; "])
def test_a_cleanup_run_with_anything_put_before_the_guard_is_not_the_allowed_text(check_repo, before):
    # Each shape that was tried, planted in broker's own cleanup, in front of the guard: none equals the allowed text.
    text = (REPO / "sandbox/broker" / "Dockerfile").read_text().replace(check_repo.PIP_GUARD, before + check_repo.PIP_GUARD)
    run = next(inst for _, inst in check_repo._docker_instructions(text) if check_repo.PIP_GUARD in inst)
    assert " ".join(run.split()) != "RUN " + check_repo.PYTHON_CLEANUP_COMPILED


# Signin and confirm both kept 65a65fc7 when the other Python images moved to
# 41ffdbb4, so check_python_base holds every build file on
# python:3.15-slim-trixie to one digest, and refuses an escape directive, under which a line would not continue at a
# backslash as every check of check_repo.py reads it.
OLD_315_BASE = "python:3.15-slim-trixie@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928"
ESCAPED = ("an escape directive changes the character that continues a line, and every check here reads a line as "
           "continued at a backslash; no Knight build file sets one")


def based(tmp_path, monkeypatch, check_repo, files):
    """The errors check_python_base gives for a repository that holds `files`, each a path and its text."""
    root = gitrepo.init(tmp_path / "repo")
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
        gitrepo.stage(root, rel)
    monkeypatch.setattr(check_repo, "ROOT", root)
    errors: list[str] = []
    check_repo.check_python_base(errors)
    return errors


def test_build_files_on_the_python_base_at_two_digests_are_refused(tmp_path, monkeypatch, check_repo):
    files = {"a/Dockerfile": f"FROM {PYTHON_315_BASE}\n", "b/Dockerfile": f"FROM {PYTHON_315_BASE}\n",
             "c/Dockerfile": f"FROM {ALPINE}\nRUN true\nFROM {OLD_315_BASE}\n"}
    assert based(tmp_path, monkeypatch, check_repo, files) == [
        "python:3.15-slim-trixie is pinned at 2 digests (sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f "
        "in a/Dockerfile:1, b/Dockerfile:1; sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928 in "
        "c/Dockerfile:3); every build file on it names one digest, so a base move leaves no image behind"]


@pytest.mark.parametrize("text", [
    f"ARG BASE={OLD_315_BASE}\nFROM $BASE\n",
    f"ARG BASE={OLD_315_BASE}\nFROM ${{BASE}} AS build\nFROM {ALPINE}\n",
    f"FROM --platform=linux/amd64 {OLD_315_BASE}\n",
    f"FROM \\\n  {OLD_315_BASE}\n",
    f"FROM docker.io/library/{OLD_315_BASE}\n",
], ids=["arg", "braced-arg-stage", "platform", "continued", "full-name"])
def test_a_python_base_however_it_is_written_is_counted(tmp_path, monkeypatch, check_repo, text):
    errors = based(tmp_path, monkeypatch, check_repo, {"a/Dockerfile": f"FROM {PYTHON_315_BASE}\n", "b/Dockerfile": text})
    assert len(errors) == 1 and "pinned at 2 digests" in errors[0] and "b/Dockerfile:" in errors[0], errors


def test_one_digest_another_python_tag_and_a_build_file_under_tests_pass(tmp_path, monkeypatch, check_repo):
    files = {"a/Dockerfile": f"FROM {PYTHON_315_BASE}\n", "b/Containerfile": f"FROM {PYTHON_315_BASE}\n",
             "c/Dockerfile": "FROM python:3.12-slim-trixie@sha256:" + "1" * 64 + "\n",
             "tests/fixtures/d/Dockerfile": f"FROM {OLD_315_BASE}\n"}
    assert based(tmp_path, monkeypatch, check_repo, files) == []


@pytest.mark.parametrize("head", ["# escape=`", "#ESCAPE = \\", "# syntax=docker/dockerfile:1\n# escape=\\"],
                         ids=["backtick", "upper-case-backslash", "after-syntax"])
def test_an_escape_directive_is_refused(tmp_path, monkeypatch, check_repo, head):
    errors = based(tmp_path, monkeypatch, check_repo, {"a/Dockerfile": f"{head}\nFROM {PYTHON_315_BASE}\n"})
    assert errors == [f"a/Dockerfile:{head.count(chr(10)) + 1}: {ESCAPED}"]


# BuildKit's parser removes a byte-order mark from the first line and
# leading white space from each line before it reads a parser directive, so each head below is an escape directive to
# Docker. The check matched the line as written, met no directive and passed the file.
@pytest.mark.parametrize("head", ["  # escape=`", "\t# escape=`", "\ufeff# escape=`", "# syntax=docker/dockerfile:1\n \t# escape=\\"],
                         ids=["two-spaces", "tab", "byte-order-mark", "indented-after-syntax"])
def test_an_escape_directive_after_white_space_or_a_byte_order_mark_is_refused(tmp_path, monkeypatch, check_repo, head):
    errors = based(tmp_path, monkeypatch, check_repo, {"a/Dockerfile": f"{head}\nFROM {PYTHON_315_BASE}\n"})
    assert errors == [f"a/Dockerfile:{head.count(chr(10)) + 1}: {ESCAPED}"]


# BuildKit splits a build file into lines at a line feed alone and
# then removes leading white space as Go's unicode.IsSpace reads it, so a carriage return, a vertical tab, a form feed,
# U+0085, U+2028 or U+2029 before "# escape=`" opens an escape directive. The check read the file with universal
# newlines and split it with str.splitlines, which break a line at each of those, saw an empty first line and passed.
@pytest.mark.parametrize("head", ["\r# escape=`", "\x0b# escape=`", "\x0c# escape=`", "\x85# escape=`", "\u2028# escape=`",
                                  "\u2029# escape=`"],
                         ids=["carriage-return", "vertical-tab", "form-feed", "next-line", "line-separator", "paragraph-separator"])
def test_an_escape_directive_after_a_character_python_breaks_a_line_at_is_refused(tmp_path, monkeypatch, check_repo, head):
    errors = based(tmp_path, monkeypatch, check_repo, {"a/Dockerfile": f"{head}\nFROM {PYTHON_315_BASE}\n"})
    assert errors == [f"a/Dockerfile:1: {ESCAPED}"]


# Docker removes a byte-order mark from the first line alone, so one opening the second line starts no directive.
@pytest.mark.parametrize("head", ["# syntax=docker/dockerfile:1", "# a comment\n# escape=`", "\n# escape=`",
                                  "# syntax=docker/dockerfile:1\n\ufeff# escape=`"],
                         ids=["syntax-only", "after-a-comment", "after-an-empty-line", "byte-order-mark-on-line-2"])
def test_a_line_docker_does_not_read_as_an_escape_directive_passes(tmp_path, monkeypatch, check_repo, head):
    assert based(tmp_path, monkeypatch, check_repo, {"a/Dockerfile": f"{head}\nFROM {PYTHON_315_BASE}\n"}) == []


def test_the_repository_holds_one_python_base_and_no_escape_directive(check_repo, monkeypatch):
    monkeypatch.setattr(check_repo, "ROOT", REPO)
    errors: list[str] = []
    check_repo.check_python_base(errors)
    assert errors == []
