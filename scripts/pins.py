"""Find every pinned image and tool version in the repository.

What it reads, with no list to keep up to date:

- every tool profile, profiles/<lane>/*.yaml, that names an `image:`
- every Dockerfile and Containerfile, in any folder at any depth: the images
  its FROM lines name (with ARG defaults filled in), and the images that
  COPY --from= and RUN --mount=...,from= pull in
- every compose file's service images (compose.yaml, compose.override.yaml,
  docker-compose.dev.yml and the like), skipping images the file builds itself
- every workflow's job containers, service containers and `docker://` steps
- every URL a workflow step downloads with curl or wget, one pin each: the
  URL must be a GitHub release, its version is read from the URL itself
  (after `${VERSION}` and other env values are filled in), and the file it is
  saved to needs a `sha256sum -c` or `shasum -a 256 -c` of its own in the same
  `run:`, against a SHA-256 written there or held in the env
- the setup actions in SETUP_ACTIONS, which need a fixed `version`
- every file of the virtual machines, sandbox/vm/ (machine_pins): the gVisor release a script names, and each line that could
  bring a program into a machine and is none of the known ones
- every `pip install` in a workflow `run:` and in a Dockerfile `RUN` (pip_installs): it needs
  --require-hashes -r FILE, and every requirement line in FILE needs a --hash=sha256:. A Dockerfile's FILE
  is the destination of a COPY in the same file, read from the tracked file that COPY takes. The requirements
  file is read as pip reads it, and no line in it may read another requirements file, a constraints file or an
  editable install
- every package an `apk add` in a Dockerfile `RUN` installs (apk_pins): its exact revision, and the Alpine
  branch whose package index serves it, read from the tag of the stage's base image
- the tools of RELEASE_LISTS (lock_pins), Ghidra and LIEF: the version their folder's tool.lock names

A new profile, a new build folder or a new compose service is picked up the
day it lands, once git tracks it: only the files git tracks are read
(scripts/tracked.py), so a gitignored build copy is never a build folder.
Tests and fixtures, dependency folders and hidden folders other than .github
are skipped, so a fixture that is unpinned on purpose never reaches the real
check.

python scripts/pins.py           prints every pin
python scripts/pins.py --json    the same as JSON
python scripts/pins.py --check   exits 1 if any pin is not a pin
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import posixpath
import hashlib
import re
import shlex
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Protocol

import yaml

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import tracked  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"node_modules", "tests", "__pycache__", "site-packages"}
COMPOSE_NAME = re.compile(r"^(docker-)?compose(\.[\w.-]+)?\.ya?ml$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
RELEASE_URL = re.compile(r"^https://github\.com/([\w.-]+/[\w.-]+)/releases/download/([^/]+)/")
LATEST_URL = re.compile(r"^https://github\.com/([\w.-]+/[\w.-]+)/releases/latest/")
DOWNLOAD = re.compile(r"\b(curl|wget)\b")
URL = re.compile(r"https?://[^\s\"']+")
# A checksum check in the same run: sha256sum -c, or shasum -a 256 -c, either flag spelled long or short.
CHECKSUM = re.compile(r"\bsha256sum\b[^\n;&|]*\s(?:-c|--check)\b"
                      r"|\bshasum\b(?=[^\n;&|]*\s(?:-a\s*|--algorithm[ =])256\b)[^\n;&|]*\s(?:-c|--check)\b")
# A fixed version: 1.2.3, v1.2.3, or a word and a hyphen before it, as in gVisor's release-20261019.0.
FIXED_VERSION = re.compile(r"^(?:v|[a-z]+-)?\d+(\.\d+)*$")
VARIABLE = re.compile(r"\$\{(\w+)\}|\$(\w+)")
# Setup actions that install a tool at the version given in `with: version:`, and where that tool is released.
SETUP_ACTIONS = {"open-policy-agent/setup-opa": "open-policy-agent/opa"}
# The uv release the repository's hash locks are compiled with. uv's resolver decides the exact versions and hash
# lines a `uv pip compile` writes, so a lock is reproducible only against a fixed uv: two people on different uv
# versions can regenerate the same inputs into different files. The version is recorded here, the one place, and is
# the uv_version fact (config/facts.yaml), copied into docs/maintenance.md, which says where it lives and how to move it.
# uv installs nowhere in CI, so no workflow reads this; scripts/check_repo.py check_uv_version holds every lock whose
# header names a uv command to a recorded version, and scripts/facts.py holds the doc copies equal to it.
UV_VERSION = "0.13.6"
# A lock uv wrote carries its command in the header, on a comment line whose first word after the `#` is `uv`. Two
# header forms appear ("autogenerated by uv via the following command", "Compiled by uv ... with the command below");
# both put the command on its own `#    uv ...` line.
UV_COMMAND = re.compile(r"^#[ \t]+(uv[ \t]+\S.*)$", re.MULTILINE)
# pip, pip3 or pip3.12, by itself or as <venv>/bin/pip, python -m pip or uv pip.
PIP = re.compile(r"^pip(\d+(\.\d+)*)?$")
# pip's global options that take a value as the next word, so the word after one is never the command.
PIP_VALUE_OPTIONS = {"--python", "--log", "--log-file", "--local-log", "--proxy", "--retries", "--timeout",
                     "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir", "--src",
                     "--keyring-provider", "--use-feature", "--use-deprecated", "--resume-retries"}
SHELLS = {"sh", "ash", "bash", "dash"}
NO_HASHES = "does not install with --require-hashes -r FILE, so pip takes whatever the package index serves"
# An Alpine package pinned to one build: name=version-rN.
APK_EXACT = re.compile(r"^\S+-r\d+$")
# =~ before =, so a fuzzy pin (name=~1.2-r0) is never read as an exact one.
APK_CONSTRAINT = re.compile(r"^([^=<>~]+)(=~|=|[<>~]=?)?(.*)$")
# apk options that take a value, so the word after them is not a package.
APK_VALUE_OPTIONS = {"-t", "--virtual", "-X", "--repository", "-p", "--root", "--arch", "--keys-dir", "--cache-dir",
                     "--repositories-file", "--timeout", "--cache-max-age", "--progress-fd", "--wait"}
APK_LOOSE = "not pinned to an exact revision, so apk takes whatever the index serves"
APK_NO_BRANCH = "installed on a base image whose tag names no Alpine release, so nothing can say which index serves it"
APK_TAGGED = "installed from a tagged repository (name@tag), whose index is not the branch's main or community one"


@dataclass
class Pin:
    kind: str  # "image" or "release"
    name: str  # what the report calls it
    file: str  # path from the repository root
    line: int
    ref: str  # as written: an image reference, or owner/repo@version
    registry: str = ""
    repository: str = ""
    tag: str = ""
    digest: str = ""
    upstream: str = ""  # owner/repo for a release binary
    version: str = ""
    problem: str = ""  # why the pin is not a pin; empty when it is
    used_in: list[str] = field(default_factory=list)
    base: bool = False  # only ever an input to a build in this repository, never run as it is
    release_tag: str = ""  # the tag its maker's list gives a release, {} for the version; empty but for lock_pins
    wait: int = 0  # the days a new release of it waits, counted from the day it was published

    @property
    def pinned(self) -> bool:
        return not self.problem

    def key(self) -> str:
        """Pins that name the same thing collapse into one row."""
        if self.kind == "image":
            return f"{self.registry}/{self.repository}:{self.tag}@{self.digest}"
        return f"{self.upstream}@{self.version}"


def parse_image(ref: str) -> tuple[str, str, str, str]:
    """Split an image reference into registry, repository, tag and digest, the way Docker reads it."""
    rest, _, digest = ref.partition("@")
    name, tag = rest, ""
    slash = rest.rfind("/")
    if ":" in rest[slash + 1:]:
        name, tag = rest.rsplit(":", 1)
    first, _, remainder = name.partition("/")
    if remainder and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first, remainder
    else:
        registry, repository = "docker.io", name
    if registry == "docker.io" and "/" not in repository:
        repository = f"library/{repository}"
    return registry, repository, tag, digest


def image_pin(name: str, file: str, line: int, ref: str) -> Pin:
    registry, repository, tag, digest = parse_image(ref)
    pin = Pin("image", name, file, line, ref, registry, repository, tag, digest, version=tag)
    if "$" in ref:
        pin.problem = "set by a variable, so nothing can check what runs"
    elif not digest:
        pin.problem = "not pinned by digest"
    elif not DIGEST.match(digest):
        pin.problem = "digest is not sha256 with 64 hexadecimal characters"
    elif not tag:
        pin.problem = "pinned by digest with no tag, so nothing can say which release it is"
    return pin


class Source(Protocol):
    """The files a pin is read from: the names taken as tracked, and where each one lies."""

    def names(self) -> tuple[str, ...]: ...

    def path(self, name: str) -> Path: ...


class Repo:
    """The files git tracks under a repository's root (scripts/tracked.py), listed again on each call."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def names(self) -> tuple[str, ...]:
        return tracked.files(self.root)

    def path(self, name: str) -> Path:
        return self.root / name


def source(root: Path | Source) -> Source:
    """A repository root as the files git tracks there; anything else with names and path, such as scripts/facts.py
    Tree, the folder scripts/audit_workflows.py reads a pull request's files from, as it is."""
    return Repo(root) if isinstance(root, (str, os.PathLike)) else root


def _skipped(folder: str) -> bool:
    return folder in SKIP_DIRS or folder.startswith(".venv") or (folder.startswith(".") and folder != ".github")


def _files(src: Source, match) -> list[str]:
    """The names in `src` whose file name `match` accepts, outside the skipped folders, in path order."""
    found = []
    for name in src.names():
        parts = PurePosixPath(name).parts
        if match(parts[-1]) and not any(_skipped(f) for f in parts[:-1]):
            found.append(name)
    return sorted(found, key=PurePosixPath)


def _line_of(text: str, needle: str, after: int = 0) -> int:
    """The first line past `after` that holds `needle`, or `after` itself when none does."""
    for n, line in enumerate(text.splitlines(), 1):
        if n > after and needle in line:
            return n
    return max(after, 1)


def profile_pins(root: Path | Source) -> list[Pin]:
    src = source(root)
    pins = []
    for rel in tracked.match(src.names(), "profiles/*/*.yaml"):
        text = src.path(rel).read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        if not isinstance(doc, dict) or "image" not in doc:
            continue
        ref = str(doc["image"])
        pins.append(image_pin(str(doc.get("tool") or PurePosixPath(rel).stem), rel, _line_of(text, ref), ref))
    return pins


def _instructions(text: str):
    """Yield (line number, instruction) with continuation lines joined and comments dropped."""
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        yield start, buf + line
        buf = ""
    if buf:
        yield start, buf


# pip's pattern for a comment in a requirements file, COMMENT_RE in pip/_internal/req/req_file.py.
REQUIREMENT_COMMENT = re.compile(r"(^|\s+)#.*$")
# The long options pip reads in a requirements file as another requirements file, a constraints file or an editable
# install. Its option parser takes any start of a long name that fits one option alone, such as --requirem or --cons.
NESTED_OPTIONS = ("--requirement", "--constraint", "--editable")
NESTED = "reads another requirements file, a constraints file or an editable install, so nothing can check its hashes"


def requirement_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (line number, line) of a requirements file as pip 26.3's preprocess joins and strips them, short of filling
    in `${NAME}` variables: a line that ends in a backslash runs on into the next with the backslash dropped and no space
    added, a comment line ends that run even when it ends in a backslash itself, and comments and empty lines go. A
    Dockerfile reads a comment line inside a continued line the other way, so _instructions stays its own."""
    joined: list[tuple[int, str]] = []
    run: list[str] = []
    start = 0
    for n, line in enumerate(text.splitlines(), 1):
        comment = REQUIREMENT_COMMENT.match(line) is not None
        if line.endswith("\\") and not comment:
            start = start if run else n
            run.append(line.strip("\\"))
            continue
        line = " " + line if comment else line
        joined.append((start, "".join(run) + line) if run else (n, line))
        run = []
    if run:
        joined.append((start, "".join(run)))
    for n, line in joined:
        line = REQUIREMENT_COMMENT.sub("", line).strip()
        if line:
            yield n, line


def reads_more(line: str) -> bool:
    """True when the options of a line from requirement_lines, the words from the first that starts with - on, as
    pip's break_args_options splits them, hold -r, -c or -e, alone or with its value joined on, or a start of one of
    NESTED_OPTIONS, with = or a space before its value. pip then installs what another file pins or an editable
    folder, whatever comes first on the line. Options that shlex cannot split, which pip refuses, count too, so a
    reader fails closed on them."""
    words = line.split(" ")
    first = next((i for i, w in enumerate(words) if w.startswith("-")), len(words))
    try:
        options = shlex.split(" ".join(words[first:]))
    except ValueError:
        return True
    for option in options:
        name = option.split("=", 1)[0]
        if name.startswith("--"):
            if len(name) > 2 and any(o.startswith(name) for o in NESTED_OPTIONS):
                return True
        elif name.startswith("-") and option[1:2] in ("r", "c", "e"):
            return True
    return False


def is_build_file(name: str) -> bool:
    return any(name == b or name.startswith(b + ".") or name.endswith("." + b) for b in ("Dockerfile", "Containerfile"))


def build_files(root: Path | Source = ROOT) -> list[tuple[str, str]]:
    """(folder, file) for every Dockerfile and Containerfile, both from the repository root."""
    return [(str(PurePosixPath(n).parent), n) for n in _files(source(root), is_build_file)]


def _arg_defaults(words: list[str], args: dict[str, str | None], inherit: dict[str, str | None]) -> None:
    """ARG NAME=value sets a default. A bare ARG NAME keeps the default NAME already has, here or before the
    first FROM, the way a stage takes in a global ARG."""
    for w in words:
        name, eq, value = w.partition("=")
        if eq:
            args[name] = value.strip("\"'")
        else:
            args[name] = args.get(name, inherit.get(name))


def _resolve(ref: str, args: dict[str, str | None]) -> str:
    """`ref` with each ${NAME} or $NAME replaced by its ARG default; a variable with no default stays as written."""
    def sub(m: re.Match) -> str:
        value = args.get(m.group(1) or m.group(2))
        return value if value is not None else m.group(0)
    return VARIABLE.sub(sub, ref)


def _from_option(words: list[str]) -> list[str]:
    """The from= values of COPY --from= and of each RUN --mount=...,from=."""
    out = []
    for w in words:
        if w.startswith("--from="):
            out.append(w[len("--from="):])
        elif w.startswith("--mount="):
            for opt in w[len("--mount="):].split(","):
                key, _, value = opt.partition("=")
                if key == "from":
                    out.append(value)
    return out


def dockerfile_pins(root: Path | Source) -> list[Pin]:
    src = source(root)
    pins = []
    for folder, rel in build_files(src):
        stages: set[str] = set()
        global_args: dict[str, str | None] = {}  # declared before the first FROM: the only ones FROM can use
        stage_args: dict[str, str | None] | None = None  # None until the first FROM
        for n, inst in _instructions(src.path(rel).read_text(encoding="utf-8")):
            words = inst.split()
            if not words:
                continue
            verb = words[0].upper()
            if verb == "ARG":
                if stage_args is None:
                    _arg_defaults(words[1:], global_args, {})
                else:
                    _arg_defaults(words[1:], stage_args, global_args)
                continue
            if verb == "FROM":
                rest = [w for w in words[1:] if not w.startswith("--")]
                refs, scope = rest[:1], global_args
                stage_args = {}
            elif verb in ("COPY", "RUN"):
                rest, refs, scope = [], _from_option(words[1:]), stage_args or {}
            else:
                continue
            for ref in refs:
                ref = _resolve(ref, scope)
                # A stage built earlier in the file, by name or by number, is not an image to pin.
                if ref.lower() != "scratch" and ref.lower() not in stages and not ref.isdigit():
                    pin = image_pin(f"{folder} base", rel, n, ref)
                    pin.base = True
                    pins.append(pin)
            if len(rest) >= 3 and rest[1].upper() == "AS":
                stages.add(rest[2].lower())
    return pins


def compose_pins(root: Path | Source) -> list[Pin]:
    src = source(root)
    pins = []
    for rel in _files(src, lambda n: bool(COMPOSE_NAME.match(n))):
        text = src.path(rel).read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        for service, spec in (doc.get("services") or {}).items():
            if not isinstance(spec, dict) or "image" not in spec:
                continue
            # An image the file builds, or one it must never pull, is local and is pinned by its Dockerfile.
            if "build" in spec or spec.get("pull_policy") == "never":
                continue
            ref = str(spec["image"])
            pins.append(image_pin(service, rel, _line_of(text, ref), ref))
    return pins


def _container_refs(job: dict) -> list[str]:
    """The images a job runs in or beside: its container and its service containers."""
    refs = []
    for spec in [job.get("container")] + list((job.get("services") or {}).values()):
        image = spec.get("image") if isinstance(spec, dict) else spec
        if image:
            refs.append(str(image))
    return refs


def _fill(text: str, env: dict) -> str:
    """`text` with ${NAME} and $NAME replaced by the env values a step sees; unknown names stay."""
    return VARIABLE.sub(lambda m: str(env.get(m.group(1) or m.group(2), m.group(0))), text)


def _words(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=False)
    except ValueError:
        return segment.split()


def _saved_to(words: list[str], url: str) -> str | None:
    """The file curl or wget writes `url` to, or None when it goes to standard output."""
    tool = next((w for w in words if DOWNLOAD.fullmatch(os.path.basename(w))), "curl")
    name = os.path.basename(url.split("?", 1)[0])
    out = None if tool.endswith("curl") else name  # curl writes to stdout unless told otherwise; wget to a file
    for i, w in enumerate(words):
        nxt = words[i + 1] if i + 1 < len(words) else None
        if w in ("-o", "--output", "-O", "--output-document") and nxt is not None and (tool.endswith("wget") or w in ("-o", "--output")):
            out = nxt
        elif w.startswith(("--output=", "--output-document=")):
            out = w.split("=", 1)[1]
        elif w in ("-O", "--remote-name") and tool.endswith("curl"):
            out = name
        elif re.fullmatch(r"-[A-Za-z]+", w) and len(w) > 2:  # bundled short flags, such as -sSLo or -qO
            last = w[-1]
            if (last == "o" and tool.endswith("curl")) or (last == "O" and tool.endswith("wget")):
                out = nxt
            elif last == "O" and tool.endswith("curl"):
                out = name
    return None if out in (None, "-") else out


def _checked(segments: list[str], file: str, env: dict) -> tuple[bool, bool]:
    """Whether a sha256sum -c or shasum -a 256 -c names `file`, and whether that check has a SHA-256 to use."""
    named = re.compile(r"(?<![\w./-])" + re.escape(file) + r"(?![\w.-])")
    found = False
    for seg in segments:
        if not CHECKSUM.search(seg) or not named.search(seg):
            continue
        found = True
        values = [seg] + [str(env.get(m.group(1) or m.group(2), "")) for m in VARIABLE.finditer(seg)]
        if any(re.search(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", v) for v in values):
            return True, True
    return found, False


def download_pins(rel: str, text: str, at: int, run: str, env: dict) -> tuple[list[Pin], int]:
    """One pin for each URL a run: fetches with curl or wget, with what keeps it from being a pin."""
    # One command per piece; a pipe stays inside its piece, so `echo ... | sha256sum -c -` is one check.
    logical = run.replace("\\\n", " ")
    segments = [seg for line in logical.splitlines() for seg in re.split(r"&&|\|\||;", line)]
    pins = []
    for seg in segments:
        if not DOWNLOAD.search(seg):
            continue
        raw_urls = URL.findall(seg)
        at = _line_of(text, raw_urls[0] if raw_urls else seg.strip(), at)
        if not raw_urls:
            pins.append(Pin("release", "download", rel, at, seg.strip(),
                            problem="set by a variable, so nothing can check what runs"))
            continue
        words = _words(_fill(seg, env))
        for raw in raw_urls:
            at = _line_of(text, raw, at)
            url = _fill(raw, env)
            m, latest = RELEASE_URL.match(url), LATEST_URL.match(url)
            upstream = (m or latest).group(1) if (m or latest) else ""
            name = upstream.split("/")[1] if upstream else "download"
            if "$" in url:
                pins.append(Pin("release", name, rel, at, url, upstream=upstream,
                                problem="set by a variable, so nothing can check what runs"))
                continue
            if latest:
                pins.append(Pin("release", name, rel, at, f"{upstream}@latest", upstream=upstream, version="latest",
                                problem="takes whatever release is newest instead of a fixed version"))
                continue
            if not m:
                pins.append(Pin("release", name, rel, at, url,
                                problem="downloaded from somewhere other than a GitHub release, so nothing can say what runs"))
                continue
            # The version is what the URL fetches, whatever VERSION says.
            tag = m.group(2)
            version = tag[1:] if re.fullmatch(r"v\d.*", tag) else tag
            pin = Pin("release", name, rel, at, f"{upstream}@{version}", upstream=upstream, version=version)
            saved = _saved_to(words, url)
            if not FIXED_VERSION.match(version):
                pin.problem = "takes whatever release is newest instead of a fixed version"
            elif saved is None:
                pin.problem = "written to standard output, so no checksum check can run on it"
            else:
                checked, hashed = _checked(segments, saved, env)
                if not checked:
                    pin.problem = f"downloaded to {saved} with no sha256sum -c or shasum -a 256 -c of that file in the same step"
                elif not hashed:
                    pin.problem = "downloaded without a SHA256 to check it against"
            pins.append(pin)
    return pins, at


def workflow_pins(root: Path | Source) -> list[Pin]:
    src = source(root)
    pins = []
    for rel in tracked.match(src.names(), ".github/workflows/*.y*ml"):
        text = src.path(rel).read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        at = 0  # jobs and steps come in file order, so each one is found below the one before
        for job_id, job in (doc.get("jobs") or {}).items():
            job = job or {}
            at = _line_of(text, f"{job_id}:", at)
            for ref in _container_refs(job):
                at = _line_of(text, ref, at)
                pins.append(image_pin(f"{job_id} container", rel, at, ref))
            for step in job.get("steps") or []:
                # A step sees the workflow's env, then the job's, then its own.
                env = {**(doc.get("env") or {}), **(job.get("env") or {}), **(step.get("env") or {})}
                run, uses = str(step.get("run") or ""), str(step.get("uses") or "")
                if uses.startswith("docker://"):
                    ref = uses[len("docker://"):]
                    at = _line_of(text, uses, at)
                    pins.append(image_pin(f"{job_id} step", rel, at, ref))
                if DOWNLOAD.search(run):
                    found, at = download_pins(rel, text, at, run, env)
                    pins += found
                action = uses.split("@", 1)[0]
                if action in SETUP_ACTIONS:
                    upstream = SETUP_ACTIONS[action]
                    version = str((step.get("with") or {}).get("version") or "")
                    at = _line_of(text, f"version: {version}" if version else uses, at)
                    pin = Pin("release", upstream.split("/")[1], rel, at, f"{upstream}@{version or 'unset'}",
                              upstream=upstream, version=version)
                    if not FIXED_VERSION.match(version):
                        pin.problem = "takes whatever release is newest instead of a fixed version"
                    pins.append(pin)
    return pins


# What brings a program into a virtual machine (sandbox/vm/). GitHub runs the repository check on a pull request and not the unit
# tests, so what is known stands here, in two halves.
#
# The two scripts that build a machine run as root in it while it has the internet, and no list of the ways that are wrong would ever
# be whole. So each is held as a whole: GUEST_SCRIPTS has the SHA-256 of its lines (`_script_sum`), comments aside, with only the versions and
# sums taken out that have a check of their own. Any other change to one of them is refused until its new sum is written here, by
# somebody who has read what the line brings in.
#
# In every other file here a line with one of the words of BRINGS is refused unless it is a known one as a whole, so a pipe, a variable or a
# second command makes it another. That keeps a change from drifting in. It does not stop a person who hides a fetch behind other words.
#
# gVisor is the wall around each tool in knight-re. Its lines are these six, in this order, the first four one behind the
# other: the archive of one named release, its check, the unpacking, the clean-up, the registration with Docker, the version.
GVISOR_STEPS = tuple(re.compile(step) for step in (
    r"curl -fsSL -o /root/gvisor\.tar\.bz2 https://github\.com/gvisor/gvisor/releases/download/release-\d{8}\.\d+/gvisor-aarch64\.tar\.bz2",
    r'echo "[0-9a-f]{64}  /root/gvisor\.tar\.bz2" \| sha256sum -c -',
    r"tar -xjf /root/gvisor\.tar\.bz2 --no-same-owner --no-same-permissions -C /usr/bin runsc gvisor-bin",
    r"rm -f /root/gvisor\.tar\.bz2",
    r' *"runsc": \{"path": "/usr/bin/runsc", "runtimeArgs": \["--platform=systrap"\]\}',
    r"runsc --version"))
# The other known lines: apt, told its packages by plain names and Docker's by exact versions too (DOCKER_PACKAGE), and Docker's signing key and repository.
MACHINE_LINES = tuple(re.compile(line) for line in (
    r"apt-get update -q", r"apt-get clean", r"apt-get install -y -q(?: [a-z0-9][a-z0-9.+-]*(?:=[0-9][0-9A-Za-z.:~+-]*)?)+",
    r"install -m 0755 -d /etc/apt/keyrings",
    r"curl -fsSL https://download\.docker\.com/linux/ubuntu/gpg \| gpg --dearmor --yes -o /etc/apt/keyrings/docker\.gpg",
    r'echo "deb \[arch=arm64 signed-by=/etc/apt/keyrings/docker\.gpg\] https://download\.docker\.com/linux/ubuntu \$VERSION_CODENAME stable"'
    r" > /etc/apt/sources\.list\.d/docker\.list",
    # An image by its digest, and the wrapper's own load of a tar it has checked against the manifest.
    r'(?:as_user docker --host "\$sock"|docker) pull [a-z0-9][a-z0-9./_-]*:[\w.-]+@sha256:[0-9a-f]{64}',
    r' *"\$docker" --host "unix://\$sock" load -i "\$work/image\.tar" >/dev/null \|\| die "docker load failed for \$file"',
    # What the wrappers have the guest run: the two scripts above, and in the run phase, which has no way out, the probes and knight-net's turn.
    r' +limactl shell "\$NAME" -- sudo sh -s <"\$HERE/provision(?:-net)?\.sh" \|\| die "provision(?:-net)?\.sh failed; knight-(?:re|net) stopped"',
    r' +"\$limactl_path" shell "\$NAME" -- sudo sh -s <"\$HERE/probes/\$name\.sh" >/dev/null 2>&1; then',
    r' +"\$limactl_path" shell "\$NAME" -- sudo sh -s -- "\$@" <"\$HERE/net-turn\.sh" >/dev/null 2>&1; then'))
GUEST_SCRIPTS = {
    "sandbox/vm/provision.sh": "7068296c4829b4044b1d79dda8ca3b232b6966f7c4990ce9da1d781fa5360e3a",
    "sandbox/vm/provision-net.sh": "3edcf286793f6f564b39e619fd5d36bc3d0d9c1105b4c205e6e252c89ad9e225"}
# The words of a line that could bring a program in, and the packages whose version only the line itself says.
BRINGS = re.compile(r"\b(?:apt|apt-get|aptitude|add-apt-repository|dpkg|dnf|yum|apk|snap|flatpak|pip3?|pipx|npm|npx|gem|cargo|git|curl|wget|scp|sftp|rsync)\b"
                    r'|\bgo (?:install|get|run)\b|\bdocker"?(?=\s)[^|;&]*\s(?:pull|cp|run|load|import|create|build|exec)\s|https?://|\.deb\b|\blimactl(?:_path)?"? +(?:shell|copy|cp)\b', re.IGNORECASE)
DOCKER_PACKAGE = re.compile(r"^(?:docker[\w.-]*|containerd[\w.-]*)$")
# The keys a machine's template may have. Lima knows others that run commands in the guest or take another template in.
TEMPLATE_KEYS = frozenset({"vmType", "arch", "cpus", "memory", "disk", "images", "mounts", "mountType", "containerd", "ssh", "portForwards",
                           "hostResolver", "propagateProxyEnv", "dns", "video"})
NOT_A_STEP = "a line that names gVisor and is none of its known steps (scripts/pins.py GVISOR_STEPS), so nothing says which gVisor it brings"
NOT_IN_ORDER = "gVisor in other steps than fetch, check, unpack and clean up, one behind the other, then registered, then its version"
NOT_KNOWN = "a line that can bring a program into the machine and is none of the known ones (scripts/pins.py MACHINE_LINES)"
NO_VERSION = "installed by apt at no exact version, so it takes whatever its repository serves that day"
NOT_THE_SCRIPT = ("a script that builds a machine and is not the one whose lines have their sum in scripts/pins.py GUEST_SCRIPTS: read what each changed line "
                  "brings into the machine, then write the new sum, {found}")
NOT_A_KEY = "a key of a machine's template that is none of the known ones (scripts/pins.py TEMPLATE_KEYS); what a machine holds is said in its script alone"
A_DOOR = "a way into the machine beside its script: no folder of the Mac is mounted, Lima's own containerd stays off, and each image has its location, its arch and a SHA-256 digest, and nothing beside them"


def _template_doors(text: str) -> list[tuple[int, str, str]]:
    """What a machine's template holds beside the known keys, or under one of them that opens another way in."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        return [(1, "the template", NOT_A_KEY)]
    found = [(str(key), NOT_A_KEY) for key in doc if key not in TEMPLATE_KEYS]
    images = doc.get("images")
    sound = {"mounts": doc.get("mounts") == [], "containerd": doc.get("containerd") == {"system": False, "user": False},
             "images": isinstance(images, list) and bool(images) and all(isinstance(i, dict) and set(i) == {"location", "arch", "digest"} and DIGEST.fullmatch(str(i["digest"])) for i in images)}
    found += [(key, A_DOOR) for key, holds in sound.items() if not holds]
    return [(_line_of(text, f"{key}:"), f"{key}:", why) for key, why in found]


def _script_sum(text: str) -> str:
    """The SHA-256 of a build script's lines, comments and empty lines aside, with what has a check of its own taken out: the version of a package on an
    apt line, and gVisor's release and its SHA-256, which tests/test_vm_wrappers.py GVISOR records."""
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    lines = [re.sub(r"=[0-9][0-9A-Za-z.:~+-]*", "=", line) if line.startswith("apt-get install ") else line for line in lines]
    lines = [re.sub(r"\b[0-9a-f]{64}\b|(?<=/)release-\d{8}\.\d+(?=/)", "", line) if any(step.fullmatch(line) for step in GVISOR_STEPS) else line for line in lines]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def machine_pins(root: Path | Source) -> list[Pin]:
    """The gVisor release the scripts of sandbox/vm/ name, held as a workflow's download is, so the daily check follows it, and
    every line of a file there that could bring a program into a machine another way, each with why it is refused.

    A comment is no command: a whole line that starts with `#`, or with `;` in a sandbox profile. C source is not read."""
    src = source(root)
    pins: list[Pin] = []
    for rel in (name for name in src.names() if name.startswith("sandbox/vm/") and not name.endswith(".c")):
        text = src.path(rel).read_text(encoding="utf-8")
        mark = ";" if rel.endswith(".sb") else "#"
        script = not rel.endswith((".sb", ".yaml", ".yml"))
        steps: list[tuple[int, int]] = []
        found: list[tuple[int, str, str]] = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(mark):
                continue
            step = next((k for k, form in enumerate(GVISOR_STEPS) if form.fullmatch(line)), None)
            if step is not None:
                steps.append((n, step))
            elif re.search(r"gvisor|runsc", line, re.IGNORECASE):
                found.append((n, line, NOT_A_STEP))
            elif script and BRINGS.search(line):
                if not any(form.fullmatch(line) for form in MACHINE_LINES):
                    found.append((n, line, NOT_KNOWN))
                elif line.startswith("apt-get install "):
                    packages = (word.partition("=") for word in line.split()[4:])
                    found += [(n, name, NO_VERSION) for name, _, version in packages if DOCKER_PACKAGE.fullmatch(name) and not version]
        if steps and ([k for _, k in steps] != list(range(len(GVISOR_STEPS))) or steps[3][0] - steps[0][0] != 3):
            found.append((steps[0][0], "gVisor", NOT_IN_ORDER))
        elif steps:
            pins += download_pins(rel, text, 0, "\n".join(line for line in text.splitlines() if any(form.fullmatch(line) for form in GVISOR_STEPS)), {})[0]
        if rel.endswith((".yaml", ".yml")):
            found += _template_doors(text)
        if rel in GUEST_SCRIPTS and (held := _script_sum(text)) != GUEST_SCRIPTS[rel]:
            found.append((1, "the script as a whole", NOT_THE_SCRIPT.format(found=held)))
        pins += [Pin("release", "a machine's own", rel, n, said.strip()[:80], problem=why) for n, said, why in found]
    return pins


@dataclass
class PipInstall:
    file: str  # the workflow or Dockerfile, from the repository root
    line: int
    command: str  # as written, one command of the run
    requirements: list[str]  # each -r FILE, as written
    problem: str = ""  # why it is not a hashed install; empty when it is


def _split(line: str) -> list[str]:
    """`line` cut at each &&, || and ; that no quote holds, so the command a shell -c runs stays in one piece."""
    out, start, quote, i = [], 0, "", 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = ""
        elif c == "\\":
            i += 1
        elif c in "'\"":
            quote = c
        elif c == ";" or line.startswith(("&&", "||"), i):
            out.append(line[start:i])
            i += 1 if c == ";" else 2
            start = i
            continue
        i += 1
    return out + [line[start:]]


def _pieces(run: str):
    """Each command of a shell run, with a needle from its first line to find it in the file by."""
    for line in run.replace("\\\n", "  ").splitlines():
        for piece in _split(line):
            if piece.strip():
                yield piece.strip(), re.split(r"\s{2,}", piece.strip())[0]


def _commands(words: list[str]) -> list[list[str]]:
    """`words` as one command, or, when they run sh, ash, bash or dash with -c, each command of the string it runs."""
    for i, w in enumerate(words):
        if os.path.basename(w) not in SHELLS:
            continue
        for j in range(i + 1, len(words) - 1):
            if not words[j].startswith("-") or words[j].startswith("--"):
                break
            if "c" in words[j][1:]:
                return [inner for piece, _ in _pieces(words[j + 1]) for inner in _commands(_words(piece))]
    return [words]


def _pip_args(words: list[str]) -> list[str] | None:
    """The words after `install` when `words` runs pip install, or None when they do not.

    Global options may come between pip and install, as in pip -q install or pip --timeout 30 install."""
    for i, w in enumerate(words):
        if not PIP.match(os.path.basename(w)):
            continue
        j = i + 1
        while j < len(words) and words[j].startswith("-"):
            j += 2 if words[j] in PIP_VALUE_OPTIONS else 1
        if j < len(words) and words[j] == "install":
            return words[j + 1:]
    return None


def _requirement_files(args: list[str]) -> list[str]:
    out = []
    for i, a in enumerate(args):
        if a in ("-r", "--requirement") and i + 1 < len(args):
            out.append(args[i + 1])
        elif a.startswith("--requirement="):
            out.append(a.split("=", 1)[1])
        elif a.startswith("-r") and len(a) > 2 and not a.startswith("--"):
            out.append(a[2:])
    return out


def _unhashed(path: Path) -> tuple[int, str, str] | None:
    """The first line of a requirements file whose install nothing checks by hash, as (line number, what it shows, why):
    a requirement with no --hash=sha256:, or a line that reads another requirements file, a constraints file or an
    editable install (reads_more), which cannot carry a hash. The file is read as pip reads it (requirement_lines)."""
    for n, line in requirement_lines(path.read_text(encoding="utf-8")):
        if reads_more(line):
            return n, line, NESTED
        # Options such as --index-url are not requirements.
        if line.startswith("-"):
            continue
        if "--hash=sha256:" not in line:
            return n, line.split()[0], "has no --hash=sha256:"
    return None


def _pip_install(src: Source, rel: str, line: int, command: str, args: list[str], locate) -> PipInstall:
    """`locate(FILE)` gives the tracked path FILE is read from, or the reason there is none."""
    reqs = _requirement_files(args)
    found = PipInstall(rel, line, command, reqs)
    if "--require-hashes" not in args or not reqs:
        found.problem = NO_HASHES
        return found
    tracked_files = set(src.names())
    for req in reqs:
        if "$" in req:
            found.problem = f"reads {req}, set by a variable, so nothing can check its hashes"
            return found
        where = locate(req)
        if where.startswith("!"):
            found.problem = f"reads {req}, {where[1:]}, so nothing can check its hashes"
            return found
        if where not in tracked_files:
            found.problem = f"reads {req}, which git does not track, so nothing can check its hashes"
            return found
        bad = _unhashed(src.path(where))
        if bad:
            found.problem = f"reads {req}, whose line {bad[0]} ({bad[1]}) {bad[2]}"
            return found
    return found


def _normal(path: str) -> str:
    return os.path.normpath(path).replace(os.sep, "/")


def _copied_from(rel: str, folder: str, insts: list[tuple[int, str]], dest: str, at: int) -> str:
    """The tracked path a COPY in a Dockerfile puts at `dest`, read from the build folder, as the RUN on line `at` sees it.

    A relative path joins the WORKDIR in force, and a COPY destination that ends in a slash, names a WORKDIR (. and ./
    included) or takes more than one source is a folder, so each source keeps its own name there. Only a COPY in the
    RUN's own stage and before it counts, and one with --from copies from another image, never from the build folder."""
    workdir, folders, placed = "/", {"/"}, {}
    for n, inst in insts:
        words = inst.split()
        if not words:
            continue
        kind = words[0].upper()
        if n >= at:
            break
        if kind == "FROM":
            workdir, folders, placed = "/", {"/"}, {}
        elif kind == "WORKDIR" and len(words) > 1:
            workdir = posixpath.normpath(posixpath.join(workdir, words[1]))
            folders.add(workdir)
        elif kind == "COPY" and not any(w.startswith("--from") for w in words[1:]):
            rest = [w for w in words[1:] if not w.startswith("--")]
            if len(rest) < 2:
                continue
            to = posixpath.normpath(posixpath.join(workdir, rest[-1]))
            into = rest[-1].endswith("/") or to in folders or len(rest) > 2
            if into:
                folders.add(to)
            for src in rest[:-1]:
                placed[posixpath.join(to, posixpath.basename(src)) if into else to] = (
                    _normal(os.path.join(folder, src)) if folder != "." else _normal(src))
    return placed.get(posixpath.normpath(posixpath.join(workdir, dest)), f"!which no COPY in {rel} puts there")


def pip_installs(root: Path | Source = ROOT) -> list[PipInstall]:
    """Every pip install in a workflow run and a Dockerfile RUN, with why it is not a hashed install."""
    src = source(root)
    out = []
    for rel in tracked.match(src.names(), ".github/workflows/*.y*ml"):
        text = src.path(rel).read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        at = 0
        for job in (doc.get("jobs") or {}).values():
            job = job or {}
            for step in job.get("steps") or []:
                env = {**(doc.get("env") or {}), **(job.get("env") or {}), **(step.get("env") or {})}
                wd = str(step.get("working-directory") or ((job.get("defaults") or {}).get("run") or {}).get("working-directory") or ".")
                for command, needle in _pieces(str(step.get("run") or "")):
                    for words in _commands(_words(_fill(command, env))):
                        args = _pip_args(words)
                        if args is None:
                            continue
                        at = _line_of(text, needle, at)
                        out.append(_pip_install(src, rel, at, command, args,
                                                lambda req, wd=wd: _normal(os.path.join(wd, req))))
    for folder, rel in build_files(src):
        insts = list(_instructions(src.path(rel).read_text(encoding="utf-8")))
        for n, inst in insts:
            words = inst.split(None, 1)
            if len(words) < 2 or words[0].upper() != "RUN":
                continue
            for command, _ in _pieces(words[1]):
                for argv in _commands(_words(command)):
                    args = _pip_args(argv)
                    if args is not None:
                        out.append(_pip_install(src, rel, n, command, args,
                                                lambda req, rel=rel, folder=folder, insts=insts, n=n: _copied_from(rel, folder, insts, req, n)))
    return out


@dataclass
class ApkPin:
    file: str  # the Dockerfile, from the repository root
    line: int
    package: str
    revision: str  # the exact version-rN, or empty when the package is not pinned to one
    branch: str  # the Alpine branch whose index serves it, such as v3.24, or empty when the base names none
    problem: str = ""  # why it is not a pin; empty when it is

    @property
    def ref(self) -> str:
        return f"{self.package}={self.revision}" if self.revision else self.package


def alpine_branch(ref: str) -> str:
    """The Alpine branch an image is built on, from its tag: alpine:3.24.2 and golang:1.27.3-alpine3.24 give v3.24."""
    _, repository, tag, _ = parse_image(ref)
    if repository == "library/alpine":
        if tag == "edge":
            return "edge"
        m = re.match(r"^(\d+)\.(\d+)(?:\.|$)", tag)
    else:
        m = re.search(r"(?:^|-)alpine(\d+)\.(\d+)(?:$|[.-])", tag)
    return f"v{m.group(1)}.{m.group(2)}" if m else ""


def _run_commands(body: str) -> list[list[str]]:
    """The commands of a RUN, each as its words: one for the exec form, one per shell command otherwise."""
    words = body.split()
    while words and words[0].startswith("--"):  # RUN --mount=... and the like
        body = body.split(None, 1)[1] if len(words) > 1 else ""
        words = body.split()
    if body.startswith("["):
        try:
            argv = json.loads(body)
        except ValueError:
            argv = None
        if isinstance(argv, list) and all(isinstance(a, str) for a in argv):
            if len(argv) >= 3 and os.path.basename(argv[0]) in ("sh", "ash", "bash") and argv[-2] == "-c":
                body = argv[-1]
            else:
                return [argv]
    return [_words(command) for command, _ in _pieces(body)]


def _apk_added(words: list[str]) -> list[str]:
    """The packages `words` installs when they run apk add, or nothing when they do not."""
    rest = []
    for i, w in enumerate(words):
        if os.path.basename(w) == "apk":
            rest = words[i + 1:]
            break
    out, verb, skip = [], "", False
    for w in rest:
        if skip:
            skip = False
        elif w in APK_VALUE_OPTIONS:
            skip = True
        elif w.startswith("-"):
            continue
        elif not verb:
            verb = w
            if verb != "add":
                return []
        else:
            out.append(w)
    return out


def apk_pins(root: Path | Source = ROOT) -> list[ApkPin]:
    """Every package an apk add in a Dockerfile RUN installs, with its revision and the Alpine branch it comes from."""
    src = source(root)
    out = []
    for _, rel in build_files(src):
        global_args: dict[str, str | None] = {}
        stage_args: dict[str, str | None] | None = None
        stages: dict[str, str] = {}  # stage name or number to its Alpine branch
        branch, count = "", 0
        for n, inst in _instructions(src.path(rel).read_text(encoding="utf-8")):
            words = inst.split()
            verb = words[0].upper() if words else ""
            if verb == "ARG":
                _arg_defaults(words[1:], global_args if stage_args is None else stage_args,
                              {} if stage_args is None else global_args)
            elif verb == "FROM":
                rest = [w for w in words[1:] if not w.startswith("--")]
                ref = _resolve(rest[0], global_args) if rest else ""
                branch = stages.get(ref.lower()) or alpine_branch(ref)
                stages[str(count)] = branch
                count += 1
                if len(rest) >= 3 and rest[1].upper() == "AS":
                    stages[rest[2].lower()] = branch
                stage_args = {}
            elif verb == "RUN" and len(words) > 1:
                for command in _run_commands(inst.split(None, 1)[1]):
                    for spec in _apk_added(command):
                        m = APK_CONSTRAINT.match(spec)
                        name, op, version = (m.group(1), m.group(2), m.group(3)) if m else (spec, None, "")
                        exact = op == "=" and bool(APK_EXACT.match(version))
                        pin = ApkPin(rel, n, name.split("@", 1)[0], version if exact else "", branch)
                        if "@" in name:
                            pin.problem = APK_TAGGED
                        elif not exact:
                            pin.problem = APK_LOOSE
                        elif not branch:
                            pin.problem = APK_NO_BRANCH
                        out.append(pin)
    return out


def _leading_comment_block(text: str) -> str:
    """Every line from the top until the first that is neither blank nor a comment: a lock's header."""
    out = []
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            break
        out.append(line)
    return "".join(out)


def uv_locks(root: Path | Source = ROOT) -> list[tuple[str, int, str]]:
    """(file, line, command) for every tracked requirements lock whose header names a uv command (UV_COMMAND).

    A hash lock is reproducible only against the uv that wrote it, so a lock naming uv needs a recorded uv version
    (UV_VERSION); scripts/check_repo.py check_uv_version holds them to it. Only the leading comment block is read,
    the header uv writes its command in, so a `# uv ...` comment in the body is not a match. Files under tests/ and
    the other skipped folders are left out, so a fixture lock is never one of these.
    """
    src = source(root)
    out = []
    for rel in _files(src, lambda n: n.startswith("requirements") and n.endswith(".txt")):
        header = _leading_comment_block(src.path(rel).read_text(encoding="utf-8"))
        m = UV_COMMAND.search(header)
        if m:
            out.append((rel, header[: m.start()].count("\n") + 1, m.group(1).strip()))
    return out


# Tools whose files a folder's tool lock pins, so nothing above finds them, with the list of releases their maker publishes on
# GitHub: the repository, and the tag it gives a release, {} standing for the version. The daily freshness check follows each
# (tool_freshness.check_listed). Ghidra's zip comes from there; LIEF's wheels come from PyPI, and Dependabot proposes them too.
RELEASE_LISTS = {"ghidra": ("NationalSecurityAgency/ghidra", "Ghidra_{}_build"), "re-identify": ("lief-project/LIEF", "{}")}
NUMBERS = re.compile(r"^\d+(\.\d+){1,3}$")
# Where a tool's build folder lies: layout.CONTAINERS, written here since this script loads without Knight's package (tests/test_pins.py
# holds the two equal).
CONTAINERS = "containers"


def lock_pins(root: Path | Source = ROOT) -> list[Pin]:
    """One pin for each tool of RELEASE_LISTS whose folder holds a tracked tool lock: the version its lock names, and as `wait`
    the days its trust row makes a new release wait. What cannot be read is the pin's problem, so it is never called current."""
    src = source(root)
    names = set(src.names())
    out = []
    for folder, (upstream, form) in RELEASE_LISTS.items():
        lock, trust = f"{CONTAINERS}/{folder}/tool.lock", "config/supply/trust.yaml"
        if lock not in names:
            continue
        version, days, problem = "", None, ""
        try:
            entry = json.loads(src.path(lock).read_text(encoding="utf-8"))
            version = str(entry.get("version") or "") if isinstance(entry, dict) else ""
        except (OSError, ValueError):
            problem = "not followed: its tool lock cannot be read"
        if not problem and not NUMBERS.fullmatch(version):
            problem = "not followed: its tool lock names no version of numbers"
        rows = yaml.safe_load(src.path(trust).read_text(encoding="utf-8")) if trust in names else None
        for row in (rows.get("rows") or []) if isinstance(rows, dict) else []:
            if isinstance(row, dict) and row.get("tool") == folder:
                days = row.get("cooldown_days")
        if not problem and (type(days) is not int or days < 0):
            problem = "not followed: its trust row names no whole number of days a release waits"
        out.append(Pin("release", upstream.split("/")[1], lock, 1, f"{upstream}@{version or 'unread'}", upstream=upstream, version=version,
                       problem=problem, release_tag=form, wait=days if type(days) is int else 0))
    return out


def discover(root: Path | Source = ROOT) -> list[Pin]:
    """Every pin in the tree, one entry per place it is written. `root` is a repository root, or a Source."""
    src = source(root)
    return profile_pins(src) + dockerfile_pins(src) + compose_pins(src) + workflow_pins(src) + machine_pins(src)


def grouped(pins: list[Pin]) -> list[Pin]:
    """One entry per distinct pin, with every place it is written in used_in."""
    out: dict[str, Pin] = {}
    for p in pins:
        where = f"{p.file}:{p.line}"
        if p.key() in out:
            first = out[p.key()]
            first.used_in.append(where)
            first.base = first.base and p.base  # scanned as it is if anything runs it as it is
            if p.name not in first.name.split(", "):
                first.name += f", {p.name}"
        else:
            out[p.key()] = Pin(**{**asdict(p), "used_in": [where]})
    return list(out.values())


def unpinned(pins: list[Pin]) -> list[Pin]:
    return [p for p in pins if not p.pinned]


def dependabot_gaps(root: Path | Source = ROOT) -> list[str]:
    """Each build folder that the docker entry of .github/dependabot.yml does not list."""
    src = source(root)
    path = src.path(".github/dependabot.yml")
    builds = build_files(src)
    if not path.is_file():
        return [".github/dependabot.yml: missing, so no build folder gets base image bumps"] if builds else []
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    listed = []
    for entry in doc.get("updates") or []:
        if isinstance(entry, dict) and entry.get("package-ecosystem") == "docker":
            listed += [str(d) for d in entry.get("directories") or []] + ([str(entry["directory"])] if entry.get("directory") else [])
    out = []
    for folder, rel in builds:
        want = "/" if folder == "." else f"/{folder}"
        if not any(fnmatch.fnmatchcase(want, d.rstrip("/") or "/") for d in listed):
            out.append(f"{rel}: the folder {want} is not under the docker entry's directories in .github/dependabot.yml, "
                       "so Dependabot never proposes a bump of its base image")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--check", action="store_true", help="exit 1 if any pin is not a pin")
    args = ap.parse_args()
    pins = discover(args.root.resolve())
    if args.json:
        print(json.dumps([asdict(p) | {"pinned": p.pinned} for p in pins], indent=2))
    else:
        for p in pins:
            state = "pinned" if p.pinned else f"NOT PINNED: {p.problem}"
            print(f"{p.file}:{p.line}  {p.kind:7}  {p.name:24}  {p.version or '-':20}  {state}")
    bad = unpinned(pins)
    if args.check:
        for p in bad:
            print(f"error: {p.file}:{p.line}: {p.ref} is {p.problem}", file=sys.stderr)
    return 1 if args.check and bad else 0


if __name__ == "__main__":
    sys.exit(main())
