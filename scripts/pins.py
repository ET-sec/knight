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
- every `pip install` in a workflow `run:` and in a Dockerfile `RUN` (pip_installs): it needs
  --require-hashes -r FILE, and every requirement line in FILE needs a --hash=sha256:. A Dockerfile's FILE
  is the destination of a COPY in the same file, read from the tracked file that COPY takes. The requirements
  file is read as pip reads it, and no line in it may read another requirements file, a constraints file or an
  editable install
- every package an `apk add` in a Dockerfile `RUN` installs (apk_pins): its exact revision, and the Alpine
  branch whose package index serves it, read from the tag of the stage's base image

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
APK_CONSTRAINT = re.compile(r"^([^=<>~]+)(=|[<>~]=?|=~)?(.*)$")
# apk options that take a value, so the word after them is not a package.
APK_VALUE_OPTIONS = {"-t", "--virtual", "-X", "--repository", "-p", "--root", "--arch", "--keys-dir", "--cache-dir",
                     "--repositories-file", "--timeout", "--cache-max-age", "--progress-fd", "--wait"}
APK_LOOSE = "not pinned to an exact revision, so apk takes whatever the index serves"
APK_NO_BRANCH = "installed on a base image whose tag names no Alpine release, so nothing can say which index serves it"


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
                        pin = ApkPin(rel, n, name, version if exact else "", branch)
                        if not exact:
                            pin.problem = APK_LOOSE
                        elif not branch:
                            pin.problem = APK_NO_BRANCH
                        out.append(pin)
    return out


def discover(root: Path | Source = ROOT) -> list[Pin]:
    """Every pin in the tree, one entry per place it is written. `root` is a repository root, or a Source."""
    src = source(root)
    return profile_pins(src) + dockerfile_pins(src) + compose_pins(src) + workflow_pins(src)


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
