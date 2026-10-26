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
import re
import shlex
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath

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


def _skipped(folder: str) -> bool:
    return folder in SKIP_DIRS or folder.startswith(".venv") or (folder.startswith(".") and folder != ".github")


def _files(root: Path, match) -> list[Path]:
    """The tracked files under `root` whose name `match` accepts, outside the skipped folders."""
    found = []
    for name in tracked.files(root):
        parts = PurePosixPath(name).parts
        if match(parts[-1]) and not any(_skipped(f) for f in parts[:-1]):
            found.append(root / name)
    return sorted(found)


def _line_of(text: str, needle: str, after: int = 0) -> int:
    """The first line past `after` that holds `needle`, or `after` itself when none does."""
    for n, line in enumerate(text.splitlines(), 1):
        if n > after and needle in line:
            return n
    return max(after, 1)


def profile_pins(root: Path) -> list[Pin]:
    pins = []
    for path in [root / n for n in tracked.matching(root, "profiles/*/*.yaml")]:
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        if not isinstance(doc, dict) or "image" not in doc:
            continue
        ref = str(doc["image"])
        rel = str(path.relative_to(root))
        pins.append(image_pin(str(doc.get("tool") or path.stem), rel, _line_of(text, ref), ref))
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


def is_build_file(name: str) -> bool:
    return any(name == b or name.startswith(b + ".") or name.endswith("." + b) for b in ("Dockerfile", "Containerfile"))


def build_files(root: Path = ROOT) -> list[tuple[str, str]]:
    """(folder, file) for every Dockerfile and Containerfile, both from the repository root."""
    return [(str(p.parent.relative_to(root)) or ".", str(p.relative_to(root))) for p in _files(root, is_build_file)]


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


def dockerfile_pins(root: Path) -> list[Pin]:
    pins = []
    for folder, rel in build_files(root):
        stages: set[str] = set()
        global_args: dict[str, str | None] = {}  # declared before the first FROM: the only ones FROM can use
        stage_args: dict[str, str | None] | None = None  # None until the first FROM
        for n, inst in _instructions((root / rel).read_text(encoding="utf-8")):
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


def compose_pins(root: Path) -> list[Pin]:
    pins = []
    for path in _files(root, lambda n: bool(COMPOSE_NAME.match(n))):
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        rel = str(path.relative_to(root))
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


def workflow_pins(root: Path) -> list[Pin]:
    pins = []
    for path in [root / n for n in tracked.matching(root, ".github/workflows/*.y*ml")]:
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        rel = str(path.relative_to(root))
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


def discover(root: Path = ROOT) -> list[Pin]:
    """Every pin in the tree, one entry per place it is written."""
    return profile_pins(root) + dockerfile_pins(root) + compose_pins(root) + workflow_pins(root)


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


def dependabot_gaps(root: Path = ROOT) -> list[str]:
    """Each build folder that the docker entry of .github/dependabot.yml does not list."""
    path = root / ".github" / "dependabot.yml"
    builds = build_files(root)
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
