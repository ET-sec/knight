"""Find every pinned image and tool version in the repository.

What it reads, with no list to keep up to date:

- every tool profile, profiles/<lane>/*.yaml, that names an `image:`
- every Dockerfile and Containerfile, in any folder at any depth: the images
  its FROM lines name (with ARG defaults filled in), and the images that
  COPY --from= and RUN --mount=...,from= pull in
- every compose file's service images (compose.yaml, compose.override.yaml,
  docker-compose.dev.yml and the like), skipping images the file builds itself
- every workflow's job containers, service containers and `docker://` steps
- every workflow step that downloads with curl or wget: it needs a `VERSION`
  (on the step, the job or the workflow), a GitHub release URL, a `SHA256`,
  and a `sha256sum -c` or `shasum -a 256 -c` in the same `run:`
- the setup actions in SETUP_ACTIONS, which need a fixed `version`

A new profile, a new build folder or a new compose service is picked up the
day it lands. Tests and fixtures, dependency folders and hidden folders other
than .github are skipped, so a fixture that is unpinned on purpose never
reaches the real check.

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
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"node_modules", "tests", "__pycache__", "site-packages"}
COMPOSE_NAME = re.compile(r"^(docker-)?compose(\.[\w.-]+)?\.ya?ml$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
RELEASE_URL = re.compile(r"github\.com/([\w.-]+/[\w.-]+)/releases/download/")
DOWNLOAD = re.compile(r"\b(curl|wget)\b")
URL = re.compile(r"https?://[^\s\"']+")
# A checksum check in the same run: sha256sum -c, or shasum -a 256 -c, either flag spelled long or short.
CHECKSUM = re.compile(r"\bsha256sum\b[^\n;&|]*\s(?:-c|--check)\b"
                      r"|\bshasum\b(?=[^\n;&|]*\s(?:-a\s*|--algorithm[ =])256\b)[^\n;&|]*\s(?:-c|--check)\b")
FIXED_VERSION = re.compile(r"^v?\d+(\.\d+)*$")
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
    found = []
    for here, folders, files in os.walk(root):
        folders[:] = [f for f in folders if not _skipped(f)]
        found += [Path(here) / f for f in files if match(f)]
    return sorted(found)


def _line_of(text: str, needle: str, after: int = 0) -> int:
    """The first line past `after` that holds `needle`, or `after` itself when none does."""
    for n, line in enumerate(text.splitlines(), 1):
        if n > after and needle in line:
            return n
    return max(after, 1)


def profile_pins(root: Path) -> list[Pin]:
    pins = []
    for path in sorted((root / "profiles").glob("*/*.yaml")):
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


def _arg_defaults(words: list[str], args: dict[str, str | None]) -> None:
    for w in words:
        name, eq, value = w.partition("=")
        args[name] = value.strip("\"'") if eq else None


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
        args: dict[str, str | None] = {}
        for n, inst in _instructions((root / rel).read_text(encoding="utf-8")):
            words = inst.split()
            if not words:
                continue
            verb = words[0].upper()
            if verb == "ARG":
                _arg_defaults(words[1:], args)
                continue
            if verb == "FROM":
                rest = [w for w in words[1:] if not w.startswith("--")]
                refs = rest[:1]
            elif verb in ("COPY", "RUN"):
                rest, refs = [], _from_option(words[1:])
            else:
                continue
            for ref in refs:
                ref = _resolve(ref, args)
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


def _download_pin(rel: str, line: int, run: str, env: dict) -> Pin:
    """One pin for a run: that downloads with curl or wget, with what keeps it from being a pin."""
    m = RELEASE_URL.search(run)
    upstream = m.group(1) if m else ""
    url = URL.search(run)
    version = str(env.get("VERSION", "")) if "VERSION" in env else ""
    if not version:
        ref = url.group(0) if url else run.strip().splitlines()[0]
        return Pin("release", upstream.split("/")[1] if upstream else "download", rel, line, ref, upstream=upstream,
                   problem="downloaded with curl or wget and no VERSION, so nothing can say what runs")
    pin = Pin("release", upstream.split("/")[1] if upstream else "download", rel, line,
              f"{upstream or (url.group(0) if url else 'download')}@{version}", upstream=upstream, version=version)
    if not upstream:
        pin.problem = "downloaded from somewhere other than a GitHub release, so nothing can say how far behind it is"
    elif not SHA256.match(str(env.get("SHA256", ""))):
        pin.problem = "downloaded without a SHA256 to check it against"
    elif not CHECKSUM.search(run):
        pin.problem = "downloaded without a checksum check (sha256sum -c or shasum -a 256 -c) in the same step"
    return pin


def workflow_pins(root: Path) -> list[Pin]:
    pins = []
    for path in sorted((root / ".github/workflows").glob("*.y*ml")):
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
                    first = next(ln.strip() for ln in run.splitlines() if DOWNLOAD.search(ln))
                    at = _line_of(text, first, at)
                    pins.append(_download_pin(rel, at, run, env))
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
