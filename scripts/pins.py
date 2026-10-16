"""Find every pinned image and tool version in the repository.

What it reads, with no list to keep up to date:

- every tool profile, profiles/<lane>/*.yaml, that names an `image:`
- every Dockerfile's FROM lines, in any folder at any depth
- every compose file's service images, skipping images the file builds itself
- every workflow step that downloads a release binary by `VERSION` and checks
  it by `SHA256`, and the setup actions in SETUP_ACTIONS that take a `version`

A new profile, a new build folder or a new compose service is picked up the
day it lands. Tests and fixtures, dependency folders and hidden folders other
than .github are skipped, so a fixture that is unpinned on purpose never
reaches the real check.

python scripts/pins.py           prints every pin
python scripts/pins.py --json    the same as JSON
python scripts/pins.py --check   exits 1 if any image is not pinned by digest
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"node_modules", "tests", "__pycache__", "site-packages"}
COMPOSE_NAMES = {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
RELEASE_URL = re.compile(r"github\.com/([\w.-]+/[\w.-]+)/releases/download/")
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


def dockerfile_pins(root: Path) -> list[Pin]:
    pins = []
    for path in _files(root, lambda n: n == "Dockerfile" or n.startswith("Dockerfile.") or n.endswith(".Dockerfile")):
        rel = str(path.relative_to(root))
        folder = str(path.parent.relative_to(root)) or "."
        stages: set[str] = set()
        for n, inst in _instructions(path.read_text(encoding="utf-8")):
            words = inst.split()
            if not words or words[0].upper() != "FROM":
                continue
            args = [w for w in words[1:] if not w.startswith("--")]
            if not args:
                continue
            ref = args[0]
            if ref.lower() != "scratch" and ref.lower() not in stages:
                pins.append(image_pin(f"{folder} base", rel, n, ref))
            if len(args) >= 3 and args[1].upper() == "AS":
                stages.add(args[2].lower())
    return pins


def compose_pins(root: Path) -> list[Pin]:
    pins = []
    for path in _files(root, lambda n: n in COMPOSE_NAMES):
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


def workflow_pins(root: Path) -> list[Pin]:
    pins = []
    for path in sorted((root / ".github/workflows").glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        rel = str(path.relative_to(root))
        at = 0  # steps come in file order, so each one is found below the one before
        for job in (doc.get("jobs") or {}).values():
            for step in (job or {}).get("steps") or []:
                env, run, uses = step.get("env") or {}, str(step.get("run") or ""), str(step.get("uses") or "")
                m = RELEASE_URL.search(run)
                if m and "VERSION" in env:
                    version = str(env["VERSION"])
                    upstream = m.group(1)
                    at = _line_of(text, f"VERSION: {version}", at)
                    pin = Pin("release", upstream.split("/")[1], rel, at,
                              f"{upstream}@{version}", upstream=upstream, version=version)
                    if not SHA256.match(str(env.get("SHA256", ""))):
                        pin.problem = "downloaded without a SHA256 to check it against"
                    pins.append(pin)
                action = uses.split("@", 1)[0]
                if action in SETUP_ACTIONS and (step.get("with") or {}).get("version"):
                    version = str(step["with"]["version"])
                    upstream = SETUP_ACTIONS[action]
                    at = _line_of(text, f"version: {version}", at)
                    pins.append(Pin("release", upstream.split("/")[1], rel, at,
                                    f"{upstream}@{version}", upstream=upstream, version=version))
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
            if p.name not in first.name.split(", "):
                first.name += f", {p.name}"
        else:
            out[p.key()] = Pin(**{**asdict(p), "used_in": [where]})
    return list(out.values())


def unpinned(pins: list[Pin]) -> list[Pin]:
    return [p for p in pins if not p.pinned]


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
