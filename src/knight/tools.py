"""What tools Knight can run, where each comes from, and building their images.

`knight tools list` reads the catalog and the profile files: every tool with
its status, lanes, origin (third party or in house), upstream repository, any
wrapper folder of Knight's own code, and which profiles have a profile file
the harness can run. A grandfathered tool (catalog/tools.yaml) runs as nothing
until the milestone its catalog entry names. `knight tools build` builds the
egress guard, the credential broker and every image of Knight's own a profile
builds from a folder in this repository (images.py), so the first call does
not wait for a build; a
third-party tool's folder, one with a tool.lock, is built only by `knight tools
install` (supply.install), and a call only asks the daemon for its tag's id and
holds it against the manifest (images.ready). `knight tools scan` scans Knight's
own images and each third-party image under the tag the manifest recorded, and
passes over a third-party folder that is not installed (imagescan.py).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from knight import daemons, images, profile, supply
from knight.gate import repo_root


def catalog_path(root: Path | None = None) -> Path:
    return (root or repo_root()) / "catalog" / "tools.yaml"


def catalog(root: Path | None = None) -> dict[str, Any]:
    return parse_catalog(catalog_path(root).read_bytes())


def parse_catalog(raw: bytes) -> dict[str, Any]:
    """The tools of a catalog/tools.yaml given as its bytes."""
    return yaml.safe_load(raw.decode("utf-8"))["catalog"]["tools"]


def grandfathered(root: Path | None = None) -> frozenset[str]:
    """The tools on the catalog's grandfather list: the gate allows them, and knight run refuses them until their milestone."""
    return frozenset(name for name, t in catalog(root).items() if t.get("grandfathered") is not None)


def runnable(name: str, t: dict[str, Any], root: Path | None = None) -> list[profile.Profile]:
    """The profiles the harness can load for this tool, in every lane it serves; none for a grandfathered tool."""
    if t.get("grandfathered") is not None:
        return []
    found = []
    for lane in t.get("lanes") or []:
        for p in sorted(t.get("profiles") or {}) or [None]:
            try:
                found.append(profile.load(lane, name, root, catalog_profile=p))
            except profile.ProfileError:
                continue
    return found


def rows(root: Path | None = None) -> list[dict[str, Any]]:
    out = []
    for name, t in sorted(catalog(root).items()):
        profs = runnable(name, t, root)
        out.append({
            "tool": name,
            "status": t.get("status"),
            "lanes": t.get("lanes") or [],
            "origin": t.get("origin"),
            "upstream": t.get("upstream"),
            "wrapper": t.get("wrapper"),
            "license": t.get("license"),
            "grandfathered": t.get("grandfathered"),
            "runnable": [f"{p.data['lane']}/{name}" + (f"/{p.data['catalog_profile']}" if p.data.get("catalog_profile") else "") for p in profs],
            "builds": sorted({p.data["build"] for p in profs if "build" in p.data}),
        })
    return out


# Built from this repository for every call, whatever the tool: the egress guard and the key broker.
HARNESS_IMAGES = ("guard", "broker")


def folders(root: Path | None = None) -> list[str]:
    """The egress guard, the broker and every folder a runnable profile of a current tool names under `build`, sorted."""
    return sorted({*HARNESS_IMAGES, *(f for r in rows(root) if r["status"] == "current" for f in r["builds"])})


def third_party(root: Path | None = None) -> list[str]:
    """The folders `folders` lists that carry a tool.lock, a link in its place included: a third-party tool's, whose
    image only knight tools install builds, from the artifacts its verified fetch keeps (supply.install)."""
    base = root or repo_root()
    return [f for f in folders(root) if (base / f / supply.LOCK).is_symlink() or (base / f / supply.LOCK).exists()]


def build(root: Path | None = None, *, daemon: daemons.Daemon | None = None) -> list[tuple[str, str]]:
    """Build the egress guard, the broker and every image of Knight's own a runnable profile names under `build`, on `daemon` or
    the lanes daemon; returns (folder, tag) pairs. A third-party folder (`third_party`) is never built here.

    Images are made ready without the scan check (images.ready): building is how a flagged image is replaced,
    and the refusal belongs to the calls that run it (images.ensure).
    """
    locked = set(third_party(root))
    daemon = daemon or daemons.lanes()
    return [(f, images.ready(f, root, daemon=daemon)) for f in folders(root) if f not in locked]
