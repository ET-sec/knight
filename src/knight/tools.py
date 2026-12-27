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

import math
import re
from pathlib import Path
from typing import Any

import yaml

from knight import daemons, images, layout, packed, profile, supply
from knight.gate import repo_root


class CatalogError(TypeError):
    """A catalog/tools.yaml whose values the gate would read otherwise than the harness, so no call is judged against
    it. A TypeError, so each reader that already refuses a catalog of the wrong shape (binding._entry,
    profile._osint_port) refuses this one too."""


# A plain mapping key the catalog may write: a name, which the gate's YAML library and PyYAML both keep as the text
# written, save true, false and null, which CatalogReader refuses as keys that are not text. Any other key is quoted.
# scripts/check_repo.py holds the same pattern.
PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


class CatalogReader(yaml.SafeLoader):
    """PyYAML's safe loader with OPA's booleans: only true and false, in lower, title or upper case. yaml.safe_load
    follows YAML 1.1 and also takes yes, no, on and off as booleans, and OPA, which loads catalog/tools.yaml itself for
    the gate, reads those as text. The resolver decides the type of every plain scalar, so a boolean spelling as a
    mapping key reads as the gate reads it too: `yes:` and `on:` stay two text keys, where yaml.safe_load folds both
    into the one key True. Only the booleans change: any other plain scalar is read as yaml.safe_load reads it, and
    the gate reads some otherwise, as a value (a sexagesimal number such as 1:30, a date, 1e3) or as a key (below).
    scripts/check_repo.py `_GateReader` holds the same table and the same key pattern, since the checker cannot import
    this module; tests hold them equal.

    OPA reads a plain key as YAML resolves it and then writes that value as text: 1 is the key "1", and 1e3, which
    PyYAML keeps as the text "1e3", is the key "1000" (0o17 is "15", 1.5e2 is "150", 08 is "8"). So it refuses with a
    CatalogError naming the line, and no text of the file, each of these, for which the gate and the harness need not
    read the same catalog: a node written with an explicit tag (!!int, !!str, !custom, the bare !), which skips the
    resolver above, so PyYAML builds what the tag says and OPA may read the text otherwise or refuse the file; a YAML
    merge key (<<), since PyYAML keeps the last of two merged values and OPA the first; a mapping key YAML reads as
    other than text (1, true, ~, 1.5, a date, a list), so 1 and "1" are two keys to Python and one to the gate; a
    plain key that is not a name (PLAIN_KEY: a letter or _, then letters, digits, _ and -), since the gate's YAML
    library resolves some of those as numbers where PyYAML keeps the text, so 1e3 and "1000" are two keys to Python
    and one to the gate, and a key that is not a name must be quoted, which both read as the text written; a key
    written twice in one mapping; every anchor (&name) and alias (*name), since OPA expands each alias where PyYAML
    shares one value and cannot load a node that holds itself; and a number that is not finite (.inf, -.inf, .nan in
    any case, 1.0e+999), which OPA cannot load."""

    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        line = event.start_mark.line + 1 if event.start_mark else "?"
        # An alias, and an anchor on any node, are refused before the library composes them, whether or not the anchor
        # is defined, used or written twice: OPA expands every alias where the harness shares one value, and cannot
        # load a node that holds itself. The anchor's name is file text, so only the line is named.
        if isinstance(event, yaml.AliasEvent):
            raise CatalogError(f"catalog: line {line} writes a YAML alias (*); the gate and the harness need not read an "
                               "aliased node alike, so Knight judges no call against this catalog")
        if isinstance(event, (yaml.ScalarEvent, yaml.CollectionStartEvent)) and event.anchor is not None:
            raise CatalogError(f"catalog: line {line} writes a YAML anchor (&); the gate and the harness need not read an "
                               "anchored node alike, so Knight judges no call against this catalog")
        if isinstance(event, (yaml.ScalarEvent, yaml.CollectionStartEvent)) and event.tag is not None:
            # The parser gives a node's tag only when the file wrote one; the tag itself is file text, so only the line
            # is named.
            raise CatalogError(f"catalog: line {line} writes an explicit YAML tag; the gate and the harness need not read "
                               "a tagged node alike, so Knight judges no call against this catalog")
        return super().compose_node(parent, index)

    def construct_yaml_float(self, node: yaml.ScalarNode) -> float:
        # Every spelling the resolver reads as a float that is not finite (.inf, -.inf, .nan in any case, and a number
        # past the largest float such as 1.0e+999), which OPA cannot load for the gate.
        value: float = super().construct_yaml_float(node)  # type: ignore[no-untyped-call]
        if not math.isfinite(value):
            raise CatalogError(f"catalog: line {node.start_mark.line + 1} writes a number that is not finite (an infinity "
                               "or not a number), which the gate cannot read, so Knight judges no call against this "
                               "catalog")
        return value

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: list[Any] = []
        for key_node, _ in node.value:
            line = key_node.start_mark.line + 1
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise CatalogError(f"catalog: line {line} writes a YAML merge key (<<); the gate and the harness combine "
                                   "merged mappings differently, so Knight judges no call against this catalog")
            # A float key is never text, so it is refused as such and not built, which would refuse .inf as a number.
            key = None if key_node.tag == "tag:yaml.org,2002:float" else self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise CatalogError(f"catalog: line {line} writes a mapping key YAML reads as other than text; the gate "
                                   "reads every key as text, so the gate and the harness need not hold the same keys, "
                                   "and Knight judges no call against this catalog")
            if isinstance(key_node, yaml.ScalarNode) and key_node.style is None and not PLAIN_KEY.fullmatch(key):
                raise CatalogError(f"catalog: line {line} writes a plain mapping key that is not a name of letters, "
                                   "digits, _ and - starting with a letter or _; the gate reads a plain key as YAML "
                                   "resolves it, a number for some the harness keeps as text, and then writes that value "
                                   "as text, so the gate and the harness need not hold the same keys, and Knight judges "
                                   "no call against this catalog")
            if key in seen:
                raise CatalogError(f"catalog: line {line} repeats a key its mapping already holds; the gate and the harness "
                                   "need not keep the same one of the two, so Knight judges no call against this catalog")
            seen.append(key)
        return super().construct_mapping(node, deep=deep)


CatalogReader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:bool"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
CatalogReader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))
CatalogReader.add_constructor("tag:yaml.org,2002:float", CatalogReader.construct_yaml_float)

# Why parse_catalog refuses a catalog/tools.yaml its YAML library call could not build into a catalog of tools.
CATALOG_NOT_READ = ("catalog: catalog/tools.yaml cannot be read as YAML into a catalog of tools, so Knight judges no "
                    "call against this catalog")


def catalog_path(root: Path | None = None) -> Path:
    return (root or repo_root()) / "catalog" / "tools.yaml"


def catalog(root: Path | None = None) -> dict[str, Any]:
    return parse_catalog(catalog_path(root).read_bytes())


def parse_catalog(raw: bytes) -> dict[str, Any]:
    """The tools of a catalog/tools.yaml given as its bytes, read with CatalogReader, so each true, false, yes, no, on
    or off, as a value or as a key, has the type the gate gives it. Other plain scalars (a sexagesimal number such as
    1:30, a date, 1e3) are still read as yaml.safe_load reads them, which the gate does not. Raises CatalogError, naming
    the line, for a written tag, a merge key, a mapping key that is not text, a plain key that is not a name, a key
    written twice in one mapping, an anchor, an alias or a number that is not finite (CatalogReader), and, naming the
    tool, when an entry's
    endpoint_bound is anything but a boolean: the gate holds a tool's ai calls to an endpoint the signed scope lists
    only while the key is true, and binding.projection hashes it only then, so the catalog is refused before either
    reads it. Any other error of the YAML library call, or of the two steps into its result, is a CatalogError in the
    fixed words of CATALOG_NOT_READ, with that error kept only as its cause."""
    loader = CatalogReader(raw.decode("utf-8"))  # a SafeLoader with OPA's booleans; tags, merges, anchors, aliases refused
    try:
        tools: dict[str, Any] = loader.get_single_data()["catalog"]["tools"]
    except CatalogError:
        raise  # CatalogReader's own refusal, which names a line and no text of the file
    # The one wide catch: the parse can raise a YAMLError, building a value any error its constructor raises (ValueError
    # for a date with no such day or a zone offset past a day, RecursionError for deep nesting), the steps
    # into the result KeyError or TypeError, and no list of types is known to be whole. Each message can quote the
    # catalog, so none is kept in the CatalogError, which every reader of the catalog refuses as a TypeError
    # (run.CATALOG_UNREAD). The try spans this one expression, so no error of Knight's own code is caught here.
    except Exception as exc:
        raise CatalogError(CATALOG_NOT_READ) from exc
    finally:
        loader.dispose()
    if isinstance(tools, dict):
        for name, entry in tools.items():
            if isinstance(entry, dict) and "endpoint_bound" in entry and not isinstance(entry["endpoint_bound"], bool):
                raise CatalogError(f"catalog: {name} endpoint_bound must be true or false, in lower, title or upper case; "
                                   "the gate binds the endpoint rule only to the boolean true, so Knight judges no call "
                                   "against this catalog")
    return tools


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


def param_names(root: Path | None = None) -> frozenset[str]:
    """The names of the word list the parameter finder's image is built from (containers/param-finder/names.txt), for the run loop to
    hold what the finder printed to it. Empty when the list cannot be read, which no list of names is, so the check that
    asks for it then refuses the output (parse.param_finder_check)."""
    try:
        folder = packed.tree(root or repo_root(), layout.place("param-finder"))
        text = (folder / "names.txt").read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        return frozenset()
    return frozenset(text.split("\n")) - {""}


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


# Built from this repository for every call, whatever the tool: the egress guard, the key broker, the OOM-FC holder and
# the egress proxy (Knight's own image for a proxied call). knight tools build and scan and doctor's scan loop read
# HARNESS_IMAGES, so the holder and the proxy are prebuilt and scanned with the others, not
# built unscanned at call time. A tool call binds the guard, the holder and, for a proxied call, the egress proxy by
# exec_sha256 (binding.py) and readies each before its claim (run._execute), the lab name lookup's holder included. An
# osint lookup readies its guard, holder and broker before its start entry, all unbound: it computes no exec_sha256.
HARNESS_IMAGES = ("guard", "broker", "holder", "egress")


def folders(root: Path | None = None) -> list[str]:
    """The egress guard, the broker, the OOM-FC holder, the egress proxy and every folder a runnable profile of a
    current tool names under `build`, sorted."""
    return sorted({*HARNESS_IMAGES, *(f for r in rows(root) if r["status"] == "current" for f in r["builds"])})


def third_party(root: Path | None = None) -> list[str]:
    """The folders `folders` lists that carry a tool.lock, a link in its place included: a third-party tool's, whose
    image only knight tools install builds, from the artifacts its verified fetch keeps (supply.install)."""
    base = root or repo_root()
    return [f for f in folders(root) if (layout.folder(f, base) / supply.LOCK).is_symlink() or (layout.folder(f, base) / supply.LOCK).exists()]


def refused(root: Path | None = None) -> list[tuple[str, str]]:
    """The folders `folders` lists that are a third-party tool's second image and may not be built now, each with the
    reason: the operator's yes to that tool does not stand, or either folder is not the one a person reviewed
    (images.second_refusal). A folder of the two that cannot be hashed is the reason for that second image alone, so a
    stray file in one does not stop the build of every other image."""
    found = []
    for folder in folders(root):
        try:
            why = images.second_refusal(folder, root)
        except images.ImageError as exc:
            why = str(exc)
        if why is not None:
            found.append((folder, why))
    return found


def build(root: Path | None = None, *, daemon: daemons.Daemon | None = None) -> list[tuple[str, str]]:
    """Build the egress guard, the broker, the OOM-FC holder, the egress proxy and every image of Knight's own a runnable profile names under `build`, on `daemon` or
    the lanes daemon; returns (folder, tag) pairs. A third-party folder (`third_party`) is never built here, and a second image that may not
    be built now (`refused`) is left out.

    Images are made ready without the scan check (images.ready): building is how a flagged image is replaced,
    and the refusal belongs to the calls that run it (images.ensure).
    """
    locked = {*third_party(root), *(f for f, _ in refused(root))}
    daemon = daemon or daemons.lanes()
    return [(f, images.ready(f, root, daemon=daemon)) for f in folders(root) if f not in locked]
