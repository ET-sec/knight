"""exec_sha256: one hash over everything that decides what a call runs.

An approval's `args_sha256` covers the command line and nothing else, so an
edit to a profile's memory, its image or its capabilities leaves it alone.
`exec_sha256` covers the rest, and all of it is known before any build:

- `profile`: the exact bytes of the profile file (profile.read), comments
  included, so any edit to the file moves the hash;
- `catalog`: the catalog entry as it bears on the call's profile: its class,
  status, lanes, `isolation_min`, `capabilities_allowed`, whether the
  profile is one-port, the never-auto effects of the tool and of the
  profile, an osint source's `egress_port`, and `browser`, present and true
  only for a call the gate reads as a browser call (`browser_profiles`), so
  a mark taken off moves the hash. Freshness and provenance keys
  (`last_reviewed`, `notes`, `license`, `upstream`, `origin`,
  `wrapper`, `code`, `planned_profiles`, `grandfathered`) are left out, so a
  review bump leaves the hash alone. `proposed` is there, and true, only for a
  profile held back under `proposed_profiles`, so letting it go moves the hash. The harness reads catalog/tools.yaml
  once per call (`read_catalog`), hashes the entry from those bytes and hands
  the same bytes to the gate (gate.ask), so the gate judges the catalog the
  hash covers;
- `image` and `guard_image`: the tool's image pinned by digest, or
  `build:<folder>@<hash of every file in the folder>` (images.source_sha256)
  for one Knight builds, and the egress guard's the same way, read from the
  files with no build and no Docker daemon. A third-party folder's tool.lock
  is hashed as the machine lock in the Knight home replaces it, when that
  holds a row for the folder's tool (supply.effective_lock), so the hash
  names the version installed on this machine. A folder whose image carries
  the in-image wrapper (images.WRAPPED) hashes with the
  wrapper/ tree under wrapper/, so a wrapper edit moves the hash of every
  call built from it and of every call whose resolver is the nmap image. A
  machine lock or install record Knight cannot trust is a BindingError
  naming the file, its reason starting with supply.UNTRUSTED, so every call
  whose members hold a third-party folder, the resolver's included, refuses
  on it;
- `resolver`: for a profile with no `resolve_argv` of its own, the scout
  lane's nmap profile bytes and its image, named as `image` is, since a lab
  name the call targets is looked up with that profile's list scan in that
  image; None for a profile that resolves with its own. The harness reads the
  resolver profile once (`resolver_read`) and runs the lookup from that read;
- `isolation`: the isolation class the call runs under;
- `network_mode`: the mode's kind and, for a one-port profile, the port its
  typed input names; never the address, which the gate approves later. The
  kind is `none`, with no port, for a profile that names `network: none`
  (profile.py) and for the one that reads a stored recording. For the one
  profile that records traffic it is the host's network, with the one
  capability and the user its container gets (container.capture_mode). It
  is `guarded` for every other;
- `limits`: memory, processes, processors and the in-memory /tmp as the
  container runs with them (container.py container_argv), and the most
  stdout Knight keeps. Where a profile names no memory or process limit, the
  hash reads DEFAULT_MEMORY and DEFAULT_PIDS below, copies of the literals
  container_argv passes, and CPUS is a copy of its processor count.
  container_argv keeps its own literals: a changed default there moves no
  hash until the copy here follows it, and tests/test_binding.py fails
  while the two differ. The most stdout is the catalog entry's
  `max_output_mb` key (read by `max_output_mb` below), a whole number of
  mebibytes (MiB) from 1 to the harness's cap, container.MAX_OUTPUT, and
  that cap when the entry names none; a malformed value is a BindingError,
  so the call is refused before the gate. The key lives in `limits` only,
  never in `catalog` too. The container keeps no more stdout than the key
  (`output_cap` below gives it in bytes), so the cap a call runs under is
  the cap its hash records. Swap is not in it: a tool of container.NO_SWAP
  and one fed on its standard input have none, and any other may use as
  much again as its memory, so taking a tool out of that set doubles what it
  may use and moves no hash;
- `capabilities`: the ones the profile adds;
- `holder_image`: the OOM-FC holder's image,
  `build:holder@<hash of every file in the folder>`, read as the egress
  guard's is. Every call binds it, though the holder runs only beside a
  call that carries an id and attempt (container.py `_run`), to count the
  call's parent cgroup, so an edit to the holder program moves every
  call's hash;
- `broker`: only for a profile that names a broker map (profile.py),
  the broker's image, `build:broker@<hash of every file in the folder>`,
  and the map itself, so an edit to the broker program or to what it may
  forward moves the hash of every call run through it. A profile with no
  map has no such member, so its hash is the one it had before;
- `seccomp_sha256`: only for a profile that names a seccomp profile
  (profile.py), the SHA-256 of the file sandbox/seccomp/<name>.json that
  container_argv hands Docker, so an edit to the file moves the hash of
  every call run under it. A named file that is gone is a BindingError. A
  profile that names none has no such member, so its hash is the one it had
  before;
- `egress_proxy`: only for a profile that opts in to the egress proxy
  with a `proxy` map (profile.py), the proxy's mode, its
  image, `build:egress@<hash of every file in the folder>`, and the four
  caps it runs under, so a call approved without the proxy is not covered
  with it, and an edit to the proxy program or to a cap moves the hash. A
  profile with no map has no such member, so its hash is the one it had
  before;
- `steps_sha256`: only for a profile with a steps input (profile.py), a
  map of each such input's name to the SHA-256, in lower-case hex, of the
  argv word profile.steps_word renders for it, one shape for one input or
  several; never the text a person wrote. A standing approval binds
  exec_sha256 and no argument hash (policy/gate.rego standing_ok), so the
  step list is bound here, as the egress port is in `network_mode`. A
  profile with no steps input has no such member, so its hash is the one it
  had before;
- `relay_image`: only for a profile behind its recording relay (profile.behind_relay: a browser map, the
  browser API mapper, a disguised crawl, or the signed-in workflow
  map and its variant), the recording relay's image,
  `build:proxy@<hash of every file in the folder>`, read through the machine
  lock's row as its install builds it, so an approval of a browser map
  covers the relay it runs behind and an edit to the relay moves the hash of every such call,
  and beside it `relay` (relaycall.map_bound): the relay's mode, the request cap the harness hands
  it, its capture and event caps and what it refuses on sight (the SHA-256
  of a browser map's markers, or the words for a disguised crawl's one drawn
  marker or a signed-in workflow map's none), so a change to any of them moves the hash too.
  A profile that runs behind no relay has neither member, so its hash is the
  one it had before.

The mapping carries `format: knight-exec/1`, so a later shape never hashes
to the same value, and is hashed as sorted-key compact JSON in UTF-8, the
encoding approval.canonical_bytes uses for signed approvals.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

from knight import container, images, layout, profile, relaycall, supply, tools

FORMAT = "knight-exec/1"
# The class a profile with no `isolation` key runs under (profile.DEFAULT_ISOLATION); a profile that names one hashes
# its own class.
ISOLATION = "runc"
# The class a catalog entry with no `isolation_min` reads as.
ISOLATION_MIN = "runc"
# A tool runs behind a guard open to one address (container.GUARDED), but for a profile that names `network: none`
# and one that reads a stored recording, whose tools run with no network at all (container.NONE), and the one that records
# traffic (container.capture_mode).
NETWORK_MODE = container.GUARDED
# The fixed port the egress guard opens for Knight's callback listener on an out-of-band application security testing
# (OAST) call, the one containers/oast/listener.py binds. The listener's runtime address is a harness-only input the gate reads
# at call time and varies per lab-up, so it is never bound here; only the membership and this fixed port are.
CALLBACK_PORT = 8888
# Copies of the limits container.container_argv passes when a profile names none. A change to its literals reaches
# the hash only through these copies; test_a_profile_that_names_no_limits_hashes_the_containers_defaults fails
# until they match again.
DEFAULT_MEMORY = "512m"
DEFAULT_PIDS = 128
CPUS = "1"
MIB = 1024 * 1024
# The egress guard's build folder (guard.image_tag).
GUARD_FOLDER = "guard"
# The credential broker's build folder (tools.HARNESS_IMAGES), bound for a profile with a broker map.
BROKER_FOLDER = "broker"
# The egress proxy's build folder (tools.HARNESS_IMAGES), bound for a profile with a proxy map.
EGRESS_FOLDER = "egress"
# The profile whose list scan looks a lab name up for a profile with no resolve step of its own (run.resolver).
RESOLVER = ("scout", "nmap")


class BindingError(Exception):
    """The call names no catalog entry or profile the hash can read, or inputs its profile refuses."""


def canonical_bytes(members: dict[str, Any]) -> bytes:
    """The exact bytes the hash covers: sorted-key compact JSON in UTF-8, as approval.canonical_bytes encodes."""
    return json.dumps(members, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def exec_sha256(lane: str, tool: str, catalog_profile: str | None = None, inputs: dict[str, Any] | None = None, root: Path | None = None) -> str:
    """The SHA-256 of the call's members (`members`), in lower-case hex."""
    return digest(members(lane, tool, catalog_profile, inputs, root))


def digest(bound: dict[str, Any]) -> str:
    """The exec_sha256 of a mapping `members` returned, in lower-case hex."""
    return hashlib.sha256(canonical_bytes(bound)).hexdigest()


def members(
    lane: str,
    tool: str,
    catalog_profile: str | None = None,
    inputs: dict[str, Any] | None = None,
    root: Path | None = None,
    read: tuple[profile.Profile, bytes] | None = None,
    catalog_raw: bytes | None = None,
    resolver: tuple[profile.Profile, bytes] | None = None,
) -> dict[str, Any]:
    """The mapping `exec_sha256` hashes, for a call to this lane, tool and catalog profile with these inputs.

    Reads the repository under `root` (the checkout by default) and runs nothing. `read` is the parsed profile and
    the exact bytes it was parsed from, as the caller read them once (profile.read) to build the command line and
    the container from; the hash then covers that one read, and without it the file is read here. `catalog_raw` is
    the bytes of catalog/tools.yaml the caller read once (`read_catalog`) and hands the gate too; without it the
    catalog is read here. `resolver` is the resolver profile and its bytes as `resolver_read` returned them for this
    profile; without it they are read here. Raises
    BindingError for a tool the catalog does not list, a profile file that cannot be read, inputs the profile
    refuses, a profile whose own class is not the class the catalog gives it, or a lock Knight cannot trust
    (supply.UNTRUSTED).
    """
    entry = _entry(tool, root, catalog_raw)
    if inputs is None:
        inputs = {}
    if not isinstance(inputs, dict):
        raise BindingError("call inputs must be a mapping")
    try:
        if read is None:
            prof, _, raw = profile.read(lane, tool, root, catalog_profile)
        else:
            prof, raw = read
        values = prof.values(inputs)
        # The SHA-256 of each browser step list's argv word, by input name; never the text. A
        # workflow's list is one too (profile.STEPS_TYPES).
        steps = {k: hashlib.sha256(values[k].encode("utf-8")).hexdigest() for k, spec in prof.data["inputs"].items()
                 if spec["type"] in profile.STEPS_TYPES}
        port = prof.egress_port(inputs)
        image = _image(prof, root)
        # A call on a binary runs under gVisor on knight-re alone (container.one_record): it starts no guard, looks no name up and
        # has no holder, so its hash binds none of the three, and none of them can move it. A call on a recorded cluster file names no
        # target either, and has a holder on the daemon it runs on. A call with no network and a target has all three: its target's
        # name is looked up behind a guard, before its container starts.
        on_a_file = prof.data["lane"] in profile.FILE_LANES
        guard_image = None if on_a_file else _build_ref(GUARD_FOLDER, root)
        holder_image = None if prof.data["lane"] == profile.ARTIFACT_LANE else _build_ref(container.HOLDER_FOLDER, root)
        brokered = None if prof.broker is None else {"image": _build_ref(BROKER_FOLDER, root), "map": prof.broker}
        seccomp = None if prof.seccomp is None else _seccomp_sha256(prof, prof.seccomp, root)
        relay_image = _build_ref(relaycall.FOLDER, root) if profile.behind_relay(prof) else None
        proxied = None if prof.proxy is None else {
            "mode": prof.proxy["mode"],
            "image": _build_ref(EGRESS_FOLDER, root),
            "limits": {key: prof.proxy[key] for key in profile.PROXY_CAPS},
        }
        if "resolve_argv" in prof.data or on_a_file:
            lookup = None
        else:
            lookup_prof, lookup_raw = resolver if resolver is not None else _read_resolver(root)
            lookup = {"profile": lookup_raw.decode("utf-8"), "image": _image(lookup_prof, root)}
    except supply.LockError as exc:
        # A lock, machine lock or install record that exists and cannot be trusted: counted policy (supply.UNTRUSTED).
        raise BindingError(supply.untrusted(exc)) from exc
    except (profile.ProfileError, images.ImageError) as exc:
        raise BindingError(str(exc)) from exc
    # A catalog value of the wrong type or range opens with fixed words and is raised from a TypeError, one of
    # run.CATALOG_UNREAD, so run._execute files it as CATALOG_REFUSED and the value goes only to the sealed detail. A
    # profiles value that is not a mapping is refused here, before projection's own words could name what it holds, and
    # the projection is encoded once here, so a value JSON cannot encode (a date) never reaches digest as a bare TypeError.
    try:
        if entry.get("profiles") is not None and not isinstance(entry["profiles"], dict):
            raise TypeError("profiles is not a mapping")
        catalog = projection(tool, entry, catalog_profile)
        canonical_bytes(catalog)
    except (TypeError, AttributeError) as exc:
        raise BindingError(f"the catalog entry for {tool} holds a value of the wrong type or range: {exc}") from TypeError(str(exc))
    try:
        most = max_output_mb(tool, entry)
    except BindingError as exc:
        raise BindingError(f"the catalog entry for {tool} holds a value of the wrong type or range: {exc}") from TypeError(str(exc))
    # The gate and this hash class the call from the catalog; the exploit seccomp rule (profile.validate), the anchor
    # and the rootless rule (run.py) read the file's own class. Held equal here, on the run path before any gate ask,
    # so a file edited to another class never runs under that class's rules while the gate judges the catalog's.
    if prof.data.get("class") != catalog["class"]:
        raise BindingError(f"profile {prof.data.get('id')!r} has class {prof.data.get('class')!r}, and the catalog classes it {catalog['class']!r}: the call is refused before it is hashed")
    bound: dict[str, Any] = {
        "format": FORMAT,
        "profile": raw.decode("utf-8"),
        "catalog": catalog,
        "image": image,
        "guard_image": guard_image,
        "holder_image": holder_image,
        "resolver": lookup,
        "isolation": str(prof.data.get("isolation", ISOLATION)),
        "network_mode": container.capture_mode() if profile.records_traffic(prof.data) else {"kind": container.NONE} if profile.reads_recording(prof.data) else network_mode(entry, catalog_profile, port, prof.network or NETWORK_MODE),
        "limits": {
            "memory": str(prof.data.get("memory", DEFAULT_MEMORY)),
            "pids": str(prof.data.get("pids", DEFAULT_PIDS)),
            "cpus": CPUS,
            "tmp_mb": prof.tmp_mb,
            "max_output_mb": most,
        },
        "capabilities": list(prof.data.get("capabilities") or []),
    }
    if brokered is not None:
        bound["broker"] = brokered
    if seccomp is not None:
        bound["seccomp_sha256"] = seccomp
    if proxied is not None:
        bound["egress_proxy"] = proxied
    if steps:
        bound["steps_sha256"] = steps
    if relay_image is not None:
        bound["relay_image"] = relay_image
        bound["relay"] = relaycall.map_bound(prof)
    return bound


def network_mode(entry: dict[str, Any], catalog_profile: str | None, port: int | None, kind: str = NETWORK_MODE) -> dict[str, Any]:
    """The network a call runs on whose profile neither records traffic nor reads a recording (members): its `kind`, none for a profile that says so and guarded for every other, and the
    one target port the guard opens. A call whose profile
    the catalog lists under `oast` (gate.rego oast_profile) may plant the address of Knight's callback listener, with
    CALLBACK_PORT in it, so the hash binds the oast membership and that fixed port; every other call carries neither
    key and keeps its hash. It plants the address and never dials it: the scan's guard opens no second address, and the
    callback comes from the target. The listener's runtime address is not bound: it is a harness-only
    input the gate reads at call time and varies per lab-up. A profile with no network has the kind none, and no port,
    since profile.validate lets it name none: an approval of it never covers a call that reaches anything."""
    mode: dict[str, Any] = {"kind": kind, "port": port}
    if catalog_profile is not None and catalog_profile in (entry.get("oast") or []):
        mode["oast"] = True
        mode["callback_port"] = CALLBACK_PORT
    return mode


def max_output_mb(tool: str, entry: dict[str, Any]) -> int:
    """The most stdout, in MiB, Knight keeps of a call to the tool: the entry's `max_output_mb`, or the harness's cap
    (container.MAX_OUTPUT) when it names none. Raises BindingError for a value that is not a whole number from 1 to
    that cap; a bool is not a whole number here."""
    cap = container.MAX_OUTPUT // MIB
    if "max_output_mb" not in entry:
        return cap
    value = entry["max_output_mb"]
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= cap:
        raise BindingError(f"{tool} max_output_mb {value!r} must be a whole number of MiB from 1 to {cap}")
    return value


def output_cap(bound: dict[str, Any]) -> int:
    """The most stdout, in bytes, Knight keeps of the call whose members (`members`) are `bound`: the hashed
    `max_output_mb` times MIB, or exactly container.MAX_OUTPUT when that value is the harness cap in whole MiB.

    An entry that names no key hashes container.MAX_OUTPUT // MIB, so it keeps the harness cap itself, even one a test
    lowers below a whole MiB, where the hashed value reads 0. A key equal to the harness cap gives the same bytes,
    since container.MAX_OUTPUT is a whole number of MiB.
    """
    mb = bound["limits"]["max_output_mb"]
    return container.MAX_OUTPUT if mb == container.MAX_OUTPUT // MIB else mb * MIB


def projection(tool: str, entry: dict[str, Any], catalog_profile: str | None) -> dict[str, Any]:
    """The catalog keys that decide how the gate treats a call to this profile; freshness and provenance keys are left out."""
    profiles = entry.get("profiles") or {}
    if catalog_profile is None and profiles:
        raise BindingError(f"{tool} has catalog profiles ({', '.join(sorted(profiles))}), and the call names none")
    if catalog_profile is not None and catalog_profile not in profiles:
        raise BindingError(f"{tool} has no catalog profile {catalog_profile!r}")
    osint = entry.get("osint")
    # The gate's browser_call (policy/gate.rego): the profile is listed under browser_profiles, or the mark is present,
    # not null and not a list of names, which makes every call to the tool a browser call. The key is there only for a
    # browser call, so a mark taken off after an approval moves the hash, and no other call's hash moves.
    marks = entry.get("browser_profiles")
    browser = marks is not None and (not (isinstance(marks, list) and all(isinstance(m, str) for m in marks)) or catalog_profile in marks)
    # The gate's disguised_call reads its mark the same way, and so does the key: a
    # disguised mark taken off after an approval moves the hash, so a standing entry kept from before never runs the
    # disguised browser unsigned, and no other call's hash moves.
    hidden = entry.get("disguised_profiles")
    disguised = hidden is not None and (not (isinstance(hidden, list) and all(isinstance(m, str) for m in hidden)) or catalog_profile in hidden)
    # A profile the catalog holds back until its live test has passed (proposed_profiles, gate.rego profile_proposed) has the
    # key too, read the same way: an approval or a standing entry signed while it was held back does not count once it is let go.
    waiting = entry.get("proposed_profiles")
    held_back = waiting is not None and (not (isinstance(waiting, list) and all(isinstance(m, str) for m in waiting)) or catalog_profile in waiting)
    projected = {
        **({"browser": True} if browser else {}),
        **({"disguised": True} if disguised else {}),
        **({"proposed": True} if held_back else {}),
        "class": profiles[catalog_profile] if catalog_profile is not None else entry.get("class"),
        "status": entry.get("status"),
        "lanes": list(entry.get("lanes") or []),
        "isolation_min": entry.get("isolation_min", ISOLATION_MIN),
        "capabilities_allowed": list(entry.get("capabilities_allowed") or []),
        "single_port": catalog_profile is not None and catalog_profile in (entry.get("single_port") or []),
        "never_auto": list(entry.get("never_auto") or []),
        "profile_never_auto": list((entry.get("profile_never_auto") or {}).get(catalog_profile) or []) if catalog_profile is not None else [],
        "egress_port": osint.get("egress_port") if isinstance(osint, dict) else None,
    }
    # The gate holds an ai lane call of a tool whose entry sets endpoint_bound to the boolean true to a model endpoint
    # the signed scope lists (gate.rego endpoint_bound_ai_call), and no other value binds that rule. The key is here
    # only then, so a tool without it keeps the hash it had.
    if entry.get("endpoint_bound") is True:
        projected["endpoint_bound"] = True
    # The gate runs a call a tool's staging_only key covers only against a target the signed scope marks staging, and
    # reads the key whenever it is not null (gate.rego staging_only_call), so the key is here, as written, exactly
    # then: dropping it, or narrowing the profiles it covers, moves exec_sha256, and an approval or a
    # standing entry signed for a staging only tool never runs against production. A tool without it keeps its hash.
    if entry.get("staging_only") is not None:
        projected["staging_only"] = entry["staging_only"]
    return projected


def resolver_read(prof: profile.Profile, root: Path | None = None) -> tuple[profile.Profile, bytes] | None:
    """The profile that looks a lab name up for `prof` and the exact bytes it was parsed from, read once for one call's
    hash and lookup alike; None when `prof` resolves with its own resolve step, or reads a file and names no target (profile.FILE_LANES).
    A profile with no network whose call names a target still has that name looked up, as jwt_tool's offline check and the directory
    reader do. Raises BindingError when it cannot be read."""
    if "resolve_argv" in prof.data or prof.data["lane"] in profile.FILE_LANES:
        return None
    try:
        return _read_resolver(root)
    except profile.ProfileError as exc:
        raise BindingError(str(exc)) from exc


def _read_resolver(root: Path | None) -> tuple[profile.Profile, bytes]:
    lookup_prof, _, raw = profile.read(*RESOLVER, root)
    return lookup_prof, raw


def read_catalog(root: Path | None = None) -> bytes:
    """The exact bytes of catalog/tools.yaml under `root` (the checkout by default), for one call's hash and gate alike."""
    try:
        return tools.catalog_path(root).read_bytes()
    except OSError as exc:
        raise BindingError(f"cannot read the catalog: {exc}") from exc


def _entry(tool: str, root: Path | None, raw: bytes | None = None) -> dict[str, Any]:
    try:
        entry = (tools.catalog(root) if raw is None else tools.parse_catalog(raw)).get(tool)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError, AttributeError) as exc:
        raise BindingError(f"cannot read the catalog: {exc}") from exc
    if not isinstance(entry, dict):
        raise BindingError(f"{tool!r} has no catalog entry")
    return entry


def _image(prof: profile.Profile, root: Path | None) -> str:
    if "build" in prof.data:
        return _build_ref(prof.data["build"], root)
    return str(prof.data["image"])


def _build_ref(folder: str, root: Path | None) -> str:
    """`build:<folder>@<full hash>`: the image Knight would build from the folder, named without building it, with the
    machine lock's row for its tool in place of its tool.lock when there is one (supply.effective_lock)."""
    return images.build_ref(folder, images.source_sha256(folder, root, lock=supply.effective_lock(folder, root)))


def _seccomp_sha256(prof: profile.Profile, name: str, root: Path | None) -> str:
    """The SHA-256 of the seccomp file the profile names (profile.seccomp_path), in lower-case hex. A file that is gone
    or cannot be read is a BindingError, so the call is refused before the gate and never hashed as Docker's default."""
    path = profile.seccomp_path(name, root)
    shown = f"{layout.place(profile.SECCOMP_FOLDER)}/{name}.json"
    if not path.is_file():
        raise BindingError(f"profile {prof.data.get('id')!r} names seccomp {name!r}, and {shown} is not a file")
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise BindingError(f"profile {prof.data.get('id')!r} names seccomp {name!r}, and {shown} cannot be read: {exc}") from exc
