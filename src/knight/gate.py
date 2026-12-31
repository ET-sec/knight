"""Asking the policy gate about one call.

The gate is the OPA policy in `policy/`. This module hands it the verified
scope and the call, and returns its answer. The one thing it decides itself is
the decoy hold described last. OPA itself is the binary Knight installed and checked by hash (opa.py),
never one found on PATH.

When `opa` does not answer in time, exits with an error or prints no
decision, the call is refused either way. Then the same `opa` command is
asked one fixed question, HEALTH_CALL against HEALTH_SCOPE, whose whole
answer is pinned here (HEALTH_ANSWER). If that question fails too, the gate
cannot answer at all, and the refusal is marked `infra_transient`, which
neither the run credential nor the injection pause counts (decision 0039).
If it gets its pinned answer, the error belongs to this call, which a target
may have steered into it, and the refusal is an ordinary one, counted as any
gate refusal is. An OPA that is missing or fails its checks still raises
opa.OpaError, a ScopeError, before any question is asked.

OPA merges every data document it loads at one root, so the gate holds what
it loads to what it means to give (where a `scope:` key
in catalog/tools.yaml merged into the signed scope). Two layers, each a plain
refusal with the gate up, counted as an untracked rule file is: before OPA is
asked, the catalog's bytes, read once, must be one YAML mapping whose one
top-level key is `catalog` (_catalog_refusal), and OPA reads a private copy of
those same bytes; and the one evaluation reads back what OPA loaded, whose
data roots must be exactly ROOTS and whose scope must equal the scope.json
Knight wrote (_read_back).

A call that reaches a flagged decoy is held whether or not the gate answers
(fail-open D3, decision 0039's note of 2026-11-15). On every return of ask
that is not the policy's answer (a root holding a colon, a rule file git does
not track, a catalog or a load the two layers refuse, no answer with the
health question answered or not, and an error raised by opa.argv, the call's
question or the health question), _decoy_hold
matches the call against the scope's flagged_decoys. A match, or a match it
cannot make, is refused with stop_lane, no failure class and the reason in
no_answer, so its lane classes it decoy and stops. Every other call keeps the
infra_transient or counted refusal described above, or raises the error.
"""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import ipaddress
import itertools
import json
import os
import re
import stat
import subprocess
import tempfile
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight import addresses, failure, mac_ranges, opa

# The only files the gate loads, relative to its root. Loading a whole folder would let one planted rule file in the
# gate's package change every decision, so each file is named here and must be one git tracks.
RULE_FILES = ("policy/gate.rego", "catalog/tools.yaml")
CATALOG = "catalog/tools.yaml"

# The one top-level key the catalog may hold. OPA merges every data document at one root, so any other top-level key
# in catalog/tools.yaml would land beside, or inside, the signed scope: a `scope:` key there
# added `autonomy: {level: autonomous}` to a scope that signs none. ask holds the catalog's bytes to this one key before
# OPA sees them (_catalog_refusal), and then asks OPA what it loaded (ROOTS and the scope read back, _evaluate).
CATALOG_KEY = "catalog"
# The most bytes of catalog/tools.yaml the gate reads; today's file is about 26 KiB.
CATALOG_MAX = 1024 * 1024
# How many characters of OPA's own words about an error go into a refusal, which the chain, the terminal and the report keep.
OPA_SAID_MAX = 2000
# The data roots OPA holds when it has loaded what the gate gave it: the catalog's key, the rules' package
# (knight.gate) and the signed scope. Any other root is data the gate did not hand it.
ROOTS = frozenset({CATALOG_KEY, "knight", "scope"})
# The refusals of a catalog or a load that is not what Knight checked. Each is a plain refusal with the gate up, as an
# untracked rule file is: the words are fixed, with counts and never the file's own text.
CATALOG_UNREAD = "gate error: cannot read catalog/tools.yaml as a regular file"
CATALOG_TOO_LARGE = f"gate error: catalog/tools.yaml is larger than {CATALOG_MAX} bytes"
CATALOG_NOT_YAML = "gate error: catalog/tools.yaml is not one YAML document Knight can read"
CATALOG_NOT_MAPPING = "gate error: catalog/tools.yaml must be a mapping with the one top-level key catalog"
LOADED_ROOTS = "gate error: OPA loaded data under a root the gate did not give it"
LOADED_SCOPE = "gate error: the scope OPA loaded is not the signed scope Knight gave it"
# What OPA is asked: the gate's decision, and what it loaded, read back in the same evaluation.
QUERY = '{"decision": data.knight.gate, "scope": data.scope, "roots": object.keys(data)}'
# The pre-check's verdict on catalog bytes, by their SHA-256 alone, inside this process: parsing the catalog costs tens
# of milliseconds, paid once per content.
_CHECKED: dict[str, str | None] = {}
_CHECKED_MAX = 16


def catalog_keys_refusal(count: int, others: int) -> str:
    """The refusal of a catalog mapping with `count` top-level keys, `others` of them not the one key catalog."""
    return (f"gate error: catalog/tools.yaml must hold the one top-level key catalog; it holds {count} top-level "
            f"key{'s' if count != 1 else ''}, {others} of them not catalog")


# How long `opa` gets to answer one question, the health question included, so a gate that hangs refuses a call
# within twice this. One `opa eval` takes well under a second.
ASK_SECONDS = 10


@dataclass(frozen=True)
class Decision:
    allow: bool
    reasons: list[str]
    # The call reached a flagged decoy, so its lane stops: the gate's verdict, or Knight's own match when the gate gave
    # none (_decoy_hold), which also stops a call it could not match against the decoys.
    stop_lane: bool = False
    # What let an allowed call through: signed, standing, autonomous, or none for free class work.
    approval_basis: str = "none"
    # The gate's own verdict that the refusal is one every call in the run shares (scope, halt, window,
    # owner's proof), so no target caused it and it does not count toward the injection pause.
    run_wide: bool = False
    # The gate's own verdict that a valid signed approval alone would let this call through: every other check passed.
    needs_signature: bool = False
    # Set only when the gate could not answer at all (failure.INFRA_TRANSIENT): the call is refused, and no reader counts it.
    failure_class: str | None = None
    # Set only on a decoy refusal ask made without the policy's answer (_decoy_hold): why the gate's own decision is
    # absent. The reasons hold the gate's decoy words, or UNMATCHED when Knight could not make the match, so a lane and
    # an advisor learn no more than at an answered decoy; the chain records this beside them (gate_no_answer).
    no_answer: str | None = None


# The fixed health question: a scan of a lab name under a scope whose window closed in 2000, so its answer never
# depends on the clock, the bundled lab scope or anything a call carries. It reads only the gate and the catalog.
HEALTH_CALL: dict[str, Any] = {"engagement": "knight-health", "run_id": "health", "lane": "scout", "tool": "nmap", "target": "health.lab.test"}
HEALTH_SCOPE: dict[str, Any] = {
    "engagement": "knight-health",
    "operator": "knight-health",
    "halted": False,
    "window": {"start": "2000-01-01T00:00:00Z", "end": "2000-01-02T00:00:00Z"},
    "authorization": {"mode": "self_owned", "owner_statement": "the gate health question", "signature_verified": True},
    "targets": ["health.lab.test"],
    "excluded": [],
    "flagged_decoys": [],
    "capture": [],
    "standing_approvals": [],
}
# Its whole answer, as ask reads it. A change to the gate's rules that changes it fails tests/test_gate.py.
HEALTH_ANSWER = Decision(False, ["call is outside the engagement window"], run_wide=True)


class _NoAnswer(Exception):
    """`opa` gave no decision for the question, for the reason given."""


class _Refused(Exception):
    """A plain refusal with the gate up, for the fixed reason given: the catalog cannot be read as a regular file
    (read_catalog), or what OPA loaded is not what Knight gave it (_read_back)."""


# What a no-answer refusal adds when the health question failed too.
DOWN = "; the gate could not answer its fixed health question either, so Knight's own gate is down and this refusal is not counted"
# The reason of a decoy match Knight could not make: the call is refused and its lane stops, whatever it names.
UNMATCHED = "the call names a target Knight could not match against the scope's decoys, so its lane stops"
# The operator's line for a decoy refusal made while the gate was down (down): the commands print it and knight ci
# counts it, where a call's failure class used to say so. It never goes in the reasons a lane or an advisor reads.
DOWN_LINE = "the gate could not answer its fixed health question, so Knight's own gate is down"


def down(no_answer: str | None) -> bool:
    """Whether a Decision's no_answer, or the gate_no_answer a result carries, says the gate was down.

    _decoy_hold ends no_answer with DOWN exactly when the health question failed too."""
    return isinstance(no_answer, str) and no_answer.endswith(DOWN)


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# The fields that hold the IPv4 addresses the target and the resolved address carry. Only gate.ask
# sets them; a caller's value is dropped.
EMBEDDED_FIELDS = ("embedded_ipv4", "resolved_embedded_ipv4")
# The platform the harness runs on, as sys.platform names it (mac_ranges.host_platform). gate.ask writes it on every
# call after the caller's fields, so no caller sets or clears it, and the gate's mac_never_connect_ranges hold when it
# reads darwin. run.HARNESS_ONLY names it too, so a caller's value never reaches the run record.
HOST_PLATFORM_FIELD = "host_platform"


def carried(value: Any) -> dict[str, list[str]] | None:
    """The IPv4 addresses `value` carries, in the two lists the gate reads, or None where the gate asks for none.

    The gate asks for them for an IPv6 address after its own spelling rule (lower case, one trailing dot dropped),
    except an IPv4-mapped spelling, which it reads as IPv4, and a translated address (NAT64, 6to4, Teredo,
    IPv4-compatible), which it refuses on its own rule. `::` and `::1` carry nothing and still get empty lists.
    """
    if not isinstance(value, str):
        return None
    text = value.lower().removesuffix(".")
    if ":" not in text or not re.fullmatch(r"[0-9a-f:.]+", text):
        return None
    try:
        ip = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    if ip.ipv4_mapped is not None or (any(ip in net for net in addresses.CARRYING) and ip not in addresses.CARVE_OUT):
        return None
    found = addresses.embedded_ipv4(text)
    return {"exact": found.exact, "possible": found.possible}


def with_carried(call: dict[str, Any]) -> dict[str, Any]:
    """A copy of `call` with the carried addresses of its target and resolved address in place of any the caller set."""
    out = {k: v for k, v in call.items() if k not in EMBEDDED_FIELDS}
    for field, source in zip(EMBEDDED_FIELDS, ("target", "resolved_address"), strict=True):
        found = carried(call.get(source))
        if found is not None:
            out[field] = found
    return out


def _quoted(value: Any) -> str:
    """`value` as the gate's sprintf %q quotes a string."""
    return json.dumps(value)


def _spelled(value: str) -> str:
    """The gate's `canonical`: lower case with one trailing dot removed."""
    low = value.lower()
    return low[:-1] if low.endswith(".") else low


def _range_of(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """`value` as the gate's net.cidr_intersects reads net_of(canonical(value)), or ValueError when it cannot.

    net_of gives an address with no slash its /32 or /128, and rules.common._network then reads the range as Go does,
    an IPv4-mapped one of prefix 96 or longer as the IPv4 range it holds, so a mapped spelling overlaps an IPv4 one.
    """
    from knight.rules import common  # the planner's reader of a range the way the gate reads it

    spelled = _spelled(value)
    found = common._network(spelled if "/" in spelled else f"{spelled}/{128 if ':' in spelled else 32}")
    if found is None:
        raise ValueError("not a range the gate reads")
    return found


def _decoy_buckets(verified_scope: dict[str, Any]) -> list[Any]:
    """The bare names of the storage buckets the scope flags as decoys (osint.decoy_buckets)."""
    lane = verified_scope.get("osint")
    names = lane.get("decoy_buckets") if isinstance(lane, dict) else None
    return names if isinstance(names, list) else []


def _decoy_words(call: dict[str, Any], verified_scope: dict[str, Any]) -> list[str]:
    """The reasons the gate gives when `call` reaches a flagged decoy, one per field that does, or none.

    The fields are the ones the gate's stop_lane reads: the target, by address or range when it is an IP address and
    by spelling otherwise; outside the OSINT lane the resolved address, and the IPv4 address an IPv6 target or
    resolved address carries (the ones with_carried hands the gate); in the OSINT lane the subject, by spelling for a
    domain or hostname, a hostname below an entry too, and the destination address. Each of those is matched through authorize._tripwire with the
    scope's resolved map, as the screen matches an answer. An ip_range subject is matched outside it, by its overlap
    with each address or range entry of flagged_decoys, as the gate's net.cidr_intersects reads them (_range_of). A bucket is
    matched by its bare name, against osint.decoy_buckets and flagged_decoys.
    Raises whatever the match raises.
    """
    from knight import authorize  # authorize imports this module at load

    entries = authorize._entries(verified_scope, "flagged_decoys")
    recorded = verified_scope.get("resolved")
    resolved: dict[str, Any] = recorded if isinstance(recorded, dict) else {}

    def hit(seen: list[str] | None = None, sixes: list[str] | None = None, aliases: list[str] | None = None) -> str | None:
        return authorize._tripwire(seen or [], sixes or [], aliases or [], entries, resolved)

    def named(value: str) -> str | None:
        # A name matches by spelling. authorize._tripwire drops every trailing dot where the gate's canonical drops one,
        # so a name the gate still spells with one at the end, which no entry it accepts can equal, matches nothing.
        return None if _spelled(value).endswith(".") else hit(aliases=[value])

    def carried_hit(value: str, who: str) -> str | None:
        if carried(value) is None:
            return None
        found = hit(sixes=[_spelled(value)])
        if found is None:
            return None
        how = "may carry" if found.endswith(" may carry)") else "carries"
        return f"{who} {how} the IPv4 address {_quoted(found.split(' ', 1)[0])}, which is flagged as a decoy, lane stops"

    words = []
    target, subject, kind = call.get("target"), call.get("subject"), call.get("subject_kind")
    # Only the fields the match reads: the target in any lane, and the subject in the OSINT lane when its kind is one the
    # gate matches against the decoys. Any other subject, an organization's name included, may hold any letters.
    read = [target, subject] if call.get("lane") == "osint" and kind in ("domain", "hostname", "ip_range", "bucket") else [target]
    if any(isinstance(v, str) and not v.isascii() for v in read):
        # The gate refuses every such target and subject, but its lower() folds some letters to ASCII ones (the dotted
        # capital I becomes i) where Python's does not, so Knight cannot match the spelling as the gate does.
        raise ValueError("a target or subject that is not ASCII")
    if isinstance(target, str):
        spelled = _spelled(target)
        if hit(seen=[spelled]) if is_ip_literal(spelled) else named(target):
            words.append(f"target {_quoted(target)} is flagged as a decoy, lane stops")
    if call.get("lane") != "osint":
        if isinstance(target, str):
            found = carried_hit(target, f"target {_quoted(target)}")
            if found:
                words.append(found)
        address = call.get("resolved_address")
        if isinstance(address, str):
            spelled = _spelled(address)
            if hit(seen=[spelled]):
                words.append(f"resolved address {_quoted(spelled)} of {_quoted(target)} is flagged as a decoy, lane stops")
            found = carried_hit(address, f"resolved address {_quoted(spelled)} of {_quoted(target)}")
            if found:
                words.append(found)
        return sorted(words)
    # A host name below an entry is held as the entry is, by whole labels (gate.rego osint_subject_in).
    below = kind == "hostname" and isinstance(subject, str) and any(isinstance(e, str) and _spelled(subject).endswith("." + _spelled(e)) for e in entries)
    if isinstance(subject, str) and kind in ("domain", "hostname") and (below or named(subject)):
        words.append(f"subject {_quoted(subject)} is flagged as a decoy in the scope, so the OSINT lane stops")
    if isinstance(subject, str) and kind == "bucket":
        # Its own list and the common one, by the bare name, as the gate reads them (gate.rego osint_bucket).
        name = subject.partition("/")[2]
        if name in _decoy_buckets(verified_scope) or named(name):
            words.append(f"subject {_quoted(subject)} is flagged as a decoy in the scope, so the OSINT lane stops")
    if isinstance(subject, str) and kind == "ip_range":
        wanted = _range_of(subject)
        for entry in entries:
            if not is_ip_literal(_spelled(entry).split("/")[0]):
                continue
            net = _range_of(entry)
            if net.version == wanted.version and net.overlaps(wanted):
                words.append(f"subject {_quoted(subject)} is flagged as a decoy in the scope, so the OSINT lane stops")
                break
    address = call.get("destination_address")
    if isinstance(address, str):
        spelled = _spelled(address)
        sixes = [spelled] if carried(address) is not None else []
        if hit(seen=[spelled], sixes=sixes):
            words.append(f"destination address {_quoted(spelled)} of {_quoted(call.get('destination', ''))} is flagged as a decoy in the scope, so the OSINT lane stops")
    return sorted(words)


def _decoy_hold(call: dict[str, Any], verified_scope: dict[str, Any], why: str, *, down: bool = False) -> Decision | None:
    """The decoy refusal for a call ask refuses without the policy's answer, or None when the call reaches no decoy.

    Asked on every return of ask that is not the policy's answer: a root OPA cannot be pointed at, a rule file git
    does not track, no answer, with the health question answered or not (`down`), and an error that left a question
    unasked or unanswered, held as on a down gate. A decoy stops its lane whether
    or not the gate answers (decision 0039's note of 2026-11-15, fail-open D3), so the refusal reads as an answered
    decoy's does: the gate's own words, stop_lane, and no failure class, with `why` in no_answer alone. Its lane
    classes it decoy, and a decoy stop is never counted toward the pause (decision 0016, point 6). A scope that flags
    no decoy keeps today's refusal and is never matched. A match that raises fails closed: the call is refused and its
    lane stops.
    """
    tail = DOWN if down else ""
    decoys = verified_scope.get("flagged_decoys") if isinstance(verified_scope, dict) else None
    about_bucket = isinstance(call, dict) and call.get("subject_kind") == "bucket" and isinstance(verified_scope, dict) and bool(_decoy_buckets(verified_scope))
    if (not isinstance(decoys, list) or not any(isinstance(e, str) for e in decoys)) and not about_bucket:
        return None
    try:
        words = _decoy_words(call, verified_scope)
    except Exception as exc:  # noqa: BLE001 - fail closed: a call Knight cannot match against the decoys stops its lane
        # The exception's type goes before the down sentence, so no_answer ends with DOWN whenever the gate was down.
        return Decision(False, [UNMATCHED], stop_lane=True, no_answer=f"{why}; {type(exc).__name__}{tail}")
    if not words:
        return None
    return Decision(False, words, stop_lane=True, no_answer=f"{why}{tail}")


def _root_for(module: Path) -> Path:
    """Where the gate, catalog, profiles, guard and lab live for the module at `module`.

    A source checkout wins when `module` is that checkout's own src/knight/gate.py and its top holds `.git` (a file in
    a worktree, so it is only checked to exist) and policy/gate.rego. A bundle an old build left in
    src/knight/_resources, which .gitignore hides, would otherwise hand the checkout a stale gate. Outside a checkout
    an installed package reads its bundle, built by setup.py, even when some other repository sits two folders above
    it, as one does after `pip install --target <repo>/libs`: that repository's gate and scripts/tracked.py are not
    Knight's.
    """
    source = module.resolve().parents[2]
    own = (source / "src" / "knight" / "gate.py").resolve() == module.resolve()
    if own and (source / ".git").exists() and (source / "policy" / "gate.rego").exists():
        return source
    bundled = module.resolve().parent / "_resources"
    if bundled.is_dir():
        return bundled
    return source


def repo_root() -> Path:
    """Where the gate, catalog, profiles, guard and lab live: the source checkout, or an installed package's bundle."""
    return _root_for(Path(__file__))


def _installed_bundle(root: Path) -> bool:
    """Whether `root` is this installed package's own bundle, the one root the tracked check cannot run on.

    Only a bundle that repo_root() itself picks counts, so a stale one inside a checkout is checked like any other.
    """
    bundled = Path(__file__).resolve().parent / "_resources"
    return root.resolve() == bundled and not bundled.is_symlink() and repo_root() == bundled


class _SourceOnlyLoader(importlib.machinery.SourceFileLoader):
    """Compiles the file from its source bytes on every load, so no `__pycache__` file is ever read or written."""

    def get_code(self, fullname: str) -> types.CodeType:
        return self.source_to_code(self.get_data(self.path), self.path)


def _untracked(root: Path) -> str | None:
    """Why the gate may not load its rule files from `root`, or None when git tracks every one of them."""
    return _tracked(root)[1]


def _tracked(root: Path) -> tuple[frozenset[str], str | None]:
    """The files git tracks in `root` and None, or no files and why the gate may not load its rule files from there.

    `src/knight` cannot import `scripts/` as a package, so this loads `<root>/scripts/tracked.py` from its file path.
    The checkout that holds the rules checks itself with its own copy, compiled from that file's source bytes: a
    planted `scripts/__pycache__` file whose header matches the source is never run, so the check reads no file
    beyond the copy's source, which sits in the same checkout as `policy/gate.rego`.
    """
    named = ", ".join(RULE_FILES)
    path = root / "scripts" / "tracked.py"
    try:
        spec = importlib.util.spec_from_file_location(
            "knight_gate_tracked", path, loader=_SourceOnlyLoader("knight_gate_tracked", str(path)))
        if spec is None or spec.loader is None:
            return frozenset(), (f"gate error: cannot load scripts/tracked.py in {root} to check {named} "
                                 "against the files git tracks")
        tracked = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tracked)
        names = set(tracked.files(root))
    except Exception as exc:  # TrackedError, a missing scripts/tracked.py or any other failure: never load untracked files
        return frozenset(), f"gate error: cannot check {named} against the files git tracks in {root}: {exc}"
    real_root = root.resolve()
    for rel in RULE_FILES:
        if rel not in names:
            return frozenset(), f"gate error: {rel} is not a file git tracks in {root}; the gate loads only tracked rule files"
        # git lists index names, and the tracked check looks only at a file's own name, so a symlinked policy/ or
        # catalog/ folder would pass it with content from outside the repository. The file must live where it is named.
        if (root / rel).resolve() != real_root / rel:
            return frozenset(), (f"gate error: {rel} in {root} is reached through a symbolic link; "
                                 "the gate loads only rule files that live where git tracks them")
    return frozenset(names), None


def colon_refusal(root: Path) -> str | None:
    """Why OPA cannot be pointed at `root`, or None when it can.

    OPA reads `-d a:b` as a data prefix `a` and a path `b`, so for a root whose path holds ":" it would load a file
    relative to its working directory in place of the one the tracked check passed. On macOS a "/" typed in a Finder
    folder name is stored as ":".
    """
    if ":" in str(root):
        return (f'gate error: the gate root {root} holds ":", which OPA reads as a data prefix, so it would load '
                "another file than the one checked; move it to a path without one")
    return None


def read_catalog(root: Path) -> bytes:
    """The bytes of catalog/tools.yaml under `root`, read once: opened without following a link and without waiting,
    looked at through the open file, and read up to CATALOG_MAX and one byte more. Raises _Refused otherwise."""
    try:
        fd = os.open(root / CATALOG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise _Refused(CATALOG_UNREAD) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _Refused(CATALOG_UNREAD)
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(CATALOG_MAX + 1)
    except OSError as exc:
        raise _Refused(CATALOG_UNREAD) from exc
    finally:
        os.close(fd)


def _catalog_refusal(data: bytes) -> str | None:
    """Why the gate may not hand OPA the catalog `data`, or None: it must be one YAML mapping whose one top-level key is
    the text catalog. The verdict is kept by the bytes' SHA-256 alone."""
    digest = hashlib.sha256(data).hexdigest()
    if digest in _CHECKED:
        return _CHECKED[digest]
    # The verdict is returned from this call's own reading, never read back from the cache, so a clear made by another
    # thread between the store and the return cannot lose it.
    why = _catalog_shape(data)
    if len(_CHECKED) >= _CHECKED_MAX:
        _CHECKED.clear()
    _CHECKED[digest] = why
    return why


def _catalog_shape(data: bytes) -> str | None:
    """The catalog's top level, read as YAML nodes and never built into values, so a value of any type costs nothing
    here: the key must be a text scalar `catalog` (plain, quoted or tagged !!str, as OPA reads each), alone. A merge key, a second key, a key OPA would read as
    another text, a second document and anything PyYAML cannot read are refused, whatever OPA would make of them."""
    if len(data) > CATALOG_MAX:
        return CATALOG_TOO_LARGE
    try:
        documents = list(itertools.islice(yaml.compose_all(data, Loader=yaml.SafeLoader), 2))
    except (yaml.YAMLError, ValueError, RecursionError):
        return CATALOG_NOT_YAML
    if len(documents) != 1:
        return CATALOG_NOT_YAML
    top = documents[0]
    if not isinstance(top, yaml.MappingNode):
        return CATALOG_NOT_MAPPING
    keys = [key for key, _value in top.value]
    others = sum(1 for key in keys if not (isinstance(key, yaml.ScalarNode) and key.tag == "tag:yaml.org,2002:str" and key.value == CATALOG_KEY))
    if len(keys) != 1 or others:
        return catalog_keys_refusal(len(keys), others)
    return None


def _evaluate(command: list[str], root: Path, call: dict[str, Any], verified_scope: dict[str, Any], catalog: bytes) -> Decision:
    """One question to `opa`, read into a Decision. Raises _NoAnswer when it times out, fails or prints no decision, and
    _Refused when what OPA loaded is not what Knight gave it.

    `command` is opa.argv(), the checked binary; ask resolves it once, so the call and the health question run the
    same file. `catalog` is the bytes of catalog/tools.yaml the caller read once and checked (_catalog_refusal), which
    ask and healthy always pass: this function never reads the file under `root`. OPA loads those bytes from the
    private folder, so the bytes checked are the bytes it reads.

    OPA merges every data document at one root, so the same evaluation reads back what it loaded: the roots must be
    exactly ROOTS, and the scope must equal, value for value, the scope.json Knight wrote, parsed back. That is OPA's
    own word on the signed scope and on the roots: it holds against anything another data source, a rule package
    named scope or a YAML reader's difference adds at a new root or under scope. It does not see what is added under
    catalog or knight by a data file other than the catalog; the catalog's own bytes are held to its one key by the
    pre-check, and RULE_FILES names every file OPA loads.
    """
    with tempfile.TemporaryDirectory() as tmp:
        data_file = Path(tmp) / "scope.json"
        input_file = Path(tmp) / "input.json"
        written = json.dumps({"scope": verified_scope})
        data_file.write_text(written, encoding="utf-8")
        input_file.write_text(json.dumps(call), encoding="utf-8")
        loads = []
        for rel in RULE_FILES:
            path = root / rel
            if rel == CATALOG:
                path = Path(tmp) / "tools.yaml"
                path.write_bytes(catalog)
            loads += ["-d", str(path)]
        try:
            proc = subprocess.run(
                [
                    *command, "eval", "--format", "json",
                    *loads,
                    "-d", str(data_file),
                    "-i", str(input_file),
                    QUERY,
                ],
                capture_output=True,
                text=True,
                timeout=ASK_SECONDS,
                check=False,
                # A policy can read OPA's environment through opa.runtime(), so OPA gets none of Knight's.
                env={},
                # OPA runs in the private folder that holds the scope and the call, so no path it reads can resolve
                # against Knight's own working directory.
                cwd=tmp,
            )
        except subprocess.TimeoutExpired as exc:
            raise _NoAnswer(f"the gate did not answer within {ASK_SECONDS} seconds") from exc
    if proc.returncode != 0:
        said = proc.stderr.strip() or "no output"
        more = len(said) - OPA_SAID_MAX
        raise _NoAnswer(f"gate error: {said}" if more <= 0 else f"gate error: {said[:OPA_SAID_MAX]} ({more} more characters)")
    try:
        loaded = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise _NoAnswer("gate returned no decision") from exc
    if not isinstance(loaded, dict) or not isinstance(loaded.get("roots"), list):
        raise _NoAnswer("gate returned no decision")
    problem = _read_back(loaded, written)
    if problem is not None:
        raise _Refused(problem)
    value = loaded.get("decision")
    if not isinstance(value, dict):
        raise _NoAnswer("gate returned no decision")
    basis = value.get("approval_basis")
    return Decision(
        value.get("allow") is True,
        sorted(value.get("deny", [])),
        value.get("stop_lane") is True,
        basis if basis in ("signed", "standing", "autonomous") else "none",
        value.get("run_wide") is True,
        value.get("needs_signature") is True,
    )


def _read_back(loaded: dict[str, Any], written: str) -> str | None:
    """Why what OPA reports it loaded is not what Knight gave it, or None: its data roots must be exactly ROOTS, and its
    scope must equal the scope.json Knight wrote, `written`, parsed back (so a key json.dumps made text compares
    equal)."""
    roots = loaded["roots"]
    if len(roots) != len(ROOTS) or set(map(str, roots)) != ROOTS:
        return LOADED_ROOTS
    if loaded.get("scope") != json.loads(written)["scope"]:
        return LOADED_SCOPE
    return None


def healthy(command: list[str], root: Path, catalog: bytes | None = None) -> bool:
    """True when the OPA `command` runs gives the fixed health question its pinned answer, in full, on the catalog
    `catalog` (or the one under `root`) that passes _catalog_refusal, with what OPA loaded read back as ask reads it."""
    try:
        data = read_catalog(root) if catalog is None else catalog
        if _catalog_refusal(data) is not None:
            return False
        return _evaluate(command, root, HEALTH_CALL, HEALTH_SCOPE, data) == HEALTH_ANSWER
    except (_NoAnswer, _Refused):
        return False


def ask(call: dict[str, Any], verified_scope: dict[str, Any], root: Path | None = None, *, catalog: bytes | None = None) -> Decision:
    """Run the gate for one call. Any failure to get an answer is a refusal; infrastructure only if the health question fails too.

    `catalog`, when given, is the catalog the gate judges the call against: the exact bytes of catalog/tools.yaml the
    harness read once for the call and hashed into its exec_sha256 (run._execute), so an edit that lands between the
    hash and the gate is not what the gate reads. The file under the root must still be one git tracks.

    With no checked OPA installed this raises opa.OpaError, a ScopeError. cli.main reports it as a refusal and runs
    nothing; the run loops do not catch it. A call that reaches a flagged decoy, or that Knight cannot match against
    the decoys, is the exception: that error, and any other the call's question or the health question raises, gives
    its decoy refusal on a down gate instead (_decoy_hold), so its lane stops whatever kept the gate from answering.

    The gate is handed the IPv4 addresses an IPv6 target or resolved address carries (with_carried), never the
    caller's own, and the platform the harness runs on (HOST_PLATFORM_FIELD), never the caller's.
    """
    call = {**with_carried(call), HOST_PLATFORM_FIELD: mac_ranges.host_platform()}
    root = root or repo_root()
    # Every return below that is not the policy's answer first asks whether the call reaches a decoy (_decoy_hold).
    refusal = colon_refusal(root)
    if refusal is not None:
        return _decoy_hold(call, verified_scope, refusal) or Decision(False, [refusal])
    # An installed package's bundle, built by setup.py, has no git, so only the named-file loading guards it there.
    # Every other root, a temporary one a test passes included, must pass the tracked check or the call is refused.
    if not _installed_bundle(root):
        refusal = _untracked(root)
        if refusal is not None:
            return _decoy_hold(call, verified_scope, refusal) or Decision(False, [refusal])
    # The catalog's bytes, read once after the tracked check, held to the one top-level key before OPA sees them; the
    # same bytes go to OPA for the call and for the health question. A catalog that is not so is a plain refusal with
    # the gate up, as an untracked rule file is: not transient, and counted.
    try:
        data = read_catalog(root) if catalog is None else catalog
    except _Refused as exc:
        return _decoy_hold(call, verified_scope, str(exc)) or Decision(False, [str(exc)])
    refusal = _catalog_refusal(data)
    if refusal is not None:
        return _decoy_hold(call, verified_scope, refusal) or Decision(False, [refusal])
    try:
        # Resolved once, so the call and the health question run the same checked file (opa.verified).
        command = opa.argv()
        return _evaluate(command, root, call, verified_scope, data)
    except _Refused as exc:
        # OPA loaded something other than what Knight gave it: the same plain refusal, never the health path.
        return _decoy_hold(call, verified_scope, str(exc)) or Decision(False, [str(exc)])
    except _NoAnswer as exc:
        why = str(exc)
    except Exception as exc:
        # The gate could not be asked at all (an OPA that changed while it was checked, a fork or a write that failed),
        # so a decoy call is held as on a down gate; any other call raises as it always did.
        held = _decoy_hold(call, verified_scope, f"gate error: {type(exc).__name__}", down=True)
        if held is None:
            raise
        return held
    try:
        up = healthy(command, root, data)
    except Exception as exc:
        # The health question raised in place of answering, so it was not answered: the same for a decoy call.
        held = _decoy_hold(call, verified_scope, f"{why}; gate error: {type(exc).__name__}", down=True)
        if held is None:
            raise
        return held
    if up:
        # The gate answers the fixed question, so this failure is the call's own: an ordinary refusal, counted as any,
        # unless the call reaches a flagged decoy, or Knight cannot match it against the decoys, which is refused as a
        # decoy and stops its lane (_decoy_hold).
        return _decoy_hold(call, verified_scope, why) or Decision(False, [why])
    return _decoy_hold(call, verified_scope, why, down=True) or Decision(False, [f"{why}{DOWN}"], failure_class=failure.INFRA_TRANSIENT)
