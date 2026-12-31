#!/usr/local/bin/python
"""Knight's own reader of a collected Windows directory: who reaches a computer as its administrator, and by which steps.

    paths.py --goal computer_admin --data-sha256 <sha256>

It reads one zip file from standard input, the JSON files a directory collector such as SharpHound writes, holds it to
the SHA-256 the call names, and prints one JSON line for each path and then one line that says what was read. It sends
nothing, opens no file, unpacks nothing to a disk and starts no program. Standard library only.

This is not BloodHound and does not answer as BloodHound does. It follows three relations and no other: a member of a
group (each group's Members, a user's or a computer's PrimaryGroupSID, and the two groups that hold every account by
rule, Everyone and Authenticated Users), and a local administrator of a computer (its LocalAdmins, or the one of its
LocalGroups whose id ends in 544). A computer reached as its administrator goes on as the account it is. Every other
relation the data holds is named in the last line (`not_read`), so that no path never reads as safe: a session, an
access right on an object, a delegation, a trust or a group policy may still lead there. So are the properties that mark
an account as a way in (NAMED_PROPERTIES), and the word Properties stands for the rest of them.

What a path holds is ids alone, each a Windows security identifier of a fixed shape, and never a name: the names of
people and machines stay in the operator's own file. A path is worked out from the data and never tried.

It stops with exit 40 to 44 and nothing kept when the data is not what it reads (STOPS), and cuts at MAX_HOPS steps of one
path, at PATHS paths or at LOOKS looks: `cut` names each cap that left something out.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import zipfile
from collections import deque
from typing import Any, NoReturn

FORMAT = "knight-directory-paths/1"
GOAL = "computer_admin"
# The caps. The zip is held to the first by the harness too (profiles/identity/directory-paths.yaml).
MAX_ZIP = 16 * 1024 * 1024
MAX_FILES = 64
MAX_UNPACKED = 64 * 1024 * 1024
MAX_OBJECTS = 200_000
MAX_EDGES = 1_000_000
MAX_HOPS = 16
PATHS = 1000
LOOKS = 5_000_000
VERSIONS = (4, 5, 6)

# Exit code to the one word on standard error. src/knight/run.py DIRECTORY_EXITS says each in a sentence.
STOPS = {40: "pin", 41: "zip", 42: "json", 43: "domain", 44: "size"}

READ_FILES = ("domains", "users", "groups", "computers")
# Files a collector may add that hold no relation this reader follows.
OTHER_FILES = ("aiacas", "certtemplates", "containers", "enterprisecas", "gpos", "issuancepolicies", "ntauthstores", "ous", "rootcas")
# The relations it does not follow, by the collector's own key. A key is named in `not_read` only where the data fills it.
NOT_READ = ("Aces", "AllowedToAct", "AllowedToDelegate", "ChildObjects", "ContainedBy", "DcomUsers", "DumpSMSAPassword", "GPOChanges", "HasSIDHistory",
            "Links", "LocalGroups", "PSRemoteUsers", "PrivilegedSessions", "RegistrySessions", "RemoteDesktopUsers", "SPNTargets", "Sessions", "Trusts",
            "UnconstrainedDelegation", "UserRights")
# Properties that mark an account or a machine as a way in, by the collector's spelling in small letters, each with the word it is
# named by where it is true or filled. Any other property but READ_PROPERTIES is named by one word, Properties.
NAMED_PROPERTIES = {"unconstraineddelegation": "UnconstrainedDelegation", "trustedtoauth": "TrustedToAuth", "dontreqpreauth": "DontReqPreauth",
                    "hasspn": "HasSPN", "serviceprincipalnames": "HasSPN"}
READ_PROPERTIES = ("name", "enabled")
REST = "Properties"
# The keys it reads, or that hold no relation.
KNOWN = ("ObjectIdentifier", "Properties", "Members", "PrimaryGroupSID", "LocalAdmins", "IsDeleted", "IsACLProtected", "Status", "DomainSID",
         "InheritanceHashes")
# What the last line counts, in its order.
COUNTS = ("users", "groups", "computers", "disabled", "enabled_unsaid", "disabled_computers", "deleted", "other_domain", "local_accounts",
          "unread_ids", "undescribed_ids", "admins_not_collected", "relations_not_collected", "unnamed")
KINDS = {"users": "user", "groups": "group", "computers": "computer"}

DOMAIN = re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")
ACCOUNT = re.compile(r"(S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10})-[0-9]{1,10}")
# An id every domain has alike, such as the built-in groups' S-1-5-32-*, which a collector writes behind the domain's name.
SHARED = re.compile(r"(?:(?P<domain>[^\x00-\x1f]{1,255})-)?(?P<sid>S-1-(?!5-21-)[0-9]{1,3}(?:-[0-9]{1,10}){1,8})")
EVERYONE, SIGNED_IN = "S-1-1-0", "S-1-5-11"
GUEST = "-501"


class Stop(Exception):
    """The data is not what this reads: the exit code that says why. It never holds a word of the data."""

    def __init__(self, code: int) -> None:
        super().__init__(STOPS[code])
        self.code = code


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise Stop(42)
    return found


def _no_number(_: str) -> NoReturn:
    raise Stop(42)


def files(data: bytes) -> dict[str, list[dict[str, Any]]]:
    """Each kind of file in the zip with its objects, a kind in several files joined. The kind is the file's own word
    (`meta.type`), never its name."""
    found: dict[str, list[dict[str, Any]]] = {}
    left = MAX_UNPACKED
    objects = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as packed:
            members = [m for m in packed.infolist() if not m.is_dir()]
            if not 1 <= len(members) <= MAX_FILES:
                raise Stop(44 if members else 41)
            for member in members:
                # Read to a cap, whatever size the zip says it is.
                with packed.open(member) as fh:
                    body = fh.read(left + 1)
                if len(body) > left:
                    raise Stop(44)
                left -= len(body)
                doc = json.loads(body.decode("utf-8-sig"), object_pairs_hook=_once, parse_constant=_no_number)
                meta = doc.get("meta") if type(doc) is dict else None
                rows = doc.get("data") if type(doc) is dict else None
                if type(meta) is not dict or type(rows) is not list or any(type(r) is not dict for r in rows):
                    raise Stop(42)
                kind = meta.get("type")
                if type(kind) is not str or type(meta.get("version")) is not int or meta["version"] not in VERSIONS or meta.get("count") != len(rows):
                    raise Stop(42)
                objects += len(rows)
                if objects > MAX_OBJECTS:
                    raise Stop(44)
                found.setdefault(kind, []).extend(rows)
    except Stop:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Stop(42) from exc
    except MemoryError as exc:
        raise Stop(44) from exc
    # A damaged, locked or unknown packing: zipfile and its unpackers each have their own errors, and none is quoted.
    except Exception as exc:
        raise Stop(41) from exc
    return found


def _rows(value: Any) -> list[dict[str, Any]]:
    """The rows of a relation: a list, or a result block that holds one. Anything else is not the collector's shape."""
    if value is None:
        return []
    if type(value) is dict:
        value = value.get("Results")
        if value is None:
            return []
    if type(value) is not list or any(type(row) is not dict for row in value):
        raise Stop(42)
    return value


def _filled(value: Any) -> bool:
    """Whether a relation this does not follow holds anything."""
    if type(value) is dict:
        return any(_filled(v) for k, v in value.items() if k not in ("Collected", "FailureReason"))
    return bool(value)


def _uncollected(value: Any) -> bool:
    return value is None or (type(value) is dict and value.get("Collected") is not True)


class Directory:
    """One domain's accounts, groups and computers with the relations this follows, by id."""

    def __init__(self, found: dict[str, list[dict[str, Any]]]) -> None:
        domains = found.get("domains", [])
        if len(domains) != 1:
            raise Stop(43)
        name = (domains[0].get("Properties") or {}).get("name") if type(domains[0].get("Properties")) is dict else None
        sid = domains[0].get("ObjectIdentifier")
        if type(name) is not str or not name or type(sid) is not str or not DOMAIN.fullmatch(sid):
            raise Stop(43)
        self.name, self.sid = name.casefold(), sid
        self.kind: dict[str, str] = {}
        self.enabled: set[str] = set()
        self.member_of: dict[str, set[str]] = {}
        self.admins: dict[str, set[str]] = {}
        self.edges = 0
        self.gone: set[str] = set()
        self.count = dict.fromkeys(COUNTS, 0)
        self.not_read = {kind for kind in found if kind in OTHER_FILES and found[kind]}
        self.count["unnamed"] += sum(1 for kind in found if kind not in OTHER_FILES + READ_FILES and found[kind])
        self._note(domains[0])
        self.described = {row["ObjectIdentifier"] for files_kind in KINDS for row in found.get(files_kind, [])
                          if type(row.get("ObjectIdentifier")) is str}
        for files_kind, kind in KINDS.items():
            for row in found.get(files_kind, []):
                self._object(row, files_kind, kind)
        # An id that leads on and that no object of the data describes: a group for all who sign in at the machine, or one whose
        # file is missing. Who stands behind it is not known, or not wholly.
        leads = {start for where in (self.admins, self.member_of) for starts in where.values() for start in starts}
        self.count["undescribed_ids"] = len(leads - set(self.kind) - self.gone - {EVERYONE, SIGNED_IN})

    def _id(self, value: Any) -> str | None:
        """An id of this domain in the one form a path prints, or None for another domain's and for one that is no Windows
        security identifier, each counted: whoever stands behind it is in no path."""
        if type(value) is not str:
            raise Stop(42)
        account = ACCOUNT.fullmatch(value)
        if account:
            if account[1] == self.sid:
                return value
        else:
            shared = SHARED.fullmatch(value)
            if shared is None:
                self.count["unread_ids"] += 1
                return None
            if shared["domain"] is None or shared["domain"].casefold() == self.name:
                return shared["sid"]
        self.count["other_domain"] += 1
        return None

    def _note(self, row: dict[str, Any]) -> None:
        for key, value in row.items():
            if key in NOT_READ:
                if key == "LocalGroups":
                    continue
                if _filled(value):
                    self.not_read.add(key)
                if type(value) is dict and value.get("Collected", True) is not True:
                    self.count["relations_not_collected"] += 1
            elif key not in KNOWN and type(value) in (list, dict) and _filled(value):
                self.count["unnamed"] += 1
        properties = row.get("Properties")
        for key, value in properties.items() if type(properties) is dict else ():
            word = NAMED_PROPERTIES.get(key.casefold())
            if word is not None and _filled(value):
                self.not_read.add(word)
            elif word is None and key.casefold() not in READ_PROPERTIES:
                self.not_read.add(REST)

    def _edge(self, where: dict[str, set[str]], start: str, end: str) -> None:
        ends = where.setdefault(end, set())
        if start not in ends:
            ends.add(start)
            self.edges += 1
            if self.edges > MAX_EDGES:
                raise Stop(44)

    def _object(self, row: dict[str, Any], files_kind: str, kind: str) -> None:
        if row.get("IsDeleted") is True:
            self.count["deleted"] += 1
            if type(row.get("ObjectIdentifier")) is str:
                self.gone.add(row["ObjectIdentifier"])
            return
        me = self._id(row.get("ObjectIdentifier"))
        if me is None:
            return
        if me in self.kind:
            raise Stop(42)
        self.kind[me] = kind
        self.count[files_kind] += 1
        self._note(row)
        if kind == "group":
            for member in _rows(row.get("Members")):
                start = self._id(member.get("ObjectIdentifier"))
                if start is not None:
                    self._edge(self.member_of, start, me)
            return
        primary = row.get("PrimaryGroupSID")
        if primary is not None:
            group = self._id(primary)
            if group is not None:
                self._edge(self.member_of, me, group)
        properties = row.get("Properties")
        enabled = properties.get("enabled") if type(properties) is dict else None
        if kind == "computer":
            # Still walked: a machine nobody may sign in to today may stand and be switched on again.
            self.count["disabled_computers"] += enabled is False
            self._admins(me, row)
        elif enabled is False:
            self.count["disabled"] += 1
        else:
            # An account the data does not call disabled is taken as enabled, and counted when the data does not say.
            self.count["enabled_unsaid"] += enabled is not True
            self.enabled.add(me)

    def _admins(self, me: str, row: dict[str, Any]) -> None:
        """A computer's local administrators, from the older key or the newer one. Neither, or one the collector says it
        could not read, is counted: such a computer has no path because nobody looked."""
        blocks = [row["LocalAdmins"]] if "LocalAdmins" in row else []
        for group in _rows(row.get("LocalGroups")):
            name = group.get("ObjectIdentifier")
            if type(name) is str and name.endswith("-544"):
                blocks.append(group)
            else:
                if _filled(group.get("Results")):
                    self.not_read.add("LocalGroups")
                self.count["relations_not_collected"] += _uncollected(group)
        if not blocks or any(_uncollected(block) for block in blocks):
            self.count["admins_not_collected"] += 1
        for block in blocks:
            # The machine's own accounts, which the block names beside the directory's: no directory describes them. One that
            # the data does describe is the directory's, whatever list it stands on, and its path is kept.
            names = [row.get("ObjectIdentifier") for row in _rows(block.get("LocalNames"))] if type(block) is dict else []
            admins = [row.get("ObjectIdentifier") for row in _rows(block)]
            if any(type(sid) is not str for sid in names + admins):
                raise Stop(42)
            local = set(names) - self.described
            self.count["local_accounts"] += len(local)
            for admin in admins:
                if admin in local:
                    continue
                start = self._id(admin)
                if start is not None:
                    self._edge(self.admins, start, me)


def walk(found: Directory) -> tuple[list[dict[str, Any]], list[str]]:
    """The shortest path from each enabled user to each computer it reaches as an administrator, and each cap that left
    something out: `hops` when somebody stood behind the last step of a road of MAX_HOPS, `looks` and `paths`. It goes
    backwards from each computer, so a computer nobody reaches costs nothing. Of two paths as short, the one through the lower
    ids is told: the same data always gives the same lines."""
    paths: list[dict[str, Any]] = []
    cut: set[str] = set()
    looks = 0
    accounts = sorted(found.kind)
    everybody = [a for a in accounts if found.kind[a] in ("user", "computer") and a.startswith(found.sid)]
    for goal in sorted(found.admins):
        # Each id reached, with the next step towards the goal: the edge's word and the id it leads to.
        step: dict[str, tuple[str, str]] = {}
        hops = {goal: 0}
        line = deque([goal])
        while line:
            here = line.popleft()
            before = [("AdminTo", start) for start in sorted(found.admins.get(here, ()))]
            before += [("MemberOf", start) for start in sorted(found.member_of.get(here, ()))]
            if here == EVERYONE:
                before += [("MemberOf", start) for start in everybody]
            elif here == SIGNED_IN:
                before += [("MemberOf", start) for start in everybody if not start.endswith(GUEST)]
            for edge, start in before:
                looks += 1
                if looks > LOOKS:
                    return paths, sorted(cut | {"looks"})
                if start in hops:
                    continue
                if hops[here] == MAX_HOPS:
                    # Every id within the cap has been reached by now, so this one stands past it on every road.
                    cut.add("hops")
                    break
                hops[start], step[start] = hops[here] + 1, (edge, here)
                line.append(start)
                if start in found.enabled:
                    if len(paths) == PATHS:
                        return paths, sorted(cut | {"paths"})
                    nodes, edges = [start], []
                    while nodes[-1] != goal:
                        word, following = step[nodes[-1]]
                        edges.append(word)
                        nodes.append(following)
                    paths.append({"format": FORMAT, "line": "path", "nodes": nodes, "edges": edges})
    return paths, sorted(cut)


def read(data: bytes, pin: str) -> list[dict[str, Any]]:
    """Every line for the zip `data`, whose SHA-256 the call says is `pin`."""
    if len(data) > MAX_ZIP:
        raise Stop(44)
    if hashlib.sha256(data).hexdigest() != pin:
        raise Stop(40)
    try:
        found = Directory(files(data))
        paths, cut = walk(found)
    except RecursionError as exc:  # a relation nested deeper than any collector writes
        raise Stop(42) from exc
    except MemoryError as exc:
        raise Stop(44) from exc
    said = {"format": FORMAT, "line": "read", "paths": len(paths), "cut": cut, **found.count, "not_read": sorted(found.not_read)}
    return [*paths, said]


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[0] != "--goal" or argv[1] != GOAL or argv[2] != "--data-sha256" or not re.fullmatch(r"[0-9a-f]{64}", argv[3]):
        print("usage: paths.py --goal computer_admin --data-sha256 <sha256>", file=sys.stderr)
        return 2
    try:
        lines = read(sys.stdin.buffer.read(MAX_ZIP + 1), argv[3])
    except Stop as stop:
        print(stop, file=sys.stderr)
        return stop.code
    sys.stdout.write("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
