"""The emulation technique screen's floor, the words a person reads a test for, and the one strict reader of the table
and the allowlist.

scripts/check_repo.py holds containers/invoke-atomic/allowlist.yaml and config/emulate-techniques.yaml to these at commit time,
and `knight plan --emulate` (knight.plan) holds every actor step to the table before anything starts, so the two never
read one file two ways (the plan read the table with PyYAML's safe loader and no floor, so a table
edited in a checkout with T1070 left out let a log-clear step plan, and a merge key let a row win unseen). Standard
library and PyYAML only: the repo checker imports this module.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

import yaml

# The floor of each denied set, every id docs/tools/emulate.md denies by name: the tactics Command and Control, Impact
# and Defense Impairment, and by id every technique ATT&CK Enterprise v20.1 files under one of them (its tactic pages,
# read 2026-12-12), so a row whose tactics a person mistyped cannot let one through; T1070 Indicator Removal (log
# clearing); and T1562, which ATT&CK revoked into T1685 to T1690: the pinned Atomic commit files no test under it, but
# an older pin would, so it stays denied by id and with it every T1562 sub-technique; and SOCIAL_ENGINEERING, which the
# ground rules put out of scope and no denied tactic holds; and RETIRED. The table may deny more, never less.
DENIED_TACTICS = ("TA0011", "TA0040", "TA0112")
# Phishing, phishing for information, internal spearphishing, and the technique named Social Engineering, with its .001
# Impersonation and .002 Email Spoofing (CONTRIBUTING.md, ground rule 4).
SOCIAL_ENGINEERING = ("T1566", "T1598", "T1534", "T1684")
# Every id ATT&CK has retired that leads to a technique of the floor, or that stood under a denied tactic when it went, by
# why its successor is denied: an older Atomic file is filed under one, and a row typed in good faith from the retired
# page names no denied tactic. Read from MITRE's own release file of ATT&CK Enterprise 20.1 on 2026-12-25 (its
# revoked-by links, each followed to its end). T1547.011 is a sub-technique whose parent is not denied, so it stands
# whole; T1562 is above.
RETIRED = {
    "command_and_control": ("T1024", "T1026", "T1032", "T1043", "T1065", "T1079", "T1094", "T1172", "T1188", "T1483"),
    "impact": ("T1487", "T1488", "T1492", "T1493", "T1494"),
    "defense_impairment": ("T1054", "T1089", "T1116", "T1130", "T1144", "T1148", "T1150", "T1162", "T1174", "T1198",
                           "T1536", "T1547.011"),
    "indicator_removal": ("T1099", "T1107", "T1126", "T1146"),
    "social_engineering": ("T1192", "T1193", "T1194", "T1656", "T1672"),
}
DENIED_TECHNIQUES = ("T1685", "T1686", "T1688", "T1689", "T1690", "T1562", "T1070", "T1485", "T1486",
                     "T1489", "T1490", "T1491", "T1496", "T1498", "T1499", "T1529", "T1531", "T1561",
                     "T1565", "T1657", "T1687", "T1112", "T1207", "T1222", "T1484", "T1553", "T1556",
                     "T1578", "T1599", "T1600", "T1601", "T1647", "T1666", "T1495", "T1667", "T1001",
                     "T1008", "T1071", "T1090", "T1092", "T1095", "T1102", "T1104", "T1105", "T1132",
                     "T1205", "T1219", "T1568", "T1571", "T1572", "T1573", "T1659", "T1665", *SOCIAL_ENGINEERING,
                     *(technique for ids in RETIRED.values() for technique in ids))

# The words a person must have read and given a reason for before a test that holds one stays on the allowlist: the
# technique ids above are labels, and nothing else in Knight reads what an Atomic test runs. Each is a name and what
# finds it, in any letter case, within one command. A list of words catches a slip, never an author who hides one.
WATCHED_WORDS = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern in (
    ("/var/log", r"/var/log"),
    ("history -c", r"\bhistory\s+-[a-z]*c"),
    ("_history", r"_history\b"),
    ("HISTFILE", r"HISTFILE"),
    ("journalctl --vacuum", r"\bjournalctl\b[^\n;|&]*--vacuum"),
    ("auditctl", r"\bauditctl\b"),
    ("systemctl stop", r"\bsystemctl\b[^\n;|&]*\b(?:stop|disable|mask|kill)\b"),
    ("service stop", r"\bservice\b[^\n;|&]*\bstop\b"),
    ("shred", r"\bshred\b"),
    ("mkfs", r"\bmkfs"),
    ("dd of=/dev", r"\bdd\b[^\n;|&]*\bof=/dev"),
    ("wipefs", r"\bwipefs\b"),
    ("blkdiscard", r"\bblkdiscard\b"),
    ("> /dev/disk", r"(?:>\|?|\btee\b[^\n;|&]*)\s*[\"']?/dev/(?:sd|nvme|vd)"),
    ("curl", r"\bcurl\b"),
    ("wget", r"\bwget\b"),
    # The other ways a test fetches what it runs, and those by which it reaches a host that is not its own.
    ("invoke-webrequest", r"\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)\b|\bnet\.webclient\b|\bdownload(?:string|file|data)\b"),
    ("git clone", r"\bgit\s+clone\b|\burllib\b|\b(?:pip3?|npm|gem)\s+install\b|\b(?:apt|apt-get|yum|dnf|apk)\b[^\n;|&]*\b(?:install|add)\b"),
    ("/dev/tcp", r"/dev/(?:tcp|udp)/"),
    ("nc", r"\b(?:nc|ncat|netcat|socat|telnet)\b"),
    ("ssh", r"(?<![\w.-])(?:ssh|scp|sftp|rsync)\s"),
    ("ping", r"\b(?:ping6?|fping|nmap|masscan|arp-scan|nbtscan|smbclient|smbmap|rpcclient|showmount|ldapsearch)\b"),
))
# A table row's keys, and the one it may also hold: `reviewed`, a map of a test's guid to a map of each watched word
# the test holds to the reason a person gives for it.
ROW_KEYS = frozenset({"name", "tactics", "file_sha256"})
REVIEWED = "reviewed"
# The keys of an Atomic test the word check and the repo checker read. The image takes each in any case, since a PowerShell
# table does, so a test that spells one another way holds text nobody here read (`odd_key`).
READ_KEYS = frozenset({"name", "supported_platforms", "executor", "input_arguments", "elevation_required", "command", "cleanup_command",
                       "dependencies", "dependency_executor_name", "default"})
# The most text the defaults may grow a command to while they are put in; the words are searched in what stands then.
RUN_MAX = 1_000_000
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def odd_key(test: dict[str, Any]) -> str | None:
    """The first key of a test, its executor or one of its inputs that is a READ_KEYS key in another case, or None."""
    inputs = test.get("input_arguments")
    tables = [test, test.get("executor"), *(inputs.values() if isinstance(inputs, dict) else ())]
    keys = [str(key) for table in tables if isinstance(table, dict) for key in table]
    return next((key for key in keys if key not in READ_KEYS and key.lower() in READ_KEYS), None)


def watched_words(test: dict[str, Any]) -> list[str]:
    """The WATCHED_WORDS an Atomic test holds in its command, its cleanup or an input's default, and in the two texts as
    they run, each default put into its #{name}, so a phrase split between them is found. A default may name
    another input, so they are put in again until nothing changes, at most once for each input. A line a
    backslash carries on is read as one line."""
    executor, inputs = test.get("executor"), test.get("input_arguments")
    texts = [str(executor[key]) for key in ("command", "cleanup_command") if executor.get(key) is not None] if isinstance(executor, dict) else []
    defaults = {str(name): str(value["default"]) for name, value in inputs.items()
                if isinstance(value, dict) and value.get("default") is not None} if isinstance(inputs, dict) else {}
    run = "\n".join(texts)
    for _ in defaults:
        before = run
        for name, default in defaults.items():
            run = run.replace(f"#{{{name}}}", default) if len(run) <= RUN_MAX else run
        if run == before:
            break
    whole = "\n".join([*texts, *defaults.values(), run]).replace("\\\n", " ")
    return [name for name, found in WATCHED_WORDS if found.search(whole)]


def row_ok(row: object) -> bool:
    """Whether a table row holds ROW_KEYS and nothing else but a `reviewed` of its form, so the plan and the repo checker
    take one shape. The three keys' values are each reader's own to hold."""
    if not isinstance(row, dict) or not ROW_KEYS <= set(row) <= ROW_KEYS | {REVIEWED}:
        return False
    if REVIEWED not in row:
        return True
    reviewed, names = row[REVIEWED], {name for name, _ in WATCHED_WORDS}
    return (isinstance(reviewed, dict) and bool(reviewed)
            and all(isinstance(guid, str) and GUID.fullmatch(guid) and isinstance(words, dict) and words and set(words) <= names
                    and all(isinstance(reason, str) and reason.strip() for reason in words.values())
                    for guid, words in reviewed.items()))

# Why Knight never runs each technique of the floor, by the reason a format 2 actor's not_run entry gives (knight.actors
# NOT_RUN): the one denied tactic ATT&CK files it under (the three tactic pages, read again 2026-12-22, each list the
# same), T1562 under the tactic its successors have, T1070 as the removal of traces, and SOCIAL_ENGINEERING by the ground
# rules, since no denied tactic holds it, and each id of RETIRED as its successor is. DENIED_TECHNIQUES holds the same ids,
# as a test holds.
REASONS = {
    "command_and_control": ("T1001", "T1008", "T1071", "T1090", "T1092", "T1095", "T1102", "T1104", "T1105", "T1132", "T1205", "T1219",
                            "T1568", "T1571", "T1572", "T1573", "T1659", "T1665", *RETIRED["command_and_control"]),
    "impact": ("T1485", "T1486", "T1489", "T1490", "T1491", "T1495", "T1496", "T1498", "T1499", "T1529", "T1531", "T1561", "T1565", "T1657",
               "T1667", *RETIRED["impact"]),
    "defense_impairment": ("T1112", "T1207", "T1222", "T1484", "T1553", "T1556", "T1562", "T1578", "T1599", "T1600", "T1601", "T1647", "T1666",
                           "T1685", "T1686", "T1687", "T1688", "T1689", "T1690", *RETIRED["defense_impairment"]),
    "indicator_removal": ("T1070", *RETIRED["indicator_removal"]),
    "social_engineering": (*SOCIAL_ENGINEERING, *RETIRED["social_engineering"]),
}
TACTIC_REASONS = {"TA0011": "command_and_control", "TA0040": "impact", "TA0112": "defense_impairment"}

MERGE_TAG = "tag:yaml.org,2002:merge"


class Reader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping key its mapping already holds in any case, and a merge key. run.ps1 reads
    the allowlist (its stored tree, Knight-YamlTable.psm1) into hashtables whose keys ignore case, where a later `Tests` or `Technique` would
    take the place of the `tests` or `technique` this read; a repeated key would let a second table row win unseen; and
    a merge key would bring in a row that another row of the same id then overrides, unseen too."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[str] = set()
        for key_node, _ in node.value:
            if key_node.tag == MERGE_TAG:
                raise yaml.constructor.ConstructorError(None, None, "a merge key is not read in this file", key_node.start_mark)
            key = self.construct_object(key_node, deep=deep)
            folded = key.casefold() if isinstance(key, str) else None
            if folded is not None and folded in seen:
                raise yaml.constructor.ConstructorError(None, None, f"the key {key!r} is repeated, in some case, in"
                                                        " one mapping", key_node.start_mark)
            if folded is not None:
                seen.add(folded)
        return super().construct_mapping(node, deep=deep)


def load(text: str) -> object:
    """`text` read with Reader: a YAMLError for a repeated key, a merge key, or text that is not YAML. Reader is driven
    by hand, as knight.scope's loader is, and never through yaml.load, which the policy job's Semgrep scan refuses
    whatever loader it is handed."""
    loader = Reader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()  # type: ignore[no-untyped-call]


# The closed set of module families: what the check of a Metasploit module Knight may ask about does. A family joins it
# only with a reviewed module that needs it. The allowlist, the driver, the catalog and this hold one list, by a test. It stands here, where
# the harness and the repo checker both reach it, since the checker's job in CI has PyYAML alone.
MODULE_FAMILIES = ("default_credential",)
ALLOWLIST = "containers/invoke-atomic/allowlist.yaml"
ALLOWLIST_KEYS = frozenset({"technique", "guid", "name"})
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")


class AllowlistError(ValueError):
    """containers/invoke-atomic/allowlist.yaml cannot be read, or is not what the repo checker takes. Fixed words."""


def allowlist(root: Path) -> list[dict[str, str]]:
    """The tests containers/invoke-atomic/allowlist.yaml under `root` lists, each a technique, a guid and a name. The run loop and the
    plan both read it here, with Reader and in the one form the repo checker takes, so an edited checkout whose file two
    readers would take two ways, by a repeated key, a merge key, a key too many or a value that is not text, runs and
    plans nothing. AllowlistError otherwise."""
    try:
        doc = load((root / ALLOWLIST).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError) as exc:
        raise AllowlistError(f"{ALLOWLIST} cannot be read") from exc
    rows = doc["tests"] if isinstance(doc, dict) and set(doc) == {"format", "tests"} and doc["format"] == "knight-atomic-allowlist/1" else None
    if not isinstance(rows, list) or not all(
            isinstance(r, dict) and set(r) == ALLOWLIST_KEYS and all(isinstance(v, str) for v in r.values())
            and _TECHNIQUE.fullmatch(r["technique"]) and GUID.fullmatch(r["guid"]) for r in rows):
        raise AllowlistError(f"{ALLOWLIST} is not a knight-atomic-allowlist/1 list of tests")
    return rows


def denial(technique: str, denied_tactics: Collection[str], denied: Collection[str], rows: Mapping[str, Collection[str]]) -> str | None:
    """Why the screen's table denies `technique`, in words, or None when it does not: a denied technique or a sub-technique
    of one, or one the table files under a denied tactic by its own row or its parent's. `rows` gives each row's tactics.
    knight.plan asks it of a planned actor, and any other check of an actor calls this in place of a copy."""
    parent = technique.split(".", 1)[0]
    if technique in denied or parent in denied:
        return "is a technique the emulation screen denies"
    if hit := sorted({*rows.get(technique, ()), *rows.get(parent, ())} & set(denied_tactics)):
        return f"is filed under the denied tactic {', '.join(hit)}"
    return None


def reasons(technique: str, denied_tactics: Collection[str], rows: Mapping[str, Collection[str]]) -> tuple[str, ...]:
    """The reasons that are true of a technique the screen denies, by name: its own or its parent's in REASONS, and that of
    each denied tactic the table files either under. Empty for one the table denies by an id of its own that the floor
    does not hold, whose reason nothing here can say."""
    parent = technique.split(".", 1)[0]
    found = {reason for reason, ids in REASONS.items() if technique in ids or parent in ids}
    tactics = {*rows.get(technique, ()), *rows.get(parent, ())} & set(denied_tactics)
    return tuple(sorted(found | {TACTIC_REASONS[t] for t in tactics if t in TACTIC_REASONS}))
