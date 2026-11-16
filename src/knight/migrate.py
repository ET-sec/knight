"""knight evidence migrate: seal what an engagement wrote before its evidence was sealed, then delete what no chain needs.

An older Knight kept tool output, run records, OSINT facts records, raw replies and loot in plaintext
(records.py names that layout, in its last section). For one engagement the command:

1. makes its evidence key when it has none, under the custody knight.toml names (a passphrase is asked on the terminal,
   or read from `--passphrase-fd`), and carries the token key and loot handle key it kept into its writer card
   (keystore.create), so tokens and handles made before keep linking to the ones made after;
2. seals each plaintext file its chain names before that key, once the file matches the hash the chain holds, and each
   raw reply (opened with its old `raw.key`) and loot file of its own (records.seal_plaintext);
3. appends `evidence_migrated`, with what it sealed and the times the plaintext was written between: closing the
   engagement later says its shred was partial for that span, since copies made then may survive (q14);
4. deletes a plaintext file only once every chain naming it holds `evidence_migrated` and its sealed copy is there.
   Identical output was kept once for every engagement, so a file another chain still needs is kept, with that
   chain's command; a file no chain names is listed with the command to delete it by hand. A closed engagement
   (close.py) needs none of its plaintext, so a file only closed chains name is deleted. When any chain does not
   verify, nothing is deleted;
5. keeps the sealed store and, when its file exists, the file custody key encryption key out of Time Machine
   (keystore.exclude_from_backups, which keystore.create also runs when it makes a key); the store's folder name
   already keeps Spotlight out (records.engagement_dir).

A migration cut short is finished by running it again: the key is not made twice, a file already sealed is skipped by
its name, and nothing is deleted before the entry. Until the entry is written, readers and runs refuse the engagement
with this command. An engagement already migrated, or closed, is sealed no further; running it again only deletes and
excludes, and asks for no key.
Deleting plaintext does not reach copies a backup made before.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from knight import audit, keystore, paths, records

# The kinds of plaintext file a migration seals, in the order the entry counts them.
KINDS = (records.EVIDENCE, records.RUN, records.FACTS, records.RAW, records.LOOT)


class MigrateError(Exception):
    """An engagement's plaintext records could not be sealed."""


@dataclass
class Outcome:
    """What one migration did, for the command to report."""

    engagement: str
    custody: str
    made_key: bool = False
    carried: list[str] = field(default_factory=list)
    sealed: dict[str, int] = field(default_factory=dict)
    already: int = 0
    missing: list[str] = field(default_factory=list)
    entry: dict[str, Any] | None = None
    migrated_before: bool = False
    closed: bool = False
    deleted: list[Path] = field(default_factory=list)
    kept: list[tuple[Path, str]] = field(default_factory=list)
    orphans: list[Path] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)
    excluded: list[Path] = field(default_factory=list)
    not_excluded: list[str] = field(default_factory=list)


def _entries(engagement: str) -> list[dict[str, Any]]:
    try:
        return audit.entries(engagement)
    except audit.LockTimeout:
        raise
    except audit.AuditError as exc:
        raise MigrateError(f"the audit chain of {engagement} does not verify: {exc}") from exc


def _has(entries: list[dict[str, Any]], kind: str) -> bool:
    return any(entry.get("kind") == kind for entry in entries)


def _card(engagement: str, custody: keystore.Custody, scope: dict[str, Any], entries: list[dict[str, Any]],
          out: Outcome) -> keystore.WriterCard:
    """The engagement's writer card, its key made first, with the keys it kept carried, when it has none."""
    if not _has(entries, keystore.KEY):
        carried = records.plaintext_keys(engagement)
        try:
            card = keystore.create(engagement, custody, scope=scope, carried=carried)
        except keystore.KeystoreError:
            # Another migration of the same engagement may have made the key since the chain was read.
            if not _has(_entries(engagement), keystore.KEY):
                raise
        else:
            out.made_key, out.carried = True, sorted(carried)
            return card
    entries = _entries(engagement)
    refused = keystore.letter_refusal(engagement, entries, scope)
    if refused:
        raise keystore.KeystoreError(refused)
    anchor = next(entry for entry in entries if entry.get("kind") == keystore.KEY)
    held = anchor.get("data", {}).get("carried")
    out.carried = sorted(held) if isinstance(held, list) else []
    return keystore.writer_card(engagement)


def _before_key(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for entry in entries:
        if entry.get("kind") == keystore.KEY:
            break
        out.append(entry)
    return out


def _record(engagement: str, out: Outcome, entries: list[dict[str, Any]]) -> dict[str, Any]:
    before = _before_key(entries)
    data = {"sealed": {kind: out.sealed.get(kind, 0) for kind in KINDS}, "already_sealed": out.already,
            "missing": out.missing, "plaintext_from": before[0].get("time") if before else None,
            "plaintext_to": before[-1].get("time") if before else None}

    def once(chain: list[dict[str, Any]]) -> str | None:
        # A close that landed during the migration's loop refuses the entry, so a closed chain never names files its
        # purge removed (X-seal-after-close); a migration run on a closed engagement writes no entry at all (migrate).
        shut = audit.closed_entry(chain)
        if shut is not None:
            return audit.closed_refusal(engagement, shut)
        return f"engagement {engagement} was migrated by another command meanwhile" if _has(chain, records.MIGRATED) else None

    try:
        return audit.append(engagement, records.MIGRATED, data, check=once)
    except audit.LockTimeout:
        raise
    except audit.AuditError as exc:
        raise MigrateError(str(exc)) from exc


def migrate(engagement: str, custody: keystore.Custody, *, scope: dict[str, Any]) -> Outcome:
    """Seal the engagement's plaintext under its key, record that, then delete and list plaintext as the module says.

    `scope` is the engagement's verified scope, which keystore.create reads for its authorization mode. Refused with
    MigrateError, or KeystoreError from making the key; a file that does not match its hash refuses the whole run
    before the entry, so nothing is deleted.
    """
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise MigrateError(f"engagement id {engagement!r} cannot name a folder")
    out = Outcome(engagement, custody.kind)
    entries = _entries(engagement)
    out.migrated_before = _has(entries, records.MIGRATED)
    # A closed engagement has no key or card left and needs none of its plaintext: its rerun only deletes and excludes,
    # so what close had to keep for another chain goes once that chain lets go.
    out.closed = audit.closed_entry(entries) is not None
    if out.closed:
        _sweep(out)
        _exclude(out)
        return out
    try:
        pending = [] if out.migrated_before else records.plaintext_named(engagement, entries)
        card = _card(engagement, custody, scope, entries, out)
        for item in pending:
            done = records.seal_plaintext(engagement, card, item)
            if done == "sealed":
                out.sealed[item.kind] = out.sealed.get(item.kind, 0) + 1
            elif done == "already":
                out.already += 1
            else:
                out.missing.append(f"{item.kind} {item.name}")
    except records.RecordError as exc:
        raise MigrateError(str(exc)) from exc
    if pending or records.unmigrated(entries, engagement):
        out.entry = _record(engagement, out, entries)
    _sweep(out)
    _exclude(out)
    return out


def _sweep(out: Outcome) -> None:
    """Delete each plaintext file every chain naming it has migrated and holds sealed; list what stays, and why."""
    folder = audit.chain_path(out.engagement).parent
    names = sorted(path.name.removesuffix(".jsonl") for path in folder.glob("*.jsonl")) if folder.is_dir() else []
    needed: dict[Path, list[str]] = {}
    # A closed engagement holds no card and needs no sealed copy: its plaintext goes once no other chain needs it.
    holders: dict[Path, list[tuple[str, records.Plaintext, keystore.WriterCard | None]]] = {}
    keys: dict[str, list[Path]] = {}
    named: set[Path] = set()
    for name in names:
        try:
            entries = _entries(name)
            items = records.plaintext_named(name, entries)
            key_files = records.plaintext_key_files(name)
            shut = audit.closed_entry(entries) is not None
            card = keystore.writer_card(name) if _has(entries, records.MIGRATED) and not shut else None
        except (MigrateError, records.RecordError, keystore.KeystoreError) as exc:
            out.unchecked.append(f"{name}: {exc}")
            continue
        named.update(item.path for item in items)
        named.update(key_files)
        if card is None and not shut:
            for item in items:
                needed.setdefault(item.path, []).append(name)
            continue
        keys[name] = key_files
        for item in items:
            holders.setdefault(item.path, []).append((name, item, card))
    if out.unchecked:
        return
    left: set[str] = set()
    for path, held in sorted(holders.items()):
        if not path.is_file():
            continue
        if path in needed:
            out.kept.append((path, "; ".join(f"{name} still names it; run: {records.migrate_command(name)}" for name in needed[path])))
            left.update(name for name, item, _card in held if item.kind in (records.RAW, records.LOOT))
            continue
        unsealed = [name for name, item, card in held if card is not None and not records.sealed_twin(name, card.name_key, item).exists()]
        if unsealed:
            out.kept.append((path, "; ".join(f"{name} holds no sealed copy; run: {records.migrate_command(name)}" for name in unsealed)))
            left.update(name for name, item, _card in held if item.kind in (records.RAW, records.LOOT))
            continue
        records.plaintext_remove(path)
        out.deleted.append(path)
    # A key file goes last, once no raw reply it opens and no loot file it names is left.
    for name, key_files in sorted(keys.items()):
        if name in left:
            continue
        for path in key_files:
            records.plaintext_remove(path)
            out.deleted.append(path)
    out.orphans = [path for path in records.plaintext_files() if path not in named]


def _exclude(out: Outcome) -> None:
    """Keep the sealed store, and the file custody key encryption key when its file exists, out of Time Machine."""
    excluded, missed = keystore.exclude_from_backups(keystore.backup_targets())
    out.excluded += excluded
    out.not_excluded += missed
