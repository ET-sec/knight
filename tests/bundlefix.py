"""Engagement bundles built by hand for the checker's tests (decision 0047).

Every bundle here is written from the decision's tables with the standard library, never by Knight's exporter, so the
checker is not tested only against the code it is meant to check. `build` writes a whole bundle folder that the checker
passes; a test then damages one thing and reads what the checker says.

`run_checker` starts the checker as a client does: its own process, under -I and -S, so neither Knight nor any installed
package is on its path.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

ROOT = Path(__file__).resolve().parent.parent
# A throwaway signing key, as every key in this file is. The short name is for the annotations below.
Signer = Ed25519PrivateKey
CHECKER = ROOT / "checker" / "knight_check.py"
ENGAGEMENT = "bundle-test-1"
GENESIS = "0" * 64
# The operator's key of every bundle built here: a fixed throwaway key, made from a seed so a failure can be run again.
# It is the Ed25519 half of the operator's signer pair, and alone it signs the history before the chain's signer_pair entry.
OPERATOR = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"bundlefix operator key").digest())
# The module lattice digital signature algorithm (ML-DSA) half beside it, ML-DSA-65, from a seed too. ML-DSA signs at random, so only the keys are the same on each run.
OPERATOR_MLDSA = MLDSA65PrivateKey.from_seed_bytes(hashlib.sha256(b"bundlefix operator ml-dsa key").digest())
# The client's key of every witness made here, and the namespace a witness is signed under (decision 0047, item 5).
CLIENT = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"bundlefix client key").digest())
NAMESPACE = b"knight-bundle"


def public_pem(key: Signer) -> bytes:
    """The public half as Knight's `scope keygen` writes it."""
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_raw(key: Signer) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(key: Signer) -> str:
    """The key's fingerprint as the root-owned anchor pins it, made here with the library and not with the checker."""
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(doc: dict[str, Any]) -> str:
    """A statement's text: JSON with sorted keys and no spaces."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def sign(text: str, key: Signer = OPERATOR) -> str:
    return key.sign(text.encode()).hex()


def signer_of(signature: str) -> dict[str, Any]:
    return {"kind": "ed25519", "signature_sha256": sha256(bytes.fromhex(signature))}


def signed_step(kind: str, said: dict[str, Any], key: Signer = OPERATOR, engagement: str = ENGAGEMENT, **more: Any) -> tuple[str, dict[str, Any]]:
    """One chain step of history, signed before the chain's signer_pair entry: its data holds the statement the
    Ed25519 key signed, the signature in hexadecimal and the signer's record, as Knight wrote them, beside `more`."""
    statement = json.dumps({"engagement": engagement, "operator": "operator-1", "time": "2026-11-29T10:00:30.000000Z", **said}, sort_keys=True)
    signature = sign(statement, key)
    return kind, {**more, "statement": statement, "signature": signature, "signer": signer_of(signature)}


# --- the operator's signer pair, as Knight's signer signs with it (src/knight/signer.py) ----------------------------


class Pair:
    """A throwaway signer pair: the Ed25519 half and the ML-DSA-65 half, as knight.signer's PrivatePair holds them."""

    def __init__(self, ed25519: Ed25519PrivateKey, mldsa65: MLDSA65PrivateKey = OPERATOR_MLDSA) -> None:
        self.ed25519 = ed25519
        self.mldsa65 = mldsa65


OPERATOR_PAIR = Pair(OPERATOR, OPERATOR_MLDSA)
# The signer kind Knight signs each chain entry kind under, and so the label of its document.
SIGNER_KIND: dict[Any, str] = {"resume": "resume", "pause_acknowledged": "acknowledge", "chain_repair": "repair",
                                "legal_hold_released": "release_hold", "authority_check": "callback", "engagement_closed": "close",
                                "finding_rejected": "reject", "finding_confirmed": "confirm", "report_signed": "report", "signer_pair": "signer_pair",
                                # A sched entry of a signed continue after a crash (B-L6), by its kind, op and presence.
                                ("sched", "continue", "signed"): "continue"}


def pair_of(key: Pair | Signer) -> Pair:
    """`key` as a pair: an Ed25519 key alone is paired with the operator's ML-DSA half, so its binding is another one."""
    return key if isinstance(key, Pair) else Pair(key)


def mldsa_pem(key: MLDSA65PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def pair_pem(key: Pair | Signer = OPERATOR_PAIR) -> bytes:
    """The public key file as Knight's `scope keygen` writes it for a pair: the Ed25519 block, then the ML-DSA-65 block."""
    pair = pair_of(key)
    return public_pem(pair.ed25519) + mldsa_pem(pair.mldsa65)


def binding(key: Pair | Signer = OPERATOR_PAIR) -> bytes:
    """The SHA-256 of the Ed25519 public key's 32 raw bytes, then the ML-DSA-65 public key's 1952 raw bytes."""
    pair = pair_of(key)
    return hashlib.sha256(public_raw(pair.ed25519) + pair.mldsa65.public_key().public_bytes_raw()).digest()


def pair_fingerprint(key: Pair | Signer = OPERATOR_PAIR) -> str:
    """The pair's fingerprint as the anchor pins it (anchor.fingerprint), made here with the library and not with the checker."""
    return "pair-sha256:" + binding(key).hex()


def document(kind: str, data: bytes, key: Pair | Signer = OPERATOR_PAIR) -> dict[str, Any]:
    """The pair's format 2 document of `kind` over `data`, as signer.sign makes it: both halves over the label, a zero
    byte, the binding and the data, and the label as the ML-DSA half's context."""
    pair = pair_of(key)
    label = f"knight/{kind}/2".encode()
    message = label + b"\x00" + binding(pair) + data
    return {"format": 2, "ed25519": base64.b64encode(pair.ed25519.sign(message)).decode(),
            "mldsa65": base64.b64encode(pair.mldsa65.sign(message, context=label)).decode()}


def pair_signer_of(signed: dict[str, Any]) -> dict[str, Any]:
    """The signer record passkey.check_document makes for a document the pair alone signed."""
    return {"kind": "pair", "signature_sha256": sha256(canonical({"pair": signed}).encode())}


def pair_step(kind: str, said: dict[str, Any], key: Pair | Signer = OPERATOR_PAIR, engagement: str = ENGAGEMENT, signer_kind: str | None = None,
              **more: Any) -> tuple[str, dict[str, Any]]:
    """One chain step signed by the pair, from the chain's signer_pair entry on: as `signed_step`, with the format 2
    document of the entry kind's signer kind (or `signer_kind`) where the hexadecimal was."""
    statement = json.dumps({"engagement": engagement, "operator": "operator-1", "time": "2026-11-29T10:00:30.000000Z", **said}, sort_keys=True)
    signed = document(signer_kind or SIGNER_KIND[kind], statement.encode(), key)
    return kind, {**more, "statement": statement, "signature": signed, "signer": pair_signer_of(signed)}


def digest(entry: dict[str, Any]) -> str:
    """An entry's hash as the audit chain defines it: SHA-256 over its sorted, compact JSON without `hash`."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())


# The signer_pair steps pair_marker made with no `follows` of their own, by the identity of their data, with what made
# them: `chain` signs each again for the entry it really follows, so a test may put steps before one. A step a test
# changed is a copy, which is not here, and is chained as the test made it.
_FOLLOWING: dict[int, tuple[Any, str, str | None, Any, dict[str, Any]]] = {}
# Each step signed again, by the step and the entry it follows: the ML-DSA-65 half signs at random, so a step signed
# again for each chain would give two builds of the same steps two chains.
_SIGNED_AGAIN: dict[tuple[int, int, str], dict[str, Any]] = {}


def chain(steps: list[tuple[str, dict[str, Any]]], engagement: str = ENGAGEMENT) -> list[dict[str, Any]]:
    """A hash-linked chain of (kind, data) steps, each entry with the keys audit.append writes. A signer_pair step
    pair_marker made unchanged names the entry just before it, as knight scope keygen --upgrade writes one."""
    entries: list[dict[str, Any]] = []
    prev = GENESIS
    for seq, (kind, data) in enumerate(steps):
        made = _FOLLOWING.get(id(data))
        follows = {"seq": seq - 1, "hash": prev}
        if made is not None and kind == "signer_pair" and json.loads(data["statement"])["follows"] != follows:
            again = (id(data), seq, prev)
            if again not in _SIGNED_AGAIN:
                _SIGNED_AGAIN[again] = pair_marker(*made[:3], history=made[3], follows=follows)[1]
            data = _SIGNED_AGAIN[again]
        entry = {"seq": seq, "time": f"2026-11-29T10:00:{seq:02d}.000000Z", "engagement": engagement, "kind": kind, "prev": prev,
                 "data": data, "sync": "full"}
        entry["hash"] = prev = digest(entry)
        entries.append(entry)
    return entries


def pair_marker(key: Pair | Signer = OPERATOR_PAIR, engagement: str = ENGAGEMENT, names: str | None = None, *, history: Any = True,
                follows: Any = None) -> tuple[str, dict[str, Any]]:
    """The chain's signer_pair entry as knight scope keygen --upgrade writes it (history true) or audit.pair_entry does
    (history false): a statement naming the pair's fingerprint (or `names`), the fingerprint its Ed25519 half had alone,
    whether what precedes it is history, and the entry it follows, signed by the pair as a signer_pair document. With no
    `follows` it names the last of HISTORY, where it stands at PLACE in STEPS, and `chain` signs it again for the entry
    it follows wherever a test puts it."""
    pair = pair_of(key)
    auto = follows is None
    if auto:
        last = chain(HISTORY, engagement)[-1]
        follows = {"seq": last["seq"], "hash": last["hash"]}
    statement = json.dumps({"engagement": engagement, "signer_pair": names or pair_fingerprint(pair), "before": fingerprint(pair.ed25519),
                            "operator": "operator-1", "history": history, "follows": follows, "time": "2026-11-29T10:00:29.000000Z"},
                           sort_keys=True)
    data = {"operator": "operator-1", "statement": statement, "signature": document("signer_pair", statement.encode(), pair), "pair": pair_fingerprint(pair)}
    if auto:
        # The data itself is kept too, so its identity is never another dict's.
        _FOLLOWING[id(data)] = (key, engagement, names, history, data)
    return "signer_pair", data


# A short chain with one of each thing the checker counts: two calls that ran, one the gate refused with two reasons, one
# submission refused before any call, a replay of each verdict, a halt and the signed resume that lifts it, a finding
# the tester of record rejected under a signature, and a refused OSINT query. The signer_pair entry stands at PLACE, as
# knight scope keygen --upgrade writes it into a chain that was open when the key file became a pair: it says history
# true, so what a test puts before it is history.
PLACE = 8
HISTORY: list[tuple[str, dict[str, Any]]] = [
    ("evidence_key", {"custody": "file"}),
    ("call_started", {"call_id": "c1", "tool": "nmap"}),
    ("call", {"call_id": "c1", "status": "done", "reasons": []}),
    ("call", {"call_id": "c2", "status": "refused", "reasons": ["target 192.0.2.9 is not in scope", "no approval"]}),
    ("sched", {"op": "refuse", "reason": "queue_full", "count": 3}),
    ("call", {"call_id": "c3", "status": "done", "reasons": []}),
    ("finding_replayed", {"finding": "F-1", "result": "reproduced"}),
    ("halt", {"reason": "operator"}),
]
STEPS: list[tuple[str, dict[str, Any]]] = [
    *HISTORY,
    pair_marker(),
    pair_step("resume", {"resume": True, "halt_entry": {"seq": 7}}, operator="operator-1"),
    pair_step("finding_rejected", {"reject": "finding", "finding": "F-2"}, finding="F-2", reason="a duplicate of F-1"),
    # Knight writes each replay verdict under a kind of its own (findings.VERDICTS): one that did not reproduce and one
    # that was inconclusive, beside the reproduced one above. And an OSINT query the gate refused, which is a call too.
    ("finding_dropped", {"finding": "F-3", "result": "not_reproduced"}),
    ("finding_replay_inconclusive", {"finding": "F-4", "result": "inconclusive"}),
    ("osint_query", {"source": "crtsh", "status": "refused", "reasons": ["source crtsh is not listed in the scope"]}),
]


def relink(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The same entries with every number, link and hash made again, as someone who rewrites a chain would leave it."""
    out: list[dict[str, Any]] = []
    prev = GENESIS
    for seq, old in enumerate(entries):
        entry = {**{k: v for k, v in old.items() if k != "hash"}, "seq": seq, "prev": prev}
        entry["hash"] = prev = digest(entry)
        out.append(entry)
    return out


def chain_bytes(entries: list[dict[str, Any]]) -> bytes:
    return "".join(json.dumps(e, sort_keys=True) + "\n" for e in entries).encode()


PUNCTUATION = re.compile(r"""[!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~]""")
DROP = object()  # in a `said` or `statement` change: leave this key out
TESTER = {"name": "Tester One", "organization": "Example Testing"}
NOTES = b"tester:\n  name: Tester One\n  organization: Example Testing\n"
# One entry after the report was signed, so the chain's head is not the report's own entry.
TAIL: list[tuple[str, dict[str, Any]]] = [("credential_issue", {"run_id": "r2", "token_id": "t2"})]


def md(text: str) -> str:
    """Knight's own fixed text as a rendered report holds it: a backslash before every punctuation character."""
    return PUNCTUATION.sub(lambda m: "\\" + m.group(0), text)


def scope_doc(engagement: str) -> dict[str, Any]:
    return {"engagement": engagement, "operator": "operator-1", "authorization": {"mode": "letter", "signed_by": "operator-1"},
            "targets": [{"host": "app.example.test", "address": "192.0.2.10"}], "notes": "café"}


def scope_bytes(doc: dict[str, Any]) -> bytes:
    """The bytes a scope's signature covers: sorted keys, no spaces, and text outside ASCII written as it is."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def report_text(engagement: str, seq: int, head_hash: str, when: str, notes: str, scope: str, rows: list[tuple[str, str, list[tuple[int, str]], list[str]]],
                tier: str = "full", renderer: str = "knight.report/5") -> bytes:
    """A small report in the form Knight renders: the header lines, one section with tester prose, and the evidence index."""
    out = [
        "# " + md("Findings report for engagement ") + f"`{engagement}`",
        "",
        md(f"Tier: {tier}. Renderer: ") + f"`{renderer}`" + md("."),
        "",
        md(f"As of audit chain entry {seq}, hash ") + f"`{head_hash}`" + md(". That entry was written ") + f"`{when}`" + md("."),
        "",
        md("The head has no outside anchor and this report is self attested: Knight built it from its own audit chain and "
           "records, and someone who can rewrite that chain on this machine can change what the report says."),
        "",
        md("Notes file SHA-256 ") + f"`{notes}`" + md(", scope SHA-256 ") + f"`{scope}`" + md("."),
        "",
        "## " + md("1. Summary"),
        "",
        "- " + md("One call ran.") + " <!--claim:c1-->",
        "",
        "```tester-prose",
        "## Evidence index",
        "| c9 | `call` | 99 | `" + "9" * 64 + "` | none |",
        "```",
        "",
        "## " + md("Evidence index"),
        "",
        md("Each claim, the audit chain entries it rests on with their hashes, and the record, evidence or scope SHA-256 it names."),
        "",
        "| " + " | ".join(md(h) for h in ("Claim", "Kind", "Chain entries", "Entry hashes", "SHA-256")) + " |",
        "|---|---|---|---|---|",
    ]
    for claim, kind, entries, shas in rows:
        seqs = md(", ".join(str(n) for n, _h in entries)) if entries else "none"
        hashes = md(", ").join(f"`{h}`" for _n, h in entries) if entries else "none"
        named = md(", ").join(f"`{h}`" for h in shas) if shas else "none"
        out.append(f"| {claim} | `{kind}` | {seqs} | {hashes} | {named} |")
    return ("\n".join(out) + "\n").encode("utf-8")


class Bundle:
    """One bundle folder: its files as bytes, its manifest as a dict, and `write` to put both on disk.

    `statement` holds changes to the manifest statement and `manifest_key` the key that signs it; both are applied each
    time the manifest is written, so a test can change a file, call `relist` and `write`, and get a manifest whose
    statement is signed over the new bytes, as someone who holds the operator's key would leave it.
    """

    def __init__(self, root: Path, engagement: str, entries: list[dict[str, Any]], files: dict[str, bytes], report: str,
                 operator: Pair = OPERATOR_PAIR, manifest_key: Pair | Signer | None = None,
                 statement: dict[str, Any] | None = None) -> None:
        self.root = root
        self.operator = operator
        self.manifest_key = manifest_key or operator
        self.statement = statement or {}
        self.engagement = engagement
        self.entries = entries
        self.files = files
        self.report = report
        self.manifest: dict[str, Any] = {}
        self.relist()

    @property
    def chain_path(self) -> str:
        return f"chain/{self.engagement}.jsonl"

    def relist(self) -> None:
        """Make the manifest again from the files and the chain held now."""
        self.manifest = {
            "schema": "knight.bundle/1",
            "engagement": self.engagement,
            "entries": len(self.entries),
            "head": {"seq": self.entries[-1]["seq"], "hash": self.entries[-1]["hash"]},
            "operator_key": pair_fingerprint(self.operator),
            "report": self.report,
            "files": {path: sha256(data) for path, data in sorted(self.files.items())},
        }

    def set_chain(self, entries: list[dict[str, Any]], relist: bool = True) -> None:
        self.entries = entries
        self.files[self.chain_path] = chain_bytes(entries)
        if relist:
            self.relist()

    def write(self) -> Path:
        """Write every file and the manifest, replacing what the folder held under those names."""
        for path, data in self.files.items():
            at = self.root / path
            at.parent.mkdir(parents=True, exist_ok=True)
            at.write_bytes(data)
        self.write_manifest()
        return self.root

    def manifest_bytes(self) -> bytes:
        return (json.dumps(self.manifest, indent=2, sort_keys=True) + "\n").encode()

    def manifest_statement(self) -> dict[str, Any]:
        """The statement the operator signs over the manifest (decision 0047, item 4), with this bundle's changes."""
        said = {"kind": "knight.bundle.v1", "engagement": self.manifest.get("engagement"), "head": self.manifest.get("head"),
                "manifest_sha256": sha256(self.manifest_bytes()), "operator": "operator-1", "time": "2026-11-29T11:00:00.000000Z"}
        said.update(self.statement)
        return {k: v for k, v in said.items() if v is not DROP}

    def write_manifest(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "manifest.json").write_bytes(self.manifest_bytes())
        (self.root / "manifest.sig.json").write_bytes(signed_file(canonical(self.manifest_statement()), self.manifest_key, kind="bundle"))


def signed_file(statement: str, key: Pair | Signer = OPERATOR_PAIR, kind: str = "report") -> bytes:
    """A signature file as Knight writes one beside a report or a manifest: the statement, the pair's document of
    `kind` over it and the signer's record."""
    signed = document(kind, statement.encode(), key)
    return (json.dumps({"statement": statement, "signature": signed, "signer": pair_signer_of(signed)}, indent=2, sort_keys=True) + "\n").encode()


def history_file(statement: str, key: Signer = OPERATOR) -> bytes:
    """A report's signature file as Knight wrote one before the pair: the Ed25519 signature in hexadecimal."""
    signature = sign(statement, key)
    return (json.dumps({"statement": statement, "signature": signature, "signer": signer_of(signature)}, indent=2, sort_keys=True) + "\n").encode()


def scope_signature(data: bytes, key: Pair | Signer = OPERATOR_PAIR) -> bytes:
    """A scope's .sig file as scope.sign writes it: the pair's scope document as one line of compact JSON."""
    return (canonical(document("scope", data, key)) + "\n").encode()


def extend(entries: list[dict[str, Any]], kind: str, data: dict[str, Any]) -> dict[str, Any]:
    """Chain one more entry onto `entries`, in place, and return it."""
    prev = entries[-1]
    entry = {"seq": prev["seq"] + 1, "time": f"2026-11-29T10:01:{prev['seq'] + 1:02d}.000000Z", "engagement": prev["engagement"], "kind": kind,
             "prev": prev["hash"], "data": data, "sync": "full"}
    entry["hash"] = digest(entry)
    entries.append(entry)
    return entry


def build(root: Path, steps: list[tuple[str, dict[str, Any]]] | None = None, engagement: str = ENGAGEMENT, *,
          manifest_key: Pair | Signer | None = None, scope_key: Pair | Signer | None = None, report_key: Pair | Signer | None = None,
          said: dict[str, Any] | None = None, header: dict[str, Any] | None = None, statement: dict[str, Any] | None = None,
          rows: list[tuple[str, str, list[tuple[int, str]], list[str]]] | None = None, scope: dict[str, Any] | None = None,
          report_raw: bytes | None = None, report_history: bool = False) -> Bundle:
    """A whole bundle under `root`, written to disk, that the checker passes, or one bent in exactly the way asked.

    Each bend is made before anything is signed over it, so everything else in the bundle still agrees: `manifest_key`,
    `scope_key` and `report_key` sign that one thing with another key than the operator's pair (an Ed25519 key alone is
    paired with the operator's ML-DSA half, so its binding is another pair's); `said` changes keys of the
    report's statement and `statement` keys of the manifest's (DROP leaves a key out); `header` changes what the
    report's header prints (`seq`, `hash`, `notes`, `scope`, `engagement`, `tier`, `renderer`); `rows` gives the
    evidence index other rows; `scope` is another scope document; `report_raw` is the report's bytes, whatever they are; `report_history` signs the report before the pair, by its Ed25519 half alone, with the history true signer_pair entry just after its report_signed entry (the chain `steps` holds none then).
    """
    header = header or {}
    entries = chain(STEPS if steps is None else steps, engagement)
    head = entries[-1]
    scope_raw = scope_bytes(scope_doc(engagement) if scope is None else scope)
    if rows is None:
        cited = [e for e in entries if e["kind"] == "call"] or entries[:1]
        rows = [("c1", "call", [(e["seq"], e["hash"]) for e in cited], []), ("c2", "scope", [], [sha256(scope_raw)])]
    renderer = header.get("renderer", "knight.report/5")
    report = report_text(header.get("engagement", engagement), header.get("seq", head["seq"]), header.get("hash", head["hash"]), head["time"],
                         header.get("notes", sha256(NOTES)), header.get("scope", sha256(scope_raw)), rows, header.get("tier", "full"), renderer)
    if report_raw is not None:
        report = report_raw
    name = f"report/at{head['seq']}-full-{sha256(report)[:12]}.md"
    at = {"seq": head["seq"], "hash": head["hash"]}
    tiers = {"full": sha256(report), "sanitized": sha256(b"the sanitized tier, which no bundle carries")}
    # The entry written at the render records what the header prints, bent or not: the two come from one model.
    extend(entries, "report_rendered", {"tier": "full", "at": {"seq": header.get("seq", head["seq"]), "hash": header.get("hash", head["hash"])},
                                        "sha256": tiers["full"], "renderer": renderer, "notes_sha256": header.get("notes", sha256(NOTES)),
                                        "scope_sha256": header.get("scope", sha256(scope_raw))})
    told = {"engagement": engagement, "at": at, "renderer": "knight.report/5", "tiers": tiers, "verified": [], "dropped": [], "candidates": [],
            "not_tested_sha256": sha256(b"not tested"), "notes_sha256": sha256(NOTES), "tester": TESTER, "operator": "operator-1",
            "time": "2026-11-29T10:30:00.000000Z"}
    told.update(said or {})
    report_statement = canonical({k: v for k, v in told.items() if v is not DROP})
    # Signed by the pair, as Knight signs every report since W2; with `report_history`, signed before the pair, by the
    # Ed25519 half alone in hexadecimal, with the history true signer_pair entry knight scope keygen --upgrade writes
    # just after its report_signed entry, so the report is history.
    signature: str | dict[str, Any]
    if not report_history:
        signature = document("report", report_statement.encode(), report_key or OPERATOR_PAIR)
        signer = pair_signer_of(signature)
    else:
        signature = sign(report_statement, pair_of(report_key or OPERATOR).ed25519)
        signer = signer_of(signature)
    extend(entries, "report_signed", {"at": at, "tiers": tiers, "statement": report_statement, "signature": signature, "signer": signer})
    if report_history:
        extend(entries, *pair_marker(engagement=engagement, follows={"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]}))
    for kind, data in TAIL:
        extend(entries, kind, data)
    files = {
        f"chain/{engagement}.jsonl": chain_bytes(entries),
        "scope/scope.yaml": f"scope:\n  engagement: {engagement}\n  operator: operator-1\n".encode(),
        "scope/scope.yaml.sig": scope_signature(scope_raw, scope_key or OPERATOR_PAIR),
        "scope/scope.canonical.json": scope_raw,
        name: report,
        name + ".sig.json": (json.dumps({"statement": report_statement, "signature": signature, "signer": signer}, indent=2, sort_keys=True)
                             + "\n").encode(),
        "notes.yaml": NOTES,
        "public/operator.pub.pem": pair_pem(OPERATOR_PAIR),
        "knight_check.py": CHECKER.read_bytes() if CHECKER.exists() else b"",
        "README.txt": b"Run: python3 knight_check.py .\n",
    }
    bundle = Bundle(root, engagement, entries, files, name, manifest_key=manifest_key, statement=statement)
    bundle.write()
    return bundle


# --- the client's witness, in OpenSSH's signature format -----------------------------------------------------------


def ssh_string(data: bytes) -> bytes:
    """A length, four bytes high end first, then the bytes: how OpenSSH writes every field."""
    return len(data).to_bytes(4, "big") + data


def ssh_key_blob(key: Signer) -> bytes:
    return ssh_string(b"ssh-ed25519") + ssh_string(public_raw(key))


def ssh_pub_line(key: Signer, comment: str = "client@example.test") -> bytes:
    """One public key line, as a .pub file holds it."""
    return b"ssh-ed25519 " + base64.b64encode(ssh_key_blob(key)) + (b" " + comment.encode() if comment else b"") + b"\n"


def ssh_fingerprint(blob: bytes) -> str:
    """A key's fingerprint as `ssh-keygen -l` prints it."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def armored(blob: bytes) -> bytes:
    body = base64.b64encode(blob).decode()
    rows = [body[i:i + 70] for i in range(0, len(body), 70)]
    return ("\n".join(["-----BEGIN SSH SIGNATURE-----", *rows, "-----END SSH SIGNATURE-----"]) + "\n").encode()


def sshsig(key: Signer, message: bytes, *, namespace: bytes = NAMESPACE, signed_namespace: bytes | None = None, hash_name: bytes = b"sha512",
           reserved: bytes = b"", version: int = 1, magic: bytes = b"SSHSIG", sig_type: bytes = b"ssh-ed25519", key_blob: bytes | None = None,
           trailing: bytes = b"") -> bytes:
    """A signature file as `ssh-keygen -Y sign` writes one, or one bent in the way asked. `signed_namespace` is the
    namespace the signature is really made over, when it is not the one the file names."""
    digest_of = hashlib.sha256 if hash_name == b"sha256" else hashlib.sha512
    covered = (b"SSHSIG" + ssh_string(namespace if signed_namespace is None else signed_namespace) + ssh_string(reserved) + ssh_string(hash_name)
               + ssh_string(digest_of(message).digest()))
    signature = ssh_string(sig_type) + ssh_string(key.sign(covered))
    blob = (magic + version.to_bytes(4, "big") + ssh_string(ssh_key_blob(key) if key_blob is None else key_blob) + ssh_string(namespace)
            + ssh_string(reserved) + ssh_string(hash_name) + ssh_string(signature) + trailing)
    return armored(blob)


def add_witness(bundle: Bundle, key: Signer = CLIENT, signature: bytes | None = None, public: bytes | None = None, **bend: Any) -> None:
    """Put a client's witness in a bundle on disk: the signature over the bytes of manifest.json as they are now, and
    the client's public key line. The manifest does not list either file."""
    folder = bundle.root / "witness"
    folder.mkdir(exist_ok=True)
    manifest = (bundle.root / "manifest.json").read_bytes()
    (folder / "manifest.json.sig").write_bytes(sshsig(key, manifest, **bend) if signature is None else signature)
    (folder / "client.pub").write_bytes(ssh_pub_line(key) if public is None else public)


def plain_python(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[bytes]:
    """A Python child with nothing but the standard library on its path: no environment, no user or site packages."""
    return subprocess.run([sys.executable, "-I", "-S", "-B", *argv], capture_output=True, timeout=120, check=False, cwd=cwd,
                          env={"PATH": os.defpath})


def bare_python(argv: list[str], cwd: Path, no_site: bool = False) -> subprocess.CompletedProcess[bytes]:
    """A Python child started with no option that guards its import path, as a client who was handed a bundle starts
    one: `python3 knight_check.py .`. With `no_site`, under -S alone, where Python has not even loaded `os` yet."""
    if no_site:
        return subprocess.run([sys.executable, "-S", "-B", *argv], capture_output=True, timeout=120, check=False, cwd=cwd, env={"PATH": os.defpath})
    return subprocess.run([sys.executable, "-B", *argv], capture_output=True, timeout=120, check=False, cwd=cwd, env={"PATH": os.defpath})


def run_checker(folder: Path, *flags: str, checker: Path = CHECKER) -> subprocess.CompletedProcess[bytes]:
    """The checker over `folder`, as its own process. Under -I its own folder is not on the path, so nothing beside it is importable."""
    return plain_python([str(checker), *flags, str(folder)], cwd=folder.parent)


# What opens every row after the first of one line the checker wrote: the checker cuts a long line into rows itself.
CONTINUED = "    "


def rows(proc: subprocess.CompletedProcess[bytes]) -> list[str]:
    """Every row the checker wrote, as a terminal wide enough shows them."""
    return proc.stdout.decode("ascii").split("\n")[:-1]


def joined(written: list[str]) -> list[str]:
    """The lines those rows stand for: a row that opens with CONTINUED is the rest of the line before it, put back
    without that opening. A row cut at a space keeps the space, so nothing else is added."""
    out: list[str] = []
    for row in written:
        if row.startswith(CONTINUED) and out:
            out[-1] += row[len(CONTINUED):]
        else:
            out.append(row)
    return out


def lines(proc: subprocess.CompletedProcess[bytes]) -> list[str]:
    """The lines the checker said, each put back together from its rows."""
    return joined(rows(proc))


def load_checker() -> ModuleType:
    """The checker as a module, for the tests that hold one of its functions to an oracle."""
    module = ModuleType("knight_check_under_test")
    module.__file__ = str(CHECKER)
    # Compiled here from the source, so no compiled copy is written into the checker's folder, which ships as it is.
    exec(compile(CHECKER.read_text(encoding="utf-8"), str(CHECKER), "exec"), module.__dict__)  # noqa: S102
    return module
