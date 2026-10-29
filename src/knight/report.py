"""The findings report: one model built from the audit chain at one head, rendered as Markdown.

`build` reads the engagement's chain once through records.py (`counted`), up
to the head the caller names or the current one, and every other reader it
uses (`findings.collect`, `findings.lifecycle`, `records.vouched_records`,
`records.vouched_osint`) stops at that same entry. A report is therefore
pinned at its head: later scans and verdicts change nothing in it, and the
same head, scope, notes and renderer give the same bytes. The report never
reads the clock; every time it shows is a chain entry's.

Every line that states a fact ends with a claim marker, `<!--claim:cN-->`,
and the evidence index at the end lists each claim: its kind, the chain
entries it rests on with their hashes, and the record, evidence or scope
SHA-256 it names. Claim ids run c1, c2, ... in the order the rendered tier
first cites them. A line that only states a count or a set rests on every
entry it counted, and a count of none rests on the head itself. The scope
claim names no entry, since signing a scope writes none (GA-281); it names
the SHA-256 of the signed fields, which `report_rendered` also records.

Section 4 lists only findings `findings.collect` gives as `verified` at the
head and no `finding_rejected` entry names; a candidate never reaches it. A
proof of ownership reads "verified by Knight" only when the proof held and
Knight checked it itself, by a DNS record or a served file; an attested proof
reads "attested by the operator" (GA-212).

Every line goes through knight.output: values a target or a record could
have written as code spans (`markdown_code`, `markdown_cell` in the index),
Knight's own fixed text through `markdown_text`. The tester's words from the
notes file render only inside fenced `tester-prose` blocks, after the escapes
`terminal` makes, so a reader and the linter can tell them from what Knight
states. Values keep their kind (host, address, path and so on) in the model,
so a sanitized tier can be rendered from the same model.

`write` keeps the rendered bytes owner-only under the engagement's reports
folder (records.write_report), copies them to an output folder when asked,
and then appends a `report_rendered` entry naming the tier, the head, the
file's SHA-256, the renderer, and the SHA-256 of the notes file and of the
scope. That entry changes no fact a plan rests on (decision.NO_FACT).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight import audit, decision, findings, paths, records, schema, tools
from knight.gate import repo_root
from knight.output import markdown_cell, markdown_code, markdown_text, terminal

RENDERER = "knight.report/1"
TIERS = ("full", "sanitized")
RENDERED = "report_rendered"
CLAIM_KINDS = ("call", "osint_facts", "finding", "authorization_check", "scope", "plan", "stop", "report_signed")
FINDING_ID = re.compile(r"F-[0-9a-f]{24}")
# The kinds a proof Knight checked itself carries (authorize.Prover.check): a DNS record or a file the host served.
CHECKED_METHODS = ("dns", "well_known")
REJECTED = "finding_rejected"
ADVISOR_CALL = "advisor_call"
PROOF = "authorization_check"


class ReportError(Exception):
    """A report that cannot be built, rendered or written as asked."""


@dataclass(frozen=True)
class Claim:
    """What one fact line rests on: the chain entries `(seq, hash)` and the record, evidence or scope SHA-256 it names."""

    kind: str
    entries: tuple[tuple[int, str], ...]
    sha256: tuple[str, ...]


@dataclass(frozen=True)
class Value:
    """A value a target, a record or the scope holds, with its kind (host, address, path, url, param, text, id, hash, name)."""

    text: str
    kind: str


Part = str | Value


@dataclass(frozen=True)
class Line:
    """One line of a section. `fact` lines end with their claim; `text` lines are Knight's fixed sentences;
    `heading` lines head a finding; `prose` lines are the tester's words, one fenced block each."""

    style: str
    parts: tuple[Part, ...]
    claim: Claim | None = None
    full_only: bool = False


@dataclass(frozen=True)
class Section:
    number: int
    title: str
    lines: tuple[Line, ...]
    full_only: bool = False


@dataclass(frozen=True)
class Notes:
    """The tester's notes file, validated, and the SHA-256 of its bytes."""

    data: dict[str, Any]
    sha256: str


@dataclass(frozen=True)
class Model:
    engagement: str
    head: dict[str, Any]
    head_time: str
    scope_sha256: str
    notes_sha256: str
    sections: tuple[Section, ...]


def notes_schema(root: Path | None = None) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(((root or repo_root()) / "schemas" / "report-notes.schema.json").read_text(encoding="utf-8"))
    return loaded


def load_notes(path: Path) -> Notes:
    """The tester's notes from a YAML file, checked against schemas/report-notes.schema.json."""
    try:
        raw = Path(path).read_bytes()
        data = yaml.safe_load(raw)
    except (OSError, yaml.YAMLError) as exc:
        raise ReportError(f"notes file {path} cannot be read: {exc}") from exc
    s = notes_schema()
    wrong: list[str] = []
    schema.validate(data, s, s, "notes", wrong)
    if not wrong:
        wrong = [f"notes.findings: {k!r} is not a finding id" for k in (data.get("findings") or {}) if not isinstance(k, str) or not FINDING_ID.fullmatch(k)]
    if wrong:
        raise ReportError(f"notes file {path} does not match the notes schema: {wrong[0]}")
    return Notes(data, hashlib.sha256(raw).hexdigest())


# --- building ---------------------------------------------------------------------


class _Chain:
    """The entries counted at the head, looked up by sequence number."""

    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self.entries = entries
        self.by_seq = {e["seq"]: e for e in entries}
        head = entries[-1]
        self.head = {"seq": head["seq"], "hash": head["hash"]}

    def claim(self, kind: str, seqs: Iterable[int], sha256: Iterable[str | None] = ()) -> Claim:
        """A claim on the entries `seqs`; with none, it rests on the head, the entry the count was made at."""
        wanted = sorted(set(seqs))
        if not wanted:
            wanted = [self.head["seq"]]
        for seq in wanted:
            if seq not in self.by_seq:
                raise ReportError(f"a claim names audit entry {seq}, which is not in the chain at entry {self.head['seq']}")
        hashes = tuple(dict.fromkeys(h for h in sha256 if isinstance(h, str) and records.SHA256.fullmatch(h)))
        return Claim(kind, tuple((s, str(self.by_seq[s]["hash"])) for s in wanted), hashes)


def _v(value: Any, kind: str) -> Value:
    return Value("" if value is None else str(value), kind)


def _fact(claim: Claim, *parts: Part, full_only: bool = False) -> Line:
    return Line("fact", tuple(parts), claim, full_only)


def _text(*parts: Part) -> Line:
    return Line("text", tuple(parts))


def _prose(text: str) -> Line:
    return Line("prose", (text,))


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def build(engagement: str, verified_scope: dict[str, Any], at: int | None, notes: Notes) -> Model:
    """The report model for `engagement` at chain entry `at` (the current head when None), from the chain and the records it vouches for."""
    if not isinstance(verified_scope, dict) or (verified_scope.get("authorization") or {}).get("signature_verified") is not True:
        raise ReportError("the scope's signature was not verified")
    if verified_scope.get("engagement") != engagement:
        raise ReportError(f"the scope is for engagement {verified_scope.get('engagement')!r}, not {engagement!r}")
    try:
        head, entries = records.counted(engagement, at)
        if head is None:
            raise ReportError(f"the audit chain for {engagement!r} holds no entry to report from")
        seq = head["seq"]
        found = findings.collect(engagement, seq)
        life = findings.lifecycle(engagement, seq)
        read_at, vouched = records.vouched_records(engagement, seq)
        calls = list(vouched)
        osint = records.vouched_osint(engagement, seq)
    except records.RecordError as exc:
        raise ReportError(str(exc)) from exc
    if read_at != head:
        raise ReportError(f"the audit chain for {engagement!r} changed under the report at entry {head['seq']}")
    chain = _Chain(entries)
    scope_sha = decision.scope_sha256(verified_scope)
    scope_claim = Claim("scope", (), (scope_sha,))
    verified = [f for f in found if f["status"] == "verified" and not _rejected(f["id"], entries)]
    candidates = [f for f in found if f["status"] == "candidate"]
    sections = (
        _summary(chain, calls, verified, candidates, osint, notes),
        _scope(chain, verified_scope, scope_sha, scope_claim),
        _methodology(chain, calls),
        _findings(chain, verified, life, notes),
        Section(5, "Detection results", (_text("Detection scoring comes in milestone M4; this report holds no detection results."),)),
        _cleanup(chain, calls),
        _machine_only(chain, calls, candidates, osint),
        _tester(notes),
    )
    return Model(engagement, dict(head), str(entries[-1].get("time", "")), scope_sha, notes.sha256, sections)


def _rejected(fid: str, entries: list[dict[str, Any]]) -> bool:
    return any(e.get("kind") == REJECTED and isinstance(e.get("data"), dict) and e["data"].get("finding") == fid for e in entries)


def _done(calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> list[int]:
    return [entry["seq"] for entry, _data, _body in calls]


def _call_hashes(calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> list[str | None]:
    return [data.get("record_sha256") for _entry, data, _body in calls]


def _summary(chain: _Chain, calls: list[Any], verified: list[dict[str, Any]], candidates: list[dict[str, Any]],
             osint: list[dict[str, Any]], notes: Notes) -> Section:
    proofs = [e["seq"] for e in chain.entries if e.get("kind") == PROOF]
    targets = sorted({str(data.get("target")) for _entry, data, _body in calls})
    lines = [
        _prose(str(notes.data["summary"])),
        _fact(chain.claim("call", _done(calls), _call_hashes(calls)), f"Finished calls: {len(calls)}, on {_plural(len(targets), 'target', 'targets')}."),
        _fact(chain.claim("finding", _finding_seqs(verified), _finding_hashes(verified)), f"Verified findings: {len(verified)}."),
        _fact(chain.claim("finding", _finding_seqs(candidates), _finding_hashes(candidates)), f"Candidate findings no second tool has reproduced: {len(candidates)}."),
        _fact(chain.claim("osint_facts", [r["seq"] for r in osint], [_osint_sha(chain, r) for r in osint]), f"OSINT facts records: {len(osint)}."),
        _fact(chain.claim(PROOF, proofs), f"Checks of the owner's proof: {len(proofs)}."),
    ]
    return Section(1, "Summary", tuple(lines))


def _finding_seqs(rows: list[dict[str, Any]]) -> list[int]:
    seqs = []
    for f in rows:
        seqs += [s["chain_seq"] for s in f["sources"]]
        if f.get("verification"):
            seqs += [f["reproduce"]["chain_seq"], f["verification"]["chain_seq"]]
    return seqs


def _finding_hashes(rows: list[dict[str, Any]]) -> list[str | None]:
    return [s.get("evidence_sha256") for f in rows for s in f["sources"]]


def _osint_sha(chain: _Chain, record: dict[str, Any]) -> str | None:
    data = chain.by_seq[record["seq"]].get("data") or {}
    sha = data.get("record_sha256")
    return sha if isinstance(sha, str) else None


def _scope(chain: _Chain, sc: dict[str, Any], scope_sha: str, claim: Claim) -> Section:
    auth = sc.get("authorization") or {}
    window = sc.get("window") or {}
    lines: list[Line] = [
        _fact(claim, "Scope SHA-256 ", _v(scope_sha, "hash"), ", its signature verified with the operator's public key; engagement ",
              _v(sc.get("engagement"), "id"), ", operator ", _v(sc.get("operator"), "name"), ".", ),
        _fact(claim, "Authorization mode: ", _v(auth.get("mode"), "name"), "."),
        _fact(claim, "Window: ", _v(window.get("start"), "time"), " to ", _v(window.get("end"), "time"), "."),
    ]
    for target in sc.get("targets") or []:
        lines.append(_fact(claim, "Target in scope: ", _v(target, "host"), "."))
    excluded = sc.get("excluded") or []
    if not excluded:
        lines.append(_fact(claim, "Excluded: none."))
    for item in excluded:
        lines.append(_fact(claim, "Excluded: ", _v(item, "host"), "."))
    for e in chain.entries:
        if e.get("kind") != PROOF or not isinstance(e.get("data"), dict):
            continue
        d = e["data"]
        held = d.get("verified") is True or d.get("attested") is True
        method = d.get("method")
        parts: list[Part] = ["Proof for ", _v(d.get("entry"), "host"), " by ", _v(method, "name")]
        if d.get("name"):
            parts += [" at ", _v(d.get("name"), "url")]
        if held and d.get("verified") is True and method in CHECKED_METHODS:
            parts.append(": verified by Knight")
        elif held:
            parts.append(": attested by the operator, which Knight did not check")
        else:
            parts += [": not proven, ", _v(d.get("reason"), "text")]
        if d.get("checked_at"):
            parts += [", checked at ", _v(d.get("checked_at"), "time")]
        parts.append(".")
        lines.append(_fact(chain.claim(PROOF, [e["seq"]]), *parts))
    return Section(2, "Scope and authorization", tuple(lines))


def _methodology(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> Section:
    lines: list[Line] = []
    groups: dict[tuple[str, str, str], list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        _entry, data, _body = c
        groups.setdefault((str(data.get("lane")), str(data.get("tool")), str(data.get("profile"))), []).append(c)
    if not calls:
        lines.append(_fact(chain.claim("call", []), "No call finished as of this head."))
    for (lane, tool, prof), group in sorted(groups.items()):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Lane ", _v(lane, "name"), ", tool ", _v(tool, "name"), ", profile ",
                           _v(prof, "name"), f": {_plural(len(group), 'finished call', 'finished calls')}."))
    images: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        image = c[2].get("image")
        if isinstance(image, str) and image:
            images.setdefault((str(c[1].get("tool")), image), []).append(c)
    for (tool, image), group in sorted(images.items()):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Tool ", _v(tool, "name"), " ran from image ", _v(image, "image"), "."))
    bases: dict[str, list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        bases.setdefault(str(c[1].get("approval_basis") or "none recorded"), []).append(c)
    for basis, group in sorted(bases.items()):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Approval basis ", _v(basis, "name"),
                           f": {_plural(len(group), 'call', 'calls')}."))
    advisor = [e for e in chain.entries if e.get("kind") == ADVISOR_CALL and isinstance(e.get("data"), dict)]
    if not advisor:
        lines.append(_fact(chain.claim("plan", []), "No advisor model was called."))
    for e in advisor:
        d = e["data"]
        lines.append(_fact(chain.claim("plan", [e["seq"]]), "Advisor call to provider ", _v(d.get("provider"), "name"), ", model ", _v(d.get("model"), "name"),
                           ", sent to ", _v(d.get("sent_to") or "this machine", "name"), "."))
    lines.append(_text("No knowledge base release (ATT&CK, ATLAS, CVE, KEV, EPSS) was pinned for this run; Knight does not pin one yet."))
    return Section(3, "Methodology", tuple(lines))


def _findings(chain: _Chain, verified: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], notes: Notes) -> Section:
    if not verified:
        return Section(4, "Findings", (_text(f"No finding was verified as of audit chain entry {chain.head['seq']}."),))
    lines: list[Line] = [_text("Only findings a second tool reproduced appear here.")]
    said = notes.data.get("findings") or {}
    for f in verified:
        loc, std, sev, by = f["location"], f["standards"], f["severity"], f["found_by"]
        rep, ver = f["reproduce"], f["verification"]
        sources = [s["chain_seq"] for s in f["sources"]]
        evidence = [s.get("evidence_sha256") for s in f["sources"]]
        seen = chain.claim("finding", sources, evidence)
        lines.append(Line("heading", ("Finding ", _v(f["id"], "id"), ": ", _v(f["title"], "text"))))
        where: list[Part] = ["Affected: ", _v(f["target"], "host"), ", ", _v(loc["method"], "name"), " ", _v(loc["url"], "url")]
        if loc.get("param"):
            where += [", parameter ", _v(loc["param"], "param")]
        lines.append(_fact(seen, *where, "."))
        lines.append(_fact(seen, "ZAP risk ", _v(sev["risk"], "name"), ", confidence ", _v(sev["confidence"], "name"), ", as ZAP reported them."))
        weak: list[Part] = [f"Weakness: CWE-{std['cwe']}" if std.get("cwe") is not None else "Weakness: no CWE given"]
        owasp = std.get("owasp_top10_2021") or []
        weak.append(f"; OWASP Top 10 2021: {', '.join(owasp)}." if owasp else "; no OWASP Top 10 2021 category lists it.")
        lines.append(_fact(seen, *weak))
        lines += _excerpt(seen, f)
        lines.append(_fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
                           ", profile ", _v(by.get("profile"), "name"), "."))
        for s in f["sources"]:
            lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                               "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
        req = rep["request"]
        replay = chain.claim("call", [rep["chain_seq"]], [_record_sha(chain, rep["chain_seq"]), rep.get("evidence_sha256")])
        lines.append(_fact(replay, "Reproduced by lane ", _v(rep["lane"], "name"), ", tool ", _v(rep["tool"], "name"), ", profile ", _v(rep["profile"], "name"),
                           ", run ", _v(rep["run_id"], "id"), ": ", _v(req["method"], "name"), " ", _v(req["url"], "url"), ", request SHA-256 ",
                           _v(req["request_sha256"], "hash"), ", evidence ", _v(rep.get("evidence_sha256"), "hash"), ".", full_only=True))
        lines.append(_fact(replay, "Criteria the replies were judged by: ", _v(json.dumps(rep.get("criteria"), sort_keys=True), "text"), ".", full_only=True))
        lines.append(_fact(chain.claim("finding", [ver["chain_seq"], rep["chain_seq"]], [ver.get("evidence_sha256")]),
                           "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                           _v(ver["time"], "time"), ", judged on replay entry ", f"{rep['chain_seq']}: ", _v(ver["reason"], "text"), "."))
        for e in life.get(f["id"], []):
            d = e.get("data") or {}
            if e.get("kind") != "finding_replayed" or e["seq"] == ver["chain_seq"]:
                continue
            lines.append(_fact(chain.claim("finding", [e["seq"], d.get("replay_entry", e["seq"])], [d.get("evidence_sha256")]),
                               f"Reproduced again: verdict at audit chain entry {e['seq']}, judged on replay entry {d.get('replay_entry')}, result ",
                               _v(d.get("result"), "name"), "."))
        mine = said.get(f["id"])
        if mine:
            text = f"Why it matters: {mine['why']}\nHow to fix it: {mine['fix']}"
            if mine.get("severity"):
                text += f"\nTester's severity: {mine['severity']['level']}\nReason: {mine['severity']['reason']}"
            lines.append(_prose(text))
        else:
            lines.append(_text("The tester's notes hold nothing for this finding."))
    return Section(4, "Findings", tuple(lines))


def _excerpt(claim: Claim, f: dict[str, Any]) -> list[Line]:
    """The scanner's evidence excerpt and attack for a finding, full tier only: the target wrote them."""
    out = []
    if f.get("evidence_excerpt"):
        out.append(_fact(claim, "Evidence excerpt the scanner kept: ", _v(f["evidence_excerpt"], "excerpt"), ".", full_only=True))
    if f.get("attack"):
        out.append(_fact(claim, "Attack the scanner sent: ", _v(f["attack"], "excerpt"), ".", full_only=True))
    return out


def _record_sha(chain: _Chain, seq: int) -> str | None:
    data = chain.by_seq.get(seq, {}).get("data") or {}
    sha = data.get("record_sha256")
    return sha if isinstance(sha, str) else None


def _risk_class(catalog: dict[str, Any], tool: str, prof: str) -> str:
    t = catalog.get(tool) or {}
    named = (t.get("profiles") or {}).get(prof) if isinstance(t.get("profiles"), dict) else None
    return str(named or t.get("class") or "not in the catalog")


def _cleanup(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> Section:
    catalog = tools.catalog()
    lines: list[Line] = []
    groups: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        groups.setdefault((str(c[1].get("tool")), str(c[1].get("profile"))), []).append(c)
    classes = sorted({_risk_class(catalog, tool, prof) for tool, prof in groups})
    if not calls:
        lines.append(_fact(chain.claim("call", []), "No profile ran, so nothing was left to clean up."))
    else:
        lines.append(_fact(chain.claim("call", _done(calls), _call_hashes(calls)), "Risk classes of the profiles run, from the tool catalog: ", ", ".join(classes), "."))
    for (tool, prof), group in sorted(groups.items()):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Tool ", _v(tool, "name"), ", profile ", _v(prof, "name"),
                           f": risk class {_risk_class(catalog, tool, prof)}, {_plural(len(group), 'run', 'runs')}."))
    for entry, data, _body in calls:
        if data.get("unstopped"):
            lines.append(_fact(chain.claim("call", [entry["seq"]], [data.get("record_sha256")]), f"The call at audit chain entry {entry['seq']} finished, and its daemon did not confirm its containers were removed: ",
                               _v(data.get("cleanup"), "text"), "."))
    return Section(9, "Cleanup", tuple(lines))


def _machine_only(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]], candidates: list[dict[str, Any]], osint: list[dict[str, Any]]) -> Section:
    lines: list[Line] = [_text("Results Knight produced that no person validated. These are not findings and carry no severity.")]
    for f in candidates:
        said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], "text"), " at ", _v(f["location"]["url"], "url"), ", ZAP risk ",
                            _v(f["severity"]["risk"], "name"), f", {_plural(len(f['sources']), 'source', 'sources')}"]
        if f.get("evidence_excerpt"):
            said += [", excerpt ", _v(f["evidence_excerpt"], "excerpt")]
        if f.get("attack"):
            said += [", attack ", _v(f["attack"], "excerpt")]
        lines.append(_fact(chain.claim("finding", _finding_seqs([f]), _finding_hashes([f])), *said, ".", full_only=True))
    for entry, data, body in calls:
        parts: list[Part] = ["Run ", _v(data.get("run_id"), "id"), ", record ", _v(data.get("record"), "name"), ": lane ", _v(data.get("lane"), "name"), ", tool ",
                             _v(data.get("tool"), "name"), ", profile ", _v(data.get("profile"), "name"), " on ", _v(data.get("target"), "host")]
        if data.get("resolved_address"):
            parts += [" at ", _v(data.get("resolved_address"), "address")]
        counts = []
        for field, one, many in (("alerts", "alert", "alerts"), ("assets", "port record", "port records"), ("pages", "page", "pages"), ("responses", "reply", "replies")):
            if isinstance(body.get(field), list):
                counts.append(_plural(len(body[field]), one, many))
        parts.append(": " + (", ".join(counts) if counts else "no parsed results"))
        open_ports = [a for a in body.get("assets") or [] if isinstance(a, dict) and a.get("state") == "open"]
        for i, a in enumerate(open_ports):
            parts += ["; open ports " if i == 0 else ", ", _v(f"{a.get('address')} {a.get('port')}/{a.get('protocol')} {a.get('service') or ''}".strip(), "address")]
        parts.append(".")
        lines.append(_fact(chain.claim("call", [entry["seq"]], [data.get("record_sha256"), data.get("evidence_sha256")]), *parts, full_only=True))
    for r in osint:
        facts: list[Any] = r["facts"] if isinstance(r.get("facts"), list) else []
        cands = [x for x in facts if isinstance(x, dict) and x.get("candidate")]
        lines.append(_fact(chain.claim("osint_facts", [r["seq"]], [_osint_sha(chain, r)]), "OSINT source ", _v(r.get("source"), "name"), " on ", _v(r.get("subject_kind"), "name"),
                           " ", _v(r.get("subject"), "host"), ", run ", _v(r.get("run_id"), "id"),
                           f": {_plural(len(facts), 'fact', 'facts')}, {_plural(len(cands), 'candidate', 'candidates')}.", full_only=True))
    return Section(10, "Appendix: machine-only results", tuple(lines), full_only=True)


def _tester(notes: Notes) -> Section:
    t = notes.data["tester"]
    lines = (
        _text("I reviewed every finding in section 4, and I am the tester of record for this report."),
        _prose(f"Name: {t['name']}\nOrganization: {t['organization']}\nQualifications: {t['qualifications']}\nIndependence: {t['independence']}"),
        _text("Signature: the ", _v("report_signed", "name"), " entry that names this file's SHA-256."),
    )
    return Section(11, "Tester of record", lines)


# --- rendering --------------------------------------------------------------------


def _inline(parts: Iterable[Part]) -> str:
    return "".join(markdown_code(p.text) if isinstance(p, Value) else markdown_text(p) for p in parts)


def _prose_block(text: str) -> list[str]:
    body = [terminal(line) for line in text.strip("\n").split("\n")]
    longest = max((len(m) for line in body for m in re.findall("`+", line)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}tester-prose", *body, fence]


def _index_cells(claim: Claim) -> list[str]:
    seqs = markdown_text(", ".join(str(s) for s, _h in claim.entries)) if claim.entries else markdown_text("none")
    hashes = markdown_text(", ").join(markdown_cell(h) for _s, h in claim.entries) if claim.entries else markdown_text("none")
    shas = markdown_text(", ").join(markdown_cell(h) for h in claim.sha256) if claim.sha256 else markdown_text("none")
    return [markdown_cell(claim.kind), seqs, hashes, shas]


def render(model: Model, tier: str) -> bytes:
    """The report as Markdown bytes. Only the full tier renders until the sanitized tier's handles are built."""
    if tier not in TIERS:
        raise ReportError(f"tier must be one of {list(TIERS)}")
    if tier != "full":
        raise ReportError("the sanitized tier is not built yet; render the full tier")
    ids: dict[Claim, str] = {}
    out = [
        "# " + markdown_text("Findings report for engagement ") + markdown_code(model.engagement),
        "",
        markdown_text(f"Tier: {tier}. Renderer: ") + markdown_code(RENDERER) + markdown_text("."),
        "",
        markdown_text(f"As of audit chain entry {model.head['seq']}, hash ") + markdown_code(model.head["hash"])
        + markdown_text(". That entry was written ") + markdown_code(model.head_time) + markdown_text("."),
        "",
        markdown_text("The head has no outside anchor and this report is self attested: Knight built it from its own audit chain and "
                      "records, and someone who can rewrite that chain on this machine can change what the report says."),
        "",
        markdown_text("Notes file SHA-256 ") + markdown_code(model.notes_sha256) + markdown_text(", scope SHA-256 ") + markdown_code(model.scope_sha256) + markdown_text("."),
    ]
    for sec in model.sections:
        if sec.full_only and tier != "full":
            continue
        out += ["", "## " + markdown_text(f"{sec.number}. {sec.title}")]
        prev = ""
        for line in sec.lines:
            if line.full_only and tier != "full":
                continue
            if line.style == "fact":
                if line.claim is None:
                    raise ReportError("a fact line has no claim")
                cid = ids.setdefault(line.claim, f"c{len(ids) + 1}")
                if prev != "fact":
                    out.append("")
                out.append("- " + _inline(line.parts) + f" <!--claim:{cid}-->")
            elif line.style == "prose":
                out += ["", *_prose_block(str(line.parts[0]))]
            elif line.style == "heading":
                out += ["", "### " + _inline(line.parts)]
            else:
                out += ["", _inline(line.parts)]
            prev = line.style
    out += ["", "## " + markdown_text("Evidence index"), "",
            markdown_text("Each claim, the audit chain entries it rests on with their hashes, and the record, evidence or scope SHA-256 it names."), "",
            "| " + " | ".join(markdown_text(h) for h in ("Claim", "Kind", "Chain entries", "Entry hashes", "SHA-256")) + " |",
            "|---|---|---|---|---|"]
    for claim, cid in ids.items():
        out.append("| " + " | ".join([cid, *_index_cells(claim)]) + " |")
    return ("\n".join(out) + "\n").encode("utf-8")


# --- writing ----------------------------------------------------------------------


def name_for(model: Model, tier: str, raw: bytes) -> str:
    return f"at{model.head['seq']}-{tier}-{hashlib.sha256(raw).hexdigest()[:12]}.md"


def write(model: Model, tier: str, raw: bytes, out: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Keep `raw` under the engagement's reports folder, copy it to `out` when given, then append `report_rendered`."""
    name = name_for(model, tier, raw)
    kept = records.write_report(model.engagement, name, raw)
    if out is not None:
        try:
            paths.private_dir(Path(out))
            paths.replace_private(Path(out) / name, raw)
        except OSError as exc:
            raise ReportError(f"cannot write the copy into {out}: {exc}") from exc
    entry = audit.append(model.engagement, RENDERED, {
        "tier": tier,
        "at": {"seq": model.head["seq"], "hash": model.head["hash"]},
        "sha256": hashlib.sha256(raw).hexdigest(),
        "renderer": RENDERER,
        "notes_sha256": model.notes_sha256,
        "scope_sha256": model.scope_sha256,
    })
    return kept, entry
