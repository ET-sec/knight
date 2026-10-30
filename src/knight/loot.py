"""Loot: a secret a tool's output carries moves to an owner-only store, and the record keeps a handle in its place (LOOT-01).

A Zed Attack Proxy (ZAP) alert repeats what the target sent: a `Set-Cookie`
line with a live session id, a URL with the id rewritten into its path, an
`Authorization` header. The crawler's page paths and titles can carry the
same, and so can a page's redirect target, its form actions and its script
URLs, which a Java application with URL rewriting encodes the id into. Left in the run record, a value reaches `knight findings`, the attack
graph and every reader of the record, and the finding id would change with
every new session.

`scrub` runs on the parsed records before they are written (run.execute) and
again when `findings.collect` reads a record written before this module
existed. It finds each secret with the detectors in DETECTORS, keeps the
value in one owner-only JSON file per handle under
`$KNIGHT_HOME/loot/<engagement>/` (records.loot_dir), and replaces every
occurrence in the records' text fields. A free text field (`evidence`,
`attack`, `title`) gets the full handle, `{loot:<kind>:<handle>}`; a field the
finding id hashes (`path`, `param`) gets `{loot:<kind>}` alone, so one weakness
keeps one id across scans that carry different session values (decision
0019, note of 2026-10-29). That kind is the one the detectors find in the
field's own text, or `secret` for a value only another field showed, so what
else the scan saw never changes it. Each link of a crawl page (`location`,
`forms[].action`, `scripts[]`) gets the kind alone too, since the graph reads
it as a URL on the origin. The handle is `L-` and 12 hexadecimal characters
of a hash-based message authentication code (HMAC) with SHA-256 over the kind
and the value, under a 32-byte key made once per engagement, so the same
secret maps to the same handle inside an engagement and to nothing outside it.

The raw tool output in the evidence store is never changed: the audit chain
hashes exactly what the tool printed. The store itself is plaintext,
owner-only files, like the evidence; LIMITATIONS.md says so, and slice 2.1
encrypts both. Nothing reads the store yet (LOOT-02 to LOOT-04 belong to a
later slice), and the surface is kept to `scrub`, `handle`, `detect` and the
field tables so that slice can replace the store.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from knight import parse, paths, records

KEY_FILE = "handle.key"
# The fields of each parser's records that repeat the target's text, in the order the finding reads them, each with the
# cap that parser puts on it: the ZAP parser keeps a path up to MAX_URL, the crawl parser caps every field at MAX_FIELD and
# graph._page refuses a page path over it, so a scrubbed field is cut back to its own parser's cap, never to another's.
FIELDS: dict[str, dict[str, int]] = {
    "zap_json_v1": {"evidence": parse.MAX_FIELD, "attack": parse.MAX_FIELD, "param": parse.MAX_FIELD, "path": parse.MAX_URL},
    # `name[]` is each string in the list `name`; `name[].key` is that key of each mapping in the list.
    "scrapling_crawl_v1": {"path": parse.MAX_FIELD, "title": parse.MAX_FIELD, "location": parse.MAX_FIELD, "forms[].action": parse.MAX_FIELD, "scripts[]": parse.MAX_FIELD},
}
# The fields that get the kind alone: the ones findings.finding_id hashes (path, param), so the id holds across session
# values, and a crawl page's links (its redirect target, form actions and script URLs), which the graph reads as URLs.
KIND_ONLY = frozenset({"path", "param", "location", "forms[].action", "scripts[]"})
# The kind a KIND_ONLY field names for a value no detector finds in that field's own text.
OTHER_KIND = "secret"
# What a KIND_ONLY field must still be once scrubbed, as its reader checks it: a path stays one absolute path (the finding
# schema and graph._page), a crawl page's link stays one on its origin (parse._local, graph._link).
VALID: dict[str, Callable[[str], bool]] = {
    "path": lambda text: parse.PATH.fullmatch(text) is not None,
    **{link: (lambda text: parse._local(text) == text) for link in ("location", "forms[].action", "scripts[]")},
}
# A value shorter than this is a flag, a count or a short id, not a secret worth a handle.
MIN_LENGTH = 8
# A handle or placeholder already in a record, or any piece of one a target could plant, is never read as a secret, so a
# scrub is idempotent and no value in the store is a fragment of the handle text.
HANDLE_TEXT = re.compile(r"loot:|L-[0-9a-f]{12}")
# The flag a parser sets on a row whose field it cut, set too when the scrub cuts that field: the ZAP parser's path. A
# crawl page has no such flag for its path (its `truncated` is about the body), and graph._page refuses one over the cap.
CUT_FLAG = {"path": "path_truncated"}
# A placeholder or a handle as scrub writes it.
WRITTEN = re.compile(r"\{loot:[a-z_]+(?::L-[0-9a-f]{12})?\}")

# A parameter or cookie name that says its value is a session, token, key, secret, password or credential.
SECRET_NAME = re.compile(r"(?i)(?:.*(?:sess|token|secret|passw|pwd|auth(?!or)|credential|bearer|api[-_]?key|access[-_]?key|private[-_]?key).*|(?:.*[-_.])?(?:sid|ssid|key|jwt|otp))")
# A header ends at its line, so the space around the colon is a space or a tab and never a line break.
COOKIE_LINE = re.compile(r"(?i)\b(set-cookie|cookie)[ \t]*:[ \t]*([^\r\n]*)")
# Neither a name nor a value runs into a quote or a bracket, so a URL quoted inside HTML evidence gives the bare value and
# the markup after it stays. A path parameter (after `;`) applies to its own segment, so its value ends at a slash too;
# a query value (after `?` or `&`) keeps a slash, which is part of it. HTML writes the `&` as `&amp;` or `&#38;`, whose
# `;` would otherwise read as a path parameter and cut the value at its first slash.
URL_VALUE = re.compile(r"""(?:(?:&amp;|&#38;|[?&])([^=;?&#\s/"'<>]+)=([^;?&#\s"'<>)]+)|;([^=;?&#\s/"'<>]+)=([^;?&#\s/"'<>)]+))""")
AUTHORIZATION = re.compile(r"(?i)\bauthorization[ \t]*:[ \t]*(?:[a-z][a-z0-9-]*[ \t]+)?([^\s,;]+)")
# The registered authentication schemes (RFC 9110 section 11, the HTTP Authentication Scheme Registry): a header that
# carries one of these and nothing after it, as a challenge flow or a proxy sends it, holds no credential.
AUTH_SCHEMES = frozenset({"basic", "bearer", "digest", "dpop", "gnap", "hoba", "mutual", "negotiate", "ntlm", "oauth", "privatetoken", "scram-sha-1", "scram-sha-256", "vapid"})
JWT = re.compile(r"\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
AWS_ACCESS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")
SLACK_TOKEN = re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}\b")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)")

Found = list[tuple[str, str]]


class LootError(Exception):
    """A secret the output carried could not be moved to the loot store."""


def _worth(value: str) -> bool:
    return len(value) >= MIN_LENGTH and not value.isspace() and not HANDLE_TEXT.search(value)


def _cookies(text: str) -> Found:
    """The value of each cookie in a `Set-Cookie:` or `Cookie:` line; a Set-Cookie line's attributes after the first pair are not cookies."""
    out: Found = []
    for line in COOKIE_LINE.finditer(text):
        pairs = [p.strip() for p in line.group(2).split(";")]
        if line.group(1).lower() == "set-cookie":
            pairs = pairs[:1]
        for pair in pairs:
            name, equals, value = pair.partition("=")
            value = value.strip().strip('"')
            if equals and name.strip() and " " not in value and _worth(value):
                out.append(("cookie", value))
    return out


def _url_values(text: str) -> Found:
    """A path parameter (`;name=value`) or query value whose name says it is a session, token, key, secret or password."""
    out: Found = []
    for m in URL_VALUE.finditer(text):
        name, value = (m.group(1), m.group(2)) if m.group(1) is not None else (m.group(3), m.group(4))
        if SECRET_NAME.fullmatch(name) and _worth(value):
            out.append(("url_secret", value))
    return out


def _authorization(text: str) -> Found:
    """The credential of an `Authorization:` header; a scheme name standing alone is the header's challenge form, not a secret."""
    return [("authorization", m.group(1)) for m in AUTHORIZATION.finditer(text) if m.group(1).lower() not in AUTH_SCHEMES and _worth(m.group(1))]


def _shape(kind: str, pattern: re.Pattern[str]) -> Callable[[str], Found]:
    return lambda text: [(kind, m.group(0)) for m in pattern.finditer(text) if _worth(m.group(0))]


# Shapes first, so a token that also sits in a query or a cookie keeps the name of what it is.
DETECTORS: tuple[Callable[[str], Found], ...] = (
    _shape("private_key", PRIVATE_KEY),
    _shape("jwt", JWT),
    _shape("aws_access_key_id", AWS_ACCESS_KEY_ID),
    _shape("github_token", GITHUB_TOKEN),
    _shape("slack_token", SLACK_TOKEN),
    _authorization,
    _cookies,
    _url_values,
)


def detect(text: str) -> Found:
    """Every (kind, value) the detectors find in `text`, each value once under the first kind that named it."""
    found: dict[str, str] = {}
    for detector in DETECTORS:
        for kind, value in detector(text):
            found.setdefault(value, kind)
    return [(kind, value) for value, kind in found.items()]


def _key(engagement: str) -> bytes:
    """The engagement's 32-byte handle key, made owner-only on first use, as osint._key makes the token key.

    Every failure is a LootError, the one error run.execute and findings.collect catch around scrub, so a store the file
    system refuses fails the call with a record instead of escaping after the tool ran.
    """
    try:
        folder = paths.private_dir(records.loot_dir(engagement))
    except records.RecordError as exc:
        raise LootError(str(exc)) from exc
    except OSError as exc:
        raise LootError(f"loot folder for {engagement} cannot be made: {exc}") from exc
    path = folder / KEY_FILE
    try:
        paths.write_private(path, secrets.token_bytes(32))
    except FileExistsError:
        pass
    except OSError as exc:
        raise LootError(f"loot key {path} cannot be written: {exc}") from exc
    try:
        key = path.read_bytes()
    except OSError as exc:
        raise LootError(f"loot key {path} cannot be read: {exc}") from exc
    if len(key) != 32:
        raise LootError(f"{path} does not hold a 32-byte key")
    return key


def _handle(key: bytes, kind: str, value: str, length: int = 12) -> str:
    return "L-" + hmac.new(key, kind.encode() + b"\x00" + value.encode(), hashlib.sha256).hexdigest()[:length]


def handle(engagement: str, kind: str, value: str, length: int = 12) -> str:
    """The handle `value` gets in this engagement: the same secret gives the same handle here and another one elsewhere.
    `length` hexadecimal characters of it; report.keyed_id takes 24, the length of a finding id."""
    return _handle(_key(engagement), kind, value, length)


def _keep(engagement: str, run_id: str, tool: str, key: bytes, kind: str, value: str) -> str:
    """Write the secret's file under its handle; one already kept stays, so `first_run` is the run that first saw it."""
    h = _handle(key, kind, value)
    body = {"handle": h, "kind": kind, "value": value, "first_run": run_id, "tool": tool}
    try:
        paths.write_private(records.loot_dir(engagement) / f"{h}.json", (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
    except FileExistsError:
        pass
    except (OSError, records.RecordError) as exc:
        raise LootError(f"loot {h} cannot be kept: {exc}") from exc
    return h


def _slots(node: Any, spec: list[str]) -> Iterator[tuple[Any, Any]]:
    """Each (container, key) a field spec names in `node`: `a` is node['a'], `a[]` each item of the list node['a'], `a[].b` key b of each mapping in it."""
    head, rest = spec[0], spec[1:]
    many = head.endswith("[]")
    name = head[:-2] if many else head
    if not isinstance(node, dict):
        return
    if not many:
        if rest:
            yield from _slots(node.get(name), rest)
        elif name in node:
            yield node, name
        return
    items = node.get(name)
    if not isinstance(items, list):
        return
    for i, item in enumerate(items):
        if rest:
            yield from _slots(item, rest)
        else:
            yield items, i


def _texts(row: dict[str, Any], field: str) -> Iterator[tuple[Any, Any, str]]:
    """Each (container, key, text) in `row` under the field spec `field` whose value is text."""
    for container, key in _slots(row, field.split(".")):
        value = container[key]
        if isinstance(value, str):
            yield container, key, value


def _cap(limit: int, text: str) -> str:
    if len(text) <= limit:
        return text
    # A placeholder cut anywhere, even after its first brace, would read as text; the cut moves back to its start.
    for m in WRITTEN.finditer(text):
        if m.start() < limit < m.end():
            return text[: m.start()]
    return text[:limit]


def scrub(engagement: str, run_id: str, tool: str, rows: list[dict[str, Any]], fields: Mapping[str, int]) -> tuple[list[dict[str, Any]], int]:
    """The parsed records with every secret in `fields` (field name to its parser's cap, as FIELDS lists them) moved to the loot store, and how many distinct secrets moved.

    Two passes: the detectors find the values in every record of the batch, then
    every occurrence of each value is replaced in every record's text fields, so
    an evidence field that holds a bare value found in a URL goes too. The input
    list is not changed. Nothing is written when nothing is found.
    """
    found: dict[str, str] = {}
    for row in rows:
        if isinstance(row, dict):
            for field in fields:
                for _, _, value in _texts(row, field):
                    for kind, secret in detect(value):
                        found.setdefault(secret, kind)
    if not found:
        return list(rows), 0
    key = _key(engagement)
    handles = {secret: (kind, _keep(engagement, run_id, tool, key, kind, secret)) for secret, kind in found.items()}
    # One pass over the text, longest value first, so a value that contains another is replaced whole and no replacement
    # is ever rescanned: a planted value equal to a piece of the handle text cannot rewrite a handle already written.
    secrets_found = re.compile("|".join(re.escape(s) for s in sorted(handles, key=len, reverse=True)))

    def full(m: re.Match[str]) -> str:
        kind, h = handles[m.group(0)]
        return f"{{loot:{kind}:{h}}}"

    def kind_only(field: str, text: str) -> str:
        # The kind comes from the detectors run on this field's own text, never from another field or row of the batch,
        # so the placeholder, and the finding id that hashes it, holds whatever else the scan saw. A value the field holds
        # only because another field showed it gets the fixed kind `secret`.
        own = {value: kind for kind, value in detect(text)}
        out = secrets_found.sub(lambda m: f"{{loot:{own.get(m.group(0), OTHER_KIND)}}}", text)
        valid = VALID.get(field)
        if valid is None or valid(out):
            return out
        # A value another field showed can be the target's choice, a cookie equal to a page path for one; replaced at the
        # start of this path it would break the path. The values the field's own detectors find sit after a `=` or a
        # `:`, so replacing those alone keeps it valid.
        if not own:
            return text
        mine = re.compile("|".join(re.escape(s) for s in sorted(own, key=len, reverse=True)))
        return mine.sub(lambda m: f"{{loot:{own[m.group(0)]}}}", text)

    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            out.append(row)
            continue
        new = copy.deepcopy(row)
        for field in fields:
            for container, key, text in _texts(new, field):
                grown = kind_only(field, text) if field in KIND_ONLY else secrets_found.sub(full, text)
                container[key] = _cap(fields[field], grown)
                if container[key] != grown and CUT_FLAG.get(field) in new:
                    new[CUT_FLAG[field]] = True
        out.append(new)
    return out, len(found)
