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
value as one owner-only object of kind `loot` per handle, sealed to the
engagement's public key under a keyed name in the engagement's `loot/`
folder (records.write_loot), and replaces every
occurrence in the records' text fields. A free text field (`evidence`,
`attack`, `title`) gets the full handle, `{loot:<kind>:<handle>}`; a field the
finding id hashes (`path`, `param`) gets `{loot:<kind>}` alone, so one weakness
keeps one id across scans that carry different session values (decision
0019, note of 2026-10-29). That kind is the one the detectors find in the
field's own text, or `secret` for a value only another field showed, so what
else the scan saw never changes it. Each link of a crawl page (`location`,
`forms[].action`, `scripts[]`) gets the kind alone too, since the graph reads
it as a URL on the origin. Each line of what an nmap script printed gets the
full handle. A sqlmap record's `url` and `payload` and an ffuf
record's `url` and `redirect_location` get the full handle as well; a sqlmap
payload is also read as the pairs of the place sqlmap sent it in
(ROW_DETECTORS), a value only another field showed is left bare in a URL only
where it begins in the host or port, to hold the origin (KEEPS), and a field the scrub cuts back to its cap
sets its row's `payload_truncated`, `url_truncated` or
`redirect_location_truncated` (CUT_FLAG). The handle is `L-` and 12 hexadecimal characters
of a hash-based message authentication code (HMAC) with SHA-256 over the kind
and the value, under the 32-byte handle key the engagement's writer card
holds (keystore.WriterCard.loot_key), so the same secret maps to the same
handle inside an engagement and to nothing outside it.

The raw tool output in the evidence store is never changed: the audit chain
hashes exactly what the tool printed. The store is written and never read
here: only the engagement's private key opens it. Nothing reads the store yet
(the steps that read it back belong to a later version), and the surface is kept to
`scrub`, `handle`, `detect` and the field tables so that version can replace
the store.
"""

from __future__ import annotations

import bisect
import contextlib
import copy
import hashlib
import hmac
import json
import re
import unicodedata
import urllib.parse
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from typing import Any

from knight import keystore, parse, records
# The fields of each parser's records that repeat the target's text, in the order the finding reads them, each with the
# cap that parser puts on it: the ZAP parser keeps a path up to MAX_URL, the crawl parser caps every field at MAX_FIELD and
# graph._page refuses a page path over it, so a scrubbed field is cut back to its own parser's cap, never to another's.
FIELDS: dict[str, dict[str, int]] = {
    # The lines one of nmap's scripts printed: a header, a cookie or a page a script read can carry a session value.
    "nmap_xml_v1": {"lines[]": parse.SCRIPT_LINE},
    "zap_json_v1": {"evidence": parse.MAX_FIELD, "attack": parse.MAX_FIELD, "param": parse.MAX_FIELD, "path": parse.MAX_URL},
    # `name[]` is each string in the list `name`; `name[].key` is that key of each mapping in the list.
    "scrapling_crawl_v1": {"path": parse.MAX_FIELD, "title": parse.MAX_FIELD, "location": parse.MAX_FIELD, "forms[].action": parse.MAX_FIELD, "scripts[]": parse.MAX_FIELD},
    # The URL sqlmap tested with the payload it sent, and the URL ffuf asked for with the redirect its reply named: each
    # can carry a session value the target handed out. Each gets the full handle, and the URLs keep the MAX_URL cap
    # parse._said_url reads them at.
    "sqlmap_json_v1": {"url": parse.MAX_URL, "payload": parse.MAX_FIELD},
    "ffuf_json_v1": {"url": parse.MAX_URL, "redirect_location": parse.MAX_URL},
    "ffuf_guess_v1": {"url": parse.MAX_URL, "redirect_location": parse.MAX_URL},
    # The static API mapper's candidates: the script's path, which a crawl took from a page's script tag and which can
    # carry a session value (`;jsessionid=`, `?token=`), and the endpoint's template, which a script can hard-code a
    # token in. Both get the kind alone, at the parser's cap. A
    # browser candidate's header names are a page's own text too, and a page can send a token as a name: each gets the
    # kind alone at its own cap.
    "api_map_v1": {"path_template": parse.MAX_FIELD, "source.path": parse.MAX_FIELD, "header_names[]": parse.MAX_HEADER_NAME},
    # The signed-in workflow browser's request templates: a path the signed-in app sent, which a value
    # api_folded's shapes cannot see (a word, a short identifier) can still carry, gets the kind alone at the parser's
    # cap, as the API mapper's template does.
    "workflow_v1": {"path_template": parse.MAX_FIELD},
    "workflow_variant_v1": {"path_template": parse.MAX_FIELD},
    # An import name of a Ghidra export is the binary's own text, and a binary can hold a key that fits the knowledge
    # base's name pattern. An import whose name the scrub changes is dropped and counted
    # (SCRUB_DROP), so the stored record still holds only names of the pattern.
    "ghidra_json_v1": {"functions[].imports[].name": 64},
}
# Two fields of a name are left out on purpose: the objects a kubescape result names and the host of a Caldera step. A key written there as a
# name stays in the sealed run record alone, since no finding, chain entry or report holds either.
# The fields that get the kind alone: the ones findings.finding_id hashes (path, param), so the id holds across session
# values, a crawl page's links (its redirect target, form actions and script URLs), which the graph reads as URLs, and
# the API mapper's script path and endpoint template, which name places on the origin, and a browser candidate's header
# names, which a reader compares as names.
KIND_ONLY = frozenset({"path", "param", "location", "forms[].action", "scripts[]", "path_template", "source.path", "header_names[]"})
# The kind a KIND_ONLY field names for a value no detector finds in that field's own text.
OTHER_KIND = "secret"


# The place each record of a parser stands for when its scrub is scoped (scrub's `scope`): a value found in a place's
# records is replaced in that place's records alone. The API map's place is the script a candidate came from, so a
# value one script shows is never replaced in another script's candidates, and one script cannot blank the candidates
# of every other. The count of distinct values against MAX_SECRETS
# stays the call's, so one script that shows more than that many still fails the whole map, as a refusal that keeps
# nothing parsed and counts as the target's. Every other parser's scrub is the whole batch.
def _script_of(row: Mapping[str, Any]) -> object:
    source = row.get("source")
    return source.get("path") if isinstance(source, dict) else None


SCOPES: dict[str, Callable[[Mapping[str, Any]], object]] = {"api_map_v1": _script_of}
# What a KIND_ONLY field must still be once scrubbed, as its reader checks it: a path stays one absolute path (the finding
# schema and graph._page), a crawl page's link stays one on its origin (parse._local, graph._link).
VALID: dict[str, Callable[[str], bool]] = {
    "path": lambda text: parse.PATH.fullmatch(text) is not None,
    **{link: (lambda text: parse._local(text) == text) for link in ("location", "forms[].action", "scripts[]")},
    # The API mapper's script path stays one absolute path, and its endpoint template stays a template of the origin
    # with each written placeholder standing where a variable segment `{}` may.
    "source.path": lambda text: parse.PATH.fullmatch(text) is not None,
    "path_template": lambda text: parse.API_TEMPLATE.fullmatch(WRITTEN.sub("{}", text)) is not None,
    # A browser candidate's header name stays a token once each placeholder stands as one.
    "header_names[]": lambda text: parse.HEADER_TOKEN.fullmatch(WRITTEN.sub("x", text)) is not None,
}


def _same_authority(before: str, after: str) -> bool:
    """Whether a URL keeps its scheme, host and port once scrubbed: the run loop and every reader take the URL's origin
    from those, so a scrubbed URL that would name another one is not kept. The host and port alone, not the whole
    netloc: a URL's authority can hold userinfo (`user:password@host`), and a password another field showed sitting
    there must be redacted, so it is not part of the kept place. `.port` raises on a bad port, caught here as not kept."""
    try:
        was, now = urllib.parse.urlsplit(before), urllib.parse.urlsplit(after)
        return (was.scheme, was.hostname, was.port) == (now.scheme, now.hostname, now.port)
    except ValueError:
        return False


# Whether a field that gets the full handle still reads once every found value is replaced in it, given its text before
# and after: the gate on whether the plain redaction is kept. A URL a tool asked for must keep its host and port, which a
# value another field showed (a redirect's session value equal to the host and port, say) would otherwise rewrite. Only
# the host and port are kept bare against a foreign value: the scheme, the userinfo and the path are not, so a foreign
# value that begins in any of them is redacted, even where it runs on into the host, which then reads as a handle.
KEEPS: dict[str, Callable[[str, str], bool]] = {"url": _same_authority}


def _authority_span(text: str) -> tuple[int, int]:
    """The half-open span of a URL's host and port: the place kept against a value another field showed when the plain
    redaction broke the URL. Located by hand from an anchored scheme match, with urlsplit used only to validate, so an
    odd scheme cannot reopen the hole. The scheme must sit at the start (the anchored match), so a `://` later in the
    path or query is never read as the authority; the authority then runs to the first `/`, `?` or `#`. Three cases give
    (0, 0), the whole field redactable (fail closed) so nothing another field showed is kept bare outside a real host and
    port: no scheme at the start (no origin to keep); an authority `urlsplit` cannot parse (a port that is not a valid
    port number, numeric and in range, or a bad bracketed host), the whole authority `text[start:end]` validated, not
    only the host and port after the `@`, so this span and the gate `_same_authority` agree on a `[` in the userinfo too;
    and a backslash before the first `/`, `?` or `#`, since a browser reads a backslash as a path separator
    but `urlsplit` reads it as part of the host, so what is userinfo and what is host is ambiguous and the whole thing is
    refused (a value before the backslash must not be kept bare as a host urlsplit reads as userinfo)."""
    m = re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", text)
    if m is None:
        return (0, 0)
    start = m.end()
    end = len(text)
    for i in range(start, len(text)):
        if text[i] == "\\":
            return (0, 0)
        if text[i] in "/?#":
            end = i
            break
    at = text.rfind("@", start, end)
    lo = at + 1 if at != -1 else start
    try:
        _ = urllib.parse.urlsplit("//" + text[start:end]).port
    except ValueError:
        return (0, 0)
    return (lo, end)


# A value shorter than this is a flag, a count or a short id, not a secret worth a handle.
MIN_LENGTH = 8
# A handle or placeholder already in a record, or any piece of one a target could plant, is never read as a secret, so a
# scrub is idempotent and no value in the store is a fragment of the handle text.
HANDLE_TEXT = re.compile(r"loot:|L-[0-9a-f]{12}")
# The flag a parser sets on a row whose field it cut, set too when the scrub cuts that field: the ZAP parser's path,
# sqlmap's payload, and the URLs of sqlmap and ffuf, which their parsers refuse past MAX_URL and so give as False, but
# which a handle longer than the value it stands for can push past the cap, and the static API mapper's template,
# which its parser never cuts and gives as False. A crawl page has no such flag for its path
# (its `truncated` is about the body), and graph._page refuses one over the cap.
CUT_FLAG = {
    "path": "path_truncated",
    "payload": "payload_truncated",
    "url": "url_truncated",
    "redirect_location": "redirect_location_truncated",
    "path_template": "template_truncated",
}
# A list whose items are names a reader compares, each once and sorted: an item the scrub must cut at its cap is no
# longer the name it was, so it is dropped and counted under the second key, and the list is sorted with each item once
# again, since two names can scrub to one placeholder.
CUT_DROP = {"header_names[]": ("header_names", "header_names_dropped")}
# A field whose text the scrub changes is no longer a value its parser keeps: the Ghidra export's import name must
# fullmatch the knowledge base's name pattern, which a handle never does. So the item holding a changed name is dropped
# from the named list of the mapping that holds that item, the rest kept in order, and counted under the second key,
# which saturates at the third, the parser's range.
SCRUB_DROP = {"functions[].imports[].name": ("imports", "imports_dropped", 2**32 - 1)}
# A placeholder or a handle as scrub writes it.
WRITTEN = re.compile(r"\{loot:[a-z_]+(?::L-[0-9a-f]{12})?\}")

# A parameter or cookie name that says its value is a session, token, key, secret, password or credential. A dot takes a line
# break too: a name in a call's own input may hold one, and the search then began again at each word before the break.
SECRET_NAME = re.compile(r"(?is)(?:.*(?:sess|token|secret|passw|pwd|auth(?!or)|credential|bearer|api[-_]?key|access[-_]?key|private[-_]?key).*|(?:.*[-_.])?(?:sid|ssid|key|jwt|otp))")
# A header ends at its line, so the space around the colon is a space or a tab and never a line break.
COOKIE_LINE = re.compile(r"(?i)\b(set-cookie|cookie)[ \t]*:[ \t]*([^\r\n]*)")
# Neither a name nor a value runs into a quote or a bracket, so a URL quoted inside HTML evidence gives the bare value and
# the markup after it stays. A path parameter (after `;`) applies to its own segment, so its value ends at a slash too;
# a query value (after `?` or `&`) keeps a slash, which is part of it, and so does the first pair of a fragment (after
# `#`), where a sign-in answer carries its token. HTML writes the `&` as `&amp;`, `&#38;` or `&#x26;`, zeros in front
# and either case allowed, whose `;` would otherwise read as a path parameter and cut the value at its first slash.
URL_VALUE = re.compile(r"""(?:(?:&(?:[aA][mM][pP]|#0*38|#[xX]0*26);|[?&#])([^=;?&#\s/"'<>]+)=([^;?&#\s"'<>)]+)|;([^=;?&#\s/"'<>]+)=([^;?&#\s/"'<>)]+))""")
AUTHORIZATION = re.compile(r"(?i)\bauthorization[ \t]*:[ \t]*(?:[a-z][a-z0-9-]*[ \t]+)?([^\s,;]+)")
# The registered authentication schemes (RFC 9110 section 11, the HTTP Authentication Scheme Registry): a header that
# carries one of these and nothing after it, as a challenge flow or a proxy sends it, holds no credential.
AUTH_SCHEMES = frozenset({"basic", "bearer", "digest", "dpop", "gnap", "hoba", "mutual", "negotiate", "ntlm", "oauth", "privatetoken", "scram-sha-1", "scram-sha-256", "vapid"})

Found = list[tuple[str, str]]


# A re-identify record keeps each section's name as the hex of its bytes, which no detector reads, and a name can be a key.
# So scrub_names reads each name decoded, and these words, as hex, stand in the record in place of one that held a key. They
# fit the parser's 64 bytes, and a binary that gives a section this very name says nothing but that.
HEX_NAMES = frozenset({"re_identify_v1"})
KEY_NAME_HEX = b"(a key, removed by Knight)".hex()


class LootError(Exception):
    """A secret the output carried could not be moved to the loot store."""


class ScrubFault(LootError):
    """The scrub's own detector met input it cannot handle, a fault in Knight's code rather than the store failing: the
    same output faults the same way every time, so a later try cannot mend it. Run files it apart from a store failure
    (infra_fatal, not the store's infra_transient a retry might mend), so its record names Knight's own fault and
    invites no retry; findings fails the read closed on it as on a store failure, and never lists it not judged as it
    does the cap (TooManySecrets)."""


class TooManySecrets(LootError):
    """The output carried more distinct secrets than the scrub's cap: the target flooded a field, so the call fails as
    the target's doing rather than build an N-way replacement and write one store object per secret in the Knight parent."""


# The most distinct secrets one scrub moves. The detector pass is bounded by the parser's own input and record caps, but
# the replacement alternation and the one store object written per secret both grow with the distinct count, in the
# Knight parent outside the parse sandbox, so a target that answers every guess with a fresh session value is refused
# past this cap (as parse's MAX_PATHS and MAX_INJECTIONS refuse their counts), well above any real scan's few session values.
MAX_SECRETS = 1000
# The scrub re-detects on its own output to catch a value a replacement exposed at a word boundary. A target can chain
# this (each exposed value exposes the next), so the fixed point is bounded two ways: a handle the scrub wrote is masked
# before each re-detection (so `{loot:cookie:...}` is never read as a `Cookie:` header), and the rounds are capped. A
# real scan settles in one or two rounds; past the cap the whole call is refused as a flood.
SCRUB_ROUND_CAP = 8
# The byte a handle's span is masked to for re-detection: NUL, which no parsed tool output carries. It is not a word
# character, so a `\b` a shape needs still forms beside it, and a header regex whose value class excludes whitespace
# (`Authorization:` reads `[^\s,;]+`) reads it as the credential rather than skipping a space run to re-read the word
# before it as a bare credential. `_worth` rejects any value that holds it, so a masked run is never itself
# detected, counted or sealed, and a value spanning a masked span (a private-key block with a handle inside)
# is dropped rather than kept as a phantom with no occurrence in the real text.
_MASK = "\x00"
# Every handle boundary in a captured value: a mask byte (a placeholder the scrub masked before re-detection), a whole
# `{loot:...}` literal, or a fragment of handle text (`HANDLE_TEXT`, a bare `loot:` or `L-<hex>` a target planted). A
# detector splits its capture here so a real secret beside handle text, masked or planted and whole or partial, is
# isolated on either side rather than read through into one capture that `_worth` then rejects whole.
# A value with no handle text is itself, so an ordinary secret is read exactly as before.
_BOUNDARY = re.compile(WRITTEN.pattern + "|" + HANDLE_TEXT.pattern + "|" + re.escape(_MASK))


def _pieces(value: str) -> list[str]:
    """`value` split at every handle boundary (`_BOUNDARY`), so a secret beside a masked or planted handle is isolated."""
    return _BOUNDARY.split(value)


def _worth(value: str) -> bool:
    return len(value) >= MIN_LENGTH and not value.isspace() and _MASK not in value and not HANDLE_TEXT.search(value)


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
            if equals and name.strip():
                for piece in _pieces(value):
                    if " " not in piece and _worth(piece):
                        out.append(("cookie", piece))
    return out


def _url_values(text: str) -> Found:
    """A path parameter (`;name=value`) or query value whose name says it is a session, token, key, secret or password."""
    out: Found = []
    for m in URL_VALUE.finditer(text):
        name, value = (m.group(1), m.group(2)) if m.group(1) is not None else (m.group(3), m.group(4))
        if SECRET_NAME.fullmatch(name):
            for piece in _pieces(value):
                if _worth(piece):
                    out.append(("url_secret", piece))
    return out


def _authorization(text: str) -> Found:
    """The credential of an `Authorization:` header; a scheme name standing alone is the header's challenge form, not a secret."""
    out: Found = []
    for m in AUTHORIZATION.finditer(text):
        for piece in _pieces(m.group(1)):
            if piece.lower() not in AUTH_SCHEMES and _worth(piece):
                out.append(("authorization", piece))
    return out


# The shapes the scrub learned after records had been written without them, and the ones this thread's search leaves out (as_before).
LEARNED_LATER = frozenset({"github_app_token"})
_NOT_ASKED: ContextVar[frozenset[str]] = ContextVar("loot_shapes_not_asked", default=frozenset())


@contextlib.contextmanager
def as_before() -> Iterator[None]:
    """The search for secrets as it stood before the shapes of LEARNED_LATER and the wider edges of parse.SCRUBBED: by parse.SHAPES
    less those shapes, for a reader that holds an older record to what Knight wrote of it then. What is written is never
    searched so."""
    before = _NOT_ASKED.set(LEARNED_LATER)
    try:
        yield
    finally:
        _NOT_ASKED.reset(before)


def _finds(pattern: re.Pattern[str], starts: re.Pattern[str] | None, text: str) -> Iterator[re.Match[str]]:
    """What `pattern.finditer(text)` finds, in time that grows with the length of `text` alone, parse.shape_search's way: a run
    of the shape's own characters is tried at its first beginning only (`starts`), and the search goes on behind
    each find. A call's own text has no cap on its length, and the jwt shape began again at every `ey` of `ey-` repeated."""
    if starts is None:
        yield from pattern.finditer(text)
        return
    start = starts.search(text)
    while start is not None:
        found = pattern.match(text, start.start())
        if found is not None:
            yield found
        start = starts.search(text, (found or start).end())


def _shape(kind: str) -> Callable[[str], Found]:
    # A shape whose character class can run into handle text (a JWT or Slack token swallows a trailing `L-<hex>`) is split
    # at the boundary so the real token before it is isolated and redacted, not rejected whole as handle-bearing. A
    # leading fragment whose last character is a letter or a digit (an `L-<hex>`) is not split out: the shape's left edge
    # fails against it, so the shape does not match and the token stays bare, exactly as
    # a plain prefix of letters would leave it. A leading `loot:` or `{loot:...}` fragment ends in neither,
    # so the edge does form and the token is detected and redacted (a property of the
    # shapes' edges, not a handle-text weakness; see known-gaps.md). A private key is not
    # split either: a planted `{loot:...}` inside a key breaks the block, and splitting would redact the block's framing.
    if kind == "private_key":
        return lambda text: [(kind, m.group(0)) for m in parse.SCRUBBED[kind].finditer(text) if _worth(m.group(0))]

    def found(text: str) -> Found:
        left_out = _NOT_ASKED.get()
        if kind in left_out:
            return []
        shapes, starts = (parse.SHAPES, parse.SHAPE_STARTS) if left_out else (parse.SCRUBBED, parse.SCRUBBED_STARTS)
        return [(kind, piece) for m in _finds(shapes[kind], starts.get(kind), text) for piece in _pieces(m.group(0)) if _worth(piece)]

    return found


# Shapes first, so a token that also sits in a query or a cookie keeps the name of what it is. The six shapes are
# parse.SCRUBBED, in its order.
DETECTORS: tuple[Callable[[str], Found], ...] = (
    *(_shape(kind) for kind in parse.SCRUBBED),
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


# What a refusal says in place of a typed value that holds a secret. The chain is never purged, so the
# value must not reach it: the words name no kind and no handle, and nothing is kept in the loot store, since the call's
# sealed run record holds the call as it was typed.
TYPED = records.TYPED_SECRET
# What it says in place of every text a call typed when that search raised, but a field's name (FIELD_NAME).
UNSEARCHED = records.UNSEARCHED
# A mapping's key that reads as a field's name, such as `target` or `max_depth`: no detector finds a secret in such a text.
FIELD_NAME = re.compile(r"[a-z][a-z_]{0,31}")


def _strings(doc: Any, names: bool = True) -> list[str]:
    """Every string key and string value of `doc`, at any depth; without `names`, no key that reads as a field's name."""
    if isinstance(doc, dict):
        return [s for k, v in doc.items() for s in (*([k] if isinstance(k, str) and (names or not FIELD_NAME.fullmatch(k)) else []), *_strings(v, names))]
    if isinstance(doc, (list, tuple)):
        return [s for v in doc for s in _strings(v, names)]
    return [doc] if isinstance(doc, str) else []


def _typed(call: Mapping[str, Any]) -> list[str]:
    """Every text of a call, each once; its approval is a signature and no part of what was asked."""
    return list(dict.fromkeys(_strings({k: v for k, v in call.items() if k != "approval"})))


# One character that Python, JSON, Go and the gate's json.marshal all write as it is, and a run of them long enough to say something.
_PLAIN = r"[A-Za-z0-9._~+/=:@%?#!*,;$()\[\]{}|^-]"
PLAIN_RUN = re.compile(_PLAIN + "{8,}")
PLAIN_TEXT = re.compile(_PLAIN + "*")
# A sentence read piece by piece, a text in it quoted once or twice (a backslash of the first quoting doubled): an escape, a
# plain character (group 1), or any other. Each piece is read one way, so a long run of escapes costs one pass and no search.
_READ = tuple(re.compile(slash + r"(?:u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2}|.)|(" + _PLAIN + ")|.", re.DOTALL) for slash in (r"\\", r"\\{1,2}"))
# The password in a URL's user part, up to its last at sign. A port with a query behind it is none.
_USER_WORD = re.compile(r"//[^/\s@:]*:(?![0-9]{1,5}[?#])([^/\s]{6,})@")


def _spellings(text: str) -> list[str]:
    """`text` as a refusal may write it, the quotes left off: bare, as Python quotes it (profile.Profile.values), and as
    the gate and JSON do."""
    return list(dict.fromkeys((text, repr(text)[1:-1], json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1])))


def spelled_in(text: str, sentence: str) -> list[str]:
    """The pieces of `sentence` that spell `text` whole, each as it stands there, whatever quoted it. Go writes a bell as `\\a`,
    json.marshal an ampersand as `\\u0026` and Python a no-break space as `\\xa0`, so the two are compared by their plain
    characters in order, and the escapes at the text's own ends go with it. One with fewer than eight plain characters
    counts only between two quotes, or it would be found inside common words."""
    marks = [PLAIN_TEXT.fullmatch(c) is not None for c in text]
    if True not in marks:
        return []
    plain, before, after = "".join(re.findall(_PLAIN, text)), marks.index(True), marks[::-1].index(True)
    out: list[str] = []
    for read in _READ:
        pieces = [(m.start(), m.end(), m.group(1) or "") for m in read.finditer(sentence)]
        kept = [i for i, piece in enumerate(pieces) if piece[2]]
        flat = "".join(pieces[i][2] for i in kept)
        at = flat.find(plain)
        while at != -1:
            first, last = kept[at], kept[at + len(plain) - 1]
            low, high = first, last
            while low > max(0, first - before) and not pieces[low - 1][2]:
                low -= 1
            while high < min(len(pieces) - 1, last + after) and not pieces[high + 1][2]:
                high += 1
            start, end = pieces[low][0], pieces[high][1]
            if len(plain) >= 8 or (sentence[start - 1:start] in ("'", '"') and sentence[end:end + 4].lstrip("\\")[:1] in ("'", '"')):
                out.append(sentence[start:end])
            at = flat.find(plain, at + len(plain))
    return list(dict.fromkeys(out))


def _pasted(text: str) -> list[str]:
    """`text`, and what else a paste may stand for: without the characters nobody sees, percent decoded up to twice, and a
    URL's fragment read as its query. A typed text alone is read so; a tool's output is not, and its scrub stays as it is."""
    def seen(held: str) -> str:
        return "".join(c for c in held if c in "\t\r\n" or unicodedata.category(c) not in ("Cc", "Cf"))

    bare = seen(text)
    once = seen(urllib.parse.unquote(bare))
    return list(dict.fromkeys((text, *(form.replace("#", "?") for form in (bare, once, seen(urllib.parse.unquote(once)))))))


def _secrets_in(text: str) -> set[str]:
    """The secrets of a typed text: what `detect` finds in any form of it (_pasted), and a URL's password."""
    return {value for form in _pasted(text) for value in (*(value for _kind, value in detect(form)), *_USER_WORD.findall(form))}


def _holds(text: str, values: set[str]) -> bool:
    return any(value in form for form in _pasted(text) for value in values)


def _named(doc: Any, name: str | None = None) -> set[str]:
    """The secrets a mapping inside an input holds under a name that says so, such as `password` or an `Authorization`
    header: the name and the value are two texts there, so no detector sees them side by side."""
    if isinstance(doc, dict):
        return {value for k, v in doc.items() for value in _named(v, k if isinstance(k, str) else None)}
    if isinstance(doc, (list, tuple)):
        return {value for v in doc for value in _named(v, name)}
    if not isinstance(doc, str) or name is None:
        return set()
    return {value for _kind, value in detect(f"{name}: {doc}")} | ({doc} if SECRET_NAME.fullmatch(name) and _worth(doc) else set())


def _call_secrets(call: Mapping[str, Any]) -> set[str]:
    """The secrets a call holds: what any text of it holds (_secrets_in), and what a mapping names as one, inside an input or typed
    as the target or the profile."""
    inputs = call.get("inputs")
    held = {value for v in (*(inputs.values() if isinstance(inputs, dict) else ()), call.get("target"), call.get("profile")) for value in _named(v)}
    return held | {value for text in _typed(call) for value in _secrets_in(text)}


def typed_secrets(call: Mapping[str, Any]) -> list[str]:
    """The texts of a call that hold a secret (_call_secrets), each whole."""
    values = _call_secrets(call)
    return [text for text in _typed(call) if _holds(text, values)] if values else []


def entry_text(call: Mapping[str, Any], field: str) -> Any:
    """A call's own `field` as the chain entry of a call that never started holds it: TYPED when its text holds a secret, or any
    text inside it when it is a list or a mapping, for the whole of it, and UNSEARCHED when the search for one raised, whatever it
    raised, so the entry is written all the same. A value that holds no text stands as it was asked."""
    value = call.get(field)
    texts = _strings(value)
    if not texts:
        return value
    try:
        return TYPED if not set(texts).isdisjoint(typed_secrets(call)) else value
    except Exception:  # noqa: BLE001 - withholding never costs the entry
        return UNSEARCHED


def _withheld(reasons: list[Any], call: Mapping[str, Any]) -> list[Any]:
    """`reasons` with TYPED in place of each text of the call that holds a secret, and of the secret wherever else it stands;
    `reasons` itself when there is nothing to hide.

    The whole text goes and not the secret alone. The sanitized tier hides a refused input by finding it whole in the
    reason (report._refused_inputs), so a reason left with the host beside a cut token would print that host. A secret the
    detectors find only in the sentence counts when one of the call's inputs holds it: Knight's own sentences can read as a
    header, `authorization: <target>` say, and a target or a tool is no secret for that."""
    typed = _typed(call)
    values = _call_secrets(call)
    said = {value for reason in reasons if isinstance(reason, str) for _kind, value in detect(reason)} - values
    if said:
        inputs = [s for text in _strings(call.get("inputs")) for s in _spellings(text)]
        values |= {value for value in said if any(value in s for s in inputs)}
    if not values:
        return reasons
    forms = {text: _spellings(text) for text in typed}
    holding = [text for text in typed if _holds(text, values) or any(value in s for value in values for s in forms[text])]
    hidden = {s for text in holding for s in forms[text]} | {s for value in values for s in _spellings(value)}

    def said_without(reason: str) -> str:
        spelled = {text: [s for s in (*forms[text], *spelled_in(text, reason)) if s in reason] for text in holding}
        # Where a text stands in no spelling known here, each run of it that every quoting leaves alone goes instead.
        runs = {run for text in holding if not spelled[text] for run in PLAIN_RUN.findall(text)}
        runs |= {run for value in values if not any(s in reason for s in _spellings(value)) for run in PLAIN_RUN.findall(value)}
        # The longest first at each point, so a text that holds the secret goes whole.
        gone = sorted(hidden | runs | {s for found in spelled.values() for s in found}, key=len, reverse=True)
        return re.compile("|".join(map(re.escape, gone))).sub(TYPED, reason)

    return [said_without(reason) if isinstance(reason, str) else reason for reason in reasons]


# The openings of Knight's own sentences that Knight reads back from a `call` entry, each held to its reader by a test:
# run.NET_ROWS_FAILED, which marks a daemon spent, joust's WRAPPER_REFUSED, SECCOMP_NO_COPY and LOOT_REFUSED, and the three
# that hold a time or a number (joust.WINDOW_BEFORE_TOOL, report.TIMEOUT_REASON, report.CONFIRM_EXIT_2_REASON). They quote
# nothing a call typed, so they stand even when nothing could be searched.
READ_BACK = (
    "knight-net's confinement rows failed inside this call, so no call runs on it (decision 0020, as amended)",
    "the in-image wrapper refused an input member before the tool started",
    "a profile named a seccomp profile and the backend passed no checked copy of it, so the container never started",
    "the loot store refused a secret the output carried: ",
)
_OPENING = re.compile("|".join((*map(re.escape, READ_BACK), r"the engagement window ended at [0-9TtZz:.+ -]+ before the tool started",
                                r"tool did not finish in [0-9]+(?:\.[0-9]+)? seconds and ", r"tool exited with -?[0-9]+")))
# A word of a sentence: what stands between two spaces or quotes.
_WORD = re.compile(r"""[^\s"']+""")
# The characters in a row a word shares with a typed text when it is read as a piece of it.
_SHARED = 6


def _opening(reason: Any) -> str:
    """The opening of a reason that Knight reads back (_OPENING), or no text."""
    found = _OPENING.match(reason) if isinstance(reason, str) else None
    return found.group() if found else ""


def _unsearched(reason: str, typed: list[str]) -> str:
    """`reason` with UNSEARCHED in place of all that `typed`, the texts of a call, may have put into it, asking no detector:
    each text whole, however it is quoted (spelled_in), where it stands apart from other words, then each word left that shares _SHARED characters in a row with
    one, or holds a backslash, which only quoted text does. It takes more than it must."""
    spelled = sorted({s for text in typed for s in (*_spellings(text), *spelled_in(text, reason)) if s.strip()}, key=len, reverse=True)
    cased = [s.lower() for s in spelled]

    def word_said(found: re.Match[str]) -> str:
        word = found.group().lower()
        shared = any(word[i:i + _SHARED] in text for i in range(len(word) - _SHARED + 1) for text in cased)
        return UNSEARCHED if shared or "\\" in word else found.group()

    opening = _opening(reason)
    whole = re.compile("|".join(rf"(?<!\w){re.escape(s)}(?!\w)" for s in spelled) or "(?!)")
    return opening + UNSEARCHED.join(_WORD.sub(word_said, piece) for piece in whole.split(reason[len(opening):]))


def withhold(reasons: list[Any], call: Mapping[str, Any], faults: list[str] | None = None) -> list[Any]:
    """A call's reasons as its record and the audit chain hold them (_withheld): the one place for a call, a lookup, a lane stop
    and a pause. It never raises, since withholding never costs the entry. Whatever the search raises, the
    reasons hold UNSEARCHED in place of all the call typed (_unsearched), and when that raises too, in place of every
    reason, all but an opening Knight reads back (_opening). `faults`, when given, takes the name of the type the search
    raised, which a call's sealed record keeps (run.write_record); no entry holds it."""
    try:
        return _withheld(reasons, call)
    except Exception as exc:  # noqa: BLE001 - the words below say that the search failed
        fault = exc
    try:
        if faults is not None:
            faults.append(type(fault).__name__)
        typed = list(dict.fromkeys(_strings({k: v for k, v in call.items() if k != "approval"}, names=False)))
        return [_unsearched(reason, typed) if isinstance(reason, str) else reason for reason in reasons]
    except Exception:  # noqa: BLE001 - nothing typed can be told from Knight's own words
        # A reason that is an opening and no more stands as it is, since its reader compares it whole.
        return [reason if reason and _opening(reason) == reason else _opening(reason) + UNSEARCHED for reason in reasons]


# Where a pair's value ends in a payload: at a space, a quote, a bracket or a separator, so the injected text after a
# value (`' AND 1=1-- -`) is never part of it.
PAIR_VALUE = re.compile(r"""[^\s"'`()<>;&,\\]+""")
# A Cookie-place value ends at a space, a quote, a backtick, the `;` the place splits on, a `)`, or a `,(` (a comma
# opening a subquery), so a quoted or comma-holding session value is read whole while injection text appended after it is
# left out, giving one session the same handle whatever payload carried it (a bare comma inside a value is kept). It does
# not end at `&`: cookies are joined with `;`, never `&`, so an `&` is part of one cookie's value (`a=b&c=d`), and cutting
# there left the tail bare where the base read the whole value.
COOKIE_PAIR_VALUE = re.compile(r"""(?:[^\s"'`;),]|,(?!\())+""")


def _payload_pairs(text: str, row: Mapping[str, Any]) -> Found:
    """The session values of a sqlmap payload, read as the pairs of the place sqlmap sent it in.

    sqlmap's payload is the whole query, body or cookie string it sent with the test in it, so a session value can be
    the first pair, with no `?` or `&` before it, or a cookie after a `; `, which the URL and cookie line detectors never
    read. The payload is split on `&` and `;`, each piece stripped of spaces, and each value read up to its first space,
    quote, bracket or separator. In the Cookie place every named pair is a cookie, as the cookie line detector reads one;
    in any other place only a pair whose name says session, token, key, secret or password is kept. The URI place's
    payload is a URL, which the URL detector reads already.
    """
    place = row.get("place")
    if not isinstance(place, str) or place == "URI":
        return []
    cookie = place == "Cookie"
    out: Found = []
    # In the Cookie place the payload is split on `;` and a value, a leading quote stripped, ends at a space, a quote or
    # the next `;`, so a quoted, bracketed or comma-holding session value is read whole (COOKIE_PAIR_VALUE) while an
    # injection appended after it is left out; in any other place the payload is split on `&` and `;` and a value ends at
    # the first space, quote, bracket or separator, so injected text after it (`' AND 1=1`) is never part of it.
    for piece in re.split(r";" if cookie else r"[&;]", text):
        name, equals, value = piece.strip().partition("=")
        name = name.strip()
        if not equals or not name:
            continue
        if cookie:
            v = value.strip()
            # Strip a matching quote/apostrophe/backtick wrapper, and a lone leading one too: sqlmap appends its injection
            # after the value (`sid="VALUE" AND 1=1`), so the closing quote is not at the end and the pair is unbalanced;
            # the base stripped a leading `"` here, and not stripping it left COOKIE_PAIR_VALUE unable to match at the
            # quote and the session value bare.
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'`":
                v = v[1:-1]
            elif v and v[0] in "\"'`":
                v = v[1:]
            token = COOKIE_PAIR_VALUE.match(v)
            if token is not None:
                for part in _pieces(token.group(0)):
                    if _worth(part):
                        out.append(("cookie", part))
        else:
            token = PAIR_VALUE.match(value.strip())
            if token is not None and SECRET_NAME.fullmatch(name):
                for part in _pieces(token.group(0)):
                    if _worth(part):
                        out.append(("url_secret", part))
    return out


# The access key and token shapes of parse.SCRUBBED with no edge around them: an import
# name is a C identifier, so a key inside one (`xAKIA...`) can stand right behind a letter, where the
# shapes' edge never forms and DETECTORS leave it bare.
IDENTIFIER_SHAPES: Mapping[str, re.Pattern[str]] = {
    "aws_access_key_id": re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255}"),
}


def _identifier_keys(text: str, row: Mapping[str, Any]) -> Found:
    """Each access key or token shape inside an identifier, as IDENTIFIER_SHAPES finds it; the row is not read."""
    return [(kind, m.group(0)) for kind, pattern in IDENTIFIER_SHAPES.items() for m in pattern.finditer(text)
            if _worth(m.group(0))]


# The detectors a field gets on top of DETECTORS, each reading the field's text with the rest of its row.
ROW_DETECTORS: dict[str, Callable[[str, Mapping[str, Any]], Found]] = {
    "payload": _payload_pairs,
    "functions[].imports[].name": _identifier_keys,
}


def _detect_in(field: str, text: str, row: Mapping[str, Any]) -> Found:
    """detect(text), then the field's own row detector, each value once under the first kind that named it, so a shape
    found in a pair keeps the name of what it is."""
    found = {value: kind for kind, value in detect(text)}
    extra = ROW_DETECTORS.get(field)
    if extra is not None:
        for kind, value in extra(text, row):
            found.setdefault(value, kind)
    return [(kind, value) for value, kind in found.items()]


def _key(engagement: str) -> bytes:
    """The engagement's 32-byte handle key, from its writer card (keystore.ensured).

    Every failure is a LootError, the one error run.execute and findings.collect catch around scrub, so an engagement
    with no key, or a store the file system refuses, fails the call with a record instead of escaping after the tool ran.
    """
    try:
        return keystore.ensured(engagement).loot_key
    except (keystore.KeystoreError, records.RecordError, OSError) as exc:
        raise LootError(f"loot for {engagement} cannot be sealed: {exc}") from exc


def _handle(key: bytes, kind: str, value: str, length: int = 12) -> str:
    return "L-" + hmac.new(key, kind.encode() + b"\x00" + value.encode(), hashlib.sha256).hexdigest()[:length]


def handle(engagement: str, kind: str, value: str, length: int = 12) -> str:
    """The handle `value` gets in this engagement: the same secret gives the same handle here and another one elsewhere.
    `length` hexadecimal characters of it; report.keyed_id takes 24, the length of a finding id."""
    return _handle(_key(engagement), kind, value, length)


def _keep(engagement: str, run_id: str, tool: str, key: bytes, kind: str, value: str) -> str:
    """Seal the secret under its handle; one already kept stays, so `first_run` is the run that first saw it."""
    h = _handle(key, kind, value)
    body = {"handle": h, "kind": kind, "value": value, "first_run": run_id, "tool": tool}
    try:
        records.write_loot(engagement, h, (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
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
    """`text` cut to `limit` characters, never inside a written placeholder, a variable pair `{}` or a percent escape.

    The cut is shared by every scrubbed field, so a field that is not a template (a ZAP path, a parameter, a link) cut at
    its cap can be up to two characters shorter than a plain cut would leave it: a `{` or a `%` in its last two
    characters is cut too. So a record scrubbed again at each read (one stored before the scrub existed)
    whose text is that long with one of them exactly at the cut can give another finding id than an older Knight gave."""
    if len(text) <= limit:
        return text
    # A placeholder cut anywhere, even after its first brace, would read as text; the cut moves back to its start.
    cut = limit
    for m in WRITTEN.finditer(text):
        if m.start() < limit < m.end():
            cut = m.start()
            break
    head = text[:cut]
    # A variable pair `{}` or a percent escape the cut splits leaves a template no reader takes (graph.py holds one to
    # VALID and refuses the whole chain for it), so the cut moves back over the split pair or escape too.
    if head.endswith("{"):
        return head[:-1]
    sign = head.find("%", len(head) - 2)
    return head if sign < 0 else head[:sign]


SCAN_STEPS = 0
"""How many automaton transitions the scans so far have taken; a test reads the delta to pin that the replacement is
one pass over the text whatever the secret count, so a target cannot drive the parent's cost up by planting more."""


class _Scanner:
    """An Aho-Corasick automaton over the reversed secret strings.

    `scan` makes one right to left pass over the text. Because the automaton holds the reversed secrets, a reversed
    secret ending at a scanned position is a secret starting at that position, so `out[state]` gives the longest secret
    that begins there. `replace` then walks those starts left to right (`_emit_union`): where occurrences do not overlap
    it takes the longest secret at each start, which is exactly what the old longest-first regex alternation `.sub` did;
    where they overlap it redacts the union of their spans, so a shorter secret that shares a longer one's end, or a
    repeated or self-overlapping one, is covered rather than left bare (the old regex and a forward automaton left such a
    tail in the clear). A seeded differential test checks the non-overlapping case against the old regex.
    Each character is scanned a bounded number of times however many secrets there are, so the superlinear cost of a
    regex alternation over shared prefix values (which a target can plant below the count cap) is gone. That bound is on
    the scan only: `_emit_union` re-slices and re-hashes every absorbed occurrence, so a self-overlapping value (the same
    run starting at nearly every index) costs about n times the longest detected value, not a linear pass. It stays
    bounded by the field caps (n is at most the field's cap), so it is a cost ceiling, not an unbounded blow-up.
    """

    __slots__ = ("_fail", "_goto", "_out")

    def __init__(self, words: Iterable[str]) -> None:
        goto: list[dict[str, int]] = [{}]
        length: list[int] = [0]
        for word in words:
            # No scanned value holds a whole `{loot:...}`: `_worth` rejects any value matching `HANDLE_TEXT` and a
            # detector splits its capture at `_BOUNDARY`. `_emit_union`'s clamp relies on this (a value that spanned a
            # whole placeholder could leave secret bytes past it bare), so it is refused here where the words are read.
            # A `ScrubFault` (a `LootError` subclass) fails the scrub cleanly through its own handlers; an `assert` would
            # escape as an uncaught non-`LootError` after the tool ran, and vanish under `python -O`. Its own class lets
            # run file this deterministic detector fault apart from a store failure (infra_fatal, not infra_transient);
            # findings fails the read closed on either.
            if WRITTEN.search(word):
                raise ScrubFault("a scanned value holds a whole placeholder")
            state = 0
            for ch in reversed(word):
                nxt = goto[state].get(ch)
                if nxt is None:
                    nxt = len(goto)
                    goto.append({})
                    length.append(0)
                    goto[state][ch] = nxt
                state = nxt
            if state:
                length[state] = len(word)
        fail = [0] * len(goto)
        out = [0] * len(goto)
        queue = list(goto[0].values())
        head = 0
        while head < len(queue):
            state = queue[head]
            head += 1
            out[state] = length[state] if length[state] else out[fail[state]]
            for ch, nxt in goto[state].items():
                queue.append(nxt)
                f = fail[state]
                while f and ch not in goto[f]:
                    f = fail[f]
                fail[nxt] = goto[f].get(ch, 0)
        self._goto = goto
        self._fail = fail
        self._out = out

    def scan(self, text: str) -> dict[int, int]:
        """`{start: length}` for the longest secret starting at each position (a right-to-left pass over the reversed
        automaton: out[state] at position i is the longest secret starting at i, so each position is written once)."""
        global SCAN_STEPS
        goto, fail, out = self._goto, self._fail, self._out
        best: dict[int, int] = {}
        state = 0
        steps = 0
        for i in range(len(text) - 1, -1, -1):
            ch = text[i]
            while state and ch not in goto[state]:
                state = fail[state]
                steps += 1
            state = goto[state].get(ch, 0)
            steps += 1
            length = out[state]
            if length:
                best[i] = length
        SCAN_STEPS += steps
        return best

    def replace(self, text: str, repl: Callable[[str], str]) -> str:
        """`text` with every secret replaced by `repl(secret)`, in one right-to-left pass. Where detected values overlap,
        the union of their spans is replaced so no character of any survives; non-overlapping values give the old
        longest-first result, one handle per value."""
        return _emit_union(text, self.scan(text), repl)


def _emit_union(text: str, best: Mapping[int, int], repl: Callable[[str], str], keep: frozenset[int] = frozenset()) -> str:
    """`text` with each occurrence in `best` (start -> length of the longest secret starting there) replaced by `repl`.
    Overlapping occurrences are redacted as a union: the walk takes the secret at each start, then absorbs every secret
    that begins inside the span so far and reaches past its end, so no character of any occurrence survives; one that
    ends within the span is covered by the enclosing handle and not emitted again. Non-overlapping occurrences give one
    handle each, the old longest-first regex result. An index in `keep` whose occurrence is taken has its first character
    emitted literally before the handle (the handle still stands for the whole value): the caller uses it to hold a url
    separator a value another field showed would otherwise take with it."""
    if not best:
        return text
    # From round two on, `text` already holds `{loot:...}` placeholders. A handle whose value happens to equal a kind
    # name (`url_secret`) would otherwise match the kind inside a placeholder and nest it (`{loot:{loot:...}}`), so an
    # occurrence wholly inside a written span is dropped (its real value was replaced in an earlier round). One that
    # begins inside a span but runs past it (a target chose a value whose head matches a placeholder tail) is not dropped:
    # it is moved past the span, keeping the placeholder and redacting the exposed tail, keyed on the full value so `repl`
    # still names the secret.
    spans = [(w.start(), w.end()) for w in WRITTEN.finditer(text)]
    override: dict[int, str] = {}
    if spans:
        # A move past a placeholder must clear the whole run of back-to-back placeholders it lands in, or it would write
        # into one of them. The spans are sorted and disjoint (one finditer pass), so `chain_end[i]`, the end
        # of the maximal run of adjacent placeholders beginning at span i, is precomputed once and a bisect finds the span
        # a position is in; the resolution stays linear in the number of placeholders a target can plant.
        span_starts = [a for a, _ in spans]
        chain_end = [b for _, b in spans]
        for i in range(len(spans) - 2, -1, -1):
            if spans[i][1] == spans[i + 1][0]:
                chain_end[i] = chain_end[i + 1]

        def span_of(pos: int) -> int | None:
            i = bisect.bisect_right(span_starts, pos) - 1
            return i if i >= 0 and pos < spans[i][1] else None

        chosen: dict[int, tuple[int, str | None]] = {}

        def consider(pos: int, length: int, value: str | None) -> None:
            if length > 0 and length > chosen.get(pos, (0, None))[0]:
                chosen[pos] = (length, value)

        # The clamp below moves an occurrence that runs into a later placeholder to that placeholder's start, never into
        # it, and so never redacts the placeholder's own text. It is leak-free only because no detected occurrence can
        # contain a whole `{loot:...}`: `_worth` rejects any value matching `HANDLE_TEXT` (every placeholder holds
        # `loot:`), and a detector splits its capture at `_BOUNDARY`, so an occurrence reaches a later placeholder by at
        # most its `{loot` prefix (placeholder text, not secret) and any real secret past the placeholder is a separate
        # occurrence with its own handle. `_Scanner.__init__` refuses a violating word with `ScrubFault` where the
        # automaton is built.
        for s, length in best.items():
            i = span_of(s)
            if i is None:
                # The occurrence starts outside any placeholder. If it runs on into a later placeholder, clamp its end to
                # that placeholder's start so it never writes into it, keyed on the full value so `repl` still names the
                # secret; otherwise it is emitted whole as before (the plain-text start of the same residue).
                nxt = bisect.bisect_right(span_starts, s)
                if nxt < len(spans) and s + length > span_starts[nxt]:
                    consider(s, span_starts[nxt] - s, text[s : s + length])
                else:
                    consider(s, length, None)
            elif s + length > chain_end[i]:
                # The occurrence runs past the run of placeholders it starts in: redact the exposed tail from the run's
                # end, keyed on the full value so `repl` still names the secret. A tail wholly inside the run is dropped.
                # The tail's end is clamped to the start of the next placeholder, so a tail that crosses a gap into a
                # non-adjacent placeholder redacts only the gap and never writes into that placeholder.
                nxt = bisect.bisect_right(span_starts, chain_end[i])
                end = min(s + length, span_starts[nxt]) if nxt < len(spans) else s + length
                consider(chain_end[i], end - chain_end[i], text[s : s + length])
        best = {pos: length for pos, (length, _value) in chosen.items()}
        override = {pos: value for pos, (_length, value) in chosen.items() if value is not None}
        if not best:
            return text
    n = len(text)
    starts = sorted(best)
    parts: list[str] = []
    i = 0
    k = 0
    m = len(starts)
    while i < n:
        if k < m and starts[k] == i:
            if i in keep:
                parts.append(text[i])
            end = i + best[i]
            parts.append(repl(override.get(i) or text[i : i + best[i]]))
            k += 1
            while k < m and starts[k] < end:
                j = starts[k]
                if j + best[j] > end:
                    parts.append(repl(override.get(j) or text[j : j + best[j]]))
                    end = j + best[j]
                k += 1
            i = end
        else:
            parts.append(text[i])
            i += 1
    return "".join(parts)


def _template_whole(text: str, best: Mapping[int, int], first: int, kept: str, repl: Callable[[str], str]) -> str:
    """An endpoint template `text` the scrub broke, written whole again: `kept` is the fallback's result from the
    occurrences in `best`, and `first` the length of the longest value another field showed that begins at the first
    character (0 for none).

    A value another field showed, replaced inside a percent escape or a variable pair (`/api/%{loot:secret}/x`,
    `/api/{loot:secret}}/x`), leaves no template, and the graph refuses the whole chain for one. Each segment that holds a
    placeholder is written as its placeholders alone. The fallback leaves a value another field showed bare
    where it begins at the first character, so that value is replaced here too, keeping the slash, and
    nothing the batch result hid is left bare. Every `/` left is the template's own (a placeholder holds
    none) and the leading one is kept, so a segment with no placeholder is one of the template's own and a segment of
    placeholders alone is `{}`."""
    hid = _emit_union(text, {**best, 0: max(first, best.get(0, 0))}, repl, frozenset({0})) if first else kept
    return "/".join("".join(WRITTEN.findall(part)) or part for part in hid.split("/"))


def _mark_cut(row: dict[str, Any], field: str, cut: set[Any]) -> None:
    """What the cap's cut of `field` in `row` leaves to mark, `cut` the slots it cut: the field's flag set when the row
    holds one (CUT_FLAG), and for a list CUT_DROP names, the list without the items at the indexes in `cut`, each item
    once and sorted, and the items it lost added to its count when the row holds one."""
    if cut and CUT_FLAG.get(field) in row:
        row[CUT_FLAG[field]] = True
    if field not in CUT_DROP:
        return
    name, count = CUT_DROP[field]
    items = row.get(name)
    if not isinstance(items, list):
        return
    kept = sorted({item for i, item in enumerate(items) if i not in cut})
    if type(row.get(count)) is int:
        row[count] += len(items) - len(kept)
    row[name] = kept


def _drop_changed(row: dict[str, Any], field: str, changed: set[int]) -> None:
    """For a field SCRUB_DROP names, each item of `row` whose text under `field` the scrub changed (`changed` holds the
    ids of the mappings that held it) dropped from its list, the others kept in order, and counted on the mapping that
    holds the list, up to the count's range and never below what it held."""
    if not changed or field not in SCRUB_DROP:
        return
    name, count, most = SCRUB_DROP[field]
    parts = field.split(".")[:-2]
    holders = [container[key] for container, key in _slots(row, parts)] if parts else [row]
    for holder in holders:
        items = holder.get(name) if isinstance(holder, dict) else None
        if not isinstance(items, list):
            continue
        kept = [item for item in items if id(item) not in changed]
        if type(holder.get(count)) is int:
            holder[count] = max(holder[count], min(holder[count] + len(items) - len(kept), most))
        holder[name] = kept


def _drop_past_cap(rows: list[Any], fields: Mapping[str, int], unsealed: set[str] | None = None) -> list[Any]:
    """`rows` with every item of a SCRUB_DROP field whose secrets would take the batch's distinct secrets in those
    fields past MAX_SECRETS dropped and counted, as _drop_changed drops one the scrub changed, the rest untouched.
    A binary chooses its import names, so a flood of key-shaped names would otherwise refuse the whole
    record as TooManySecrets; it now loses those names alone. The names kept carry at most MAX_SECRETS distinct secrets,
    which the rounds then seal. Only SCRUB_DROP fields are counted here: a parser whose other fields also carry secrets
    can still meet the cap in the rounds, and no such parser names a SCRUB_DROP field today. Each secret dropped so is put
    in `unsealed` when the caller gives one, since a count that also counts misshapen names does not say it."""
    drop = [field for field in fields if field in SCRUB_DROP]
    if not drop:
        return rows
    seen: set[str] = set()
    out: list[Any] = []
    for row in rows:
        if not isinstance(row, dict):
            out.append(row)
            continue
        new = copy.deepcopy(row)
        for field in drop:
            past: set[int] = set()
            for container, _slot, text in _texts(new, field):
                found = {secret for _, secret in _detect_in(field, WRITTEN.sub(_MASK, text), new)}
                if len(seen | found) > MAX_SECRETS:
                    past.add(id(container))
                    if unsealed is not None:
                        unsealed |= found - seen
                else:
                    seen |= found
            _drop_changed(new, field, past)
        out.append(new)
    return out


def scrub_names(engagement: str, run_id: str, tool: str, rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """The records of a HEX_NAMES parser with every section name that holds a secret replaced whole by KEY_NAME_HEX, and how
    many distinct secrets were removed and not sealed. Up to MAX_SECRETS are sealed in the loot store, as scrub seals one; a
    binary chooses its names, so a flood past that costs those secrets their seal and never the record.

    Each name is read alone, one character a byte and then again without its zero bytes, since a Windows program may write
    a name in two bytes a letter, with every detector and the unbounded key shapes. So a key cut at the name's 64 bytes or
    spread over two names is not seen. The input is not changed."""
    out = copy.deepcopy(rows)
    sealed: dict[str, str] = {}
    unsealed: set[str] = set()
    for section in (s for row in out for program in row["programs"] for s in program["sections"]):
        text = bytes.fromhex(section["name_hex"]).decode("latin-1")
        found = {value: kind for read in (text, text.replace("\0", "")) for kind, value in (*_identifier_keys(read, {}), *detect(read))}
        if not found:
            continue
        section["name_hex"] = KEY_NAME_HEX
        for value, kind in found.items():
            if value in sealed or len(sealed) < MAX_SECRETS:
                sealed.setdefault(value, kind)
            else:
                unsealed.add(value)
    key = _key(engagement) if sealed else b""
    for value, kind in sealed.items():
        _keep(engagement, run_id, tool, key, kind, value)
    return out, len(unsealed)


class _Places:
    """scrub's places, which its `scope` names: the place of each row of the batch, the places each secret was found
    in, and for each place a scanner of the secrets found there. With no scope the whole batch is one place, and each
    row's scanner is the batch's own."""

    def __init__(self, rows: list[dict[str, Any]], scope: Callable[[Mapping[str, Any]], object] | None) -> None:
        self.of = [scope(row) if scope is not None and isinstance(row, dict) else None for row in rows]
        self.scoped = scope is not None
        self.seen: dict[str, set[object]] = {}
        self.cache: dict[object, _Scanner] = {}
        # Whether this round found a secret in a place new to it: the scrub then takes another round, as it does for a
        # new secret, so a known value that a replacement exposes in another place is never left bare there.
        self.grew = False

    def found(self, secret: str, i: int) -> None:
        """Note that the detectors found `secret` in row `i`."""
        at = self.seen.setdefault(secret, set())
        if self.of[i] not in at:
            at.add(self.of[i])
            self.grew = True
            self.cache.clear()

    def scanner(self, i: int, whole: _Scanner) -> _Scanner:
        """Row `i`'s scanner: `whole`, the batch's, when the scrub is not scoped; else one of the secrets found at its
        place."""
        if not self.scoped:
            return whole
        place = self.of[i]
        if place not in self.cache:
            self.cache[place] = _Scanner(secret for secret, at in self.seen.items() if place in at)
        return self.cache[place]


def _detect_round(rows: list[dict[str, Any]], fields: Mapping[str, int], handles: Mapping[str, Any], where: _Places) -> dict[str, str]:
    """One round of scrub's detection on `rows`: each value a detector finds that `handles` does not hold yet, with its
    kind, the first found first. Every place a value is found in is noted on `where`, whose `grew` says this round's."""
    newly: dict[str, str] = {}
    where.grew = False
    for i, row in enumerate(rows):
        if isinstance(row, dict):
            for field in fields:
                for _, _, value in _texts(row, field):
                    for kind, secret in _detect_in(field, WRITTEN.sub(_MASK, value), row):
                        if secret not in handles:
                            newly.setdefault(secret, kind)
                        where.found(secret, i)
    return newly


# The key a scanner alert's record keeps its place's digest under when the scrub took out of its path or parameter a value
# only another alert showed. The target picks such a value, so it could blank two places
# to one text, and one finding would have stood for both.
PLACE_KEY = "place_digest"
PLACED = frozenset({"zap_json_v1"})


def _own_place(row: dict[str, Any], fields: Mapping[str, int]) -> list[Any]:
    """An alert's path and parameter as they read with every secret the alert itself shows taken out, in any of its fields, and
    nothing another alert showed: never a digest of the row's own secret, so a page whose own cookie or link carries a session
    value reads the same from scan to scan, and two pages read as two."""
    place = [row.get("path"), row.get("param")]
    beside = {value for field in fields if field not in ("path", "param") for _at, _name, text in _texts(row, field)
              for _kind, value in _detect_in(field, WRITTEN.sub(_MASK, text), row)}
    for _ in range(SCRUB_ROUND_CAP):
        shown = beside | {value for text in place if isinstance(text, str) for _kind, value in detect(WRITTEN.sub(_MASK, text))}
        own = _Scanner(shown)
        left = [own.replace(text, lambda _value: "{loot:own}") if isinstance(text, str) else text for text in place]
        if left == place:
            break
        place = left
    return place


def _told_apart(engagement: str, before: Sequence[dict[str, Any]], after: list[dict[str, Any]], fields: Mapping[str, int]) -> list[dict[str, Any]]:
    """The scrubbed alerts, each whose place lost a value only another alert showed with a digest of that place under
    PLACE_KEY. The digest is keyed as a handle is, so nobody without the engagement's key can try a guess against it, and the
    text itself stays withheld. The input lists are not changed.

    What it costs: a session value that only another alert shows, and that stands bare in this one's path, is in the digest, so
    this place gets a new finding id with each new session, and a rejection of the older one does not hold for the newer.
    What it leaves: two pages whose own alerts each show the word that tells them apart still read as one place."""
    key: bytes | None = None
    out = []
    for was, now in zip(before, after, strict=True):
        place = [now.get("path"), now.get("param")]
        if place != [was.get("path"), was.get("param")]:
            own = _own_place(was, fields)
            if own != [WRITTEN.sub("{loot:own}", text) if isinstance(text, str) else text for text in place]:
                key = _key(engagement) if key is None else key
                now = {**now, PLACE_KEY: hmac.new(key, b"place\x00" + json.dumps(own).encode(), hashlib.sha256).hexdigest()[:32]}
        out.append(now)
    return out


def scrub_written(call: Mapping[str, Any], parser: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What a call's record keeps of its parsed rows: scrubbed by the parser's row of FIELDS, and an alert's place told apart
    where the scrub blanked it for another alert's sake (_told_apart). Only the write tells places apart. A record from before
    it holds no digest and is never given one at a read, so no finding id of an older chain moves."""
    kept, _ = scrub(call["engagement"], call["run_id"], call["tool"], rows, FIELDS[parser], scope=SCOPES.get(parser))
    return _told_apart(call["engagement"], rows, kept, FIELDS[parser]) if parser in PLACED else kept


def scrub_again(engagement: str, run_id: str, tool: str, rows: list[dict[str, Any]], fields: Mapping[str, int]) -> tuple[list[dict[str, Any]], int]:
    """The scrub of a record that is read again, by the shapes and the edges that stood before (as_before). A finding's id and the request its verdict was
    judged on hold the path as the record has it, so a shape that now blanked part of an older record's path would part the finding
    from its verdict, and one verdict on a finding nobody lists refuses the whole engagement. A record written since the
    shape is known holds no value of it: the write moved it."""
    with as_before():
        return scrub(engagement, run_id, tool, rows, fields)


def scrub(engagement: str, run_id: str, tool: str, rows: list[dict[str, Any]], fields: Mapping[str, int], scope: Callable[[Mapping[str, Any]], object] | None = None, unsealed: set[str] | None = None) -> tuple[list[dict[str, Any]], int]:
    """The parsed records with every secret in `fields` (field name to its parser's cap, as FIELDS lists them) moved to the loot store, and how many distinct secrets moved.

    The detectors find the values across the whole batch, every occurrence of each is replaced in every text field, then
    the scrubbed rows are read again: a replacement can expose a value a detector only reads at a word boundary (a
    handle's closing brace before an `ey...` token), so the scrub runs to a fixed point, re-detecting on its own output
    and replacing until nothing new is found, counting every round against MAX_SECRETS so the write is the call a flood
    refuses, never a later read. A written handle's own span is masked to a neutral byte before each re-detection, so its
    text (`cookie:`) is never read as a header, and the rounds are capped (SCRUB_ROUND_CAP); a chain a target shapes to
    expose one value a round is refused as a flood. The loot objects are sealed only once the fixed point is reached, so
    a refused call writes nothing. One pass per round replaces every secret at once (loot._Scanner), longest value first
    at each start, so the parent never pays the superlinear cost of a regex alternation over shared prefix values a
    target can plant below the count cap. The input list is not changed, and nothing is written when nothing is found. What a
    replacement leaves: a value another field showed that begins in a URL's host or port is left whole, no byte of it
    redacted (one running on into the path, query or fragment included), so the origin still reads, unless a later
    resolution pass, after a scheme or userinfo value was redacted, reads the rewritten url as having no origin or a
    malformed one and redacts the host and port too (secrecy wins); a value another field showed that begins at a page
    path's first character, left whole (it costs only itself); and the one boundary byte kept literal before a redacted
    occurrence that begins exactly at it, which is the authority-end `/`, `?` or `#` before a foreign value that
    begins there, or the leading `/` before an own value at a page path's first character. A foreign value that begins in
    the scheme, userinfo, path, query or fragment is redacted, one running on from the scheme or userinfo into the host
    included, and an own value anywhere is redacted (see `_emit_union` and the fallbacks below). With `scope` (SCOPES), a value is replaced only in the rows of each place it was found in; the handles, the count against MAX_SECRETS and the one sealed write stay the call's.
    """
    handles: dict[str, tuple[str, str]] = {}
    secrets_found = _Scanner(handles)
    key: bytes | None = None

    def full(secret: str) -> str:
        kind, h = handles[secret]
        return f"{{loot:{kind}:{h}}}"

    def kind_only(field: str, text: str) -> str:
        # The kind comes from the detectors run on this field's own text, with written spans masked so a handle's text is
        # never read as a value; a value the field holds only because another field showed it gets the fixed kind
        # `secret`. The scrub re-applies to its own output each round, so a value a replacement exposes at a word boundary
        # (a round-two JWT) is named here on the masked output, its real kind, the same kind a legacy re-scrub at read
        # gives it, so one weakness keeps one finding id across the upgrade.
        own = {value: kind for kind, value in detect(WRITTEN.sub(_MASK, text))}

        def here(s: str) -> str:
            return f"{{loot:{own.get(s, OTHER_KIND)}}}"

        out = secrets_found.replace(text, here)
        valid = VALID.get(field)
        if valid is None or valid(out):
            return out
        # The batch result broke the path: a value sits at its first character, where a `{` placeholder is not a valid
        # start. Redact every own value wherever it sits, index 0 included, keeping the leading `/` literal so the path
        # stays absolute; redact a value another field showed only where it begins after the first character. So a
        # foreign value planted at the start (a cookie equal to a page path, say) stays and costs only itself,
        # while an own value that begins there is still redacted: a secret-named query value may open with `/`, so
        # a real secret can begin at index 0. (A link never reaches here: a placeholder at its start still reads as a
        # local link.)
        own_best = _Scanner(set(own)).scan(text) if own else {}
        best = dict(own_best)
        found_at = secrets_found.scan(text)
        for start, length in found_at.items():
            if start >= 1 and length > best.get(start, 0):
                best[start] = length
        keep = frozenset({0}) if 0 in own_best else frozenset()
        kept = _emit_union(text, best, here, keep)
        if valid(kept):
            return kept
        if field == "path_template":
            # A value replaced inside an escape or a pair broke the template: write it whole.
            whole = _template_whole(text, best, found_at.get(0, 0), kept, here)
            if valid(whole):
                return whole
        # Secrecy wins: if the field cannot be both scrubbed and valid, return the fully scrubbed batch
        # result even though it is invalid, never a version that keeps a detected value bare. The invariant is secrecy,
        # not the record staying valid: no detected value is ever left bare to keep a path parsable. No parsed path
        # reaches here: every path that gets this far is parse.PATH-valid (`_zap_location` quotes and collapses a leading
        # `//`, and the crawl parser checks parse.PATH), and for a parse.PATH-valid input `kept` is always
        # parse.PATH-valid, so `valid(kept)` holds; a parsed template is written whole above. Only a hand-built record
        # (bypassing the parser) reaches it, and it is returned fully scrubbed and malformed, never secret-bearing. (A
        # downstream refusal is not relied on: the finding schema's path pattern is looser than parse.PATH and would
        # accept a `//`-led path.)
        return out

    def every_handle(field: str, text: str) -> str:
        # The fallback keeps a foreign value bare inside the host and port. A redaction of the scheme or userinfo before
        # it can leave a `{loot:...}` handle right against a kept value, where its closing `}` is a word boundary that
        # exposes a shape (a JWT after a `host` prefix, say) a word character hid before. That value is already in
        # `handles`, so the outer round loop, which re-detects only values new to the batch, does not run again, and it
        # would stay bare until a second scrub. So the whole resolution is re-run on its own result until it
        # stops changing, bounded by the round cap: each pass redacts at least that newly exposed value, so it settles in
        # a few passes and the write, never a later read, is the call that redacts it; a chain that never settles is
        # refused past the cap.
        keeps = KEEPS.get(field)
        for _ in range(SCRUB_ROUND_CAP):
            out = secrets_found.replace(text, full)
            if keeps is None or keeps(text, out):
                return out
            # A value another field showed rewrote the url's origin (scheme, host or port), which its reader takes the
            # call's place from. Keep the host and port alone against foreign values, located by hand from an anchored
            # scheme match (urlsplit only validates), so an odd scheme cannot reopen the hole: _authority_span gives the
            # host-and-port span `[lo, hi)`, dropping any userinfo before it. Redact every own value wherever it sits (a
            # session in the path or, for a shape detector, in the host included), and a value another field showed only
            # where it begins outside that span (the scheme, the userinfo, the path, the query or the fragment). A
            # foreign value that begins in the host or port is left bare whole, one running on into the path, query or
            # fragment included, so the origin still reads; a foreign value that begins in the scheme or userinfo is
            # redacted even where it runs on into the host (secrecy wins, so the host then reads as a handle), and one
            # whole in the path, query or fragment is redacted. A malformed authority gives span (0, 0), so every foreign
            # value is redacted and nothing is kept bare. Overlaps are merged by _emit_union; the only byte of a redacted
            # occurrence left bare is the one authority-end byte the keep holds, for a foreign value that begins exactly
            # at `hi`, never under span (0, 0). (A re-run after a scheme or userinfo value was redacted reads the
            # rewritten url as having no origin or a malformed one and redacts the whole host and port too; secrecy wins.)
            # A later pass runs `detect` on its own output, where a neighbouring redaction can grow a shape past the
            # value the batch named (a JWT with a trailing byte, two adjacent JWTs cross-matched into one): that longer
            # value is not in `handles`, so `full` has no handle for it, and redacting the named value under it would
            # only fragment it. When a pass detects any value the batch has not named, return this pass's input and let
            # the outer round detect, name and re-apply the whole value, as it would without this loop (pass 1's detect
            # is always a subset of `handles`, since the outer round named it before `every_handle` ran).
            detected = {value for _, value in detect(WRITTEN.sub(_MASK, text))}
            if not detected <= handles.keys():
                return text
            own_vals = detected
            lo, hi = _authority_span(text)
            best = _Scanner(own_vals).scan(text) if own_vals else {}
            own_covers_hi = any(start <= hi < start + length for start, length in best.items())
            for start, length in secrets_found.scan(text).items():
                if (start < lo or start >= hi) and length > best.get(start, 0):
                    best[start] = length
            # A value another field showed that begins at the authority's end (the `/`, `?` or `#` that ends it)
            # would take that byte with it and move the origin; keep it literal unless an own value already covers it.
            # `0 < hi` so the (0, 0) fail-closed span never keeps a foreign value's first byte bare.
            keep = frozenset({hi}) if (0 < hi < len(text) and hi in best and not own_covers_hi) else frozenset()
            result = _emit_union(text, best, full, keep)
            if result == text:
                return result
            text = result
        # The resolution did not settle in SCRUB_ROUND_CAP passes: a target shaped a chain where each redaction exposes a
        # new value a field showed. Refuse the write, as the outer round loop does past the cap, rather than store the
        # last pass's output with a detected value still bare.
        raise TooManySecrets(f"a url field still exposed a value another field showed after {SCRUB_ROUND_CAP} passes")

    def _apply(src: list[dict[str, Any]]) -> list[dict[str, Any]]:
        nonlocal secrets_found
        out: list[dict[str, Any]] = []
        for i, row in enumerate(src):
            if not isinstance(row, dict):
                out.append(row)
                continue
            secrets_found = where.scanner(i, secrets_found)
            new = copy.deepcopy(row)
            for field in fields:
                cut: set[Any] = set()
                changed: set[int] = set()
                for container, slot, text in _texts(new, field):
                    grown = kind_only(field, text) if field in KIND_ONLY else every_handle(field, text)
                    container[slot] = _cap(fields[field], grown)
                    if container[slot] != grown:
                        cut.add(slot)
                    if container[slot] != text:
                        changed.add(id(container))
                _mark_cut(new, field, cut)
                _drop_changed(new, field, changed)
            out.append(new)
        return out

    # A fixed point: detect on the scrubbed output, and if a replacement exposed a value that was bare before (a handle's
    # closing brace in front of an `ey...` token gives the `\bey` a JWT needs), replace that too, counting every round
    # against the cap, so a target that shapes such a flood is refused at the write, not on a later read of the record.
    # Every `{loot:...}` placeholder is masked to a neutral byte before re-detection (not only this call's own: a stored
    # record re-scrubbed at read has no handles yet, so masking only its own would re-read a stored `cookie:` handle as a
    # header and the read would not be idempotent), so handle text (`cookie:`) is never read as a header and
    # only a real exposed value chains; a detector splits its capture at any handle boundary so a real secret beside a
    # masked or planted handle is still isolated (`_pieces`); the rounds are capped.
    scrubbed: list[dict[str, Any]] = _drop_past_cap(list(rows), fields, unsealed)
    where = _Places(scrubbed, scope)
    rounds = 0
    while True:
        rounds += 1
        newly = _detect_round(scrubbed, fields, handles, where)
        if not newly and not where.grew:
            # The fixed point is reached: seal every handle now, so a call refused below writes no loot object.
            if handles:
                assert key is not None
                for secret, (kind, _h) in handles.items():
                    _keep(engagement, run_id, tool, key, kind, secret)
            return scrubbed, len(handles)
        if len(handles) + len(newly) > MAX_SECRETS or rounds > SCRUB_ROUND_CAP:
            raise TooManySecrets(
                f"the output carries more than {MAX_SECRETS} distinct secrets or exposes new ones past {SCRUB_ROUND_CAP} rounds"
            )
        if key is None:
            key = _key(engagement)
        for secret, kind in newly.items():
            handles[secret] = (kind, _handle(key, kind, secret))
        secrets_found = _Scanner(handles)
        # Re-apply to the scrubbed output (not the original), so a value a replacement exposed is named on the text as it
        # will be stored and takes the kind a re-scrub at read would give it; already-written handles hold no raw value,
        # so replacing again changes only the newly exposed ones.
        scrubbed = _apply(scrubbed)
