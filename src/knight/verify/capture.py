"""The capture judge: whether one fresh capture of a segment shows a capture finding again.

A capture lane finding is one fact Zeek read in a stored recording of a
segment whose owner consented (findings.candidates_capture): a login that
crossed the segment in plain text (`plaintext_login`), or a session that
agreed a weak TLS version or cipher (`weak_tls`), at one server address, port
and service. Zeek reads a recording, so a second read of the same file always
agrees and shows nothing of the network. knight verify therefore
makes one fresh, signed capture of the same segment on the same sensor, at
the same keep word and as long as the capture the finding came from (the
table's rule `window: as the source`), then one fresh
Zeek parse of that new recording, and the judge reads the parse's rows. A third
kind, `cross_boundary` (a flow between two zones the scope names), has its
severity here already, so the table's hash does not move when it comes; no
code builds or judges it while the signed scope names no zones.

`judge(finding, window, traffic, ours, source_window)` returns a Verdict:

- `reproduced` when the fresh recording, read whole, shows the same kind at
  the same server address, in the same address family, on the same port and
  service, a login only on a connection the server answered on (a reply code,
  a status code, or payload bytes from the server), in a row
  that is not Knight's own (`ours`, findings.capture_ours: a
  row inside one of the engagement's own calls that named that server or had
  one end of the row as its tool's address, or a row with an end at the
  sensor's own address);
- `inconclusive` for everything else: a fresh parse that did not finish or
  whose rows were refused (Zeek's exit 40 or 41 among them), a fresh capture
  of another length than the source capture's, rows out of shape, no packet to or from
  the server's address and port (silence), the kind shown only at another
  address or in the other family, and packets there but no
  row of the finding's kind. A weak TLS finding whose server agreed TLS 1.3 in
  the fresh recording is recorded as not tested, and why: a passive sensor
  cannot see whether that server would agree a weaker version
  (docs/tools/capture.md, the TLS 1.3 paragraph).

There is no `not_reproduced`. Absence in one window proves nothing. A login
that is absent from a fresh window is never a drop at all, since nobody may
have logged in while the sensor listened; and one client's TLS 1.3 handshake
does not show that the server refuses 1.2. So nothing a fresh capture shows
drops a finding by itself: it is left to a person, and a person's rejection is
for good, so the reasons that leave it say REJECT_FOR_GOOD.

The judge is pure: no I/O but the table read on first use, no clock, no
network, no model. It reads Zeek's typed fields alone (parse.zeek_v1): the
record kind, the two addresses and ports, the service word, and the TLS
version and cipher as Zeek's own fixed words. No user name, password or hash
of either is in a record, and the judge reads no hash at all. Its reasons are
fixed words.

The rule lives in catalog/verification.yaml under `capture`, and `table()`
holds it to RULE: the count of fresh captures, the rule for the length of each
(as long as the source capture, in words, so no number), the margin by which the
sensor's clock and Knight's may differ, the severity and CWE of each kind, the
services and TLS versions a finding is read by, and the closed lists a weak
session is read by. Its hash
covers the capture part, the table's version, the words of every reason, the
judge's own number (JUDGE) and RETIRED, since the reader compares each: a word mended under
an unmoved hash would read as a forged verdict. It covers no other
lane's part, so it moves no other lane's verdict.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
PART = "capture"
# The three kinds of a capture finding, and the two the lane builds while the signed scope names no zones.
KINDS = ("plaintext_login", "weak_tls", "cross_boundary")
BUILT = KINDS[:2]
TYPES = {kind: f"capture.{kind}" for kind in KINDS}
SCALE = "capture"
LEVELS = ("high", "medium", "info")
TLS13 = "TLSv13"
# The capture part as it must stand. Every number and word the judge and the row decide by is here, so the part's hash
# covers each: one fresh capture; the rule for its length (as long as the capture the finding came from,
# in words: the length itself is the source call's own stop_after, never a number of the table's); the margin, in
# seconds, by which the sensor's clock and Knight's may differ before a capture's rows are set aside; the
# severity and the CWE of each kind (cross_boundary has no CWE until the kind is built); the services a finding
# of each built kind is read in (the log a login crossed in, and Zeek's word for a TLS session's log); every TLS or Secure
# Sockets Layer (SSL) version word Zeek writes for a session over TCP, so a Datagram TLS (DTLS) session or a version Zeek
# could not name is no session at all; and the closed lists a weak session is read by (a version, or a word of the cipher's name between underscores).
RULE: dict[str, Any] = {
    "fresh_captures": 1,
    "window": "as the source",
    "clock_margin_seconds": 5,
    "severity": {"plaintext_login": "high", "weak_tls": "medium", "cross_boundary": "info"},
    "cwe": {"plaintext_login": 319, "weak_tls": 326},
    "services": {"plaintext_login": ["ftp", "http"], "weak_tls": ["ssl"]},
    "tls_versions": ["SSLv2", "SSLv3", "TLSv10", "TLSv11", "TLSv12", "TLSv13"],
    "weak_versions": ["SSLv2", "SSLv3", "TLSv10", "TLSv11"],
    "weak_cipher_words": ["3DES", "DES", "DES40", "EXPORT", "EXPORT1024", "IDEA", "NULL", "RC2", "RC4", "anon"],
}
# The table's services and versions as the code reads them: the table is held whole to RULE, so these are its words.
SERVICES: dict[str, tuple[str, ...]] = {kind: tuple(words) for kind, words in RULE["services"].items()}
TLS_VERSIONS: tuple[str, ...] = tuple(RULE["tls_versions"])
# Weak versions and cipher words today's rules no longer call weak. A word that was once on one of the table's two weak lists stays on
# it, and in this list, for good (parse.NUCLEI_RETIRED's rule): its findings stay listed, say so and are closed by a person
# (findings.retired), and no fresh capture verifies one. Before the first word goes in, the listing must name a session weak by
# today's rules that was seen after a person closed such a finding, as findings.IDENTITY_KEY_AGAIN does for a weak key.
RETIRED: frozenset[str] = frozenset()
# A change of this number needs a way of its own for older verdicts: it decides which rows are Knight's own, so which findings are made.
CLOCK_MARGIN_SECONDS: int = RULE["clock_margin_seconds"]
# The fresh captures a verdict rests on. The table holds the same number, and table_problems holds the two together.
# A change of this number needs a way of its own for older verdicts: the reader counts a verdict's calls before it asks for its table.
FRESH_CAPTURES = 1

# The fixed words of a verdict's reason.
REPRODUCED = {
    "plaintext_login": "the fresh capture shows a login in plain text to the server's address and port again",
    "weak_tls": "the fresh capture shows a session with the server's address and port that agreed a weak TLS version or cipher again",
}
SILENCE = ("the fresh capture holds no packet to or from the server's address and port: that is silence, which says nothing "
           "either way, so it cannot judge the finding")
# What every reason says that leaves a capture finding to a person: a verdict's drop would come back with the
# next match, a person's rejection does not, and capture has no drop, so a person is the one who closes a capture finding.
REJECT_FOR_GOOD = "It may stay open; look again before you reject it, since no later call brings back a finding a person rejected."
NO_LOGIN = ("the fresh capture holds packets to or from the server's address and port and no login: nobody may have logged in "
            "while the sensor listened, so an absent login is never a drop. " + REJECT_FOR_GOOD)
NOT_SEEN = ("the fresh capture holds packets to or from the server's address and port but shows no weak session there again, "
            "and absence in one window proves nothing. " + REJECT_FOR_GOOD)
UNANSWERED = ("the fresh capture shows a login to the server's address and port, but the recording shows no answer from the "
              "server on that connection: the bytes may be one host's alone, sent with no server behind them, or the sensor "
              "saw one direction alone, so it cannot judge the finding")
OTHER_ADDRESS = ("the fresh capture shows the finding's kind only at another address or in the other address family than the "
                 "finding's server, so it cannot judge the finding")
TLS13_NOT_TESTED = ("not tested: the fresh capture shows the server agree TLS 1.3, and a passive sensor cannot see whether it would "
                    "agree an older version or a weak cipher; a scout lane connection to the server tests it (docs/tools/capture.md)")
OTHER_WINDOW = "the fresh capture was not as long as the capture the finding came from, so it cannot judge the finding"
# A fresh capture that stopped before its length ran out heard less than the source's window: its
# record's `ended` says which stop ended it (run.capture_end).
CUT_SHORT = {
    "size": ("the fresh capture reached its size stop before its length ran out, so it heard less than the source's window "
             "and cannot judge the finding"),
    "early": ("the fresh capture ended early, before its length ran out, as when the interface went down, so it heard less "
              "than the source's window and cannot judge the finding"),
}
# The capture profile's stop_after words (profiles/capture/tshark.yaml): a length a capture call names.
LENGTH = re.compile(r"duration:[1-9][0-9]{0,5}")
NO_PARSE = "the fresh parse did not finish or its rows were refused, so it cannot judge the finding"
UNREAD = "the fresh parse's rows are not a list of Zeek records, so it cannot judge the finding"
NO_KIND = "the finding names no capture kind the table judges at a server address, port and service, so no capture can judge it"
REASONS = (*REPRODUCED.values(), SILENCE, NO_LOGIN, NOT_SEEN, UNANSWERED, OTHER_ADDRESS, TLS13_NOT_TESTED, OTHER_WINDOW, *CUT_SHORT.values(), NO_PARSE,
           UNREAD, NO_KIND)
# Why the lane's row gives no verdict on a fresh look it never hands to `judge` (findings._capture_second_look).
NOT_A_PAIR = "the fresh look is not one finished capture and the parse of its recording, so it cannot judge the finding"
OTHER_RECORDING = "the fresh parse read another recording than the one the fresh capture made, so it cannot judge the finding"
OTHER_SEGMENT = ("the fresh capture or its parse was made for another target than the finding's, so it is not the same address and "
                         "family as the finding's source and cannot judge the finding")
NO_ENTRY = "the fresh parse has no call entry in the audit chain, so what is Knight's own cannot be read and it cannot judge the finding"
OTHER_SENSOR = ("the fresh capture was made on another sensor or at another keep word than the capture the finding came from, "
                        "so it did not record the same wire and cannot judge the finding")
FRESH_CLOCK = ("the fresh capture's sensor clock and Knight's do not agree within the table's margin, so Knight's own rows "
                       "cannot be told apart and it cannot judge the finding")
ROW_REASONS = (NOT_A_PAIR, OTHER_RECORDING, OTHER_SEGMENT, NO_ENTRY, OTHER_SENSOR, FRESH_CLOCK)
# The judge's own number: it goes up by one with every change of what `judge`, or the lane's row that hands it the calls, answers.
# The table's hash covers it, so a verdict of an older judge reads as another table's and never as a forged one.
JUDGE = 1

Traffic = Sequence[Mapping[str, Any]] | None


class Table(NamedTuple):
    """The capture part as loaded and checked."""

    sha256: str  # of the capture part's canonical JSON, with the table's version, REASONS, ROW_REASONS, JUDGE and RETIRED
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the fresh capture showed: the result, whether any packet went to or from the server's address and port (None
    when the judge could not read the rows), the criteria part's hash, and why. The result is reproduced or inconclusive,
    never not_reproduced."""

    result: str
    answered: bool | None
    criteria_sha256: str
    reason: str


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the capture part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get(PART) if isinstance(body, dict) else None
    if part != RULE:
        return [f"{TABLE_PATH}: verification.capture holds fresh_captures 1, window as the source, clock_margin_seconds 5, the severity of "
                "plaintext_login (high), weak_tls (medium) and cross_boundary (info), the CWE of the two built kinds, and the services, TLS "
                "versions, weak versions and cipher words verify/capture.py names, and no other key"]
    if part["fresh_captures"] != FRESH_CAPTURES:
        return [f"{TABLE_PATH}: verification.capture.fresh_captures is not the {FRESH_CAPTURES} knight verify makes"]
    return []


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its capture part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


@functools.cache
def table() -> Table:
    """The capture part under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body[PART]
    held = {"version": body.get("version"), PART: rows, "reasons": [*REASONS, *ROW_REASONS], "judge": JUDGE, "retired": sorted(RETIRED)}
    return Table(web.table_sha256({"verification": held}), rows)


def severity(kind: str) -> str:
    """The severity word the table gives a kind: Zeek has none of its own, and nothing in a packet sets it."""
    level: str = table().rows["severity"][kind]
    return level


def cwe(kind: str) -> int:
    """The CWE the table gives a built kind: 319 for a login in plain text, 326 for a weak TLS session."""
    said: int = table().rows["cwe"][kind]
    return said


def window() -> str:
    """The table's rule for the length of the fresh capture, in words: as long as the source capture. The length itself is
    the source call's own stop_after word (findings._capture_inputs), and the judge holds the fresh one to it."""
    said: str = table().rows["window"]
    return said


def weak(version: Any, cipher: Any, *, ever: bool = False) -> bool:
    """Whether a session Zeek read agreed a weak TLS version or cipher by the table's closed lists: a TLS or SSL version
    word Zeek writes for a session over TCP (TLS_VERSIONS) that is not 1.3, and either the version is on the weak list or
    a word of the cipher's name, between underscores, is on the weak cipher words. A session of no such version is none. A
    word in RETIRED counts only with `ever`, which asks whether any version of these rules called the session weak."""
    if not isinstance(version, str) or version not in TLS_VERSIONS or version == TLS13:
        return False
    rows = table().rows
    past: frozenset[str] = frozenset() if ever else RETIRED
    if version in rows["weak_versions"] and version not in past:
        return True
    return isinstance(cipher, str) and any(word in rows["weak_cipher_words"] and word not in past for word in cipher.split("_"))


def retired(version: Any, cipher: Any) -> bool:
    """Whether an older version of these rules called a session weak and today's do not."""
    return weak(version, cipher, ever=True) and not weak(version, cipher)


def family(address: Any) -> int | None:
    """4 or 6 for an address as the parser writes one, or None. An IPv4 address mapped into IPv6 is of family 6: Zeek
    writes what crossed the wire, and the two forms are two addresses here."""
    try:
        return ipaddress.ip_address(str(address)).version
    except ValueError:
        return None


def kind_of(finding: Mapping[str, Any]) -> tuple[str, str, int, str] | None:
    """The finding's kind, server address, port and service, or None when it names no built kind the table judges."""
    standards, loc = finding.get("standards"), finding.get("location")
    if not isinstance(standards, Mapping) or not isinstance(loc, Mapping):
        return None
    kinds = [kind for kind in BUILT if standards.get("type") == TYPES[kind]]
    if not kinds:
        return None
    kind = kinds[0]
    address, port, service = loc.get("host"), loc.get("port"), standards.get("service")
    if not isinstance(address, str) or family(address) is None or type(port) is not int or not 1 <= port <= 65535 or service not in SERVICES[kind]:
        return None
    return kind, address, port, str(service)


def shows(kind: str, port: int, service: str, row: Mapping[str, Any]) -> bool:
    """Whether one Zeek record is a row of the kind on the port, at whatever server address: a login record of the
    service, sent by the client side, or a TLS session that agreed a weak version or cipher (`weak`). The caller holds
    the address."""
    if row.get("resp_port") != port:
        return False
    if kind == "plaintext_login":
        return row.get("kind") == "login" and row.get("service") == service and row.get("side") == "orig"
    return row.get("kind") == "ssl" and weak(row.get("tls_version"), row.get("cipher"))


def server_answers(traffic: Sequence[Mapping[str, Any]]) -> set[tuple[Any, Any, Any]]:
    """The connections the server answered on, as (uid, server address, server port): a conn row whose responder sent
    payload bytes (`resp_bytes` above 0), an ftp row with a reply code, or an http row with a status code, each a word
    only the server side writes. A login on any other connection may be one side's bytes alone: one host on the segment
    can send a user name and a password to any address with no server ever answering."""
    out: set[tuple[Any, Any, Any]] = set()
    for row in traffic:
        heard = ((row.get("kind") == "conn" and type(row.get("resp_bytes")) is int and row["resp_bytes"] > 0)
                 or (row.get("kind") == "ftp" and row.get("reply_code") is not None)
                 or (row.get("kind") == "http" and row.get("status_code") is not None))
        if heard:
            out.add((row.get("uid"), row.get("resp_address"), row.get("resp_port")))
    return out


def login_answered(row: Mapping[str, Any], answers: set[tuple[Any, Any, Any]]) -> bool:
    """Whether the server answered on a login record's connection (server_answers)."""
    return (row.get("uid"), row.get("resp_address"), row.get("resp_port")) in answers


def answered(address: str, port: int, traffic: Sequence[Mapping[str, Any]]) -> bool:
    """Whether at least one row names a connection with the server's address and port at either end: a packet went to or
    from it. Zero rows there is silence."""
    return any((row.get("orig_address"), row.get("orig_port")) == (address, port) or (row.get("resp_address"), row.get("resp_port")) == (address, port)
               for row in traffic)


def judge(finding: Mapping[str, Any], window_said: Any, traffic: Traffic, ours: Collection[int] = (), source_window: Any = None,
          ended: Any = "duration") -> Verdict:
    """The verdict one fresh capture gives on a capture finding: `window_said` is the stop_after word the fresh capture
    call ran under, `traffic` the rows the fresh Zeek parse of that recording kept (None when the parse did not finish or
    its rows were refused), `ours` the indexes of the rows that are Knight's own, which may show the server answered
    but never show the finding, and `source_window` the stop_after word of the capture the finding came from. The fresh
    capture must be as long as that one (the table's `window`); a source of no length the profile names judges nothing.
    `ended` is what stopped the fresh capture (run.capture_end): one that stopped at its size stop or early and does not
    show the finding says so, in its own words, rather than the words of a whole window.

    Only a row at the finding's own server address, in its family, shows it. A login absent from the
    fresh window is never a drop: nobody may have logged in while the sensor listened. The result is reproduced or
    inconclusive, and no input gives any other."""
    criteria = table().sha256

    def cannot(reason: str, heard: bool | None = None) -> Verdict:
        return Verdict("inconclusive", heard, criteria, reason)

    key = kind_of(finding)
    if key is None:
        return cannot(NO_KIND)
    if traffic is None:
        return cannot(NO_PARSE)
    if window() != RULE["window"] or not isinstance(source_window, str) or LENGTH.fullmatch(source_window) is None or window_said != source_window:
        return cannot(OTHER_WINDOW)
    if isinstance(traffic, (str, bytes, Mapping)) or not isinstance(traffic, Sequence) or not all(isinstance(r, Mapping) for r in traffic):
        return cannot(UNREAD)
    kind, address, port, service = key
    heard = answered(address, port, traffic)
    seen = [row for n, row in enumerate(traffic) if n not in ours and shows(kind, port, service, row)]
    # A login shows the finding only where the server answered on its connection.
    answers = server_answers(traffic) if kind == "plaintext_login" else set()
    here = [row for row in seen if row.get("resp_address") == address and family(row.get("resp_address")) == family(address)]
    # Each row is asked alone, with no search of another list: rows a host on the segment wrote cannot make it a
    # square.
    if any(kind != "plaintext_login" or login_answered(row, answers) for row in here):
        return Verdict("reproduced", True, criteria, REPRODUCED[kind])
    if here:
        return cannot(UNANSWERED, heard)
    if seen:
        return cannot(OTHER_ADDRESS, heard)
    if ended in CUT_SHORT:
        return cannot(CUT_SHORT[ended], heard)
    if not heard:
        return cannot(SILENCE, False)
    if kind == "weak_tls" and any(row.get("kind") == "ssl" and row.get("tls_version") == TLS13 and row.get("resp_address") == address
                                  and row.get("resp_port") == port for row in traffic):
        return cannot(TLS13_NOT_TESTED, True)
    return cannot(NO_LOGIN if kind == "plaintext_login" else NOT_SEEN, True)
