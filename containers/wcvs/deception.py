"""Knight's own cache deception check: does the cache keep an ordinary page under a path that looks like a file?

WCVS has a test for it, but runs it only where the page itself is not cached, and cache.py starts WCVS only where it is, so
behind Knight's key check that test never runs. This one takes WCVS 2.0.0's 34 endings (deception.go) and judges by signs of
its own. It asks through the one function it is handed, so it opens no connection itself, and it holds no clock but the
wait between two askings. Standard library only.

What it asks. The page, /, twice, KEY_GAP or more apart, with no query and no cookie. When the second answer comes from the
cache the check ends: the shared cache keeps that page for every visitor anyway, so a made-up path that is kept as well shows
nothing. Then each ending twice, a few at a time, one of the clean ones four times more, and the page once more at the end: 75
requests at most.

No visitor's path. A copy of the page may stay in the cache under each path, so no path may be one a visitor asks for. A word
of eight letters drawn for the run stands before each ending and in its file name, with the ending's own number:
/<word>07%3B<word>07.css. A cache may decode a path twice, read a backslash as a slash, fold dots and cut at a mark; an ending
whose path loses the word under any of those is not sent (`unsent`). So a server that takes /;x.css for / and answers any
other unknown path with 404 is not found out: asking it for that path could leave a 404 as the front page every visitor gets.

What counts as found. The first answer is no hit; the second says hit and is the first, byte for byte; the first has the
page's status and media type; and it is the page: the pieces that all three answers for the page share stand in it, in their
order. A page is cut into pieces before each < and after each line end. A piece of the answer that holds the drawn word may
stand where one of the page's is missing, since a page may write its own address. An answer the cache kept and that fails one
of these signs is never called clean: it is `kept`, with the sign that failed. Clean is `not_kept` alone: a cache header came with
the second answer, neither answer says that a copy was kept, the second asking came soon enough to meet one, the two carry two
dates, and the answer is not the very page of the first asking where the page changes each time, which only a copy can be. A
cache can keep a page from the third asking on, or stand on two machines that take turns. So one path that looks clean is
asked four times more, and when any of those answers is a copy none of the others is called clean either. What is left: a cache
of more machines or one that waits for more askings, and one that hands on a stored miss, with a date of its own, of a page that
never changes.
"""

from __future__ import annotations

import re
import secrets
import time
from collections.abc import Callable
from typing import Any, NamedTuple
from urllib.parse import unquote

# WCVS 2.0.0's endings, in its order. Each name in them, nonexistent and its number or robots, is written over (`paths`).
_MARKS = ("%0A", "%00", "%09", "%3B", "%23", "%3F", "%26", ";", "?", "&")
ENDINGS = (
    "/.css", "/nonexistent1.css", "/../nonexistent2.css", "/%2e%2e/nonexistent3.css", "%0Anonexistent4.css", "%00nonexistent5.css",
    "%09nonexistent6.css", "%3Bnonexistent7.css", "%23nonexistent8.css", "%3Fname=valnonexistent9.css", "%26name=valnonexistent10.css",
    ";nonexistent11.css", "?nonexistent12.css", "&nonexistent13.css",
    *(f"{mark}%2f%2e%2e%2fresources%2fnonexistent{n}.css" for n, mark in enumerate(_MARKS, 1)),
    *(mark + "%2f%2e%2e" * 14 + "%2frobots.txt" for mark in _MARKS))
_NAME = re.compile(r"nonexistent[0-9]+|robots")
# Letters that spell no word, so the drawn one means nothing to a filter or a reader.
LETTERS = "bcdfghjklmnpqrstvwxz"
WORD_LENGTH = 8
# Where a cache may cut a path: at nothing; at a semicolon, a hash, a question mark, a space, a decoded zero byte or a line break; or
# at a tab and an ampersand too.
_CUTS = (r"(?!)", r"[;#? \x00\r\n]", r"[;#? \x00\r\n\t&]")
# How many endings at most are asked for once before the same ones are asked for again, so the wait between is shared, and how many
# seconds past that wait the second asking may come and still be a clean word: a cache may have dropped a copy by then.
AT_ONCE = 8
LATE = 5.0
# How often one clean path is asked for once more, and which: the plainest ending, a file's name in the site's own folder.
AGAIN = 4
PLAINEST = 2
# The largest page and the most pieces compared, since both are the target's to choose.
MAX_PAGE = 2 * 1024 * 1024
MAX_PIECES = 10_000
_PIECE = re.compile(rb"<[^<\n]*\n?|[^<\n]*\n|[^<\n]+")

# What the check could do with the page: ask for the endings, or not, and why.
ASKED, PAGE_KEPT, PAGE_REFUSED, PAGE_OTHER, PAGE_UNANSWERED = "asked", "page_kept", "page_refused", "page_other", "page_unanswered"
PAGE_WORDS = (ASKED, PAGE_KEPT, PAGE_REFUSED, PAGE_OTHER, PAGE_UNANSWERED)
# How each ending ended. `not_kept` alone is a clean answer.
FOUND, KEPT, NOT_KEPT, UNTOLD, FIRST_HIT, REFUSED, UNANSWERED, UNSENT = (
    "found", "kept", "not_kept", "untold", "first_hit", "refused", "unanswered", "unsent")
FORM_WORDS = (FOUND, KEPT, NOT_KEPT, UNTOLD, FIRST_HIT, REFUSED, UNANSWERED, UNSENT)
# The sign that failed for each ending of `kept`.
CHANGED, STATUS, TYPE, NOT_PAGE, THIN, LARGE, PAGE_GONE = "changed", "status", "type", "not_page", "thin", "large", "page_gone"
SIGNS = (CHANGED, STATUS, TYPE, NOT_PAGE, THIN, LARGE, PAGE_GONE)


class Answer(NamedTuple):
    """One whole answer: its status, its media type in lower case with no parameter, its body with the transfer coding off, or None
    for one over MAX_PAGE, whether a cache header says that it is a copy, whether there was a cache header at all, its Date header, and
    whether a cache header says that this answer is stored now."""

    status: int
    media: str
    body: bytes | None
    hit: bool
    told: bool
    date: str | None = None
    stored: bool = False


Ask = Callable[[str], "Answer | None"]


def drawn() -> str:
    """The run's word."""
    return "".join(secrets.choice(LETTERS) for _ in range(WORD_LENGTH))


def paths(word: str) -> list[str]:
    """The path of each ending, in ENDINGS' order: the word and the ending's number before it, and in place of each name in it."""
    return [f"/{word}{n:02d}" + _NAME.sub(f"{word}{n:02d}", ending) for n, ending in enumerate(ENDINGS, 1)]


def readings(path: str) -> list[str]:
    """What the path may become in a cache that decodes it twice, takes a backslash for a slash, cuts it (_CUTS) and folds its dots."""
    plain = unquote(unquote(path)).replace("\\", "/")
    found = []
    for cut in _CUTS:
        kept: list[str] = []
        for part in re.split(cut, plain, maxsplit=1)[0].split("/"):
            if part == "..":
                kept = kept[:-1]
            elif part not in ("", "."):
                kept.append(part)
        found.append("/" + "/".join(kept))
    return found


def safe(path: str, own: str) -> bool:
    """Whether the ending's own word, the run's and its number, is left in the path however a cache reads it."""
    return all(own in read for read in readings(path))


def pieces(body: bytes) -> list[bytes]:
    """The body cut before each < and after each line end; joined they are the body."""
    return _PIECE.findall(body)


def shared(a: list[bytes], b: list[bytes]) -> list[bytes]:
    """The longest row of pieces both hold in the same order, by Hyyro's bit rows: one number of len(a) bits for each piece of b, so
    the target's page decides neither the time nor the memory past MAX_PIECES."""
    if a == b:
        return a
    where: dict[bytes, int] = {}
    for i, piece in enumerate(a):
        where[piece] = where.get(piece, 0) | 1 << i
    full = (1 << len(a)) - 1
    row, rows = full, []
    for piece in b:
        same = row & where.get(piece, 0)
        row = (row + same | row - same) & full
        rows.append(row)
    found, col, line = [], len(a), len(b)
    while col and line:
        if rows[line - 1] >> col - 1 & 1:
            col -= 1
            continue
        line -= 1
        if line and not rows[line - 1] >> col - 1 & 1:
            continue
        col -= 1
        found.append(a[col])
    return found[::-1]


def stands(page: list[bytes], answer: list[bytes], word: bytes) -> int | None:
    """How many bytes of the page's shared pieces stand in the answer as they are, when every one stands there in its order or has a
    piece that holds the word in its place; None when one has neither."""
    whole, at = 0, 0
    for piece in page:
        while at < len(answer) and answer[at] != piece and word not in answer[at]:
            at += 1
        if at == len(answer):
            return None
        whole += len(piece) if answer[at] == piece else 0
        at += 1
    return whole


class Page:
    """The page, from its three answers: what all of them hold, and what an ending's kept answer has to be."""

    def __init__(self, answers: list[Answer | None], word: str) -> None:
        self.word, self.first = word.encode("ascii"), answers[0]
        bodies = [a.body for a in answers if a is not None and a.body is not None]
        self.changes = len(bodies) == len(answers) == len(set(bodies))  # no two of the page's own answers are alike
        self.shared: list[bytes] = []
        self.size = 0
        self.lacks: str | None = None  # the sign every kept answer fails by, when the page itself gives nothing to compare
        whole = [a for a in answers if a is not None and self.first is not None and (a.status, a.media) == (self.first.status, self.first.media)]
        if len(whole) != len(answers) or any(a.hit for a in whole):
            self.lacks = PAGE_GONE
            return
        cut = [pieces(a.body) if a.body is not None else None for a in whole]
        if any(one is None or len(one) > MAX_PIECES for one in cut):
            self.lacks = LARGE
            return
        self.shared, *rest = [one for one in cut if one is not None]
        for one in rest:
            self.shared = shared(self.shared, one)
        self.size = max(len(a.body or b"") for a in whole)
        if 2 * sum(map(len, self.shared)) < self.size:
            self.lacks = THIN

    def sign(self, first: Answer, second: Answer) -> str | None:
        """The sign an answer the cache kept fails by, or None when it is the page."""
        assert self.first is not None
        if first.body is None or second.body is None:
            return LARGE
        if (first.status, first.media, first.body) != (second.status, second.media, second.body):
            return CHANGED
        if first.status != self.first.status:
            return STATUS
        if first.media != self.first.media:
            return TYPE
        if self.lacks is not None:
            return self.lacks
        cut = pieces(first.body)
        if len(cut) > MAX_PIECES:
            return LARGE
        whole = stands(self.shared, cut, self.word)
        return None if whole is not None and 2 * whole >= self.size else NOT_PAGE


def _one(first: Answer, second: Answer) -> bool:
    """Whether two answers, asked for seconds apart, are one by their Date header."""
    return first.date is not None and first.date == second.date


def _ended(first: Answer | None, second: Answer | None, late: bool, page: Page, blocks: frozenset[int]) -> tuple[str, str | None]:
    """How one ending ended, and for a kept answer the sign that failed."""
    if first is None or second is None:
        return UNANSWERED, None
    if first.status in blocks or second.status in blocks:
        return REFUSED, None
    if first.hit:
        return FIRST_HIT, None  # nobody asked for this path before, so the header cannot be believed
    if second.hit:
        sign = page.sign(first, second)
        return (FOUND, None) if sign is None else (KEPT, sign)
    # A cache may hand on the header it stored with the copy, or say nothing.
    copied = page.changes and page.sign(first, second) is None
    clean = second.told and not late and not copied and not _one(first, second) and not first.stored and not second.stored
    return (NOT_KEPT if clean else UNTOLD), None


def _shows_later(ask: Ask, path: str, gap: float, seen: list[Answer | None], blocks: frozenset[int]) -> bool:
    """Whether any of AGAIN more answers for a path that looked clean is a copy, or is missing or refused, so that nobody can tell."""
    now: list[Answer | None] = []
    for n in range(AGAIN):
        if n in (0, AGAIN // 2):
            # For a cache that stores a moment after it answers, and so that no answer shares its second with one it is held against.
            time.sleep(gap)
            seen, now = [*seen, *now], []
        answer = ask(path)
        if answer is None or answer.status in blocks or answer.hit or answer.stored or not answer.told or any(old is not None and _one(old, answer) for old in seen):
            return True
        now.append(answer)
    return False


def _twice(ask: Ask, some: list[str], gap: float) -> list[tuple[Answer | None, Answer | None, bool]]:
    """Each path asked for once, then each again, no sooner than `gap` seconds after its first answer, and whether that was LATE. One that
    gave no answer is not asked for again."""
    once, when = [], []
    for path in some:
        once.append(ask(path))
        when.append(time.monotonic())
    pairs = []
    for path, first, then in zip(some, once, when, strict=True):
        wait = then + gap - time.monotonic()
        if first is not None and wait > 0:
            time.sleep(wait)
        late = time.monotonic() - then > gap + LATE
        pairs.append((first, ask(path) if first is not None else None, late))
    return pairs


def check(ask: Ask, word: str, gap: float, blocks: frozenset[int], at_once: int = AT_ONCE, begins: Callable[[], None] = lambda: None) -> dict[str, Any]:
    """The whole check: `word`, the run's; `page`, one of PAGE_WORDS; and, when the endings were asked for, `forms`, the numbers of the
    endings under each of FORM_WORDS, and `signs`, how many kept answers failed by each. `ask` gives the whole answer to one
    GET of a path, or None; `blocks` are the statuses by which a target or a filter refuses; `at_once` is lower where the rate
    would make the second asking late; `begins` is called once, before the first ending is asked for."""
    (first, second, _), = _twice(ask, ["/"], gap)
    said: dict[str, Any] = {"word": word, "page": ASKED}
    if first is None or second is None:
        return {**said, "page": PAGE_UNANSWERED}
    if first.status in blocks or second.status in blocks:
        return {**said, "page": PAGE_REFUSED}
    if first.hit or second.hit or first.stored or second.stored or _one(first, second):
        return {**said, "page": PAGE_KEPT}
    if first.status != 200 or not first.body or not second.body or len(pieces(first.body)) > MAX_PIECES:
        return {**said, "page": PAGE_OTHER}
    begins()
    asked = list(enumerate(paths(word), 1))
    sent = [(n, path) for n, path in asked if safe(path, f"{word}{n:02d}")]
    pairs: dict[int, tuple[Answer | None, Answer | None, bool]] = {}
    for at in range(0, len(sent), at_once):
        some = sent[at:at + at_once]
        pairs.update(zip((n for n, _ in some), _twice(ask, [path for _, path in some], gap), strict=True))
    page = Page([first, second, ask("/")], word)
    forms: dict[str, list[int]] = {name: [] for name in FORM_WORDS}
    signs = dict.fromkeys(SIGNS, 0)
    for n, _ in asked:
        ended, sign = _ended(*pairs[n], page, blocks) if n in pairs else (UNSENT, None)
        forms[ended].append(n)
        if sign is not None:
            signs[sign] += 1
    clean = forms[NOT_KEPT]
    if clean:
        n = PLAINEST if PLAINEST in clean else clean[0]
        if _shows_later(ask, dict(asked)[n], gap, list(pairs[n][:2]), blocks):
            forms[UNTOLD], forms[NOT_KEPT] = sorted(forms[UNTOLD] + clean), []
    return {**said, "forms": forms, "signs": signs}
