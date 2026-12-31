"""Knight's own cache deception check (containers/wcvs/deception.py), judged against small sites and caches made here.

A site answers a path with a page, a cache in front of it keeps some answers under a key of its own, and the check asks through
one function. No test opens a connection or waits: the clock is a stand-in the check's own sleeps move. How the wrapper asks, and
what the report says of it, is in tests/test_wcvs.py and tests/test_report.py; what the parser and the record keep is held here.
"""

from __future__ import annotations

import itertools
import json
import random
from collections.abc import Callable
from pathlib import Path

import pytest

import imagescript

from knight import asked, parse, parsers

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/wcvs" / "deception.py"
WORD = "kwzqbcdf"
BLOCKS = frozenset({401, 403, 407, 429, 502, 503, 504})
GAP = 2.0
ALL = list(range(1, 35))


class Clock:
    def __init__(self) -> None:
        self.now, self.slept = 100.0, 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.slept += seconds


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def deception(monkeypatch, clock):
    mod = imagescript.load(SCRIPT)
    monkeypatch.setattr(mod, "time", clock)
    return mod


def page(token: str = "", words: str = "An ordinary page anybody may read.", own: str = "/") -> bytes:
    notices = "".join(f"<li>{words} Notice {n}.</li>\n" for n in range(6))
    return (f'<html><head><link rel="canonical" href="https://shop.test{own}"></head><body>\n<ul>\n{notices}</ul>\n<p>{token}</p></body></html>\n').encode()


def a_file(path: str) -> bool:
    """What an ordinary rule keeps: a path that ends like a style sheet or a text file, before any query."""
    return path.partition("?")[0].endswith((".css", ".txt"))


class Site:
    """An origin and the cache before it. `origin` gives (status, media type, body) for a path; the cache keeps what `keeps` says under
    `key`, may serve it `late` seconds after, and `edge` writes into every answer that leaves it."""

    def __init__(self, deception, clock, origin: Callable[[str], tuple[int, str, bytes]], keeps: Callable[[str], bool] = a_file,
                 key: Callable[[str], str] = lambda path: path, late: float = 0.0, tells: bool = True, edge: Callable[[bytes], bytes] = lambda body: body) -> None:
        self.answer, self.clock, self.origin = deception.Answer, clock, origin
        self.keeps, self.key, self.late, self.tells, self.edge = keeps, key, late, tells, edge
        self.held: dict[str, tuple[float, tuple[int, str, bytes]]] = {}
        self.asked: list[str] = []

    def ask(self, path: str):
        self.asked.append(path)
        self.clock.now += 0.01
        key = self.key(path)
        if key in self.held and self.held[key][0] <= self.clock.now:
            (status, media, body), hit = self.held[key][1], True
        else:
            (status, media, body), hit = self.origin(path), False
            if self.keeps(path):
                self.held.setdefault(key, (self.clock.now + self.late, (status, media, body)))
        return self.answer(status, media, self.edge(body), hit and self.tells, self.tells)


def changing(own_address: bool = False) -> Callable[[str], tuple[int, str, bytes]]:
    """An origin that answers every path with its front page, which holds a new token each time and, with `own_address`, the path asked for."""
    count = itertools.count(1)
    return lambda path: (200, "text/html", page(f"token {next(count):032d}", own=path if own_address else "/"))


def check(deception, site: Site):
    return deception.check(site.ask, WORD, GAP, BLOCKS)


def ended(said, word: str) -> list[int]:
    return said["forms"][word]


# --- the paths --------------------------------------------------------------------------------------------------------------


def test_every_ending_keeps_its_own_word_however_a_cache_reads_its_path_and_no_two_share_a_name(deception):
    assert len(deception.ENDINGS) == len(set(deception.ENDINGS)) == 34 == parse.DECEPTION_ENDINGS
    paths = deception.paths(WORD)
    seen: dict[str, int] = {}
    for n, path in enumerate(paths, 1):
        assert path.startswith(f"/{WORD}{n:02d}") and path.isascii() and " " not in path and "nonexistent" not in path and "robots" not in path
        assert deception.safe(path, f"{WORD}{n:02d}"), path
        for read in deception.readings(path):
            assert seen.setdefault(read, n) == n, (read, n, seen[read])
    assert paths[0] == f"/{WORD}01/.css" and paths[7] == f"/{WORD}08%3B{WORD}08.css" and paths[24].endswith(f"%2f{WORD}25.txt")


def test_the_scanners_own_paths_would_reach_the_front_page_and_the_real_robots_file(deception):
    # Why the word stands before the ending too: without it a cache that cuts or folds reads another visitor's path.
    assert [n for n, ending in enumerate(deception.ENDINGS, 1) if "/" in deception.readings("/" + ending.removeprefix("/"))] != []
    assert "/robots.txt" in deception.readings("/" + deception.ENDINGS[-1])
    assert not deception.safe(f"/;{WORD}12.css", f"{WORD}12") and not deception.safe(f"/%253B{WORD}08.css", f"{WORD}08")
    assert not deception.safe(f"/{WORD}01/..%5c..%5crobots.txt", f"{WORD}01")


def test_the_word_is_drawn_anew_and_in_the_form_the_parser_takes(deception):
    drawn = {deception.drawn() for _ in range(50)}
    assert len(drawn) == 50 and all(parse.DECEPTION_WORD.fullmatch(word) for word in drawn)


def test_the_words_are_the_parsers(deception):
    assert deception.PAGE_WORDS == parse.DECEPTION_PAGE and deception.FORM_WORDS == parse.DECEPTION_FORMS and deception.SIGNS == parse.DECEPTION_SIGNS


# --- what is found ------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("own_address", [False, True])
def test_a_page_that_changes_and_is_kept_under_a_files_name_is_found(deception, clock, own_address):
    site = Site(deception, clock, changing(own_address))
    said = check(deception, site)
    files = [n for n, path in enumerate(deception.paths(WORD), 1) if a_file(path)]
    assert said["word"] == WORD and said["page"] == "asked"
    assert ended(said, "found") == files and ended(said, "not_kept") == [n for n in ALL if n not in files] and len(files) > 25
    # Each path twice, one of the clean ones four times more, and the page three times.
    clean = ended(said, "not_kept")[0]
    assert len(site.asked) == 75 and site.asked[:2] == ["/", "/"] and site.asked[70] == "/" and site.asked[71:] == [deception.paths(WORD)[clean - 1]] * 4


def test_a_page_that_never_changes_is_found_byte_for_byte(deception, clock):
    said = check(deception, Site(deception, clock, lambda path: (200, "text/html", page())))
    assert ended(said, "found") and not any(said["signs"].values())


def test_a_page_on_one_line_is_told_apart_by_its_tags(deception, clock):
    count = itertools.count(1)
    said = check(deception, Site(deception, clock, lambda path: (200, "text/html", page(f"token {next(count):032d}").replace(b"\n", b""))))
    assert ended(said, "found") and not any(said["signs"].values())


def test_nothing_of_the_check_lies_under_a_path_a_visitor_asks_for(deception, clock):
    # A cache that folds and cuts each path before it keys it, at every one of the readings, and drops the query.
    for at in range(3):
        site = Site(deception, clock, changing(), key=lambda path, at=at: deception.readings(path)[at], keeps=lambda path: path != "/")
        check(deception, site)
        assert site.held and all(WORD in key for key in site.held), sorted(site.held)


# --- what is not called found, and never clean ----------------------------------------------------------------------------------


def test_a_front_page_the_cache_keeps_ends_the_check_after_two_requests(deception, clock):
    site = Site(deception, clock, lambda path: (200, "text/html", page()), keeps=lambda path: True)
    assert check(deception, site) == {"word": WORD, "page": "page_kept"} and site.asked == ["/", "/"]


def test_a_cache_that_stores_a_second_late_is_waited_for(deception, clock):
    late = Site(deception, clock, lambda path: (200, "text/html", page()), keeps=lambda path: True, late=1.0)
    assert check(deception, late)["page"] == "page_kept"
    said = check(deception, Site(deception, clock, changing(), late=1.0))
    assert ended(said, "found")
    # The wait is shared: some paths once, then the same again.
    assert clock.slept < 4 * GAP + 6 * GAP


def test_one_fixed_page_for_every_unknown_path_is_kept_and_not_the_page(deception, clock):
    count = itertools.count(1)

    def origin(path):
        return (200, "text/html", page(f"token {next(count)}") if path == "/" else page(words="Nothing lives here, look elsewhere."))

    said = check(deception, Site(deception, clock, origin))
    assert ended(said, "found") == [] and len(ended(said, "kept")) == said["signs"]["not_page"] > 25


def test_a_not_found_frame_that_writes_the_path_everywhere_is_not_the_page(deception, clock):
    # Each piece holds the drawn word, so each could stand in for one of the page's; the page's own bytes are missing all the same.
    def origin(path):
        return (200, "text/html", page() if path == "/" else f"<p>{path}</p>\n".encode() * 60)

    said = check(deception, Site(deception, clock, origin))
    assert ended(said, "found") == [] and said["signs"]["not_page"] > 25


@pytest.mark.parametrize(("status", "media", "sign"), [(404, "text/html", "status"), (200, "text/plain", "type")])
def test_a_kept_answer_of_another_status_or_type_is_not_the_page(deception, clock, status, media, sign):
    said = check(deception, Site(deception, clock, lambda path: (200, "text/html", page()) if path == "/" else (status, media, page())))
    assert ended(said, "found") == [] and said["signs"][sign] == len(ended(said, "kept")) > 25


def test_an_edge_that_writes_into_each_answer_leaves_a_kept_path_unsettled(deception, clock):
    count = itertools.count(1)
    said = check(deception, Site(deception, clock, lambda path: (200, "text/html", page()), edge=lambda body: body + f"<!-- {next(count)} -->".encode()))
    assert ended(said, "found") == [] and said["signs"]["changed"] == len(ended(said, "kept")) > 25


def test_a_clock_that_turns_after_the_pages_first_two_answers_hides_nothing(deception, clock):
    site = Site(deception, clock, lambda path: (200, "text/html", page(f"{int(clock.now - 100) // 3} minutes")))
    assert ended(check(deception, site), "found")


def test_a_page_that_shares_too_little_with_itself_settles_nothing(deception, clock):
    count = itertools.count(1)
    said = check(deception, Site(deception, clock, lambda path: (200, "text/html", b"<html>\n" + f"<p>{next(count):060d}</p>\n".encode() * 50)))
    assert ended(said, "found") == [] and said["signs"]["thin"] == len(ended(said, "kept")) > 25


def test_a_front_page_that_ends_otherwise_than_it_began_settles_nothing(deception, clock):
    site = Site(deception, clock, lambda path: (500 if path == "/" and len(site.asked) > 2 else 200, "text/html", page()))
    said = check(deception, site)
    assert ended(said, "found") == [] and said["signs"]["page_gone"] == len(ended(said, "kept")) > 25


def test_an_answer_too_large_to_compare_settles_nothing(deception, clock):
    site = Site(deception, clock, changing())
    said = deception.check(lambda path: site.ask(path) if path == "/" else site.ask(path)._replace(body=None), WORD, GAP, BLOCKS)
    assert ended(said, "found") == [] and said["signs"]["large"] == len(ended(said, "kept")) > 25
    whole = deception.Answer(200, "text/html", None, False, True)
    assert deception.Page([whole] * 3, WORD).lacks == "large"


def test_a_first_answer_that_says_hit_cannot_be_believed(deception, clock):
    site = Site(deception, clock, changing())
    said = deception.check(lambda path: site.ask(path)._replace(hit=path != "/"), WORD, GAP, BLOCKS)
    assert ended(said, "first_hit") == ALL


def test_a_cache_that_says_nothing_is_never_called_clean(deception, clock):
    assert ended(check(deception, Site(deception, clock, changing(), tells=False)), "untold") == ALL


def test_a_copy_that_comes_with_a_header_of_a_miss_is_known_by_the_page_that_should_have_changed(deception, clock):
    site = Site(deception, clock, changing())
    said = deception.check(lambda path: site.ask(path)._replace(hit=False, told=True), WORD, GAP, BLOCKS)
    files = [n for n, path in enumerate(deception.paths(WORD), 1) if a_file(path)]
    assert ended(said, "untold") == files and ended(said, "not_kept") == [n for n in ALL if n not in files]
    # A site's own fixed answer to an unknown path is no copy by that sign.
    count = itertools.count(1)
    plain = Site(deception, clock, lambda path: (200, "text/html", page(f"{next(count)}")) if path == "/" else (404, "text/html", b"<p>none</p>"), keeps=lambda path: False)
    assert ended(check(deception, plain), "not_kept") == ALL


def turned(deception, clock, hits: Callable[[int], bool]):
    """The site of a page that never changes whose cache says hit for the askings of one path that `hits` names, counted from 1."""
    count: dict[str, int] = {}

    def ask(path):
        clock.now += 0.01
        count[path] = count.get(path, 0) + 1
        return deception.Answer(200, "text/html", page(), path != "/" and hits(count[path]), True)

    return ask


@pytest.mark.parametrize("hits", [lambda n: n > 2, lambda n: n > 3, lambda n: n > 5, lambda n: n > 2 and n % 2 == 1],
                         ids=["from the third asking", "from the fourth", "from the sixth", "two machines in turn"])
def test_a_cache_that_shows_itself_only_later_leaves_no_path_clean(deception, clock, hits):
    said = deception.check(turned(deception, clock, hits), WORD, GAP, BLOCKS)
    assert ended(said, "untold") == ALL and ended(said, "not_kept") == []


def test_what_six_askings_cannot_show_reads_as_clean_and_the_pages_say_so(deception, clock):
    assert ended(deception.check(turned(deception, clock, lambda n: n > 6), WORD, GAP, BLOCKS), "not_kept") == ALL


@pytest.mark.parametrize("change", [{"date": "Wed, 30 Dec 2026 10:00:00 GMT"}, {"stored": True}], ids=["one date for both", "a cache that says it stores it"])
def test_a_page_that_never_changes_is_not_clean_when_its_answers_are_one_or_are_stored(deception, clock, change):
    ask = turned(deception, clock, lambda n: False)
    assert ended(deception.check(lambda path: ask(path) if path == "/" else ask(path)._replace(**change), WORD, GAP, BLOCKS), "untold") == ALL
    # On the front page itself the same says that the cache keeps it.
    assert deception.check(lambda path: ask(path)._replace(**change), WORD, GAP, BLOCKS)["page"] == "page_kept"


@pytest.mark.parametrize("change", [{"date": "Wed, 30 Dec 2026 10:00:00 GMT"}, {"stored": True}, {"told": False}], ids=["one date", "stored", "no cache header"])
def test_one_path_whose_answers_leave_a_doubt_is_the_one_that_is_not_clean(deception, clock, change):
    ask, odd = turned(deception, clock, lambda n: False), deception.paths(WORD)[6]
    said = deception.check(lambda path: ask(path)._replace(**(change if path == odd else {})), WORD, GAP, BLOCKS)
    assert ended(said, "untold") == [7] and ended(said, "not_kept") == [n for n in ALL if n != 7]


def test_a_clean_path_of_the_last_few_shares_no_second_with_its_next_asking(deception, clock):
    # Only the last ending is not kept, so it was asked for a moment before it is asked again; a Date header counts whole seconds.
    paths = deception.paths(WORD)
    site = Site(deception, clock, changing(), keeps=lambda path: path in paths[:-1])
    said = deception.check(lambda path: site.ask(path)._replace(date=str(int(clock.now))), WORD, GAP, BLOCKS)
    assert ended(said, "not_kept") == [34] and len(ended(said, "found")) == 33


def test_answers_with_two_dates_stay_clean(deception, clock):
    ask = turned(deception, clock, lambda n: False)
    assert ended(deception.check(lambda path: ask(path)._replace(date=f"{clock.now}"), WORD, GAP, BLOCKS), "not_kept") == ALL


def test_a_missing_answer_among_the_later_askings_leaves_no_path_clean(deception, clock):
    ask, count = turned(deception, clock, lambda n: False), []

    def ask_once_less(path):
        count.append(path)
        return None if count.count(path) == 6 and path != "/" else ask(path)

    assert ended(deception.check(ask_once_less, WORD, GAP, BLOCKS), "untold") == ALL


@pytest.mark.parametrize(("change", "from_asking"), [({"status": 403}, 4), ({"status": 429}, 6), ({"date": "one"}, 4)], ids=["refused", "too many", "one date across the wait"])
def test_a_later_asking_that_is_refused_or_is_an_earlier_one_leaves_no_path_clean(deception, clock, change, from_asking):
    ask, count = turned(deception, clock, lambda n: False), []

    def answer(path):
        count.append(path)
        later = path != "/" and count.count(path) >= from_asking
        return ask(path)._replace(**{"date": f"{clock.now}", **(change if later else {})})

    assert ended(deception.check(answer, WORD, GAP, BLOCKS), "untold") == ALL


def test_a_front_page_too_large_to_compare_ends_the_check_before_a_path_is_asked_for(deception, clock, monkeypatch):
    began: list[int] = []
    big = Site(deception, clock, changing())
    assert deception.check(lambda path: big.ask(path)._replace(body=None), WORD, GAP, BLOCKS, begins=lambda: began.append(1))["page"] == "page_other"
    monkeypatch.setattr(deception, "MAX_PIECES", 10)
    assert deception.check(big.ask, WORD, GAP, BLOCKS, begins=lambda: began.append(1))["page"] == "page_other" and began == [] and len(big.asked) == 4


def test_a_second_asking_that_comes_late_is_no_clean_word(deception, clock):
    slow = Site(deception, clock, changing(), keeps=lambda path: False)

    def ask(path):
        clock.now += 1.5
        return slow.ask(path)

    assert ended(deception.check(ask, WORD, GAP, BLOCKS), "not_kept") != ALL
    assert ended(deception.check(ask, WORD, GAP, BLOCKS, at_once=2), "not_kept") == ALL


def test_a_cache_that_keeps_nothing_is_clean(deception, clock):
    assert ended(check(deception, Site(deception, clock, changing(), keeps=lambda path: False)), "not_kept") == ALL


@pytest.mark.parametrize("status", [403, 429, 503])
def test_a_refused_path_is_refused_and_not_clean(deception, clock, status):
    said = check(deception, Site(deception, clock, lambda path: (200 if path == "/" else status, "text/html", page())))
    assert ended(said, "refused") == ALL


@pytest.mark.parametrize(("status", "body", "word"), [(403, page(), "page_refused"), (404, page(), "page_other"), (200, b"", "page_other")])
def test_a_front_page_that_is_no_page_ends_the_check(deception, clock, status, body, word):
    site = Site(deception, clock, lambda path: (status, "text/html", body), keeps=lambda path: False)
    assert check(deception, site) == {"word": WORD, "page": word} and len(site.asked) == 2


def test_an_unanswered_path_is_asked_once_and_not_clean(deception, clock):
    site = Site(deception, clock, changing())
    said = deception.check(lambda path: site.ask(path) if path == "/" else site.asked.append(path), WORD, GAP, BLOCKS)
    assert ended(said, "unanswered") == ALL and len(site.asked) == 2 + 34 + 1
    assert deception.check(lambda path: None, WORD, GAP, BLOCKS) == {"word": WORD, "page": "page_unanswered"}


def test_an_ending_that_loses_its_word_is_never_sent(deception, clock, monkeypatch):
    monkeypatch.setattr(deception, "paths", lambda word: [f"/;{word}{n:02d}.css" if n == 5 else f"/{word}{n:02d}.css" for n in ALL])
    site = Site(deception, clock, changing())
    said = check(deception, site)
    assert ended(said, "unsent") == [5] and not any(path.startswith("/;") for path in site.asked)


# --- the comparing ---------------------------------------------------------------------------------------------------------------


def plain_length(a: list[bytes], b: list[bytes]) -> int:
    row = [0] * (len(b) + 1)
    for x in a:
        last = 0
        for j, y in enumerate(b, 1):
            row[j], last = (last + 1 if x == y else max(row[j], row[j - 1])), row[j]
    return row[-1]


def within(short: list[bytes], long: list[bytes]) -> bool:
    left = iter(long)
    return all(any(piece == other for other in left) for piece in short)


def test_the_shared_pieces_are_the_longest_row_both_hold_in_order(deception):
    rng = random.Random(7)
    for _ in range(400):
        a, b = ([rng.choice([b"a", b"b", b"c", b"d"]) for _ in range(rng.randrange(12))] for _ in range(2))
        got = deception.shared(a, b)
        assert within(got, a) and within(got, b) and len(got) == plain_length(a, b), (a, b, got)


def test_the_pieces_joined_are_the_body(deception):
    for body in (b"", b"<", b"\n\n", b"a<b\nc", b"<<\n<", page("x"), page("x").replace(b"\n", b""), bytes(range(256)) * 3):
        assert b"".join(deception.pieces(body)) == body


# --- the parser and the record ----------------------------------------------------------------------------------------------------


ORIGIN = "http://edge.lab.test:8080/"
COUNTS = {"forwarded": 71, "upstream_failed": 0, "refused": dict.fromkeys(parse.WCVS_REFUSALS, 0)}
REPORT = json.loads((ROOT / "tests/fixtures/wcvs/lab.json").read_text(encoding="utf-8"))


def seen(**ended: list[int]) -> dict:
    forms = {word: ended.get(word, []) for word in parse.DECEPTION_FORMS}
    forms["not_kept"] = [n for n in ALL if not any(n in rows for rows in ended.values())]
    return {"word": WORD, "page": "asked", "forms": forms, "signs": {**dict.fromkeys(parse.DECEPTION_SIGNS, 0), "changed": len(ended.get("kept", []))}}


def printed(own: dict, run: dict | None) -> bytes:
    doc = {"knight_deception": {"url": ORIGIN, **own}, "knight_proxy": COUNTS}
    return json.dumps({**doc, "knight_run": run} if run is not None else {"knight_deception": doc["knight_deception"], **REPORT}).encode()


def test_a_report_from_before_the_check_parses_as_it_did():
    # The recorded one, which holds no result for WCVS's own deception test: the page was cached, so WCVS left it out.
    data = json.dumps(REPORT).encode()
    assert parse.wcvs_summarized_v1(data)["summary"] == {} and [r["technique"] for r in parse.wcvs_json_v1(data)] == list(parse.WCVS_TECHNIQUES.values())[1:]


def test_what_the_check_found_goes_into_the_record_of_its_technique_alone():
    plain, both = parse.wcvs_json_v1(json.dumps(REPORT).encode()), parse.wcvs_summarized_v1(printed(seen(found=[1, 4]), None))
    first, *rest = both["records"]
    assert rest == plain and first == {**plain[0], "technique": "deception", "vulnerable": True, "error": False, "indicator": None, "checks": 2,
                                       **dict.fromkeys(("reflected", "status_changed", "length_changed", "void"), 0), "cached": 2}
    assert both["summary"] == {"deception": seen(found=[1, 4])}
    # A check that could not begin judged nothing, so it moves no record and is said beside them.
    kept = parse.wcvs_summarized_v1(printed({"word": WORD, "page": "page_kept"}, None))
    assert kept["records"] == plain and kept["summary"] == {"deception": {"word": WORD, "page": "page_kept"}}


@pytest.mark.parametrize("run", [{"no_key": True}, {"began": ["deception", "cookies"], "confirmed": {"deception": 0, "cookies": 1}}])
@pytest.mark.parametrize("found", [[], [2, 3]])
def test_a_run_with_no_report_holds_the_checks_one_record(run, found):
    both = parse.wcvs_summarized_v1(printed(seen(found=found), run))
    (record,) = both["records"]
    assert (record["technique"], record["vulnerable"], record["cached"], record["host"], record["port"]) == ("deception", bool(found), len(found), "edge.lab.test", 8080)
    assert both["summary"] == {**run, "deception": seen(found=found), "proxy_forwarded": 71, "proxy_upstream_failed": 0, "proxy_refused": COUNTS["refused"]}
    parsers.check_summary("wcvs_json_v1", both["summary"], both["records"])
    with pytest.raises(parse.ParseError, match="beside records of one"):
        parsers.check_summary("wcvs_json_v1", both["summary"], [])


@pytest.mark.parametrize("run", [None, {"no_key": True}])
@pytest.mark.parametrize("change", [{"vulnerable": False}, {"cached": 1}, {"technique": "cookies"}])
def test_a_summary_that_denies_its_record_is_refused(run, change):
    # As a hostile parser child could hand them back: the finding would be filed without the check's word, or the word without a finding.
    both = parse.wcvs_summarized_v1(printed(seen(found=[2, 3]), run))
    both["records"] = [{**r, **change} if r["technique"] == "deception" else r for r in both["records"]]
    with pytest.raises(parse.ParseError):
        parsers.check_summary("wcvs_json_v1", both["summary"], both["records"])


def test_a_record_that_claims_more_than_the_check_found_is_refused_where_no_scanner_ran():
    both = parse.wcvs_summarized_v1(printed(seen(), {"no_key": True}))
    with pytest.raises(parse.ParseError, match="do not agree"):
        parsers.check_summary("wcvs_json_v1", both["summary"], [{**both["records"][0], "vulnerable": True, "cached": 1}])


@pytest.mark.parametrize(("printed", "sent"), [("lab-deception.json", 71), ("lab-deception-six.json", 75)])
def test_what_the_built_image_printed_on_the_lab_is_the_planted_case(deception, printed, sent):
    """By hand on the lab's changing port, on a network with no way out (2026-12-30): the image before one clean path was asked for six
    times in all, and the image since."""
    both = parse.wcvs_summarized_v1((ROOT / "tests/fixtures/wcvs" / printed).read_bytes())
    own = both["summary"]["deception"]
    static = [n for n, path in enumerate(deception.paths(own["word"]), 1) if path.partition("?")[0].endswith(".css")]
    assert own["forms"]["found"] == static and len(static) == 22 and len(own["forms"]["not_kept"]) == 12 and both["summary"]["no_key"] is True
    (record,) = both["records"]
    assert (record["vulnerable"], record["cached"], record["host"], record["port"], record["proxy_forwarded"]) == (True, 22, "edge.lab.test", 8082, sent)


def broken(**changes) -> dict:
    return {**seen(kept=[1], found=[2]), **changes}


OFF_FORM = {
    "no-word": broken(word="lab-canary"), "a-vowel": broken(word="abcdefgh"), "page": broken(page="lab-canary"), "page-list": broken(page=["asked"]),
    "asked-and-no-forms": {"word": WORD, "page": "asked"}, "forms-not-asked": broken(page="page_kept"), "another-key": broken(more=1),
    "an-ending-twice": broken(forms={**seen(kept=[1], found=[2])["forms"], "found": [1, 2]}),
    "an-ending-missing": broken(forms={**seen(kept=[1], found=[2])["forms"], "found": []}),
    "out-of-order": broken(forms={**seen(kept=[1], found=[2, 3])["forms"], "found": [3, 2]}),
    "a-flag-for-a-number": broken(forms={**seen(kept=[], found=[1, 2])["forms"], "kept": [True], "found": [2]}),
    "a-word-of-no-form": broken(forms={**seen(kept=[1], found=[2])["forms"], "lab-canary": []}),
    "signs-too-many": broken(signs={**seen()["signs"], "changed": 2}), "sign-of-none": broken(signs={**seen()["signs"], "lab-canary": 1}),
    "a-list": [WORD], "null": None,
}


@pytest.mark.parametrize("own", OFF_FORM.values(), ids=OFF_FORM)
@pytest.mark.parametrize("run", [None, {"no_key": True}])
def test_a_word_of_the_checks_off_its_form_refuses_the_whole_output_and_is_not_quoted(own, run):
    doc = json.loads(printed(seen(), run))
    doc["knight_deception"] = {"url": ORIGIN, **own} if isinstance(own, dict) else own
    with pytest.raises(parse.ParseError) as refused:
        parse.wcvs_summarized_v1(json.dumps(doc).encode())
    assert "lab-canary" not in str(refused.value)


@pytest.mark.parametrize(("change", "words"), [
    ({"knight_run": {"no_key": 1}}, "one form"), ({"knight_run": {"no_key": True, "began": []}}, "one form"),
    ({"knight_deception": {"url": ORIGIN, "word": WORD, "page": "page_kept"}}, "nothing was tested"),
    ({"knight_run": {"refused": "cert_name", "opened": 0}}, "stands beside"), ({"websites": []}, "stands beside"),
    ({"knight_deception": {"url": "http://edge.lab.test:8080/admin", **seen()}}, "origin"), ({"knight_deception": seen()}, "names no origin"),
])
def test_the_wrappers_word_on_a_run_with_no_key_has_one_form(change, words):
    doc = {**json.loads(printed(seen(), {"no_key": True})), **change}
    with pytest.raises(parse.ParseError, match=words):
        parse.wcvs_summarized_v1(json.dumps(doc).encode())


def test_a_check_of_another_origin_than_the_reports_is_refused():
    doc = json.loads(printed(seen(), None))
    doc["knight_deception"]["url"] = "http://edge.lab.test:8081/"
    with pytest.raises(parse.ParseError, match="another origin"):
        parse.wcvs_summarized_v1(json.dumps(doc).encode())


@pytest.mark.parametrize(("note", "open_"), [
    ({"deception": seen(found=[1])}, False), ({"deception": seen()}, False), ({}, False), (None, False),
    *(({"deception": seen(**{word: [1]})}, True) for word in parse.DECEPTION_FORMS if word not in ("found", "not_kept")),
    *(({"deception": {"word": WORD, "page": word}}, True) for word in parse.DECEPTION_PAGE[1:]),
    ({"deception": seen(), "no_key": True}, True),
])
def test_a_run_is_whole_only_when_the_check_settled_every_path(note, open_):
    assert asked.scan_cut({"scan_run": note}) is open_
