"""parse.param_finder_v1, the reader of the one line Knight's own parameter finder prints (containers/param-finder/find.py), and the
finder's row in the catalog.

A page can steer what the finder sees, and one that took the finder over could print what it likes, so the parser holds
every part of the line to the rest. Each test failed before the commit that added it (piece 3): there
was no param_finder_v1 and no such row.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

from knight import parse, parsers

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "param_finder"
FOUND = json.loads((FIXTURES / "found.json").read_text(encoding="utf-8"))
NAMES = ["debug", "file", "next", "q"]


def line(doc) -> bytes:
    return (json.dumps(doc, separators=(",", ":")) + "\n").encode()


def changed(**over) -> dict:
    return {**copy.deepcopy(FOUND), **over}


def one(index: int = 0, **over) -> dict:
    """The found document with `over` set on the name at `index`."""
    doc = copy.deepcopy(FOUND)
    doc["found"][index].update(over)
    return doc


def refused(data: bytes) -> str:
    with pytest.raises(parse.ParseError) as why:
        parse.param_finder_v1(data)
    assert "lab-canary" not in str(why.value)
    return str(why.value).removeprefix("param-finder output").lstrip(": ")


@pytest.fixture(scope="module")
def find():
    spec = importlib.util.spec_from_file_location("param_finder_for_the_parser", ROOT / "containers/param-finder" / "find.py")
    mod = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[spec.name] = mod  # its dataclasses look their module up by name while it loads
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    yield mod
    del sys.modules[spec.name]


def test_param_finder_v1_reads_the_made_up_document():
    page, *names = parsers.parse("param_finder_v1", (FIXTURES / "found.json").read_bytes())
    run = {"scheme": "http", "host": "shop.lab.test", "port": 3000, "names": 6453, "requests": 268, "unresolved": 0}
    assert page == {"record": "page", "name": None, "changed": ["length", "body", "reflected"], "status": 200, "control_status": None,
                    "length": 59, "control_length": 60, **run}
    assert [one["name"] for one in names] == NAMES
    assert names[1] == {"record": "name", "name": "file", "changed": ["status", "type", "length", "body", "reflected"], "status": 500,
                        "control_status": 200, "length": 10, "control_length": 60, **run}
    assert all(tuple(record) == parse.PARAM_KEYS == tuple(parsers.REGISTRY["param_finder_v1"].fields) for record in (page, *names))


def test_a_page_that_honours_no_name_still_gives_its_own_record_with_the_counts():
    # The groups nothing explains stand on it, so a clean answer never hides them.
    [page] = parsers.parse("param_finder_v1", line({**json.loads((FIXTURES / "clean.json").read_text(encoding="utf-8")), "requests": 218, "unresolved": 3}))
    assert (page["record"], page["name"], page["changed"], page["names"], page["requests"], page["unresolved"]) == ("page", None, [], 6453, 218, 3)


@pytest.mark.parametrize("doc, words", [
    (changed(complete=False), "is of a run that did not try the whole list"), (changed(complete=1), "is of a run that did not try the whole list"),
    (changed(names=6452), "names is not a whole number from 6453 to 6453"), (changed(names=6453.0), "names is not a whole number from 6453 to 6453"),
    (changed(requests=211), "requests is not a whole number from 212 to 637"), (changed(requests=638), "requests is not a whole number from 212 to 637"),
    (changed(requests=223), "requests is fewer than its names and its unresolved groups take"),
    (changed(requests=255, unresolved=16), "requests is fewer than its names and its unresolved groups take"),
    (changed(unresolved=17), "unresolved is not a whole number from 0 to 16"), (changed(unresolved=True), "unresolved is not a whole number from 0 to 16"),
    ({**FOUND, "note": "lab-canary"}, "does not hold exactly the keys the finder writes, in its order"),
    ({key: FOUND[key] for key in reversed(FOUND)}, "does not hold exactly the keys the finder writes, in its order"),
    ({key: FOUND[key] for key in FOUND if key != "unresolved"}, "does not hold exactly the keys the finder writes, in its order"),
    (["lab-canary"], "does not hold exactly the keys the finder writes, in its order"),
    (changed(scheme="https"), "scheme is not http"), (changed(port=0), "port is not a whole number from 1 to 65535"),
    (changed(status=302), "status is not a whole number from 200 to 299"), (changed(status=403), "status is not a whole number from 200 to 299"),
    (changed(length=524289), "length is not a whole number from 0 to 524288"), (changed(length=-1), "length is not a whole number from 0 to 524288"),
    (changed(length=None), "length is not a whole number from 0 to 524288"), (changed(length="lab-canary"), "length is not a whole number from 0 to 524288"),
    ({key: FOUND[key] for key in FOUND if key != "length"}, "does not hold exactly the keys the finder writes, in its order"),
    (changed(control_length=524289), "control_length is not a whole number from 0 to 524288"), (changed(control_length=None), "control_length is not a whole number from 0 to 524288"),
    (changed(control_length=61), "the names do not agree on the page's own length"),
    (changed(random_name_changes=["body"]), "random names gave the page another length, and random_name_changes does not say so"),
    (changed(random_name_changes=["status"]), "random_name_changes is not a list of the words the finder has"),
    (changed(random_name_changes=["length"]), "random_name_changes does not name each change once, in order, a new length with a new body"),
    (changed(found={}), "found is not a list of at most 16 names"), (changed(found=[FOUND["found"][0]] * 17), "found is not a list of at most 16 names"),
    (changed(found=[FOUND["found"][0]] * 2), "found does not hold each name once, in order"),
    (changed(found=FOUND["found"][::-1]), "found does not hold each name once, in order"),
    (changed(found=["lab-canary"]), "name 1: does not hold exactly the keys the finder writes, in its order"),
    (one(value="lab-canary"), "name 1: does not hold exactly the keys the finder writes, in its order"),
    (changed(found=[{key: row[key] for key in reversed(row)} for row in FOUND["found"]]), "name 1: does not hold exactly the keys the finder writes, in its order"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_param_finder_v1_refuses_an_unfinished_run_an_unknown_key_and_a_line_out_of_its_form(doc, words):
    assert refused(line(doc)) == words


@pytest.mark.parametrize("over, count", [({}, 224), ({"unresolved": 16}, 256), ({"found": []}, 212), ({"found": []}, 637)])
def test_the_fewest_requests_its_names_and_groups_take_and_the_most_are_kept(over, count):
    assert parse.param_finder_v1(line(changed(**over, requests=count)))[0]["requests"] == count


@pytest.mark.parametrize("status", [599, 600, 999])
def test_a_status_past_599_is_a_change_like_any_other(status):
    # Python's http.client hands the finder any status up to 999, and some filters answer 999.
    assert parse.param_finder_v1(line(one(1, status=status)))[2]["status"] == status


def test_a_line_spelled_another_way_than_the_finder_prints_it_is_refused():
    data = line(FOUND)
    for bad in (data.replace(b'"port":3000', b'"port": 3000'), data.replace(b'"debug"', b'"d\\u0065bug"')):
        assert bad != data and refused(bad) == "is not spelled as the finder prints it"


@pytest.mark.parametrize("name", ["", "a" * 41, "lab canary", "a=b", "a&b", "caf\u00e9", "a\nb", "<b>", None, 7, ["debug"]])
def test_a_name_off_its_form_refuses_the_whole_line(name):
    assert refused(line(one(name=name))) == "name 1: name is not 1 to 40 letters, digits, dots, underscores, tildes or hyphens"


@pytest.mark.parametrize("host, kept", [
    ("shop.lab.test", True), ("192.0.2.10", True), ("2001:db8::7", True), ("a", True), ("shop.lab.7", True), ("192.0.2.010", True),
    ("Shop.lab.test", False), ("shop.lab.test.", False), ("my_app.lab.test", False), ("2001:DB8::7", False), ("2001:db8:0::7", False),
    ("fe80::1%lab-canary", False), ("[2001:db8::7]", False), ("a..b", False), ("-a.test", False), ("", False), ("a" * 64 + ".test", False), (None, False),
    ("shop.lab.test/lab-canary", False), ("lab-canary@shop.lab.test", False), ("a." * 126 + "ab", False),
])
def test_a_host_is_a_lower_case_name_or_an_address_in_its_one_form(host, kept):
    # A name with an underscore is none the gate lets a call have; one whose last label is a number is (gate.rego hostname).
    if kept:
        assert {record["host"] for record in parse.param_finder_v1(line(changed(host=host)))} == {host}
    else:
        assert refused(line(changed(host=host))) == "host is not a lower-case host name or an IP address"


@pytest.mark.parametrize("over, words", [
    ({"changed": []}, "changed names no change"), ({"changed": ["lab-canary"]}, "changed is not a list of the words the finder has"),
    ({"changed": "body"}, "changed is not a list of the words the finder has"), ({"changed": [["body"]]}, "changed is not a list of the words the finder has"),
    ({"changed": ["body", "length"]}, "changed does not name each change once, in order, a new length with a new body"),
    ({"changed": ["length", "length", "body"]}, "changed does not name each change once, in order, a new length with a new body"),
    ({"changed": ["length"]}, "changed does not name each change once, in order, a new length with a new body"),
    ({"status": 500}, "changed does not agree with the statuses or the lengths"), ({"changed": ["status", "length", "body"]}, "changed does not agree with the statuses or the lengths"),
    ({"length": 60}, "changed does not agree with the statuses or the lengths"), ({"changed": ["body"]}, "changed does not agree with the statuses or the lengths"),
    ({"control_status": 201, "status": 201}, "control_status is not the page's own status"),
    ({"status": 99}, "status is not a whole number from 100 to 999"), ({"status": 1000}, "status is not a whole number from 100 to 999"),
    ({"status": "200"}, "status is not a whole number from 100 to 999"),
    ({"length": 524289}, "length is not a whole number from 0 to 524288"), ({"length": -1}, "length is not a whole number from 0 to 524288"),
], ids=str)
def test_a_name_whose_words_and_numbers_disagree_refuses_the_whole_line(over, words):
    assert refused(line(one(**over))) == f"name 1: {words}"


def test_the_names_share_the_pages_one_length():
    assert refused(line(one(control_length=61))) == "the names do not agree on the page's own length"


def test_more_or_less_than_one_line_is_refused():
    data = line(FOUND)
    for bad in (b"", b"\n", data[:-1], data + data, data + b"\n", b" " + data, data[:-1] + b"\r\n"):
        assert refused(bad) == "is not one line", bad[:20]
    assert refused(b"\xef\xbb\xbf" + data) == "starts with a byte order mark"
    assert refused(b"\xff\n") == "is not UTF-8" and refused(b"{\n") == "is not JSON"
    assert refused(b" " * parse.PARAM_MAX_INPUT + b"\n") == f"is larger than {parse.PARAM_MAX_INPUT} bytes"
    assert "twice" in refused(data.replace(b'"port":3000', b'"port":3000,"port":3000'))


def test_no_text_of_a_reply_reaches_a_param_finder_record(find, monkeypatch, capsys):
    # The page says lab-canary in its body, in its content type, and in the address it sends the finder to.
    def said(args, target, seconds):
        hit = honours_debug(target)
        return find.Reply(302 if hit else 200, "text/lab-canary" if hit else "text/html", "/lab-canary" if hit else "", b"lab-canary" * (1 + hit), False)

    printed = finder_prints(find, monkeypatch, capsys, said)
    assert b"lab-canary" not in printed
    page, name = parse.param_finder_v1(printed)
    assert (name["name"], name["status"], name["changed"]) == ("debug", 302, ["status", "redirect", "type", "length", "body"])
    texts = {value for record in parse.param_finder_v1(line(FOUND)) for value in record.values() if isinstance(value, str)}
    assert texts == {"page", "name", "http", "shop.lab.test", *NAMES}


def honours_debug(target: str) -> bool:
    """Whether a request names debug itself. The list holds four more names that end in it, such as xdebug."""
    return "debug" in {pair.partition("=")[0] for pair in target.partition("?")[2].split("&")}


def finder_prints(find, monkeypatch, capsys, fetch, host="shop.lab.test") -> bytes:
    """What the finder prints for a page made of `fetch`, with its real word list and no request sent."""
    monkeypatch.setattr(find, "CACHE_WAIT", 0.0)
    monkeypatch.setattr(find, "fetch", fetch)
    assert find.main(["--address", "2001:db8::7", "--host", host, "--port", "80", "--scheme", "http", "--page", "/", "--rate", "100000", "--timeout", "900"]) == 0
    return capsys.readouterr().out.encode()


def test_the_parsers_words_and_caps_are_the_finders_own(find):
    assert (parse.PARAM_CHANGES, parse.PARAM_NAME.pattern) == (find.CHANGES, find.NAME.pattern)
    assert (parse.PARAM_FOUND, parse.PARAM_UNRESOLVED, parse.PARAM_LENGTH) == (find.MAX_FOUND, find.MAX_UNRESOLVED, find.MAX_BODY)
    names = find.load_names()
    assert len(names) == parse.PARAM_NAMES and set(NAMES) <= set(names)
    # The most is the finder's own sum less one end, since the end past its two caps stops the run and nothing is printed: two
    # requests for each of the five halvings of a group, and three for the name. The fewest is a page that honours nothing: the
    # plain page, three controls, three for a cache, one at the end, a guess for each group, and the random names of a whole
    # group and of the last, shorter one.
    groups, halvings = -(-len(names) // find.GROUP), (find.GROUP - 1).bit_length()
    assert parse.PARAM_REQUESTS == (1 + find.STEADY + 3 + 1 + groups + 2, find.budget(len(names)) - (2 * halvings + 3))


def test_the_parser_reads_the_line_the_finder_prints(find, monkeypatch, capsys):
    printed = finder_prints(find, monkeypatch, capsys, lambda args, target, seconds: find.Reply(200, "text/html", "", b"page!" if honours_debug(target) else b"page", False),
                            host="2001:db8::7")
    page, name = parsers.parse("param_finder_v1", printed)
    assert (page["host"], name["name"], name["changed"], name["length"], name["control_length"]) == ("2001:db8::7", "debug", ["length", "body"], 5, 4)
    assert (page["length"], page["control_length"]) == (4, 4)


def test_the_catalog_entry_is_current_exploit_class_and_for_staging_alone():
    entry = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["param-finder"]
    assert (entry["status"], entry["lanes"], entry["class"], entry["origin"], entry["code"]) == ("current", ["web"], "exploit", "in_house", "param-finder/")
    assert (entry["profiles"], entry["single_port"], entry["profile_never_auto"]) == ({"guess": "exploit"}, ["guess"], {"guess": ["data_change"]})
    assert set(entry["staging_only"]) == {"reason"}
    assert [p.name for p in (ROOT / "profiles").rglob("param-finder*")] == ["param-finder.guess.yaml"]
