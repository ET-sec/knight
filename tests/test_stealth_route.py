"""The disguised crawl's profile and its route.

profiles/web/stealth.crawl.yaml runs containers/stealth/stealth.py on the operator's typed page list, a `paths` input, behind the
call's recording relay. The relay sites keyed on profile.maps_pages, the browser map's page-list slot; they now ask
profile.behind_relay, which is that or a profile whose parser is a disguised one. The relay keeps its one
read-only mode. A stealth call's relay takes one marker drawn at random for that call, which the driver never
sends and a target cannot know, so no target can make the relay refuse the crawl by sending a known marker. The
fingerprint's seed is the SHA-256 of the engagement, the run id and the target, filled before the argument hash;
the rate is the call's share of the signed scope's rate, the rate divided by per_target, filled after it.
Each test failed before 6a: there was no stealth profile, no `paths` type and no behind_relay.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

import fakebackend
import sealed
from knight import audit, broker, container, keystore, parse, parsers, profile, relaycall, run, tools
from test_container import GUARDED
from test_run import home, net_scope, verified  # noqa: F401 (fixtures)
from test_run_api_map import RELAY_IMAGE, RELAY_REPORT, call_entry  # noqa: F401
from test_run_egress import allow

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = "lab-001"
TARGET = "juice-shop.lab.test"
PAGES = ["/", "/login"]
CRAWL = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "web", "tool": "stealth", "profile": "crawl", "target": TARGET,
         "inputs": {"scheme": "http", "port": 3000, "pages": PAGES}}
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.4 Safari/537.36"


def stealth_prof():
    return profile.load("web", "stealth", catalog_profile="crawl")


# --- the profile and its `paths` input -------------------------------------------------------------------------------


def test_the_profile_runs_the_driver_from_stealth_on_one_origin_with_the_typed_pages():
    prof = stealth_prof()
    entry = tools.catalog()["stealth"]
    assert prof.tool_class == "exploit" and entry["profiles"] == {"crawl": "exploit"}
    assert (prof.data["build"], prof.data["binary"], prof.data["seccomp"]) == ("stealth", "/opt/knight/stealth.py", "browser")
    assert prof.data["parser"] == "stealth_crawl_v1" and prof.data["parser"] in parsers.DISGUISED_PARSERS
    assert sorted(prof.data["inputs"]) == ["pages", "port", "scheme"] and prof.data["inputs"]["pages"] == {"type": "paths"}
    assert list(prof.data["argv_by_profile"]) == ["http"]
    [argv] = prof.data["argv_by_profile"].values()
    for flag, slot in (("--pages", "{inputs.pages}"), ("--seed", "{stealth.seed}"), ("--rate", "{stealth.rate}")):
        assert argv[argv.index(flag) + 1] == slot
    assert "{limits.requests_per_second_per_target}" not in argv


def test_a_paths_input_is_passed_as_one_compact_json_word():
    _, values = stealth_prof().as_called({"scheme": "http", "port": 3000, "pages": ["/", "/a?b=1", "/login"]})
    assert values["pages"] == '["/","/a?b=1","/login"]'


@pytest.mark.parametrize("pages, words", [
    (None, "is required"),
    ([], "1 to 64"),
    ([f"/p{i}" for i in range(65)], "1 to 64"),
    ("/", "1 to 64"),
    (["/", "/"], "twice"),
    (["//evil.example/"], "path 1"),
    (["http://evil.example/"], "path 1"),
    (["/a b"], "path 1"),
    (["/caf\u00e9"], "path 1"),
    (["/" + "a" * 256], "path 1"),
    ([7], "path 1"),
    (["/ok", "/x\\y"], "path 2"),
])
def test_a_paths_input_out_of_its_shape_is_refused_in_fixed_words(pages, words):
    with pytest.raises(profile.ProfileError, match=words) as refused:
        stealth_prof().as_called({"scheme": "http", "port": 3000, "pages": pages})
    assert "evil" not in str(refused.value)


def test_a_paths_input_takes_no_default_and_rides_in_every_template(tmp_path):
    data = __import__("yaml").safe_load((ROOT / "profiles" / "web" / "stealth.crawl.yaml").read_text(encoding="utf-8"))
    with pytest.raises(profile.ProfileError, match="takes no default"):
        profile._validate_paths({**data, "inputs": {**data["inputs"], "pages": {"type": "paths", "default": ["/"]}}})
    argv = [a for a in data["argv_by_profile"]["http"] if a not in ("--pages", "{inputs.pages}")]
    with pytest.raises(profile.ProfileError, match="every argument template"):
        profile._validate_paths({**data, "argv_by_profile": {"http": argv}})


# --- behind_relay at every relay site --------------------------------------------------------------------------------


def test_behind_relay_is_a_browser_map_or_a_disguised_parser():
    assert profile.behind_relay(stealth_prof())
    assert profile.behind_relay(profile.load("web", "api-map", catalog_profile="browser"))
    assert not profile.behind_relay(profile.load("web", "playwright", catalog_profile="browse"))
    assert not profile.behind_relay(profile.load("web", "scrapling", catalog_profile="fetch"))
    assert profile.DISGUISED_PARSERS == parsers.DISGUISED_PARSERS


def _callers(path: Path, name: str) -> set[str]:
    """The functions of `path` whose body calls `name` (as a bare name or an attribute)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == name:
                    found.add(fn.name)
    return found


def test_every_relay_site_asks_behind_relay_and_maps_pages_is_left_to_the_page_list():
    src = ROOT / "src" / "knight"
    for module, sites in (("container.py", {"check_relay"}), ("binding.py", {"members"}), ("images.py", {"net_images"}),
                          ("run.py", {"relay_refusal", "relay_held", "_execute"})):
        assert sites <= _callers(src / module, "behind_relay"), module
    for module in ("binding.py", "images.py"):
        assert not _callers(src / module, "maps_pages"), module
    # In container.py it only tells a plain browse from a browser map. Both name the same parser, but a browse is counted
    # by its guard and a map by its relay.
    assert _callers(src / "container.py", "maps_pages") == {"counts_browse"}
    # In run.py maps_pages is left to the browser map's own: its page list (api_map_slots, maps_origin), its record check
    # (_hold_to_call), its fixed markers (call_markers, marker_count) and the wrapper itself.
    assert _callers(src / "run.py", "maps_pages") == {"call_markers", "marker_count", "_hold_to_call", "api_map_slots", "maps_origin", "maps_pages"}


# --- the slots: the seed before the hash, the share after it -----------------------------------------------------------


def test_the_seed_is_the_sha256_of_the_engagement_run_and_target_and_the_rate_is_the_share():
    early, late = run.stealth_slots(stealth_prof(), dict(CRAWL), 30, 2, False, {})
    want = hashlib.sha256("\0".join((ENGAGEMENT, "s1", TARGET)).encode("utf-8")).hexdigest()
    assert early == {profile.STEALTH_SEED_SLOT: want} and late == {profile.STEALTH_RATE_SLOT: "15"}
    assert run.stealth_slots(stealth_prof(), dict(CRAWL), 30, 1, False, {})[1] == {profile.STEALTH_RATE_SLOT: "30"}
    # Another run gives another seed; a profile that is no stealth crawl gets no slot.
    assert run.stealth_slots(stealth_prof(), dict(CRAWL, run_id="s2"), 30, 1, False, {})[0] != early
    assert run.stealth_slots(profile.load("web", "playwright", catalog_profile="browse"), dict(CRAWL), 30, 1, False, {}) == ({}, {})


def test_a_per_target_above_the_rate_leaves_no_share_and_refuses_the_call():
    with pytest.raises(profile.ProfileError, match="no share"):
        run.stealth_slots(stealth_prof(), dict(CRAWL), 2, 3, False, {})


# --- the call behind its relay ---------------------------------------------------------------------------------------


def stealth_output(pages=PAGES):
    lines = [{"kind": "page", "path": p, "status": 200, "loaded": True, "held": False, "relay_shape": None, "title_sha256": "b" * 64, "requests": 2, "refused_requests": 0, "untyped_refused": 0} for p in pages]
    lines.append({"kind": "summary", "pages": len(pages), "user_agent": UA, "fingerprint_sha256": "a" * 64,
                  "requests": 2 * len(pages), "milliseconds": 900, "stopped": None})
    return "".join(json.dumps(line) + "\n" for line in lines).encode()


def behind(monkeypatch, output=None):
    """The stand-in daemon and relay for a stealth call, in an engagement that has made no call yet."""
    # A daemon off a Mac, as this stand in plays one: on a Mac the disguised crawl is held (run.relay_held).
    monkeypatch.setattr(run, "on_macos", lambda: False)
    monkeypatch.setattr(run, "relay_installed", lambda: True)
    monkeypatch.setattr(run, "relay_image", lambda box, engagement, bound: RELAY_IMAGE)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={TARGET: "172.18.0.2"}))
    fake.answers["stealth.crawl"] = lambda r: stealth_output() if output is None else output
    # Two requests forwarded, one for each page the stand-in crawl says the target answered.
    fake.relay_report = relaycall.Report(refused=RELAY_REPORT.refused, complete=True, unstopped=False,
                                         counts={**RELAY_REPORT.counts, "requests_forwarded": 2}, capture=RELAY_REPORT.capture)
    return fake


def test_a_crawl_can_be_an_engagements_first_call(home, verified, monkeypatch):
    # An engagement that has made no call has no audit chain and has sent no callback token.
    fake = behind(monkeypatch)
    assert not audit.chain_path(ENGAGEMENT).exists() and run.stealth_live_tokens(dict(CRAWL), None) == set()
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "done", result.reasons
    assert [r.profile_id for r in fake.runs].count("stealth.crawl") == 1 and stealth_entry()["status"] == "done"


def stealth_entry(run_id="s1") -> dict:
    return [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == run_id][-1]


def test_a_stealth_call_runs_behind_its_relay_with_a_marker_of_its_own_and_files_its_pages(home, verified, monkeypatch):
    fake = behind(monkeypatch)
    # Exploit class work needs a rootless runtime or --allow-rootful, and the fake daemon is rootful.
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "done", result.reasons
    [ran] = [r for r in fake.runs if r.profile_id == "stealth.crawl"]
    assert ran.relay_image == RELAY_IMAGE
    spec = ran.relay_spec
    assert (spec.address, spec.port, spec.name) == ("172.18.0.2", 3000, TARGET)
    [marker] = spec.markers
    assert relaycall.MARKER.fullmatch(marker) and len(marker) == 32 and marker not in run.API_MAP_MARKERS
    # The marker never rides on the driver's command line, so the page and the target never see it.
    assert not [word for word in ran.argv if marker in word]
    assert ran.argv[ran.argv.index("--pages") + 1] == '["/","/login"]'
    assert ran.argv[ran.argv.index("--rate") + 1] == "50"
    assert ran.argv[ran.argv.index("--seed") + 1] == hashlib.sha256("\0".join((ENGAGEMENT, "s1", TARGET)).encode()).hexdigest()
    assert [r["path"] for r in result.disguised_pages] == PAGES and all(r["disguised"] for r in result.disguised_pages)
    said = stealth_entry()["relay"]
    assert said["read_only"] is True and said["markers"] == 1 and said["complete"] is True
    # A second call draws another marker.
    run.execute(dict(CRAWL, run_id="s2"), verified[0], verified[2], allow_rootful=True)
    [again] = [r for r in fake.runs if r.profile_id == "stealth.crawl" and r is not ran]
    assert again.relay_spec.markers != spec.markers


def test_with_the_road_open_the_disguised_crawl_still_runs_in_the_lab(home, verified, monkeypatch):
    """The crawl's wall is for a target off the lab alone. With the road opened by hand it still runs
    in the bundled lab, behind its relay, and no word of the wall is among its reasons."""
    monkeypatch.setattr(run, "NET_OFF_LAB_SHOWN", True, raising=False)
    behind(monkeypatch)
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "done", result.reasons
    assert run.NET_OFF_LAB_OLD_BROWSER not in result.reasons


def test_records_of_pages_the_operator_did_not_type_are_refused(home, verified, monkeypatch):
    behind(monkeypatch, output=stealth_output(["/", "/admin"]))
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "failed" and result.disguised_pages is None
    # Refused as the parser's, in the run loop's fixed words, which quote nothing of the output.
    assert result.reasons == ["parser refused the output"], result.reasons


def test_stealth_check_holds_the_records_to_the_typed_pages_in_order():
    records = parse.stealth_crawl_v1(stealth_output())
    parse.stealth_check(records, PAGES)
    for typed in (["/login", "/"], ["/"], ["/", "/login", "/x"]):
        with pytest.raises(parse.ParseError, match="typed"):
            parse.stealth_check(records, typed)


def test_the_disguised_pages_field_is_routed_and_branched():
    assert "disguised_pages" in run.ROUTED_FIELDS and "disguised_pages" not in run.REFUSED_FIELDS
    assert run.REFUSED_FIELDS == ("frames",)
    assert hasattr(run.Result("done", {}), "disguised_pages")


# --- A target that answers in the relay's shape ----------------------------------------------------


def test_pages_read_unanswered_beside_a_relay_that_refused_nothing_and_carried_replies_are_refused():
    unanswered = [{"path": p, "status": None, "job_requests": 4} for p in ("/", "/login")]
    said = {"refused": {}, "counts": {"requests_forwarded": 4, "requests_refused": 0, "bytes_from_target": 900}}
    with pytest.raises(parse.ParseError, match="refused nothing"):
        run.stealth_relay_check(unanswered, said)
    # A relay that refused, one that forwarded nothing or carried nothing back, and a page with a status each pass. A
    # call with no relay report does not pass: the check fails closed.
    for ok in ({**said, "refused": {"upstream_failed": 2}},
               {**said, "counts": {"requests_forwarded": 0, "requests_refused": 0, "bytes_from_target": 0}},
               {**said, "counts": {"requests_forwarded": 4, "requests_refused": 0, "bytes_from_target": 0}}):
        run.stealth_relay_check(unanswered, ok)
    with pytest.raises(parse.ParseError, match="no readable request counts"):
        run.stealth_relay_check(unanswered, None)
    run.stealth_relay_check([{"path": "/", "status": 403, "job_requests": 4},
                             {"path": "/login", "status": None, "job_requests": 4}], said)


def test_a_stealth_call_whose_pages_read_unanswered_beside_a_relay_that_carried_replies_fails(home, verified, monkeypatch):
    from dataclasses import replace

    unanswered = b"".join(json.dumps(line).encode() + b"\n" for line in (
        *({"kind": "page", "path": p, "status": None, "loaded": False, "held": False, "relay_shape": None, "title_sha256": None, "requests": 1, "refused_requests": 0, "untyped_refused": 0} for p in PAGES),
        {"kind": "summary", "pages": 2, "user_agent": UA, "fingerprint_sha256": "a" * 64, "requests": 2, "milliseconds": 900,
         "stopped": None}))
    fake = behind(monkeypatch, output=unanswered)
    fake.relay_report = replace(RELAY_REPORT, refused={})
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "failed" and result.disguised_pages is None and result.reason_code == run.PARSER_REFUSED


# --- What the check of a crawl's record refuses ----------------


def _records(stopped, statuses=(200, None)):
    return [{"path": p, "status": s, "stopped": stopped, "job_requests": 4, "relay_shape": None}
            for p, s in zip(PAGES, statuses, strict=True)]


# A relay report whose counts the check can read: one request forwarded, none refused.
READ = {"requests_forwarded": 1, "requests_refused": 0}


def test_a_crawl_at_its_request_cap_keeps_its_pages_for_the_check():
    # The cap refuses no crawl, so the check passes it.
    run.stealth_relay_check(_records("request_cap"), {"refused": {}, "counts": READ})
    assert not hasattr(run, "StealthCapped") and "stealth_cap" not in run.FAILURES


def test_a_crawl_that_says_the_relay_answered_needs_a_relay_that_refused():
    # The refusal says "refused no request for a cookie or a body".
    with pytest.raises(parse.ParseError, match="refused no request for a cookie or a body"):
        run.stealth_relay_check(_records("relay_refused"), {"refused": {}, "counts": READ})
    # Beside a relay that refused the cookie-bearing request, the record stands: the crawl is marked not whole by its word.
    run.stealth_relay_check(_records("relay_refused"), {"refused": {"read_only_refused:cookie": 1}, "counts": READ})
    # A refusal of another word (a dial that failed) does not back the read-only claim.
    with pytest.raises(parse.ParseError, match="cookie or a body"):
        run.stealth_relay_check(_records("relay_refused"), {"refused": {"upstream_failed": 3}, "counts": READ})


def test_a_stealth_call_at_its_cap_keeps_the_pages_it_read_and_reads_not_whole(home, verified, monkeypatch):
    # Reach 2: the pages read before the cap are kept, and the note holds the pair.
    # Three requests left the browser, so the relay's two forwarded and one refused fit.
    lines = [{"kind": "page", "path": "/", "status": 200, "loaded": True, "held": False, "relay_shape": None, "title_sha256": "b" * 64, "requests": 3, "refused_requests": 0, "untyped_refused": 0},
             {"kind": "page", "path": "/login", "status": None, "loaded": False, "held": False, "relay_shape": None, "title_sha256": None, "requests": 0, "refused_requests": 0, "untyped_refused": 0},
             {"kind": "summary", "pages": 2, "user_agent": UA, "fingerprint_sha256": "a" * 64, "requests": 3,
              "milliseconds": 900, "stopped": "request_cap"}]
    behind(monkeypatch, output="".join(json.dumps(line) + "\n" for line in lines).encode())
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "done", result.reasons
    assert [r["path"] for r in result.disguised_pages] == ["/", "/login"]
    note = sealed.body(result.record)["stealth"]
    assert note["stopped"] is True and note["reason"] == "request_cap" and (note["done"], note["listed"]) == (1, 2)
    assert note["requests"] == {"asked": 2, "unanswered": 1}


def test_a_crawl_profile_behind_the_relay_may_add_no_capability(tmp_path):
    data = yaml.safe_load((ROOT / "profiles" / "web" / "stealth.crawl.yaml").read_text(encoding="utf-8"))
    with pytest.raises(profile.ProfileError, match="recording relay adds no capability"):
        profile._refuse_capabilities({**data, "capabilities": ["SETUID"]})


def test_a_profile_whose_disguised_mark_and_parser_disagree_is_refused_before_the_gate(monkeypatch):
    # The mark is read from the catalog row binding.members bound from the bytes
    # _execute read once for the hash and the gate, and the catalog file is not read again to decide it.
    import test_binding
    from knight import binding

    raw = binding.read_catalog()
    assert raw.count(b"      disguised_profiles: [crawl]\n") == 1
    [listed] = [line for line in raw.splitlines(True) if line.startswith((b"      browser_profiles: [browse]", b"      browser_profiles: [browse,"))]
    unmarked = raw.replace(b"      disguised_profiles: [crawl]\n", b"")
    marked = raw.replace(listed, listed + b"      disguised_profiles: [browse]\n")

    def bound(lane, tool, name, catalog_raw):
        return binding.members(lane, tool, name, test_binding.inputs_for(lane, tool, name), catalog_raw=catalog_raw)

    crawl, browse = stealth_prof(), profile.load("web", "playwright", catalog_profile="browse")
    rows = {"crawl": bound("web", "stealth", "crawl", raw), "crawl unmarked": bound("web", "stealth", "crawl", unmarked),
            "browse": bound("web", "playwright", "browse", raw), "browse marked": bound("web", "playwright", "browse", marked)}
    monkeypatch.setattr(run.tools, "catalog", lambda *a, **k: pytest.fail("the catalog was read a second time"))
    monkeypatch.setattr(run.tools, "parse_catalog", lambda *a, **k: pytest.fail("the catalog was parsed a second time"))
    assert run.bound_refusal(crawl, rows["crawl"]) is None and run.bound_refusal(browse, rows["browse"]) is None
    assert run.bound_refusal(crawl, rows["crawl unmarked"]) == run.DISGUISE_MISMATCH
    assert run.bound_refusal(browse, rows["browse marked"]) == run.DISGUISE_MISMATCH
    # The relay's four refusals before the gate read no catalog: none of them calls a catalog read or the mark.
    import inspect
    import textwrap

    called = {ast.unparse(n.func) for n in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(run.relay_refusal)))) if isinstance(n, ast.Call)}
    assert not {c for c in called if "catalog" in c or "disguised" in c}, called


def test_the_relays_refusals_name_any_call_behind_it_not_a_browser_map_alone():
    for words in (run.RELAY_HTTPS, run.RELAY_NAME_REFUSED, run.RELAY_KNIGHT_NET_UNMEASURED):
        assert "browser map" not in words and "behind the" in words, words
    assert "disguised crawl" in run.RELAY_NOT_INSTALLED


# --- M1 and the Lows ----------------------------------------


def test_a_relay_that_counted_more_requests_than_the_records_refuses_the_crawl():
    records = [dict(r, job_requests=4) for r in _records(None, (200, 200))]
    run.stealth_relay_check(records, {"refused": {}, "counts": {"requests_forwarded": 3, "requests_refused": 1}})
    with pytest.raises(parse.ParseError, match="more requests"):
        run.stealth_relay_check(records, {"refused": {}, "counts": {"requests_forwarded": 4, "requests_refused": 1}})


def test_a_typed_path_with_a_uuid_passes_and_one_that_embeds_an_address_is_refused():
    # Narrowing 1943's refusal of any UUID: a real page may carry one in its address.
    called = {"scheme": "http", "port": 3000}
    # A // in the middle of a path passes whatever follows; only a // after ?, &, =, # or ;
    # followed by a host is refused.
    _, values = stealth_prof().as_called({**called, "pages": ["/orders/0f8c2b7e-1d3a-4b5c-9e6f-7a8b9c0d1e2f", "/wiki/Help:Contents",
                                                              "/a//b", "/x%2F%2Fy", "/a//b.html", "/p//localhost/x"]})
    assert "0f8c2b7e-1d3a-4b5c-9e6f-7a8b9c0d1e2f" in values["pages"]
    for embedded in ("/go?to=http://evil.example/", "/r/https:%2F%2Fevil.example", "/x?u=%68ttp%3A%2F%2Fevil.example",
                     "/a?u=%252F%252Fevil.example", "/redirect?next=javascript:alert(1)", "/p?next=//localhost/x",
                     "/p?a=1&r=//10.0.0.7/x", "/p#//[::1]/x", "/p;//evil.example",
                     # Three slashes, a user@ and a decoded backslash name another host too.
                     "/p?next=///evil.example", "/p?next=//user@evil.example", "/p?next=%5C%5Cevil.example",
                     # A second @, a tab a browser drops, and a host as one number, decimal or hex.
                     "/p?next=//a@b@evil.example", "/p?next=/%09/evil.example", "/p?next=//2130706433/", "/p?next=//0x7f000001/",
                     # A number with a port, an underscore, letters past ASCII encoded, and a space.
                     "/p?next=//2130706433:80/", "/p?next=//evil_host.example/", "/p?next=//%C3%A9vil.example/",
                     "/p?next=//evil%E3%80%82example/", "/p?next=%20//evil.example"):
        # Reach 4: the call holds its paths to its own origin, which only it knows (run.stealth_paths_refusal).
        with pytest.raises(profile.ProfileError, match="another address") as refused:
            run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {**called, "pages": ["/", embedded]}})
        assert "evil" not in str(refused.value), embedded

def test_a_typed_path_may_name_the_calls_own_origin_and_no_other():
    called = {"scheme": "http", "port": 3000}
    own = [f"/login?next=http://{TARGET}:3000/cart", f"/login?next=//{TARGET}:3000/", f"/go?to=HTTP://{TARGET.upper()}:3000",
           f"/go?to=http%3A%2F%2F{TARGET}%3A3000%2Fa", f"/a?x=1&next=http://{TARGET}:3000#top"]
    run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {**called, "pages": own}})
    # A longer host, another port, a user@, a host that only begins with the origin's, another scheme, and a second
    # address beside the origin's are each another address.
    for other in (f"/go?to=http://{TARGET}.evil.example:3000/", f"/go?to=http://{TARGET}:30001/", f"/go?to=http://{TARGET}:80/",
                  f"/go?to=http://{TARGET}:3000@evil.example/", f"/go?to=http://evil@{TARGET}:3000/", f"/go?to=ws://{TARGET}:3000/",
                  f"/go?a=http://{TARGET}:3000/&b=http://evil.example/", f"/go?to=http://{TARGET}.:3000/"):
        with pytest.raises(profile.ProfileError, match="another address"):
            run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {**called, "pages": [other]}})
    # Port 80 is http's own, so the origin may be written with it or without it there.
    run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {"scheme": "http", "port": 80,
                                                                              "pages": [f"/r?u=http://{TARGET}/x", f"/r?u=http://{TARGET}:80/x"]}})
    # The profile alone, which knows no origin, does not refuse it: the call does, in stealth_slots, before any slot.
    stealth_prof().as_called({**called, "pages": own})
    assert "stealth_paths_refusal(prof, call)" in __import__("inspect").getsource(run.stealth_slots)


def test_low_the_crawls_stop_is_handed_on_as_a_declared_summary():
    lines = stealth_output().replace(b'"stopped": null', b'"stopped": "relay_refused"')
    said = parse.stealth_crawl_summarized_v1(lines)
    assert said["summary"] == {"stopped": True, "reason": "relay_refused", "done": 2, "listed": 2}
    assert parsers.SUMMARIES["stealth_crawl_v1"][0] is parse.stealth_crawl_summarized_v1
    parsers.check_summary("stealth_crawl_v1", said["summary"], said["records"])
    extra: dict = {}
    run.note_summary(extra, said["records"], said["summary"], "stealth_crawl_v1")
    # A crawl that stopped is never whole: one unanswered at least, by the floor.
    assert extra == {"stealth": {**said["summary"], "requests": {"asked": 2, "unanswered": 1}, "refused_requests": 0,
                                 "untyped_refused": 0}}


# --- The relay check fails closed, and the summary note is keyed by parser ---


@pytest.mark.parametrize("relay", [
    None, "garbled", {"refused": {}}, {"refused": {}, "counts": "x"}, {"refused": {}, "counts": {"requests_forwarded": 2}},
    {"refused": {}, "counts": {"requests_refused": 0}}, {"refused": {}, "counts": {"requests_forwarded": "2", "requests_refused": 0}},
], ids=["none", "not-a-dict", "no-counts", "counts-not-a-dict", "no-refused-count", "no-forwarded-count", "not-a-number"])
def test_a_relay_report_with_no_readable_counts_refuses_the_crawl(relay):
    records = [dict(r, job_requests=4) for r in _records(None, (200, 200))]
    with pytest.raises(parse.ParseError, match="no readable request counts"):
        run.stealth_relay_check(records, relay)


def test_a_relay_refused_stop_beside_no_readable_refused_table_is_refused():
    counts = {"requests_forwarded": 1, "requests_refused": 1}
    for said in (None, "x", []):
        with pytest.raises(parse.ParseError, match="cookie or a body"):
            run.stealth_relay_check([dict(r, job_requests=4) for r in _records("relay_refused")], {"refused": said, "counts": counts})


def test_no_records_beside_a_relay_that_counted_requests_is_refused_never_skipped():
    with pytest.raises(parse.ParseError, match="more requests"):
        run.stealth_relay_check([], {"refused": {}, "counts": {"requests_forwarded": 1, "requests_refused": 0}})
    run.stealth_relay_check([], {"refused": {}, "counts": {"requests_forwarded": 0, "requests_refused": 0}})


def test_the_summary_note_is_keyed_by_the_parsers_name_so_an_empty_crawl_never_writes_the_api_map_note():
    extra: dict = {}
    summary = {"stopped": False, "reason": None, "done": 0, "listed": 0}
    run.note_summary(extra, [], summary, "stealth_crawl_v1")
    assert extra == {"stealth": {**summary, "requests": {"asked": 0, "unanswered": 0}, "refused_requests": 0,
                                 "untyped_refused": 0}}


def test_a_lab_image_build_that_times_out_is_an_image_error(monkeypatch):
    import subprocess

    from knight import daemons, images

    def hang(*a, **k):
        raise subprocess.TimeoutExpired(a[0], k.get("timeout"))

    monkeypatch.setattr(images.subprocess, "run", hang)
    with pytest.raises(images.ImageError, match="did not build .* in 1800 seconds"):
        images.build_lab_image("botcheck", daemon=daemons.Daemon("default", "unix:///var/run/docker.sock"))


# --- The note only after the hold -----------------------


def test_a_crawl_refused_by_the_hold_files_no_summary_note(home, verified, monkeypatch):
    fake = behind(monkeypatch, output=stealth_output(["/", "/admin"]))
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "failed" and result.record is not None
    # The note holds what the slots wrote, the disguise and the seed, and no summary.
    assert set(sealed.body(result.record)["stealth"]) == {"disguised", "seed"}, sealed.body(result.record)["stealth"]
    assert fake is not None


# --- The engagement's own live callback tokens -------------

# The one callback id a stand-in ZAP scan sent (a UUID of the token shape; no secret).
SENT = "0f8c2b7e-1d3a-4b5c-9e6f-7a8b9c0d1e2f"


def zap_scan(run_id="z1", attack=SENT):
    """A finished ZAP scan of the engagement, as run.execute writes one, whose alert record sent `attack`."""
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "active", "target": TARGET,
            "egress_port": 3000, "inputs": {"scheme": "http", "port": 3000}}
    alerts = [{"rule": "40046", "attack": attack, "scheme": "http", "port": 3000, "path": "/", "method": "GET"}]
    result = run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"zap" + run_id.encode()), alerts=alerts)
    return run.write_record(result, {})


def test_a_typed_page_that_holds_a_live_callback_token_is_refused_as_written_or_encoded(home):
    zap_scan()
    assert run.stealth_live_tokens(dict(CRAWL), None) == {SENT}
    for typed in (f"/x/{SENT}", f"/x?t={SENT.upper()}", "/x/" + SENT.replace("-", "%2D")):
        with pytest.raises(profile.ProfileError, match="live callback tokens") as refused:
            run.stealth_slots(stealth_prof(), dict(CRAWL, inputs={**CRAWL["inputs"], "pages": ["/", typed]}), 30, 1, None, {})
        assert SENT not in str(refused.value).lower()
    # Another UUID passes, and with no reader asked (the argv's second pass) nothing is read.
    other = dict(CRAWL, inputs={**CRAWL["inputs"], "pages": ["/x/11111111-2222-4333-8444-555555555555"]})
    assert run.stealth_slots(stealth_prof(), other, 30, 1, None, {})[0]
    assert run.stealth_slots(stealth_prof(), dict(CRAWL, inputs={**CRAWL["inputs"], "pages": [f"/{SENT}"]}), 30, 1, False, {})[0]


@pytest.mark.parametrize("keys", [True, False], ids=["key files left", "key files gone"])
@pytest.mark.parametrize("chain", ["gone", "empty"])
def test_a_chain_lost_beside_what_the_engagement_stored_refuses_the_crawl(home, verified, monkeypatch, chain, keys):
    # The record of the scan that sent the token still stands, and nothing vouches for it.
    zap_scan()
    fake, path = behind(monkeypatch), audit.chain_path(ENGAGEMENT)
    path.unlink()
    if chain == "empty":
        path.touch(mode=0o600)
    if not keys:
        for file in run.records.keys_dir(ENGAGEMENT).iterdir():
            file.unlink()
    with pytest.raises(profile.ProfileError, match="cannot be vouched for: the audit chain of 'lab-001' is gone or empty, yet its store is not"):
        run.stealth_live_tokens(dict(CRAWL), None)
    # A refusal writes no chain that would let the next try pass.
    for run_id in ("s1", "s2"):
        assert run.execute(dict(CRAWL, run_id=run_id), verified[0], verified[2], allow_rootful=True).status == "refused"
    assert not [r for r in fake.runs if r.profile_id == "stealth.crawl"]


def test_a_chain_or_a_store_that_cannot_be_read_refuses_the_crawl(home, monkeypatch):
    zap_scan()
    path = audit.chain_path(ENGAGEMENT)
    whole = path.read_bytes()
    path.write_bytes(whole.replace(b'"status"', b'"statuz"', 1))
    with pytest.raises(profile.ProfileError, match="cannot be vouched for"):
        run.stealth_live_tokens(dict(CRAWL), None)
    path.unlink()

    def unread(engagement):
        raise keystore.KeystoreError("the store cannot be read")

    monkeypatch.setattr(keystore, "_stored", unread)
    with pytest.raises(profile.ProfileError, match="cannot be vouched for: the store cannot be read"):
        run.stealth_live_tokens(dict(CRAWL), None)


def test_a_zap_record_that_cannot_be_read_refuses_the_crawl(home, monkeypatch):
    zap_scan()

    def broken(self, data):
        raise run.records.RecordError("the record does not match its chain entry")

    monkeypatch.setattr(run.records.Reader, "read_record", broken)
    with pytest.raises(profile.ProfileError, match="cannot be vouched for"):
        run.stealth_live_tokens(dict(CRAWL), None)


# --- M1, L1, L2 ---------------------------------------------


def test_a_page_in_the_relays_502_shape_is_held_to_the_relays_502_words_alone():
    one = _records(None, (200, None))
    one[1]["relay_shape"] = 502
    for said in ({}, {"read_only_refused:body": 1}, {"authority_refused": 1}, {"browser_framing_ambiguous": 1}):
        # A refusal of another kind, such as one the page's own script caused by a POST, does not cover it.
        with pytest.raises(parse.ParseError, match="relay's shape"):
            run.stealth_relay_check(one, {"refused": said, "counts": READ})
    for said in ({"upstream_failed": 1}, {"target_framing_ambiguous": 1}):
        run.stealth_relay_check(one, {"refused": said, "counts": READ})


def test_the_403_stop_is_held_to_the_read_only_walls_own_word():
    stopped = _records("relay_refused", (200, None))
    stopped[1]["relay_shape"] = 403
    with pytest.raises(parse.ParseError):
        run.stealth_relay_check(stopped, {"refused": {"upstream_failed": 2}, "counts": READ})
    run.stealth_relay_check(stopped, {"refused": {"read_only_refused:cookie": 1}, "counts": READ})


# --- One refusal covers one page ----------------------------------


def test_a_shared_refusal_word_covers_one_page_never_three():
    three = [{"path": f"/p{n}", "status": None, "stopped": None, "job_requests": 4, "relay_shape": s}
             for n, s in enumerate((400, 431, 502))]
    with pytest.raises(parse.ParseError, match="relay's shape"):
        run.stealth_relay_check(three, {"refused": {"request_refused": 1}, "counts": READ})
    run.stealth_relay_check(three, {"refused": {"request_refused": 3}, "counts": READ})
    run.stealth_relay_check(three, {"refused": {"request_refused": 1, "browser_framing_ambiguous": 1, "upstream_failed": 1}, "counts": READ})


# --- A. or.. part in a typed path -------------------------------

# A %3F or %23 the decoding makes is part of the path, never a query, so the dots behind it count.
DOT_PATHS = ["/a/../b", "/a/./b", "/a/%2e%2e/b", "/a/..", "/a/%2E/b", "/a/.%2e/x", "/a/%252e%252e/b",
             "/a%3F/%2e%2e/b", "/a%23/%2e%2e/b"]
PLAIN_DOTS = ["/a..b", "/.well-known/x", "/v1.2/", "/a/b.c/d", "/x?u=../y", "/x#../y"]


@pytest.mark.parametrize("path", DOT_PATHS)
def test_a_typed_path_with_a_dot_part_is_refused_by_the_profile_in_fixed_words(path):
    with pytest.raises(profile.ProfileError, match=r"\. or \.\. part") as refused:
        stealth_prof().as_called({"scheme": "http", "port": 3000, "pages": ["/", path]})
    assert path not in str(refused.value)


def test_ordinary_names_with_dots_still_pass_and_both_rules_agree():
    import importlib.util

    _, values = stealth_prof().as_called({"scheme": "http", "port": 3000, "pages": PLAIN_DOTS})
    assert json.loads(values["pages"]) == PLAIN_DOTS
    spec = importlib.util.spec_from_file_location("knight_stealth_driver", ROOT / "containers/stealth" / "stealth.py")
    driver = importlib.util.module_from_spec(spec)
    import sys
    was = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(driver)
    finally:
        sys.dont_write_bytecode = was
    for path in DOT_PATHS + PLAIN_DOTS:
        assert driver.dot_part(path) == profile.dot_part(path) == (path in DOT_PATHS), path


# --- more cases ------------------------------------------------------------


def test_more_answered_pages_than_forwarded_requests_refuses_the_crawl():
    answered = _records(None, (200, 200))
    with pytest.raises(parse.ParseError, match="did not come through the relay"):
        run.stealth_relay_check(answered, {"refused": {}, "counts": READ})
    run.stealth_relay_check(answered, {"refused": {}, "counts": {"requests_forwarded": 2, "requests_refused": 0}})


def test_done_counts_a_page_only_when_the_target_answered_it_with_a_page():
    # A page that moved (the 302) is not loaded, as the driver writes it.
    lines = [{"kind": "page", "path": p, "status": s, "loaded": s is not None and s != 302, "held": False, "relay_shape": None,
              "title_sha256": "b" * 64 if s is not None and s != 302 else None, "requests": 1, "refused_requests": 0, "untyped_refused": 0}
             for p, s in (("/", 200), ("/a", 302), ("/b", 403), ("/c", 500), ("/d", None))]
    lines.append({"kind": "summary", "pages": 5, "user_agent": UA, "fingerprint_sha256": "a" * 64, "requests": 5,
                  "milliseconds": 900, "stopped": None})
    said = parse.stealth_crawl_summarized_v1("".join(json.dumps(line) + "\n" for line in lines).encode())["summary"]
    assert (said["done"], said["listed"]) == (1, 5)
    assert run.stealth_requests(said) == {"asked": 5, "unanswered": 4}


def test_the_crawls_note_keeps_r309s_pair_and_no_other_note_gains_it():
    extra = {}
    run.note_summary(extra, [], {"stopped": False, "reason": None, "done": 2, "listed": 2}, "stealth_crawl_v1")
    assert extra["stealth"]["requests"] == {"asked": 2, "unanswered": 0}
    mapped = {}
    run.note_summary(mapped, [], {"stopped": False, "reason": None, "done": 2, "listed": 2}, "api_map_v1")
    assert "requests" not in mapped["api_map"]


def test_a_crawls_records_say_it_is_disguised_and_name_its_seed_even_when_it_fails():
    noted: dict = {}
    early, _ = run.stealth_slots(stealth_prof(), dict(CRAWL), 30, 1, False, noted)
    assert noted == {"stealth": {"disguised": True, "seed": early[profile.STEALTH_SEED_SLOT]}}
    other: dict = {}
    run.stealth_slots(profile.load("web", "playwright", catalog_profile="browse"), dict(CRAWL), 30, 1, False, other)
    assert other == {}


def test_a_failed_crawls_record_holds_the_disguise(home, verified, monkeypatch):
    behind(monkeypatch, output=b"not json\n")
    result = run.execute(dict(CRAWL), verified[0], verified[2], allow_rootful=True)
    assert result.status == "failed"
    assert sealed.body(result.record)["stealth"]["disguised"] is True


# --- Both readers on r2122 -----------------------------------------------------------


def _said(pages, stopped=None):
    lines = [{"kind": "page", "path": p, "status": status, "loaded": loaded, "held": False, "relay_shape": None,
              "title_sha256": "b" * 64 if loaded else None, "requests": 2, "refused_requests": refused, "untyped_refused": 0}
             for p, status, loaded, refused in pages]
    lines.append({"kind": "summary", "pages": len(pages), "user_agent": UA, "fingerprint_sha256": "a" * 64,
                  "requests": 2 * len(pages), "milliseconds": 900, "stopped": stopped})
    return parse.stealth_crawl_summarized_v1("".join(json.dumps(line) + "\n" for line in lines).encode())["summary"]


@pytest.mark.parametrize(("case", "pages", "stopped"), [
    # The cap met inside the last page: the driver writes the cut page not loaded, and a stopped crawl is never whole.
    ("the cap inside the last page", [("/", 200, False, 0)], "request_cap"),
    ("a stop after every page loaded", [("/", 200, True, 0)], "rate_deadline"),
    # Headers, then a stall: the page answered and never loaded.
    ("headers then a stall", [("/", 200, True, 0), ("/slow", 200, False, 0)], None),
    # A 302 to another origin, whose page was never read.
    ("a redirect away", [("/", 200, True, 0), ("/away", 302, False, 0)], None),
])
def test_a_crawl_that_is_not_whole_never_reads_whole(case, pages, stopped):
    said = _said(pages, stopped)
    assert run.stealth_requests(said)["unanswered"] >= 1, case


def test_a_page_whose_beacon_the_wall_refused_is_still_a_page_read():
    # One refused beacon does not cost a page its title, and the page counts as loaded; the line's
    # count says what it lacks.
    said = _said([("/", 200, True, 1)])
    assert (said["done"], run.stealth_requests(said)) == (1, {"asked": 1, "unanswered": 0})


def test_two_typed_paths_that_differ_after_a_hash_are_one_forwarded_request():
    routed = [{"path": p, "status": 200, "stopped": None, "job_requests": 4, "relay_shape": None} for p in ("/#/cart", "/#/login")]
    run.stealth_relay_check(routed, {"refused": {}, "counts": READ})
    with pytest.raises(parse.ParseError, match="did not come through the relay"):
        run.stealth_relay_check([dict(r, path=p) for r, p in zip(routed, ("/cart", "/login"), strict=True)], {"refused": {}, "counts": READ})


# Both readers' spellings of an own origin with a user part after it, each another address.
AT_SPELLINGS = ("/go?to=http://{own};@evil.example/", "/r/http://{own}&@evil.example/x", "/go?to=http://{own}&@evil.example/",
                "/go?to=//{own};@evil.example/", "/go?to=http://{own}:pw@evil.example/",
                "/go?to=http%3A%2F%2F{own}%3B%40evil.example%2F", "/go?to=http%253A%252F%252F{own}%253B%2540evil.example",
                "/go?to=http://{own};x@evil.example/", "/go?to=http://{own}&u=a@evil.example/", "/go?to=http://{host}:3001;@evil.example/",
                "/next?u=http://{own}&mail=a@b.example",
                # A ; or an & ends no host, with or without an @ after it.
                "/login?next=http://{own};.evil.example/x", "/r/http://{own}&.evil.example/x", "/login?next=//{own};.evil.example/x",
                "/r?http://{own}&x=.evil.example/", "/go?to=http://{own}&x=1", "/go?to=http://{own};y=2")


@pytest.mark.parametrize(("port", "own"), [(3000, f"{TARGET}:3000"), (80, TARGET)])
@pytest.mark.parametrize("spelling", AT_SPELLINGS)
def test_an_own_origin_with_a_user_part_after_it_is_another_address(port, own, spelling):
    typed = spelling.format(own=own, host=TARGET)
    with pytest.raises(profile.ProfileError, match="another address"):
        run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {"scheme": "http", "port": port, "pages": [typed]}})
    # The own origin ended by /, ? or # still passes, an & or ; after the slash included, and so does
    # an @ in a later value once the origin has ended, as an honest mail address in the same query is.
    run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {"scheme": "http", "port": port,
                                                                              "pages": [f"/go?to=http://{own}/&x=1", f"/go?to=http://{own}/;y=2",
                                                                                        f"/go?to=http://{own}?a=1", f"/go?to=http://{own}#top",
                                                                                        f"/x?next=http://{own}/a&mail=a@b.example"]}})


def test_a_call_with_another_address_in_a_typed_path_is_refused_before_any_docker_command(home, verified, monkeypatch):
    fake = behind(monkeypatch)
    typed = dict(CRAWL, inputs={**CRAWL["inputs"], "pages": ["/", "/go?to=http://evil.example/"]})
    result = run.execute(typed, verified[0], verified[2], allow_rootful=True)
    assert result.status == "refused" and result.failure_class == run.failure.POLICY
    assert any("another address" in reason for reason in result.reasons), result.reasons
    assert not [r for r in fake.runs if r.profile_id == "stealth.crawl"]


# --- more cases ------------------------------------------------------------


def test_a_user_part_that_holds_a_space_still_names_another_host():
    for typed in ("/p?next=//a%20%40evil.example/", "/p?next=//a%2520%2540evil.example/", "/p?next=http://a%20b@evil.example/"):
        with pytest.raises(profile.ProfileError, match="another address"):
            run.stealth_paths_refusal(stealth_prof(), {"target": TARGET, "inputs": {"scheme": "http", "port": 3000, "pages": [typed]}})


def test_the_crawls_note_sums_the_requests_the_relay_answered_itself():
    lines = [{"kind": "page", "path": p, "status": 200, "loaded": True, "held": False, "relay_shape": None, "title_sha256": "b" * 64,
              "requests": 4, "refused_requests": n, "untyped_refused": 0} for p, n in (("/", 1), ("/data", 3))]
    lines.append({"kind": "summary", "pages": 2, "user_agent": UA, "fingerprint_sha256": "a" * 64, "requests": 8,
                  "milliseconds": 900, "stopped": None})
    said = parse.stealth_crawl_summarized_v1("".join(json.dumps(line) + "\n" for line in lines).encode())
    extra: dict = {}
    run.note_summary(extra, said["records"], said["summary"], "stealth_crawl_v1")
    assert extra["stealth"]["refused_requests"] == 4 and extra["stealth"]["requests"] == {"asked": 2, "unanswered": 0}


def test_the_crawls_note_totals_the_requests_to_other_paths():
    """The note totals each page's untyped_refused beside refused_requests, so a crawl whose pages tried
    to lead it elsewhere on the site says so in its run record's note as well as on its page lines. Failed before:
    note_summary wrote no untyped_refused, so the note had no such key."""
    lines = [{"kind": "page", "path": p, "status": s, "loaded": s == 200, "held": False, "relay_shape": None,
              "title_sha256": "b" * 64 if s == 200 else None, "requests": 1, "refused_requests": 0, "untyped_refused": n}
             for p, s, n in (("/account", 302, 1), ("/", 200, 2))]
    lines.append({"kind": "summary", "pages": 2, "user_agent": UA, "fingerprint_sha256": "a" * 64, "requests": 2,
                  "milliseconds": 900, "stopped": None})
    said = parse.stealth_crawl_summarized_v1("".join(json.dumps(line) + "\n" for line in lines).encode())
    extra: dict = {}
    run.note_summary(extra, said["records"], said["summary"], "stealth_crawl_v1")
    assert extra["stealth"]["untyped_refused"] == 3 and extra["stealth"]["refused_requests"] == 0


# The backend's check held every relay to the browser map's four markers, so a disguised
# crawl was refused before it started. The launch here is the run loop's own (run.relay_for with run.call_markers).
# Failed before: "the relay's request cap or markers are not the ones the call's exec hash binds".
def test_check_relay_takes_the_crawls_own_relay_and_no_other_markers():
    prof = stealth_prof()
    spec = replace(GUARDED, port=3000)

    def launch(markers, behind=prof):
        return run.relay_for(behind, RELAY_IMAGE, spec.allowed, 3000, TARGET, markers)

    container.check_relay(prof, spec, launch(run.call_markers(prof)))
    good = run.call_markers(prof)
    for markers in (run.API_MAP_MARKERS, (*good, "f" * 32), ("knight-canary-a1",)):
        with pytest.raises(container.RunError, match="exec hash binds"):
            container.check_relay(prof, spec, launch(markers))
    wide = launch(good)
    with pytest.raises(container.RunError, match="exec hash binds"):
        container.check_relay(prof, spec, replace(wide, spec=replace(wide.spec, max_requests=relaycall.MAX_REQUESTS)))
    # The browser map's relay is held to the map's own markers, and never to one drawn marker.
    page_map = profile.load("web", "api-map", catalog_profile="browser")
    container.check_relay(page_map, spec, launch(run.call_markers(page_map), page_map))
    with pytest.raises(container.RunError, match="exec hash binds"):
        container.check_relay(page_map, spec, launch(good, page_map))


# One source for the relay's cap. The exec hash (relaycall.map_bound) and the launch
# (run.relay_for) ask the same place, and every profile that runs behind the relay (profile.behind_relay), whatever
# part brings it, goes through the run loop's own launch to the backend's check and passes: a browser map with its
# four markers by their hash, a disguised crawl with its one drawn marker said in words. Failed before: relay_for took
# no profile and named the browser map's cap itself.
def test_every_relay_profile_launches_with_the_cap_its_hash_binds_and_passes_the_check():
    import test_binding

    spec = replace(GUARDED, port=3000)
    loaded = {(tool, name): profile.load(lane, tool, catalog_profile=name) for lane, tool, name in test_binding.runnable()}
    behind = {key: p for key, p in loaded.items() if profile.behind_relay(p)}
    assert set(behind) >= {("api-map", "browser"), ("stealth", "crawl")}
    for key, p in behind.items():
        flow = profile.workflow_mode(p)  # a signed-in map's relay takes the sign-in path and the call's key, its tool two frames
        frames = (broker.Credential("0" * 16, bytearray(b"u:p")), broker.Credential(run.WORKFLOW_KEY_ID, bytearray(32))) if flow else None
        launch = run.relay_for(p, RELAY_IMAGE, spec.allowed, 3000, TARGET, run.call_markers(p), *(("/rest/user/login", bytearray(32)) if flow else ()))
        bound = relaycall.map_bound(p)
        assert launch.spec.max_requests == bound["max_requests"], key
        container.check_relay(p, spec, launch, credential=frames)
        if p.data.get("parser") in profile.DISGUISED_PARSERS:
            assert bound["markers"] == relaycall.DRAWN_MARKER and "markers_sha256" not in bound
            assert len(launch.spec.markers) == 1 and relaycall.MARKER_DRAWN.fullmatch(launch.spec.markers[0])
