"""src/knight/loot.py: a secret a tool's output carries moves to the loot store and the record keeps a handle (LOOT-01, ES0).

Every test here failed before loot.py existed: there was no module, so a
session value a ZAP report carried went into the run record and the finding.
The secret shapes below are built at run time from plain pieces so no file in
the repository holds one, and every value is a synthetic canary.
"""

import hashlib
import hmac
import json
import re
from pathlib import Path

import pytest

import sealed
from knight import evidence, findings, graph, keystore, loot, parse, records

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tests" / "fixtures" / "zap" / "juice-shop-baseline.json"
SESSION = ROOT / "tests" / "fixtures" / "zap" / "session-values.json"
ENGAGEMENT = "loot-unit-001"
HANDLE = re.compile(r"\{loot:([a-z_]+):(L-[0-9a-f]{12})\}")
PLACEHOLDER = re.compile(r"\{loot:([a-z_]+)\}")

# Secret shapes assembled from pieces, so the repository holds no token shape and the pre-commit secret scan stays quiet.
JWT = "eyJ" + "A" * 24 + "." + "eyJ" + "B" * 24 + "." + "C" * 32
AWS_KEY = "AKIA" + "KNIGHTCANARY0005"
GITHUB_TOKEN = "ghp_" + "K" * 36
SLACK_TOKEN = "xoxb-" + "1234567890" + "-" + "KNIGHTCANARY0006"
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY" + "-----\nKNIGHTCANARYKEYBODY0007\n-----END " + "RSA PRIVATE KEY" + "-----"

DETECTED = [
    ("Set-Cookie: JSESSIONID=KNIGHTCANARYSESSION0001; Path=/; HttpOnly", "cookie", "KNIGHTCANARYSESSION0001"),
    ("Cookie: theme=dark; token=KNIGHTCANARYSESSION0002", "cookie", "KNIGHTCANARYSESSION0002"),
    ("/cart;jsessionid=KNIGHTCANARYSESSION0003", "url_secret", "KNIGHTCANARYSESSION0003"),
    # A path parameter applies to its segment: the segments after it are not part of the value.
    ("/cart;jsessionid=KNIGHTCANARYSESSION0003/items", "url_secret", "KNIGHTCANARYSESSION0003"),
    ("/app;jsessionid=KNIGHTCANARYSESSION0003/index.jsp?x=1", "url_secret", "KNIGHTCANARYSESSION0003"),
    # A query value ends at a quote or a bracket, so a URL inside HTML evidence gives the bare value.
    ('<a href="/account?token=KNIGHTCANARYTOKEN0010">x</a>', "url_secret", "KNIGHTCANARYTOKEN0010"),
    ("<form action='/login?sid=KNIGHTCANARYSESSION0011'>", "url_secret", "KNIGHTCANARYSESSION0011"),
    ("/login?user=alice&sid=KNIGHTCANARYSESSION0004&page=2", "url_secret", "KNIGHTCANARYSESSION0004"),
    # HTML writes a link's query separator as `&amp;` or `&#38;`: the value after it is a query value, slash and all.
    ('<a href="/x?a=1&amp;' + 'token=' + 'KNIGHTCANARY/TOKEN0018+==">x</a>', "url_secret", "KNIGHTCANARY/TOKEN0018+=="),
    ('<a href="/x?a=1&#38;' + 'token=' + 'KNIGHTCANARY/TOKEN0019+==">x</a>', "url_secret", "KNIGHTCANARY/TOKEN0019+=="),
    # The name and the value are joined at run time, so the file holds no `name=value` pair the secret scan reads as a key.
    ("/api?api_key=" + "KNIGHTCANARYAPIKEY0008", "url_secret", "KNIGHTCANARYAPIKEY0008"),
    ("/reset?password=" + "KNIGHTCANARYPASSWORD09", "url_secret", "KNIGHTCANARYPASSWORD09"),
    ("Authorization: Bearer KNIGHTCANARYBEARER0004", "authorization", "KNIGHTCANARYBEARER0004"),
    ("Authorization: Negotiate KNIGHTCANARYNEGOTIATE01", "authorization", "KNIGHTCANARYNEGOTIATE01"),
    ("Authorization: KNIGHTCANARYRAWTOKEN0013", "authorization", "KNIGHTCANARYRAWTOKEN0013"),
    (f"token {JWT} in the body", "jwt", JWT),
    (f"key id {AWS_KEY} seen", "aws_access_key_id", AWS_KEY),
    (f"remote {GITHUB_TOKEN}", "github_token", GITHUB_TOKEN),
    (f"hook {SLACK_TOKEN}", "slack_token", SLACK_TOKEN),
    (PRIVATE_KEY, "private_key", PRIVATE_KEY),
]


@pytest.fixture(autouse=True)
def _keys():
    """Each engagement here has its key, as a run's start makes it (keystore.ensure) before scrub runs."""
    for engagement in (ENGAGEMENT, "loot-unit-002"):
        sealed.key(engagement)


def stored(handle, kind, value, first_run, engagement=ENGAGEMENT):
    """The loot store's entry for `handle`, opened with the engagement's private key; it opens only if it holds `value`
    under `kind`, first seen by `first_run`, since open_ checks the hash of what it opens."""
    card = keystore.writer_card(engagement)
    blob = records.loot_path(engagement, card.name_key, handle).read_bytes()
    plain = (json.dumps({"handle": handle, "kind": kind, "value": value, "first_run": first_run, "tool": "zap"},
                        indent=2, sort_keys=True) + "\n").encode()
    with keystore.unwrapped(engagement, keystore.configured()) as keys:
        return json.loads(evidence.open_(keys.private_key, blob, evidence.Header(engagement, "loot"), hashlib.sha256(plain).hexdigest()))


def no_cut_placeholder(text):
    """No tail of `text` is a piece of a placeholder's start: '{', '{l', ... '{loot:' and any '{loot:...' with no closing brace."""
    assert not any(text.endswith("{loot:"[:i]) for i in range(1, 7)), text[-20:]
    assert not re.search(r"\{loot:[^}]*$", text), text[-40:]


def scrubbed(text, field="evidence", engagement=ENGAGEMENT, run_id="r1"):
    out, count = loot.scrub(engagement, run_id, "zap", [{field: text, "path": "/"}], {field: parse.MAX_FIELD, "path": parse.MAX_URL})
    return out[0][field], count


@pytest.mark.parametrize("text, kind, value", DETECTED)
def test_each_detector_finds_its_planted_value_and_leaves_a_handle(text, kind, value):
    text_out, count = scrubbed(text)
    assert count == 1
    assert value not in text_out
    (found,) = HANDLE.findall(text_out)
    assert found[0] == kind
    assert found[1] == loot.handle(ENGAGEMENT, kind, value)
    # Only the value moves; the text around it stays as the parser left it.
    assert text_out == text.replace(value, "{loot:" + kind + ":" + found[1] + "}")


@pytest.mark.parametrize("text", [
    "Access-Control-Allow-Origin: *",
    "Cookie: theme=dark; lang=en",
    "/search?q=apples&page=2",
    "/cart;jsessionid=",
    "Set-Cookie: {loot:cookie:L-0123456789ab}; Path=/",
    # A header with a scheme and no credential, as a challenge flow or a proxy sends it: the scheme word is not a secret.
    "Authorization: Negotiate",
    "Authorization: Bearer",
    "Authorization: SCRAM-SHA-256",
    "Authorization: negotiate, Basic",
    # A header ends at its line: the next header's name is not the credential, and not a cookie either.
    "Authorization: Bearer\r\nUser-Agent: Mozilla/5.0",
    "Authorization:\r\nConnection: keep-alive",
    "Cookie:\r\nX-Trace: id=KNIGHTCANARYTRACE01",
    "X-Frame-Options: SAMEORIGIN",
])
def test_plain_text_and_a_handle_already_written_are_left_alone(text):
    assert scrubbed(text) == (text, 0)


def test_a_handle_is_stable_in_one_engagement_and_differs_across_engagements():
    one = loot.handle(ENGAGEMENT, "cookie", "KNIGHTCANARYSESSION0001")
    assert one == loot.handle(ENGAGEMENT, "cookie", "KNIGHTCANARYSESSION0001")
    assert re.fullmatch(r"L-[0-9a-f]{12}", one)
    assert one != loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYSESSION0001")
    assert one != loot.handle(ENGAGEMENT, "cookie", "KNIGHTCANARYSESSION0002")
    assert one != loot.handle("loot-unit-002", "cookie", "KNIGHTCANARYSESSION0001")


def test_the_store_keeps_each_secret_once_owner_only_with_its_kind_and_first_run():
    text, _ = scrubbed("Set-Cookie: JSESSIONID=KNIGHTCANARYSESSION0001; Path=/", run_id="first")
    scrubbed("Cookie: JSESSIONID=KNIGHTCANARYSESSION0001", run_id="second")
    (kind, handle) = HANDLE.findall(text)[0]
    folder = records.loot_dir(ENGAGEMENT)
    assert folder == records.engagement_dir(ENGAGEMENT) / "loot"
    assert folder.stat().st_mode & 0o777 == 0o700 and folder.parent.stat().st_mode & 0o777 == 0o700
    entry = records.loot_path(ENGAGEMENT, keystore.writer_card(ENGAGEMENT).name_key, handle)
    assert entry.stat().st_mode & 0o777 == 0o600
    assert stored(handle, "cookie", "KNIGHTCANARYSESSION0001", "first") == {"handle": handle, "kind": "cookie", "value": "KNIGHTCANARYSESSION0001", "first_run": "first", "tool": "zap"}
    assert [p.name for p in folder.iterdir()] == [entry.name]



def test_a_loot_value_is_sealed():
    # Failed before its fix: the loot store kept each value in a plaintext file named by its handle, with
    # handle.key beside it. Each value is a sealed object of kind loot in the engagement's folder now, under a name keyed
    # by its name key, and the handle key is the writer card's: no file under the Knight home holds the value.
    card = keystore.writer_card(ENGAGEMENT)
    text, count = scrubbed("Set-Cookie: JSESSIONID=KNIGHTCANARYSESSION0001; Path=/", run_id="first")
    assert count == 1
    files = [p for p in records.home().rglob("*") if p.is_file()]
    assert not [p for p in files if b"KNIGHTCANARYSESSION0001" in p.read_bytes()]
    assert "handle.key" not in {p.name for p in files}
    ((kind, handle),) = HANDLE.findall(text)
    assert handle == "L-" + hmac.new(card.loot_key, b"cookie\x00KNIGHTCANARYSESSION0001", hashlib.sha256).hexdigest()[:12]
    (path,) = records.loot_dir(ENGAGEMENT).iterdir()
    assert path.parent == records.engagement_dir(ENGAGEMENT) / "loot"
    assert path.name == evidence.name(card.name_key, "loot", hashlib.sha256(handle.encode()).hexdigest())
    plain = (json.dumps({"handle": handle, "kind": kind, "value": "KNIGHTCANARYSESSION0001", "first_run": "first", "tool": "zap"},
                        indent=2, sort_keys=True) + "\n").encode()
    with keystore.unwrapped(ENGAGEMENT, keystore.configured()) as keys:
        opened = evidence.open_(keys.private_key, path.read_bytes(), evidence.Header(ENGAGEMENT, "loot"), hashlib.sha256(plain).hexdigest())
    assert opened == plain


def test_nothing_is_written_when_no_secret_is_found():
    assert scrubbed("Access-Control-Allow-Origin: *") == ("Access-Control-Allow-Origin: *", 0)
    assert not records.loot_dir(ENGAGEMENT).exists()


def test_a_value_found_in_one_field_is_replaced_in_every_text_field():
    alerts = parse.zap_json_v1(SESSION.read_bytes())
    out, count = loot.scrub(ENGAGEMENT, "z1", "zap", alerts, loot.FIELDS["zap_json_v1"])
    assert count == 6
    text = json.dumps(out)
    assert "KNIGHTCANARY" not in text
    # ZAP's Session Fixation rule puts the id itself in attack: a free text field, so it carries the full handle.
    fixation = next(a for a in out if a["plugin_id"] == 40013)
    assert fixation["attack"] == "{loot:url_secret:" + loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYSESSION0005") + "}"
    assert fixation["path"] == "/rest/user/login?sid={loot:url_secret}" and fixation["param"] == "sid"
    # A rule that names the value as the parameter: param is hashed into the finding id, so it gets a kind alone, and since
    # no detector finds the bare value in the param itself, that kind is the fixed one.
    disclosure = next(a for a in out if a["plugin_id"] == 10024)
    assert disclosure["param"] == "{loot:secret}"
    assert disclosure["evidence"] == "{loot:url_secret:" + loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYSESSION0006") + "}"
    url = next(a for a in out if a["plugin_id"] == 3)
    # The id fields carry the kind alone; the free text fields carry the handle.
    assert url["path"] == "/cart;jsessionid={loot:url_secret}?sid={loot:url_secret}"
    assert url["evidence"] == "{loot:url_secret:" + loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYSESSION0002") + "}"
    cookie = next(a for a in out if a["plugin_id"] == 10010)
    assert cookie["evidence"] == "Set-Cookie: JSESSIONID={loot:cookie:" + loot.handle(ENGAGEMENT, "cookie", "KNIGHTCANARYSESSION0001") + "}; Path=/; HttpOnly"
    assert cookie["param"] == "JSESSIONID"
    # The input list is left as the parser made it.
    assert "KNIGHTCANARYSESSION0001" in alerts[0]["evidence"]
    again, count = loot.scrub(ENGAGEMENT, "z2", "zap", out, loot.FIELDS["zap_json_v1"])
    assert again == out and count == 0


def report(uri, evidence, param="jsessionid"):
    return json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "@host": "juice-shop.lab.test", "@port": "3000", "@ssl": "false", "alerts": [
        {"pluginid": "3", "alertRef": "3", "alert": "Session ID in URL Rewrite", "riskcode": "2", "confidence": "3", "cweid": "200", "wascid": "13", "desc": "<p>x</p>",
         "instances": [{"uri": uri, "method": "GET", "param": param, "attack": "", "evidence": evidence, "otherinfo": ""}]}]}]}).encode()


def test_the_finding_id_holds_across_two_scans_with_different_session_values_and_the_path_fits_the_schema():
    call = {"target": "juice-shop.lab.test", "lane": "web", "tool": "zap", "profile": "baseline"}
    source = {"run_id": "z1", "chain_seq": 3, "record": "x-zap-done.json", "record_sha256": "a" * 64, "evidence_sha256": "b" * 64, "resolved_address": "172.18.0.2"}
    ids, paths = [], []
    for n in ("0001", "0002"):
        alerts = parse.zap_json_v1(report(f"http://juice-shop.lab.test:3000/cart;jsessionid=KNIGHTCANARYSESSION{n}?sid=KNIGHTCANARYSESSION{n}", f"KNIGHTCANARYSESSION{n}"))
        (alert,), count = loot.scrub(ENGAGEMENT, f"z{n}", "zap", alerts, loot.FIELDS["zap_json_v1"])
        assert count == 1
        finding = findings.candidate(ENGAGEMENT, call, alert, source)
        assert findings.problems(finding) == [], findings.problems(finding)
        ids.append(finding["id"])
        paths.append(finding["location"]["path"])
    assert ids[0] == ids[1] and paths[0] == paths[1] == "/cart;jsessionid={loot:url_secret}?sid={loot:url_secret}"
    # The two values were different secrets, so the store holds two entries under two handles.
    assert len(list(records.loot_dir(ENGAGEMENT).iterdir())) == 2
    # Two scans that differ only in a param that is the session value itself give one id too.
    for n in ("0001", "0002"):
        alerts = parse.zap_json_v1(report(f"http://juice-shop.lab.test:3000/search?token=KNIGHTCANARYSESSION{n}", f"KNIGHTCANARYSESSION{n}", param=f"KNIGHTCANARYSESSION{n}"))
        (alert,), count = loot.scrub(ENGAGEMENT, f"p{n}", "zap", alerts, loot.FIELDS["zap_json_v1"])
        assert count == 1 and alert["param"] == "{loot:secret}"
        finding = findings.candidate(ENGAGEMENT, call, alert, source)
        assert findings.problems(finding) == [], findings.problems(finding)
        ids.append(finding["id"])
    assert ids[2] == ids[3] and ids[2] != ids[0]


def test_the_recorded_juice_shop_alerts_come_out_unchanged():
    alerts = parse.zap_json_v1(BASELINE.read_bytes())
    out, count = loot.scrub("lab-unit-baseline", "z1", "zap", alerts, loot.FIELDS["zap_json_v1"])
    assert count == 0 and out == alerts
    assert not records.loot_dir("lab-unit-baseline").exists()


def test_a_crawl_page_path_is_scrubbed_with_the_kind_alone():
    pages = [{"path": "/account;jsessionid=KNIGHTCANARYSESSION0001?sid=KNIGHTCANARYSESSION0002", "title": "Account KNIGHTCANARYSESSION0001", "server": "nginx"}]
    out, count = loot.scrub(ENGAGEMENT, "c1", "scrapling", pages, loot.FIELDS["scrapling_crawl_v1"])
    assert count == 2
    assert out[0]["path"] == "/account;jsessionid={loot:url_secret}?sid={loot:url_secret}"
    assert parse.PATH.fullmatch(out[0]["path"])
    assert out[0]["title"] == "Account {loot:url_secret:" + loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYSESSION0001") + "}"
    assert out[0]["server"] == "nginx"


def test_a_scrubbed_field_stays_within_the_parser_cap_and_never_ends_in_a_cut_handle():
    tail = " Authorization: Bearer KNIGHTCANARYBEARER0004"
    long = "x" * (parse.MAX_FIELD - len(tail)) + tail
    assert len(long) == parse.MAX_FIELD
    text, count = scrubbed(long)
    assert count == 1 and len(text) <= parse.MAX_FIELD and "KNIGHTCANARYBEARER0004" not in text
    no_cut_placeholder(text)
    # With room for it, the handle stays whole.
    text, count = scrubbed(long[40:])
    assert count == 1 and HANDLE.search(text) and len(text) <= parse.MAX_FIELD


def test_the_writer_cards_handle_key_is_the_hmac_key_and_an_engagement_with_no_key_is_refused():
    one = loot.handle(ENGAGEMENT, "cookie", "KNIGHTCANARYSESSION0001")
    key = keystore.writer_card(ENGAGEMENT).loot_key
    assert one == "L-" + hmac.new(key, b"cookie\x00KNIGHTCANARYSESSION0001", hashlib.sha256).hexdigest()[:12]
    with pytest.raises(loot.LootError, match="no evidence key"):
        loot.handle("loot-unit-003", "cookie", "KNIGHTCANARYSESSION0001")


def test_an_engagement_id_that_cannot_name_a_folder_is_refused():
    with pytest.raises(loot.LootError, match="cannot name"):
        loot.scrub("../x", "r1", "zap", [{"evidence": "Authorization: Bearer KNIGHTCANARYBEARER0004"}], {"evidence": parse.MAX_FIELD})


def crawl_page(**page):
    """A crawl page as parse.scrapling_crawl_v1 writes it and run.execute names its target, so graph._page can read it."""
    base = {"target": "juice-shop.lab.test", "path": "/", "status": 200, "content_type": "text/html", "server": None, "powered_by": None,
            "location": None, "title": None, "forms": [], "scripts": [], "truncated": False, "basis": {"status": "observed", "title": "observed"}}
    return {**base, **page}


def test_a_scrubbed_crawl_path_stays_within_the_crawl_cap_and_the_graph_reads_it():
    """A page path the parser capped at MAX_FIELD grows when a short session value becomes a placeholder; the cap is the parser's, not the ZAP URL cap."""
    tail = ";jsessionid=CANARY01"
    path = "/" + "a" * (parse.MAX_FIELD - 1 - len(tail)) + tail
    assert len(path) == parse.MAX_FIELD and parse.PATH.fullmatch(path)
    (out,), count = loot.scrub(ENGAGEMENT, "c1", "scrapling", [crawl_page(path=path)], loot.FIELDS["scrapling_crawl_v1"])
    assert count == 1 and "CANARY01" not in out["path"]
    assert len(out["path"]) <= parse.MAX_FIELD, len(out["path"])
    assert parse.PATH.fullmatch(out["path"])
    no_cut_placeholder(out["path"])
    # graph._page is what knight graph and knight plan read the record through; it refuses a path over the crawl cap.
    read = graph._page(out, "juice-shop.lab.test", "rec.json")
    assert read["path"].startswith("/" + "a" * 10)
    # The ZAP path keeps the URL cap the ZAP parser gives it.
    assert loot.FIELDS["zap_json_v1"]["path"] == parse.MAX_URL and loot.FIELDS["scrapling_crawl_v1"]["path"] == parse.MAX_FIELD


def test_a_value_quoted_in_html_evidence_is_the_bare_value_and_is_replaced_where_it_stands_alone():
    """A URL inside markup must give the bare value, or the copy of it in another field is missed and the store holds markup."""
    rows = [{"evidence": '<a href="/account?token=KNIGHTCANARYTOKEN0010">x</a>', "attack": "KNIGHTCANARYTOKEN0010", "path": "/account"}]
    (out,), count = loot.scrub(ENGAGEMENT, "r1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1
    h = loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYTOKEN0010")
    assert out["evidence"] == '<a href="/account?token={loot:url_secret:' + h + '}">x</a>'
    assert out["attack"] == "{loot:url_secret:" + h + "}"
    assert stored(h, "url_secret", "KNIGHTCANARYTOKEN0010", "r1")["value"] == "KNIGHTCANARYTOKEN0010"


def test_a_path_parameter_before_another_segment_keeps_the_segment_and_scrubs_the_bare_evidence():
    """ZAP's Session ID in URL Rewrite alert: the id sits on a directory segment and the evidence is the bare id."""
    rows = [{"path": "/app;jsessionid=KNIGHTCANARYSESSION0012/index.jsp", "evidence": "KNIGHTCANARYSESSION0012", "param": "jsessionid", "attack": None}]
    (out,), count = loot.scrub(ENGAGEMENT, "r1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1
    assert out["path"] == "/app;jsessionid={loot:url_secret}/index.jsp"
    assert out["evidence"] == "{loot:url_secret:" + loot.handle(ENGAGEMENT, "url_secret", "KNIGHTCANARYSESSION0012") + "}"
    assert out["param"] == "jsessionid"


def test_a_planted_value_that_is_a_piece_of_a_handle_corrupts_no_other_handle():
    """A target that sends a cookie equal to a piece of the handle text must not rewrite the handles the batch already carries."""
    rows = [{"evidence": "Set-Cookie: sid=abcdefgh12345678; Path=/", "path": "/"}, {"evidence": "Set-Cookie: x=cookie:L; Path=/", "path": "/"}]
    out, count = loot.scrub(ENGAGEMENT, "r1", "zap", rows, loot.FIELDS["zap_json_v1"])
    h = loot.handle(ENGAGEMENT, "cookie", "abcdefgh12345678")
    assert out[0]["evidence"] == "Set-Cookie: sid={loot:cookie:" + h + "}; Path=/", out[0]["evidence"]
    assert HANDLE.findall(out[0]["evidence"]) == [("cookie", h)]
    # Every handle written resolves to an entry in the store.
    for row in out:
        for _, handle in HANDLE.findall(row["evidence"]):
            assert records.loot_path(ENGAGEMENT, keystore.writer_card(ENGAGEMENT).name_key, handle).is_file(), handle
    # A value that reads as a handle, a placeholder or a piece of one is never taken as a secret.
    for text in ("Set-Cookie: sid=L-0123456789ab; Path=/", "Set-Cookie: sid=xxL-0123456789abxx; Path=/", "Set-Cookie: sid=zzloot:zz; Path=/", "/cart;jsessionid={loot:url_secret}"):
        assert scrubbed(text) == (text, 0), text


def test_a_crawl_pages_location_form_actions_and_scripts_are_scrubbed_with_the_kind_alone():
    """A Java application with URL rewriting puts the live id in the redirect target, every form action and every script URL too."""
    sid = "KNIGHTCANARYSESSION0014"
    page = crawl_page(path="/", status=302, location=f"/account;jsessionid={sid}",
                      forms=[{"action": f"/login;jsessionid={sid}", "method": "post", "inputs": ["email", "password"]}, {"action": None, "method": "get", "inputs": []}],
                      scripts=[f"/main.js;jsessionid={sid}", "/other.js", f"/x.js?token={sid}"])
    before = json.dumps(page, sort_keys=True)
    (out,), count = loot.scrub(ENGAGEMENT, "c1", "scrapling", [page], loot.FIELDS["scrapling_crawl_v1"])
    assert count == 1
    assert sid not in json.dumps(out)
    assert out["location"] == "/account;jsessionid={loot:url_secret}"
    assert out["forms"][0]["action"] == "/login;jsessionid={loot:url_secret}" and out["forms"][0]["inputs"] == ["email", "password"]
    assert out["forms"][1] == {"action": None, "method": "get", "inputs": []}
    assert out["scripts"] == ["/main.js;jsessionid={loot:url_secret}", "/other.js", "/x.js?token={loot:url_secret}"]
    # The input page, its forms and its scripts are left as the parser made them.
    assert json.dumps(page, sort_keys=True) == before
    # graph._page reads the scrubbed page: every link is still one on this origin, within the crawl cap.
    read = graph._page(out, "juice-shop.lab.test", "rec.json")
    assert read["location"] == out["location"] and read["scripts"] == out["scripts"] and read["forms"][0]["action"] == out["forms"][0]["action"]
    for name in ("location", "forms[].action", "scripts[]"):
        assert loot.FIELDS["scrapling_crawl_v1"][name] == parse.MAX_FIELD


# --- And more -------------------------------------------------------------------------------------------------------


def _ids_of_plugin(rows, plugin, run_id):
    call = {"target": "juice-shop.lab.test", "lane": "web", "tool": "zap", "profile": "baseline"}
    source = {"run_id": run_id, "chain_seq": 3, "record": "x-zap-done.json", "record_sha256": "a" * 64, "evidence_sha256": "b" * 64, "resolved_address": "172.18.0.2"}
    out, _ = loot.scrub(ENGAGEMENT, run_id, "zap", rows, loot.FIELDS["zap_json_v1"])
    found = [findings.candidate(ENGAGEMENT, call, a, source) for a in out if a["plugin_id"] == plugin]
    for f in found:
        assert findings.problems(f) == [], findings.problems(f)
    return [(f["id"], f["location"]["path"]) for f in found]


def cookie_report(evidence):
    return json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "@host": "juice-shop.lab.test", "@port": "3000", "@ssl": "false", "alerts": [
        {"pluginid": "10010", "alertRef": "10010", "alert": "Cookie No HttpOnly Flag", "riskcode": "1", "confidence": "2", "cweid": "1004", "wascid": "13", "desc": "<p>x</p>",
         "instances": [{"uri": "http://juice-shop.lab.test:3000/rest/user/login", "method": "POST", "param": "JSESSIONID", "attack": "", "evidence": evidence, "otherinfo": ""}]}]}]}).encode()


def test_a_kind_only_placeholder_takes_its_kind_from_its_own_field_so_another_alert_cannot_change_the_finding_id():
    """A Java application that rewrites URLs sends the same id in a Set-Cookie line and in the URL; a scan that sees both must give the URL alert the id a scan that sees only the URL gives it."""
    sid = "KNIGHTCANARYSESSION0015"
    url = parse.zap_json_v1(report(f"http://juice-shop.lab.test:3000/cart;jsessionid={sid}", sid))
    cookie = parse.zap_json_v1(cookie_report(f"Set-Cookie: JSESSIONID={sid}; Path=/; HttpOnly"))
    alone = _ids_of_plugin(url, 3, "s1")
    beside = _ids_of_plugin(cookie + url, 3, "s2")
    # The same row's evidence names the value as an Authorization credential, and evidence is read before path.
    url_auth = parse.zap_json_v1(report(f"http://juice-shop.lab.test:3000/cart;jsessionid={sid}", f"Authorization: Bearer {sid}"))
    in_evidence = _ids_of_plugin(url_auth, 3, "s3")
    assert alone == beside == in_evidence == [(alone[0][0], "/cart;jsessionid={loot:url_secret}")]


def test_a_value_a_field_holds_only_because_another_field_showed_it_gets_a_fixed_kind():
    """A param that is the session value itself has no detector of its own, so its placeholder names no detector's kind."""
    sid = "KNIGHTCANARYSESSION0016"
    rows = [{"evidence": f"Set-Cookie: JSESSIONID={sid}; Path=/", "path": "/", "param": sid}]
    (out,), count = loot.scrub(ENGAGEMENT, "r1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1 and out["param"] == "{loot:secret}"
    rows = [{"evidence": f"Authorization: Bearer {sid}", "path": "/", "param": sid}]
    (out,), _ = loot.scrub(ENGAGEMENT, "r2", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert out["param"] == "{loot:secret}"


def test_a_cookie_value_that_equals_a_path_leaves_every_path_valid():
    """The target picks its cookies: a value equal to a page path must not turn another alert's path or a crawl page's path into one the schema refuses."""
    cookie = parse.zap_json_v1(cookie_report("Set-Cookie: returnTo=/account/settings; Path=/"))
    page = parse.zap_json_v1(report("http://juice-shop.lab.test:3000/account/settings?tab=1", "", param="tab"))
    ((_, path),) = _ids_of_plugin(cookie + page, 3, "v1")
    assert path == "/account/settings?tab=1"
    # The path's own session value still goes when the value another field showed has to stay.
    page = parse.zap_json_v1(report("http://juice-shop.lab.test:3000/account/settings?sid=KNIGHTCANARYSESSION0017", "", param="sid"))
    ((_, path),) = _ids_of_plugin(cookie + page, 3, "v2")
    assert path == "/account/settings?sid={loot:url_secret}"
    pages = [crawl_page(path="/account/settings", title="Cookie: returnTo=/account/settings", location="/account/settings", scripts=["/account/settings"])]
    (out,), count = loot.scrub(ENGAGEMENT, "c1", "scrapling", pages, loot.FIELDS["scrapling_crawl_v1"])
    assert count == 1 and out["path"] == "/account/settings"
    read = graph._page(out, "juice-shop.lab.test", "rec.json")
    assert read["path"] == "/account/settings"
    # A link only has to stay one on this origin, which a placeholder in its place does, so the graph reads it too.
    assert out["location"] == "{loot:secret}" and read["location"] == out["location"] and read["scripts"] == ["{loot:secret}"]


@pytest.mark.parametrize("n", range(210, 221))
def test_a_placeholder_an_earlier_one_pushes_across_the_cap_leaves_no_piece_of_itself(n):
    """Each placeholder is longer than the value it stands for, so the first can push the second across the cap at any of its characters."""
    path = ("/a;sid=CANARY01/" + "b" * n + ";jsessionid=CANARY02")[: parse.MAX_FIELD]
    (out,), count = loot.scrub(ENGAGEMENT, "c1", "scrapling", [crawl_page(path=path)], loot.FIELDS["scrapling_crawl_v1"])
    assert count == 2 and "CANARY0" not in out["path"] and len(out["path"]) <= parse.MAX_FIELD
    no_cut_placeholder(out["path"])
    assert out["path"].startswith("/a;sid={loot:url_secret}/bbb")
    graph._page(out, "juice-shop.lab.test", "rec.json")
    # The same in free text, where the placeholders carry the handle and so are longer: the second one straddles the cap.
    evidence = "Cookie: sid=CANARY01; " + "b" * (n - 29) + " Authorization: Bearer CANARY02"
    assert len(evidence) <= parse.MAX_FIELD
    text, count = scrubbed(evidence)
    assert count == 2 and "CANARY0" not in text and len(text) <= parse.MAX_FIELD
    no_cut_placeholder(text)


def test_a_zap_path_the_scrub_cuts_back_to_the_url_cap_is_marked_truncated():
    """A placeholder is longer than the value it stands for, so a path the parser kept whole can grow past MAX_URL; the finding must not call the cut path complete."""
    tail = ";jsessionid=KNIGHTCANARY01"
    path = "/" + "a" * (parse.MAX_URL - 2 - len(tail)) + tail
    (alert,) = parse.zap_json_v1(report("http://juice-shop.lab.test:3000" + path, ""))
    assert alert["path"] == path and alert["path_truncated"] is False
    ((_, cut),) = _ids_of_plugin([alert], 3, "t1")
    assert len(cut) <= parse.MAX_URL and "KNIGHTCANARY01" not in cut and cut.endswith(";jsessionid=")
    (out,), _ = loot.scrub(ENGAGEMENT, "t1", "zap", [alert], loot.FIELDS["zap_json_v1"])
    assert out["path_truncated"] is True and alert["path_truncated"] is False
    call = {"target": "juice-shop.lab.test", "lane": "web", "tool": "zap", "profile": "baseline"}
    source = {"run_id": "t1", "chain_seq": 3, "record": "x-zap-done.json", "record_sha256": "a" * 64, "evidence_sha256": "b" * 64, "resolved_address": "172.18.0.2"}
    assert findings.candidate(ENGAGEMENT, call, out, source)["location"]["path_truncated"] is True
    # A path the placeholder still fits in keeps the parser's flag.
    (alert,) = parse.zap_json_v1(report("http://juice-shop.lab.test:3000/" + path[40:], ""))
    (out,), _ = loot.scrub(ENGAGEMENT, "t2", "zap", [alert], loot.FIELDS["zap_json_v1"])
    assert out["path"].endswith(";jsessionid={loot:url_secret}") and out["path_truncated"] is False


def test_a_loot_folder_or_key_the_file_system_refuses_is_a_loot_error():
    """run.execute and findings.collect catch LootError alone; any other error would escape them after the tool ran."""
    rows = [{"evidence": "Authorization: Bearer KNIGHTCANARYBEARER0004"}]
    records.loot_dir(ENGAGEMENT).write_text("not a folder\n")
    with pytest.raises(loot.LootError, match="cannot"):
        loot.scrub(ENGAGEMENT, "r1", "zap", rows, {"evidence": parse.MAX_FIELD})
    records.loot_dir(ENGAGEMENT).unlink()
    # A writer card the file system no longer gives up is a LootError too.
    keystore.forget()
    records.forget()
    for card in records.engagement_dir(ENGAGEMENT).joinpath("keys").iterdir():
        card.unlink()
    with pytest.raises(loot.LootError, match="cannot"):
        loot.scrub(ENGAGEMENT, "r1", "zap", rows, {"evidence": parse.MAX_FIELD})
