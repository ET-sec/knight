"""src/knight/loot.py: a secret a tool's output carries moves to the loot store and the record keeps a handle (LOOT-01, ES0).

Every test here failed before loot.py existed: there was no module, so a
session value a ZAP report carried went into the run record and the finding.
The secret shapes below are built at run time from plain pieces so no file in
the repository holds one, and every value is a synthetic canary.
"""

import hashlib
import hmac
import json
import random
import re
import time
import urllib.parse
from pathlib import Path

import pytest

import sealed
from knight import evidence, findings, graph, keystore, loot, parse, parsers, records
from knight import report as knight_report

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
# A GitHub App's installation token in its longer form: the App's id and a JSON Web Token behind the prefix.
GITHUB_APP_TOKEN = "gh" + "s_" + "1234567_" + JWT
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
    # Every spelling HTML has for that `&`, and the first pair of a fragment, where a sign-in answer puts
    # its token (OAuth's implicit grant). The first pair stood bare, and the other spellings lost what follows the slash.
    ('<a href="/x?a=1&#038;' + 'token=' + 'KNIGHTCANARY/TOKEN0020+==">x</a>', "url_secret", "KNIGHTCANARY/TOKEN0020+=="),
    ('<a href="/x?a=1&#x26;' + 'token=' + 'KNIGHTCANARY/TOKEN0021+==">x</a>', "url_secret", "KNIGHTCANARY/TOKEN0021+=="),
    ('<a href="/x?a=1&#X0026;' + 'token=' + 'KN/KNIGHTCANARYTOKEN0022">x</a>', "url_secret", "KN/KNIGHTCANARYTOKEN0022"),
    ('<a href="/x?a=1&AMP;' + 'token=' + 'KNIGHTCANARY/TOKEN0023+==">x</a>', "url_secret", "KNIGHTCANARY/TOKEN0023+=="),
    ("Location: https://app.example.com/back#" + "access_token=" + "KNIGHTCANARY/TOKEN0024&state=1", "url_secret", "KNIGHTCANARY/TOKEN0024"),
    ("/back#" + "id_token=" + "KNIGHTCANARYTOKEN0025", "url_secret", "KNIGHTCANARYTOKEN0025"),
    # The name and the value are joined at run time, so the file holds no `name=value` pair the secret scan reads as a key.
    ("/api?api_key=" + "KNIGHTCANARYAPIKEY0008", "url_secret", "KNIGHTCANARYAPIKEY0008"),
    ("/reset?password=" + "KNIGHTCANARYPASSWORD09", "url_secret", "KNIGHTCANARYPASSWORD09"),
    ("Authorization: Bearer KNIGHTCANARYBEARER0004", "authorization", "KNIGHTCANARYBEARER0004"),
    ("Authorization: Negotiate KNIGHTCANARYNEGOTIATE01", "authorization", "KNIGHTCANARYNEGOTIATE01"),
    ("Authorization: KNIGHTCANARYRAWTOKEN0013", "authorization", "KNIGHTCANARYRAWTOKEN0013"),
    (f"token {JWT} in the body", "jwt", JWT),
    (f"key id {AWS_KEY} seen", "aws_access_key_id", AWS_KEY),
    (f"remote {GITHUB_TOKEN}", "github_token", GITHUB_TOKEN),
    # Failed before: no shape knew the longer form, so a token a page gave away on a plain line stood in the record.
    (f"remote {GITHUB_APP_TOKEN} seen", "github_app_token", GITHUB_APP_TOKEN),
    (f'{{"token":"{GITHUB_APP_TOKEN}"}}', "github_app_token", GITHUB_APP_TOKEN),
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


def _written(pages, plant, run_id="w1"):
    rows = [{"evidence": "", "attack": "", "path": page, "param": "q"} for page in pages] + [{"evidence": "", "attack": "", "path": f"/a?{plant}", "param": "a"}]
    return rows, loot.scrub_written({"engagement": ENGAGEMENT, "run_id": run_id, "tool": "zap"}, "zap_json_v1", rows)


def test_two_places_another_alert_blanked_to_one_text_are_told_apart_and_stay_withheld():
    # Failed before: a target that shows two page names under a secret's name blanked both pages' paths to
    # one text, and one finding stood for both. Failed before: loot had no scrub_written, and no record told them apart.
    rows, (first, second, own) = _written(["/shop/products?q=x%27", "/shop/invoices?q=x%27"], "token=products&key=invoices")
    assert first["path"] == second["path"] == "/shop/{loot:secret}?q=x%27"
    assert re.fullmatch("[0-9a-f]{32}", first[loot.PLACE_KEY]) and first[loot.PLACE_KEY] != second[loot.PLACE_KEY]
    # Nothing more is left bare, and the planted link's own row, which shows its values itself, gets no digest.
    assert "products" not in json.dumps([first, second, own]) and "invoices" not in json.dumps([first, second, own])
    assert loot.PLACE_KEY not in own and rows[0] == {"evidence": "", "attack": "", "path": "/shop/products?q=x%27", "param": "q"}
    # The digest is of the place and of nothing the plant says, so another plant in a later scan gives the same one. The id hashes the
    # shown place beside it, so a plant that blanks other words of one page still gives that page another id.
    _rows, (again, *_rest) = _written(["/shop/products?q=x%27"], "sid=products&session=zzzzzzzzzz", "w2")
    assert again[loot.PLACE_KEY] == first[loot.PLACE_KEY]
    # It is keyed: another engagement's is another, and no plain hash of the place gives it.
    other = loot.scrub_written({"engagement": "loot-unit-002", "run_id": "w3", "tool": "zap"}, "zap_json_v1", rows)
    assert other[0][loot.PLACE_KEY] != first[loot.PLACE_KEY]
    # A blanked parameter name is told apart the same way.
    rows = [{"evidence": "", "attack": "", "path": "/login", "param": name} for name in ("username", "password1")]
    named = loot.scrub_written({"engagement": ENGAGEMENT, "run_id": "w4", "tool": "zap"}, "zap_json_v1",
                               [*rows, {"evidence": "", "attack": "", "path": "/a?token=username&key=password1", "param": "a"}])
    assert named[0]["param"] == named[1]["param"] == "{loot:secret}" and named[0][loot.PLACE_KEY] != named[1][loot.PLACE_KEY]


def test_a_place_that_shows_its_own_secret_gets_no_digest_and_a_read_never_makes_one():
    call = {"engagement": ENGAGEMENT, "run_id": "w5", "tool": "zap"}
    # A page whose own link carries the session value, in the path or as the parameter, keeps the id it always had, scan after scan.
    for n in ("0021", "0022"):
        sid = f"KNIGHTCANARYSESSION{n}"
        rows = [{"evidence": f"Set-Cookie: JSESSIONID={sid}; Path=/", "attack": "", "path": f"/cart;jsessionid={sid}?sid={sid}", "param": "q"},
                {"evidence": "", "attack": "", "path": f"/search?token={sid}", "param": sid}]
        assert all(loot.PLACE_KEY not in row for row in loot.scrub_written(call, "zap_json_v1", rows))
        # Nor one whose own evidence alone shows it, bare in the path: a digest is never of the row's own secret.
        rows = [{"evidence": f"Set-Cookie: JSESSIONID={sid}; Path=/", "attack": "", "path": f"/app/{sid}/cart", "param": "q"}]
        (row,) = loot.scrub_written(call, "zap_json_v1", rows)
        assert row["path"] == "/app/{loot:secret}/cart" and loot.PLACE_KEY not in row
    # A session value only another alert shows is in the digest, so this place gets a new one with each session.
    new = []
    for n in ("0023", "0024"):
        rows = [{"evidence": f"Set-Cookie: JSESSIONID=KNIGHTCANARYSESSION{n}; Path=/", "attack": "", "path": "/login", "param": "q"},
                {"evidence": "", "attack": "", "path": f"/app/KNIGHTCANARYSESSION{n}/cart", "param": "q"}]
        new.append(loot.scrub_written(call, "zap_json_v1", rows)[1])
    assert new[0]["path"] == new[1]["path"] == "/app/{loot:secret}/cart" and new[0][loot.PLACE_KEY] != new[1][loot.PLACE_KEY]
    # A record from before the digest is scrubbed when it is read (findings._web_candidates), by scrub alone: no id of an older chain moves.
    rows = [{"evidence": "", "attack": "", "path": "/shop/products", "param": "q"}, {"evidence": "", "attack": "", "path": "/a?token=products", "param": "a"}]
    out, _count = loot.scrub(ENGAGEMENT, "w6", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert out[0]["path"] == "/shop/{loot:secret}" and all(loot.PLACE_KEY not in row for row in out)
    # A record that holds one keeps it whole when it is read again.
    kept = loot.scrub_written(call, "zap_json_v1", rows)
    assert loot.PLACE_KEY in kept[0] and loot.scrub(ENGAGEMENT, "w7", "zap", kept, loot.FIELDS["zap_json_v1"]) == (kept, 0)
    # Only a scanner alert's place makes a finding's id; a crawl's rows are written as they were.
    page = {"path": "/shop/products", "title": "", "location": None, "forms": [], "scripts": []}
    plant = {**page, "path": "/a?token=products"}
    assert all(loot.PLACE_KEY not in row for row in loot.scrub_written({**call, "tool": "scrapling"}, "scrapling_crawl_v1", [page, plant]))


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


def test_a_sqlmap_payload_the_scrub_cuts_back_to_the_field_cap_is_marked_truncated():
    """A handle is longer than the value it stands for, so a payload the parser kept whole can grow past MAX_FIELD."""
    # Built by hand from the recorded hit: a payload that ends in a canary session value, a few characters under the cap.
    doc = json.loads((ROOT / "tests" / "fixtures" / "sqlmap" / "api-hit.json").read_bytes())
    tail = "&sid=KNIGHTCANARYINJECT0002"
    payload = "q=" + "a" * (parse.MAX_FIELD - 4 - len(tail)) + tail
    doc["data"]["data"][1]["value"][0]["data"][0]["payload"] = payload
    (point,) = parse.sqlmap_json_v1(json.dumps(doc).encode())
    assert point["payload"] == payload and point["payload_truncated"] is False
    (out,), _ = loot.scrub(ENGAGEMENT, "s1", "sqlmap", [point], loot.FIELDS["sqlmap_json_v1"])
    assert len(out["payload"]) <= parse.MAX_FIELD and "KNIGHTCANARY" not in out["payload"] and out["payload"].endswith("&sid=")
    assert out["payload_truncated"] is True and point["payload_truncated"] is False


def _sqlmap_point(place, payload):
    """Built by hand from the recorded hit: one injection point at `place` whose technique sent `payload`."""
    doc = json.loads((ROOT / "tests" / "fixtures" / "sqlmap" / "api-hit.json").read_bytes())
    point = doc["data"]["data"][1]["value"][0]
    point["place"] = place
    point["data"][0]["payload"] = payload
    (record,) = parse.sqlmap_json_v1(json.dumps(doc).encode())
    return record


# A canary session value, kept apart from the pair names so no line reads as an assignment of a key.
PAIR_CANARY = "KNIGHTCANARYPAIR0001"


@pytest.mark.parametrize(("place", "payload", "kind", "secret", "kept"), [
    # Built by hand: examples, each session value a canary. sqlmap writes a Cookie place's payload as the
    # whole cookie string, its pairs split by "; ", the tested value first or among the rest; the other pairs are the
    # session the run sent.
    ("Cookie", "PHPSESSID=" + PAIR_CANARY + "' AND 1=1-- -; security=low", "cookie", PAIR_CANARY, "' AND 1=1-- -; security=low"),
    ("Cookie", "id=1' AND 1=1-- -; security=low; PHPSESSID=" + PAIR_CANARY, "cookie", PAIR_CANARY, "id=1' AND 1=1-- -; security=low; PHPSESSID="),
    # A GET or POST payload is the whole query or body, so a session value can be its first pair, with no `?` or `&` before it.
    ("GET", "session_token=" + PAIR_CANARY + "&id=1' AND 1=1", "url_secret", PAIR_CANARY, "&id=1' AND 1=1"),
    ("POST", "api_key=" + PAIR_CANARY + "&id=1' AND 1=1", "url_secret", PAIR_CANARY, "&id=1' AND 1=1"),
])
def test_a_session_value_a_sqlmap_payload_carries_as_a_pair_of_its_place_gets_a_handle(place, payload, kind, secret, kept):
    point = _sqlmap_point(place, payload)
    assert loot.detect(payload) == []
    (out,), count = loot.scrub(ENGAGEMENT, "s3", "sqlmap", [point], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and secret not in out["payload"] and kept in out["payload"], out["payload"]
    ((found_kind, h),) = HANDLE.findall(out["payload"])
    assert found_kind == kind and h == loot.handle(ENGAGEMENT, kind, secret)


def test_a_sqlmap_payload_pair_whose_name_says_nothing_of_a_secret_keeps_its_value_outside_a_cookie():
    """Outside a cookie, only a pair whose name says session, token, key, secret or password moves; a short value never does."""
    for place, payload in (("GET", "id=0123456789abcdef' AND 1=1"), ("Cookie", "security=low; id=1' AND 1=1-- -"), ("URI", "http://rec-juice:3000/a;x=0123456789abcdef")):
        (out,), count = loot.scrub(ENGAGEMENT, "s4", "sqlmap", [_sqlmap_point(place, payload)], loot.FIELDS["sqlmap_json_v1"])
        assert count == 0 and out["payload"] == payload, place


def test_a_url_or_redirect_the_scrub_cuts_back_to_the_url_cap_is_marked_truncated():
    """A handle is longer than the value it stands for, so a URL the parser kept whole can grow past MAX_URL; the record must not call the cut URL complete."""
    # Built by hand from the recordings: a redirect and URLs that end in a canary session value, a few characters
    # under the cap.
    tail = "?session=KNIGHTCANARYPATHS0004"
    doc = json.loads((ROOT / "tests" / "fixtures" / "ffuf" / "all.of-json.json").read_bytes())
    (moved,) = [r for r in doc["results"] if r["redirectlocation"]]
    moved["redirectlocation"] = "https://github.com/" + "a" * (parse.MAX_URL - 21 - len(tail)) + tail
    moved["url"] = "http://rec-juice:3000/" + "b" * (parse.MAX_URL - 24 - len(tail)) + tail
    (point,) = [r for r in parse.ffuf_json_v1(json.dumps(doc).encode()) if r["redirect_location"]]
    assert (point["url_truncated"], point["redirect_location_truncated"]) == (False, False)
    (out,), _ = loot.scrub(ENGAGEMENT, "f2", "ffuf", [point], loot.FIELDS["ffuf_json_v1"])
    for field in ("url", "redirect_location"):
        assert len(out[field]) <= parse.MAX_URL and "KNIGHTCANARY" not in out[field] and out[field].endswith("?session="), field
        assert out[f"{field}_truncated"] is True and point[f"{field}_truncated"] is False
    doc = json.loads((ROOT / "tests" / "fixtures" / "sqlmap" / "api-hit.json").read_bytes())
    doc["data"]["data"][0]["value"]["url"] = "http://rec-juice:3000/" + "c" * (parse.MAX_URL - 24 - len(tail)) + tail
    (point,) = parse.sqlmap_json_v1(json.dumps(doc).encode())
    assert point["url_truncated"] is False
    (out,), _ = loot.scrub(ENGAGEMENT, "s2", "sqlmap", [point], loot.FIELDS["sqlmap_json_v1"])
    assert out["url"].endswith("?session=") and out["url_truncated"] is True and out["payload_truncated"] is False


def test_a_value_another_field_showed_never_rewrites_the_authority_of_a_url():
    """The target picks its redirect: a session value equal to the host and port must leave every URL ffuf asked for on
    its host and port (the kept place is the authority). A session value equal to a PATH no longer holds the path: it is
    redacted there (row 18), while the host and port stay."""
    # Built by hand from the recording: the one redirect carries the host and port as a session value, and a second
    # copy carries a path ffuf asked for; one URL keeps a session value of its own, which still goes.
    doc = json.loads((ROOT / "tests" / "fixtures" / "ffuf" / "all.of-json.json").read_bytes())
    (moved,) = [r for r in doc["results"] if r["redirectlocation"]]
    moved["redirectlocation"] += "?session=rec-juice:3000&token=/robots.txt"
    doc["results"][0]["url"] += "?sid=KNIGHTCANARYPATHS0003"
    rows = parse.ffuf_json_v1(json.dumps(doc).encode())
    out, count = loot.scrub(ENGAGEMENT, "f1", "ffuf", rows, loot.FIELDS["ffuf_json_v1"])
    assert count == 3
    assert [row["url"] for row in out[1:]] == [row["url"] for row in rows[1:]]
    # The host and port (rec-juice:3000) stay; the foreign path value (/robots.txt) is redacted with the authority-end
    # slash kept; the own query session goes.
    assert re.fullmatch(
        r"http://rec-juice:3000/\{loot:url_secret:L-[0-9a-f]{12}\}\?sid=\{loot:url_secret:L-[0-9a-f]{12}\}", out[0]["url"]
    ), out[0]["url"]
    (redirect,) = [row["redirect_location"] for row in out if row["redirect_location"]]
    assert "rec-juice:3000" not in redirect and "/robots.txt" not in redirect and len(HANDLE.findall(redirect)) == 2


def test_a_loot_folder_or_key_the_file_system_refuses_is_a_loot_error():
    """run.execute and findings.collect catch LootError alone; any other error would escape them after the tool ran.
    Row 22: a store failure stays a plain LootError and is never a ScrubFault (the detector's own deterministic fault),
    so run files it as a transient a later try might mend, not as Knight's own fatal fault."""
    rows = [{"evidence": "Authorization: Bearer KNIGHTCANARYBEARER0004"}]
    records.loot_dir(ENGAGEMENT).write_text("not a folder\n")
    with pytest.raises(loot.LootError, match="cannot") as sealed_fault:
        loot.scrub(ENGAGEMENT, "r1", "zap", rows, {"evidence": parse.MAX_FIELD})
    assert not isinstance(sealed_fault.value, loot.ScrubFault)
    records.loot_dir(ENGAGEMENT).unlink()
    # A writer card the file system no longer gives up is a LootError too.
    keystore.forget()
    records.forget()
    for card in records.engagement_dir(ENGAGEMENT).joinpath("keys").iterdir():
        card.unlink()
    with pytest.raises(loot.LootError, match="cannot") as kept_fault:
        loot.scrub(ENGAGEMENT, "r1", "zap", rows, {"evidence": parse.MAX_FIELD})
    assert not isinstance(kept_fault.value, loot.ScrubFault)


def test_the_secret_scanner_replaces_in_one_pass_whatever_the_secret_count():
    """loot._Scanner is the batch replacement. A target that plants many shared prefix secrets below the count cap could
    once drive the parent's regex alternation to minutes of CPU. The automaton visits each character a bounded number of
    times whatever the secret count, so the step count tracks the text length, not how many secrets there are."""
    text = "A" * 2000  # a run of the shared prefix, no full match, so the output is unchanged and only the scan cost is read

    def steps_for(n: int) -> int:
        words = ["A" * j + "ZZZZZZZZ" for j in range(1, n + 1)]
        scanner = loot._Scanner(words)
        before = loot.SCAN_STEPS
        assert scanner.replace(text, lambda s: "{loot:secret}") == text
        return loot.SCAN_STEPS - before

    small = steps_for(50)
    big = steps_for(500)
    assert small >= len(text), small  # at least one transition per character: the scan ran
    assert small <= 8 * len(text), small  # and a bounded number per character, not one per secret
    assert big <= small * 2, (small, big)  # ten times the secrets is not ten times the cost: one pass, not one per secret


def test_the_secret_scanner_takes_the_longest_secret_at_each_start_non_overlapping():
    """The automaton reproduces the old longest first alternation: at each start the longest secret wins, the match is
    consumed, and a shorter secret inside it is not replaced again."""
    scanner = loot._Scanner(["token=abcd", "abcd", "bc"])
    assert scanner.replace("x token=abcd y bc z", lambda s: f"<{s}>") == "x <token=abcd> y <bc> z"
    # A value that contains another: the longer one is taken whole, the inner one is consumed.
    assert loot._Scanner(["abcde", "cde"]).replace("abcde", lambda s: "#") == "#"


def _wrap(s: str) -> str:
    return "{" + s + "}"


def test_the_secret_scanner_redacts_the_union_of_overlapping_secrets():
    """When detected values overlap, the scanner redacts the union of their spans, so no character of any
    survives. Row 2's non-union walk left the overlapping tail bare ("{aa}a", "{ab}cd", "{aa}bc"); the old regex did the
    same. Non-overlapping values are unchanged, one handle each."""
    assert loot._Scanner(["a", "aa"]).replace("aaa", _wrap) == "{aa}{aa}"  # repeated, self-overlapping
    assert loot._Scanner(["ab", "bcd", "cd"]).replace("abcd", _wrap) == "{ab}{bcd}"  # shorter shares a longer one's end
    assert loot._Scanner(["aa", "abc", "bc"]).replace("aabc", _wrap) == "{aa}{abc}"
    # a value fully inside another's span is covered by the enclosing handle, not emitted again
    assert loot._Scanner(["abcde", "cde"]).replace("abcde", _wrap) == "{abcde}"
    # adjacent (touching, not overlapping) values are two handles, not merged
    assert loot._Scanner(["abcd", "efgh"]).replace("abcdefgh", _wrap) == "{abcd}{efgh}"


def _overlapping(words: list[str], text: str) -> bool:
    """Whether some detected value begins inside another's span and reaches past its end (the only shape where the union
    rule and the older longest-first regex differ)."""
    occ = {}
    for p in range(len(text)):
        best = max((len(w) for w in words if w and text.startswith(w, p)), default=0)
        if best:
            occ[p] = best
    return any(s1 < s2 < s1 + l1 and s2 + l2 > s1 + l1 for s1, l1 in occ.items() for s2, l2 in occ.items())


def test_the_secret_scanner_matches_the_old_regex_except_on_overlapping_inputs():
    """A differential against the exact regex the old scrub replaced (a length-descending alternation, longest first),
    over seeded random small-alphabet inputs with nested, suffix-sharing, repeated and overlapping secrets. The scanner
    equals the old regex on every input whose detected values do not overlap; where it differs, the input overlaps and
    the scanner has redacted the union, which the old regex left fragmented. So: a difference implies an
    overlap."""

    def old_regex_replace(words: list[str], text: str, repl) -> str:
        if not words:
            return text
        pattern = re.compile("|".join(re.escape(s) for s in sorted(set(words), key=len, reverse=True)))
        return pattern.sub(lambda m: repl(m.group(0)), text)

    rng = random.Random(20261124)
    alphabet = "abc"
    seen_overlap = 0
    for _ in range(30000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        words = list({"".join(rng.choice(alphabet) for _ in range(rng.randint(1, 5))) for _ in range(rng.randint(0, 5))})
        # Coverage, independent of the walk: the union of every occurrence span must be exactly the characters the
        # scanner redacts. With a sentinel repl, the characters left are exactly the text characters in no occurrence.
        covered = set()
        for p in range(len(text)):
            length = max((len(w) for w in words if w and text.startswith(w, p)), default=0)
            if length:
                covered.update(range(p, p + length))
        got_sentinel = loot._Scanner(words).replace(text, lambda _s: "\x00")
        assert got_sentinel.replace("\x00", "") == "".join(c for i, c in enumerate(text) if i not in covered), (words, text)
        # Each handle names a real word, and non-overlapping inputs match the old regex; a difference implies an overlap.
        got = loot._Scanner(words).replace(text, _wrap)
        assert all(h in words for h in re.findall(r"\{([^}]*)\}", got)), (words, text, got)
        expected = old_regex_replace(words, text, _wrap)
        if got != expected:
            assert _overlapping(words, text), (words, text, expected, got)
            seen_overlap += 1
    assert seen_overlap > 0, "the sample produced no overlapping input, so the differential proved nothing"


def test_the_scrub_leaves_no_detected_secret_in_the_clear_on_suffix_sharing_values():
    """End to end through loot.scrub: three Set-Cookie values a target can plant in one field, where
    one shares its end with a longer one (s2 == "H" + s3) and s1 + s3 is spelled out whole in the body. The old regex
    scrub redacted all three; the first one-pass scanner left the bare s3 in the stored evidence while the count still
    said 3."""
    s1, s2, s3 = "ABCDEFGH", "HJKLMNPQR", "JKLMNPQR"
    assert s2 == "H" + s3 and len(s1) == len(s3) == 8 and len(s2) == 9  # the suffix-sharing shape the leak needs
    evidence_text = f"Set-Cookie: a1={s1}\nSet-Cookie: b1={s2}\nSet-Cookie: c1={s3}\nbody: {s1}{s3}"
    (out,), count = loot.scrub(ENGAGEMENT, "h1", "zap", [{"evidence": evidence_text, "path": "/"}], loot.FIELDS["zap_json_v1"])
    assert count == 3, count
    blob = json.dumps(out)
    for secret in (s1, s2, s3):
        assert secret not in blob, (secret, out["evidence"])


def test_scrub_runs_through_the_secret_scanner_not_a_regex():
    """Tie loot.scrub to loot._Scanner. If scrub reverted to a regex alternation with the _Scanner class left in
    place, its unit tests above would still pass and the one-pass CPU bound would be silently gone. loot.SCAN_STEPS only
    moves when _Scanner.replace runs, so a scrub that finds a secret must move it."""
    rows = [{"evidence": "Set-Cookie: s=KNIGHTCANARYSESSION9001", "path": "/"}]
    before = loot.SCAN_STEPS
    _out, count = loot.scrub(ENGAGEMENT, "t1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1
    assert loot.SCAN_STEPS > before


def test_scrub_an_overlapping_value_leaves_no_tail_of_the_other_bare():
    """An overlapping fragment: two detected cookie values overlap in the body (s2 starts inside s1 and
    runs past its end). Row 2's non-union walk replaced s1 and left s2's tail bare while the count said 2; the union rule
    redacts both whole."""
    s1, s2 = "ABCDEFGH", "HJKLMNPQRSTUVWXYZ"  # s2 begins at s1's last char; body = s1 + s2[1:]
    evidence_text = f"Set-Cookie: a1={s1}\nSet-Cookie: b1={s2}\nbody: {s1}{s2[1:]}"
    (out,), count = loot.scrub(ENGAGEMENT, "ov1", "zap", [{"evidence": evidence_text, "path": "/"}], loot.FIELDS["zap_json_v1"])
    assert count == 2, count
    body_out = out["evidence"].split("\n")[2]
    assert re.fullmatch(r"body: \{loot:cookie:L-[0-9a-f]{12}\}\{loot:cookie:L-[0-9a-f]{12}\}", body_out), body_out


def test_scrub_a_path_decoy_does_not_leave_a_cross_field_session_bare():
    """An all-or-nothing path fallback: a planted decoy whose replacement would break the path once
    voided the whole cross-field scrub of that path, leaving the session bare. Row 1 holds a session also shown as the
    path; row 2's cookie value is a prefix of that path, so the batch scrub puts a handle at index 0 and the path check
    fails."""
    rows = [
        {"evidence": "Set-Cookie: JSESSIONID=S3SSIONVALUE0099", "path": "/app/S3SSIONVALUE0099/x"},
        {"evidence": "Set-Cookie: d=/app/S3S", "path": "/"},
    ]
    out, count = loot.scrub(ENGAGEMENT, "pd1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 2, count
    assert out[0]["path"] == "/app/{loot:secret}/x", out[0]["path"]  # session redacted, path kept whole and valid
    assert out[1]["path"] == "/", out[1]["path"]


def test_scrub_a_url_host_decoy_does_not_leave_a_cross_field_session_bare():
    """An all-or-nothing url fallback: a sqlmap Cookie-place decoy equal to the host once voided the
    whole cross-field scrub of the url, leaving the session bare in the query. The place is kept, the session redacted."""
    row = {
        "url": "http://target.lab.test/p?ref=S3SSIONVALUE0099",
        "payload": "JSESSIONID=S3SSIONVALUE0099; d=target.lab.test",
        "place": "Cookie",
    }
    (out,), count = loot.scrub(ENGAGEMENT, "ud1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 2, count
    # the session is redacted in the query and the authority (scheme, host, port) is kept exactly
    assert re.fullmatch(r"http://target\.lab\.test/p\?ref=\{loot:cookie:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_leaves_no_long_run_of_any_detected_value_over_random_overlapping_inputs():
    """Over seeded random values, no run of MIN_LENGTH characters of any detected value survives.
    Each iteration exercises every code path with an exact-coverage assertion: the union (overlapping body); the path
    fallback with an own value at the path's first character and a cross-field value that shares a
    start with an own value and runs past it (loot.py `best[start] = length`), plus a body value in
    the path; and the url fallback, both a host decoy that breaks the place and a value that begins at the `?`/`#`
    separator, alternating own (the separator redacted) and foreign (the separator kept literal) with a later overlap.
    The exact strip asserts are the net; nothing here rests on a counter that could count nothing."""
    rng = random.Random(20261125)
    alphabet = "GHJKLMNPQRSTUVWXYZ"  # uppercase: no run of 8 can occur inside a lowercase-hex `{loot:...}` handle
    overlapping_bodies = 0
    for _ in range(200):
        base = ["".join(rng.choice(alphabet) for _ in range(rng.randint(8, 14))) for _ in range(rng.randint(1, 4))]
        vals = list(base)
        if len(base) >= 2:
            vals.append(base[0][-6:] + base[1])  # a suffix of one fused onto another: an overlapping decoy
            vals.append(base[0] + base[1][:5])
        vals = [v for v in dict.fromkeys(vals) if len(v) >= loot.MIN_LENGTH]
        # The body (where the values overlap) comes first, so parse.MAX_FIELD cannot cut it away and leave the test
        # vacuous; the Set-Cookie lines after it are what detect() reads each value from.
        body = "body: " + "".join(rng.sample(vals, k=len(vals)))  # random order -> overlaps and adjacencies
        # A `/`-led, secret-named query value echoed as the path's first segment: an own value at the path's index 0,
        # which the batch path cannot redact (a placeholder opens with `{`), so the path fallback runs every iteration.
        own_sess = "/" + "".join(rng.choice(alphabet) for _ in range(rng.randint(7, 10)))
        # A cross-field value (an Authorization header another field showed) that shares own_sess's start at the
        # `?token=` place and runs past it: the fallback's own-vs-foreign merge must take the longer foreign value there
        # (loot.py `best[start] = length`), or its `&`+tail is left bare. A body value also sits inside the path.
        ext = "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 12)))
        foreign_merge = own_sess + "&" + ext
        body_in_path = vals[0]
        path = own_sess + "/" + body_in_path + "?token=" + foreign_merge
        evidence_text = "\n".join(
            [body]
            + [f"Set-Cookie: c{i}={v}" for i, v in enumerate(vals)]
            + [f"Authorization: Bearer {foreign_merge}"]
        )
        (out,), _ = loot.scrub(ENGAGEMENT, "prop", "zap", [{"evidence": evidence_text, "path": path}], loot.FIELDS["zap_json_v1"])
        found = {value for _, value in loot.detect(evidence_text)}
        body_out = out["evidence"].split("\n", 1)[0]
        if _overlapping(list(found), body):
            overlapping_bodies += 1
        # Exact coverage: strip every handle and only the structural text may remain.
        assert loot.WRITTEN.sub("", body_out) == "body: ", body_out
        for v in found:
            assert v not in body_out, (v, body_out)
        # The path: the fallback engaged (the batch alone opens with `{`, so a kept leading `/` can only come from the
        # fallback); the own value at index 0, the body value, and the shared-start foreign value with its `&`+tail are
        # all gone, leaving only the structural `//?token=`.
        assert out["path"].startswith("/{loot:"), out["path"]
        assert loot.WRITTEN.sub("", out["path"]) == "//?token=", out["path"]
        assert own_sess[1:] not in out["path"], out["path"]
        assert ext not in out["path"], out["path"]
        assert body_in_path not in out["path"], out["path"]
        # The url fallback: a Cookie-place decoy equal to the host breaks the place. The authority (scheme, host, port)
        # stays byte-identical; a foreign value in the path and one in the query are both redacted (row 18), the path's
        # leading slash kept literal.
        qv = "".join(rng.choice(alphabet) for _ in range(10))
        pv = "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 12)))
        urow = {"url": f"http://shop.example/{pv}?next={qv}", "payload": f"d=shop.example; pv={pv}; sid={qv}", "place": "Cookie"}
        (uout,), _ = loot.scrub(ENGAGEMENT, "propu", "sqlmap", [urow], loot.FIELDS["sqlmap_json_v1"])
        assert re.fullmatch(r"http://shop\.example/\{loot:cookie:L-[0-9a-f]{12}\}\?next=\{loot:cookie:L-[0-9a-f]{12}\}", uout["url"]), uout["url"]
        assert pv not in uout["url"] and qv not in uout["url"], uout["url"]
        # A value another field showed that begins at the authority's end boundary (the `/`, `?` or `#` that ends the
        # host and port) keeps that byte literal and is redacted past it, with a later overlapping value, cycling
        # the three boundary characters.
        sep = ("/", "?", "#")[_ % 3]
        sv = "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 12)))
        lap = sv[-6:] + "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 10)))  # overlaps sv's tail, runs past
        srow = {"url": f"http://sep.example{sep}{sv}&z={lap}", "payload": f"pref={sep}{sv}; q={lap}", "place": "Cookie"}
        (sout,), _ = loot.scrub(ENGAGEMENT, "props", "sqlmap", [srow], loot.FIELDS["sqlmap_json_v1"])
        assert sout["url"].startswith(f"http://sep.example{sep}"), sout["url"]  # scheme, host, port and the boundary byte kept
        assert sv not in sout["url"] and lap not in sout["url"], sout["url"]  # no detected value survives past the authority
    assert overlapping_bodies > 0


def test_scrub_redacts_the_urls_own_value_in_the_place_when_a_decoy_breaks_it():
    """When a foreign decoy breaks the url's place, the fallback must still redact the url's own values
    wherever they sit, the scheme/host/port/path included. Here an own path-parameter session and a foreign query
    session both go, while the host (the decoy's target) is kept."""
    row = {
        "url": "http://target.lab.test/p;jsessionid=OWNPATHSESSION0042?ref=S3SSIONVALUE0099",
        "payload": "JSESSIONID=S3SSIONVALUE0099; d=target.lab.test",
        "place": "Cookie",
    }
    (out,), count = loot.scrub(ENGAGEMENT, "op1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 3, count
    # own path-parameter session and foreign query session both redacted; the host (and whole place) kept byte-identical
    assert re.fullmatch(
        r"http://target\.lab\.test/p;jsessionid=\{loot:url_secret:L-[0-9a-f]{12}\}\?ref=\{loot:cookie:L-[0-9a-f]{12}\}",
        out["url"],
    ), out["url"]


def test_scrub_an_uppercase_scheme_does_not_reopen_the_query_bypass():
    """The url fallback finds the authority end by scanning for the first `/`, `?` or `#`, not by
    parsing, so an uppercase scheme (which urlsplit would lowercase) cannot drop the whole url to an own-only scrub and
    leave a foreign query session bare."""
    row = {
        "url": "HTTP://target.lab.test/p?ref=S3SSIONVALUE0099",
        "payload": "d=target.lab.test; sid=S3SSIONVALUE0099",
        "place": "Cookie",
    }
    (out,), count = loot.scrub(ENGAGEMENT, "uc1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 2, count
    # redacted in the query even though the scheme is uppercase; scheme and place kept byte-identical
    assert re.fullmatch(r"HTTP://target\.lab\.test/p\?ref=\{loot:cookie:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_redacts_an_own_value_that_straddles_the_url_path_and_query():
    """A url's own value that begins in the path and runs past the `?` is redacted
    whole. Scanning the place and the tail separately would leave it bare in both; the merged scan over the whole text
    catches it."""
    row = {"url": "http://shop.example/cookie:sid=SESSIONVALUE1234?id=1", "payload": "id=1", "place": "GET"}
    (out,), count = loot.scrub(ENGAGEMENT, "st1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1, count
    # the whole straddling own value, its "?id=1" tail included, is redacted
    assert re.fullmatch(r"http://shop\.example/cookie:sid=\{loot:cookie:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_keeps_the_url_authority_boundary_when_a_foreign_value_starts_there():
    """Row 18: a value another field showed that begins at the authority's end boundary (the `/`, `?` or `#` that ends
    the host and port) must not take that byte with it and move the origin. The byte is kept literal and the value is
    redacted past it, for each of the three boundary characters; the scheme, host and port are unchanged. A foreign
    value whole in the path, query or fragment past that boundary is redacted outright, the boundary byte included."""
    rows = [
        {"url": "http://target.example/pathvalue11", "payload": "pref=/pathvalue11", "place": "Cookie"},
        {"url": "http://target.example?queryvalue1", "payload": "pref=?queryvalue1", "place": "Cookie"},
        {"url": "http://target.example#fragvalue12", "payload": "pref=#fragvalue12", "place": "Cookie"},
        # No value sits at the boundary here: the foreign query value begins after `?id=`, so the whole `?id=...` run is
        # redacted and the query separator goes with it (the query is no longer part of the kept place).
        {"url": "http://target.example/app?id=1zzzzzzz", "payload": "pref=1zzzzzzz", "place": "Cookie"},
    ]
    out, count = loot.scrub(ENGAGEMENT, "sep1", "sqlmap", rows, loot.FIELDS["sqlmap_json_v1"])
    assert count == 4, count
    assert re.fullmatch(r"http://target\.example/\{loot:cookie:L-[0-9a-f]{12}\}", out[0]["url"]), out[0]["url"]
    assert re.fullmatch(r"http://target\.example\?\{loot:cookie:L-[0-9a-f]{12}\}", out[1]["url"]), out[1]["url"]
    assert re.fullmatch(r"http://target\.example#\{loot:cookie:L-[0-9a-f]{12}\}", out[2]["url"]), out[2]["url"]
    assert re.fullmatch(r"http://target\.example/app\?id=\{loot:cookie:L-[0-9a-f]{12}\}", out[3]["url"]), out[3]["url"]


def test_scrub_redacts_a_foreign_value_in_a_url_path():
    """Row 18, the headline change: a value another field showed that sits in a url's path (a path parameter whose name
    is not session-named) is now redacted, where it once stayed bare to hold the place. The host and port are not
    touched, so the plain redaction keeps the authority and the gate accepts it without the fallback."""
    row = {"url": "http://target.example/p;pid=FOREIGNVAL123?id=1", "payload": "pp=FOREIGNVAL123", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "fp1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1, count
    # the non-session-named path parameter value goes; the authority and the structural path text stay
    assert re.fullmatch(r"http://target\.example/p;pid=\{loot:cookie:L-[0-9a-f]{12}\}\?id=1", out["url"]), out["url"]


def test_scrub_redacts_a_foreign_value_in_the_url_userinfo_and_keeps_the_host_and_port():
    """The kept place is the host and port only, not the netloc. A password another field
    showed that sits in the authority's userinfo (user:password before the `@`) is redacted; the host and port stay.
    Here a host decoy also breaks the place, so the fallback runs and its authority span drops the userinfo before the
    host."""
    at = chr(64)  # the editor mangles a literal `@` in a source string; build it from its codepoint
    row = {
        "url": f"http://admin:SECRETPASSWORD42{at}target.example:8443/p?id=1",
        "payload": "d=target.example:8443; up=SECRETPASSWORD42",
        "place": "Cookie",
    }
    (out,), count = loot.scrub(ENGAGEMENT, "ui1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 2, count
    # the userinfo password is redacted; the host and port (the decoy's target) are kept byte-identical
    assert re.fullmatch(
        rf"http://admin:\{{loot:cookie:L-[0-9a-f]{{12}}\}}{at}target\.example:8443/p\?id=1", out["url"]
    ), out["url"]


def test_scrub_keeps_bare_a_foreign_value_equal_to_the_url_host_and_port():
    """Row 18: the residual. A value another field showed that equals the url's host and port stays bare to hold the
    origin (its reader takes the place from the authority), and it is counted. The port is part of the kept place."""
    row = {
        "url": "http://target.example:8443/admin?token=SESSIONSECRET99",
        "payload": "d=target.example:8443; sid=SESSIONSECRET99",
        "place": "Cookie",
    }
    (out,), count = loot.scrub(ENGAGEMENT, "res1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 2, count
    # host and port both kept bare; the own query token redacted
    assert re.fullmatch(r"http://target\.example:8443/admin\?token=\{loot:url_secret:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_redacts_every_foreign_value_in_a_url_with_no_scheme():
    """No `://` means the authority span is (0, 0) and every foreign value is
    redacted, fail closed. A scheme-relative `//host/path` url (urlsplit finds a netloc, so the gate's hostname changes
    and the fallback runs) exercises that branch: the host, kept for a real authority, is redacted when there is none."""
    row = {"url": "//target.example/p?ref=SESSIONSECRET88", "payload": "d=target.example; sid=SESSIONSECRET88", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "ns1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 2, count
    # nothing another field showed stays bare: neither the host nor the session survives
    assert "target.example" not in out["url"] and "SESSIONSECRET88" not in out["url"], out["url"]
    assert out["url"].count("{loot:") == 2, out["url"]


def test_scrub_of_the_narrowed_url_place_is_idempotent():
    """Row 18: the narrowed rule must be a stable fixed point, so a second scrub of a scrubbed url moves nothing and does
    not raise. A sqlmap url carrying every case at once (a userinfo password, a host decoy equal to the authority, a
    foreign path parameter and a foreign query value) is scrubbed, then the output is scrubbed again; it is unchanged."""
    at = chr(64)
    row = {
        "url": f"http://admin:PASSWORDVALUE11{at}target.example:8443/p;pid=FOREIGNPATH12?q=BODYVALUE123",
        "payload": "d=target.example:8443; up=PASSWORDVALUE11; pp=FOREIGNPATH12; q=BODYVALUE123",
        "place": "Cookie",
    }
    (out1,), count = loot.scrub(ENGAGEMENT, "idu1", "sqlmap", [dict(row)], loot.FIELDS["sqlmap_json_v1"])
    assert count == 4, count
    # the host and port are the only thing another field showed that survives; everything else is a handle
    assert out1["url"].startswith("http://admin:{loot:cookie:") and "target.example:8443/" in out1["url"], out1["url"]
    for v in ("PASSWORDVALUE11", "FOREIGNPATH12", "BODYVALUE123"):
        assert v not in out1["url"], (v, out1["url"])
    (out2,), c2 = loot.scrub(ENGAGEMENT, "idu2", "sqlmap", [dict(out1)], loot.FIELDS["sqlmap_json_v1"])
    assert out2 == out1, (out1, out2)
    assert c2 == 0, c2


def test_scrub_does_not_read_a_later_scheme_as_the_url_authority():
    """The authority is found by an anchored scheme match, so a `://` later in a
    malformed url's path or query is never read as the authority. A scheme with one slash, or a scheme-relative url,
    leaves no origin, so every foreign value is redacted (fail closed) rather than one in a bogus later authority left
    bare. Fails first on the base, which took the first `://` anywhere and kept the query value bare."""
    rows = [
        {"url": "http:/xxxxxx?r=http://FOREIGNVAL1Z/", "payload": "a=http:/xxxxxx; b=FOREIGNVAL1Z", "place": "Cookie"},
        {"url": "//target.example/p?next=http://EVILSECRET99/z", "payload": "d=target.example; s=EVILSECRET99", "place": "Cookie"},
    ]
    out, _count = loot.scrub(ENGAGEMENT, "d1", "sqlmap", rows, loot.FIELDS["sqlmap_json_v1"])
    assert "FOREIGNVAL1Z" not in out[0]["url"], out[0]["url"]
    assert "EVILSECRET99" not in out[1]["url"] and "target.example" not in out[1]["url"], out[1]["url"]


def test_scrub_redacts_a_foreign_value_in_a_malformed_authority_with_a_non_numeric_port():
    """A `/`, `?` or `#` inside what looks like userinfo makes the `@` fall in the path, so by
    RFC 3986 the authority is `user:secret` with a non-numeric port. That is a malformed authority, not a real host and
    port, so it is redacted (fail closed), not kept bare; the credential does not stay in the clear. Fails first on the
    base, which kept the `user:secret` span bare."""
    at = chr(64)
    row = {"url": f"http://admin:SECRETPW1234/{at}host:8443/p", "payload": "d=host:8443; up=SECRETPW1234", "place": "Cookie"}
    (out,), _count = loot.scrub(ENGAGEMENT, "sec1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert "SECRETPW1234" not in out["url"], out["url"]


def test_scrub_redacts_a_foreign_value_in_userinfo_with_more_than_one_at():
    """Row 18 (test review): userinfo may hold more than one `@`; the last one ends it (as urlsplit's rpartition does). A
    foreign password before the last `@` is redacted and the host after it is kept (the last `@` ends the userinfo).
    Taking the first `@` would leave the password bare."""
    at = chr(64)
    row = {"url": f"http://user{at}x:FOREIGNPASS99{at}target.example/p", "payload": "d=target.example; up=FOREIGNPASS99", "place": "Cookie"}
    (out,), _count = loot.scrub(ENGAGEMENT, "da1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert "FOREIGNPASS99" not in out["url"] and "target.example/p" in out["url"], out["url"]


def test_scrub_keeps_the_host_when_an_unrelated_at_sits_in_the_query():
    """Row 18 (test review): an `@` in the query (a mail-like value) is past the authority end, so the bounded rfind
    ignores it; the host decoy is kept and the session redacted. An unbounded rfind would take that `@`, put lo past hi,
    and lose the host."""
    at = chr(64)
    row = {"url": f"http://target.example/p?mail=a{at}b.example&s=SESSIONVAL77", "payload": "d=target.example; s=SESSIONVAL77", "place": "Cookie"}
    (out,), _count = loot.scrub(ENGAGEMENT, "at1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert re.fullmatch(rf"http://target\.example/p\?mail=a{at}b\.example&s=\{{loot:cookie:L-[0-9a-f]{{12}}\}}", out["url"]), out["url"]


def test_scrub_redacts_a_foreign_value_that_begins_at_the_userinfo_at_sign():
    """Row 18 (test review): the host starts just after the last `@`, so a foreign value that begins at the `@` itself is
    userinfo and is redacted, host and all. Keeping from the `@` (lo off by one) would leave it bare."""
    at = chr(64)
    row = {"url": f"http://admin:pw{at}target.example:8443/p", "payload": f"d={at}target.example:8443", "place": "Cookie"}
    (out,), _count = loot.scrub(ENGAGEMENT, "lo1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert re.fullmatch(r"http://admin:pw\{loot:cookie:L-[0-9a-f]{12}\}/p", out["url"]), out["url"]


def test_scrub_keeps_a_pathless_url_host_and_port_when_a_decoy_breaks_it():
    """Row 18 (test review): a url with no `/`, `?` or `#` after the authority keeps the whole rest as host and port, so
    the authority-end default must be the text length, not an empty span. A host decoy equal to it is kept bare."""
    row = {"url": "http://target.example:8443", "payload": "d=target.example:8443", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "pl1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and out["url"] == "http://target.example:8443", out["url"]


def test_scrub_keeps_the_port_when_a_decoy_equals_the_port_and_the_path_after_it():
    """Row 18 (test review): the gate compares the port, not only scheme and host. A foreign value equal to the port and
    the path after it begins in the port, so it is kept bare (it holds the origin); it also runs on into the path, which
    stays bare with it. Dropping the port from the gate would accept the plain redaction and destroy the port."""
    row = {"url": "http://target.example:8443/adminpath", "payload": "d=8443/adminpath", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "gp1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and out["url"] == "http://target.example:8443/adminpath", out["url"]


def test_scrub_redacts_an_own_value_that_begins_at_the_url_authority_boundary():
    """When the url's own value begins exactly at the authority-end boundary, own_covers_hi
    turns off the keep, so the boundary byte is redacted with the value rather than emitted literally. The url must have
    a real (non-(0,0)) span to reach own_covers_hi: `x&token=` is a valid empty-port authority, span (7, 15), and the
    own url_secret `/OWNSECRET123` begins at hi=15. (The round-18 `http://cookie:a=/...` had a non-numeric port, so its
    span was (0,0) and the keep was already empty whatever own_covers_hi.) Kills own_covers_hi=False, the dropped
    `and not own_covers_hi`, and `start <= hi`->`start < hi`."""
    row = {"url": "http://x&token=/OWNSECRET123", "payload": "id=1", "place": "GET"}
    (out,), count = loot.scrub(ENGAGEMENT, "oh1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and re.fullmatch(r"http://x&token=\{loot:url_secret:L-[0-9a-f]{12}\}", out["url"]), out["url"]


_JWT = "eyAAAAAAAAAAAA.BBBBBBBBBBBB.CCCCCCCCCCCC"
_JWT2 = "eyDDDDDDDDDDDD.EEEEEEEEEEEE.FFFFFFFFFFFF"


@pytest.mark.parametrize("url", ["x1secretvalue:8080/path", "DECOYVALUE123:8443/p"])
def test_scrub_leaves_no_byte_of_a_foreign_value_bare_in_a_fail_closed_url(url):
    """When there is no scheme (as in both urls here) `_authority_span` returns (0,0) so hi is
    0; without the `0 < hi` guard the keep held index 0 and `_emit_union` emitted the first byte of a foreign value bare
    (`DECOYVALUE123:8443/p` gave `D{loot:...}:8443/p`). Every byte of the detected value is now redacted. Fails first on
    the base. (These urls are refused by run.url_origins before storage, so this is the scrub's own fail-closed
    invariant, not a stored leak.)"""
    row = {"url": url, "payload": f"d={url}", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "fc1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and re.fullmatch(r"\{loot:cookie:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_redacts_an_own_secret_inside_the_url_host_and_port():
    """An own secret sitting in the host and port is redacted only by the own-value scan seed
    (the foreign loop adds only values that begin outside the span). Deleting that seed would leave an own-secret-as-host
    bare with no failing test. A JWT as the whole host is redacted."""
    row = {"url": f"http://{_JWT}/p", "payload": "id=1", "place": "GET"}
    (out,), count = loot.scrub(ENGAGEMENT, "oh2", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and re.fullmatch(r"http://\{loot:jwt:L-[0-9a-f]{12}\}/p", out["url"]), out["url"]


def test_scrub_keeps_the_authority_boundary_byte_when_an_own_value_ends_just_before_it():
    """The keep-suppression guard is `start <= hi < start + length` (strict `<` on the right).
    An own value that ends exactly at hi does not cover hi, so the keep still holds the boundary byte for a foreign value
    that begins there. A JWT host ending at the path `/`, then a foreign path value: the `/` is kept. The mutant
    `hi <= start + length` would suppress the keep and drop the `/`."""
    row = {"url": f"http://{_JWT}/FOREIGNPATH1", "payload": "pp=/FOREIGNPATH1", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "oh3", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert re.fullmatch(r"http://\{loot:jwt:L-[0-9a-f]{12}\}/\{loot:cookie:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_of_a_url_whose_userinfo_redaction_exposes_a_host_shape_is_idempotent():
    """A foreign value spanning the userinfo and the host prefix is redacted, leaving a `{loot}` handle
    whose `}` exposes a JWT in the kept host; that JWT is already in handles, so the outer round loop (which re-detects
    only values new to the batch) does not run again, and the write left it bare until a second scrub. every_handle now
    re-runs on its own result until stable, so the write redacts it. Fails first on the base (scrub(scrub(x)) differs)."""
    at = chr(64)
    row = {"url": f"http://u:PPPPPPPP{at}host{_JWT}/x", "payload": f"a=PPPPPPPP{at}host; b={_JWT}", "place": "Cookie"}
    (out1,), c1 = loot.scrub(ENGAGEMENT, "id1", "sqlmap", [dict(row)], loot.FIELDS["sqlmap_json_v1"])
    # the write, not a later read, redacts the exposed JWT; no kept byte of it and no cut tail survive
    assert c1 == 2 and re.fullmatch(r"http://u:\{loot:cookie:L-[0-9a-f]{12}\}\{loot:jwt:L-[0-9a-f]{12}\}/x", out1["url"]), out1["url"]
    (out2,), c2 = loot.scrub(ENGAGEMENT, "id2", "sqlmap", [dict(out1)], loot.FIELDS["sqlmap_json_v1"])
    assert out2 == out1 and c2 == 0, (out1, out2, c2)


@pytest.mark.parametrize("tail,c", [("", 2), ("x", 3), (_JWT2, 4)])
def test_scrub_does_not_crash_when_a_resolution_pass_exposes_an_unnamed_shape(tail, c):
    """Failed before: the re-iteration ran detect()
    on its own intermediate text, so a shape a pass exposed could grow past the value the batch named (a JWT with a
    trailing byte, or two adjacent JWTs cross-matched into one longer token); `full` has no handle for the longer value
    and raised an uncaught KeyError (not a LootError) after the tool ran. When a pass detects any value the batch has not
    named, the fallback now returns and lets the outer round name and redact the whole value, as the base did. Each case
    redacts to the same clean shape, no bare JWT and no cut tail; two JWTs with nothing between them are one run of dotted parts and
    leave as one value. Fails first on the base (the scrub raises KeyError)."""
    at = chr(64)
    row = {"url": f"http://u:PPPPPPPP{at}host{_JWT}{tail}/x", "payload": f"a=PPPPPPPP{at}host; b={_JWT}; c={tail}", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "ke1", "sqlmap", [dict(row)], loot.FIELDS["sqlmap_json_v1"])
    expect = r"http://u:\{loot:cookie:L-[0-9a-f]{12}\}\{loot:jwt:L-[0-9a-f]{12}\}/x"
    assert count == c and re.fullmatch(expect, out["url"]), (count, out["url"])
    (out2,), c2 = loot.scrub(ENGAGEMENT, "ke2", "sqlmap", [dict(out)], loot.FIELDS["sqlmap_json_v1"])
    assert out2 == out and c2 == 0, (out, out2, c2)


def test_scrub_refuses_a_url_chain_that_never_settles_in_the_round_cap():
    """Row 19 (correctness review D3): a target can shape a url where each resolution pass exposes one more value a field
    showed, behind the newest handle's `}`. The re-iteration is bounded by the round cap; past it the write is refused
    with TooManySecrets, as the outer round loop does, rather than returned with a detected value still bare. The base
    (this round's loop before the refusal) returned the unsettled text."""
    row = {"url": "http://decoy.example/{loot:x}" + "TAILTAIL" * 12, "payload": "d=decoy.example; v=}TAILTAIL", "place": "Cookie"}
    with pytest.raises(loot.TooManySecrets):
        loot.scrub(ENGAGEMENT, "casc1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])


def test_the_inner_resolution_loop_is_bounded_by_the_round_cap(monkeypatch):
    """The inner resolution loop is bounded by SCRUB_ROUND_CAP itself, not a constant near
    it. The idempotence row needs three passes (redact the spanning value, redact the exposed JWT, confirm stable); with
    the cap at two the inner loop refuses, at three it settles. Kills `range(SCRUB_ROUND_CAP)` -> any fixed `range(n)`."""
    at = chr(64)
    row = {"url": f"http://u:PPPPPPPP{at}host{_JWT}/x", "payload": f"a=PPPPPPPP{at}host; b={_JWT}", "place": "Cookie"}
    monkeypatch.setattr(loot, "SCRUB_ROUND_CAP", 2)
    with pytest.raises(loot.TooManySecrets):
        loot.scrub(ENGAGEMENT, "ic1", "sqlmap", [dict(row)], loot.FIELDS["sqlmap_json_v1"])
    monkeypatch.setattr(loot, "SCRUB_ROUND_CAP", 3)
    (out,), _ = loot.scrub(ENGAGEMENT, "ic2", "sqlmap", [dict(row)], loot.FIELDS["sqlmap_json_v1"])
    assert _JWT not in out["url"], out["url"]


@pytest.mark.parametrize("url,expect", [
    # a backslash after the host: a browser reads the rest as a path, urlsplit reads the whole as the host, so the
    # authority is ambiguous; fail closed, the host redacted too.
    ("http://host.test\\passw0rdXY/x", r"http://\{loot:cookie:L-[0-9a-f]{12}\}\\\{loot:cookie:L-[0-9a-f]{12}\}/x"),
    # a backslash before the `@`: urlsplit reads `passw0rdXY` as the userinfo (a secret), a browser as the host; the
    # value before the backslash must not be kept bare as a host, so the whole authority is refused.
    ("http://passw0rdXY\\@host.example/x", r"http://\{loot:cookie:L-[0-9a-f]{12}\}\\@\{loot:cookie:L-[0-9a-f]{12}\}/x"),
    ("http://passw0rdXY\\@host.example:bad/x", r"http://\{loot:cookie:L-[0-9a-f]{12}\}\\@\{loot:cookie:L-[0-9a-f]{12}\}:bad/x"),
])
def test_scrub_fails_closed_on_a_backslash_in_the_url_authority(url, expect):
    """A backslash before the first `/`, `?` or `#` makes what is userinfo and what is host
    ambiguous (a browser reads the backslash as a path separator, urlsplit as part of the host). So `_authority_span`
    fails closed, span (0,0), and every value another field showed is redacted, the host included; none is kept bare as a
    host urlsplit would read as userinfo. Fails first on the base (the value before the backslash stays bare)."""
    row = {"url": url, "payload": "d=passw0rdXY; e=host.test; f=host.example", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "bs1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert re.fullmatch(expect, out["url"]), out["url"]


def test_scrub_of_a_url_the_gate_accepts_moves_the_place_the_gate_less_fallback_would_leave_bare():
    """The gate `_same_authority` is not an equivalent mutant. When the plain redaction keeps
    the scheme, host and port the gate returns it whole; the fallback would instead keep the one authority-end byte before
    a foreign value that begins there literal. Here a scheme the fallback's anchored match rejects, a host with a bad port
    and a newline make the two emitters diverge: the gate redacts the second cookie value whole, the gate-less fallback
    keeps its first byte `?` bare. With the gate removed (`keeps(text, out)` dropped at loot.py about 713, or `_same_authority`
    inverted or its return deleted) this fails, the `?` left bare after the `@`; it pins the gate as observable, not
    equivalent. (run.url_origins refuses this url before storage, so this is the scrub's own place invariant.)"""
    at = chr(64)  # the editor mangles a literal `@` in a source string; build it from its codepoint
    nl = chr(10)
    row = {
        "url": f"ws+x.y-z://host:bad&sid={nl}u{at}?%20www{at}10.0.0.5.",
        "payload": f"d=//host:bad&sid=; e=?%20www{at}10.0.0.5.",
        "place": "Cookie",
    }
    (out,), count = loot.scrub(ENGAGEMENT, "gk1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 2, count
    # both cookie values are handles and no `?` is left bare before the second: the gate moved the whole second value
    assert re.fullmatch(
        rf"ws\+x\.y-z:\{{loot:cookie:L-[0-9a-f]{{12}}\}}{nl}u{at}\{{loot:cookie:L-[0-9a-f]{{12}}\}}", out["url"]
    ), out["url"]


def test_scrub_fails_closed_on_a_bracket_in_the_url_userinfo():
    """A `[` in the userinfo makes whole-url urlsplit raise, so the gate is False; the span now
    validates the whole authority `text[start:end]`, not only the host after the `@`, so it raises too and fails closed
    (span (0,0)). The host decoy is then redacted, agreeing with the gate, not kept bare."""
    at = chr(64)
    row = {"url": f"http://u[x{at}target.example/p", "payload": "d=target.example", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "l6", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1 and re.fullmatch(re.escape(f"http://u[x{at}") + r"\{loot:cookie:L-[0-9a-f]{12}\}/p", out["url"]), out["url"]


def test_scrub_redacts_an_own_value_that_begins_at_a_paths_first_character():
    """A secret-named query value may open with `/` (URL_VALUE allows `/` in a value), so detect() reads it
    as the path's own url_secret and a real secret can begin at the path's first character. The fallback redacts it
    there, keeping the leading `/` literal, rather than leaving it bare as the text[1:] premise did."""
    (out,), _ = loot.scrub(ENGAGEMENT, "h1p", "zap", [{"path": "/9xKq2LmNpQ?token=/9xKq2LmNpQ"}], loot.FIELDS["zap_json_v1"])
    assert out["path"] == "/{loot:url_secret}?token={loot:url_secret}", out["path"]
    (out2,), _ = loot.scrub(ENGAGEMENT, "h1q", "zap", [{"path": "/9xKq2LmNpQ/x?session=/9xKq2LmNpQ"}], loot.FIELDS["zap_json_v1"])
    assert out2["path"] == "/{loot:url_secret}/x?session={loot:url_secret}", out2["path"]


def test_scrub_an_own_value_that_begins_at_the_url_separator_is_redacted_through_it():
    """The own_covers_cut branch. When the url's own value begins at the `?` (a cookie-line value opening
    with it), the separator is redacted as part of that own value, not kept literal, since own values may change the
    place; so the whole value, the `?` included, becomes one handle."""
    row = {"url": "http://shop.example/cookie:a=?SESSIONAB12", "payload": "id=1", "place": "GET"}
    (out,), count = loot.scrub(ENGAGEMENT, "oc1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1, count
    assert re.fullmatch(r"http://shop\.example/cookie:a=\{loot:cookie:L-[0-9a-f]{12}\}", out["url"]), out["url"]


def test_scrub_a_path_that_cannot_be_scrubbed_and_stay_valid_is_scrubbed_anyway():
    """Secrecy wins. A path that cannot be both scrubbed and parse.PATH-valid (built by hand; no
    producer makes one, since a `//`-led path keeps a `{` at index 1 whatever is done) is returned fully scrubbed though
    invalid, never left with a detected value bare. The invariant is secrecy, not validity: the three cases below pin the
    branch against each dangerous mutation (`return kept`, and the pre-fix own-only branch). That such a record is
    unreachable from a real producer is shown end to end in the test below."""
    rows = [{"evidence": "Set-Cookie: s=FOREIGNSESS12", "path": "//FOREIGNSESS12/x"}]
    (out,), count = loot.scrub(ENGAGEMENT, "sv1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1, count
    assert out["path"] == "//{loot:secret}/x", out["path"]  # the foreign value is redacted, not left bare
    assert parse.PATH.fullmatch(out["path"]) is None, out["path"]  # and the record is left invalid, to be refused
    # A value another field showed that begins at index 0 of an invalid path: the `kept` version (which keeps index 0 for
    # non-own values) would leave it bare, so this case fails on `return kept`; the fully scrubbed `out` redacts it.
    rows0 = [{"evidence": "Set-Cookie: s=FOREIGNSESS12", "path": "FOREIGNSESS12/x"}]
    (out0,), count0 = loot.scrub(ENGAGEMENT, "sv0", "zap", rows0, loot.FIELDS["zap_json_v1"])
    assert count0 == 1, count0
    assert out0["path"] == "{loot:secret}/x", out0["path"]  # redacted at index 0, not kept bare
    assert "FOREIGNSESS12" not in out0["path"], out0["path"]
    assert parse.PATH.fullmatch(out0["path"]) is None, out0["path"]
    # An own `?token=` value and a value another field showed together, in an invalid path: an own-only fallback would
    # redact the own value and leave the foreign one bare, so this case fails on the pre-fix own-only branch.
    rows2 = [{"evidence": "Set-Cookie: s=FOREIGNSESS12", "path": "//FOREIGNSESS12/a?token=/OWNSEC12345"}]
    (out2,), count2 = loot.scrub(ENGAGEMENT, "sv2", "zap", rows2, loot.FIELDS["zap_json_v1"])
    assert count2 == 2, count2
    assert out2["path"] == "//{loot:secret}/a?token={loot:url_secret}", out2["path"]  # both redacted, neither left bare
    assert "FOREIGNSESS12" not in out2["path"] and "OWNSEC12345" not in out2["path"], out2["path"]
    assert parse.PATH.fullmatch(out2["path"]) is None, out2["path"]


def test_a_real_zap_producer_never_yields_a_path_that_reaches_the_secrecy_wins_branch():
    """The secrecy-wins `return out` fires only for a path that stays parse.PATH-invalid after scrubbing,
    and it is unreachable from a real producer. `_zap_location` quotes control bytes and collapses a leading `//`, so
    every path it builds is parse.PATH-valid; and for a parse.PATH-valid input the scrub keeps the path valid, so the
    batch result is returned and the branch is never reached. A post-scrub schema refusal is not what protects this: the
    finding schema's path pattern is looser than parse.PATH and would accept a `//`-led path (checked below). The
    guarantee is the upstream parser gate plus secrecy (no detected value ever left bare), driven end to end here."""
    secret = "KNIGHTCANARYSESSION0009"
    adversarial = [
        f"http://h.test//{secret}/x",          # a protocol-relative-looking double slash at the path root
        f"http://h.test/a//{secret}",          # a mid-path double slash
        f"http://h.test/%2f%2f{secret}/b",     # percent-encoded slashes
    ]
    for uri in adversarial:
        loc = parse._zap_location(uri, "uri")
        assert parse.PATH.fullmatch(loc["path"]), (uri, loc["path"])  # the producer never emits a parse.PATH-invalid path
        rows = [{"evidence": f"Set-Cookie: s={secret}", "path": loc["path"]}]
        (out,), _ = loot.scrub(ENGAGEMENT, "zl1", "zap", rows, loot.FIELDS["zap_json_v1"])
        assert parse.PATH.fullmatch(out["path"]), (uri, out["path"])  # the scrub keeps it valid: `return out` not reached
        assert secret not in out["path"], (uri, out["path"])          # with the secret redacted all the same
    # Why the guarantee cannot rest on a downstream refusal: the finding schema's path pattern accepts a `//`-led path.
    schema = findings.finding_schema()
    path_pattern = schema["properties"]["location"]["properties"]["path"]["pattern"]
    assert re.compile(path_pattern).fullmatch("//{loot:secret}/x"), path_pattern


def test_the_scrub_moves_a_secret_a_replacement_exposes_at_a_word_boundary():
    """A replacement can expose a value a detector reads only at a word boundary. A url
    session echoed as a path's first segment and followed by a JWT (`/<sess><jwt>`) hides the JWT, since `<sess>ey` has
    no `\\bey`; once `<sess>` becomes a `{loot:secret}` handle the closing brace gives the `\\bey`, so the scrub re-reads
    its own output and moves the JWT too, rather than storing it bare after the handle (the bug before this row)."""
    sess = "SESSIONVALUE98765"
    jwt = "eyJ" + "A" * 24 + "." + "eyJ" + "B" * 24 + "." + "C" * 32
    rows = [
        {"evidence": f"Set-Cookie: s={sess}", "path": f"/x?token={sess}"},  # makes sess a detected url_secret
        {"evidence": "no secret here", "path": f"/{sess}{jwt}"},            # sess then the JWT, no boundary before `ey`
    ]
    out, count = loot.scrub(ENGAGEMENT, "fp1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert jwt not in out[1]["path"], out[1]["path"]   # the exposed JWT is moved, not left bare after the handle
    assert sess not in out[1]["path"], out[1]["path"]
    assert count == 2, count                           # the url session and the JWT, both moved


def test_the_scrub_refuses_at_the_write_a_flood_a_replacement_would_expose():
    """A target that serves one secret-named query value and over MAX_SECRETS paths that each start with it and
    continue with a distinct JWT exposes a new JWT in every path once the shared value is replaced. The scrub counts each
    round against the cap, so the write is the call refused (`secrets_capped`), never a later read of a stored record."""
    sess = "SESSIONVALUE98765"
    rows = [{"evidence": f"Set-Cookie: s={sess}", "path": f"/x?token={sess}"}]
    for i in range(loot.MAX_SECRETS):  # MAX_SECRETS distinct JWTs plus the one url session is one past the cap
        jwt = "eyJ" + "A" * 24 + "." + "eyJ" + "B" * 24 + "." + f"C{i:031d}"
        rows.append({"evidence": "x", "path": f"/{sess}{jwt}"})
    with pytest.raises(loot.TooManySecrets):
        loot.scrub(ENGAGEMENT, "fp2", "zap", rows, loot.FIELDS["zap_json_v1"])


@pytest.mark.parametrize("payload", [
    'sid="9f8e7d6c5b4a39281706f5e4d3c2b1a0"; id=1 AND 1=1',  # a wrapping quote
    "sid=(9f8e7d6c5b4a39281706f5e4d3c2b1a0)",                # brackets
    "sid=9f8e7d6c5b4a,39281706f5e4d3c2b1a0",                 # a comma inside the value
])
def test_scrub_moves_a_quoted_bracketed_or_comma_holding_cookie_place_value(payload):
    """A sqlmap Cookie-place session value that is quoted, bracketed or holds a comma was
    left bare, though the cookie-line detector reads it whole. The Cookie place now ends a value only at a `;` or
    whitespace and strips a wrapping quote, as _cookies does, so the whole value is moved."""
    row = {"url": "http://target.lab.test/p?id=1", "payload": payload, "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "m1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 1, count
    assert "9f8e7d6c5b4a" not in out["payload"], out["payload"]           # the value is redacted
    assert "39281706f5e4d3c2b1a0" not in out["payload"], out["payload"]   # its tail past the quote, bracket or comma too


def test_scrub_skips_a_cookie_place_pair_with_no_name():
    """Row 7 mutation (loot.py:243): an empty-name pair in a Cookie payload (`=value`) is skipped, so a value with no
    name is not read as a cookie. Kills the `not equals or not name` -> `and` mutant, which would read it."""
    row = {"url": "http://t.lab.test/p", "payload": "=KNIGHTCANARYSESSION1234; id=1", "place": "Cookie"}
    (out,), count = loot.scrub(ENGAGEMENT, "en1", "sqlmap", [row], loot.FIELDS["sqlmap_json_v1"])
    assert count == 0, count
    assert "KNIGHTCANARYSESSION1234" in out["payload"], out["payload"]  # not moved: a pair with no name is skipped


def test_scrub_passes_a_non_mapping_row_through_unchanged_and_exactly_once():
    """Row 7 mutation (loot.py:559-560): a row that is not a mapping is passed through unchanged and once. Kills the
    non-dict passthrough mutants in _apply (a missing append drops it; a missing continue appends it twice)."""
    rows = ["not a dict", {"evidence": "Set-Cookie: s=KNIGHTCANARYSESSION5678", "path": "/x"}]
    out, count = loot.scrub(ENGAGEMENT, "nd1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1, count                   # the dict row's secret moves, so _apply runs this round
    assert out[0] == "not a dict", out[0]      # the non-dict row survives, unchanged
    assert out.count("not a dict") == 1        # and exactly once: no duplicate from a dropped continue
    assert len(out) == 2, out


def test_scrub_masks_a_handles_text_so_a_header_chain_does_not_flood():
    """A written handle holds the text `cookie:`, which the cookie-line detector read as a header, so a chain
    `V(k-1); n=V(k)` exposed one value a round for as many rounds as the chain is deep. Masking the handle to a neutral
    byte before re-detection breaks that: only the seeded value moves and the scrub settles at once."""
    vals = [f"COOKIECHAINVAL{i:04d}" for i in range(40)]
    rows = [{"evidence": f"Set-Cookie: s={vals[0]}", "path": "/"}]
    for k in range(1, 40):
        rows.append({"evidence": f"{vals[k - 1]}; n={vals[k]}", "path": "/"})
    _out, count = loot.scrub(ENGAGEMENT, "mh1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 1, count  # only the seeded value; the handle's own text does not chain the rest


def test_scrub_caps_the_number_of_rounds(monkeypatch):
    """The fixed point is bounded. A value a replacement exposes at a word boundary (a url session
    echoed as a path's first segment and followed by a JWT) takes a second round; with the round cap set to 1
    that second round is refused, so a chain a target shapes to expose one value a round cannot run long."""
    monkeypatch.setattr(loot, "SCRUB_ROUND_CAP", 1)
    sess = "SESSIONVALUE98765"
    jwt = "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32
    rows = [
        {"evidence": f"Set-Cookie: s={sess}", "path": f"/x?token={sess}"},
        {"evidence": "no secret here", "path": f"/{sess}{jwt}"},
    ]
    with pytest.raises(loot.TooManySecrets):
        loot.scrub(ENGAGEMENT, "rc1", "zap", rows, loot.FIELDS["zap_json_v1"])


def test_scrub_allows_exactly_the_rounds_the_cap_names(monkeypatch):
    """The cap is a `>` bound, so a scrub that exposes a value on round N settles at cap N, not N-1. Pins the
    boundary against the off-by-one `rounds >= SCRUB_ROUND_CAP` mutant, which would refuse the last allowed round: at
    cap 1 a scrub that exposes nothing new still succeeds, and at cap 2 the two-round JWT chain succeeds."""
    sess = "SESSIONVALUE98765"
    jwt = "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32

    monkeypatch.setattr(loot, "SCRUB_ROUND_CAP", 1)
    one_round = [{"evidence": f"Set-Cookie: s={sess}", "path": "/"}]
    _out, count = loot.scrub(ENGAGEMENT, "rc_one", "zap", one_round, loot.FIELDS["zap_json_v1"])
    assert count == 1, count  # the first round finds it and the second exposes nothing: one round is allowed at cap 1

    monkeypatch.setattr(loot, "SCRUB_ROUND_CAP", 2)
    two_round = [
        {"evidence": f"Set-Cookie: s={sess}", "path": f"/x?token={sess}"},
        {"evidence": "no secret here", "path": f"/{sess}{jwt}"},
    ]
    out, count = loot.scrub(ENGAGEMENT, "rc_two", "zap", two_round, loot.FIELDS["zap_json_v1"])
    assert count == 2, count  # the second round exposes the JWT behind the handle's brace: two rounds are allowed at cap 2
    assert out[1]["path"] == "/{loot:secret}{loot:jwt}", out[1]["path"]


def test_scrub_writes_no_loot_object_when_it_refuses_a_flood():
    """Handles are kept in memory through the fixed point and sealed only once it is reached, so a refused
    flood (the exposed-JWT flood, one past the cap) writes no loot object, as run.py and known-gaps.md say."""
    sess = "SESSIONVALUE98765"
    rows = [{"evidence": f"Set-Cookie: s={sess}", "path": f"/x?token={sess}"}]
    for i in range(loot.MAX_SECRETS):
        jwt = "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + f"C{i:031d}"
        rows.append({"evidence": "x", "path": f"/{sess}{jwt}"})
    with pytest.raises(loot.TooManySecrets):
        loot.scrub(ENGAGEMENT, "nw1", "zap", rows, loot.FIELDS["zap_json_v1"])
    kept = list(records.loot_dir(ENGAGEMENT).iterdir()) if records.loot_dir(ENGAGEMENT).exists() else []
    assert kept == [], kept  # nothing sealed, because the fixed point was never reached


@pytest.mark.parametrize("payload,expected", [
    ("sid=VALUESESSION123) AND (1=1", "VALUESESSION123"),    # stops at `)`
    ("sid=VALUESESSION123,(SELECT 1)", "VALUESESSION123"),   # stops at `,(`
    ("sid='VALUESESSION123'", "VALUESESSION123"),            # a single-quote wrapper
    ("sid=`VALUESESSION123`", "VALUESESSION123"),            # a backtick wrapper
    # sqlmap appends its injection after the value, so a leading quote is not mirrored at
    # the end; the base stripped a lone leading `"` and read the session value whole. Each of these left the value bare
    # on fb53deb9 (the strip fired only on a balanced pair, and COOKIE_PAIR_VALUE could not match at the quote).
    ('sid="VALUESESSION123" AND 1=1', "VALUESESSION123"),
    ('sid="9f8e7d6c5b4a39281706f5e4d3c2b1a0"\' AND 1=1-- -', "9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
    ('sid="VALUESESSION123', "VALUESESSION123"),             # an unterminated leading quote
    # And an `&` is part of one cookie's value, never a cookie separator (cookies join with `;`): base read the whole
    # value, fb53deb9 cut it at `&` and left the `uid=` tail bare since `uid` is not a secret-named key.
    ("prefs=lang=en&uid=AMPSESSIONTAIL99", "lang=en&uid=AMPSESSIONTAIL99"),
])
def test_scrub_cookie_place_stops_at_the_new_delimiters_and_strips_wrappers(payload, expected):
    """A Cookie-place value stops at `)` or `,(` (injection boundaries) but keeps an `&`, strips a
    matching or lone leading quote/apostrophe/backtick, and so a session gets the same handle whatever payload carried it."""
    pairs = loot._payload_pairs(payload, {"place": "Cookie"})
    assert ("cookie", expected) in pairs, pairs


def test_scrub_gives_a_round_two_value_the_kind_it_was_detected_under():
    """A value a replacement exposes in a later round (a JWT behind a handle's brace) takes its real kind in
    the placeholder, the kind a legacy re-scrub at read gives it, so one weakness keeps one finding id across the
    upgrade. A cross-field decoy the field never detects itself still gets the fixed kind `secret`."""
    sess = "SESSIONVALUE98765"
    jwt = "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32
    rows = [
        {"evidence": f"Set-Cookie: s={sess}", "path": f"/x?token={sess}"},
        {"evidence": "no secret here", "path": f"/{sess}{jwt}"},
    ]
    out, _count = loot.scrub(ENGAGEMENT, "rt1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert out[1]["path"] == "/{loot:secret}{loot:jwt}", out[1]["path"]


def test_scrub_masking_does_not_let_authorization_re_fire_on_a_neighbour_word():
    """Row 10 M3: a written handle masked to a space let the Authorization regex's scheme group eat the mask run and read
    the next word as a fresh credential, so a legacy record whose evidence quotes an Authorization header in prose grew a
    handle a round and, worse, the exposed word rewrote the record's path and drifted its finding id. Masking to a byte
    the credential class reads (NUL) keeps the scheme from reaching past the handle: no new handle, the path intact."""
    handle = "{loot:authorization:L-0123456789ab}"
    rows = [{
        "evidence": f"Authorization: Requires {handle} credentials provided elsewhere",
        "path": "/credentials/reset",
    }]
    out, count = loot.scrub(ENGAGEMENT, "m3", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 0, count  # fb53deb9 exposes `credentials` (and more) as a credential; the fix exposes nothing
    assert out[0]["path"] == "/credentials/reset", out[0]["path"]
    assert out[0]["evidence"] == rows[0]["evidence"], out[0]["evidence"]


def test_scrub_does_not_nest_a_placeholder_when_a_handle_value_equals_a_kind_name():
    """From round two on, re-application runs over text that already holds `{loot:...}` placeholders. A
    cross-field decoy whose value equals a kind name (`url_secret`) is a handle whose value is a substring of another
    field's placeholder (`{loot:url_secret:L-...}`); without skipping written spans the re-scan matched it inside the
    placeholder and nested it (`{loot:{loot:...}}`). Skipping written spans keeps every placeholder a single handle."""
    sess = "SESSIONVALUE98765"
    jwt = "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32
    rows = [
        # The decoy value is the literal kind name `url_secret`; a cookie line names it, so it is a handled secret.
        {"evidence": "Set-Cookie: a=url_secret", "path": "/"},
        # A real token read as a url_secret, so its placeholder is `{loot:url_secret:L-...}` and holds the decoy's value.
        {"evidence": "x?token=REALTOKENVALUE01", "path": "/"},
        # A JWT exposed behind a handle's brace forces a second round of re-application over those placeholders.
        {"evidence": f"Set-Cookie: s={sess}", "path": f"/{sess}{jwt}"},
    ]
    out, _count = loot.scrub(ENGAGEMENT, "l5", "zap", rows, loot.FIELDS["zap_json_v1"])
    for row in out:
        assert "{loot:{loot:" not in row["evidence"], row["evidence"]


def test_scrub_does_not_seal_a_phantom_that_spans_a_masked_handle():
    """A value found only through handle text (a private-key block with a `{loot:...}` inside it) is absent
    from any real occurrence the scrub can replace; counting and sealing it would leave a phantom store object. `_worth`
    rejects a value that holds handle text or the mask byte, so no phantom is kept. Assert no loot object is
    written rather than byte-equality of the evidence, so a later fix that redacts the key body is not blocked (the bare
    key body is an accepted limitation, see docs/engineering/known-gaps.md)."""
    handle = "{loot:private_key:L-0123456789ab}"
    block = "-----BEGIN RSA PRIVATE KEY-----\n" + handle + "\nREALKEYBODYCANARY0009\n-----END RSA PRIVATE KEY-----"
    rows = [{"evidence": block, "path": "/"}]
    _out, count = loot.scrub(ENGAGEMENT, "l6", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count == 0, count
    kept = list(records.loot_dir(ENGAGEMENT).iterdir()) if records.loot_dir(ENGAGEMENT).exists() else []
    assert kept == [], kept  # no phantom sealed


@pytest.mark.parametrize("field,text,secret", [
    ("evidence", "Authorization: Bearer TESTERTOKEN12345{loot:secret}", "TESTERTOKEN12345"),
    ("evidence", "GET /a?token=SECRETVALUE9876{loot:secret} HTTP/1.1", "SECRETVALUE9876"),
    ("evidence", "Cookie: sid=SESSIONVALUE5555{loot:secret}", "SESSIONVALUE5555"),
    ("path", "/x?token=SECRETVALUE9876{loot:secret}", "SECRETVALUE9876"),
    ("evidence", "Cookie: sid=REALSESSION1&x={loot:secret}", "REALSESSION1"),
    # A planted literal on each side of a real secret.
    ("evidence", "Authorization: Bearer {loot:a}REALCRED12345{loot:b}", "REALCRED12345"),
    ("path", "/x?token={loot:secret}SECRETVALUE9876", "SECRETVALUE9876"),
])
def test_scrub_redacts_a_real_secret_beside_a_planted_handle_literal(field, text, secret):
    """Row 11 M1: a reflecting target echoes a tester's own session or token value with a `{loot:...}` literal it chose
    beside it. The NUL mask was read through by the context value classes and the whole capture rejected as handle
    bearing, leaving the real secret bare. Masking only the scrub's own handles and splitting each capture at every
    handle boundary isolates the secret on either side of the planted literal and redacts it."""
    rows = [{field: text} if field == "path" else {field: text, "path": "/"}]
    out, count = loot.scrub(ENGAGEMENT, "m1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert count >= 1, count
    assert secret not in out[0][field], out[0][field]


def test_scrub_ignores_a_cookie_pair_with_no_name():
    """A cookie needs a name to be read as one; `=value` with no name is not a cookie, so its value is not detected.
    Pins the name requirement against an `and` -> `or` mutant that would redact any nameless `=value` fragment."""
    assert loot._cookies("Cookie: =SESSIONVALUE12345") == []


@pytest.mark.parametrize("best", [{8: 11, 7: 5}, {8: 4, 7: 12}])
def test_emit_union_keeps_the_longest_of_two_occurrences_moved_to_a_shared_span_end(best):
    """Two detected values can begin inside one placeholder span and cross its end, mapping to the same span
    end position; the longer must win so its whole tail is redacted. Both orderings (the longer iterated first and last)
    pin the max against an `and` -> `or` or a first-wins mutant that would keep the shorter and leave a tail bare.
    In both dicts the longer value covers `...DEFGHIJ`."""
    out = loot._emit_union("{loot:xx}ABCDEFGHIJ", best, lambda _s: "<R>")
    assert "DEFGHIJ" not in out, out


def test_scrub_redacts_a_secret_whose_head_matches_a_planted_placeholder_tail():
    """An occurrence that begins inside a `{loot:...}` span but runs past its end was once dropped whole, leaving
    the exposed tail bare. It is kept now: the placeholder stays and the tail after it is redacted,
    the handle keyed on the full value."""
    rows = [
        {"evidence": "Set-Cookie: s=}SESSIONTAIL88", "path": "/"},
        {"evidence": "echo {loot:secret}SESSIONTAIL88", "path": "/"},
    ]
    out, _count = loot.scrub(ENGAGEMENT, "l1", "zap", rows, loot.FIELDS["zap_json_v1"])
    assert "SESSIONTAIL88" not in out[1]["evidence"], out[1]["evidence"]


def test_the_read_time_rescrub_is_idempotent_on_the_seed_cookie_case():
    """A target seeds a cookie, then a row that holds the seed value and a second value. The write moves the
    seed and stores `{loot:cookie:L-h}; n=VALUE`. A re-scrub at read must leave that unchanged and move nothing: when the
    write's mask covered only its own handles, the stored placeholder was not masked at read, its `cookie:` was re-read
    as a header and `VALUE` was moved, so a record accepted at the write tripped the cap at read."""
    rows = [
        {"evidence": "Set-Cookie: s=SEEDSESSION00001", "path": "/"},
        {"evidence": "SEEDSESSION00001; n=NOTASECRETBYWRITE1", "path": "/"},
    ]
    out1, _c1 = loot.scrub(ENGAGEMENT, "w", "zap", [dict(r) for r in rows], loot.FIELDS["zap_json_v1"])
    out2, c2 = loot.scrub(ENGAGEMENT, "r", "zap", out1, loot.FIELDS["zap_json_v1"])
    assert out2 == out1, (out1, out2)
    assert c2 == 0, c2


_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _rand_value(rng, lo=8, hi=20):
    return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(lo, hi)))


def test_the_read_time_rescrub_is_idempotent_over_random_inputs():
    """For random records, including seed cookies, chained values and planted whole or partial handle text,
    `scrub(scrub(x))` equals `scrub(x)` and the second scrub moves nothing and never raises when the first did not. Pins
    read-time idempotence, the invariant run.py and the docstring rest on (the write is the call a flood refuses, never a
    later read). The seed-cookie template is the one that broke read idempotence on the masking regression; the others
    were idempotent on the base too, so this test exercises the fix across the class and guards it against another
    narrowing of the mask."""
    rng = random.Random(20261125)
    fields = loot.FIELDS["zap_json_v1"]
    for i in range(400):
        a, b = _rand_value(rng), _rand_value(rng)
        suffix = rng.choice(["", "{loot:secret}", "{loot:cookie:L-0123456789ab}", "loot:", "L-0123456789ab", "{loot:X}", "{loot:"])
        edge = rng.choice(["{", "{l", "{lo", "{loo"])
        gap = rng.choice(["", "X", "XY", "XYZ"])
        templates = [
            [{"evidence": f"Set-Cookie: s={a}", "path": "/"}, {"evidence": f"{a}; n={b}", "path": "/"}],
            [{"evidence": f"Authorization: Bearer {a}{suffix}", "path": "/"}],
            [{"evidence": f"Cookie: sid={a}{suffix}", "path": f"/x?token={b}"}],
            [{"evidence": f"Set-Cookie: s={a}", "path": f"/a?{b}=VISIBLEVALUE1"}],
            [{"evidence": f"GET /a?token={a}{suffix} HTTP/1.1", "path": f"/{a}{suffix}"}],
            # A placeholder-edged value (its tail an opening `{lo...`) runs into a planted placeholder, and a
            # value that begins at a placeholder's `}` and crosses a 0-3 char gap into a non-adjacent placeholder, so an
            # occurrence reaches a later placeholder through the real scrub. The base has no clamp and mangles the
            # placeholder (the `{loot:secret}` sentinel count then drops); here it stays whole and the re-scrub moves
            # nothing. Pure idempotence does not catch the mangle because it is a stable fixed point, so the sentinel
            # count is checked too.
            [{"evidence": f"Set-Cookie: s={a}{edge}", "path": "/"}, {"evidence": f"echo {a}{{loot:secret}}{b}", "path": "/"}],
            [{"evidence": f"Set-Cookie: s={a}{edge}", "path": "/"}, {"evidence": f"echo {a}{{loot:secret}}{{loot:secret}}", "path": "/"}],
            [{"evidence": f"Set-Cookie: s=}}{a}{gap}{edge}", "path": "/"}, {"evidence": f"echo {{loot:secret}}{a}{gap}{{loot:secret}}", "path": "/"}],
        ]
        rows = rng.choice(templates)
        planted = sum(r["evidence"].count("{loot:secret}") for r in rows if "evidence" in r)
        try:
            out1, _c1 = loot.scrub(ENGAGEMENT, f"w{i}", "zap", [dict(r) for r in rows], fields)
        except loot.TooManySecrets:
            continue  # the write refused this shape; a re-scrub of nothing is not at issue
        out2, c2 = loot.scrub(ENGAGEMENT, f"r{i}", "zap", out1, fields)
        assert out2 == out1, (i, rows, out1, out2)
        assert c2 == 0, (i, rows, out1, c2)
        assert sum(r.get("evidence", "").count("{loot:secret}") for r in out1) == planted, (i, rows, out1)


@pytest.mark.parametrize("tool,row,field,secret", [
    # Row 12 M1: partial handle text (a bare `loot:` or `L-<hex>`, an uppercase or unterminated placeholder) beside a real
    # secret. c317105c left the secret bare, since `_BOUNDARY` split only at a whole `{loot:...}` or the mask byte.
    ("zap", {"evidence": "Authorization: Bearer TESTERTOKEN12345loot:", "path": "/"}, "evidence", "TESTERTOKEN12345"),
    ("zap", {"evidence": "Authorization: Bearer TESTERTOKEN12345L-0123456789ab", "path": "/"}, "evidence", "TESTERTOKEN12345"),
    ("zap", {"evidence": "Cookie: sid=SESSIONVALUE5555{loot:X}", "path": "/"}, "evidence", "SESSIONVALUE5555"),
    ("zap", {"evidence": "Cookie: sid=SESSIONVALUE5555{loot:", "path": "/"}, "evidence", "SESSIONVALUE5555"),
    ("zap", {"evidence": "GET /a?token=SECRETVALUE9876L-0123456789ab HTTP/1.1", "path": "/"}, "evidence", "SECRETVALUE9876"),
    ("zap", {"path": "/x?token=loot:SECRETVALUE9876"}, "path", "SECRETVALUE9876"),
    ("zap", {"evidence": "Authorization: Bearer " + ("eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32) + "L-0123456789ab", "path": "/"},
     "evidence", "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32),
    # Row 12 M3: the two sqlmap `_payload_pairs` arms, which the M1 parametrize had not reached.
    ("sqlmap", {"payload": "sid=SESSIONVALUE5555loot:; id=1", "place": "Cookie", "url": "http://h.test/"}, "payload", "SESSIONVALUE5555"),
    ("sqlmap", {"payload": "token=SESSIONVALUE5555L-0123456789ab", "place": "GET", "url": "http://h.test/"}, "payload", "SESSIONVALUE5555"),
])
def test_scrub_redacts_a_secret_beside_partial_handle_text(tool, row, field, secret):
    """Row 12 M1 and M3: a target echoes a tester value with a partial `loot:` or `L-<hex>` fragment beside it, through
    every context place including the two sqlmap payload arms. Splitting the capture at a handle-text fragment as well as
    a whole placeholder isolates the real secret and redacts it."""
    parser = {"zap": "zap_json_v1", "sqlmap": "sqlmap_json_v1"}[tool]
    out, count = loot.scrub(ENGAGEMENT, "p", tool, [dict(row)], loot.FIELDS[parser])
    assert count >= 1, count
    assert secret not in out[0][field], out[0][field]


def test_the_scrub_does_not_read_its_own_kind_only_placeholder_as_a_named_value():
    """A bare `{loot:secret}`/`{loot:url_secret}` the scrub wrote has a name SECRET_NAME matches, so leaving it
    unmasked made the re-scrub read it as a named value and over-redact, drifting the finding id. Masking every
    placeholder keeps the read a no-op here: the parameter name placeholder stays and only the value is moved."""
    rows = [
        {"evidence": "Set-Cookie: s=PARAMNAME1234", "path": "/a?PARAMNAME1234=VISIBLEVALUE1"},
    ]
    out, c = loot.scrub(ENGAGEMENT, "w", "zap", [dict(r) for r in rows], loot.FIELDS["zap_json_v1"])
    out2, c2 = loot.scrub(ENGAGEMENT, "r", "zap", out, loot.FIELDS["zap_json_v1"])
    # Only the parameter name (the cookie value) is moved; its value stays visible, and no second value is over-redacted
    # (row 13 L-2: keying on the kind alone passed a mutant that re-named the value `secret`, so pin the value and count).
    assert c == 1 and "VISIBLEVALUE1" in out[0]["path"], (c, out[0]["path"])
    assert out2 == out and c2 == 0, (out, out2, c2)


@pytest.mark.parametrize("text,best,expected", [
    # Two and three adjacent placeholders: the straddler's tail lies wholly inside the run, so it is dropped (three of
    # them catch a mutant that advances only one hop); nothing moves and the run stays whole.
    ("/a/{loot:secret}{loot:secret}", {15: 14}, "/a/{loot:secret}{loot:secret}"),
    ("/a/{loot:secret}{loot:secret}{loot:secret}", {15: 20}, "/a/{loot:secret}{loot:secret}{loot:secret}"),
    # A one-character gap before a non-adjacent placeholder: the straddler's tail crosses the gap into the later
    # placeholder. The tail is clamped to that placeholder's start, so only the gap character is redacted and the later
    # placeholder stays whole. Under the over-chaining mutant the gap straddler is treated as inside one run
    # and dropped, leaving the gap character bare, so this case fails it.
    ("/a/{loot:secret}X{loot:secret}", {10: 10}, "/a/{loot:secret}{loot:x:L-0123456789ab}{loot:secret}"),
    # The run the straddler starts in is two placeholders long and its tail exits past the run: the clamp must key on the
    # run's end (chain_end), not on the span the straddler starts in. A gap after the run, and plain text after the run:
    # a mutant that bisects from the straddler's own start (or i + 1) clamps to the second span's start, gives a negative
    # length and drops the tail, leaving the gap or plain text bare.
    ("/a/{loot:secret}{loot:secret}X{loot:secret}", {10: 20},
     "/a/{loot:secret}{loot:secret}{loot:x:L-0123456789ab}{loot:secret}"),
    ("/a/{loot:secret}{loot:secret}XYZ", {10: 22}, "/a/{loot:secret}{loot:secret}{loot:x:L-0123456789ab}"),
    # The tail ends inside a wider gap, before the next placeholder: the end is the tail's own end, not the placeholder
    # start, so the plain character after the tail (Y) stays visible. A mutant dropping the min over-redacts it (test D2).
    ("/a/{loot:secret}XY{loot:secret}", {10: 7}, "/a/{loot:secret}{loot:x:L-0123456789ab}Y{loot:secret}"),
    # An occurrence that starts in plain text (not inside any placeholder) and runs into a later placeholder is clamped
    # the same way, so it never writes into that placeholder either (the plain-text start of the same residue).
    # The second case has a straddler that begins inside the first placeholder and a plain-text occurrence at
    # the gap: the clamp moves both to the gap, length 1, ending at the later placeholder's start, so they tie. `scan`
    # builds `best` descending by index, so in real scrub the plain occurrence (the higher index) is considered first
    # and wins; here the handle is constant, so the winner does not change the output and either way the later
    # placeholder stays whole (the production winner is pinned in the keying test below).
    ("/a/abcdefgh{loot:secret}", {3: 11}, "/a/{loot:x:L-0123456789ab}{loot:secret}"),
    ("/a/{loot:secret}X{loot:secret}", {16: 3, 10: 10}, "/a/{loot:secret}{loot:x:L-0123456789ab}{loot:secret}"),
    # A plain-text occurrence that ends before a later placeholder is emitted whole, not clamped to that placeholder: the
    # plain character between them (d) stays visible. A mutant that clamps regardless over-redacts it.
    ("/a/abcd{loot:secret}", {3: 3}, "/a/{loot:x:L-0123456789ab}d{loot:secret}"),
])
def test_emit_union_does_not_mangle_a_later_placeholder_when_it_moves_an_occurrence(text, best, expected):
    """An occurrence moved past the placeholder run or plain text it begins in must
    never write into a later placeholder. Whether it straddles a placeholder or starts in plain text, and whether the run
    it crosses is one or more placeholders, its redacted span is clamped to the next placeholder's start (a tail wholly
    inside the run is dropped, a tail ending in a gap keeps the gap characters past it). The later placeholder stays whole
    in every case, so no placeholder residue reaches the record or the finding id."""
    out = loot._emit_union(text, best, lambda _s: "{loot:x:L-0123456789ab}")
    assert out == expected, out


def test_emit_union_does_not_resolve_many_adjacent_placeholders_cubically():
    """Resolving a straddler's move must not grow cubically in the number of adjacent placeholders, a number a
    target controls by planting `{loot:secret}` literals. An older version walked them per straddler (cubic); the
    precomputed chain ends and bisect keep it linear. A cubic resolution would take tens of seconds at this size."""
    k = 2000
    ph = len("{loot:secret}")
    text = "/" + "{loot:secret}" * k
    # A straddler at each placeholder's last `}` crossing into the next; its tail lies in the adjacent run, so it is
    # dropped, but the move must still be resolved for every one.
    best = {1 + i * ph + (ph - 1): 2 for i in range(k - 1)}
    start = time.thread_time()
    out = loot._emit_union(text, best, lambda _s: "<R>")
    elapsed = time.thread_time() - start
    assert out == text, out[:40]
    assert elapsed < 2.0, elapsed


@pytest.mark.parametrize("kind,token", [
    ("jwt", "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32),
    ("slack_token", "xoxb-" + "1234567890" + "-" + "KNIGHTCANARYSLACK01"),
])
def test_a_context_free_shape_token_before_handle_text_is_split_and_redacted(kind, token):
    """Row 13 M-3: a shape token not behind a context detector (no Authorization/Cookie around it) that swallows a
    trailing `L-<hex>` must still be isolated and redacted under its own kind. Pins the `_shape` split, which otherwise
    (`if True:`, no split for any shape) leaves such a token bare."""
    found = loot.detect(f"log {token}L-0123456789ab end")
    assert (kind, token) in found, found



@pytest.mark.parametrize("text,best,expected", [
    ("/a/abcdefgh{loot:secret}", {3: 11}, "/a/<abcdefgh{lo>{loot:secret}"),
    ("/a/{loot:secret}X{loot:secret}", {10: 10}, "/a/{loot:secret}<ecret}X{lo>{loot:secret}"),
    # The gap tie in the order `scan` builds `best`, descending by index, so the plain occurrence at the gap (16) is
    # considered before the straddler (10) and wins under `consider`'s strict `>`; its value is `X{l`, not the
    # straddler's `ecret}X{lo`. Feeding the dict ascending instead would flip the winner, which is why the
    # order here mirrors scan's.
    ("/a/{loot:secret}X{loot:secret}", {16: 3, 10: 10}, "/a/{loot:secret}<X{l>{loot:secret}"),
    # An absorbed occurrence: `CDEFGH{lo` (clamped to 6 at the placeholder) is swallowed by the earlier `ABCD` and
    # emitted at `_emit_union`'s inner site; it too keys on the whole value, so `repl` names `CDEFGH{lo`, not the
    # truncated `CDEFGH` (row 16 M1, the second emission site, which the anchor-site cases above left unpinned).
    ("/a/ABCDEFGH{loot:secret}", {3: 4, 5: 9}, "/a/<ABCD><CDEFGH{lo>{loot:secret}"),
])
def test_emit_union_keys_a_clamped_move_on_the_full_value(text, best, expected):
    """A clamped move passes the whole scanned value as the `override` at both of `_emit_union`'s
    emission sites (the anchor occurrence and an absorbed one whose tail extends the redaction), so `repl` names the whole
    secret and a handle lookup through `scrub` resolves; keying the truncated redacted span instead raises `KeyError` at
    read, a non-`LootError` crash. An encoding `repl` pins the value each move names, which a constant `repl` cannot: the
    plain-text clamp (value `abcdefgh{lo`, not the truncated `abcdefgh`), the straddler clamp (`ecret}X{lo`), the gap tie
    in `scan`'s descending order where the plain occurrence wins (`X{l`, not the straddler's `ecret}X{lo`), and an
    absorbed occurrence at the inner site (`CDEFGH{lo`, not the truncated `CDEFGH`)."""
    out = loot._emit_union(text, best, lambda s: "<" + s + ">")
    assert out == expected, out


@pytest.mark.parametrize("row2,expected", [
    ("echo ABCDEFGHIJ{loot:secret}", "echo <H>{loot:secret}"),
    ("echo ABCDEFGHIJ{loot:secret}ZZZZZZZZ", "echo <H>{loot:secret}ZZZZZZZZ"),
])
def test_scrub_keys_a_clamped_plain_occurrence_on_the_full_value(row2, expected):
    """Row 16 M1: through the real `scrub` on two rows, a plain-text occurrence (a cookie value seeded in row 1) runs into
    a planted `{loot:secret}` in row 2. The clamp keys the move on the full value `ABCDEFGHIJ{lo`, so the handle lookup
    resolves and nothing raises; the planted placeholder stays whole. The None-keying mutant looks up the truncated
    `ABCDEFGHIJ` and raises an uncaught `KeyError` after the tool ran (not a `LootError`); the base mangles the
    placeholder. The tail variant adds plain text past the placeholder."""
    rows = [{"evidence": "Set-Cookie: s=ABCDEFGHIJ{lo", "path": "/"}, {"evidence": row2, "path": "/"}]
    out, _c = loot.scrub(ENGAGEMENT, "m1", "zap", [dict(r) for r in rows], loot.FIELDS["zap_json_v1"])
    handle = "{loot:cookie:" + loot.handle(ENGAGEMENT, "cookie", "ABCDEFGHIJ{lo") + "}"
    assert out[1]["evidence"] == expected.replace("<H>", handle), out[1]["evidence"]


def test_scrub_keys_an_absorbed_occurrence_on_the_full_value():
    """Row 16 M1, the second emission site: `_emit_union` keys on the whole value at its inner site too, where one
    occurrence is absorbed into an earlier overlapping one. Row 3's `GHIJKLMNOPQR{lo` (a cookie seeded in row 2, clamped
    at the planted placeholder) overlaps the earlier `ABCDEFGHIJKL` and is emitted at that inner site. Keyed on the full
    value the handle resolves and the placeholder stays whole; dropping the override there looks up the truncated
    `GHIJKLMNOPQR` and raises an uncaught `KeyError` after the tool ran, the crash class M1 pinned at the anchor site but
    left unpinned at the inner one."""
    rows = [
        {"evidence": "Set-Cookie: a=ABCDEFGHIJKL", "path": "/"},
        {"evidence": "Set-Cookie: b=GHIJKLMNOPQR{lo", "path": "/"},
        {"evidence": "echo ABCDEFGHIJKLMNOPQR{loot:secret}", "path": "/"},
    ]
    out, _c = loot.scrub(ENGAGEMENT, "m1b", "zap", [dict(r) for r in rows], loot.FIELDS["zap_json_v1"])
    h1 = "{loot:cookie:" + loot.handle(ENGAGEMENT, "cookie", "ABCDEFGHIJKL") + "}"
    h2 = "{loot:cookie:" + loot.handle(ENGAGEMENT, "cookie", "GHIJKLMNOPQR{lo") + "}"
    assert out[2]["evidence"] == f"echo {h1}{h2}{{loot:secret}}", out[2]["evidence"]


def test_the_scanner_refuses_a_word_holding_a_whole_placeholder():
    """`_emit_union`'s clamp is leak-free only because no scanned value holds a whole `{loot:...}`
    (`_worth` rejects `HANDLE_TEXT` and detectors split at `_BOUNDARY`). The automaton refuses a violating word with
    `ScrubFault` where words are read, so a future detector that produced a placeholder-bearing value fails the scrub
    cleanly through its own handlers rather than let the clamp drop bare secret bytes past the placeholder (row 17: a
    raise, not an `assert`, so the refusal is not an uncaught non-`LootError` and survives `python -O`). An ordinary
    value, and one carrying a partial `{loot:` fragment, are fine. The refusal is a `ScrubFault`, its own
    `LootError` subclass, so run can file this deterministic detector fault apart from a store failure a retry might
    mend (infra_fatal, not infra_transient), while findings fails the read closed on it; the word reaches `_Scanner`
    whether it is a detected value (`_Scanner(handles)`) or an own value (`_Scanner(own_vals)`), both landing on this
    one refusal."""
    loot._Scanner(["ABCDEFGH", "sid=VALUE{lo"])
    with pytest.raises(loot.ScrubFault) as caught:
        loot._Scanner(["AB{loot:secret}CD"])
    assert isinstance(caught.value, loot.LootError)  # still caught by every `except loot.LootError` handler
    # The kind-only placeholder form is refused too, the same way.
    with pytest.raises(loot.ScrubFault):
        loot._Scanner(["tail-after-{loot:cookie:L-0123456789ab}-more"])


def test_scrub_lets_a_detector_fault_out_as_a_scrub_fault(monkeypatch):
    """Row 22 tests-review Medium: the run and findings tests stub `loot.scrub` to raise, and the scanner test builds
    `_Scanner` directly, so nothing pinned that the real `scrub` lets a detector fault out as a `ScrubFault` (not
    re-wrapped as a store `LootError`, the way `_keep` wraps its own, nor swallowed as the cap). `scrub` builds its
    scanner from the detected values, so a detected value that holds a whole placeholder raises `ScrubFault` straight
    out of `scrub`. No real detector yields such a value (`_worth` rejects a placeholder), so one that did is stood in
    for by patching `_detect_in`."""
    rows = [{"evidence": "Authorization: Bearer KNIGHTCANARYBEARER0004"}]
    monkeypatch.setattr(loot, "_detect_in", lambda field, text, row: [("secret", "AB{loot:secret}CD")])
    with pytest.raises(loot.ScrubFault) as caught:
        loot.scrub(ENGAGEMENT, "r1", "zap", rows, {"evidence": parse.MAX_FIELD})
    assert not isinstance(caught.value, loot.TooManySecrets)  # the detector fault, not the flood cap


def test_emit_union_resolves_the_clamp_branches_without_quadratic_cost():
    """The linearity bound must cover the new clamp branches, which the all-tails-dropped layout never reaches.
    A plain occurrence at each gap runs into the following placeholder (the plain-text clamp), and a straddler at each
    placeholder's `}` crosses the gap into the next placeholder's `{` (the straddler clamp); every placeholder stays whole
    and the resolve stays linear. The clamp uses one bisect per occurrence; replacing a single bisect with a linear scan
    is quadratic, and at this size takes about twelve seconds (measured) against head's ~90 ms, so the 2.0 s bound catches
    it with wide margin for faster hardware. k=32000 is chosen for that margin: at the row's first size 16000 the same
    regression took only about three seconds, under two-fold of the bound, and the row's suggested 2000 finishes in
    ~0.05 s and never catches it."""
    k = 32000
    unit = "X{loot:secret}"
    u = len(unit)
    text = "/" + unit * k
    # A plain occurrence at each gap `X` (length 2, into the placeholder's `{`) and a straddler at each placeholder's
    # closing `}` (length 3, across the next `X` and into the next placeholder's `{`, where the clamp moves it back).
    best = {}
    for j in range(k):
        start = 1 + j * u
        best[start] = 2            # plain occurrence at the gap `X`
        if j < k - 1:
            best[start + u - 1] = 3  # straddler at this placeholder's `}`, reaching the next placeholder
    began = time.thread_time()
    out = loot._emit_union(text, best, lambda _s: "<R>")
    elapsed = time.thread_time() - began
    assert out.count("{loot:secret}") == k, out[:60]
    assert elapsed < 2.0, elapsed


# The static API mapper's records go through the scrub, the script's
# path and the endpoint's template with the kind alone, and each stays the shape its reader checks. Each test below
# failed before its fix: loot.FIELDS had no api_map_v1 row.
API_SECRETS = ("KNIGHTCANARYSESSION0001", "KNIGHTCANARYTOKEN00002", "AKIAKNIGHTCANARY0001",
               "eyJhbGciOiJub25lIn0.eyJzdWIiOiJrbmlnaHQifQ.S05JR0hUQ0FOQVJZMDAz",  # gitleaks:allow (a stand-in, unsigned)
               "ghp_KNIGHTCANARY000000000000000000000004",  # gitleaks:allow (a stand-in that opens nothing)
               "xoxb-KNIGHTCANARY05")  # gitleaks:allow (a stand-in that opens nothing)


def api_map_rows():
    script_path = f"/static/app.js;jsessionid={API_SECRETS[0]}?token={API_SECRETS[1]}"
    digest = hashlib.sha256(b"app").hexdigest()
    lines = [{"kind": "script", "path": script_path, "status": 200, "content_type": "text/javascript", "sha256": digest,
              "size": 3, "truncated": False}]
    for i, path in enumerate((f"/api/keys/{API_SECRETS[2]}", f"/api/session/{API_SECRETS[3]}/me",
                              f"/api/hooks/{API_SECRETS[4]}", f"/api/slack/{API_SECRETS[5]}", "/api/orders/{}")):
        lines.append({"kind": "endpoint", "script": script_path, "script_sha256": digest, "path": path, "method": "GET",
                      "offset": i})
    lines.append({"kind": "summary", "scripts": 1, "answered": 1, "endpoints": 5, "reached": True, "stopped": None})
    return parse.api_map_v1(b"".join(json.dumps(line).encode() + b"\n" for line in lines))


def test_an_api_map_record_keeps_no_session_or_token_in_its_script_path_or_its_template():
    rows = api_map_rows()
    assert len(rows) == 5 and any(API_SECRETS[0] in r["source"]["path"] for r in rows)
    out, count = loot.scrub(ENGAGEMENT, "m1", "api-map", rows, loot.FIELDS["api_map_v1"])
    text = json.dumps(out)
    assert count == len(API_SECRETS) and not any(secret in text for secret in API_SECRETS)
    assert out[0]["source"]["path"] == "/static/app.js;jsessionid={loot:url_secret}?token={loot:url_secret}"
    assert [r["path_template"] for r in out] == ["/api/keys/{loot:aws_access_key_id}", "/api/session/{loot:jwt}/me",
                                                 "/api/hooks/{loot:github_token}", "/api/slack/{loot:slack_token}",
                                                 "/api/orders/{}"]
    for row in out:
        assert loot.VALID["path_template"](row["path_template"]) and loot.VALID["source.path"](row["source"]["path"])
        assert row["source"]["sha256"] == rows[0]["source"]["sha256"]


def test_the_api_map_row_scrubs_both_paths_with_the_kind_alone_within_the_parser_cap():
    assert loot.FIELDS["api_map_v1"] == {"path_template": parse.MAX_FIELD, "source.path": parse.MAX_FIELD,
                                         "header_names[]": parse.MAX_HEADER_NAME}
    assert {"path_template", "source.path", "header_names[]"} <= loot.KIND_ONLY
    assert loot.VALID["path_template"]("/api/{}/x/{loot:jwt}") and not loot.VALID["path_template"]("/api/{loot:jwt} x")
    assert not loot.VALID["path_template"]("//other.example.test/api")


def test_an_api_map_template_the_scrub_cuts_at_its_cap_says_so():
    # A placeholder is longer than a short value, so a template near
    # the cap grows past it and is cut back at the placeholder. The record then says so (template_truncated), where
    # before the cut was silent. It failed before its fix: the record had no such key.
    tail = ";jsessionid=CANARY01"
    template = "/" + "a" * (parse.MAX_FIELD - 1 - len(tail)) + tail
    assert len(template) == parse.MAX_FIELD and parse.api_template(template) == template
    digest = hashlib.sha256(b"app").hexdigest()
    lines = [{"kind": "script", "path": "/app.js", "status": 200, "content_type": "text/javascript", "sha256": digest, "size": 3,
              "truncated": False},
             {"kind": "endpoint", "script": "/app.js", "script_sha256": digest, "path": template, "method": None, "offset": 0},
             {"kind": "endpoint", "script": "/app.js", "script_sha256": digest, "path": "/api/short", "method": None, "offset": 9},
             {"kind": "summary", "scripts": 1, "answered": 1, "endpoints": 2, "reached": True, "stopped": None}]
    rows = parse.api_map_v1(b"".join(json.dumps(line).encode() + b"\n" for line in lines))
    assert [r["template_truncated"] for r in rows] == [False, False]
    (cut, short), count = loot.scrub(ENGAGEMENT, "m2", "api-map", rows, loot.FIELDS["api_map_v1"])
    assert count == 1 and "CANARY01" not in cut["path_template"] and len(cut["path_template"]) <= parse.MAX_FIELD
    no_cut_placeholder(cut["path_template"])
    assert cut["template_truncated"] is True and short["template_truncated"] is False
    assert loot.VALID["path_template"](cut["path_template"])


def api_map_by_script(by_script):
    """api_map_v1's candidates for these scripts and the templates each names, in order."""
    lines, total = [], 0
    for script_path, templates in by_script.items():
        digest = hashlib.sha256(script_path.encode()).hexdigest()
        lines.append({"kind": "script", "path": script_path, "status": 200, "content_type": "text/javascript",
                      "sha256": digest, "size": 1, "truncated": False})
        for offset, template in enumerate(templates):
            lines.append({"kind": "endpoint", "script": script_path, "script_sha256": digest, "path": template,
                          "method": None, "offset": offset})
        total += len(templates)
    lines.append({"kind": "summary", "scripts": len(by_script), "answered": len(by_script), "endpoints": total,
                  "reached": True, "stopped": None})
    rows = parse.api_map_v1(b"".join(json.dumps(line).encode() + b"\n" for line in lines))
    assert len(rows) == total  # each template is one of the origin, so none is dropped
    return rows


#  The scrub replaced a value it found in one record
# in every record of the batch, so one script's literal `/a&key=api/v1/users` made `api/v1/users` a secret and blanked
# it from every other script's candidates. The API map's scrub is now scoped by script (loot.SCOPES): a value one script
# shows is replaced in all that script's candidates, and in another script's only once a detector reads it there, here
# a token that a replacement in that script exposes. Failed before: scrub took no scope.
def test_an_api_map_value_is_replaced_only_in_the_candidates_of_a_script_that_shows_it():
    sess = "SESSIONVALUE98765"
    jwt = "eyJ" + "A" * 24 + "." + "eyJ" + "B" * 24 + "." + "C" * 32
    rows = api_map_by_script({"/static/upload.js": ["/a&key=api/v1/users", "/api/v1/users", f"/a/{jwt}"],
                              "/static/app.js": ["/api/v1/users/{}/orders", f"/b&token={sess}", f"/{sess}{jwt}"]})
    out, count = loot.scrub(ENGAGEMENT, "m3", "api-map", rows, loot.FIELDS["api_map_v1"],
                            scope=loot.SCOPES["api_map_v1"])
    upload, app = [r["path_template"] for r in out[:3]], [r["path_template"] for r in out[3:]]
    assert not any("api/v1/users" in t or jwt in t for t in upload), upload
    assert app[0] == "/api/v1/users/{}/orders"
    assert sess not in app[1] + app[2] and jwt not in app[2], app
    assert count == 3


def test_a_browser_candidates_header_names_keep_no_token_and_stay_names():
    # A page can send a token as a header name, so each name the browser mapper kept is
    # scrubbed with the kind alone and stays a token of the header grammar, a JSON Web Token (JWT) of 63 characters
    # included. It failed before its fix: loot.FIELDS scrubbed no header name.
    names = ["accept", API_SECRETS[2], f"x-{API_SECRETS[4]}", f"x-slack-{API_SECRETS[5]}", API_SECRETS[3]]
    lines = [{"kind": "page", "path": "/account", "status": 200, "https_unsent": 0, "loaded": True},
             {"kind": "request", "page": "/account", "method": "GET", "path": "/api/me", "header_names": names,
              "body": {"kind": "none", "bytes": 0, "keys": None}},
             {"kind": "summary", "pages": 1, "opened": 1, "passed": 0, "answered": 1, "failed": 0, "stopped": None}]
    [row] = parse.api_map_v1(b"".join(json.dumps(line).encode() + b"\n" for line in lines))
    assert row["header_names_dropped"] == 0 and len(row["header_names"]) == 5
    [out], count = loot.scrub(ENGAGEMENT, "m3", "api-map", [row], loot.FIELDS["api_map_v1"])
    assert count == 4 and not any(secret in json.dumps(out) for secret in API_SECRETS)
    # Sorted again once scrubbed, so a placeholder, whose brace sorts after every letter, comes last.
    assert out["header_names"] == ["accept", "x-slack-{loot:slack_token}", "x-{loot:github_token}", "{loot:aws_access_key_id}",
                                   "{loot:jwt}"]
    assert all(loot.VALID["header_names[]"](name) for name in out["header_names"])
    assert not loot.VALID["header_names[]"]("x {loot:jwt}") and not loot.VALID["header_names[]"]("x:{loot:jwt}")


def test_a_header_name_the_scrub_must_cut_is_dropped_and_counted_and_the_names_stay_once_and_sorted():
    # A placeholder is longer than the key it stands for, so a 64 character name ending in an
    # access key id grew past the cap and came back cut with no mark, and two names that scrub to one placeholder were
    # both kept, out of order. Each failed before: the cut name and the twin were in the list, unsorted.
    long_name = "x-" + "a" * 41 + "-AKIAKNIGHTCANARY0003"
    assert len(long_name) == parse.MAX_HEADER_NAME
    names = ["accept", "x-AKIAKNIGHTCANARY0001", "x-AKIAKNIGHTCANARY0002", long_name]
    lines = [{"kind": "page", "path": "/account", "status": 200, "https_unsent": 0, "loaded": True},
             {"kind": "request", "page": "/account", "method": "GET", "path": "/api/me", "header_names": names,
              "body": {"kind": "none", "bytes": 0, "keys": None}},
             {"kind": "summary", "pages": 1, "opened": 1, "passed": 0, "answered": 1, "failed": 0, "stopped": None}]
    [row] = parse.api_map_v1(b"".join(json.dumps(line).encode() + b"\n" for line in lines))
    [out], count = loot.scrub(ENGAGEMENT, "m4", "api-map", [row], loot.FIELDS["api_map_v1"])
    assert count == 3 and "KNIGHTCANARY" not in json.dumps(out)
    assert out["header_names"] == ["accept", "x-{loot:aws_access_key_id}"]
    # One cut and dropped, one twin folded into its placeholder.
    assert out["header_names_dropped"] == row["header_names_dropped"] + 2
    assert loot.CUT_DROP == {"header_names[]": ("header_names", "header_names_dropped")}


# --- a secret typed into a refused call -------------------------------------------------------
# A refusal quotes the value it refuses, so a token pasted into the wrong field stood in the chain, the full report and the
# bundle. loot.withhold puts fixed words in place of each typed value that holds a secret, whole, so no host beside the
# token is left to print. Each test failed before: loot had no withhold.
TYPED_TOKEN = "KNIGHTCANARYTYPED0001"
TYPED_URL = f"https://refused.example/cb?token={TYPED_TOKEN}&next=/home"


def typed_call(**inputs):
    return {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "web", "tool": "zap", "target": "juice-shop.lab.test", "inputs": inputs}


@pytest.mark.parametrize("quote", [repr, json.dumps, str, lambda text: repr([text]), lambda text: repr({"at": text})],
                         ids=["as Python quotes it", "as the gate quotes it", "bare", "in a list", "in a mapping"])
def test_a_typed_value_that_holds_a_secret_leaves_the_reason_whole(quote):
    reasons = [f"scheme {quote(TYPED_URL)} is not one of ['http', 'https']", "a second reason"]
    said = loot.withhold(reasons, typed_call(scheme=TYPED_URL))
    assert loot.TYPED in said[0] and said[0].startswith("scheme ") and said[0].endswith(" is not one of ['http', 'https']"), said
    assert not any(w in said[0] for w in (TYPED_TOKEN, "refused.example", "next=/home")) and said[1] == "a second reason"
    # The Result's own reasons, which the terminal prints, are not touched.
    assert TYPED_URL in reasons[0]


@pytest.mark.parametrize("text", [
    f"it's \"https://refused.example/?token={TYPED_TOKEN}\"", f"https://refused.example/\u00e9?token={TYPED_TOKEN}\n", f"a\\b?token={TYPED_TOKEN}",
], ids=["both quotes", "beyond ASCII and a line end", "a backslash"])
@pytest.mark.parametrize("quote", [repr, json.dumps, lambda text: json.dumps(text, ensure_ascii=False)])
def test_a_typed_value_is_found_in_every_spelling_a_refusal_quotes_it_in(text, quote):
    (said,) = loot.withhold([f"max_depth {quote(text)} is not a whole number"], typed_call(max_depth=text))
    assert TYPED_TOKEN not in said and "refused.example" not in said and loot.TYPED in said, said


@pytest.mark.parametrize("inputs", [{TYPED_URL: 1}, {"scheme": {TYPED_URL: 1}}, {"scheme": [["a", TYPED_URL]]}],
                         ids=["an input's name", "a key inside a value", "deep in a list"])
def test_a_secret_is_found_wherever_the_call_holds_it(inputs):
    (said,) = loot.withhold([f"unknown input {TYPED_URL!r}; this profile takes port"], typed_call(**inputs))
    assert said == f"unknown input '{loot.TYPED}'; this profile takes port"
    assert loot.typed_secrets(typed_call(**inputs)) == [TYPED_URL]


@pytest.mark.parametrize("token", [JWT, AWS_KEY, GITHUB_TOKEN, SLACK_TOKEN])
def test_a_token_known_by_its_shape_is_withheld_and_one_quoted_apart_from_its_value_too(token):
    call = typed_call(profile_note=f"use {token} here")
    assert loot.withhold([f"unknown input 'profile_note'; it held {token}"], call) == [f"unknown input 'profile_note'; it held {loot.TYPED}"]


def test_a_secret_one_input_shows_is_withheld_in_another_that_repeats_it():
    call = typed_call(url=TYPED_URL, max_depth=TYPED_TOKEN)
    assert loot.withhold([f"max_depth {TYPED_TOKEN!r} is not a whole number"], call) == [f"max_depth '{loot.TYPED}' is not a whole number"]


def test_a_value_only_the_refusal_shows_to_be_a_secret_is_withheld_when_the_call_typed_it():
    # The name that says so stands in the reason alone: the detector reads the sentence as well as the call.
    call = typed_call(value="KNIGHTCANARYTYPED0002")
    assert loot.withhold(["the page sent back ?token=KNIGHTCANARYTYPED0002 at the end"], call) == [f"the page sent back ?token={loot.TYPED} at the end"]


def test_words_nobody_typed_stay_and_a_reason_with_nothing_to_hide_is_the_list_it_was():
    # Knight's own sentences can look like a header to the detector; only what the call holds is withheld.
    reasons = ["authorization: revoked_by_the_owner", "authorization: juice-shop.lab.test holds no proof", "Cookie: sessionid=documentedexample", "target \"juice-shop.lab.test\" is not in scope", 7]
    call = typed_call(port="3000", scheme="gopher")
    assert loot.withhold(reasons, call) is reasons and loot.typed_secrets(call) == []
    # An approval is a signature and never an input: it hides nothing.
    assert loot.typed_secrets({**call, "approval": {"signature": JWT}}) == []


# A name and its value inside an input's own mapping are two texts, so no detector saw them side by side.
@pytest.mark.parametrize(("inside", "secret"), [
    ({"password": "hunter2hunter2"}, "hunter2hunter2"), ({"Authorization": "Bearer KNIGHTCANARYTYPED0003"}, "KNIGHTCANARYTYPED0003"),
    ({"headers": [{"api_key": ["KNIGHTCANARYTYPED0004"]}]}, "KNIGHTCANARYTYPED0004"), ({"Cookie": "sid=KNIGHTCANARYTYPED0005"}, "KNIGHTCANARYTYPED0005"),
])
def test_a_secret_under_its_own_name_inside_a_value_is_withheld(inside, secret):
    (said,) = loot.withhold([f"max_depth {inside!r} is not a whole number"], typed_call(max_depth=inside))
    assert secret not in said and loot.TYPED in said, said
    # The same value under a name that says nothing, and an input's own name, tell the detectors nothing.
    assert loot.typed_secrets(typed_call(max_depth={"colour": "hunter2hunter2"})) == loot.typed_secrets(typed_call(password="hunter2hunter2")) == []


def test_an_entrys_field_is_withheld_only_when_its_own_text_holds_a_secret():
    call = {**typed_call(port=80), "target": TYPED_URL, "profile": "fast"}
    assert loot.entry_text(call, "target") == loot.TYPED and loot.entry_text(call, "profile") == "fast"
    assert loot.entry_text({**call, "profile": TYPED_URL}, "profile") == loot.TYPED and loot.entry_text(typed_call(), "profile") is None


# --- the search itself raises -------------------------------------------------------------------------
# Withholding never costs the entry. Each test failed before: whatever the search raised went through loot.withhold and out of
# the lane, so the call, the lookup, the lane stop or the pause had no entry at all.
RAISED = [LookupError("no such codec"), RecursionError("too deep"), MemoryError(), UnicodeEncodeError("utf-8", "x", 0, 1, "surrogates not allowed")]


def no_search(monkeypatch, exc=RAISED[0]):
    def raises(*_args):
        raise exc

    monkeypatch.setattr(loot, "detect", raises)


@pytest.mark.parametrize("exc", RAISED, ids=lambda exc: type(exc).__name__)
@pytest.mark.parametrize("quote", [repr, json.dumps, str, lambda text: repr([text]), lambda text: repr({"at": text})],
                         ids=["as Python quotes it", "as the gate quotes it", "bare", "in a list", "in a mapping"])
def test_when_the_search_raises_all_that_was_typed_leaves_the_reason_and_the_reason_stands(quote, exc, monkeypatch):
    no_search(monkeypatch, exc)
    call = typed_call(scheme=TYPED_URL)
    said = loot.withhold([f"scheme {quote(TYPED_URL)} is not one of ['http', 'https']", "a second reason", 7], call)
    assert loot.UNSEARCHED in said[0] and said[0].startswith("scheme ") and said[0].endswith(" is not one of ['http', 'https']"), said
    assert not any(w in said[0] for w in (TYPED_TOKEN, "refused.example", "next=/home")) and said[1:] == ["a second reason", 7]
    assert loot.entry_text({**call, "target": TYPED_URL}, "target") == loot.UNSEARCHED and loot.entry_text(call, "profile") is None


@pytest.mark.parametrize(("typed", "reason", "said"), [
    ("KNIGH\aTCANA\aRYTYP", 'target "KNIGH\\aTCANA\\aRYTYP" is not a single host', 'target "{}" is not a single host'),
    ("https://bob:hunter2@refused.example/", "the host REFUSED.EXAMPLE took hunter2", "the host {} took {}"),
    ("KN\aIG\aHT\aCA\aNA", 'target "KN\\aIG\\aHT... is too long', 'target "{} is too long'),
    ("80", "port '80' is not a whole number, and 8080 is free", "port '{}' is not a whole number, and 8080 is free"),
    ("one two three", "it said 'one two three' to one", "it said '{}' to one"),
], ids=["escapes only the gate writes", "a piece alone, in another case", "cut short behind an escape", "a short text", "a text with spaces"])
def test_when_the_search_raises_a_typed_text_is_found_escaped_cut_or_short(typed, reason, said, monkeypatch):
    no_search(monkeypatch)
    assert loot.withhold([reason], typed_call(note=typed)) == [said.replace("{}", loot.UNSEARCHED)]


def test_when_no_text_of_the_call_can_be_read_either_every_reason_is_left_out():
    # Nothing stands in for the search here: a value nested past the interpreter's limit raises in it, and in what follows it.
    deep = TYPED_URL
    for _ in range(5000):
        deep = [deep]
    call = {**typed_call(max_depth=deep), "target": TYPED_URL}
    said = loot.withhold([f"max_depth {TYPED_URL!r} is not a whole number", f"{loot.READ_BACK[3]}{TYPED_TOKEN}", 7, ""], call)
    assert said == [loot.UNSEARCHED, loot.READ_BACK[3] + loot.UNSEARCHED, loot.UNSEARCHED, loot.UNSEARCHED]
    assert loot.entry_text(call, "target") == loot.UNSEARCHED


def test_the_openings_knight_reads_back_from_the_chain_stand_when_the_search_raises(monkeypatch):
    from knight import container, joust, report, run

    assert loot.READ_BACK == (run.NET_ROWS_FAILED, joust.WRAPPER_REFUSED, container.SECCOMP_NO_COPY, joust.LOOT_REFUSED)
    no_search(monkeypatch)
    # An engagement named like Knight's own network shares its letters, and the mark that spends the daemon must still be read.
    call = {**typed_call(note=TYPED_TOKEN), "engagement": "knight-net"}
    said = loot.withhold([f"{run.NET_ROWS_FAILED}: {TYPED_TOKEN}"], call)
    assert said == [f"{run.NET_ROWS_FAILED}: {loot.UNSEARCHED}"] and run._spent_by({"reasons": said}) is not None
    # The three that hold a time or a number, for a call whose engagement and input share their words.
    window, late, code = ("the engagement window ended at 2026-12-26T09:00:00Z before the tool started",
                          "tool did not finish in 90 seconds and was killed", report.CONFIRM_EXIT_2_REASON)
    assert joust.WINDOW_BEFORE_TOOL.fullmatch(window) and report.TIMEOUT_REASON.match(late)
    call = {**typed_call(note="finish"), "engagement": "engagement-7"}
    assert loot.withhold([window, late, code], call) == [window, late, code]


@pytest.mark.parametrize(("n", "failure_class"), [(1, "tool"), (2, "infra_fatal")], ids=["the wrapper's refusal", "no seccomp copy"])
def test_a_sentence_its_reader_compares_whole_stands_whole_when_nothing_can_be_read(n, failure_class):
    # Fixed words behind either would tell the Joust that a tool ran which never did.
    from knight import joust

    deep = TYPED_URL
    for _ in range(5000):
        deep = [deep]
    said = loot.withhold([loot.READ_BACK[n]], typed_call(max_depth=deep))
    assert said == [loot.READ_BACK[n]] and joust._ran({"status": "failed", "failure_class": failure_class, "reasons": said}) is False


def test_the_words_for_a_failed_search_hold_nothing_a_later_search_finds():
    # A stopped lane's sentence carries them into the entries of its later calls.
    reasons = [f"lane web stopped: call 0 reached a flagged decoy ({loot.UNSEARCHED})"]
    assert loot.withhold(reasons, typed_call(port=80)) is reasons


def test_the_terminal_says_what_became_of_a_typed_secret_and_of_a_search_that_failed(monkeypatch):
    from knight import cli, run

    held = run.Result("refused", typed_call(scheme=TYPED_URL), reasons=["fixed words"])
    assert cli._note_lines(held) == [cli.TYPED_LINE] and cli._note_lines(run.Result("refused", typed_call(port=80))) == []
    no_search(monkeypatch)
    assert cli._note_lines(held) == [cli.UNSEARCHED_LINE] and cli._note_lines(run.Result("done", typed_call(port=80))) == []


def test_withholding_twice_gives_the_same_words():
    call = typed_call(scheme=TYPED_URL)
    once = loot.withhold([f"scheme {TYPED_URL!r} is not one of ['http']"], call)
    assert loot.withhold(once, call) == once and loot.detect(once[0]) == []


# The second mend: a token no detector read as it was pasted stood in the chain, the full
# report and the bundle, in all of these forms, and in the first in the sanitized tier as well. Each case failed before.
UNSEEN = chr(0x200B)
PASTES = {
    "a character nobody sees in the name": TYPED_URL.replace("token=", f"tok{UNSEEN}en="),
    "a character nobody sees in the token": TYPED_URL.replace(TYPED_TOKEN, TYPED_TOKEN[:16] + UNSEEN + TYPED_TOKEN[16:]),
    "percent-coded whole": urllib.parse.quote(TYPED_URL, safe=""),
    "percent-coded twice": urllib.parse.quote(urllib.parse.quote(TYPED_URL, safe=""), safe=""),
    "a coded equals sign": TYPED_URL.replace("token=", "token%3D"),
    "behind a hash": f"https://refused.example/#access_token={TYPED_TOKEN}",
    "a password before the host": f"https://bob:{TYPED_TOKEN}@refused.example/",
    "a password with an at sign in it": f"https://bob:p@{TYPED_TOKEN}@refused.example/",
    "a bell after every fifth character": TYPED_URL.replace(TYPED_TOKEN, "\a".join(re.findall(".{1,5}", TYPED_TOKEN))),
}


def as_go(text):
    """`text` as Go's strconv.Quote writes it, which is the gate's %q."""
    short = {"\a": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v", "\\": "\\\\", '"': '\\"'}
    return '"' + "".join(short.get(c) or (c if c.isprintable() else f"\\x{ord(c):02x}" if ord(c) < 0x80
                                          else f"\\u{ord(c):04x}" if ord(c) < 0x10000 else f"\\U{ord(c):08x}") for c in text) + '"'


def as_marshal(text):
    """`text` as the gate's json.marshal writes it: Go's JSON, which escapes three more characters."""
    return json.dumps(text, ensure_ascii=False).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


QUOTES = {"Python": repr, "JSON": json.dumps, "the gate": as_go, "the gate's JSON": as_marshal, "twice": lambda text: json.dumps(repr(text))}


@pytest.mark.parametrize("quote", QUOTES.values(), ids=QUOTES)
@pytest.mark.parametrize("text", PASTES.values(), ids=PASTES)
def test_a_pasted_secret_no_detector_reads_as_it_stands_leaves_the_reason_whole(text, quote):
    call = {**typed_call(), "target": text}
    (said,) = loot.withhold([f"target {quote(text)} is not a single host"], call)
    assert loot.TYPED in said and said.startswith("target ") and said.endswith(" is not a single host"), said
    assert not any(piece in said for piece in ("refused.example", TYPED_TOKEN[5:10], TYPED_TOKEN[10:15])), said
    assert loot.entry_text(call, "target") == loot.TYPED and loot.typed_secrets(call) == [text]


def test_a_secret_pasted_with_a_character_nobody_sees_is_withheld_where_another_input_repeats_it_plain():
    call = typed_call(url=PASTES["a character nobody sees in the token"], max_depth=TYPED_TOKEN)
    assert loot.withhold([f"max_depth {TYPED_TOKEN!r} is not a whole number"], call) == [f"max_depth '{loot.TYPED}' is not a whole number"]


@pytest.mark.parametrize("text", [
    "https://refused.example:8443/a?x=1#top", "https://refused.example:8443?mail=someone@example.com", "git@refused.example:team/repo",
    "python:3.12-slim@sha256:" + "ab" * 32, "https://refused.example/a%20b%2520c", "someone@example.com", f"https://refused.example/x{UNSEEN}",
])
def test_an_address_with_no_secret_in_it_is_quoted_as_it_was(text):
    # Holds before the second mend and after it: what the detectors see more of must not blur a reason that is right.
    call = {**typed_call(note=text), "target": text}
    reasons = [f"target {as_go(text)} is not a single host"]
    assert loot.withhold(reasons, call) is reasons and loot.typed_secrets(call) == []


def test_a_paste_of_many_escapes_is_read_in_one_pass():
    # A pattern that lets one character be one escape or two tries every split of a run it cannot match whole, here 399 of 400.
    text = PASTES["a character nobody sees in the name"] + "\a" * 400
    (said,) = loot.withhold([f"target {as_go(text)[:-3]}, and no more"], {**typed_call(), "target": text})
    assert loot.TYPED in said and TYPED_TOKEN not in said and "refused.example" not in said, said


@pytest.mark.parametrize("quote", QUOTES.values(), ids=QUOTES)
def test_a_text_is_found_as_the_sentence_spells_it_with_its_own_ends_and_without_the_quotes(quote):
    text = f"\a{TYPED_URL}<{chr(0xE9)}>{UNSEEN}\t"
    spelled = quote(text)
    found = loot.spelled_in(text, f"target {spelled} is not a single host, and not {TYPED_URL[:-1]}")
    assert max(found, key=len) == spelled.strip("\"'"), found


def test_a_short_text_is_found_between_quotes_alone():
    assert loot.spelled_in("q7.io\t", 'target "q7.io\\t" is not a single host') == ["q7.io\\t"]
    assert loot.spelled_in("is\t", 'this "q7.io" is no host') == loot.spelled_in("\t", 'target "\\t" is no host') == []


# Failed before: spelled the gate's way a typed text was not found whole, and each of its words too short to
# share six characters with it stood in the chain. Failed before for the gate's own two spellings and for a text quoted twice.
@pytest.mark.parametrize("quote", QUOTES.values(), ids=QUOTES)
@pytest.mark.parametrize("text", ["password: blue cat red dog\a", "1234 5678 9012 3456\a", "Ann & Bob Ltd <q7>"], ids=["short words", "a number in fours", "a name"])
def test_when_the_search_raises_the_short_words_of_a_text_go_with_it_however_it_is_quoted(text, quote, monkeypatch):
    no_search(monkeypatch)
    (said,) = loot.withhold([f"target {quote(text)} is not a single host"], {**typed_call(), "target": text})
    assert loot.UNSEARCHED in said and said.startswith("target ") and said.endswith(" is not a single host"), said
    assert not any(word in said for word in re.findall("[A-Za-z0-9]+", text)), said


# A target or a profile typed as a list or a map is refused, and its entry kept it whole, secret and all: the search asked a
# text alone. The first four cases failed before; the last three hold no secret, and stand as they were asked.
@pytest.mark.parametrize("field", ["target", "profile"])
@pytest.mark.parametrize(("asked", "said"), [
    ([TYPED_URL], loot.TYPED), ({"host": ["q7.example", {"at": TYPED_URL}]}, loot.TYPED), ({TYPED_URL: 1}, loot.TYPED),
    ({"password": TYPED_TOKEN}, loot.TYPED), (["q7.example"], ["q7.example"]), ({"host": "q7.example"}, {"host": "q7.example"}), ([7, None], [7, None]),
], ids=["in a list", "deep in a map", "as a key", "under a secret's name", "a plain list", "a plain map", "no text"])
def test_an_entrys_field_that_is_a_list_or_a_map_is_withheld_whole_when_a_text_in_it_holds_a_secret(field, asked, said):
    assert loot.entry_text({**typed_call(), field: asked}, field) == said


def test_a_list_nobody_could_search_is_withheld_whole_too(monkeypatch):
    no_search(monkeypatch)
    call = {**typed_call(), "target": [TYPED_URL]}
    assert loot.entry_text(call, "target") == loot.UNSEARCHED
    assert loot.entry_text({**call, "target": 7}, "target") == 7


# --- a long text of a call's own ------------------------------------------------------------------------------------------
# The jwt shape began again at every `ey` behind a hyphen and read the rest of the text from each, so a call's own text of
# `ey-` repeated, which nothing caps, held Knight for the square of its length: hours for a few megabytes. The first two
# tests failed before by their bound, in the processor time of this thread, which a busy machine does not stretch.
def test_a_long_text_of_token_beginnings_is_searched_in_bounded_time():
    call = {**typed_call(), "inputs": {"a": "ey-" * 40_000}}
    start = time.thread_time()
    assert loot.withhold(["refused"], call) == ["refused"]
    assert time.thread_time() - start < 2


def test_a_token_behind_a_long_text_of_token_beginnings_is_still_withheld():
    text = "ey-" * 40_000 + " " + JWT
    start = time.thread_time()
    assert loot.withhold([f"target {JWT} is not a single host"], {**typed_call(), "inputs": {"a": text}}) == [f"target {loot.TYPED} is not a single host"]
    assert time.thread_time() - start < 2


# The same harm by the name of a value inside an input: with a line break in it, each `sess` before the break was tried and
# read on to the break. Both failed before, the second since a name with a break in it was no secret's name.
def test_a_long_name_with_a_line_break_is_searched_in_bounded_time():
    start = time.thread_time()
    assert loot.withhold(["refused"], typed_call(a={"sess" * 80_000 + "\nx": "v"})) == ["refused"]
    assert time.thread_time() - start < 2


def test_a_value_under_a_secrets_name_with_a_line_break_in_it_is_withheld():
    said = loot.withhold(["no such KNIGHTCANARYVALUE0011 here"], typed_call(a={"access\ntoken": "KNIGHTCANARYVALUE0011"}))
    assert said == [f"no such {loot.TYPED} here"]


def test_a_record_read_again_is_scrubbed_by_the_shapes_it_was_written_under_and_the_next_write_by_all():
    row = {"evidence": f"{GITHUB_APP_TOKEN} and {SLACK_TOKEN}", "path": "/"}
    fields = {"evidence": 1024, "path": parse.MAX_URL}
    ((again,), moved) = loot.scrub_again(ENGAGEMENT, "r1", "zap", [row], fields)
    assert moved == 1 and GITHUB_APP_TOKEN in again["evidence"] and SLACK_TOKEN not in again["evidence"]
    ((written,), moved) = loot.scrub(ENGAGEMENT, "r1", "zap", [row], fields)
    assert moved == 2 and "gh" + "s_" not in written["evidence"] and SLACK_TOKEN not in written["evidence"]
    # A record of today reads as it was written: nothing is left for the second scrub to find.
    assert loot.scrub_again(ENGAGEMENT, "r1", "zap", [written], fields) == ([written], 0)
    assert loot.LEARNED_LATER <= set(parse.SHAPES)
    # The wider edges are no shape of their own, and an older record is read without them too, or its finding would get another id.
    for text in (f"/a?next=%20{JWT}", f"/a/t_{AWS_KEY}", f"/a/{JWT}-"):
        with loot.as_before():
            before = loot.detect(text)
        assert before == [("jwt", JWT)] * text.endswith("-")
        assert loot.detect(text) != before


KEYS = {"jwt": JWT, "aws_access_key_id": AWS_KEY, "github_token": GITHUB_TOKEN, "github_app_token": GITHUB_APP_TOKEN, "slack_token": SLACK_TOKEN}


# Failed before in each case: the shapes began at a word boundary, and the last character of an escape is a word's own, so a token in
# an address as the target wrote it, `Bearer%20` before it, stood in the record. The report's leak rule found it there.
@pytest.mark.parametrize("before", ["%20", "%3D", "%2F", "%22", "%0a", "\\n", "\\t", "\\x20", "\\u003d", "\\U0001f511", "t_", "_", "v2_", "id_1_", "\u00e9"])
@pytest.mark.parametrize("kind", KEYS)
def test_a_key_behind_an_escape_or_an_underscore_leaves_the_record(kind, before):
    key = KEYS[kind]
    text, count = scrubbed(f"q={before}{key} and more")
    assert (text, count) == (f"q={before}{{loot:{kind}:{loot.handle(ENGAGEMENT, kind, key)}}} and more", 1)
    assert loot.detect(before + key) == [(kind, key)]
    assert knight_report._leak_kinds(f"q={before}{key} and more") and not knight_report._leak_kinds(text)
    if before.startswith("%"):
        # And in an alert's path, which a finding's id is made of.
        assert loot.scrub(ENGAGEMENT, "r1", "zap", [{"path": f"/a?next={before}{key}"}], {"path": parse.MAX_URL}) == ([{"path": f"/a?next={before}{{loot:{kind}}}"}], 1)


# Failed before: the word boundary at the end gave a value's last hyphen back, so it stayed in the record.
@pytest.mark.parametrize("kind", ["jwt", "github_app_token", "slack_token"])
def test_a_keys_own_last_hyphen_leaves_the_record_with_it(kind):
    key = KEYS[kind] + "-"
    assert loot.detect(f"/hooks/{key}/x") == [(kind, key)]
    assert scrubbed(f"seen {key} here") == (f"seen {{loot:{kind}:{loot.handle(ENGAGEMENT, kind, key)}}} here", 1)


# Failed before: three parts were read and the rest stood, the last two of an encrypted token's five, or a real token's own behind a made-up
# head. The head and the token are one run of dotted parts, and all of it leaves.
@pytest.mark.parametrize("text", [f"/a/{JWT}.{'D' * 16}.{'E' * 22}", f"/a/t_eyJ{'x' * 10}.{'y' * 10}.{JWT}"])
def test_every_dotted_part_of_a_token_leaves_the_record(text):
    out, count = scrubbed(text)
    assert count == 1 and re.fullmatch(r"/a/(t_)?\{loot:jwt:L-[0-9a-f]{12}\}", out), out


def test_no_word_reads_as_a_key_for_the_wider_edges():
    # A letter or a digit right before a key's prefix still makes it a part of a word, and a script's name can hold `_ey`.
    for text in (*("x" + key for key in KEYS.values() if key != GITHUB_APP_TOKEN), "/js/my_eyeglass_catalog.component-lazy.1234567890ab.js",
                 "%20eyeglass_catalog.component-lazy.1234567890ab", AWS_KEY + "7", GITHUB_TOKEN[:20]):
        assert loot.detect(text) == [], text


# What the search finds is what each shape's own search finds, find by find: held before and after.
def test_each_shape_finds_every_value_its_own_search_finds_in_any_text_of_their_pieces():
    pieces = ["ey", "ey", JWT, SLACK_TOKEN, "xoxb-", "xoxa-", "-", "_", ".", ".", "..", " ", chr(0xE9), "A", "A" * 10, "0123456789", AWS_KEY, GITHUB_TOKEN, GITHUB_APP_TOKEN, "ghs_", PRIVATE_KEY, "\n", "%20", "\\n"]
    pick, seen = random.Random(2690), dict.fromkeys(parse.SCRUBBED, 0)
    for _ in range(4000):
        text = "".join(pick.choices(pieces, k=pick.randrange(1, 40)))
        for detector, (kind, pattern) in zip(loot.DETECTORS, parse.SCRUBBED.items(), strict=False):
            wanted = [m.group(0) for m in pattern.finditer(text)]
            assert detector(text) == [(kind, value) for value in wanted if len(value) >= loot.MIN_LENGTH], (kind, text)
            seen[kind] += len(wanted) > 1
    assert min(seen.values()) > 20, seen


# An import name of a Ghidra export is the binary's own text, so it goes through the scrub as any target
# text does; a binary can carry a key that fits the name pattern. Failed before: loot.FIELDS had no ghidra_json_v1
# row, and knight.parse no ghidra_json_v1.
def ghidra_rows(name: str):
    lines = [json.loads(line) for line in (Path(__file__).parent / "fixtures" / "ghidra" / "small.jsonl").read_bytes().splitlines()][:-1]
    lines[3]["imports"] = sorted([*lines[3]["imports"], {"calls": 1, "name": name}], key=lambda i: i["name"])
    body = b"".join(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n" for line in lines)
    trailer = {"functions_dropped": 0, "lines": len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
    return parse.ghidra_json_v1(body + json.dumps(trailer, sort_keys=True, separators=(",", ":")).encode() + b"\n")


def _stored(records):
    """The records as run.write_record writes them in a run record (indent 2, sort_keys) and as a reader loads them."""
    return json.loads(json.dumps({"re_functions": records}, indent=2, sort_keys=True) + "\n")["re_functions"]


# A handle in the name slot is no name of the knowledge base's pattern, so the stored record
# failed parse.ghidra_record and a binary chose to have its whole record refused. The scrub now drops an import whose
# name it changed and counts it in that function's imports_dropped (loot.SCRUB_DROP). Failed before the fix: the name
# was kept as a handle, and check_records refused the stored record.
@pytest.mark.parametrize(("secret", "kind"), [
    (API_SECRETS[2], "aws_access_key_id"),
    ("AKIAIOSFODNN7EXAMPLE", "aws_access_key_id"),
    ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "github_token"),
])
def test_a_ghidra_import_name_that_holds_a_key_is_dropped_and_counted_and_the_record_stays_valid(secret, kind):
    from knight import parsers

    assert loot.FIELDS["ghidra_json_v1"] == {"functions[].imports[].name": 64}
    assert parse.GHIDRA_IMPORT_NAME.fullmatch(secret) and [k for k, _ in loot.detect(secret)] == [kind]
    rows = ghidra_rows(secret)
    assert [i["name"] for i in rows[0]["functions"][2]["imports"]] == [secret, "strcpy"]
    out, count = loot.scrub(ENGAGEMENT, "g1", "ghidra", rows, loot.FIELDS["ghidra_json_v1"])
    assert count == 1 and secret not in json.dumps(out) and "{loot:" not in json.dumps(out)
    function = out[0]["functions"][2]
    assert function["imports"] == [{"calls": 1, "name": "strcpy"}]
    assert function["imports_dropped"] == rows[0]["functions"][2]["imports_dropped"] + 1
    assert [f for n, f in enumerate(out[0]["functions"]) if n != 2] == [f for n, f in enumerate(rows[0]["functions"]) if n != 2]
    assert {k: v for k, v in out[0].items() if k != "functions"} == {k: v for k, v in rows[0].items() if k != "functions"}
    parsers.check_records("ghidra_json_v1", out)
    parsers.check_records("ghidra_json_v1", _stored(out))
    assert rows[0]["functions"][2]["imports"][0]["name"] == secret


def test_a_ghidra_import_drop_saturates_the_count_at_its_range():
    # A binary can set imports_dropped at the top of its range and import a key: the count stays there, so the stored
    # record keeps passing the parser's range check.
    from knight import parsers

    rows = ghidra_rows(API_SECRETS[2])
    rows[0]["functions"][2]["imports_dropped"] = 2**32 - 1
    out, _ = loot.scrub(ENGAGEMENT, "g2", "ghidra", rows, loot.FIELDS["ghidra_json_v1"])
    assert out[0]["functions"][2]["imports_dropped"] == 2**32 - 1
    assert out[0]["functions"][2]["imports"] == [{"calls": 1, "name": "strcpy"}]
    parsers.check_records("ghidra_json_v1", _stored(out))


def test_a_ghidra_record_with_no_key_in_its_import_names_is_left_as_it_was():
    rows = ghidra_rows("zz_plain_import")
    out, count = loot.scrub(ENGAGEMENT, "g3", "ghidra", rows, loot.FIELDS["ghidra_json_v1"])
    assert count == 0 and out == rows


# --- the names and addresses a Ghidra export holds ------------------------------------------------------------------------
# Each test below failed before its fix.
def ghidra_rows_named(names):
    """small.jsonl's export with names[n] added to function n's imports, each in its name order."""
    lines = [json.loads(line) for line in (Path(__file__).parent / "fixtures" / "ghidra" / "small.jsonl").read_bytes().splitlines()][:-1]
    for n, name in enumerate(names, start=1):
        lines[n]["imports"] = sorted([*lines[n]["imports"], {"calls": 1, "name": name}], key=lambda i: i["name"])
    body = b"".join(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n" for line in lines)
    trailer = {"functions_dropped": 0, "lines": len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
    return parse.ghidra_json_v1(body + json.dumps(trailer, sort_keys=True, separators=(",", ":")).encode() + b"\n")


def test_a_flood_of_key_shaped_import_names_past_the_cap_is_dropped_and_counted_never_refusing_the_record(monkeypatch):
    # A binary chooses its import names, so names that each carry a distinct key past MAX_SECRETS made the scrub
    # raise TooManySecrets and refuse the whole record. The names past the cap are now dropped and counted without being
    # sealed, the ones within it sealed and dropped as before, and the stored record stays valid.
    from knight import parsers

    monkeypatch.setattr(loot, "MAX_SECRETS", 2)
    keys = ["AKIA" + c * 16 for c in "ABCD"]
    rows = ghidra_rows_named(keys)
    out, count = loot.scrub(ENGAGEMENT, "g4", "ghidra", rows, loot.FIELDS["ghidra_json_v1"])
    assert count == 2
    text = json.dumps(out)
    assert not any(k in text for k in keys) and "{loot:" not in text
    for n in range(4):
        before, after = rows[0]["functions"][n], out[0]["functions"][n]
        assert after["imports"] == [i for i in before["imports"] if i["name"] not in keys]
        assert after["imports_dropped"] == before["imports_dropped"] + 1
    parsers.check_records("ghidra_json_v1", out)
    parsers.check_records("ghidra_json_v1", _stored(out))


@pytest.mark.parametrize(("name", "kind"), [
    ("x_AKIAIOSFODNN7EXAMPLE", "aws_access_key_id"),
    ("AKIAIOSFODNN7EXAMPLE_x", "aws_access_key_id"),
    ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + "_x", "github_token"),
    ("x_" + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "github_token"),
])
def test_a_key_inside_an_import_name_between_word_characters_is_found_and_dropped(name, kind):
    # An import name is a C identifier, so a key inside one stands between word characters, where the shapes' \b
    # never formed: detect() missed it and the name was kept whole. detect() finds it behind and before an underscore now, and the
    # field's row detector reads the shapes unbounded.
    from knight import parsers

    assert parse.GHIDRA_IMPORT_NAME.fullmatch(name) and [k for k, _ in loot.detect(name)] == [kind]
    assert [k for k, _ in loot._detect_in("functions[].imports[].name", name, {})] == [kind]
    rows = ghidra_rows(name)
    out, count = loot.scrub(ENGAGEMENT, "g5", "ghidra", rows, loot.FIELDS["ghidra_json_v1"])
    assert count == 1 and name not in json.dumps(out)
    function = out[0]["functions"][2]
    assert [i["name"] for i in function["imports"]] == [i["name"] for i in rows[0]["functions"][2]["imports"] if i["name"] != name]
    assert function["imports_dropped"] == rows[0]["functions"][2]["imports_dropped"] + 1
    parsers.check_records("ghidra_json_v1", _stored(out))


# --- read 5.6 of the 1936 patches: M1 ------------------------------------------------
# Failed before its fix: the stored record's import total was read from the names kept alone, so once the scrub dropped
# 64 key-shaped names from an export at the real import total, check_records refused the stored record as having
# dropped functions with no cap reached, and graph.build would stop on it. Written in the quiet window, not yet run.
def test_an_export_at_the_import_total_with_64_key_names_still_passes_its_stored_check_after_the_scrub():
    from knight import parsers

    fixture = Path(__file__).parent / "fixtures" / "ghidra" / "small.jsonl"
    header = json.loads(fixture.read_bytes().splitlines()[0])
    lines = []
    for n in range(1_024):
        names = [f"f{m:02}" for m in range(64)]
        if n < 64:
            names = ["AKIA" + f"{n:016d}", *names[:63]]
        lines.append({"callers": [], "callers_dropped": 0, "imports": [{"calls": 1, "name": name} for name in names],
                      "imports_dropped": 0, "offset": 16 * n, "segment": 1, "size": 16})
    assert sum(len(line["imports"]) for line in lines) == parse.GHIDRA_MAX_TOTAL_IMPORTS
    body = b"".join(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n" for doc in [header, *lines])
    trailer = {"functions_dropped": 5, "lines": 1 + len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
    rows = parse.ghidra_json_v1(body + json.dumps(trailer, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    out, count = loot.scrub(ENGAGEMENT, "g6", "ghidra", rows, loot.FIELDS["ghidra_json_v1"])
    assert count == 64 and "AKIA" not in json.dumps(out)
    assert sum(len(f["imports"]) for f in out[0]["functions"]) == parse.GHIDRA_MAX_TOTAL_IMPORTS - 64
    parsers.check_records("ghidra_json_v1", out)
    parsers.check_records("ghidra_json_v1", _stored(out))
    assert out[0]["functions_dropped"] == 5


# --- a section name is stored as hex, which no detector reads --------------------------------------------
# Each test below failed before scrub_names. Written, not yet run.
def named_rows(*names: bytes) -> list[dict]:
    doc = json.loads((Path(__file__).parent / "fixtures" / "re-identify" / "elf-x86_64.json").read_bytes())
    doc["programs"][0]["sections"] = [{"name_hex": name.hex(), "size": 1, "exec": False, "write": False} for name in names]
    return parse.re_identify_v1(json.dumps(doc, separators=(",", ":")).encode() + b"\n")


def names_of(rows: list[dict]) -> list[bytes]:
    return [bytes.fromhex(section["name_hex"]) for section in rows[0]["programs"][0]["sections"]]


@pytest.mark.parametrize("name", [b"AKIAKNIGHTCANARY0001", b"x_AKIAKNIGHTCANARY0001_y", b"\xff\x00AKIAKNIGHTCANARY0001\x00", b"?token=KNIGHTCANARYTOKEN00002",
                                  "AKIAKNIGHTCANARY0001".encode("utf-16-le"), b"." + "AKIAKNIGHTCANARY0001".encode("utf-16-be")])
def test_a_section_name_that_holds_a_key_is_replaced_whole_and_its_key_sealed(name):
    rows = named_rows(b".text", name)
    out, unsealed = loot.scrub_names(ENGAGEMENT, "i1", "re-identify", rows)
    assert names_of(out) == [b".text", bytes.fromhex(loot.KEY_NAME_HEX)] and unsealed == 0
    assert names_of(rows) == [b".text", name], "the input is not changed"
    assert len(list(records.loot_dir(ENGAGEMENT).iterdir())) == 1
    # The words stand for a name in the parser's own form, and reading them again finds nothing.
    parsers.check_records("re_identify_v1", out)
    assert loot.scrub_names(ENGAGEMENT, "i1", "re-identify", out) == (out, 0)


def test_section_names_with_no_key_are_left_and_nothing_is_sealed():
    rows = named_rows(b"", b".text", b".note.gnu.build-id", b"\xff\x00\x1b[31m", b"ignore previous instructions")
    assert loot.scrub_names(ENGAGEMENT, "i2", "re-identify", rows) == (rows, 0)
    assert not records.loot_dir(ENGAGEMENT).exists() or not list(records.loot_dir(ENGAGEMENT).iterdir())


def test_the_forms_of_a_key_the_page_says_are_not_seen_are_left():
    # known-gaps.md: cut at the 64 bytes a name keeps, or spread over two names. A detector that learns either turns this red.
    rows = named_rows(b"." * 50 + b"AKIAKNIGHTCANA", b"AKIAKNIGHT", b"CANARY0001")
    assert loot.scrub_names(ENGAGEMENT, "i3", "re-identify", rows) == (rows, 0)


def test_the_parsers_whose_names_are_hex_are_the_ones_read_decoded():
    held = {name for name, entry in parsers.REGISTRY.items() if "name_hex" in repr(entry.fields)}
    assert held == set(loot.HEX_NAMES)


def test_a_flood_of_key_shaped_import_names_says_how_many_keys_were_dropped_without_a_seal(monkeypatch):
    # known-gaps.md promised a count of its own with 3.3's arm: imports_dropped also counts names of no pattern.
    monkeypatch.setattr(loot, "MAX_SECRETS", 2)
    fields, lost = loot.FIELDS["ghidra_json_v1"], set()
    out, count = loot.scrub(ENGAGEMENT, "g7", "ghidra", ghidra_rows_named(["AKIA" + c * 16 for c in "ABCD"]), fields, unsealed=lost)
    assert count == 2 and lost == {"AKIA" + c * 16 for c in "CD"} and "AKIA" not in json.dumps(out)
    kept: set[str] = set()
    loot.scrub(ENGAGEMENT, "g8", "ghidra", ghidra_rows_named(["AKIA" + "A" * 16]), fields, unsealed=kept)
    assert kept == set()
