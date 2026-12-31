"""The outside services a program of another maker may ask (its entry in catalog/tools.yaml, osint.services), and the list in the signed scope that
lets one learn the client's name (osint.may_hear)."""

import copy
import json
import re
import subprocess
from pathlib import Path

import opabin
import pytest

from knight import authorize, egress, gate, scope, services, tools

ROOT = Path(__file__).resolve().parents[1]
ROW = {"run_by": "Example Certificates", "hosts": ["api.ct.example.com"], "port": 443, "clear_text": False,
       "hears": "the domain asked about and the operator's IP address", "key": "none",
       "rate": {"requests": 5, "per_seconds": 60}, "terms": "allowed", "terms_seen": "2026-12-27", "listed": "may", "why": ""}
TABLE = {"ct": ROW, "old": {**ROW, "hosts": ["old.example.org"], "port": 80, "clear_text": True, "terms": "forbidden"},
         "young": {**ROW, "hosts": ["young.example.org"], "terms": "not_read", "terms_seen": "", "run_by": "not known"},
         "leaks": {**ROW, "hosts": ["leaks.example.org"], "listed": "never", "why": "it serves leaked data"}}
LANE = {"subjects": {"domains": ["example.com"]}, "sources": ["crtsh"], "third_party_lookups": "allowed", "personal_data": "redact"}


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setattr(services, "table", lambda root=None: copy.deepcopy(TABLE))


def program(rows, **changes):
    """One program's catalog entry that can ask the services of `rows`."""
    return {"lanes": ["osint"], "class": "recon", "osint": {"subject_kinds": ["domain"], "program": True, "services": copy.deepcopy(rows), "asks": {n: n for n in rows},
                                                                                        "forms": {n: ["/q?d={domain}"] for n, r in rows.items() if r.get("listed") == "may"}, **changes}}


@pytest.fixture
def entries(monkeypatch, table):
    monkeypatch.setattr(tools, "catalog", lambda root=None: {"finder": program(TABLE)})


def held(*names):
    return [{"service": n, "row_sha256": services.row_sha256(TABLE[n], {})} for n in names]


def signed(may_hear):
    return {"engagement": "eng-1", "operator": "op", "osint": {**LANE, "may_hear": may_hear}}


def test_the_real_table_holds_its_own_rules():
    rows = services.table()
    assert services.problems(tools.catalog()) == [] and list(services.programs(tools.catalog())) == ["dnsx", "s3scanner", "subfinder"]
    assert {name for name, row in rows.items() if row["listed"] == "never"} >= {"hudsonrock", "intelx", "leakix", "rapiddns", "sitedossier"}
    # Nobody's terms are said to allow it unless the day they were read stands beside it.
    assert all(row["terms_seen"] for row in rows.values() if row["terms"] != "not_read")


@pytest.mark.parametrize(("change", "said"), [
    ({"hosts": []}, "hosts must be"), ({"hosts": ["API.example.com"]}, "hosts must be"), ({"hosts": ["*.example.com"]}, "hosts must be"),
    ({"hosts": ["192.0.2.1"]}, "hosts must be"), ({"port": 80}, "port 80 goes with clear_text: true"), ({"clear_text": True}, "port 443 goes with clear_text: false"),
    ({"port": 8443}, "port must be 443"), ({"terms": "fine"}, "terms must be"), ({"terms_seen": ""}, "terms_seen must be the day"),
    ({"terms": "not_read"}, "terms_seen must be empty"), ({"listed": "yes"}, "listed must be"), ({"listed": "never"}, "why must say"),
    ({"why": "x"}, "why must be empty"),
    *(({"stops": held}, "stops must be [429]") for held in ([403, 429], [], [403], 429, [429.0], None)),
    ({"rate": {"requests": 0, "per_seconds": 1}}, "rate must be"), ({"key": "maybe"}, "key must be"), ({"run_by": ""}, "run_by must be"),
    ({"hears": "a; b"}, "hears must be"), ({"hears": "x;"}, "hears must be"), ({"hears": "a <b>"}, "hears must be"), ({"run_by": "Müller"}, "run_by must be"), ({"note": "x"}, "fields")])
def test_a_row_out_of_form_is_named(change, said):
    found = services.problems({"finder": program({"ct": {**ROW, **change}})})
    assert found and all(p.startswith("catalog: finder service ct ") for p in found) and any(said in p for p in found), found


def test_two_services_never_name_one_host():
    said = "catalog: {} service ct names host api.ct.example.com, which service again names too"
    assert services.problems({"finder": program({"ct": ROW, "again": ROW})}) == [said.format("finder")]
    assert services.problems({"a": program({"again": ROW}), "b": program({"ct": ROW})}) == [said.format("b")]


@pytest.mark.parametrize("change", [{"terms_seen": "2026-12-28"}, {"hosts": ["ct.example.com"]}, {"run_by": "Example  Certificates"}, {"rate": {"requests": 6, "per_seconds": 60}}, {"port": 443.0}])
def test_a_service_two_programs_can_ask_is_one_row_letter_for_letter(change):
    """One entry of a signed scope lets both programs ask it, by the hash of one row. A row that differs by one letter would leave
    nobody able to say which the signer read, so the checker refuses it and nothing is read from such a catalog."""
    both = {"finder": program(TABLE), "other": program({"ct": ROW})}
    assert services.problems(both) == []
    both["other"]["osint"]["services"]["ct"] = {**ROW, **change}
    assert "catalog: other service ct is another row than finder holds for it: a service two programs can ask is one row, the same letter for letter in both" in services.problems(both)


@pytest.mark.parametrize("change", [{"terms_seen": "2026-12-28"}, {"port": 443.0}])
def test_two_programs_with_another_row_for_one_service_give_no_table(change, monkeypatch):
    monkeypatch.setattr(tools, "catalog", lambda root=None: {"finder": program(TABLE), "other": program({"ct": {**ROW, **change}})})
    with pytest.raises(services.ServiceError, match="other holds another row for service ct"):
        services.table()
    assert "cannot be read" in services.may_hear_problem(signed(held("ct")))


@pytest.mark.parametrize("asks", [{}, {"ct": "own", "more": "x"}, {"ct": "Own word"}, {"ct": 3}, None])
def test_a_program_has_a_word_of_its_own_for_each_service_and_no_other(asks):
    [said] = services.problems({"finder": program({"ct": ROW}, asks=asks)})
    assert said.startswith("catalog: finder osint asks must give the program's own word for each service")


def test_the_checker_reads_the_programs_and_names_a_shared_row_that_differs(tmp_path, monkeypatch):
    """The repository check itself, on a copy of the catalog with a second program whose row for crtsh lost one letter."""
    import importlib.util

    import yaml

    spec = importlib.util.spec_from_file_location("check_repo_services", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    (tmp_path / "catalog").mkdir()
    doc = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))
    row = doc["catalog"]["tools"]["subfinder"]["osint"]["services"]["crtsh"]
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def errors(other):
        doc["catalog"]["tools"]["other"] = program({"crtsh": other})
        (tmp_path / "catalog" / "tools.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
        found = []
        mod.check_services(found)
        return found

    assert errors(row) == []
    assert errors({**row, "run_by": "Sectig"}) == ["catalog: subfinder service crtsh is another row than other holds for it: a service two programs can ask is one row, the same letter for letter in both"]


@pytest.mark.parametrize(("text", "line"), [("catalog:\n  tools: {}\n  tools: {}\n", 3), ("catalog:\n  tools: {}\n  true: {}\n", 3), ("catalog:\n  tools:\n    1e3: {}\n", 3)],
                         ids=["a key twice", "a key that is no text", "a plain key that is no name"])
def test_a_catalog_key_the_gate_may_read_otherwise_is_an_error_of_the_services_check(tmp_path, monkeypatch, text, line):
    """The reader raises errors of its own for such a key. One that passed the check would end the whole checker, and with it every error found before."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_services_keys", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    (tmp_path / "catalog").mkdir()
    (tmp_path / "catalog" / "tools.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    found = []
    mod.check_services(found)
    assert found == [f"catalog/tools.yaml line {line}: the key there is repeated or is no plain name, so the programs' services are not read"]


@pytest.mark.parametrize("forms", [
    None, {}, {"ct": []}, {"ct": "/q?d={domain}"}, {"ct": ["/q?d={domain}"], "leaks": ["/q?d={domain}"]}, {"ct": ["/q"]}, {"ct": ["/{domain}/{domain}"]}, {"ct": ["q?d={domain}"]},
    {"ct": ["/q?d={domain}&p={number}&a={seen}"]}, {"ct": ["/q?d={domain}#x"]}, {"ct": ["/q?d={domain} "]}, {"ct": ["/q?d={domain}", "/q?d={domain}"]}, {"ct": [3]},
    {"ct": [f"/{n}?d={{domain}}" for n in range(9)]}, {"ct": ["/" + "a" * 800 + "{domain}"]}])
def test_a_program_names_each_question_it_asks_of_a_service_a_scope_may_list(forms):
    """The proxy lets a program ask nothing else (egress.Spec forms), so a form names the domain once and leaves one word open at most."""
    rows = {"ct": ROW, "leaks": TABLE["leaks"]}
    assert services.problems({"finder": program(rows)}) == []
    [said] = services.problems({"finder": program(rows, forms=forms)})
    assert said.startswith("catalog: finder osint forms must give")


def test_subfinders_questions_are_the_ones_its_own_code_asks_and_the_proxy_takes_each():
    lane = tools.catalog()["subfinder"]["osint"]
    asked = {name: services.questions("subfinder", name, "example.com") for name, row in lane["services"].items() if row["listed"] == "may"}
    assert len(asked) == 13 and sum(len(q) for q in asked.values()) == 16
    assert asked["certspotter"] == ("/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names",
                                    "/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names&after={seen}")
    assert asked["wayback"] == ("/cdx/search/cdx?url=*.example.com/*&output=txt&fl=original&collapse=urlkey",)
    for name, forms in asked.items():
        assert egress.Spec(host="svc.example.org", address="192.0.2.7", port=443, max_exchanges=4, max_log_bytes=1 << 20, max_body=0, max_reply=1 << 20,
                           until=2_000_000_000, scheme="https", forms=forms, interval=1.0).forms == forms, name


@pytest.mark.parametrize("domain", ["example.com&x=1", "example.com/..", "EXAMPLE.com", "example.com#", "{seen}", "", "a b.example.com", "-a.example.com"])
def test_a_question_is_made_for_a_plain_domain_alone(domain):
    with pytest.raises(services.ServiceError, match="no domain a question can hold"):
        services.questions("subfinder", "certspotter", domain)


BUCKETS = ["example-files", "a1b", "0example", "a" * 63]
NO_BUCKETS = ["Example-files", "example.files", "example_files", "ex", "a" * 64, "-example", "example-", "xn--example", "example-s3alias", "example--ol-s3", "example--x-s3",
              "example--table-s3", "example?acl", "example/files", "example-files\n", "\u0435xample", ""]


def looker():
    """A program that asks about storage buckets."""
    row = {**ROW, "hosts": ["s3.eu-west-1.example.com"], "stops": [429]}
    made = program({"aws-s3-eu-west-1": row}, forms={"aws-s3-eu-west-1": ["HEAD /{bucket}", "/{bucket}?acl="]})
    made["osint"]["subject_kinds"] = ["bucket"]
    return {"looker": made}


def test_a_row_whose_403_is_an_answer_is_for_a_program_that_asks_about_buckets_alone():
    """Failed before its fix: with it, a 403 or a 500 to a program that looks for names would have read as done."""
    found = services.problems({"finder": program({"ct": {**ROW, "stops": [429]}})})
    assert found == ["catalog: finder service ct stops is for a program that asks about buckets alone, whose 403 is an answer"]
    assert services.problems(looker()) == []


def test_a_name_that_is_a_path_of_googles_own_is_never_asked_for_as_a_bucket():
    for name in sorted(services.GOOGLE_PATHS):
        with pytest.raises(services.ServiceError, match="a path of Google's other interfaces"):
            services.questions("s3scanner", "gcs", f"gcs/{name}")
    assert services.questions("s3scanner", "gcs", "gcs/uploads") == ("HEAD /uploads", "/uploads?acl=")
    assert services.questions("s3scanner", "aws-s3-eu-west-1", "aws-s3-eu-west-1/upload") == ("HEAD /upload", "/upload?acl=")


def test_a_buckets_questions_hold_its_bare_name_and_go_to_its_own_service():
    assert services.problems(looker()) == []
    assert services.questions("looker", "aws-s3-eu-west-1", "aws-s3-eu-west-1/example-files", known=looker()) == ("HEAD /example-files", "/example-files?acl=")
    with pytest.raises(services.ServiceError, match="another service's"):
        services.questions("looker", "aws-s3-eu-west-1", "aws-s3-us-east-1/example-files", known=looker())
    for subject in ("example.com", *(f"aws-s3-eu-west-1/{name}" for name in NO_BUCKETS)):
        with pytest.raises(services.ServiceError):
            services.questions("looker", "aws-s3-eu-west-1", subject, known=looker())
    with pytest.raises(services.ServiceError, match="holds no question"):
        services.questions("subfinder", "certspotter", "certspotter/example-files")
    odd = looker()
    for forms in (["/q?d={domain}"], ["/{bucket}"], ["HEAD /{bucket}", "/{bucket}"], ["HEAD /{bucket}", "/{bucket}?acl=", "/{bucket}?location="]):
        odd["looker"]["osint"]["forms"] = {"aws-s3-eu-west-1": forms}
        assert "a path with {bucket} once" in services.problems(odd)[0], forms


@opabin.needs_opa
def test_the_gate_the_schema_and_the_harness_read_one_shape_of_a_buckets_name():
    """Three places judge a name, so one that a single place takes would be listed and never asked, or worse."""
    from knight import opa

    defs = json.loads((ROOT / "config/schemas/scope.schema.json").read_text(encoding="utf-8"))["$defs"]
    bare, listed = defs["bucket_name"]["pattern"], defs["osint"]["properties"]["subjects"]["properties"]["buckets"]["items"]["pattern"]
    out = subprocess.run([str(opa.path()), "eval", "--format", "json", "--stdin-input", "-d", str(ROOT / "policy/gate.rego"), "[n | some n in input; data.knight.gate.bucket_name(n)]"],
                         input=json.dumps([*BUCKETS, *NO_BUCKETS]), capture_output=True, text=True, timeout=60, check=True)
    assert json.loads(out.stdout)["result"][0]["expressions"][0]["value"] == BUCKETS
    for name in (*BUCKETS, *NO_BUCKETS):
        fits = name in BUCKETS
        assert (services.BUCKET_NAME.fullmatch(name) is not None) is fits, name
        if not name.endswith("\n"):
            assert (re.search(bare, name) is not None) is fits and (re.search(listed, f"aws-s3-eu-west-1/{name}") is not None) is fits, name


def test_the_shape_of_a_question_is_the_proxys_own():
    assert (services.FORM.pattern, services.FORMS_MAX, services.FORM_MAX) == (egress.FORM.pattern, egress.FORMS_MAX, egress.FORM_MAX)


def test_no_page_tells_a_signer_that_no_program_uses_the_list_while_one_does():
    """Failed before: subfinder was current, and the page a signer reads still said that nobody uses osint.may_hear."""
    running = [name for name in services.programs(tools.catalog()) if tools.catalog()[name]["status"] == "current"]
    for page in ("docs/scope.md", "docs/osint.md"):
        text = (ROOT / page).read_text(encoding="utf-8")
        assert not (running and ("No program uses the list" in text or "No program runs in this version" in text)), page
        assert all(f"`{name}`" in text for name in running), page


def test_a_program_is_no_lookup_of_knights_own():
    from knight import osint

    with pytest.raises(osint.OsintError, match="is a program of another maker"):
        osint.source("subfinder")
    assert osint.source("crtsh")["endpoints"] == ["crt.sh"]


@opabin.needs_opa
def test_the_gate_and_the_signer_work_out_one_hash_for_each_row_and_its_questions():
    """The gate hashes the row it judges by and what the programs ask there, the signer what it shows: two programs, two languages, one
    number, a question with the signs OPA writes as escapes included. Asked of the gate's own rule over the real catalog."""
    from knight import opa

    known = {**tools.catalog(), "finder": program(TABLE, forms={"ct": ["/q?d={domain}&all=<1>"], "old": ["/{domain}"], "young": ["/{domain}"]})}
    known = json.loads(json.dumps(known, default=str))
    # One question to OPA a service, as the gate is asked for one call: in a loop of one question OPA keeps the first answer.
    query = """crypto.sha256(json.marshal({"asked_by": data.knight.gate.service_asked, "row": data.knight.gate.service_row}))
        with data.catalog.tools as input.known"""
    for tool, service in (("finder", "ct"), ("finder", "old"), ("subfinder", "certspotter"), ("s3scanner", "aws-s3-eu-west-1"), ("dnsx", "google-dns")):
        out = subprocess.run([str(opa.path()), "eval", "--format", "json", "-d", str(ROOT / "policy" / "gate.rego"), "--stdin-input", query],
                             input=json.dumps({"tool": tool, "service": service, "known": known}), capture_output=True, text=True, timeout=60, check=True)
        asked = services.asked_by(service, known)
        assert list(asked) == [tool] and asked[tool]["forms"], service
        row = known[tool]["osint"]["services"][service]
        assert json.loads(out.stdout)["result"][0]["expressions"][0]["value"] == services.row_sha256(row, asked), service


def test_a_new_question_moves_the_hash_the_scope_signs(entries, monkeypatch):
    """Failed before its fix: the hash covered the service's row alone, so an update could ask a listed service something else under the
    old signature, and neither the signer nor the gate noticed."""
    signs = signed([{"service": "ct", "row_sha256": services.row_sha256(ROW, services.asked_by("ct", tools.catalog()))}])
    assert services.may_hear_problem(signs) is None and "run by Example Certificates" in services.summary_parts(signs)[0]
    # The signer is told that questions go with the name, and where to read them.
    assert services.summary_parts(signs)[0].endswith(", and is asked 1 form of question, which knight osint services ct shows word for word")
    forms = {n: ["/q?d={domain}"] for n in ("ct", "old", "young")}
    for changed in ({"finder": program(TABLE, forms={**forms, "ct": ["/q?d={domain}", "/people?d={domain}"]})}, {"finder": program(TABLE, asks={n: n + "x" for n in TABLE})},
                    {"finder": program(TABLE), "second": program(TABLE)}):
        monkeypatch.setattr(tools, "catalog", lambda root=None, known=changed: known)
        assert "holds another hash for 'ct' than its row and its questions have now" in services.may_hear_problem(signs)
        assert "by the hash of another row or other questions" in services.summary_parts(signs)[0]
    monkeypatch.setattr(tools, "catalog", lambda root=None: {"finder": program(TABLE, forms={**forms, "old": ["/other/{domain}"]})})
    assert services.may_hear_problem(signs) is None


@pytest.mark.parametrize(("may_hear", "said"), [
    ("ct", "is a list"), ([{"service": "ct"}], "holds service and row_sha256 and nothing else"), (["ct"], "holds service and row_sha256 and nothing else"),
    ([{"service": "nobody", "row_sha256": "0" * 64}], "names 'nobody', which is no service a program"), ([{"service": "ct", "row_sha256": "0" * 64}], "knight osint services ct"),
    ("leaks", "it serves leaked data"), ("twice", "names 'ct' twice")])
def test_a_list_the_signer_could_not_have_read_is_refused_before_anything_is_signed(table, may_hear, said):
    may_hear = {"leaks": held("leaks"), "twice": held("ct", "ct")}.get(may_hear, may_hear) if isinstance(may_hear, str) else may_hear
    assert said in services.may_hear_problem(signed(may_hear))


def test_a_changed_row_is_refused_by_name_and_the_right_hash_is_not_handed_over(table):
    """A hash in the refusal could be pasted without a look at the row it stands for."""
    said = services.may_hear_problem(signed([{"service": "ct", "row_sha256": "0" * 64}]))
    assert services.row_sha256(ROW, {}) not in said and "read the row" in said


def test_a_sound_list_an_empty_one_and_none_pass(table):
    assert services.may_hear_problem(signed(held("ct", "old", "young"))) is None
    assert services.may_hear_problem(signed([])) is None and services.may_hear_problem({"engagement": "e"}) is None


def test_the_signing_screen_names_each_listener_and_what_its_terms_say(table):
    text = scope.summary(signed(held("ct", "old", "young")))
    assert ("a program may ask 'ct', run by Example Certificates, at api.ct.example.com over https: it hears the domain asked about and the "
            "operator's IP address (its terms, read 2026-12-27, allow it)") in text
    assert "at old.example.org IN CLEAR TEXT" in text and "ITS TERMS, read 2026-12-27, FORBID SUCH USE" in text
    assert "NOBODY HAS READ ITS TERMS" in text
    assert "beside the programs, Knight's own lookups ask 'crtsh', and every target name off the lab goes to the resolvers knight.toml names" in text


def test_the_signing_screen_says_aloud_that_nobody_knows_who_runs_a_service(table):
    [part, _own] = services.summary_parts(signed(held("young")))
    assert part.startswith("a program may ask 'young', NOBODY KNOWS WHO RUNS IT, at young.example.org over https") and "run by not known" not in part


def test_the_pages_say_that_a_programs_lookup_waits_for_the_owners_record_in_letter_mode():
    """Held by the gate (policy/gate_osint_program_test.rego, letter mode)."""
    for page in ("docs/osint.md", "docs/scope.md"):
        flat = " ".join((ROOT / page).read_text(encoding="utf-8").split())
        assert "in `letter` mode a program asks about a domain only while its owner's proof holds and the client has confirmed the letter by a call back" in flat, page


def test_the_signing_screen_says_that_an_empty_list_closes_the_programs_alone(table):
    for lane in (LANE, {**LANE, "may_hear": []}):
        text = scope.summary({"engagement": "eng-1", "osint": lane})
        assert "no program may ask any outside service" in text and "Knight's own lookups ask 'crtsh'" in text


def test_the_signing_screen_quotes_a_name_the_table_does_not_hold(table):
    text = scope.summary(signed([{"service": "x; approvers none", "row_sha256": "0" * 64}, "odd"]))
    assert "\n" not in text and "'x; approvers none'" not in text.split("; ") and "which no program of this Knight can ask" in text
    assert "osint" in scope.separator_problem(signed([{"service": "x; approvers none", "row_sha256": "0" * 64}]))


def test_sign_refuses_an_unsound_list_and_writes_nothing(tmp_path, table):
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    # A scope that names no target is refused for that before anybody reads its list.
    window = {"targets": ["app.example.test"], "window": {"start": "2026-12-27T00:00:00Z", "end": "2026-12-28T00:00:00Z"}}
    path.write_text(json.dumps({"scope": {**signed([{"service": "ct", "row_sha256": "0" * 64}]), **window}}), encoding="utf-8")
    with pytest.raises(scope.ScopeError, match="knight osint services ct"):
        scope.sign(path, private)
    assert not scope.signature_path(path).exists()
    path.write_text(json.dumps({"scope": {**signed(held("ct")), **window}}), encoding="utf-8")
    assert scope.sign(path, private).exists()


def owned(may_hear=None):
    """A scope as authorize.summary reads it, in letter mode, with or without the list."""
    lane = LANE if may_hear is None else {**LANE, "may_hear": may_hear}
    return {"engagement": "e", "targets": ["app.example.test"], "excluded": [], "flagged_decoys": [], "resolved": {}, "window": {"start": "2026-12-27T00:00:00Z", "end": "2026-12-28T00:00:00Z"},
            "authorization": {"mode": "letter", "token": "x" * 20, "letter_sha256": "a" * 64}, "osint": lane}


def test_who_may_hear_joins_what_the_owner_agrees_to_and_nothing_else_of_the_lane_does():
    """Failed before its fix: the summary held nothing of the lane, so an operator could add a listener and the owner's record
    stayed in order, though it is the owner's name that goes out."""
    plain = {k: v for k, v in owned().items() if k != "osint"}
    # A scope that lets no program ask keeps the record its owner already published.
    assert authorize.summary_sha256(owned()) == authorize.summary_sha256(owned([])) == authorize.summary_sha256(plain)
    assert authorize.summary(owned(held("ct"))) == {**authorize.summary(plain), "osint_may_hear": held("ct")}
    # A listener more, another, and the same one by a row that changed: a new record each.
    other = [{"service": "ct", "row_sha256": "0" * 64}]
    assert len({authorize.summary_sha256(owned(x)) for x in ([], held("ct"), held("ct", "old"), held("old"), other)}) == 5


def test_the_record_command_names_each_listener_the_owner_agrees_to(tmp_path, table, capsys):
    from knight import cli

    path = tmp_path / "scope.yaml"
    path.write_text(json.dumps({"scope": owned(held("ct", "old"))}), encoding="utf-8")
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert "  osint.may_hear, who may learn the client's name from a program:\n" in out
    assert "    a program may ask 'ct', run by Example Certificates, at api.ct.example.com over https" in out
    assert "at old.example.org IN CLEAR TEXT" in out and services.row_sha256(ROW, {}) in out
    path.write_text(json.dumps({"scope": owned([])}), encoding="utf-8")
    assert cli.main(["authorize", "record", str(path)]) == 0
    assert "may_hear" not in capsys.readouterr().out


@pytest.mark.parametrize("change", [{"run_by": None}, {"note": "x"}, {"run_by": "Sectigo; authorization none"}, {"run_by": "A & B"}, {"hears": "x;"}])
def test_a_row_out_of_form_is_never_signed_nor_shown_as_refused_by_the_gate(tmp_path, monkeypatch, change):
    """The gate asks for a row's hash, port and listing, and not whether its texts are in form. Failed before its fix: such a row was
    signed by its hash, the screen said that the gate refuses it, and the gate let the service hear the name."""
    from knight import cli

    row = {k: v for k, v in {**ROW, **change}.items() if v is not None}
    monkeypatch.setattr(tools, "catalog", lambda root=None: {"finder": program({"ct": row})})
    asked = signed([{"service": "ct", "row_sha256": services.row_sha256(row, services.asked_by("ct", tools.catalog()))}])
    assert services.may_hear_problem(asked) == "osint.may_hear names 'ct', whose row in the catalog is out of form, so nobody can read who hears the name"
    [part, _own] = services.summary_parts(asked)
    assert part == "a program may ask 'ct', whose row in the catalog is out of form, so no scope that lists it can be signed"
    # The command refuses in words, and never ends in a KeyError.
    with pytest.raises(services.ServiceError, match="the row of service ct in the catalog is out of form"):
        services.lines()
    assert services.ServiceError in cli.REFUSALS


def test_two_services_of_one_program_never_share_its_word():
    [said] = services.problems({"finder": program({"ct": ROW, "old": TABLE["old"]}, asks={"ct": "own", "old": "own"})})
    assert said.startswith("catalog: finder osint asks must give the program's own word for each service")


def test_the_words_of_a_row_are_shown_only_beside_its_own_hash(table):
    """The owner's record is printed from a scope nobody has signed, so its list may hold a hash that is not the row's, or a service
    no scope may list. Failed before its fix: both read as a service that may be asked, in the words of a row the scope does not name."""
    [other, _own] = services.summary_parts(signed([{"service": "ct", "row_sha256": "0" * 64}]))
    assert other == "a program may ask 'ct', by the hash of another row or other questions than this Knight holds for it, so the gate refuses it"
    [listed, _own] = services.summary_parts(signed(held("leaks")))
    assert listed == "a program may ask 'leaks', which no scope may list, so the gate refuses it: it serves leaked data"


def test_the_command_shows_each_row_with_the_hash_to_sign(entries, capsys):
    from knight import cli

    assert cli.main(["osint", "services", "ct"]) == 0
    out = capsys.readouterr().out
    asked = {"finder": {"asks": "ct", "forms": ["/q?d={domain}"], "subject_kinds": ["domain"]}}
    assert services.asked_by("ct", tools.catalog()) == asked and "  finder calls it 'ct' and asks about: domain\n  finder asks: '/q?d={domain}'\n" in out
    assert f"row_sha256: {services.row_sha256(ROW, asked)}" in out and "asked by finder, at most 5 times in 60 seconds" in out and "run by Example Certificates" in out and "old" not in out
    assert cli.main(["osint", "services"]) == 0
    out = capsys.readouterr().out
    assert all(name in out for name in TABLE) and "never: it serves leaked data" in out and out.count("row_sha256: ") == 3
    assert cli.main(["osint", "services", "nobody"]) == 2


def test_the_command_says_what_the_open_words_of_a_name_lookup_stand_for():
    assert services.LOOKUP_WORDS in services.lines("google-dns") and services.LOOKUP_WORDS not in services.lines("crtsh")
    from knight import dnsnames

    assert all(form.split("=")[1] in services.LOOKUP_WORDS for form in dnsnames.FORMS)


def test_the_gate_reads_the_rows_from_the_catalogs_tools_and_from_no_place_of_their_own():
    text = (ROOT / "policy" / "gate.rego").read_text(encoding="utf-8")
    assert gate.CATALOG == "catalog/tools.yaml" and "data.catalog.services" not in text
    known = tools.catalog()
    assert services.table() == known["subfinder"]["osint"]["services"] | known["s3scanner"]["osint"]["services"] | known["dnsx"]["osint"]["services"]


def test_a_service_knights_own_lookup_asks_bears_that_lookups_name():
    """crt.sh is asked by both. Its lock, its pace and its stop go by the name, so another name would let the two ask side by side."""
    known = tools.catalog()
    assert services.problems(known) == []
    row = known["subfinder"]["osint"]
    assert known["crtsh"]["osint"]["endpoints"] == row["services"]["crtsh"]["hosts"] == ["crt.sh"]
    for part in ("services", "asks", "forms"):
        row[part]["crt-names"] = row[part].pop("crtsh")
    (said,) = services.problems(known)
    assert "subfinder service crt-names names host crt.sh, which Knight's own lookup crtsh asks" in said
    row["services"]["crt-names"]["hosts"] = ["CRT.sh"]
    assert any("Knight's own lookup crtsh asks" in line for line in services.problems(known))


# What subfinder 2.17.0, as Knight's image builds it, prints for -list-sources -oJ: each source it asks, with whether it wants a key.
SOURCES = {row["name"]: row["keyRequirement"] for row in map(json.loads, (Path(__file__).parent / "fixtures/osint/subfinder-list-sources.jsonl").read_text(encoding="utf-8").splitlines())}
# The sources it asks with no key that its row does not hold yet, each with why.
NOT_YET = {"commoncrawl": "its first question names no domain, and each index it then asks stands in that first reply alone",
           "thc": "it asks by POST with the domain in a body, and the proxy lets no body through"}


def test_subfinders_row_names_only_sources_the_program_asks():
    """A source its makers took out would be asked for by name, answer nothing, and read as a domain with no names."""
    row = tools.catalog()["subfinder"]["osint"]
    words = set(row["asks"].values())
    assert len(SOURCES) == 54 and words <= set(SOURCES)
    # A service whose row says it wants no key is one the program asks without one.
    assert all(SOURCES[row["asks"][name]] != "required" for name, held in row["services"].items() if held["listed"] == "may" and held["key"] == "none")
    # Every source that needs no key is in the row, or is named above with why not. Those that need one come with the keys.
    assert {name for name, need in SOURCES.items() if need == "none"} - words == set(NOT_YET)

