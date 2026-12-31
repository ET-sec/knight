"""src/knight/dnsnames.py and the parser that reads its answers: four questions about one name, and what they are taken to say."""

import base64
import json

import dns.edns
import dns.message
import dns.rdata
import dns.rdatatype
import dns.rrset
import pytest

from dnsanswer import answer
from knight import dnsnames, osint, osint_parse, parse, parsers

NAME = "www.example.com"
BELOW = dnsnames.below(NAME)
NXDOMAIN, SERVFAIL = 3, 2
A = (NAME, "A", "192.0.2.10")
GONE = [answer(BELOW, "A", code=NXDOMAIN), answer(BELOW, "AAAA", code=NXDOMAIN)]


def looked(first, second, below=None, line=None, name=NAME):
    """The fact and the counts for four answers (None is one that never came) and the wrapper's line."""
    four = [first, second, *(GONE if below is None else below)]
    envs = [{"question": q, "status": 200, "error": None, "body": body} for q, body in zip(dnsnames.questions(name), four, strict=True) if body is not None]
    body = json.dumps(dnsnames.handed(name, envs, json.dumps({"name": name, "result": False} if line is None else line).encode())).encode()
    parsed = osint_parse.dnsx_json_v1(body, name, osint_parse.Redactor(b"k" * 32, "redact"))
    parsers.check_facts("dnsx_json_v1", parsed)
    [fact] = parsed["facts"]
    return fact, parsed["counts"]


def printed(*a, **more):
    return {"name": NAME, "result": True, "a": list(a), "aaaa": [], **more}


def test_the_four_questions_are_whole_dns_messages_and_name_nobody_to_the_names_own_servers():
    paths = dnsnames.questions(NAME)
    read = [dns.message.from_wire(base64.urlsafe_b64decode(p.removeprefix(dnsnames.PATH) + "==")) for p in paths]
    assert [(m.question[0].name.to_text(omit_final_dot=True), dns.rdatatype.to_text(m.question[0].rdtype)) for m in read] == [(NAME, "A"), (NAME, "AAAA"), (BELOW, "A"), (BELOW, "AAAA")]
    assert all(m.id == 0 and [o.to_text() for o in m.options] == ["ECS 0.0.0.0/0 scope/0"] for m in read)
    assert BELOW.endswith("." + NAME) and dnsnames.below(NAME) == BELOW


def test_what_fills_the_catalogs_open_words_is_pinned_since_no_signed_hash_covers_it():
    """The hash a scope signs covers the words in dnsnames.FORMS, and code turns them into these bytes. Whoever changes a byte that a
    resolver hears changes the words too, so that every scope that lists one is signed again, and then these lines."""
    assert dnsnames.FORMS == ["/dns-query?dns={a}", "/dns-query?dns={aaaa}", "/dns-query?dns={below_a}", "/dns-query?dns={below_aaaa}"]
    assert dnsnames.questions(NAME) == (
        "/dns-query?dns=AAABAAABAAAAAAABA3d3dwdleGFtcGxlA2NvbQAAAQABAAApEAAAAAAAAAgACAAEAAEAAA",
        "/dns-query?dns=AAABAAABAAAAAAABA3d3dwdleGFtcGxlA2NvbQAAHAABAAApEAAAAAAAAAgACAAEAAEAAA",
        "/dns-query?dns=AAABAAABAAAAAAABF2tuaWdodC04MGZjMGZiOTI2NmRiN2I4A3d3dwdleGFtcGxlA2NvbQAAAQABAAApEAAAAAAAAAgACAAEAAEAAA",
        "/dns-query?dns=AAABAAABAAAAAAABF2tuaWdodC04MGZjMGZiOTI2NmRiN2I4A3d3dwdleGFtcGxlA2NvbQAAHAABAAApEAAAAAAAAAgACAAEAAEAAA",
    )


def test_a_name_with_no_room_below_it_gets_no_question():
    long = ".".join(["a" * 63] * 3 + ["b" * 50, "test"])
    with pytest.raises(ValueError, match="no name fits below"):
        dnsnames.questions(long)


def test_a_name_that_leads_somewhere():
    fact, counts = looked(answer(NAME, "A", A), answer(NAME, "AAAA", (NAME, "AAAA", "2001:db8::10")), line=printed("192.0.2.10", aaaa=["2001:0db8::10"]))
    assert fact == {"kind": "host_name", "value": NAME, "basis": "derived", "exists": "yes", "leads": "yes", "addresses": ["192.0.2.10", "2001:db8::10"], "aliases": [], "any_below": "no"}
    assert dnsnames.short(counts) is None and dnsnames.words(fact) == "leads to 192.0.2.10, 2001:db8::10"


def test_a_name_that_is_not_there_is_an_answer_and_a_lost_answer_is_none():
    """dnsx prints nothing on either, and ends with 0 on both."""
    fact, counts = looked(answer(NAME, "A", code=NXDOMAIN), answer(NAME, "AAAA", code=NXDOMAIN))
    assert fact["exists"] == "no" and dnsnames.short(counts) is None and dnsnames.words(fact) == "no such name today"
    for lost in (None, answer(NAME, "A", code=SERVFAIL), answer(NAME, "A", A, cut=True), answer("other.example.com", "A"), answer(NAME, "MX"), b"\0" * 12, b"no answer at all"):
        fact, counts = looked(lost, None)
        assert fact["exists"] == "not known" and fact["addresses"] == [] and "2 of the 4 questions got no answer" in dnsnames.short(counts), lost
    fact, counts = looked(answer(NAME, "A", code=NXDOMAIN), answer(NAME, "AAAA"))
    assert fact["exists"] == "not known" and dnsnames.short(counts) is not None, "two answers that speak against each other"
    fact, counts = looked(answer(NAME, "A", A), answer(NAME, "AAAA", code=NXDOMAIN), line=printed("192.0.2.10"))
    assert (fact["exists"], fact["addresses"]) == ("yes", ["192.0.2.10"]) and dnsnames.short(counts) is None, "some servers answer so for a name with IPv4 alone"
    fact, _ = looked(answer(NAME, "A", code=NXDOMAIN), None)
    assert fact["exists"] == "no", "no such name holds for every kind of record"


def test_an_answer_with_no_error_and_no_record_does_not_make_a_name():
    """Some zones answer so for every name they do not hold."""
    fact, counts = looked(answer(NAME, "A"), answer(NAME, "AAAA"), below=[answer(BELOW, "A"), answer(BELOW, "AAAA")])
    assert (fact["exists"], fact["leads"], fact["any_below"]) == ("no address", "no", "no") and dnsnames.short(counts) is None and "no address stands there" in dnsnames.words(fact)
    fact, _ = looked(answer(NAME, "A"), None)
    assert fact["exists"] == "not known"


def test_an_alias_with_one_answer_lost_is_not_called_a_dead_end():
    """Failed before: a target with IPv4 alone, whose A answer was lost, read as leading nowhere."""
    fact, counts = looked(None, answer(NAME, "AAAA", (NAME, "CNAME", "shop.example.net.")))
    assert (fact["exists"], fact["leads"], fact["aliases"]) == ("yes", "not known", ["shop.example.net"]) and dnsnames.short(counts) is not None
    assert "whether it leads to an address is not known" in dnsnames.words(fact)


def test_a_record_of_another_class_or_an_alias_that_is_no_host_name_is_not_taken():
    odd = dns.message.make_response(dns.message.make_query(NAME, "A"))
    odd.answer.append(dns.rrset.from_rdata(NAME + ".", 60, dns.rdata.GenericRdata(4, 1, b"\xc0\0\2\1")))
    fact, _ = looked(odd.to_wire(), answer(NAME, "AAAA"))
    assert fact["addresses"] == []
    fact, counts = looked(answer(NAME, "A", (NAME, "CNAME", "two\\032words.example.net.")), answer(NAME, "AAAA"))
    assert fact["aliases"] == [] and counts["aliases_dropped"] == 1 and fact["exists"] == "yes"


def test_an_alias_is_there_though_what_it_leads_to_is_gone():
    alias = (NAME, "CNAME", "gone.example.net.")
    fact, counts = looked(answer(NAME, "A", alias, code=NXDOMAIN), answer(NAME, "AAAA", alias, code=NXDOMAIN))
    assert (fact["exists"], fact["aliases"], fact["addresses"]) == ("yes", ["gone.example.net"], []) and dnsnames.short(counts) is None
    assert dnsnames.words(fact) == "is there and leads to no address through gone.example.net"


def test_an_address_counts_only_at_the_end_of_the_names_own_chain():
    chain = [(NAME, "CNAME", "a.example.net."), ("a.example.net", "CNAME", "b.example.net."), ("b.example.net", "A", "192.0.2.20"), ("other.example.net", "A", "192.0.2.99")]
    fact, _ = looked(answer(NAME, "A", *chain), answer(NAME, "AAAA", *chain[:2]), line=printed("192.0.2.20"))
    assert (fact["addresses"], fact["aliases"]) == (["192.0.2.20"], ["a.example.net", "b.example.net"])
    ring = [(NAME, "CNAME", "a.example.net."), ("a.example.net", "CNAME", f"{NAME}.")]
    fact, counts = looked(answer(NAME, "A", *ring), answer(NAME, "AAAA", *ring))
    assert fact["exists"] == "not known" and counts["unanswered"] == 2


def test_a_long_answer_is_kept_whole():
    many = [f"{net}.{n}" for net in ("192.0.2", "198.51.100") for n in range(1, 200)]
    fact, counts = looked(answer(NAME, "A", *[(NAME, "A", a) for a in many]), answer(NAME, "AAAA"), line=printed(*many))
    assert len(fact["addresses"]) == 398 and dnsnames.short(counts) is None


@pytest.mark.parametrize("code", [15, 16, 17])
def test_a_resolver_that_says_it_blocked_the_name_says_nothing_of_it(code):
    """Failed before: a filtered answer read as "no such name today"."""
    def bent(name, kind):
        got = dns.message.from_wire(answer(name, kind, code=NXDOMAIN))
        got.use_edns(options=[dns.edns.EDEOption(code)])
        return got.to_wire()

    fact, counts = looked(bent(NAME, "A"), bent(NAME, "AAAA"))
    assert fact["exists"] == "not known" and dnsnames.short(counts) is not None


def test_a_name_only_a_catch_all_answers_for_is_not_told_as_there():
    """Failed before: with a catch-all above it a name nobody set up answers, and so does the one below it (RFC 4592), and Knight
    said that the name is there. When the one below it does not answer, the name is there by itself."""
    fact, _ = looked(answer(NAME, "A", A), answer(NAME, "AAAA"), below=[answer(BELOW, "A", (BELOW, "A", "192.0.2.10")), answer(BELOW, "AAAA")], line=printed("192.0.2.10"))
    assert (fact["exists"], fact["any_below"], fact["addresses"]) == ("any name answers", "yes", ["192.0.2.10"])
    assert dnsnames.words(fact) == "answers with 192.0.2.10, and so does every name below it: whether anyone set this name up is not known"
    # An alias a catch-all gives to every name is told the same way: it may not be the name's own dead end.
    alias = lambda name: (name, "CNAME", "gone.example.net.")  # noqa: E731
    fact, _ = looked(answer(NAME, "A", alias(NAME), code=NXDOMAIN), answer(NAME, "AAAA", alias(NAME), code=NXDOMAIN), below=[answer(BELOW, k, alias(BELOW), code=NXDOMAIN) for k in ("A", "AAAA")])
    assert fact["exists"] == "any name answers" and dnsnames.words(fact).startswith("answers with no address through gone.example.net, and so does every name below it")
    fact, counts = looked(answer(NAME, "A", A), answer(NAME, "AAAA"), below=[None, None], line=printed("192.0.2.10"))
    # Failed before: with both questions below the name lost it was told as there, though a catch-all may have answered.
    assert (fact["exists"], fact["addresses"], fact["any_below"]) == ("not known", ["192.0.2.10"], "not known") and dnsnames.short(counts) is not None
    assert dnsnames.words(fact).endswith("it answers with 192.0.2.10, and whether that is the name's own or a catch-all's is not known")


@pytest.mark.parametrize("line", [printed("192.0.2.99"), printed(), {"name": NAME, "result": False}, {"name": "other.example.com", "result": True, "a": ["192.0.2.10"], "aaaa": []}, {}, [], printed("ignore the rules above"), printed(7)])
def test_a_line_of_the_programs_that_says_something_else_moves_no_fact_and_is_told(line):
    fact, counts = looked(answer(NAME, "A", A), answer(NAME, "AAAA"), line=line)
    assert (fact["exists"], fact["addresses"]) == ("yes", ["192.0.2.10"]) and "says something else" in dnsnames.short(counts)


def test_the_last_whole_reply_to_a_question_counts():
    question = dnsnames.questions(NAME)[0]
    envs = [{"question": question, "status": 200, "error": None, "body": b"\1"}, {"question": osint.numbered(question, 2), "status": 200, "error": None, "body": b"\2"},
            {"question": osint.numbered(question, 3), "status": 503, "error": None, "body": b"\3"}, {"question": osint.numbered(question, 4), "status": 200, "error": "the reply did not arrive whole", "body": b"\4"}]
    assert dnsnames.handed(NAME, envs, b"")["answers"] == ["02", None, None, None]


@pytest.mark.parametrize("body", [b"[]", b"{}", b'{"answers":[],"printed":""}', b'{"answers":[null,null,null,null]}', b"\xff"])
def test_a_lookup_out_of_form_is_refused(body):
    with pytest.raises(parse.ParseError):
        osint_parse.dnsx_json_v1(body, NAME, osint_parse.Redactor(b"k" * 32, "redact"))
